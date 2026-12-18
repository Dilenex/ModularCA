using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// Revocation state and CRLs under concurrency, on PostgreSQL: a hold or release that meets a
/// permanent revocation being committed waits for it and then refuses, instead of overwriting or
/// clearing it; a delta CRL lists every revocation its base does not, whatever its date; and two
/// CA certificates whose CRLs share an issuer name never draw the same CRL number. Each test takes
/// a throwaway copy of the migrated template database. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.One)]
public class PostgresRevocationConsistencyTests
{
    private static CertificateRevocationService Revocation(ModularCADbContext db) => new(db,
        InstanceCeremonyEndpointTests.Fake<IKeystoreCertificates>.Create(),
        InstanceCeremonyEndpointTests.Fake<ICertificateStore>.Create(),
        new NoopNotificationService(), InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(),
        NullLogger<CertificateRevocationService>.Instance);

    /// <summary>A leaf of <paramref name="ca"/>, unexpired, revoked as given.</summary>
    private static CertificateEntity Leaf(PostgresCaFixture.SeededCa ca, long serial, string? reason = null, DateTime? revokedAt = null) => new()
    {
        CertificateId = Guid.NewGuid(),
        SerialNumber = CertificateUtil.FormatSerialNumber(BigInteger.ValueOf(serial)),
        SubjectDN = $"CN=leaf-{serial}.example.test",
        Issuer = ca.Material.SubjectDn,
        IssuerCertificateId = ca.CaCertificateId,
        Pem = "x",
        Revoked = reason != null,
        RevocationReason = reason,
        RevocationDate = reason != null ? revokedAt ?? DateTime.UtcNow : null,
        NotBefore = DateTime.UtcNow.AddDays(-1),
        NotAfter = DateTime.UtcNow.AddDays(30),
    };

    private static async Task<CertificateEntity> SeedLeafAsync(string connection, PostgresCaFixture.SeededCa ca, long serial, string? reason = null, DateTime? revokedAt = null)
    {
        await using var db = PostgresCaFixture.Open(connection);
        var leaf = Leaf(ca, serial, reason, revokedAt);
        db.Certificates.Add(leaf);
        await db.SaveChangesAsync();
        return leaf;
    }

    private static async Task<CertificateEntity> StoredAsync(string connection, Guid id)
    {
        await using var db = PostgresCaFixture.Open(connection);
        return await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == id);
    }

    /// <summary>
    /// Another writer holds the leaf's row and revokes it for key compromise; <paramref name="act"/>
    /// starts meanwhile. It must wait for the writer's commit and then refuse: before the row lock
    /// it read the state as it was before the revocation and wrote over it.
    /// </summary>
    private static async Task AssertWaitsAndRefusesAsync(string connection, CertificateEntity leaf, Func<CertificateRevocationService, Task> act)
    {
        await using var writer = PostgresCaFixture.Open(connection);
        await using var transaction = await writer.Database.BeginTransactionAsync();
        var row = await writer.Certificates
            .FromSqlRaw("""SELECT * FROM "Certificates" WHERE "CertificateId" = {0} FOR UPDATE""", leaf.CertificateId)
            .SingleAsync();
        row.Revoked = true;
        row.RevocationReason = nameof(RevocationReason.KeyCompromise);
        row.RevocationDate = DateTime.UtcNow;
        await writer.SaveChangesAsync();

        var acting = Task.Run(async () =>
        {
            await using var db = PostgresCaFixture.Open(connection);
            await act(Revocation(db));
        });
        await Task.Delay(TimeSpan.FromSeconds(1));
        Assert.False(acting.IsCompleted, "The change went ahead without waiting for the row the other writer holds.");
        await transaction.CommitAsync();

        await Assert.ThrowsAsync<CertificateRevocationStateException>(() => acting);
        var stored = await StoredAsync(connection, leaf.CertificateId);
        Assert.Equal((true, nameof(RevocationReason.KeyCompromise)), (stored.Revoked, stored.RevocationReason));
    }

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_hold_never_overwrites_a_permanent_revocation_committed_at_the_same_moment()
        => PostgresCaFixture.WithDatabaseAsync("modularca_revrace_hold", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "revrace-hold");
            var leaf = await SeedLeafAsync(connection, ca, 0x1001);

            await AssertWaitsAndRefusesAsync(connection, leaf, service => service.HoldCertificateAsync(leaf.CertificateId, null));
        });

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_release_never_clears_a_permanent_revocation_committed_at_the_same_moment()
        => PostgresCaFixture.WithDatabaseAsync("modularca_revrace_unhold", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "revrace-unhold");
            var leaf = await SeedLeafAsync(connection, ca, 0x1002, nameof(RevocationReason.CertificateHold));

            await AssertWaitsAndRefusesAsync(connection, leaf, service => service.UnholdCertificateAsync(leaf.CertificateId, null));
        });

    /// <summary>
    /// Revoke and hold of fresh leaves raced many times: whichever runs first, a key compromise
    /// is what stands, never a hold.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_revocation_raced_by_a_hold_always_ends_permanent()
        => PostgresCaFixture.WithDatabaseAsync("modularca_revrace_loop", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "revrace-loop");

            for (var i = 0; i < 20; i++)
            {
                var leaf = await SeedLeafAsync(connection, ca, 0x2000 + i);
                using var start = new SemaphoreSlim(0, 2);
                async Task RunAsync(Func<CertificateRevocationService, Task> act)
                {
                    await using var db = PostgresCaFixture.Open(connection);
                    await db.Database.OpenConnectionAsync();
                    await start.WaitAsync();
                    try { await act(Revocation(db)); }
                    catch (CertificateRevocationStateException) { }
                }
                var revoke = Task.Run(() => RunAsync(s => s.RevokeCertificateAsync(leaf.CertificateId, null, RevocationReason.KeyCompromise)));
                var hold = Task.Run(() => RunAsync(s => s.HoldCertificateAsync(leaf.CertificateId, null)));
                start.Release(2);
                await Task.WhenAll(revoke, hold);

                var stored = await StoredAsync(connection, leaf.CertificateId);
                Assert.Equal((true, nameof(RevocationReason.KeyCompromise)), (stored.Revoked, stored.RevocationReason));
            }
        });

    // ── CRLs ──────────────────────────────────────────────────────────────────────────────

    /// <summary>The CRL service over <paramref name="db"/>, signing with every CA of <paramref name="cas"/> through the typed signer.</summary>
    private static CrlService Crls(ModularCADbContext db, string connection, params TestCaMaterial[] cas)
    {
        var services = new ServiceCollection();
        services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
        var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        var keystore = new TestKeystore(cas.Select(c => c.AsSigner()).ToArray());
        var signer = new InProcessSigningService(keystore, scopes, new DatabaseSignerAuditSink(scopes),
            new InMemorySignerKeyPersistence(), NullLogger<InProcessSigningService>.Instance);
        return new CrlService(db, keystore, NullLogger<CrlService>.Instance, new RecordingAuditService(),
            new NoServiceUrls(), InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), signer);
    }

    /// <summary>No published URLs: the CRL carries no distribution point.</summary>
    private sealed class NoServiceUrls : ICaServiceUrlService
    {
        public Task<CaServiceUrlEntity?> GetByCaCertificateIdAsync(Guid caCertificateId) => Task.FromResult<CaServiceUrlEntity?>(null);
        public Task<List<CaServiceUrlEntity>> GetAllAsync() => Task.FromResult(new List<CaServiceUrlEntity>());
        public Task<CaServiceUrlEntity> CreateOrUpdateAsync(Guid caCertificateId, string? publicBaseUrl) => Task.FromResult(new CaServiceUrlEntity());
        public Task<ModularCA.Shared.Models.ResolvedCaServiceUrls> ResolveForCaAsync(Guid caCertificateId)
            => Task.FromResult(new ModularCA.Shared.Models.ResolvedCaServiceUrls([], [], []));
        public Task<bool> DeleteAsync(Guid caCertificateId) => Task.FromResult(false);
    }

    private static int? ReasonOf(X509CrlEntry entry)
        => entry.GetExtensionValue(X509Extensions.ReasonCode) is { } value
            ? DerEnumerated.GetInstance(X509ExtensionUtilities.FromExtensionValue(value)).IntValueExact
            : null;

    /// <summary>
    /// A delta lists what its base full CRL does not: a revocation dated before the base was
    /// generated but written after it (as a restore from the signer's journal writes one, or a
    /// revocation committed after the base's snapshot), and a hold the base lists that is now
    /// revoked for good with its date unchanged. What the base lists unchanged it leaves out.
    /// Selecting by "revoked after the base was generated" missed both.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_delta_lists_every_revocation_its_base_does_not_whatever_its_date()
        => PostgresCaFixture.WithDatabaseAsync("modularca_delta_base", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "delta-base");
            var listed = await SeedLeafAsync(connection, ca, 0x3001, nameof(RevocationReason.Superseded), DateTime.UtcNow.AddHours(-3));
            var held = await SeedLeafAsync(connection, ca, 0x3002, nameof(RevocationReason.CertificateHold), DateTime.UtcNow.AddHours(-3));

            await using (var db = PostgresCaFixture.Open(connection))
                await Crls(db, connection, ca.Material).GenerateCrlAsync(ca.CaCertificateId);

            var restored = await SeedLeafAsync(connection, ca, 0x3003, nameof(RevocationReason.KeyCompromise), DateTime.UtcNow.AddHours(-2));
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var row = await db.Certificates.SingleAsync(c => c.CertificateId == held.CertificateId);
                row.RevocationReason = nameof(RevocationReason.KeyCompromise);
                await db.SaveChangesAsync();
            }

            X509Crl delta;
            await using (var db = PostgresCaFixture.Open(connection))
                delta = PostgresCaFixture.ParseCrl(await Crls(db, connection, ca.Material).GenerateDeltaCrlAsync(ca.CaCertificateId));

            delta.Verify(ca.Material.Certificate.GetPublicKey());
            Assert.Null(delta.GetRevokedCertificate(new BigInteger(listed.SerialNumber, 16)));
            Assert.Equal(CrlReason.KeyCompromise, ReasonOf(delta.GetRevokedCertificate(new BigInteger(restored.SerialNumber, 16))!));
            Assert.Equal(CrlReason.KeyCompromise, ReasonOf(delta.GetRevokedCertificate(new BigInteger(held.SerialNumber, 16))!));
        });

    /// <summary>
    /// Two CA certificates with the same subject (two key generations, or two CAs of one name)
    /// keep separate CRL configurations but share one number sequence, since the unique index is
    /// (IssuerName, CrlNumber). Generated at once, they used to read the same highest number and
    /// one save failed; under the issuer lock every CRL gets its own number.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task Two_ca_certificates_sharing_an_issuer_name_never_draw_the_same_crl_number()
        => PostgresCaFixture.WithDatabaseAsync("modularca_crl_shared_name", async connection =>
        {
            var first = TestCaMaterial.CreateCa("CN=Shared Issuer, O=ModularCA", 1);
            var second = TestCaMaterial.CreateCa("CN=Shared Issuer, O=ModularCA", 2);
            PostgresCaFixture.SeededCa a, b;
            await using (var seed = PostgresCaFixture.Open(connection))
            {
                a = await PostgresCaFixture.SeedCaAsync(seed, "shared-a", first);
                b = await PostgresCaFixture.SeedCaAsync(seed, "shared-b", second);
            }

            async Task<long> GenerateAsync(Guid caCertificateId)
            {
                await using var db = PostgresCaFixture.Open(connection);
                return PostgresCaFixture.CrlNumberOf(PostgresCaFixture.ParseCrl(await Crls(db, connection, first, second).GenerateCrlAsync(caCertificateId)));
            }

            var numbers = new List<long>();
            for (var round = 0; round < 10; round++)
                numbers.AddRange(await Task.WhenAll(
                    Task.Run(() => GenerateAsync(a.CaCertificateId)),
                    Task.Run(() => GenerateAsync(b.CaCertificateId))));

            Assert.Equal(numbers.Count, numbers.Distinct().Count());
        });

    /// <summary>With the schedule that carries the delta turned off, no delta is signed: the stored one is returned and no number is drawn.</summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_turned_off_schedule_signs_no_delta()
        => PostgresCaFixture.WithDatabaseAsync("modularca_crl_delta_off", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "delta-off");
            await using var db = PostgresCaFixture.Open(connection);
            await Crls(db, connection, ca.Material).GenerateCrlAsync(ca.CaCertificateId);
            var before = await Crls(db, connection, ca.Material).GenerateDeltaCrlAsync(ca.CaCertificateId);
            await db.CrlConfigurations.ExecuteUpdateAsync(s => s.SetProperty(c => c.Enabled, false));
            db.ChangeTracker.Clear();
            var numbers = await db.Crls.AsNoTracking().Select(c => c.CrlNumber).OrderBy(n => n).ToListAsync();

            var after = await Crls(db, connection, ca.Material).GenerateDeltaCrlAsync(ca.CaCertificateId);

            Assert.Equal(PostgresCaFixture.ParseCrl(before).GetEncoded(), PostgresCaFixture.ParseCrl(after).GetEncoded());
            Assert.Equal(numbers, await db.Crls.AsNoTracking().Select(c => c.CrlNumber).OrderBy(n => n).ToListAsync());
        });

    /// <summary>
    /// A CRL and a delta are valid past the run that replaces them by the schedule's overlap, and
    /// the schedule's own next run does not move: a CRL that ended at the next run was expired
    /// until that run had signed the new one. Without an overlap they still get the minimum.
    /// </summary>
    [RequiresEnvironmentTheory(PostgresCaFixture.ServerVariable)]
    [InlineData(60, 60)]
    [InlineData(0, 10)]
    public Task A_crl_outlasts_the_run_that_replaces_it(int overlapMinutes, int validMinutes)
        => PostgresCaFixture.WithDatabaseAsync("modularca_crl_overlap", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
            {
                ca = await PostgresCaFixture.SeedCaAsync(seed, "overlap");
                await seed.CrlConfigurations.ExecuteUpdateAsync(s => s.SetProperty(c => c.OverlapPeriod, TimeSpan.FromMinutes(overlapMinutes)));
            }
            await using var db = PostgresCaFixture.Open(connection);
            var crls = Crls(db, connection, ca.Material);

            var full = PostgresCaFixture.ParseCrl(await crls.GenerateCrlAsync(ca.CaCertificateId));
            var delta = PostgresCaFixture.ParseCrl(await crls.GenerateDeltaCrlAsync(ca.CaCertificateId));

            db.ChangeTracker.Clear();
            var run = (await db.CrlConfigurations.AsNoTracking().SingleAsync()).NextUpdateUtc.ToUniversalTime();
            Assert.Equal((0, 0), (run.Hour % 6, run.Minute));
            var expected = run.AddMinutes(validMinutes);
            Assert.Equal(expected, full.NextUpdate!.Value.ToUniversalTime());
            // The schedule's hourly delta interval is not run on its own: the delta lasts until the full run too.
            Assert.Equal(expected, delta.NextUpdate!.Value.ToUniversalTime());
            var served = await crls.GetLatestCrlRawAsync(ca.CaCertificateId);
            Assert.Equal((expected, run), (served!.NextUpdate.ToUniversalTime(), served.NextRun!.Value.ToUniversalTime()));
        });
}
