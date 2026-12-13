using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Journal;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Journal;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// A revocation the signer's journal recorded and the database has not committed, on PostgreSQL
/// with the real CRL service and merge: a full CRL generated while a request waits for the
/// journal is refused once, the merge it leads to waits for the request's row lock and then
/// writes nothing over what the request committed, and the CRL generated once more lists the
/// serial. The merge writes under the rows' locks and judges each row again as it stands, so a
/// release or a permanent revocation committed while it waited is not overwritten, and a
/// permanent revocation is never turned into a hold. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresCrlRevocationFactTests
{
    private sealed class NoServiceUrls : ICaServiceUrlService
    {
        public Task<CaServiceUrlEntity?> GetByCaCertificateIdAsync(Guid caCertificateId) => Task.FromResult<CaServiceUrlEntity?>(null);
        public Task<List<CaServiceUrlEntity>> GetAllAsync() => Task.FromResult(new List<CaServiceUrlEntity>());
        public Task<CaServiceUrlEntity> CreateOrUpdateAsync(Guid caCertificateId, string? publicBaseUrl) => Task.FromResult(new CaServiceUrlEntity());
        public Task<ModularCA.Shared.Models.ResolvedCaServiceUrls> ResolveForCaAsync(Guid caCertificateId) => Task.FromResult(new ModularCA.Shared.Models.ResolvedCaServiceUrls([], [], []));
        public Task<bool> DeleteAsync(Guid caCertificateId) => Task.FromResult(false);
    }

    /// <summary>A CA on a migrated database, with the in-process signer over a journal, its merge and its CRL service.</summary>
    private sealed class Node : IAsyncDisposable
    {
        private readonly JournalSandbox _sandbox = new();
        private readonly SignerJournal _journal;
        private readonly TestKeystore _keystore;

        public Node(string connection, PostgresCaFixture.SeededCa ca)
        {
            Connection = connection;
            Ca = ca;
            var services = new ServiceCollection();
            services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
            services.AddSingleton<IAuditService>(Audit);
            Scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
            _keystore = new TestKeystore(ca.Material.AsSigner());
            _journal = new SignerJournal(() => _sandbox.Options(), new SignerJournalSettings(_sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
            Signer = new InProcessSigningService(_keystore, Scopes, new DatabaseSignerAuditSink(Scopes),
                new InMemorySignerKeyPersistence(), NullLogger<InProcessSigningService>.Instance, journal: _journal);
            Merge = new JournalRevocationMerge(Scopes, Signer, new JournalMergeState(), FullInstanceModeGate.Instance, NullLogger<JournalRevocationMerge>.Instance);
        }

        public string Connection { get; }
        public PostgresCaFixture.SeededCa Ca { get; }
        public RecordingAuditService Audit { get; } = new();
        public IServiceScopeFactory Scopes { get; }
        public ISigningService Signer { get; }
        public JournalRevocationMerge Merge { get; }

        /// <summary>A full CRL as the product generates it, the merge's retry included.</summary>
        public async Task<X509Crl> GenerateCrlAsync()
        {
            await using var db = PostgresCaFixture.Open(Connection);
            return PostgresCaFixture.ParseCrl(await new CrlService(db, _keystore, NullLogger<CrlService>.Instance, Audit, new NoServiceUrls(),
                InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), Signer, null, Merge).GenerateCrlAsync(Ca.CaCertificateId));
        }

        /// <summary>The revocation service over <paramref name="db"/>, recording facts through <paramref name="signer"/>.</summary>
        public static CertificateRevocationService Revocation(ModularCADbContext db, ISigningService signer) => new(db,
            InstanceCeremonyEndpointTests.Fake<IKeystoreCertificates>.Create(),
            InstanceCeremonyEndpointTests.Fake<ICertificateStore>.Create(),
            new NoopNotificationService(), InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(),
            NullLogger<CertificateRevocationService>.Instance, null, null, signer);

        /// <summary>A revocation fact the node records with the signer for <paramref name="serial"/>, as its queue does.</summary>
        public Task<ulong> RecordRevocationAsync(BigInteger serial, int reason, DateTime at, ulong form = RevocationForm.Revoked)
            => Signer.RecordFactAsync(RecordType.Revocation,
                new RevocationPayload(serial.ToByteArrayUnsigned(),
                    SHA256.HashData(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(Ca.Material.Certificate.GetPublicKey()).GetDerEncoded()),
                    Ca.CaId.ToString("D"), (ulong)reason, JournalFormat.ToMicros(at), true, form).Encode(),
                new SigningContext("node", SigningPurpose.JournalFact, null, null));

        public async ValueTask DisposeAsync()
        {
            await _journal.DisposeAsync();
            _sandbox.Dispose();
        }
    }

    private static DateTime Seconds(DateTime value) => new(value.Ticks - value.Ticks % TimeSpan.TicksPerSecond, DateTimeKind.Utc);

    private static async Task<CertificateEntity> SeedLeafAsync(string connection, PostgresCaFixture.SeededCa ca, long serial, string? reason = null, DateTime? revokedAt = null)
    {
        await using var db = PostgresCaFixture.Open(connection);
        var leaf = new CertificateEntity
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
        db.SuppressSignerFacts = true;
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
    /// Another writer holds the row and changes it as <paramref name="change"/> says, uncommitted;
    /// the merge starts meanwhile, reads the row as it was, and must wait for the writer before it
    /// writes. Returns the merge's result once the writer has committed.
    /// </summary>
    private static async Task<JournalMergeResult> MergeWhileAnotherWriterHoldsAsync(Node node, CertificateEntity leaf, Action<CertificateEntity> change)
    {
        await using var writer = PostgresCaFixture.Open(node.Connection);
        writer.SuppressSignerFacts = true;
        await using var transaction = await writer.Database.BeginTransactionAsync();
        var row = await writer.Certificates
            .FromSqlRaw("""SELECT * FROM "Certificates" WHERE "CertificateId" = {0} FOR UPDATE""", leaf.CertificateId)
            .SingleAsync();
        change(row);
        await writer.SaveChangesAsync();

        var merging = Task.Run(() => node.Merge.MergeAsync(node.Ca.CaId));
        await Task.Delay(TimeSpan.FromSeconds(2));
        Assert.False(merging.IsCompleted, "The merge wrote without waiting for the row another writer holds.");
        await transaction.CommitAsync();
        return await merging.WaitAsync(TimeSpan.FromSeconds(60));
    }

    /// <summary>
    /// The race the CRL check meets: a revocation request has had its fact recorded by the signer
    /// and holds the certificate's row while it waits for the signer's answer; a full CRL read
    /// from the database meanwhile leaves the serial out and is refused. The merge that follows
    /// waits for the request's row lock, finds the request's revocation committed, and makes
    /// nothing; the CRL generated once more lists the serial with the request's own reason and date.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_crl_generated_while_a_revocation_waits_for_the_journal_is_refused_once_and_then_lists_it()
        => PostgresCaFixture.WithDatabaseAsync("modularca_crlfact_race", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "crlfact-race");
            await using var node = new Node(connection, ca);
            var leaf = await SeedLeafAsync(connection, ca, 0x6101);
            var serial = new BigInteger(leaf.SerialNumber, 16);
            var first = await node.GenerateCrlAsync();
            Assert.Null(first.GetRevokedCertificate(serial));

            // The request's fact goes to the real signer; the answer then waits until the test lets it go.
            var recorded = new TaskCompletionSource();
            var gate = new TaskCompletionSource();
            var (requestSigner, answers) = JournaledRevocationTests.JournalSigner.Create();
            answers.Answer = async (type, payload, ct) =>
            {
                await node.Signer.RecordFactAsync(type, payload, new SigningContext("node", SigningPurpose.JournalFact, null, null), ct);
                recorded.TrySetResult();
                await gate.Task.WaitAsync(ct);
                return null;
            };
            JournaledRevocation.WaitInTest.Value = TimeSpan.FromSeconds(60);
            var revoking = Task.Run(async () =>
            {
                await using var db = PostgresCaFixture.Open(connection);
                await Node.Revocation(db, requestSigner).RevokeCertificateAsync(leaf.CertificateId, null, RevocationReason.KeyCompromise);
            });
            await recorded.Task.WaitAsync(TimeSpan.FromSeconds(30));

            // The CRL is read before the commit, refused, and its merge waits for the request's row.
            var generating = Task.Run(node.GenerateCrlAsync);
            await Task.Delay(TimeSpan.FromSeconds(2));
            Assert.False(generating.IsCompleted, "The merge after the refused CRL did not wait for the row the request holds.");

            gate.SetResult();
            await revoking.WaitAsync(TimeSpan.FromSeconds(60));
            var crl = await generating.WaitAsync(TimeSpan.FromSeconds(60));

            crl.Verify(ca.Material.Certificate.GetPublicKey());
            var stored = await StoredAsync(connection, leaf.CertificateId);
            Assert.Equal((true, nameof(RevocationReason.KeyCompromise)), (stored.Revoked, stored.RevocationReason));
            var entry = crl.GetRevokedCertificate(serial);
            Assert.NotNull(entry);
            Assert.Equal(Seconds(stored.RevocationDate!.Value), Seconds(entry.RevocationDate.ToUniversalTime()));
            // The merge made nothing: what the request committed stands as it wrote it.
            Assert.DoesNotContain(node.Audit.Entries, e => e.Action == AuditActionType.RevocationMergedFromJournal);
            Assert.Empty((await node.Signer.JournalInfoAsync())!.RefusedCrls!);
            Assert.Single(answers.Taken);
        });

    /// <summary>
    /// The journal holds a hold that the database lost, and the certificate is revoked for good
    /// while the merge runs: the merge waits for that writer and keeps the permanent revocation,
    /// its reason and its date, instead of writing the hold over it.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task The_merge_never_writes_a_hold_over_a_permanent_revocation_committed_while_it_waited()
        => PostgresCaFixture.WithDatabaseAsync("modularca_crlfact_permanent", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "crlfact-permanent");
            await using var node = new Node(connection, ca);
            var leaf = await SeedLeafAsync(connection, ca, 0x6201);
            var heldAt = Seconds(DateTime.UtcNow.AddHours(-2));
            await node.RecordRevocationAsync(new BigInteger(leaf.SerialNumber, 16), CrlReason.CertificateHold, heldAt, RevocationForm.Hold);
            var revokedAt = Seconds(DateTime.UtcNow.AddMinutes(-1));

            var result = await MergeWhileAnotherWriterHoldsAsync(node, leaf, row =>
            {
                row.Revoked = true;
                row.RevocationReason = nameof(RevocationReason.KeyCompromise);
                row.RevocationDate = revokedAt;
            });

            Assert.Equal((JournalMergeState.Done, 0), (result.State, result.Merged));
            var stored = await StoredAsync(connection, leaf.CertificateId);
            Assert.Equal((true, nameof(RevocationReason.KeyCompromise), (DateTime?)revokedAt), (stored.Revoked, stored.RevocationReason, stored.RevocationDate));
        });

    /// <summary>
    /// The database holds a hold that the journal has as revoked for good, and the hold is
    /// released while the merge runs: the merge waits for that writer and leaves the release as
    /// it was committed; the next pass asks the journal again and makes the revocation.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task The_merge_leaves_a_release_committed_while_it_waited_to_the_next_pass()
        => PostgresCaFixture.WithDatabaseAsync("modularca_crlfact_release", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "crlfact-release");
            await using var node = new Node(connection, ca);
            var heldAt = Seconds(DateTime.UtcNow.AddHours(-3));
            var leaf = await SeedLeafAsync(connection, ca, 0x6301, nameof(RevocationReason.CertificateHold), heldAt);
            var revokedAt = Seconds(DateTime.UtcNow.AddHours(-2));
            await node.RecordRevocationAsync(new BigInteger(leaf.SerialNumber, 16), CrlReason.KeyCompromise, revokedAt);

            var result = await MergeWhileAnotherWriterHoldsAsync(node, leaf, row =>
            {
                row.Revoked = false;
                row.RevocationReason = null;
                row.RevocationDate = null;
            });

            Assert.Equal((JournalMergeState.Done, 0), (result.State, result.Merged));
            Assert.False((await StoredAsync(connection, leaf.CertificateId)).Revoked);

            var again = await node.Merge.MergeAsync(ca.CaId);
            Assert.Equal(1, again.Merged);
            var stored = await StoredAsync(connection, leaf.CertificateId);
            Assert.Equal((true, nameof(RevocationReason.KeyCompromise), (DateTime?)revokedAt), (stored.Revoked, stored.RevocationReason, stored.RevocationDate));
        });

    /// <summary>
    /// The journal holds a permanent revocation the database lost, and nothing else writes the
    /// row: the merge locks it, judges it as it stands, and revokes it with the fact's reason and
    /// date; a full CRL from the database then lists it and is signed.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_revocation_the_journal_recorded_and_the_database_lost_is_listed_by_the_next_full_crl()
        => PostgresCaFixture.WithDatabaseAsync("modularca_crlfact_lost", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "crlfact-lost");
            await using var node = new Node(connection, ca);
            var leaf = await SeedLeafAsync(connection, ca, 0x6401);
            var serial = new BigInteger(leaf.SerialNumber, 16);
            await node.GenerateCrlAsync();
            var revokedAt = Seconds(DateTime.UtcNow.AddMinutes(-30));
            await node.RecordRevocationAsync(serial, CrlReason.KeyCompromise, revokedAt);

            var crl = await node.GenerateCrlAsync();

            Assert.Equal(revokedAt, crl.GetRevokedCertificate(serial).RevocationDate.ToUniversalTime());
            var stored = await StoredAsync(connection, leaf.CertificateId);
            Assert.Equal((true, nameof(RevocationReason.KeyCompromise), (DateTime?)revokedAt), (stored.Revoked, stored.RevocationReason, stored.RevocationDate));
            Assert.Single(node.Audit.Entries, e => e.Action == AuditActionType.RevocationMergedFromJournal);
            Assert.Empty((await node.Signer.JournalInfoAsync())!.RefusedCrls!);
        });
}
