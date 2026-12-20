using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Crl;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The rules a CRL schedule lives by: one full and at most one delta per CA certificate, no
/// delete once CRLs were published under it, the same schedule chosen every time where an
/// install holds two, and each CA's current CRL read from the stored row for the Distribution page
/// and System Health.
/// </summary>
public sealed class CrlScheduleRulesTests
{
    private static CreateCrlConfigurationRequest Request(Guid caCertificateId, bool isDelta = false, string name = "schedule") => new()
    {
        Name = name, UpdateInterval = "0 */6 * * *", CaCertificateId = caCertificateId, IsDelta = isDelta, OverlapPeriod = TimeSpan.FromHours(1),
    };

    private static (CertificateAuthorityEntity Ca, CertificateEntity Cert) SeedCa(ModularCADbContext db, string name, bool enabled = true, DateTime? notAfter = null)
    {
        var cert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N")[..16], SubjectDN = $"CN={name}",
            Issuer = $"CN={name}", IsCA = true, NotBefore = DateTime.UtcNow.AddYears(-1), NotAfter = notAfter ?? DateTime.UtcNow.AddYears(5),
        };
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = name, Label = name.ToLowerInvariant().Replace(' ', '-'), CertificateId = cert.CertificateId, IsEnabled = enabled };
        db.Certificates.Add(cert);
        db.CertificateAuthorities.Add(ca);
        db.SaveChanges();
        return (ca, cert);
    }

    /// <summary>A signed CRL listing <paramref name="entries"/> serials.</summary>
    private static byte[] SignedCrl(int entries, bool withNextUpdate = true)
    {
        var ca = TestCaMaterial.CreateCa("CN=Counted CA, O=ModularCA");
        var gen = new X509V2CrlGenerator();
        gen.SetIssuerDN(ca.Certificate.SubjectDN);
        gen.SetThisUpdate(DateTime.UtcNow);
        if (withNextUpdate)
            gen.SetNextUpdate(DateTime.UtcNow.AddHours(6));
        for (var i = 1; i <= entries; i++)
            gen.AddCrlEntry(BigInteger.ValueOf(1000 + i), DateTime.UtcNow, CrlReason.KeyCompromise);
        return gen.Generate(new Asn1SignatureFactory("SHA256WITHRSA", ca.KeyPair.Private)).GetEncoded();
    }

    [Fact]
    public async Task A_second_full_schedule_for_a_ca_certificate_is_refused_and_one_delta_is_not()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "Root A");
        var service = new CrlConfigurationService(db);

        await service.CreateAsync(Request(cert.CertificateId, name: "full"));
        var second = await Assert.ThrowsAsync<ResourceConflictException>(() => service.CreateAsync(Request(cert.CertificateId, name: "again")));
        Assert.Equal(ErrorCodes.CrlScheduleDuplicate, second.Code);
        Assert.Equal(409, second.Status);
        Assert.Contains("'full'", second.Message);

        await service.CreateAsync(Request(cert.CertificateId, isDelta: true, name: "delta"));
        var secondDelta = await Assert.ThrowsAsync<ResourceConflictException>(() => service.CreateAsync(Request(cert.CertificateId, isDelta: true, name: "delta again")));
        Assert.Equal(ErrorCodes.CrlScheduleDuplicate, secondDelta.Code);
        Assert.Equal(2, await db.CrlConfigurations.CountAsync());
    }

    [Fact]
    public async Task Turning_a_delta_schedule_into_a_second_full_one_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "Root B");
        var service = new CrlConfigurationService(db);
        await service.CreateAsync(Request(cert.CertificateId, name: "full"));
        var delta = await service.CreateAsync(Request(cert.CertificateId, isDelta: true, name: "delta"));

        var refusal = await Assert.ThrowsAsync<ResourceConflictException>(() => service.UpdateAsync(new UpdateCrlConfigurationRequest
        {
            TaskId = delta.Id, UpdateInterval = "0 * * * *", IsDelta = false,
        }));
        Assert.Equal(ErrorCodes.CrlScheduleDuplicate, refusal.Code);
        Assert.True((await db.CrlConfigurations.AsNoTracking().SingleAsync(c => c.TaskId == delta.Id)).IsDelta);
    }

    [Fact]
    public async Task A_schedule_with_published_crls_is_not_deleted_and_a_never_used_one_is()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "Root C");
        var used = new CrlConfigurationEntity { Name = "used", CaCertificateId = cert.CertificateId, UpdateInterval = "0 * * * *" };
        var unused = new CrlConfigurationEntity { Name = "unused", CaCertificateId = cert.CertificateId, UpdateInterval = "0 * * * *" };
        db.CrlConfigurations.AddRange(used, unused);
        db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = used.TaskId, CrlNumber = 4, IssuerName = cert.SubjectDN, RawData = [1] });
        await db.SaveChangesAsync();
        var service = new CrlConfigurationService(db);

        var refusal = await Assert.ThrowsAsync<ResourceConflictException>(() => service.DeleteAsync(used.TaskId));
        Assert.Equal(ErrorCodes.CrlScheduleHasCrls, refusal.Code);
        Assert.Contains("Disable it instead", refusal.Message);

        await service.DeleteAsync(unused.TaskId);
        Assert.Equal(["used"], await db.CrlConfigurations.Select(c => c.Name).ToListAsync());
    }

    [Fact]
    public async Task Of_two_full_schedules_the_enabled_one_with_the_highest_counter_is_chosen_every_time()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "Root D");
        db.CrlConfigurations.AddRange(
            new CrlConfigurationEntity { Name = "off but ahead", CaCertificateId = cert.CertificateId, UpdateInterval = "0 * * * *", Enabled = false, LastCrlNumber = 90 },
            new CrlConfigurationEntity { Name = "on, behind", CaCertificateId = cert.CertificateId, UpdateInterval = "0 * * * *", Enabled = true, LastCrlNumber = 10 },
            new CrlConfigurationEntity { Name = "on, ahead", CaCertificateId = cert.CertificateId, UpdateInterval = "0 * * * *", Enabled = true, LastCrlNumber = 40 });
        await db.SaveChangesAsync();

        for (var i = 0; i < 3; i++)
            Assert.Equal("on, ahead", (await new CrlConfigurationService(db).GetByCaAsync(cert.CertificateId)).Name);
        // A number drawn under the chosen one still starts above the counter of every schedule.
        Assert.Equal(90, await CrlScheduleOrder.HighestCounterAsync(db, cert.CertificateId));
    }

    [Fact]
    public void The_entry_count_is_read_from_the_crl_without_parsing_its_entries()
    {
        Assert.Equal(3, CrlConfigurationService.CountEntries(SignedCrl(3)));
        Assert.Equal(0, CrlConfigurationService.CountEntries(SignedCrl(0)));
        Assert.Equal(2, CrlConfigurationService.CountEntries(SignedCrl(2, withNextUpdate: false)));
        Assert.Null(CrlConfigurationService.CountEntries([0x30, 0x03, 0x02, 0x01]));
        Assert.Null(CrlConfigurationService.CountEntries(null));
    }

    [Fact]
    public async Task Each_ca_is_one_row_with_its_stored_crl_and_its_schedule()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (published, publishedCert) = SeedCa(db, "Published CA");
        var (_, unscheduledCert) = SeedCa(db, "Unscheduled CA");
        var (crlOff, _) = SeedCa(db, "CRL Off CA");
        var (disabled, _) = SeedCa(db, "Disabled CA", enabled: false);
        var schedule = new CrlConfigurationEntity
        {
            Name = "published", CaCertificateId = publishedCert.CertificateId, UpdateInterval = "0 */6 * * *", Enabled = false,
            DeltaInterval = "0 * * * *", NextUpdateUtc = DateTime.UtcNow.AddHours(2), LastCrlNumber = 7,
        };
        db.CrlConfigurations.Add(schedule);
        var thisUpdate = DateTime.UtcNow.AddHours(-1);
        var nextUpdate = DateTime.UtcNow.AddHours(5);
        db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = schedule.TaskId, CrlNumber = 6, IssuerName = publishedCert.SubjectDN, RawData = SignedCrl(1), ThisUpdate = thisUpdate.AddHours(-6), NextUpdate = thisUpdate });
        db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = schedule.TaskId, CrlNumber = 7, IssuerName = publishedCert.SubjectDN, RawData = SignedCrl(4), ThisUpdate = thisUpdate, NextUpdate = nextUpdate });
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = crlOff.Id, Protocol = "CRL", IsEnabled = false });
        await db.SaveChangesAsync();

        var rows = await new CrlConfigurationService(db).GetCurrentAsync(null);

        Assert.Equal(4, rows.Count);
        var row = Assert.Single(rows, r => r.CaId == published.Id);
        Assert.Equal((schedule.TaskId, false, 7L, 4), (row.ScheduleId!.Value, row.ScheduleEnabled!.Value, row.CrlNumber!.Value, row.EntryCount!.Value));
        Assert.Equal(nextUpdate, row.NextUpdate!.Value, TimeSpan.FromSeconds(1));
        Assert.Equal(DateTimeKind.Utc, row.NextUpdate!.Value.Kind);
        Assert.True(row.HasDelta);
        Assert.Null(row.NextRunUtc);   // a schedule that is off has no next run
        Assert.Equal(publishedCert.SerialNumber, row.CaCertificateSerial);

        var none = Assert.Single(rows, r => r.CaCertificateId == unscheduledCert.CertificateId);
        Assert.Null(none.ScheduleId);
        Assert.Null(none.CrlNumber);
        // A stale per-CA CRL row is read by nothing: the CA is listed like any other.
        Assert.True(Assert.Single(rows, r => r.CaId == crlOff.Id).CaEnabled);
        Assert.False(Assert.Single(rows, r => r.CaId == disabled.Id).CaEnabled);

        var narrowed = await new CrlConfigurationService(db).GetCurrentAsync([published.Id]);
        Assert.Equal([published.Id], narrowed.Select(r => r.CaId));
    }

    /// <summary>
    /// A row also says what its list does not: the current delta CRL, the schedule's last run as
    /// the scheduler recorded it, and the distribution point address from the public base URL.
    /// </summary>
    [Fact]
    public async Task A_row_names_the_delta_crl_the_last_run_and_the_distribution_point()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "Delta CA");
        var (_, bareCert) = SeedCa(db, "Bare CA");
        var schedule = new CrlConfigurationEntity { Name = "full", CaCertificateId = cert.CertificateId, UpdateInterval = "0 */6 * * *", DeltaInterval = "0 * * * *" };
        db.CrlConfigurations.Add(schedule);
        var deltaNext = DateTime.UtcNow.AddHours(1);
        db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = schedule.TaskId, CrlNumber = 4, IssuerName = cert.SubjectDN, RawData = SignedCrl(0), ThisUpdate = DateTime.UtcNow, NextUpdate = DateTime.UtcNow.AddHours(6) });
        db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = schedule.TaskId, CrlNumber = 3, IsDelta = true, BaseCrlNumber = 2, IssuerName = cert.SubjectDN, RawData = SignedCrl(0), ThisUpdate = DateTime.UtcNow, NextUpdate = deltaNext.AddHours(-1) });
        db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = schedule.TaskId, CrlNumber = 5, IsDelta = true, BaseCrlNumber = 4, IssuerName = cert.SubjectDN, RawData = SignedCrl(0), ThisUpdate = DateTime.UtcNow, NextUpdate = deltaNext });
        var ran = DateTime.UtcNow.AddMinutes(-5);
        db.SchedulerJobStates.Add(new SchedulerJobStateEntity { JobName = $"CrlExport:{schedule.TaskId}", LastRunUtc = ran, LastResult = "failed", LastError = "The key could not be reached." });
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = cert.CertificateId, PublicBaseUrl = "http://pki.example.com/" });
        await db.SaveChangesAsync();

        var rows = await new CrlConfigurationService(db).GetCurrentAsync(null, _ => true);

        var row = Assert.Single(rows, r => r.CaCertificateId == cert.CertificateId);
        Assert.Equal(5L, row.DeltaCrlNumber);
        Assert.Equal(deltaNext, row.DeltaNextUpdate!.Value, TimeSpan.FromSeconds(1));
        Assert.Equal(4L, row.CrlNumber);
        Assert.Equal(("failed", "The key could not be reached."), (row.LastRunResult, row.LastRunError));
        Assert.Equal(ran, row.LastRunUtc!.Value, TimeSpan.FromSeconds(1));
        Assert.Equal(DateTimeKind.Utc, row.LastRunUtc!.Value.Kind);
        Assert.Equal("http://pki.example.com/crl/delta-ca", row.DistributionPointUrl);

        var bare = Assert.Single(rows, r => r.CaCertificateId == bareCert.CertificateId);
        Assert.Null(bare.DeltaCrlNumber);
        Assert.Null(bare.LastRunResult);
        Assert.Null(bare.DistributionPointUrl);

        // Without the right to read it (no predicate, or one that refuses the CA) the error text is
        // withheld; the result still says the run failed.
        foreach (var refused in new[] { await new CrlConfigurationService(db).GetCurrentAsync(null), await new CrlConfigurationService(db).GetCurrentAsync(null, _ => false) })
        {
            var withheld = Assert.Single(refused, r => r.CaCertificateId == cert.CertificateId);
            Assert.Equal("failed", withheld.LastRunResult);
            Assert.Null(withheld.LastRunError);
        }
    }

    /// <summary>
    /// The latest delta CRL and the distribution point are read for the whole list at once, and
    /// say what reading them one CA at a time said: the highest delta number of each CA across its
    /// schedules, and the address CaServiceUrlService gives, a later key's label included.
    /// </summary>
    [Fact]
    public async Task Two_cas_with_several_delta_crls_each_get_their_latest_delta_and_their_own_address()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (a, aCert) = SeedCa(db, "Alpha CA");
        var (b, bCert) = SeedCa(db, "Beta CA");
        var aFull = new CrlConfigurationEntity { Name = "alpha full", CaCertificateId = aCert.CertificateId, UpdateInterval = "0 */6 * * *", DeltaInterval = "0 * * * *" };
        var aDelta = new CrlConfigurationEntity { Name = "alpha delta", CaCertificateId = aCert.CertificateId, UpdateInterval = "0 * * * *", IsDelta = true };
        var bFull = new CrlConfigurationEntity { Name = "beta full", CaCertificateId = bCert.CertificateId, UpdateInterval = "0 */6 * * *", DeltaInterval = "0 * * * *" };
        db.CrlConfigurations.AddRange(aFull, aDelta, bFull);
        var now = DateTime.UtcNow;
        void Delta(CrlConfigurationEntity task, long number, CertificateEntity issuer) => db.Crls.Add(new CrlEntity
        {
            Id = Guid.NewGuid(), TaskId = task.TaskId, CrlNumber = number, IsDelta = true, BaseCrlNumber = number - 1,
            IssuerName = issuer.SubjectDN, RawData = SignedCrl(0), ThisUpdate = now, NextUpdate = now.AddMinutes(number),
        });
        Delta(aFull, 3, aCert); Delta(aDelta, 9, aCert); Delta(aFull, 7, aCert); Delta(aDelta, 5, aCert);
        Delta(bFull, 2, bCert); Delta(bFull, 12, bCert); Delta(bFull, 4, bCert);
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = aCert.CertificateId, PublicBaseUrl = "http://pki.example.com" });
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = bCert.CertificateId, PublicBaseUrl = "https://host.example.com/pki/" });
        db.CaKeyGenerations.Add(new CaKeyGenerationEntity { CertificateAuthorityId = b.Id, Generation = 2, State = CaKeyGenerationEntity.StateActive, HeadCertificateId = bCert.CertificateId, KeyId = "k", KeyAlgorithm = "ML-DSA-65" });
        await db.SaveChangesAsync();

        var rows = await new CrlConfigurationService(db).GetCurrentAsync(null);

        var alpha = Assert.Single(rows, r => r.CaId == a.Id);
        var beta = Assert.Single(rows, r => r.CaId == b.Id);
        Assert.Equal((9L, now.AddMinutes(9)), (alpha.DeltaCrlNumber!.Value, alpha.DeltaNextUpdate!.Value));
        Assert.Equal((12L, now.AddMinutes(12)), (beta.DeltaCrlNumber!.Value, beta.DeltaNextUpdate!.Value));
        var one = new CaServiceUrlService(db);
        Assert.Equal((await one.ResolveForCaAsync(aCert.CertificateId)).CdpUrls.Single(), alpha.DistributionPointUrl);
        Assert.Equal((await one.ResolveForCaAsync(bCert.CertificateId)).CdpUrls.Single(), beta.DistributionPointUrl);
        Assert.Equal("http://pki.example.com/crl/alpha-ca", alpha.DistributionPointUrl);
        Assert.Equal("https://host.example.com/pki/crl/beta-ca.g2", beta.DistributionPointUrl);
    }

    [Fact]
    public async Task An_overlap_out_of_range_is_refused_on_create_and_on_update()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "Overlap CA");
        var service = new CrlConfigurationService(db);
        foreach (var overlap in new[] { TimeSpan.FromMinutes(-1), TimeSpan.FromDays(31) })
        {
            var request = Request(cert.CertificateId);
            request.OverlapPeriod = overlap;
            await Assert.ThrowsAsync<InvalidRequestException>(() => service.CreateAsync(request));
            await Assert.ThrowsAsync<InvalidRequestException>(() => service.UpdateAsync(new UpdateCrlConfigurationRequest { UpdateInterval = "0 * * * *", OverlapPeriod = overlap }));
        }
        Assert.Empty(db.CrlConfigurations);
    }

    /// <summary>A CRL is cached for half the time to the next run, not to its later nextUpdate; with no run to come, to nextUpdate.</summary>
    [Fact]
    public void A_crl_is_not_cached_through_its_overlap()
    {
        var now = new DateTime(2026, 12, 17, 12, 0, 0, DateTimeKind.Utc);
        var maxAge = ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.PublicCrlHttpHelper")
            .GetMethod("MaxAgeSeconds", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        long Of(DateTime? nextRun) => (long)maxAge.Invoke(null, [new ModularCA.Shared.Interfaces.CrlBlob([1], now, now.AddMinutes(90), 1, nextRun), now])!;

        Assert.Equal(15 * 60, Of(now.AddMinutes(30)));
        Assert.Equal(45 * 60, Of(null));
        Assert.Equal(60, Of(now.AddMinutes(-5)));
    }
}
