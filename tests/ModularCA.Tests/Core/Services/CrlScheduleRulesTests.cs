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
        Assert.False(Assert.Single(rows, r => r.CaId == crlOff.Id).CrlServed);
        Assert.False(Assert.Single(rows, r => r.CaId == disabled.Id).CaEnabled);

        var narrowed = await new CrlConfigurationService(db).GetCurrentAsync([published.Id]);
        Assert.Equal([published.Id], narrowed.Select(r => r.CaId));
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
