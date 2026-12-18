using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// The automatic renewal job replaces a CA's OCSP responder, TSA or CMP signer through the CA,
/// which points the CA at the new certificate and leaves the old one unrevoked; the old one is
/// not renewed as a leaf on the next run. With automatic approval off, or for a certificate only
/// an older key of the CA names, nothing is issued and administrators are told once. A failure
/// for one certificate leaves the others to be processed, and an ordinary leaf is renewed as before.
/// </summary>
public sealed class AutoRenewalServiceCertificateTests
{
    [Fact]
    public async Task A_current_service_certificate_is_replaced_through_the_ca_and_the_next_run_leaves_the_old_one()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var ca = await w.CreateRootAsync("Renewal Root", null, null);
        var responderId = ca.OcspResponderCertificateId!.Value;
        var tsaId = ca.TsaCertificateId!.Value;
        var leafId = await LeafAsync(w, ca, "CN=leaf.renewal.test");
        await ExpireSoonAsync(w, responderId, leafId);
        var run = NewJob(w);

        await run.Job.RunAsync(CancellationToken.None);

        var after = await CaAsync(w, ca.Id);
        Assert.NotEqual(responderId, after.OcspResponderCertificateId);
        Assert.Equal(tsaId, after.TsaCertificateId);
        var old = await CertAsync(w, responderId);
        Assert.False(old.Revoked);
        Assert.False(await w.Db.CertificateRequests.AnyAsync(r => r.RenewalOfCertificateId == responderId));
        var replaced = Assert.Single(run.Audit.Entries, e => e.Action == AutoRenewalJob.ServiceCertificateReplacedAction);
        Assert.Equal(old.SerialNumber, replaced.TargetId);
        var newSerial = (await CertAsync(w, after.OcspResponderCertificateId!.Value)).SerialNumber;
        Assert.Contains(run.Notifications.Issued, i => i.Serial == newSerial);
        Assert.True(await w.Db.CertificateRequests.AnyAsync(r => r.RenewalOfCertificateId == leafId));

        var certificates = await w.Db.Certificates.CountAsync();
        var requests = await w.Db.CertificateRequests.CountAsync();
        var second = NewJob(w);
        await second.Job.RunAsync(CancellationToken.None);

        Assert.Equal(certificates, await w.Db.Certificates.CountAsync());
        Assert.Equal(requests, await w.Db.CertificateRequests.CountAsync());
        Assert.Equal(after.OcspResponderCertificateId, (await CaAsync(w, ca.Id)).OcspResponderCertificateId);
        Assert.DoesNotContain(second.Audit.Entries, e => e.TargetId == old.SerialNumber);
        Assert.Empty(second.Alerts.Raised);
    }

    [Fact]
    public async Task With_automatic_approval_off_nothing_is_issued_and_administrators_are_told_once()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var ca = await w.CreateRootAsync("Approval Root", null, null);
        var responderId = ca.OcspResponderCertificateId!.Value;
        await ExpireSoonAsync(w, responderId);
        var certificates = await w.Db.Certificates.CountAsync();

        var first = NewJob(w, c => c.AutoApprove = false);
        await first.Job.RunAsync(CancellationToken.None);
        var second = NewJob(w, c => c.AutoApprove = false);
        await second.Job.RunAsync(CancellationToken.None);

        Assert.Equal(responderId, (await CaAsync(w, ca.Id)).OcspResponderCertificateId);
        Assert.Equal(certificates, await w.Db.Certificates.CountAsync());
        Assert.False(await w.Db.CertificateRequests.AnyAsync(r => r.RenewalOfCertificateId == responderId));
        var notice = Assert.Single(first.Notifications.Notices);
        Assert.Equal("CertExpiring", notice.EventType);
        Assert.Contains("OCSP responder certificate of the CA 'Approval Root'", notice.Message);
        Assert.Contains("Services tab", notice.Message);
        Assert.Single(first.Audit.Entries, e => e.Action == AutoRenewalJob.ServiceCertificateNotReplacedAction);
        Assert.Empty(second.Notifications.Notices);
        Assert.DoesNotContain(second.Audit.Entries, e => e.Action == AutoRenewalJob.ServiceCertificateNotReplacedAction);
        Assert.Single(await w.Db.NotificationLogs.Where(n => n.EventType == AutoRenewalJob.ServiceCertificateNoticeEvent).ToListAsync());
    }

    [Fact]
    public async Task A_certificate_of_an_older_key_is_not_replaced_and_administrators_are_told_once()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var ca = await w.CreateRootAsync("Generation Root", null, null);
        var oldResponderId = await LeafAsync(w, ca, "CN=old responder");
        w.Db.CaKeyGenerations.Add(new CaKeyGenerationEntity
        {
            CertificateAuthorityId = ca.Id, Generation = 7, KeyId = new string('b', 64), KeyAlgorithm = "ECDSA P-256",
            State = CaKeyGenerationEntity.StateRevocationOnly, HeadCertificateId = ca.CertificateId!.Value, OcspResponderCertificateId = oldResponderId,
        });
        await w.Db.SaveChangesAsync();
        await ExpireSoonAsync(w, oldResponderId);
        var certificates = await w.Db.Certificates.CountAsync();

        var first = NewJob(w);
        await first.Job.RunAsync(CancellationToken.None);
        var second = NewJob(w);
        await second.Job.RunAsync(CancellationToken.None);

        Assert.Equal(certificates, await w.Db.Certificates.CountAsync());
        Assert.False(await w.Db.CertificateRequests.AnyAsync(r => r.RenewalOfCertificateId == oldResponderId));
        Assert.Equal(ca.OcspResponderCertificateId, (await CaAsync(w, ca.Id)).OcspResponderCertificateId);
        var notice = Assert.Single(first.Notifications.Notices);
        Assert.Contains("key generation 7", notice.Message);
        Assert.Contains("ends with that key", notice.Message);
        Assert.Empty(second.Notifications.Notices);
    }

    [Fact]
    public async Task A_failure_for_one_certificate_leaves_the_others_processed()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var broken = await w.CreateRootAsync("Broken Root", null, null);
        var working = await w.CreateRootAsync("Working Root", null, null);
        var brokenResponder = broken.OcspResponderCertificateId!.Value;
        var workingResponder = working.OcspResponderCertificateId!.Value;
        var leafId = await LeafAsync(w, working, "CN=leaf.working.test");
        await ExpireSoonAsync(w, brokenResponder, workingResponder, leafId);
        (await w.Db.Certificates.SingleAsync(c => c.CertificateId == broken.CertificateId)).Revoked = true;
        await w.Db.SaveChangesAsync();
        var run = NewJob(w);

        await run.Job.RunAsync(CancellationToken.None);

        var brokenSerial = (await CertAsync(w, brokenResponder)).SerialNumber;
        Assert.Contains(run.Alerts.Raised, a => a.EventType == "AutoRenewalFailure" && a.Message.Contains(brokenSerial) && a.Message.Contains("Broken Root"));
        Assert.Equal(brokenResponder, (await CaAsync(w, broken.Id)).OcspResponderCertificateId);
        Assert.NotEqual(workingResponder, (await CaAsync(w, working.Id)).OcspResponderCertificateId);
        Assert.True(await w.Db.CertificateRequests.AnyAsync(r => r.RenewalOfCertificateId == leafId));
    }

    [Fact]
    public async Task A_superseded_service_certificate_is_told_apart_from_the_web_tls_certificate_and_a_leaf()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var ca = await w.CreateRootAsync("Rule Root", null, null);
        var responderId = ca.OcspResponderCertificateId!.Value;
        var leafId = await LeafAsync(w, ca, "CN=leaf.rule.test");
        await w.Creation.ReissueInfrastructureCertsAsync(ca.Id, reissueOcsp: true, reissueTsa: false, revokeSuperseded: false);

        var webTlsProfile = new CertProfileEntity
        {
            Name = SystemCertProfiles.WebTls, KeyUsages = "[]", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]",
            AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]", ValidityPeriodMax = "P1Y",
        };
        w.Db.CertProfiles.Add(webTlsProfile);
        var webTls = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0A0B0C0D", SubjectDN = "CN=console.example.com", Issuer = "CN=Rule Root",
            NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(10), CertProfileId = webTlsProfile.Id,
            IssuerCertificateId = ca.CertificateId,
        };
        w.Db.Certificates.Add(webTls);
        w.Db.CertificateRequests.Add(new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = webTls.SubjectDN, CSR = "-", Status = "Issued", IsInfrastructureCert = true,
            CertProfileId = webTlsProfile.Id, IssuedCertificateId = webTls.CertificateId,
        });
        await w.Db.SaveChangesAsync();

        var certificates = await w.Db.Certificates.AsNoTracking()
            .Where(c => c.CertificateId == responderId || c.CertificateId == leafId || c.CertificateId == webTls.CertificateId).ToListAsync();
        var found = await CaServiceCertificates.IssuedAsServiceCertificatesAsync(w.Db, certificates);

        Assert.Equal([responderId], found);
        Assert.Null(await CaServiceCertificates.UseOfAsync(w.Db, responderId));
    }

    [Fact]
    public async Task The_batched_read_answers_only_for_the_certificates_asked_about()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var ca = await w.CreateRootAsync("Batch Root", null, null);
        var responderId = ca.OcspResponderCertificateId!.Value;
        var tsaId = ca.TsaCertificateId!.Value;
        var leafId = await LeafAsync(w, ca, "CN=leaf.batch.test");

        var all = await CaServiceCertificates.UsesOfAsync(w.Db, [responderId, tsaId, leafId]);
        Assert.Equal(("ocspResponder", ca.Id, "Batch Root", true), (all[responderId].Role, all[responderId].CaId, all[responderId].CaName, all[responderId].CurrentKey));
        Assert.Equal("tsa", all[tsaId].Role);
        Assert.False(all.ContainsKey(leafId));

        var some = await CaServiceCertificates.UsesOfAsync(w.Db, [leafId, responderId]);
        Assert.Equal([responderId], some.Keys);
        Assert.Empty(await CaServiceCertificates.UsesOfAsync(w.Db, []));
    }

    private sealed class RecordingNotifications : NoopNotificationService
    {
        public List<(string EventType, string Message)> Notices { get; } = [];
        public List<(string Subject, string Serial)> Issued { get; } = [];
        public override Task NotifyAsync(string eventType, string message) { Notices.Add((eventType, message)); return Task.CompletedTask; }
        public override Task NotifyCertIssuedAsync(string subjectDN, string serial, string protocol) { Issued.Add((subjectDN, serial)); return Task.CompletedTask; }
    }

    private sealed record Run(AutoRenewalJob Job, RecordingAuditService Audit, RecordingAlertService Alerts, RecordingNotifications Notifications);

    /// <summary>The job over the world, on, renewing what expires within 30 days with the same key unless <paramref name="configure"/> says otherwise.</summary>
    private static Run NewJob(NameConstraintIssuanceTests.IssuanceWorld w, Action<AutoRenewalConfig>? configure = null)
    {
        var config = new SystemConfig();
        config.AutoRenewal.Enabled = true;
        config.AutoRenewal.RenewDaysBeforeExpiry = 30;
        config.AutoRenewal.RequireKeyRotation = false;
        configure?.Invoke(config.AutoRenewal);
        var services = new ServiceCollection().AddSingleton(w.Creation).BuildServiceProvider();
        var audit = new RecordingAuditService();
        var alerts = new RecordingAlertService();
        var notifications = new RecordingNotifications();
        var csr = new CsrService(w.Db, new HeldKeyService(w.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService()));
        var job = new AutoRenewalJob(w.Db, w.Issuance, csr, audit, alerts, notifications, config,
            NullLogger<AutoRenewalJob>.Instance, services, null!);
        return new Run(job, audit, alerts, notifications);
    }

    private static async Task<Guid> LeafAsync(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, string subject)
    {
        await w.IssueLeafAsync(ca, subject, []);
        return (await w.Db.CertificateRequests.AsNoTracking().SingleAsync(r => r.Subject == subject && r.IssuedCertificateId != null)).IssuedCertificateId!.Value;
    }

    private static async Task ExpireSoonAsync(NameConstraintIssuanceTests.IssuanceWorld w, params Guid[] certificateIds)
    {
        foreach (var cert in await w.Db.Certificates.Where(c => certificateIds.Contains(c.CertificateId)).ToListAsync())
            cert.NotAfter = DateTime.UtcNow.AddDays(10);
        await w.Db.SaveChangesAsync();
    }

    private static Task<CertificateAuthorityEntity> CaAsync(NameConstraintIssuanceTests.IssuanceWorld w, Guid id)
        => w.Db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == id);

    private static Task<CertificateEntity> CertAsync(NameConstraintIssuanceTests.IssuanceWorld w, Guid id)
        => w.Db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == id);
}
