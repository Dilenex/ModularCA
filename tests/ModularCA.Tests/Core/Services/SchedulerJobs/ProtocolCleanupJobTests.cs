using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// Pins which request rows the protocol cleanup removes and, more importantly, which it leaves
/// alone: a person's upload, an approval-gated request, an issued one, one an ACME order still
/// points at, and anything younger than the grace window.
/// </summary>
/// <remarks>
/// The job exists because a refused protocol enrollment (a Windows client's SHA-1-signed request
/// on the staging host, for one) leaves a <c>Pending</c> row nobody will act on. The SCEP and
/// CMP transaction sweeps are pinned here too, because they used to run only when ACME had
/// work of its own, which on a host without ACME traffic meant never.
/// </remarks>
public class ProtocolCleanupJobTests
{
    private sealed class RecordingAudit : IAuditService
    {
        public List<(string Action, object? Details)> Entries { get; } = [];
        public Task LogAsync(string actionType, Guid? actorUserId, string? actorUsername, string? targetEntityType = null,
            string? targetEntityId = null, object? details = null, string? sourceIp = null, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null)
        {
            Entries.Add((actionType, details));
            return Task.CompletedTask;
        }
    }

    private static readonly DateTime Now = new(2026, 9, 14, 12, 0, 0, DateTimeKind.Utc);

    private static (ProtocolCleanupJob Job, ModularCADbContext Db, RecordingAudit Audit) Build(int graceMinutes = 60)
    {
        var db = InMemoryDbContextFactory.Create();
        var config = new SystemConfig();
        config.ProtocolCleanup.OrphanRequestGraceMinutes = graceMinutes;
        var sp = new ServiceCollection().BuildServiceProvider();
        var time = new FixedTimeProvider(new DateTimeOffset(Now));
        var audit = new RecordingAudit();
        var heldKeys = new HeldKeyService(db, new EphemeralDataProtectionProvider(), audit, time);
        var job = new ProtocolCleanupJob(NullLogger<ProtocolCleanupJob>.Instance, db, audit, config, heldKeys, sp,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test", time), time);
        return (job, db, audit);
    }

    private static CertRequestEntity Request(string status = "Pending", int ageMinutes = 120, Guid? requestor = null, Guid? issued = null)
        => new()
        {
            Id = Guid.NewGuid(), Subject = $"CN={Guid.NewGuid():N}", CSR = "-----BEGIN CERTIFICATE REQUEST-----",
            Status = status, SubmittedAt = Now.AddMinutes(-ageMinutes), RequestorUserId = requestor, IssuedCertificateId = issued,
        };

    [Fact]
    public async Task An_old_pending_protocol_request_with_nothing_to_issue_it_is_removed()
    {
        var (job, db, audit) = Build();
        var orphan = Request();
        db.CertificateRequests.Add(orphan);
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal(1, result.OrphanedRequests);
        Assert.Empty(db.CertificateRequests);
        Assert.Equal("ProtocolCleanupCompleted", Assert.Single(audit.Entries).Action);
    }

    [Fact]
    public async Task Rows_that_someone_or_something_still_owns_are_kept()
    {
        var (job, db, _) = Build();
        var person = Request(requestor: Guid.NewGuid());                 // an operator's upload awaiting issuance
        var awaitingApproval = Request(status: "PendingApproval");         // an approver owns it
        var issued = Request(issued: Guid.NewGuid());                      // already has its certificate
        var approved = Request();                                          // has approval records
        var acmeBacked = Request();                                        // an ACME order still points at it
        db.CertificateRequests.AddRange(person, awaitingApproval, issued, approved, acmeBacked);
        db.CsrApprovals.Add(new CsrApprovalEntity { Id = Guid.NewGuid(), CertRequestId = approved.Id, CertRequest = approved });
        db.AcmeOrders.Add(new AcmeOrderEntity { Id = Guid.NewGuid(), FinalizedCsrId = acmeBacked.Id, AccountId = Guid.NewGuid() });
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal(0, result.OrphanedRequests);
        Assert.Equal(5, db.CertificateRequests.Count());
    }

    [Fact]
    public async Task A_kerberos_key_is_removed_once_its_retirement_time_has_passed()
    {
        var (job, db, audit) = Build();
        KerberosRealmKeyEntity Key(int kvno, DateTime? retireAfter) => new() { RealmId = Guid.NewGuid(), Kvno = kvno, EncryptionType = "AES256_CTS_HMAC_SHA1_96", RetireAfter = retireAfter };
        db.KerberosRealmKeys.AddRange(Key(1, Now.AddMinutes(-1)), Key(2, Now.AddMinutes(1)), Key(3, null));
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal((1, 1), (result.KerberosKeysRemoved, result.Total));
        Assert.Equal([2, 3], db.KerberosRealmKeys.Select(k => k.Kvno).Order().ToList());
        Assert.Equal("ProtocolCleanupCompleted", Assert.Single(audit.Entries).Action);
    }

    [Fact]
    public async Task A_request_inside_the_grace_window_is_left_for_issuance_to_finish()
    {
        var (job, db, _) = Build(graceMinutes: 60);
        var fresh = Request(ageMinutes: 59);
        var stale = Request(ageMinutes: 61);
        db.CertificateRequests.AddRange(fresh, stale);
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal(1, result.OrphanedRequests);
        Assert.Equal(fresh.Id, Assert.Single(db.CertificateRequests).Id);
    }

    [Fact]
    public async Task Expired_scep_and_cmp_transactions_are_swept_even_when_no_request_is_orphaned()
    {
        // The sweeps ran after an early return in the ACME job before; here they must run
        // unconditionally.
        var (job, db, audit) = Build();
        db.ScepTransactions.AddRange(
            new ScepTransactionEntity { Id = Guid.NewGuid(), TransactionId = "expired", ExpiresAt = Now.AddMinutes(-1) },
            new ScepTransactionEntity { Id = Guid.NewGuid(), TransactionId = "live", ExpiresAt = Now.AddMinutes(5) });
        db.CmpTransactions.AddRange(
            new CmpTransactionEntity { Id = Guid.NewGuid(), TransactionId = "old", CreatedAt = Now.AddHours(-2) },
            new CmpTransactionEntity { Id = Guid.NewGuid(), TransactionId = "recent", CreatedAt = Now.AddMinutes(-30) });
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal((0, 1, 1), (result.OrphanedRequests, result.ScepTransactions, result.CmpTransactions));
        Assert.Equal("live", Assert.Single(db.ScepTransactions).TransactionId);
        Assert.Equal("recent", Assert.Single(db.CmpTransactions).TransactionId);
        Assert.Single(audit.Entries);
    }

    /// <summary>
    /// What the seven days a SCEP transaction gets while an approver owns it end in: the
    /// transaction row goes, so a client polling after it is told badCertId and starts a fresh
    /// enrollment, and the request row it named stays in the approval queue, which is a person's
    /// decision and not the sweep's to make.
    /// </summary>
    [Fact]
    public async Task An_expired_pending_scep_transaction_is_swept_and_its_request_stays_in_the_queue()
    {
        var (job, db, _) = Build();
        var awaitingApproval = Request(status: "PendingApproval");
        db.CertificateRequests.Add(awaitingApproval);
        db.ScepTransactions.Add(new ScepTransactionEntity
        {
            Id = Guid.NewGuid(), TransactionId = "tx-unapproved", Status = "PendingApproval",
            CertRequestId = awaitingApproval.Id, ExpiresAt = Now.AddMinutes(-1),
        });
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal((0, 1), (result.OrphanedRequests, result.ScepTransactions));
        Assert.Empty(db.ScepTransactions);
        Assert.Equal(awaitingApproval.Id, Assert.Single(db.CertificateRequests).Id);
    }

    [Fact]
    public async Task A_held_request_key_whose_certificate_was_revoked_is_discarded_on_the_same_tick()
    {
        // The held-key sweep rides on this job rather than a scheduler of its own; the tick
        // must reach it and count what it discarded.
        var (job, db, audit) = Build();
        var heldKeys = new HeldKeyService(db, new EphemeralDataProtectionProvider(), audit);
        var cert = new CertificateEntity { CertificateId = Guid.NewGuid(), SerialNumber = "AA", SubjectDN = "CN=revoked", Issuer = "CN=ca", Pem = "x",
            NotAfter = Now.AddYears(1), Revoked = true, RevocationReason = "KeyCompromise" };
        var request = Request(status: "Issued", requestor: Guid.NewGuid(), issued: cert.CertificateId);
        heldKeys.Hold(request, ModularCA.Shared.Utils.KeyGenerationUtil.GenerateKeyPair("ECDSA", "P-256").Private, "ECDSA");
        db.Certificates.Add(cert);
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal(1, result.HeldKeysDiscarded);
        Assert.Equal(1, result.Total);
        Assert.Null(Assert.Single(db.CertificateRequests).HeldPrivateKey);
        Assert.Contains(audit.Entries, e => e.Action == "HeldKeyDiscarded");
        Assert.Contains(audit.Entries, e => e.Action == "ProtocolCleanupCompleted");
    }

    [Fact]
    public async Task A_pass_with_nothing_to_do_writes_no_audit_entry()
    {
        var (job, db, audit) = Build();
        db.CertificateRequests.Add(Request(ageMinutes: 1));
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal(0, result.Total);
        Assert.Empty(audit.Entries);
    }

    /// <summary>
    /// A request the system wrote for one of its own certificates whose issuance failed stays
    /// Approved with no certificate, and nothing issues it later: it is removed once a day old.
    /// A younger one, an issued one, a Web TLS one (the provisioning at start tries the same row
    /// again while the signer is out) and an unflagged Approved one are kept.
    /// </summary>
    [Fact]
    public async Task A_day_old_unissued_request_for_a_service_certificate_is_removed_and_the_rest_kept()
    {
        var (job, db, audit) = Build();
        var service = new CertProfileEntity { Id = Guid.NewGuid(), Name = SystemCertProfiles.OcspResponder };
        var webTls = new CertProfileEntity { Id = Guid.NewGuid(), Name = SystemCertProfiles.WebTls };
        db.CertProfiles.AddRange(service, webTls);
        CertRequestEntity Flagged(int ageMinutes, Guid profile, Guid? issued = null)
        {
            var r = Request("Approved", ageMinutes, issued: issued);
            r.IsInfrastructureCert = true;
            r.CertProfileId = profile;
            return r;
        }
        var leftover = Flagged(25 * 60, service.Id);
        var pendingLeftover = Flagged(25 * 60, service.Id);
        pendingLeftover.Status = "Pending";
        pendingLeftover.RequestorUserId = Guid.NewGuid();
        var young = Flagged(23 * 60, service.Id);
        var issued = Flagged(25 * 60, service.Id, issued: Guid.NewGuid());
        var tls = Flagged(48 * 60, webTls.Id);
        var person = Request("Approved", 48 * 60, requestor: Guid.NewGuid());
        db.CertificateRequests.AddRange(leftover, pendingLeftover, young, issued, tls, person);
        await db.SaveChangesAsync();

        var result = await job.RunOnceAsync(CancellationToken.None);

        Assert.Equal(2, result.ServiceRequests);
        Assert.Equal(2, result.Total);
        Assert.Equal(new[] { young.Id, issued.Id, tls.Id, person.Id }.Order(), db.CertificateRequests.Select(r => r.Id).ToList().Order());
        // The audit row names each request removed, so a failed CA creation leaves its evidence.
        var (action, details) = Assert.Single(audit.Entries);
        Assert.Equal("ProtocolCleanupCompleted", action);
        var named = System.Text.Json.JsonSerializer.Serialize(details);
        foreach (var removed in new[] { leftover, pendingLeftover })
            Assert.Contains(removed.Id.ToString(), named);
        Assert.Contains(SystemCertProfiles.OcspResponder, named);
        Assert.Contains(leftover.Subject, named);
    }

    /// <summary>
    /// A Web TLS request may be the one the provisioning at start still retries, in whatever
    /// process runs it, and nothing tells when that ended: an unissued one is never removed,
    /// however old, and whatever Web TLS requests came after it.
    /// </summary>
    [Fact]
    public async Task An_unissued_web_tls_request_is_never_removed()
    {
        var (job, db, _) = Build();
        var webTls = new CertProfileEntity { Id = Guid.NewGuid(), Name = SystemCertProfiles.WebTls };
        db.CertProfiles.Add(webTls);
        CertRequestEntity Tls(int ageMinutes)
        {
            var r = Request("Approved", ageMinutes);
            r.IsInfrastructureCert = true;
            r.CertProfileId = webTls.Id;
            return r;
        }
        var held = Tls(3 * 24 * 60);
        db.CertificateRequests.Add(held);
        await db.SaveChangesAsync();

        Assert.Equal(0, (await job.RunOnceAsync(CancellationToken.None)).ServiceRequests);
        Assert.Single(db.CertificateRequests);

        var later = Tls(2 * 24 * 60);
        db.CertificateRequests.Add(later);
        await db.SaveChangesAsync();
        Assert.Equal(0, (await job.RunOnceAsync(CancellationToken.None)).ServiceRequests);
        Assert.Equal(2, db.CertificateRequests.Count());
    }
}
