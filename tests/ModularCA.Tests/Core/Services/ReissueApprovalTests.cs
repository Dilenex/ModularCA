using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The console's reissue and approval: a reissue that keeps the names of the certificate it
/// replaces is issued at once whatever the profile; one that changes a name, under a request
/// profile that requires approval or one EST, SCEP or CMP uses, is stored as a request awaiting
/// approval by the operator who asked, over the same key and naming the certificate it replaces,
/// and that certificate stays valid; under a profile that needs no approval new names are issued
/// at once. Names are compared as names, so a no-op edit is not a change.
/// </summary>
public sealed class ReissueApprovalTests
{
    private static readonly Guid Operator = Guid.NewGuid();

    private sealed record Case(BulkReissueTests.Lane Lane, CertificateEntity Original, Guid RequestProfileId);

    /// <summary>A certificate for <c>host.example</c> issued under a new request profile, which <paramref name="change"/> sets up.</summary>
    private static async Task<Case> IssueUnderAsync(string profileName, bool requireApproval, Action<BulkReissueTests.Lane, RequestProfileEntity>? change = null)
    {
        var lane = await BulkReissueTests.Lane.CreateAsync();
        var profile = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = profileName, RequireApproval = requireApproval, DefaultCertProfileId = lane.W.LeafProfileId,
            SubjectDnRules = "[]", SanRules = "{\"allowedTypes\":[\"DNS\"],\"required\":false,\"rules\":{}}",
        };
        lane.W.Db.RequestProfiles.Add(profile);
        lane.W.Db.SaveChanges();
        change?.Invoke(lane, profile);
        var original = await lane.IssueAsync(lane.Source, "host.example", requestProfileId: profile.Id);
        return new Case(lane, original, profile.Id);
    }

    private static Task<ReissueOutcome> ReissueAsync(Case c, string? subject = null, List<string>? sans = null)
        => c.Lane.W.Issuance.ReissueByHandAsync(new ReissueByHand
        {
            CertificateId = c.Original.CertificateId, NewSubjectDn = subject, NewSans = sans, RequesterUserId = Operator,
        });

    private static CertificateEntity Reread(Case c) => c.Lane.W.Db.Certificates.AsNoTracking().Single(x => x.CertificateId == c.Original.CertificateId);

    private static void AssertHeld(Case c, ReissueOutcome outcome, string? subject, string? sans)
    {
        Assert.Null(outcome.Issuance);
        Assert.Null(outcome.NewCertificateId);
        var held = c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == outcome.HeldForApprovalRequestId);
        Assert.Equal("PendingApproval", held.Status);
        Assert.Equal(Operator, held.RequestorUserId);
        Assert.Equal(c.Original.CertificateId, held.RenewalOfCertificateId);
        Assert.Equal(c.Original.CertificateId, held.SupersedesCertificateId);
        Assert.Equal(c.RequestProfileId, held.RequestProfileId);
        Assert.Null(held.IssuedCertificateId);
        Assert.Equal(c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.IssuedCertificateId == c.Original.CertificateId).CSR, held.CSR);
        if (subject != null)
            Assert.Contains("renamed.example", held.SubjectOverrides);
        if (sans != null)
            Assert.Equal(sans, held.SanOverrides);

        // The original stays valid, is not marked reissued, and its own request keeps its names.
        var original = Reread(c);
        Assert.False(original.Revoked);
        Assert.False(original.IsReissued);
        var issuing = c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.IssuedCertificateId == c.Original.CertificateId);
        Assert.DoesNotContain("renamed", issuing.SubjectOverrides ?? string.Empty);
        Assert.DoesNotContain("other.example", issuing.SanOverrides ?? string.Empty);
        Assert.Equal(1, c.Lane.W.Db.Certificates.Count(x => x.SubjectDN.Contains("host.example") && !x.IsCA));
    }

    [Fact]
    public async Task The_same_names_are_reissued_at_once_under_a_profile_that_requires_approval()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);

        // Given again, in another spelling: a no-op edit is not a change.
        var outcome = await ReissueAsync(c, "CN=HOST.example", ["dns:Host.Example."]);

        Assert.Null(outcome.HeldForApprovalRequestId);
        Assert.NotNull(outcome.NewCertificateId);
        Assert.True(Reread(c).Revoked);
    }

    [Fact]
    public async Task A_changed_subject_under_a_profile_that_requires_approval_waits_and_the_original_stays_valid()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);

        var outcome = await ReissueAsync(c, "CN=renamed.example");

        AssertHeld(c, outcome, "CN=renamed.example", null);
    }

    [Fact]
    public async Task A_changed_san_under_a_profile_est_uses_waits()
    {
        var c = await IssueUnderAsync("EST devices", requireApproval: false, (lane, profile) =>
        {
            lane.W.Db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
            {
                CaId = lane.Source.Id, Protocol = "EST", IsEnabled = true, RequestProfileId = profile.Id,
                SigningProfileId = lane.SigningProfileOf(lane.Source).Id, CertProfileId = lane.W.LeafProfileId,
            });
            lane.W.Db.SaveChanges();
        });

        var outcome = await ReissueAsync(c, sans: ["DNS:host.example", "DNS:other.example"]);

        AssertHeld(c, outcome, null, "[\"DNS:host.example\",\"DNS:other.example\"]");
    }

    [Fact]
    public async Task Changed_names_under_a_profile_that_needs_no_approval_are_issued_at_once()
    {
        var c = await IssueUnderAsync("Web TLS", requireApproval: false);

        var outcome = await ReissueAsync(c, "CN=renamed.example", ["DNS:renamed.example"]);

        Assert.Null(outcome.HeldForApprovalRequestId);
        var replacement = c.Lane.W.Db.Certificates.AsNoTracking().Single(x => x.CertificateId == outcome.NewCertificateId);
        Assert.Contains("renamed.example", replacement.SubjectDN);
        Assert.True(Reread(c).Revoked);
    }

    [Fact]
    public async Task A_reissue_given_no_new_names_is_issued_at_once_under_a_profile_that_requires_approval()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);

        var outcome = await ReissueAsync(c);

        Assert.Null(outcome.HeldForApprovalRequestId);
        Assert.NotNull(outcome.NewCertificateId);
    }

    /// <summary>A reissue of <paramref name="c"/> under a new subject, held and then approved (by someone else, as the approval routes require).</summary>
    private static async Task<Guid> HeldAndApprovedAsync(Case c)
    {
        var outcome = await ReissueAsync(c, "CN=renamed.example");
        var id = outcome.HeldForApprovalRequestId!.Value;
        var held = c.Lane.W.Db.CertificateRequests.Single(r => r.Id == id);
        held.Status = "Approved";
        held.ApprovalCount = 1;
        c.Lane.W.Db.SaveChanges();
        return id;
    }

    private static Task<IssuanceResult> IssueAsync(Case c, Guid requestId, bool revokeReplaced)
        => c.Lane.W.Issuance.IssueReplacementAsync(requestId, null, null, ValidityCeilingEnforcement.HonourSpacePolicy,
            revokeReplaced, new RevocationActor(Operator, "operator"));

    private static CertificateEntity IssuedFrom(Case c, Guid requestId)
    {
        var issuedId = c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == requestId).IssuedCertificateId;
        return c.Lane.W.Db.Certificates.AsNoTracking().Single(x => x.CertificateId == issuedId);
    }

    [Fact]
    public async Task Issuing_an_approved_reissue_revokes_the_certificate_it_replaces_as_superseded_and_marks_it_reissued()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);

        await IssueAsync(c, requestId, revokeReplaced: true);

        Assert.Contains("renamed.example", IssuedFrom(c, requestId).SubjectDN);
        var original = Reread(c);
        Assert.True(original.Revoked);
        Assert.Equal(nameof(RevocationReason.Superseded), original.RevocationReason);
        Assert.True(original.IsReissued);
    }

    [Fact]
    public async Task Issuing_it_keeping_the_original_leaves_the_original_valid_and_marked_reissued()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);

        await IssueAsync(c, requestId, revokeReplaced: false);

        Assert.False(IssuedFrom(c, requestId).Revoked);
        var original = Reread(c);
        Assert.False(original.Revoked);
        Assert.True(original.IsReissued);
    }

    [Fact]
    public async Task The_flag_does_nothing_for_a_request_that_replaces_no_certificate()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        // The same request without the column: a renewal that names the certificate as its lineage only.
        var row = c.Lane.W.Db.CertificateRequests.Single(r => r.Id == requestId);
        row.SupersedesCertificateId = null;
        c.Lane.W.Db.SaveChanges();

        await IssueAsync(c, requestId, revokeReplaced: true);

        Assert.NotNull(IssuedFrom(c, requestId));
        var original = Reread(c);
        Assert.False(original.Revoked);
        Assert.False(original.IsReissued);
    }

    [Fact]
    public async Task An_original_already_revoked_as_superseded_does_not_stop_the_issue()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        await c.Lane.Revocation.RevokeCertificateAsync(c.Original.CertificateId, null, RevocationReason.Superseded);
        var revokedAt = Reread(c).RevocationDate;

        await IssueAsync(c, requestId, revokeReplaced: true);

        Assert.NotNull(IssuedFrom(c, requestId));
        var original = Reread(c);
        Assert.True(original.Revoked);
        Assert.Equal(revokedAt, original.RevocationDate);
        Assert.True(original.IsReissued);
    }

    [Fact]
    public async Task An_original_revoked_for_key_compromise_still_stops_the_issue()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        await c.Lane.Revocation.RevokeCertificateAsync(c.Original.CertificateId, null, RevocationReason.KeyCompromise);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => IssueAsync(c, requestId, revokeReplaced: true));

        Assert.Equal(ErrorCodes.RenewedCertificateRevoked, refused.Code);
        Assert.Null(c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == requestId).IssuedCertificateId);
    }

    [Fact]
    public async Task A_second_reissue_under_new_names_is_refused_while_one_waits()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        await ReissueAsync(c, "CN=renamed.example");

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => ReissueAsync(c, "CN=other.example"));

        Assert.Equal(ErrorCodes.ReissueAwaitingApproval, refused.Code);
        Assert.Equal(1, c.Lane.W.Db.CertificateRequests.Count(r => r.SupersedesCertificateId == c.Original.CertificateId));
    }

    [Fact]
    public async Task A_new_reissue_may_wait_once_the_earlier_one_was_cancelled()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var first = await ReissueAsync(c, "CN=renamed.example");
        c.Lane.W.Db.CertificateRequests.Single(r => r.Id == first.HeldForApprovalRequestId).Status = "Cancelled";
        c.Lane.W.Db.SaveChanges();

        var second = await ReissueAsync(c, "CN=other.example");

        Assert.NotNull(second.HeldForApprovalRequestId);
    }

    [Fact]
    public async Task A_waiting_reissue_is_refused_at_issue_once_the_original_was_reissued_at_once()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        // The same names reissue at once while the other waits.
        var oneStep = await ReissueAsync(c);
        Assert.NotNull(oneStep.NewCertificateId);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => IssueAsync(c, requestId, revokeReplaced: true));

        Assert.Equal(ErrorCodes.AlreadyReissued, refused.Code);
        var row = c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == requestId);
        Assert.Null(row.IssuedCertificateId);
        // Closed in the same step, so it no longer holds back renewal of the certificate.
        Assert.Equal("Cancelled", row.Status);
        Assert.Equal(CertificateIssuanceService.SupersededAlreadyReplacedReason, row.RejectionReason);
    }

    [Fact]
    public async Task A_reissue_under_new_names_of_a_revoked_certificate_is_refused_up_front()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        await c.Lane.Revocation.RevokeCertificateAsync(c.Original.CertificateId, null, RevocationReason.Superseded);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => ReissueAsync(c, "CN=renamed.example"));

        Assert.Equal(ErrorCodes.ReplacedCertificateNotInService, refused.Code);
        Assert.False(c.Lane.W.Db.CertificateRequests.Any(r => r.SupersedesCertificateId == c.Original.CertificateId));
    }

    [Fact]
    public async Task A_reissue_stored_for_approval_is_not_refused_by_a_full_quota_nor_raises_its_alert()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var db = c.Lane.W.Db;
        var quota = new QuotaService(db, new RecordingAlertService(), Microsoft.Extensions.Logging.Abstractions.NullLogger<QuotaService>.Instance);
        var active = (await quota.CheckQuotaAsync(c.Lane.Source.Id)).IssuedCount;
        Assert.True(active > 0, "no active certificate counted");
        var admins = db.CaGroups.Where(g => g.CertificateAuthorityId == c.Lane.Source.Id && g.TemplateName == "Administrator").ToList();
        if (admins.Count == 0)
            db.CaGroups.Add(new CaGroupEntity
            {
                Name = "quota", DisplayName = "quota", CertificateAuthorityId = c.Lane.Source.Id, TemplateName = "Administrator",
                IsAutoGenerated = true, MaxCertificates = active,
            });
        foreach (var admin in admins)
            admin.MaxCertificates = active;
        db.SaveChanges();
        Assert.True((await quota.CheckQuotaAsync(c.Lane.Source.Id)).IsExceeded);
        var alertsBefore = c.Lane.Alerts.Raised.Count;

        var outcome = await ReissueAsync(c, "CN=renamed.example");

        AssertHeld(c, outcome, "CN=renamed.example", null);
        Assert.Equal(alertsBefore, c.Lane.Alerts.Raised.Count);
        // Issued the same names at once, it is a certificate, so the quota refuses it.
        await Assert.ThrowsAsync<ResourceConflictException>(() => ReissueAsync(c, "CN=host.example"));
    }

    [Theory]
    [InlineData("Pending", null, true)]
    [InlineData("Rejected", null, false)]
    [InlineData("Cancelled", null, false)]
    [InlineData("PendingApproval", "supersedes", false)]
    [InlineData("PartiallyApproved", "supersedes", false)]
    [InlineData("Cancelled", "supersedes", false)]
    [InlineData("Approved", "supersedes", false)]
    [InlineData("Issued", "supersedes", true)]
    public void A_waiting_reissue_does_not_count_as_the_renewal_of_the_certificate_it_replaces(string status, string? supersedes, bool counts)
    {
        var certificate = Guid.NewGuid();
        var request = new CertRequestEntity
        {
            RenewalOfCertificateId = certificate, Status = status,
            SupersedesCertificateId = supersedes == null ? null : certificate,
        };

        Assert.Equal(counts, CertificateRequestLineage.CountsAsRenewal.Compile()(request));
    }

    [Fact]
    public void A_subject_is_the_same_only_in_the_same_order_and_with_ascii_case_ignored_where_its_type_ignores_case()
    {
        Assert.True(ReissueNames.SameSubject(new X509Name("CN=a.example,O=Acme,C=US"), new X509Name("CN=A.example,O=ACME,C=us")));
        Assert.True(ReissueNames.SameSubject(new X509Name("CN=a+OU=b"), new X509Name("OU=b+CN=a")));
        Assert.False(ReissueNames.SameSubject(new X509Name("CN=a.example,O=Acme"), new X509Name("CN=a.example,O=Acme,OU=Ops")));
        Assert.False(ReissueNames.SameSubject(new X509Name("CN=a.example"), new X509Name("CN=a.examp1e")));
    }

    [Theory]
    [InlineData("CN=a.example,O=Acme,C=US", "C=US,O=Acme,CN=a.example")]
    [InlineData("OU=Admins,OU=Users,CN=alice", "OU=Users,OU=Admins,CN=alice")]
    [InlineData("DC=corp,DC=example,CN=alice", "DC=example,DC=corp,CN=alice")]
    [InlineData("CN=a+OU=b", "CN=a,OU=b")]
    [InlineData("CN=alice,OU=Ops", "CN=alice,OU=Ops,OU=Ops")]
    [InlineData("CN=admin", "CN=adm\u0131n")]
    [InlineData("CN=SAM", "CN=\u017Fam")]
    [InlineData("CN=Kelvin", "CN=\u212Aelvin")]
    [InlineData("CN=caf\u00E9", "CN=cafe\u0301")]
    [InlineData("CN=alice,E=alice@example.com", "CN=alice,E=Alice@example.com")]
    [InlineData("CN=alice,SERIALNUMBER=ab12", "CN=alice,SERIALNUMBER=AB12")]
    public void A_real_change_of_subject_is_never_read_as_the_same(string before, string after)
        => Assert.False(ReissueNames.SameSubject(new X509Name(before), new X509Name(after)));

    [Fact]
    public void The_domain_of_an_email_attribute_ignores_case_and_its_local_part_does_not()
    {
        Assert.True(ReissueNames.SameSubject(new X509Name("CN=alice,E=alice@Example.COM"), new X509Name("CN=alice,E=alice@example.com")));
        Assert.False(ReissueNames.SameSubject(new X509Name("CN=alice,E=alice@example.com"), new X509Name("CN=alice,E=ALICE@example.com")));
    }

    [Fact]
    public void Subject_alternative_names_are_compared_as_names()
    {
        Assert.True(ReissueNames.SameSans(["DNS:a.example", "IP:10.0.0.1"], ["ip:10.0.0.1", "dns:A.EXAMPLE.", "DNS:a.example"]));
        Assert.True(ReissueNames.SameSans(["Email:ops@Example.COM"], ["RFC822:ops@example.com"]));
        Assert.True(ReissueNames.SameSans(["IP:2001:db8::1"], ["IP:2001:0db8:0:0:0:0:0:1"]));
        Assert.False(ReissueNames.SameSans(["Email:ops@example.com"], ["EMAIL:Ops@example.com"]));
        Assert.False(ReissueNames.SameSans(["DNS:a.example"], ["DNS:a.example", "DNS:b.example"]));
        Assert.False(ReissueNames.SameSans(["DNS:a.example"], ["URI:a.example"]));
        Assert.False(ReissueNames.SameSans(["DNS:a.example"], []));
        Assert.False(ReissueNames.SameSans(["UPN:alice@example.test"], ["UPN:Alice@example.test"]));
    }

    [Fact]
    public void A_dns_name_outside_ascii_is_always_a_change()
    {
        // The builder writes a DNS name as IA5 text, which cannot carry the character: it would
        // sign "b?cher.example". So a U-label is never the same name as its A-label, nor as itself.
        Assert.Equal("b?cher.example", ((Org.BouncyCastle.Asn1.IAsn1String)SanGeneralNames.Build("DNS", "b\u00FCcher.example").Name).GetString());
        Assert.False(ReissueNames.SameSans(["DNS:xn--bcher-kva.example"], ["DNS:b\u00FCcher.example"]));
        Assert.False(ReissueNames.SameSans(["DNS:b\u00FCcher.example"], ["DNS:b\u00FCcher.example"]));
        Assert.False(ReissueNames.SameSans(["EMAIL:ops@xn--bcher-kva.example"], ["EMAIL:ops@b\u00FCcher.example"]));
        Assert.True(ReissueNames.SameSans(["DNS:XN--BCHER-KVA.example"], ["DNS:xn--bcher-kva.example."]));
        // Names that convert to an ASCII name but are not it are changes.
        Assert.False(ReissueNames.SameSans(["DNS:sam.example"], ["DNS:\u017Fam.example"]));
        Assert.False(ReissueNames.SameSans(["DNS:kelvin.example"], ["DNS:\u212Aelvin.example"]));
        Assert.False(ReissueNames.SameSans(["DNS:admin.example"], ["DNS:adm\u0131n.example"]));
        Assert.False(ReissueNames.SameSans(["EMAIL:ops@sam.example"], ["EMAIL:ops@\u017Fam.example"]));
        // One whose letters differ only beyond ASCII in case is a change too.
        Assert.False(ReissueNames.SameSans(["DNS:b\u00FCcher.example"], ["DNS:B\u00DCCHER.example"]));
    }

    [Fact]
    public void An_ip_address_is_compared_by_the_octets_the_builder_encodes()
    {
        // .NET reads leading zeros as octal (8.8.8.8); the builder encodes 10.10.10.10. The
        // comparison follows the builder, so the certificate it would sign is what is compared.
        Assert.Equal("0A0A0A0A", Convert.ToHexString(Org.BouncyCastle.Asn1.Asn1OctetString.GetInstance(SanGeneralNames.Build("IP", "010.010.010.010").Name).GetOctets()));
        Assert.Equal("08080808", Convert.ToHexString(System.Net.IPAddress.Parse("010.010.010.010").GetAddressBytes()));
        Assert.False(ReissueNames.SameSans(["IP:8.8.8.8"], ["IP:010.010.010.010"]));
        Assert.True(ReissueNames.SameSans(["IP:10.10.10.10"], ["IP:#0a0a0a0a"]));
        // One the builder cannot encode is never the same name.
        Assert.False(ReissueNames.SameSans(["IP:1.2.0.3"], ["IP:1.2.3"]));
    }

    [Theory]
    [InlineData("IP:010.010.010.010", "not a valid IPv4")]
    [InlineData("IP:1.2.3", "not a valid IPv4")]
    [InlineData("DNS:b\u00FCcher.example", "A-label")]
    [InlineData("EMAIL:ops@b\u00FCcher.example", "A-label")]
    [InlineData("EMAIL:j\u00FCrgen@example.com", "a local part outside ASCII is not supported")]
    [InlineData("DNS:bad..example", "")]
    public async Task A_reissue_refuses_a_san_the_submission_forms_refuse(string san, string message)
    {
        var c = await IssueUnderAsync("Web TLS", requireApproval: false);

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => ReissueAsync(c, sans: ["DNS:host.example", san]));

        Assert.Equal(ErrorCodes.SanOverrideInvalid, refused.Code);
        Assert.Contains(message, refused.Message);
        Assert.Null(c.Lane.W.Db.CertificateRequests.AsNoTracking().SingleOrDefault(r => r.SupersedesCertificateId == c.Original.CertificateId));
        Assert.False(Reread(c).IsReissued);
    }

    /// <summary>A reissue whose subject gives an email address outside ASCII is refused, as the SAN is.</summary>
    [Fact]
    public async Task A_reissue_refuses_a_subject_email_outside_ascii()
    {
        var c = await IssueUnderAsync("Web TLS", requireApproval: false);

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => ReissueAsync(c, "CN=host.example,E=j\u00FCrgen@example.com", ["DNS:host.example"]));

        Assert.Equal(ErrorCodes.SubjectDnOverrideInvalid, refused.Code);
        Assert.Contains("A-label form", refused.Message);
        Assert.False(Reread(c).IsReissued);
    }

    [Fact]
    public async Task A_refused_reissue_leaves_the_original_request_names_untouched()
    {
        var c = await IssueUnderAsync("Web TLS", requireApproval: false);
        var issuing = c.Lane.W.Db.CertificateRequests.Single(r => r.IssuedCertificateId == c.Original.CertificateId);
        var (subjectBefore, sansBefore) = (issuing.SubjectOverrides, issuing.SanOverrides);

        await Assert.ThrowsAsync<InvalidRequestException>(() => ReissueAsync(c, "CN=renamed.example", ["DNS:renamed.example", "IP:1.2.3"]));

        // Nothing on the tracked row for a later save of the same context to write.
        Assert.Equal(subjectBefore, issuing.SubjectOverrides);
        Assert.Equal(sansBefore, issuing.SanOverrides);
        c.Lane.W.Db.SaveChanges();
        var stored = c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == issuing.Id);
        Assert.Equal(sansBefore, stored.SanOverrides);
    }

    [Fact]
    public async Task A_held_reissue_leaves_the_original_request_names_untouched_in_memory_too()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var issuing = c.Lane.W.Db.CertificateRequests.Single(r => r.IssuedCertificateId == c.Original.CertificateId);

        var outcome = await ReissueAsync(c, "CN=renamed.example", ["DNS:renamed.example"]);

        Assert.NotNull(outcome.HeldForApprovalRequestId);
        Assert.DoesNotContain("renamed", issuing.SubjectOverrides ?? string.Empty);
        Assert.DoesNotContain("renamed", issuing.SanOverrides ?? string.Empty);
    }

    private static CsrService Requests(Case c)
        => new(c.Lane.W.Db, new HeldKeyService(c.Lane.W.Db, new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider(), new RecordingAuditService()));

    [Fact]
    public async Task The_request_list_gives_a_held_reissue_the_new_subject_to_be_issued_and_the_replaced_names()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var held = (await ReissueAsync(c, "CN=renamed.example")).HeldForApprovalRequestId!.Value;

        var dto = (await Requests(c).GetPendingRequests()).Single(r => r.RequestId == held);

        Assert.True(dto.HasNameOverrides);
        Assert.Contains("host.example", dto.SubjectName);
        Assert.Equal("CN=renamed.example", dto.EffectiveSubjectName);
        Assert.Contains("host.example", dto.SupersedesCertificateSubject);
        Assert.Equal(dto.SupersedesCertificateSubjectAlternativeNames, dto.EffectiveSubjectAlternativeNames);

        // And they are the names issuing it signs.
        var request = c.Lane.W.Db.CertificateRequests.Single(r => r.Id == held);
        request.Status = "Approved";
        request.ApprovalCount = 1;
        c.Lane.W.Db.SaveChanges();
        await IssueAsync(c, held, revokeReplaced: true);
        Assert.Equal(dto.EffectiveSubjectName, IssuedFrom(c, held).SubjectDN);
    }

    [Fact]
    public async Task The_request_list_gives_a_held_reissue_the_new_sans_to_be_issued()
    {
        var c = await IssueUnderAsync("EST devices", requireApproval: false, (lane, profile) =>
        {
            lane.W.Db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
            {
                CaId = lane.Source.Id, Protocol = "EST", IsEnabled = true, RequestProfileId = profile.Id,
                SigningProfileId = lane.SigningProfileOf(lane.Source).Id, CertProfileId = lane.W.LeafProfileId,
            });
            lane.W.Db.SaveChanges();
        });
        var held = (await ReissueAsync(c, sans: ["DNS:host.example", "DNS:other.example"])).HeldForApprovalRequestId!.Value;

        var dto = (await Requests(c).GetPendingRequests()).Single(r => r.RequestId == held);

        Assert.True(dto.HasNameOverrides);
        Assert.Equal(["DNS:host.example", "DNS:other.example"], dto.EffectiveSubjectAlternativeNames);
        Assert.DoesNotContain("DNS:other.example", dto.SubjectAlternativeNames ?? []);
        Assert.DoesNotContain("DNS:other.example", dto.SupersedesCertificateSubjectAlternativeNames ?? []);
        Assert.Equal(dto.SubjectName, dto.EffectiveSubjectName);
    }

    [Fact]
    public async Task A_request_without_overrides_lists_its_own_names_to_be_issued()
    {
        var c = await IssueUnderAsync("Web TLS", requireApproval: false);

        var dto = (await Requests(c).GetPendingRequests()).Single(r => r.IssuedCertificateId == c.Original.CertificateId);

        Assert.False(dto.HasNameOverrides);
        Assert.Equal(dto.SubjectName, dto.EffectiveSubjectName);
        Assert.Equal(dto.SubjectAlternativeNames, dto.EffectiveSubjectAlternativeNames);
    }

    [Fact]
    public async Task A_reissue_under_new_names_waiting_or_approved_is_not_a_pending_renewal()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var held = (await ReissueAsync(c, "CN=renamed.example")).HeldForApprovalRequestId!.Value;
        var ids = new[] { c.Original.CertificateId };

        Assert.Empty(await ModularCA.Core.Helpers.CertificateLifecycle.PendingRenewalsAsync(c.Lane.W.Db, ids));
        var row = c.Lane.W.Db.CertificateRequests.Single(r => r.Id == held);
        row.Status = "Approved";
        c.Lane.W.Db.SaveChanges();
        Assert.Empty(await ModularCA.Core.Helpers.CertificateLifecycle.PendingRenewalsAsync(c.Lane.W.Db, ids));
        // An ordinary renewal waiting is one.
        row.SupersedesCertificateId = null;
        c.Lane.W.Db.SaveChanges();
        Assert.Equal(ids, await ModularCA.Core.Helpers.CertificateLifecycle.PendingRenewalsAsync(c.Lane.W.Db, ids));
    }

    /// <summary>Revocation that fails while <see cref="Fail"/> is set, and otherwise goes to the real service.</summary>
    internal class FailingRevocation : System.Reflection.DispatchProxy
    {
        public ICertificateRevocationService Inner { get; set; } = null!;
        public bool Fail { get; set; }

        public static (ICertificateRevocationService Service, FailingRevocation Switch) Over(ICertificateRevocationService inner)
        {
            var proxy = Create<ICertificateRevocationService, FailingRevocation>();
            var control = (FailingRevocation)(object)proxy;
            control.Inner = inner;
            return (proxy, control);
        }

        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args)
        {
            if (Fail && targetMethod!.Name.StartsWith("Revoke", StringComparison.Ordinal))
                throw new InvalidOperationException("The revocation store is unavailable.");
            try
            {
                return targetMethod!.Invoke(Inner, args);
            }
            catch (System.Reflection.TargetInvocationException ex) when (ex.InnerException != null)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
                throw;
            }
        }
    }

    [Fact]
    public async Task A_replaced_certificate_that_cannot_be_revoked_after_the_issue_is_audited_as_still_valid()
    {
        FailingRevocation? control = null;
        var lane = await BulkReissueTests.Lane.CreateAsync(inner => { var (service, s) = FailingRevocation.Over(inner); control = s; return service; });
        var profile = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Code Signing", RequireApproval = true, DefaultCertProfileId = lane.W.LeafProfileId,
            SubjectDnRules = "[]", SanRules = "{\"allowedTypes\":[\"DNS\"],\"required\":false,\"rules\":{}}",
        };
        lane.W.Db.RequestProfiles.Add(profile);
        lane.W.Db.SaveChanges();
        var c = new Case(lane, await lane.IssueAsync(lane.Source, "host.example", requestProfileId: profile.Id), profile.Id);
        var requestId = await HeldAndApprovedAsync(c);
        control!.Fail = true;

        var result = await IssueAsync(c, requestId, revokeReplaced: true);

        Assert.Contains(result.Diagnostics, d => d.Title == "Replaced certificate not revoked");
        Assert.False(Reread(c).Revoked);
        var entry = Assert.Single(lane.IssuanceAudit.Entries, e => e.Action == AuditActionType.ReplacedCertificateNotRevoked);
        Assert.Equal(c.Original.SerialNumber, entry.TargetId);
        Assert.Contains("both certificates are valid", System.Text.Json.JsonSerializer.Serialize(entry.Details));
    }

    /// <summary>
    /// A renewal of the certificate <paramref name="c"/> issued, from a request of its own over the
    /// same key and names, as auto-renewal and a protocol's renewal make one.
    /// </summary>
    private static Task<CertificateEntity> RenewAsync(Case c) => RenewOfAsync(c, c.Original.CertificateId);

    /// <summary>
    /// Renews <paramref name="certificateId"/> from the request that issued it, or from the one
    /// that issued <paramref name="requestOf"/> when a reissue moved that request to its
    /// replacement, through issuance; returns the renewal.
    /// </summary>
    private static async Task<CertificateEntity> RenewOfAsync(Case c, Guid certificateId, Guid? requestOf = null)
    {
        var db = c.Lane.W.Db;
        var source = requestOf ?? certificateId;
        // A direct reissue links two requests to its replacement, both over the same key.
        var original = db.CertificateRequests.AsNoTracking().First(r => r.IssuedCertificateId == source);
        var renewal = new CertRequestEntity
        {
            CSR = original.CSR, Subject = original.Subject, SubjectAlternativeNames = original.SubjectAlternativeNames,
            KeyAlgorithm = original.KeyAlgorithm, KeySize = original.KeySize, SignatureAlgorithm = original.SignatureAlgorithm,
            Status = "Approved", ApprovalCount = 1, CertProfileId = original.CertProfileId, SigningProfileId = original.SigningProfileId,
            RequestProfileId = original.RequestProfileId, SubmittedAt = DateTime.UtcNow, RenewalOfCertificateId = certificateId,
        };
        db.CertificateRequests.Add(renewal);
        db.SaveChanges();
        await c.Lane.W.Issuance.IssueCertificateAsync(renewal.Id, null, DateTime.UtcNow.AddDays(30));
        return IssuedFrom(c, renewal.Id);
    }

    /// <summary>
    /// A held reissue approved while the certificate was renewed meanwhile is not issued: two
    /// valid successors, one under the old names, would follow. It is canceled, naming the renewal,
    /// and the cancellation is audited against the request's CA by the operator who issued it. The
    /// certificate is not revoked and the renewal stays valid.
    /// </summary>
    [Fact]
    public async Task A_held_reissue_is_not_issued_once_the_certificate_was_renewed_meanwhile()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        var renewed = await RenewAsync(c);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => IssueAsync(c, requestId, revokeReplaced: true));

        Assert.Equal(ErrorCodes.AlreadyReissued, refused.Code);
        Assert.Contains(renewed.SerialNumber, refused.Message);
        Assert.Contains($"reissue {renewed.SerialNumber} under the new names", refused.Message);
        var row = c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == requestId);
        Assert.Null(row.IssuedCertificateId);
        Assert.Equal("Cancelled", row.Status);
        Assert.Equal(CertificateIssuanceService.RenewedMeanwhileReason(renewed.SerialNumber), row.RejectionReason);
        Assert.False(Reread(c).Revoked);
        Assert.False(Reread(c).IsReissued);
        Assert.False(c.Lane.W.Db.Certificates.AsNoTracking().Single(x => x.CertificateId == renewed.CertificateId).Revoked);
        var audited = Assert.Single(c.Lane.IssuanceAudit.Scoped, e => e.Action == AuditActionType.CsrRejected && e.TargetId == requestId.ToString());
        Assert.Equal(Operator, audited.ActorUserId);
        Assert.Equal("operator", audited.ActorUsername);
        Assert.NotNull(audited.CaId);
    }

    /// <summary>
    /// A renewal of the certificate's renewal counts too: the lineage is walked past a renewal
    /// revoked as superseded to the live one below it, and the held reissue is canceled naming it.
    /// </summary>
    [Fact]
    public async Task A_held_reissue_is_not_issued_when_a_later_generation_of_renewal_is_live()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        var first = await RenewAsync(c);
        var second = await RenewOfAsync(c, first.CertificateId);
        await c.Lane.Revocation.RevokeCertificateAsync(first.CertificateId, null, RevocationReason.Superseded);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => IssueAsync(c, requestId, revokeReplaced: true));

        Assert.Contains(second.SerialNumber, refused.Message);
        Assert.Equal("Cancelled", c.Lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == requestId).Status);
    }

    /// <summary>A renewal on hold is live: it can be released, so the held reissue is not issued beside it.</summary>
    [Fact]
    public async Task A_held_reissue_is_not_issued_when_the_renewal_is_on_hold()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        var renewed = await RenewAsync(c);
        await c.Lane.Revocation.RevokeCertificateAsync(renewed.CertificateId, null, RevocationReason.CertificateHold);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => IssueAsync(c, requestId, revokeReplaced: true));

        Assert.Contains(renewed.SerialNumber, refused.Message);
    }

    /// <summary>A renewal that has since been revoked does not stop the held reissue.</summary>
    [Fact]
    public async Task A_held_reissue_is_issued_when_the_renewal_meanwhile_was_revoked()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        var renewed = await RenewAsync(c);
        await c.Lane.Revocation.RevokeCertificateAsync(renewed.CertificateId, null, RevocationReason.Superseded);

        await IssueAsync(c, requestId, revokeReplaced: true);

        Assert.Contains("renamed.example", IssuedFrom(c, requestId).SubjectDN);
    }

    /// <summary>
    /// The other order: once the held reissue is issued and the certificate revoked as superseded,
    /// a renewal of that certificate is refused, as one of a certificate replaced and not kept.
    /// </summary>
    [Fact]
    public async Task A_renewal_of_a_certificate_a_held_reissue_replaced_and_revoked_is_refused()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        await IssueAsync(c, requestId, revokeReplaced: true);
        var before = c.Lane.W.Db.Certificates.Count();

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => RenewAsync(c));

        Assert.Equal(ErrorCodes.AlreadyReissued, refused.Code);
        Assert.Equal(before, c.Lane.W.Db.Certificates.Count());
    }

    /// <summary>
    /// With the certificate kept valid (the box left unticked), it stays renewable: keeping it was
    /// the operator's choice, and a device that holds only it must still renew it.
    /// </summary>
    [Fact]
    public async Task A_renewal_of_a_certificate_a_held_reissue_replaced_but_kept_valid_is_issued()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        await IssueAsync(c, requestId, revokeReplaced: false);
        Assert.True(Reread(c).IsReissued);
        Assert.True(Reread(c).KeptValidAfterReissue);

        var renewed = await RenewAsync(c);

        Assert.False(renewed.Revoked);
        Assert.NotEqual(c.Original.CertificateId, renewed.CertificateId);
    }

    /// <summary>
    /// A renewal that reads the certificate after the held reissue committed but before its
    /// revocation as superseded landed (it waited on the row lock) is refused: the operator asked
    /// for the revocation, so the certificate is not kept, and renewing it would issue under the
    /// replaced names.
    /// </summary>
    [Fact]
    public async Task A_renewal_before_the_revocation_a_held_reissue_asked_for_has_landed_is_refused()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var requestId = await HeldAndApprovedAsync(c);
        await IssueAsync(c, requestId, revokeReplaced: true);
        var replaced = c.Lane.W.Db.Certificates.Single(x => x.CertificateId == c.Original.CertificateId);
        Assert.False(replaced.KeptValidAfterReissue);
        replaced.Revoked = false;
        replaced.RevocationReason = string.Empty;
        replaced.RevocationDate = null;
        c.Lane.W.Db.SaveChanges();
        var before = c.Lane.W.Db.Certificates.Count();

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => RenewAsync(c));

        Assert.Equal(ErrorCodes.AlreadyReissued, refused.Code);
        Assert.Equal(before, c.Lane.W.Db.Certificates.Count());
    }

    /// <summary>A held reissue whose revocation of the replaced certificate failed leaves it valid but not renewable.</summary>
    [Fact]
    public async Task A_renewal_after_a_held_reissue_whose_revocation_failed_is_refused()
    {
        FailingRevocation? control = null;
        var lane = await BulkReissueTests.Lane.CreateAsync(inner => { var (service, s) = FailingRevocation.Over(inner); control = s; return service; });
        var profile = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Code Signing", RequireApproval = true, DefaultCertProfileId = lane.W.LeafProfileId,
            SubjectDnRules = "[]", SanRules = "{\"allowedTypes\":[\"DNS\"],\"required\":false,\"rules\":{}}",
        };
        lane.W.Db.RequestProfiles.Add(profile);
        lane.W.Db.SaveChanges();
        var c = new Case(lane, await lane.IssueAsync(lane.Source, "host.example", requestProfileId: profile.Id), profile.Id);
        var requestId = await HeldAndApprovedAsync(c);
        control!.Fail = true;
        await IssueAsync(c, requestId, revokeReplaced: true);
        control.Fail = false;
        Assert.False(Reread(c).Revoked);
        Assert.False(Reread(c).KeptValidAfterReissue);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => RenewAsync(c));

        Assert.Equal(ErrorCodes.AlreadyReissued, refused.Code);
    }

    /// <summary>
    /// The direct reissue records the same choice: a predecessor kept valid (as a bulk reissue
    /// that keeps predecessors keeps it) stays renewable; one whose revocation failed does not.
    /// </summary>
    [Fact]
    public async Task A_renewal_after_a_reissue_that_kept_its_predecessor_is_issued()
    {
        var c = await IssueUnderAsync("Web TLS", requireApproval: false);
        var outcome = await c.Lane.W.Issuance.ReissueAsync(c.Original.CertificateId, new ReissueOptions { RevokePredecessor = false });
        Assert.True(Reread(c).IsReissued);
        Assert.True(Reread(c).KeptValidAfterReissue);

        var renewed = await RenewOfAsync(c, c.Original.CertificateId, outcome.NewCertificateId);

        Assert.False(renewed.Revoked);
    }

    /// <summary>A direct reissue whose revocation of its predecessor failed leaves the predecessor not renewable.</summary>
    [Fact]
    public async Task A_renewal_after_a_reissue_whose_revocation_failed_is_refused()
    {
        FailingRevocation? control = null;
        var lane = await BulkReissueTests.Lane.CreateAsync(inner => { var (service, s) = FailingRevocation.Over(inner); control = s; return service; });
        var original = await lane.IssueAsync(lane.Source, "host.example");
        var c = new Case(lane, original, Guid.Empty);
        control!.Fail = true;
        var outcome = await lane.W.Issuance.ReissueAsync(original.CertificateId, ReissueOptions.Default);
        control.Fail = false;
        Assert.NotNull(outcome.PredecessorRevocationFailure);
        Assert.False(Reread(c).Revoked);
        Assert.False(Reread(c).KeptValidAfterReissue);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => RenewOfAsync(c, original.CertificateId, outcome.NewCertificateId));

        Assert.Equal(ErrorCodes.AlreadyReissued, refused.Code);
    }

    /// <summary>
    /// The names compared are the names the replacement would carry, given or not: a stored request
    /// whose overrides differ from the certificate holds a reissue that gives no new names.
    /// </summary>
    [Fact]
    public async Task A_reissue_given_no_names_whose_stored_names_differ_from_the_certificate_waits()
    {
        var c = await IssueUnderAsync("Code Signing", requireApproval: true);
        var issuing = c.Lane.W.Db.CertificateRequests.Single(r => r.IssuedCertificateId == c.Original.CertificateId);
        issuing.SanOverrides = "[\"DNS:other.example\"]";
        c.Lane.W.Db.SaveChanges();

        var outcome = await ReissueAsync(c);

        Assert.NotNull(outcome.HeldForApprovalRequestId);
        Assert.Null(outcome.NewCertificateId);
        Assert.False(Reread(c).IsReissued);
    }

    /// <summary>
    /// The replaced certificate's SANs are read from the certificate itself when it is stored, not
    /// from the SAN column; a column that does not read, with no certificate, reads as changed.
    /// </summary>
    [Fact]
    public async Task The_replaced_names_are_read_from_the_certificate_and_an_unreadable_column_reads_as_changed()
    {
        var c = await IssueUnderAsync("Web TLS", requireApproval: false);
        var stored = Reread(c);
        var subject = new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(stored.RawCertificate).SubjectDN;
        var sans = System.Text.Json.JsonSerializer.Serialize(new[] { "DNS:host.example" });
        Assert.True(ReissueNames.Same(stored, subject, sans));

        // A column that disagrees with the certificate does not decide.
        stored.SubjectAlternativeNamesJson = "[\"DNS:elsewhere.example\"]";
        Assert.True(ReissueNames.Same(stored, subject, sans));
        stored.SubjectAlternativeNamesJson = "not json";
        Assert.True(ReissueNames.Same(stored, subject, sans));

        // Without the certificate, an unreadable column is never "no names".
        stored.RawCertificate = null;
        Assert.False(ReissueNames.Same(stored, subject, "[]"));
        Assert.False(ReissueNames.Same(stored, subject, sans));
        stored.SubjectAlternativeNamesJson = sans;
        Assert.True(ReissueNames.Same(stored, subject, sans));
    }
}
