using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// Pins the shared middle every enrollment protocol runs: the order of its steps, what each of
/// them refuses, and that nothing — accepted or refused — happens without an audit row.
/// </summary>
/// <remarks>
/// These are the tests that make the contract a contract rather than a convention. Each refusal is
/// asserted by its shared reason code and not only by its sentence, because the code is what the
/// console explains a refusal from and what tells a missing CA apart from a disabled protocol apart
/// from an unauthorized caller — three answers the authorization service alone returns as one
/// boolean. Each refusal is also asserted to leave no request row behind: a half-written request
/// surfaces months later as an orphan nobody can account for.
/// </remarks>
public class EnrollmentPipelineTests
{
    /// <summary>Answers the CA-membership question with a fixed verdict and records what was asked.</summary>
    private sealed class FixedAuthorizer(bool verdict) : IEnrollmentPrincipalAuthorizer
    {
        public List<(string Username, Guid CaId)> Asked { get; } = [];
        public Task<bool> MayEnrollAsync(string username, Guid caId)
        {
            Asked.Add((username, caId));
            return Task.FromResult(verdict);
        }
    }

    /// <summary>
    /// Stands in for the signer: issues a real leaf from the test CA and links it to the request
    /// row the way issuance does, so the chain walk and the audited serial are exercised against
    /// real data rather than a stub's say-so.
    /// </summary>
    private sealed class FakeIssuance(ModularCADbContext db, X509Certificate2 caCert) : ICertificateIssuanceService
    {
        public List<Guid> IssuedCsrIds { get; } = [];

        /// <summary>The validity window each issuance was asked for, in call order.</summary>
        public List<(DateTime? NotBefore, DateTime? NotAfter)> Windows { get; } = [];

        /// <summary>
        /// When set, issuance refuses the request on its own rules the way the real one does for a
        /// validity window that resolves to nothing.
        /// </summary>
        public string? RefuseWith { get; set; }

        /// <summary>When set, issuance throws this, as the real one does for a refusal of its own.</summary>
        public Exception? Throw { get; set; }

        /// <summary>When set, issuance stores the certificate and links the request, then throws this.</summary>
        public Exception? ThrowAfterIssuing { get; set; }

        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten,
            CancellationToken cancellationToken = default)
        {
            if (Throw != null)
                throw Throw;
            if (RefuseWith != null)
                throw new ModularCA.Shared.Errors.InvalidRequestException(RefuseWith);
            Windows.Add((notBefore, notAfter));
            var csr = db.CertificateRequests.Single(c => c.Id == csrId);
            IssuedCsrIds.Add(csrId);

            using var leaf = TestCertificates.IssueLeaf(caCert, csr.Subject);
            var pem = leaf.ExportCertificatePem();
            var entity = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(),
                SerialNumber = leaf.SerialNumber,
                Pem = pem,
                SubjectDN = csr.Subject,
                Issuer = caCert.Subject,
                NotBefore = leaf.NotBefore,
                NotAfter = leaf.NotAfter,
                SigningProfileId = csr.SigningProfileId,
                CertProfileId = csr.CertProfileId,
            };
            db.Certificates.Add(entity);
            csr.IssuedCertificateId = entity.CertificateId;
            csr.Status = "Issued";
            db.SaveChanges();
            if (ThrowAfterIssuing != null)
                throw ThrowAfterIssuing;
            return Task.FromResult(new IssuanceResult(pem));
        }

        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            Org.BouncyCastle.X509.X509Certificate caCertificate, ModularCA.Shared.Signing.KeyRef caKey,
            ModularCA.Shared.Signing.SigningContext caSigningContext, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IssuanceResult> IssueCaCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IssuanceResult> ReissueCertificateAsync(Guid? certId, string? certSN, Guid? csrId,
            DateTime? notBefore, DateTime? notAfter, string? newSubjectDn = null, List<string>? newSans = null,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten)
            => throw new NotSupportedException();
    }

    /// <summary>Counts the pending-approval notifications the pipeline fires.</summary>
    private sealed class CountingNotifications : NoopNotificationService
    {
        public List<(string Subject, string Protocol)> PendingApprovals { get; } = [];
        public override Task NotifyCsrPendingApprovalAsync(string subject, string protocol)
        {
            PendingApprovals.Add((subject, protocol));
            return Task.CompletedTask;
        }
    }

    private sealed class Harness
    {
        public required ModularCADbContext Db { get; init; }
        public required CertificateAuthorityEntity Ca { get; init; }
        public required CertProfileEntity CertProfile { get; init; }
        public required SigningProfileEntity Signing { get; init; }
        public required FakeIssuance Issuance { get; init; }
        public required CountingNotifications Notifications { get; init; }
        public required EnrollmentPipeline Pipeline { get; init; }
        public List<EnrollmentAuditRecord> Audit { get; } = [];
    }

    /// <summary>
    /// A CA with EST enabled and HTTP authentication required, which is the configuration where
    /// authorization turns on CA membership alone — the one variable these tests want to move.
    /// </summary>
    private static Harness Build(bool estEnabled = true, bool member = true, RequestProfileEntity? requestProfile = null, string protocol = "EST")
    {
        var db = InMemoryDbContextFactory.Create();
        var caCert = TestCertificates.CreateCa("CN=Lab Issuing CA, O=ModularCA");

        var caCertEntity = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = caCert.SerialNumber, Pem = caCert.ExportCertificatePem(),
            SubjectDN = caCert.Subject, Issuer = caCert.Issuer, IsCA = true,
            NotBefore = caCert.NotBefore, NotAfter = caCert.NotAfter,
        };
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = "lab", Label = "lab", IsDefault = true, IsEnabled = true,
            CertificateId = caCertEntity.CertificateId, SpaceId = Guid.NewGuid(),
        };
        var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "lab-signing", IssuerId = caCertEntity.CertificateId };
        var certProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Device", ValidityPeriodMax = "P30D" };
        var row = new CaProtocolConfigEntity
        {
            Id = Guid.NewGuid(), CaId = ca.Id, Protocol = protocol, IsEnabled = estEnabled,
            SigningProfileId = signing.Id, CertProfileId = certProfile.Id,
            RequestProfileId = requestProfile?.Id,
            EstHttpAuthEnabled = true, EstRequireClientCert = false,
        };
        db.Certificates.Add(caCertEntity);
        db.CertificateAuthorities.Add(ca);
        db.SigningProfiles.Add(signing);
        db.CertProfiles.Add(certProfile);
        if (requestProfile != null) db.RequestProfiles.Add(requestProfile);
        db.CaProtocolConfigs.Add(row);
        db.SaveChanges();

        var resolver = new CaResolverService(db);
        var profiles = new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance);
        var requestProfiles = new RequestProfileValidationService(db, profiles);
        var enrollmentAuth = new EnrollmentAuthorizationService(
            db, new EnrollmentTokenServiceStub(), resolver, new FixedAuthorizer(member),
            NullLogger<EnrollmentAuthorizationService>.Instance);
        var issuance = new FakeIssuance(db, caCert);
        var notifications = new CountingNotifications();

        return new Harness
        {
            Db = db, Ca = ca, CertProfile = certProfile, Signing = signing, Issuance = issuance, Notifications = notifications,
            Pipeline = new EnrollmentPipeline(db, resolver, enrollmentAuth, requestProfiles, profiles,
                issuance, notifications, NullLogger<EnrollmentPipeline>.Instance),
        };
    }

    /// <summary>A submission shaped like the one EST builds, with the harness recording its audit.</summary>
    private static EnrollmentSubmission Submission(Harness h, string subject = "CN=device-01.lab.test",
        string? caLabel = "lab", string[]? sans = null)
    {
        using var key = RSA.Create(2048);
        var csrPem = CertificateUtil.ConvertDerToPem(
            new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSigningRequest(), "CERTIFICATE REQUEST");

        return new EnrollmentSubmission
        {
            Protocol = "EST",
            CaLabel = caLabel,
            SourceIp = "10.0.0.5",
            Caller = new EnrollmentCaller("basic:svc-enroll", EnrollmentAuthMethod.HttpCredential,
                IsVerified: true, Username: "svc-enroll"),
            Request = new EnrollmentRequestMaterial
            {
                CsrPem = csrPem,
                Subject = subject,
                SubjectAlternativeNames = sans ?? [],
                KeyAlgorithm = "RSA",
                KeySize = "2048",
                SignatureAlgorithm = "SHA256WITHRSA",
            },
            Audit = record => { h.Audit.Add(record); return Task.CompletedTask; },
        };
    }

    /// <summary>A profile that refuses a subject with no organisation, and never rewrites one.</summary>
    private static RequestProfileEntity ProfileRequiringOrganisation() => new()
    {
        Id = Guid.NewGuid(),
        Name = "org-required",
        SubjectDnRules = """[{"Field":"O","Requirement":"Required"}]""",
    };

    [Fact]
    public async Task A_request_for_a_ca_that_does_not_exist_is_refused_and_audited()
    {
        var h = Build();

        var outcome = Assert.IsType<EnrollmentOutcome.Refused>(
            await h.Pipeline.SubmitAsync(Submission(h, caLabel: "no-such-ca")));

        Assert.Equal(EnrollmentRefusalReason.CaNotFound, outcome.Reason);
        Assert.Contains("no-such-ca", outcome.Message);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(EnrollmentAuditEvent.Refused, Assert.Single(h.Audit).Event);
    }

    [Fact]
    public async Task A_protocol_the_ca_does_not_have_enabled_is_refused_before_the_caller_is_even_asked_about()
    {
        // The reason code is the assertion, not the sentence: the authorization service refuses a
        // disabled protocol too, with its own wording, so a pipeline that skipped this check would
        // still refuse — for what the console would explain as the wrong reason.
        var h = Build(estEnabled: false);

        var outcome = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal(EnrollmentRefusalReason.ProtocolDisabledOnCa, outcome.Reason);
        Assert.Equal("EST is not enabled for CA 'lab'.", outcome.Message);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(EnrollmentRefusalReason.ProtocolDisabledOnCa, Assert.Single(h.Audit).Reason);
    }

    [Fact]
    public async Task A_caller_without_the_enrollment_capability_on_that_ca_is_refused_and_nothing_is_issued()
    {
        var h = Build(member: false);

        var outcome = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal(EnrollmentRefusalReason.CallerNotAuthorized, outcome.Reason);
        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.False(Assert.Single(h.Audit).Event == EnrollmentAuditEvent.Issued);
    }

    [Fact]
    public async Task A_subject_the_request_profile_refuses_is_refused_and_nothing_is_issued()
    {
        var h = Build(requestProfile: ProfileRequiringOrganisation());

        var outcome = Assert.IsType<EnrollmentOutcome.Refused>(
            await h.Pipeline.SubmitAsync(Submission(h, subject: "CN=device-01.lab.test")));

        Assert.Equal(EnrollmentRefusalReason.NameRejectedByProfile, outcome.Reason);
        Assert.Contains("'O' is required", outcome.Message);
        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(EnrollmentAuditEvent.Refused, Assert.Single(h.Audit).Event);
    }

    [Fact]
    public async Task A_name_longer_than_a_certificate_may_carry_is_refused_rather_than_thrown()
    {
        var h = Build();

        // Sixty-five characters: one past what RFC 5280 allows a common name, and one past what
        // the ASN.1 library will construct a name from since 2.7.0. Reaching the library with it
        // would be a server error; the middle answers with a refusal instead, for every protocol.
        var outcome = Assert.IsType<EnrollmentOutcome.Refused>(
            await h.Pipeline.SubmitAsync(Submission(h, subject: "CN=" + new string('a', 65))));

        Assert.Equal(EnrollmentRefusalReason.NameRejectedByProfile, outcome.Reason);
        Assert.Contains("64", outcome.Message);
        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(EnrollmentAuditEvent.Refused, Assert.Single(h.Audit).Event);

        // Sixty-four is issued, so the boundary is where the standard puts it.
        var ok = Build();
        Assert.IsType<EnrollmentOutcome.Issued>(
            await ok.Pipeline.SubmitAsync(Submission(ok, subject: "CN=" + new string('a', 64))));
    }

    /// <summary>
    /// A protocol set to a certificate profile its request profile does not allow is refused for
    /// every protocol that holds requests to a request profile, before a row is written or
    /// issuance asked, and audited; nothing is issued under the request profile's default in its
    /// place. Supplied by the protocol (as SCEP, CMP and MSAE resolve it) or resolved from the
    /// CA's configuration (as ACME and EST do), the answer is the same.
    /// </summary>
    [Theory]
    [InlineData("ACME", false)]
    [InlineData("EST", false)]
    [InlineData("SCEP", true)]
    [InlineData("CMP", true)]
    [InlineData("MSAE", true)]
    public async Task A_protocol_set_to_a_certificate_profile_its_request_profile_does_not_allow_is_refused_with_nothing_stored(string protocol, bool supplied)
    {
        var allowed = new CertProfileEntity { Id = Guid.NewGuid(), Name = "TLS Server" };
        var profile = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Web TLS", SubjectDnRules = "[]", SanRules = "{}",
            DefaultCertProfileId = allowed.Id, AllowedCertProfileIds = $"[\"{allowed.Id}\"]",
        };
        var h = Build(requestProfile: profile, protocol: protocol);
        h.Db.CertProfiles.Add(allowed);
        await h.Db.SaveChangesAsync();
        var submission = Submission(h) with { Protocol = protocol };
        if (supplied)
            submission = submission with
            {
                CaLabel = null,
                ResolvedContext = new ResolvedCaContext { Ca = h.Ca, SigningProfileId = h.Signing.Id, CertProfileId = h.CertProfile.Id, RequestProfileId = profile.Id },
            };

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(submission));

        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, refused.Reason);
        Assert.Equal(EnrollmentPipeline.CertProfileNotAllowedClientMessage(protocol), refused.Message);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Empty(h.Issuance.IssuedCsrIds);
        var audited = Assert.Single(h.Audit);
        Assert.Equal(EnrollmentAuditEvent.Refused, audited.Event);
        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, audited.Reason);
        Assert.Contains("'Web TLS' does not permit this request", audited.Message);
        Assert.Contains("Allowed: TLS Server", audited.Message);
        Assert.Equal(protocol, audited.Protocol);
    }

    /// <summary>The same protocol with the certificate profile its request profile allows still issues, under that profile.</summary>
    [Theory]
    [InlineData("ACME")]
    [InlineData("EST")]
    public async Task A_protocol_set_to_a_certificate_profile_its_request_profile_allows_still_issues(string protocol)
    {
        var profile = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "Web TLS", SubjectDnRules = "[]", SanRules = "{}" };
        var h = Build(requestProfile: profile, protocol: protocol);
        profile.DefaultCertProfileId = h.CertProfile.Id;
        await h.Db.SaveChangesAsync();

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(Submission(h) with { Protocol = protocol }));
        Assert.Equal(h.CertProfile.Id, Assert.Single(await h.Db.CertificateRequests.ToListAsync()).CertProfileId);
    }

    [Fact]
    public async Task A_profile_that_requires_approval_takes_the_request_under_submission_instead_of_issuing()
    {
        var profile = ProfileRequiringOrganisation();
        profile.SubjectDnRules = "[]";
        profile.RequireApproval = true;
        var h = Build(requestProfile: profile);

        var outcome = Assert.IsType<EnrollmentOutcome.Pending>(await h.Pipeline.SubmitAsync(Submission(h)));

        var request = Assert.Single(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(request.Id, outcome.RequestId);
        Assert.Equal("PendingApproval", request.Status);
        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Equal(EnrollmentAuditEvent.Pending, Assert.Single(h.Audit).Event);
        Assert.Equal(("CN=device-01.lab.test", "EST"), Assert.Single(h.Notifications.PendingApprovals));
    }

    /// <summary>
    /// Under no request profile nothing holds a protocol's request for an approver, so a
    /// certificate profile that a request profile requiring approval designates (here only among
    /// those it allows) is refused before any row is written: nothing is issued and nothing is
    /// left waiting. A certificate profile no such profile designates still issues unattended.
    /// </summary>
    [Fact]
    public async Task Under_no_request_profile_a_certificate_profile_behind_an_approval_is_refused_before_a_row_is_written()
    {
        var h = Build();
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Other" };
        h.Db.CertProfiles.Add(other);
        h.Db.RequestProfiles.Add(new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Code Signing", RequireApproval = true, DefaultCertProfileId = other.Id,
            AllowedCertProfileIds = $"[\"{h.CertProfile.Id}\"]",
        });
        h.Db.SaveChanges();

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, refused.Reason);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Empty(h.Notifications.PendingApprovals);

        var ok = Build();
        Assert.IsType<EnrollmentOutcome.Issued>(await ok.Pipeline.SubmitAsync(Submission(ok)));
    }

    /// <summary>
    /// The request profile EST uses, which a request made by hand waits for an approver under,
    /// still issues unattended over EST: the protocol's own check stands in for the approver.
    /// </summary>
    [Fact]
    public async Task The_profile_a_request_made_by_hand_waits_under_still_issues_unattended_over_est()
    {
        var profile = ProfileRequiringOrganisation();
        profile.SubjectDnRules = "[]";
        var h = Build(requestProfile: profile);
        var enforcement = new RequestProfileEnforcement(h.Db, new ProfileResolutionService(h.Db, NullLogger<ProfileResolutionService>.Instance));
        Assert.True(await enforcement.ByHandNeedsApprovalAsync(profile.Id, h.CertProfile.Id));

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal("Issued", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
        Assert.Empty(h.Notifications.PendingApprovals);
    }

    /// <summary>
    /// A request profile switched to require approval between the status being chosen and issuance
    /// refuses the request at issuance; the row is closed for every protocol rather than left
    /// <c>Pending</c> where an approver would find it. The client is given the fixed sentence,
    /// which names no profile; the audit row names it.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_approval_refusal_at_issuance_closes_the_row_for_every_protocol(bool issuanceRefusalIsRefusal)
    {
        var h = Build();
        h.Issuance.Throw = new ModularCA.Shared.Errors.ConfigurationValidationException(
            "The request profile 'Secret Profile' requires approval, and this request has not been approved.", ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused);

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(
            await h.Pipeline.SubmitAsync(Submission(h) with { IssuanceRefusalIsRefusal = issuanceRefusalIsRefusal }));

        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, refused.Reason);
        Assert.Equal(EnrollmentPipeline.ConfigurationRefusedClientMessage("EST"), refused.Message);
        Assert.DoesNotContain("Secret Profile", refused.Message);
        Assert.Contains("'Secret Profile'", Assert.Single(h.Audit).Message);
        Assert.Equal("Rejected", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
    }

    /// <summary>
    /// A refusal raised after the certificate was stored and linked is not taken for a refusal of
    /// the request: the row stays Issued, not Rejected, and the exception is passed on.
    /// </summary>
    [Theory]
    [InlineData(ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused, true)]
    [InlineData(ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused, false)]
    [InlineData(ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault, false)]
    public async Task A_refusal_after_the_certificate_was_stored_leaves_the_row_issued(string code, bool issuanceRefusalIsRefusal)
    {
        var h = Build();
        h.Issuance.ThrowAfterIssuing = new ModularCA.Shared.Errors.ConfigurationValidationException("late", code);

        await Assert.ThrowsAsync<ModularCA.Shared.Errors.ConfigurationValidationException>(
            () => h.Pipeline.SubmitAsync(Submission(h) with { IssuanceRefusalIsRefusal = issuanceRefusalIsRefusal }));

        var row = Assert.Single(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal("Issued", row.Status);
        Assert.NotNull(row.IssuedCertificateId);
    }

    /// <summary>A validity refusal raised after the certificate was stored leaves the row issued too.</summary>
    [Fact]
    public async Task A_validity_refusal_after_the_certificate_was_stored_leaves_the_row_issued()
    {
        var h = Build();
        h.Issuance.ThrowAfterIssuing = new ModularCA.Shared.Errors.InvalidRequestException("late", ModularCA.Shared.Errors.ErrorCodes.ValidityExceedsProfileMaximum);

        await Assert.ThrowsAsync<ModularCA.Shared.Errors.InvalidRequestException>(() => h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal("Issued", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
    }

    /// <summary>A compromised-key refusal raised after the certificate was stored leaves the row issued too.</summary>
    [Fact]
    public async Task A_compromised_key_refusal_after_the_certificate_was_stored_leaves_the_row_issued()
    {
        var h = Build();
        h.Issuance.ThrowAfterIssuing = new ModularCA.Shared.Errors.InvalidRequestException("late", ModularCA.Shared.Errors.ErrorCodes.KeyRevokedForCompromise);

        await Assert.ThrowsAsync<ModularCA.Shared.Errors.InvalidRequestException>(() => h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal("Issued", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
    }

    /// <summary>
    /// For a protocol that reads issuance refusals as refusals (MSAE), a state conflict is still a
    /// state conflict: the fixed sentence for the client, the detail in the one audit row.
    /// </summary>
    [Fact]
    public async Task A_state_change_is_a_state_conflict_where_issuance_refusals_are_refusals()
    {
        var h = Build();
        const string detail = "The certificate this request renews has been replaced by a reissue, so the renewal is not issued.";
        h.Issuance.Throw = new ModularCA.Shared.Errors.ResourceConflictException(detail, ModularCA.Shared.Errors.ErrorCodes.AlreadyReissued);

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(
            await h.Pipeline.SubmitAsync(Submission(h) with { IssuanceRefusalIsRefusal = true }));

        Assert.Equal(EnrollmentRefusalReason.StateConflict, refused.Reason);
        Assert.Equal(EnrollmentPipeline.StateChangedClientMessage, refused.Message);
        var audited = Assert.Single(h.Audit);
        Assert.Equal(EnrollmentRefusalReason.StateConflict, audited.Reason);
        Assert.Equal(detail, audited.Message);
        Assert.Equal("Rejected", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
    }

    [Fact]
    public async Task An_accepted_request_is_recorded_issued_audited_and_returned_with_its_chain()
    {
        var h = Build();

        var outcome = Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(Submission(h)));

        var request = Assert.Single(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(request.Id, outcome.RequestId);
        Assert.Equal("CN=device-01.lab.test", request.Subject);
        Assert.Equal([request.Id], h.Issuance.IssuedCsrIds);
        Assert.Contains("BEGIN CERTIFICATE", outcome.CertificatePem);
        // The chain is the issuer walk from the signing profile: one CA above the leaf here.
        Assert.Single(outcome.ChainPem);
        Assert.NotNull(outcome.SerialNumber);

        var audited = Assert.Single(h.Audit);
        Assert.Equal(EnrollmentAuditEvent.Issued, audited.Event);
        Assert.Equal(outcome.SerialNumber, audited.SerialNumber);
        Assert.Equal(h.Ca.Id, audited.CaId);
        Assert.Equal("10.0.0.5", audited.SourceIp);
    }

    [Fact]
    public async Task The_protocols_own_checks_run_where_the_shared_sequence_says_they_do()
    {
        // The order is the contract: a protocol that binds a CSR to the credential presented must
        // see an unauthorized caller refused first, and a protocol whose check needs the resolved
        // request profile must be given it.
        var h = Build(requestProfile: ProfileRequiringOrganisation());
        var seen = new List<string>();
        var submission = Submission(h, subject: "CN=device-01.lab.test, O=ModularCA") with
        {
            AfterAuthorization = authorized => { seen.Add("authorized"); return Task.FromResult(authorized); },
            AfterProfileValidation = policy =>
            {
                seen.Add(policy.RequestProfileId != null ? "profile" : "profile-missing");
                return Task.CompletedTask;
            },
        };

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(submission));
        Assert.Equal(["authorized", "profile"], seen);
    }

    [Fact]
    public async Task A_protocol_check_that_refuses_stops_the_request_before_a_row_exists()
    {
        var h = Build();
        var submission = Submission(h) with
        {
            AfterAuthorization = _ => throw new InvalidOperationException("bound to someone else"),
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Pipeline.SubmitAsync(submission));
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Empty(h.Issuance.IssuedCsrIds);
    }

    /// <summary>
    /// The CA and profiles a protocol resolved for itself are the ones the middle works from, and
    /// everything the middle decides is still decided: the protocol is checked on that CA and the
    /// caller is authorized against it.
    /// </summary>
    /// <remarks>
    /// This is the MSAE shape: a Windows client names a certificate template, and the template
    /// carries the CA and the profiles. Without it the middle would resolve the CA protocol
    /// defaults and quietly issue from a profile the client did not ask for.
    /// </remarks>
    [Fact]
    public async Task A_protocol_that_resolved_its_own_ca_and_profiles_issues_from_them()
    {
        var h = Build();
        var templateProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Template Device", ValidityPeriodMax = "P7D" };
        h.Db.CertProfiles.Add(templateProfile);
        await h.Db.SaveChangesAsync();

        var submission = Submission(h, caLabel: null) with
        {
            ResolvedContext = new ResolvedCaContext
            {
                Ca = h.Ca,
                SigningProfileId = h.Signing.Id,
                CertProfileId = templateProfile.Id,
            },
        };

        var issued = Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(submission));
        var row = Assert.Single(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(templateProfile.Id, row.CertProfileId);
        Assert.NotEqual(h.CertProfile.Id, row.CertProfileId);
        Assert.Equal(row.Id, issued.RequestId);
        // Audited against that CA, not against whatever a label-less request would have resolved to.
        Assert.Equal(h.Ca.Id, Assert.Single(h.Audit).CaId);
    }

    /// <summary>
    /// A protocol whose own check can only run after the caller is authorized settles the names and
    /// the renewal there, and both reach the request row.
    /// </summary>
    /// <remarks>
    /// MSAE proves renewal evidence at that point and takes the new certificate's names from the
    /// certificate being renewed. The row must carry the link, or nothing afterwards knows the
    /// certificate replaced a specific one.
    /// </remarks>
    [Fact]
    public async Task A_protocol_check_settles_the_names_and_the_renewal_it_proved()
    {
        var h = Build();
        var renewed = Guid.NewGuid();
        var submission = Submission(h, subject: "") with
        {
            AfterAuthorization = authorized => Task.FromResult(authorized with
            {
                Request = authorized.Request with
                {
                    Subject = "CN=ws-042.lab.test",
                    SubjectAlternativeNames = ["DNS:ws-042.lab.test"],
                },
                Renewal = new EnrollmentRenewal(renewed, "01AB"),
            }),
        };

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(submission));
        var row = Assert.Single(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal("CN=ws-042.lab.test", row.Subject);
        Assert.Contains("ws-042.lab.test", row.SubjectAlternativeNames);
        Assert.Equal(renewed, row.RenewalOfCertificateId);
        // The audit row names what was issued, not what was submitted.
        Assert.Equal("CN=ws-042.lab.test", Assert.Single(h.Audit).Subject);
    }

    /// <summary>
    /// A renewal of a retired certificate is refused, whichever protocol proved it: retiring a
    /// certificate means its subject enrolls anew. Nothing is written but the refusal's audit row.
    /// </summary>
    [Fact]
    public async Task A_renewal_of_a_retired_certificate_is_refused()
    {
        var h = Build();
        var retired = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "01AC", SubjectDN = "CN=ws-043.lab.test",
            NotBefore = DateTime.UtcNow.AddDays(-30), NotAfter = DateTime.UtcNow.AddDays(2), RetiredAt = DateTime.UtcNow,
        };
        h.Db.Certificates.Add(retired);
        await h.Db.SaveChangesAsync();
        var submission = Submission(h) with
        {
            AfterAuthorization = authorized => Task.FromResult(authorized with { Renewal = new EnrollmentRenewal(retired.CertificateId, "01AC") }),
        };

        var outcome = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(submission));

        Assert.Equal(EnrollmentRefusalReason.CertificateRetired, outcome.Reason);
        Assert.Contains("01AC", outcome.Message);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(EnrollmentRefusalReason.CertificateRetired, Assert.Single(h.Audit).Reason);
    }

    /// <summary>
    /// A protocol configuration saved before its certificate profile became one the system keeps
    /// for its own certificates (it now lists OCSP signing) is refused for every protocol before
    /// any request row is written, and the refusal is audited. Issuance is never asked.
    /// </summary>
    [Fact]
    public async Task A_stored_profile_that_became_a_service_profile_is_refused_before_the_row_is_written()
    {
        var h = Build();
        h.CertProfile.ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.9\"]";
        await h.Db.SaveChangesAsync();

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, refused.Reason);
        // The client is told in a fixed sentence; the audit row names the profile and why.
        Assert.Equal(EnrollmentPipeline.ConfigurationRefusedClientMessage("EST"), refused.Message);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Empty(h.Issuance.IssuedCsrIds);
        var audited = Assert.Single(h.Audit);
        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, audited.Reason);
        Assert.Contains("OCSP signing", audited.Message);
    }

    /// <summary>
    /// Should issuance still refuse a request under such a profile (one that became one after the
    /// pipeline looked), the row it wrote is closed as rejected for every protocol, not left
    /// pending, and the client is told: the backstop's refusal is a refusal even where the
    /// protocol did not ask for issuance refusals to be.
    /// </summary>
    [Fact]
    public async Task Issuance_refusing_a_service_profile_closes_the_row_for_every_protocol()
    {
        var h = Build();
        h.Issuance.Throw = new ModularCA.Shared.Errors.ConfigurationValidationException(
            "'Device' lists OCSP signing.", ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault);

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, refused.Reason);
        Assert.Equal(EnrollmentPipeline.ConfigurationRefusedClientMessage("EST"), refused.Message);
        Assert.Contains("'Device'", Assert.Single(h.Audit).Message);
        Assert.Equal("Rejected", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
    }

    /// <summary>
    /// Issuance refusing the request on the profile's rules is a refusal only for a protocol that
    /// asked for that; for every other protocol the exception propagates, as it always has.
    /// </summary>
    [Fact]
    public async Task Issuance_refusing_the_request_is_a_refusal_only_where_the_protocol_asked_for_one()
    {
        var h = Build();
        h.Issuance.RefuseWith = "Validity window resolves to nothing.";

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(
            await h.Pipeline.SubmitAsync(Submission(h) with { IssuanceRefusalIsRefusal = true }));
        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, refused.Reason);
        Assert.Equal("Validity window resolves to nothing.", refused.Message);
        // The row exists by then, so it is closed rather than left where an approver would find it.
        Assert.Equal("Rejected", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
        var audited = Assert.Single(h.Audit);
        Assert.Equal(EnrollmentAuditEvent.Refused, audited.Event);
        Assert.Equal(EnrollmentRefusalReason.IssuanceRefusedByProfile, audited.Reason);

        // For every other protocol it is passed on, for the protocol to answer in its own terms;
        // the row is closed all the same and the refusal audited once.
        var other = Build();
        other.Issuance.RefuseWith = "Validity window resolves to nothing.";
        await Assert.ThrowsAsync<ModularCA.Shared.Errors.InvalidRequestException>(
            () => other.Pipeline.SubmitAsync(Submission(other)));
        Assert.Equal("Rejected", Assert.Single(await other.Db.CertificateRequests.ToListAsync()).Status);
        var passedOn = Assert.Single(other.Audit);
        Assert.Equal(EnrollmentAuditEvent.Refused, passedOn.Event);
        Assert.Equal("Validity window resolves to nothing.", passedOn.Message);
    }

    /// <summary>
    /// Issuance finding that what the request renews changed after its row was written (revoked,
    /// retired or replaced meanwhile) is a refusal for every protocol: the row is closed, one
    /// audit row names what changed, and the client is told in a fixed sentence. No open row is
    /// left for a client's retry to add to.
    /// </summary>
    [Theory]
    [InlineData("EST")]
    [InlineData("CMP")]
    [InlineData("SCEP")]
    [InlineData("ACME")]
    public async Task A_state_change_found_at_issuance_closes_the_row_and_is_audited_once_for_every_protocol(string protocol)
    {
        var h = Build(protocol: protocol);
        const string detail = "Certificate 01AD, which this request renews, is revoked or on hold and is not renewed.";
        h.Issuance.Throw = new ModularCA.Shared.Errors.ResourceConflictException(detail, ModularCA.Shared.Errors.ErrorCodes.RenewedCertificateRevoked);

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(Submission(h) with { Protocol = protocol }));

        Assert.Equal(EnrollmentRefusalReason.StateConflict, refused.Reason);
        Assert.Equal(EnrollmentPipeline.StateChangedClientMessage, refused.Message);
        Assert.Equal("Rejected", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
        var audited = Assert.Single(h.Audit);
        Assert.Equal(EnrollmentAuditEvent.Refused, audited.Event);
        Assert.Equal(detail, audited.Message);
    }

    /// <summary>
    /// A certificate profile behind an approval, with no request profile on the protocol to hold
    /// the request, is refused with a fixed sentence that names no profile; the audit row names it.
    /// </summary>
    [Fact]
    public async Task An_approval_profile_with_no_request_profile_is_refused_naming_no_profile_to_the_client()
    {
        var h = Build();
        h.Db.RequestProfiles.Add(new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Signing", RequireApproval = true, DefaultCertProfileId = h.CertProfile.Id,
            SubjectDnRules = "[]", SanRules = "{}",
        });
        await h.Db.SaveChangesAsync();

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(Submission(h)));

        Assert.Equal(EnrollmentPipeline.ConfigurationRefusedClientMessage("EST"), refused.Message);
        Assert.DoesNotContain("Device", refused.Message);
        Assert.Contains("'Device'", Assert.Single(h.Audit).Message);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
    }

    /// <summary>
    /// A Windows template whose request profile does not allow its certificate profile: the audit
    /// row names the template, which is what is set wrong, rather than MSAE on the CA.
    /// </summary>
    [Fact]
    public async Task A_template_whose_pair_is_not_allowed_is_named_in_the_audit_row()
    {
        var allowed = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Workstation" };
        var profile = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Domain Computers", SubjectDnRules = "[]", SanRules = "{}",
            DefaultCertProfileId = allowed.Id, AllowedCertProfileIds = $"[\"{allowed.Id}\"]",
        };
        var h = Build(requestProfile: profile, protocol: "MSAE");
        h.Db.CertProfiles.Add(allowed);
        var template = new CertificateTemplateEntity
        {
            Id = Guid.NewGuid(), Name = "Machine", CaId = h.Ca.Id, SigningProfileId = h.Signing.Id,
            CertProfileId = h.CertProfile.Id, RequestProfileId = profile.Id, IsEnabled = true,
        };
        h.Db.CertificateTemplates.Add(template);
        await h.Db.SaveChangesAsync();
        var submission = Submission(h) with
        {
            Protocol = "MSAE", CaLabel = null, TemplateId = template.Id,
            ResolvedContext = new ResolvedCaContext { Ca = h.Ca, SigningProfileId = h.Signing.Id, CertProfileId = h.CertProfile.Id, RequestProfileId = profile.Id },
        };

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(await h.Pipeline.SubmitAsync(submission));

        Assert.Equal(EnrollmentPipeline.CertProfileNotAllowedClientMessage("MSAE"), refused.Message);
        var audited = Assert.Single(h.Audit);
        Assert.StartsWith("Windows template 'Machine' on this CA is set to a certificate profile", audited.Message);
        Assert.DoesNotContain("MSAE on this CA", audited.Message);
    }

    /// <summary>
    /// ACME's new-order asks the same question finalize does: a disallowed pair is a refusal before
    /// any order or challenge, with the sentence for the audit; an allowed pair is none.
    /// </summary>
    [Fact]
    public async Task The_pair_refusal_is_known_before_any_request_is_written()
    {
        var allowed = new CertProfileEntity { Id = Guid.NewGuid(), Name = "TLS Server" };
        var profile = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Web TLS", SubjectDnRules = "[]", SanRules = "{}",
            DefaultCertProfileId = allowed.Id, AllowedCertProfileIds = $"[\"{allowed.Id}\"]",
        };
        var h = Build(requestProfile: profile, protocol: "ACME");
        h.Db.CertProfiles.Add(allowed);
        await h.Db.SaveChangesAsync();

        var refusal = await h.Pipeline.ProfilePairRefusalAsync(Submission(h) with { Protocol = "ACME" });

        Assert.NotNull(refusal);
        Assert.Contains("'Web TLS' does not permit this request", refusal);
        Assert.Empty(h.Audit);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());

        profile.AllowedCertProfileIds = $"[\"{allowed.Id}\",\"{h.CertProfile.Id}\"]";
        await h.Db.SaveChangesAsync();
        Assert.Null(await h.Pipeline.ProfilePairRefusalAsync(Submission(h) with { Protocol = "ACME" }));
    }

    /// <summary>
    /// A validity refusal names the profile's limits and how to change the profile. MSAE hands a
    /// refusal's message to the Windows client, so the client gets a fixed sentence; the audit row
    /// keeps the detail.
    /// </summary>
    [Theory]
    [InlineData(ModularCA.Shared.Errors.ErrorCodes.ValidityExceedsProfileMaximum)]
    [InlineData(ModularCA.Shared.Errors.ErrorCodes.ValidityBelowProfileMinimum)]
    [InlineData(ModularCA.Shared.Errors.ErrorCodes.IssuingCaExpiresTooSoon)]
    public async Task A_validity_refusal_reaches_the_client_as_a_fixed_sentence_and_the_audit_row_as_it_was_said(string code)
    {
        var h = Build();
        const string detail = "NotAfter date exceeds the certificate profile's maximum validity. Max allowed: P90D. Reduce the validity period or update the cert profile.";
        h.Issuance.Throw = new ModularCA.Shared.Errors.ConfigurationValidationException(detail, code);

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(
            await h.Pipeline.SubmitAsync(Submission(h) with { IssuanceRefusalIsRefusal = true }));

        Assert.Equal(EnrollmentPipeline.ValidityRefusedMessage, refused.Message);
        Assert.DoesNotContain("Max allowed", refused.Message);
        Assert.Equal(detail, Assert.Single(h.Audit).Message);
        Assert.Equal("Rejected", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);
    }

    /// <summary>
    /// A protocol that names neither end of the window gets the default one: a backdated start and,
    /// for a profile with no default validity, its maximum measured from it, as before 0.4.7.
    /// </summary>
    [Fact]
    public async Task A_request_that_asks_for_no_window_is_issued_for_the_cert_profiles_maximum_when_it_has_no_default()
    {
        var h = Build();

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(Submission(h)));

        var (notBefore, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.NotNull(notBefore);
        Assert.NotNull(notAfter);
        // Backdated by the skew allowance, and P30D from there: the harness profile's maximum.
        Assert.True(notBefore < DateTime.UtcNow);
        Assert.Equal(TimeSpan.FromDays(30), notAfter!.Value - notBefore!.Value);
    }

    /// <summary>
    /// A profile with a default validity, its own or its parent's: the middle names no expiry, and
    /// issuance gives the default from the start.
    /// </summary>
    [Fact]
    public async Task A_request_that_asks_for_no_window_leaves_a_default_validity_to_issuance()
    {
        var h = Build();
        h.CertProfile.ValidityPeriodDefault = "P10D";
        h.Db.SaveChanges();

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(Submission(h)));

        var (notBefore, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.NotNull(notBefore);
        Assert.Null(notAfter);
    }

    /// <summary>
    /// A profile that inherits a maximum of a year or more and leaves its own blank names no
    /// expiry: issuance gives the parent's default, or 365 days when there is none.
    /// </summary>
    [Theory]
    [InlineData("P397D", null)]
    [InlineData("P2Y", null)]
    [InlineData("P2Y", "P90D")]
    public async Task A_profile_with_a_blank_maximum_leaves_the_default_in_force_to_issuance(string parentMax, string? parentDefault)
    {
        var h = Build();
        var parent = new CertProfileEntity { Name = "Parent", ValidityPeriodMax = parentMax, ValidityPeriodDefault = parentDefault };
        h.Db.CertProfiles.Add(parent);
        h.CertProfile.ValidityPeriodMax = null;
        h.CertProfile.InheritanceEnabled = true;
        h.CertProfile.InheritsFromId = parent.Id;
        h.Db.SaveChanges();

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(Submission(h)));

        var (_, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.Null(notAfter);
    }

    /// <summary>
    /// The clamp a protocol asks for applies to an expiry its client named, never to one it left
    /// out: a CMP request with no OptionalValidity gets the same expiry as any other.
    /// </summary>
    [Fact]
    public async Task The_clamp_does_not_change_an_expiry_the_client_did_not_name()
    {
        var h = Build();

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(
            Submission(h) with { ClampRequestedNotAfterToProfileMax = true }));

        var (notBefore, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.Equal(TimeSpan.FromDays(30), notAfter!.Value - notBefore!.Value);
    }

    /// <summary>
    /// A protocol whose client names a window is issued that window, not the profile's maximum.
    /// </summary>
    /// <remarks>
    /// ACME's newOrder carries <c>notBefore</c> and <c>notAfter</c> and has always honoured both.
    /// The contract first offered a requested <c>TimeSpan</c> instead, which cannot say when a
    /// certificate starts; a protocol migrated onto a duration would have silently dropped the
    /// client's start date.
    /// </remarks>
    [Fact]
    public async Task A_window_the_client_asked_for_is_the_window_issuance_is_asked_for()
    {
        var h = Build();
        var start = DateTime.UtcNow.AddDays(2);
        var end = start.AddDays(5);

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(
            Submission(h) with { RequestedNotBefore = start, RequestedNotAfter = end }));

        var (notBefore, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.Equal(start, notBefore);
        Assert.Equal(end, notAfter);
    }

    /// <summary>
    /// A protocol that asks for the clamp has an over-long expiry shortened to the certificate
    /// profile's maximum rather than passed on for issuance to refuse.
    /// </summary>
    /// <remarks>
    /// CMP's OptionalValidity has always been clamped before issuance saw it, so a client asking
    /// for ten years from a thirty-day profile is issued thirty days. Issuance refuses such a
    /// window outright, so moving CMP's middle here without the clamp would have turned every
    /// over-long <c>ir</c> into an error the client never used to receive.
    /// </remarks>
    [Fact]
    public async Task An_over_long_expiry_is_shortened_to_the_profile_maximum_for_a_protocol_that_asks_for_it()
    {
        var h = Build();
        var start = DateTime.UtcNow.AddDays(2);

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(
            Submission(h) with
            {
                RequestedNotBefore = start,
                RequestedNotAfter = start.AddYears(10),
                ClampRequestedNotAfterToProfileMax = true,
            }));

        var (notBefore, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.Equal(start, notBefore);
        Assert.Equal(TimeSpan.FromDays(30), notAfter!.Value - notBefore!.Value);
    }

    /// <summary>
    /// The clamp only ever shortens: an expiry inside the profile's maximum is issued as asked,
    /// so asking for the clamp is not a way of always receiving the maximum.
    /// </summary>
    [Fact]
    public async Task The_clamp_leaves_an_expiry_inside_the_profile_maximum_alone()
    {
        var h = Build();
        var start = DateTime.UtcNow.AddDays(2);
        var end = start.AddDays(5);

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(
            Submission(h) with
            {
                RequestedNotBefore = start,
                RequestedNotAfter = end,
                ClampRequestedNotAfterToProfileMax = true,
            }));

        var (_, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.Equal(end, notAfter);
    }

    /// <summary>
    /// Without the flag an over-long expiry reaches issuance unaltered, which is what ACME
    /// depends on: its <c>notAfter</c> is refused rather than quietly shortened.
    /// </summary>
    [Fact]
    public async Task An_over_long_expiry_is_left_alone_for_a_protocol_that_does_not_ask_for_the_clamp()
    {
        var h = Build();
        var start = DateTime.UtcNow.AddDays(2);
        var end = start.AddYears(10);

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(
            Submission(h) with { RequestedNotBefore = start, RequestedNotAfter = end }));

        var (_, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.Equal(end, notAfter);
    }

    /// <summary>
    /// A start in the past is raised to the floor, so a client cannot ask for a certificate that
    /// was already valid before it was issued.
    /// </summary>
    [Fact]
    public async Task A_start_in_the_past_is_raised_to_the_floor()
    {
        var h = Build();

        Assert.IsType<EnrollmentOutcome.Issued>(await h.Pipeline.SubmitAsync(
            Submission(h) with { RequestedNotBefore = DateTime.UtcNow.AddYears(-3) }));

        var (notBefore, notAfter) = Assert.Single(h.Issuance.Windows);
        Assert.True(notBefore > DateTime.UtcNow.AddMinutes(-10), "The backdated start was honoured instead of clamped.");
        // The expiry is still measured from the clamped start, not from the one that was asked for.
        Assert.Equal(TimeSpan.FromDays(30), notAfter!.Value - notBefore!.Value);
    }

    /// <summary>
    /// A configuration fault says which kind it is, because a protocol may answer the two
    /// differently: a CA with no profile to issue from is something a client is told, a profile row
    /// that is gone is a broken installation.
    /// </summary>
    [Fact]
    public async Task A_configuration_fault_says_which_kind_it_is()
    {
        var h = Build();
        var noProfile = Assert.IsType<EnrollmentOutcome.Failed>(await h.Pipeline.SubmitAsync(
            Submission(h) with
            {
                ResolvedContext = new ResolvedCaContext { Ca = h.Ca, SigningProfileId = h.Signing.Id, CertProfileId = Guid.Empty },
            }));
        Assert.Equal(EnrollmentFailureReason.NoCertificateProfileAvailable, noProfile.Reason);

        var missingRow = Assert.IsType<EnrollmentOutcome.Failed>(await h.Pipeline.SubmitAsync(
            Submission(h) with
            {
                ResolvedContext = new ResolvedCaContext { Ca = h.Ca, SigningProfileId = Guid.NewGuid(), CertProfileId = h.CertProfile.Id },
            }));
        Assert.Equal(EnrollmentFailureReason.ConfiguredProfileMissing, missingRow.Reason);

        // Neither is audited and neither leaves a row: nothing about the request was wrong.
        Assert.Empty(h.Audit);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
    }
}
