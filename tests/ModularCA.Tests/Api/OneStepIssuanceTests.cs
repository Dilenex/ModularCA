using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Security.Claims;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// The owner's issuance rule: a requester cannot issue; an operator who holds the issuing right on
/// the request's CA submits and issues in one step under a request profile that requires no
/// approval, through the management console's routes only; a profile that requires approval still
/// needs an approver and is refused one-step before anything is stored; a one-step submission whose
/// issuance fails leaves nothing waiting; and one person requesting and issuing is audited apart.
/// </summary>
public sealed class OneStepIssuanceTests
{
    /// <summary>An issuance service that records its calls and issues a self-signed certificate for the request, or throws <see cref="Failure"/>.</summary>
    public class FakeIssuance : DispatchProxy
    {
        public ModularCA.Database.ModularCADbContext Db { get; set; } = null!;
        public List<(Guid CsrId, ValidityCeilingEnforcement Enforcement)> Calls { get; } = new();
        public Exception? Failure { get; set; }
        /// <summary>Issue the certificate, then throw: a failure after the certificate is committed.</summary>
        public bool FailAfterIssuing { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name != nameof(ICertificateIssuanceService.IssueCertificateAsync) || args!.Length != 5)
                throw new NotSupportedException(targetMethod.Name);
            var csrId = (Guid)args[0]!;
            Calls.Add((csrId, (ValidityCeilingEnforcement)args[3]!));
            if (Failure != null)
                return Task.FromException<IssuanceResult>(Failure);
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var made = new CertificateRequest("CN=issued.example", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(365));
            var pem = made.ExportCertificatePem();
            var parsed = CertificateUtil.ParseFromPem(pem);
            var request = Db.CertificateRequests.Single(r => r.Id == csrId);
            var cert = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(parsed.SerialNumber), SubjectDN = "CN=issued.example",
                Issuer = "CN=issued.example", Pem = pem, NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddDays(365),
                SigningProfileId = request.SigningProfileId, CertProfileId = request.CertProfileId,
            };
            Db.Certificates.Add(cert);
            request.Status = "Issued";
            request.IssuedCertificateId = cert.CertificateId;
            Db.SaveChanges();
            if (FailAfterIssuing)
                return Task.FromException<IssuanceResult>(new InvalidOperationException("A step after signing failed."));
            return Task.FromResult(new IssuanceResult(pem));
        }
    }

    /// <summary>A signer that reports itself unlocked.</summary>
    public class UnlockedSigner : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(ISigningService.HealthAsync)
                ? Task.FromResult(new SignerHealth(true, 1, SignerHealth.SoftwareBackend))
                : throw new NotSupportedException(targetMethod.Name);
    }

    /// <summary>A signer that reports itself locked.</summary>
    public class LockedSigner : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(ISigningService.HealthAsync)
                ? Task.FromResult(new SignerHealth(false, 0, SignerHealth.SoftwareBackend))
                : throw new NotSupportedException(targetMethod.Name);
    }

    /// <summary>An audit service that cannot write the entry of one person requesting and issuing.</summary>
    public class AuditFailingOnRequesterIssue : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => (string)args![0]! == AuditActionType.CsrIssuedByRequester
                ? Task.FromException(new InvalidOperationException("The audit store is unavailable."))
                : Task.CompletedTask;
    }

    /// <summary>A request service whose upload answers a given row's id and stores nothing: a wrong row handed to issuance.</summary>
    public class CsrServiceAnswering : DispatchProxy
    {
        public Guid Answer { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(ICsrService.UploadCsrForIdAsync)
                ? Task.FromResult(Answer)
                : throw new NotSupportedException(targetMethod.Name);
    }

    /// <summary>
    /// A reissue service that stores the request a reissue held for approval stores, records what
    /// it was asked, and issues a replacement through <see cref="Issue"/>, recording whether it was
    /// asked to revoke the certificate replaced.
    /// </summary>
    public class HoldingReissue : DispatchProxy
    {
        public ModularCA.Database.ModularCADbContext Db { get; set; } = null!;
        public List<ReissueByHand> Calls { get; } = new();
        public ICertificateIssuanceService? Issue { get; set; }
        public List<(Guid CsrId, bool RevokeReplaced, RevocationActor? Actor)> Replacements { get; } = new();

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(ICertificateReissueService.IssueReplacementAsync))
            {
                Replacements.Add(((Guid)args![0]!, (bool)args[4]!, (RevocationActor?)args[5]));
                return Issue!.IssueCertificateAsync((Guid)args[0]!, (DateTime?)args[1], (DateTime?)args[2], (ValidityCeilingEnforcement)args[3]!, default);
            }
            if (targetMethod.Name != nameof(ICertificateReissueService.ReissueByHandAsync))
                throw new NotSupportedException(targetMethod.Name);
            var reissue = (ReissueByHand)args![0]!;
            Calls.Add(reissue);
            var original = Db.CertificateRequests.AsNoTracking().Single(r => r.IssuedCertificateId == reissue.CertificateId);
            var held = new CertRequestEntity
            {
                Id = Guid.NewGuid(), Subject = original.Subject, SubjectAlternativeNames = original.SubjectAlternativeNames, CSR = original.CSR,
                KeyAlgorithm = original.KeyAlgorithm, KeySize = original.KeySize, SignatureAlgorithm = original.SignatureAlgorithm,
                CertProfileId = original.CertProfileId, SigningProfileId = original.SigningProfileId, RequestProfileId = original.RequestProfileId,
                Status = "PendingApproval", SubmittedAt = DateTime.UtcNow, RequestorUserId = reissue.RequesterUserId,
                RenewalOfCertificateId = reissue.CertificateId,
            };
            Db.CertificateRequests.Add(held);
            Db.SaveChanges();
            return Task.FromResult(new ReissueOutcome(null, null, null, [], HeldForApprovalRequestId: held.Id));
        }
    }

    private sealed record Setup(World W, FakeIssuance Issuance, RecordingAuditService Audit, Guid CertProfile, Guid Requester);

    private static Setup Seed(bool requireApproval = false)
    {
        var w = new World();
        var certProfile = new CertProfileEntity
        {
            Id = Guid.NewGuid(), Name = "lab-leaf", SpaceId = w.A.SpaceId, KeyUsages = "[]", ExtendedKeyUsages = "[]",
            AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]",
        };
        w.Db.CertProfiles.Add(certProfile);
        var requestProfile = w.Db.RequestProfiles.Single(p => p.Id == w.A.RequestProfile);
        requestProfile.DefaultCertProfileId = certProfile.Id;
        requestProfile.RequireApproval = requireApproval;
        requestProfile.SubjectDnRules = "[{\"field\":\"CN\",\"requirement\":\"Required\"}]";
        requestProfile.SanRules = "{\"allowedTypes\":[\"DNS\"],\"required\":false,\"rules\":{}}";
        w.Db.SaveChanges();
        var requester = w.User("space-requester", w.Group("space-a-requester", w.A.SpaceId, null, Capabilities.RequesterTemplate));

        var issuance = DispatchProxy.Create<ICertificateIssuanceService, FakeIssuance>();
        var fake = (FakeIssuance)(object)issuance;
        fake.Db = w.Db;
        var audit = new RecordingAuditService();
        w.Services[typeof(ICertificateIssuanceService)] = issuance;
        w.Services[typeof(ISigningService)] = DispatchProxy.Create<ISigningService, UnlockedSigner>();
        w.Services[typeof(IAuditService)] = audit;
        w.Services[typeof(IDataProtectionProvider)] = new EphemeralDataProtectionProvider();
        return new Setup(w, fake, audit, certProfile.Id, requester);
    }

    private static string CsrPem()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=host.example", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
    }

    private static Call Upload(Setup s, bool issue) => issue
        ? Send("POST", "Admin.AdminCertSignRequestController", "UploadCsrRequest", "/api/v1/admin/requests/upload",
            ("request", UploadBody(s)), ("issue", true))
        : Send("POST", "Admin.AdminCertSignRequestController", "UploadCsrRequest", "/api/v1/admin/requests/upload",
            ("request", UploadBody(s)));

    private static UploadCsrRequest UploadBody(Setup s) => new()
    {
        Pem = CsrPem(), CertificateProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile, RequestProfileId = s.W.A.RequestProfile,
    };

    private static Call ServerKey(Setup s, string commonName = "host.example") => Send("POST", "Admin.AdminIssuanceController", "IssueWithServerKey", "/api/v1/admin/certificates/issue-with-key",
        ("req", new IssueWithKeyRequest
        {
            Subject = new() { ["CN"] = commonName }, KeyAlgorithm = "ECDSA", KeySize = "P-256",
            CertProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile, RequestProfileId = s.W.A.RequestProfile,
        }), ("issue", true));

    /// <summary>Whether the action's <c>RequireCaCapability</c> filter lets <paramref name="user"/> through to <paramref name="call"/>.</summary>
    private static async Task<bool> FilterAllowsAsync(World w, Guid user, Call call)
    {
        var claims = new List<Claim> { new("sub", user.ToString()), new(ClaimTypes.NameIdentifier, user.ToString()) };
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")) };
        http.Request.Method = "POST";
        var accessor = new HttpContextAccessor { HttpContext = http };
        var services = new Resolver(w.Db, w.Cache);
        services.Add(typeof(ICaGroupAuthorizationService), new CaGroupAuthorizationService(
            w.Db, NullLogger<CaGroupAuthorizationService>.Instance, null, accessor, new AccessBadgeContext(w.Db, accessor)));
        http.RequestServices = services;
        var method = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1." + call.Controller).GetMethod(call.Action)!;
        var filter = Assert.Single(method.GetCustomAttributes(true).OfType<ActionFilterAttribute>(), a => a.GetType().Name == "RequireCaCapabilityAttribute");
        var arguments = call.Args.ToDictionary(a => a.Key, a => a.Value);
        var executing = new ActionExecutingContext(new ActionContext(http, new RouteData(), new ActionDescriptor()), [], arguments, new object());
        var reached = false;
        await filter.OnActionExecutionAsync(executing, () =>
        {
            reached = true;
            return Task.FromResult(new ActionExecutedContext(executing, [], new object()));
        });
        return reached;
    }

    private static List<CertRequestEntity> Requests(Setup s) => s.W.Db.CertificateRequests.Where(r => r.CertProfileId == s.CertProfile).ToList();

    /// <summary>A waiting request on space B's CA, where the space-A operator may not issue, made by <paramref name="requestor"/>.</summary>
    private static CertRequestEntity OnOtherCa(Setup s, Guid requestor, string csr, DateTime submittedAt)
    {
        var r = new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = "CN=host.example", SubjectAlternativeNames = "[]", CSR = csr, KeyAlgorithm = "ECDSA", KeySize = "P-256",
            SignatureAlgorithm = "SHA256withECDSA", CertProfileId = s.CertProfile, SigningProfileId = s.W.B.SigningProfile,
            RequestProfileId = s.W.A.RequestProfile, Status = "Pending", SubmittedAt = submittedAt, RequestorUserId = requestor,
        };
        s.W.Db.CertificateRequests.Add(r);
        s.W.Db.SaveChanges();
        return r;
    }

    /// <summary>
    /// The one-step upload issues exactly the row it stored. Another waiting request for the same
    /// CSR by the same person, on a CA the caller may not issue on and submitted later, is left as it was.
    /// </summary>
    [Fact]
    public async Task A_one_step_upload_issues_the_row_it_stored_and_not_another_for_the_same_csr()
    {
        var s = Seed();
        var operatorId = s.W.Users["space operator"];
        var csr = CsrPem();
        var other = OnOtherCa(s, operatorId, csr, DateTime.UtcNow.AddMinutes(5));
        var body = UploadBody(s);
        body.Pem = csr;

        var (status, _) = await SendAsync(s.W, operatorId, Send("POST", "Admin.AdminCertSignRequestController", "UploadCsrRequest", "/api/v1/admin/requests/upload",
            ("request", body), ("issue", true)));

        Assert.Equal(200, status);
        var stored = Assert.Single(Requests(s), r => r.Id != other.Id);
        Assert.Equal(s.W.A.SigningProfile, stored.SigningProfileId);
        Assert.Equal("Issued", stored.Status);
        Assert.Equal(stored.Id, Assert.Single(s.Issuance.Calls).CsrId);
        var untouched = s.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == other.Id);
        Assert.Equal("Pending", untouched.Status);
        Assert.Null(untouched.IssuedCertificateId);
    }

    /// <summary>
    /// Should a one-step submission ever be handed a row it did not store, the row as stored is
    /// checked again before anything is signed: one on a CA the caller may not issue on is refused,
    /// not issued, and not withdrawn.
    /// </summary>
    [Fact]
    public async Task A_one_step_submission_handed_a_row_on_another_ca_issues_nothing_and_leaves_it_alone()
    {
        var s = Seed();
        var operatorId = s.W.Users["space operator"];
        foreach (var requestor in new[] { operatorId, s.Requester })
        {
            var other = OnOtherCa(s, requestor, CsrPem(), DateTime.UtcNow);
            var csrs = DispatchProxy.Create<ICsrService, CsrServiceAnswering>();
            ((CsrServiceAnswering)(object)csrs).Answer = other.Id;
            s.W.Services[typeof(ICsrService)] = csrs;

            var (status, body) = await SendAsync(s.W, operatorId, Upload(s, issue: true));

            Assert.Equal(403, status);
            Assert.Contains("nothing was issued", body);
            Assert.Equal("Pending", s.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == other.Id).Status);
        }
        Assert.Empty(s.Issuance.Calls);
    }

    /// <summary>
    /// A certificate issued in one step is answered as issued when a step after its issuance fails:
    /// the audit entry that cannot be written, or a failure the issuance itself throws after signing.
    /// </summary>
    [Fact]
    public async Task A_failure_after_the_certificate_is_issued_is_not_answered_as_an_error()
    {
        var s = Seed();
        var operatorId = s.W.Users["space operator"];
        s.W.Services[typeof(IAuditService)] = DispatchProxy.Create<IAuditService, AuditFailingOnRequesterIssue>();

        var (status, body) = await SendAsync(s.W, operatorId, Upload(s, issue: true));
        Assert.Equal(200, status);
        Assert.Contains("\"certificateIssued\":true", body);

        s.Issuance.FailAfterIssuing = true;
        (status, body) = await SendAsync(s.W, operatorId, Upload(s, issue: true));
        Assert.Equal(200, status);
        Assert.Contains("\"certificateIssued\":true", body);
        Assert.Contains("a step after its issuance failed", body);

        Assert.All(Requests(s), r => Assert.Equal("Issued", r.Status));
    }

    /// <summary>With the signer locked, neither one-step route generates a key, stores a request or issues.</summary>
    [Fact]
    public async Task A_locked_signer_refuses_both_one_step_routes_before_anything_is_stored()
    {
        var s = Seed();
        s.W.Services[typeof(ISigningService)] = DispatchProxy.Create<ISigningService, LockedSigner>();

        foreach (var call in new[] { Upload(s, issue: true), ServerKey(s) })
            Assert.Equal(503, (await SendAsync(s.W, s.W.Users["space operator"], call)).Status);

        Assert.Empty(Requests(s));
        Assert.Empty(s.Issuance.Calls);
    }

    /// <summary>
    /// A request no person made (a protocol's, cert-manager's, the integration API's: no requester
    /// and no request profile) is not held for approval when a request profile that requires
    /// approval uses its certificate profile: issuance takes it, and the lists do not offer it for
    /// approval.
    /// </summary>
    [Fact]
    public async Task A_request_no_person_made_under_no_request_profile_is_not_held_for_approval()
    {
        var s = Seed();
        s.W.Db.RequestProfiles.Add(new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "strict", RequireApproval = true, CertificateAuthorityId = s.W.A.CaId, DefaultCertProfileId = s.CertProfile,
        });
        var unattended = new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = "CN=x", SubjectAlternativeNames = "[]", CSR = "stub", KeyAlgorithm = "ECDSA", KeySize = "P-256",
            SignatureAlgorithm = "SHA256withECDSA", CertProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile,
            RequestProfileId = null, Status = "Pending", SubmittedAt = DateTime.UtcNow, RequestorUserId = null,
        };
        s.W.Db.CertificateRequests.Add(unattended);
        s.W.Db.SaveChanges();
        var enforcement = new RequestProfileEnforcement(s.W.Db, new ProfileResolutionService(s.W.Db, NullLogger<ProfileResolutionService>.Instance));

        await enforcement.EnsureApprovedAsync(unattended);
        var list = await new CsrService(s.W.Db, new HeldKeyService(s.W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService())).GetPendingRequests();
        Assert.False(list.Single(d => d.RequestId == unattended.Id).RequiresApproval);
    }

    /// <summary>
    /// A request made by hand under no request profile (a renewal of a certificate whose request
    /// had none, say) waits for an approver when a request profile that, with inheritance applied,
    /// requires approval designates its certificate profile, as its default or among those it
    /// allows: it is stored as <c>PendingApproval</c>, which issuance does not take until it is
    /// approved.
    /// </summary>
    [Fact]
    public async Task A_request_made_by_hand_under_no_request_profile_waits_where_an_approval_profile_designates_its_certificate_profile()
    {
        var s = Seed();
        var enforcement = new RequestProfileEnforcement(s.W.Db, new ProfileResolutionService(s.W.Db, NullLogger<ProfileResolutionService>.Instance));
        Assert.Equal("Pending", await enforcement.InitialStatusByHandAsync(null, s.CertProfile));

        // The child's own row says no approval and the parent names no certificate profile: only
        // the resolved child, which inherits approval and allows the profile, needs it.
        var parent = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "parent", RequireApproval = true, CertificateAuthorityId = s.W.A.CaId };
        var child = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "child", RequireApproval = false, CertificateAuthorityId = s.W.A.CaId,
            InheritsFromId = parent.Id, InheritanceEnabled = true, AllowedCertProfileIds = $"[\"{s.CertProfile}\"]",
        };
        s.W.Db.RequestProfiles.AddRange(parent, child);
        s.W.Db.SaveChanges();
        Assert.Equal("PendingApproval", await enforcement.InitialStatusByHandAsync(null, s.CertProfile));

        var cert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0A1B2C3D4E5F0101", SubjectDN = "CN=host.example", Issuer = "CN=a root",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1),
            IssuerCertificateId = s.W.A.CaCertId, SigningProfileId = s.W.A.SigningProfile, CertProfileId = s.CertProfile,
        };
        s.W.Db.Certificates.Add(cert);
        s.W.Db.CertificateRequests.Add(new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = "CN=host.example", SubjectAlternativeNames = "[]", CSR = CsrPem(), KeyAlgorithm = "ECDSA", KeySize = "P-256",
            SignatureAlgorithm = "SHA256withECDSA", CertProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile,
            RequestProfileId = null, Status = "Issued", SubmittedAt = DateTime.UtcNow.AddDays(-1), IssuedCertificateId = cert.CertificateId,
        });
        s.W.Db.SaveChanges();

        var (status, body) = await SendAsync(s.W, s.W.Users["space admin"], Send("POST", "Admin.AdminCertificateController", "RenewCertificate",
            $"/api/v1/admin/certificates/{cert.SerialNumber}/renew", ("serial", cert.SerialNumber)));

        Assert.True(status == 200, body);
        var renewal = Assert.Single(s.W.Db.CertificateRequests.Where(r => r.RenewalOfCertificateId == cert.CertificateId));
        Assert.Null(renewal.RequestProfileId);
        Assert.Equal("PendingApproval", renewal.Status);
    }

    /// <summary>
    /// A request made by hand under a request profile EST uses waits for an approver other than
    /// the requester although the profile requires no approval, since EST's own check is skipped:
    /// it is stored as <c>PendingApproval</c>, it cannot be issued in one step by either route, and
    /// the request-profile list says so. Whether EST is switched on makes no difference.
    /// </summary>
    [Fact]
    public async Task A_request_made_by_hand_under_a_profile_est_uses_waits_for_an_approver()
    {
        var s = Seed();
        s.W.Db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
        {
            CaId = s.W.A.CaId, Protocol = "EST", IsEnabled = false,
            RequestProfileId = s.W.A.RequestProfile, SigningProfileId = s.W.A.SigningProfile, CertProfileId = s.CertProfile,
        });
        s.W.Db.SaveChanges();
        var operatorId = s.W.Users["space operator"];

        foreach (var call in new[] { Upload(s, issue: true), ServerKey(s) })
        {
            var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => SendAsync(s.W, operatorId, call));
            Assert.Equal(ErrorCodes.RequestProfileRefused, refused.Code);
            Assert.Contains("made by hand", refused.Message);
        }
        Assert.Empty(Requests(s));
        Assert.Empty(s.Issuance.Calls);

        var (status, _) = await SendAsync(s.W, operatorId, Upload(s, issue: false));
        Assert.Equal(200, status);
        Assert.Equal("PendingApproval", Assert.Single(Requests(s)).Status);

        var (listed, body) = await SendAsync(s.W, operatorId, Send("GET", "Admin.AdminRequestProfileController", "GetAll", "/api/v1/admin/request-profiles"));
        Assert.Equal(200, listed);
        var profile = JsonDocument.Parse(body).RootElement.EnumerateArray().Single(e => e.GetProperty("Id").GetGuid() == s.W.A.RequestProfile);
        Assert.False(profile.GetProperty("RequireApproval").GetBoolean());
        Assert.True(profile.GetProperty("RequiresApprovalByHand").GetBoolean());
    }

    /// <summary>
    /// A request profile only ACME uses (the generic Web TLS) needs no approver by hand either: an
    /// operator issues under it in one step.
    /// </summary>
    [Fact]
    public async Task A_profile_only_acme_uses_is_issued_in_one_step_by_hand()
    {
        var s = Seed();
        s.W.Db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
        {
            CaId = s.W.A.CaId, Protocol = "ACME", IsEnabled = true,
            RequestProfileId = s.W.A.RequestProfile, SigningProfileId = s.W.A.SigningProfile, CertProfileId = s.CertProfile,
        });
        s.W.Db.SaveChanges();

        var (status, body) = await SendAsync(s.W, s.W.Users["space operator"], Upload(s, issue: true));

        Assert.Equal(200, status);
        Assert.Contains("\"certificateIssued\":true", body);
        Assert.Equal("Issued", Assert.Single(Requests(s)).Status);
    }

    /// <summary>Names <paramref name="requestProfile"/> in a CA's EST configuration, switched off.</summary>
    private static void NameForEst(Setup s, Guid requestProfile)
    {
        s.W.Db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
        {
            CaId = s.W.A.CaId, Protocol = "EST", IsEnabled = false,
            RequestProfileId = requestProfile, SigningProfileId = s.W.A.SigningProfile, CertProfileId = s.CertProfile,
        });
        s.W.Db.SaveChanges();
    }

    private static RequestProfileEnforcement Enforcement(Setup s)
        => new(s.W.Db, new ProfileResolutionService(s.W.Db, NullLogger<ProfileResolutionService>.Instance));

    /// <summary>A certificate under the setup's certificate profile whose own request named no request profile.</summary>
    private static CertificateEntity ProfilelessCertificate(Setup s, string serial)
    {
        var cert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = serial, SubjectDN = "CN=host.example", Issuer = "CN=a root",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1),
            IssuerCertificateId = s.W.A.CaCertId, SigningProfileId = s.W.A.SigningProfile, CertProfileId = s.CertProfile,
        };
        s.W.Db.Certificates.Add(cert);
        s.W.Db.CertificateRequests.Add(new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = "CN=host.example", SubjectAlternativeNames = "[]", CSR = CsrPem(), KeyAlgorithm = "ECDSA", KeySize = "P-256",
            SignatureAlgorithm = "SHA256withECDSA", CertProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile,
            RequestProfileId = null, Status = "Issued", SubmittedAt = DateTime.UtcNow.AddDays(-1), IssuedCertificateId = cert.CertificateId,
        });
        s.W.Db.SaveChanges();
        return cert;
    }

    /// <summary>
    /// cert-manager names its own certificate profile and issues with no approval step, so a
    /// certificate profile that a request profile requiring approval designates is refused with
    /// 400 and MCA-CFG-022 before any row is written, and audited. Here the profile is designated
    /// only among those a child allows, and only the resolved child requires approval.
    /// </summary>
    [Fact]
    public async Task Cert_manager_is_refused_a_certificate_profile_behind_an_approval_and_nothing_is_written()
    {
        var s = Seed();
        var parent = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "signing-parent", RequireApproval = true };
        var child = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "signing-child", RequireApproval = false, InheritsFromId = parent.Id, InheritanceEnabled = true,
            AllowedCertProfileIds = $"[\"{s.CertProfile}\"]",
        };
        s.W.Db.RequestProfiles.AddRange(parent, child);
        s.W.Db.SaveChanges();
        var body = Activator.CreateInstance(ApiAssembly.Instance.GetType("ModularCA.API.Controllers.v1.Integration.CertManagerSignRequest", throwOnError: true)!)!;
        body.GetType().GetProperty("Csr")!.SetValue(body, CsrPem());
        body.GetType().GetProperty("ProfileId")!.SetValue(body, (Guid?)s.CertProfile);

        var (status, answer) = await SendAsync(s.W, s.W.Users["space operator"],
            Send("POST", "Integration.CertManagerController", "Sign", "/api/v1/integration/cert-manager/sign", ("request", body)), skipPolicy: true);

        Assert.Equal(400, status);
        Assert.Contains(ErrorCodes.RequestProfileRefused, answer);
        Assert.Empty(Requests(s));
        Assert.Empty(s.Issuance.Calls);
        Assert.Contains(s.Audit.Failed, f => f.Action == AuditActionType.CertManagerSignFailed);
    }

    /// <summary>
    /// A request made by hand under a child of the profile EST names waits for an approver, as
    /// one under the named profile does, and so does one under the parent of a CA-scoped child
    /// that EST names: inheritance does not take a profile out of the rule.
    /// </summary>
    [Fact]
    public async Task A_parent_or_a_child_of_the_profile_est_names_waits_for_an_approver_by_hand()
    {
        var s = Seed();
        var childOfNamed = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "est-child", InheritsFromId = s.W.A.RequestProfile, InheritanceEnabled = true, CertificateAuthorityId = s.W.A.CaId,
        };
        var parent = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "base" };
        var namedChild = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "ca-child", InheritsFromId = parent.Id, InheritanceEnabled = true, CertificateAuthorityId = s.W.A.CaId,
        };
        var unrelated = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "unrelated" };
        s.W.Db.RequestProfiles.AddRange(childOfNamed, parent, namedChild, unrelated);
        s.W.Db.SaveChanges();
        NameForEst(s, s.W.A.RequestProfile);
        NameForEst(s, namedChild.Id);
        var enforcement = Enforcement(s);

        Assert.True(await enforcement.ByHandNeedsApprovalAsync(childOfNamed.Id, s.CertProfile));
        Assert.True(await enforcement.ByHandNeedsApprovalAsync(parent.Id, s.CertProfile));
        Assert.False(await enforcement.ByHandNeedsApprovalAsync(unrelated.Id, s.CertProfile));
    }

    /// <summary>
    /// A request made by hand that was stored <c>Pending</c> before the rule applied to it (EST
    /// was pointed at its request profile afterwards) cannot be issued by its own requester; another
    /// operator may still issue it.
    /// </summary>
    [Fact]
    public async Task A_requester_cannot_issue_their_own_request_stored_before_the_rule_applied()
    {
        var s = Seed();
        var operatorId = s.W.Users["space operator"];
        var stale = new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = "CN=host.example", SubjectAlternativeNames = "[]", CSR = CsrPem(), KeyAlgorithm = "ECDSA", KeySize = "P-256",
            SignatureAlgorithm = "SHA256withECDSA", CertProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile,
            RequestProfileId = s.W.A.RequestProfile, Status = "Pending", SubmittedAt = DateTime.UtcNow, RequestorUserId = operatorId,
        };
        s.W.Db.CertificateRequests.Add(stale);
        s.W.Db.SaveChanges();
        NameForEst(s, s.W.A.RequestProfile);
        Call Issue() => Send("POST", "Admin.AdminIssuanceController", "IssueCertificate", "/api/v1/admin/certificates/issue",
            ("req", new IssueCertificateRequest { CsrId = stale.Id }));

        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => SendAsync(s.W, operatorId, Issue()));
        Assert.Equal(ErrorCodes.RequestProfileRefused, refused.Code);
        Assert.Empty(s.Issuance.Calls);

        Assert.Equal(200, (await SendAsync(s.W, s.W.Users["space admin"], Issue())).Status);
        Assert.Single(s.Issuance.Calls);
    }

    /// <summary>
    /// A reissue whose new names need an approver is answered with 202 naming the request stored
    /// in its place, audited, and made by the operator who asked, who cannot approve it; another
    /// person with the approve right can.
    /// </summary>
    [Fact]
    public async Task A_reissue_held_for_approval_answers_202_and_its_requester_cannot_approve_it()
    {
        var s = Seed(requireApproval: true);
        var operatorId = s.W.Users["space operator"];
        var cert = ProfilelessCertificate(s, "0A1B2C3D4E5F0303");
        var reissue = DispatchProxy.Create<ICertificateReissueService, HoldingReissue>();
        var holding = (HoldingReissue)(object)reissue;
        holding.Db = s.W.Db;
        s.W.Services[typeof(ICertificateReissueService)] = reissue;
        await Microsoft.Extensions.Caching.Distributed.DistributedCacheExtensions.SetStringAsync(
            s.W.Cache, $"mfa-stepup:{operatorId}:{StepUpOps.ReissueCert}:{cert.CertificateId}", "totp:123456");

        var (status, body) = await SendAsync(s.W, operatorId, Send("POST", "Admin.AdminIssuanceController", "ReissueCertId",
            $"/api/v1/admin/certificates/{cert.CertificateId}/reissue", ("certId", cert.CertificateId),
            ("request", new ReissueCertificateRequestByCertId { NewSubjectDn = "CN=renamed.example" }), ("mfaToken", "123456")));

        Assert.True(status == 202, body);
        using var answer = JsonDocument.Parse(body);
        Assert.True(answer.RootElement.GetProperty("awaitsApproval").GetBoolean());
        Assert.Equal("PendingApproval", answer.RootElement.GetProperty("status").GetString());
        Assert.Equal(cert.CertificateId, answer.RootElement.GetProperty("replacesCertificateId").GetGuid());
        var heldId = answer.RootElement.GetProperty("requestId").GetGuid();
        Assert.Equal(operatorId, Assert.Single(holding.Calls).RequesterUserId);
        Assert.Contains(s.Audit.Entries, e => e.Action == AuditActionType.CertificateReissueAwaitingApproval && e.TargetId == heldId.ToString());
        Assert.DoesNotContain(s.Audit.Entries, e => e.Action == AuditActionType.CertificateReissued);
        Assert.False(s.W.Db.Certificates.AsNoTracking().Single(c => c.CertificateId == cert.CertificateId).Revoked);

        Call Approve() => Send("POST", "Admin.AdminCertSignRequestController", "Approve", $"/api/v1/admin/requests/{heldId}/approve",
            ("id", heldId), ("request", Activator.CreateInstance(ApiAssembly.Instance.GetType("ModularCA.API.Controllers.v1.Admin.ApproveCsrRequest", throwOnError: true)!)));
        var (refusedStatus, refusedBody) = await SendAsync(s.W, operatorId, Approve());
        Assert.Equal(400, refusedStatus);
        Assert.Contains("cannot approve your own", refusedBody);
        Assert.Equal("PendingApproval", s.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == heldId).Status);

        var (approvedStatus, approvedBody) = await SendAsync(s.W, s.W.Users["space admin"], Approve());
        Assert.True(approvedStatus == 200, approvedBody);
        Assert.Equal("Approved", s.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == heldId).Status);
    }

    /// <summary>
    /// The Issue route hands a request that replaces a certificate to the reissue service with the
    /// caller's choice, revoking by default; kept valid, the choice is audited against the kept
    /// certificate. For a request that replaces nothing the choice is ignored: it is issued as any
    /// other request is, and nothing is audited as kept.
    /// </summary>
    [Fact]
    public async Task Issuing_a_replacement_passes_the_choice_and_a_request_replacing_nothing_ignores_it()
    {
        var s = Seed(requireApproval: true);
        var admin = s.W.Users["space admin"];
        var cert = ProfilelessCertificate(s, "0A1B2C3D4E5F0404");
        var reissue = DispatchProxy.Create<ICertificateReissueService, HoldingReissue>();
        var holding = (HoldingReissue)(object)reissue;
        holding.Db = s.W.Db;
        holding.Issue = (ICertificateIssuanceService)s.W.Services[typeof(ICertificateIssuanceService)];
        s.W.Services[typeof(ICertificateReissueService)] = reissue;
        CertRequestEntity Approved(Guid? supersedes)
        {
            var row = new CertRequestEntity
            {
                Id = Guid.NewGuid(), Subject = "CN=renamed.example", SubjectAlternativeNames = "[]", CSR = CsrPem(), KeyAlgorithm = "ECDSA", KeySize = "P-256",
                SignatureAlgorithm = "SHA256withECDSA", CertProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile,
                RequestProfileId = s.W.A.RequestProfile, Status = "Approved", ApprovalCount = 1, SubmittedAt = DateTime.UtcNow,
                RequestorUserId = s.W.Users["space operator"], RenewalOfCertificateId = cert.CertificateId, SupersedesCertificateId = supersedes,
            };
            s.W.Db.CertificateRequests.Add(row);
            s.W.Db.SaveChanges();
            return row;
        }
        Call Issue(Guid csrId, bool? revoke) => Send("POST", "Admin.AdminIssuanceController", "IssueCertificate", "/api/v1/admin/certificates/issue",
            ("req", new IssueCertificateRequest { CsrId = csrId, RevokeReplaced = revoke }));

        var kept = Approved(cert.CertificateId);
        var (keptStatus, keptBody) = await SendAsync(s.W, admin, Issue(kept.Id, false));
        Assert.True(keptStatus == 200, keptBody);
        var (keptId, keptRevoke, keptActor) = Assert.Single(holding.Replacements);
        Assert.Equal(kept.Id, keptId);
        Assert.False(keptRevoke);
        Assert.Equal(admin, keptActor!.UserId);
        Assert.Contains(s.Audit.Entries, e => e.Action == AuditActionType.ReplacedCertificateKeptValid && e.TargetId == cert.SerialNumber);

        // Left out, the certificate replaced is revoked.
        var revoked = Approved(cert.CertificateId);
        Assert.Equal(200, (await SendAsync(s.W, admin, Issue(revoked.Id, null))).Status);
        Assert.True(holding.Replacements[1].RevokeReplaced);
        Assert.Equal(revoked.Id, holding.Replacements[1].CsrId);

        // A request that replaces nothing is issued as any other is, whatever the flag says.
        var plain = Approved(null);
        var auditsBefore = s.Audit.Entries.Count(e => e.Action == AuditActionType.ReplacedCertificateKeptValid);
        Assert.Equal(200, (await SendAsync(s.W, admin, Issue(plain.Id, false))).Status);
        Assert.Equal(2, holding.Replacements.Count);
        Assert.Contains(s.Issuance.Calls, c => c.CsrId == plain.Id);
        Assert.Equal(auditsBefore, s.Audit.Entries.Count(e => e.Action == AuditActionType.ReplacedCertificateKeptValid));
    }

    /// <summary>
    /// A renewal made by hand of a certificate whose request had no request profile waits for an
    /// approver when a request profile EST uses designates its certificate profile, though that
    /// profile requires no approval itself.
    /// </summary>
    [Fact]
    public async Task A_profileless_renewal_by_hand_waits_where_a_protocol_used_profile_designates_its_certificate_profile()
    {
        var s = Seed();
        var cert = ProfilelessCertificate(s, "0A1B2C3D4E5F0202");
        Assert.Equal("Pending", await Enforcement(s).InitialStatusByHandAsync(null, s.CertProfile));
        NameForEst(s, s.W.A.RequestProfile);

        var (status, body) = await SendAsync(s.W, s.W.Users["space admin"], Send("POST", "Admin.AdminCertificateController", "RenewCertificate",
            $"/api/v1/admin/certificates/{cert.SerialNumber}/renew", ("serial", cert.SerialNumber)));

        Assert.True(status == 200, body);
        Assert.Equal("PendingApproval", Assert.Single(s.W.Db.CertificateRequests.Where(r => r.RenewalOfCertificateId == cert.CertificateId)).Status);
    }

    [Fact]
    public async Task An_operator_submits_and_issues_in_one_step_under_a_profile_that_needs_no_approval()
    {
        var s = Seed();
        var operatorId = s.W.Users["space operator"];

        var (status, body) = await SendAsync(s.W, operatorId, Upload(s, issue: true));

        Assert.Equal(200, status);
        using var answer = JsonDocument.Parse(body);
        Assert.True(answer.RootElement.GetProperty("certificateIssued").GetBoolean());
        var request = Assert.Single(Requests(s));
        Assert.Equal("Issued", request.Status);
        Assert.Equal(request.IssuedCertificateId, answer.RootElement.GetProperty("certificateId").GetGuid());
        var call = Assert.Single(s.Issuance.Calls);
        Assert.Equal((request.Id, ValidityCeilingEnforcement.HonourSpacePolicy), call);
        Assert.Contains(s.Audit.Entries, e => e.Action == AuditActionType.CsrSubmitted);
        var issued = Assert.Single(s.Audit.Entries, e => e.Action == AuditActionType.CsrIssuedByRequester);
        Assert.Contains("\"OneStep\":true", JsonSerializer.Serialize(issued.Details));
        Assert.DoesNotContain(s.Audit.Entries, e => e.Action == AuditActionType.CertificateIssued);
    }

    [Fact]
    public async Task A_server_generated_key_is_issued_in_one_step_too()
    {
        var s = Seed();

        var (status, body) = await SendAsync(s.W, s.W.Users["space operator"], ServerKey(s));

        Assert.Equal(200, status);
        Assert.Contains("\"certificateIssued\":true", body);
        Assert.Equal("Issued", Assert.Single(Requests(s)).Status);
        Assert.Single(s.Audit.Entries, e => e.Action == AuditActionType.CsrIssuedByRequester);
    }

    /// <summary>
    /// A server-generated key's request stores its fields as issuance applies them, as text: the
    /// certificate carries the '\x' the checks read, not 'x'.
    /// </summary>
    [Fact]
    public async Task A_server_generated_keys_fields_are_stored_as_text()
    {
        var s = Seed();

        var (status, _) = await SendAsync(s.W, s.W.Users["space operator"], ServerKey(s, "\\x"));

        Assert.Equal(200, status);
        var row = Assert.Single(Requests(s));
        using var reader = new StringReader(row.CSR);
        var csr = (Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest)new Org.BouncyCastle.OpenSsl.PemReader(reader).ReadObject();
        var issued = CertificateIssuanceService.ApplySubjectOverrides(CertificateBuilderService.SubjectOf(csr, row), row.SubjectOverrides);
        Assert.Equal("\\x", Assert.Single(SubjectDnText.EncodedValues(issued)).Value);
    }

    [Fact]
    public async Task Without_the_flag_the_upload_stays_a_request()
    {
        var s = Seed();

        var (status, _) = await SendAsync(s.W, s.W.Users["space operator"], Upload(s, issue: false));

        Assert.Equal(200, status);
        Assert.Equal("Pending", Assert.Single(Requests(s)).Status);
        Assert.Empty(s.Issuance.Calls);
    }

    /// <summary>A profile that requires approval is refused one-step on both routes before anything is stored or issued.</summary>
    [Fact]
    public async Task A_profile_that_requires_approval_is_refused_before_anything_is_stored()
    {
        var s = Seed(requireApproval: true);
        var operatorId = s.W.Users["space operator"];

        foreach (var call in new[] { Upload(s, issue: true), ServerKey(s) })
        {
            var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => SendAsync(s.W, operatorId, call));
            Assert.Equal(ErrorCodes.RequestProfileRefused, refused.Code);
            Assert.Contains("needs approval", refused.Message);
        }

        Assert.Empty(Requests(s));
        Assert.Empty(s.Issuance.Calls);
    }

    /// <summary>
    /// A requester reaches neither one-step route (the issuing right on the CA is required), and a
    /// self-service submission stays a request even for an operator under a profile that needs no approval.
    /// </summary>
    [Fact]
    public async Task A_requester_cannot_issue_and_self_service_stays_a_request()
    {
        var s = Seed();

        foreach (var call in new[] { Upload(s, issue: true), ServerKey(s) })
        {
            // The route's filter asks for the issuing right on the CA; the action's own fence refuses too.
            Assert.False(await FilterAllowsAsync(s.W, s.Requester, call));
            Assert.True(await FilterAllowsAsync(s.W, s.W.Users["space operator"], call));
            Assert.Equal(404, (await SendAsync(s.W, s.Requester, call)).Status);
        }
        Assert.Empty(Requests(s));

        foreach (var user in new[] { s.Requester, s.W.Users["space operator"] })
        {
            var (status, _) = await SendAsync(s.W, user, Send("POST", "User.UserCertSignRequestController", "UploadCsrRequest", "/api/v1/user/requests/upload",
                ("request", UploadBody(s))));
            Assert.Equal(200, status);
        }
        Assert.All(Requests(s), r => Assert.Equal("Pending", r.Status));
        Assert.Empty(s.Issuance.Calls);
    }

    /// <summary>
    /// Every submission from the console, by an operator or in self-service, by CSR or with a key the
    /// server makes, writes one CsrSubmitted entry stamped with the CA it goes to and that CA's
    /// space, which is what lets that CA's and that space's auditors read it.
    /// </summary>
    [Fact]
    public async Task Every_console_submission_is_audited_in_the_scope_of_its_ca()
    {
        var s = Seed();
        var key = (IssueWithKeyRequest)ServerKey(s).Args.Single(a => a.Key == "req").Value!;
        var create = new CreateCsrRequest
        {
            SubjectName = "CN=host.example", KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            CertificateProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile, RequestProfileId = s.W.A.RequestProfile,
        };
        var calls = new (Guid User, Call Call)[]
        {
            (s.W.Users["space operator"], Upload(s, issue: false)),
            (s.W.Users["space operator"], Send("POST", "Admin.AdminIssuanceController", "IssueWithServerKey", "/api/v1/admin/certificates/issue-with-key", ("req", key))),
            (s.Requester, Send("POST", "User.UserCertSignRequestController", "UploadCsrRequest", "/api/v1/user/requests/upload", ("request", UploadBody(s)))),
            (s.Requester, Send("POST", "User.UserCertSignRequestController", "RequestWithServerKey", "/api/v1/user/requests/request-with-key", ("req", key))),
            (s.Requester, Send("POST", "User.UserCertSignRequestController", "Generate", "/api/v1/user/requests/generate", ("request", create))),
        };
        foreach (var (user, call) in calls)
        {
            s.Audit.Stamps.Clear();
            var before = Requests(s).Select(r => r.Id).ToList();

            var (status, body) = await SendAsync(s.W, user, call);

            Assert.True(status == 200, $"{call.Controller}.{call.Action}: {status} {body}");
            var stored = Assert.Single(Requests(s), r => !before.Contains(r.Id));
            var entry = Assert.Single(s.Audit.Stamps, e => e.Action == AuditActionType.CsrSubmitted);
            Assert.Equal((stored.Id.ToString(), (Guid?)s.W.A.CaId, (Guid?)s.W.A.SpaceId), (entry.TargetId, entry.CaId, entry.SpaceId));
        }
    }

    /// <summary>When the issuance fails, the request just stored is withdrawn and the failure surfaces.</summary>
    [Fact]
    public async Task A_failed_one_step_issuance_leaves_nothing_waiting()
    {
        var s = Seed();
        s.Issuance.Failure = new ConfigurationValidationException("The validity is past the space's ceiling.", ErrorCodes.ValidityExceedsSpaceCeiling);

        foreach (var call in new[] { Upload(s, issue: true), ServerKey(s) })
        {
            var failed = await Assert.ThrowsAsync<ConfigurationValidationException>(() => SendAsync(s.W, s.W.Users["space operator"], call));
            Assert.Contains("space's ceiling", failed.Message);
        }

        var requests = Requests(s);
        Assert.Equal(2, requests.Count);
        Assert.All(requests, r =>
        {
            Assert.Equal("Cancelled", r.Status);
            Assert.StartsWith("Withdrawn:", r.RejectionReason);
            Assert.Null(r.HeldPrivateKey);
        });
    }

    /// <summary>The issue route audits its own request apart from someone else's.</summary>
    [Fact]
    public async Task Issuing_from_the_requests_page_audits_one_person_requesting_and_issuing_apart()
    {
        var s = Seed();
        var operatorId = s.W.Users["space operator"];
        CertRequestEntity Waiting(Guid requestor)
        {
            var r = new CertRequestEntity
            {
                Id = Guid.NewGuid(), Subject = "CN=host.example", SubjectAlternativeNames = "[]", CSR = CsrPem(), KeyAlgorithm = "ECDSA", KeySize = "P-256",
                SignatureAlgorithm = "SHA256withECDSA", CertProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile,
                RequestProfileId = s.W.A.RequestProfile, Status = "Pending", SubmittedAt = DateTime.UtcNow, RequestorUserId = requestor,
            };
            s.W.Db.CertificateRequests.Add(r);
            s.W.Db.SaveChanges();
            return r;
        }
        var own = Waiting(operatorId);
        var theirs = Waiting(s.Requester);

        foreach (var r in new[] { own, theirs })
            Assert.Equal(200, (await SendAsync(s.W, operatorId, Send("POST", "Admin.AdminIssuanceController", "IssueCertificate", "/api/v1/admin/certificates/issue",
                ("req", new IssueCertificateRequest { CsrId = r.Id })))).Status);

        Assert.Equal(own.Id.ToString(), JsonDocument.Parse(JsonSerializer.Serialize(
            Assert.Single(s.Audit.Entries, e => e.Action == AuditActionType.CsrIssuedByRequester).Details)).RootElement.GetProperty("CsrId").GetString());
        Assert.Equal(theirs.Id.ToString(), JsonDocument.Parse(JsonSerializer.Serialize(
            Assert.Single(s.Audit.Entries, e => e.Action == AuditActionType.CertificateIssued).Details)).RootElement.GetProperty("CsrId").GetString());
    }

    /// <summary>
    /// The request lists say whether a waiting request needs approval: a Pending request under a
    /// profile that requires none only waits to be issued; one waiting for approval, or Pending under
    /// a profile changed to require it, needs approval.
    /// </summary>
    [Fact]
    public async Task The_request_list_says_which_requests_need_approval()
    {
        var s = Seed();
        var strict = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "strict", RequireApproval = true, CertificateAuthorityId = s.W.A.CaId };
        s.W.Db.RequestProfiles.Add(strict);
        CertRequestEntity Row(string status, Guid profile) => new()
        {
            Id = Guid.NewGuid(), Subject = "CN=x", SubjectAlternativeNames = "[]", CSR = "stub", KeyAlgorithm = "ECDSA", KeySize = "P-256",
            SignatureAlgorithm = "SHA256withECDSA", CertProfileId = s.CertProfile, SigningProfileId = s.W.A.SigningProfile,
            RequestProfileId = profile, Status = status, SubmittedAt = DateTime.UtcNow, RequestorUserId = s.Requester,
        };
        var open = Row("Pending", s.W.A.RequestProfile);
        var awaiting = Row("PendingApproval", strict.Id);
        var changed = Row("Pending", strict.Id);
        var approved = Row("Approved", strict.Id);
        s.W.Db.CertificateRequests.AddRange(open, awaiting, changed, approved);
        s.W.Db.SaveChanges();

        var list = await new CsrService(s.W.Db, new HeldKeyService(s.W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService())).GetPendingRequests();
        bool Needs(CertRequestEntity r) => list.Single(d => d.RequestId == r.Id).RequiresApproval;

        Assert.False(Needs(open));
        Assert.True(Needs(awaiting));
        Assert.True(Needs(changed));
        Assert.False(Needs(approved));

        var (status, body) = await SendAsync(s.W, s.Requester, Send("GET", "User.UserCertSignRequestController", "GetMyRequests", "/api/v1/user/requests"));
        Assert.Equal(200, status);
        var mine = JsonDocument.Parse(body).RootElement.EnumerateArray().ToDictionary(e => e.GetProperty("Id").GetGuid(), e => e.GetProperty("RequiresApproval").GetBoolean());
        Assert.False(mine[open.Id]);
        Assert.True(mine[awaiting.Id]);
        Assert.True(mine[changed.Id]);
    }
}
