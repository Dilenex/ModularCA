using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// A certificate profile the system keeps for its own certificates (found by name, as the seeded
/// OCSP Responder profile is, or by its usage, as a profile listing time stamping is) cannot be
/// named by a certificate request a signed-in person makes, renews, reissues, approves or issues,
/// whoever they are: a CA's service certificates are issued from the CA's page, which keeps its
/// own path. An ordinary leaf profile is unaffected.
/// </summary>
public sealed class ServiceProfileRequestTests
{
    private const string OcspSigning = "1.3.6.1.5.5.7.3.9";
    private const string TimeStamping = "1.3.6.1.5.5.7.3.8";

    /// <summary>The two profiles, in space A so the profile.use checks before the gate pass: one found by name, one by its usage.</summary>
    private static (Guid Ocsp, Guid Tsa) SeedServiceProfiles(World w)
    {
        var ocsp = new CertProfileEntity { Id = Guid.NewGuid(), Name = SystemCertProfiles.OcspResponder, SpaceId = w.A.SpaceId, KeyUsages = "[\"Digital Signature\"]", ExtendedKeyUsages = $"[\"{OcspSigning}\"]" };
        var tsa = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Lab TSA", SpaceId = w.A.SpaceId, KeyUsages = "[\"Digital Signature\"]", ExtendedKeyUsages = $"[\"{TimeStamping}\"]" };
        w.Db.CertProfiles.AddRange(ocsp, tsa);
        w.Db.SaveChanges();
        return (ocsp.Id, tsa.Id);
    }

    /// <summary>What a call came to: its status and body, or the exception the API's error middleware would turn into a 400.</summary>
    private static async Task<string> Outcome(World w, Guid user, Call call)
    {
        try
        {
            var (status, body) = await SendAsync(w, user, call, skipPolicy: true);
            return $"{status} {body}";
        }
        catch (Exception ex)
        {
            return $"{ex.GetType().Name}: {ex.Message}";
        }
    }

    private static void AssertRefused(string outcome, string what)
        => Assert.True(outcome.Contains(nameof(ConfigurationValidationException)) && outcome.Contains(InfrastructureCertProfiles.NotByRequest),
            $"{what}: {outcome}");

    private static IEnumerable<(string Name, Call Call)> SubmissionPaths(World w, Guid certProfile) =>
    [
        ("admin generate", Send("POST", "Admin.AdminCertSignRequestController", "Generate", "/api/v1/admin/requests",
            ("request", new CreateCsrRequest { SubjectName = "CN=host.example.com", CertificateProfileId = certProfile, SigningProfileId = w.A.SigningProfile, RequestProfileId = w.A.RequestProfile, KeyAlgorithm = "ECDSA", KeySize = "P-256" }))),
        ("admin upload", Send("POST", "Admin.AdminCertSignRequestController", "UploadCsrRequest", "/api/v1/admin/requests/upload",
            ("request", new UploadCsrRequest { Pem = "not a csr", CertificateProfileId = certProfile, SigningProfileId = w.A.SigningProfile, RequestProfileId = w.A.RequestProfile }))),
        ("admin issue-with-key", Send("POST", "Admin.AdminIssuanceController", "IssueWithServerKey", "/api/v1/admin/certificates/issue-with-key",
            ("req", new IssueWithKeyRequest { Subject = new() { ["CN"] = "host.example.com" }, KeyAlgorithm = "ECDSA", KeySize = "P-256", CertProfileId = certProfile, SigningProfileId = w.A.SigningProfile, RequestProfileId = w.A.RequestProfile }))),
        ("self-service generate", Send("POST", "User.UserCertSignRequestController", "Generate", "/api/v1/user/requests",
            ("request", new CreateCsrRequest { SubjectName = "CN=host.example.com", CertificateProfileId = certProfile, SigningProfileId = w.A.SigningProfile, RequestProfileId = w.A.RequestProfile, KeyAlgorithm = "ECDSA", KeySize = "P-256" }))),
        ("self-service upload", Send("POST", "User.UserCertSignRequestController", "UploadCsrRequest", "/api/v1/user/requests/upload",
            ("request", new UploadCsrRequest { Pem = "not a csr", CertificateProfileId = certProfile, SigningProfileId = w.A.SigningProfile, RequestProfileId = w.A.RequestProfile }))),
        ("self-service request-with-key", Send("POST", "User.UserCertSignRequestController", "RequestWithServerKey", "/api/v1/user/requests/request-with-key",
            ("req", new IssueWithKeyRequest { Subject = new() { ["CN"] = "host.example.com" }, KeyAlgorithm = "ECDSA", KeySize = "P-256", CertProfileId = certProfile, SigningProfileId = w.A.SigningProfile, RequestProfileId = w.A.RequestProfile }))),
    ];

    /// <summary>
    /// Every console path that writes a new request refuses both profiles to an operator and to a
    /// space administrator alike, and writes no request row.
    /// </summary>
    [Fact]
    public async Task No_one_requests_a_certificate_under_a_service_profile()
    {
        var w = new World();
        var (ocsp, tsa) = SeedServiceProfiles(w);
        var before = w.Db.CertificateRequests.Count();

        foreach (var profile in new[] { ocsp, tsa })
            foreach (var (name, call) in SubmissionPaths(w, profile))
                foreach (var user in new[] { "space operator", "space admin" })
                    AssertRefused(await Outcome(w, w.Users[user], call), $"{name} as {user}");

        Assert.Equal(before, w.Db.CertificateRequests.Count());
    }

    /// <summary>The same paths under an ordinary leaf profile get past the gate: whatever stops them later, it is not this refusal.</summary>
    [Fact]
    public async Task An_ordinary_leaf_profile_is_not_refused_by_the_gate()
    {
        var w = new World();
        SeedServiceProfiles(w);
        foreach (var (name, call) in SubmissionPaths(w, w.A.SpaceProfile))
        {
            var outcome = await Outcome(w, w.Users["space admin"], call);
            Assert.DoesNotContain(InfrastructureCertProfiles.NotByRequest, outcome);
            Assert.DoesNotContain("keeps for its own certificates", outcome);
        }
    }

    /// <summary>
    /// A request already waiting under a service profile, made before the gate, is neither
    /// approved nor issued, and a certificate under one is neither renewed nor reissued from the
    /// console: nothing is written, and the request stays as it was.
    /// </summary>
    [Fact]
    public async Task A_waiting_request_or_a_certificate_under_a_service_profile_goes_no_further()
    {
        var w = new World();
        var (ocsp, tsa) = SeedServiceProfiles(w);
        foreach (var profile in new[] { ocsp, tsa })
        {
            CertRequestEntity Waiting(string status) => new()
            {
                Id = Guid.NewGuid(), Subject = "CN=responder.example.com", SubjectAlternativeNames = "[]", CSR = "stub", KeyAlgorithm = "ECDSA", KeySize = "P-256",
                SignatureAlgorithm = "SHA256withECDSA", CertProfileId = profile, SigningProfileId = w.A.SigningProfile, RequestProfileId = w.A.RequestProfile,
                Status = status, SubmittedAt = DateTime.UtcNow, RequestorUserId = w.Users["space operator"],
            };
            var pending = Waiting("Pending");
            var approved = Waiting("Approved");
            var cert = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = $"0A1B2C3D4E5F{w.Db.Certificates.Count():X4}", SubjectDN = "CN=responder.example.com", Issuer = "CN=a root",
                Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1),
                IssuerCertificateId = w.A.CaCertId, SigningProfileId = w.A.SigningProfile, CertProfileId = profile,
            };
            // The request that issued the certificate: reissue finds the profiles through it.
            var issuing = Waiting("Issued");
            issuing.IssuedCertificateId = cert.CertificateId;
            w.Db.CertificateRequests.AddRange(pending, approved, issuing);
            w.Db.Certificates.Add(cert);
            w.Db.SaveChanges();
            var requests = w.Db.CertificateRequests.Count();
            var certificates = w.Db.Certificates.Count();

            var admin = w.Users["space admin"];
            AssertRefused(await Outcome(w, admin, Send("POST", "Admin.AdminCertSignRequestController", "Approve", $"/api/v1/admin/requests/{pending.Id}/approve",
                ("id", pending.Id), ("request", Activator.CreateInstance(ApiAssembly.Instance.GetType("ModularCA.API.Controllers.v1.Admin.ApproveCsrRequest", throwOnError: true)!)))), "approve");
            AssertRefused(await Outcome(w, admin, Send("POST", "Admin.AdminIssuanceController", "IssueCertificate", "/api/v1/admin/certificates/issue",
                ("req", new IssueCertificateRequest { CsrId = approved.Id }))), "issue");
            AssertRefused(await Outcome(w, admin, Send("POST", "Admin.AdminCertificateController", "RenewCertificate", $"/api/v1/admin/certificates/{cert.SerialNumber}/renew",
                ("serial", cert.SerialNumber))), "renew");
            AssertRefused(await Outcome(w, w.Users["space operator"], Send("POST", "User.UserCertificateController", "RenewCertificate", $"/api/v1/user/certificates/{cert.SerialNumber}/renew",
                ("serial", cert.SerialNumber))), "self-service renew by the requester");
            AssertRefused(await Outcome(w, admin, Send("POST", "Admin.AdminIssuanceController", "ReissueCertId", $"/api/v1/admin/certificates/{cert.CertificateId}/reissue",
                ("certId", cert.CertificateId), ("request", new ReissueCertificateRequestByCertId { CertificateId = cert.CertificateId }))), "reissue by id");
            AssertRefused(await Outcome(w, admin, Send("POST", "Admin.AdminIssuanceController", "ReissueCertSn", $"/api/v1/admin/certificates/serial/{cert.SerialNumber}/reissue",
                ("serial", cert.SerialNumber), ("request", new ReissueCertificateRequestByCertSn { SerialNumber = cert.SerialNumber }))), "reissue by serial");
            AssertRefused(await Outcome(w, admin, Send("POST", "Admin.AdminIssuanceController", "ReissueCsrId", $"/api/v1/admin/certificates/csr/{issuing.Id}/reissue",
                ("csrId", issuing.Id), ("request", new ReissueCertificateRequestByCsrId { CsrId = issuing.Id }))), "reissue by request");

            Assert.Equal(requests, w.Db.CertificateRequests.Count());
            Assert.Equal(certificates, w.Db.Certificates.Count());
            var stillPending = w.Db.CertificateRequests.Single(r => r.Id == pending.Id);
            Assert.Equal("Pending", stillPending.Status);
            Assert.Equal(0, stillPending.ApprovalCount);
            Assert.Null(w.Db.CertificateRequests.Single(r => r.Id == approved.Id).IssuedCertificateId);
        }
    }

    /// <summary>
    /// The gate itself, as the four submission helpers of the request profile check apply it: the
    /// catalog code, the reason, and where such certificates come from instead; an ordinary leaf
    /// profile and an unknown or missing profile pass.
    /// </summary>
    [Fact]
    public async Task The_refusal_names_the_profile_and_where_its_certificates_come_from()
    {
        using var db = InMemoryDbContextFactory.Create();
        var ocsp = new CertProfileEntity { Name = SystemCertProfiles.OcspResponder, ExtendedKeyUsages = $"[\"{OcspSigning}\"]" };
        var tsa = new CertProfileEntity { Name = "Lab TSA", ExtendedKeyUsages = $"[\"{TimeStamping}\"]" };
        var leaf = new CertProfileEntity { Name = "TLS Server", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]" };
        var open = new RequestProfileEntity { Name = "Open", SanRules = "{}" };
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.AddRange(ocsp, tsa, leaf, open, signing);
        await db.SaveChangesAsync();
        var enforcement = new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        foreach (var (profile, reason) in new[] { (ocsp, "every CA issues its OCSP responder from it"), (tsa, "time stamping") })
        {
            var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() =>
                enforcement.SettleSubmissionAsync(open.Id, profile.Id, signing.Id, selfService: false, [new("CN", "x")], []));
            Assert.Equal(ErrorCodes.InfrastructureProfileAsDefault, refused.Code);
            Assert.Contains($"'{profile.Name}'", refused.Message);
            Assert.Contains(reason, refused.Message);
            Assert.Contains("issued on the CA's page", refused.Message);
            // An upload is refused before its CSR is read, so an unreadable one cannot slip past.
            Assert.Equal(ErrorCodes.InfrastructureProfileAsDefault, (await Assert.ThrowsAsync<ConfigurationValidationException>(() =>
                enforcement.SettleUploadAsync(open.Id, profile.Id, signing.Id, selfService: false, "not a csr", null, null))).Code);
        }

        Assert.Empty(await enforcement.SettleSubmissionAsync(open.Id, leaf.Id, signing.Id, selfService: false, [new("CN", "x")], []));
        await InfrastructureCertProfiles.EnsureRequestableAsync(db, null);
        await InfrastructureCertProfiles.EnsureRequestableAsync(db, Guid.NewGuid());
    }
    /// <summary>An API request body by type name, with the given properties set.</summary>
    private static object Body(string typeName, params (string Name, object? Value)[] values)
    {
        var body = Activator.CreateInstance(ApiAssembly.Instance.GetType(typeName, throwOnError: true)!)!;
        foreach (var (name, value) in values)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    private static string CsrPem(string subject)
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        return new System.Security.Cryptography.X509Certificates.CertificateRequest(subject, key, System.Security.Cryptography.HashAlgorithmName.SHA256).CreateSigningRequestPem();
    }

    /// <summary>
    /// The integration keys (Terraform's infra API and cert-manager) name a certificate profile on
    /// every call. One the system keeps for its own certificates is refused with 400 and
    /// MCA-CFG-025 before a request row is written, and a renewal through the infra API of a
    /// certificate under one, which the system did not issue, likewise.
    /// </summary>
    [Fact]
    public async Task The_integration_keys_are_refused_a_service_profile_before_a_row_is_written()
    {
        var w = new World();
        var (ocsp, tsa) = SeedServiceProfiles(w);
        var before = w.Db.CertificateRequests.Count();
        var anyone = w.Users["space operator"];

        foreach (var profile in new[] { ocsp, tsa })
        {
            var infra = await Outcome(w, anyone, Send("POST", "Integration.InfraController", "IssueCertificate", "/api/v1/integration/infra/certificates",
                ("request", Body("ModularCA.API.Controllers.v1.Integration.InfraIssueCertificateRequest",
                    ("Csr", CsrPem("CN=responder.example.com")), ("CertProfileId", profile), ("SigningProfileId", w.A.SigningProfile)))));
            Assert.True(infra.StartsWith("400 ") && infra.Contains(ErrorCodes.InfrastructureProfileAsDefault), $"infra issue: {infra}");

            var certManager = await Outcome(w, anyone, Send("POST", "Integration.CertManagerController", "Sign", "/api/v1/integration/cert-manager/sign",
                ("request", Body("ModularCA.API.Controllers.v1.Integration.CertManagerSignRequest",
                    ("Csr", CsrPem("CN=responder.example.com")), ("ProfileId", (Guid?)profile)))));
            Assert.True(certManager.StartsWith("400 ") && certManager.Contains(ErrorCodes.InfrastructureProfileAsDefault), $"cert-manager: {certManager}");
        }
        Assert.Equal(before, w.Db.CertificateRequests.Count());

        // A certificate under the OCSP profile that the system did not issue is not renewed through the infra API:
        // a certificate under a service profile is a CA's service certificate to it, refused before the profile rule.
        var cert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0A1B2C3D4E5F7001", SubjectDN = "CN=responder.example.com", Issuer = "CN=a root",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1),
            IssuerCertificateId = w.A.CaCertId, SigningProfileId = w.A.SigningProfile, CertProfileId = ocsp,
        };
        w.Db.Certificates.Add(cert);
        w.Db.CertificateRequests.Add(new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = cert.SubjectDN, SubjectAlternativeNames = "[]", CSR = "stub", Status = "Issued", SubmittedAt = DateTime.UtcNow,
            CertProfileId = ocsp, SigningProfileId = w.A.SigningProfile, IssuedCertificateId = cert.CertificateId,
        });
        w.Db.SaveChanges();
        var requests = w.Db.CertificateRequests.Count();
        var renew = await Outcome(w, anyone, Send("POST", "Integration.InfraController", "RenewCertificate", $"/api/v1/integration/infra/certificates/{cert.SerialNumber}/renew",
            ("serial", cert.SerialNumber)));
        Assert.True(renew.StartsWith("403 ") && renew.Contains(ErrorCodes.CaCertificateNotForIntegration), $"infra renew: {renew}");
        Assert.Equal(requests, w.Db.CertificateRequests.Count());

        // One the system issued for itself (its request flagged) gets past the gate; whatever stops
        // this stub certificate later, it is not this refusal.
        w.Db.CertificateRequests.Single(r => r.IssuedCertificateId == cert.CertificateId).IsInfrastructureCert = true;
        w.Db.SaveChanges();
        var flagged = await Outcome(w, anyone, Send("POST", "Integration.InfraController", "RenewCertificate", $"/api/v1/integration/infra/certificates/{cert.SerialNumber}/renew",
            ("serial", cert.SerialNumber)));
        Assert.DoesNotContain(ErrorCodes.InfrastructureProfileAsDefault, flagged);
        Assert.DoesNotContain(InfrastructureCertProfiles.NotByRequest, flagged);
    }

    /// <summary>
    /// A CA names the profile of its CMP signer. A profile is kept for the system's own
    /// certificates once a CA names it, so naming one a request profile (or anything else) uses
    /// would refuse every request under it instance-wide: that is refused with 400 and
    /// MCA-RES-007, naming the user, and nothing changes. A profile nothing else uses is named,
    /// and from then on a request under it is refused.
    /// </summary>
    [Fact]
    public async Task A_ca_cannot_name_for_its_own_certificates_a_profile_anything_else_uses()
    {
        var w = new World();
        CertProfileEntity Signer(string name) => new()
        {
            Id = Guid.NewGuid(), Name = name, SpaceId = w.A.SpaceId, KeyUsages = "[\"Digital Signature\"]", ExtendedKeyUsages = "[]",
            AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]",
        };
        var shared = Signer("shared-signer");
        var lone = Signer("lone-signer");
        w.Db.CertProfiles.AddRange(shared, lone);
        w.Db.RequestProfiles.Add(new RequestProfileEntity { Id = Guid.NewGuid(), Name = "Device requests", DefaultCertProfileId = shared.Id });
        w.Db.SaveChanges();
        Call Name(Guid profile) => Send("PUT", "Admin.AdminCaController", "SetInfrastructureProfiles", $"/api/v1/admin/authorities/{w.A.CaId}/infrastructure-profiles",
            ("caId", w.A.CaId), ("request", Body("ModularCA.API.Controllers.v1.Admin.SetInfrastructureProfilesRequest", ("CmpSignerCertProfileId", (Guid?)profile))));
        var admin = w.Users["space admin"];

        var refused = await Outcome(w, admin, Name(shared.Id));
        Assert.True(refused.StartsWith("400 ") && refused.Contains(ErrorCodes.CertProfileInUse) && refused.Contains("Device requests"), refused);
        Assert.Null(w.Db.CertificateAuthorities.AsNoTracking().Single(c => c.Id == w.A.CaId).CmpSignerCertProfileId);
        Assert.Null(await InfrastructureCertProfiles.RequestRefusalAsync(w.Db, shared.Id));

        var named = await Outcome(w, admin, Name(lone.Id));
        Assert.StartsWith("200 ", named);
        Assert.Equal(lone.Id, w.Db.CertificateAuthorities.AsNoTracking().Single(c => c.Id == w.A.CaId).CmpSignerCertProfileId);
        Assert.NotNull(await InfrastructureCertProfiles.RequestRefusalAsync(w.Db, lone.Id));
    }
}
