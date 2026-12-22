using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The public enrollment page issues a token made from 0.4.7 on under exactly the profiles it
/// names, its request profile included, and never looks at the CA's protocol settings for it. A
/// token made before keeps the earlier resolution: its CA's enabled EST configuration when it
/// names no profiles. Either way the request row records the token it was made with.
/// </summary>
public sealed class PublicEnrollmentNamedTargetTests
{
    private sealed record Ca(ModularCADbContext Db, Guid CaId, Guid Signing, Guid Cert, Guid Request, Guid EstSigning, Guid EstCert);

    /// <summary>
    /// A CA with two signing and two certificate profiles: one pair for the token, the other named
    /// by its enabled EST configuration, and a request profile that holds requests for approval.
    /// </summary>
    private static Ca Seed()
    {
        var db = InMemoryDbContextFactory.Create();
        var caCertificateId = Guid.NewGuid();
        var caId = Guid.NewGuid();
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = caCertificateId, SerialNumber = "01", SubjectDN = "CN=lab", Issuer = "CN=lab", IsCA = true, IssuerCertificateId = caCertificateId,
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1),
        });
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = caId, Name = "lab", Label = "lab", IsEnabled = true, CertificateId = caCertificateId, SpaceId = Guid.NewGuid(),
        });
        var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "token-signing", IssuerId = caCertificateId };
        var estSigning = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "est-signing", IssuerId = caCertificateId };
        var cert = new CertProfileEntity { Id = Guid.NewGuid(), Name = "token-device", ValidityPeriodMax = "P30D" };
        var estCert = new CertProfileEntity { Id = Guid.NewGuid(), Name = "est-device", ValidityPeriodMax = "P30D" };
        var request = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "held", RequireApproval = true, CertificateAuthorityId = caId };
        db.SigningProfiles.AddRange(signing, estSigning);
        db.CertProfiles.AddRange(cert, estCert);
        db.RequestProfiles.Add(request);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
        {
            CaId = caId, Protocol = "EST", IsEnabled = true, SigningProfileId = estSigning.Id, CertProfileId = estCert.Id,
        });
        db.SaveChanges();
        return new Ca(db, caId, signing.Id, cert.Id, request.Id, estSigning.Id, estCert.Id);
    }

    private static object Controller(Ca ca, EnrollmentTokenEntity token, RecordingAuditService audit, ICertificateIssuanceService? issuance, out ProtocolRefusalAuditEndpointTests.OneToken tokens)
    {
        var service = DispatchProxy.Create<IEnrollmentTokenService, ProtocolRefusalAuditEndpointTests.OneToken>();
        tokens = (ProtocolRefusalAuditEndpointTests.OneToken)(object)service;
        tokens.Token = token;
        tokens.Spendable = true;
        var profiles = new ProfileResolutionService(ca.Db, NullLogger<ProfileResolutionService>.Instance);
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.PublicEnrollmentController"),
            service,
            issuance ?? InstanceCeremonyEndpointTests.Fake<ICertificateIssuanceService>.Create(),
            new RequestProfileValidationService(ca.Db, profiles),
            profiles,
            ca.Db,
            audit)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        return controller;
    }

    private static async Task<IActionResult> SubmitAsync(object controller)
    {
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.QrEnrollmentRequest"))!;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        request.GetType().GetProperty("CsrPem")!.SetValue(request, new CertificateRequest("CN=device", key, HashAlgorithmName.SHA256).CreateSigningRequestPem());
        return await (Task<IActionResult>)controller.GetType().GetMethod("SubmitEnrollment")!.Invoke(controller, ["the-token", request])!;
    }

    [Fact]
    public async Task A_token_made_now_issues_under_exactly_the_profiles_it_names()
    {
        var ca = Seed();
        var token = new EnrollmentTokenEntity
        {
            Id = Guid.NewGuid(), NamedTarget = true, Protocol = "QR", CertificateAuthorityId = ca.CaId,
            SigningProfileId = ca.Signing, CertProfileId = ca.Cert, RequestProfileId = ca.Request,
        };

        var result = await SubmitAsync(Controller(ca, token, new RecordingAuditService(), null, out var tokens));

        // The request profile holds it for approval: the token's, where the EST settings name none.
        Assert.IsType<AcceptedResult>(result);
        Assert.Equal(1, tokens.Consumed);
        var row = Assert.Single(ca.Db.CertificateRequests);
        Assert.Equal((ca.Signing, ca.Cert, ca.Request), (row.SigningProfileId!.Value, row.CertProfileId!.Value, row.RequestProfileId!.Value));
        Assert.Equal("PendingApproval", row.Status);
        Assert.Equal(token.Id, row.EnrollmentTokenId);
    }

    [Fact]
    public async Task A_token_made_before_keeps_the_earlier_resolution_through_its_CAs_EST_settings()
    {
        var ca = Seed();
        var token = new EnrollmentTokenEntity { Id = Guid.NewGuid(), CertificateAuthorityId = ca.CaId };

        var result = await SubmitAsync(Controller(ca, token, new RecordingAuditService(),
            DispatchProxy.Create<ICertificateIssuanceService, ProtocolRefusalAuditEndpointTests.PolicyRefusingIssuance>(), out _));

        Assert.IsType<BadRequestObjectResult>(result);
        var row = Assert.Single(ca.Db.CertificateRequests);
        Assert.Equal((ca.EstSigning, ca.EstCert), (row.SigningProfileId!.Value, row.CertProfileId!.Value));
        Assert.Null(row.RequestProfileId);
        Assert.Equal(token.Id, row.EnrollmentTokenId);
    }

    [Fact]
    public async Task A_token_made_now_for_SCEP_is_refused_on_the_page_before_anything_is_spent()
    {
        var ca = Seed();
        var audit = new RecordingAuditService();
        var token = new EnrollmentTokenEntity { Id = Guid.NewGuid(), NamedTarget = true, Protocol = "SCEP", CertificateAuthorityId = ca.CaId };

        var result = await SubmitAsync(Controller(ca, token, audit, null, out var tokens));

        Assert.IsType<BadRequestObjectResult>(result);
        Assert.Equal(0, tokens.Consumed);
        Assert.Empty(ca.Db.CertificateRequests);
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(AuditActionType.QrEnrollmentRejected, entry.Action);
        Assert.Contains("restricted to protocol", JsonSerializer.Serialize(entry.Details));
    }

    private static EnrollmentTokenEntity Named(Ca ca) => new()
    {
        Id = Guid.NewGuid(), NamedTarget = true, Protocol = "QR", CertificateAuthorityId = ca.CaId,
        SigningProfileId = ca.Signing, CertProfileId = ca.Cert, RequestProfileId = ca.Request,
    };

    /// <summary>A refusal before the token is spent: 503, audited, nothing consumed and no request row.</summary>
    private static async Task RefusedBeforeSpendingAsync(Ca ca, EnrollmentTokenEntity token, string reason)
    {
        var audit = new RecordingAuditService();
        var result = await SubmitAsync(Controller(ca, token, audit, null, out var tokens));

        Assert.Equal(503, Assert.IsAssignableFrom<ObjectResult>(result).StatusCode);
        Assert.Equal(0, tokens.Consumed);
        Assert.Empty(ca.Db.CertificateRequests);
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(AuditActionType.QrEnrollmentRejected, entry.Action);
        Assert.Contains(reason, JsonSerializer.Serialize(entry.Details));
    }

    [Fact]
    public async Task A_disabled_CA_refuses_a_token_before_it_is_spent()
    {
        var ca = Seed();
        ca.Db.CertificateAuthorities.Single().IsEnabled = false;
        ca.Db.SaveChanges();
        await RefusedBeforeSpendingAsync(ca, Named(ca), "disabled");
    }

    [Fact]
    public async Task A_certificate_profile_that_became_a_CA_profile_refuses_the_token_before_it_is_spent()
    {
        var ca = Seed();
        ca.Db.CertProfiles.Single(p => p.Id == ca.Cert).IsCaProfile = true;
        ca.Db.SaveChanges();
        await RefusedBeforeSpendingAsync(ca, Named(ca), "certificate profile");
    }

    /// <summary>
    /// A token made before 0.4.7 resolves its profiles through the CA's EST settings, which were not
    /// checked when it was made: one that resolves to a profile the system keeps for its own
    /// certificates (here the EST profile lists OCSP signing) is refused before it is spent, as a
    /// token made now is.
    /// </summary>
    [Fact]
    public async Task A_token_whose_profile_is_kept_for_the_systems_own_certificates_is_refused_whenever_it_was_made()
    {
        var ca = Seed();
        ca.Db.CertProfiles.Single(p => p.Id == ca.EstCert).ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.9\"]";
        ca.Db.CertProfiles.Single(p => p.Id == ca.Cert).ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.8\"]";
        ca.Db.SaveChanges();

        await RefusedBeforeSpendingAsync(ca, new EnrollmentTokenEntity { Id = Guid.NewGuid(), CertificateAuthorityId = ca.CaId }, "OCSP signing");
        await RefusedBeforeSpendingAsync(ca, Named(ca), "certificate profile");
    }

    [Fact]
    public async Task A_deleted_request_profile_refuses_the_token_cleanly_whenever_it_was_made()
    {
        var ca = Seed();
        ca.Db.RequestProfiles.Remove(ca.Db.RequestProfiles.Single());
        ca.Db.SaveChanges();
        await RefusedBeforeSpendingAsync(ca, Named(ca), "request profile");

        var legacy = new EnrollmentTokenEntity { Id = Guid.NewGuid(), CertificateAuthorityId = ca.CaId, RequestProfileId = ca.Request };
        await RefusedBeforeSpendingAsync(ca, legacy, "no longer exists");
    }

    [Fact]
    public async Task A_request_profile_that_no_longer_allows_the_certificate_profile_refuses_the_token_before_it_is_spent()
    {
        var ca = Seed();
        ca.Db.RequestProfiles.Single().DefaultCertProfileId = ca.EstCert;
        ca.Db.SaveChanges();
        await RefusedBeforeSpendingAsync(ca, Named(ca), "not one it allows");
    }

    /// <summary>
    /// A token made before 0.4.7 that names a request profile takes its certificate profile from
    /// the CA's EST settings; the pair is held to the same rule (MCA-CFG-022): one the request
    /// profile does not allow refuses the token before it is spent, and nothing is put in its place.
    /// </summary>
    [Fact]
    public async Task A_token_made_before_is_refused_when_its_request_profile_does_not_allow_the_EST_certificate_profile()
    {
        var ca = Seed();
        ca.Db.RequestProfiles.Single().DefaultCertProfileId = ca.Cert;
        ca.Db.SaveChanges();
        var legacy = new EnrollmentTokenEntity { Id = Guid.NewGuid(), CertificateAuthorityId = ca.CaId, RequestProfileId = ca.Request };

        await RefusedBeforeSpendingAsync(ca, legacy, "not one it allows");
    }

    /// <summary>
    /// A token made before 0.4.7 that names no request profile takes the one the CA's EST
    /// settings name with their certificate profile: the request is held for approval under it,
    /// and a certificate profile it does not allow refuses the token before it is spent.
    /// </summary>
    [Fact]
    public async Task A_token_made_before_without_a_request_profile_is_held_to_the_EST_settings_request_profile()
    {
        var ca = Seed();
        ca.Db.CaProtocolConfigs.Single().RequestProfileId = ca.Request;
        ca.Db.SaveChanges();

        var result = await SubmitAsync(Controller(ca, new EnrollmentTokenEntity { Id = Guid.NewGuid(), CertificateAuthorityId = ca.CaId },
            new RecordingAuditService(), null, out var tokens));

        Assert.IsType<AcceptedResult>(result);
        var row = Assert.Single(ca.Db.CertificateRequests);
        Assert.Equal((ca.EstCert, ca.Request), (row.CertProfileId!.Value, row.RequestProfileId!.Value));
        Assert.Equal("PendingApproval", row.Status);

        var other = Seed();
        other.Db.CaProtocolConfigs.Single().RequestProfileId = other.Request;
        other.Db.RequestProfiles.Single().DefaultCertProfileId = other.Cert;
        other.Db.SaveChanges();
        await RefusedBeforeSpendingAsync(other, new EnrollmentTokenEntity { Id = Guid.NewGuid(), CertificateAuthorityId = other.CaId }, "not one it allows");
    }

    /// <summary>
    /// Under no request profile, from the token or the EST settings, a certificate profile that a
    /// request profile requiring approval designates is refused before the token is spent: nothing
    /// would hold the request for an approver.
    /// </summary>
    [Fact]
    public async Task A_token_made_before_under_no_request_profile_is_refused_for_a_certificate_profile_behind_an_approval()
    {
        var ca = Seed();
        ca.Db.RequestProfiles.Single().DefaultCertProfileId = ca.EstCert;
        ca.Db.SaveChanges();

        await RefusedBeforeSpendingAsync(ca, new EnrollmentTokenEntity { Id = Guid.NewGuid(), CertificateAuthorityId = ca.CaId }, "nothing would hold the request");
    }

    // ── a key revoked as compromised ───────────────────────────────────────────────────────────

    /// <summary>Records a certificate over <paramref name="key"/> revoked for key compromise.</summary>
    private static void RevokeAsCompromised(Ca ca, ECDsa key)
    {
        using var old = new CertificateRequest("CN=old-device", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(30));
        ca.Db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = old.SerialNumber, SubjectDN = "CN=old-device", Issuer = "CN=old-device", RawCertificate = old.RawData,
            NotBefore = old.NotBefore.ToUniversalTime(), NotAfter = old.NotAfter.ToUniversalTime(),
            Revoked = true, RevocationReason = "KeyCompromise", RevocationDate = DateTime.UtcNow,
        });
        ca.Db.SaveChanges();
    }

    private static async Task<IActionResult> SubmitCsrAsync(object controller, string csrPem)
    {
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.QrEnrollmentRequest"))!;
        request.GetType().GetProperty("CsrPem")!.SetValue(request, csrPem);
        return await (Task<IActionResult>)controller.GetType().GetMethod("SubmitEnrollment")!.Invoke(controller, ["the-token", request])!;
    }

    /// <summary>
    /// A key revoked as compromised is refused with its code before the token is spent, so the
    /// holder can retry with a new key; a second such refusal on the token spends a use, so one
    /// token cannot ask about many keys for free.
    /// </summary>
    [Fact]
    public async Task A_compromised_key_is_refused_first_for_free_and_then_at_the_cost_of_a_use()
    {
        var ca = Seed();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        RevokeAsCompromised(ca, key);
        var token = Named(ca);
        token.ExpiresAt = DateTime.UtcNow.AddHours(1);
        var audit = new RecordingAuditService();
        var controller = Controller(ca, token, audit, null, out var tokens);
        var csr = new CertificateRequest("CN=device", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();

        var first = Assert.IsType<BadRequestObjectResult>(await SubmitCsrAsync(controller, csr));
        Assert.Contains(ModularCA.Shared.Errors.ErrorCodes.KeyRevokedForCompromise, JsonSerializer.Serialize(first.Value));
        Assert.Equal(0, tokens.Consumed);

        Assert.IsType<BadRequestObjectResult>(await SubmitCsrAsync(controller, csr));
        Assert.Equal(1, tokens.Consumed);
        Assert.Empty(ca.Db.CertificateRequests);
        // One row per refusal under the requesting CA, naming no certificate; the revoked one,
        // which belongs to no CA here, is named in a row at system scope.
        var refused = audit.Scoped.Where(e => e.Action == AuditActionType.CompromisedKeyRefused).ToList();
        var requester = refused.Where(r => r.CaId == ca.CaId).ToList();
        Assert.Equal(2, requester.Count);
        Assert.All(requester, r => Assert.DoesNotContain("CompromisedSerialNumber", JsonSerializer.Serialize(r.Details)));
        Assert.All(refused.Except(requester), r => Assert.Null(r.CaId));
    }

    /// <summary>
    /// Possession is proven before the key is looked up: a CSR whose signature does not verify is
    /// refused as such, before the token is spent, and says nothing about whether its key is compromised.
    /// </summary>
    [Fact]
    public async Task A_csr_not_signed_by_its_key_is_refused_before_the_compromised_key_check()
    {
        var ca = Seed();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        RevokeAsCompromised(ca, key);
        var audit = new RecordingAuditService();
        var controller = Controller(ca, Named(ca), audit, null, out var tokens);
        var der = new CertificateRequest("CN=device", key, HashAlgorithmName.SHA256).CreateSigningRequest();
        der[^1] ^= 0x01;
        var forged = PemEncoding.WriteString("CERTIFICATE REQUEST", der);

        var result = Assert.IsType<BadRequestObjectResult>(await SubmitCsrAsync(controller, forged));

        Assert.DoesNotContain(ModularCA.Shared.Errors.ErrorCodes.KeyRevokedForCompromise, JsonSerializer.Serialize(result.Value));
        Assert.Equal(0, tokens.Consumed);
        Assert.DoesNotContain(audit.Entries, e => e.Action == AuditActionType.CompromisedKeyRefused);
    }

    /// <summary>A disabled root above the seeded CA, so the seeded CA is stopped from above.</summary>
    private static void DisabledParent(Ca ca)
    {
        var parent = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "upper", Label = "upper", IsEnabled = false };
        ca.Db.CertificateAuthorities.Add(parent);
        ca.Db.CertificateAuthorities.Single(c => c.Id == ca.CaId).ParentCaId = parent.Id;
        ca.Db.SaveChanges();
    }

    [Fact]
    public async Task A_token_made_before_without_a_CA_is_refused_as_an_expired_token_is_and_the_audit_says_why()
    {
        var ca = Seed();
        var caLess = new EnrollmentTokenEntity { Id = Guid.NewGuid(), SpaceId = Guid.NewGuid() };
        Assert.True(CaLessEnrollmentTokens.Is(caLess));
        var audit = new RecordingAuditService();

        var refused = await SubmitAsync(Controller(ca, caLess, audit, null, out var tokens));
        var unknown = await SubmitAsync(Controller(ca, null!, new RecordingAuditService(), null, out _));

        var body = JsonSerializer.Serialize(Assert.IsType<BadRequestObjectResult>(refused).Value);
        Assert.Equal(JsonSerializer.Serialize(Assert.IsType<BadRequestObjectResult>(unknown).Value), body);
        Assert.Contains("Invalid, expired, or exhausted enrollment token.", body);
        Assert.Equal(0, tokens.Consumed);
        Assert.Empty(ca.Db.CertificateRequests);
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(AuditActionType.QrEnrollmentRejected, entry.Action);
        Assert.Equal(caLess.Id.ToString(), entry.TargetId);
        Assert.Contains(CaLessEnrollmentTokens.Reason, JsonSerializer.Serialize(entry.Details));
    }

    [Fact]
    public async Task A_token_made_before_without_a_CA_is_not_described_to_anyone()
    {
        var ca = Seed();
        var controller = Controller(ca, new EnrollmentTokenEntity { Id = Guid.NewGuid() }, new RecordingAuditService(), null, out _);

        var info = await (Task<IActionResult>)controller.GetType().GetMethod("GetEnrollmentInfo")!.Invoke(controller, ["the-token"])!;

        Assert.IsType<NotFoundObjectResult>(info);
    }

    [Fact]
    public async Task A_token_made_before_whose_CA_is_beneath_a_disabled_CA_is_refused_before_it_is_spent()
    {
        var ca = Seed();
        DisabledParent(ca);
        await RefusedBeforeSpendingAsync(ca, new EnrollmentTokenEntity { Id = Guid.NewGuid(), CertificateAuthorityId = ca.CaId }, "upper is disabled");
        await RefusedBeforeSpendingAsync(ca, Named(ca), "upper is disabled");
    }

    [Fact]
    public async Task A_token_made_before_that_names_both_profiles_is_refused_before_it_is_spent_when_their_CA_is_not_issuing()
    {
        var ca = Seed();
        var legacy = new EnrollmentTokenEntity { Id = Guid.NewGuid(), SigningProfileId = ca.Signing, CertProfileId = ca.Cert };
        Assert.False(CaLessEnrollmentTokens.Is(legacy));
        DisabledParent(ca);

        await RefusedBeforeSpendingAsync(ca, legacy, "not issuing");
    }

    /// <summary>A token service that finds the token but refuses to spend it, as for a token used up between the two reads.</summary>
    public class UnspendableToken : DispatchProxy
    {
        public EnrollmentTokenEntity? Token { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod!.Name switch
        {
            nameof(IEnrollmentTokenService.GetByTokenAsync) => Task.FromResult(Token),
            nameof(IEnrollmentTokenService.ValidateAndConsumeAsync) => Task.FromResult<(bool, string?)>((false, "Invalid, expired, or exhausted enrollment token.")),
            _ => throw new NotSupportedException(targetMethod.Name),
        };
    }

    /// <summary>
    /// After the first free refusal, a refusal that cannot spend a use of the token says nothing
    /// about the key: the caller gets the token's own error, so a token that cannot be spent
    /// cannot be used to ask about keys.
    /// </summary>
    [Fact]
    public async Task A_repeat_on_a_token_that_cannot_be_spent_gets_the_token_error_and_no_verdict_on_the_key()
    {
        var ca = Seed();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        RevokeAsCompromised(ca, key);
        var token = Named(ca);
        token.ExpiresAt = DateTime.UtcNow.AddHours(1);
        var service = DispatchProxy.Create<IEnrollmentTokenService, UnspendableToken>();
        ((UnspendableToken)(object)service).Token = token;
        var profiles = new ProfileResolutionService(ca.Db, NullLogger<ProfileResolutionService>.Instance);
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.PublicEnrollmentController"),
            service, InstanceCeremonyEndpointTests.Fake<ICertificateIssuanceService>.Create(),
            new RequestProfileValidationService(ca.Db, profiles), profiles, ca.Db, new RecordingAuditService())!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        var csr = new CertificateRequest("CN=device", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();

        var first = Assert.IsType<BadRequestObjectResult>(await SubmitCsrAsync(controller, csr));
        var second = Assert.IsType<BadRequestObjectResult>(await SubmitCsrAsync(controller, csr));

        Assert.Contains(ModularCA.Shared.Errors.ErrorCodes.KeyRevokedForCompromise, JsonSerializer.Serialize(first.Value));
        var answer = JsonSerializer.Serialize(second.Value);
        Assert.DoesNotContain(ModularCA.Shared.Errors.ErrorCodes.KeyRevokedForCompromise, answer);
        Assert.DoesNotContain("compromised", answer);
        Assert.Contains("exhausted enrollment token", answer);
    }
}
