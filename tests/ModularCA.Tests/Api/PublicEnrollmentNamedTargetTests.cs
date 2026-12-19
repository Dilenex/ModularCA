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
}
