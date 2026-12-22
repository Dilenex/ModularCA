using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The infrastructure API's revoke and renewal refuse a CA certificate, a CA's OCSP responder,
/// timestamp or CMP signer certificate (current or replaced) and the console's Web TLS
/// certificate, with 403 and <see cref="ErrorCodes.CaCertificateNotForIntegration"/>, and audit
/// the refusal under the CA that issued the certificate. A renewal revokes the certificate it
/// replaces, so a renewal of a replaced service certificate or of the Web TLS certificate was the
/// same revocation by another verb. The revoke
/// called the revocation service with no such check, so an API key revoked a CA's certificate
/// with no step-up and no ceremony, which the console demands; a key restricted to a space reached
/// an intermediate CA's certificate through its parent's signing profile.
/// </summary>
public class InfraCaCertificateRefusalTests
{
    private const string Serial = "0A:3D";
    private static readonly Guid Space = Guid.Parse("4c3b2a19-0817-4f6e-9d5c-4b3a2918070a");

    /// <summary>A store that holds one certificate.</summary>
    private sealed class Store(CertificateInfoModel info) : ICertificateStore
    {
        public Task<CertificateInfoModel?> GetCertificateInfoAsync(string serialNumber)
            => Task.FromResult(serialNumber == Serial ? info : null);
        public Task SaveCertificateAsync(byte[] certificateBytes, CertificateInfoModel info, byte[]? encryptedPrivateKey = null) => throw new NotSupportedException();
        public Task<IEnumerable<CertificateInfoModel>> ListAsync() => throw new NotSupportedException();
        public Task<List<CertificateInfoModel>> GetAllCertificatesAsync() => throw new NotSupportedException();
        public Task<CertificateInfoModel?> GetCertificateByIdAsync(Guid id) => throw new NotSupportedException();
        public Task<CertificateInfoModel?> GetCertificateBySerialNumberAsync(string serialNumber) => throw new NotSupportedException();
        public Task<byte[]?> GetRawCertificateAsync(string serialNumber) => throw new NotSupportedException();
    }

    /// <summary>Records every revoke it is asked for.</summary>
    private sealed class Recorder : ICertificateRevocationService
    {
        public List<Guid?> Revoked { get; } = [];

        public Task<RevocationResult> RevokeCertificateAsync(Guid? certificateId, string? certificateSerialNumber, RevocationReason reason, DateTime? invalidityDate = null)
        {
            Revoked.Add(certificateId);
            return Task.FromResult(new RevocationResult(Guid.Empty, Serial, "Revoked", reason, DateTime.UtcNow, null));
        }

        [Obsolete("Not used by these tests.")]
        public Task ReissueCertificateAsync(Guid certificateId, DateTime notBefore, DateTime notAfter) => throw new NotSupportedException();
        public Task<RevocationResult> HoldCertificateAsync(Guid? certificateId, string? certificateSerialNumber) => throw new NotSupportedException();
        public Task<RevocationResult> UnholdCertificateAsync(Guid? certificateId, string? certificateSerialNumber) => throw new NotSupportedException();
    }

    private sealed record Row(string Action, string? Actor, string? TargetId, bool Success, string? Error, Guid? CaId, string Details);

    private sealed class CapturingAudit : IAuditService
    {
        public List<Row> Rows { get; } = [];
        public Task LogAsync(string actionType, Guid? actorUserId, string? actorUsername, string? targetEntityType = null,
            string? targetEntityId = null, object? details = null, string? sourceIp = null, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null)
        {
            Rows.Add(new Row(actionType, actorUsername, targetEntityId, success, errorMessage, certificateAuthorityId, System.Text.Json.JsonSerializer.Serialize(details)));
            return Task.CompletedTask;
        }
    }

    /// <summary>What the certificate under test is.</summary>
    public enum Kind
    {
        /// <summary>An intermediate CA's certificate, issued through its parent's signing profile.</summary>
        CaCertificate,
        /// <summary>Not flagged as a CA certificate, but the certificate of a CA row.</summary>
        CertificateOfACaRow,
        /// <summary>The certificate a CA names as its OCSP responder.</summary>
        NamedOcspResponder,
        /// <summary>The certificate a CA names as its CMP signer.</summary>
        NamedCmpSigner,
        /// <summary>Issued as an OCSP responder certificate, under the seeded profile, and no longer named.</summary>
        FormerServiceCertificate,
        /// <summary>The console's own TLS certificate, issued under the Web TLS profile.</summary>
        WebTls,
        /// <summary>A root CA's certificate with no issuer link and no signing profile.</summary>
        RootWithoutIssuerLink,
        /// <summary>An intermediate CA's certificate issued under its parent's earlier certificate.</summary>
        CaUnderEarlierParentCertificate,
        /// <summary>An ordinary end-entity certificate.</summary>
        Leaf,
    }

    private sealed record Setup(object Controller, Type Type, Recorder Revocations, CapturingAudit Audit, Guid CertificateId, Guid ExpectedCaId);

    private static async Task<Setup> ArrangeAsync(Kind kind, bool restricted, bool revoked = false)
    {
        var db = InMemoryDbContextFactory.Create();
        var parent = new CertificateAuthorityEntity { Name = "Parent", Label = "parent", CertificateId = Guid.NewGuid(), SpaceId = Space };
        db.CertificateAuthorities.Add(parent);
        var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "parent signing", IssuerId = parent.CertificateId };
        db.SigningProfiles.Add(signing);
        var certificateId = Guid.NewGuid();
        var earlierParentCertificate = Guid.NewGuid();
        db.CaCertificates.Add(new CaCertificateEntity { CertificateAuthorityId = parent.Id, CertificateId = earlierParentCertificate, KeyId = "earlier" });
        var expectedCaId = parent.Id;
        Guid? certProfileId = null;
        if (kind is Kind.FormerServiceCertificate or Kind.WebTls)
        {
            var profile = new CertProfileEntity { Id = Guid.NewGuid(), Name = kind == Kind.WebTls ? SystemCertProfiles.WebTls : SystemCertProfiles.OcspResponder };
            db.CertProfiles.Add(profile);
            certProfileId = profile.Id;
            db.CertificateRequests.Add(new CertRequestEntity
            {
                Id = Guid.NewGuid(), CSR = "x", Subject = "CN=Parent OCSP Responder", Status = "Issued", CertProfile = profile,
                IsInfrastructureCert = true, IssuedCertificateId = certificateId, CertProfileId = profile.Id, SigningProfileId = signing.Id,
            });
        }
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = certificateId,
            SerialNumber = Serial,
            SubjectDN = "CN=subject",
            Issuer = "CN=Parent",
            Pem = string.Empty,
            RawCertificate = [],
            IsCA = kind is Kind.CaCertificate or Kind.RootWithoutIssuerLink or Kind.CaUnderEarlierParentCertificate,
            SigningProfileId = kind == Kind.RootWithoutIssuerLink ? null : signing.Id,
            CertProfileId = certProfileId,
            IssuerCertificateId = kind switch
            {
                Kind.RootWithoutIssuerLink => null,
                Kind.CaUnderEarlierParentCertificate => earlierParentCertificate,
                _ => parent.CertificateId,
            },
            Revoked = revoked,
            RevocationReason = revoked ? nameof(RevocationReason.Superseded) : string.Empty,
        });
        switch (kind)
        {
            case Kind.CaCertificate:
                db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Name = "Child", Label = "child", CertificateId = certificateId, SpaceId = Space, ParentCaId = parent.Id, Type = "Intermediate" });
                break;
            case Kind.CertificateOfACaRow:
                db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Name = "Child", Label = "child", CertificateId = certificateId, SpaceId = Space, ParentCaId = parent.Id });
                break;
            case Kind.NamedOcspResponder:
                parent.OcspResponderCertificateId = certificateId;
                break;
            case Kind.NamedCmpSigner:
                parent.CmpSigningCertificateId = certificateId;
                break;
            case Kind.RootWithoutIssuerLink:
                var root = new CertificateAuthorityEntity { Name = "Root", Label = "root", CertificateId = certificateId, SpaceId = Space, Type = "Root" };
                db.CertificateAuthorities.Add(root);
                expectedCaId = root.Id;
                break;
            case Kind.CaUnderEarlierParentCertificate:
                db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Name = "Child", Label = "child", CertificateId = certificateId, SpaceId = Space, ParentCaId = parent.Id, Type = "Intermediate" });
                break;
        }
        await db.SaveChangesAsync();

        var info = new CertificateInfoModel
        {
            CertificateId = certificateId,
            SerialNumber = Serial,
            Revoked = revoked,
            RevocationReason = revoked ? nameof(RevocationReason.Superseded) : string.Empty,
        };
        var config = new SystemConfig();
        if (restricted)
            config.IntegrationApi.SpaceId = Space.ToString();
        var revocations = new Recorder();
        var audit = new CapturingAudit();

        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.InfraController");
        var controller = (ControllerBase)Activator.CreateInstance(type, null, null, new Store(info), revocations, null, null, null, db, config)!;
        var services = new ServiceCollection().AddSingleton<IAuditService>(audit).BuildServiceProvider();
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = services } };
        return new Setup(controller, type, revocations, audit, certificateId, expectedCaId);
    }

    private static async Task<IActionResult> RevokeAsync(Setup s, string? reason = null)
    {
        object? body = null;
        if (reason != null)
        {
            body = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.InfraRevokeCertificateRequest"))!;
            body.GetType().GetProperty("Reason")!.SetValue(body, reason);
        }
        return await (Task<IActionResult>)s.Type.GetMethod("RevokeCertificate")!.Invoke(s.Controller, [Serial, body])!;
    }

    private static async Task<IActionResult> RenewAsync(Setup s)
        => await (Task<IActionResult>)s.Type.GetMethod("RenewCertificate")!.Invoke(s.Controller, [Serial])!;

    private static void AssertRefused(IActionResult result, string operation)
    {
        var refused = Assert.IsType<ObjectResult>(result);
        Assert.Equal(403, refused.StatusCode);
        using var json = System.Text.Json.JsonDocument.Parse(System.Text.Json.JsonSerializer.Serialize(refused.Value));
        Assert.Equal(ErrorCodes.CaCertificateNotForIntegration, json.RootElement.GetProperty("code").GetString());
        Assert.Contains($"does not {operation}", json.RootElement.GetProperty("error").GetString());
        Assert.Contains("console", json.RootElement.GetProperty("remediation").GetString());
    }

    /// <summary>
    /// A CA certificate and every kind of CA service certificate is refused, by a key that reaches
    /// every CA and by one restricted to the space of the CA that issued it; nothing is revoked and
    /// one failed audit row names the key's integration and the issuing CA.
    /// </summary>
    [Theory]
    [InlineData(Kind.CaCertificate, false)]
    [InlineData(Kind.CaCertificate, true)]
    [InlineData(Kind.CertificateOfACaRow, false)]
    [InlineData(Kind.NamedOcspResponder, false)]
    [InlineData(Kind.NamedOcspResponder, true)]
    [InlineData(Kind.NamedCmpSigner, false)]
    [InlineData(Kind.FormerServiceCertificate, false)]
    [InlineData(Kind.WebTls, false)]
    [InlineData(Kind.WebTls, true)]
    [InlineData(Kind.RootWithoutIssuerLink, false)]
    [InlineData(Kind.CaUnderEarlierParentCertificate, false)]
    [InlineData(Kind.CaUnderEarlierParentCertificate, true)]
    public async Task A_CA_certificate_or_a_CA_service_certificate_is_not_revoked(Kind kind, bool restricted)
    {
        var s = await ArrangeAsync(kind, restricted);

        var result = await RevokeAsync(s);

        AssertRefused(result, "revoke");
        Assert.Empty(s.Revocations.Revoked);
        var row = Assert.Single(s.Audit.Rows);
        Assert.Equal(AuditActionType.CertificateRevoked, row.Action);
        Assert.False(row.Success);
        Assert.Equal(ApiKeyIntegrations.Infrastructure, row.Actor);
        Assert.Equal(s.CertificateId.ToString(), row.TargetId);
        Assert.Equal(s.ExpectedCaId, row.CaId);
    }

    /// <summary>A CA certificate already revoked is refused too, rather than answered as revoked.</summary>
    [Fact]
    public async Task A_revoked_CA_certificate_is_refused_not_reported_as_already_revoked()
    {
        var s = await ArrangeAsync(Kind.CaCertificate, restricted: false, revoked: true);

        AssertRefused(await RevokeAsync(s), "revoke");
        Assert.Empty(s.Revocations.Revoked);
    }

    /// <summary>An ordinary certificate is still revoked, and no refusal is audited.</summary>
    [Fact]
    public async Task An_end_entity_certificate_is_still_revoked()
    {
        var s = await ArrangeAsync(Kind.Leaf, restricted: true);

        Assert.IsType<OkObjectResult>(await RevokeAsync(s));
        Assert.Equal([s.CertificateId], s.Revocations.Revoked);
        Assert.Empty(s.Audit.Rows);
    }

    /// <summary>
    /// Nothing the revoke refuses is renewed either, by either key: a renewal revokes the
    /// certificate it replaces. The refusal comes before the issuance service, which this
    /// controller was given none of, so reaching it would answer 500; it is audited under the
    /// issuing CA.
    /// </summary>
    [Theory]
    [InlineData(Kind.CaCertificate, false)]
    [InlineData(Kind.CaCertificate, true)]
    [InlineData(Kind.CertificateOfACaRow, false)]
    [InlineData(Kind.NamedOcspResponder, false)]
    [InlineData(Kind.NamedCmpSigner, true)]
    [InlineData(Kind.FormerServiceCertificate, false)]
    [InlineData(Kind.FormerServiceCertificate, true)]
    [InlineData(Kind.WebTls, false)]
    [InlineData(Kind.WebTls, true)]
    [InlineData(Kind.CaUnderEarlierParentCertificate, true)]
    public async Task Nothing_the_revoke_refuses_is_renewed(Kind kind, bool restricted)
    {
        var s = await ArrangeAsync(kind, restricted);

        AssertRefused(await RenewAsync(s), "renew");
        Assert.Empty(s.Revocations.Revoked);
        var row = Assert.Single(s.Audit.Rows);
        Assert.Equal(AuditActionType.CertificateReissued, row.Action);
        Assert.False(row.Success);
        Assert.Equal(s.ExpectedCaId, row.CaId);
    }

    /// <summary>A revoked CA certificate is refused as CA-owned, and audited, before it is answered as revoked.</summary>
    [Fact]
    public async Task A_revoked_CA_certificate_is_refused_and_audited_on_renew()
    {
        var s = await ArrangeAsync(Kind.CaCertificate, restricted: false, revoked: true);

        AssertRefused(await RenewAsync(s), "renew");
        Assert.Single(s.Audit.Rows);
    }

    /// <summary>
    /// The audit row keeps the reason the request gave by its name when it is one, and otherwise
    /// cut short and without control characters.
    /// </summary>
    [Fact]
    public async Task The_audited_reason_is_parsed_or_bounded()
    {
        var s = await ArrangeAsync(Kind.CaCertificate, restricted: false);
        await RevokeAsync(s, "keycompromise");
        await RevokeAsync(s, new string('x', 5000) + "\u0007");

        Assert.Contains("\"KeyCompromise\"", s.Audit.Rows[0].Details);
        Assert.DoesNotContain(new string('x', 65), s.Audit.Rows[1].Details);
        Assert.Contains("not a reason name", s.Audit.Rows[1].Details);
        Assert.DoesNotContain("\\u0007", s.Audit.Rows[1].Details);
    }
}
