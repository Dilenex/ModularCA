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
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// A refusal issuance makes on its own rules answers the caller's error on the integration paths:
/// cert-manager answers 400 with the code and a sentence naming the right limit, and the public
/// token enrollment and the infrastructure API's renew, which answered 500 for every such refusal,
/// answer 400 with the code and nothing of the profile or CA the refusal names.
/// </summary>
public sealed class IssuanceRefusalEndpointTests
{
    private const string Internal = "Max allowed: P90D from the certificate's start. Reduce the validity period or update the cert profile 'Secret-Profile'.";

    /// <summary>An issuance service that refuses every issuance and reissue with <see cref="Refusal"/>.</summary>
    public class RefusingIssuance : DispatchProxy
    {
        public Exception Refusal { get; set; } = null!;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            var inner = targetMethod!.ReturnType.GetGenericArguments()[0];
            return typeof(Task).GetMethods().Single(m => m.Name == nameof(Task.FromException) && m.IsGenericMethod)
                .MakeGenericMethod(inner).Invoke(null, [Refusal]);
        }
    }

    private static ICertificateIssuanceService Refusing(string code)
    {
        var issuance = DispatchProxy.Create<ICertificateIssuanceService, RefusingIssuance>();
        ((RefusingIssuance)(object)issuance).Refusal = new ConfigurationValidationException(Internal, code);
        return issuance;
    }

    private sealed record World(ModularCADbContext Db, Guid CaId, Guid Signing, Guid Profile, Guid Request);

    private static World Seed()
    {
        var db = InMemoryDbContextFactory.Create();
        var caCertificateId = Guid.NewGuid();
        var caId = Guid.NewGuid();
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = caCertificateId, SerialNumber = "01", SubjectDN = "CN=lab", Issuer = "CN=lab", IsCA = true, IssuerCertificateId = caCertificateId,
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(5),
        });
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = caId, Name = "lab", Label = "lab", IsEnabled = true, CertificateId = caCertificateId, SpaceId = Guid.NewGuid(),
        });
        var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "lab-signing", IssuerId = caCertificateId };
        var profile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Device", ValidityPeriodMax = "P1Y" };
        var request = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "open", CertificateAuthorityId = caId };
        db.SigningProfiles.Add(signing);
        db.CertProfiles.Add(profile);
        db.RequestProfiles.Add(request);
        db.SaveChanges();
        return new World(db, caId, signing.Id, profile.Id, request.Id);
    }

    private static string CsrPem()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=device", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
    }

    private static (int Status, string Error, string? Code) Read(IActionResult result)
    {
        var obj = Assert.IsAssignableFrom<ObjectResult>(result);
        using var body = JsonDocument.Parse(JsonSerializer.Serialize(obj.Value));
        return (obj.StatusCode ?? 0, body.RootElement.GetProperty("error").GetString()!,
            body.RootElement.TryGetProperty("code", out var code) ? code.GetString() : null);
    }

    // ── cert-manager ───────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(ErrorCodes.ValidityExceedsProfileMaximum, "certificate profile's validity limits")]
    [InlineData(ErrorCodes.ValidityBelowProfileMinimum, "certificate profile's validity limits")]
    [InlineData(ErrorCodes.ValidityExceedsSpaceCeiling, "space's validity ceiling")]
    [InlineData(ErrorCodes.IssuingCaExpiresTooSoon, "issuing CA ends too soon")]
    public async Task Cert_manager_answers_a_validity_refusal_400_with_its_code_and_the_limit_it_hit(string code, string names)
    {
        var w = Seed();
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.CertManagerController");
        var config = new SystemConfig();
        config.CertManager.DefaultSigningProfileId = w.Signing;
        config.CertManager.DefaultCertProfileId = w.Profile;
        var controller = (ControllerBase)Activator.CreateInstance(type, w.Db, Refusing(code), config, new RecordingAuditService(),
            typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null))!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        var requestType = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.CertManagerSignRequest");
        var request = Activator.CreateInstance(requestType)!;
        requestType.GetProperty("Csr")!.SetValue(request, Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(CsrPem())));

        var (status, error, answered) = Read(await (Task<IActionResult>)type.GetMethod("Sign")!.Invoke(controller, [request])!);

        Assert.Equal(400, status);
        Assert.Equal(code, answered);
        Assert.Contains(names, error);
        Assert.DoesNotContain("Secret-Profile", error);
    }

    // ── public token enrollment ──────────────────────────────────────────────────────────────

    [Fact]
    public async Task The_public_enrollment_page_answers_an_issuance_refusal_400_with_its_code_and_nothing_internal()
    {
        var w = Seed();
        var service = DispatchProxy.Create<IEnrollmentTokenService, ProtocolRefusalAuditEndpointTests.OneToken>();
        var tokens = (ProtocolRefusalAuditEndpointTests.OneToken)(object)service;
        tokens.Token = new EnrollmentTokenEntity
        {
            Id = Guid.NewGuid(), NamedTarget = true, Protocol = "QR", CertificateAuthorityId = w.CaId,
            SigningProfileId = w.Signing, CertProfileId = w.Profile, RequestProfileId = w.Request,
        };
        tokens.Spendable = true;
        var audit = new RecordingAuditService();
        var profiles = new ProfileResolutionService(w.Db, NullLogger<ProfileResolutionService>.Instance);
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.PublicEnrollmentController"),
            service, Refusing(ErrorCodes.ValidityBelowProfileMinimum), new RequestProfileValidationService(w.Db, profiles), profiles, w.Db, audit)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.QrEnrollmentRequest"))!;
        request.GetType().GetProperty("CsrPem")!.SetValue(request, CsrPem());

        var (status, error, code) = Read(await (Task<IActionResult>)controller.GetType().GetMethod("SubmitEnrollment")!.Invoke(controller, ["the-token", request])!);

        Assert.Equal(400, status);
        Assert.Equal(ErrorCodes.ValidityBelowProfileMinimum, code);
        Assert.DoesNotContain("Secret-Profile", error);
        Assert.DoesNotContain("Max allowed", error);
        // The operator still reads the reason.
        Assert.Contains(audit.Outcomes, r => !r.Success && r.Error == Internal);
    }

    // ── the infrastructure API's renew ──────────────────────────────────────────────────────

    private sealed class OneCertificate(CertificateInfoModel info) : ICertificateStore
    {
        public Task<CertificateInfoModel?> GetCertificateInfoAsync(string serialNumber)
            => Task.FromResult<CertificateInfoModel?>(serialNumber == info.SerialNumber ? info : null);
        public Task SaveCertificateAsync(byte[] certificateBytes, CertificateInfoModel info, byte[]? encryptedPrivateKey = null) => throw new NotSupportedException();
        public Task<IEnumerable<CertificateInfoModel>> ListAsync() => throw new NotSupportedException();
        public Task<List<CertificateInfoModel>> GetAllCertificatesAsync() => throw new NotSupportedException();
        public Task<CertificateInfoModel?> GetCertificateByIdAsync(Guid id) => throw new NotSupportedException();
        public Task<CertificateInfoModel?> GetCertificateBySerialNumberAsync(string serialNumber) => throw new NotSupportedException();
        public Task<byte[]?> GetRawCertificateAsync(string serialNumber) => throw new NotSupportedException();
    }

    [Fact]
    public async Task Infra_renew_answers_an_issuance_refusal_400_with_its_code_and_nothing_internal()
    {
        var w = Seed();
        const string serial = "0A:1B";
        var certificateId = Guid.NewGuid();
        w.Db.Certificates.Add(new CertificateEntity
        {
            CertificateId = certificateId, SerialNumber = serial, SubjectDN = "CN=device", Issuer = "CN=lab", Pem = string.Empty, RawCertificate = [],
            SigningProfileId = w.Signing, CertProfileId = w.Profile,
        });
        await w.Db.SaveChangesAsync();
        var config = new SystemConfig();
        config.IntegrationApi.SpaceId = null;
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.InfraController");
        var controller = (ControllerBase)Activator.CreateInstance(type, null, Refusing(ErrorCodes.ValidityExceedsProfileMaximum),
            new OneCertificate(new CertificateInfoModel { CertificateId = certificateId, SerialNumber = serial }), null, null, null, null, w.Db, config)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };

        var (status, error, code) = Read(await (Task<IActionResult>)type.GetMethod("RenewCertificate")!.Invoke(controller, [serial])!);

        Assert.Equal(400, status);
        Assert.Equal(ErrorCodes.ValidityExceedsProfileMaximum, code);
        Assert.DoesNotContain("Secret-Profile", error);
        Assert.DoesNotContain("Max allowed", error);
    }
}
