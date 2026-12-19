using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The expiry the public enrollment page and cert-manager ask issuance for when the client names
/// none (<see cref="UnnamedExpiry"/>): with no default validity on the effective profile, the
/// lesser of its maximum and the stored row's own (a year when blank), which is what these paths
/// issued before 0.4.7, so an upgrade lengthens no certificate; with a default, none, so issuance
/// gives the default.
/// </summary>
public sealed class UnnamedExpiryPathTests
{
    private static readonly DateTime Start = new(2026, 3, 1, 0, 0, 0, DateTimeKind.Utc);

    // ── The rule ────────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(null, "P397D", null, 365)]      // a blank child under Main Certificate Profile: a year, as before
    [InlineData(null, "P2Y", null, 365)]        // under Device Client: a year, as before
    [InlineData("P30D", "P30D", null, 30)]      // its own maximum
    [InlineData("P2Y", "P397D", null, 397)]     // refused before; the effective maximum now
    [InlineData(null, null, null, 365)]         // no maximum anywhere: a year
    public void Without_a_default_it_is_the_lesser_of_the_effective_maximum_and_the_rows_own(string? ownMax, string? effectiveMax, string? effectiveDefault, int days)
    {
        var stored = new CertProfileEntity { Name = "Child", ValidityPeriodMax = ownMax };
        var effective = new EffectiveCertProfile { ValidityPeriodMax = effectiveMax, ValidityPeriodDefault = effectiveDefault };

        Assert.Equal(Start.AddDays(days), UnnamedExpiry.For(stored, effective, Start));
    }

    [Fact]
    public void With_a_default_it_names_none_so_issuance_gives_the_default()
    {
        var stored = new CertProfileEntity { Name = "Child" };
        Assert.Null(UnnamedExpiry.For(stored, new EffectiveCertProfile { ValidityPeriodMax = "P397D", ValidityPeriodDefault = "P90D" }, Start));
    }

    // ── The paths ───────────────────────────────────────────────────────────────────────────

    /// <summary>Records the window each issuance is asked for and answers with a placeholder certificate.</summary>
    public class RecordingIssuance : DispatchProxy
    {
        public List<(DateTime? NotBefore, DateTime? NotAfter)> Windows { get; } = [];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(ICertificateIssuanceService.IssueCertificateAsync) && args!.Length >= 3)
            {
                Windows.Add(((DateTime?)args[1], (DateTime?)args[2]));
                return Task.FromResult(new IssuanceResult("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----"));
            }
            throw new NotSupportedException(targetMethod.Name);
        }
    }

    private sealed record World(ModularCADbContext Db, Guid CaId, Guid Signing, Guid Child, Guid Request);

    /// <summary>A CA, its signing profile, a parent profile and a child that inherits with its own maximum blank.</summary>
    private static World Seed(string parentMax, string? childDefault)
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
        var parent = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Parent", ValidityPeriodMax = parentMax };
        var child = new CertProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Child", InheritanceEnabled = true, InheritsFromId = parent.Id, ValidityPeriodDefault = childDefault,
        };
        var request = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "open", CertificateAuthorityId = caId };
        db.SigningProfiles.Add(signing);
        db.CertProfiles.AddRange(parent, child);
        db.RequestProfiles.Add(request);
        db.SaveChanges();
        return new World(db, caId, signing.Id, child.Id, request.Id);
    }

    private static string CsrPem()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=device", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
    }

    /// <summary>Submits the public enrollment page for a token naming the world's profiles and returns the window issuance was asked for.</summary>
    private static async Task<(DateTime? NotBefore, DateTime? NotAfter)> PublicEnrollmentAsync(World w)
    {
        var service = DispatchProxy.Create<IEnrollmentTokenService, ProtocolRefusalAuditEndpointTests.OneToken>();
        var tokens = (ProtocolRefusalAuditEndpointTests.OneToken)(object)service;
        tokens.Token = new EnrollmentTokenEntity
        {
            Id = Guid.NewGuid(), NamedTarget = true, Protocol = "QR", CertificateAuthorityId = w.CaId,
            SigningProfileId = w.Signing, CertProfileId = w.Child, RequestProfileId = w.Request,
        };
        tokens.Spendable = true;
        var issuance = DispatchProxy.Create<ICertificateIssuanceService, RecordingIssuance>();
        var profiles = new ProfileResolutionService(w.Db, NullLogger<ProfileResolutionService>.Instance);
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.PublicEnrollmentController"),
            service, issuance, new RequestProfileValidationService(w.Db, profiles), profiles, w.Db, new RecordingAuditService())!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.QrEnrollmentRequest"))!;
        request.GetType().GetProperty("CsrPem")!.SetValue(request, CsrPem());

        await (Task<IActionResult>)controller.GetType().GetMethod("SubmitEnrollment")!.Invoke(controller, ["the-token", request])!;

        return Assert.Single(((RecordingIssuance)(object)issuance).Windows);
    }

    /// <summary>Signs through cert-manager with the world's profiles and no duration, and returns the window issuance was asked for.</summary>
    private static async Task<(DateTime? NotBefore, DateTime? NotAfter)> CertManagerAsync(World w)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.CertManagerController");
        var logger = typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null);
        var config = new SystemConfig();
        config.CertManager.DefaultSigningProfileId = w.Signing;
        config.CertManager.DefaultCertProfileId = w.Child;
        var issuance = DispatchProxy.Create<ICertificateIssuanceService, RecordingIssuance>();
        var controller = (ControllerBase)Activator.CreateInstance(type, w.Db, issuance, config, new RecordingAuditService(), logger)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        var requestType = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.CertManagerSignRequest");
        var request = Activator.CreateInstance(requestType)!;
        requestType.GetProperty("Csr")!.SetValue(request, Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(CsrPem())));

        try
        {
            await (Task<IActionResult>)type.GetMethod("Sign")!.Invoke(controller, [request])!;
        }
        catch (Exception)
        {
            // What follows issuance reads the placeholder certificate; only the window matters here.
        }

        return Assert.Single(((RecordingIssuance)(object)issuance).Windows);
    }

    [Theory]
    [InlineData("P397D")]
    [InlineData("P2Y")]
    public async Task The_public_enrollment_page_issues_a_blank_child_what_it_issued_before(string parentMax)
    {
        var (notBefore, notAfter) = await PublicEnrollmentAsync(Seed(parentMax, childDefault: null));

        Assert.InRange((notAfter!.Value - notBefore!.Value).TotalDays, 365, 366);
    }

    [Theory]
    [InlineData("P397D")]
    [InlineData("P2Y")]
    public async Task Cert_manager_issues_a_blank_child_what_it_issued_before(string parentMax)
    {
        var (notBefore, notAfter) = await CertManagerAsync(Seed(parentMax, childDefault: null));

        Assert.InRange((notAfter!.Value - notBefore!.Value).TotalDays, 365, 366);
    }

    [Fact]
    public async Task Both_leave_a_default_validity_to_issuance()
    {
        Assert.Null((await PublicEnrollmentAsync(Seed("P397D", childDefault: "P90D"))).NotAfter);
        Assert.Null((await CertManagerAsync(Seed("P397D", childDefault: "P90D"))).NotAfter);
    }
}
