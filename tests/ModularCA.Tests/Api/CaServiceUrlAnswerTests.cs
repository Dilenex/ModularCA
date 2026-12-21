using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>GET</c> and <c>PUT /api/v1/admin/ca-service-urls/{caCertificateId}</c> answer the setting's
/// own fields, never the entity. The PUT loads the CA certificate first (tracked, through the
/// certificate store) and then the setting in the same context, so EF filled in the setting's
/// <c>caCertificate</c> and the answer carried the CA certificate row, its wrapped private key
/// included.
/// </summary>
public sealed class CaServiceUrlAnswerTests
{
    private static readonly byte[] KeyMaterial = Encoding.UTF8.GetBytes("wrapped-ca-key-material-4471");

    private sealed class CurrentUserStub : ICurrentUserService
    {
        public Guid? UserId { get; } = Guid.NewGuid();
        public UserEntity? User { get; } = new UserEntity { Id = Guid.NewGuid(), Username = "sysadmin" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static (ModularCADbContext Db, Guid CaCertId) Seed()
    {
        var db = InMemoryDbContextFactory.Create();
        var certId = Guid.NewGuid();
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = certId, SerialNumber = "0A1B2C3D", SubjectDN = "CN=Root", Issuer = "CN=Root", IsCA = true,
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddYears(1), IssuerCertificateId = certId, EncryptedPrivateKey = KeyMaterial,
            PrivateKeyWrap = "wrap-marker-9921",
        });
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Root", Label = "root", CertificateId = certId, Type = "Root", IsEnabled = true });
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = certId, PublicBaseUrl = "https://old.example.com" });
        db.SaveChanges();
        db.ChangeTracker.Clear();
        return (db, certId);
    }

    private static ControllerBase Controller(ModularCADbContext db)
    {
        var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCaServiceUrlController"),
            new CaServiceUrlService(db), new CertificateStore(db), db, new RecordingAuditService(), new CurrentUserStub())!;
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([], "test")) };
        SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
        controller.ControllerContext = new ControllerContext { HttpContext = http };
        return controller;
    }

    private static string Json(IActionResult result)
    {
        var services = new ServiceCollection().AddLogging();
        services.AddControllers().AddJsonOptions(o =>
            ApiAssembly.TypeNamed("ModularCA.API.Json.ApiJsonOptions").GetMethod("Apply")!.Invoke(null, [o.JsonSerializerOptions]));
        var options = services.BuildServiceProvider().GetRequiredService<IOptions<JsonOptions>>().Value.JsonSerializerOptions;
        var value = Assert.IsType<OkObjectResult>(result).Value!;
        return JsonSerializer.Serialize(value, value.GetType(), options);
    }

    private static void AssertOnlyTheSetting(string json, Guid caCertId, string url)
    {
        var root = JsonDocument.Parse(json).RootElement;
        Assert.Equal(["caCertificateId", "createdAt", "id", "publicBaseUrl", "updatedAt"], root.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(caCertId, root.GetProperty("caCertificateId").GetGuid());
        Assert.Equal(url, root.GetProperty("publicBaseUrl").GetString());
        Assert.DoesNotContain(Convert.ToBase64String(KeyMaterial), json);
        Assert.DoesNotContain("wrap-marker-9921", json);
    }

    [Fact]
    public async Task The_save_answers_the_setting_without_the_tracked_ca_certificate()
    {
        var (db, caCertId) = Seed();
        var controller = Controller(db);
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.CaServiceUrlRequest"))!;
        request.GetType().GetProperty("PublicBaseUrl")!.SetValue(request, "https://pki.example.com");

        var result = await (Task<IActionResult>)controller.GetType().GetMethod("CreateOrUpdate")!.Invoke(controller, [caCertId, request])!;

        // The certificate the store loaded is tracked beside the setting, as in the host.
        Assert.NotNull(db.CaServiceUrls.Local.Single().CaCertificate);
        AssertOnlyTheSetting(Json(result), caCertId, "https://pki.example.com");
    }

    [Fact]
    public async Task The_read_answers_the_setting_even_when_the_ca_certificate_is_tracked()
    {
        var (db, caCertId) = Seed();
        Assert.NotNull(await db.Certificates.FindAsync(caCertId));
        var controller = Controller(db);

        var result = await (Task<IActionResult>)controller.GetType().GetMethod("GetByCa")!.Invoke(controller, [caCertId])!;

        AssertOnlyTheSetting(Json(result), caCertId, "https://old.example.com");
    }
}
