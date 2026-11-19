using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// What the instance tells an anonymous visitor, and where the ACME directory went. The two
/// anonymous JSON endpoints behind the public pages name no protocol; the CA list carries the
/// SHA-256 fingerprint a visitor compares a download against; and the list of CAs that serve
/// ACME, with their directory URLs, is a signed-in read under <c>/api/v1/user/acme</c>.
/// </summary>
public sealed class PublicDisclosureEndpointTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.";

    private static readonly JsonSerializerOptions Camel = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private static JsonElement Json(object? value) => JsonDocument.Parse(JsonSerializer.Serialize(value, Camel)).RootElement;

    private sealed class FlagStub(params string[] enabled) : IFeatureFlagService
    {
        private readonly HashSet<string> _enabled = new(enabled, StringComparer.OrdinalIgnoreCase);
        public bool IsEnabled(string flagName) => _enabled.Contains(flagName);
        public string? GetValue(string flagName) => null;
        public (bool Enabled, string? Value)? Get(string flagName) => (IsEnabled(flagName), null);
        public void InvalidateCache() { }
    }

    private static X509Certificate2 SelfSignedCa(string cn)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(cn, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    /// <summary>Seeds an enabled CA with its certificate, and an ACME row when <paramref name="acme"/> is set.</summary>
    private static (CertificateAuthorityEntity Ca, X509Certificate2 Cert) SeedCa(
        ModularCADbContext db, string name, string? label, Guid? space, bool? acme, bool enabled = true, bool ssh = false)
    {
        var cert = SelfSignedCa($"CN={name}");
        var entity = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = cert.SerialNumber,
            Pem = cert.ExportCertificatePem(),
            RawCertificate = cert.RawData,
            SubjectDN = cert.Subject,
            Issuer = cert.Issuer,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
            IsCA = true,
        };
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(),
            Name = name,
            Label = label,
            Type = "Root",
            SpaceId = space,
            IsEnabled = enabled,
            IsSshCa = ssh,
            CertificateId = entity.CertificateId,
            Certificate = entity,
        };
        db.Certificates.Add(entity);
        db.CertificateAuthorities.Add(ca);
        if (acme is bool on)
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "ACME", IsEnabled = on });
        // Another protocol on every CA, so a response that still listed protocols would show it.
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "EST", IsEnabled = true });
        db.SaveChanges();
        return (ca, cert);
    }

    // ---- /api/v1/public/info ---------------------------------------------------------------

    [Fact]
    public void The_anonymous_info_response_names_no_protocol_and_keeps_the_source_offer()
    {
        var type = ApiAssembly.TypeNamed(Ns + "Public.PublicInfoController");
        var config = new SystemConfig();
        config.Https.PublicDomain = "pki.example.test";
        var controller = (ControllerBase)Activator.CreateInstance(type, config)!;
        var http = new DefaultHttpContext();
        http.Request.Scheme = "https";
        http.Request.Host = new HostString("pki.example.test");
        controller.ControllerContext = new ControllerContext { HttpContext = http };

        var body = Json(Assert.IsType<OkObjectResult>(type.GetMethod("GetInfo")!.Invoke(controller, [])).Value);

        Assert.Equal(
            ["license", "publicDomain", "publicHttpsBaseUrl", "sourceCodeUrl"],
            body.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal(config.SourceCode.EffectiveUrl, body.GetProperty("sourceCodeUrl").GetString());
        Assert.Equal(config.SourceCode.License, body.GetProperty("license").GetString());
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("sourceCodeUrl").GetString()));
    }

    // ---- /api/v1/public/ca -----------------------------------------------------------------

    private static async Task<JsonElement> PublicCaListAsync(ModularCADbContext db)
    {
        var type = ApiAssembly.TypeNamed(Ns + "Public.PublicCaCertController");
        var controller = (ControllerBase)Activator.CreateInstance(type, new CertificateStore(db), db, new CaServiceUrlService(db))!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        var result = await (Task<IActionResult>)type.GetMethod("ListCAs")!.Invoke(controller, null)!;
        return Json(Assert.IsType<OkObjectResult>(result).Value);
    }

    [Fact]
    public async Task The_anonymous_ca_list_carries_no_protocol_list()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "Issuing", "issuing", space: null, acme: true);

        var row = Assert.Single((await PublicCaListAsync(db)).EnumerateArray().ToList());

        Assert.Equal(
            [
                "caIssuerUrls", "cdpUrls", "isDefault", "isRoot", "issuer", "keyAlgorithm", "keySize", "label",
                "lastCrlGenerated", "name", "notAfter", "notBefore", "ocspUrls", "serialNumber",
                "sha256Fingerprint", "signatureAlgorithm", "subjectDN", "type",
            ],
            row.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        var text = row.GetRawText();
        Assert.DoesNotContain("/acme/", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/est/", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_anonymous_ca_list_carries_the_sha256_fingerprint_of_each_certificate()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "Issuing", "issuing", space: null, acme: null);

        var row = Assert.Single((await PublicCaListAsync(db)).EnumerateArray().ToList());

        var expected = Convert.ToHexString(SHA256.HashData(cert.RawData));
        Assert.Equal(expected, row.GetProperty("sha256Fingerprint").GetString());
        Assert.Equal(cert.GetCertHashString(HashAlgorithmName.SHA256), row.GetProperty("sha256Fingerprint").GetString());
        Assert.Matches("^[0-9A-F]{64}$", expected);
    }

    // ---- /api/v1/user/acme -----------------------------------------------------------------

    /// <summary>
    /// Calls <c>GET /api/v1/user/acme</c> for a caller with <paramref name="fence"/>.
    /// <paramref name="eabRequiredInstanceWide"/> is the instance-wide
    /// <c>Acme.ExternalAccountRequired</c> setting the controller is given.
    /// </summary>
    private static async Task<List<JsonElement>> UserAcmeAsync(
        ModularCADbContext db, SpaceFence fence, IFeatureFlagService flags, bool eabRequiredInstanceWide = false)
    {
        var type = ApiAssembly.TypeNamed(Ns + "User.UserAcmeController");
        var config = new SystemConfig();
        config.Https.PublicDomain = "pki.example.test";
        config.Https.PublicPort = 443;
        config.Acme.ExternalAccountRequired = eabRequiredInstanceWide;
        var controller = (ControllerBase)Activator.CreateInstance(type, db, config, flags)!;
        var http = new DefaultHttpContext();
        SpaceFence.Store(http, fence);
        controller.ControllerContext = new ControllerContext { HttpContext = http };
        var result = await (Task<IActionResult>)type.GetMethod("List")!.Invoke(controller, null)!;
        return Json(Assert.IsType<OkObjectResult>(result).Value).EnumerateArray().ToList();
    }

    private static SpaceFence InstanceWide() => SpaceFence.Of([], instanceScope: true, isSystemAdmin: true);

    [Fact]
    public async Task The_user_acme_list_holds_only_cas_with_acme_on_and_gives_their_directory_urls()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "Web", "web", space: null, acme: true);
        SeedCa(db, "Acme Off", "acme-off", space: null, acme: false);
        SeedCa(db, "No Row", "no-row", space: null, acme: null);
        SeedCa(db, "Disabled", "disabled", space: null, acme: true, enabled: false);
        SeedCa(db, "Ssh", "ssh", space: null, acme: true, ssh: true);
        SeedCa(db, "System Signing CA", "system-signing-ca", space: null, acme: true);
        SeedCa(db, "Unlabelled", null, space: null, acme: true);

        var rows = await UserAcmeAsync(db, InstanceWide(), new FlagStub("ACME.Enabled"));

        var row = Assert.Single(rows);
        Assert.Equal("Web", row.GetProperty("name").GetString());
        Assert.Equal("web", row.GetProperty("label").GetString());
        Assert.Equal("https://pki.example.test/acme/web/directory", row.GetProperty("directoryUrl").GetString());
        Assert.Equal(
            ["directoryUrl", "eabRequired", "isDefault", "label", "name"],
            row.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.False(row.GetProperty("eabRequired").GetBoolean());
    }

    /// <summary>
    /// A CA whose own ACME configuration requires external account binding says so on its row,
    /// and a CA beside it that does not is not marked: the page's notice is per CA.
    /// </summary>
    [Fact]
    public async Task The_user_acme_list_marks_the_ca_whose_own_setting_requires_external_account_binding()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (strict, _) = SeedCa(db, "Strict", "strict", space: null, acme: true);
        SeedCa(db, "Open", "open", space: null, acme: true);
        var strictAcme = db.CaProtocolConfigs.Single(c => c.CaId == strict.Id && c.Protocol == "ACME");
        strictAcme.AcmeRequireEab = true;
        db.SaveChanges();

        var rows = await UserAcmeAsync(db, InstanceWide(), new FlagStub("ACME.Enabled"));

        Assert.Equal(2, rows.Count);
        Assert.True(rows.Single(r => r.GetProperty("label").GetString() == "strict").GetProperty("eabRequired").GetBoolean());
        Assert.False(rows.Single(r => r.GetProperty("label").GetString() == "open").GetProperty("eabRequired").GetBoolean());
    }

    /// <summary>
    /// The instance-wide setting requires a binding at every CA, as new-account enforces it, so
    /// every row says so whatever the CA's own setting.
    /// </summary>
    [Fact]
    public async Task The_user_acme_list_marks_every_ca_when_the_instance_requires_external_account_binding()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "Web", "web", space: null, acme: true);
        SeedCa(db, "Mail", "mail", space: null, acme: true);

        var rows = await UserAcmeAsync(db, InstanceWide(), new FlagStub("ACME.Enabled"), eabRequiredInstanceWide: true);

        Assert.Equal(2, rows.Count);
        Assert.All(rows, r => Assert.True(r.GetProperty("eabRequired").GetBoolean()));
    }

    [Fact]
    public async Task The_user_acme_list_is_empty_while_acme_is_switched_off_instance_wide()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "Web", "web", space: null, acme: true);

        Assert.Empty(await UserAcmeAsync(db, InstanceWide(), new FlagStub("EST.Enabled")));
    }

    [Fact]
    public async Task The_user_acme_list_shows_a_space_caller_only_the_cas_of_their_spaces()
    {
        using var db = InMemoryDbContextFactory.Create();
        var mine = Guid.NewGuid();
        SeedCa(db, "Mine", "mine", space: mine, acme: true);
        SeedCa(db, "Theirs", "theirs", space: Guid.NewGuid(), acme: true);
        SeedCa(db, "Instance", "instance", space: null, acme: true);

        var rows = await UserAcmeAsync(db, SpaceFence.Of([mine], instanceScope: false), new FlagStub("ACME.Enabled"));

        Assert.Equal("mine", Assert.Single(rows).GetProperty("label").GetString());
    }

    /// <summary>
    /// The list is not for anonymous callers: the controller carries the <c>CaUser</c> policy and
    /// no anonymous exemption, and that policy, evaluated through the real policy set and
    /// handler, refuses a caller who is not signed in.
    /// </summary>
    [Fact]
    public async Task The_user_acme_list_refuses_an_anonymous_caller()
    {
        var type = ApiAssembly.TypeNamed(Ns + "User.UserAcmeController");
        var action = type.GetMethod("List")!;
        var attributes = type.GetCustomAttributes(true).Concat(action.GetCustomAttributes(true)).ToList();
        Assert.Empty(attributes.OfType<IAllowAnonymous>());
        var authorize = Assert.Single(attributes.OfType<AuthorizeAttribute>());
        Assert.Equal("CaUser", authorize.Policy);

        using var db = InMemoryDbContextFactory.Create();
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity()) };
        http.Request.Method = "GET";
        http.Request.Path = "/api/v1/user/acme";
        var accessor = new HttpContextAccessor { HttpContext = http };
        var groupAuth = new CaGroupAuthorizationService(db, NullLogger<CaGroupAuthorizationService>.Instance, null, accessor);
        var services = new ServiceCollection().AddLogging().AddAuthorizationCore(PolicyDefinitions.AddTo);
        services.AddSingleton<IAuthorizationHandler>(
            new CaGroupAuthorizationHandler(groupAuth, accessor, db, NullLogger<CaGroupAuthorizationHandler>.Instance));
        var authorization = services.BuildServiceProvider().GetRequiredService<IAuthorizationService>();

        var outcome = await authorization.AuthorizeAsync(http.User, http, authorize.Policy!);

        Assert.False(outcome.Succeeded);
    }

    /// <summary>Reads only: nothing on the controller changes state, so nothing needs a mode gate.</summary>
    [Fact]
    public void The_user_acme_controller_only_reads()
    {
        var type = ApiAssembly.TypeNamed(Ns + "User.UserAcmeController");
        var verbs = type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .SelectMany(m => m.GetCustomAttributes(true).OfType<Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute>())
            .SelectMany(a => a.HttpMethods)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        Assert.Equal(["GET"], verbs);
    }
}
