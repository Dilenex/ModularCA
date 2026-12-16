using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Settings;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;

namespace ModularCA.Tests.Api;

/// <summary>
/// An instance with a root CA, the Web TLS certificate profile and a Web TLS certificate issued
/// and in service, for the tests of the three paths that replace it: the reissue endpoint, the
/// scheduled renewal and the provisioning at start. Its <c>config</c> folder is under a temporary
/// directory of its own (<see cref="Base"/>), holding <c>api-tls.pfx</c> and <c>config.yaml</c>
/// as an installed instance has them, so that nothing is written to the directory every test
/// shares.
/// </summary>
internal sealed class WebTlsWorld : IDisposable
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    /// <summary>The password the certificate file in service was written under.</summary>
    public const string FirstPassword = "first-password";

    public NameConstraintIssuanceTests.IssuanceWorld World { get; } = new();
    public string Base { get; } = Directory.CreateTempSubdirectory("modularca-webtls-").FullName;
    public SystemConfig Config { get; } = new();
    public ApiCertificateProvider Provider { get; } = new();
    public RecordingAuditService Audit { get; } = new();
    public CsrService Csr { get; }
    public SettingsPersistence Persistence { get; }
    public EnvVarConfigOverlay Environment { get; } = new();
    public Guid Actor { get; } = Guid.NewGuid();
    public CertificateAuthorityEntity Root { get; private set; } = null!;
    public SigningProfileEntity Signing { get; private set; } = null!;
    public CertProfileEntity WebTlsProfile { get; private set; } = null!;

    /// <summary>Issues in place of the world's issuance service for the reissue endpoint, when a test sets it.</summary>
    public ModularCA.Shared.Interfaces.ICertificateIssuanceService? IssuanceOverride { get; set; }

    public string ConfigDirectory => Path.Combine(Base, "config");
    public string PfxPath => Path.Combine(ConfigDirectory, "api-tls.pfx");
    public string ConfigYamlPath => Path.Combine(ConfigDirectory, "config.yaml");

    private WebTlsWorld()
    {
        Directory.CreateDirectory(ConfigDirectory);
        Csr = new CsrService(World.Db, new HeldKeyService(World.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService()));
        Persistence = new SettingsPersistence(Config, Environment, ConfigYamlPath);
    }

    /// <summary>
    /// The world with a Web TLS certificate of <paramref name="algorithm"/> and
    /// <paramref name="size"/> issued by the root, loaded into the provider and written to
    /// <see cref="PfxPath"/> under <see cref="FirstPassword"/>, which <c>config.yaml</c> records.
    /// </summary>
    public static async Task<WebTlsWorld> CreateAsync(string algorithm = "ECDSA", int size = 256)
    {
        var w = new WebTlsWorld();
        var db = w.World.Db;
        db.OIDOptions.Add(new OIDOptionEntity { OID = "1.3.6.1.5.5.7.3.1", FriendlyName = "serverAuth", KeyUsage = "Extended" });
        w.WebTlsProfile = new CertProfileEntity
        {
            Name = SystemCertProfiles.WebTls, IsCaProfile = false,
            KeyUsages = "[\"Digital Signature\"]", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]",
            AllowedKeyAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms),
            AllowedKeySizes = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeySizes),
            AllowedSignatureAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms),
            ValidityPeriodMin = "P1D", ValidityPeriodMax = "P397D", ExpiryNeverWarn = true,
        };
        db.CertProfiles.Add(w.WebTlsProfile);
        db.SaveChanges();

        // The root's space is the instance's primary one, which may issue the instance's own
        // Web TLS certificate (WebTlsProvisioningService.ResolveSigningProfileAsync).
        db.Spaces.Single(s => s.Id == w.World.SpaceId).CanBeDeleted = false;
        db.SaveChanges();

        w.Root = await w.World.Creation.CreateRootAsync("Web TLS Root", "Acme", null, null, null, "US", "ECDSA", 256, 5, null, w.World.SpaceId);
        w.Signing = db.SigningProfiles.Single(p => p.IssuerId == w.Root.CertificateId);
        if (!db.AllowedCertProfileSigningProfiles.Any(l => l.CertProfileId == w.WebTlsProfile.Id && l.SigningProfileId == w.Signing.Id))
        {
            db.AllowedCertProfileSigningProfiles.Add(new AllowedCertProfileSigningProfileEntity { CertProfileId = w.WebTlsProfile.Id, SigningProfileId = w.Signing.Id });
            db.SaveChanges();
        }

        var (certificate, keys) = await w.IssueAsync(algorithm, size);
        var pfx = Pfx(certificate, keys.Private, FirstPassword);
        File.WriteAllBytes(w.PfxPath, pfx);
        w.Provider.SetCertificate(X509CertificateLoader.LoadPkcs12(pfx, FirstPassword, X509KeyStorageFlags.EphemeralKeySet));
        w.Config.Https.Mode = "SelfIssued";
        w.Config.Https.CertificatePath = "config/api-tls.pfx";
        w.Config.Https.CertificatePassword = FirstPassword;
        w.Persistence.WriteFile();
        return w;
    }

    /// <summary>Issues a Web TLS certificate for <c>console.test</c> under the root, with a new key.</summary>
    public async Task<(Org.BouncyCastle.X509.X509Certificate Certificate, AsymmetricCipherKeyPair Keys)> IssueAsync(string algorithm, int size)
    {
        var (csrId, keys) = await Csr.GenerateInfrastructureCsrAsync(
            "CN=console.test,O=Acme", algorithm, size, WebTlsProfile.Id, Signing.Id, ["DNS:console.test", "IP:127.0.0.1"]);
        var issued = await World.Issuance.IssueCertificateAsync(csrId, DateTime.UtcNow, DateTime.UtcNow.AddDays(90));
        return (CertificateUtil.ParseFromPem(issued.Pem), keys);
    }

    /// <summary>A PKCS#12 file holding <paramref name="certificate"/> and its key.</summary>
    public static byte[] Pfx(Org.BouncyCastle.X509.X509Certificate certificate, AsymmetricKeyParameter privateKey, string password)
    {
        var store = new Pkcs12StoreBuilder().Build();
        store.SetKeyEntry("api-tls", new AsymmetricKeyEntry(privateKey), [new X509CertificateEntry(certificate)]);
        using var stream = new MemoryStream();
        store.Save(stream, password.ToCharArray(), new SecureRandom());
        return stream.ToArray();
    }

    /// <summary>The serial of the certificate in service, as the database stores it.</summary>
    public string ServingSerial => CertificateUtil.NormalizeSerialForLookup(Provider.GetCertificate()!.SerialNumber);

    /// <summary>
    /// A scheduled renewal job over this world, writing under <see cref="Base"/>. The renewal
    /// window is widened so that the certificate in service is due.
    /// </summary>
    public ModularCA.Core.Services.SchedulerJobs.TlsRenewalJob RenewalJob()
    {
        Config.Https.RenewalWindow = "P365D";
        var services = new ServiceCollection().BuildServiceProvider();
        return new ModularCA.Core.Services.SchedulerJobs.TlsRenewalJob(
            services, Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Core.Services.SchedulerJobs.TlsRenewalJob>.Instance,
            World.Db, null!, Provider, Config, Audit,
            InstanceCeremonyEndpointTests.Fake<INotificationService>.Create(),
            Csr, World.Issuance,
            new SchedulerJobRunner(services, Microsoft.Extensions.Logging.Abstractions.NullLogger<SchedulerJobRunner>.Instance, Config, "test"))
        {
            BaseDirectory = Base,
        };
    }

    /// <summary>
    /// The provisioning at start over this world, writing under <see cref="Base"/>, issuing
    /// through <paramref name="issuance"/> when given (the world's issuance otherwise) and
    /// asking <paramref name="signer"/> for its health when given.
    /// </summary>
    public WebTlsProvisioningService Provisioning(
        ModularCA.Shared.Interfaces.ICertificateIssuanceService? issuance = null,
        ModularCA.Shared.Signing.ISigningService? signer = null,
        Microsoft.Extensions.Logging.ILogger<WebTlsProvisioningService>? logger = null)
    {
        var services = new ServiceCollection()
            .AddSingleton(World.Db)
            .AddSingleton<ModularCA.Shared.Interfaces.ICsrService>(Csr)
            .AddSingleton<ModularCA.Shared.Interfaces.ICertificateIssuanceService>(issuance ?? World.Issuance)
            .AddSingleton<ModularCA.Shared.Interfaces.IAuditService>(Audit)
            .BuildServiceProvider();
        return new WebTlsProvisioningService(
            services.GetRequiredService<IServiceScopeFactory>(), Config, Provider, Environment,
            logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<WebTlsProvisioningService>.Instance,
            settingsPersistence: Persistence, signer: signer)
        {
            BaseDirectory = Base,
        };
    }

    /// <summary>The certificate in <see cref="PfxPath"/>, opened with <paramref name="password"/>; throws when it does not open.</summary>
    public X509Certificate2 OpenPfx(string password)
        => X509CertificateLoader.LoadPkcs12FromFile(PfxPath, password, X509KeyStorageFlags.EphemeralKeySet);

    /// <summary>The names of the files in the <c>config</c> folder, sorted.</summary>
    public List<string> ConfigFiles() => Directory.GetFiles(ConfigDirectory).Select(Path.GetFileName).Order(StringComparer.Ordinal).ToList()!;

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "web-tls-admin" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>
    /// Calls <c>POST /api/v1/admin/webtls/reissue</c> on a controller built over this world, with
    /// a step-up token for it, and returns the status and the body as JSON. Properties left out
    /// of <paramref name="body"/> keep the request's defaults.
    /// </summary>
    /// <param name="services">Replaces the request's services; by default they carry <see cref="Persistence"/>.</param>
    public async Task<(int Status, JsonElement Body)> ReissueAsync(IServiceProvider? services, params (string Name, object? Value)[] body)
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var token = Guid.NewGuid().ToString("N");
        cache.SetString($"mfa-stepup:{Actor}:{StepUpOps.ReissueCert}:webtls", token);

        var controller = Controller(cache);
        var type = controller.GetType();
        type.GetProperty("BaseDirectory", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(controller, Base);
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", Actor.ToString())], "test")),
            RequestServices = services ?? new ServiceCollection().AddSingleton(Persistence).BuildServiceProvider(),
        };
        type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });

        var request = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "ReissueWebTlsRequest"))!;
        foreach (var (name, value) in body)
            request.GetType().GetProperty(name)!.SetValue(request, value);

        var result = await (Task<IActionResult>)type.GetMethod("ReissueWebTls")!.Invoke(controller, [request, token])!;
        var objectResult = result as ObjectResult;
        var status = objectResult?.StatusCode ?? (result as StatusCodeResult)?.StatusCode ?? 200;
        var json = JsonSerializer.SerializeToElement(objectResult?.Value ?? new { });
        return (status, json);
    }

    /// <summary>An <c>AdminWebTlsController</c> over this world, reached by reflection: the test project has no compile-time reference to the API.</summary>
    private object Controller(IDistributedCache cache)
        => Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminWebTlsController"),
            World.Db, IssuanceOverride ?? World.Issuance, Csr, NameConstraintIssuanceTests.IssuanceWorld.RevokingRevocation.Over(World.Db),
            Provider, cache, new CurrentUserStub(Actor), Audit, Config, Environment)!;

    /// <summary>
    /// Calls the <c>GetStatus</c> action (<c>GET /api/v1/admin/webtls</c>) on a controller built
    /// over this world and returns the status and the body serialized with the web defaults
    /// (camel case) the API uses. The action is called directly: routing, authorization and the
    /// API's own serializer options are not exercised.
    /// </summary>
    public async Task<(int Status, JsonElement Body)> StatusAsync()
    {
        var controller = Controller(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("GetStatus")!.Invoke(controller, [])!;
        var objectResult = (ObjectResult)result;
        var json = JsonSerializer.SerializeToElement(objectResult.Value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        return (objectResult.StatusCode ?? 200, json);
    }

    /// <summary><see cref="ReissueAsync(IServiceProvider?, ValueTuple{string, object?}[])"/> for the given key, with the names in service.</summary>
    public Task<(int Status, JsonElement Body)> ReissueWithKeyAsync(string algorithm, int size)
        => ReissueAsync(null,
            ("CommonName", "console.test"), ("Organization", "Acme"),
            ("Sans", new List<string> { "DNS:console.test", "IP:127.0.0.1" }),
            ("ValidityDays", (int?)90), ("KeyAlgorithm", algorithm), ("KeySize", size));

    public void Dispose()
    {
        try { Directory.Delete(Base, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* a temporary directory; left to the system */ }
    }
}
