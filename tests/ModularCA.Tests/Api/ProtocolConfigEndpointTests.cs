using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Drives the real <c>AdminProtocolConfigController</c> over an in-memory database and asserts
/// the three rules live testing produced: SCEP cannot be enabled on a non-RSA authority, a
/// configuration that cannot work carries an advisory saying so, and a protocol disabled
/// system-wide is not listed as configured.
/// </summary>
/// <remarks>
/// The test project does not reference ModularCA.API (it is the host, not a library), so the
/// controller is loaded from its build output and invoked by reflection the way the role tests
/// load it. That keeps the assertions on the endpoint itself rather than on a helper the
/// endpoint might stop calling.
/// </remarks>
public sealed class ProtocolConfigEndpointTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminProtocolConfigController";
    private const string RequestName = "ModularCA.API.Controllers.v1.Admin.ProtocolConfigUpdateRequest";

    private static readonly Guid Operator = Guid.NewGuid();

    // ---- fixtures -------------------------------------------------------------------------

    private static string RsaCaPem()
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test RSA CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return cert.ExportCertificatePem();
    }

    private static string EcdsaCaPem()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=Test EC CA", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return cert.ExportCertificatePem();
    }

    private static Guid SeedCa(ModularCADbContext db, string pem, params string[] configuredProtocols)
    {
        var cert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = Guid.NewGuid().ToString("N"),
            Pem = pem,
            SubjectDN = "CN=Test CA",
            Issuer = "CN=Test CA",
            IsCA = true,
            NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddYears(1),
        };
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(),
            Name = "Test CA",
            Label = "test-ca",
            SpaceId = Guid.NewGuid(),
            CertificateId = cert.CertificateId,
            Certificate = cert,
        };
        db.Certificates.Add(cert);
        db.CertificateAuthorities.Add(ca);
        // Each row is configured so that nothing but the CA's key can stop it: both profiles,
        // the signing one issuing from this CA, and EST with an authentication method on.
        if (configuredProtocols.Length > 0)
        {
            var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "seeded-signing", IssuerId = cert.CertificateId };
            var leaf = new CertProfileEntity { Id = Guid.NewGuid(), Name = "seeded-leaf", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
            db.SigningProfiles.Add(signing);
            db.CertProfiles.Add(leaf);
            foreach (var protocol in configuredProtocols)
                db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
                {
                    CaId = ca.Id, Protocol = protocol, IsEnabled = true,
                    SigningProfileId = signing.Id, CertProfileId = leaf.Id, EstHttpAuthEnabled = true,
                });
        }
        db.SaveChanges();
        return ca.Id;
    }

    // ---- reflection plumbing --------------------------------------------------------------

    private static object NewController(ModularCADbContext db, IFeatureFlagService flags, IDistributedCache cache)
        => Activator.CreateInstance(
            ApiAssembly.TypeNamed(ControllerName),
            db,
            new RecordingAuditService(),
            new CurrentUserStub(Operator),
            cache,
            new List<IEnrollmentProtocol>(),
            flags,
            new ModularCA.Core.Services.Ocsp.OcspResponderReadiness(db, new StubSecurityPolicyService(), flags))!;

    private static void GiveHttpContext(object controller)
    {
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", Operator.ToString()) }, "test")),
        };
        var property = controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!;
        property.SetValue(controller, new ControllerContext { HttpContext = http });
    }

    private static async Task<IActionResult> GetByCaAsync(object controller, Guid caId)
        => await (Task<IActionResult>)controller.GetType().GetMethod("GetByCa")!.Invoke(controller, new object[] { caId })!;

    /// <summary>Sends an upsert; <paramref name="enabled"/> null leaves the field out of the body.</summary>
    private static async Task<IActionResult> UpsertAsync(object controller, Guid caId, string protocol, bool? enabled, string? mfaToken)
    {
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
        request.GetType().GetProperty("Enabled")!.SetValue(request, enabled);
        var method = controller.GetType().GetMethod("Upsert")!;
        return await (Task<IActionResult>)method.Invoke(controller, new object?[] { caId, protocol, request, mfaToken })!;
    }

    /// <summary>
    /// Seeds a fresh step-up token the endpoint demands, under the key the validator builds. Each
    /// call makes a new value, as verification does: a token is spent once, so seeding the same
    /// value again would be refused as already spent.
    /// </summary>
    private static string SeedStepUp(IDistributedCache cache, Guid caId)
    {
        var token = "step-up-" + Guid.NewGuid().ToString("N");
        cache.SetString($"mfa-stepup:{Operator}:{StepUpOps.UpdateProtocolConfig}:{caId}", token);
        return token;
    }

    private static JsonElement Rows(IActionResult result)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        var json = JsonSerializer.Serialize(ok.Value, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        return JsonDocument.Parse(json).RootElement;
    }

    private static string ErrorOf(IActionResult result)
    {
        var bad = Assert.IsType<BadRequestObjectResult>(result);
        var json = JsonSerializer.Serialize(bad.Value, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        return JsonDocument.Parse(json).RootElement.GetProperty("error").GetString()!;
    }

    // ---- 1. SCEP cannot be enabled on a non-RSA CA -----------------------------------------

    [Fact]
    public async Task Enabling_scep_on_an_elliptic_curve_authority_is_refused_and_says_why()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, EcdsaCaPem());
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("SCEP.Enabled"), cache);
        GiveHttpContext(controller);

        var result = await UpsertAsync(controller, caId, "SCEP", enabled: true, SeedStepUp(cache, caId));

        var error = ErrorOf(result);
        Assert.Contains("ECDSA", error);
        Assert.Contains("RSA", error);
        Assert.Empty(db.CaProtocolConfigs.ToList());
    }

    [Fact]
    public async Task Enabling_scep_on_an_rsa_authority_still_works()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem());
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("SCEP.Enabled"), cache);
        GiveHttpContext(controller);

        var result = await UpsertAsync(controller, caId, "SCEP", enabled: true, SeedStepUp(cache, caId));

        Assert.IsType<OkObjectResult>(result);
        Assert.True(db.CaProtocolConfigs.Single().IsEnabled);
    }

    [Fact]
    public async Task An_existing_scep_row_on_a_non_rsa_authority_can_still_be_turned_off()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, EcdsaCaPem(), "SCEP");
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("SCEP.Enabled"), cache);
        GiveHttpContext(controller);

        var result = await UpsertAsync(controller, caId, "SCEP", enabled: false, SeedStepUp(cache, caId));

        Assert.IsType<OkObjectResult>(result);
        // The row survives — this is about enabling, not migrating.
        Assert.False(db.CaProtocolConfigs.Single().IsEnabled);
    }

    /// <summary>
    /// A body without <c>enabled</c> keeps the stored switch, and a protocol with no configuration
    /// yet stays off; an explicit value still turns it on or off.
    /// </summary>
    [Fact]
    public async Task Enabled_left_out_keeps_the_stored_switch_and_an_explicit_value_sets_it()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST");
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled", "CMP.Enabled"), cache);
        GiveHttpContext(controller);
        var est = db.CaProtocolConfigs.Single(c => c.Protocol == "EST");

        Assert.IsType<OkObjectResult>(await UpsertAsync(controller, caId, "EST", null, SeedStepUp(cache, caId)));
        Assert.True(est.IsEnabled);
        Assert.IsType<OkObjectResult>(await UpsertAsync(controller, caId, "EST", false, SeedStepUp(cache, caId)));
        Assert.False(est.IsEnabled);
        Assert.IsType<OkObjectResult>(await UpsertAsync(controller, caId, "EST", null, SeedStepUp(cache, caId)));
        Assert.False(est.IsEnabled);
        Assert.IsType<OkObjectResult>(await UpsertAsync(controller, caId, "EST", true, SeedStepUp(cache, caId)));
        Assert.True(est.IsEnabled);

        Assert.IsType<OkObjectResult>(await UpsertAsync(controller, caId, "CMP", null, SeedStepUp(cache, caId)));
        Assert.False(db.CaProtocolConfigs.Single(c => c.Protocol == "CMP").IsEnabled);
    }

    /// <summary>
    /// N2: a protocol configuration may name only a certificate profile the CA admits: an unbound
    /// one, its space's, or one bound to it. Another space's, or one bound to an instance CA, is refused.
    /// </summary>
    [Fact]
    public async Task Upsert_refuses_a_certificate_profile_of_another_scope()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem());
        var caSpace = db.CertificateAuthorities.Single(c => c.Id == caId).SpaceId;
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "other-space", SpaceId = Guid.NewGuid() };
        var instanceBound = new CertProfileEntity { Id = Guid.NewGuid(), Name = "instance-bound", CertificateAuthorityId = Guid.NewGuid() };
        var own = new CertProfileEntity { Id = Guid.NewGuid(), Name = "own", SpaceId = caSpace, CertificateAuthorityId = caId };
        var unbound = new CertProfileEntity { Id = Guid.NewGuid(), Name = "unbound" };
        db.CertProfiles.AddRange(other, instanceBound, own, unbound);
        db.SaveChanges();
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled"), cache);
        GiveHttpContext(controller);

        async Task<IActionResult> Upsert(Guid profile)
        {
            var request = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
            request.GetType().GetProperty("Enabled")!.SetValue(request, true);
            request.GetType().GetProperty("CertProfileId")!.SetValue(request, profile);
            return await (Task<IActionResult>)controller.GetType().GetMethod("Upsert")!
                .Invoke(controller, new object?[] { caId, "EST", request, SeedStepUp(cache, caId) })!;
        }

        Assert.Contains("another scope", ErrorOf(await Upsert(other.Id)));
        Assert.Contains("another scope", ErrorOf(await Upsert(instanceBound.Id)));
        Assert.Empty(db.CaProtocolConfigs.ToList());
        Assert.IsType<OkObjectResult>(await Upsert(own.Id));
        Assert.IsType<OkObjectResult>(await Upsert(unbound.Id));
    }

    /// <summary>
    /// A protocol configuration may name only a signing profile that issues from its own CA's
    /// certificate; another CA's, one issuing from no CA or from a superseded certificate of this CA,
    /// or a missing one is refused with a message saying where it issues from, re-saving a stored
    /// legacy row unchanged is refused with what to change, and resolution at enrollment refuses a
    /// stale row that names another CA's profile.
    /// </summary>
    [Fact]
    public async Task Upsert_and_resolution_refuse_another_cas_signing_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem());
        var ca = db.CertificateAuthorities.Single(c => c.Id == caId);
        ca.IsEnabled = true;
        var own = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "own", IssuerId = ca.CertificateId };
        var foreign = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "foreign", IssuerId = Guid.NewGuid() };
        var selfSigned = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "self-signed" };
        var otherCert = new CertificateEntity { CertificateId = Guid.NewGuid(), SerialNumber = "02", Pem = "", SubjectDN = "CN=Other CA", Issuer = "CN=Other CA", IsCA = true };
        db.Certificates.Add(otherCert);
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Other CA", Label = "other-ca", CertificateId = otherCert.CertificateId });
        var otherCas = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "other-cas", IssuerId = otherCert.CertificateId };
        var oldCert = new CertificateEntity { CertificateId = Guid.NewGuid(), SerialNumber = "03", Pem = ca.Certificate!.Pem, SubjectDN = "CN=Test CA", Issuer = "CN=Test CA", IsCA = true };
        db.Certificates.Add(oldCert);
        var superseded = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "superseded", IssuerId = oldCert.CertificateId };
        var certProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "unbound" };
        db.SigningProfiles.AddRange(own, foreign, selfSigned, otherCas, superseded);
        db.CertProfiles.Add(certProfile);
        db.SaveChanges();
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled"), cache);
        GiveHttpContext(controller);

        async Task<IActionResult> Upsert(Guid signingProfile)
        {
            var request = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
            request.GetType().GetProperty("Enabled")!.SetValue(request, true);
            request.GetType().GetProperty("SigningProfileId")!.SetValue(request, signingProfile);
            request.GetType().GetProperty("CertProfileId")!.SetValue(request, certProfile.Id);
            return await (Task<IActionResult>)controller.GetType().GetMethod("Upsert")!
                .Invoke(controller, new object?[] { caId, "EST", request, SeedStepUp(cache, caId) })!;
        }

        Assert.Contains("Signing profile 'foreign' issues from a certificate no CA owns", ErrorOf(await Upsert(foreign.Id)));
        Assert.Contains("Signing profile 'self-signed' issues from no CA", ErrorOf(await Upsert(selfSigned.Id)));
        Assert.Contains("issues from CA 'other-ca'", ErrorOf(await Upsert(otherCas.Id)));
        Assert.Contains("issues from a superseded certificate of this CA", ErrorOf(await Upsert(superseded.Id)));
        Assert.Contains("not found", ErrorOf(await Upsert(Guid.NewGuid())));
        Assert.Empty(db.CaProtocolConfigs.ToList());
        Assert.IsType<OkObjectResult>(await Upsert(own.Id));

        db.CaProtocolConfigs.Single().SigningProfileId = otherCas.Id;
        db.SaveChanges();
        var legacy = ErrorOf(await Upsert(otherCas.Id));
        Assert.Contains("EST on CA 'test-ca' still names signing profile 'other-cas', which issues from CA 'other-ca'", legacy);
        Assert.Contains("choose one of this CA's own signing profiles", legacy);
        Assert.IsType<OkObjectResult>(await Upsert(own.Id));

        var resolver = new ModularCA.Core.Services.CaResolverService(db);
        Assert.Equal(own.Id, (await resolver.ResolveAsync("test-ca", "EST")).SigningProfileId);
        db.CaProtocolConfigs.Single().SigningProfileId = foreign.Id;
        db.SaveChanges();
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => resolver.ResolveAsync("test-ca", "EST"));
        Assert.Contains("does not issue from this CA", ex.Message);
    }

    // ---- 2. the advisory on the listing ----------------------------------------------------

    [Fact]
    public async Task A_listed_scep_row_on_a_non_rsa_authority_carries_an_advisory()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, EcdsaCaPem(), "SCEP", "EST");
        var controller = NewController(db, new FlagStub("SCEP.Enabled", "EST.Enabled"), new StubCache());

        var rows = Rows(await GetByCaAsync(controller, caId));

        var scep = rows.EnumerateArray().Single(r => r.GetProperty("protocol").GetString() == "SCEP");
        var advisory = Assert.Single(scep.GetProperty("advisories").EnumerateArray().ToList());
        Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, advisory.GetProperty("reason").GetString());
        Assert.Contains("ECDSA", advisory.GetProperty("message").GetString()!);

        // A protocol with nothing wrong with it carries an empty list, not an advisory.
        var est = rows.EnumerateArray().Single(r => r.GetProperty("protocol").GetString() == "EST");
        Assert.Empty(est.GetProperty("advisories").EnumerateArray().ToList());
    }

    [Fact]
    public async Task The_same_row_on_an_rsa_authority_carries_none()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "SCEP");
        var controller = NewController(db, new FlagStub("SCEP.Enabled"), new StubCache());

        var rows = Rows(await GetByCaAsync(controller, caId));

        var scep = rows.EnumerateArray().Single(r => r.GetProperty("protocol").GetString() == "SCEP");
        Assert.Empty(scep.GetProperty("advisories").EnumerateArray().ToList());
    }

    // ---- 3. a protocol disabled system-wide is not listed -----------------------------------

    [Fact]
    public async Task A_protocol_disabled_system_wide_is_not_listed_as_configured()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "SCEP", "EST", "ACME");
        // Only EST is served by this deployment.
        var controller = NewController(db, new FlagStub("EST.Enabled"), new StubCache());

        var rows = Rows(await GetByCaAsync(controller, caId));

        Assert.Equal(new[] { "EST" }, rows.EnumerateArray().Select(r => r.GetProperty("protocol").GetString()).ToArray());
        // Nothing was deleted: turning the flag back on restores the configuration as it was.
        Assert.Equal(3, db.CaProtocolConfigs.Count());
    }

    [Fact]
    public async Task Every_protocol_disabled_leaves_an_empty_listing()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "SCEP", "EST");
        var controller = NewController(db, new FlagStub(), new StubCache());

        var rows = Rows(await GetByCaAsync(controller, caId));

        Assert.Empty(rows.EnumerateArray().ToList());
        Assert.Equal(2, db.CaProtocolConfigs.Count());
    }

    [Fact]
    public async Task The_ca_hierarchy_leaves_out_protocols_this_system_does_not_serve()
    {
        // The CA detail page's "Protocol Configurations" section reads the hierarchy feed, so the
        // same protocol must not reappear there after being filtered out of the protocol page.
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "SCEP", "EST");
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCaController");
        // Only the database, the flags, the OCSP readiness report and the HTTP context are reached
        // by GetHierarchy; the rest of the controller's dependencies are not touched on this path.
        var flags = new FlagStub("EST.Enabled");
        var controller = Activator.CreateInstance(
            type, null, null, db, null, null, null, null, null, null, flags,
            new ModularCA.Core.Services.Ocsp.OcspResponderReadiness(db, new StubSecurityPolicyService(), flags))!;
        GiveHttpContext(controller);
        // The hierarchy is fenced; the middleware would store an instance-wide fence for this caller.
        var http = ((ControllerBase)controller).HttpContext;
        ModularCA.Auth.Authorization.SpaceFence.Store(http, ModularCA.Auth.Authorization.SpaceFence.Of([], instanceScope: true,
            systemCapabilities: [ModularCA.Shared.Authorization.Capabilities.CertView]));

        var result = await (Task<IActionResult>)type.GetMethod("GetHierarchy")!.Invoke(controller, null)!;

        var json = JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(result).Value,
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        var ca = JsonDocument.Parse(json).RootElement.EnumerateArray().Single(c => c.GetProperty("id").GetGuid() == caId);
        Assert.Equal(
            new[] { "EST" },
            ca.GetProperty("protocolConfigs").EnumerateArray().Select(p => p.GetProperty("protocol").GetString()).ToArray());
        Assert.True(ca.TryGetProperty("ocspResponder", out _));
        Assert.Contains(ca.GetProperty("certificate").GetProperty("carriesDigitalSignature").ValueKind,
            new[] { JsonValueKind.True, JsonValueKind.False });
    }

    /// <summary>
    /// The CA page and System Health read the hierarchy feed, so SCEP on a non-RSA CA carries its
    /// advisory there too, and a protocol with nothing wrong carries an empty list.
    /// </summary>
    [Fact]
    public async Task The_ca_hierarchy_carries_the_advisory_for_scep_on_a_non_rsa_ca()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, EcdsaCaPem(), "SCEP", "EST");
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCaController");
        var flags = new FlagStub("SCEP.Enabled", "EST.Enabled");
        var controller = Activator.CreateInstance(
            type, null, null, db, null, null, null, null, null, null, flags,
            new ModularCA.Core.Services.Ocsp.OcspResponderReadiness(db, new StubSecurityPolicyService(), flags))!;
        GiveHttpContext(controller);
        ModularCA.Auth.Authorization.SpaceFence.Store(((ControllerBase)controller).HttpContext,
            ModularCA.Auth.Authorization.SpaceFence.Of([], instanceScope: true,
                systemCapabilities: [ModularCA.Shared.Authorization.Capabilities.CertView]));

        var result = await (Task<IActionResult>)type.GetMethod("GetHierarchy")!.Invoke(controller, null)!;

        var json = JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(result).Value,
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        var ca = JsonDocument.Parse(json).RootElement.EnumerateArray().Single(c => c.GetProperty("id").GetGuid() == caId);
        var configs = ca.GetProperty("protocolConfigs").EnumerateArray().ToList();
        var scep = configs.Single(p => p.GetProperty("protocol").GetString() == "SCEP");
        var advisory = Assert.Single(scep.GetProperty("advisories").EnumerateArray().ToList());
        Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, advisory.GetProperty("reason").GetString());
        Assert.Contains("ECDSA", advisory.GetProperty("message").GetString()!);
        var est = configs.Single(p => p.GetProperty("protocol").GetString() == "EST");
        Assert.Empty(est.GetProperty("advisories").EnumerateArray().ToList());
    }

    /// <summary>
    /// The Dashboard's Needs attention reads the hierarchy feed, so an enabled protocol whose
    /// request profile does not allow its certificate profile carries the same advice there as on
    /// the protocol page, for a caller who manages the CA; none for a disabled row, none for an
    /// auditor (the sentence names the request profile and what it allows), and none once the pair
    /// is allowed.
    /// </summary>
    [Fact]
    public async Task The_ca_hierarchy_carries_the_advice_for_a_certificate_profile_the_request_profile_does_not_allow()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST", "SCEP");
        var tlsServer = new CertProfileEntity { Id = Guid.NewGuid(), Name = "TLS Server", KeyUsages = "[]", ExtendedKeyUsages = """["1.3.6.1.5.5.7.3.1"]""" };
        db.CertProfiles.Add(tlsServer);
        var servers = new RequestProfileEntity { Name = "Enterprise Server (EST)", DefaultCertProfileId = tlsServer.Id };
        db.RequestProfiles.Add(servers);
        var est = db.CaProtocolConfigs.Single(c => c.Protocol == "EST");
        est.RequestProfileId = servers.Id;
        var scep = db.CaProtocolConfigs.Single(c => c.Protocol == "SCEP");
        scep.RequestProfileId = servers.Id;
        scep.IsEnabled = false;
        Guid Member(string name, string capability)
        {
            var group = new CaGroupEntity { Id = Guid.NewGuid(), Name = name, DisplayName = name, IsSystemGroup = true };
            var user = new UserEntity { Id = Guid.NewGuid(), Username = name, Email = $"{name}@example.com", IsActive = true };
            db.CaGroups.Add(group);
            db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = group.Id, Capability = capability });
            db.Users.Add(user);
            db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = group.Id, UserId = user.Id });
            return user.Id;
        }
        var manager = Member("managers", ModularCA.Shared.Authorization.Capabilities.CaManage);
        var auditor = Member("auditors", ModularCA.Shared.Authorization.Capabilities.CertView);
        db.SaveChanges();
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCaController");
        var flags = new FlagStub("EST.Enabled", "SCEP.Enabled");

        async Task<Dictionary<string, JsonElement>> Rows(Guid caller)
        {
            var controller = Activator.CreateInstance(
                type, null, new CurrentUserStub(caller), db, null, null, null, null,
                new ModularCA.Auth.Authorization.CaGroupAuthorizationService(db, Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Authorization.CaGroupAuthorizationService>.Instance),
                null, flags,
                new ModularCA.Core.Services.Ocsp.OcspResponderReadiness(db, new StubSecurityPolicyService(), flags))!;
            GiveHttpContext(controller);
            ModularCA.Auth.Authorization.SpaceFence.Store(((ControllerBase)controller).HttpContext,
                ModularCA.Auth.Authorization.SpaceFence.Of([], instanceScope: true,
                    systemCapabilities: [ModularCA.Shared.Authorization.Capabilities.CertView]));
            var result = await (Task<IActionResult>)type.GetMethod("GetHierarchy")!.Invoke(controller, null)!;
            var json = JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(result).Value,
                new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
            var ca = JsonDocument.Parse(json).RootElement.EnumerateArray().Single(c => c.GetProperty("id").GetGuid() == caId);
            return ca.GetProperty("protocolConfigs").EnumerateArray().ToDictionary(p => p.GetProperty("protocol").GetString()!, p => p.GetProperty("certProfileNotAllowed"));
        }

        var managed = await Rows(manager);
        Assert.Contains("Allowed: TLS Server", managed["EST"].GetString());
        Assert.Equal(JsonValueKind.Null, managed["SCEP"].ValueKind);

        var audited = await Rows(auditor);
        Assert.Equal(JsonValueKind.Null, audited["EST"].ValueKind);

        est.CertProfileId = tlsServer.Id;
        db.SaveChanges();
        Assert.Equal(JsonValueKind.Null, (await Rows(manager))["EST"].ValueKind);
    }

    // ---- 4. "Show on Public Portal" is gone ------------------------------------------------

    /// <summary>
    /// The public pages list no enrollment endpoint, so the visibility switch is gone: a client
    /// that still sends <c>isPublicVisible</c> is not refused, the value is not stored, and the
    /// listing no longer carries the field.
    /// </summary>
    [Fact]
    public async Task An_update_that_still_sends_isPublicVisible_succeeds_and_the_field_is_ignored()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem());
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled"), cache);
        GiveHttpContext(controller);

        // As a client sends it: the JSON body bound the way MVC binds it (web defaults).
        var request = JsonSerializer.Deserialize(
            """{ "enabled": true, "isPublicVisible": false }""",
            ApiAssembly.TypeNamed(RequestName),
            new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("Upsert")!
            .Invoke(controller, new object?[] { caId, "EST", request, SeedStepUp(cache, caId) })!;

        Assert.IsType<OkObjectResult>(result);
        var stored = db.CaProtocolConfigs.Single();
        Assert.True(stored.IsEnabled);
        Assert.True(stored.IsPublicVisible, "the sent value must not be written; the column keeps its default");

        var row = Assert.Single(Rows(await GetByCaAsync(controller, caId)).EnumerateArray().ToList());
        Assert.False(row.TryGetProperty("isPublicVisible", out _), "the listing must not carry isPublicVisible");
    }

    /// <summary>
    /// The protocol page's authenticated source for the instance-wide switches: the protocols
    /// whose feature flag is on, and none that is off.
    /// </summary>
    [Fact]
    public void The_system_protocols_read_lists_exactly_the_protocols_switched_on()
    {
        using var db = InMemoryDbContextFactory.Create();
        var controller = NewController(db, new FlagStub("ACME.Enabled", "OCSP.Enabled", "CRL.Enabled"), new StubCache());
        GiveHttpContext(controller);

        var result = (IActionResult)controller.GetType().GetMethod("GetSystemProtocols")!.Invoke(controller, null)!;

        var enabled = Rows(result).GetProperty("enabledProtocols").EnumerateArray().Select(p => p.GetString()).ToList();
        Assert.Equal(["ACME", "OCSP"], enabled);
    }

    // ---- 5. a protocol that is on but cannot run -------------------------------------------

    /// <summary>The CA of the hierarchy feed with id <paramref name="caId"/>, as the console reads it.</summary>
    private static async Task<JsonElement> HierarchyCaAsync(ModularCADbContext db, IFeatureFlagService flags, Guid caId)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCaController");
        var controller = Activator.CreateInstance(
            type, null, null, db, null, null, null, null, null, null, flags,
            new ModularCA.Core.Services.Ocsp.OcspResponderReadiness(db, new StubSecurityPolicyService(), flags))!;
        GiveHttpContext(controller);
        ModularCA.Auth.Authorization.SpaceFence.Store(((ControllerBase)controller).HttpContext,
            ModularCA.Auth.Authorization.SpaceFence.Of([], instanceScope: true,
                systemCapabilities: [ModularCA.Shared.Authorization.Capabilities.CertView]));
        var result = await (Task<IActionResult>)type.GetMethod("GetHierarchy")!.Invoke(controller, null)!;
        var json = JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(result).Value,
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        return JsonDocument.Parse(json).RootElement.EnumerateArray().Single(c => c.GetProperty("id").GetGuid() == caId);
    }

    private static string[] ReasonsOf(JsonElement rows, string protocol)
        => rows.EnumerateArray().Single(r => r.GetProperty("protocol").GetString() == protocol)
            .GetProperty("advisories").EnumerateArray().Select(a => a.GetProperty("reason").GetString()!).ToArray();

    /// <summary>
    /// The protocol map and System Health read <c>advisories</c> as "cannot run here". A row that is
    /// on but lacks what its endpoint refuses without (its profiles, an EST authentication method,
    /// an OCSP responder) says so in both feeds, with the same reasons.
    /// </summary>
    [Fact]
    public async Task A_row_that_is_on_but_missing_what_it_needs_carries_the_reasons_in_both_feeds()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST", "ACME", "OCSP");
        var est = db.CaProtocolConfigs.Single(c => c.Protocol == "EST");
        est.EstHttpAuthEnabled = false;
        db.CaProtocolConfigs.Single(c => c.Protocol == "ACME").CertProfileId = null;
        db.SaveChanges();
        var flags = new FlagStub("EST.Enabled", "ACME.Enabled", "OCSP.Enabled");

        var listing = Rows(await GetByCaAsync(NewController(db, flags, new StubCache()), caId));
        var hierarchy = (await HierarchyCaAsync(db, flags, caId)).GetProperty("protocolConfigs");

        foreach (var rows in new[] { listing, hierarchy })
        {
            Assert.Equal([ProtocolRunnability.EstNoAuthentication], ReasonsOf(rows, "EST"));
            Assert.Equal([ProtocolRunnability.ProfilesNotAssigned], ReasonsOf(rows, "ACME"));
            // No responder certificate and direct signing off: every OCSP request is refused.
            Assert.Equal([ProtocolRunnability.OcspResponderUnusable], ReasonsOf(rows, "OCSP"));
        }
    }

    /// <summary>The refusals the feeds report are the refusals the resolver makes: one rule, two readers.</summary>
    [Fact]
    public async Task The_resolver_refuses_exactly_where_the_feed_reports_missing_or_foreign_profiles()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST");
        var flags = new FlagStub("EST.Enabled");
        var resolver = new ModularCA.Core.Services.CaResolverService(db);
        var row = db.CaProtocolConfigs.Single();

        Assert.Empty(ReasonsOf(Rows(await GetByCaAsync(NewController(db, flags, new StubCache()), caId)), "EST"));
        await resolver.ResolveAsync("test-ca", "EST");

        row.SigningProfileId = null;
        db.SaveChanges();
        Assert.Equal([ProtocolRunnability.ProfilesNotAssigned], ReasonsOf(Rows(await GetByCaAsync(NewController(db, flags, new StubCache()), caId)), "EST"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => resolver.ResolveAsync("test-ca", "EST"));

        var foreign = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "foreign", IssuerId = Guid.NewGuid() };
        db.SigningProfiles.Add(foreign);
        row.SigningProfileId = foreign.Id;
        db.SaveChanges();
        Assert.Equal([ProtocolRunnability.SigningProfileNotThisCa], ReasonsOf(Rows(await GetByCaAsync(NewController(db, flags, new StubCache()), caId)), "EST"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => resolver.ResolveAsync("test-ca", "EST"));
    }

    [Fact]
    public async Task A_disabled_ca_reports_every_enabled_protocol_as_unable_to_run()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST", "SCEP");
        db.CertificateAuthorities.Single(c => c.Id == caId).IsEnabled = false;
        db.SaveChanges();
        var flags = new FlagStub("EST.Enabled", "SCEP.Enabled");

        var rows = (await HierarchyCaAsync(db, flags, caId)).GetProperty("protocolConfigs");

        Assert.Equal([ProtocolRunnability.CaDisabled], ReasonsOf(rows, "EST"));
        Assert.Equal([ProtocolRunnability.CaDisabled], ReasonsOf(rows, "SCEP"));
    }

    // ---- 6. infrastructure profiles are not a protocol's profile ----------------------------

    /// <summary>
    /// A protocol issues end-entity certificates, so the profile a CA's protocol issues under may
    /// not be one the system keeps for its own: a CA's chosen OCSP responder profile (role), or a
    /// profile listing OCSP signing (kind). Refused with MCA-CFG-025; an ordinary one is taken. A
    /// stored row that already names one is reported in the listing and may still be switched off.
    /// </summary>
    [Fact]
    public async Task Upsert_refuses_an_infrastructure_profile_and_the_listing_marks_a_stored_one()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST");
        var ca = db.CertificateAuthorities.Single(c => c.Id == caId);
        var chosenForOcsp = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Custom responder", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        var lists = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Lists OCSP signing", KeyUsages = "[]", ExtendedKeyUsages = """["1.3.6.1.5.5.7.3.9"]""" };
        var ordinary = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Devices", KeyUsages = "[]", ExtendedKeyUsages = """["1.3.6.1.5.5.7.3.2"]""" };
        db.CertProfiles.AddRange(chosenForOcsp, lists, ordinary);
        ca.OcspResponderCertProfileId = chosenForOcsp.Id;
        db.SaveChanges();
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled"), cache);
        GiveHttpContext(controller);

        async Task<IActionResult> Upsert(Guid profile, bool enabled = true)
        {
            var request = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
            request.GetType().GetProperty("Enabled")!.SetValue(request, enabled);
            request.GetType().GetProperty("CertProfileId")!.SetValue(request, profile);
            return await (Task<IActionResult>)controller.GetType().GetMethod("Upsert")!
                .Invoke(controller, new object?[] { caId, "EST", request, SeedStepUp(cache, caId) })!;
        }

        string CodeOf(IActionResult result)
        {
            var json = JsonSerializer.Serialize(Assert.IsType<BadRequestObjectResult>(result).Value,
                new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
            return JsonDocument.Parse(json).RootElement.GetProperty("code").GetString()!;
        }

        var seeded = db.CaProtocolConfigs.Single().CertProfileId;
        Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault, CodeOf(await Upsert(chosenForOcsp.Id)));
        Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault, CodeOf(await Upsert(lists.Id)));
        Assert.Equal(seeded, db.CaProtocolConfigs.Single().CertProfileId);
        Assert.IsType<OkObjectResult>(await Upsert(ordinary.Id));

        // A row stored before this rule: reported, never rewritten, and it may still be turned off.
        db.CaProtocolConfigs.Single().CertProfileId = lists.Id;
        db.SaveChanges();
        var row = Assert.Single(Rows(await GetByCaAsync(controller, caId)).EnumerateArray().ToList());
        Assert.True(row.GetProperty("certProfileInfrastructure").GetBoolean());
        Assert.Equal(lists.Id, db.CaProtocolConfigs.Single().CertProfileId);
        Assert.IsType<BadRequestObjectResult>(await Upsert(lists.Id, enabled: true));
        Assert.IsType<OkObjectResult>(await Upsert(lists.Id, enabled: false));
        Assert.False(db.CaProtocolConfigs.Single().IsEnabled);
    }

    // ---- request profiles and client addresses ----------------------------------------------

    /// <summary>Sends an upsert that names only a request profile.</summary>
    private static async Task<IActionResult> UpsertRequestProfileAsync(object controller, IDistributedCache cache, Guid caId, string protocol, Guid? requestProfile)
    {
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
        request.GetType().GetProperty("RequestProfileId")!.SetValue(request, requestProfile);
        return await (Task<IActionResult>)controller.GetType().GetMethod("Upsert")!
            .Invoke(controller, new object?[] { caId, protocol, request, SeedStepUp(cache, caId) })!;
    }

    private static JsonElement BadRequestBody(IActionResult result)
    {
        var bad = Assert.IsType<BadRequestObjectResult>(result);
        return JsonDocument.Parse(JsonSerializer.Serialize(bad.Value, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })).RootElement;
    }

    /// <summary>
    /// A protocol's request profile is read and written through the endpoint: an unbound one or
    /// one bound to this CA is stored, left out keeps it, and the all-zero id removes it. One
    /// bound to another CA is refused exactly as one that does not exist, with its code, so the
    /// answer tells nothing of a profile of a CA the caller may not see.
    /// </summary>
    [Fact]
    public async Task A_request_profile_is_read_and_written_and_one_of_another_CA_reads_as_missing()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST");
        var unbound = new RequestProfileEntity { Name = "Servers" };
        var own = new RequestProfileEntity { Name = "Own", CertificateAuthorityId = caId };
        var foreign = new RequestProfileEntity { Name = "Secret", CertificateAuthorityId = Guid.NewGuid() };
        db.RequestProfiles.AddRange(unbound, own, foreign);
        db.SaveChanges();
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled"), cache);
        GiveHttpContext(controller);
        var est = db.CaProtocolConfigs.Single(c => c.Protocol == "EST");

        Assert.IsType<OkObjectResult>(await UpsertRequestProfileAsync(controller, cache, caId, "EST", unbound.Id));
        Assert.Equal(unbound.Id, est.RequestProfileId);
        var row = Rows(await GetByCaAsync(controller, caId)).EnumerateArray().Single();
        Assert.Equal(unbound.Id, row.GetProperty("requestProfileId").GetGuid());
        Assert.Equal("Servers", row.GetProperty("requestProfileName").GetString());

        Assert.IsType<OkObjectResult>(await UpsertAsync(controller, caId, "EST", enabled: true, SeedStepUp(cache, caId)));
        Assert.Equal(unbound.Id, est.RequestProfileId);
        Assert.IsType<OkObjectResult>(await UpsertRequestProfileAsync(controller, cache, caId, "EST", own.Id));
        Assert.Equal(own.Id, est.RequestProfileId);

        var refusedForeign = BadRequestBody(await UpsertRequestProfileAsync(controller, cache, caId, "EST", foreign.Id));
        var refusedMissing = BadRequestBody(await UpsertRequestProfileAsync(controller, cache, caId, "EST", Guid.NewGuid()));
        Assert.Equal(refusedMissing.GetProperty("error").GetString(), refusedForeign.GetProperty("error").GetString());
        Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.ProtocolRequestProfileNotUsable, refusedForeign.GetProperty("code").GetString());
        Assert.DoesNotContain("Secret", refusedForeign.GetProperty("error").GetString());
        Assert.Equal(own.Id, est.RequestProfileId);

        Assert.IsType<OkObjectResult>(await UpsertRequestProfileAsync(controller, cache, caId, "EST", Guid.Empty));
        Assert.Null(est.RequestProfileId);
        row = Rows(await GetByCaAsync(controller, caId)).EnumerateArray().Single();
        Assert.Equal(JsonValueKind.Null, row.GetProperty("requestProfileId").ValueKind);
    }

    /// <summary>OCSP issues nothing, so a request profile sent for it is not stored.</summary>
    [Fact]
    public async Task OCSP_takes_no_request_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "OCSP");
        var profile = new RequestProfileEntity { Name = "Servers" };
        db.RequestProfiles.Add(profile);
        db.SaveChanges();
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("OCSP.Enabled"), cache);
        GiveHttpContext(controller);

        Assert.IsType<OkObjectResult>(await UpsertRequestProfileAsync(controller, cache, caId, "OCSP", profile.Id));
        Assert.Null(db.CaProtocolConfigs.Single().RequestProfileId);
    }

    /// <summary>
    /// Each row says the absolute address its clients are pointed at, on the public HTTPS name,
    /// with EST on the EST host name when it requires a client certificate, and OCSP at the CA's
    /// public base URL. Without the configuration no address is given rather than a wrong one.
    /// </summary>
    [Fact]
    public async Task Each_row_carries_the_address_clients_use()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "ACME", "EST", "SCEP", "CMP", "MSAE", "OCSP");
        var ca = db.CertificateAuthorities.Single(c => c.Id == caId);
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = ca.CertificateId!.Value, PublicBaseUrl = "http://pki.example.test/" });
        db.CaProtocolConfigs.Single(c => c.Protocol == "EST").EstRequireClientCert = true;
        db.SaveChanges();
        var controller = NewController(db, new FlagStub("ACME.Enabled", "EST.Enabled", "SCEP.Enabled", "CMP.Enabled", "MSAE.Enabled", "OCSP.Enabled"), new StubCache());
        GiveHttpContext(controller);

        var bare = Rows(await GetByCaAsync(controller, caId)).EnumerateArray().ToList();
        Assert.All(bare, r => Assert.Equal(JsonValueKind.Null, r.GetProperty("clientAddress").ValueKind));

        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.Https.PublicDomain = "ca.example.test";
        config.Https.PublicPort = 443;
        config.Est.AuthSubdomain = "est";
        var http = ((ControllerBase)controller).HttpContext;
        http.RequestServices = new ServiceCollection()
            .AddSingleton(config).BuildServiceProvider();
        var address = Rows(await GetByCaAsync(controller, caId)).EnumerateArray()
            .ToDictionary(r => r.GetProperty("protocol").GetString()!, r => r.GetProperty("clientAddress").GetString());
        Assert.Equal("https://ca.example.test/acme/test-ca/directory", address["ACME"]);
        Assert.Equal("https://est.ca.example.test/.well-known/est/test-ca", address["EST"]);
        Assert.Equal("https://ca.example.test/scep/test-ca", address["SCEP"]);
        Assert.Equal("https://ca.example.test/cmp/test-ca", address["CMP"]);
        Assert.Equal("https://ca.example.test/msae/test-ca/cep", address["MSAE"]);
        Assert.Equal("http://pki.example.test/ocsp", address["OCSP"]);
    }

    [Theory]
    [InlineData("acme", false, null, "https://ca.example.test/acme/lab%20ca/directory")]
    [InlineData("EST", false, "https://est.example.test", "https://ca.example.test/.well-known/est/lab%20ca")]
    [InlineData("EST", true, null, "https://ca.example.test/.well-known/est/lab%20ca")]
    [InlineData("EST", true, "https://est.example.test/", "https://est.example.test/.well-known/est/lab%20ca")]
    [InlineData("OCSP", false, null, null)]
    [InlineData("TSA", false, null, null)]
    public void The_client_address_follows_the_protocol_routes(string protocol, bool estRequireClientCert, string? estHost, string? expected)
        => Assert.Equal(expected, ModularCA.Core.Services.ProtocolClientAddress.For(
            protocol, "lab ca", "https://ca.example.test/", estHost, estRequireClientCert, null));

    [Fact]
    public void A_CA_with_no_label_has_no_client_address()
        => Assert.Null(ModularCA.Core.Services.ProtocolClientAddress.For("ACME", null, "https://ca.example.test", null, false, null));

    // ---- the request profile leads the certificate profile ---------------------------------

    /// <summary>
    /// A pair the request profile does not allow is refused with MCA-CFG-022 when it is new or
    /// either profile changes. A row stored that way earlier is reported, never rewritten, and
    /// still saves while its pair is left as it is. MSAE is not held to it.
    /// </summary>
    [Fact]
    public async Task A_new_pair_the_request_profile_does_not_allow_is_refused_and_a_stored_one_still_saves()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST", "MSAE");
        var tlsServer = new CertProfileEntity { Id = Guid.NewGuid(), Name = "TLS Server", KeyUsages = "[]", ExtendedKeyUsages = """["1.3.6.1.5.5.7.3.1"]""" };
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Other", KeyUsages = "[]", ExtendedKeyUsages = """["1.3.6.1.5.5.7.3.2"]""" };
        db.CertProfiles.AddRange(tlsServer, other);
        var servers = new RequestProfileEntity { Name = "Enterprise Server (EST)", DefaultCertProfileId = tlsServer.Id };
        db.RequestProfiles.Add(servers);
        db.SaveChanges();
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled", "MSAE.Enabled"), cache);
        GiveHttpContext(controller);
        var est = db.CaProtocolConfigs.Single(c => c.Protocol == "EST");
        var seededLeaf = est.CertProfileId;

        async Task<IActionResult> Upsert(string protocol, Guid? certProfile, Guid? requestProfile, bool? enabled = null)
        {
            var request = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
            request.GetType().GetProperty("Enabled")!.SetValue(request, enabled);
            request.GetType().GetProperty("CertProfileId")!.SetValue(request, certProfile);
            request.GetType().GetProperty("RequestProfileId")!.SetValue(request, requestProfile);
            return await (Task<IActionResult>)controller.GetType().GetMethod("Upsert")!
                .Invoke(controller, new object?[] { caId, protocol, request, SeedStepUp(cache, caId) })!;
        }

        // Naming the request profile beside a certificate profile it does not allow: refused, nothing written.
        var refused = BadRequestBody(await Upsert("EST", null, servers.Id));
        Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused, refused.GetProperty("code").GetString());
        Assert.StartsWith("The request profile 'Enterprise Server (EST)' does not permit this request: the certificate profile is not one it allows. Allowed: TLS Server.",
            refused.GetProperty("error").GetString());
        Assert.Null(est.RequestProfileId);
        Assert.Equal(seededLeaf, est.CertProfileId);

        // The pair it allows is saved; changing the certificate profile away from it is refused.
        Assert.IsType<OkObjectResult>(await Upsert("EST", tlsServer.Id, servers.Id));
        Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused, BadRequestBody(await Upsert("EST", other.Id, null)).GetProperty("code").GetString());
        Assert.Equal(tlsServer.Id, est.CertProfileId);

        // A row an earlier version stored with a pair it does not allow: listed with the sentence and
        // as unable to run, since every enrollment under it is refused; a switch still saves.
        est.CertProfileId = seededLeaf;
        db.SaveChanges();
        var row = Rows(await GetByCaAsync(controller, caId)).EnumerateArray().Single(r => r.GetProperty("protocol").GetString() == "EST");
        Assert.Contains("Allowed: TLS Server", row.GetProperty("certProfileNotAllowed").GetString());
        Assert.False(row.TryGetProperty("issuesUnderCertProfileName", out _));
        Assert.Equal(["TLS Server"], row.GetProperty("allowedCertProfileNames").EnumerateArray().Select(n => n.GetString()!).ToArray());
        Assert.Contains(row.GetProperty("advisories").EnumerateArray(), a => a.GetProperty("reason").GetString() == ProtocolRunnability.CertProfileNotAllowedByRequestProfile);
        // With a list as well: still refused, never issued under the request profile's default in its place.
        servers.AllowedCertProfileIds = $"[\"{tlsServer.Id}\"]";
        db.SaveChanges();
        row = Rows(await GetByCaAsync(controller, caId)).EnumerateArray().Single(r => r.GetProperty("protocol").GetString() == "EST");
        Assert.Contains(row.GetProperty("advisories").EnumerateArray(), a => a.GetProperty("reason").GetString() == ProtocolRunnability.CertProfileNotAllowedByRequestProfile);
        servers.AllowedCertProfileIds = "[]";
        db.SaveChanges();
        Assert.IsType<OkObjectResult>(await Upsert("EST", null, null, enabled: false));
        Assert.IsType<OkObjectResult>(await Upsert("EST", seededLeaf, servers.Id, enabled: true));
        Assert.True(est.IsEnabled);
        Assert.Equal(seededLeaf, est.CertProfileId);
        Assert.Equal(servers.Id, est.RequestProfileId);

        // MSAE keeps its own pairing rules.
        Assert.IsType<OkObjectResult>(await Upsert("MSAE", null, servers.Id));
        var msae = Rows(await GetByCaAsync(controller, caId)).EnumerateArray().Single(r => r.GetProperty("protocol").GetString() == "MSAE");
        Assert.Equal(JsonValueKind.Null, msae.GetProperty("certProfileNotAllowed").ValueKind);
        Assert.DoesNotContain(msae.GetProperty("advisories").EnumerateArray(), a => a.GetProperty("reason").GetString() == ProtocolRunnability.CertProfileNotAllowedByRequestProfile);
    }

    /// <summary>A protocol name that is not one of the six is refused before anything is read or written.</summary>
    [Fact]
    public async Task An_unknown_protocol_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST");
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled"), cache);
        GiveHttpContext(controller);

        var refused = BadRequestBody(await UpsertAsync(controller, caId, "TLS-ALPN", enabled: true, SeedStepUp(cache, caId)));
        Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.RequestInvalid, refused.GetProperty("code").GetString());
        Assert.Contains("TLS-ALPN", refused.GetProperty("error").GetString());
        Assert.Single(db.CaProtocolConfigs);
        Assert.IsType<OkObjectResult>(await UpsertAsync(controller, caId, " est ", enabled: true, SeedStepUp(cache, caId)));
        Assert.Single(db.CaProtocolConfigs);
    }

    /// <summary>
    /// The advice names only the allowed profiles this CA can use; a stored request profile that
    /// no longer exists is refused when the certificate profile changes, never saved as a dangling id.
    /// </summary>
    [Fact]
    public async Task The_advice_names_only_what_this_CA_can_use_and_a_vanished_request_profile_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = SeedCa(db, RsaCaPem(), "EST");
        var secret = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Other space secret", SpaceId = Guid.NewGuid(), KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        var mine = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Mine", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        db.CertProfiles.AddRange(secret, mine);
        var hidden = new RequestProfileEntity { Name = "Hidden", DefaultCertProfileId = secret.Id };
        db.RequestProfiles.Add(hidden);
        var est = db.CaProtocolConfigs.Single();
        est.RequestProfileId = hidden.Id;
        db.SaveChanges();
        var cache = new StubCache();
        var controller = NewController(db, new FlagStub("EST.Enabled"), cache);
        GiveHttpContext(controller);

        var row = Rows(await GetByCaAsync(controller, caId)).EnumerateArray().Single();
        var advice = row.GetProperty("certProfileNotAllowed").GetString()!;
        Assert.Contains(ModularCA.Core.Helpers.RequestProfileCertProfiles.NoneThisCaCanUse, advice);
        Assert.DoesNotContain("secret", advice);
        Assert.Empty(row.GetProperty("allowedCertProfileNames").EnumerateArray());

        // An id no request profile has any more, as a row could hold one written around the key.
        est.RequestProfileId = Guid.NewGuid();
        db.SaveChanges();
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
        request.GetType().GetProperty("CertProfileId")!.SetValue(request, mine.Id);
        var refused = BadRequestBody(await (Task<IActionResult>)controller.GetType().GetMethod("Upsert")!
            .Invoke(controller, new object?[] { caId, "EST", request, SeedStepUp(cache, caId) })!);
        Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.ProtocolRequestProfileNotUsable, refused.GetProperty("code").GetString());
        Assert.NotEqual(mine.Id, est.CertProfileId);
    }

    // ---- stubs -----------------------------------------------------------------------------

    /// <summary>A feature flag service whose enabled flags are exactly the names it was given.</summary>
    private sealed class FlagStub(params string[] enabled) : IFeatureFlagService
    {
        private readonly HashSet<string> _enabled = new(enabled, StringComparer.OrdinalIgnoreCase);
        public bool IsEnabled(string flagName) => _enabled.Contains(flagName);
        public string? GetValue(string flagName) => null;
        public (bool Enabled, string? Value)? Get(string flagName) => (IsEnabled(flagName), null);
        public void InvalidateCache() { }
    }

    /// <summary>The authenticated operator the endpoint audits under.</summary>
    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>An in-process distributed cache, enough to hold one step-up token.</summary>
    private sealed class StubCache : IDistributedCache
    {
        private readonly Dictionary<string, byte[]> _entries = new();
        public byte[]? Get(string key) => _entries.TryGetValue(key, out var v) ? v : null;
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult(Get(key));
        public void Refresh(string key) { }
        public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;
        public void Remove(string key) => _entries.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) { Remove(key); return Task.CompletedTask; }
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => _entries[key] = value;
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        { Set(key, value, options); return Task.CompletedTask; }
    }
}
