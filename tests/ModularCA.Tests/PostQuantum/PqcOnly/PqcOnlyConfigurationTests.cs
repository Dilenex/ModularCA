using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// PQC Only in configuration (design section 3, slice 3): the keys a request form is offered, the
/// default key family of a scope, the protocols that may be turned on, the advisory for enabling a
/// classical CA, and the protocol advisories.
/// </summary>
public sealed class PqcOnlyConfigurationTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private static readonly IssuanceValidationService Validation = new(null!, NullLogger<IssuanceValidationService>.Instance);

    private static ModularCA.Shared.Models.Issuance.ServerKeyOptions Resolve(string keys, bool pqcOnly)
    {
        var stored = new CertProfileEntity { Name = "profile", AllowedKeyAlgorithms = keys, AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]" };
        var effective = new EffectiveCertProfile { Name = "profile", AllowedKeyAlgorithms = keys, AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]" };
        return ServerKeyOptionsResolver.Resolve(new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" }, stored, effective, Validation, pqcOnly);
    }

    [Fact]
    public void In_the_mode_every_classical_key_moves_to_refused_and_the_post_quantum_ones_stay()
    {
        var off = Resolve("[]", pqcOnly: false);
        var on = Resolve("[]", pqcOnly: true);

        Assert.Contains(off.Options, o => o.Algorithm == "RSA");
        Assert.All(on.Options, o => Assert.True(PqcOnlyPolicy.IsPostQuantum(o.Algorithm), o.Algorithm));
        Assert.Contains(on.Options, o => o.Algorithm == "ML-DSA-65");
        foreach (var classical in off.Options.Where(o => !PqcOnlyPolicy.IsPostQuantum(o.Algorithm)))
            Assert.Equal(ServerKeyOptionsResolver.PqcOnlyRefusal,
                Assert.Single(on.Refused, r => r.Algorithm == classical.Algorithm && r.KeySize == classical.KeySize).Reason);
        Assert.Equal(off.Options.Count + off.Refused.Count, on.Options.Count + on.Refused.Count);
    }

    [Fact]
    public void An_instance_wide_profile_read_from_a_space_in_the_mode_offers_only_its_post_quantum_entries()
    {
        var mixed = Resolve("[\"RSA\",\"ECDSA\",\"ML-DSA-65\",\"MLDSA65-ECDSA-P256-SHA512\"]", pqcOnly: true);
        var classicalOnly = Resolve("[\"RSA\",\"ECDSA\"]", pqcOnly: true);

        Assert.Equal(["ML-DSA-65", "MLDSA65-ECDSA-P256-SHA512"], mixed.Options.Select(o => o.Algorithm).ToArray());
        Assert.Empty(classicalOnly.Options);
    }

    [Theory]
    [InlineData(PqcScope.ThisSpace, true)]
    [InlineData(PqcScope.Instance, true)]
    [InlineData(PqcScope.OtherSpace, false)]
    [InlineData(PqcScope.Off, false)]
    public async Task The_key_options_service_reads_the_mode_of_the_signing_profiles_ca_and_prefers_a_post_quantum_key(PqcScope scope, bool inMode)
    {
        var world = await PqcOnlyWorld.CreateAsync();
        world.SetMode(scope);
        var service = new ServerKeyOptionsService(world.W.Db, new ProfileResolutionService(world.W.Db, NullLogger<ProfileResolutionService>.Instance),
            new IssuanceValidationService(world.W.Db, NullLogger<IssuanceValidationService>.Instance), new SystemConfig());

        var options = (await service.ResolveAsync(world.SigningProfileOf(world.PqIssuing).Id, world.W.LeafProfileId))!;

        Assert.Equal(inMode, options.PqcOnly);
        Assert.Equal(inMode ? "PostQuantum" : "Classical", options.DefaultKeyFamily);
        Assert.Equal(inMode, options.Options.All(o => PqcOnlyPolicy.IsPostQuantum(o.Algorithm)));
        if (inMode)
            Assert.True(PqcOnlyPolicy.IsPostQuantum(options.Preferred?.Algorithm), options.Preferred?.Algorithm);
    }

    // ---- The API: key defaults, protocol configuration, enabling a CA ----

    private sealed class CurrentUserStub(Guid id) : ModularCA.Auth.Interfaces.ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    public enum SpaceFenceSetup { SystemAdmin, ThisSpaceOnly, OtherSpaceOnly }

    private static object New(string typeName, ModularCADbContext db, ModularCA.Auth.Authorization.SpaceFence fence, params object?[] args)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(typeName), args)!;
        var services = new ServiceCollection();
        services.AddSingleton<IEffectivePolicyResolver>(new EffectivePolicyResolver(db));
        services.AddSingleton(new SystemConfig());
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", Guid.NewGuid().ToString())], "test")),
            RequestServices = services.BuildServiceProvider(),
        };
        ModularCA.Auth.Authorization.SpaceFence.Store(http, fence);
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static async Task<IActionResult> Call(object controller, string method, params object?[] args)
    {
        var info = controller.GetType().GetMethod(method, BindingFlags.Instance | BindingFlags.Public)!;
        var padded = args.Concat(Enumerable.Repeat(Type.Missing, Math.Max(0, info.GetParameters().Length - args.Length))).ToArray();
        var result = info.Invoke(controller, BindingFlags.OptionalParamBinding, null, padded, null)!;
        return result is Task<IActionResult> task ? await task : (IActionResult)result;
    }

    private static string Json(IActionResult result) => JsonSerializer.Serialize(((ObjectResult)result).Value);

    private static object CaController(PqcOnlyWorld world, SpaceFenceSetup setup)
    {
        var fence = setup switch
        {
            SpaceFenceSetup.SystemAdmin => ModularCA.Auth.Authorization.SpaceFence.Of([], true, isSystemAdmin: true),
            SpaceFenceSetup.OtherSpaceOnly => ModularCA.Auth.Authorization.SpaceFence.Of([world.OtherSpace], false),
            _ => ModularCA.Auth.Authorization.SpaceFence.Of([world.ThisSpace], false),
        };
        return New(Ns + "AdminCaController", world.W.Db, fence,
            null, new CurrentUserStub(Guid.NewGuid()), world.W.Db, new RecordingAuditService(), world.W.Creation,
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())), new RecordingAlertService(),
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ModularCA.Auth.Authorization.ICaGroupAuthorizationService>.Create(),
            new KeyCeremonyService(world.W.Db, new RecordingAuditService()), null, null);
    }

    [Theory]
    [InlineData(PqcScope.ThisSpace, SpaceFenceSetup.ThisSpaceOnly, "PostQuantum", true)]
    [InlineData(PqcScope.Instance, SpaceFenceSetup.ThisSpaceOnly, "PostQuantum", true)]
    [InlineData(PqcScope.OtherSpace, SpaceFenceSetup.ThisSpaceOnly, "Classical", false)]
    [InlineData(PqcScope.ThisSpace, SpaceFenceSetup.OtherSpaceOnly, "Classical", false)]
    public async Task The_key_defaults_of_a_scope_in_the_mode_are_post_quantum_for_a_caller_who_may_see_it(
        PqcScope scope, SpaceFenceSetup fence, string family, bool pqcOnly)
    {
        var world = await PqcOnlyWorld.CreateAsync();
        world.SetMode(scope);

        var result = await Call(CaController(world, fence), "GetKeyDefaults", (Guid?)world.ThisSpace, null);

        using var body = JsonDocument.Parse(Json(result));
        Assert.Equal(family, body.RootElement.GetProperty("defaultKeyFamily").GetString());
        Assert.Equal(pqcOnly, body.RootElement.GetProperty("pqcOnly").GetBoolean());
        Assert.Equal(family == "PostQuantum" ? "ML-DSA-65" : "ECDSA", body.RootElement.GetProperty("keyAlgorithm").GetString());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Enabling_a_classical_ca_in_a_scope_in_the_mode_is_allowed_with_an_advisory(bool inMode)
    {
        var world = await PqcOnlyWorld.CreateAsync();
        world.SetMode(inMode ? PqcScope.ThisSpace : PqcScope.Off);
        foreach (var id in new[] { world.ClassicalRoot.Id, world.PqUnderClassical.Id, world.PqIssuing.Id })
            (await world.W.Db.CertificateAuthorities.SingleAsync(c => c.Id == id)).IsEnabled = false;
        await world.W.Db.SaveChangesAsync();
        world.W.Db.ChangeTracker.Clear();

        foreach (var (ca, classical) in new[] { (world.ClassicalRoot, true), (world.PqUnderClassical, true), (world.PqIssuing, false) })
        {
            var request = Activator.CreateInstance(ApiAssembly.Instance.GetTypes().Single(t => t.Name == "UpdateCaRequest"))!;
            request.GetType().GetProperty("IsEnabled")!.SetValue(request, true);

            var result = await Call(CaController(world, SpaceFenceSetup.SystemAdmin), "UpdateCa", ca.Id, request);

            Assert.Equal(200, ((ObjectResult)result).StatusCode ?? 200);
            Assert.True((await world.W.Db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == ca.Id)).IsEnabled);
            var advised = Json(result).Contains("its scope is PQC Only", StringComparison.Ordinal);
            Assert.Equal(inMode && classical, advised);
        }
    }

    private static object ProtocolController(PqcOnlyWorld world, IDistributedCache cache, Guid actor)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminProtocolConfigController"),
            ProtocolControllerArgs(world, cache, actor))!;
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", actor.ToString())], "test")) };
        controller.GetType().GetProperty("ControllerContext")!.SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static object?[] ProtocolControllerArgs(PqcOnlyWorld world, IDistributedCache cache, Guid actor)
    {
        var ctor = ApiAssembly.TypeNamed(Ns + "AdminProtocolConfigController").GetConstructors().Single();
        return ctor.GetParameters().Select(p => p.ParameterType switch
        {
            var t when t == typeof(ModularCADbContext) => (object?)world.W.Db,
            var t when t == typeof(IDistributedCache) => cache,
            var t when t == typeof(ModularCA.Auth.Interfaces.ICurrentUserService) => new CurrentUserStub(actor),
            var t when t == typeof(ModularCA.Shared.Interfaces.IAuditService) => new RecordingAuditService(),
            var t when t.IsGenericType && t.GetGenericTypeDefinition() == typeof(IEnumerable<>) => Array.CreateInstance(t.GetGenericArguments()[0], 0),
            var t when t.IsInterface => typeof(ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<>).MakeGenericType(t).GetMethod("Create")!.Invoke(null, null),
            _ => null,
        }).ToArray();
    }

    private static object ProtocolBody(bool enabled)
    {
        var type = ApiAssembly.TypeNamed(Ns + "ProtocolConfigUpdateRequest");
        var body = Activator.CreateInstance(type)!;
        type.GetProperty("Enabled")!.SetValue(body, enabled);
        return body;
    }

    [Fact]
    public async Task Turning_scep_on_in_a_scope_in_the_mode_is_refused_and_msae_carries_an_advisory()
    {
        var world = await PqcOnlyWorld.CreateAsync();
        var rsaRoot = await world.CreateRootAsync("PQC Only RSA Root", "RSA", 3072);
        // CA creation configures protocols of its own; this test switches them.
        world.W.Db.CaProtocolConfigs.RemoveRange(world.W.Db.CaProtocolConfigs.Where(c => c.CaId == rsaRoot.Id || c.CaId == world.PqIssuing.Id));
        await world.W.Db.SaveChangesAsync();
        world.SetMode(PqcScope.ThisSpace);
        IDistributedCache cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var actor = Guid.NewGuid();
        string Token(Guid ca)
        {
            var token = Guid.NewGuid().ToString("N");
            cache.SetString($"mfa-stepup:{actor}:{StepUpOps.UpdateProtocolConfig}:{ca}", token);
            return token;
        }

        var scep = await Call(ProtocolController(world, cache, actor), "Upsert", rsaRoot.Id, "scep", ProtocolBody(true), Token(rsaRoot.Id));
        Assert.Equal(400, ((ObjectResult)scep).StatusCode);
        Assert.Contains(ErrorCodes.PqcOnlyProtocolUnavailable, Json(scep));
        Assert.False(await world.W.Db.CaProtocolConfigs.AnyAsync(c => c.CaId == rsaRoot.Id && c.Protocol == "SCEP" && c.IsEnabled));

        var off = await Call(ProtocolController(world, cache, actor), "Upsert", rsaRoot.Id, "scep", ProtocolBody(false), Token(rsaRoot.Id));
        Assert.Equal(200, ((ObjectResult)off).StatusCode ?? 200);

        var msae = await Call(ProtocolController(world, cache, actor), "Upsert", world.PqIssuing.Id, "msae", ProtocolBody(true), Token(world.PqIssuing.Id));
        Assert.Equal(200, ((ObjectResult)msae).StatusCode ?? 200);
        Assert.Contains("Windows clients asking with RSA or ECDSA keys are refused", Json(msae));
        // The save answers its advisories as the list does: a reason code and a sentence.
        var saved = Assert.Single(JsonDocument.Parse(Json(msae)).RootElement.GetProperty("Advisories").EnumerateArray());
        Assert.Equal(ProtocolRunnability.PqcOnlyMsaeClassicalKeys, saved.GetProperty("Reason").GetString());
        Assert.Contains("Windows clients asking with RSA or ECDSA keys are refused", saved.GetProperty("Message").GetString());

        var acme = await Call(ProtocolController(world, cache, actor), "Upsert", world.PqIssuing.Id, "acme", ProtocolBody(true), Token(world.PqIssuing.Id));
        Assert.Equal(200, ((ObjectResult)acme).StatusCode ?? 200);
        Assert.DoesNotContain("PQC Only", Json(acme));

        world.SetMode(PqcScope.OtherSpace);
        var elsewhere = await Call(ProtocolController(world, cache, actor), "Upsert", rsaRoot.Id, "scep", ProtocolBody(true), Token(rsaRoot.Id));
        Assert.Equal(200, ((ObjectResult)elsewhere).StatusCode ?? 200);
    }

    [Fact]
    public void The_protocol_advisories_name_a_stopped_ca_scep_and_msae_in_the_mode_and_nothing_outside_it()
    {
        ProtocolRunFacts Facts(string protocol, string? scope, bool stops) => new()
        {
            Protocol = protocol, KeyAlgorithm = "ML-DSA-65", SigningProfileId = Guid.Empty, CertProfileId = Guid.Empty,
            SigningProfileIssuerId = Guid.Empty, CaCertificateId = Guid.Empty, EstRequireClientCert = true,
            PqcOnlyScope = scope, PqcOnlyCaStops = stops,
        };
        string[] Codes(ProtocolRunFacts f) => ProtocolRunnability.Blockers(f, DateTime.UtcNow).Select(a => a.Reason).ToArray();

        Assert.Contains(ProtocolRunnability.PqcOnlyCaStopped, Codes(Facts("EST", "space 'Lab'", true)));
        Assert.Contains(ProtocolRunnability.PqcOnlyMsaeClassicalKeys, Codes(Facts("MSAE", "space 'Lab'", false)));
        Assert.Contains(ProtocolRunnability.PqcOnlyScepUnavailable, Codes(Facts("SCEP", "the instance", false)));
        Assert.DoesNotContain(Codes(Facts("ACME", "the instance", false)), c => c.StartsWith("PqcOnly", StringComparison.Ordinal));
        Assert.DoesNotContain(Codes(Facts("OCSP", "the instance", true)), c => c.StartsWith("PqcOnly", StringComparison.Ordinal));
        Assert.DoesNotContain(Codes(Facts("EST", null, true)), c => c.StartsWith("PqcOnly", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("SCEP", "RSA", false, true)]
    [InlineData("SCEP", "RSA", true, false)]
    [InlineData("MSAE", "ML-DSA-65", false, true)]
    [InlineData("MSAE", "ML-DSA-65", true, false)]
    [InlineData("ACME", "ML-DSA-65", true, true)]
    [InlineData("EST", "ML-DSA-65", true, true)]
    [InlineData("CMP", "ML-DSA-65", true, true)]
    public void A_new_ca_in_a_scope_in_the_mode_starts_with_scep_and_msae_off(string protocol, string key, bool pqcOnly, bool expected)
    {
        var on = new ProtocolDefault(protocol, true, Guid.NewGuid(), "leaf", ProtocolDefaults.SourceBuiltIn, null, null);
        Assert.Equal(expected, ProtocolDefaults.StartsEnabled(on, key, pqcOnly));
    }

    [Fact]
    public async Task A_ca_created_in_a_space_in_the_mode_has_msae_off_and_acme_as_its_default_says()
    {
        var world = await PqcOnlyWorld.CreateAsync();
        world.SetMode(PqcScope.ThisSpace);

        var ca = await world.CreateIntermediateAsync(world.PqRoot, "PQC Only Second Issuing", Pq.MlDsa65, 0);

        var rows = await world.W.Db.CaProtocolConfigs.AsNoTracking().Where(c => c.CaId == ca.Id).ToListAsync();
        Assert.NotEmpty(rows);
        Assert.All(rows.Where(r => r.Protocol is "MSAE" or "SCEP"), r => Assert.False(r.IsEnabled, r.Protocol));
        Assert.Contains(rows, r => r.Protocol == "ACME" && r.IsEnabled);
    }
}
