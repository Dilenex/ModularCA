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
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Authorization;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The default key family through the admin API (roadmap Q1.4): the endpoint that sets it, what a
/// CA creation request that names no key becomes on each path, and the two policy presets as the
/// console's editor is given them. The worlds here require a key ceremony and have a second
/// approver, so an accepted request opens a ceremony and no key is generated.
/// </summary>
public sealed class DefaultKeyFamilyEndpointTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static IDistributedCache NewCache() => new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    // ---- The setting's own endpoint, and the presets ----

    private static object ConfigController(SystemConfig config)
    {
        var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminConfigController"),
            config, null, new RecordingAuditService(), new CurrentUserStub(Guid.NewGuid()), NewCache(),
            new RecordingAlertService(), null, null, null, null, null)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = ModularCA.Tests.TestUtils.SettingsSaving.Writable(config) } };
        return controller;
    }

    private static object Body(string type, params (string Name, object? Value)[] fields)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + type))!;
        foreach (var (name, value) in fields)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    private static async Task<IActionResult> Invoke(object controller, string action, params object?[] args)
    {
        var method = controller.GetType().GetMethod(action, BindingFlags.Instance | BindingFlags.Public)!;
        // Optional parameters the call leaves out take their defaults.
        var padded = args.Concat(Enumerable.Repeat(Type.Missing, Math.Max(0, method.GetParameters().Length - args.Length))).ToArray();
        var result = method.Invoke(controller, BindingFlags.OptionalParamBinding, null, padded, null)!;
        return result is Task<IActionResult> task ? await task : (IActionResult)result;
    }

    [Fact]
    public async Task The_endpoint_sets_the_default_and_refuses_what_is_not_one_of_the_two_values()
    {
        var config = new SystemConfig();
        var controller = ConfigController(config);

        // The persist step has no settings store here and fails after the value is set, as in ConfigSwitchOmissionTests.
        await Invoke(controller, "UpdateDefaultKeyFamily", Body("DefaultKeyFamilyUpdateRequest", ("DefaultKeyFamily", "PostQuantum")));
        Assert.Equal(DefaultKeyFamily.PostQuantum, config.CertPolicy.DefaultKeyFamily);

        foreach (var bad in new string?[] { null, "", "Quantum", "postquantum", "1", "Classical,PostQuantum" })
        {
            var refused = Assert.IsType<BadRequestObjectResult>(await Invoke(controller, "UpdateDefaultKeyFamily", Body("DefaultKeyFamilyUpdateRequest", ("DefaultKeyFamily", bad))));
            Assert.Contains("Classical or PostQuantum", JsonSerializer.Serialize(refused.Value));
            Assert.Equal(DefaultKeyFamily.PostQuantum, config.CertPolicy.DefaultKeyFamily);
        }

        await Invoke(controller, "UpdateDefaultKeyFamily", Body("DefaultKeyFamilyUpdateRequest", ("DefaultKeyFamily", "Classical")));
        Assert.Equal(DefaultKeyFamily.Classical, config.CertPolicy.DefaultKeyFamily);
    }

    /// <summary>
    /// The console saves the whole Certificate Policy card, and a script may send a body that
    /// leaves the default out: neither changes it. The same save refuses a scoped entry whose
    /// scope is not one.
    /// </summary>
    [Fact]
    public async Task Saving_the_certificate_policy_does_not_touch_the_default_and_checks_the_scopes()
    {
        var config = new SystemConfig();
        config.CertPolicy.DefaultKeyFamily = DefaultKeyFamily.PostQuantum;
        var controller = ConfigController(config);

        await Invoke(controller, "UpdateCertPolicy", new CertPolicyConfig
        {
            ForbiddenAlgorithms = ["SHA1withRSA", "CA:RSA"], AlgorithmSunsetRules = ["EndEntity:RSA:2031-01-01"], DefaultKeyFamily = DefaultKeyFamily.Classical,
        });
        Assert.Equal(DefaultKeyFamily.PostQuantum, config.CertPolicy.DefaultKeyFamily);
        Assert.Equal(["SHA1withRSA", "CA:RSA"], config.CertPolicy.ForbiddenAlgorithms);
        Assert.Equal(["EndEntity:RSA:2031-01-01"], config.CertPolicy.AlgorithmSunsetRules);

        foreach (var bad in new[] { new CertPolicyConfig { ForbiddenAlgorithms = ["Leaf:RSA"] }, new CertPolicyConfig { AlgorithmSunsetRules = ["Leaf:RSA:2031-01-01"] } })
        {
            Assert.IsType<BadRequestObjectResult>(await Invoke(controller, "UpdateCertPolicy", bad));
            Assert.Equal(["SHA1withRSA", "CA:RSA"], config.CertPolicy.ForbiddenAlgorithms);
            Assert.Equal(["EndEntity:RSA:2031-01-01"], config.CertPolicy.AlgorithmSunsetRules);
        }
    }

    private sealed record ServedPreset(string Id, List<string> ForbiddenAlgorithms, List<string> SunsetAlgorithms);

    private sealed record ServedPresets(List<string> ClassicalAlgorithms, List<ServedPreset> Presets);

    /// <summary>
    /// The console's editor is handed the presets and fills its own fields: what each adds to
    /// the forbidden list, and the sunset rules it adds, each waiting for its date. Reading them
    /// saves nothing.
    /// </summary>
    [Fact]
    public async Task The_presets_are_served_from_the_server_s_own_lists_and_reading_them_saves_nothing()
    {
        var config = new SystemConfig();
        var before = (config.CertPolicy.ForbiddenAlgorithms.ToList(), config.CertPolicy.AlgorithmSunsetRules.ToList());

        var served = JsonSerializer.Deserialize<ServedPresets>(
            JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(await Invoke(ConfigController(config), "GetCertPolicyPresets")).Value), Web)!;

        Assert.Equal(AlgorithmPolicyPresets.ClassicalAlgorithms, served.ClassicalAlgorithms);
        Assert.Equal(["post-quantum-only", "post-quantum-cas"], served.Presets.Select(p => p.Id));
        Assert.Equal(AlgorithmPolicyPresets.ClassicalAlgorithms, served.Presets[0].ForbiddenAlgorithms);
        Assert.Empty(served.Presets[0].SunsetAlgorithms);
        Assert.Equal(AlgorithmPolicyPresets.ClassicalAlgorithms.Select(a => "CA:" + a), served.Presets[1].ForbiddenAlgorithms);
        Assert.Equal(AlgorithmPolicyPresets.ClassicalAlgorithms.Select(a => "EndEntity:" + a), served.Presets[1].SunsetAlgorithms);
        // With a date after each, the second preset's rules are ones the save accepts.
        Assert.Null(ConfigInputRules.AlgorithmSunsetRulesError(served.Presets[1].SunsetAlgorithms.Select(a => a + ":2031-01-01")));
        Assert.Null(ConfigInputRules.ForbiddenAlgorithmsError(served.Presets[1].ForbiddenAlgorithms));

        Assert.Equal(before.Item1, config.CertPolicy.ForbiddenAlgorithms);
        Assert.Equal(before.Item2, config.CertPolicy.AlgorithmSunsetRules);
    }

    // ---- A CA creation request that names no key ----

    private static CaCreationService CaCreation(SingleAdminWorld w)
        => new(w.Db, null!, null!, null!, null!, new SystemConfig(), NullLogger<CaCreationService>.Instance, null!);

    private static object New(SingleAdminWorld w, SystemConfig? config, string typeName, params object?[] args)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(typeName), args)!;
        var controlled = new ControlledUserCeremonyService(w.Db, new KeyCeremonyService(w.Db, new RecordingAuditService()), null!, NullLogger<ControlledUserCeremonyService>.Instance);
        var services = new ServiceCollection()
            .AddSingleton<ICurrentUserService>(new CurrentUserStub(w.Admin))
            .AddSingleton<IControlledUserCeremonyService>(controlled);
        if (config != null)
            services.AddSingleton(config);
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", w.Admin.ToString()) }, "test")),
            RequestServices = services.BuildServiceProvider(),
        };
        http.Items["IsSystemAdmin"] = true;
        SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static object CaController(SingleAdminWorld w, SystemConfig? config)
        => New(w, config, Ns + "AdminCaController",
            null, new CurrentUserStub(w.Admin), w.Db, new RecordingAuditService(), CaCreation(w), NewCache(), new RecordingAlertService(),
            new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance),
            new KeyCeremonyService(w.Db, new RecordingAuditService()), null, null);

    private static Task<IActionResult> Initiate(SingleAdminWorld w, SystemConfig? config, string operation, KeyCeremonyParameters parameters)
    {
        var cache = NewCache();
        var audit = new RecordingAuditService();
        var controller = New(w, config, Ns + "AdminKeyCeremonyController",
            new KeyCeremonyService(w.Db, audit), new CurrentUserStub(w.Admin), audit, cache, new RecordingAlertService(), CaCreation(w), w.Db,
            new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance), null, null,
            new SpacePolicyChangeService(w.Db, new KeyCeremonyService(w.Db, new RecordingAuditService()), NullLogger<SpacePolicyChangeService>.Instance),
            new ControlledUserCeremonyService(w.Db, new KeyCeremonyService(w.Db, new RecordingAuditService()), null!, NullLogger<ControlledUserCeremonyService>.Instance));
        var token = Guid.NewGuid().ToString("N");
        cache.SetString($"mfa-stepup:{w.Admin}:{StepUpOps.InitiateCeremony}", token);
        return Invoke(controller, "Initiate", Body("InitiateCeremonyRequest", ("OperationType", operation), ("Description", "default key"), ("Parameters", parameters)), token);
    }

    /// <summary>A request body as the API binds it from JSON, so a member left out of the JSON is left out of the body.</summary>
    private static object Bound(string type, string json) => JsonSerializer.Deserialize(json, ApiAssembly.TypeNamed(Ns + type), Web)!;

    /// <summary>Each path that creates a CA key, given a body that says nothing, or something, about the key.</summary>
    private static readonly Dictionary<string, Func<SingleAdminWorld, SystemConfig?, string, Task<IActionResult>>> Paths = new()
    {
        ["create-root"] = (w, config, key) => Invoke(CaController(w, config), "CreateRoot",
            Bound("CreateRootCaRequest", $$"""{"subjectCN":"Second Root","spaceId":"{{w.Space}}"{{key}}}""")),
        ["create-intermediate"] = (w, config, key) => Invoke(CaController(w, config), "CreateIntermediate",
            Bound("CreateIntermediateCaRequest", $$"""{"subjectCN":"Issuing CA","spaceId":"{{w.Space}}","parentCaId":"{{w.Ca}}"{{key}}}""")),
        ["ceremony: CreateRootCA"] = (w, config, key) => Initiate(w, config, "CreateRootCA",
            JsonSerializer.Deserialize<KeyCeremonyParameters>($$"""{"subjectCN":"Ceremony Root","spaceId":"{{w.Space}}"{{key}}}""", Web)!),
        ["ceremony: CreateIntermediateCA"] = (w, config, key) => Initiate(w, config, "CreateIntermediateCA",
            JsonSerializer.Deserialize<KeyCeremonyParameters>($$"""{"subjectCN":"Ceremony Sub","spaceId":"{{w.Space}}","parentCaId":"{{w.Ca}}"{{key}}}""", Web)!),
    };

    public static TheoryData<string> PathNames() => new(Paths.Keys);

    private static async Task<(string Algorithm, int KeySize)> KeyOfTheCeremonyOpenedBy(string path, DefaultKeyFamily? family, string key)
    {
        var w = new SingleAdminWorld();
        w.User("second", w.SystemAdminGroup);
        var config = family is { } f ? new SystemConfig { CertPolicy = { DefaultKeyFamily = f } } : null;

        var result = await Paths[path](w, config, key);

        Assert.True(result is OkObjectResult, $"{path}: {JsonSerializer.Serialize((result as ObjectResult)?.Value)}");
        var ceremony = await w.Db.KeyCeremonies.AsNoTracking().SingleAsync();
        var parameters = CeremonyParametersJson.Read<KeyCeremonyParameters>(ceremony.ParametersJson!)!;
        return (parameters.KeyAlgorithm, parameters.KeySize);
    }

    [Theory]
    [MemberData(nameof(PathNames))]
    public async Task A_request_that_names_no_key_gets_ecdsa_p384_until_the_default_is_post_quantum_and_ml_dsa_65_after(string path)
    {
        // No configuration to read, the setting unset, and the setting classical: the key every version before 0.4.7 gave.
        Assert.Equal(("ECDSA", 384), await KeyOfTheCeremonyOpenedBy(path, null, ""));
        Assert.Equal(("ECDSA", 384), await KeyOfTheCeremonyOpenedBy(path, DefaultKeyFamily.Classical, ""));

        Assert.Equal(("ML-DSA-65", 0), await KeyOfTheCeremonyOpenedBy(path, DefaultKeyFamily.PostQuantum, ""));
    }

    [Theory]
    [MemberData(nameof(PathNames))]
    public async Task A_request_that_names_its_key_keeps_it_whatever_the_default(string path)
    {
        foreach (var family in new DefaultKeyFamily?[] { null, DefaultKeyFamily.Classical, DefaultKeyFamily.PostQuantum })
        {
            Assert.Equal(("ECDSA", 384), await KeyOfTheCeremonyOpenedBy(path, family, ""","keyAlgorithm":"ECDSA" """));
            Assert.Equal(("ECDSA", 256), await KeyOfTheCeremonyOpenedBy(path, family, ""","keyAlgorithm":"ECDSA","keySize":256"""));
            Assert.Equal(("RSA", 4096), await KeyOfTheCeremonyOpenedBy(path, family, ""","keyAlgorithm":"RSA","keySize":4096"""));
            Assert.Equal(("ML-DSA-87", 0), await KeyOfTheCeremonyOpenedBy(path, family, ""","keyAlgorithm":"ML-DSA-87","keySize":0"""));
        }
    }

    /// <summary>A size sent with no algorithm is an ECDSA curve while the default is classical, as it was, and is not read once it is post-quantum.</summary>
    [Theory]
    [MemberData(nameof(PathNames))]
    public async Task A_key_size_sent_alone_is_an_ecdsa_curve_only_while_the_default_is_classical(string path)
    {
        Assert.Equal(("ECDSA", 256), await KeyOfTheCeremonyOpenedBy(path, DefaultKeyFamily.Classical, ""","keySize":256"""));
        Assert.Equal(("ML-DSA-65", 0), await KeyOfTheCeremonyOpenedBy(path, DefaultKeyFamily.PostQuantum, ""","keySize":256"""));
    }

    [Fact]
    public async Task The_create_form_is_told_the_default_and_the_key_it_stands_for()
    {
        var w = new SingleAdminWorld();

        var classical = JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(await Invoke(CaController(w, null), "GetKeyDefaults")).Value);
        Assert.Equal("""{"defaultKeyFamily":"Classical","keyAlgorithm":"ECDSA","keySize":384,"pqcOnly":false}""", classical);

        var config = new SystemConfig { CertPolicy = { DefaultKeyFamily = DefaultKeyFamily.PostQuantum } };
        var postQuantum = JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(await Invoke(CaController(w, config), "GetKeyDefaults")).Value);
        Assert.Equal("""{"defaultKeyFamily":"PostQuantum","keyAlgorithm":"ML-DSA-65","keySize":0,"pqcOnly":false}""", postQuantum);

        // Read on every request: a saved change applies to the next one.
        config.CertPolicy.DefaultKeyFamily = DefaultKeyFamily.Classical;
        Assert.Contains("\"Classical\"", JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(await Invoke(CaController(w, config), "GetKeyDefaults")).Value));
    }

    /// <summary>
    /// A ceremony is refused before it opens when the certificate policy forbids the key for a CA
    /// certificate, for a root as for an intermediate: approvers are not asked to vote on a CA
    /// that could not be made.
    /// </summary>
    [Theory]
    [MemberData(nameof(PathNames))]
    public async Task A_ca_key_the_certificate_policy_forbids_opens_no_ceremony(string path)
    {
        var w = new SingleAdminWorld();
        w.User("second", w.SystemAdminGroup);
        var policy = new SystemConfig();
        policy.CertPolicy.ForbiddenAlgorithms = [.. AlgorithmPolicyPresets.All.Single(p => p.Id == AlgorithmPolicyPresets.PostQuantumCas).ForbiddenAlgorithms];
        Func<SingleAdminWorld, CaCreationService> creation = world =>
            new CaCreationService(world.Db, null!, null!, null!, null!, policy, NullLogger<CaCreationService>.Instance, null!);

        var controller = path.StartsWith("ceremony", StringComparison.Ordinal) ? null : New(w, null, Ns + "AdminCaController",
            null, new CurrentUserStub(w.Admin), w.Db, new RecordingAuditService(), creation(w), NewCache(), new RecordingAlertService(),
            new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance),
            new KeyCeremonyService(w.Db, new RecordingAuditService()), null, null);
        IActionResult result;
        if (controller != null)
        {
            result = path == "create-root"
                ? await Invoke(controller, "CreateRoot", Bound("CreateRootCaRequest", $$"""{"subjectCN":"Second Root","spaceId":"{{w.Space}}","keyAlgorithm":"ECDSA","keySize":384}"""))
                : await Invoke(controller, "CreateIntermediate", Bound("CreateIntermediateCaRequest", $$"""{"subjectCN":"Issuing CA","spaceId":"{{w.Space}}","parentCaId":"{{w.Ca}}","keyAlgorithm":"RSA","keySize":3072}"""));
        }
        else
        {
            var refuse = ApiAssembly.TypeNamed(Ns + "AdminKeyCeremonyController").GetMethod("RefuseCaCreationParametersAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
            var parameters = new KeyCeremonyParameters { SubjectCN = "Ceremony CA", KeyAlgorithm = "Ed25519", KeySize = 0, SpaceId = w.Space, ParentCaId = path.Contains("Intermediate") ? w.Ca : null };
            result = (await (Task<IActionResult?>)refuse.Invoke(null, [creation(w), parameters])!)!;
        }

        var refused = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Contains("forbidden for CA certificates by system policy", JsonSerializer.Serialize(refused.Value));
        Assert.Empty(w.Db.KeyCeremonies);
    }
}
