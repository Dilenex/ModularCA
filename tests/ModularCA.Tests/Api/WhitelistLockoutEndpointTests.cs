using System.Net;
using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The IP access endpoints called as methods: <c>AdminWhitelistController</c> and
/// <c>AdminConfigController.UpdateIpWhitelist</c> are built by reflection (the test project does
/// not reference the API) over a real <see cref="WhitelistService"/> and the seeded rules, with an
/// HttpContext whose remote address stands for the address the forwarded-headers step left. No
/// routing, model binding or authorization runs here; <see cref="WhitelistPipelineTests"/> sends
/// real HTTP through those.
/// </summary>
public sealed class WhitelistLockoutEndpointTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    internal sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "sysadmin" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class World
    {
        public required WhitelistService Service { get; init; }
        public required IServiceScopeFactory Scopes { get; init; }
        public SystemConfig Config { get; } = new();
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public RecordingAuditService Audit { get; } = new();
        public Guid Actor { get; } = Guid.NewGuid();

        public static async Task<World> CreateAsync(IEnumerable<WhitelistEntity>? rows = null)
        {
            var (service, scopes) = await WhitelistLockoutTests.ServiceAsync(rows ?? WhitelistLockoutTests.SeededRows());
            return new World { Service = service, Scopes = scopes };
        }

        public async Task<Guid> IdOf(string name) => (await Service.GetAllAsync()).Single(r => r.Name == name).Id;

        public DefaultHttpContext Http(string caller)
        {
            var http = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", Actor.ToString()), new Claim(ClaimTypes.NameIdentifier, Actor.ToString())], "test")),
            };
            http.Connection.RemoteIpAddress = IPAddress.Parse(caller);
            http.RequestServices = ModularCA.Tests.TestUtils.SettingsSaving.AddWritable(new ServiceCollection().AddSingleton<ModularCA.Shared.Interfaces.IWhitelistService>(Service), Config).BuildServiceProvider();
            SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
            return http;
        }

        public object Whitelists(string caller)
        {
            var type = ApiAssembly.TypeNamed(Ns + "AdminWhitelistController");
            var logger = Activator.CreateInstance(typeof(NullLogger<>).MakeGenericType(type))!;
            var db = Scopes.CreateScope().ServiceProvider.GetRequiredService<ModularCADbContext>();
            var controller = (ControllerBase)Activator.CreateInstance(type, Service, Cache, new CurrentUserStub(Actor), Audit, db, logger, Config)!;
            controller.ControllerContext = new ControllerContext { HttpContext = Http(caller) };
            return controller;
        }

        public object ConfigController(string caller)
        {
            var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminConfigController"),
                Config, null, new RecordingAuditService(), new CurrentUserStub(Actor), Cache, new RecordingAlertService(), null, null, null, null, null)!;
            controller.ControllerContext = new ControllerContext { HttpContext = Http(caller) };
            return controller;
        }

        public string StepUp(string operation, Guid? target = null)
        {
            var token = Guid.NewGuid().ToString("N");
            Cache.SetString(target == null ? $"mfa-stepup:{Actor}:{operation}" : $"mfa-stepup:{Actor}:{operation}:{target}", token);
            return token;
        }
    }

    private static object Body(string type, params (string Name, object? Value)[] fields)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + type))!;
        foreach (var (name, value) in fields)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    private static async Task<IActionResult> Call(object controller, string action, params object?[] args)
    {
        var method = controller.GetType().GetMethod(action)!;
        try
        {
            return await (Task<IActionResult>)method.Invoke(controller, args)!;
        }
        catch (TargetInvocationException ex) when (ex.InnerException != null)
        {
            throw ex.InnerException;
        }
    }

    private static int Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => throw new InvalidOperationException(result.GetType().Name),
    };

    private static object? Field(object? value, string name)
        => value?.GetType().GetProperty(name, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase)?.GetValue(value);

    private static object? Value(IActionResult result) => ((ObjectResult)result).Value;

    private static bool IsLockoutRefusal(IActionResult result)
        => Status(result) == 409 && (string?)Field(Value(result), "code") == WhitelistLockout.ProblemCode;

    // ---- refused without the acknowledgement, accepted with it ---------------------------------

    [Theory]
    [InlineData("10.1.2.3")]
    [InlineData("fd00::17")]
    public async Task Narrowing_the_admin_rule_away_from_the_caller_is_refused_until_acknowledged(string caller)
    {
        var w = await World.CreateAsync();
        var admin = await w.IdOf("Admin");
        var narrow = new List<string> { "192.168.50.0/24" };

        var token = w.StepUp(StepUpOps.UpdateWhitelist, admin);
        var refused = await Call(w.Whitelists(caller), "Update", admin, Body("UpdateWhitelistRequest", ("Cidrs", narrow)), token, CancellationToken.None);
        Assert.True(IsLockoutRefusal(refused));
        Assert.Equal(caller, Field(Field(Value(refused), "lockout"), "Address"));
        Assert.Equal(WhitelistDefaults.InternalOnlyCidrs, (await w.Service.GetByIdAsync(admin))!.CidrList);
        Assert.Empty(w.Audit.Entries);

        // Refused before step-up: the same token still works for the acknowledged attempt.
        var accepted = await Call(w.Whitelists(caller), "Update", admin,
            Body("UpdateWhitelistRequest", ("Cidrs", narrow), ("AcknowledgeLockout", true)), token, CancellationToken.None);
        Assert.Equal(200, Status(accepted));
        Assert.Equal(narrow, (await w.Service.GetByIdAsync(admin))!.CidrList);
        Assert.Equal(ModularCA.Shared.Interfaces.WhitelistDecision.Deny, w.Service.Evaluate("/api/v1/admin/whitelists", IPAddress.Parse(caller)));
    }

    [Fact]
    public async Task A_change_that_keeps_the_caller_in_is_saved_without_an_acknowledgement()
    {
        var w = await World.CreateAsync();
        var admin = await w.IdOf("Admin");
        var result = await Call(w.Whitelists("10.1.2.3"), "Update", admin,
            Body("UpdateWhitelistRequest", ("Cidrs", new List<string> { "10.0.0.0/8", "fd00::/8" })), w.StepUp(StepUpOps.UpdateWhitelist, admin), CancellationToken.None);
        Assert.Equal(200, Status(result));
    }

    [Fact]
    public async Task Creating_a_closed_sign_in_rule_is_refused_for_an_outside_caller_until_acknowledged()
    {
        // No Auth and no System rule: nothing covers sign-in, so every address gets in now.
        var rows = WhitelistLockoutTests.SeededRows().Where(r => r.Scope is not (WhitelistScope.Auth or WhitelistScope.System)).ToList();
        var w = await World.CreateAsync(rows);
        object Create(bool acknowledge) => Body("CreateWhitelistRequest",
            ("Name", "Sign-in from the LAN"), ("Scope", WhitelistScope.Auth), ("Cidrs", new List<string> { "10.0.0.0/8" }), ("AcknowledgeLockout", acknowledge));

        var refused = await Call(w.Whitelists("2001:db8::7"), "Create", Create(false), w.StepUp(StepUpOps.CreateWhitelist), CancellationToken.None);
        Assert.True(IsLockoutRefusal(refused));
        Assert.DoesNotContain(await w.Service.GetAllAsync(), r => r.Scope == WhitelistScope.Auth);

        var created = await Call(w.Whitelists("2001:db8::7"), "Create", Create(true), w.StepUp(StepUpOps.CreateWhitelist), CancellationToken.None);
        Assert.Equal(201, Status(created));
    }

    [Fact]
    public async Task Disabling_rules_in_bulk_and_deleting_carry_the_check_too()
    {
        var rows = WhitelistLockoutTests.SeededRows();
        rows.Add(new WhitelistEntity { Name = "Access from the partner network", Scope = WhitelistScope.Admin, CidrList = ["198.51.100.0/24"] });
        var w = await World.CreateAsync(rows);
        var custom = await w.IdOf("Access from the partner network");
        const string partner = "198.51.100.9";

        var bulk = await Call(w.Whitelists(partner), "BulkSetEnabled",
            Body("BulkSetEnabledWhitelistRequest", ("Ids", new List<Guid> { custom }), ("Enabled", false)), w.StepUp(StepUpOps.UpdateWhitelist), CancellationToken.None);
        Assert.True(IsLockoutRefusal(bulk));

        var delete = await Call(w.Whitelists(partner), "Delete", custom, w.StepUp(StepUpOps.DeleteWhitelist, custom), false, CancellationToken.None);
        Assert.True(IsLockoutRefusal(delete));

        var acknowledged = await Call(w.Whitelists(partner), "Delete", custom, w.StepUp(StepUpOps.DeleteWhitelist, custom), true, CancellationToken.None);
        Assert.Equal(204, Status(acknowledged));
    }

    [Fact]
    public async Task Turning_the_master_switch_on_is_refused_for_a_caller_the_rules_would_refuse()
    {
        var w = await World.CreateAsync();
        w.Config.IpWhitelist.Enabled = false;

        var refused = await Call(w.ConfigController("203.0.113.7"), "UpdateIpWhitelist", Body("IpWhitelistUpdateRequest", ("Enabled", true)));
        Assert.True(IsLockoutRefusal(refused));
        Assert.False(w.Config.IpWhitelist.Enabled);

        // Acknowledged, it is applied (writing config.yaml then fails in a test, as in ConfigSwitchOmissionTests).
        var acknowledged = await Call(w.ConfigController("203.0.113.7"), "UpdateIpWhitelist",
            Body("IpWhitelistUpdateRequest", ("Enabled", true), ("AcknowledgeLockout", true)));
        Assert.False(IsLockoutRefusal(acknowledged));
        Assert.True(w.Config.IpWhitelist.Enabled);

        w.Config.IpWhitelist.Enabled = false;
        var inside = await Call(w.ConfigController("10.1.2.3"), "UpdateIpWhitelist", Body("IpWhitelistUpdateRequest", ("Enabled", true)));
        Assert.False(IsLockoutRefusal(inside));
        Assert.True(w.Config.IpWhitelist.Enabled);
    }

    [Fact]
    public async Task The_preview_says_the_same_as_the_refusal_and_changes_nothing()
    {
        var w = await World.CreateAsync();
        w.Config.IpWhitelist.Enabled = false;
        var preview = await Call(w.Whitelists("203.0.113.7"), "LockoutCheck", Body("WhitelistLockoutCheckRequest", ("Enforce", true)), CancellationToken.None);
        Assert.Equal(200, Status(preview));
        Assert.Equal(true, Field(Value(preview), "LocksOut"));
        Assert.False(w.Config.IpWhitelist.Enabled);

        var inside = await Call(w.Whitelists("10.1.2.3"), "LockoutCheck", Body("WhitelistLockoutCheckRequest", ("Enforce", true)), CancellationToken.None);
        Assert.Equal(false, Field(Value(inside), "LocksOut"));
    }

    // ---- the caller's address -------------------------------------------------------------------

    [Fact]
    public async Task The_caller_endpoint_reports_the_address_enforcement_sees()
    {
        var w = await World.CreateAsync();
        var result = await Call(w.Whitelists("::ffff:10.1.2.3"), "Caller", CancellationToken.None);
        Assert.Equal("10.1.2.3", Field(Value(result), "Address"));
        Assert.Equal(true, Field(Value(result), "Enforcing"));

        var outside = await Call(w.Whitelists("203.0.113.7"), "Caller", CancellationToken.None);
        var surfaces = ((System.Collections.IEnumerable)Field(Value(outside), "Surfaces")!).Cast<object>().ToList();
        Assert.Contains(surfaces, s => (string?)Field(s, "Surface") == "admin" && (bool)Field(s, "Denied")! && (string?)Field(s, "RuleName") == "Admin");
        Assert.Contains(surfaces, s => (string?)Field(s, "Surface") == "auth" && !(bool)Field(s, "Denied")!);
    }

    [Fact]
    public void The_endpoints_resolve_the_address_through_the_middleware()
    {
        // One resolution: the controller asks the middleware for the address, it does not read the connection itself.
        var middleware = ApiAssembly.TypeNamed("ModularCA.API.Middleware.IpWhitelistMiddleware");
        var resolve = middleware.GetMethod("ClientAddress", BindingFlags.Public | BindingFlags.Static)!;
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = IPAddress.Parse("::ffff:192.0.2.4");
        Assert.Equal(IPAddress.Parse("192.0.2.4"), resolve.Invoke(null, [http]));
        http.Connection.RemoteIpAddress = IPAddress.Parse("2001:db8::4");
        Assert.Equal(IPAddress.Parse("2001:db8::4"), resolve.Invoke(null, [http]));
        http.Connection.RemoteIpAddress = null;
        Assert.Null(resolve.Invoke(null, [http]));

        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root != null && !Directory.Exists(Path.Combine(root.FullName, "ModularCA.API"))) root = root.Parent;
        var controllers = Path.Combine(root!.FullName, "ModularCA.API", "Controllers", "v1", "Admin");
        var whitelist = File.ReadAllText(Path.Combine(controllers, "AdminWhitelistController.cs"));
        var config = File.ReadAllText(Path.Combine(controllers, "AdminConfigController.cs"));
        Assert.Contains("IpWhitelistMiddleware.ClientAddress(HttpContext)", whitelist);
        Assert.Contains("IpWhitelistMiddleware.ClientAddress(HttpContext)", config);
    }

    // ---- the test box ---------------------------------------------------------------------------

    [Fact]
    public async Task The_test_endpoint_answers_with_the_deciding_rule_and_the_steps()
    {
        var w = await World.CreateAsync();
        var controller = w.Whitelists("10.1.2.3");

        var denied = Value(await Call(controller, "EvaluateAddress", "203.0.113.7", "/metrics", CancellationToken.None));
        Assert.Equal("Deny", Field(denied, "Decision"));
        Assert.Equal(false, Field(denied, "Allowed"));
        Assert.Equal("System", Field(Field(denied, "Rule"), "RuleName"));
        Assert.Equal(2, ((System.Collections.ICollection)Field(denied, "Steps")!).Count);

        var allowed = Value(await Call(controller, "EvaluateAddress", "2001:db8::7", "/ocsp", CancellationToken.None));
        Assert.Equal("Allow", Field(allowed, "Decision"));
        Assert.Equal("OCSP", Field(Field(allowed, "Rule"), "RuleName"));

        // The setup wizard has no rule of its own here, so the catch-all decides.
        var fallback = Value(await Call(controller, "EvaluateAddress", "203.0.113.7", "/setup/", CancellationToken.None));
        Assert.Equal("Deny", Field(fallback, "Decision"));
        Assert.Equal("System", Field(Field(fallback, "Rule"), "RuleName"));
        Assert.Equal(2, ((System.Collections.ICollection)Field(fallback, "Steps")!).Count);
    }

    [Fact]
    public async Task The_test_endpoint_says_when_no_enabled_rule_covers_a_path()
    {
        var w = await World.CreateAsync(WhitelistLockoutTests.SeededRows().Where(r => r.Scope != WhitelistScope.System));
        var controller = w.Whitelists("10.1.2.3");

        var uncovered = Value(await Call(controller, "EvaluateAddress", "203.0.113.7", "/setup/", CancellationToken.None));
        Assert.Equal("NotCovered", Field(uncovered, "Decision"));
        Assert.Null(Field(uncovered, "Rule"));
        Assert.Equal(true, Field(uncovered, "Allowed"));
    }

    [Fact]
    public async Task While_not_enforcing_the_test_endpoint_says_a_denied_address_still_gets_in()
    {
        var w = await World.CreateAsync();
        w.Config.IpWhitelist.Enabled = false;
        var result = Value(await Call(w.Whitelists("10.1.2.3"), "EvaluateAddress", "203.0.113.7", "/admin/", CancellationToken.None));
        Assert.Equal("Deny", Field(result, "Decision"));
        Assert.Equal(true, Field(result, "Allowed"));
        Assert.Equal(false, Field(result, "Enforcing"));
    }

    [Theory]
    [InlineData("1", "/admin/")]
    [InlineData("10.0.0.0/8", "/admin/")]
    [InlineData("10.0.0.1", "admin")]
    [InlineData("10.0.0.1", "/admin/?x=1")]
    [InlineData("10.0.0.1", "/ad min")]
    [InlineData("10.0.0.1", "")]
    public async Task The_test_endpoint_refuses_a_bad_address_or_path(string address, string path)
    {
        var w = await World.CreateAsync();
        Assert.Equal(400, Status(await Call(w.Whitelists("10.1.2.3"), "EvaluateAddress", address, path, CancellationToken.None)));
    }
}
