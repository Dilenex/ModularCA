using System.Reflection;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Formatters;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Models;
using ModularCA.Auth.Services;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.AccessBadges;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// The idle timeout counts only the activity the client reports: a rotation alone keeps the
/// session's last activity, a reported idle time moves it within [stored, now], and a session that
/// rotates every minute with nothing reported ends once the timeout passes, its token revoked.
/// Drives the real <c>AuthController.Refresh</c> and <c>AccessBadgeSwitchController.Switch</c>;
/// the clock is moved by ageing the rows. Also the request's wire shape, and the security policy
/// refusing an idle timeout shorter than the access token's lifetime.
/// </summary>
public sealed class SessionIdleTimeoutTests
{
    private const string AuthControllerName = "ModularCA.API.Controllers.v1.Auth.AuthController";
    private const string BadgeSwitchControllerName = "ModularCA.API.Controllers.v1.Auth.AccessBadgeSwitchController";
    private const int IdleMinutes = 5;

    private sealed class NoDpop : IDpopProofService
    {
        public Task<string?> GetValidatedJktAsync(HttpContext context, CancellationToken ct = default) => Task.FromResult<string?>(null);
    }

    private sealed class FixedPolicy(SecurityPolicyEntity policy) : ISecurityPolicyService
    {
        public Task<SecurityPolicyEntity> GetAsync() => Task.FromResult(policy);
        public void InvalidateCache() { }
    }

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "rita" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>SQLite, because rotation revokes the presented token with a conditional ExecuteUpdate.</summary>
    private sealed class World : IDisposable
    {
        private readonly Microsoft.Data.Sqlite.SqliteConnection _connection = new("DataSource=:memory:");
        public Guid UserId { get; } = Guid.NewGuid();
        public SecurityPolicyEntity Policy { get; } = new() { SessionIdleTimeoutMinutes = IdleMinutes, MaxSessionLifetimeHours = 0, LoginResponseDelayMs = 0 };
        public SystemConfig Config { get; } = new()
        {
            JWT = new JwtConfig { Secret = new string('k', 64), ExpirationMinutes = 15 },
            Security = new SecurityConfig { BindRefreshTokenToIp = false, BindRefreshTokenToFingerprint = false },
            Tokens = new TokenConfig { RefreshTokenDays = 7 },
        };

        public World()
        {
            _connection.Open();
            using var db = Db();
            db.Database.EnsureCreated();
            db.Users.Add(new UserEntity { Id = UserId, Username = "rita", Email = "rita@example.test", IsActive = true, SecurityStamp = "s" });
            db.SaveChanges();
        }

        public ModularCADbContext Db() =>
            new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

        public void Dispose() => _connection.Dispose();

        /// <summary>A sign-in now: its refresh token as every sign-in path issues it, bound to <paramref name="cnfJkt"/> when given.</summary>
        public string SignedIn(string? cnfJkt = null)
        {
            using var db = Db();
            var rt = new JwtTokenService(Config).GenerateRefreshToken(UserId, "127.0.0.1", Policy.MaxSessionLifetimeHours, cnfJkt: cnfJkt);
            db.RefreshTokens.Add(rt);
            db.SaveChanges();
            return rt.PlaintextTokenForClient!;
        }

        /// <summary>Moves the clock forward by <paramref name="by"/>: every stored time moves back.</summary>
        public void Pass(TimeSpan by)
        {
            using var db = Db();
            foreach (var t in db.RefreshTokens)
            {
                t.CreatedAt -= by;
                t.FamilyCreatedAt -= by;
                t.LastActivityAt -= by;
                t.ExpiresAt -= by;
            }
            db.SaveChanges();
        }

        private static void Attach(object controller, Type type, HttpContext http) =>
            type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = http });

        private DefaultHttpContext Http() => new()
        {
            RequestServices = new ServiceCollection().AddSingleton<IDpopProofService>(new NoDpop()).BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", UserId.ToString()) }, "test")),
        };

        /// <summary>Calls <c>AuthController.Refresh</c>, reporting <paramref name="idleMs"/> when given.</summary>
        public async Task<IActionResult> RefreshAsync(string plaintext, long? idleMs = null)
        {
            using var db = Db();
            var type = ApiAssembly.TypeNamed(AuthControllerName);
            var ctor = type.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();
            var available = new object[]
            {
                db, new JwtTokenService(Config), new RecordingAuditService(), Config, new FixedPolicy(Policy),
                new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
            };
            var controller = ctor.Invoke(ctor.GetParameters()
                .Select(p => available.FirstOrDefault(a => p.ParameterType.IsInstanceOfType(a))).ToArray());
            Attach(controller, type, Http());
            var request = new SessionRefreshRequest { RefreshToken = plaintext, IdleMs = idleMs };
            return await (Task<IActionResult>)type.GetMethod("Refresh")!.Invoke(controller, new object[] { request })!;
        }

        /// <summary>Calls <c>AccessBadgeSwitchController.Switch</c> to take off a badge the badgeless session does not wear: no step-up.</summary>
        public async Task<IActionResult> SwitchBadgeAsync(string plaintext)
        {
            using var db = Db();
            var type = ApiAssembly.TypeNamed(BadgeSwitchControllerName);
            var controller = Activator.CreateInstance(type,
                new CurrentUserStub(UserId), db, new JwtTokenService(Config),
                InstanceCeremonyEndpointTests.Fake<ModularCA.Auth.Authorization.IAccessBadgeContext>.Create(),
                new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
                new RecordingAuditService(), new FixedPolicy(Policy))!;
            Attach(controller, type, Http());
            var request = new AccessBadgeSwitchRequest { BadgeId = null, RefreshToken = plaintext };
            return await (Task<IActionResult>)type.GetMethod("Switch")!.Invoke(controller, new object[] { request })!;
        }

        /// <summary>The stored row for a plaintext refresh token.</summary>
        public RefreshTokenEntity Row(string plaintext)
        {
            using var db = Db();
            var hash = JwtTokenService.HashRefreshToken(plaintext);
            return db.RefreshTokens.AsNoTracking().Single(t => t.Token == hash);
        }

        /// <summary>Whether any token of the session is still live.</summary>
        public bool AnyLive()
        {
            using var db = Db();
            return db.RefreshTokens.AsNoTracking().Any(t => t.UserId == UserId && !t.IsRevoked);
        }

        public int Rows()
        {
            using var db = Db();
            return db.RefreshTokens.Count();
        }
    }

    private static string Refreshed(IActionResult result)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        return JsonSerializer.SerializeToElement(ok.Value).GetProperty("RefreshToken").GetString()!;
    }

    private static void AssertIdle(IActionResult result)
    {
        var body = JsonSerializer.SerializeToElement(Assert.IsType<UnauthorizedObjectResult>(result).Value);
        Assert.Equal("SESSION_IDLE", body.GetProperty("code").GetString());
        Assert.Equal(IdleMinutes, body.GetProperty("idleMinutes").GetInt32());
    }

    private static void AssertClose(DateTime expected, DateTime actual) =>
        Assert.True((expected - actual).Duration() < TimeSpan.FromSeconds(5), $"expected about {expected:O}, got {actual:O}");

    private static long Ms(TimeSpan span) => (long)span.TotalMilliseconds;

    [Fact]
    public void A_sign_in_is_activity()
    {
        using var w = new World();

        AssertClose(DateTime.UtcNow, w.Row(w.SignedIn()).LastActivityAt);
    }

    [Fact]
    public async Task A_rotation_without_reported_activity_keeps_the_last_activity()
    {
        using var w = new World();
        var first = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(2));
        var before = w.Row(first).LastActivityAt;

        var second = Refreshed(await w.RefreshAsync(first));

        Assert.Equal(before, w.Row(second).LastActivityAt);
    }

    [Fact]
    public async Task Reported_activity_inside_the_window_moves_it()
    {
        using var w = new World();
        var first = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(3));

        var second = Refreshed(await w.RefreshAsync(first, Ms(TimeSpan.FromMinutes(1))));

        AssertClose(DateTime.UtcNow.AddMinutes(-1), w.Row(second).LastActivityAt);
    }

    [Fact]
    public async Task Reported_activity_of_zero_counts_as_now()
    {
        using var w = new World();
        var first = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(3));

        var second = Refreshed(await w.RefreshAsync(first, 0));

        var stored = w.Row(second).LastActivityAt;
        AssertClose(DateTime.UtcNow, stored);
        Assert.True(stored <= DateTime.UtcNow);
    }

    [Theory]
    [InlineData(-1L)]
    [InlineData(-60_000L)]
    [InlineData(10L * 60_000)]
    [InlineData(long.MaxValue)]
    public async Task Reported_activity_older_than_stored_or_negative_is_ignored(long idleMs)
    {
        using var w = new World();
        var first = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(2));
        var before = w.Row(first).LastActivityAt;

        var second = Refreshed(await w.RefreshAsync(first, idleMs));

        Assert.Equal(before, w.Row(second).LastActivityAt);
    }

    /// <summary>The console's background polls: a rotation every minute, nobody at the keyboard.</summary>
    [Fact]
    public async Task Rotations_every_minute_with_no_activity_end_in_an_idle_refusal()
    {
        using var w = new World();
        var token = w.SignedIn();

        IActionResult? refused = null;
        var minute = 0;
        while (minute < IdleMinutes * 2)
        {
            w.Pass(TimeSpan.FromMinutes(1));
            minute++;
            var result = await w.RefreshAsync(token);
            if (result is not OkObjectResult) { refused = result; break; }
            token = Refreshed(result);
        }

        Assert.NotNull(refused);
        AssertIdle(refused!);
        Assert.InRange(minute, IdleMinutes, IdleMinutes + 1);
        Assert.True(w.Row(token).IsRevoked);
        Assert.False(w.AnyLive());
    }

    [Fact]
    public async Task Rotations_every_minute_with_reported_activity_keep_the_session()
    {
        using var w = new World();
        var token = w.SignedIn();

        for (var minute = 0; minute < IdleMinutes * 3; minute++)
        {
            w.Pass(TimeSpan.FromMinutes(1));
            token = Refreshed(await w.RefreshAsync(token, 20_000));
        }

        Assert.False(w.Row(token).IsRevoked);
    }

    /// <summary>A laptop that slept: nothing refreshed the session for a whole idle period, so the input that woke it cannot revive it.</summary>
    [Fact]
    public async Task A_session_not_refreshed_for_a_whole_idle_period_is_refused_whatever_it_reports()
    {
        using var w = new World();
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(IdleMinutes + 1));

        AssertIdle(await w.RefreshAsync(token, 0));

        Assert.False(w.AnyLive());
    }

    /// <summary>
    /// A badge switch mints an access token without rotating, which moves the next refresh later
    /// than the token's age would allow; the switch is the server seeing the session in use.
    /// </summary>
    [Fact]
    public async Task A_badge_switch_counts_as_seeing_the_session_so_the_next_refresh_lives()
    {
        using var w = new World();
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(3));

        Assert.IsType<OkObjectResult>(await w.SwitchBadgeAsync(token));
        AssertClose(DateTime.UtcNow, w.Row(token).LastActivityAt);
        w.Pass(TimeSpan.FromMinutes(4));

        Refreshed(await w.RefreshAsync(token, Ms(TimeSpan.FromMinutes(4))));
    }

    [Fact]
    public async Task A_badge_switch_does_not_keep_a_session_that_then_sleeps()
    {
        using var w = new World();
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(3));
        Assert.IsType<OkObjectResult>(await w.SwitchBadgeAsync(token));
        w.Pass(TimeSpan.FromMinutes(IdleMinutes + 1));

        AssertIdle(await w.RefreshAsync(token, 0));
    }

    /// <summary>The idle check stays before the proof check, and a refused proof leaves the session as it was.</summary>
    [Fact]
    public async Task Reported_activity_is_not_kept_when_the_proof_of_possession_fails()
    {
        using var w = new World();
        var token = w.SignedIn(cnfJkt: "bound-key-thumbprint");
        w.Pass(TimeSpan.FromMinutes(2));
        var before = w.Row(token).LastActivityAt;

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(token, 0));

        Assert.Contains("REFRESH_POP_INVALID", JsonSerializer.Serialize(refused.Value));
        Assert.Equal(before, w.Row(token).LastActivityAt);
        Assert.False(w.Row(token).IsRevoked);
        Assert.Equal(1, w.Rows());
    }

    [Fact]
    public async Task No_idle_timeout_means_no_idle_refusal()
    {
        using var w = new World();
        w.Policy.SessionIdleTimeoutMinutes = 0;
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromHours(3));

        Refreshed(await w.RefreshAsync(token));
    }

    [Fact]
    public void The_reported_idle_time_is_held_between_stored_and_now()
    {
        var stored = new DateTime(2026, 12, 18, 10, 0, 0, DateTimeKind.Utc);
        var now = stored.AddMinutes(10);

        Assert.Equal(stored, SessionIdle.LastActivity(stored, null, now));
        Assert.Equal(stored, SessionIdle.LastActivity(stored, -1, now));
        Assert.Equal(stored, SessionIdle.LastActivity(stored, Ms(TimeSpan.FromMinutes(11)), now));
        Assert.Equal(stored, SessionIdle.LastActivity(stored, long.MaxValue, now));
        Assert.Equal(stored, SessionIdle.LastActivity(stored, 0, stored.AddMinutes(-1)));
        Assert.Equal(now, SessionIdle.LastActivity(stored, 0, now));
        Assert.Equal(stored.AddMinutes(4), SessionIdle.LastActivity(stored, Ms(TimeSpan.FromMinutes(6)), now));
    }

    [Fact]
    public void Idle_is_counted_from_the_last_activity_and_from_when_the_server_last_saw_the_session()
    {
        var now = new DateTime(2026, 12, 18, 10, 0, 0, DateTimeKind.Utc);

        Assert.False(SessionIdle.IsOver(now, now.AddMinutes(-4), now.AddMinutes(-1), 5));
        Assert.True(SessionIdle.IsOver(now, now.AddMinutes(-6), now.AddMinutes(-1), 5));
        Assert.True(SessionIdle.IsOver(now, now, now.AddMinutes(-6), 5));
        Assert.False(SessionIdle.IsOver(now, now.AddDays(-6), now.AddDays(-6), 0));
    }

    // --- The request's wire shape, through MVC's JSON input formatter with the API's options ---

    private static async Task<(InputFormatterResult Result, ModelStateDictionary State)> BindAsync(string json)
    {
        var services = new ServiceCollection().AddLogging();
        services.AddControllers().AddJsonOptions(o =>
            ApiAssembly.TypeNamed("ModularCA.API.Json.ApiJsonOptions").GetMethod("Apply")!.Invoke(null, [o.JsonSerializerOptions]));
        var sp = services.BuildServiceProvider();
        var formatter = new SystemTextJsonInputFormatter(sp.GetRequiredService<IOptions<JsonOptions>>().Value,
            NullLogger<SystemTextJsonInputFormatter>.Instance);
        var http = new DefaultHttpContext { RequestServices = sp };
        http.Request.ContentType = "application/json";
        http.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var state = new ModelStateDictionary();
        var metadata = new EmptyModelMetadataProvider().GetMetadataForType(typeof(SessionRefreshRequest));
        var result = await formatter.ReadAsync(new InputFormatterContext(http, "request", state, metadata, (s, e) => new StreamReader(s, e)));
        return (result, state);
    }

    [Theory]
    [InlineData("""{"refreshToken":"rt"}""", null)]
    [InlineData("""{"refreshToken":"rt","idleMs":1500}""", 1500L)]
    [InlineData("""{"refreshToken":"rt","idleMs":"1500"}""", 1500L)]
    [InlineData("""{"refreshToken":"rt","idleMs":-3}""", -3L)]
    [InlineData("""{"refreshToken":"rt","idleMs":null}""", null)]
    [InlineData("""{"refreshToken":"rt","idleMs":9223372036854775807}""", long.MaxValue)]
    public async Task The_refresh_body_binds(string json, long? idleMs)
    {
        var (result, state) = await BindAsync(json);

        Assert.False(result.HasError, string.Join("; ", state.SelectMany(s => s.Value!.Errors.Select(e => $"{s.Key}: {e.ErrorMessage}"))));
        var request = Assert.IsType<SessionRefreshRequest>(result.Model);
        Assert.Equal("rt", request.RefreshToken);
        Assert.Equal(idleMs, request.IdleMs);
    }

    /// <summary>A wrong type is a 400 from model binding, never a 500; the browser client sends only integers.</summary>
    [Theory]
    [InlineData("""{"refreshToken":"rt","idleMs":"soon"}""")]
    [InlineData("""{"refreshToken":"rt","idleMs":1.5}""")]
    [InlineData("""{"refreshToken":"rt","idleMs":1e30}""")]
    [InlineData("""{"refreshToken":"rt","idleMs":true}""")]
    [InlineData("""{"refreshToken":"rt","idleMs":{}}""")]
    public async Task A_refresh_body_with_a_wrong_idle_type_is_refused(string json)
    {
        var (result, state) = await BindAsync(json);

        Assert.True(result.HasError);
        Assert.False(state.IsValid);
    }

    // --- The security policy: an idle timeout shorter than the access token's lifetime ---

    private static async Task<(IActionResult Result, SecurityPolicyEntity Stored)> SavePolicyAsync(int storedIdle, int? sentIdle, int accessMinutes, int? sentLockout = null)
    {
        var db = InMemoryDbContextFactory.Create();
        db.SecurityPolicies.Add(new SecurityPolicyEntity { SessionIdleTimeoutMinutes = storedIdle, LockoutMinutes = 15 });
        db.SaveChanges();
        var actor = Guid.NewGuid();
        IDistributedCache cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminSecurityPolicyController"),
            db, InstanceCeremonyEndpointTests.Fake<ISecurityPolicyService>.Create(),
            new RecordingAuditService(), new CurrentUserStub(actor),
            InstanceCeremonyEndpointTests.Fake<ModularCA.Auth.Authorization.IControlledUserCeremonyService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ModularCA.Auth.Authorization.ICaGroupAuthorizationService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ISpacePolicyChangeService>.Create(), cache)!;
        var http = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection()
                .AddSingleton(new SystemConfig { JWT = new JwtConfig { ExpirationMinutes = accessMinutes } }).BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
        };
        http.Items["IsSystemAdmin"] = true;
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });

        var requestType = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.SecurityPolicyUpdateRequest");
        var request = Activator.CreateInstance(requestType)!;
        requestType.GetProperty("SessionIdleTimeoutMinutes")!.SetValue(request, sentIdle);
        if (sentLockout is int lockout) requestType.GetProperty("LockoutMinutes")!.SetValue(request, lockout);
        var token = Guid.NewGuid().ToString("N");
        cache.SetString($"mfa-stepup:{actor}:{StepUpOps.UpdateConfig}", token);
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("Update")!.Invoke(controller, [request, token])!;

        db.ChangeTracker.Clear();
        return (result, await db.SecurityPolicies.AsNoTracking().SingleAsync());
    }

    [Fact]
    public async Task An_idle_timeout_shorter_than_the_access_token_is_refused_naming_both()
    {
        var (result, stored) = await SavePolicyAsync(storedIdle: 30, sentIdle: 10, accessMinutes: 15);

        var bad = Assert.IsType<BadRequestObjectResult>(result);
        var body = JsonSerializer.SerializeToElement(bad.Value);
        var error = body.GetProperty("error").GetString()!;
        Assert.Contains("(10 minutes)", error);
        Assert.Contains("(15 minutes)", error);
        Assert.Equal("sessionIdleTimeoutMinutes", body.GetProperty("parameter").GetString());
        Assert.Equal(30, stored.SessionIdleTimeoutMinutes);
    }

    [Theory]
    [InlineData(15, 15)]
    [InlineData(0, 15)]
    [InlineData(45, 15)]
    [InlineData(30, 30)]
    public async Task An_idle_timeout_of_none_or_at_least_the_access_token_is_saved(int idle, int access)
    {
        var (result, stored) = await SavePolicyAsync(storedIdle: 20, sentIdle: idle, accessMinutes: access);

        Assert.IsNotType<BadRequestObjectResult>(result);
        Assert.Equal(idle, stored.SessionIdleTimeoutMinutes);
    }

    /// <summary>A value stored before the rule is left alone: sent back unchanged with another field, nothing is refused or rewritten.</summary>
    [Fact]
    public async Task A_short_idle_timeout_stored_earlier_is_left_alone()
    {
        var (result, stored) = await SavePolicyAsync(storedIdle: 5, sentIdle: 5, accessMinutes: 15, sentLockout: 20);

        Assert.IsNotType<BadRequestObjectResult>(result);
        Assert.Equal(5, stored.SessionIdleTimeoutMinutes);
        Assert.Equal(20, stored.LockoutMinutes);
    }

    /// <summary>The rule both ways: an access token longer than the idle timeout is the same conflict.</summary>
    [Theory]
    [InlineData(10, 15, true)]
    [InlineData(30, 60, true)]
    [InlineData(14, 15, true)]
    [InlineData(15, 15, false)]
    [InlineData(30, 15, false)]
    [InlineData(0, 60, false)]
    public void The_idle_timeout_and_the_access_token_lifetime_are_checked_together(int idle, int access, bool refused)
    {
        Assert.Equal(refused, SessionIdle.CheckAgainstAccessToken(idle, access) is not null);
    }

    [Fact]
    public void The_shipped_defaults_satisfy_the_rule()
    {
        Assert.Null(SessionIdle.CheckAgainstAccessToken(new SecurityPolicyEntity().SessionIdleTimeoutMinutes, new JwtConfig().ExpirationMinutes));
        Assert.Null(SessionIdle.CheckAgainstAccessToken(new SecurityPolicyEntity().SessionIdleTimeoutMinutes,
            new ModularCA.Shared.Models.Setup.SetupSecurity().JwtExpirationMinutes));
    }
}
