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
/// the clock is moved by ageing the rows. Also the request's wire shape, the security policy
/// refusing an idle timeout under the 5-minute minimum, and a smaller stored value running as 5.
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
            JWT = new JwtConfig { Secret = new string('k', 64) },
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

        /// <summary>
        /// A sign-in now: its refresh token as every sign-in path issues it, bound to
        /// <paramref name="cnfJkt"/> when given and carrying the session-end tag <paramref name="endTag"/> when given.
        /// </summary>
        public string SignedIn(string? cnfJkt = null, string? endTag = null)
        {
            using var db = Db();
            var rt = new JwtTokenService(Config).GenerateRefreshToken(UserId, "127.0.0.1", Policy.MaxSessionLifetimeHours, cnfJkt: cnfJkt,
                sessionEndTag: endTag);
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

    /// <summary>
    /// A laptop that slept: nothing refreshed the session for a whole idle period plus an access
    /// token's lifetime, so the input that woke it cannot revive it.
    /// </summary>
    [Fact]
    public async Task A_session_not_refreshed_for_a_whole_idle_period_is_refused_whatever_it_reports()
    {
        using var w = new World();
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(IdleMinutes + SessionLifetime.AccessTokenMinutes + 1));

        AssertIdle(await w.RefreshAsync(token, 0));

        Assert.False(w.AnyLive());
    }

    /// <summary>
    /// The slack on "last seen": input comes after the renewal that last reached the server. A
    /// client that renewed, saw input 4 minutes later and refreshes idle-minus-one minutes after
    /// that input is not idle, though the server last saw it longer ago than the idle timeout. One
    /// minute past idle plus the access token's lifetime it is refused, whatever it reports.
    /// </summary>
    [Fact]
    public async Task The_server_allows_an_access_token_lifetime_of_slack_after_it_last_saw_the_session()
    {
        using var w = new World();
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(IdleMinutes + 3));

        Refreshed(await w.RefreshAsync(token, Ms(TimeSpan.FromMinutes(IdleMinutes - 1))));

        using var w2 = new World();
        var token2 = w2.SignedIn();
        w2.Pass(TimeSpan.FromMinutes(IdleMinutes + SessionLifetime.AccessTokenMinutes) + TimeSpan.FromSeconds(30));
        AssertIdle(await w2.RefreshAsync(token2, 0));
    }

    [Fact]
    public void The_last_seen_rule_has_an_access_token_lifetime_of_slack()
    {
        var now = new DateTime(2026, 12, 18, 12, 32, 0, DateTimeKind.Utc);
        // Renewed 12:00, input 12:04, reopened 12:32, idle 30: 28 minutes idle.
        Assert.False(SessionIdle.IsOver(now, now.AddMinutes(-28), now.AddMinutes(-32), 30));
        Assert.False(SessionIdle.IsOver(now, now, now.AddMinutes(-(30 + SessionLifetime.AccessTokenMinutes)), 30));
        Assert.True(SessionIdle.IsOver(now, now, now.AddMinutes(-(30 + SessionLifetime.AccessTokenMinutes)).AddSeconds(-1), 30));
        Assert.True(SessionIdle.IsOver(now, now.AddMinutes(-30).AddSeconds(-1), now, 30));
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

    /// <summary>
    /// A badge switch mints an access token from a stored refresh token, so it refuses one whose
    /// session began before every session of the account was last ended, as a refresh does: 401
    /// <c>SESSION_ENDED</c>, and the session revoked.
    /// </summary>
    [Fact]
    public async Task A_badge_switch_refuses_a_session_begun_before_every_session_was_ended()
    {
        using var w = new World();
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(1));
        using (var db = w.Db())
        {
            db.Users.Single(u => u.Id == w.UserId).SessionsNotValidBefore = DateTime.UtcNow;
            db.SaveChanges();
        }

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.SwitchBadgeAsync(token));
        Assert.Contains("SESSION_ENDED", System.Text.Json.JsonSerializer.Serialize(refused.Value));
        Assert.False(w.AnyLive());
    }

    /// <summary>
    /// A badge switch refuses a session opened before the account's sessions were last ended by
    /// its session-end tag, even when the end's instant is older than the session (a sign-in that
    /// read the account before the end committed): 401 <c>SESSION_ENDED</c>, and the session
    /// revoked. A stamp rotated by a rename or a group change does not refuse it.
    /// </summary>
    [Fact]
    public async Task A_badge_switch_refuses_a_session_opened_before_an_end_by_its_tag()
    {
        using var w = new World();
        var token = w.SignedIn(endTag: ModularCA.Auth.Utils.SessionEndTag.Of(null));
        using (var db = w.Db())
        {
            db.Users.Single(u => u.Id == w.UserId).SecurityStamp = "rotated by a group change";
            db.SaveChanges();
        }
        Assert.IsType<OkObjectResult>(await w.SwitchBadgeAsync(token));

        token = w.SignedIn(endTag: ModularCA.Auth.Utils.SessionEndTag.Of(null));
        using (var db = w.Db())
        {
            db.Users.Single(u => u.Id == w.UserId).SessionsNotValidBefore = DateTime.UtcNow.AddHours(-1);
            db.SaveChanges();
        }

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.SwitchBadgeAsync(token));
        Assert.Contains("SESSION_ENDED", System.Text.Json.JsonSerializer.Serialize(refused.Value));
        Assert.True(w.Row(token).IsRevoked);
    }

    [Fact]
    public async Task A_badge_switch_does_not_keep_a_session_that_then_sleeps()
    {
        using var w = new World();
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(3));
        Assert.IsType<OkObjectResult>(await w.SwitchBadgeAsync(token));
        w.Pass(TimeSpan.FromMinutes(IdleMinutes + SessionLifetime.AccessTokenMinutes + 1));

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
        Assert.True(SessionIdle.IsOver(now, now, now.AddMinutes(-(6 + SessionLifetime.AccessTokenMinutes)), 5));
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

    // --- The security policy: the 5-minute minimum ---

    private static async Task<(IActionResult Result, SecurityPolicyEntity Stored)> SavePolicyAsync(int storedIdle, int? sentIdle, int? sentLockout = null)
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
            RequestServices = new ServiceCollection().BuildServiceProvider(),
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

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    public async Task An_idle_timeout_under_the_minimum_is_refused_naming_the_field(int idle)
    {
        var (result, stored) = await SavePolicyAsync(storedIdle: 30, sentIdle: idle);

        var bad = Assert.IsType<BadRequestObjectResult>(result);
        var body = JsonSerializer.SerializeToElement(bad.Value);
        Assert.Contains("5 minutes", body.GetProperty("error").GetString()!);
        Assert.Equal("sessionIdleTimeoutMinutes", body.GetProperty("parameter").GetString());
        Assert.Equal(30, stored.SessionIdleTimeoutMinutes);
    }

    /// <summary>The access token's lifetime no longer limits the idle timeout: 5 and 6 are below 7 and are saved.</summary>
    [Theory]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(45)]
    public async Task An_idle_timeout_of_none_or_at_least_the_minimum_is_saved(int idle)
    {
        var (result, stored) = await SavePolicyAsync(storedIdle: 20, sentIdle: idle);

        Assert.IsNotType<BadRequestObjectResult>(result);
        Assert.Equal(idle, stored.SessionIdleTimeoutMinutes);
    }

    /// <summary>A value stored before the minimum is left alone: sent back unchanged with another field, nothing is refused or rewritten.</summary>
    [Fact]
    public async Task A_short_idle_timeout_stored_earlier_is_left_alone()
    {
        var (result, stored) = await SavePolicyAsync(storedIdle: 3, sentIdle: 3, sentLockout: 20);

        Assert.IsNotType<BadRequestObjectResult>(result);
        Assert.Equal(3, stored.SessionIdleTimeoutMinutes);
        Assert.Equal(20, stored.LockoutMinutes);
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(4, true)]
    [InlineData(5, false)]
    [InlineData(6, false)]
    [InlineData(0, false)]
    [InlineData(-1, false)]
    public void The_minimum_is_checked(int idle, bool refused)
    {
        Assert.Equal(refused, SessionIdle.CheckMinimum(idle) is not null);
    }

    [Theory]
    [InlineData(-3, 0)]
    [InlineData(0, 0)]
    [InlineData(1, 5)]
    [InlineData(3, 5)]
    [InlineData(4, 5)]
    [InlineData(5, 5)]
    [InlineData(30, 30)]
    public void A_stored_value_under_the_minimum_runs_as_the_minimum(int stored, int effective)
    {
        Assert.Equal(effective, SessionIdle.Effective(stored));
    }

    [Fact]
    public void The_shipped_default_satisfies_the_minimum()
    {
        Assert.Null(SessionIdle.CheckMinimum(new SecurityPolicyEntity().SessionIdleTimeoutMinutes));
    }

    /// <summary>
    /// A stored 3 is in force as 5 at refresh: four minutes without input lives, and the answer
    /// tells the console 5. Six minutes without input is refused, naming 5.
    /// </summary>
    [Fact]
    public async Task A_stored_idle_timeout_of_3_runs_as_5_and_the_refresh_says_so()
    {
        using var w = new World();
        w.Policy.SessionIdleTimeoutMinutes = 3;
        var token = w.SignedIn();
        w.Pass(TimeSpan.FromMinutes(4));

        var ok = Assert.IsType<OkObjectResult>(await w.RefreshAsync(token, Ms(TimeSpan.FromMinutes(4))));
        Assert.Equal(5, JsonSerializer.SerializeToElement(ok.Value).GetProperty("IdleTimeoutMinutes").GetInt32());
        token = Refreshed(ok);

        w.Pass(TimeSpan.FromMinutes(2));
        var body = JsonSerializer.SerializeToElement(Assert.IsType<UnauthorizedObjectResult>(
            await w.RefreshAsync(token, Ms(TimeSpan.FromMinutes(6)))).Value);
        Assert.Equal("SESSION_IDLE", body.GetProperty("code").GetString());
        Assert.Equal(5, body.GetProperty("idleMinutes").GetInt32());
    }

    [Fact]
    public async Task A_refresh_tells_the_console_the_idle_timeout_and_0_for_none()
    {
        using var w = new World();
        var token = w.SignedIn();
        var ok = Assert.IsType<OkObjectResult>(await w.RefreshAsync(token));
        Assert.Equal(IdleMinutes, JsonSerializer.SerializeToElement(ok.Value).GetProperty("IdleTimeoutMinutes").GetInt32());

        w.Policy.SessionIdleTimeoutMinutes = 0;
        var none = Assert.IsType<OkObjectResult>(await w.RefreshAsync(Refreshed(ok)));
        Assert.Equal(0, JsonSerializer.SerializeToElement(none.Value).GetProperty("IdleTimeoutMinutes").GetInt32());
    }
}
