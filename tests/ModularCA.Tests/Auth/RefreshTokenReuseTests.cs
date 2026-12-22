using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// Drives the real <c>AuthController.Refresh</c>, with the second chance (<see cref="RefreshGrace"/>)
/// registered as in production: a replay of a rotated refresh token revokes the whole family
/// including the unused successor, ends every other session of the account, and returns 401,
/// unless every condition of the second chance holds, when the same answer is returned again and
/// nothing is written. Each condition has a test that breaks it alone. Reuse answers 401
/// REFRESH_TOKEN_REUSE, is audited as RefreshTokenReuse and raises a security alert. A stale token
/// from before a logout ends nothing more and stays a failed sign-in. Also what refresh answers for an account that is disabled, locked or
/// deleted, what a refusal for the proof records and leaves behind, and how the client address is
/// compared with the one the session started from.
/// </summary>
public sealed class RefreshTokenReuseTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Auth.AuthController";
    private const string KeyA = "jkt-key-a";
    private const string KeyB = "jkt-key-b";

    /// <summary>
    /// The thumbprint of every proof. <see cref="BeforeAnswer"/>, when set, runs once inside the
    /// next validation: the refresh has read the presented token and not yet rotated it, which is
    /// where a concurrent request carrying the same token gets in first.
    /// </summary>
    private sealed class FixedDpop : IDpopProofService
    {
        public string? Jkt { get; set; }
        public Func<Task>? BeforeAnswer { get; set; }
        public async Task<string?> GetValidatedJktAsync(HttpContext context, CancellationToken ct = default)
        {
            var hook = BeforeAnswer;
            BeforeAnswer = null;
            if (hook != null) await hook();
            return Jkt;
        }
    }

    private sealed class FixedPolicy : ISecurityPolicyService
    {
        private readonly SecurityPolicyEntity _policy = new() { SessionIdleTimeoutMinutes = 0, MaxSessionLifetimeHours = 0, LoginResponseDelayMs = 0 };
        public Task<SecurityPolicyEntity> GetAsync() => Task.FromResult(_policy);
        public void InvalidateCache() { }
    }

    /// <summary>
    /// SQLite rather than the in-memory provider: rotation revokes the presented token with a
    /// conditional ExecuteUpdate, which the in-memory provider cannot execute.
    /// </summary>
    private sealed class World : IDisposable
    {
        private readonly Microsoft.Data.Sqlite.SqliteConnection _connection = new("DataSource=:memory:");
        public Guid UserId { get; } = Guid.NewGuid();
        public SystemConfig Config { get; } = new()
        {
            JWT = new JwtConfig { Secret = new string('k', 64) },
            Security = new SecurityConfig { BindRefreshTokenToIp = false, BindRefreshTokenToFingerprint = false },
        };
        public FixedDpop Dpop { get; } = new();
        public RecordingAuditService Audit { get; } = new();
        public RecordingAlertService Alerts { get; } = new();
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public RefreshGrace Grace { get; set; }

        /// <summary>The proof check every request uses; the stub <see cref="Dpop"/> unless a test puts the real service here.</summary>
        public IDpopProofService DpopService { get; set; }

        /// <summary>The DPoP header the next requests carry, for the real proof service.</summary>
        public string? DpopHeader { get; set; }

        /// <summary>The client address the next requests come from; none when null.</summary>
        public System.Net.IPAddress? RemoteIp { get; set; }

        /// <summary>The cookies the last request set.</summary>
        public string[] LastSetCookies { get; private set; } = [];

        public World()
        {
            Grace = new RefreshGrace(Cache, new EphemeralDataProtectionProvider());
            DpopService = Dpop;
            _connection.Open();
            using var db = Db();
            db.Database.EnsureCreated();
            db.Users.Add(new UserEntity { Id = UserId, Username = "rita", Email = "rita@example.test", IsActive = true, SecurityStamp = "s" });
            db.SaveChanges();
        }

        /// <summary>An interceptor every context gets from now on; none when null.</summary>
        public Microsoft.EntityFrameworkCore.Diagnostics.IInterceptor? Interceptor { get; set; }

        public ModularCADbContext Db()
        {
            var options = new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection);
            if (Interceptor != null) options.AddInterceptors(Interceptor);
            return new(options.Options);
        }

        public void Dispose() => _connection.Dispose();

        /// <summary>
        /// Issues a first-login refresh token, recorded as created from <paramref name="ip"/> and
        /// carrying the session-end tag <paramref name="endTag"/> when given, and returns its plaintext.
        /// </summary>
        public string Login(string? cnfJkt = null, string ip = "127.0.0.1", string? endTag = null)
        {
            using var db = Db();
            var rt = new JwtTokenService(Config).GenerateRefreshToken(UserId, ip, 0, null, cnfJkt, sessionEndTag: endTag);
            db.RefreshTokens.Add(rt);
            db.SaveChanges();
            return rt.PlaintextTokenForClient!;
        }

        /// <summary>Calls <c>AuthController.Refresh</c> with the given plaintext refresh token.</summary>
        public async Task<IActionResult> RefreshAsync(string plaintext)
        {
            using var db = Db();
            var controller = NewController(db);
            var type = ApiAssembly.TypeNamed(ControllerName);
            var method = type.GetMethod("Refresh")!;
            var request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
            request.GetType().GetProperty("RefreshToken")!.SetValue(request, plaintext);
            return await (Task<IActionResult>)method.Invoke(controller, new[] { request })!;
        }

        /// <summary>Calls <c>AuthController.Logout</c> as the test user.</summary>
        public async Task LogoutAsync()
        {
            using var db = Db();
            var controller = NewController(db);
            await (Task<IActionResult>)controller.GetType().GetMethod("Logout")!.Invoke(controller, null)!;
        }

        /// <summary>The <c>reason</c> the next <see cref="EndSessionAsync"/> sends; none when null.</summary>
        public string? EndReason { get; set; }

        /// <summary>Calls <c>AuthController.EndSession</c> with <paramref name="plaintext"/> and <see cref="EndReason"/>, as a caller holding <paramref name="claims"/> when given.</summary>
        public async Task<IActionResult> EndSessionAsync(string? plaintext, params Claim[] claims)
        {
            using var db = Db();
            var controller = NewController(db, claims);
            var method = controller.GetType().GetMethod("EndSession")!;
            var request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
            request.GetType().GetProperty("RefreshToken")!.SetValue(request, plaintext);
            request.GetType().GetProperty("Reason")!.SetValue(request, EndReason);
            var result = await (Task<IActionResult>)method.Invoke(controller, new[] { request })!;
            LastSetCookies = ((ControllerBase)controller).HttpContext.Response.Headers.SetCookie.Select(c => c ?? "").ToArray();
            return result;
        }

        private object NewController(ModularCADbContext db, Claim[]? claims = null)
        {
            var type = ApiAssembly.TypeNamed(ControllerName);
            var ctor = type.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();
            var available = new object[] { db, new JwtTokenService(Config), Audit, Config, new FixedPolicy(), Cache };
            var args = ctor.GetParameters()
                .Select(p => available.FirstOrDefault(a => p.ParameterType.IsInstanceOfType(a)))
                .ToArray();
            var controller = ctor.Invoke(args);

            var services = new ServiceCollection().AddSingleton(DpopService).AddSingleton(Grace)
                .AddSingleton<ModularCA.Core.Services.ISecurityAlertService>(Alerts).BuildServiceProvider();
            var http = new DefaultHttpContext
            {
                RequestServices = services,
                User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", UserId.ToString()) }.Concat(claims ?? []), "test")),
            };
            http.Request.Method = "POST";
            http.Request.Path = "/auth/refresh";
            http.Connection.RemoteIpAddress = RemoteIp;
            if (DpopHeader != null) http.Request.Headers["DPoP"] = DpopHeader;
            type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = http });
            return controller;
        }

        /// <summary>Returns the stored row for a plaintext refresh token.</summary>
        public RefreshTokenEntity Row(string plaintext)
        {
            using var db = Db();
            var hash = JwtTokenService.HashRefreshToken(plaintext);
            return db.RefreshTokens.AsNoTracking().Single(t => t.Token == hash);
        }

        /// <summary>The test user's session-end tag as it stands (<see cref="ModularCA.Auth.Utils.SessionEndTag"/>).</summary>
        public string EndTag()
        {
            using var db = Db();
            return ModularCA.Auth.Utils.SessionEndTag.Of(db.Users.AsNoTracking().Single(u => u.Id == UserId).SessionsNotValidBefore);
        }

        /// <summary>Adds a group outside the system groups, with the test user in it when <paramref name="member"/>, and returns its id.</summary>
        public Guid AddGroup(bool member)
        {
            using var db = Db();
            var group = new CaGroupEntity { Name = "readers", DisplayName = "Readers" };
            db.CaGroups.Add(group);
            if (member)
                db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = group.Id, UserId = UserId, AddedAt = DateTime.UtcNow });
            db.SaveChanges();
            return group.Id;
        }

        /// <summary>Renames the test user, or adds it to or removes it from <paramref name="groupId"/>, through the user management service.</summary>
        public async Task ChangeAsync(string change, Guid groupId)
        {
            using var db = Db();
            var users = new UserManagementService(db, Microsoft.Extensions.Logging.Abstractions.NullLogger<UserManagementService>.Instance,
                Config, null!, new ModularCA.Tests.Auth.ControlledUserBypassGuardTests.AllowAllPasswords());
            var done = change switch
            {
                "renamed" => await users.UpdateUser(UserId, new ModularCA.Shared.Models.Management.UpdateUserRequest { Username = "rita2" }),
                "group added" => await users.AddUserToGroup(UserId, groupId),
                _ => await users.RemoveUserFromGroup(UserId, groupId),
            };
            Assert.True(done);
        }

        /// <summary>Returns the test user's current security stamp.</summary>
        public string? Stamp()
        {
            using var db = Db();
            return db.Users.AsNoTracking().Single(u => u.Id == UserId).SecurityStamp;
        }

        /// <summary>Returns every refresh token row of the test user.</summary>
        public List<RefreshTokenEntity> Family()
        {
            using var db = Db();
            return db.RefreshTokens.AsNoTracking().Where(t => t.UserId == UserId).ToList();
        }

        /// <summary>Moves the revocation of a plaintext refresh token <paramref name="by"/> into the past.</summary>
        public void AgeRevocation(string plaintext, TimeSpan by)
        {
            using var db = Db();
            var hash = JwtTokenService.HashRefreshToken(plaintext);
            var row = db.RefreshTokens.Single(t => t.Token == hash);
            row.RevokedAt -= by;
            db.SaveChanges();
        }

        /// <summary>The cache key the second chance keeps a rotation's answer under.</summary>
        public static string GraceKey(string plaintext) => $"refresh-grace:{JwtTokenService.HashRefreshToken(plaintext)}";
    }

    private static string NewRefreshToken(IActionResult result)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        var json = JsonSerializer.SerializeToElement(ok.Value);
        return json.GetProperty("RefreshToken").GetString()!;
    }

    private static string AccessToken(IActionResult result) =>
        JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value).GetProperty("Token").GetString()!;

    /// <summary>The reuse path: the family revoked, every session of the account ended (the stamp rotated), audited.</summary>
    private static void AssertEveryoneSignedOut(World w, IActionResult result, string? stampBefore)
    {
        AssertFamilyRevoked(w, result);
        AssertRefusedForReuse(w, result);
        Assert.NotEqual(stampBefore, w.Stamp());
    }

    /// <summary>
    /// Reuse is told apart: the 401 carries REFRESH_TOKEN_REUSE for the console's sign-in page, the
    /// audit row is RefreshTokenReuse (a failure) and not a failed sign-in, and the Warning
    /// security alert RefreshTokenReuse is raised.
    /// </summary>
    private static void AssertRefusedForReuse(World w, IActionResult result)
    {
        var body = JsonSerializer.SerializeToElement(Assert.IsType<UnauthorizedObjectResult>(result).Value);
        Assert.Equal("REFRESH_TOKEN_REUSE", body.GetProperty("code").GetString());
        Assert.Contains(w.Audit.Entries, e => e.Action == AuditActionType.RefreshTokenReuse);
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.UserLoginFailed);
        Assert.Contains(w.Alerts.Raised, a => a.EventType == "RefreshTokenReuse" && a.Severity == AlertSeverity.Warning);
    }

    /// <summary>A session bound to <see cref="KeyA"/>, rotated once with that key: the first token, and the answer to its rotation.</summary>
    private static async Task<(string Rt1, IActionResult First)> BoundAndRotated(World w)
    {
        w.Config.Security.EnforceRefreshTokenPoP = true;
        w.Dpop.Jkt = KeyA;
        var rt1 = w.Login(KeyA);
        return (rt1, await w.RefreshAsync(rt1));
    }

    private static void AssertFamilyRevoked(World w, IActionResult result)
    {
        var unauthorized = Assert.IsType<UnauthorizedObjectResult>(result);
        Assert.Contains("compromised", JsonSerializer.Serialize(unauthorized.Value));
        Assert.All(w.Family(), t => Assert.True(t.IsRevoked));
    }

    [Fact]
    public async Task Rotation_chain_succeeds_and_revokes_each_predecessor()
    {
        using var w = new World();
        var rt1 = w.Login();
        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));
        var rt3 = NewRefreshToken(await w.RefreshAsync(rt2));

        Assert.True(w.Row(rt1).IsRevoked);
        Assert.True(w.Row(rt2).IsRevoked);
        Assert.False(w.Row(rt3).IsRevoked);
        Assert.Equal(w.Row(rt3).Token, w.Row(rt2).ReplacedByToken);
    }

    [Fact]
    public async Task Immediate_replay_of_rotated_token_revokes_the_family_including_the_unused_successor()
    {
        using var w = new World();
        var rt1 = w.Login();
        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));

        var refused = await w.RefreshAsync(rt1);
        AssertFamilyRevoked(w, refused);
        AssertRefusedForReuse(w, refused);
        Assert.True(w.Row(rt2).IsRevoked);
        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt2));
    }

    [Fact]
    public async Task Replay_after_successor_was_used_revokes_the_family()
    {
        using var w = new World();
        var rt1 = w.Login();
        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));
        var rt3 = NewRefreshToken(await w.RefreshAsync(rt2));

        var refused = await w.RefreshAsync(rt1);
        AssertFamilyRevoked(w, refused);
        AssertRefusedForReuse(w, refused);
        Assert.True(w.Row(rt3).IsRevoked);
    }

    // --- The second chance: every condition holds, then each broken alone ---

    /// <summary>
    /// The answer to a rotation was lost and the client presents the same token again within 30
    /// seconds, with a proof from the key the session is bound to, its successor unused: it gets
    /// the same successor and the same access token. Nothing is written: no new row, nothing
    /// revoked, the stamp unchanged, nothing audited.
    /// </summary>
    [Fact]
    public async Task A_lost_answer_asked_again_within_30_seconds_with_the_bound_key_gets_the_same_answer()
    {
        using var w = new World();
        var (rt1, first) = await BoundAndRotated(w);
        var rt2 = NewRefreshToken(first);
        var stampBefore = w.Stamp();
        var rowsBefore = w.Family().Count;
        var auditBefore = w.Audit.Entries.Count;

        var again = await w.RefreshAsync(rt1);

        Assert.Equal(rt2, NewRefreshToken(again));
        Assert.Equal(AccessToken(first), AccessToken(again));
        Assert.Equal(rowsBefore, w.Family().Count);
        Assert.False(w.Row(rt2).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
        Assert.Equal(auditBefore, w.Audit.Entries.Count);
        NewRefreshToken(await w.RefreshAsync(rt2));
    }

    /// <summary>Condition (a): the same, 31 seconds after the rotation, is reuse.</summary>
    [Fact]
    public async Task Second_chance_condition_a_more_than_30_seconds_after_the_rotation_ends_every_session()
    {
        using var w = new World();
        var (rt1, first) = await BoundAndRotated(w);
        var rt2 = NewRefreshToken(first);
        var stampBefore = w.Stamp();
        w.AgeRevocation(rt1, TimeSpan.FromSeconds(31));

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
        Assert.True(w.Row(rt2).IsRevoked);
    }

    /// <summary>Condition (b): the same, with a proof from another key, is reuse.</summary>
    [Fact]
    public async Task Second_chance_condition_b_a_proof_from_another_key_ends_every_session()
    {
        using var w = new World();
        var (rt1, first) = await BoundAndRotated(w);
        var rt2 = NewRefreshToken(first);
        var stampBefore = w.Stamp();
        w.Dpop.Jkt = KeyB;

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
        Assert.True(w.Row(rt2).IsRevoked);
    }

    /// <summary>Condition (b): the same, with no proof, is reuse.</summary>
    [Fact]
    public async Task Second_chance_condition_b_no_proof_ends_every_session()
    {
        using var w = new World();
        var (rt1, first) = await BoundAndRotated(w);
        var rt2 = NewRefreshToken(first);
        var stampBefore = w.Stamp();
        w.Dpop.Jkt = null;

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
        Assert.True(w.Row(rt2).IsRevoked);
    }

    /// <summary>
    /// Condition (b): a session that was never bound to a key gets no second chance, even when the
    /// replay carries a valid proof (the successor was bound to that key by the rotation).
    /// </summary>
    [Fact]
    public async Task Second_chance_condition_b_an_unbound_session_ends_every_session()
    {
        using var w = new World();
        w.Dpop.Jkt = KeyA;
        var rt1 = w.Login(cnfJkt: null);
        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));
        Assert.Null(w.Row(rt1).CnfJkt);
        // An unbound token's rotation keeps no answer at all (and the replay fails condition b too).
        Assert.Null(await w.Cache.GetStringAsync(World.GraceKey(rt1)));
        var stampBefore = w.Stamp();

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
        Assert.True(w.Row(rt2).IsRevoked);
    }

    /// <summary>Condition (c): the same, after the successor was itself rotated, is reuse.</summary>
    [Fact]
    public async Task Second_chance_condition_c_a_successor_already_used_ends_every_session()
    {
        using var w = new World();
        var (rt1, first) = await BoundAndRotated(w);
        var rt3 = NewRefreshToken(await w.RefreshAsync(NewRefreshToken(first)));
        var stampBefore = w.Stamp();

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
        Assert.True(w.Row(rt3).IsRevoked);
    }

    /// <summary>Condition (c): the same, after the successor was revoked by anything else, is reuse.</summary>
    [Fact]
    public async Task Second_chance_condition_c_a_successor_revoked_otherwise_ends_every_session()
    {
        using var w = new World();
        var (rt1, first) = await BoundAndRotated(w);
        var rt2 = NewRefreshToken(first);
        using (var db = w.Db())
        {
            var hash = JwtTokenService.HashRefreshToken(rt2);
            var row = db.RefreshTokens.Single(t => t.Token == hash);
            row.IsRevoked = true;
            row.RevokedAt = DateTime.UtcNow;
            db.SaveChanges();
        }
        var stampBefore = w.Stamp();

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
    }

    /// <summary>Condition (d): the same, with the rotation's answer no longer cached, is reuse.</summary>
    [Fact]
    public async Task Second_chance_condition_d_no_cached_answer_ends_every_session()
    {
        using var w = new World();
        var (rt1, first) = await BoundAndRotated(w);
        var rt2 = NewRefreshToken(first);
        var stampBefore = w.Stamp();
        await w.Cache.RemoveAsync(World.GraceKey(rt1));

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
        Assert.True(w.Row(rt2).IsRevoked);
    }

    /// <summary>Condition (d): an answer that does not unprotect under the instance's key ring is no answer.</summary>
    [Fact]
    public async Task Second_chance_condition_d_an_answer_not_protected_by_this_instance_ends_every_session()
    {
        using var w = new World();
        var (rt1, first) = await BoundAndRotated(w);
        var stampBefore = w.Stamp();
        var elsewhere = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        await new RefreshGrace(elsewhere, new EphemeralDataProtectionProvider()).RememberAsync(
            rt1, w.Row(rt1).ReplacedByToken!, new ModularCA.Auth.Models.LoginResponse { Token = "forged" });
        await w.Cache.SetStringAsync(World.GraceKey(rt1), (await elsewhere.GetStringAsync(World.GraceKey(rt1)))!);

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
    }

    /// <summary>
    /// Observe mode (proof of possession not enforced): a thief with a copied refresh token and
    /// their own key rotates it first, so the successor is bound to the thief's key. The user's
    /// console then presents the same token with its own key within 30 seconds. That is reuse:
    /// every session ends, and the thief's successor is never handed out.
    /// </summary>
    [Fact]
    public async Task Observe_mode_a_thief_who_rotates_first_with_another_key_ends_every_session_when_the_user_renews()
    {
        using var w = new World();
        w.Config.Security.EnforceRefreshTokenPoP = false;
        var rt1 = w.Login(KeyA);
        w.Dpop.Jkt = KeyB;
        var thiefs = NewRefreshToken(await w.RefreshAsync(rt1));
        Assert.Equal(KeyB, w.Row(thiefs).CnfJkt);
        Assert.Null(await w.Cache.GetStringAsync(World.GraceKey(rt1)));
        var stampBefore = w.Stamp();

        w.Dpop.Jkt = KeyA;
        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
        Assert.True(w.Row(thiefs).IsRevoked);
    }

    /// <summary>
    /// The same, with a cached answer planted for the thief's rotation (as before the fix): the
    /// successor bound to another key is still refused, by condition (c)'s binding.
    /// </summary>
    [Fact]
    public async Task Observe_mode_an_answer_for_a_successor_bound_to_another_key_is_never_handed_out()
    {
        using var w = new World();
        w.Config.Security.EnforceRefreshTokenPoP = false;
        var rt1 = w.Login(KeyA);
        w.Dpop.Jkt = KeyB;
        var first = await w.RefreshAsync(rt1);
        await w.Grace.RememberAsync(rt1, w.Row(rt1).ReplacedByToken!, (ModularCA.Auth.Models.LoginResponse)((OkObjectResult)first).Value!);
        var stampBefore = w.Stamp();

        w.Dpop.Jkt = KeyA;
        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
    }

    /// <summary>
    /// A refresh that loses its conditional update to an idle sign-out of the same token (not a
    /// rotation) is an ended session: 401 SESSION_ENDED, nothing else ended, nothing audited beyond the sign-out.
    /// </summary>
    [Fact]
    public async Task A_refresh_that_loses_to_a_session_end_is_an_ended_session_and_ends_nothing_more()
    {
        using var w = new World();
        var rt1 = w.Login();
        var otherDevice = w.Login();
        var stampBefore = w.Stamp();
        w.Dpop.BeforeAnswer = async () => await w.EndSessionAsync(rt1);

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt1));

        Assert.DoesNotContain("compromised", JsonSerializer.Serialize(refused.Value));
        Assert.Equal("SESSION_ENDED", JsonSerializer.SerializeToElement(refused.Value).GetProperty("code").GetString());
        Assert.False(w.Row(otherDevice).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.UserLoginFailed);
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.RefreshTokenReuse);
        Assert.Equal(2, w.Family().Count);
    }

    /// <summary>A cache that cannot be read is no cached answer: the reuse path runs, it is not a 500.</summary>
    [Fact]
    public async Task A_cache_outage_during_the_second_chance_takes_the_reuse_path()
    {
        using var w = new World();
        var (rt1, _) = await BoundAndRotated(w);
        var stampBefore = w.Stamp();
        w.Grace = new RefreshGrace(new FailingCache(), new EphemeralDataProtectionProvider());

        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
    }

    /// <summary>
    /// With the real proof service: a replay of a second-chance request carrying the same DPoP
    /// proof (same jti) has no valid proof, so it fails condition (b) and ends every session.
    /// </summary>
    [Fact]
    public async Task A_second_chance_request_replayed_with_the_same_proof_ends_every_session()
    {
        using var w = new World();
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var jkt = await Thumbprint(key);
        w.Config.Security.EnforceRefreshTokenPoP = true;
        w.DpopService = new DpopProofService(new InProcessReplayGuard());
        var rt1 = w.Login(jkt);

        w.DpopHeader = DpopProof(key);
        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));
        var again = DpopProof(key);
        w.DpopHeader = again;
        Assert.Equal(rt2, NewRefreshToken(await w.RefreshAsync(rt1)));
        var stampBefore = w.Stamp();

        w.DpopHeader = again;
        AssertEveryoneSignedOut(w, await w.RefreshAsync(rt1), stampBefore);
    }

    private static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>A signed ES256 DPoP proof for POST /auth/refresh, dated <paramref name="ageSeconds"/> ago (fresh by default).</summary>
    private static string DpopProof(System.Security.Cryptography.ECDsa key, long ageSeconds = 0)
    {
        var p = key.ExportParameters(false);
        var header = JsonSerializer.Serialize(new
        {
            typ = "dpop+jwt", alg = "ES256",
            jwk = new { kty = "EC", crv = "P-256", x = B64Url(p.Q.X!), y = B64Url(p.Q.Y!) },
        });
        var payload = JsonSerializer.Serialize(new
        {
            htm = "POST", htu = "https://ca.example.test/auth/refresh", iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - ageSeconds, jti = Guid.NewGuid().ToString("N"),
        });
        var signingInput = B64Url(System.Text.Encoding.UTF8.GetBytes(header)) + "." + B64Url(System.Text.Encoding.UTF8.GetBytes(payload));
        var signature = key.SignData(System.Text.Encoding.ASCII.GetBytes(signingInput), System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return signingInput + "." + B64Url(signature);
    }

    /// <summary>The thumbprint the proof service computes for <paramref name="key"/>, from a proof checked by a service of its own.</summary>
    private static async Task<string> Thumbprint(System.Security.Cryptography.ECDsa key)
    {
        var http = new DefaultHttpContext();
        http.Request.Method = "POST";
        http.Request.Path = "/auth/refresh";
        http.Request.Headers["DPoP"] = DpopProof(key);
        return (await new DpopProofService(new InProcessReplayGuard()).GetValidatedJktAsync(http))!;
    }

    /// <summary>A distributed cache that is down.</summary>
    private sealed class FailingCache : IDistributedCache
    {
        public byte[]? Get(string key) => throw new InvalidOperationException("cache down");
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache down");
        public void Refresh(string key) => throw new InvalidOperationException("cache down");
        public Task RefreshAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache down");
        public void Remove(string key) => throw new InvalidOperationException("cache down");
        public Task RemoveAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache down");
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => throw new InvalidOperationException("cache down");
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => throw new InvalidOperationException("cache down");
    }

    /// <summary>A refusal leaves nothing to come back for: only a rotation that was committed keeps its answer.</summary>
    [Fact]
    public async Task A_refused_refresh_keeps_no_answer()
    {
        using var w = new World();
        w.Config.Security.EnforceRefreshTokenPoP = true;
        var rt1 = w.Login(KeyA);
        w.Dpop.Jkt = KeyB;

        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt1));
        Assert.Null(await w.Cache.GetStringAsync(World.GraceKey(rt1)));
    }

    /// <summary>
    /// Two requests carry the same token at once (two tabs without a shared lock). The one that
    /// loses the rotation waits for the winner's answer and gets it: one successor, both clients
    /// hold it, nobody is signed out.
    /// </summary>
    [Fact]
    public async Task The_loser_of_a_concurrent_rotation_with_the_bound_key_gets_the_winner_s_answer()
    {
        using var w = new World();
        w.Config.Security.EnforceRefreshTokenPoP = true;
        w.Dpop.Jkt = KeyA;
        var rt1 = w.Login(KeyA);
        var stampBefore = w.Stamp();
        IActionResult? winner = null;
        w.Dpop.BeforeAnswer = async () => winner = await w.RefreshAsync(rt1);

        var loser = await w.RefreshAsync(rt1);

        Assert.Equal(NewRefreshToken(winner!), NewRefreshToken(loser));
        Assert.Equal(AccessToken(winner!), AccessToken(loser));
        Assert.Equal(2, w.Family().Count);
        Assert.False(w.Row(NewRefreshToken(loser)).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
    }

    /// <summary>The same race in a session that was never bound to a key is reuse, as before.</summary>
    [Fact]
    public async Task The_loser_of_a_concurrent_rotation_without_a_bound_key_ends_every_session()
    {
        using var w = new World();
        var rt1 = w.Login();
        var stampBefore = w.Stamp();
        IActionResult? winner = null;
        w.Dpop.BeforeAnswer = async () => winner = await w.RefreshAsync(rt1);

        var loser = await w.RefreshAsync(rt1);

        AssertEveryoneSignedOut(w, loser, stampBefore);
        Assert.True(w.Row(NewRefreshToken(winner!)).IsRevoked);
    }

    [Fact]
    public async Task Token_revoked_by_logout_is_refused()
    {
        using var w = new World();
        var rt1 = w.Login();
        await w.LogoutAsync();

        var refused = await w.RefreshAsync(rt1);
        AssertSessionEnded(w, refused);
    }

    /// <summary>
    /// Not reuse: a token whose session was ended is refused as an ended session (401
    /// SESSION_ENDED, "Session ended"), stays a failed sign-in that says the session had ended,
    /// and raises no alert; nothing of the family is live.
    /// </summary>
    private static void AssertSessionEnded(World w, IActionResult result)
    {
        var body = JsonSerializer.SerializeToElement(Assert.IsType<UnauthorizedObjectResult>(result).Value);
        Assert.Equal("SESSION_ENDED", body.GetProperty("code").GetString());
        Assert.StartsWith("Session ended", body.GetProperty("error").GetString());
        Assert.All(w.Family(), t => Assert.True(t.IsRevoked));
        var failed = Assert.Single(w.Audit.Failed, e => e.Action == AuditActionType.UserLoginFailed);
        Assert.Contains("had already ended", failed.ErrorMessage);
        Assert.DoesNotContain("reuse", failed.ErrorMessage!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.RefreshTokenReuse);
        Assert.Empty(w.Alerts.Raised);
    }

    /// <summary>A sign-out of one browser followed by a late renewal of its token reads as an ended session, not as reuse.</summary>
    [Fact]
    public async Task A_late_renewal_after_a_session_end_is_an_ended_session_not_reuse()
    {
        using var w = new World();
        var rt2 = NewRefreshToken(await w.RefreshAsync(w.Login()));
        var otherDevice = w.Login();
        await w.EndSessionAsync(rt2);
        var stampBefore = w.Stamp();
        var auditBefore = w.Audit.Entries.Count;

        var refused = await w.RefreshAsync(rt2);

        var body = JsonSerializer.SerializeToElement(Assert.IsType<UnauthorizedObjectResult>(refused).Value);
        Assert.Equal("SESSION_ENDED", body.GetProperty("code").GetString());
        Assert.Equal(auditBefore + 1, w.Audit.Entries.Count);
        var failed = Assert.Single(w.Audit.Failed);
        Assert.Equal(AuditActionType.UserLoginFailed, failed.Action);
        Assert.Contains("had already ended", failed.ErrorMessage);
        Assert.False(w.Row(otherDevice).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
        Assert.Empty(w.Alerts.Raised);
    }

    /// <summary>
    /// A rotated token presented again is the sign of a copied token, so it ends every session of
    /// the account, not only its own family: a session opened by another sign-in is revoked, the
    /// security stamp rotates so access tokens already issued are refused, and the cached stamp
    /// is dropped so that takes effect on the next request.
    /// </summary>
    [Fact]
    public async Task Replay_of_a_rotated_token_ends_every_session_of_the_account()
    {
        using var w = new World();
        var rt1 = w.Login();
        var otherDevice = w.Login();
        NewRefreshToken(await w.RefreshAsync(rt1));
        var stampBefore = w.Stamp();
        await w.Cache.SetStringAsync(ModularCA.Core.Helpers.UserSessionTermination.StampCacheKey(w.UserId), "cached");

        var refused = await w.RefreshAsync(rt1);
        AssertFamilyRevoked(w, refused);
        AssertRefusedForReuse(w, refused);

        Assert.True(w.Row(otherDevice).IsRevoked);
        Assert.NotEqual(stampBefore, w.Stamp());
        Assert.Null(await w.Cache.GetStringAsync(ModularCA.Core.Helpers.UserSessionTermination.StampCacheKey(w.UserId)));
    }

    /// <summary>
    /// A token revoked because its sessions were already ended was never rotated. A stale device
    /// presenting it is refused, and the session the user has opened since is left alone: the
    /// stamp does not rotate again and the new refresh token stays live.
    /// </summary>
    [Fact]
    public async Task A_stale_token_from_before_a_logout_does_not_end_the_sessions_opened_since()
    {
        using var w = new World();
        var stale = w.Login();
        await w.LogoutAsync();
        var current = w.Login();
        var stampBefore = w.Stamp();

        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(stale));

        Assert.False(w.Row(current).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
        NewRefreshToken(await w.RefreshAsync(current));
    }

    // --- POST /auth/session/end: the console's idle sign-out ---

    /// <summary>The details of the one <c>UserLogout</c> row written since <paramref name="from"/>, as JSON.</summary>
    private static JsonElement SessionEndAudit(World w, int from)
    {
        var row = Assert.Single(w.Audit.Entries.Skip(from), e => e.Action == AuditActionType.UserLogout);
        return JsonSerializer.SerializeToElement(row.Details);
    }

    /// <summary>
    /// A sign-out of one browser ends this browser's session and nothing else: the presented token
    /// is revoked (not replaced), the session of another sign-in stays live, the stamp does not
    /// rotate. It is audited once as UserLogout for one session. A repeat, or an unknown token,
    /// changes nothing and writes nothing.
    /// </summary>
    [Fact]
    public async Task Ending_a_session_revokes_that_session_only_and_a_repeat_is_harmless()
    {
        using var w = new World();
        var rt2 = NewRefreshToken(await w.RefreshAsync(w.Login()));
        var otherDevice = w.Login();
        var stampBefore = w.Stamp();
        var auditBefore = w.Audit.Entries.Count;
        w.EndReason = "user";

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt2));

        var ended = w.Row(rt2);
        Assert.True(ended.IsRevoked);
        Assert.Null(ended.ReplacedByToken);
        Assert.False(w.Row(otherDevice).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
        var audit = SessionEndAudit(w, auditBefore);
        Assert.False(audit.GetProperty("allSessions").GetBoolean());
        Assert.Equal("user", audit.GetProperty("reason").GetString());
        Assert.Equal(1, audit.GetProperty("refreshTokensRevoked").GetInt32());
        Assert.Equal(ended.FamilyId, audit.GetProperty("sessionFamily").GetGuid());
        var auditAfter = w.Audit.Entries.Count;

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt2));
        Assert.IsType<NoContentResult>(await w.EndSessionAsync("not-a-token"));
        Assert.IsType<NoContentResult>(await w.EndSessionAsync(null));
        Assert.Equal(ended.RevokedAt, w.Row(rt2).RevokedAt);
        Assert.False(w.Row(otherDevice).IsRevoked);
        Assert.Equal(auditAfter, w.Audit.Entries.Count);
    }

    /// <summary>The reason is recorded only as <c>user</c> or <c>idle</c>; anything else the client sends is "not given".</summary>
    [Theory]
    [InlineData("idle", "idle")]
    [InlineData("USER", "user")]
    [InlineData(null, "not given")]
    [InlineData("<script>", "not given")]
    public async Task The_audit_row_records_the_reason_only_as_one_it_knows(string? sent, string recorded)
    {
        using var w = new World();
        var rt1 = w.Login();
        w.EndReason = sent;

        await w.EndSessionAsync(rt1);

        Assert.Equal(recorded, SessionEndAudit(w, 0).GetProperty("reason").GetString());
    }

    /// <summary>An expired token is not a session any more: nothing is revoked and nothing audited.</summary>
    [Fact]
    public async Task An_expired_token_ends_nothing()
    {
        using var w = new World();
        var rt1 = w.Login();
        using (var db = w.Db())
        {
            var hash = JwtTokenService.HashRefreshToken(rt1);
            db.RefreshTokens.Single(t => t.Token == hash).ExpiresAt = DateTime.UtcNow.AddMinutes(-1);
            db.SaveChanges();
        }

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));

        Assert.False(w.Row(rt1).IsRevoked);
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.UserLogout);
    }

    /// <summary>
    /// A sign-out that loses a race with a renewal of the same session still ends it: the whole
    /// family is revoked, so the successor the renewal just minted is revoked too.
    /// </summary>
    [Fact]
    public async Task Ending_a_session_revokes_its_whole_family_including_a_successor_minted_meanwhile()
    {
        using var w = new World();
        var rt1 = w.Login();
        string? successor = null;
        w.Dpop.BeforeAnswer = async () => successor = NewRefreshToken(await w.RefreshAsync(rt1));

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));

        Assert.NotNull(successor);
        Assert.True(w.Row(successor!).IsRevoked);
        Assert.Null(w.Row(successor!).ReplacedByToken);
        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(successor!));
        Assert.Equal(1, SessionEndAudit(w, 0).GetProperty("refreshTokensRevoked").GetInt32());
    }

    /// <summary>
    /// Stands in, once, for the first UPDATE of refresh tokens: runs <see cref="Hook"/> and answers
    /// that the statement changed nothing, as on PostgreSQL when the UPDATE waited for a rotation
    /// holding the presented row, then found that row revoked and could not see the successor the
    /// rotation inserted.
    /// </summary>
    private sealed class FirstRefreshTokenUpdate : Microsoft.EntityFrameworkCore.Diagnostics.DbCommandInterceptor
    {
        public Func<Task>? Hook { get; set; }

        public override async ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int>> NonQueryExecutingAsync(
            System.Data.Common.DbCommand command, Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
            Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (Hook is not { } hook
                || !command.CommandText.TrimStart().StartsWith("UPDATE", StringComparison.OrdinalIgnoreCase)
                || !command.CommandText.Contains("RefreshTokens", StringComparison.Ordinal))
                return result;
            Hook = null;
            await hook();
            return Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int>.SuppressWithResult(0);
        }
    }

    /// <summary>
    /// The PostgreSQL interleaving: the sign-out's first statement misses everything (the renewal
    /// held the presented row, revoked it and inserted a successor the statement cannot see). The
    /// session still ends: the successor is revoked by the next statement, refreshing it is
    /// refused, and the audit counts it.
    /// </summary>
    [Fact]
    public async Task Ending_a_session_whose_first_statement_misses_a_concurrent_successor_still_revokes_it()
    {
        using var w = new World();
        var rt1 = w.Login();
        string? successor = null;
        var interceptor = new FirstRefreshTokenUpdate();
        interceptor.Hook = async () => successor = NewRefreshToken(await w.RefreshAsync(rt1));
        w.Interceptor = interceptor;

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));

        Assert.NotNull(successor);
        Assert.NotNull(w.Row(rt1).ReplacedByToken);
        Assert.True(w.Row(successor!).IsRevoked);
        Assert.All(w.Family(), t => Assert.True(t.IsRevoked));
        var audit = SessionEndAudit(w, 0);
        Assert.Equal(1, audit.GetProperty("refreshTokensRevoked").GetInt32());
        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(successor!));
    }

    /// <summary>
    /// A token already exchanged at a renewal, presented to session/end, ends the live rest of its
    /// session, audited with the presented token recorded as rotated. It is not the reuse path:
    /// the account's other sessions stay and no reuse alert is raised.
    /// </summary>
    [Fact]
    public async Task A_rotated_token_ends_the_rest_of_its_session_and_not_the_account()
    {
        using var w = new World();
        var rt1 = w.Login();
        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));
        var otherDevice = w.Login();
        var stampBefore = w.Stamp();

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));

        Assert.True(w.Row(rt2).IsRevoked);
        Assert.False(w.Row(otherDevice).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
        var audit = SessionEndAudit(w, 0);
        Assert.Equal("rotated", audit.GetProperty("presentedToken").GetString());
        Assert.Equal(1, audit.GetProperty("refreshTokensRevoked").GetInt32());
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.RefreshTokenReuse);
        Assert.Empty(w.Alerts.Raised);
    }

    /// <summary>
    /// The same 204 whatever was presented, and nothing written when nothing ended: a rotated token
    /// whose session already ended, a token revoked without rotation, and an expired rotated token.
    /// </summary>
    [Fact]
    public async Task A_rotated_token_of_an_ended_session_or_a_revoked_or_expired_one_ends_nothing()
    {
        using var w = new World();
        var rt1 = w.Login();
        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));
        await w.EndSessionAsync(rt2);
        var auditAfterEnd = w.Audit.Entries.Count;

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));
        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt2));
        Assert.Equal(auditAfterEnd, w.Audit.Entries.Count);

        var rt3 = w.Login();
        var rt4 = NewRefreshToken(await w.RefreshAsync(rt3));
        using (var db = w.Db())
        {
            var hash = JwtTokenService.HashRefreshToken(rt3);
            db.RefreshTokens.Single(t => t.Token == hash).ExpiresAt = DateTime.UtcNow.AddMinutes(-1);
            db.SaveChanges();
        }
        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt3));
        Assert.False(w.Row(rt4).IsRevoked);
        Assert.Equal(auditAfterEnd, w.Audit.Entries.Count);
    }

    /// <summary>
    /// A key-bound session ended without a valid proof from its key is still ended, and it is
    /// raised: the audit row says so and the Warning security alert SessionEndedWithoutProof is
    /// raised. With the proof, or for an unbound session, no alert.
    /// </summary>
    [Theory]
    [InlineData(KeyA, KeyA, false)]
    [InlineData(KeyA, null, true)]
    [InlineData(KeyA, KeyB, true)]
    [InlineData(null, null, false)]
    public async Task A_bound_session_ended_without_its_proof_is_raised(string? boundTo, string? proofKey, bool raised)
    {
        using var w = new World();
        var rt1 = w.Login(boundTo);
        w.Dpop.Jkt = proofKey;

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));

        Assert.True(w.Row(rt1).IsRevoked);
        Assert.Equal(raised, SessionEndAudit(w, 0).GetProperty("boundSessionEndedWithoutItsProof").GetBoolean());
        if (raised)
            Assert.Contains(w.Alerts.Raised, a => a.EventType == "SessionEndedWithoutProof" && a.Severity == AlertSeverity.Warning);
        else
            Assert.Empty(w.Alerts.Raised);
    }

    /// <summary>A token ended this way and presented later is a stale device: refused, and the other sessions stay.</summary>
    [Fact]
    public async Task A_token_ended_by_the_idle_sign_out_is_refused_and_ends_nothing_more()
    {
        using var w = new World();
        var rt1 = w.Login();
        var otherDevice = w.Login();
        await w.EndSessionAsync(rt1);
        var stampBefore = w.Stamp();

        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt1));

        Assert.False(w.Row(otherDevice).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
    }

    [Fact]
    public async Task Ending_a_session_with_a_bearer_token_revokes_its_jti_until_it_expires()
    {
        using var w = new World();
        var rt1 = w.Login();
        var exp = DateTimeOffset.UtcNow.AddMinutes(4).ToUnixTimeSeconds().ToString();

        await w.EndSessionAsync(rt1, new Claim("jti", "jti-1"), new Claim("exp", exp));

        Assert.Equal("1", await w.Cache.GetStringAsync("revoked-jwt:jti-1"));
        Assert.True(w.Row(rt1).IsRevoked);
        Assert.True(SessionEndAudit(w, 0).GetProperty("presentedAccessTokenRevoked").GetBoolean());
    }

    /// <summary>
    /// A session bound to a key ends with the refresh token alone, whatever proof comes or does
    /// not: a browser that cannot make a proof can still sign out. The audit row says what came.
    /// </summary>
    [Theory]
    [InlineData(KeyA, null, "valid")]
    [InlineData(null, null, "absent")]
    [InlineData(KeyB, null, "other key")]
    [InlineData(null, "not-a-proof", "invalid")]
    public async Task A_bound_session_ends_with_or_without_its_proof_and_the_audit_says_which(string? proofKey, string? header, string recorded)
    {
        using var w = new World();
        var rt1 = w.Login(KeyA);
        w.Dpop.Jkt = proofKey;
        w.DpopHeader = header;

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));

        Assert.True(w.Row(rt1).IsRevoked);
        Assert.Contains(w.LastSetCookies, c => c.StartsWith(ModularCA.Auth.Docs.DocsTicketProtector.CookieName + "="));
        var audit = SessionEndAudit(w, 0);
        Assert.True(audit.GetProperty("sessionBound").GetBoolean());
        Assert.Equal(recorded, audit.GetProperty("proof").GetString());
        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt1));
    }

    /// <summary>What the audit row records for each proof outcome: valid, from another key, absent, or refused with the validator's reason.</summary>
    [Fact]
    public void The_recorded_proof_names_what_the_validator_refused()
    {
        var method = ApiAssembly.TypeNamed(ControllerName).GetMethod("SessionEndProof", BindingFlags.NonPublic | BindingFlags.Static)!;
        string Recorded(string? cnf, DpopProofResult proof) => (string)method.Invoke(null, new object?[] { cnf, proof })!;

        Assert.Equal("valid", Recorded(KeyA, DpopProofResult.Valid(KeyA)));
        Assert.Equal("valid", Recorded(null, DpopProofResult.Valid(KeyA)));
        Assert.Equal("other key", Recorded(KeyA, DpopProofResult.Valid(KeyB)));
        Assert.Equal("absent", Recorded(KeyA, DpopProofResult.Refused(DpopProofFailure.Absent)));
        Assert.Equal("invalid: jti already used", Recorded(KeyA, DpopProofResult.Refused(DpopProofFailure.JtiReused)));
    }

    [Fact]
    public async Task Ending_an_unbound_session_needs_no_proof()
    {
        using var w = new World();
        var rt1 = w.Login();
        w.Dpop.Jkt = null;

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));

        Assert.True(w.Row(rt1).IsRevoked);
        Assert.Contains(w.LastSetCookies, c => c.StartsWith(ModularCA.Auth.Docs.DocsTicketProtector.CookieName + "="));
        var audit = SessionEndAudit(w, 0);
        Assert.False(audit.GetProperty("sessionBound").GetBoolean());
        Assert.Equal("absent", audit.GetProperty("proof").GetString());
        Assert.Equal("live", audit.GetProperty("presentedToken").GetString());
        Assert.False(audit.GetProperty("presentedAccessTokenRevoked").GetBoolean());
        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));
        Assert.Empty(w.LastSetCookies);
    }

    /// <summary>
    /// Bearer validation accepts an access token until its expiry plus the clock skew, so its
    /// revocation lasts that long: one expired 30 seconds ago is still revoked.
    /// </summary>
    [Fact]
    public async Task Ending_a_session_revokes_an_access_token_still_inside_the_clock_skew()
    {
        using var w = new World();
        var rt1 = w.Login();
        var exp = DateTimeOffset.UtcNow.AddSeconds(-30).ToUnixTimeSeconds().ToString();

        await w.EndSessionAsync(rt1, new Claim("jti", "jti-skew"), new Claim("exp", exp));

        Assert.Equal("1", await w.Cache.GetStringAsync("revoked-jwt:jti-skew"));
        var now = DateTimeOffset.UtcNow;
        Assert.Equal(TimeSpan.FromSeconds(30), ModularCA.Shared.Utils.SessionLifetime.RevocationLifetime(now.AddSeconds(-30), now));
        Assert.Null(ModularCA.Shared.Utils.SessionLifetime.RevocationLifetime(now.AddMinutes(-1), now));
    }

    [Fact]
    public void Ending_a_session_is_anonymous_and_not_the_logout()
    {
        var method = ApiAssembly.TypeNamed(ControllerName).GetMethod("EndSession")!;
        Assert.NotEmpty(method.GetCustomAttributes(typeof(Microsoft.AspNetCore.Authorization.AllowAnonymousAttribute), true));
        var route = Assert.Single(method.GetCustomAttributes(typeof(HttpPostAttribute), true).Cast<HttpPostAttribute>());
        Assert.Equal("session/end", route.Template);
    }

    /// <summary>
    /// Refresh reads the account's state itself, whatever revoked or did not revoke its tokens: a
    /// disabled, hard-locked or temporarily locked account, and a service identity, get 403 and
    /// no new tokens, and the presented token is revoked.
    /// </summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("locked")]
    [InlineData("temporarily-locked")]
    [InlineData("service-identity")]
    public async Task Refresh_refuses_an_account_that_may_not_sign_in(string state)
    {
        using var w = new World();
        var rt1 = w.Login();
        using (var db = w.Db())
        {
            var user = db.Users.Single(u => u.Id == w.UserId);
            switch (state)
            {
                case "disabled": user.IsActive = false; break;
                case "locked": user.IsLocked = true; break;
                case "temporarily-locked": user.LockoutEndUtc = DateTime.UtcNow.AddMinutes(10); break;
                case "service-identity": user.IsServiceIdentity = true; break;
            }
            db.SaveChanges();
        }

        var refused = Assert.IsType<ObjectResult>(await w.RefreshAsync(rt1));
        Assert.Equal(403, refused.StatusCode);
        Assert.True(w.Row(rt1).IsRevoked);
        Assert.Single(w.Family());
    }

    /// <summary>A lockout that has run out no longer stops refresh.</summary>
    [Fact]
    public async Task Refresh_works_again_once_a_temporary_lockout_has_elapsed()
    {
        using var w = new World();
        var rt1 = w.Login();
        using (var db = w.Db())
        {
            db.Users.Single(u => u.Id == w.UserId).LockoutEndUtc = DateTime.UtcNow.AddMinutes(-1);
            db.SaveChanges();
        }

        NewRefreshToken(await w.RefreshAsync(rt1));
    }

    /// <summary>A deleted account's refresh token mints nothing, whether the row is gone or soft-deleted.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Refresh_refuses_a_deleted_account(bool softDelete)
    {
        using var w = new World();
        var rt1 = w.Login();
        using (var db = w.Db())
        {
            var user = db.Users.Single(u => u.Id == w.UserId);
            if (softDelete)
                user.IsDeleted = true;
            else
                db.Users.Remove(user);
            db.SaveChanges();
        }

        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt1));
        using var after = w.Db();
        // No successor was minted: at most the presented token's own row is left.
        Assert.True(after.RefreshTokens.IgnoreQueryFilters().Count() <= 1);
    }

    // ---- Refusal for the proof ----------------------------------------------------------------

    /// <summary>The error messages of the failed audit rows the refresh wrote.</summary>
    private static List<string?> FailedMessages(World w) => w.Audit.Failed.Select(f => f.ErrorMessage).ToList();

    /// <summary>A bound session's refresh with each kind of bad proof: refused, and the audit row names what was wrong; nothing of it reaches the client.</summary>
    [Theory]
    [InlineData("absent", "Refresh PoP missing (header absent) (enforced)")]
    [InlineData("old", "Refresh PoP refused (invalid: too old) (enforced)")]
    [InlineData("garbage", "Refresh PoP refused (invalid: malformed) (enforced)")]
    [InlineData("other-key", "Refresh PoP mismatch (proof from another key) (enforced)")]
    public async Task A_refused_proof_is_audited_with_what_was_wrong(string kind, string expected)
    {
        using var w = new World();
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        using var other = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        w.Config.Security.EnforceRefreshTokenPoP = true;
        w.DpopService = new DpopProofService(new InProcessReplayGuard());
        var rt1 = w.Login(await Thumbprint(key));
        w.DpopHeader = kind switch
        {
            "absent" => null,
            "old" => DpopProof(key, ageSeconds: 120),
            "garbage" => "not.a.proof",
            _ => DpopProof(other),
        };

        var result = await w.RefreshAsync(rt1);

        var body = JsonSerializer.Serialize(Assert.IsType<UnauthorizedObjectResult>(result).Value);
        Assert.Contains("REFRESH_POP_INVALID", body);
        Assert.DoesNotContain("invalid:", body);
        Assert.DoesNotContain("too old", body);
        Assert.Contains(FailedMessages(w), m => m != null && m.StartsWith(expected, StringComparison.Ordinal));
    }

    /// <summary>
    /// A refusal for the proof changes nothing: the presented token stays live and unrotated, the
    /// family is untouched, nobody is signed out, and a retry with a good proof rotates it as usual.
    /// </summary>
    [Fact]
    public async Task A_refusal_for_the_proof_leaves_the_token_usable_for_a_retry()
    {
        using var w = new World();
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        w.Config.Security.EnforceRefreshTokenPoP = true;
        w.DpopService = new DpopProofService(new InProcessReplayGuard());
        var rt1 = w.Login(await Thumbprint(key));
        var stampBefore = w.Stamp();

        w.DpopHeader = null;
        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt1));
        var row = w.Row(rt1);
        Assert.False(row.IsRevoked);
        Assert.Null(row.ReplacedByToken);
        Assert.Single(w.Family());
        Assert.Equal(stampBefore, w.Stamp());

        w.DpopHeader = DpopProof(key);
        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));
        Assert.True(w.Row(rt1).IsRevoked);
        Assert.False(w.Row(rt2).IsRevoked);
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.RefreshTokenReuse);
    }

    /// <summary>
    /// A retry cannot reach past reuse detection: reuse is decided before the proof, so a rotated
    /// token presented without a proof is answered REFRESH_TOKEN_REUSE, never REFRESH_POP_INVALID
    /// (which the console retries), and every session ends.
    /// </summary>
    [Fact]
    public async Task A_rotated_token_without_a_proof_is_reuse_not_a_refusal_for_the_proof()
    {
        using var w = new World();
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        w.Config.Security.EnforceRefreshTokenPoP = true;
        w.DpopService = new DpopProofService(new InProcessReplayGuard());
        var rt1 = w.Login(await Thumbprint(key));
        w.DpopHeader = DpopProof(key);
        NewRefreshToken(await w.RefreshAsync(rt1));
        var stampBefore = w.Stamp();

        w.DpopHeader = null;
        var replay = await w.RefreshAsync(rt1);

        var body = JsonSerializer.Serialize(Assert.IsType<UnauthorizedObjectResult>(replay).Value);
        Assert.Contains("REFRESH_TOKEN_REUSE", body);
        Assert.DoesNotContain("REFRESH_POP_INVALID", body);
        Assert.All(w.Family(), t => Assert.True(t.IsRevoked));
        Assert.NotEqual(stampBefore, w.Stamp());
    }

    /// <summary>The answer says whether the new refresh token is bound, so the client knows every later renewal needs a proof.</summary>
    [Theory]
    [InlineData(KeyA, true)]
    [InlineData(null, false)]
    public async Task The_answer_says_whether_the_session_is_bound(string? boundTo, bool expected)
    {
        using var w = new World();
        w.Config.Security.EnforceRefreshTokenPoP = true;
        w.Dpop.Jkt = boundTo;
        var rt1 = w.Login(boundTo);

        var ok = Assert.IsType<OkObjectResult>(await w.RefreshAsync(rt1));
        Assert.Equal(expected, Assert.IsType<ModularCA.Auth.Models.LoginResponse>(ok.Value).DpopBound);
    }

    // ---- Client address -----------------------------------------------------------------------

    /// <summary>The address notices of the refreshes so far.</summary>
    private static List<string?> AddressNotices(World w) => w.Audit.Outcomes
        .Where(o => o.Action == AuditActionType.SessionRefreshNotice && o.Error != null && o.Error.Contains("IP changed"))
        .Select(o => o.Error).ToList();

    /// <summary>The same IPv4 address in its two forms is the same address: no notice, whichever form was stored.</summary>
    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10")]
    [InlineData("192.0.2.10", "::ffff:192.0.2.10")]
    [InlineData("::ffff:192.0.2.10", "::ffff:192.0.2.10")]
    [InlineData("2001:db8::5", "2001:db8::5")]
    public async Task One_address_in_either_form_writes_no_notice(string stored, string current)
    {
        using var w = new World();
        w.Config.Security.BindRefreshTokenToIp = true;
        var rt1 = w.Login(ip: stored);
        w.RemoteIp = System.Net.IPAddress.Parse(current);

        NewRefreshToken(await w.RefreshAsync(rt1));
        Assert.Empty(AddressNotices(w));
    }

    /// <summary>Another address writes the notice, with both addresses in their plain form, and the refresh goes ahead.</summary>
    [Fact]
    public async Task Another_address_writes_the_notice_in_plain_form()
    {
        using var w = new World();
        w.Config.Security.BindRefreshTokenToIp = true;
        var rt1 = w.Login(ip: "::ffff:192.0.2.10");
        w.RemoteIp = System.Net.IPAddress.Parse("::ffff:198.51.100.7");

        NewRefreshToken(await w.RefreshAsync(rt1));
        Assert.Equal(["Refresh token IP changed (allowed): expected 192.0.2.10, got 198.51.100.7"], AddressNotices(w));
    }

    /// <summary>
    /// Every session of the account is ended while a refresh rotates: the end reads the account's
    /// live refresh tokens before the rotation commits its successor and saves after it, so the
    /// successor is left live (no conflict arises: the rotation never writes the account row). Its
    /// first refresh is refused with 401 SESSION_ENDED, it is revoked, and the refusal is audited,
    /// because the session began before the account's sessions were ended.
    /// </summary>
    [Fact]
    public async Task A_rotation_that_commits_while_every_session_is_ended_does_not_outlive_the_end()
    {
        using var w = new World();
        var rt1 = w.Login();
        using var ending = w.Db();
        var endedAt = DateTime.UtcNow;
        await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(ending, [w.UserId], endedAt);

        var rt2 = NewRefreshToken(await w.RefreshAsync(rt1));
        await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(ending, endedAt);
        Assert.False(w.Row(rt2).IsRevoked);

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt2));

        Assert.Equal("SESSION_ENDED", JsonSerializer.SerializeToElement(refused.Value).GetProperty("code").GetString());
        Assert.True(w.Row(rt2).IsRevoked);
        Assert.All(w.Family(), t => Assert.True(t.IsRevoked));
        Assert.Contains(w.Audit.Failed, e => e.Action == AuditActionType.UserLoginFailed && e.ErrorMessage!.Contains("every session of the account was ended"));
    }

    /// <summary>A sign-in after every session of the account was ended refreshes as usual.</summary>
    [Fact]
    public async Task A_session_that_began_after_every_session_was_ended_refreshes()
    {
        using var w = new World();
        w.Login();
        using (var ending = w.Db())
        {
            await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(ending, [w.UserId], DateTime.UtcNow);
            await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(ending, DateTime.UtcNow);
        }
        var fresh = w.Login();

        NewRefreshToken(await w.RefreshAsync(fresh));
    }

    /// <summary>
    /// An account whose sessions-not-valid-before instant lies far in the future (recorded by a
    /// clock running fast) still refreshes: an instant beyond the margin is not applied. One
    /// within the margin is.
    /// </summary>
    [Fact]
    public async Task An_instant_far_in_the_future_does_not_end_a_session()
    {
        using var w = new World();
        var token = w.Login();
        using (var db = w.Db())
        {
            db.Users.Single(u => u.Id == w.UserId).SessionsNotValidBefore = DateTime.UtcNow.AddHours(1);
            db.SaveChanges();
        }

        token = NewRefreshToken(await w.RefreshAsync(token));

        using (var db = w.Db())
        {
            db.Users.Single(u => u.Id == w.UserId).SessionsNotValidBefore = DateTime.UtcNow.AddMinutes(1);
            db.SaveChanges();
        }
        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(token));
        Assert.Equal("SESSION_ENDED", JsonSerializer.SerializeToElement(refused.Value).GetProperty("code").GetString());
    }

    /// <summary>
    /// A sign-in that reads the account before an end of every session commits and creates its
    /// session after the end saved: its refresh token is newer than the end's instant, so the time
    /// check passes it, but it carries the session-end tag from before the end. Its first refresh
    /// is refused with 401 SESSION_ENDED, it is revoked, and the refusal is audited.
    /// </summary>
    [Fact]
    public async Task A_sign_in_that_read_the_account_before_an_end_committed_does_not_outlive_it()
    {
        using var w = new World();
        var tagReadBySignIn = w.EndTag();

        using (var ending = w.Db())
        {
            await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(ending, [w.UserId], DateTime.UtcNow);
            await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(ending, DateTime.UtcNow);
        }
        var token = w.Login(endTag: tagReadBySignIn);
        Assert.NotEqual(tagReadBySignIn, w.EndTag());

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(token));

        Assert.Equal("SESSION_ENDED", JsonSerializer.SerializeToElement(refused.Value).GetProperty("code").GetString());
        Assert.True(w.Row(token).IsRevoked);
        Assert.Contains(w.Audit.Failed, e => e.Action == AuditActionType.UserLoginFailed && e.ErrorMessage!.Contains("every session of the account was ended"));
    }

    /// <summary>
    /// A session refreshes, and its successor carries the same session-end tag; a session from
    /// before tags were carried gets the current one at its first refresh.
    /// </summary>
    [Fact]
    public async Task A_refresh_carries_the_session_end_tag_of_the_session()
    {
        using var w = new World();
        var tag = w.EndTag();

        var tagged = NewRefreshToken(await w.RefreshAsync(w.Login(endTag: tag)));
        var untagged = NewRefreshToken(await w.RefreshAsync(w.Login()));

        Assert.Equal(tag, ModularCA.Auth.Utils.SessionEndTag.In(tagged));
        Assert.Equal(tag, ModularCA.Auth.Utils.SessionEndTag.In(untagged));
    }

    /// <summary>
    /// A rename and a group change rotate the account's stamp, so its access tokens are refreshed
    /// for the new claims, but end no session: the session refreshes, and so does its successor.
    /// </summary>
    [Theory]
    [InlineData("renamed")]
    [InlineData("group added")]
    [InlineData("group removed")]
    public async Task A_rename_or_a_group_change_does_not_end_the_session(string change)
    {
        using var w = new World();
        var groupId = w.AddGroup(member: change == "group removed");
        var token = w.Login(endTag: w.EndTag());
        var stamp = w.Stamp();

        await w.ChangeAsync(change, groupId);
        Assert.NotEqual(stamp, w.Stamp());

        var next = NewRefreshToken(await w.RefreshAsync(token));
        Assert.IsType<OkObjectResult>(await w.RefreshAsync(next));
    }

    /// <summary>Two ends of every session in one clock tick each change the session-end tag.</summary>
    [Fact]
    public async Task Every_end_changes_the_session_end_tag_even_within_one_tick()
    {
        using var w = new World();
        var now = DateTime.UtcNow;
        var tags = new List<string> { w.EndTag() };
        for (var i = 0; i < 3; i++)
        {
            using var ending = w.Db();
            await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(ending, [w.UserId], now);
            await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(ending, now);
            tags.Add(w.EndTag());
        }

        Assert.Equal(tags.Count, tags.Distinct().Count());
    }
}
