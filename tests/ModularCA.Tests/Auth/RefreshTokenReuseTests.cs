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
/// deleted.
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

        public ModularCADbContext Db() =>
            new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

        public void Dispose() => _connection.Dispose();

        /// <summary>Issues a first-login refresh token and returns its plaintext.</summary>
        public string Login(string? cnfJkt = null)
        {
            using var db = Db();
            var rt = new JwtTokenService(Config).GenerateRefreshToken(UserId, "127.0.0.1", 0, null, cnfJkt);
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

        /// <summary>Calls <c>AuthController.EndSession</c> with <paramref name="plaintext"/>, as a caller holding <paramref name="claims"/> when given.</summary>
        public async Task<IActionResult> EndSessionAsync(string? plaintext, params Claim[] claims)
        {
            using var db = Db();
            var controller = NewController(db, claims);
            var method = controller.GetType().GetMethod("EndSession")!;
            var request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
            request.GetType().GetProperty("RefreshToken")!.SetValue(request, plaintext);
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
    /// rotation) is a revoked session: the plain 401, nothing else ended.
    /// </summary>
    [Fact]
    public async Task A_refresh_that_loses_to_a_session_end_is_a_plain_401_and_ends_nothing_more()
    {
        using var w = new World();
        var rt1 = w.Login();
        var otherDevice = w.Login();
        var stampBefore = w.Stamp();
        w.Dpop.BeforeAnswer = async () => await w.EndSessionAsync(rt1);

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(rt1));

        Assert.DoesNotContain("compromised", JsonSerializer.Serialize(refused.Value));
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

    /// <summary>A signed ES256 DPoP proof for POST /auth/refresh, fresh now.</summary>
    private static string DpopProof(System.Security.Cryptography.ECDsa key)
    {
        var p = key.ExportParameters(false);
        var header = JsonSerializer.Serialize(new
        {
            typ = "dpop+jwt", alg = "ES256",
            jwk = new { kty = "EC", crv = "P-256", x = B64Url(p.Q.X!), y = B64Url(p.Q.Y!) },
        });
        var payload = JsonSerializer.Serialize(new
        {
            htm = "POST", htu = "https://ca.example.test/auth/refresh", iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), jti = Guid.NewGuid().ToString("N"),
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
        AssertFamilyRevoked(w, refused);
        // Not reuse: a token revoked by a logout stays a failed sign-in, with no reuse code and no alert.
        Assert.False(JsonSerializer.SerializeToElement(((UnauthorizedObjectResult)refused).Value).TryGetProperty("code", out _));
        Assert.Contains(w.Audit.Entries, e => e.Action == AuditActionType.UserLoginFailed);
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.RefreshTokenReuse);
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

    /// <summary>
    /// The idle sign-out ends this browser's session and nothing else: the presented token is
    /// revoked (not replaced), the session of another sign-in stays live, the stamp does not
    /// rotate, nothing is audited. A repeat, or an unknown token, changes nothing.
    /// </summary>
    [Fact]
    public async Task Ending_a_session_revokes_that_token_only_and_a_repeat_is_harmless()
    {
        using var w = new World();
        var rt2 = NewRefreshToken(await w.RefreshAsync(w.Login()));
        var otherDevice = w.Login();
        var stampBefore = w.Stamp();
        var auditBefore = w.Audit.Entries.Count;

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt2));

        var ended = w.Row(rt2);
        Assert.True(ended.IsRevoked);
        Assert.Null(ended.ReplacedByToken);
        Assert.False(w.Row(otherDevice).IsRevoked);
        Assert.Equal(stampBefore, w.Stamp());
        Assert.Equal(auditBefore, w.Audit.Entries.Count);

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt2));
        Assert.IsType<NoContentResult>(await w.EndSessionAsync("not-a-token"));
        Assert.IsType<NoContentResult>(await w.EndSessionAsync(null));
        Assert.Equal(ended.RevokedAt, w.Row(rt2).RevokedAt);
        Assert.False(w.Row(otherDevice).IsRevoked);
        Assert.Equal(auditBefore, w.Audit.Entries.Count);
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
    }

    /// <summary>A session bound to a key is ended only with a proof from that key; otherwise nothing changes, and the answer is the same 204.</summary>
    [Theory]
    [InlineData(KeyA, true)]
    [InlineData(null, false)]
    [InlineData(KeyB, false)]
    public async Task Ending_a_bound_session_needs_a_proof_from_its_key(string? proof, bool ended)
    {
        using var w = new World();
        var rt1 = w.Login(KeyA);
        w.Dpop.Jkt = proof;

        Assert.IsType<NoContentResult>(await w.EndSessionAsync(rt1));

        Assert.Equal(ended, w.Row(rt1).IsRevoked);
        Assert.Equal(ended, w.LastSetCookies.Any(c => c.StartsWith(ModularCA.Auth.Docs.DocsTicketProtector.CookieName + "=")));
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
}
