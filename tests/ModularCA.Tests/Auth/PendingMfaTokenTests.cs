using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Services;
using ModularCA.Auth.Utils;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// A client certificate is one factor: a pending-MFA token minted by a certificate login must not
/// be completable by the certificate endpoints, while TOTP and WebAuthn accept either first factor.
/// </summary>
public sealed class PendingMfaTokenTests
{
    private static IDistributedCache NewCache() =>
        new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    private static readonly string T0 = PendingMfaToken.NewToken(), T1 = PendingMfaToken.NewToken(), T2 = PendingMfaToken.NewToken(),
        T3 = PendingMfaToken.NewToken(), T4 = PendingMfaToken.NewToken();

    /// <summary>A cache that records every key read, written or removed, and each write's lifetime.</summary>
    private sealed class KeyRecordingCache : IDistributedCache
    {
        private readonly IDistributedCache _inner = NewCache();
        public List<string> Touched { get; } = new();
        public Dictionary<string, TimeSpan?> Lifetimes { get; } = new();
        public byte[]? Get(string key) { Touched.Add(key); return _inner.Get(key); }
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) { Touched.Add(key); return _inner.GetAsync(key, token); }
        public void Refresh(string key) => _inner.Refresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default) => _inner.RefreshAsync(key, token);
        public void Remove(string key) { Touched.Add(key); _inner.Remove(key); }
        public Task RemoveAsync(string key, CancellationToken token = default) { Touched.Add(key); return _inner.RemoveAsync(key, token); }
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) { Touched.Add(key); Lifetimes[key] = options.AbsoluteExpirationRelativeToNow; _inner.Set(key, value, options); }
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        { Touched.Add(key); Lifetimes[key] = options.AbsoluteExpirationRelativeToNow; return _inner.SetAsync(key, value, options, token); }
    }

    [Fact]
    public void Legacy_bare_user_id_reads_as_password_first()
    {
        var id = Guid.NewGuid();
        Assert.True(PendingMfaToken.TryParse(id.ToString(), out var entry));
        Assert.Equal(id, entry.UserId);
        Assert.Equal(PendingMfaToken.Password, entry.FirstFactor);
        Assert.False(entry.IsCertificateFirst);
    }

    [Theory]
    [InlineData(PendingMfaToken.Password, false)]
    [InlineData(PendingMfaToken.Certificate, true)]
    public void Encoded_value_round_trips(string factor, bool certificateFirst)
    {
        var id = Guid.NewGuid();
        Assert.True(PendingMfaToken.TryParse(PendingMfaToken.Encode(id, factor), out var entry));
        Assert.Equal(id, entry.UserId);
        Assert.Equal(certificateFirst, entry.IsCertificateFirst);
    }

    [Fact]
    public void A_certificate_token_carries_its_credential_and_one_written_before_carries_none()
    {
        var (user, credential) = (Guid.NewGuid(), Guid.NewGuid());
        Assert.True(PendingMfaToken.TryParse(PendingMfaToken.Encode(user, PendingMfaToken.Certificate, credential), out var entry));
        Assert.Equal(new PendingMfaToken.Entry(user, PendingMfaToken.Certificate, credential), entry);

        Assert.True(PendingMfaToken.TryParse($"certificate:{user}", out var earlier));
        Assert.True(earlier.IsCertificateFirst);
        Assert.Null(earlier.CredentialId);

        // A password token never records a credential.
        Assert.Equal($"password:{user}", PendingMfaToken.Encode(user, PendingMfaToken.Password, credential));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-guid")]
    [InlineData("kerberos:5f0c9a3e-0000-0000-0000-000000000000")]
    [InlineData("certificate:not-a-guid")]
    [InlineData(":5f0c9a3e-0000-0000-0000-000000000000")]
    [InlineData("password:5f0c9a3e-0000-0000-0000-000000000000:5f0c9a3e-0000-0000-0000-000000000001")]
    [InlineData("certificate:5f0c9a3e-0000-0000-0000-000000000000:not-a-guid")]
    [InlineData("certificate:5f0c9a3e-0000-0000-0000-000000000000:")]
    public void Unknown_or_malformed_values_are_rejected(string? value)
    {
        Assert.False(PendingMfaToken.TryParse(value, out _));
    }

    [Fact]
    public async Task Consume_succeeds_once()
    {
        var cache = NewCache();
        var id = Guid.NewGuid();
        await PendingMfaToken.StoreAsync(cache, T1, id, PendingMfaToken.Password, TimeSpan.FromMinutes(5), "s");

        var guard = new InProcessReplayGuard();
        var first = await PendingMfaToken.ConsumeAsync(cache, guard, T1);
        var second = await PendingMfaToken.ConsumeAsync(cache, guard, T1);

        Assert.Equal(id, first?.UserId);
        Assert.Null(second);
    }

    /// <summary>A guard that records each claim and the lifetime it asked for.</summary>
    private sealed class RecordingGuard : IReplayGuard
    {
        private readonly InProcessReplayGuard _inner = new();
        public List<(string Key, TimeSpan Lifetime)> Claims { get; } = [];
        public Task<bool> TryClaimAsync(string key, TimeSpan lifetime, CancellationToken ct = default)
        {
            lock (Claims) Claims.Add((key, lifetime));
            return _inner.TryClaimAsync(key, lifetime, ct);
        }
    }

    /// <summary>
    /// The cross-node case: another node sharing the cache has claimed the token and not yet
    /// removed it. The cache still holds the token, and the old read-then-remove (whose only
    /// guard was a lock inside one process) handed it out a second time. The shared claim
    /// refuses it.
    /// </summary>
    [Fact]
    public async Task A_token_another_node_has_claimed_is_refused_while_the_cache_still_holds_it()
    {
        var cache = NewCache();
        var guard = new InProcessReplayGuard();
        await PendingMfaToken.StoreAsync(cache, T3, Guid.NewGuid(), PendingMfaToken.Password, TimeSpan.FromMinutes(5), "s");
        Assert.True(await guard.TryClaimAsync(PendingMfaToken.ConsumedKey(T3), PendingMfaToken.MaxLifetime));

        Assert.Null(await PendingMfaToken.ConsumeAsync(cache, guard, T3));
        Assert.NotNull(await cache.GetStringAsync(PendingMfaToken.Key(T3)));
    }

    /// <summary>
    /// The consume claim outlives any token it guards: tokens are stored for at most
    /// <see cref="PendingMfaToken.MaxLifetime"/>, which covers the 900-second policy ceiling, and
    /// the claim is made for that long.
    /// </summary>
    [Fact]
    public async Task The_consume_claim_lives_at_least_as_long_as_any_token()
    {
        var cache = NewCache();
        var guard = new RecordingGuard();
        await PendingMfaToken.StoreAsync(cache, T4, Guid.NewGuid(), PendingMfaToken.Password, TimeSpan.FromSeconds(900), "s");

        Assert.NotNull(await PendingMfaToken.ConsumeAsync(cache, guard, T4));

        var (key, lifetime) = Assert.Single(guard.Claims);
        Assert.Equal(PendingMfaToken.ConsumedKey(T4), key);
        Assert.True(lifetime >= TimeSpan.FromSeconds(900));
        Assert.Equal(PendingMfaToken.MaxLifetime, lifetime);
    }

    /// <summary>A token that does not exist makes no claim, so made-up tokens cannot fill the guard.</summary>
    [Fact]
    public async Task An_unknown_token_makes_no_claim()
    {
        var guard = new RecordingGuard();

        Assert.Null(await PendingMfaToken.ConsumeAsync(NewCache(), guard, PendingMfaToken.NewToken()));
        Assert.Empty(guard.Claims);
    }

    /// <summary>A cache whose read blocks until released, so two consumers overlap.</summary>
    private sealed class GatedCache : IDistributedCache
    {
        private readonly IDistributedCache _inner = NewCache();
        public TaskCompletionSource Gate { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Reads;
        public byte[]? Get(string key) => _inner.Get(key);
        public async Task<byte[]?> GetAsync(string key, CancellationToken token = default)
        {
            Interlocked.Increment(ref Reads);
            await Gate.Task;
            return await _inner.GetAsync(key, token);
        }
        public void Refresh(string key) => _inner.Refresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default) => _inner.RefreshAsync(key, token);
        public void Remove(string key) => _inner.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) => _inner.RemoveAsync(key, token);
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => _inner.Set(key, value, options);
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => _inner.SetAsync(key, value, options, token);
    }

    /// <summary>
    /// Every consumer passes the cache read (the gate holds them all inside it); the shared claim
    /// decides, and exactly one gets the entry.
    /// </summary>
    [Fact]
    public async Task Concurrent_consume_of_one_token_succeeds_exactly_once()
    {
        var cache = new GatedCache();
        var guard = new InProcessReplayGuard();
        await PendingMfaToken.StoreAsync(cache, T2, Guid.NewGuid(), PendingMfaToken.Password, TimeSpan.FromMinutes(5), "s");

        var consumers = Enumerable.Range(0, 32).Select(_ => Task.Run(() => PendingMfaToken.ConsumeAsync(cache, guard, T2))).ToArray();
        while (Volatile.Read(ref cache.Reads) < consumers.Length)
            await Task.Yield();
        cache.Gate.SetResult();
        var results = await Task.WhenAll(consumers);

        Assert.Single(results, r => r != null);
    }

    // ---- Controller behaviour ----

    private sealed class FixedPolicy : ISecurityPolicyService
    {
        private readonly SecurityPolicyEntity _policy = new() { SessionIdleTimeoutMinutes = 0, MaxSessionLifetimeHours = 0, LoginResponseDelayMs = 0 };
        public Task<SecurityPolicyEntity> GetAsync() => Task.FromResult(_policy);
        public void InvalidateCache() { }
    }

    private sealed class World
    {
        private readonly string _dbName = $"pending-mfa-{Guid.NewGuid():N}";
        public Guid UserId { get; } = Guid.NewGuid();
        public SystemConfig Config { get; } = new() { JWT = new JwtConfig { Secret = new string('k', 64) } };
        public RecordingAuditService Audit { get; } = new();
        public IDistributedCache Cache { get; } = NewCache();

        public World()
        {
            using var db = Db();
            db.Users.Add(new UserEntity { Id = UserId, Username = "cora", Email = "cora@example.test", IsActive = true, SecurityStamp = "s" });
            db.SaveChanges();
        }

        public ModularCADbContext Db() => InMemoryDbContextFactory.Create(_dbName);

        /// <summary>Stores a pending-MFA token for the test user with the given first factor.</summary>
        public async Task<string> PendingAsync(string firstFactor)
        {
            var token = PendingMfaToken.NewToken();
            await PendingMfaToken.StoreAsync(Cache, token, UserId, firstFactor, TimeSpan.FromMinutes(5), ModularCA.Auth.Utils.SessionEndTag.Of(null));
            return token;
        }

        /// <summary>Invokes a controller action whose single parameter is a request DTO with an MfaToken property.</summary>
        public async Task<IActionResult> InvokeAsync(string controller, string action, string mfaToken, params (string Name, object Value)[] extra)
        {
            using var db = Db();
            var type = ApiAssembly.TypeNamed(controller);
            var ctor = type.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();
            var available = new object[] { db, Cache, new JwtTokenService(Config), Audit, Config, new FixedPolicy(), new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider(), new InProcessReplayGuard() };
            var instance = ctor.Invoke(ctor.GetParameters()
                .Select(p => available.FirstOrDefault(a => p.ParameterType.IsInstanceOfType(a)))
                .ToArray());
            type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(instance, new ControllerContext { HttpContext = new DefaultHttpContext() });

            var method = type.GetMethods().Single(m => m.Name == action && m.GetParameters().Length == 1);
            var request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
            request.GetType().GetProperty("MfaToken")!.SetValue(request, mfaToken);
            foreach (var (name, value) in extra)
                request.GetType().GetProperty(name)!.SetValue(request, value);
            return await (Task<IActionResult>)method.Invoke(instance, new[] { request })!;
        }
    }

    private const string Mtls = "ModularCA.API.Controllers.v1.Auth.MtlsController";
    private const string Totp = "ModularCA.API.Controllers.v1.Auth.TotpController";

    private static string ErrorOf(IActionResult result) =>
        JsonSerializer.Serialize(result is ObjectResult o ? o.Value : null);

    [Fact]
    public async Task Mtls_verify_refuses_and_consumes_a_certificate_first_token()
    {
        var w = new World();
        var token = await w.PendingAsync(PendingMfaToken.Certificate);

        var result = await w.InvokeAsync(Mtls, "Verify", token);

        Assert.IsType<UnauthorizedObjectResult>(result);
        Assert.Contains("cannot complete a sign-in that began with a client certificate", ErrorOf(result));
        Assert.Null(await w.Cache.GetStringAsync(PendingMfaToken.Key(token)));
        Assert.Contains(w.Audit.Entries, e => e.Action == ModularCA.Shared.Enums.AuditActionType.UserLoginFailed);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Mtls_verify_accepts_a_password_first_token_including_legacy_values(bool legacy)
    {
        var w = new World();
        var token = PendingMfaToken.NewToken();
        var value = legacy ? w.UserId.ToString() : PendingMfaToken.Encode(w.UserId, PendingMfaToken.Password);
        await w.Cache.SetStringAsync(PendingMfaToken.IssuedKey(token), DateTime.UtcNow.ToString("O") + "|" + PendingMfaToken.HashEndTag(ModularCA.Auth.Utils.SessionEndTag.Of(null)));
        await w.Cache.SetStringAsync(PendingMfaToken.Key(token), value);

        var result = await w.InvokeAsync(Mtls, "Verify", token);

        // Past the token check: the test connection carries no client certificate.
        Assert.IsType<UnauthorizedObjectResult>(result);
        Assert.Contains("No client certificate presented", ErrorOf(result));
    }

    [Fact]
    public async Task Mtls_prepare_redirect_refuses_a_certificate_first_token()
    {
        var w = new World();
        var token = await w.PendingAsync(PendingMfaToken.Certificate);

        var result = await w.InvokeAsync(Mtls, "PrepareRedirect", token);

        Assert.IsType<UnauthorizedObjectResult>(result);
        Assert.Contains("cannot complete a sign-in that began with a client certificate", ErrorOf(result));
    }

    [Theory]
    [InlineData(PendingMfaToken.Password)]
    [InlineData(PendingMfaToken.Certificate)]
    public async Task Totp_verify_accepts_either_first_factor(string factor)
    {
        var w = new World();
        var token = await w.PendingAsync(factor);

        var result = await w.InvokeAsync(Totp, "Verify", token, ("Code", "123456"));

        // Past the token check: the user has no TOTP secret.
        var bad = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Contains("No TOTP secret configured", ErrorOf(bad));
    }

    /// <summary>
    /// A stored token carries when it was stored, through a peek and through its consume, and the
    /// consume removes that record with the token. The token's own value is unchanged.
    /// </summary>
    [Fact]
    public async Task A_token_carries_when_it_was_stored()
    {
        var cache = NewCache();
        var userId = Guid.NewGuid();
        var before = DateTime.UtcNow;
        await PendingMfaToken.StoreAsync(cache, T0, userId, PendingMfaToken.Password, TimeSpan.FromMinutes(5), "s");
        var after = DateTime.UtcNow;

        Assert.Equal(PendingMfaToken.Encode(userId, PendingMfaToken.Password), await cache.GetStringAsync(PendingMfaToken.Key(T0)));
        var peeked = await PendingMfaToken.PeekAsync(cache, T0);
        Assert.InRange(peeked!.Value.IssuedAt!.Value, before, after);
        var consumed = await PendingMfaToken.ConsumeAsync(cache, new InProcessReplayGuard(), T0);
        Assert.Equal(peeked.Value.IssuedAt, consumed!.Value.IssuedAt);
        Assert.Null(await cache.GetStringAsync(PendingMfaToken.IssuedKey(T0)));
    }

    /// <summary>
    /// A token is refused at completion when the account's stamp has rotated since its first
    /// factor (whatever the times say), when it was stored before the account's sessions were last
    /// ended, or when it has no issue time or stamp; one stored after, or for an account never
    /// ended, is not. An instant further ahead of the clock than the margin is not applied.
    /// </summary>
    [Fact]
    public void A_token_stored_before_every_session_was_ended_is_refused()
    {
        var now = new DateTime(2026, 12, 21, 9, 0, 0, DateTimeKind.Utc);
        var issued = now.AddMinutes(-1);
        var entry = new PendingMfaToken.Entry(Guid.NewGuid(), PendingMfaToken.Password, IssuedAt: issued, EndTagHash: PendingMfaToken.HashEndTag("s"));

        Assert.True(PendingMfaToken.EndedSinceIssued(entry, "s", issued.AddSeconds(1), now));
        Assert.False(PendingMfaToken.EndedSinceIssued(entry, "s", issued.AddSeconds(-1), now));
        Assert.False(PendingMfaToken.EndedSinceIssued(entry, "s", null, now));
        Assert.True(PendingMfaToken.EndedSinceIssued(entry, "rotated", null, now));
        Assert.True(PendingMfaToken.EndedSinceIssued(entry, "rotated", issued.AddSeconds(-1), now));
        Assert.True(PendingMfaToken.EndedSinceIssued(entry with { IssuedAt = null }, "s", null, now));
        Assert.True(PendingMfaToken.EndedSinceIssued(entry with { EndTagHash = null }, "s", null, now));
        Assert.True(PendingMfaToken.EndedSinceIssued(entry, "s", now.AddMinutes(1), now));
        Assert.False(PendingMfaToken.EndedSinceIssued(entry, "s", now.AddHours(1), now));
    }

    /// <summary>
    /// A token string that names another key, as "issued:" before a real token once named its
    /// issue time, is refused before the cache is read: it claims nothing and removes nothing, and
    /// the real token keeps its issue time, so it is still refused after an end of every session.
    /// </summary>
    [Fact]
    public async Task A_token_naming_another_tokens_issue_time_cannot_strip_it()
    {
        var w = new World();
        var real = await w.PendingAsync(PendingMfaToken.Password);
        var cache = w.Cache;
        var guard = new RecordingGuard();

        foreach (var forged in new[] { "issued:" + real, "-issued:" + real, "consumed:" + real, PendingMfaToken.IssuedKey(real) })
        {
            Assert.Null(await PendingMfaToken.ConsumeAsync(cache, guard, forged));
            Assert.Null(await PendingMfaToken.PeekAsync(cache, forged));
            Assert.IsType<UnauthorizedObjectResult>(await w.InvokeAsync(Mtls, "Verify", forged));
        }

        Assert.Empty(guard.Claims);
        Assert.NotNull(await cache.GetStringAsync(PendingMfaToken.IssuedKey(real)));
        var pending = await PendingMfaToken.PeekAsync(cache, real);
        Assert.True(PendingMfaToken.EndedSinceIssued(pending!.Value, "s", DateTime.UtcNow.AddSeconds(1), DateTime.UtcNow));
    }

    /// <summary>
    /// Only the shape <see cref="PendingMfaToken.NewToken"/> mints is read: a token with a colon,
    /// lower-case or of another length is refused before any cache key is touched, and cannot be stored.
    /// </summary>
    [Theory]
    [InlineData("password:0000000000000000000000000000000000000000000000000000000000")]
    [InlineData("issued:00000000000000000000000000000000000000000000000000000000000")]
    [InlineData("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")]
    [InlineData("ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF012345678")]
    [InlineData("vB3x1nR0dLq2mT9sK8wY4pZ6hJ5gF7cA1eD0uI2oP3k=")]
    public async Task A_token_not_of_the_minted_shape_touches_no_cache_key(string token)
    {
        Assert.Equal(64, PendingMfaToken.NewToken().Length);
        Assert.True(PendingMfaToken.IsWellFormed(PendingMfaToken.NewToken()));
        Assert.False(PendingMfaToken.IsWellFormed(token));
        var cache = new KeyRecordingCache();
        var guard = new RecordingGuard();

        Assert.Null(await PendingMfaToken.PeekAsync(cache, token));
        Assert.Null(await PendingMfaToken.ConsumeAsync(cache, guard, token));
        await Assert.ThrowsAsync<ArgumentException>(() => PendingMfaToken.StoreAsync(cache, token, Guid.NewGuid(), PendingMfaToken.Password, TimeSpan.FromMinutes(5), "s"));

        Assert.Empty(cache.Touched);
        Assert.Empty(guard.Claims);
    }

    /// <summary>
    /// A token with no issue time is not a pending sign-in: peek and consume answer it as unknown
    /// and consume makes no claim, and completion refuses it.
    /// </summary>
    [Fact]
    public async Task A_token_with_no_issue_time_is_refused()
    {
        var w = new World();
        var token = PendingMfaToken.NewToken();
        await w.Cache.SetStringAsync(PendingMfaToken.Key(token), PendingMfaToken.Encode(w.UserId, PendingMfaToken.Password));
        var guard = new RecordingGuard();

        Assert.Null(await PendingMfaToken.PeekAsync(w.Cache, token));
        Assert.Null(await PendingMfaToken.ConsumeAsync(w.Cache, guard, token));
        Assert.Empty(guard.Claims);
        Assert.True(PendingMfaToken.EndedSinceIssued(new PendingMfaToken.Entry(w.UserId, PendingMfaToken.Password), "s", null, DateTime.UtcNow));
        var result = await w.InvokeAsync(Totp, "Verify", token, ("Code", "123456"));
        Assert.Contains("invalid or expired", ErrorOf(Assert.IsType<UnauthorizedObjectResult>(result)));
    }

    /// <summary>
    /// The issue time outlives its token, so it is never gone while the token is still there; it
    /// is the first-factor time the sign-in passes, not when the token was written.
    /// </summary>
    [Fact]
    public async Task The_issue_time_outlives_its_token_and_is_the_first_factors()
    {
        var cache = new KeyRecordingCache();
        var firstFactorAt = DateTime.UtcNow.AddSeconds(-3);

        await PendingMfaToken.StoreAsync(cache, T0, Guid.NewGuid(), PendingMfaToken.Password, TimeSpan.FromHours(1), "s", firstFactorAt: firstFactorAt);

        Assert.Equal(PendingMfaToken.MaxLifetime, cache.Lifetimes[PendingMfaToken.Key(T0)]);
        Assert.True(cache.Lifetimes[PendingMfaToken.IssuedKey(T0)] > cache.Lifetimes[PendingMfaToken.Key(T0)]);
        Assert.Equal(new[] { PendingMfaToken.IssuedKey(T0), PendingMfaToken.Key(T0) }, cache.Touched);
        Assert.Equal(firstFactorAt, (await PendingMfaToken.PeekAsync(cache, T0))!.Value.IssuedAt);
    }

    /// <summary>
    /// An issue time without the account's stamp hash (as the previous build wrote it) is not a
    /// pending sign-in: peek and consume answer it as unknown and make no claim.
    /// </summary>
    [Fact]
    public async Task A_token_without_the_stamp_hash_is_refused()
    {
        var w = new World();
        var token = PendingMfaToken.NewToken();
        await w.Cache.SetStringAsync(PendingMfaToken.IssuedKey(token), DateTime.UtcNow.ToString("O"));
        await w.Cache.SetStringAsync(PendingMfaToken.Key(token), PendingMfaToken.Encode(w.UserId, PendingMfaToken.Password));
        var guard = new RecordingGuard();

        Assert.Null(await PendingMfaToken.PeekAsync(w.Cache, token));
        Assert.Null(await PendingMfaToken.ConsumeAsync(w.Cache, guard, token));
        Assert.Empty(guard.Claims);
    }

    /// <summary>The stamp hash stored is the account's stamp as the first factor read it, never the stamp itself.</summary>
    [Fact]
    public async Task A_token_records_a_hash_of_the_accounts_stamp()
    {
        var cache = NewCache();
        await PendingMfaToken.StoreAsync(cache, T0, Guid.NewGuid(), PendingMfaToken.Password, TimeSpan.FromMinutes(5), "stamp-value");

        Assert.Equal(PendingMfaToken.HashEndTag("stamp-value"), (await PendingMfaToken.PeekAsync(cache, T0))!.Value.EndTagHash);
        Assert.DoesNotContain("stamp-value", await cache.GetStringAsync(PendingMfaToken.IssuedKey(T0)));
    }
}
