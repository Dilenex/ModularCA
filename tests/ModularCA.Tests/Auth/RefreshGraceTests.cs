using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Models;
using ModularCA.Auth.Services;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// The conditions of the refresh second chance one by one, below the controller
/// (<see cref="RefreshTokenReuseTests"/> drives them through <c>AuthController.Refresh</c>): each
/// case breaks exactly one part of a condition that otherwise holds.
/// </summary>
public sealed class RefreshGraceTests
{
    private static readonly DateTime Now = new(2026, 12, 19, 12, 0, 0, DateTimeKind.Utc);

    private static RefreshTokenEntity Presented() => new()
    {
        Token = "presented-hash",
        IsRevoked = true,
        RevokedAt = Now.AddSeconds(-10),
        ReplacedByToken = "successor-hash",
        CnfJkt = "key-a",
        ExpiresAt = Now.AddDays(1),
    };

    private static RefreshTokenEntity Successor() => new()
    {
        Token = "successor-hash",
        IsRevoked = false,
        ReplacedByToken = null,
        ExpiresAt = Now.AddDays(1),
    };

    [Fact]
    public void The_window_is_30_seconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(30), RefreshGrace.Window);
    }

    [Fact]
    public void Every_condition_holding_applies()
    {
        Assert.True(RefreshGrace.Applies(Presented(), "key-a", Now));
        Assert.True(RefreshGrace.SuccessorUnused(Successor(), Now));
    }

    [Fact]
    public void Condition_a_exactly_30_seconds_applies_and_one_tick_later_does_not()
    {
        var presented = Presented();
        presented.RevokedAt = Now - RefreshGrace.Window;
        Assert.True(RefreshGrace.Applies(presented, "key-a", Now));
        Assert.False(RefreshGrace.Applies(presented, "key-a", Now.AddTicks(1)));
    }

    [Fact]
    public void Condition_a_a_token_revoked_without_a_successor_does_not_apply()
    {
        var presented = Presented();
        presented.ReplacedByToken = null;
        Assert.False(RefreshGrace.Applies(presented, "key-a", Now));
    }

    [Fact]
    public void Condition_a_a_live_token_does_not_apply()
    {
        var presented = Presented();
        presented.IsRevoked = false;
        Assert.False(RefreshGrace.Applies(presented, "key-a", Now));
    }

    [Fact]
    public void Condition_a_no_revocation_time_does_not_apply()
    {
        var presented = Presented();
        presented.RevokedAt = null;
        Assert.False(RefreshGrace.Applies(presented, "key-a", Now));
    }

    [Theory]
    [InlineData("key-b")]
    [InlineData("KEY-A")]
    [InlineData(null)]
    public void Condition_b_a_proof_from_another_key_or_none_does_not_apply(string? proof)
    {
        Assert.False(RefreshGrace.Applies(Presented(), proof, Now));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Condition_b_an_unbound_token_does_not_apply_even_with_a_proof(string? binding)
    {
        var presented = Presented();
        presented.CnfJkt = binding;
        Assert.False(RefreshGrace.Applies(presented, "key-a", Now));
        Assert.False(RefreshGrace.Applies(presented, binding, Now));
    }

    [Fact]
    public void Condition_c_a_missing_successor_is_not_unused()
    {
        Assert.False(RefreshGrace.SuccessorUnused(null, Now));
    }

    [Fact]
    public void Condition_c_a_revoked_successor_is_not_unused()
    {
        var successor = Successor();
        successor.IsRevoked = true;
        Assert.False(RefreshGrace.SuccessorUnused(successor, Now));
    }

    [Fact]
    public void Condition_c_a_replaced_successor_is_not_unused()
    {
        var successor = Successor();
        successor.ReplacedByToken = "next";
        Assert.False(RefreshGrace.SuccessorUnused(successor, Now));
    }

    [Fact]
    public void Condition_c_an_expired_successor_is_not_unused()
    {
        var successor = Successor();
        successor.ExpiresAt = Now;
        Assert.False(RefreshGrace.SuccessorUnused(successor, Now));
    }

    private static string Key(string presentedPlaintext) => $"refresh-grace:{JwtTokenService.HashRefreshToken(presentedPlaintext)}";

    [Fact]
    public void Condition_c_a_successor_bound_to_another_key_or_none_is_refused()
    {
        var successor = Successor();
        successor.CnfJkt = "key-a";
        Assert.True(RefreshGrace.SuccessorBoundTo(successor, "key-a"));
        Assert.False(RefreshGrace.SuccessorBoundTo(successor, "key-b"));
        Assert.False(RefreshGrace.SuccessorBoundTo(successor, null));
        successor.CnfJkt = null;
        Assert.False(RefreshGrace.SuccessorBoundTo(successor, "key-a"));
        Assert.False(RefreshGrace.SuccessorBoundTo(null, "key-a"));
    }

    [Theory]
    [InlineData("key-a", "key-a", true)]
    [InlineData("key-a", "key-b", false)]
    [InlineData("key-a", null, false)]
    [InlineData(null, "key-a", false)]
    [InlineData("", "", false)]
    public void Condition_d_only_a_rotation_proved_with_the_presented_token_s_key_is_kept(string? presentedCnfJkt, string? proofJkt, bool kept)
    {
        Assert.Equal(kept, RefreshGrace.MayRemember(presentedCnfJkt, proofJkt));
    }

    /// <summary>
    /// The entry is sealed under a key derived from the presented token, which the server never
    /// stores: under its own cache key it opens only with that token, and the stored value holds
    /// no plaintext even after Data Protection is removed.
    /// </summary>
    [Fact]
    public async Task Condition_d_an_entry_opens_only_with_the_presented_token_it_was_sealed_under()
    {
        var cache = new RecordingCache();
        var provider = new EphemeralDataProtectionProvider();
        await new RefreshGrace(cache, provider).RememberAsync("token-one", "successor", new LoginResponse { Token = "access-token-value", RefreshToken = "successor-plaintext" });
        var inner = provider.CreateProtector("ModularCA.Auth.RefreshGrace.v1").Unprotect(Convert.FromBase64String(System.Text.Encoding.UTF8.GetString(cache.LastValue!)));
        var text = System.Text.Encoding.UTF8.GetString(inner);
        Assert.DoesNotContain("successor-plaintext", text);
        Assert.DoesNotContain("access-token-value", text);

        var shared = NewCache();
        var grace = new RefreshGrace(shared, provider);
        await grace.RememberAsync("token-one", "successor", new LoginResponse { Token = "at" });
        await shared.SetStringAsync(Key("token-two"), (await shared.GetStringAsync(Key("token-one")))!);
        Assert.Null(await grace.RecallAsync("token-two", "successor"));
        Assert.Equal("at", (await grace.RecallAsync("token-one", "successor"))!.Token);
    }

    private static IDistributedCache NewCache() => new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    [Fact]
    public async Task Condition_d_the_kept_answer_is_returned_for_the_same_two_tokens_only()
    {
        var cache = NewCache();
        var grace = new RefreshGrace(cache, new EphemeralDataProtectionProvider());
        await grace.RememberAsync("presented", "successor", new LoginResponse { Token = "at", RefreshToken = "rt", IdleTimeoutMinutes = 15 });

        var answer = await grace.RecallAsync("presented", "successor");
        Assert.Equal(("at", "rt", (int?)15), (answer!.Token, answer.RefreshToken, answer.IdleTimeoutMinutes));
        Assert.Null(await grace.RecallAsync("presented", "another-successor"));
        Assert.Null(await grace.RecallAsync("another-presented", "successor"));
    }

    [Fact]
    public async Task Condition_d_an_entry_moved_to_another_token_s_key_is_refused()
    {
        var cache = NewCache();
        var grace = new RefreshGrace(cache, new EphemeralDataProtectionProvider());
        await grace.RememberAsync("other", "successor", new LoginResponse { Token = "at" });
        await cache.SetStringAsync(Key("presented"), (await cache.GetStringAsync(Key("other")))!);

        Assert.Null(await grace.RecallAsync("presented", "successor"));
        Assert.Equal("at", (await grace.RecallAsync("other", "successor"))!.Token);
    }

    [Theory]
    [InlineData("not base64 !")]
    [InlineData("AAAA")]
    public async Task Condition_d_an_entry_that_does_not_unprotect_is_no_answer(string stored)
    {
        var cache = NewCache();
        await cache.SetStringAsync(Key("presented"), stored);

        Assert.Null(await new RefreshGrace(cache, new EphemeralDataProtectionProvider()).RecallAsync("presented", "successor"));
    }

    [Fact]
    public async Task Condition_d_the_entry_is_kept_for_the_window_only()
    {
        var cache = new RecordingCache();
        await new RefreshGrace(cache, new EphemeralDataProtectionProvider()).RememberAsync("p", "s", new LoginResponse { RefreshToken = "plain-refresh-token" });

        Assert.Equal(RefreshGrace.Window, cache.LastOptions!.AbsoluteExpirationRelativeToNow);
        var kept = System.Text.Encoding.UTF8.GetString(cache.LastValue!);
        Assert.DoesNotContain("plain-refresh-token", kept);
        Assert.DoesNotContain("plain-refresh-token", System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(kept)));
    }

    [Fact]
    public async Task Waiting_for_the_winner_returns_its_answer_once_it_is_kept()
    {
        var cache = NewCache();
        var grace = new RefreshGrace(cache, new EphemeralDataProtectionProvider());
        var waiting = grace.AwaitAsync("presented", "successor", TimeSpan.FromSeconds(5));
        await Task.Delay(120);
        await grace.RememberAsync("presented", "successor", new LoginResponse { Token = "at" });

        Assert.Equal("at", (await waiting)!.Token);
    }

    [Fact]
    public async Task Waiting_gives_up_after_the_wait()
    {
        var grace = new RefreshGrace(NewCache(), new EphemeralDataProtectionProvider());
        var started = DateTime.UtcNow;

        Assert.Null(await grace.AwaitAsync("presented", "successor", TimeSpan.FromMilliseconds(200)));
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(2));
    }

    private sealed class RecordingCache : IDistributedCache
    {
        public byte[]? LastValue { get; private set; }
        public DistributedCacheEntryOptions? LastOptions { get; private set; }
        public byte[]? Get(string key) => null;
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult<byte[]?>(null);
        public void Refresh(string key) { }
        public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;
        public void Remove(string key) { }
        public Task RemoveAsync(string key, CancellationToken token = default) => Task.CompletedTask;
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) { LastValue = value; LastOptions = options; }
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        {
            Set(key, value, options);
            return Task.CompletedTask;
        }
    }
}
