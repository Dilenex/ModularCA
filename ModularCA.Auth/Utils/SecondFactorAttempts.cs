using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Auth.Services;

namespace ModularCA.Auth.Utils;

/// <summary>
/// The per-account limit on second-factor attempts at sign-in (an authenticator app code, a security
/// key assertion). Each attempt takes one of <c>limit</c> numbered slots through
/// <see cref="IReplayGuard.TryClaimAsync"/> before the factor is checked, so concurrent attempts,
/// on one node or across nodes, can never take more than the limit. A slot runs out by itself after
/// the window; nothing removes it early, and a fresh <c>/auth/login</c> does not hand out new ones.
/// A verified factor starts a new generation of slots (<see cref="ResetAsync"/>), so a user who
/// mistyped a code is not held to the earlier attempts.
/// </summary>
public static class SecondFactorAttempts
{
    /// <summary>
    /// Takes one attempt of <paramref name="kind"/> for <paramref name="userId"/>. Returns false when
    /// all <paramref name="limit"/> attempts of the current window are taken.
    /// </summary>
    /// <param name="cache">Holds the current generation of slots.</param>
    /// <param name="guard">The atomic claim that takes a slot.</param>
    /// <param name="kind">The factor, for example <c>totp</c>; each has its own slots.</param>
    /// <param name="userId">The account signing in.</param>
    /// <param name="limit">How many attempts the window allows.</param>
    /// <param name="window">How long a taken attempt counts.</param>
    /// <param name="ct">Cancellation.</param>
    public static async Task<bool> TryTakeAsync(IDistributedCache cache, IReplayGuard guard, string kind, Guid userId,
        int limit, TimeSpan window, CancellationToken ct = default)
    {
        var generation = await cache.GetStringAsync(GenerationKey(kind, userId), ct) ?? "0";
        for (var slot = 1; slot <= limit; slot++)
        {
            if (await guard.TryClaimAsync($"mfa-attempt:{kind}:{userId}:{generation}:{slot}", window, ct))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Starts a new generation of slots after <paramref name="userId"/> verified a factor of
    /// <paramref name="kind"/>. The generation outlives the window, so the earlier slots run out first.
    /// </summary>
    /// <param name="cache">Holds the current generation of slots.</param>
    /// <param name="kind">The factor.</param>
    /// <param name="userId">The account.</param>
    /// <param name="window">How long a taken attempt counts.</param>
    /// <param name="ct">Cancellation.</param>
    public static Task ResetAsync(IDistributedCache cache, string kind, Guid userId, TimeSpan window, CancellationToken ct = default)
        => cache.SetStringAsync(GenerationKey(kind, userId), Guid.NewGuid().ToString("N"),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = window + window }, ct);

    private static string GenerationKey(string kind, Guid userId) => $"mfa-attempt-gen:{kind}:{userId}";
}
