using System.Collections.Concurrent;

namespace ModularCA.Core.Services;

/// <summary>
/// Counts, per enrollment token and in this process, the requests refused because their key was
/// revoked as compromised, so one token cannot be used to ask about many keys for free. The first
/// refusal costs the token nothing, so its holder can retry with a new key; each later one spends
/// a use. Entries end with their token, and the oldest are dropped past <see cref="MaxTokens"/>.
/// </summary>
public static class CompromisedKeyProbes
{
    /// <summary>The most tokens remembered at once.</summary>
    public const int MaxTokens = 10_000;

    private static readonly ConcurrentDictionary<Guid, (int Count, DateTime Until)> Refusals = new();

    /// <summary>
    /// Records a compromised-key refusal for <paramref name="tokenId"/> and returns whether it is
    /// a repeat, which spends a use of the token.
    /// </summary>
    /// <param name="tokenId">The enrollment token.</param>
    /// <param name="tokenExpiresAt">When the token expires; the count is forgotten then (a day from now when that has passed or is unset).</param>
    /// <param name="now">The current time.</param>
    public static bool RecordRefusal(Guid tokenId, DateTime tokenExpiresAt, DateTime now)
    {
        if (Refusals.Count >= MaxTokens)
        {
            foreach (var stale in Refusals.Where(r => r.Value.Until <= now).Select(r => r.Key).ToList())
                Refusals.TryRemove(stale, out _);
            if (Refusals.Count >= MaxTokens)
                foreach (var oldest in Refusals.OrderBy(r => r.Value.Until).Take(MaxTokens / 10).Select(r => r.Key).ToList())
                    Refusals.TryRemove(oldest, out _);
        }
        var until = tokenExpiresAt > now ? tokenExpiresAt : now.AddDays(1);
        var entry = Refusals.AddOrUpdate(tokenId,
            _ => (1, until),
            (_, current) => current.Until <= now ? (1, until) : (current.Count + 1, current.Until));
        return entry.Count > 1;
    }
}
