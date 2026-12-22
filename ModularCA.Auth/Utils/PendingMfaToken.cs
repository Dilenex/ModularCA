using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Auth.Services;

namespace ModularCA.Auth.Utils;

/// <summary>
/// The pending-MFA token that bridges a first factor to its second: cache key <c>mfa:{token}</c>,
/// value <c>{firstFactor}:{userId}</c>, and for a certificate first factor
/// <c>certificate:{userId}:{credentialId}</c>. The first factor is recorded so a client certificate
/// cannot be both factors: certificate completion refuses a token whose first factor was a
/// certificate. The credential is recorded so completion can check that the certificate still
/// counts; a certificate token written before it was recorded has none. A bare user id (written
/// before the factor was recorded) is read as <see cref="Password"/>.
/// <para>
/// When the first factor was passed, and a hash of the account's session-end tag as the first
/// factor read it (<see cref="SessionEndTag"/>), are kept beside the token under <see cref="IssuedKey"/>, outside the
/// <c>mfa:</c> namespace so no token string can name them, and outliving the token. A token
/// without both is not a pending sign-in: <see cref="PeekAsync"/> and <see cref="ConsumeAsync"/>
/// answer it as unknown. Completion refuses one whose account's session-end tag has changed
/// since, which every end of the account's sessions does and nothing else does, exactly and whatever the clocks say, or whose first
/// factor was passed before the account's sessions were last ended (<see cref="EndedSinceIssued"/>). The token's own value is as it was, so a node of an
/// earlier version still reads it.
/// </para>
/// <para>
/// A token is <see cref="NewToken"/>'s shape, 64 upper-case hexadecimal digits; anything else is
/// refused before the cache is touched (<see cref="IsWellFormed"/>), so a presented token can only
/// ever address its own entry.
/// </para>
/// </summary>
public static class PendingMfaToken
{
    /// <summary>First factor was a password (<c>/auth/login</c>).</summary>
    public const string Password = "password";

    /// <summary>First factor was a client certificate (<c>/auth/cert-login</c>, <c>/auth/mtls/login-redirect</c>).</summary>
    public const string Certificate = "certificate";

    /// <summary>
    /// The longest a pending-MFA token lives. The sign-in paths clamp the policy's
    /// <c>MfaSessionTtlSeconds</c> to 900 seconds; <see cref="StoreAsync"/> holds every token to
    /// this ceiling as well, so a consume claim of this lifetime outlives any token it guards.
    /// </summary>
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromMinutes(15);

    /// <summary>
    /// A pending-MFA token's owner, the factor that minted it, for a certificate the credential it
    /// signed in with when recorded, when its first factor was passed and the hash of the account's
    /// session-end tag then (<see cref="HashEndTag"/>; both null on an entry parsed from the token's
    /// value alone).
    /// </summary>
    public readonly record struct Entry(Guid UserId, string FirstFactor, Guid? CredentialId = null, DateTime? IssuedAt = null, string? EndTagHash = null)
    {
        /// <summary>True when the first factor was a client certificate.</summary>
        public bool IsCertificateFirst => FirstFactor == Certificate;
    }

    /// <summary>How much longer than its token the issue time is kept, so it is never gone while the token is not.</summary>
    public static readonly TimeSpan IssuedMargin = TimeSpan.FromMinutes(1);

    /// <summary>The length of a token from <see cref="NewToken"/>: 32 random bytes in hexadecimal.</summary>
    public const int TokenLength = 64;

    /// <summary>A new pending-MFA token: 32 random bytes as 64 upper-case hexadecimal digits.</summary>
    public static string NewToken() => Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(TokenLength / 2));

    /// <summary>
    /// Whether <paramref name="token"/> has the shape <see cref="NewToken"/> mints: exactly
    /// <see cref="TokenLength"/> characters, each 0-9 or A-F. Every read refuses any other string
    /// before it touches the cache.
    /// </summary>
    /// <param name="token">The token a client presented.</param>
    public static bool IsWellFormed(string? token)
    {
        if (token is null || token.Length != TokenLength) return false;
        foreach (var c in token)
            if (!(c is >= '0' and <= '9' or >= 'A' and <= 'F')) return false;
        return true;
    }

    /// <summary>The cache key for a pending-MFA token.</summary>
    public static string Key(string token) => $"mfa:{token}";

    /// <summary>
    /// The cache key under which when a pending-MFA token's first factor was passed is kept, as a
    /// round-trip UTC time, with the hash of the account's session-end tag after a <c>|</c>. It is outside the
    /// <c>mfa:</c> namespace of <see cref="Key"/>, so no token can address it.
    /// </summary>
    public static string IssuedKey(string token) => $"mfa-issued:{token}";

    /// <summary>A hash of an account's session-end tag, as a pending sign-in records it: SHA-256, upper-case hexadecimal.</summary>
    /// <param name="sessionEndTag">The account's session-end tag (<see cref="SessionEndTag.Of"/>).</param>
    public static string HashEndTag(string? sessionEndTag)
        => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sessionEndTag ?? string.Empty)));

    /// <summary>
    /// Whether the account's sessions were ended after <paramref name="entry"/>'s first factor was
    /// passed, so completing it would open a session the end was meant to close. First and exact:
    /// the account's session-end tag, reloaded at completion, differs from the one the first factor
    /// read. Then by time: the account's sessions-not-valid-before instant, as
    /// <see cref="ModularCA.Core.Helpers.UserSessionTermination.InForce"/> applies it, is later than
    /// the issue time. A token with no issue time or tag is refused too. Completion answers a
    /// refusal as an expired pending sign-in.
    /// </summary>
    /// <param name="entry">The pending-MFA token.</param>
    /// <param name="sessionEndTag">The account's session-end tag, reloaded at completion.</param>
    /// <param name="sessionsNotValidBefore">The account's sessions-not-valid-before instant, or null.</param>
    /// <param name="nowUtc">This node's clock.</param>
    public static bool EndedSinceIssued(Entry entry, string? sessionEndTag, DateTime? sessionsNotValidBefore, DateTime nowUtc)
        => entry.IssuedAt is not DateTime issued
           || entry.EndTagHash is not string endTagHash
           || !string.Equals(endTagHash, HashEndTag(sessionEndTag), StringComparison.Ordinal)
           || (ModularCA.Core.Helpers.UserSessionTermination.InForce(sessionsNotValidBefore, nowUtc) is DateTime notBefore && issued < notBefore);

    /// <summary>
    /// The <see cref="IReplayGuard"/> key that marks a pending-MFA token as consumed. The guard's
    /// keys are apart from the cache's, and a well-formed token has no colon, so no token addresses
    /// another's claim.
    /// </summary>
    public static string ConsumedKey(string token) => $"mfa:consumed:{token}";

    /// <summary>Encodes a cache value recording the user, the first factor and, for a certificate, its credential.</summary>
    public static string Encode(Guid userId, string firstFactor, Guid? credentialId = null)
        => credentialId is Guid id && firstFactor == Certificate ? $"{firstFactor}:{userId}:{id}" : $"{firstFactor}:{userId}";

    /// <summary>
    /// Stores a pending-MFA token for <paramref name="userId"/> minted by
    /// <paramref name="firstFactor"/>, for <paramref name="ttl"/> but never longer than
    /// <see cref="MaxLifetime"/>. A certificate first factor passes <paramref name="credentialId"/>,
    /// the credential it signed in with. When the first factor was passed,
    /// <paramref name="firstFactorAt"/> (read before its check), and the hash of
    /// <paramref name="sessionEndTag"/>, the account's session-end tag as the first factor read it, are kept
    /// beside it under <see cref="IssuedKey"/>, written first and kept <see cref="IssuedMargin"/> longer.
    /// </summary>
    /// <exception cref="ArgumentException">The token is not <see cref="NewToken"/>'s shape.</exception>
    public static async Task StoreAsync(IDistributedCache cache, string token, Guid userId, string firstFactor, TimeSpan ttl, string? sessionEndTag,
        Guid? credentialId = null, DateTime? firstFactorAt = null)
    {
        if (!IsWellFormed(token))
            throw new ArgumentException("A pending-MFA token is minted by NewToken.", nameof(token));
        var lifetime = ttl < MaxLifetime ? ttl : MaxLifetime;
        var issuedAt = (firstFactorAt ?? DateTime.UtcNow).ToUniversalTime();
        await cache.SetStringAsync(IssuedKey(token), issuedAt.ToString("O", System.Globalization.CultureInfo.InvariantCulture) + "|" + HashEndTag(sessionEndTag),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = lifetime + IssuedMargin });
        await cache.SetStringAsync(Key(token), Encode(userId, firstFactor, credentialId),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = lifetime });
    }

    /// <summary>When <paramref name="token"/>'s first factor was passed and the hash of the account's session-end tag then, or null when either was not kept or cannot be read.</summary>
    private static async Task<(DateTime At, string EndTagHash)?> IssuedAsync(IDistributedCache cache, string token, CancellationToken ct = default)
    {
        var value = await cache.GetStringAsync(IssuedKey(token), ct);
        var bar = value?.IndexOf('|') ?? -1;
        if (bar <= 0 || bar == value!.Length - 1) return null;
        return DateTime.TryParse(value[..bar], System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind, out var at) ? (at.ToUniversalTime(), value[(bar + 1)..]) : null;
    }

    /// <summary>
    /// Parses a cached value. A bare user id is a legacy entry and means <see cref="Password"/>; a
    /// certificate entry with no credential is one written before the credential was recorded; an
    /// unknown factor or malformed value is rejected.
    /// </summary>
    public static bool TryParse(string? value, out Entry entry)
    {
        entry = default;
        if (string.IsNullOrEmpty(value)) return false;
        if (Guid.TryParse(value, out var legacy))
        {
            entry = new Entry(legacy, Password);
            return true;
        }
        var sep = value.IndexOf(':');
        if (sep <= 0) return false;
        var factor = value[..sep];
        if (factor != Password && factor != Certificate) return false;
        var rest = value[(sep + 1)..];
        Guid? credentialId = null;
        var second = rest.IndexOf(':');
        if (second >= 0)
        {
            if (factor != Certificate || !Guid.TryParse(rest[(second + 1)..], out var credential)) return false;
            credentialId = credential;
            rest = rest[..second];
        }
        if (!Guid.TryParse(rest, out var userId)) return false;
        entry = new Entry(userId, factor, credentialId);
        return true;
    }

    /// <summary>
    /// Reads a pending-MFA token, with when its first factor was passed and the session-end tag hash then,
    /// without consuming it. Null for a malformed token (before the cache is read), an unknown one,
    /// or one without its issue time and tag hash.
    /// </summary>
    public static async Task<Entry?> PeekAsync(IDistributedCache cache, string token)
    {
        if (!IsWellFormed(token)) return null;
        if (!TryParse(await cache.GetStringAsync(Key(token)), out var entry)) return null;
        return await IssuedAsync(cache, token) is { } issued ? entry with { IssuedAt = issued.At, EndTagHash = issued.EndTagHash } : null;
    }

    /// <summary>
    /// Reads and removes a pending-MFA token. Of any number of concurrent consumes of one token, on
    /// one node or across nodes sharing the cache, exactly one returns the entry: the consume is
    /// decided by an atomic claim through <paramref name="replayGuard"/> (Redis <c>SET NX</c> when
    /// Redis is configured), not by the cache read, which every concurrent caller can pass.
    /// </summary>
    /// <remarks>
    /// A malformed token is refused before the cache is read. The cache is read first so a token
    /// that does not exist, or has no issue time, makes no claim; an unauthenticated caller cannot
    /// fill the guard with made-up tokens. The claim lives for
    /// <see cref="MaxLifetime"/>, as long as any token can, so a consumed token can never be
    /// consumed again even if its removal from the cache were lost.
    /// </remarks>
    /// <param name="cache">The cache holding the token.</param>
    /// <param name="replayGuard">The atomic single-use claim.</param>
    /// <param name="token">The pending-MFA token the client presented.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The token's entry, with when its first factor was passed, for the one caller that consumed it; null otherwise, or when it is malformed, unknown or has no issue time.</returns>
    public static async Task<Entry?> ConsumeAsync(IDistributedCache cache, IReplayGuard replayGuard, string token, CancellationToken ct = default)
    {
        if (!IsWellFormed(token)) return null;
        var value = await cache.GetStringAsync(Key(token), ct);
        if (value == null) return null;
        if (await IssuedAsync(cache, token, ct) is not { } issued) return null;
        if (!await replayGuard.TryClaimAsync(ConsumedKey(token), MaxLifetime, ct)) return null;
        await cache.RemoveAsync(Key(token), ct);
        await cache.RemoveAsync(IssuedKey(token), ct);
        return TryParse(value, out var entry) ? entry with { IssuedAt = issued.At, EndTagHash = issued.EndTagHash } : null;
    }
}
