using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Auth.Models;
using ModularCA.Shared.Entities;

namespace ModularCA.Auth.Services;

/// <summary>
/// The second chance on refresh: a client whose answer to a refresh was lost (a dropped
/// connection, a timeout, two tabs sending the same token at once) and that presents the same
/// refresh token again gets the same answer again, the same successor and the same access token,
/// instead of having every session of the account ended as reuse. Nothing new is minted and
/// nothing is written.
/// <para>
/// It applies only when ALL of these hold; otherwise the refresh takes the reuse path as before:
/// (a) the presented token is revoked with <see cref="RefreshTokenEntity.ReplacedByToken"/> set,
/// at most <see cref="Window"/> ago (<see cref="Applies"/>);
/// (b) the request's DPoP proof is from the key the presented token is bound to, and it is bound
/// to one (<see cref="Applies"/>);
/// (c) the successor is still live and unused: not revoked, not replaced, not expired
/// (<see cref="SuccessorUnused"/>), and bound to that same key (<see cref="SuccessorBoundTo"/>);
/// (d) the answer is in the cache: written only by the request that rotated the token, after the
/// rotation was committed, and only when that rotation's proof was from the presented token's
/// key (<see cref="MayRemember"/>); sealed with a key derived from the presented refresh token,
/// which the server does not store, and then with Data Protection; kept for <see cref="Window"/>
/// (<see cref="RememberAsync"/>, <see cref="RecallAsync"/>).
/// A party with the refresh token but not the key, an unbound session, a rotation by another key
/// (observe mode), a repeat after the window, or one after the successor was used still ends
/// every session.
/// </para>
/// </summary>
public sealed class RefreshGrace
{
    /// <summary>How long after the rotation the same token may be presented again.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(30);

    /// <summary>How long a request that lost a concurrent rotation waits for the winner's answer to be cached.</summary>
    public static readonly TimeSpan WaitForWinner = TimeSpan.FromMilliseconds(500);

    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(50);
    private const string Purpose = "ModularCA.Auth.RefreshGrace.v1";
    private static readonly byte[] EntryKeyLabel = Encoding.UTF8.GetBytes("ModularCA.Auth.RefreshGrace.v1 entry key");
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly IDistributedCache _cache;
    private readonly IDataProtector _protector;

    /// <summary>Builds the store over the distributed cache and the instance's Data Protection key ring.</summary>
    public RefreshGrace(IDistributedCache cache, IDataProtectionProvider dataProtection)
    {
        _cache = cache;
        _protector = dataProtection.CreateProtector(Purpose);
    }

    private sealed record Entry(string Presented, string Successor, LoginResponse Response);

    private static string Key(string presentedHash) => $"refresh-grace:{presentedHash}";

    private static byte[] EntryKey(string presentedPlaintext) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(presentedPlaintext), 32, info: EntryKeyLabel);

    /// <summary>
    /// Conditions (a) and (b): <paramref name="presented"/> was replaced by a rotation at most
    /// <see cref="Window"/> before <paramref name="nowUtc"/>, and <paramref name="proofJkt"/>, the
    /// thumbprint of the request's validated DPoP proof, equals its non-empty binding.
    /// </summary>
    public static bool Applies(RefreshTokenEntity presented, string? proofJkt, DateTime nowUtc) =>
        presented.IsRevoked
        && presented.ReplacedByToken != null
        && presented.RevokedAt is DateTime revokedAt
        && nowUtc - revokedAt <= Window
        && !string.IsNullOrEmpty(presented.CnfJkt)
        && proofJkt != null
        && string.Equals(proofJkt, presented.CnfJkt, StringComparison.Ordinal);

    /// <summary>
    /// Condition (c), liveness: <paramref name="successor"/> exists, is not revoked, has not been
    /// replaced and has not expired at <paramref name="nowUtc"/>.
    /// </summary>
    public static bool SuccessorUnused(RefreshTokenEntity? successor, DateTime nowUtc) =>
        successor != null
        && !successor.IsRevoked
        && successor.ReplacedByToken == null
        && successor.ExpiresAt > nowUtc;

    /// <summary>
    /// Condition (c), binding: <paramref name="successor"/> is bound to the key that made the
    /// request's proof (<paramref name="proofJkt"/>), so an answer minted for another key (a
    /// rotation in observe mode by whoever copied the token) is never handed out.
    /// </summary>
    public static bool SuccessorBoundTo(RefreshTokenEntity? successor, string? proofJkt) =>
        successor != null
        && !string.IsNullOrEmpty(successor.CnfJkt)
        && proofJkt != null
        && string.Equals(successor.CnfJkt, proofJkt, StringComparison.Ordinal);

    /// <summary>
    /// Whether the answer of a rotation may be kept at all: the rotating request's proof
    /// (<paramref name="proofJkt"/>) was from the key the presented token is bound to
    /// (<paramref name="presentedCnfJkt"/>, not empty).
    /// </summary>
    public static bool MayRemember(string? presentedCnfJkt, string? proofJkt) =>
        !string.IsNullOrEmpty(presentedCnfJkt)
        && proofJkt != null
        && string.Equals(presentedCnfJkt, proofJkt, StringComparison.Ordinal);

    /// <summary>
    /// Keeps <paramref name="response"/>, the answer to the rotation of the token
    /// <paramref name="presentedPlaintext"/> into the one hashed as <paramref name="successorHash"/>,
    /// for <see cref="Window"/>, under the presented token's hash. The entry is sealed with
    /// AES-GCM under a key derived from the presented token (HKDF-SHA256), then with Data
    /// Protection. Called by the winner only, after the rotation was committed.
    /// </summary>
    public Task RememberAsync(string presentedPlaintext, string successorHash, LoginResponse response, CancellationToken ct = default)
    {
        var presentedHash = JwtTokenService.HashRefreshToken(presentedPlaintext);
        var json = JsonSerializer.SerializeToUtf8Bytes(new Entry(presentedHash, successorHash, response));
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var sealedEntry = new byte[NonceSize + TagSize + json.Length];
        var key = EntryKey(presentedPlaintext);
        try
        {
            using var aes = new AesGcm(key, TagSize);
            nonce.CopyTo(sealedEntry, 0);
            aes.Encrypt(nonce, json, sealedEntry.AsSpan(NonceSize + TagSize), sealedEntry.AsSpan(NonceSize, TagSize), Encoding.UTF8.GetBytes(presentedHash));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(json);
        }
        var value = Convert.ToBase64String(_protector.Protect(sealedEntry));
        return _cache.SetStringAsync(Key(presentedHash), value,
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = Window }, ct);
    }

    /// <summary>
    /// The answer kept when the token <paramref name="presentedPlaintext"/> rotated into the one
    /// hashed as <paramref name="successorHash"/>, or null when there is none, it cannot be opened
    /// (another key ring, another presented token, tampering), or it names other tokens. A cache
    /// failure is thrown to the caller.
    /// </summary>
    public async Task<LoginResponse?> RecallAsync(string presentedPlaintext, string successorHash, CancellationToken ct = default)
    {
        var presentedHash = JwtTokenService.HashRefreshToken(presentedPlaintext);
        var value = await _cache.GetStringAsync(Key(presentedHash), ct);
        if (string.IsNullOrEmpty(value)) return null;
        byte[]? key = null;
        try
        {
            var sealedEntry = _protector.Unprotect(Convert.FromBase64String(value));
            if (sealedEntry.Length < NonceSize + TagSize) return null;
            var json = new byte[sealedEntry.Length - NonceSize - TagSize];
            key = EntryKey(presentedPlaintext);
            using (var aes = new AesGcm(key, TagSize))
                aes.Decrypt(sealedEntry.AsSpan(0, NonceSize), sealedEntry.AsSpan(NonceSize + TagSize),
                    sealedEntry.AsSpan(NonceSize, TagSize), json, Encoding.UTF8.GetBytes(presentedHash));
            var entry = JsonSerializer.Deserialize<Entry>(json);
            return entry != null
                && string.Equals(entry.Presented, presentedHash, StringComparison.Ordinal)
                && string.Equals(entry.Successor, successorHash, StringComparison.Ordinal)
                ? entry.Response
                : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or CryptographicException)
        {
            return null;
        }
        finally
        {
            if (key != null) CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// <see cref="RecallAsync"/>, asked again until it answers or <paramref name="wait"/> has passed:
    /// the winner of a concurrent rotation caches its answer just after it commits.
    /// </summary>
    public async Task<LoginResponse?> AwaitAsync(string presentedPlaintext, string successorHash, TimeSpan wait, CancellationToken ct = default)
    {
        var until = DateTime.UtcNow + wait;
        while (true)
        {
            if (await RecallAsync(presentedPlaintext, successorHash, ct) is { } response) return response;
            if (DateTime.UtcNow >= until) return null;
            await Task.Delay(PollInterval, ct);
        }
    }
}
