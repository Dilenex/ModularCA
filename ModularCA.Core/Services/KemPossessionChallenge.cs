using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;

namespace ModularCA.Core.Services;

/// <summary>A challenge encapsulated to a holder's ML-KEM key: what the challenge endpoint answers.</summary>
/// <param name="Token">The opaque token to send back with the proof, exactly as given (base64url).</param>
/// <param name="Ciphertext">The ML-KEM ciphertext to decapsulate.</param>
/// <param name="Algorithm">The key's parameter set (<c>ML-KEM-768</c>).</param>
/// <param name="ExpiresAt">When the token stops being accepted.</param>
public sealed record KemChallengeIssued(string Token, byte[] Ciphertext, string Algorithm, DateTimeOffset ExpiresAt);

/// <summary>A token and proof that held up: the challenge's random id, which spends it once.</summary>
/// <param name="ChallengeId">The token's random id, the single-use key.</param>
/// <param name="ExpiresAt">When the token stops being accepted.</param>
public sealed record KemChallengeAccepted(Guid ChallengeId, DateTimeOffset ExpiresAt);

/// <summary>
/// Proof of possession for an ML-KEM key the holder made (a product-specific challenge; no
/// standard defines one outside CMP). The server encapsulates to the key and hands back the
/// ciphertext with a token; the holder decapsulates and answers
/// <c>HMAC-SHA-256(key: shared secret, message: the token's ASCII bytes exactly as returned)</c>.
/// The token is an ASP.NET Data Protection blob under <see cref="ProtectorPurpose"/> holding the
/// shared secret, the SHA-256 of the key's SubjectPublicKeyInfo DER, the account's id, a random id
/// and an expiry <see cref="Lifetime"/> ahead, so no table is kept. Single use is the caller's: it
/// claims <see cref="KemChallengeAccepted.ChallengeId"/> through an atomic replay guard
/// (<see cref="ClaimKey"/>, for <see cref="ClaimLifetime"/>) before the request row is written.
/// Nothing secret is logged.
/// </summary>
public sealed class KemPossessionChallenge
{
    /// <summary>Data Protection purpose of the token. Changing it voids every outstanding challenge.</summary>
    public const string ProtectorPurpose = "ModularCA.CertificateRequests.KemChallenge.v1";

    /// <summary>How long a challenge is accepted after it is issued.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    /// <summary>How long a spent challenge is remembered: past its expiry, with a minute for clock skew between nodes.</summary>
    public static readonly TimeSpan ClaimLifetime = Lifetime + TimeSpan.FromMinutes(1);

    /// <summary>The longest encoded public key the endpoints read (a PEM ML-KEM-1024 key is about 2,200 characters).</summary>
    public const int MaxEncodedKeyLength = 8192;

    /// <summary>The longest token the endpoint reads; a real one is about 250 characters.</summary>
    public const int MaxTokenLength = 1024;

    /// <summary>What a token, proof or key that does not hold up is refused with, the reason following.</summary>
    public const string RefusalPrefix = "The ML-KEM challenge was not accepted: ";

    private const byte Version = 1;
    private const int PayloadLength = 1 + 16 + 16 + 32 + 8 + MlKem.SharedSecretLength;

    private readonly IDataProtector _protector;
    private readonly TimeProvider _time;
    private readonly ILogger<KemPossessionChallenge> _logger;

    /// <summary>Creates the challenge issuer over this node's Data Protection ring.</summary>
    /// <param name="dataProtection">The Data Protection provider the token is protected with.</param>
    /// <param name="logger">Where refusals are logged, with the account and the reason only.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    public KemPossessionChallenge(IDataProtectionProvider dataProtection, ILogger<KemPossessionChallenge>? logger = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(dataProtection);
        _protector = dataProtection.CreateProtector(ProtectorPurpose);
        _logger = logger ?? NullLogger<KemPossessionChallenge>.Instance;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>The replay-guard key that spends the challenge <paramref name="challengeId"/>.</summary>
    public static string ClaimKey(Guid challengeId) => $"kem-challenge:used:{challengeId:N}";

    /// <summary>
    /// Reads a SubjectPublicKeyInfo given as PEM (<c>-----BEGIN PUBLIC KEY-----</c>) or as base64
    /// DER, and returns the ML-KEM key with its DER re-encoded canonically. The key is decoded by
    /// <see cref="KeyCodec"/>, so the FIPS 203 input check runs (a coefficient at or above q, or a
    /// wrong length, is refused).
    /// </summary>
    /// <exception cref="InvalidRequestException">Not a SubjectPublicKeyInfo, not ML-KEM, or a key that fails the FIPS 203 check.</exception>
    public static (MLKemPublicKeyParameters Key, byte[] SubjectPublicKeyInfoDer) ReadKey(string? encoded)
    {
        if (string.IsNullOrWhiteSpace(encoded))
            throw new InvalidRequestException("subjectPublicKeyInfo is required: the ML-KEM public key, as PEM or base64 DER.", ErrorCodes.CsrUnreadable);
        if (encoded.Length > MaxEncodedKeyLength)
            throw new InvalidRequestException($"subjectPublicKeyInfo is longer than {MaxEncodedKeyLength} characters; an ML-KEM public key is far shorter.", ErrorCodes.CsrUnreadable);

        byte[] der;
        SubjectPublicKeyInfo info;
        try
        {
            der = Convert.FromBase64String(StripPem(encoded));
            info = SubjectPublicKeyInfo.GetInstance(Asn1Object.FromByteArray(der));
        }
        catch (Exception)
        {
            throw new InvalidRequestException(
                "subjectPublicKeyInfo is not a SubjectPublicKeyInfo: give the public key as PEM (-----BEGIN PUBLIC KEY-----) or as base64 DER.",
                ErrorCodes.CsrUnreadable);
        }

        var algorithm = MlKem.NameOfOid(info.Algorithm.Algorithm.Id);
        if (algorithm == null)
            throw new InvalidRequestException(
                $"Only an ML-KEM public key (ML-KEM-512, ML-KEM-768 or ML-KEM-1024) is proven with this challenge; this key's algorithm is {info.Algorithm.Algorithm.Id}. A key that can sign is requested with a CSR.",
                ErrorCodes.RequestInvalid);
        if (info.Algorithm.Parameters != null)
            throw new InvalidRequestException(
                $"An {algorithm} SubjectPublicKeyInfo has no algorithm parameters (RFC 9935); this one has them.", ErrorCodes.CsrUnreadable);

        MLKemPublicKeyParameters key;
        try
        {
            key = (MLKemPublicKeyParameters)KeyCodec.PublicKey(der);
        }
        catch (Exception)
        {
            throw new InvalidRequestException(
                $"The {algorithm} public key fails the FIPS 203 input check: it has the wrong length or a coefficient that is not below q (3329).",
                ErrorCodes.CsrUnreadable);
        }
        return (key, KeyCodec.SubjectPublicKeyInfoOf(key).GetDerEncoded());
    }

    /// <summary>
    /// Encapsulates to <paramref name="key"/> and seals the shared secret into a token bound to
    /// the key and to <paramref name="userId"/>.
    /// </summary>
    /// <param name="key">The holder's ML-KEM public key.</param>
    /// <param name="subjectPublicKeyInfoDer">Its canonical DER, as <see cref="ReadKey"/> returns it.</param>
    /// <param name="userId">The account the challenge is for.</param>
    public KemChallengeIssued Issue(MLKemPublicKeyParameters key, byte[] subjectPublicKeyInfoDer, Guid userId)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(subjectPublicKeyInfoDer);
        var (ciphertext, secret) = MlKem.Encapsulate(key);
        var expiresAt = _time.GetUtcNow() + Lifetime;
        var payload = new byte[PayloadLength];
        try
        {
            payload[0] = Version;
            Guid.NewGuid().TryWriteBytes(payload.AsSpan(1, 16));
            userId.TryWriteBytes(payload.AsSpan(17, 16));
            SHA256.HashData(subjectPublicKeyInfoDer, payload.AsSpan(33, 32));
            BinaryPrimitives.WriteInt64BigEndian(payload.AsSpan(65, 8), expiresAt.ToUnixTimeMilliseconds());
            secret.CopyTo(payload.AsSpan(73));
            var token = Base64UrlEncode(_protector.Protect(payload));
            return new KemChallengeIssued(token, ciphertext, MlKem.NameOf(key), DateTimeOffset.FromUnixTimeMilliseconds(expiresAt.ToUnixTimeMilliseconds()));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>
    /// Opens <paramref name="token"/> and checks it was issued by this instance to
    /// <paramref name="userId"/> for the key <paramref name="subjectPublicKeyInfoDer"/>, that it has
    /// not expired, and that <paramref name="proof"/> is the HMAC of the token under its shared
    /// secret, compared in constant time. It does not spend the token: the caller claims
    /// <see cref="KemChallengeAccepted.ChallengeId"/> once the request is otherwise acceptable.
    /// </summary>
    /// <param name="token">The token, as the challenge endpoint returned it.</param>
    /// <param name="subjectPublicKeyInfoDer">The canonical DER of the key the request names.</param>
    /// <param name="userId">The account submitting.</param>
    /// <param name="proof">The HMAC-SHA-256, as 64 hexadecimal characters or base64.</param>
    /// <exception cref="InvalidRequestException">Any check fails; the message says which, and nothing secret.</exception>
    public KemChallengeAccepted Check(string? token, byte[] subjectPublicKeyInfoDer, Guid userId, string? proof)
    {
        ArgumentNullException.ThrowIfNull(subjectPublicKeyInfoDer);
        if (string.IsNullOrWhiteSpace(token) || token.Length > MaxTokenLength)
            throw Refuse(userId, "no_token", "token is missing or too long; send the token the challenge endpoint returned.");
        var presented = ReadProof(proof) ?? throw Refuse(userId, "proof_format",
            "proof must be the HMAC-SHA-256 as 64 hexadecimal characters (or 32 bytes in base64).");

        byte[] payload;
        try
        {
            payload = _protector.Unprotect(Base64UrlDecode(token));
        }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            throw Refuse(userId, "token_unreadable", "the token is not one this instance issued, or it was altered.");
        }

        var secret = new byte[MlKem.SharedSecretLength];
        var expected = new byte[32];
        try
        {
            if (payload.Length != PayloadLength || payload[0] != Version)
                throw Refuse(userId, "token_unreadable", "the token is not one this instance issued, or it was altered.");
            var challengeId = new Guid(payload.AsSpan(1, 16));
            var owner = new Guid(payload.AsSpan(17, 16));
            var expiresAt = DateTimeOffset.FromUnixTimeMilliseconds(BinaryPrimitives.ReadInt64BigEndian(payload.AsSpan(65, 8)));
            payload.AsSpan(73, MlKem.SharedSecretLength).CopyTo(secret);

            if (owner != userId)
                throw Refuse(userId, "other_account", "the token was issued to another account.");
            if (_time.GetUtcNow() >= expiresAt)
                throw Refuse(userId, "expired", $"the token expired at {expiresAt:yyyy-MM-dd HH:mm:ss} UTC; ask for a new challenge.");
            Span<byte> keyHash = stackalloc byte[32];
            SHA256.HashData(subjectPublicKeyInfoDer, keyHash);
            if (!CryptographicOperations.FixedTimeEquals(keyHash, payload.AsSpan(33, 32)))
                throw Refuse(userId, "other_key", "the token was issued for a different public key than the one this request names.");

            HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(token), expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, presented))
                throw Refuse(userId, "wrong_proof",
                    "the proof does not match. Decapsulate the challenge ciphertext with the private key, then compute HMAC-SHA-256 with the shared secret as the key over the token exactly as returned.");
            return new KemChallengeAccepted(challengeId, expiresAt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    /// <summary>
    /// The proof a holder computes: HMAC-SHA-256 keyed with the shared secret over the token's
    /// ASCII bytes, as lower-case hexadecimal. What <c>openssl dgst -sha256 -mac HMAC</c> prints.
    /// </summary>
    public static string ProofOf(byte[] sharedSecret, string token)
        => Convert.ToHexStringLower(HMACSHA256.HashData(sharedSecret, Encoding.ASCII.GetBytes(token)));

    /// <summary>The 32 bytes of a proof given as 64 hexadecimal characters or as base64; null for anything else.</summary>
    private static byte[]? ReadProof(string? proof)
    {
        var text = proof?.Trim();
        if (string.IsNullOrEmpty(text) || text.Length > 128)
            return null;
        try
        {
            var bytes = text.Length == 64 ? Convert.FromHexString(text) : Convert.FromBase64String(text);
            return bytes.Length == 32 ? bytes : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>Logs a refusal with the account and a reason code, never the token or proof, and returns the 400 to throw.</summary>
    private InvalidRequestException Refuse(Guid userId, string reason, string sentence)
    {
        _logger.LogInformation("ML-KEM possession challenge refused for user {UserId}: {Reason}", userId, reason);
        return new InvalidRequestException(RefusalPrefix + sentence, ErrorCodes.KemChallengeFailed);
    }

    private static string StripPem(string text)
    {
        var body = text.Trim();
        if (body.StartsWith("-----BEGIN", StringComparison.Ordinal))
        {
            var lines = body.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith("-----", StringComparison.Ordinal));
            return string.Concat(lines);
        }
        return string.Concat(body.Where(c => !char.IsWhiteSpace(c)));
    }

    private static string Base64UrlEncode(byte[] bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string text)
    {
        var s = text.Trim().Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String((s.Length % 4) switch { 2 => s + "==", 3 => s + "=", _ => s });
    }
}
