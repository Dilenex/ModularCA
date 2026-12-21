using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;

namespace ModularCA.Auth.Services;

/// <summary>
/// Validates DPoP-style proof-of-possession JWTs (RFC 9449, scoped to refresh/token-issuing
/// endpoints). The client holds a non-extractable WebCrypto ECDSA P-256 key and signs a short-lived
/// proof per request; the server verifies it and returns the key's JWK SHA-256 thumbprint (RFC 7638),
/// which refresh tokens are bound to. A stolen refresh token is then useless without the private key,
/// which cannot be exfiltrated from the browser. Cross-platform: pure web-crypto + .NET ECDsa, no TPM.
/// </summary>
public interface IDpopProofService
{
    /// <summary>
    /// Reads and validates the <c>DPoP</c> header on the current request. Returns the bound key's
    /// JWK thumbprint when the proof is valid (correct signature, method/path, fresh, non-replayed),
    /// or null when no proof is present or it fails validation. Never throws.
    /// </summary>
    Task<string?> GetValidatedJktAsync(HttpContext context, CancellationToken ct = default);

    /// <summary>
    /// The same validation as <see cref="GetValidatedJktAsync"/>, accepting exactly the same proofs,
    /// and also saying why a proof was not accepted, for the audit log and the server log only.
    /// Validates once: the proof's jti is claimed here as there. An implementation that does not
    /// override this tells only an absent header from a proof it refused.
    /// </summary>
    async Task<DpopProofResult> ValidateAsync(HttpContext context, CancellationToken ct = default)
    {
        var jkt = await GetValidatedJktAsync(context, ct);
        if (jkt != null) return DpopProofResult.Valid(jkt);
        return string.IsNullOrWhiteSpace(context.Request.Headers["DPoP"].FirstOrDefault())
            ? DpopProofResult.Refused(DpopProofFailure.Absent)
            : DpopProofResult.Refused(DpopProofFailure.Invalid);
    }
}

/// <summary>Why a <c>DPoP</c> proof was not accepted. Never sent to the client.</summary>
public enum DpopProofFailure
{
    /// <summary>The proof was accepted.</summary>
    None,
    /// <summary>The request carried no <c>DPoP</c> header.</summary>
    Absent,
    /// <summary>Refused for a reason the validator did not report.</summary>
    Invalid,
    /// <summary>Not a well-formed ES256 <c>dpop+jwt</c> with a P-256 key, <c>htu</c>, <c>iat</c> and <c>jti</c>.</summary>
    Malformed,
    /// <summary>Its <c>htm</c> is not the request's method.</summary>
    WrongMethod,
    /// <summary>Its <c>htu</c> is not the request's address.</summary>
    WrongAddress,
    /// <summary>Its <c>iat</c> is older than the proof's acceptance window.</summary>
    TooOld,
    /// <summary>Its <c>iat</c> is further ahead of the server's clock than the skew allowance.</summary>
    DatedAhead,
    /// <summary>Its <c>jti</c> was already used.</summary>
    JtiReused,
    /// <summary>Its signature does not verify with the key it carries.</summary>
    BadSignature,
}

/// <summary>
/// The outcome of a <c>DPoP</c> proof check: the key's thumbprint when the proof was accepted,
/// otherwise why it was not.
/// </summary>
/// <param name="Jkt">The proving key's JWK thumbprint, or null when the proof was not accepted.</param>
/// <param name="Failure">Why it was not accepted; <see cref="DpopProofFailure.None"/> when it was.</param>
public readonly record struct DpopProofResult(string? Jkt, DpopProofFailure Failure)
{
    /// <summary>An accepted proof from the key with thumbprint <paramref name="jkt"/>.</summary>
    public static DpopProofResult Valid(string jkt) => new(jkt, DpopProofFailure.None);

    /// <summary>A proof that was absent or not accepted, for <paramref name="failure"/>.</summary>
    public static DpopProofResult Refused(DpopProofFailure failure) => new(null, failure);

    /// <summary>
    /// The failure in words for the audit log and the server log, such as "header absent" or
    /// "invalid: jti already used"; "valid" for an accepted proof.
    /// </summary>
    public string Describe() => Failure switch
    {
        DpopProofFailure.None => "valid",
        DpopProofFailure.Absent => "header absent",
        DpopProofFailure.Malformed => "invalid: malformed",
        DpopProofFailure.WrongMethod => "invalid: wrong method",
        DpopProofFailure.WrongAddress => "invalid: wrong address",
        DpopProofFailure.TooOld => "invalid: too old",
        DpopProofFailure.DatedAhead => "invalid: dated ahead",
        DpopProofFailure.JtiReused => "invalid: jti already used",
        DpopProofFailure.BadSignature => "invalid: signature",
        _ => "invalid",
    };
}

/// <summary>
/// Validates DPoP proofs: ES256 signature by the embedded P-256 key, method and path binding, an
/// <c>iat</c> no older than <see cref="ProofMaxAge"/> and no further ahead than
/// <see cref="MaxFutureSkew"/>, and a <c>jti</c> claimed once through <see cref="IReplayGuard"/>
/// for <see cref="ReplayLifetime"/>, which outlasts the proof's acceptance window.
/// </summary>
public sealed class DpopProofService : IDpopProofService
{
    private readonly IReplayGuard _replayGuard;
    private readonly TimeProvider _time;

    /// <summary>
    /// How old a proof may be: 60 seconds. A client makes a proof immediately before the one
    /// request that carries it, so this only has to cover the request's travel and a client clock
    /// up to a minute behind the server's, the same allowance <see cref="MaxFutureSkew"/> gives a
    /// clock that is ahead. A captured proof, already single-use via its jti, is useless after it.
    /// A bound session whose client clock is more than a minute off cannot refresh.
    /// </summary>
    internal static readonly TimeSpan ProofMaxAge = TimeSpan.FromSeconds(60);

    /// <summary>
    /// How far ahead of the server clock a proof's <c>iat</c> may be: the same one-minute skew the
    /// JWT bearer validation allows. A proof dated further ahead is refused rather than accepted for
    /// the longer life its future <c>iat</c> would give it.
    /// </summary>
    internal static readonly TimeSpan MaxFutureSkew = TimeSpan.FromSeconds(60);

    /// <summary>
    /// How long a consumed jti is remembered. A proof is accepted until <c>iat</c> +
    /// <see cref="ProofMaxAge"/>, and <c>iat</c> is at most <see cref="MaxFutureSkew"/> ahead of the
    /// moment it is first accepted, so this outlasts every proof's acceptance window.
    /// </summary>
    internal static readonly TimeSpan ReplayLifetime = ProofMaxAge + MaxFutureSkew;

    /// <summary>Creates the validator.</summary>
    /// <param name="replayGuard">Atomic single-use store for proof jtis.</param>
    /// <param name="time">Clock for the freshness check; the system clock when null.</param>
    public DpopProofService(IReplayGuard replayGuard, TimeProvider? time = null)
    {
        _replayGuard = replayGuard;
        _time = time ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public async Task<string?> GetValidatedJktAsync(HttpContext context, CancellationToken ct = default)
        => (await ValidateAsync(context, ct)).Jkt;

    /// <inheritdoc />
    public async Task<DpopProofResult> ValidateAsync(HttpContext context, CancellationToken ct = default)
    {
        var header = context.Request.Headers["DPoP"].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(header)) return DpopProofResult.Refused(DpopProofFailure.Absent);
        var malformed = DpopProofResult.Refused(DpopProofFailure.Malformed);

        try
        {
            var parts = header.Split('.');
            if (parts.Length != 3) return malformed;

            using var headerDoc = JsonDocument.Parse(B64UrlDecode(parts[0]));
            var head = headerDoc.RootElement;
            if (GetStr(head, "typ") != "dpop+jwt" || GetStr(head, "alg") != "ES256") return malformed;
            if (!head.TryGetProperty("jwk", out var jwk)) return malformed;
            if (GetStr(jwk, "kty") != "EC" || GetStr(jwk, "crv") != "P-256") return malformed;
            var x = GetStr(jwk, "x");
            var y = GetStr(jwk, "y");
            if (string.IsNullOrEmpty(x) || string.IsNullOrEmpty(y)) return malformed;

            using var payloadDoc = JsonDocument.Parse(B64UrlDecode(parts[1]));
            var payload = payloadDoc.RootElement;

            // Method + path binding (host left lenient so reverse proxies don't break the proof).
            if (!string.Equals(GetStr(payload, "htm"), context.Request.Method, StringComparison.OrdinalIgnoreCase))
                return DpopProofResult.Refused(DpopProofFailure.WrongMethod);
            var htu = GetStr(payload, "htu");
            if (string.IsNullOrEmpty(htu) || !Uri.TryCreate(htu, UriKind.Absolute, out var htuUri)) return malformed;
            // Endpoint binding — tolerate a reverse-proxy PathBase prefix on either side so a path
            // rewrite can't lock every client out; the key-possession + single-use jti are the core.
            var reqPath = context.Request.Path.Value ?? string.Empty;
            var htuPath = htuUri.AbsolutePath;
            if (!(string.Equals(htuPath, reqPath, StringComparison.Ordinal)
                  || reqPath.EndsWith(htuPath, StringComparison.Ordinal)
                  || htuPath.EndsWith(reqPath, StringComparison.Ordinal)))
                return DpopProofResult.Refused(DpopProofFailure.WrongAddress);

            // Freshness window: not too old, and not dated beyond the clock-skew allowance.
            if (!payload.TryGetProperty("iat", out var iatEl) || !iatEl.TryGetInt64(out var iat)) return malformed;
            var now = _time.GetUtcNow().ToUnixTimeSeconds();
            if (now - iat > ProofMaxAge.TotalSeconds) return DpopProofResult.Refused(DpopProofFailure.TooOld);
            if (iat - now > MaxFutureSkew.TotalSeconds) return DpopProofResult.Refused(DpopProofFailure.DatedAhead);

            var jti = GetStr(payload, "jti");
            if (string.IsNullOrEmpty(jti)) return malformed;

            // Signature: ES256 over "header.payload" with the embedded public key (raw r||s).
            using var ecdsa = ECDsa.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = B64UrlDecode(x), Y = B64UrlDecode(y) },
            });
            var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            var signature = B64UrlDecode(parts[2]);
            if (!ecdsa.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                return DpopProofResult.Refused(DpopProofFailure.BadSignature);

            // Single-use: claim the jti, checked and recorded in one atomic step so two concurrent
            // requests carrying the same proof cannot both pass. Claimed only after the signature
            // verifies, so an unsigned request cannot burn a jti.
            if (!await _replayGuard.TryClaimAsync($"dpop:jti:{jti}", ReplayLifetime, ct))
                return DpopProofResult.Refused(DpopProofFailure.JtiReused);

            return DpopProofResult.Valid(ComputeJkt(x, y));
        }
        catch
        {
            // Malformed proof = treated as "no proof". Never throws into the auth pipeline.
            return malformed;
        }
    }

    /// <summary>RFC 7638 JWK thumbprint for an EC P-256 public key: base64url(SHA-256(canonical JWK)).</summary>
    private static string ComputeJkt(string x, string y)
    {
        // Canonical JWK: members in lexicographic order (crv, kty, x, y), no whitespace.
        var canonical = $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}";
        return B64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private static string? GetStr(JsonElement el, string name) =>
        el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static byte[] B64UrlDecode(string s)
    {
        var t = s.Replace('-', '+').Replace('_', '/');
        switch (t.Length % 4) { case 2: t += "=="; break; case 3: t += "="; break; }
        return Convert.FromBase64String(t);
    }

    private static string B64UrlEncode(byte[] b) =>
        Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
