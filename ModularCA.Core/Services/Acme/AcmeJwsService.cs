using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto.Parameters;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Parses, verifies, and validates ACME JWS (JSON Web Signature) request
/// payloads. Enforces an explicit JWS algorithm allow-list
/// (<c>RS256</c>, <c>PS256</c>, <c>ES256</c>, <c>ES384</c>, and the RFC 9964 ML-DSA algorithms
/// <c>ML-DSA-44</c>, <c>ML-DSA-65</c>, <c>ML-DSA-87</c>) per RFC 8555 §6.2,
/// cross-checks <c>alg</c> vs the registered account key type, and implements
/// <c>PS256</c> with RSA-PSS padding. An ML-DSA account key is an RFC 9964 <c>AKP</c> JWK
/// (<c>kty</c>, <c>alg</c>, <c>pub</c>); its signature is pure ML-DSA (FIPS 204 Algorithm 3,
/// the verifying side of Algorithm 2) over the JWS signing input with the empty context.
/// <para>
/// Account public keys arrive on an endpoint that authenticates nobody — the JWK in the
/// protected header is attacker-chosen — so every key is size-validated through
/// <see cref="KeyAlgorithmPolicy"/> <em>before</em> it is handed to the platform crypto
/// provider. That closes both directions of abuse: a 512-bit modulus whose signatures would
/// otherwise be treated as valid, and a 32768-bit modulus whose verification would cost the
/// server orders of magnitude more than the request that carried it (asymmetric CPU
/// amplification). The check lives inside the private
/// <c>VerifySignature(string, JsonElement, byte[], byte[])</c> overload deliberately: that is
/// the single chokepoint every path funnels through — new-account (<c>jwk</c>), authenticated
/// requests (<c>kid</c>, JWK re-hydrated from the database) and key rollover (inner JWS) —
/// so a key stored before this validation existed is re-validated on next use.
/// </para>
/// </summary>
public class AcmeJwsService(IAcmeAccountService accountService, IAcmeNonceService nonceService) : IAcmeJwsService
{
    private readonly IAcmeAccountService _accountService = accountService;
    private readonly IAcmeNonceService _nonceService = nonceService;

    /// <summary>
    /// The JWS <c>alg</c> values an account key may sign with, in the order a
    /// <c>badSignatureAlgorithm</c> problem lists them in its <c>algorithms</c> member
    /// (RFC 8555 §6.2): the classical four, then ML-DSA-44, -65 and -87 (RFC 9964 §5).
    /// </summary>
    public static readonly IReadOnlyList<string> SupportedAlgorithms =
    [
        "RS256", "PS256", "ES256", "ES384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"
    ];

    /// <summary>
    /// RFC 8555 §6.2 allow-list, the set of <see cref="SupportedAlgorithms"/>. Anything outside
    /// it is rejected with <c>urn:ietf:params:acme:error:badSignatureAlgorithm</c>.
    /// </summary>
    public static readonly HashSet<string> AllowedAlgorithms = new(SupportedAlgorithms, StringComparer.Ordinal);

    /// <summary>
    /// The RFC 9964 ML-DSA JWS algorithms: each one's FIPS 204 parameter set and the exact
    /// lengths in bytes of its public key and signature (RFC 9964 §5, Table 1).
    /// </summary>
    private static readonly Dictionary<string, (MLDsaParameters Parameters, int PublicKeyLength, int SignatureLength)> MlDsaAlgorithms =
        new(StringComparer.Ordinal)
        {
            ["ML-DSA-44"] = (MLDsaParameters.ml_dsa_44, 1312, 2420),
            ["ML-DSA-65"] = (MLDsaParameters.ml_dsa_65, 1952, 3309),
            ["ML-DSA-87"] = (MLDsaParameters.ml_dsa_87, 2592, 4627),
        };

    /// <summary>The RFC 9964 §3 JWK key type of an ML-DSA key: Algorithm Key Pair.</summary>
    public const string AkpKeyType = "AKP";

    /// <summary>
    /// Parses a flattened JWS (RFC 8555 §6.2), checks its algorithm, URL and replay nonce, and
    /// verifies its signature with the inline <c>jwk</c> or the <c>kid</c> account's key. Every
    /// refusal is an <see cref="InvalidOperationException"/>, which the ACME filter turns into a
    /// problem document: a body, header, signature or payload that cannot be read is untagged
    /// (<c>malformed</c>), never a JSON, base64 or key-lookup exception that would surface as a
    /// 500; a missing, non-string, unknown or spent nonce is tagged <c>badNonce:</c> (§6.5). The
    /// payload must be empty (POST-as-GET) or a JSON object.
    /// </summary>
    /// <param name="rawBody">The request body.</param>
    /// <param name="requestUrl">The URL the request was addressed to, which the header's <c>url</c> must equal.</param>
    public async Task<AcmeJwsPayload> ParseAndVerifyAsync(string rawBody, string requestUrl)
    {
        var (protectedB64, payloadB64, signatureB64, signature, payload, headerJson, header) = ParseFlattened(rawBody);

        var alg = OptionalString(header, "alg")
            ?? throw new InvalidOperationException("Missing alg in protected header.");

        // Enforce the RFC 8555 algorithm allow-list before any
        // cryptographic work. Prefix with "badSignatureAlgorithm:" so the filter
        // can map the exception to the correct ACME problem type.
        if (!AllowedAlgorithms.Contains(alg))
            throw new InvalidOperationException($"badSignatureAlgorithm: Algorithm '{alg}' is not permitted. Allowed: {string.Join(", ", SupportedAlgorithms)}.");

        var url = OptionalString(header, "url");

        if (url != requestUrl)
            throw new InvalidOperationException("JWS url does not match request URL.");

        // RFC 8555 §6.5: EVERY ACME POST carries a replay nonce, and the server rejects one
        // that is missing, unknown, or already used. This requirement used to be gated on the
        // request carrying a `kid` — i.e. jwk-signed requests were exempt — which meant a
        // jwk-signed body consumed no nonce at all and could be replayed without limit. Since
        // the filter resolved an account from an inline jwk on every endpoint, that included
        // revoke-cert: capture one such request and it could be replayed indefinitely.
        //
        // §6.5.2: a nonce that is missing or unacceptable is answered badNonce, which tells the
        // client to retry with the fresh nonce the response carries.
        var nonce = header.TryGetProperty("nonce", out var nonceProp) && nonceProp.ValueKind == JsonValueKind.String
            ? nonceProp.GetString()
            : null;
        if (string.IsNullOrEmpty(nonce))
            throw new InvalidOperationException("badNonce: A nonce is required in the ACME JWS protected header.");

        if (!await _nonceService.ConsumeAsync(nonce))
            throw new InvalidOperationException("badNonce: Invalid or expired nonce.");

        string? kid = OptionalString(header, "kid");
        JsonElement? jwk = header.TryGetProperty("jwk", out var jwkProp) ? jwkProp : null;

        if (kid != null && jwk != null)
            throw new InvalidOperationException("JWS must contain either kid or jwk, not both.");
        if (kid == null && jwk == null)
            throw new InvalidOperationException("JWS must contain kid or jwk.");

        var signingInput = Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}");

        Guid? accountId = null;
        string? thumbprint = null;

        if (jwk != null)
        {
            VerifySignature(alg, jwk.Value, signingInput, signature);
            thumbprint = ComputeThumbprint(jwk.Value.GetRawText());
        }
        else if (kid != null)
        {
            if (!Uri.TryCreate(kid, UriKind.Absolute, out var kidUri)
                || !Guid.TryParse(kidUri.Segments.Last().TrimEnd('/'), out var parsedId))
                throw new InvalidOperationException("Invalid kid format.");

            var account = await _accountService.GetByIdAsync(parsedId)
                ?? throw new InvalidOperationException("Account not found.");

            accountId = account.Id;

            var acctJwkJson = await _accountService.GetJwkByIdAsync(parsedId)
                ?? throw new InvalidOperationException("Account JWK not found.");
            var acctJwk = JsonSerializer.Deserialize<JsonElement>(acctJwkJson);
            VerifySignature(alg, acctJwk, signingInput, signature);
            thumbprint = ComputeStoredThumbprint(acctJwkJson);
        }

        return new AcmeJwsPayload
        {
            ProtectedHeader = headerJson,
            Payload = payload,
            Signature = signatureB64,
            Kid = kid,
            Jwk = jwk,
            Nonce = nonce,
            Url = url,
            AccountId = accountId,
            JwkThumbprint = thumbprint
        };
    }

    /// <summary>
    /// Reads a flattened JWS without verifying it: the three members, the protected header as a
    /// JSON object, the signature bytes and the payload text. A body that is not a JSON object, a
    /// member that is missing or not a string, or a part that is not base64url or not JSON is
    /// refused with an untagged <see cref="InvalidOperationException"/> (<c>malformed</c>). The
    /// payload must be empty or a JSON object, the only two forms an ACME request takes.
    /// </summary>
    /// <param name="rawBody">The request body.</param>
    private static (string ProtectedB64, string PayloadB64, string SignatureB64, byte[] Signature, string Payload, string HeaderJson, JsonElement Header)
        ParseFlattened(string rawBody)
    {
        JsonElement jws;
        try
        {
            jws = JsonSerializer.Deserialize<JsonElement>(rawBody);
        }
        catch (JsonException)
        {
            throw new InvalidOperationException("The request body is not valid JSON.");
        }
        if (jws.ValueKind != JsonValueKind.Object)
            throw new InvalidOperationException("The request body must be a flattened JWS: a JSON object with protected, payload and signature.");

        var protectedB64 = OptionalString(jws, "protected") ?? throw new InvalidOperationException("Missing protected header.");
        var payloadB64 = OptionalString(jws, "payload") ?? throw new InvalidOperationException("Missing payload.");
        var signatureB64 = OptionalString(jws, "signature") ?? throw new InvalidOperationException("Missing signature.");

        string headerJson;
        JsonElement header;
        try
        {
            headerJson = Encoding.UTF8.GetString(Base64UrlDecode(protectedB64));
            header = JsonSerializer.Deserialize<JsonElement>(headerJson);
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            throw new InvalidOperationException("The protected header is not base64url-encoded JSON.");
        }
        if (header.ValueKind != JsonValueKind.Object)
            throw new InvalidOperationException("The protected header must be a JSON object.");

        byte[] signature;
        string payload;
        try
        {
            signature = Base64UrlDecode(signatureB64);
            payload = payloadB64.Length == 0 ? "" : Encoding.UTF8.GetString(Base64UrlDecode(payloadB64));
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("The signature or payload is not base64url-encoded.");
        }

        if (payload.Length > 0)
        {
            JsonValueKind kind;
            try
            {
                using var document = JsonDocument.Parse(payload);
                kind = document.RootElement.ValueKind;
            }
            catch (JsonException)
            {
                throw new InvalidOperationException("The payload is not valid JSON.");
            }
            if (kind != JsonValueKind.Object)
                throw new InvalidOperationException("The payload must be a JSON object, or empty for POST-as-GET.");
        }

        return (protectedB64, payloadB64, signatureB64, signature, payload, headerJson, header);
    }

    /// <summary>
    /// The string member <paramref name="name"/> of <paramref name="element"/>, or null when it is
    /// absent or JSON null. A member of another type is refused (<c>malformed</c>).
    /// </summary>
    /// <param name="element">A JSON object.</param>
    /// <param name="name">The member's name.</param>
    private static string? OptionalString(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
            return null;
        if (value.ValueKind != JsonValueKind.String)
            throw new InvalidOperationException($"JWS member '{name}' must be a string.");
        return value.GetString();
    }

    /// <summary>
    /// Computes the RFC 7638 JWK thumbprint: SHA-256 over the required members in lexicographic
    /// order, with no whitespace. Those members are <c>e</c>, <c>kty</c>, <c>n</c> for RSA;
    /// <c>crv</c>, <c>kty</c>, <c>x</c>, <c>y</c> for EC; and <c>alg</c>, <c>kty</c>, <c>pub</c>
    /// for an RFC 9964 <c>AKP</c> key (RFC 9964 §6). The member values are hashed exactly as they
    /// arrived on the wire, so a key whose members are not in their one canonical form is refused
    /// first (<see cref="RequireCanonicalMembers"/>): otherwise one RSA key sent with a leading
    /// zero octet in <c>n</c>, or with base64url whose unused trailing bits are set, has a second
    /// thumbprint and registers as a second account.
    /// <para>
    /// This routine only reads and hashes strings — it never imports a key — so it is not a
    /// second, unvalidated entry point for a hostile JWK. It is nonetheless reached with
    /// attacker-supplied JSON (the <c>oldKey</c> member of a key-rollover payload is thumbprinted
    /// before anything about it has been verified), so missing members raise
    /// <see cref="InvalidOperationException"/> — which the ACME layer turns into a problem
    /// document — rather than a <see cref="KeyNotFoundException"/> that would escape as a 500.
    /// </para>
    /// </summary>
    /// <param name="jwkJson">The raw JWK JSON object text.</param>
    /// <returns>The base64url-encoded SHA-256 thumbprint.</returns>
    public string ComputeThumbprint(string jwkJson) => Thumbprint(jwkJson, requireCanonical: true);

    /// <inheritdoc />
    public string ComputeStoredThumbprint(string jwkJson) => Thumbprint(jwkJson, requireCanonical: false);

    /// <summary>
    /// The thumbprint <see cref="ComputeThumbprint"/> describes; with
    /// <paramref name="requireCanonical"/> false the members are hashed as they are without the
    /// canonical-form check, for a key already stored.
    /// </summary>
    private static string Thumbprint(string jwkJson, bool requireCanonical)
    {
        JsonElement jwk;
        try
        {
            jwk = JsonSerializer.Deserialize<JsonElement>(jwkJson);
        }
        catch (JsonException)
        {
            throw new InvalidOperationException("badPublicKey: JWK is not valid JSON.");
        }
        if (jwk.ValueKind != JsonValueKind.Object)
            throw new InvalidOperationException("badPublicKey: JWK must be a JSON object.");

        var kty = RequiredMember(jwk, "kty");

        string canonical;
        if (kty == "RSA")
        {
            var e = RequiredMember(jwk, "e");
            var n = RequiredMember(jwk, "n");
            canonical = $"{{\"e\":\"{e}\",\"kty\":\"RSA\",\"n\":\"{n}\"}}";
        }
        else if (kty == "EC")
        {
            var crv = RequiredMember(jwk, "crv");
            var x = RequiredMember(jwk, "x");
            var y = RequiredMember(jwk, "y");
            canonical = $"{{\"crv\":\"{crv}\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}";
        }
        else if (kty == AkpKeyType)
        {
            // RFC 9964 §6: the required members are kty, alg and pub, in the order alg, kty, pub.
            var alg = RequiredMember(jwk, "alg");
            var pub = RequiredMember(jwk, "pub");
            canonical = $"{{\"alg\":\"{alg}\",\"kty\":\"AKP\",\"pub\":\"{pub}\"}}";
        }
        else
        {
            throw new InvalidOperationException($"badPublicKey: Unsupported key type: {kty}");
        }

        if (requireCanonical)
            RequireCanonicalMembers(jwk, kty);

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Base64UrlEncode(hash);
    }

    /// <summary>
    /// Refuses, with <c>badPublicKey</c>, a JWK whose thumbprinted octet members are not in their
    /// one canonical form: every one must be base64url without padding that re-encodes to the
    /// same text (no set trailing bits); an RSA <c>n</c> and <c>e</c> must use the minimum number
    /// of octets, so no leading zero octet (RFC 7518 §6.3.1); an EC <c>x</c> and <c>y</c> must be
    /// the full field width of a P-256 or P-384 key (RFC 7518 §6.2.1.2); an AKP <c>pub</c> is
    /// held to the base64url rule, its length being fixed by its parameter set.
    /// </summary>
    /// <param name="jwk">The JWK, whose members <see cref="RequiredMember"/> has read.</param>
    /// <param name="kty">Its key type.</param>
    private static void RequireCanonicalMembers(JsonElement jwk, string kty)
    {
        if (kty == "RSA")
        {
            foreach (var name in new[] { "n", "e" })
            {
                var octets = CanonicalOctets(jwk, name);
                if (octets.Length > 1 && octets[0] == 0)
                    throw new InvalidOperationException(
                        $"badPublicKey: RSA JWK member '{name}' has a leading zero octet; it must use the minimum number of octets (RFC 7518 §6.3.1).");
            }
        }
        else if (kty == "EC")
        {
            var width = RequiredMember(jwk, "crv") switch
            {
                "P-256" => 32,
                "P-384" => 48,
                _ => 0,
            };
            foreach (var name in new[] { "x", "y" })
            {
                var octets = CanonicalOctets(jwk, name);
                if (width != 0 && octets.Length != width)
                    throw new InvalidOperationException(
                        $"badPublicKey: EC JWK member '{name}' is {octets.Length} octets; this curve's coordinates are {width}.");
            }
        }
        else if (kty == AkpKeyType)
        {
            CanonicalOctets(jwk, "pub");
        }
    }

    /// <summary>
    /// Decodes JWK member <paramref name="name"/> as base64url and refuses, with
    /// <c>badPublicKey</c>, a value that does not decode or does not re-encode to the same text.
    /// </summary>
    private static byte[] CanonicalOctets(JsonElement jwk, string name)
    {
        var text = RequiredMember(jwk, name);
        byte[] octets;
        try
        {
            octets = Base64UrlDecode(text);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException($"badPublicKey: JWK member '{name}' is not valid base64url.");
        }
        if (!string.Equals(Base64UrlEncode(octets), text, StringComparison.Ordinal))
            throw new InvalidOperationException($"badPublicKey: JWK member '{name}' is not canonical base64url.");
        return octets;
    }

    /// <summary>
    /// Verifies a JWS signature using the specified JWK, as for the inner JWS of a key change.
    /// A protected header, signature or JWK that cannot be read is refused with an
    /// <see cref="InvalidOperationException"/>, as a failed verification is.
    /// </summary>
    /// <param name="protectedB64">The base64url protected header.</param>
    /// <param name="payloadB64">The base64url payload.</param>
    /// <param name="signatureB64">The base64url signature.</param>
    /// <param name="jwkJson">The key to verify with, as JWK JSON.</param>
    public void VerifySignature(string protectedB64, string payloadB64, string signatureB64, string jwkJson)
    {
        string alg;
        byte[] signature;
        JsonElement jwk;
        try
        {
            var header = JsonSerializer.Deserialize<JsonElement>(Encoding.UTF8.GetString(Base64UrlDecode(protectedB64)));
            if (header.ValueKind != JsonValueKind.Object)
                throw new InvalidOperationException("The protected header must be a JSON object.");
            alg = OptionalString(header, "alg")
                ?? throw new InvalidOperationException("Missing alg in protected header.");
            signature = Base64UrlDecode(signatureB64);
            jwk = JsonSerializer.Deserialize<JsonElement>(jwkJson);
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            // An unreadable inner JWS is a refusal like any other, not an exception that escapes
            // the ACME layer as a 500.
            throw new InvalidOperationException("The JWS protected header, signature or key is not well-formed.");
        }

        var signingInput = Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}");
        VerifySignature(alg, jwk, signingInput, signature);
    }

    /// <summary>
    /// Verifies a JWS signature after enforcing the RFC 8555
    /// algorithm allow-list and cross-checking that <paramref name="alg"/> is
    /// consistent with the JWK <c>kty</c> and (for EC keys) the named curve.
    /// <list type="bullet">
    /// <item><description><c>RS256</c>/<c>PS256</c> require <c>kty == "RSA"</c>.</description></item>
    /// <item><description><c>ES256</c> requires <c>kty == "EC"</c> and <c>crv == "P-256"</c>.</description></item>
    /// <item><description><c>ES384</c> requires <c>kty == "EC"</c> and <c>crv == "P-384"</c>.</description></item>
    /// <item><description><c>PS256</c> is verified with <see cref="RSASignaturePadding.Pss"/>.</description></item>
    /// <item><description><c>ML-DSA-44</c>, <c>ML-DSA-65</c> and <c>ML-DSA-87</c> require <c>kty == "AKP"</c>
    /// with the same <c>alg</c> in the JWK, and are verified as pure ML-DSA with the empty context
    /// (RFC 9964 §5) through <see cref="SignatureVerification.VerifyRaw(string, Org.BouncyCastle.Crypto.AsymmetricKeyParameter, byte[], byte[])"/>.</description></item>
    /// </list>
    /// The supplied public key is also bounded before any cryptographic work: RSA moduli and
    /// exponents go through <see cref="ImportValidatedRsaKey"/>, EC coordinates are checked
    /// against the field size of the curve the <c>alg</c> pins, and an ML-DSA public key must be
    /// exactly the length of its parameter set (<see cref="ImportValidatedMlDsaKey"/>). This is the one chokepoint every
    /// caller reaches — the <c>jwk</c> branch, the <c>kid</c> branch that re-hydrates a stored
    /// account JWK, and the key-rollover inner JWS — so no key path escapes the policy, in
    /// either direction, including keys persisted before the policy existed.
    /// </summary>
    /// <param name="alg">The JWS <c>alg</c> from the protected header; already allow-listed.</param>
    /// <param name="jwk">The public key to verify against.</param>
    /// <param name="signingInput">ASCII <c>protected.payload</c> bytes covered by the signature.</param>
    /// <param name="signature">The decoded JWS signature octets.</param>
    /// <exception cref="InvalidOperationException">
    /// On verification failure, or — prefixed <c>badSignatureAlgorithm:</c> or
    /// <c>badPublicKey:</c> — when the algorithm or the key itself is rejected. The ACME JWS
    /// filter maps those prefixes onto the matching RFC 8555 problem types.
    /// </exception>
    private static void VerifySignature(string alg, JsonElement jwk, byte[] signingInput, byte[] signature)
    {
        if (!AllowedAlgorithms.Contains(alg))
            throw new InvalidOperationException($"badSignatureAlgorithm: Algorithm '{alg}' is not permitted.");

        if (jwk.ValueKind != JsonValueKind.Object)
            throw new InvalidOperationException("badPublicKey: JWK must be a JSON object.");

        var kty = jwk.TryGetProperty("kty", out var ktyProp) ? ktyProp.GetString() : null;

        // Cross-check: alg must match the account key type. An RSA key cannot
        // be verified with ES256, and an EC key cannot be verified with RS256.
        if (alg is "RS256" or "PS256")
        {
            if (kty != "RSA")
                throw new InvalidOperationException($"badSignatureAlgorithm: alg '{alg}' requires an RSA key, got '{kty}'.");

            // Size/exponent validation happens inside ImportValidatedRsaKey, before the
            // key reaches the platform provider. `using` so the OpenSSL EVP_PKEY handle
            // behind RSA.Create() is released here instead of at finalization — every ACME
            // request went through this path, so a leak here is a per-request leak.
            using var rsa = ImportValidatedRsaKey(jwk);

            var padding = alg == "PS256" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
            if (!rsa.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, padding))
                throw new InvalidOperationException("RSA signature verification failed.");
            return;
        }

        if (alg is "ES256" or "ES384")
        {
            if (kty != "EC")
                throw new InvalidOperationException($"badSignatureAlgorithm: alg '{alg}' requires an EC key, got '{kty}'.");

            var crv = jwk.TryGetProperty("crv", out var crvProp) ? crvProp.GetString() : null;
            // Enforce ES256⇔P-256, ES384⇔P-384 pairing to
            // block curve/hash confusion.
            var (requiredCurve, hashAlg) = alg switch
            {
                "ES256" => ("P-256", HashAlgorithmName.SHA256),
                "ES384" => ("P-384", HashAlgorithmName.SHA384),
                _ => throw new InvalidOperationException($"badSignatureAlgorithm: Unsupported EC alg: {alg}")
            };
            if (crv != requiredCurve)
                throw new InvalidOperationException($"badSignatureAlgorithm: alg '{alg}' requires curve '{requiredCurve}', got '{crv}'.");

            // The curve is pinned by alg above, so the key size is already bounded — an EC
            // key has no attacker-chosen size dimension the way an RSA modulus does, and no
            // separate size check is warranted here. What is *not* pinned by the pairing is
            // the encoding of the point itself, which is validated below.
            var (curve, fieldOctets) = requiredCurve switch
            {
                "P-256" => (ECCurve.NamedCurves.nistP256, 32),
                "P-384" => (ECCurve.NamedCurves.nistP384, 48),
                _ => throw new InvalidOperationException($"Unsupported curve: {requiredCurve}")
            };

            byte[] x, y;
            try
            {
                x = Base64UrlDecode(RequiredMember(jwk, "x"));
                y = Base64UrlDecode(RequiredMember(jwk, "y"));
            }
            catch (FormatException)
            {
                throw new InvalidOperationException("badPublicKey: EC JWK 'x' or 'y' is not valid base64url.");
            }

            // RFC 7518 §6.2.1.2/6.2.1.3: unlike the RSA modulus, EC coordinates are
            // fixed-width — zero-padded to the full field size, never trimmed. Enforcing the
            // exact length rejects truncated or over-long coordinates deterministically
            // instead of leaving the outcome to whatever the platform provider does with a
            // ragged ECPoint.
            if (x.Length != fieldOctets || y.Length != fieldOctets)
                throw new InvalidOperationException(
                    $"badPublicKey: curve '{requiredCurve}' requires {fieldOctets}-octet x and y coordinates, got {x.Length} and {y.Length}.");

            // ECDsa.Create validates that Q actually lies on the curve; a point off the curve
            // surfaces as CryptographicException. Translate it so it becomes an ACME
            // badPublicKey problem document rather than an unhandled 500.
            ECDsa ecdsaKey;
            try
            {
                ecdsaKey = ECDsa.Create(new ECParameters
                {
                    Curve = curve,
                    Q = new ECPoint { X = x, Y = y }
                });
            }
            catch (CryptographicException ex)
            {
                throw new InvalidOperationException($"badPublicKey: EC public key is not a valid point on '{requiredCurve}': {ex.Message}");
            }

            // `using` for the same reason as the RSA branch — this method returns straight
            // out of both branches, so without it the provider handle only dies at finalization.
            using var ecdsa = ecdsaKey;

            // JWS EC signatures are RFC 7515 IEEE P1363 concat form. Try that
            // first; fall back to DER for clients that send X.509/DSS form.
            if (!ecdsa.VerifyData(signingInput, signature, hashAlg))
            {
                if (!ecdsa.VerifyData(signingInput, signature, hashAlg, DSASignatureFormat.Rfc3279DerSequence))
                    throw new InvalidOperationException("ECDSA signature verification failed.");
            }
            return;
        }

        if (MlDsaAlgorithms.TryGetValue(alg, out var mlDsa))
        {
            if (kty != AkpKeyType)
                throw new InvalidOperationException($"badSignatureAlgorithm: alg '{alg}' requires an AKP key, got '{kty}'.");

            var publicKey = ImportValidatedMlDsaKey(alg, mlDsa.Parameters, mlDsa.PublicKeyLength, jwk);

            // A signature of any other length is not an ML-DSA signature of this parameter set;
            // refusing it here spares the verifier the work.
            if (signature.Length != mlDsa.SignatureLength
                || !SignatureVerification.VerifyRaw(alg, publicKey, signingInput, signature))
                throw new InvalidOperationException("ML-DSA signature verification failed.");
            return;
        }

        throw new InvalidOperationException($"badSignatureAlgorithm: Unsupported algorithm: {alg}");
    }

    /// <summary>
    /// Decodes and validates the RFC 9964 <c>AKP</c> public key carried in an ACME JWK for the
    /// ML-DSA algorithm <paramref name="alg"/>. RFC 9964 §3 makes the JWK's <c>alg</c> REQUIRED
    /// and forbids <c>priv</c> in a public key; §5 makes <c>pub</c> the FIPS 204 encoded public
    /// key, whose length is fixed by the parameter set. So: <c>alg</c> must be present and equal
    /// the protected header's (<c>badSignatureAlgorithm</c> when it names another algorithm, as
    /// for an RSA or EC key presented under the wrong <c>alg</c>); a <c>priv</c> member, a
    /// <c>pub</c> that is not base64url or not exactly <paramref name="publicKeyLength"/> bytes,
    /// or a key <see cref="KeyAlgorithmPolicy.IsAllowedPublicKey"/> refuses is
    /// <c>badPublicKey</c>.
    /// </summary>
    /// <param name="alg">The JWS <c>alg</c> from the protected header, an ML-DSA algorithm.</param>
    /// <param name="parameters">The FIPS 204 parameter set <paramref name="alg"/> names.</param>
    /// <param name="publicKeyLength">The exact length in bytes of a public key of that set.</param>
    /// <param name="jwk">The JWK object from the JWS protected header, or the account's stored JWK.</param>
    /// <returns>The ML-DSA public key.</returns>
    /// <exception cref="InvalidOperationException">Prefixed <c>badSignatureAlgorithm:</c> or <c>badPublicKey:</c> as above.</exception>
    private static MLDsaPublicKeyParameters ImportValidatedMlDsaKey(string alg, MLDsaParameters parameters, int publicKeyLength, JsonElement jwk)
    {
        var jwkAlg = RequiredMember(jwk, "alg");
        if (!string.Equals(jwkAlg, alg, StringComparison.Ordinal))
            throw new InvalidOperationException($"badSignatureAlgorithm: the JWS alg is '{alg}' but the AKP key is for '{jwkAlg}'.");

        if (jwk.TryGetProperty("priv", out _))
            throw new InvalidOperationException("badPublicKey: the AKP JWK carries a private key ('priv'); send the public key only.");

        byte[] pub;
        try
        {
            pub = Base64UrlDecode(RequiredMember(jwk, "pub"));
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("badPublicKey: AKP JWK 'pub' is not valid base64url.");
        }

        if (pub.Length != publicKeyLength)
            throw new InvalidOperationException(
                $"badPublicKey: an {alg} public key is {publicKeyLength} bytes, got {pub.Length}.");

        MLDsaPublicKeyParameters key;
        try
        {
            key = MLDsaPublicKeyParameters.FromEncoding(parameters, pub);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            throw new InvalidOperationException($"badPublicKey: the {alg} public key could not be read: {ex.Message}");
        }

        if (!KeyAlgorithmPolicy.IsAllowedPublicKey(key, out var description))
            throw new InvalidOperationException($"badPublicKey: {description} account key is not permitted by CA key policy.");

        return key;
    }

    /// <summary>
    /// Reads a required JWK string member, rejecting anything that is absent, non-string, empty,
    /// or that contains a character outside the base64url alphabet.
    /// <para>
    /// The charset restriction is what keeps <see cref="ComputeThumbprint"/> honest. That method
    /// builds the RFC 7638 canonical form by string interpolation rather than by a JSON writer,
    /// so a member value containing a quote could inject structure into the canonical text and
    /// let two different JWKs hash to the same thumbprint — and a thumbprint is what identifies
    /// an ACME account. Every member that reaches the canonical form (<c>kty</c>, <c>crv</c>,
    /// <c>n</c>, <c>e</c>, <c>x</c>, <c>y</c>, and an AKP key's <c>alg</c> and <c>pub</c>) is
    /// legitimately drawn from this alphabet, so
    /// enforcing it costs nothing and removes the ambiguity.
    /// </para>
    /// </summary>
    private static string RequiredMember(JsonElement jwk, string name)
    {
        if (!jwk.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.String)
            throw new InvalidOperationException($"badPublicKey: JWK is missing required string member '{name}'.");

        var value = prop.GetString()!;
        if (value.Length == 0)
            throw new InvalidOperationException($"badPublicKey: JWK member '{name}' is empty.");

        foreach (var c in value)
        {
            var ok = c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
            if (!ok)
                throw new InvalidOperationException($"badPublicKey: JWK member '{name}' contains an illegal character.");
        }

        return value;
    }

    /// <summary>
    /// Upper bound on the width of an accepted RSA public exponent, in bits. The cost of a
    /// public-key operation grows with the bit length of <c>e</c>, so an attacker-supplied
    /// 4096-bit exponent is a CPU-amplification lever every bit as effective as an oversized
    /// modulus — and no real key needs one. 32 bits comfortably covers every exponent in
    /// practical use (F4 / 65537 is 17 bits) while capping the work a single unauthenticated
    /// ACME request can buy.
    /// </summary>
    private const int MaxRsaExponentBits = 32;

    /// <summary>
    /// Decodes, validates, and imports the RSA public key carried in an ACME JWK.
    /// <para>
    /// The modulus size is decided by <see cref="KeyAlgorithmPolicy.IsAllowed(string, int)"/>
    /// so the CA has exactly one answer to "what RSA sizes do we accept" — an ACME account key
    /// is held to the same bar as any other key the CA trusts, rather than to a second,
    /// silently-drifting constant defined here.
    /// </para>
    /// <para>
    /// Leading zero octets are stripped from <c>n</c> and <c>e</c> before anything is measured
    /// or imported. RFC 7518 §2 defines both as the unsigned big-endian integer with no leading
    /// zero padding, so a conforming client never sends them — but a hostile one can, and the
    /// naive <c>n.Length * 8</c> reading of the size then over-reports by 8 bits per padding
    /// octet. Left unhandled, that lets a 1024-bit key wearing 128 zero octets present itself as
    /// a 2048-bit key and clear a minimum-size check. Trimming first means the size test and the
    /// imported key describe the same integer. Note the trim is not applied to the JWK text used
    /// for the RFC 7638 thumbprint, which must hash the member values exactly as they arrived.
    /// </para>
    /// </summary>
    /// <param name="jwk">The JWK object from the JWS protected header, or the account's stored JWK.</param>
    /// <returns>An imported <see cref="RSA"/> instance the caller owns and must dispose.</returns>
    /// <exception cref="InvalidOperationException">
    /// Prefixed <c>badPublicKey:</c> when the key is malformed or outside policy, so the ACME
    /// filter can emit <c>urn:ietf:params:acme:error:badPublicKey</c>.
    /// </exception>
    private static RSA ImportValidatedRsaKey(JsonElement jwk)
    {
        var nRaw = RequiredMember(jwk, "n");
        var eRaw = RequiredMember(jwk, "e");

        byte[] n, e;
        try
        {
            n = TrimLeadingZeros(Base64UrlDecode(nRaw));
            e = TrimLeadingZeros(Base64UrlDecode(eRaw));
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("badPublicKey: RSA JWK 'n' or 'e' is not valid base64url.");
        }

        if (n.Length == 0)
            throw new InvalidOperationException("badPublicKey: RSA modulus is zero.");

        // An RSA modulus is the product of two odd primes and is therefore always odd. An even
        // modulus is not a weak key, it is not a key at all — reject it before the provider
        // has to reason about it.
        if ((n[^1] & 1) == 0)
            throw new InvalidOperationException("badPublicKey: RSA modulus is even and cannot be a valid RSA key.");

        var modulusBits = GetBitLength(n);
        if (!KeyAlgorithmPolicy.IsAllowed("RSA", modulusBits))
            throw new InvalidOperationException(
                $"badPublicKey: RSA account key of {modulusBits} bits is not permitted by CA key policy.");

        if (e.Length == 0)
            throw new InvalidOperationException("badPublicKey: RSA public exponent is zero.");

        // e must be odd: it has to be coprime with φ(n), which is even for any real RSA modulus,
        // so an even e can never be a usable exponent.
        if ((e[^1] & 1) == 0)
            throw new InvalidOperationException("badPublicKey: RSA public exponent must be odd.");

        var exponentBits = GetBitLength(e);

        // e == 1 is the degenerate exponent: encryption/verification becomes the identity map,
        // which would make signature "verification" meaningless.
        if (exponentBits < 2)
            throw new InvalidOperationException("badPublicKey: RSA public exponent must be at least 3.");
        if (exponentBits > MaxRsaExponentBits)
            throw new InvalidOperationException(
                $"badPublicKey: RSA public exponent of {exponentBits} bits exceeds the {MaxRsaExponentBits}-bit limit.");

        var rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(new RSAParameters { Modulus = n, Exponent = e });
        }
        catch (CryptographicException ex)
        {
            // Dispose before rethrowing — the half-built key would otherwise leak an unmanaged
            // provider handle on exactly the path an attacker controls.
            rsa.Dispose();
            throw new InvalidOperationException($"badPublicKey: RSA public key could not be imported: {ex.Message}");
        }

        return rsa;
    }

    /// <summary>
    /// Returns <paramref name="value"/> with any leading zero octets removed, so the result is
    /// the minimal big-endian encoding of the same unsigned integer. Returns the original array
    /// when there is nothing to trim; returns an empty array when the value is zero.
    /// </summary>
    private static byte[] TrimLeadingZeros(byte[] value)
    {
        var i = 0;
        while (i < value.Length && value[i] == 0) i++;
        return i == 0 ? value : value[i..];
    }

    /// <summary>
    /// Computes the true bit length of a big-endian unsigned integer that has already been
    /// stripped of leading zero octets by <see cref="TrimLeadingZeros"/>. Counts the significant
    /// bits of the top octet rather than assuming eight, so a 2048-bit modulus reports 2048 and a
    /// key that is a few bits short of a nominal size cannot round up into an allowed bucket.
    /// </summary>
    private static int GetBitLength(byte[] magnitude)
    {
        if (magnitude.Length == 0) return 0;
        var bits = (magnitude.Length - 1) * 8;
        for (int top = magnitude[0]; top != 0; top >>= 1) bits++;
        return bits;
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }

    private static string Base64UrlEncode(byte[] input)
    {
        return Convert.ToBase64String(input)
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
