using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// A minimal ACME client for the tests, written apart from the server code: one account key and
/// the flattened JWS requests of RFC 8555 §6.2. The key is ML-DSA, as an RFC 9964 <c>AKP</c> JWK
/// signed with BouncyCastle (pure ML-DSA, empty context unless a test asks for another), or
/// ECDSA P-256 signing ES256. Its thumbprint is computed here, by RFC 7638 and RFC 9964 §6, not
/// by the server.
/// </summary>
internal sealed class AcmeTestClient
{
    /// <summary>The nonce every request carries; the tests' nonce store accepts any.</summary>
    public const string Nonce = "test-nonce";

    private readonly MLDsaPrivateKeyParameters? _mlDsa;
    private readonly ECDsa? _ec;

    private AcmeTestClient(string alg, string jwk, MLDsaPrivateKeyParameters? mlDsa, ECDsa? ec)
    {
        Alg = alg;
        Jwk = jwk;
        _mlDsa = mlDsa;
        _ec = ec;
        Thumbprint = ThumbprintOf(jwk);
    }

    /// <summary>The JWS <c>alg</c> this key signs with.</summary>
    public string Alg { get; }

    /// <summary>The public key as the JWK JSON text the client sends.</summary>
    public string Jwk { get; }

    /// <summary>The RFC 7638 thumbprint of <see cref="Jwk"/>.</summary>
    public string Thumbprint { get; }

    /// <summary>The ML-DSA public key encoding (FIPS 204 pkEncode); null for an ECDSA key.</summary>
    public byte[]? MlDsaPublicKey => _mlDsa?.GetPublicKeyEncoded();

    /// <summary>The FIPS 204 parameter set an RFC 9964 ML-DSA <c>alg</c> names.</summary>
    public static MLDsaParameters ParametersOf(string alg) => alg switch
    {
        "ML-DSA-44" => MLDsaParameters.ml_dsa_44,
        "ML-DSA-65" => MLDsaParameters.ml_dsa_65,
        "ML-DSA-87" => MLDsaParameters.ml_dsa_87,
        _ => throw new ArgumentException($"Not an ML-DSA algorithm: {alg}", nameof(alg)),
    };

    /// <summary>A client with a new ML-DSA key for <paramref name="alg"/>, or the key of <paramref name="seed"/>.</summary>
    public static AcmeTestClient MlDsa(string alg, byte[]? seed = null)
    {
        var parameters = ParametersOf(alg);
        MLDsaPrivateKeyParameters key;
        if (seed != null)
        {
            key = MLDsaPrivateKeyParameters.FromSeed(parameters, seed);
        }
        else
        {
            var generator = new MLDsaKeyPairGenerator();
            generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), parameters));
            key = (MLDsaPrivateKeyParameters)generator.GenerateKeyPair().Private;
        }
        return new AcmeTestClient(alg, AkpJwk(alg, key.GetPublicKeyEncoded()), key, null);
    }

    /// <summary>A client with a new ECDSA P-256 key signing ES256.</summary>
    public static AcmeTestClient Es256()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        return new AcmeTestClient("ES256", $$"""{"kty":"EC","crv":"P-256","x":"{{B64(p.Q.X!)}}","y":"{{B64(p.Q.Y!)}}"}""", null, key);
    }

    /// <summary>An RFC 9964 public JWK: <c>kty</c> <c>AKP</c>, <c>alg</c> and <c>pub</c>.</summary>
    public static string AkpJwk(string alg, byte[] pub) => $$"""{"kty":"AKP","alg":"{{alg}}","pub":"{{B64(pub)}}"}""";

    /// <summary>
    /// Signs <paramref name="input"/>: pure ML-DSA, with <paramref name="context"/> as the
    /// context string when given (RFC 9964 requires the empty one), or ES256 in the IEEE P1363
    /// form JWS uses.
    /// </summary>
    public byte[] Sign(byte[] input, byte[]? context = null)
    {
        if (_mlDsa != null)
        {
            var signer = new MLDsaSigner(_mlDsa.Parameters, deterministic: false);
            signer.Init(true, context == null ? _mlDsa : new ParametersWithContext(_mlDsa, context));
            signer.BlockUpdate(input, 0, input.Length);
            return signer.GenerateSignature();
        }
        return _ec!.SignData(input, HashAlgorithmName.SHA256);
    }

    /// <summary>
    /// A flattened JWS to <paramref name="url"/>: signed with the account URL <paramref name="kid"/>
    /// when given, otherwise with the inline JWK (<paramref name="jwk"/>, by default this key's).
    /// <paramref name="payload"/> is null for POST-as-GET, raw JSON text when a string, otherwise
    /// serialized. <paramref name="alg"/> replaces the header's <c>alg</c>, and
    /// <paramref name="sign"/> replaces this key's signature, for the refusal tests.
    /// </summary>
    public string Jws(string url, object? payload, string? kid = null, string? jwk = null, string? alg = null, Func<byte[], byte[]>? sign = null)
    {
        var header = new Dictionary<string, object> { ["alg"] = alg ?? Alg, ["nonce"] = Nonce, ["url"] = url };
        if (kid != null)
            header["kid"] = kid;
        else
            header["jwk"] = Element(jwk ?? Jwk);
        var payloadB64 = payload switch
        {
            null => "",
            string text => B64(text),
            _ => B64(JsonSerializer.Serialize(payload)),
        };
        return Flattened(B64(JsonSerializer.Serialize(header)), payloadB64, sign ?? (input => Sign(input)));
    }

    /// <summary>
    /// The inner JWS of a key rollover (RFC 8555 §7.3.5) with this client as the new key: its JWK
    /// in the header, <c>account</c> and <c>oldKey</c> in the payload, signed by this key.
    /// </summary>
    public string KeyChangeInner(string url, string accountUrl, string oldJwk)
    {
        var header = new Dictionary<string, object> { ["alg"] = Alg, ["jwk"] = Element(Jwk), ["url"] = url };
        var payload = new Dictionary<string, object> { ["account"] = accountUrl, ["oldKey"] = Element(oldJwk) };
        return Flattened(B64(JsonSerializer.Serialize(header)), B64(JsonSerializer.Serialize(payload)), input => Sign(input));
    }

    /// <summary>
    /// The RFC 7638 thumbprint of a JWK: SHA-256 over the required members in lexicographic order,
    /// which RFC 9964 §6 gives for <c>AKP</c> as <c>alg</c>, <c>kty</c>, <c>pub</c>.
    /// </summary>
    public static string ThumbprintOf(string jwk)
    {
        var e = JsonDocument.Parse(jwk).RootElement;
        string Member(string name) => e.GetProperty(name).GetString()!;
        var canonical = Member("kty") switch
        {
            "AKP" => $$"""{"alg":"{{Member("alg")}}","kty":"AKP","pub":"{{Member("pub")}}"}""",
            "EC" => $$"""{"crv":"{{Member("crv")}}","kty":"EC","x":"{{Member("x")}}","y":"{{Member("y")}}"}""",
            var other => throw new ArgumentException($"No thumbprint rule here for kty {other}."),
        };
        return B64(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>Base64url without padding.</summary>
    public static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Base64url of the UTF-8 text.</summary>
    public static string B64(string text) => B64(Encoding.UTF8.GetBytes(text));

    /// <summary>Decodes base64url without padding.</summary>
    public static byte[] FromB64(string text)
    {
        var s = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }

    private static JsonElement Element(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static string Flattened(string protectedB64, string payloadB64, Func<byte[], byte[]> sign)
    {
        var signature = sign(Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}"));
        return JsonSerializer.Serialize(new { @protected = protectedB64, payload = payloadB64, signature = B64(signature) });
    }
}
