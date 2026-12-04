using System.Text;

namespace ModularCA.Shared.Signing.Composite;

/// <summary>The pre-hash function PH of a Composite ML-DSA algorithm (RFC 10073 §3).</summary>
public enum CompositePreHash
{
    /// <summary>SHA-256, with 32 bytes of output.</summary>
    Sha256,

    /// <summary>SHA-512, with 64 bytes of output.</summary>
    Sha512,

    /// <summary>SHAKE256, with 64 bytes of output.</summary>
    Shake256,
}

/// <summary>The ML-DSA parameter set (FIPS 204) of a Composite ML-DSA algorithm.</summary>
public enum CompositeMlDsaParameterSet
{
    /// <summary>ML-DSA-44: a 1312-byte public key and a 2420-byte signature.</summary>
    MlDsa44,

    /// <summary>ML-DSA-65: a 1952-byte public key and a 3309-byte signature.</summary>
    MlDsa65,

    /// <summary>ML-DSA-87: a 2592-byte public key and a 4627-byte signature.</summary>
    MlDsa87,
}

/// <summary>The traditional signature scheme of a Composite ML-DSA algorithm.</summary>
public enum CompositeTraditionalKind
{
    /// <summary>RSASSA-PSS (RFC 8017 §8.1).</summary>
    RsaPss,

    /// <summary>RSASSA-PKCS1-v1_5 (RFC 8017 §8.2).</summary>
    RsaPkcs1,

    /// <summary>ECDSA with a DER <c>Ecdsa-Sig-Value</c> signature.</summary>
    Ecdsa,

    /// <summary>Ed25519 (RFC 8032).</summary>
    Ed25519,

    /// <summary>Ed448 (RFC 8032).</summary>
    Ed448,
}

/// <summary>The hash the traditional scheme applies to the message it signs.</summary>
public enum CompositeTraditionalHash
{
    /// <summary>The scheme has no separate hash (Ed25519 and Ed448).</summary>
    None,

    /// <summary>SHA-256.</summary>
    Sha256,

    /// <summary>SHA-384.</summary>
    Sha384,

    /// <summary>SHA-512.</summary>
    Sha512,
}

/// <summary>The named curve of an ECDSA traditional component.</summary>
public enum CompositeCurve
{
    /// <summary>The traditional component is not ECDSA.</summary>
    None,

    /// <summary>secp256r1 (NIST P-256), object identifier 1.2.840.10045.3.1.7.</summary>
    Secp256r1,

    /// <summary>secp384r1 (NIST P-384), object identifier 1.3.132.0.34.</summary>
    Secp384r1,

    /// <summary>secp521r1 (NIST P-521), object identifier 1.3.132.0.35.</summary>
    Secp521r1,

    /// <summary>brainpoolP256r1, object identifier 1.3.36.3.3.2.8.1.1.7.</summary>
    BrainpoolP256r1,

    /// <summary>brainpoolP384r1, object identifier 1.3.36.3.3.2.8.1.1.11.</summary>
    BrainpoolP384r1,
}

/// <summary>
/// One Composite ML-DSA algorithm of RFC 10073 (§7): its name, object identifier, label,
/// pre-hash, ML-DSA parameter set and traditional component. The eighteen algorithms of the RFC
/// are the only instances.
/// </summary>
public sealed class CompositeMlDsaAlgorithm
{
    /// <summary>
    /// The prefix that starts every message representative M' (RFC 10073 §2.2): thirty-two ASCII
    /// bytes, written without a length.
    /// </summary>
    public const string Prefix = "CompositeAlgorithmSignatures2025";

    /// <summary>The length in bytes of the ML-DSA seed that a composite private key stores.</summary>
    public const int MlDsaSeedLength = 32;

    /// <summary>The longest application context in bytes; its length is written as one byte.</summary>
    public const int MaxContextLength = 255;

    /// <summary>The prefix every RFC name starts with, which the product name leaves out.</summary>
    private const string RfcNamePrefix = "id-";

    /// <summary>The algorithm <c>id-MLDSA44-RSA2048-PSS-SHA256</c>: ML-DSA-44 with RSASSA-PSS and a 2048-bit RSA key.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa44Rsa2048PssSha256 = new(
        "id-MLDSA44-RSA2048-PSS-SHA256", "1.3.6.1.5.5.7.6.37", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",
        CompositePreHash.Sha256, CompositeMlDsaParameterSet.MlDsa44,
        CompositeTraditionalKind.RsaPss, 2048, CompositeTraditionalHash.Sha256, 32, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA44-RSA2048-PKCS15-SHA256</c>: ML-DSA-44 with RSASSA-PKCS1-v1_5 and a 2048-bit RSA key.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa44Rsa2048Pkcs15Sha256 = new(
        "id-MLDSA44-RSA2048-PKCS15-SHA256", "1.3.6.1.5.5.7.6.38", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",
        CompositePreHash.Sha256, CompositeMlDsaParameterSet.MlDsa44,
        CompositeTraditionalKind.RsaPkcs1, 2048, CompositeTraditionalHash.Sha256, 0, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA44-Ed25519-SHA512</c>: ML-DSA-44 with Ed25519.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa44Ed25519Sha512 = new(
        "id-MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39", "COMPSIG-MLDSA44-Ed25519-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa44,
        CompositeTraditionalKind.Ed25519, 0, CompositeTraditionalHash.None, 0, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA44-ECDSA-P256-SHA256</c>: ML-DSA-44 with ECDSA on secp256r1.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa44EcdsaP256Sha256 = new(
        "id-MLDSA44-ECDSA-P256-SHA256", "1.3.6.1.5.5.7.6.40", "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
        CompositePreHash.Sha256, CompositeMlDsaParameterSet.MlDsa44,
        CompositeTraditionalKind.Ecdsa, 0, CompositeTraditionalHash.Sha256, 0, CompositeCurve.Secp256r1);

    /// <summary>The algorithm <c>id-MLDSA65-RSA3072-PSS-SHA512</c>: ML-DSA-65 with RSASSA-PSS and a 3072-bit RSA key.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa65Rsa3072PssSha512 = new(
        "id-MLDSA65-RSA3072-PSS-SHA512", "1.3.6.1.5.5.7.6.41", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa65,
        CompositeTraditionalKind.RsaPss, 3072, CompositeTraditionalHash.Sha256, 32, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA65-RSA3072-PKCS15-SHA512</c>: ML-DSA-65 with RSASSA-PKCS1-v1_5 and a 3072-bit RSA key.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa65Rsa3072Pkcs15Sha512 = new(
        "id-MLDSA65-RSA3072-PKCS15-SHA512", "1.3.6.1.5.5.7.6.42", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa65,
        CompositeTraditionalKind.RsaPkcs1, 3072, CompositeTraditionalHash.Sha256, 0, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA65-RSA4096-PSS-SHA512</c>: ML-DSA-65 with RSASSA-PSS and a 4096-bit RSA key.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa65Rsa4096PssSha512 = new(
        "id-MLDSA65-RSA4096-PSS-SHA512", "1.3.6.1.5.5.7.6.43", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa65,
        CompositeTraditionalKind.RsaPss, 4096, CompositeTraditionalHash.Sha384, 48, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA65-RSA4096-PKCS15-SHA512</c>: ML-DSA-65 with RSASSA-PKCS1-v1_5 and a 4096-bit RSA key.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa65Rsa4096Pkcs15Sha512 = new(
        "id-MLDSA65-RSA4096-PKCS15-SHA512", "1.3.6.1.5.5.7.6.44", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa65,
        CompositeTraditionalKind.RsaPkcs1, 4096, CompositeTraditionalHash.Sha384, 0, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA65-ECDSA-P256-SHA512</c>: ML-DSA-65 with ECDSA on secp256r1.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa65EcdsaP256Sha512 = new(
        "id-MLDSA65-ECDSA-P256-SHA512", "1.3.6.1.5.5.7.6.45", "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa65,
        CompositeTraditionalKind.Ecdsa, 0, CompositeTraditionalHash.Sha256, 0, CompositeCurve.Secp256r1);

    /// <summary>The algorithm <c>id-MLDSA65-ECDSA-P384-SHA512</c>: ML-DSA-65 with ECDSA on secp384r1.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa65EcdsaP384Sha512 = new(
        "id-MLDSA65-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.46", "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa65,
        CompositeTraditionalKind.Ecdsa, 0, CompositeTraditionalHash.Sha384, 0, CompositeCurve.Secp384r1);

    /// <summary>The algorithm <c>id-MLDSA65-ECDSA-brainpoolP256r1-SHA512</c>: ML-DSA-65 with ECDSA on brainpoolP256r1.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa65EcdsaBrainpoolP256r1Sha512 = new(
        "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "1.3.6.1.5.5.7.6.47", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa65,
        CompositeTraditionalKind.Ecdsa, 0, CompositeTraditionalHash.Sha256, 0, CompositeCurve.BrainpoolP256r1);

    /// <summary>The algorithm <c>id-MLDSA65-Ed25519-SHA512</c>: ML-DSA-65 with Ed25519.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa65Ed25519Sha512 = new(
        "id-MLDSA65-Ed25519-SHA512", "1.3.6.1.5.5.7.6.48", "COMPSIG-MLDSA65-Ed25519-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa65,
        CompositeTraditionalKind.Ed25519, 0, CompositeTraditionalHash.None, 0, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA87-ECDSA-P384-SHA512</c>: ML-DSA-87 with ECDSA on secp384r1.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa87EcdsaP384Sha512 = new(
        "id-MLDSA87-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.49", "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa87,
        CompositeTraditionalKind.Ecdsa, 0, CompositeTraditionalHash.Sha384, 0, CompositeCurve.Secp384r1);

    /// <summary>The algorithm <c>id-MLDSA87-ECDSA-brainpoolP384r1-SHA512</c>: ML-DSA-87 with ECDSA on brainpoolP384r1.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa87EcdsaBrainpoolP384r1Sha512 = new(
        "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "1.3.6.1.5.5.7.6.50", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa87,
        CompositeTraditionalKind.Ecdsa, 0, CompositeTraditionalHash.Sha384, 0, CompositeCurve.BrainpoolP384r1);

    /// <summary>The algorithm <c>id-MLDSA87-Ed448-SHAKE256</c>: ML-DSA-87 with Ed448.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa87Ed448Shake256 = new(
        "id-MLDSA87-Ed448-SHAKE256", "1.3.6.1.5.5.7.6.51", "COMPSIG-MLDSA87-Ed448-SHAKE256",
        CompositePreHash.Shake256, CompositeMlDsaParameterSet.MlDsa87,
        CompositeTraditionalKind.Ed448, 0, CompositeTraditionalHash.None, 0, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA87-RSA3072-PSS-SHA512</c>: ML-DSA-87 with RSASSA-PSS and a 3072-bit RSA key.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa87Rsa3072PssSha512 = new(
        "id-MLDSA87-RSA3072-PSS-SHA512", "1.3.6.1.5.5.7.6.52", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa87,
        CompositeTraditionalKind.RsaPss, 3072, CompositeTraditionalHash.Sha256, 32, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA87-RSA4096-PSS-SHA512</c>: ML-DSA-87 with RSASSA-PSS and a 4096-bit RSA key.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa87Rsa4096PssSha512 = new(
        "id-MLDSA87-RSA4096-PSS-SHA512", "1.3.6.1.5.5.7.6.53", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa87,
        CompositeTraditionalKind.RsaPss, 4096, CompositeTraditionalHash.Sha384, 48, CompositeCurve.None);

    /// <summary>The algorithm <c>id-MLDSA87-ECDSA-P521-SHA512</c>: ML-DSA-87 with ECDSA on secp521r1.</summary>
    public static readonly CompositeMlDsaAlgorithm MlDsa87EcdsaP521Sha512 = new(
        "id-MLDSA87-ECDSA-P521-SHA512", "1.3.6.1.5.5.7.6.54", "COMPSIG-MLDSA87-ECDSA-P521-SHA512",
        CompositePreHash.Sha512, CompositeMlDsaParameterSet.MlDsa87,
        CompositeTraditionalKind.Ecdsa, 0, CompositeTraditionalHash.Sha512, 0, CompositeCurve.Secp521r1);

    /// <summary>The eighteen algorithms of RFC 10073, in the order of their object identifiers.</summary>
    public static IReadOnlyList<CompositeMlDsaAlgorithm> All { get; } = Array.AsReadOnly(new[]
    {
        MlDsa44Rsa2048PssSha256,
        MlDsa44Rsa2048Pkcs15Sha256,
        MlDsa44Ed25519Sha512,
        MlDsa44EcdsaP256Sha256,
        MlDsa65Rsa3072PssSha512,
        MlDsa65Rsa3072Pkcs15Sha512,
        MlDsa65Rsa4096PssSha512,
        MlDsa65Rsa4096Pkcs15Sha512,
        MlDsa65EcdsaP256Sha512,
        MlDsa65EcdsaP384Sha512,
        MlDsa65EcdsaBrainpoolP256r1Sha512,
        MlDsa65Ed25519Sha512,
        MlDsa87EcdsaP384Sha512,
        MlDsa87EcdsaBrainpoolP384r1Sha512,
        MlDsa87Ed448Shake256,
        MlDsa87Rsa3072PssSha512,
        MlDsa87Rsa4096PssSha512,
        MlDsa87EcdsaP521Sha512,
    });

    private CompositeMlDsaAlgorithm(
        string name,
        string oid,
        string label,
        CompositePreHash preHash,
        CompositeMlDsaParameterSet mlDsaParameterSet,
        CompositeTraditionalKind traditionalKind,
        int rsaModulusBits,
        CompositeTraditionalHash traditionalHash,
        int pssSaltLength,
        CompositeCurve curve)
    {
        if (!name.StartsWith(RfcNamePrefix, StringComparison.Ordinal))
            throw new ArgumentException($"The RFC name of a Composite ML-DSA algorithm starts with '{RfcNamePrefix}'.", nameof(name));

        Name = name;
        ProductName = name.Substring(RfcNamePrefix.Length);
        Oid = oid;
        Label = label;
        PreHash = preHash;
        MlDsaParameterSet = mlDsaParameterSet;
        TraditionalKind = traditionalKind;
        RsaModulusBits = rsaModulusBits;
        TraditionalHash = traditionalHash;
        PssSaltLength = pssSaltLength;
        Curve = curve;
    }

    /// <summary>The name the RFC gives the algorithm, for example <c>id-MLDSA65-ECDSA-P384-SHA512</c>.</summary>
    public string Name { get; }

    /// <summary>
    /// The name the product uses for the algorithm, as a key algorithm and as a signature
    /// algorithm alike: the RFC name without the <c>id-</c> prefix, for example
    /// <c>MLDSA65-ECDSA-P384-SHA512</c>.
    /// </summary>
    public string ProductName { get; }

    /// <summary>The object identifier in dotted form. It names both the key and the signature (RFC 10073 §5).</summary>
    public string Oid { get; }

    /// <summary>
    /// The label: ASCII text that goes into the message representative M' and is also the
    /// ML-DSA context string (RFC 10073 §2.2, §3.2).
    /// </summary>
    public string Label { get; }

    /// <summary>The pre-hash function PH applied to the message.</summary>
    public CompositePreHash PreHash { get; }

    /// <summary>The ML-DSA parameter set of the first component.</summary>
    public CompositeMlDsaParameterSet MlDsaParameterSet { get; }

    /// <summary>The traditional signature scheme of the second component.</summary>
    public CompositeTraditionalKind TraditionalKind { get; }

    /// <summary>The RSA modulus size in bits, or zero when the traditional component is not RSA.</summary>
    public int RsaModulusBits { get; }

    /// <summary>
    /// The hash the traditional scheme applies to M'. For RSASSA-PSS it is also the hash of the
    /// MGF1 mask generation function.
    /// </summary>
    public CompositeTraditionalHash TraditionalHash { get; }

    /// <summary>The RSASSA-PSS salt length in bytes, or zero when the traditional component is not RSASSA-PSS.</summary>
    public int PssSaltLength { get; }

    /// <summary>The named curve, or <see cref="CompositeCurve.None"/> when the traditional component is not ECDSA.</summary>
    public CompositeCurve Curve { get; }

    /// <summary>
    /// Why this library cannot generate, sign or verify with the algorithm, or null when it can.
    /// BouncyCastle 2.7.0 carries every primitive the eighteen algorithms need, so no row sets it.
    /// </summary>
    public string? UnsupportedReason { get; private init; }

    /// <summary>True when this library can generate, sign and verify with the algorithm.</summary>
    public bool IsSupported => UnsupportedReason is null;

    /// <summary>The fixed length in bytes of the ML-DSA public key (RFC 10073 §4).</summary>
    public int MlDsaPublicKeyLength => MlDsaParameterSet switch
    {
        CompositeMlDsaParameterSet.MlDsa44 => 1312,
        CompositeMlDsaParameterSet.MlDsa65 => 1952,
        CompositeMlDsaParameterSet.MlDsa87 => 2592,
        _ => throw new InvalidOperationException("Unknown ML-DSA parameter set."),
    };

    /// <summary>The fixed length in bytes of the ML-DSA signature (RFC 10073 §4).</summary>
    public int MlDsaSignatureLength => MlDsaParameterSet switch
    {
        CompositeMlDsaParameterSet.MlDsa44 => 2420,
        CompositeMlDsaParameterSet.MlDsa65 => 3309,
        CompositeMlDsaParameterSet.MlDsa87 => 4627,
        _ => throw new InvalidOperationException("Unknown ML-DSA parameter set."),
    };

    /// <summary>The length in bytes of the pre-hash PH(M).</summary>
    public int PreHashLength => PreHash switch
    {
        CompositePreHash.Sha256 => 32,
        CompositePreHash.Sha512 => 64,
        CompositePreHash.Shake256 => 64,
        _ => throw new InvalidOperationException("Unknown pre-hash."),
    };

    /// <summary>
    /// Finds an algorithm by its RFC name (<c>id-MLDSA65-ECDSA-P384-SHA512</c>) or by its product
    /// name (<c>MLDSA65-ECDSA-P384-SHA512</c>), ignoring letter case. Returns null when there is none.
    /// </summary>
    public static CompositeMlDsaAlgorithm? FindByName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        foreach (var algorithm in All)
        {
            if (string.Equals(algorithm.Name, name, StringComparison.OrdinalIgnoreCase))
                return algorithm;
            if (string.Equals(algorithm.ProductName, name, StringComparison.OrdinalIgnoreCase))
                return algorithm;
        }
        return null;
    }

    /// <summary>Finds an algorithm by its object identifier in dotted form. Returns null when there is none.</summary>
    public static CompositeMlDsaAlgorithm? FindByOid(string oid)
    {
        ArgumentNullException.ThrowIfNull(oid);
        foreach (var algorithm in All)
        {
            if (string.Equals(algorithm.Oid, oid, StringComparison.Ordinal))
                return algorithm;
        }
        return null;
    }

    /// <summary>Returns the thirty-two ASCII bytes of <see cref="Prefix"/>.</summary>
    public static byte[] GetPrefixBytes() => Encoding.ASCII.GetBytes(Prefix);

    /// <summary>Returns the ASCII bytes of <see cref="Label"/>.</summary>
    public byte[] GetLabelBytes() => Encoding.ASCII.GetBytes(Label);

    /// <inheritdoc />
    public override string ToString() => Name;
}
