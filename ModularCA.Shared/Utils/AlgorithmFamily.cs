using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Utils;

/// <summary>
/// Sorts a public-key algorithm into the family the post-quantum readiness report counts it
/// under, on the assumption of <c>docs/plans/post-quantum-roadmap.md</c>: RSA, ECDSA, EdDSA and
/// DSA are <see cref="Classical"/>; ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and ML-KEM (FIPS 203) are
/// <see cref="PostQuantum"/>; a Composite ML-DSA algorithm (RFC 10073) is <see cref="Composite"/>,
/// post-quantum with a classical half. A name this does not know is <see cref="Unknown"/>: it is
/// never taken for post-quantum.
/// </summary>
public static class AlgorithmFamily
{
    /// <summary>RSA, ECDSA, Ed25519, Ed448 or DSA.</summary>
    public const string Classical = "classical";

    /// <summary>ML-DSA, SLH-DSA or ML-KEM.</summary>
    public const string PostQuantum = "postQuantum";

    /// <summary>Composite ML-DSA: an ML-DSA half and a classical half, both of which must verify.</summary>
    public const string Composite = "composite";

    /// <summary>A key that is not a public key at all, such as an HMAC secret.</summary>
    public const string Symmetric = "symmetric";

    /// <summary>No algorithm is on record, or the name is not one this knows.</summary>
    public const string Unknown = "unknown";

    /// <summary>
    /// The family of an algorithm by name, ignoring case: a key algorithm as a request row or
    /// <see cref="KeyAlgorithmPolicy.DetectKeyAlgorithm"/> names it (<c>RSA</c>, <c>ECDSA</c>,
    /// <c>ML-DSA-65</c>, <c>ML-KEM-768</c>, <c>MLDSA65-ECDSA-P384-SHA512</c>), a key algorithm with a
    /// size as a sunset rule names it (<c>RSA-2048</c>, <c>ECDSA-P-256</c>), or a signature algorithm
    /// (<c>SHA256withRSA</c>, <c>SHA384withECDSA</c>).
    /// </summary>
    /// <param name="algorithm">The name, or null.</param>
    public static string OfName(string? algorithm)
    {
        var name = algorithm?.Trim();
        if (string.IsNullOrEmpty(name))
            return Unknown;
        if (CompositeMlDsaAlgorithm.FindByName(name) is not null)
            return Composite;

        var upper = name.ToUpperInvariant();
        if (upper.StartsWith("ML-DSA", StringComparison.Ordinal) || upper.StartsWith("SLH-DSA", StringComparison.Ordinal)
            || upper.StartsWith("ML-KEM", StringComparison.Ordinal)
            || upper is "DILITHIUM" or "SPHINCSPLUS")
            return PostQuantum;

        var with = upper.IndexOf("WITH", StringComparison.Ordinal);
        var key = with >= 0 ? upper[(with + 4)..] : upper;
        if (key.StartsWith("RSA", StringComparison.Ordinal) || key.StartsWith("EC", StringComparison.Ordinal)
            || key.StartsWith("DSA", StringComparison.Ordinal) || key is "ED25519" or "ED448")
            return Classical;
        return Unknown;
    }

    /// <summary>The family of a key, from the key itself.</summary>
    /// <param name="key">A public or private key, or null.</param>
    public static string OfKey(AsymmetricKeyParameter? key)
        => key is null ? Unknown : OfName(KeyAlgorithmPolicy.DetectKeyAlgorithm(key));

    /// <summary>
    /// The family of the algorithm a certificate is signed with, which is its issuer's: by the
    /// signature's object identifier, so an identifier that is neither Composite ML-DSA nor one
    /// of <see cref="KeyAlgorithmPolicy.PostQuantumOids"/> is classical.
    /// </summary>
    /// <param name="certificate">The certificate.</param>
    public static string OfSignatureOn(X509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (CompositeMlDsaAlgorithm.FindByOid(certificate.SigAlgOid) is not null)
            return Composite;
        return KeyAlgorithmPolicy.PostQuantumOids.Contains(certificate.SigAlgOid) ? PostQuantum : Classical;
    }

    /// <summary>
    /// A key as a table names it: <c>RSA 4096</c>, <c>ECDSA P-384</c>, <c>Ed25519</c>,
    /// <c>ML-DSA-65</c>, or a composite's product name.
    /// </summary>
    /// <param name="key">The public key.</param>
    public static string Describe(AsymmetricKeyParameter key)
    {
        KeyAlgorithmPolicy.IsAllowedPublicKey(key, out var description);
        return description;
    }

    /// <summary>
    /// The two halves of a Composite ML-DSA algorithm, as the console names them
    /// (<c>shared/common/src/compositeMlDsa.ts</c>): <c>ML-DSA-65</c> and <c>ECDSA P-384</c>,
    /// <c>Ed25519</c> or <c>RSA 3072 PSS</c>. Null for any other name.
    /// </summary>
    /// <param name="algorithm">A composite's RFC name or product name.</param>
    public static (string PostQuantum, string Classical)? CompositeHalves(string? algorithm)
    {
        if (string.IsNullOrWhiteSpace(algorithm) || CompositeMlDsaAlgorithm.FindByName(algorithm.Trim()) is not { } composite)
            return null;
        var mlDsa = composite.MlDsaParameterSet switch
        {
            CompositeMlDsaParameterSet.MlDsa44 => "ML-DSA-44",
            CompositeMlDsaParameterSet.MlDsa65 => "ML-DSA-65",
            _ => "ML-DSA-87",
        };
        var classical = composite.TraditionalKind switch
        {
            CompositeTraditionalKind.RsaPss => $"RSA {composite.RsaModulusBits} PSS",
            CompositeTraditionalKind.RsaPkcs1 => $"RSA {composite.RsaModulusBits} PKCS#1 v1.5",
            CompositeTraditionalKind.Ed25519 => "Ed25519",
            CompositeTraditionalKind.Ed448 => "Ed448",
            _ => "ECDSA " + composite.Curve switch
            {
                CompositeCurve.Secp256r1 => "P-256",
                CompositeCurve.Secp384r1 => "P-384",
                CompositeCurve.Secp521r1 => "P-521",
                CompositeCurve.BrainpoolP256r1 => "brainpoolP256r1",
                _ => "brainpoolP384r1",
            },
        };
        return (mlDsa, classical);
    }
}
