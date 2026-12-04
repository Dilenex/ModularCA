using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Operators.Utilities;

namespace ModularCA.Shared.Signing;

/// <summary>
/// The signature algorithm a signing request names, as the algorithm string the key handles and
/// BouncyCastle already accept: <c>SHA256withRSA</c>, <c>SHA384withECDSA</c>, <c>Ed25519</c>,
/// <c>ML-DSA-65</c> and so on. Wrapping the string keeps the contract typed without inventing a
/// second vocabulary for something every layer below already agrees on. A Composite ML-DSA
/// algorithm (RFC 10073) is named by its product name, <c>MLDSA65-ECDSA-P384-SHA512</c>, which
/// BouncyCastle does not know; <see cref="ToAlgorithmIdentifier"/> and the key handles resolve it.
/// </summary>
/// <param name="Name">The normalized algorithm name, hyphen-free for the classical hash prefixes.</param>
public readonly record struct SignatureAlgorithm(string Name)
{
    /// <summary>
    /// Wraps an algorithm name, normalizing the classical hash prefix so <c>SHA-256withRSA</c>
    /// and <c>SHA256withRSA</c> name the same algorithm. A composite name is kept as given.
    /// </summary>
    public static SignatureAlgorithm FromName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("A signature algorithm name is required.", nameof(name));
        return new SignatureAlgorithm(CertificateUtil.NormalizeSigAlgName(name));
    }

    /// <summary>
    /// The algorithm a key of this type signs with, by the same curve-to-hash pairing every
    /// signing path in the node already uses. The public key is the signer's own, not its
    /// issuer's: how a CA was signed says nothing about how it signs.
    /// </summary>
    public static SignatureAlgorithm ForPublicKey(AsymmetricKeyParameter publicKey)
        => FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(publicKey));

    /// <summary>
    /// The AlgorithmIdentifier a structure signed with this algorithm carries. A composite
    /// algorithm is its object identifier with the parameters absent (RFC 10073 §5); every other
    /// name resolves through <see cref="DefaultSignatureAlgorithmFinder"/>, as before.
    /// </summary>
    public AlgorithmIdentifier ToAlgorithmIdentifier()
    {
        CompositeMlDsaAlgorithm? composite = CompositeMlDsaAlgorithm.FindByName(Name);
        if (composite is not null)
            return new AlgorithmIdentifier(new DerObjectIdentifier(composite.Oid));
        return DefaultSignatureAlgorithmFinder.Instance.Find(Name);
    }

    /// <inheritdoc />
    public override string ToString() => Name;
}
