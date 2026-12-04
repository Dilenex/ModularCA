using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;

namespace ModularCA.Shared.Signing;

/// <summary>
/// Builds a PKCS#10 certification request for a key that may be a Composite ML-DSA key
/// (RFC 10073). Replaces the <see cref="Pkcs10CertificationRequest"/> constructors that take a
/// public key or an algorithm name: those go through BouncyCastle's own factories, which refuse
/// a composite key and do not know a composite name. Reading a request from its encoding is
/// still <c>new Pkcs10CertificationRequest(der)</c>.
/// </summary>
public static class CertificationRequests
{
    /// <summary>
    /// A request for <paramref name="publicKey"/> under <paramref name="subject"/>, signed by
    /// <paramref name="signer"/>: a <see cref="PrivateKeySignatureFactory"/> for a key in hand,
    /// a <see cref="SigningServiceSignatureFactory"/> for a key the signer holds.
    /// </summary>
    public static Pkcs10CertificationRequest Create(
        ISignatureFactory signer, X509Name subject, AsymmetricKeyParameter publicKey, Asn1Set? attributes)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(publicKey);
        return new Pkcs10CertificationRequest(signer, subject, KeyCodec.SubjectPublicKeyInfoOf(publicKey), attributes);
    }

    /// <summary>
    /// A request for the public key of <paramref name="keyPair"/>, signed with its private key
    /// under <paramref name="algorithm"/>, as a server signs the request for a key it has just
    /// generated for a subject. A composite key signs with both halves.
    /// </summary>
    /// <exception cref="Org.BouncyCastle.Security.InvalidKeyException">The key and the algorithm do not belong together.</exception>
    public static Pkcs10CertificationRequest CreateSelfSigned(
        SignatureAlgorithm algorithm, X509Name subject, AsymmetricCipherKeyPair keyPair, Asn1Set? attributes)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        return Create(new PrivateKeySignatureFactory(algorithm, keyPair.Private), subject, keyPair.Public, attributes);
    }
}
