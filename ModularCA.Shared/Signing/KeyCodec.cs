using System.Security.Cryptography;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Signing;

/// <summary>
/// The one place a key is turned into its encoded form and back. BouncyCastle 2.7.0 knows the
/// Composite ML-DSA object identifiers (RFC 10073) and nothing else about them, so each method
/// here handles a composite key itself and hands every other input to the BouncyCastle factory
/// it replaces, as it was given. A structure that names a composite algorithm and does not hold
/// a well-formed key of it is refused with <see cref="InvalidKeyException"/>; it never reaches
/// BouncyCastle.
/// </summary>
public static class KeyCodec
{
    /// <summary>
    /// The public key a SubjectPublicKeyInfo carries. Replaces
    /// <see cref="PublicKeyFactory.CreateKey(SubjectPublicKeyInfo)"/>.
    /// </summary>
    /// <exception cref="InvalidKeyException">The structure names a composite algorithm and its key does not decode.</exception>
    public static AsymmetricKeyParameter PublicKey(SubjectPublicKeyInfo subjectPublicKeyInfo)
    {
        CompositeMlDsaAlgorithm? composite = subjectPublicKeyInfo is null ? null : CompositeNamedBy(subjectPublicKeyInfo.Algorithm);
        if (composite is null)
            return PublicKeyFactory.CreateKey(subjectPublicKeyInfo);
        return CompositePublicKey(subjectPublicKeyInfo!.GetEncoded(Asn1Encodable.Der), composite);
    }

    /// <summary>
    /// The public key a DER SubjectPublicKeyInfo carries. Replaces
    /// <see cref="PublicKeyFactory.CreateKey(byte[])"/>. A composite key is decoded from the
    /// bytes as given, so an encoding that is not DER is refused.
    /// </summary>
    /// <exception cref="InvalidKeyException">The structure names a composite algorithm and its key does not decode.</exception>
    public static AsymmetricKeyParameter PublicKey(byte[] subjectPublicKeyInfoDer)
    {
        CompositeMlDsaAlgorithm? composite = CompositeNamedIn(subjectPublicKeyInfoDer, algorithmIdentifierIndex: 0);
        if (composite is null)
            return PublicKeyFactory.CreateKey(subjectPublicKeyInfoDer);
        return CompositePublicKey(subjectPublicKeyInfoDer, composite);
    }

    /// <summary>
    /// The public key a certificate certifies. Replaces <see cref="X509Certificate.GetPublicKey"/>.
    /// </summary>
    /// <exception cref="InvalidKeyException">The certificate names a composite algorithm and its key does not decode.</exception>
    public static AsymmetricKeyParameter PublicKeyOf(X509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        SubjectPublicKeyInfo subjectPublicKeyInfo = certificate.CertificateStructure.SubjectPublicKeyInfo;
        CompositeMlDsaAlgorithm? composite = CompositeNamedBy(subjectPublicKeyInfo.Algorithm);
        if (composite is null)
            return certificate.GetPublicKey();
        return CompositePublicKey(subjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der), composite);
    }

    /// <summary>
    /// The public key a PKCS#10 request asks to have certified. Replaces
    /// <see cref="Pkcs10CertificationRequest.GetPublicKey"/>.
    /// </summary>
    /// <exception cref="InvalidKeyException">The request names a composite algorithm and its key does not decode.</exception>
    public static AsymmetricKeyParameter PublicKeyOf(Pkcs10CertificationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        SubjectPublicKeyInfo subjectPublicKeyInfo = request.GetCertificationRequestInfo().SubjectPublicKeyInfo;
        CompositeMlDsaAlgorithm? composite = CompositeNamedBy(subjectPublicKeyInfo.Algorithm);
        if (composite is null)
            return request.GetPublicKey();
        return CompositePublicKey(subjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der), composite);
    }

    /// <summary>
    /// The SubjectPublicKeyInfo of a public key. Replaces
    /// <see cref="SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(AsymmetricKeyParameter)"/>.
    /// A composite key is written as RFC 10073 §5 lays it out: its object identifier with the
    /// parameters absent, and the serialized key in the bit string.
    /// </summary>
    public static SubjectPublicKeyInfo SubjectPublicKeyInfoOf(AsymmetricKeyParameter publicKey)
    {
        if (publicKey is CompositeMlDsaPublicKey composite)
            return SubjectPublicKeyInfo.GetInstance(composite.GetSubjectPublicKeyInfo());
        return SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);
    }

    /// <summary>
    /// The private key a PKCS#8 PrivateKeyInfo carries. Replaces
    /// <see cref="PrivateKeyFactory.CreateKey(PrivateKeyInfo)"/>.
    /// </summary>
    /// <exception cref="InvalidKeyException">The structure names a composite algorithm and its key does not decode.</exception>
    public static AsymmetricKeyParameter PrivateKey(PrivateKeyInfo privateKeyInfo)
    {
        CompositeMlDsaAlgorithm? composite = privateKeyInfo is null ? null : CompositeNamedBy(privateKeyInfo.PrivateKeyAlgorithm);
        if (composite is null)
            return PrivateKeyFactory.CreateKey(privateKeyInfo);

        byte[] der = privateKeyInfo!.GetEncoded(Asn1Encodable.Der);
        try
        {
            return CompositePrivateKey(der, composite);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>
    /// The private key a DER PKCS#8 structure carries. Replaces
    /// <see cref="PrivateKeyFactory.CreateKey(byte[])"/>. A composite key is decoded from the
    /// bytes as given: one entry holding both halves, in the form of RFC 10073 §5. The caller
    /// clears the array, as before.
    /// </summary>
    /// <exception cref="InvalidKeyException">The structure names a composite algorithm and its key does not decode.</exception>
    public static AsymmetricKeyParameter PrivateKey(byte[] pkcs8Der)
    {
        CompositeMlDsaAlgorithm? composite = CompositeNamedIn(pkcs8Der, algorithmIdentifierIndex: 1);
        if (composite is null)
            return PrivateKeyFactory.CreateKey(pkcs8Der);
        return CompositePrivateKey(pkcs8Der, composite);
    }

    /// <summary>
    /// The PKCS#8 PrivateKeyInfo of a private key. Replaces
    /// <see cref="PrivateKeyInfoFactory.CreatePrivateKeyInfo(AsymmetricKeyParameter)"/>. A
    /// composite key is one structure holding both halves, in the form of RFC 10073 §5, so a
    /// store that keeps it keeps the halves together.
    /// </summary>
    public static PrivateKeyInfo PrivateKeyInfoOf(AsymmetricKeyParameter privateKey)
    {
        if (privateKey is not CompositeMlDsaPrivateKey composite)
            return PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

        byte[] der = composite.GetPkcs8();
        try
        {
            return PrivateKeyInfo.GetInstance(Asn1Object.FromByteArray(der));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>The Composite ML-DSA algorithm an algorithm identifier names, or null when it names another.</summary>
    private static CompositeMlDsaAlgorithm? CompositeNamedBy(AlgorithmIdentifier algorithm)
        => CompositeMlDsaAlgorithm.FindByOid(algorithm.Algorithm.Id);

    /// <summary>
    /// The Composite ML-DSA algorithm that encoded bytes name: the object identifier that starts
    /// the SEQUENCE at <paramref name="algorithmIdentifierIndex"/> of the outer SEQUENCE (0 in a
    /// SubjectPublicKeyInfo, 1 in a PKCS#8 structure). Null when the bytes name another
    /// algorithm or are no such structure, which is then BouncyCastle's to read or to refuse.
    /// </summary>
    private static CompositeMlDsaAlgorithm? CompositeNamedIn(byte[] der, int algorithmIdentifierIndex)
    {
        try
        {
            if (Asn1Object.FromByteArray(der) is not Asn1Sequence structure || structure.Count <= algorithmIdentifierIndex)
                return null;
            if (structure[algorithmIdentifierIndex].ToAsn1Object() is not Asn1Sequence algorithmIdentifier || algorithmIdentifier.Count == 0)
                return null;
            if (algorithmIdentifier[0].ToAsn1Object() is not DerObjectIdentifier oid)
                return null;
            return CompositeMlDsaAlgorithm.FindByOid(oid.Id);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static CompositeMlDsaPublicKey CompositePublicKey(byte[] subjectPublicKeyInfoDer, CompositeMlDsaAlgorithm algorithm)
    {
        if (CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(subjectPublicKeyInfoDer, out CompositeMlDsaPublicKey? publicKey))
            return publicKey;
        throw new InvalidKeyException(
            $"The SubjectPublicKeyInfo names {algorithm.ProductName} and does not hold a well-formed key of that algorithm.");
    }

    private static CompositeMlDsaPrivateKey CompositePrivateKey(byte[] pkcs8Der, CompositeMlDsaAlgorithm algorithm)
    {
        if (CompositeMlDsaPrivateKey.TryDecodePkcs8(pkcs8Der, out CompositeMlDsaPrivateKey? privateKey))
            return privateKey;
        throw new InvalidKeyException(
            $"The PKCS#8 structure names {algorithm.ProductName} and does not hold a well-formed key of that algorithm.");
    }
}
