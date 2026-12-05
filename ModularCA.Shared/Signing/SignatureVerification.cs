using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Security.Certificates;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Signing;

/// <summary>
/// Verifies the signature on a certificate, a CRL, a PKCS#10 request, an OCSP request or raw
/// bytes under a public key that may be a Composite ML-DSA key (RFC 10073). A composite
/// signature is verified here, both halves, with the empty context; for every other key the
/// outcome is the one BouncyCastle's own verification gives.
/// </summary>
public static class SignatureVerification
{
    /// <summary>
    /// Verifies that <paramref name="certificate"/> is signed by <paramref name="issuerPublicKey"/>.
    /// Replaces <see cref="X509Certificate.Verify(AsymmetricKeyParameter)"/> and throws as it does.
    /// </summary>
    /// <exception cref="CertificateException">
    /// The certificate names one algorithm outside and another inside, or a composite algorithm with parameters inside.
    /// </exception>
    /// <exception cref="Org.BouncyCastle.Security.InvalidKeyException">The signature does not verify under the key.</exception>
    public static void VerifyCertificate(X509Certificate certificate, AsymmetricKeyParameter issuerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (IsCompositeWithParameters(certificate.CertificateStructure.TbsCertificate.Signature))
            throw new CertificateException("The certificate names a Composite ML-DSA signature algorithm with parameters; they must be absent.");
        certificate.Verify(new SignatureVerifierFactoryProvider(issuerPublicKey));
    }

    /// <summary>
    /// Verifies that <paramref name="crl"/> is signed by <paramref name="issuerPublicKey"/>.
    /// Replaces <see cref="X509Crl.Verify(AsymmetricKeyParameter)"/> and throws as it does.
    /// </summary>
    /// <exception cref="CrlException">
    /// The CRL names one algorithm outside and another inside, or a composite algorithm with parameters inside.
    /// </exception>
    /// <exception cref="Org.BouncyCastle.Security.InvalidKeyException">The signature does not verify under the key.</exception>
    public static void VerifyCrl(X509Crl crl, AsymmetricKeyParameter issuerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(crl);
        if (IsCompositeWithParameters(crl.CertificateList.TbsCertList.Signature))
            throw new CrlException("The CRL names a Composite ML-DSA signature algorithm with parameters; they must be absent.");
        crl.Verify(new SignatureVerifierFactoryProvider(issuerPublicKey));
    }

    /// <summary>
    /// Whether <paramref name="request"/> is signed by the key it asks to have certified.
    /// Replaces <see cref="Pkcs10CertificationRequest.Verify()"/>. A request over a composite key
    /// verifies only when both halves of its signature do. A request over an ML-KEM key does not
    /// verify, whatever it is signed with: that key cannot sign (<see cref="AsksToCertifyKeyThatCannotSign"/>).
    /// </summary>
    public static bool VerifyRequest(Pkcs10CertificationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (AsksToCertifyKeyThatCannotSign(request))
            return false;
        return request.Verify(new SignatureVerifierFactoryProvider(KeyCodec.PublicKeyOf(request)));
    }

    /// <summary>
    /// Whether <paramref name="request"/> asks to certify a key that cannot sign: an ML-KEM key,
    /// by the object identifier of its SubjectPublicKeyInfo. Such a request proves nothing about
    /// the key, since the key could not have signed it.
    /// </summary>
    public static bool AsksToCertifyKeyThatCannotSign(Pkcs10CertificationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Kem.MlKem.NameOfOid(request.GetCertificationRequestInfo().SubjectPublicKeyInfo.Algorithm.Algorithm.Id) is not null;
    }

    /// <summary>
    /// Whether <paramref name="request"/>, a signed OCSP request, is signed by
    /// <paramref name="requesterPublicKey"/>. Replaces <see cref="OcspReq.Verify(AsymmetricKeyParameter)"/>
    /// and throws as it does when neither the key nor the algorithm the request names is
    /// composite. A composite signature is verified over the DER <c>tbsRequest</c>.
    /// </summary>
    /// <exception cref="OcspException">The request is not signed, or BouncyCastle could not process its signature.</exception>
    /// <exception cref="InvalidKeyException">The key and the algorithm do not belong together, or a composite algorithm carries parameters.</exception>
    public static bool VerifyOcspRequest(OcspReq request, AsymmetricKeyParameter requesterPublicKey)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(requesterPublicKey);
        AlgorithmIdentifier? algorithm = request.SignatureAlgorithm;
        if (algorithm is null)
            return request.Verify(requesterPublicKey);
        if (requesterPublicKey is not CompositeMlDsaPublicKey && CompositeMlDsaAlgorithm.FindByOid(algorithm.Algorithm.Id) is null)
            return request.Verify(requesterPublicKey);
        return VerifyRaw(algorithm, requesterPublicKey, request.GetTbsRequest(), request.GetSignature());
    }

    /// <summary>
    /// Whether <paramref name="signature"/> is a signature over <paramref name="data"/> under
    /// <paramref name="publicKey"/> with the algorithm <paramref name="algorithm"/> names. A
    /// composite key verifies only its own algorithm, named with the parameters absent, and a
    /// composite algorithm is verified only by a composite key. For every other key and
    /// algorithm the signer is the one <see cref="SignerUtilities.GetSigner(string)"/> gives
    /// for the object identifier, which does not read the identifier's parameters: an
    /// RSASSA-PSS signature is verified with that signer's default parameters.
    /// </summary>
    /// <exception cref="InvalidKeyException">The key and the algorithm do not belong together, or a composite algorithm carries parameters.</exception>
    public static bool VerifyRaw(AlgorithmIdentifier algorithm, AsymmetricKeyParameter publicKey, byte[] data, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        if (IsCompositeWithParameters(algorithm))
            throw new InvalidKeyException("The signature names a Composite ML-DSA algorithm with parameters; they must be absent.");
        return VerifyRaw(algorithm.Algorithm.Id, publicKey, data, signature);
    }

    /// <summary>
    /// Whether <paramref name="signature"/> is a signature over <paramref name="data"/> under
    /// <paramref name="publicKey"/> with <paramref name="algorithm"/>: a name or dotted object
    /// identifier <see cref="SignerUtilities.GetSigner(string)"/> accepts, or a Composite ML-DSA
    /// algorithm by product name, RFC name or object identifier. A composite signature is
    /// verified with the empty context; a composite key verifies only its own algorithm, and a
    /// composite algorithm is verified only by a composite key. Replaces a signer taken from
    /// <see cref="SignerUtilities"/> to verify, and throws as that does for every other input,
    /// except that a signature the verifier cannot process (an RSA signature at or above the
    /// modulus) does not verify instead of throwing.
    /// </summary>
    /// <exception cref="InvalidKeyException">The key and the algorithm do not belong together, or the key is an ML-KEM key, which signs nothing.</exception>
    public static bool VerifyRaw(string algorithm, AsymmetricKeyParameter publicKey, byte[] data, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(data);
        if (publicKey is Org.BouncyCastle.Crypto.Parameters.MLKemKeyParameters mlKem)
            throw new InvalidKeyException(ModularCA.Shared.Utils.KeyAlgorithmPolicy.CannotSignText(Kem.MlKem.NameOf(mlKem)));
        CompositeMlDsaAlgorithm? named = CompositeMlDsaAlgorithm.FindByName(algorithm) ?? CompositeMlDsaAlgorithm.FindByOid(algorithm);

        if (publicKey is CompositeMlDsaPublicKey compositeKey)
        {
            if (!ReferenceEquals(named, compositeKey.Algorithm))
                throw new InvalidKeyException(
                    $"A {compositeKey.Algorithm.ProductName} key verifies only its own algorithm, not {named?.ProductName ?? algorithm}.");
            return CompositeMlDsaSigner.Verify(compositeKey, data, null, signature);
        }
        if (named is not null)
            throw new InvalidKeyException($"The signature is {named.ProductName}; the key presented is not a key of that algorithm.");

        ISigner verifier = SignerUtilities.GetSigner(algorithm);
        verifier.Init(false, publicKey);
        verifier.BlockUpdate(data, 0, data.Length);
        try
        {
            return verifier.VerifySignature(signature);
        }
        catch (CryptoException)
        {
            // BouncyCastle's RSASSA-PSS verifier throws for a signature at or above the modulus.
            return false;
        }
    }

    private static bool IsCompositeWithParameters(AlgorithmIdentifier algorithm)
        => algorithm.Parameters is not null && CompositeMlDsaAlgorithm.FindByOid(algorithm.Algorithm.Id) is not null;
}
