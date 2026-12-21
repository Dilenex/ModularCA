using System.Security.Cryptography;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services.Scep;

/// <summary>
/// The pkcsPKIEnvelope of a CertRep that carries certificates (RFC 8894 §3.3.2): the certs-only
/// PKCS#7 wrapped in a CMS EnvelopedData encrypted to the certificate the request was signed with,
/// the self-signed one of a first enrollment or the existing certificate of a renewal or a poll.
/// </summary>
/// <remarks>
/// <para>
/// An RSA key (<c>rsaEncryption</c>) receives the content key by key transport, RSAES-PKCS1-v1_5,
/// which is what every SCEP client decrypts. An elliptic-curve key on a named curve receives it by
/// ephemeral-static ECDH key agreement (RFC 5753, <c>dhSinglePass-stdDH</c> with the SHA-2 KDF that
/// matches the curve and AES key wrap). RFC 8894 calls an ECDSA key signing-only and describes a
/// password recipient over the challenge password for it; that cannot serve a renewal or a poll,
/// which carry no password, so key agreement, which any CMS implementation opens with the
/// requester's private key, is used instead. The key agreement recipient is built here
/// (<see cref="EcdhRecipientInfoGenerator"/>) rather than by BouncyCastle's generator, whose
/// envelopes <c>openssl cms</c> does not open; the outside validators open this one with OpenSSL.
/// </para>
/// <para>
/// Only an RSA key of at least <see cref="MinimumRsaBits"/> bits and a key on P-256, P-384 or
/// P-521 receive anything. Every other key (a shorter RSA key, another curve or one given by
/// explicit parameters, Ed25519, Ed448, ML-DSA, SLH-DSA, composite, an RSA key restricted to
/// RSASSA-PSS) cannot; the responder refuses such a request with <c>badAlg</c> before it is stored
/// or issued, and never answers it in the clear (<see cref="CanReceive(SubjectPublicKeyInfo)"/>). A key that passes
/// <see cref="CanReceive(SubjectPublicKeyInfo)"/> is one <see cref="Seal"/> encrypts to.
/// </para>
/// <para>
/// The content is encrypted with AES in CBC mode: the key size the client used for its own request
/// envelope when that was AES-CBC, and AES-128-CBC otherwise, which is the algorithm the
/// <c>AES</c> capability of GetCACaps names. DES and triple DES are never used for an answer.
/// </para>
/// </remarks>
internal static class ScepResponseEnvelope
{
    /// <summary>How a requester's key receives the content-encryption key of an answer.</summary>
    internal enum RecipientKind
    {
        /// <summary>The key cannot receive one; the request is refused.</summary>
        None,

        /// <summary>An RSA key: KeyTransRecipientInfo, RSAES-PKCS1-v1_5.</summary>
        KeyTransport,

        /// <summary>An elliptic-curve key on a named curve: KeyAgreeRecipientInfo, ephemeral-static ECDH.</summary>
        KeyAgreement,
    }

    /// <summary>
    /// The shortest RSA modulus an answer is encrypted to. A fixed floor rather than the instance's
    /// key policy, which governs the keys certificates are issued for and is not at hand here: this
    /// key only carries the answer, and is often a throwaway self-signed one.
    /// </summary>
    internal const int MinimumRsaBits = 2048;

    /// <summary>The curves an answer is encrypted to by key agreement: P-256, P-384 and P-521.</summary>
    private static readonly DerObjectIdentifier[] Curves =
        [SecObjectIdentifiers.SecP256r1, SecObjectIdentifiers.SecP384r1, SecObjectIdentifiers.SecP521r1];

    /// <summary>What a refusal tells the client to sign with instead, for the audit row.</summary>
    internal const string WhatCanReceive = "an RSA key of at least 2048 bits, or a P-256, P-384 or P-521 key";

    /// <summary>The content encryption used when the request does not show the client handles another AES key size.</summary>
    internal static readonly string DefaultContentEncryption = CmsEnvelopedGenerator.Aes128Cbc;

    /// <summary>The content encryptions an answer may use, each mirrored when the request envelope used it.</summary>
    private static readonly string[] AesCbc =
        [CmsEnvelopedGenerator.Aes128Cbc, CmsEnvelopedGenerator.Aes192Cbc, CmsEnvelopedGenerator.Aes256Cbc];

    /// <summary>How the key of the certificate <paramref name="requester"/> receives an answer; see <see cref="KindOf(SubjectPublicKeyInfo)"/>.</summary>
    /// <param name="requester">The certificate the request was signed with.</param>
    internal static RecipientKind KindOf(X509Certificate requester)
        => KindOf(requester.CertificateStructure.SubjectPublicKeyInfo);

    /// <summary>
    /// How a key receives an answer: by key transport for an <c>rsaEncryption</c> key of at least
    /// <see cref="MinimumRsaBits"/> bits, by key agreement for an <c>id-ecPublicKey</c> key on P-256,
    /// P-384 or P-521, and not at all for anything else, a key that cannot be read included.
    /// </summary>
    /// <param name="key">The key's SubjectPublicKeyInfo; null receives nothing.</param>
    internal static RecipientKind KindOf(SubjectPublicKeyInfo? key)
    {
        if (key == null)
            return RecipientKind.None;
        var algorithm = key.Algorithm.Algorithm;
        try
        {
            if (algorithm.Equals(PkcsObjectIdentifiers.RsaEncryption))
                return KeyCodec.PublicKey(key) is RsaKeyParameters { IsPrivate: false } rsa
                    && rsa.Modulus.BitLength >= MinimumRsaBits
                    ? RecipientKind.KeyTransport
                    : RecipientKind.None;
            if (algorithm.Equals(X9ObjectIdentifiers.IdECPublicKey))
                return KeyCodec.PublicKey(key) is ECPublicKeyParameters { PublicKeyParamSet: { } curve }
                    && Curves.Any(c => c.Equals(curve))
                    ? RecipientKind.KeyAgreement
                    : RecipientKind.None;
        }
        catch (Exception)
        {
            return RecipientKind.None;
        }
        return RecipientKind.None;
    }

    /// <summary>Whether an answer can be encrypted to <paramref name="requester"/>; see <see cref="KindOf(SubjectPublicKeyInfo)"/>.</summary>
    /// <param name="requester">The certificate the request was signed with.</param>
    internal static bool CanReceive(X509Certificate requester) => KindOf(requester) != RecipientKind.None;

    /// <summary>Whether an answer can be encrypted to a key; see <see cref="KindOf(SubjectPublicKeyInfo)"/>.</summary>
    /// <param name="key">The key's SubjectPublicKeyInfo.</param>
    internal static bool CanReceive(SubjectPublicKeyInfo? key) => KindOf(key) != RecipientKind.None;

    /// <summary>The key of the certificate <paramref name="requester"/>, as <see cref="DescribeKey(SubjectPublicKeyInfo, string?)"/> names it.</summary>
    /// <param name="requester">The certificate the request was signed with.</param>
    internal static string DescribeKey(X509Certificate requester)
        => DescribeKey(requester.CertificateStructure.SubjectPublicKeyInfo, KeyAlgorithmName(requester));

    /// <summary>
    /// A key that cannot receive an answer, as the audit row of a refusal names it: "a 1024-bit RSA
    /// key", "an elliptic-curve key on brainpoolP256r1", "an Ed25519 key".
    /// </summary>
    /// <param name="key">The key's SubjectPublicKeyInfo.</param>
    /// <param name="algorithmName">The key algorithm as the product names it, for any other key.</param>
    internal static string DescribeKey(SubjectPublicKeyInfo key, string? algorithmName)
    {
        var algorithm = key.Algorithm.Algorithm;
        try
        {
            if (algorithm.Equals(PkcsObjectIdentifiers.RsaEncryption) && KeyCodec.PublicKey(key) is RsaKeyParameters rsa)
                return $"a {rsa.Modulus.BitLength}-bit RSA key";
            if (algorithm.Equals(X9ObjectIdentifiers.IdECPublicKey))
            {
                var parameters = key.Algorithm.Parameters;
                if (parameters is DerObjectIdentifier curve)
                    return $"an elliptic-curve key on {ECNamedCurveTable.GetName(curve) ?? curve.Id}";
                return "an elliptic-curve key with explicit parameters";
            }
        }
        catch (Exception)
        {
            // Named by its algorithm below.
        }
        if (algorithm.Equals(PkcsObjectIdentifiers.IdRsassaPss))
            return "an RSA key restricted to RSASSA-PSS";
        var name = string.IsNullOrWhiteSpace(algorithmName) || algorithmName == "Unknown" ? algorithm.Id : algorithmName;
        return $"a {name} key";
    }

    /// <summary>
    /// The key algorithm of <paramref name="requester"/> as a reader would name it, for the audit
    /// row of a refusal: the product's name where it has one, the key's object identifier otherwise.
    /// </summary>
    /// <param name="requester">The certificate the request was signed with.</param>
    internal static string KeyAlgorithmName(X509Certificate requester)
    {
        var algorithm = requester.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm;
        if (algorithm.Equals(PkcsObjectIdentifiers.IdRsassaPss))
            return "RSA restricted to RSASSA-PSS";
        try
        {
            var name = CertificateUtil.ParseCertificate(requester).KeyAlgorithm;
            if (!string.IsNullOrWhiteSpace(name) && name != "Unknown")
                return name;
        }
        catch (Exception)
        {
            // Named by its identifier below.
        }
        return algorithm.Id;
    }

    /// <summary>
    /// The content encryption of an answer to a request whose signed content is
    /// <paramref name="requestContent"/>: the AES-CBC key size of the request's own EnvelopedData,
    /// and <see cref="DefaultContentEncryption"/> when the content is not an EnvelopedData, is absent,
    /// or used anything but AES-CBC.
    /// </summary>
    /// <param name="requestContent">The request's encapsulated content, or null when it has none.</param>
    internal static string ContentEncryptionFor(byte[]? requestContent)
    {
        if (requestContent is not { Length: > 0 })
            return DefaultContentEncryption;
        try
        {
            var used = new CmsEnvelopedData(requestContent).EncryptionAlgOid;
            return AesCbc.Contains(used) ? used : DefaultContentEncryption;
        }
        catch (Exception)
        {
            return DefaultContentEncryption;
        }
    }

    /// <summary>
    /// Wraps <paramref name="content"/> (the certs-only PKCS#7 of an answer) in an EnvelopedData
    /// encrypted to <paramref name="requester"/> with <paramref name="contentEncryption"/>, and
    /// returns its ContentInfo in DER (definite lengths), which is what a CertRep's signed content
    /// carries.
    /// </summary>
    /// <param name="content">The DER of the certs-only PKCS#7.</param>
    /// <param name="requester">The certificate the request was signed with.</param>
    /// <param name="contentEncryption">One of the AES-CBC object identifiers; anything else is taken as AES-128-CBC.</param>
    /// <exception cref="InvalidOperationException">The requester's key cannot receive an answer (<see cref="CanReceive(SubjectPublicKeyInfo)"/>).</exception>
    internal static byte[] Seal(byte[] content, X509Certificate requester, string contentEncryption)
    {
        var encryption = AesCbc.Contains(contentEncryption) ? contentEncryption : DefaultContentEncryption;
        var generator = new CmsEnvelopedDataGenerator();
        switch (KindOf(requester))
        {
            case RecipientKind.KeyTransport:
                generator.AddKeyTransRecipient(requester);
                break;

            case RecipientKind.KeyAgreement:
                generator.AddRecipientInfoGenerator(new EcdhRecipientInfoGenerator(
                    requester, (ECPublicKeyParameters)KeyCodec.PublicKeyOf(requester), WrapFor(encryption)));
                break;

            default:
                throw new InvalidOperationException(
                    $"A SCEP answer cannot be encrypted to {DescribeKey(requester)}.");
        }

        return generator.Generate(new CmsProcessableByteArray(content), new DerObjectIdentifier(encryption))
            .ContentInfo.GetEncoded(Asn1Encodable.Der);
    }

    /// <summary>
    /// The ECDH key agreement scheme, and the digest of its KDF, whose strength matches the curve of
    /// <paramref name="key"/>: SHA-256 up to 256-bit fields, SHA-384 up to 384, SHA-512 above.
    /// </summary>
    internal static (string Scheme, string Digest) AgreementFor(ECPublicKeyParameters key)
    {
        var bits = key.Parameters.Curve.FieldSize;
        return bits <= 256 ? (CmsEnvelopedGenerator.ECDHSha256Kdf, "SHA-256")
            : bits <= 384 ? (CmsEnvelopedGenerator.ECDHSha384Kdf, "SHA-384")
            : (CmsEnvelopedGenerator.ECDHSha512Kdf, "SHA-512");
    }

    /// <summary>Four octets, most significant first, as ECC-CMS-SharedInfo's suppPubInfo carries a length.</summary>
    private static byte[] BigEndian(uint value)
    {
        var octets = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(octets, value);
        return octets;
    }

    /// <summary>The key size in bits of an AES key wrap.</summary>
    private static int WrapKeyBits(string wrap)
        => wrap == CmsEnvelopedGenerator.Aes256Wrap ? 256 : wrap == CmsEnvelopedGenerator.Aes192Wrap ? 192 : 128;

    /// <summary>
    /// A KeyAgreeRecipientInfo for an elliptic-curve recipient, by ephemeral-static ECDH (RFC 5753
    /// section 3.1.1, <c>dhSinglePass-stdDH-sha*kdf-scheme</c>): a fresh key pair on the recipient's
    /// curve; the shared secret Z, the x-coordinate as many octets as the field; the key-encryption
    /// key from the ANSI X9.63 KDF over Z and the DER of ECC-CMS-SharedInfo (the AES key wrap's
    /// identifier with its parameters absent, no ukm, and the key-encryption key's length in bits as
    /// four octets, section 7.2); and the content key wrapped with it (RFC 3394). The originator is
    /// the ephemeral public key, uncompressed, under <c>id-ecPublicKey</c> with the parameters absent,
    /// as they are the recipient's; the recipient is named by issuer and serial number.
    /// </summary>
    private sealed class EcdhRecipientInfoGenerator(X509Certificate recipient, ECPublicKeyParameters recipientKey, string wrap)
        : RecipientInfoGenerator
    {
        /// <summary>Encrypts <paramref name="contentEncryptionKey"/> to the recipient.</summary>
        /// <param name="contentEncryptionKey">The content key the EnvelopedData is encrypted with.</param>
        /// <param name="random">The randomness the ephemeral key is generated from.</param>
        public RecipientInfo Generate(KeyParameter contentEncryptionKey, SecureRandom random)
        {
            var (scheme, digest) = AgreementFor(recipientKey);
            var keyPairGenerator = new ECKeyPairGenerator();
            keyPairGenerator.Init(new ECKeyGenerationParameters(recipientKey.PublicKeyParamSet, random));
            var ephemeral = keyPairGenerator.GenerateKeyPair();

            var agreement = new ECDHBasicAgreement();
            agreement.Init(ephemeral.Private);
            var wrapAlgorithm = new AlgorithmIdentifier(new DerObjectIdentifier(wrap));
            var kekBits = WrapKeyBits(wrap);
            var kek = new byte[kekBits / 8];
            byte[]? z = null;
            byte[] encryptedKey;
            try
            {
                z = BigIntegers.AsUnsignedByteArray(agreement.GetFieldSize(), agreement.CalculateAgreement(recipientKey));
                var sharedInfo = new DerSequence(
                    wrapAlgorithm,
                    new DerTaggedObject(true, 2, new DerOctetString(BigEndian((uint)kekBits))));
                var kdf = new Kdf2BytesGenerator(DigestUtilities.GetDigest(digest));
                kdf.Init(new KdfParameters(z, sharedInfo.GetDerEncoded()));
                kdf.GenerateBytes(kek, 0, kek.Length);

                var wrapEngine = new AesWrapEngine();
                wrapEngine.Init(true, new KeyParameter(kek));
                var cek = contentEncryptionKey.GetKey();
                encryptedKey = wrapEngine.Wrap(cek, 0, cek.Length);
            }
            finally
            {
                if (z != null)
                    CryptographicOperations.ZeroMemory(z);
                CryptographicOperations.ZeroMemory(kek);
            }

            var originator = new OriginatorIdentifierOrKey(new OriginatorPublicKey(
                new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey),
                ((ECPublicKeyParameters)ephemeral.Public).Q.GetEncoded(false)));
            var recipientId = new KeyAgreeRecipientIdentifier(
                new Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber(recipient.IssuerDN, recipient.SerialNumber));
            return new RecipientInfo(new KeyAgreeRecipientInfo(
                originator,
                null,
                new AlgorithmIdentifier(new DerObjectIdentifier(scheme), wrapAlgorithm),
                new DerSequence(new RecipientEncryptedKey(recipientId, new DerOctetString(encryptedKey)))));
        }
    }

    /// <summary>The AES key wrap of the same key size as the content encryption.</summary>
    private static string WrapFor(string contentEncryption)
        => contentEncryption == CmsEnvelopedGenerator.Aes256Cbc ? CmsEnvelopedGenerator.Aes256Wrap
            : contentEncryption == CmsEnvelopedGenerator.Aes192Cbc ? CmsEnvelopedGenerator.Aes192Wrap
            : CmsEnvelopedGenerator.Aes128Wrap;
}
