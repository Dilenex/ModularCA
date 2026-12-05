using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Signing.Kem;

/// <summary>What <see cref="CmsKemEnvelope.Open"/> recovered: the content type and the content.</summary>
/// <param name="ContentType">The object identifier of the content (<c>1.2.840.113549.1.7.1</c> for id-data).</param>
/// <param name="Content">The decrypted content.</param>
public sealed record CmsKemOpened(string ContentType, byte[] Content);

/// <summary>
/// A CMS authenticated-enveloped-data message (RFC 5083) for one recipient whose key is ML-KEM,
/// through the KEM recipient type of RFC 9629 with the ML-KEM conventions of RFC 9936. BouncyCastle
/// 2.7.0 has the ASN.1 types and no generator or reader, so the structures are assembled and parsed
/// here.
/// <para>
/// <see cref="Seal"/> writes one form only: ContentInfo(id-ct-authEnvelopedData) holding
/// AuthEnvelopedData version 0, no originatorInfo, one RecipientInfo
/// <c>ori [4] OtherRecipientInfo { id-ori-kem, KEMRecipientInfo }</c> with version 0, rid the
/// certificate's subjectKeyIdentifier (issuerAndSerialNumber when it has none), kem the
/// certificate's ML-KEM-768 or ML-KEM-1024 identifier with absent parameters, the ciphertext,
/// kdf id-alg-hkdf-with-sha256 with absent parameters, kekLength 32, no ukm, wrap id-aes256-wrap
/// with absent parameters and the wrapped 32-byte content-encryption key; the content encrypted
/// with id-aes256-GCM (RFC 5084: a 12-byte nonce, a 16-byte ICV written out); authAttrs carrying
/// the content-type attribute whenever the content is not id-data; the 16-byte MAC.
/// </para>
/// <para>
/// <see cref="Open"/> reads a closed list (<see cref="OpenableAlgorithms"/>), which adds what the
/// RFC 9936 Appendix C example uses: ML-KEM-512 with id-aes128-wrap and id-aes128-GCM. Anything else
/// is refused by name. The key-encryption key is HKDF-SHA-256 with an empty salt over the shared
/// secret, its info the DER of <c>CMSORIforKEMOtherInfo { wrap, kekLength, ukm [0] OPTIONAL }</c>
/// (RFC 9629 section 5, RFC 9936 section 2.2.1).
/// </para>
/// </summary>
public static class CmsKemEnvelope
{
    /// <summary>id-ct-authEnvelopedData (RFC 5083).</summary>
    public const string AuthEnvelopedDataOid = "1.2.840.113549.1.9.16.1.23";

    /// <summary>id-ori-kem (RFC 9629).</summary>
    public const string OriKemOid = "1.2.840.113549.1.9.16.13.3";

    /// <summary>id-alg-hkdf-with-sha256 (RFC 8619).</summary>
    public const string HkdfSha256Oid = "1.2.840.113549.1.9.16.3.28";

    /// <summary>id-aes128-wrap (RFC 3565).</summary>
    public const string Aes128WrapOid = "2.16.840.1.101.3.4.1.5";

    /// <summary>id-aes256-wrap (RFC 3565).</summary>
    public const string Aes256WrapOid = "2.16.840.1.101.3.4.1.45";

    /// <summary>id-aes128-GCM (RFC 5084).</summary>
    public const string Aes128GcmOid = "2.16.840.1.101.3.4.1.6";

    /// <summary>id-aes256-GCM (RFC 5084).</summary>
    public const string Aes256GcmOid = "2.16.840.1.101.3.4.1.46";

    /// <summary>id-data (RFC 5652).</summary>
    public const string DataOid = "1.2.840.113549.1.7.1";

    /// <summary>The content-type attribute (RFC 5652 section 11.1).</summary>
    public const string ContentTypeAttributeOid = "1.2.840.113549.1.9.3";

    /// <summary>id-ct-KP-aKeyPackage (RFC 5958): an asymmetric key package.</summary>
    public const string AsymmetricKeyPackageOid = "2.16.840.1.101.2.1.2.78.5";

    /// <summary>The GCM nonce length written and read, in bytes (RFC 5084 recommends 12).</summary>
    public const int NonceLength = 12;

    /// <summary>The GCM ICV (tag) length written and read, in bytes.</summary>
    public const int IcvLength = 16;

    /// <summary>
    /// What <see cref="Open"/> reads, by name, and nothing else: the three ML-KEM sets; HKDF with
    /// SHA-256; AES-128 key wrap (with ML-KEM-512 only) and AES-256 key wrap; AES-128-GCM and
    /// AES-256-GCM with a 12-byte nonce and a 16-byte ICV.
    /// </summary>
    public static readonly IReadOnlyList<string> OpenableAlgorithms =
    [
        "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "HKDF-SHA-256", "AES-128 key wrap (ML-KEM-512 only)", "AES-256 key wrap",
        "AES-128-GCM", "AES-256-GCM",
    ];

    private static readonly Dictionary<string, string> Names = new()
    {
        [AuthEnvelopedDataOid] = "AuthEnvelopedData", ["1.2.840.113549.1.7.3"] = "EnvelopedData", ["1.2.840.113549.1.7.2"] = "SignedData",
        [HkdfSha256Oid] = "HKDF-SHA-256", ["1.2.840.113549.1.9.16.3.29"] = "HKDF-SHA-384", ["1.2.840.113549.1.9.16.3.30"] = "HKDF-SHA-512",
        [Aes128WrapOid] = "AES-128 key wrap", ["2.16.840.1.101.3.4.1.25"] = "AES-192 key wrap", [Aes256WrapOid] = "AES-256 key wrap",
        [Aes128GcmOid] = "AES-128-GCM", ["2.16.840.1.101.3.4.1.26"] = "AES-192-GCM", [Aes256GcmOid] = "AES-256-GCM",
        ["2.16.840.1.101.3.4.1.42"] = "AES-256-CBC", ["2.16.840.1.101.3.4.1.2"] = "AES-128-CBC",
    };

    /// <summary>An algorithm's name for a refusal: its common name and identifier, or the identifier alone.</summary>
    private static string NameOf(string oid) => Names.TryGetValue(oid, out var name) ? $"{name} ({oid})" : oid;

    /// <summary>
    /// The RFC 5958 asymmetric key package holding one key: <c>SEQUENCE OF OneAsymmetricKey</c>
    /// with <paramref name="key"/> as its only element, DER.
    /// </summary>
    public static byte[] AsymmetricKeyPackage(PrivateKeyInfo key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new DerSequence(key).GetDerEncoded();
    }

    /// <summary>The one key of an RFC 5958 asymmetric key package.</summary>
    /// <exception cref="CryptographicException">The content is not a package of exactly one key.</exception>
    public static PrivateKeyInfo ReadAsymmetricKeyPackage(byte[] content)
    {
        try
        {
            var package = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(content));
            if (package.Count != 1)
                throw new CryptographicException($"The asymmetric key package holds {package.Count} keys; one was expected.");
            return PrivateKeyInfo.GetInstance(package[0]);
        }
        catch (Exception e) when (e is not CryptographicException)
        {
            throw new CryptographicException("The content is not an RFC 5958 asymmetric key package.", e);
        }
    }

    /// <summary>
    /// Encrypts <paramref name="content"/> to the ML-KEM key of <paramref name="recipient"/> in the
    /// one form this class writes (see the class summary).
    /// </summary>
    /// <param name="recipient">An ML-KEM-768 or ML-KEM-1024 certificate; keyEncipherment, when key usage is present.</param>
    /// <param name="content">The content to encrypt.</param>
    /// <param name="contentType">The content's object identifier; authAttrs carry it whenever it is not id-data.</param>
    /// <param name="random">The randomness for the encapsulation, the content-encryption key and the nonce; a fresh <see cref="SecureRandom"/> when null.</param>
    /// <returns>The DER ContentInfo.</returns>
    /// <exception cref="ArgumentException">The certificate's key is not ML-KEM-768 or ML-KEM-1024, or it may not encipher keys.</exception>
    public static byte[] Seal(X509Certificate recipient, byte[] content, string contentType, SecureRandom? random = null)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        ArgumentNullException.ThrowIfNull(content);
        ArgumentException.ThrowIfNullOrWhiteSpace(contentType);
        random ??= new SecureRandom();

        if (KeyCodec.PublicKeyOf(recipient) is not MLKemPublicKeyParameters key)
            throw new ArgumentException("The recipient certificate's key is not ML-KEM; a key is sealed only to an ML-KEM-768 or ML-KEM-1024 certificate.", nameof(recipient));
        var set = MlKem.NameOf(key);
        if (set == "ML-KEM-512")
            throw new ArgumentException(
                "ML-KEM-512 is not sealed to: RFC 9936 pairs it with AES-128 key wrap, and keys are sealed under AES-256 only. Use an ML-KEM-768 or ML-KEM-1024 certificate.",
                nameof(recipient));
        if (recipient.GetKeyUsage() is { } usage && !usage[2])
            throw new ArgumentException("The recipient certificate does not allow keyEncipherment.", nameof(recipient));

        var (kemct, secret) = MlKem.Encapsulate(key, random);
        var cek = new byte[32];
        var kek = Array.Empty<byte>();
        var nonce = new byte[NonceLength];
        try
        {
            random.NextBytes(cek);
            random.NextBytes(nonce);
            var wrap = new AlgorithmIdentifier(new DerObjectIdentifier(Aes256WrapOid));
            kek = DeriveKek(secret, KemOtherInfo(wrap, 32, null), 32);
            var wrapper = new AesWrapEngine();
            wrapper.Init(true, new KeyParameter(kek));
            var encryptedKey = wrapper.Wrap(cek, 0, cek.Length);

            var kemRecipient = new DerSequence(
                DerInteger.ValueOf(0),
                RecipientIdentifierOf(recipient),
                new AlgorithmIdentifier(new DerObjectIdentifier(MlKem.OidOf(set))),
                new DerOctetString(kemct),
                new AlgorithmIdentifier(new DerObjectIdentifier(HkdfSha256Oid)),
                DerInteger.ValueOf(32),
                wrap,
                new DerOctetString(encryptedKey));
            var recipientInfo = new DerTaggedObject(false, 4, new DerSequence(new DerObjectIdentifier(OriKemOid), kemRecipient));

            Asn1Set? authAttrs = contentType == DataOid ? null : new DerSet(new DerSequence(
                new DerObjectIdentifier(ContentTypeAttributeOid), new DerSet(new DerObjectIdentifier(contentType))));
            var aad = authAttrs?.GetEncoded(Asn1Encodable.Der) ?? [];
            var sealedContent = Gcm(true, cek, nonce, aad, content);
            var ciphertext = sealedContent[..^IcvLength];
            var mac = sealedContent[^IcvLength..];

            var contentEncryption = new AlgorithmIdentifier(new DerObjectIdentifier(Aes256GcmOid),
                new DerSequence(new DerOctetString(nonce), DerInteger.ValueOf(IcvLength)));
            var encryptedContentInfo = new DerSequence(
                new DerObjectIdentifier(contentType), contentEncryption, new DerTaggedObject(false, 0, new DerOctetString(ciphertext)));

            var fields = new Asn1EncodableVector(DerInteger.ValueOf(0), new DerSet(recipientInfo), encryptedContentInfo);
            if (authAttrs != null)
                fields.Add(new DerTaggedObject(false, 1, authAttrs));
            fields.Add(new DerOctetString(mac));
            return new DerSequence(new DerObjectIdentifier(AuthEnvelopedDataOid), new DerTaggedObject(true, 0, new DerSequence(fields)))
                .GetDerEncoded();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(cek);
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>
    /// Decrypts a message <see cref="Seal"/> or another implementation made for
    /// <paramref name="privateKey"/>: the first KEM recipient of the key's parameter set whose
    /// wrapped key unwraps under the derived key-encryption key opens it, and the content must
    /// authenticate with the authenticated attributes. Algorithms outside
    /// <see cref="OpenableAlgorithms"/> are refused by name.
    /// </summary>
    /// <exception cref="CryptographicException">The message is malformed, has no recipient this key opens, or does not authenticate.</exception>
    /// <exception cref="NotSupportedException">The message uses an algorithm or form outside <see cref="OpenableAlgorithms"/>.</exception>
    public static CmsKemOpened Open(MLKemPrivateKeyParameters privateKey, byte[] cms)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(cms);

        Asn1Sequence data;
        try
        {
            var contentInfo = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(cms));
            var type = DerObjectIdentifier.GetInstance(contentInfo[0]).Id;
            if (type != AuthEnvelopedDataOid)
                throw new NotSupportedException($"Only AuthEnvelopedData (RFC 5083) is read; this message is {NameOf(type)}.");
            data = Asn1Sequence.GetInstance(Asn1TaggedObject.GetInstance(contentInfo[1]).GetExplicitBaseObject());
        }
        catch (Exception e) when (e is not NotSupportedException)
        {
            throw new CryptographicException("The message is not a CMS ContentInfo.", e);
        }

        var (recipientInfos, encryptedContentInfo, authAttrs, mac) = ReadAuthEnvelopedData(data);
        var (contentType, cipherName, nonce, ciphertext) = ReadEncryptedContentInfo(encryptedContentInfo);
        var aad = AuthenticatedAttributes(authAttrs, contentType);

        var set = MlKem.NameOf(privateKey);
        foreach (var element in recipientInfos)
        {
            if (element is not Asn1TaggedObject { TagNo: 4 } ori)
                continue;
            var other = Asn1Sequence.GetInstance(ori, false);
            if (DerObjectIdentifier.GetInstance(other[0]).Id != OriKemOid)
                continue;
            var kemRecipient = Asn1Sequence.GetInstance(other[1]);
            var cek = TryUnwrap(privateKey, set, kemRecipient);
            if (cek == null)
                continue;
            try
            {
                var expected = cipherName == Aes128GcmOid ? 16 : 32;
                if (cek.Length != expected)
                    throw new CryptographicException($"The content-encryption key is {cek.Length} bytes; {NameOf(cipherName)} takes {expected}.");
                var plaintext = Gcm(false, cek, nonce, aad, [.. ciphertext, .. mac]);
                return new CmsKemOpened(contentType, plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(cek);
            }
        }
        throw new CryptographicException($"No KEM recipient of this message opens with this {set} key.");
    }

    /// <summary>
    /// The DER of RFC 9629's <c>CMSORIforKEMOtherInfo ::= SEQUENCE { wrap, kekLength, ukm [0] EXPLICIT OPTIONAL }</c>,
    /// the info input of the key derivation.
    /// </summary>
    internal static byte[] KemOtherInfo(AlgorithmIdentifier wrap, int kekLength, Asn1OctetString? ukm)
    {
        var fields = new Asn1EncodableVector(wrap, DerInteger.ValueOf(kekLength));
        if (ukm != null)
            fields.Add(new DerTaggedObject(true, 0, ukm));
        return new DerSequence(fields).GetDerEncoded();
    }

    /// <summary>The key-encryption key: HKDF-SHA-256 with an empty salt (RFC 9936 section 2.2.1).</summary>
    internal static byte[] DeriveKek(byte[] sharedSecret, byte[] otherInfo, int length)
    {
        var hkdf = new HkdfBytesGenerator(new Sha256Digest());
        hkdf.Init(new HkdfParameters(sharedSecret, [], otherInfo));
        var kek = new byte[length];
        hkdf.GenerateBytes(kek, 0, length);
        return kek;
    }

    /// <summary>
    /// The rid of the recipient: <c>[0] subjectKeyIdentifier</c> from the certificate's extension,
    /// or its issuerAndSerialNumber when it carries none (RFC 9629's RecipientIdentifier).
    /// </summary>
    private static Asn1Encodable RecipientIdentifierOf(X509Certificate recipient)
    {
        var extension = recipient.GetExtensionValue(X509Extensions.SubjectKeyIdentifier);
        if (extension != null)
        {
            var ski = SubjectKeyIdentifier.GetInstance(Asn1Object.FromByteArray(extension.GetOctets()));
            return new DerTaggedObject(false, 0, new DerOctetString(ski.GetKeyIdentifier()));
        }
        return new Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber(recipient.IssuerDN, recipient.SerialNumber);
    }

    private static (Asn1Set RecipientInfos, Asn1Sequence EncryptedContentInfo, Asn1Set? AuthAttrs, byte[] Mac) ReadAuthEnvelopedData(Asn1Sequence data)
    {
        try
        {
            var index = 0;
            if (DerInteger.GetInstance(data[index++]).IntValueExact != 0)
                throw new NotSupportedException("Only AuthEnvelopedData version 0 (RFC 5083) is read.");
            if (data[index] is Asn1TaggedObject { TagNo: 0 })
                index++; // originatorInfo: certificates and CRLs, not needed to open.
            var recipientInfos = Asn1Set.GetInstance(data[index++]);
            var encryptedContentInfo = Asn1Sequence.GetInstance(data[index++]);
            Asn1Set? authAttrs = null;
            if (data[index] is Asn1TaggedObject { TagNo: 1 } tagged)
            {
                authAttrs = Asn1Set.GetInstance(tagged, false);
                index++;
            }
            var mac = Asn1OctetString.GetInstance(data[index]).GetOctets();
            if (mac.Length != IcvLength)
                throw new NotSupportedException($"A MAC of {mac.Length} bytes is not read; only a {IcvLength}-byte ICV is.");
            return (recipientInfos, encryptedContentInfo, authAttrs, mac);
        }
        catch (Exception e) when (e is not NotSupportedException and not CryptographicException)
        {
            throw new CryptographicException("The AuthEnvelopedData is malformed.", e);
        }
    }

    private static (string ContentType, string Cipher, byte[] Nonce, byte[] Ciphertext) ReadEncryptedContentInfo(Asn1Sequence info)
    {
        string contentType;
        AlgorithmIdentifier algorithm;
        try
        {
            contentType = DerObjectIdentifier.GetInstance(info[0]).Id;
            algorithm = AlgorithmIdentifier.GetInstance(info[1]);
        }
        catch (Exception e)
        {
            throw new CryptographicException("The EncryptedContentInfo is malformed.", e);
        }
        var cipher = algorithm.Algorithm.Id;
        if (cipher is not (Aes128GcmOid or Aes256GcmOid))
            throw new NotSupportedException($"The content is encrypted with {NameOf(cipher)}; only AES-128-GCM and AES-256-GCM are read.");
        if (info.Count < 3 || info[2] is not Asn1TaggedObject { TagNo: 0 } encrypted)
            throw new NotSupportedException("The encrypted content is detached; only a message that carries it is read.");
        byte[] nonce;
        int icv;
        try
        {
            var parameters = Asn1Sequence.GetInstance(algorithm.Parameters);
            nonce = Asn1OctetString.GetInstance(parameters[0]).GetOctets();
            icv = parameters.Count > 1 ? DerInteger.GetInstance(parameters[1]).IntValueExact : 12;
        }
        catch (Exception e)
        {
            throw new CryptographicException($"The {NameOf(cipher)} parameters are malformed.", e);
        }
        if (nonce.Length != NonceLength || icv != IcvLength)
            throw new NotSupportedException($"Only a {NonceLength}-byte nonce and a {IcvLength}-byte ICV are read; this message has {nonce.Length} and {icv}.");
        return (contentType, cipher, nonce, Asn1OctetString.GetInstance(encrypted, false).GetOctets());
    }

    /// <summary>
    /// The additional authenticated data: the DER of the authAttrs with the SET OF tag (RFC 5083
    /// section 2.2), or nothing. A content type other than id-data needs them, with a content-type
    /// attribute that names it.
    /// </summary>
    private static byte[] AuthenticatedAttributes(Asn1Set? authAttrs, string contentType)
    {
        if (authAttrs == null)
        {
            if (contentType != DataOid)
                throw new CryptographicException($"The content type is {contentType} and the message has no authenticated attributes; RFC 5083 requires them for any content but id-data.");
            return [];
        }
        var named = authAttrs.Cast<Asn1Encodable>().Select(Org.BouncyCastle.Asn1.Cms.Attribute.GetInstance)
            .Where(a => a.AttrType.Id == ContentTypeAttributeOid).ToList();
        if (named.Count != 1 || named[0].AttrValues.Count != 1
            || DerObjectIdentifier.GetInstance(named[0].AttrValues[0]).Id != contentType)
            throw new CryptographicException("The authenticated attributes do not carry one content-type attribute naming the content's type.");
        return authAttrs.GetEncoded(Asn1Encodable.Der);
    }

    /// <summary>
    /// The content-encryption key from one KEM recipient, or null when the recipient is for
    /// another parameter set or its wrapped key does not unwrap under this key (it is someone else's).
    /// </summary>
    private static byte[]? TryUnwrap(MLKemPrivateKeyParameters privateKey, string set, Asn1Sequence recipient)
    {
        int index = 0;
        AlgorithmIdentifier kem, kdf, wrap;
        byte[] kemct, encryptedKey;
        int kekLength;
        Asn1OctetString? ukm = null;
        try
        {
            if (DerInteger.GetInstance(recipient[index++]).IntValueExact != 0)
                throw new NotSupportedException("Only KEM recipient version 0 (RFC 9629) is read.");
            index++; // rid: the private key is given, so the recipient is found by trying it.
            kem = AlgorithmIdentifier.GetInstance(recipient[index++]);
            kemct = Asn1OctetString.GetInstance(recipient[index++]).GetOctets();
            kdf = AlgorithmIdentifier.GetInstance(recipient[index++]);
            kekLength = DerInteger.GetInstance(recipient[index++]).IntValueExact;
            if (recipient[index] is Asn1TaggedObject { TagNo: 0 } tagged)
            {
                ukm = Asn1OctetString.GetInstance(tagged, true);
                index++;
            }
            wrap = AlgorithmIdentifier.GetInstance(recipient[index++]);
            encryptedKey = Asn1OctetString.GetInstance(recipient[index]).GetOctets();
        }
        catch (Exception e) when (e is not NotSupportedException)
        {
            throw new CryptographicException("A KEM recipient of the message is malformed.", e);
        }

        if (MlKem.NameOfOid(kem.Algorithm.Id) is not { } kemSet)
            throw new NotSupportedException($"The KEM recipient uses {NameOf(kem.Algorithm.Id)}; only ML-KEM is read.");
        if (kemSet != set)
            return null;
        if (kem.Parameters != null)
            throw new NotSupportedException($"An {kemSet} algorithm identifier has no parameters (RFC 9936); this one has them.");
        if (kdf.Algorithm.Id != HkdfSha256Oid || kdf.Parameters != null)
            throw new NotSupportedException($"The key derivation is {NameOf(kdf.Algorithm.Id)}{(kdf.Parameters != null ? " with parameters" : "")}; only HKDF-SHA-256 with absent parameters is read.");
        var wrapLength = wrap.Algorithm.Id switch { Aes128WrapOid => 16, Aes256WrapOid => 32, _ => 0 };
        if (wrapLength == 0 || wrap.Parameters != null)
            throw new NotSupportedException($"The key wrap is {NameOf(wrap.Algorithm.Id)}; only AES-128 and AES-256 key wrap with absent parameters are read.");
        if (wrapLength == 16 && set != "ML-KEM-512")
            throw new NotSupportedException($"AES-128 key wrap is below the strength RFC 9936 asks for {set}; only AES-256 key wrap is read with it.");
        if (kekLength != wrapLength)
            throw new NotSupportedException($"kekLength is {kekLength}; {NameOf(wrap.Algorithm.Id)} takes {wrapLength} (RFC 9936 section 2.2.1).");

        byte[] secret;
        try
        {
            secret = MlKem.Decapsulate(privateKey, kemct);
        }
        catch (ArgumentException e)
        {
            throw new CryptographicException("The KEM ciphertext is not of the parameter set's length.", e);
        }
        var kek = DeriveKek(secret, KemOtherInfo(wrap, kekLength, ukm), kekLength);
        try
        {
            var unwrapper = new AesWrapEngine();
            unwrapper.Init(false, new KeyParameter(kek));
            return unwrapper.Unwrap(encryptedKey, 0, encryptedKey.Length);
        }
        catch (InvalidCipherTextException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>AES-GCM with a 128-bit tag appended to the ciphertext, as BouncyCastle writes it.</summary>
    private static byte[] Gcm(bool encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] input)
    {
        var gcm = new GcmBlockCipher(AesUtilities.CreateEngine());
        gcm.Init(encrypt, new AeadParameters(new KeyParameter(key), IcvLength * 8, nonce, aad));
        var output = new byte[gcm.GetOutputSize(input.Length)];
        var length = gcm.ProcessBytes(input, 0, input.Length, output, 0);
        try
        {
            length += gcm.DoFinal(output, length);
        }
        catch (InvalidCipherTextException e)
        {
            throw new CryptographicException("The content does not authenticate: the message was altered or is not for this key.", e);
        }
        return length == output.Length ? output : output[..length];
    }
}
