using System.Security.Cryptography;
using System.Text;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

// MLKem is experimental in .NET 10; used here as an implementation independent of BouncyCastle.
#pragma warning disable SYSLIB5006

/// <summary>
/// The CMS KEM envelope of slice 3 (<see cref="CmsKemEnvelope"/>): RFC 5083 AuthEnvelopedData with
/// one RFC 9629 KEM recipient under the ML-KEM conventions of RFC 9936. The RFC 9936 Appendix C
/// message is the interoperability vector: it must open with the RFC's private key to the RFC's
/// plaintext, through the same code the product opens with. A sealed message is pinned field by
/// field, and opened a second time with .NET's ML-KEM, HKDF, AES and AES-GCM and a key unwrap
/// written here, none of them the envelope's own code.
/// </summary>
public sealed class CmsKemEnvelopeTests
{
    private static readonly Lazy<IReadOnlyList<MlKemRfc9935Tests.PemBlock>> Rfc9936 = new(() => MlKemRfc9935Tests.Read("rfc9936.txt"));
    private static readonly Lazy<IReadOnlyList<MlKemRfc9935Tests.PemBlock>> Rfc9935 = new(() => MlKemRfc9935Tests.Read("rfc9935.txt"));

    private static byte[] Hex(string hex) => Convert.FromHexString(string.Concat(hex.Where(Uri.IsHexDigit)));

    // ---- The RFC 9936 Appendix C example ------------------------------------------------------

    [Fact]
    public void The_rfc_9936_example_opens_with_the_rfc_s_private_key_to_hello_world()
    {
        var blocks = Rfc9936.Value;
        Assert.Equal(["PUBLIC KEY", "CMS", "PRIVATE KEY"], blocks.Select(b => b.Label));
        var publicKey = Assert.IsType<MLKemPublicKeyParameters>(KeyCodec.PublicKey(blocks[0].Der));
        var privateKey = Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(blocks[2].Der));
        Assert.Equal("ML-KEM-512", MlKem.NameOf(privateKey));
        Assert.Equal(publicKey.GetEncoded(), privateKey.GetPublicKeyEncoded());

        var opened = CmsKemEnvelope.Open(privateKey, blocks[1].Der);

        Assert.Equal(CmsKemEnvelope.DataOid, opened.ContentType);
        Assert.Equal("Hello, world!", Encoding.ASCII.GetString(opened.Content));
    }

    /// <summary>Every intermediate value the RFC prints, from the envelope's helpers and from .NET's own primitives.</summary>
    [Fact]
    public void The_rfc_9936_example_s_intermediate_values_are_reproduced()
    {
        var blocks = Rfc9936.Value;
        var privateKey = (MLKemPrivateKeyParameters)KeyCodec.PrivateKey(blocks[2].Der);
        var recipient = KemRecipientInfo.GetInstance(Recipient(Parse(blocks[1].Der)).OriValue);

        // The key identifier the RFC prints is the SHA-1 of the public key's bit string (RFC 5280 method 1) and the rid.
        var spki = SubjectPublicKeyInfo.GetInstance(blocks[0].Der);
        Assert.Equal(Hex("599788C37AED400EE405D1B2A3366AB17D824A51"), SHA1.HashData(spki.PublicKey.GetOctets()));
        Assert.Equal(Hex("599788C37AED400EE405D1B2A3366AB17D824A51"), Asn1OctetString.GetInstance((Asn1TaggedObject)recipient.RecipientIdentifier.ToAsn1Object(), false).GetOctets());

        var secret = MlKem.Decapsulate(privateKey, recipient.Kemct.GetOctets());
        Assert.Equal(Hex("7DF12D412AE299A24FDE6D7C3BB8E3194C80AD3C733DCF2775E09FE8BEDB86D8"), secret);

        var otherInfo = CmsKemEnvelope.KemOtherInfo(recipient.Wrap, 16, null);
        Assert.Equal(Hex("3010300B0609608648016503040105020110"), otherInfo);

        var kek = CmsKemEnvelope.DeriveKek(secret, otherInfo, 16);
        Assert.Equal(Hex("CF453A3E2BAE0A78701B8206C185A008"), kek);
        Assert.Equal(kek, HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 16, [], otherInfo));

        Assert.Equal(Hex("C050E4392F9C14DD0AC2220203F317D701F94F9DD92778F5"), recipient.EncryptedKey.GetOctets());
        Assert.Equal(Hex("C5153005588269A0A59F3C01943FDD56"), AesKeyUnwrap(kek, recipient.EncryptedKey.GetOctets()));

        if (MLKem.IsSupported)
        {
            using var dotNet = MLKem.ImportPkcs8PrivateKey(blocks[2].Der);
            Assert.Equal(secret, dotNet.Decapsulate(recipient.Kemct.GetOctets()));
        }
    }

    // ---- Seal, then open ----------------------------------------------------------------------

    /// <summary>A certificate for an ML-KEM key under a throwaway ECDSA CA, with or without SKI and keyEncipherment.</summary>
    internal static X509Certificate KemCertificate(AsymmetricKeyParameter publicKey, bool withSki = true, bool keyEncipherment = true)
    {
        var ca = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(Random.Shared.NextInt64(1, long.MaxValue)));
        generator.SetIssuerDN(new X509Name("CN=Envelope Test CA,O=Example Lab"));
        generator.SetSubjectDN(new X509Name("CN=holder,O=Example Lab"));
        generator.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
        generator.SetPublicKey(publicKey);
        if (withSki)
            generator.AddExtension(X509Extensions.SubjectKeyIdentifier, false, X509ExtensionUtilities.CreateSubjectKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(publicKey)));
        generator.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(keyEncipherment ? KeyUsage.KeyEncipherment : KeyUsage.DigitalSignature));
        return generator.Generate(new Asn1SignatureFactory("SHA256WITHECDSA", ca.Private));
    }

    /// <summary>What a delivery seals: one generated private key in an asymmetric key package.</summary>
    private static byte[] KeyPackage(out PrivateKeyInfo key)
    {
        key = KeyCodec.PrivateKeyInfoOf(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384").Private);
        return CmsKemEnvelope.AsymmetricKeyPackage(key);
    }

    private static Asn1Sequence Parse(byte[] cms)
    {
        var contentInfo = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(cms));
        Assert.Equal(2, contentInfo.Count);
        Assert.Equal(CmsKemEnvelope.AuthEnvelopedDataOid, DerObjectIdentifier.GetInstance(contentInfo[0]).Id);
        var tagged = Asn1TaggedObject.GetInstance(contentInfo[1]);
        Assert.Equal((0, true), (tagged.TagNo, tagged.IsExplicit()));
        return Asn1Sequence.GetInstance(tagged.GetExplicitBaseObject());
    }

    private static OtherRecipientInfo Recipient(Asn1Sequence data)
    {
        var info = Assert.Single(Asn1Set.GetInstance(data[1]).Cast<Asn1Encodable>());
        var tagged = Assert.IsAssignableFrom<Asn1TaggedObject>(info);
        Assert.Equal((4, false), (tagged.TagNo, tagged.IsExplicit()));
        return OtherRecipientInfo.GetInstance(tagged, false);
    }

    public static TheoryData<int> SealableSets() => [1, 2];

    /// <summary>
    /// The sealed structure of RFC 5083 / RFC 9629 / RFC 9936 as built, every field read back,
    /// for the RFC 9935 Appendix C certificates of ML-KEM-768 and ML-KEM-1024 (whose private keys
    /// are the RFC's, from the seed 00 01 .. 3f).
    /// </summary>
    [Theory]
    [MemberData(nameof(SealableSets))]
    public void A_sealed_key_package_has_every_field_rfc_9936_asks_for(int set)
    {
        var name = MlKem.Names[set];
        var certificate = new X509CertificateParser().ReadCertificate(Rfc9935.Value.Where(b => b.Label == "CERTIFICATE").ElementAt(set).Der);
        var privateKey = (MLKemPrivateKeyParameters)KeyCodec.PrivateKey(Rfc9935.Value.Where(b => b.Label == "PRIVATE KEY").ElementAt(set * 3 + 2).Der);
        var content = KeyPackage(out var key);

        var cms = CmsKemEnvelope.Seal(certificate, content, CmsKemEnvelope.AsymmetricKeyPackageOid);

        var data = Parse(cms);
        Assert.Equal(5, data.Count); // version, recipientInfos, authEncryptedContentInfo, authAttrs, mac: no originatorInfo, no unauthAttrs
        Assert.Equal(0, DerInteger.GetInstance(data[0]).IntValueExact);

        var ori = Recipient(data);
        Assert.Equal(CmsKemEnvelope.OriKemOid, ori.OriType.Id);
        var kemri = Asn1Sequence.GetInstance(ori.OriValue);
        Assert.Equal(8, kemri.Count); // no ukm
        var recipient = KemRecipientInfo.GetInstance(kemri);
        Assert.Equal(0, DerInteger.GetInstance(kemri[0]).IntValueExact);
        var rid = Assert.IsAssignableFrom<Asn1TaggedObject>(kemri[1]);
        Assert.Equal((0, false), (rid.TagNo, rid.IsExplicit()));
        var ski = SubjectKeyIdentifier.GetInstance(Asn1Object.FromByteArray(certificate.GetExtensionValue(X509Extensions.SubjectKeyIdentifier).GetOctets()));
        Assert.Equal(ski.GetKeyIdentifier(), Asn1OctetString.GetInstance(rid, false).GetOctets());
        Assert.Equal(MlKem.OidOf(name), recipient.Kem.Algorithm.Id);
        Assert.Null(recipient.Kem.Parameters);
        Assert.Equal(new[] { 768, 1088, 1568 }[set], recipient.Kemct.GetOctets().Length);
        Assert.Equal(CmsKemEnvelope.HkdfSha256Oid, recipient.Kdf.Algorithm.Id);
        Assert.Null(recipient.Kdf.Parameters);
        Assert.Equal(32, DerInteger.GetInstance(kemri[5]).IntValueExact);
        Assert.Null(recipient.Ukm);
        Assert.Equal(CmsKemEnvelope.Aes256WrapOid, recipient.Wrap.Algorithm.Id);
        Assert.Null(recipient.Wrap.Parameters);
        Assert.Equal(40, recipient.EncryptedKey.GetOctets().Length);
        // AlgorithmIdentifier with absent parameters is SEQUENCE { OID } alone, not a NULL.
        Assert.Single(Asn1Sequence.GetInstance(kemri[2]).Cast<Asn1Encodable>());
        Assert.Single(Asn1Sequence.GetInstance(kemri[4]).Cast<Asn1Encodable>());
        Assert.Single(Asn1Sequence.GetInstance(kemri[6]).Cast<Asn1Encodable>());

        var eci = Asn1Sequence.GetInstance(data[2]);
        Assert.Equal(3, eci.Count);
        Assert.Equal(CmsKemEnvelope.AsymmetricKeyPackageOid, DerObjectIdentifier.GetInstance(eci[0]).Id);
        var cipher = AlgorithmIdentifier.GetInstance(eci[1]);
        Assert.Equal(CmsKemEnvelope.Aes256GcmOid, cipher.Algorithm.Id);
        var gcm = Asn1Sequence.GetInstance(cipher.Parameters);
        Assert.Equal(2, gcm.Count);
        var nonce = Asn1OctetString.GetInstance(gcm[0]).GetOctets();
        Assert.Equal(12, nonce.Length);
        Assert.Equal(16, DerInteger.GetInstance(gcm[1]).IntValueExact);
        var encrypted = Asn1TaggedObject.GetInstance(eci[2]);
        Assert.Equal((0, false), (encrypted.TagNo, encrypted.IsExplicit()));
        var ciphertext = Asn1OctetString.GetInstance(encrypted, false).GetOctets();
        Assert.Equal(content.Length, ciphertext.Length);

        var authAttrs = Asn1TaggedObject.GetInstance(data[3]);
        Assert.Equal(1, authAttrs.TagNo);
        // [1] IMPLICIT SET OF: the tag replaces the SET's, so an Attribute SEQUENCE follows it directly.
        var authAttrsDer = authAttrs.GetEncoded(Asn1Encodable.Der);
        Assert.Equal((0xA1, 0x30), (authAttrsDer[0], authAttrsDer[2]));
        var attributes = Asn1Set.GetInstance(authAttrs, false);
        var contentType = Org.BouncyCastle.Asn1.Cms.Attribute.GetInstance(Assert.Single(attributes.Cast<Asn1Encodable>()));
        Assert.Equal(CmsKemEnvelope.ContentTypeAttributeOid, contentType.AttrType.Id);
        Assert.Equal(CmsKemEnvelope.AsymmetricKeyPackageOid, DerObjectIdentifier.GetInstance(Assert.Single(contentType.AttrValues.Cast<Asn1Encodable>())).Id);
        var mac = Asn1OctetString.GetInstance(data[4]).GetOctets();
        Assert.Equal(16, mac.Length);

        // The envelope opens it, to the key package and the one key in it.
        var opened = CmsKemEnvelope.Open(privateKey, cms);
        Assert.Equal(CmsKemEnvelope.AsymmetricKeyPackageOid, opened.ContentType);
        Assert.Equal(content, opened.Content);
        Assert.Equal(key.GetDerEncoded(), CmsKemEnvelope.ReadAsymmetricKeyPackage(opened.Content).GetDerEncoded());

        // And so does a second opener made of .NET's primitives and a key unwrap written here.
        var secret = MLKem.IsSupported
            ? DotNetDecapsulate(privateKey, recipient.Kemct.GetOctets())
            : MlKem.Decapsulate(privateKey, recipient.Kemct.GetOctets());
        Assert.Equal(MlKem.Decapsulate(privateKey, recipient.Kemct.GetOctets()), secret);
        var info = new DerSequence(new AlgorithmIdentifier(new DerObjectIdentifier(CmsKemEnvelope.Aes256WrapOid)), DerInteger.ValueOf(32)).GetDerEncoded();
        var kek = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, [], info);
        var cek = AesKeyUnwrap(kek, recipient.EncryptedKey.GetOctets());
        var aad = attributes.GetEncoded(Asn1Encodable.Der);
        Assert.Equal(0x31, aad[0]);
        var plaintext = new byte[ciphertext.Length];
        using (var aes = new AesGcm(cek, 16))
            aes.Decrypt(nonce, ciphertext, mac, plaintext, aad);
        Assert.Equal(content, plaintext);
    }

    private static byte[] DotNetDecapsulate(MLKemPrivateKeyParameters key, byte[] ciphertext)
    {
        using var dotNet = MLKem.ImportPkcs8PrivateKey(KeyCodec.PrivateKeyInfoOf(key).GetDerEncoded());
        return dotNet.Decapsulate(ciphertext);
    }

    /// <summary>RFC 3394 key unwrap over .NET's AES, written here so the check does not use the envelope's unwrap.</summary>
    internal static byte[] AesKeyUnwrap(byte[] kek, byte[] wrapped)
    {
        var n = wrapped.Length / 8 - 1;
        var a = wrapped[..8];
        var r = Enumerable.Range(0, n).Select(i => wrapped[(8 * (i + 1))..(8 * (i + 2))]).ToArray();
        using var aes = Aes.Create();
        aes.Key = kek;
        for (var j = 5; j >= 0; j--)
        {
            for (var i = n; i >= 1; i--)
            {
                var t = (ulong)(n * j + i);
                var block = new byte[16];
                a.CopyTo(block, 0);
                for (var k = 0; k < 8; k++)
                    block[7 - k] ^= (byte)(t >> (8 * k));
                r[i - 1].CopyTo(block, 8);
                var b = aes.DecryptEcb(block, PaddingMode.None);
                a = b[..8];
                r[i - 1] = b[8..];
            }
        }
        Assert.Equal(Hex("A6A6A6A6A6A6A6A6"), a);
        return r.SelectMany(x => x).ToArray();
    }

    [Theory]
    [MemberData(nameof(SealableSets))]
    public void Seal_then_open_round_trips_for_a_generated_key_and_id_data(int set)
    {
        var pair = MlKem.GenerateKeyPair(MlKem.Names[set]);
        var certificate = KemCertificate(pair.Public);
        var content = Encoding.UTF8.GetBytes("plain data, no attributes");

        var cms = CmsKemEnvelope.Seal(certificate, content, CmsKemEnvelope.DataOid);

        Assert.Equal(4, Parse(cms).Count); // id-data: no authAttrs
        var opened = CmsKemEnvelope.Open((MLKemPrivateKeyParameters)pair.Private, cms);
        Assert.Equal(CmsKemEnvelope.DataOid, opened.ContentType);
        Assert.Equal(content, opened.Content);
        // Another key of the same set does not open it.
        Assert.Throws<CryptographicException>(() => CmsKemEnvelope.Open((MLKemPrivateKeyParameters)MlKem.GenerateKeyPair(MlKem.Names[set]).Private, cms));
        // Nor one of another set.
        Assert.Throws<CryptographicException>(() => CmsKemEnvelope.Open((MLKemPrivateKeyParameters)MlKem.GenerateKeyPair(MlKem.Names[3 - set]).Private, cms));
    }

    [Fact]
    public void A_certificate_with_no_subject_key_identifier_is_named_by_issuer_and_serial_number()
    {
        var pair = MlKem.GenerateKeyPair("ML-KEM-768");
        var certificate = KemCertificate(pair.Public, withSki: false);

        var cms = CmsKemEnvelope.Seal(certificate, [1, 2, 3], CmsKemEnvelope.DataOid);

        var rid = Asn1Sequence.GetInstance(Recipient(Parse(cms)).OriValue)[1];
        var issuerAndSerial = Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber.GetInstance(rid);
        Assert.Equal(certificate.IssuerDN.ToString(), issuerAndSerial.Issuer.ToString());
        Assert.Equal(certificate.SerialNumber, issuerAndSerial.SerialNumber.Value);
        Assert.Equal([1, 2, 3], CmsKemEnvelope.Open((MLKemPrivateKeyParameters)pair.Private, cms).Content);
    }

    // ---- Tampering ----------------------------------------------------------------------------

    /// <summary>Flips one bit in the middle of the first occurrence of <paramref name="field"/> inside <paramref name="cms"/>.</summary>
    private static byte[] Flip(byte[] cms, byte[] field)
    {
        var at = cms.AsSpan().IndexOf(field);
        Assert.True(at >= 0, "the field was not found in the encoding");
        var copy = (byte[])cms.Clone();
        copy[at + field.Length / 2] ^= 0x04;
        return copy;
    }

    public static TheoryData<string> Fields() => ["kemct", "encryptedKey", "nonce", "ciphertext", "icv", "authAttrs"];

    [Theory]
    [MemberData(nameof(Fields))]
    public void A_flipped_bit_in_any_field_does_not_open(string field)
    {
        var pair = MlKem.GenerateKeyPair("ML-KEM-768");
        var cms = CmsKemEnvelope.Seal(KemCertificate(pair.Public), KeyPackage(out _), CmsKemEnvelope.AsymmetricKeyPackageOid);
        var data = Parse(cms);
        var recipient = KemRecipientInfo.GetInstance(Recipient(data).OriValue);
        var eci = Asn1Sequence.GetInstance(data[2]);
        var bytes = field switch
        {
            "kemct" => recipient.Kemct.GetOctets(),
            "encryptedKey" => recipient.EncryptedKey.GetOctets(),
            "nonce" => Asn1OctetString.GetInstance(Asn1Sequence.GetInstance(AlgorithmIdentifier.GetInstance(eci[1]).Parameters)[0]).GetOctets(),
            "ciphertext" => Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(eci[2]), false).GetOctets(),
            "icv" => Asn1OctetString.GetInstance(data[4]).GetOctets(),
            "authAttrs" => Asn1TaggedObject.GetInstance(data[3]).GetEncoded(),
            _ => throw new ArgumentOutOfRangeException(nameof(field)),
        };

        var refusal = Assert.ThrowsAny<Exception>(() => CmsKemEnvelope.Open((MLKemPrivateKeyParameters)pair.Private, Flip(cms, bytes)));
        Assert.True(refusal is CryptographicException or NotSupportedException, refusal.GetType().Name);
    }

    /// <summary>
    /// The authenticated attributes are bound by the MAC: a message whose content type and
    /// attribute are both changed to another, consistent value still fails to authenticate.
    /// </summary>
    [Fact]
    public void Rewriting_the_content_type_and_its_attribute_together_does_not_authenticate()
    {
        var pair = MlKem.GenerateKeyPair("ML-KEM-1024");
        var cms = CmsKemEnvelope.Seal(KemCertificate(pair.Public), KeyPackage(out _), CmsKemEnvelope.AsymmetricKeyPackageOid);
        var keyPackage = new DerObjectIdentifier(CmsKemEnvelope.AsymmetricKeyPackageOid).GetEncoded();
        var other = new DerObjectIdentifier("2.16.840.1.101.2.1.2.78.2").GetEncoded(); // id-ct-KP-encryptedKeyPkg: same length
        Assert.Equal(keyPackage.Length, other.Length);
        var rewritten = Replace(Replace(cms, keyPackage, other), keyPackage, other);
        Assert.Equal(-1, rewritten.AsSpan().IndexOf(keyPackage));

        var refusal = Assert.Throws<CryptographicException>(() => CmsKemEnvelope.Open((MLKemPrivateKeyParameters)pair.Private, rewritten));
        Assert.Contains("does not authenticate", refusal.Message);
    }

    private static byte[] Replace(byte[] data, byte[] find, byte[] with)
    {
        var at = data.AsSpan().IndexOf(find);
        var copy = (byte[])data.Clone();
        with.CopyTo(copy, at);
        return copy;
    }

    [Fact]
    public void A_content_type_other_than_id_data_without_authenticated_attributes_is_refused()
    {
        var pair = MlKem.GenerateKeyPair("ML-KEM-768");
        var cms = CmsKemEnvelope.Seal(KemCertificate(pair.Public), [9, 9, 9], CmsKemEnvelope.AsymmetricKeyPackageOid);
        var data = Parse(cms);
        var stripped = new DerSequence(new DerObjectIdentifier(CmsKemEnvelope.AuthEnvelopedDataOid),
            new DerTaggedObject(true, 0, new DerSequence(data[0], data[1], data[2], data[4]))).GetDerEncoded();

        var refusal = Assert.Throws<CryptographicException>(() => CmsKemEnvelope.Open((MLKemPrivateKeyParameters)pair.Private, stripped));
        Assert.Contains("RFC 5083 requires them", refusal.Message);
    }

    // ---- What Seal refuses and what Open does not read ----------------------------------------

    [Fact]
    public void Seal_refuses_ml_kem_512_a_key_that_is_not_ml_kem_and_one_without_key_encipherment()
    {
        var rfc512 = new X509CertificateParser().ReadCertificate(Rfc9935.Value.First(b => b.Label == "CERTIFICATE").Der);
        Assert.Equal("ML-KEM-512", MlKem.NameOf((MLKemPublicKeyParameters)KeyCodec.PublicKeyOf(rfc512)));
        var refusal = Assert.Throws<ArgumentException>(() => CmsKemEnvelope.Seal(rfc512, [1], CmsKemEnvelope.DataOid));
        Assert.StartsWith("ML-KEM-512 is not sealed to: RFC 9936 pairs it with AES-128 key wrap", refusal.Message);
        Assert.Throws<ArgumentException>(() => CmsKemEnvelope.Seal(KemCertificate(MlKem.GenerateKeyPair("ML-KEM-512").Public), [1], CmsKemEnvelope.DataOid));

        var ecdsa = KemCertificate(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
        Assert.StartsWith("The recipient certificate's key is not ML-KEM",
            Assert.Throws<ArgumentException>(() => CmsKemEnvelope.Seal(ecdsa, [1], CmsKemEnvelope.DataOid)).Message);
        var rsa = KemCertificate(KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048").Public);
        Assert.Throws<ArgumentException>(() => CmsKemEnvelope.Seal(rsa, [1], CmsKemEnvelope.DataOid));

        var signing = KemCertificate(MlKem.GenerateKeyPair("ML-KEM-768").Public, keyEncipherment: false);
        Assert.Equal("The recipient certificate does not allow keyEncipherment. (Parameter 'recipient')",
            Assert.Throws<ArgumentException>(() => CmsKemEnvelope.Seal(signing, [1], CmsKemEnvelope.DataOid)).Message);
    }

    /// <summary>A message that names an algorithm outside the allow-list is refused with its name.</summary>
    [Theory]
    [InlineData(CmsKemEnvelope.Aes256WrapOid, "2.16.840.1.101.3.4.1.25", "AES-192 key wrap")]
    [InlineData(CmsKemEnvelope.Aes256WrapOid, CmsKemEnvelope.Aes128WrapOid, "AES-128 key wrap is below the strength RFC 9936 asks for ML-KEM-768")]
    [InlineData(CmsKemEnvelope.HkdfSha256Oid, "1.2.840.113549.1.9.16.3.29", "HKDF-SHA-384")]
    [InlineData(CmsKemEnvelope.Aes256GcmOid, "2.16.840.1.101.3.4.1.26", "AES-192-GCM")]
    public void Open_names_an_algorithm_it_does_not_read(string written, string replacement, string named)
    {
        var pair = MlKem.GenerateKeyPair("ML-KEM-768");
        var cms = CmsKemEnvelope.Seal(KemCertificate(pair.Public), [1, 2, 3], CmsKemEnvelope.DataOid);
        var from = new DerObjectIdentifier(written).GetEncoded();
        var to = new DerObjectIdentifier(replacement).GetEncoded();
        Assert.Equal(from.Length, to.Length);

        var refusal = Assert.Throws<NotSupportedException>(() => CmsKemEnvelope.Open((MLKemPrivateKeyParameters)pair.Private, Replace(cms, from, to)));
        Assert.Contains(named, refusal.Message);
    }

    [Fact]
    public void Open_reads_only_auth_enveloped_data()
    {
        var signedData = new DerSequence(new DerObjectIdentifier("1.2.840.113549.1.7.2"), new DerTaggedObject(true, 0, new DerSequence())).GetDerEncoded();
        Assert.Contains("SignedData", Assert.Throws<NotSupportedException>(
            () => CmsKemEnvelope.Open((MLKemPrivateKeyParameters)MlKem.GenerateKeyPair("ML-KEM-768").Private, signedData)).Message);
        Assert.Throws<CryptographicException>(() => CmsKemEnvelope.Open((MLKemPrivateKeyParameters)MlKem.GenerateKeyPair("ML-KEM-768").Private, [0x30, 0x00]));
        Assert.Equal(8, CmsKemEnvelope.OpenableAlgorithms.Count);
    }
}

#pragma warning restore SYSLIB5006
