using ModularCA.Keystore.Adapters;
using ModularCA.Keystore.Hsm;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.PostQuantum.Composite;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The seam that lets a Composite ML-DSA key (RFC 10073) travel through the product (roadmap
/// Q3.5): the key codec, the names, the policy, the verifier and the key handle. Each is held
/// to two things: it handles a composite key itself, and for every other key it gives exactly
/// what the BouncyCastle call it replaces gives.
/// </summary>
public sealed class CompositeSeamTests
{
    /// <summary>The names of every algorithm the library supports, as theory data.</summary>
    public static IEnumerable<object[]> EveryAlgorithm => CompositeTestKeys.SupportedNames;

    /// <summary>Keys of the kinds the product has always held, by a label for the theory row.</summary>
    public static TheoryData<string, string> OtherKeys => new()
    {
        { "RSA", "2048" }, { "ECDSA", "P-256" }, { "ECDSA", "P-384" }, { "Ed25519", "" }, { "Ed448", "" },
        { "ML-DSA-65", "" }, { "SLH-DSA-SHA2-128F", "" },
    };

    [Theory]
    [MemberData(nameof(EveryAlgorithm))]
    public void The_codec_writes_and_reads_a_composite_key_in_the_form_of_the_rfc(string rfcName)
    {
        CompositeMlDsaPrivateKey privateKey = CompositeTestKeys.For(rfcName);
        CompositeMlDsaPublicKey publicKey = privateKey.PublicKey;

        byte[] spki = KeyCodec.SubjectPublicKeyInfoOf(publicKey).GetEncoded(Asn1Encodable.Der);
        Assert.Equal(publicKey.GetSubjectPublicKeyInfo(), spki);
        Assert.Equal(publicKey, KeyCodec.PublicKey(spki));
        Assert.Equal(publicKey, KeyCodec.PublicKey(SubjectPublicKeyInfo.GetInstance(spki)));

        byte[] pkcs8 = KeyCodec.PrivateKeyInfoOf(privateKey).GetEncoded(Asn1Encodable.Der);
        Assert.Equal(privateKey.GetPkcs8(), pkcs8);
        var fromBytes = Assert.IsType<CompositeMlDsaPrivateKey>(KeyCodec.PrivateKey(pkcs8));
        var fromStructure = Assert.IsType<CompositeMlDsaPrivateKey>(KeyCodec.PrivateKey(PrivateKeyInfo.GetInstance(pkcs8)));
        Assert.Equal(privateKey.GetEncoded(), fromBytes.GetEncoded());
        Assert.Equal(privateKey.GetEncoded(), fromStructure.GetEncoded());
        Assert.Equal(publicKey, KeystoreService.GetPublicFromPrivate(fromBytes));

        // The pair travels as BouncyCastle key parameters.
        var pair = new AsymmetricCipherKeyPair(publicKey, privateKey);
        Assert.False(pair.Public.IsPrivate);
        Assert.True(pair.Private.IsPrivate);
    }

    /// <summary>
    /// The premise of the seam: BouncyCastle's own factories do not take a composite key. When a
    /// later BouncyCastle does, this fails, and the codec is looked at again.
    /// </summary>
    [Fact]
    public void BouncyCastle_itself_does_not_read_or_write_a_composite_key()
    {
        CompositeMlDsaPrivateKey privateKey = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512");

        Assert.ThrowsAny<Exception>(() => PublicKeyFactory.CreateKey(privateKey.PublicKey.GetSubjectPublicKeyInfo()));
        Assert.ThrowsAny<Exception>(() => PrivateKeyFactory.CreateKey(privateKey.GetPkcs8()));
        Assert.ThrowsAny<Exception>(() => SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(privateKey.PublicKey));
        Assert.ThrowsAny<Exception>(() => PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey));
        Assert.ThrowsAny<Exception>(() => SignerUtilities.GetSigner(privateKey.Algorithm.ProductName));
    }

    [Theory]
    [MemberData(nameof(OtherKeys))]
    public void For_every_other_key_the_codec_gives_what_the_bouncycastle_factory_gives(string algorithm, string sizeOrCurve)
    {
        AsymmetricCipherKeyPair keys = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, sizeOrCurve);
        byte[] spki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keys.Public).GetDerEncoded();
        byte[] pkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(keys.Private).GetDerEncoded();

        Assert.Equal(spki, KeyCodec.SubjectPublicKeyInfoOf(keys.Public).GetDerEncoded());
        Assert.Equal(pkcs8, KeyCodec.PrivateKeyInfoOf(keys.Private).GetDerEncoded());

        AsymmetricKeyParameter[] publicKeys = [KeyCodec.PublicKey(spki), KeyCodec.PublicKey(SubjectPublicKeyInfo.GetInstance(spki))];
        foreach (AsymmetricKeyParameter read in publicKeys)
        {
            Assert.IsType(PublicKeyFactory.CreateKey(spki).GetType(), read);
            Assert.Equal(spki, SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(read).GetDerEncoded());
        }
        AsymmetricKeyParameter[] privateKeys = [KeyCodec.PrivateKey(pkcs8), KeyCodec.PrivateKey(PrivateKeyInfo.GetInstance(pkcs8))];
        foreach (AsymmetricKeyParameter read in privateKeys)
        {
            Assert.IsType(PrivateKeyFactory.CreateKey(pkcs8).GetType(), read);
            Assert.Equal(pkcs8, PrivateKeyInfoFactory.CreatePrivateKeyInfo(read).GetDerEncoded());
        }

        TestCaMaterial ca = TestCaMaterial.CreateCa($"CN={algorithm} Codec CA, O=Example Lab", keys);
        Assert.True(PublicKeyEquality.Same(ca.Certificate.GetPublicKey(), KeyCodec.PublicKeyOf(ca.Certificate)));
        var request = new Pkcs10CertificationRequest(CompositeLane.SignatureFactory(keys.Private), new X509Name("CN=codec.example.test"), keys.Public, null);
        Assert.True(PublicKeyEquality.Same(request.GetPublicKey(), KeyCodec.PublicKeyOf(request)));
        Assert.True(request.Verify());
        Assert.True(SignatureVerification.VerifyRequest(request));
    }

    /// <summary>
    /// A classical request is verified as BouncyCastle verifies it: the same answer for a good
    /// and for a changed signature, and the same exception for a request whose signature
    /// algorithm is not its key's.
    /// </summary>
    [Fact]
    public void A_classical_request_is_verified_as_bouncycastle_verifies_it()
    {
        AsymmetricCipherKeyPair keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var good = new Pkcs10CertificationRequest(CompositeLane.SignatureFactory(keys.Private), new X509Name("CN=classical.example.test"), keys.Public, null);
        byte[] der = good.GetEncoded();
        var changed = new Pkcs10CertificationRequest(CompositeLane.WithBitFlipped(der, der.Length - 1));
        var otherAlgorithm = new Pkcs10CertificationRequest(new DerSequence(
            good.GetCertificationRequestInfo(),
            new AlgorithmIdentifier(new DerObjectIdentifier("1.3.101.112")),
            good.Signature).GetEncoded(Asn1Encodable.Der));

        Assert.Equal("True", Outcome(() => good.Verify()));
        Assert.Equal("False", Outcome(() => changed.Verify()));
        foreach (Pkcs10CertificationRequest request in new[] { good, changed, otherAlgorithm })
            Assert.Equal(Outcome(() => request.Verify()), Outcome(() => SignatureVerification.VerifyRequest(request)));
    }

    /// <summary>What a verification gives: its answer, or the type of the exception it throws.</summary>
    private static string Outcome(Func<bool> verify)
    {
        try
        {
            return verify().ToString();
        }
        catch (Exception ex)
        {
            return ex.GetType().FullName!;
        }
    }

    /// <summary>Bytes that are no key at all fail in the codec with the exception the BouncyCastle factory throws for them.</summary>
    [Fact]
    public void Bytes_that_are_no_key_fail_as_they_do_in_bouncycastle()
    {
        byte[][] inputs =
        [
            [],
            [0x30],
            [0x04, 0x02, 0x01, 0x02],
            [0x30, 0x03, 0x02, 0x01, 0x00],
            System.Text.Encoding.ASCII.GetBytes("not a key at all"),
        ];
        foreach (byte[] input in inputs)
        {
            Exception expectedPublic = Assert.ThrowsAny<Exception>(() => PublicKeyFactory.CreateKey(input));
            Assert.IsType(expectedPublic.GetType(), Assert.ThrowsAny<Exception>(() => KeyCodec.PublicKey(input)));
            Exception expectedPrivate = Assert.ThrowsAny<Exception>(() => PrivateKeyFactory.CreateKey(input));
            Assert.IsType(expectedPrivate.GetType(), Assert.ThrowsAny<Exception>(() => KeyCodec.PrivateKey(input)));
        }
    }

    [Fact]
    public void A_structure_that_names_a_composite_algorithm_and_holds_no_key_of_it_is_refused()
    {
        CompositeMlDsaPrivateKey privateKey = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512");
        var oid = new DerObjectIdentifier(privateKey.Algorithm.Oid);
        byte[] publicBytes = privateKey.PublicKey.GetEncoded();
        byte[] privateBytes = privateKey.GetEncoded();

        byte[] shortPublic = new DerSequence(new DerSequence(oid), new DerBitString(publicBytes[..^1])).GetEncoded(Asn1Encodable.Der);
        byte[] publicWithNull = new DerSequence(new DerSequence(oid, DerNull.Instance), new DerBitString(publicBytes)).GetEncoded(Asn1Encodable.Der);
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PublicKey(shortPublic));
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PublicKey(SubjectPublicKeyInfo.GetInstance(shortPublic)));
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PublicKey(publicWithNull));
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PublicKey(SubjectPublicKeyInfo.GetInstance(publicWithNull)));

        byte[] shortPrivate = new DerSequence(DerInteger.ValueOf(0), new DerSequence(oid), new DerOctetString(privateBytes[..^1])).GetEncoded(Asn1Encodable.Der);
        byte[] privateWithNull = new DerSequence(DerInteger.ValueOf(0), new DerSequence(oid, DerNull.Instance), new DerOctetString(privateBytes)).GetEncoded(Asn1Encodable.Der);
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PrivateKey(shortPrivate));
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PrivateKey(PrivateKeyInfo.GetInstance(shortPrivate)));
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PrivateKey(privateWithNull));
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PrivateKey(PrivateKeyInfo.GetInstance(privateWithNull)));

        // The halves of one algorithm under the object identifier of another are not a key of it.
        byte[] otherOid = new DerSequence(
            new DerSequence(new DerObjectIdentifier(CompositeMlDsaAlgorithm.MlDsa87EcdsaP384Sha512.Oid)), new DerBitString(publicBytes)).GetEncoded(Asn1Encodable.Der);
        Assert.Throws<InvalidKeyException>(() => KeyCodec.PublicKey(otherOid));
    }

    [Theory]
    [MemberData(nameof(EveryAlgorithm))]
    public void A_composite_key_and_its_signature_share_the_product_name(string rfcName)
    {
        CompositeMlDsaAlgorithm algorithm = CompositeMlDsaAlgorithm.FindByName(rfcName)!;
        string name = algorithm.ProductName;
        CompositeMlDsaPrivateKey privateKey = CompositeTestKeys.For(rfcName);

        Assert.Equal(rfcName["id-".Length..], name);
        Assert.StartsWith("MLDSA", name);
        Assert.Same(algorithm, CompositeMlDsaAlgorithm.FindByName(name));
        Assert.Same(algorithm, CompositeMlDsaAlgorithm.FindByName(name.ToLowerInvariant()));
        Assert.Same(algorithm, CompositeMlDsaAlgorithm.FindByName(name.ToUpperInvariant()));

        Assert.Equal(name, KeyAlgorithmPolicy.DetectKeyAlgorithm(privateKey));
        Assert.Equal(name, KeyAlgorithmPolicy.DetectKeyAlgorithm(privateKey.PublicKey));
        Assert.Equal(0, KeyAlgorithmPolicy.DetectKeySize(privateKey.PublicKey));
        Assert.Equal(name, KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(privateKey));
        Assert.Equal(name, KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(privateKey.PublicKey));
        foreach (string? size in new[] { null, "", "0" })
        {
            Assert.True(KeyAlgorithmPolicy.IsAllowed(name, size));
            Assert.True(KeyAlgorithmPolicy.IsAllowed(rfcName, size));
            Assert.Equal(name, KeyAlgorithmPolicy.ResolveSignatureAlgorithm(name, size));
            Assert.Equal(name, KeyAlgorithmPolicy.ResolveSignatureAlgorithm(rfcName.ToLowerInvariant(), size));
        }
        Assert.True(KeyAlgorithmPolicy.IsAllowed(name, 0));
        Assert.True(KeyAlgorithmPolicy.IsAllowedPublicKey(privateKey.PublicKey, out string description));
        Assert.Equal(name, description);
        KeyAlgorithmPolicy.EnsureSubjectKeyAllowed(privateKey.PublicKey);

        // A name with hyphens that is left as it is, where a classical name loses them.
        Assert.Equal(name, CertificateUtil.NormalizeSigAlgName(name));
        Assert.Equal(rfcName, CertificateUtil.NormalizeSigAlgName(rfcName));
        Assert.Equal("SHA384withECDSA", CertificateUtil.NormalizeSigAlgName("SHA-384withECDSA"));
        Assert.Equal(name, SignatureAlgorithm.FromName(name).Name);
        Assert.Equal(name, SignatureAlgorithm.ForPublicKey(privateKey.PublicKey).Name);

        AlgorithmIdentifier identifier = SignatureAlgorithm.FromName(name).ToAlgorithmIdentifier();
        CompositeLane.AssertIdentifier(name, identifier);
        CompositeLane.AssertIdentifier(name, SignatureAlgorithm.FromName(rfcName).ToAlgorithmIdentifier());
    }

    [Fact]
    public void A_name_that_is_not_a_composite_algorithm_is_not_allowed_as_one()
    {
        foreach (string name in new[] { "MLDSA65", "MLDSA65-ECDSA-P384", "MLDSA65-ECDSA-P384-SHA256", "MLDSA99-ECDSA-P384-SHA512", "id-MLDSA65", "ML-DSA-65-ECDSA-P384-SHA512" })
        {
            Assert.Null(CompositeMlDsaAlgorithm.FindByName(name));
            Assert.False(KeyAlgorithmPolicy.IsAllowed(name, ""));
            Assert.Throws<ArgumentException>(() => KeyAlgorithmPolicy.GenerateKeyPair(name, ""));
            Assert.Throws<ArgumentException>(() => KeyAlgorithmPolicy.ResolveSignatureAlgorithm(name, ""));
        }
    }

    [Theory]
    [MemberData(nameof(CompositeLane.CaAlgorithms), MemberType = typeof(CompositeLane))]
    public void The_policy_generates_a_composite_key_pair(string algorithm)
    {
        AsymmetricCipherKeyPair first = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, "");
        AsymmetricCipherKeyPair second = KeyAlgorithmPolicy.GenerateKeyPair("id-" + algorithm, 0);

        var privateKey = Assert.IsType<CompositeMlDsaPrivateKey>(first.Private);
        var publicKey = Assert.IsType<CompositeMlDsaPublicKey>(first.Public);
        Assert.Same(CompositeLane.Algorithm(algorithm), privateKey.Algorithm);
        Assert.Same(privateKey.PublicKey, publicKey);

        // Two keys are two keys: equality compares the key, not only whether both are public.
        Assert.NotEqual(first.Public, second.Public);
        Assert.NotEqual(first.Private, second.Private);
        Assert.False(PublicKeyEquality.Same(first.Public, second.Public));
        Assert.True(PublicKeyEquality.Same(first.Public, KeyCodec.PublicKey(publicKey.GetSubjectPublicKeyInfo())));
        Assert.Equal(first.Public, KeyCodec.PublicKey(publicKey.GetSubjectPublicKeyInfo()));
        Assert.Equal(first.Public.GetHashCode(), KeyCodec.PublicKey(publicKey.GetSubjectPublicKeyInfo()).GetHashCode());
        Assert.False(PublicKeyEquality.Same(first.Public, KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", "").Public));
    }

    /// <summary>A composite key signs and nothing else (RFC 10073), as an ML-DSA key.</summary>
    [Fact]
    public void A_composite_key_signs_and_does_not_encipher_or_agree()
    {
        CompositeMlDsaPublicKey key = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512").PublicKey;
        int signatureOnly = KeyUsage.KeyEncipherment | KeyUsage.DataEncipherment | KeyUsage.KeyAgreement;

        Assert.Equal(signatureOnly, SubjectKeyUsageRules.UnusableMask(key));
        Assert.Equal(SubjectKeyUsageRules.UnusableMask(KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", "").Public), SubjectKeyUsageRules.UnusableMask(key));
        foreach (CompositeMlDsaAlgorithm algorithm in CompositeMlDsaAlgorithm.All)
        {
            Assert.Equal(signatureOnly, SubjectKeyUsageRules.UnusableMaskForAlgorithm(algorithm.ProductName));
            Assert.Equal(signatureOnly, SubjectKeyUsageRules.UnusableMaskForAlgorithm(algorithm.Name.ToLowerInvariant()));
        }

        int kept = SubjectKeyUsageRules.ForSubjectKey(false, key, KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment | KeyUsage.KeyAgreement,
            ["digitalSignature", "keyEncipherment", "keyAgreement"], out int removed);
        Assert.Equal(KeyUsage.DigitalSignature, kept);
        Assert.Equal(KeyUsage.KeyEncipherment | KeyUsage.KeyAgreement, removed);
        Assert.ThrowsAny<Exception>(() => SubjectKeyUsageRules.ForSubjectKey(false, key, KeyUsage.KeyEncipherment, ["keyEncipherment"], out _));
        Assert.Equal(["MLDSA65-ECDSA-P384-SHA512"], SubjectKeyUsageRules.AlgorithmsLeftWithNothing(KeyUsage.KeyEncipherment, ["RSA", "MLDSA65-ECDSA-P384-SHA512"]));
    }

    /// <summary>
    /// The software key handle signs a composite signature whole and only under the key's own
    /// name, and signs a composite name with no other key.
    /// </summary>
    [Fact]
    public void The_key_handle_signs_whole_and_only_under_the_keys_own_name()
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512");
        var handle = new SoftwarePrivateKeyHandle(key);
        byte[] data = "to be signed by both halves"u8.ToArray();

        foreach (string name in new[] { "MLDSA65-ECDSA-P384-SHA512", "id-MLDSA65-ECDSA-P384-SHA512", "mldsa65-ecdsa-p384-sha512" })
        {
            byte[] signature = handle.Sign(data, name);
            Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, data, null, signature));
            Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, data, "a context"u8.ToArray(), signature));
        }
        foreach (string name in new[] { "ML-DSA-65", "SHA384withECDSA", "MLDSA65-ECDSA-P256-SHA512", "MLDSA87-ECDSA-P384-SHA512", "MLDSA65-Ed25519-SHA512" })
            Assert.Throws<InvalidKeyException>(() => handle.Sign(data, name));

        foreach (AsymmetricKeyParameter other in new[] { KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", "").Private, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384").Private })
            Assert.Throws<InvalidKeyException>(() => new SoftwarePrivateKeyHandle(other).Sign(data, "MLDSA65-ECDSA-P384-SHA512"));

        // The handle exports the key as the one PKCS#8 structure of the RFC.
        Assert.Equal(key.GetPkcs8(), handle.ExportPrivateKeyDer());
    }

    [Theory]
    [MemberData(nameof(EveryAlgorithm))]
    public void The_key_handle_signs_with_every_algorithm_the_library_supports(string rfcName)
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(rfcName);
        var handle = new SoftwarePrivateKeyHandle(key);
        byte[] data = "to be signed by both halves"u8.ToArray();

        byte[] signature = handle.Sign(data, key.Algorithm.ProductName);

        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, data, null, signature));
        Assert.Throws<InvalidKeyException>(() => handle.Sign(data, "ML-DSA-65"));
        Assert.Equal(key.GetPkcs8(), handle.ExportPrivateKeyDer());
    }

    /// <summary>A composite key on a PKCS#11 token is refused, with a message that says so.</summary>
    [Fact]
    public void A_composite_key_on_a_pkcs11_token_is_refused()
    {
        foreach (CompositeMlDsaAlgorithm algorithm in CompositeMlDsaAlgorithm.All)
        {
            var refused = Assert.Throws<NotSupportedException>(() => Pkcs11AlgorithmMapper.GetSignMechanism(algorithm.ProductName));
            Assert.Contains(algorithm.ProductName, refused.Message);
            Assert.Contains("not supported on a PKCS#11 token", refused.Message);
        }

        CompositeMlDsaPublicKey key = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512").PublicKey;
        var tokenKey = Pkcs11PublicKeyMaterial.Rsa([0x01], [0x01, 0x00, 0x01], "a test token");
        string? mismatch = Pkcs11KeyBinder.Compare(tokenKey, key);
        Assert.NotNull(mismatch);
        Assert.Contains("MLDSA65-ECDSA-P384-SHA512", mismatch);
        Assert.Contains("not supported on a PKCS#11 token", mismatch);
    }

    /// <summary>
    /// The verifier checks a composite signature as RFC 10073 lays it out in X.509: the key's own
    /// algorithm, parameters absent, the empty context. For a classical certificate it answers as
    /// BouncyCastle's own <c>Verify</c> does.
    /// </summary>
    [Fact]
    public void The_verifier_holds_a_composite_signature_to_the_keys_algorithm_with_absent_parameters()
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512");
        CompositeMlDsaPrivateKey otherKey = CompositeTestKeys.For("id-MLDSA87-ECDSA-P384-SHA512");
        var absent = new AlgorithmIdentifier(new DerObjectIdentifier(key.Algorithm.Oid));
        var withNull = new AlgorithmIdentifier(new DerObjectIdentifier(key.Algorithm.Oid), DerNull.Instance);

        X509Certificate good = HandMade(key, key, absent, absent, context: null);
        SignatureVerification.VerifyCertificate(good, key.PublicKey);
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyCertificate(good, otherKey.PublicKey));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyCertificate(good, KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", "").Public));

        // Signed correctly over what it says, but it says NULL parameters, outside, inside or both.
        Assert.ThrowsAny<GeneralSecurityException>(() => SignatureVerification.VerifyCertificate(HandMade(key, key, withNull, withNull, null), key.PublicKey));
        Assert.ThrowsAny<GeneralSecurityException>(() => SignatureVerification.VerifyCertificate(HandMade(key, key, absent, withNull, null), key.PublicKey));
        Assert.ThrowsAny<GeneralSecurityException>(() => SignatureVerification.VerifyCertificate(HandMade(key, key, withNull, absent, null), key.PublicKey));

        // Signed with a context: X.509 uses the empty one.
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyCertificate(HandMade(key, key, absent, absent, "tls"u8.ToArray()), key.PublicKey));

        // A certificate that names a composite algorithm is not verified by a key that is not one.
        var provider = new SignatureVerifierFactoryProvider(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384").Public);
        Assert.Throws<InvalidKeyException>(() => provider.CreateVerifierFactory(absent));
        Assert.Throws<InvalidKeyException>(() => new SignatureVerifierFactoryProvider(key.PublicKey).CreateVerifierFactory(
            new AlgorithmIdentifier(new DerObjectIdentifier("2.16.840.1.101.3.4.3.18"))));

        // A classical certificate: the same answers BouncyCastle gives.
        TestCaMaterial ca = TestCaMaterial.CreateCa("CN=Classical Verifier CA, O=Example Lab", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"));
        X509Certificate leaf = ca.Issue(BigInteger.Two, "CN=leaf.example.test", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
        AsymmetricKeyParameter stranger = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        leaf.Verify(ca.KeyPair.Public);
        SignatureVerification.VerifyCertificate(leaf, ca.KeyPair.Public);
        Exception theirs = Assert.ThrowsAny<Exception>(() => leaf.Verify(stranger));
        Assert.IsType(theirs.GetType(), Assert.ThrowsAny<Exception>(() => SignatureVerification.VerifyCertificate(leaf, stranger)));
        Exception theirsWrongType = Assert.ThrowsAny<Exception>(() => leaf.Verify(KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", "").Public));
        Assert.IsType(theirsWrongType.GetType(),
            Assert.ThrowsAny<Exception>(() => SignatureVerification.VerifyCertificate(leaf, KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", "").Public)));
    }

    /// <summary>
    /// The raw verifier replaces a signer taken from BouncyCastle's <c>SignerUtilities</c> to
    /// verify. For every other key it gives what that signer gives, by name and by object
    /// identifier, and it never lets such a key answer for a composite name or a composite key
    /// for such a name.
    /// </summary>
    [Theory]
    [MemberData(nameof(OtherKeys))]
    public void The_raw_verifier_gives_what_the_bouncycastle_signer_gives_for_every_other_key(string algorithm, string sizeOrCurve)
    {
        AsymmetricCipherKeyPair keys = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, sizeOrCurve);
        string name = CertificateUtil.NormalizeSigAlgName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public));
        byte[] data = [1, 2, 3, 4, 5];
        ISigner signer = SignerUtilities.GetSigner(name);
        signer.Init(true, keys.Private);
        signer.BlockUpdate(data, 0, data.Length);
        byte[] signature = signer.GenerateSignature();
        AlgorithmIdentifier identifier = SignatureAlgorithm.FromName(name).ToAlgorithmIdentifier();

        // What BouncyCastle's own signer answers, taken by name or by object identifier. By object
        // identifier it does not read the parameters, so RSASSA-PSS is verified with its defaults.
        bool BouncyCastle(string algorithmOrOid)
        {
            ISigner verifier = SignerUtilities.GetSigner(algorithmOrOid);
            verifier.Init(false, keys.Public);
            verifier.BlockUpdate(data, 0, data.Length);
            return verifier.VerifySignature(signature);
        }

        Assert.True(SignatureVerification.VerifyRaw(name, keys.Public, data, signature));
        Assert.Equal(BouncyCastle(identifier.Algorithm.Id), SignatureVerification.VerifyRaw(identifier.Algorithm.Id, keys.Public, data, signature));
        Assert.Equal(BouncyCastle(identifier.Algorithm.Id), SignatureVerification.VerifyRaw(identifier, keys.Public, data, signature));
        Assert.Equal(identifier.Parameters is null or Asn1Null, SignatureVerification.VerifyRaw(identifier, keys.Public, data, signature));
        Assert.False(SignatureVerification.VerifyRaw(name, keys.Public, [1, 2, 3, 4, 6], signature));
        Assert.False(SignatureVerification.VerifyRaw(name, KeyAlgorithmPolicy.GenerateKeyPair(algorithm, sizeOrCurve).Public, data, signature));

        CompositeMlDsaPrivateKey composite = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512");
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(composite.Algorithm.ProductName, keys.Public, data, signature));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(composite.Algorithm.Oid, keys.Public, data, signature));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(name, composite.PublicKey, data, signature));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(identifier, composite.PublicKey, data, signature));
    }

    /// <summary>
    /// An RSA signature at or above the modulus is one that does not verify. BouncyCastle's
    /// RSASSA-PSS verifier throws for it, which the seam does not pass on: about one signature in
    /// eight made under another 2048-bit key is that large.
    /// </summary>
    [Theory]
    [InlineData("SHA256WITHRSA")]
    [InlineData("SHA256WITHRSAANDMGF1")]
    public void An_rsa_signature_at_or_above_the_modulus_does_not_verify_and_does_not_throw(string name)
    {
        AsymmetricCipherKeyPair keys = KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048");
        byte[] oversized = Enumerable.Repeat((byte)0xFF, 256).ToArray();
        AlgorithmIdentifier identifier = SignatureAlgorithm.FromName(name).ToAlgorithmIdentifier();

        Assert.False(SignatureVerification.VerifyRaw(name, keys.Public, [1, 2, 3], oversized));
        Assert.False(SignatureVerification.VerifyRaw(identifier, keys.Public, [1, 2, 3], oversized));

        var generator = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
        var subject = new Org.BouncyCastle.Asn1.X509.X509Name("CN=oversized.example.test");
        generator.SetSerialNumber(Org.BouncyCastle.Math.BigInteger.One);
        generator.SetIssuerDN(subject);
        generator.SetSubjectDN(subject);
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(1));
        generator.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(keys.Public));
        var genuine = generator.Generate(new PrivateKeySignatureFactory(SignatureAlgorithm.FromName(name), keys.Private));
        SignatureVerification.VerifyCertificate(genuine, keys.Public);

        var structure = genuine.CertificateStructure;
        var forged = new Org.BouncyCastle.X509.X509Certificate(Org.BouncyCastle.Asn1.X509.X509CertificateStructure.GetInstance(
            new DerSequence(structure.TbsCertificate, structure.SignatureAlgorithm, new DerBitString(oversized))));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyCertificate(forged, keys.Public));
    }

    /// <summary>
    /// The raw verifier holds a composite signature to the key's own algorithm, named by product
    /// name, RFC name or object identifier, with absent parameters and the empty context.
    /// </summary>
    [Fact]
    public void The_raw_verifier_holds_a_composite_signature_to_the_keys_algorithm_with_absent_parameters()
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512");
        CompositeMlDsaPrivateKey otherKey = CompositeTestKeys.For("id-MLDSA87-ECDSA-P384-SHA512");
        var absent = new AlgorithmIdentifier(new DerObjectIdentifier(key.Algorithm.Oid));
        var withNull = new AlgorithmIdentifier(new DerObjectIdentifier(key.Algorithm.Oid), DerNull.Instance);
        byte[] data = [1, 2, 3, 4, 5];
        byte[] signature = CompositeMlDsaSigner.Sign(key, data, null);

        Assert.True(SignatureVerification.VerifyRaw(key.Algorithm.ProductName, key.PublicKey, data, signature));
        Assert.True(SignatureVerification.VerifyRaw(key.Algorithm.Name, key.PublicKey, data, signature));
        Assert.True(SignatureVerification.VerifyRaw(key.Algorithm.Oid, key.PublicKey, data, signature));
        Assert.True(SignatureVerification.VerifyRaw(absent, key.PublicKey, data, signature));

        // Other bytes, either half changed, a signature made with a context, and no signature at all.
        Assert.False(SignatureVerification.VerifyRaw(absent, key.PublicKey, [1, 2, 3, 4, 6], signature));
        byte[] mlDsaHalfChanged = (byte[])signature.Clone();
        mlDsaHalfChanged[0] ^= 0x01;
        byte[] classicalHalfChanged = (byte[])signature.Clone();
        classicalHalfChanged[^1] ^= 0x01;
        Assert.False(SignatureVerification.VerifyRaw(absent, key.PublicKey, data, mlDsaHalfChanged));
        Assert.False(SignatureVerification.VerifyRaw(absent, key.PublicKey, data, classicalHalfChanged));
        Assert.False(SignatureVerification.VerifyRaw(absent, key.PublicKey, data, CompositeMlDsaSigner.Sign(key, data, "ocsp"u8.ToArray())));
        Assert.False(SignatureVerification.VerifyRaw(absent, key.PublicKey, data, []));

        // NULL parameters, another composite algorithm, and a key that is not the algorithm's.
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(withNull, key.PublicKey, data, signature));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(absent, otherKey.PublicKey, data, signature));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(otherKey.Algorithm.ProductName, key.PublicKey, data, signature));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(absent, KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", "").Public, data, signature));
    }

    /// <summary>
    /// A certificate over <paramref name="subject"/> put together by hand, so that the identifiers
    /// and the context can be wrong: signed by <paramref name="issuer"/> over the to-be-signed
    /// part as it stands.
    /// </summary>
    private static X509Certificate HandMade(CompositeMlDsaPrivateKey subject, CompositeMlDsaPrivateKey issuer,
        AlgorithmIdentifier outer, AlgorithmIdentifier inner, byte[]? context)
    {
        var name = new X509Name("CN=Composite hand-made certificate");
        var generator = new V3TbsCertificateGenerator();
        generator.SetSerialNumber(new DerInteger(BigInteger.One));
        generator.SetIssuer(name);
        generator.SetSubject(name);
        generator.SetStartDate(new Time(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc)));
        generator.SetEndDate(new Time(new DateTime(2036, 1, 1, 0, 0, 0, DateTimeKind.Utc)));
        generator.SetSignature(inner);
        generator.SetSubjectPublicKeyInfo(SubjectPublicKeyInfo.GetInstance(subject.PublicKey.GetSubjectPublicKeyInfo()));
        TbsCertificateStructure tbs = generator.GenerateTbsCertificate();
        byte[] signature = CompositeMlDsaSigner.Sign(issuer, tbs.GetEncoded(Asn1Encodable.Der), context);
        return new X509Certificate(new X509CertificateStructure(tbs, outer, new DerBitString(signature)));
    }
}
