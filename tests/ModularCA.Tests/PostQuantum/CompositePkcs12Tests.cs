using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.PostQuantum.Composite;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using Xunit;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// PKCS#12 with a Composite ML-DSA private key (RFC 10073), which BouncyCastle's own store
/// cannot write or read. <see cref="Pkcs12Codec"/> writes the key as one shrouded key bag under
/// PBES2 (PBKDF2 with HMAC-SHA-256, AES-256-CBC) with an HMAC-SHA-256 MAC, and reads it back.
/// .NET's PKCS#12 reader, which shares no code with the writer, checks the MAC, decrypts both
/// safes and finds the composite object identifier over the key bytes; .NET's writer makes a
/// file the reader here reads. A classical key is written as it always was.
/// </summary>
public sealed class CompositePkcs12Tests
{
    private const string Password = "correct horse battery staple";

    private static readonly Lazy<AsymmetricCipherKeyPair> RootKeys = new(() => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"));

    private static readonly Lazy<BcCertificate> Root = new(() => CompositeSignerContractTests.SelfSignedCa(
        "PKCS#12 Test Root", RootKeys.Value.Public, PrivateKeySignatureFactory.ForKey(RootKeys.Value.Private)));

    private static long _serial = 1000;

    /// <summary>A certificate over <paramref name="subjectKey"/> under the test root, and the root.</summary>
    private static (BcCertificate Leaf, BcCertificate Root) ChainFor(AsymmetricKeyParameter subjectKey, string commonName)
        => (IssuedBy(Root.Value, RootKeys.Value.Private, subjectKey, commonName), Root.Value);

    private static BcCertificate IssuedBy(BcCertificate issuer, AsymmetricKeyParameter issuerKey, AsymmetricKeyParameter subjectKey, string commonName)
    {
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(Interlocked.Increment(ref _serial)));
        gen.SetIssuerDN(issuer.SubjectDN);
        gen.SetSubjectDN(new X509Name($"CN={commonName}"));
        gen.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(subjectKey));
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
        return gen.Generate(PrivateKeySignatureFactory.ForKey(issuerKey));
    }

    /// <summary>The first index at which <paramref name="needle"/> occurs in <paramref name="haystack"/>.</summary>
    private static int IndexOf(byte[] haystack, byte[] needle)
    {
        var index = haystack.AsSpan().IndexOf(needle);
        Assert.True(index >= 0, "the bytes were not found in the file");
        return index;
    }

    /// <summary>The parts of a file the composite writer made, read with BouncyCastle's ASN.1 classes only.</summary>
    private static (MacData Mac, EncryptedPrivateKeyInfo ShroudedKey, EncryptedData Certificates) Parts(byte[] pkcs12)
    {
        var pfx = Pfx.GetInstance(Asn1Object.FromByteArray(pkcs12));
        var safe = AuthenticatedSafe.GetInstance(Asn1Object.FromByteArray(Asn1OctetString.GetInstance(pfx.AuthSafe.Content).GetOctets())).GetContentInfo();
        Assert.Equal(2, safe.Length);
        Assert.Equal(PkcsObjectIdentifiers.Data, safe[0].ContentType);
        Assert.Equal(PkcsObjectIdentifiers.EncryptedData, safe[1].ContentType);
        var keyBag = SafeBag.GetInstance(Assert.Single(Asn1Sequence.GetInstance(Asn1Object.FromByteArray(Asn1OctetString.GetInstance(safe[0].Content).GetOctets()))));
        Assert.Equal(PkcsObjectIdentifiers.Pkcs8ShroudedKeyBag, keyBag.BagID);
        return (pfx.MacData, EncryptedPrivateKeyInfo.GetInstance(keyBag.BagValue), EncryptedData.GetInstance(safe[1].Content));
    }

    private static void AssertPbes2WithAes256AndSha256(AlgorithmIdentifier algorithm)
    {
        Assert.Equal(PkcsObjectIdentifiers.IdPbeS2, algorithm.Algorithm);
        var parameters = PbeS2Parameters.GetInstance(algorithm.Parameters);
        Assert.Equal(PkcsObjectIdentifiers.IdPbkdf2, parameters.KeyDerivationFunc.Algorithm);
        var derivation = Pbkdf2Params.GetInstance(parameters.KeyDerivationFunc.Parameters);
        Assert.Equal(PkcsObjectIdentifiers.IdHmacWithSha256, derivation.Prf.Algorithm);
        Assert.Equal(Pkcs12Codec.Iterations, derivation.IterationCount.IntValue);
        Assert.Equal(16, derivation.GetSalt().Length);
        Assert.Equal(NistObjectIdentifiers.IdAes256Cbc, parameters.EncryptionScheme.Algorithm);
        Assert.Equal(16, Asn1OctetString.GetInstance(parameters.EncryptionScheme.Parameters).GetOctets().Length);
    }

    [Theory]
    [MemberData(nameof(CompositeLane.SubjectAlgorithms), MemberType = typeof(CompositeLane))]
    public void A_composite_key_and_its_chain_are_written_and_read_back(string algorithm)
    {
        var key = CompositeTestKeys.For(algorithm);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");

        var pkcs12 = Pkcs12Codec.Write("holder", key, [leaf, root], Password);
        var contents = Pkcs12Codec.Read(pkcs12, Password);

        // The key is the same key, private part included: both halves, as RFC 10073 serializes them.
        var read = Assert.IsType<CompositeMlDsaPrivateKey>(contents.PrivateKey);
        Assert.Same(CompositeLane.Algorithm(algorithm), read.Algorithm);
        Assert.Equal(key.GetEncoded(), read.GetEncoded());
        Assert.Equal(key.PublicKey, read.PublicKey);
        var message = "signed with the key that was read back"u8.ToArray();
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, message, null, CompositeMlDsaSigner.Sign(read, message, null)));

        Assert.Equal(new[] { leaf, root }, contents.Chain);
        Assert.Equal("holder", contents.Alias);

        // What the file says of itself: the protection the codec promises, and no SHA-1, 3DES or RC2.
        var (mac, shroudedKey, certificates) = Parts(pkcs12);
        Assert.Equal(NistObjectIdentifiers.IdSha256, mac.Mac.DigestAlgorithm.Algorithm);
        Assert.Equal(Pkcs12Codec.Iterations, mac.IterationCount.IntValue);
        Assert.Equal(32, mac.Mac.Digest.GetOctets().Length);
        AssertPbes2WithAes256AndSha256(shroudedKey.EncryptionAlgorithm);
        AssertPbes2WithAes256AndSha256(certificates.EncryptionAlgorithm);

        // Neither the seed nor the certificate is in the file in clear.
        Assert.True(pkcs12.AsSpan().IndexOf(key.GetEncoded().AsSpan(0, 32)) < 0, "the ML-DSA seed is in the file in clear");
        Assert.True(pkcs12.AsSpan().IndexOf(leaf.GetEncoded()) < 0, "the certificate is in the file in clear");
    }

    [Theory]
    [MemberData(nameof(CompositeLane.SubjectAlgorithms), MemberType = typeof(CompositeLane))]
    public void A_second_implementation_checks_the_mac_and_decrypts_the_key_and_the_certificates(string algorithm)
    {
        var key = CompositeTestKeys.For(algorithm);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");
        var pkcs12 = Pkcs12Codec.Write("holder", key, [leaf, root], Password);

        var info = Pkcs12Info.Decode(pkcs12, out var consumed, skipCopy: true);
        Assert.Equal(pkcs12.Length, consumed);
        Assert.Equal(Pkcs12IntegrityMode.Password, info.IntegrityMode);
        Assert.True(info.VerifyMac(Password));
        Assert.False(info.VerifyMac(Password + "x"));

        Assert.Equal(2, info.AuthenticatedSafe.Count);
        var keySafe = info.AuthenticatedSafe[0];
        var certificateSafe = info.AuthenticatedSafe[1];
        Assert.Equal(Pkcs12ConfidentialityMode.None, keySafe.ConfidentialityMode);
        Assert.Equal(Pkcs12ConfidentialityMode.Password, certificateSafe.ConfidentialityMode);

        // .NET does not know the composite algorithm; it still decrypts the bag and finds the
        // RFC 10073 structure: the object identifier, no parameters, and seed || traditional key.
        var keyBag = Assert.IsType<Pkcs12ShroudedKeyBag>(Assert.Single(keySafe.GetBags()));
        var pkcs8 = Pkcs8PrivateKeyInfo.DecryptAndDecode(Password, keyBag.EncryptedPkcs8PrivateKey, out _);
        Assert.Equal(CompositeLane.Algorithm(algorithm).Oid, pkcs8.AlgorithmId.Value);
        Assert.Null(pkcs8.AlgorithmParameters);
        Assert.Equal(key.GetEncoded(), pkcs8.PrivateKeyBytes.ToArray());
        Assert.Throws<CryptographicException>(() => Pkcs8PrivateKeyInfo.DecryptAndDecode(Password + "x", keyBag.EncryptedPkcs8PrivateKey, out _));

        certificateSafe.Decrypt(Password);
        var certificateBags = certificateSafe.GetBags().Select(bag => Assert.IsType<Pkcs12CertBag>(bag)).ToList();
        Assert.All(certificateBags, bag => Assert.Equal("1.2.840.113549.1.9.22.1", bag.GetCertificateType().Value));
        Assert.Equal(new[] { leaf.GetEncoded(), root.GetEncoded() },
            certificateBags.Select(bag => Asn1OctetString.GetInstance(Asn1Object.FromByteArray(bag.EncodedCertificate.ToArray())).GetOctets()));

        // The key and its own certificate carry the same local key id; the issuer carries none.
        static byte[]? LocalKeyId(Pkcs12SafeBag bag) => bag.Attributes.Cast<CryptographicAttributeObject>()
            .Where(a => a.Oid.Value == "1.2.840.113549.1.9.21")
            .Select(a => Asn1OctetString.GetInstance(Asn1Object.FromByteArray(a.Values[0].RawData)).GetOctets()).SingleOrDefault();
        Assert.NotNull(LocalKeyId(keyBag));
        Assert.Equal(LocalKeyId(keyBag), LocalKeyId(certificateBags[0]));
        Assert.Null(LocalKeyId(certificateBags[1]));
    }

    /// <summary>
    /// The iteration counts the writer chose are ones a .NET loader runs under its default
    /// limits. It cannot use a composite key, so it is asked for the certificates only: it
    /// checks the MAC and decrypts the certificate safe, and stops at neither.
    /// </summary>
    [Fact]
    public void The_iteration_counts_are_within_the_default_limits_of_the_platform_s_loader()
    {
        var limits = Pkcs12LoaderLimits.Defaults;
        Assert.True(Pkcs12Codec.Iterations <= limits.MacIterationLimit);
        Assert.True(Pkcs12Codec.Iterations <= limits.IndividualKdfIterationLimit);
        Assert.True(3 * Pkcs12Codec.Iterations <= limits.TotalKdfIterationLimit);

        var key = CompositeTestKeys.For(CompositeLane.MlDsa65EcdsaP384);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");
        var pkcs12 = Pkcs12Codec.Write("holder", key, [leaf, root], Password);

        var loaded = X509CertificateLoader.LoadPkcs12Collection(pkcs12, Password, X509KeyStorageFlags.EphemeralKeySet,
            new Pkcs12LoaderLimits { IgnorePrivateKeys = true });
        try
        {
            Assert.Equal(new[] { leaf.GetEncoded(), root.GetEncoded() }.OrderBy(Convert.ToHexString), loaded.Select(c => c.RawData).OrderBy(Convert.ToHexString));
        }
        finally
        {
            foreach (var certificate in loaded)
                certificate.Dispose();
        }
        Assert.Throws<CryptographicException>(() => X509CertificateLoader.LoadPkcs12Collection(pkcs12, Password + "x",
            X509KeyStorageFlags.EphemeralKeySet, new Pkcs12LoaderLimits { IgnorePrivateKeys = true }));
    }

    /// <summary>
    /// The MAC password is a BMPString and the PBES2 password is UTF-8: a password outside
    /// ASCII is where an implementation that mixes them up stops agreeing with another.
    /// </summary>
    [Fact]
    public void A_password_outside_ascii_is_encoded_as_the_second_implementation_encodes_it()
    {
        const string password = "pässwörd-鍵-ключ";
        var key = CompositeTestKeys.For(CompositeLane.MlDsa65EcdsaP384);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");
        var pkcs12 = Pkcs12Codec.Write("holder", key, [leaf, root], password);

        var info = Pkcs12Info.Decode(pkcs12, out _);
        Assert.True(info.VerifyMac(password));
        var keyBag = Assert.IsType<Pkcs12ShroudedKeyBag>(Assert.Single(info.AuthenticatedSafe[0].GetBags()));
        Assert.Equal(key.GetEncoded(), Pkcs8PrivateKeyInfo.DecryptAndDecode(password, keyBag.EncryptedPkcs8PrivateKey, out _).PrivateKeyBytes.ToArray());
        Assert.Equal(key.GetEncoded(), ((CompositeMlDsaPrivateKey)Pkcs12Codec.Read(pkcs12, password).PrivateKey).GetEncoded());
    }

    [Theory]
    [MemberData(nameof(CompositeLane.SubjectAlgorithms), MemberType = typeof(CompositeLane))]
    public void A_file_the_second_implementation_wrote_is_read(string algorithm)
    {
        var key = CompositeTestKeys.For(algorithm);
        var (leaf, root) = ChainFor(key.PublicKey, "dotnet-written.example.test");

        var protection = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 2048);
        var raw = key.GetEncoded();
        var shrouded = new Pkcs8PrivateKeyInfo(new Oid(key.Algorithm.Oid), algorithmParameters: null, privateKey: raw).Encrypt(Password, protection);
        var keys = new Pkcs12SafeContents();
        keys.AddSafeBag(new Pkcs12ShroudedKeyBag(shrouded));
        var certificates = new Pkcs12SafeContents();
        using var leafCertificate = X509CertificateLoader.LoadCertificate(leaf.GetEncoded());
        using var rootCertificate = X509CertificateLoader.LoadCertificate(root.GetEncoded());
        certificates.AddCertificate(leafCertificate);
        certificates.AddCertificate(rootCertificate);
        var builder = new Pkcs12Builder();
        builder.AddSafeContentsEncrypted(certificates, Password, protection);
        builder.AddSafeContentsUnencrypted(keys);
        builder.SealWithMac(Password, HashAlgorithmName.SHA256, 2048);

        var contents = Pkcs12Codec.Read(builder.Encode(), Password);

        var read = Assert.IsType<CompositeMlDsaPrivateKey>(contents.PrivateKey);
        Assert.Same(key.Algorithm, read.Algorithm);
        Assert.Equal(raw, read.GetEncoded());
        Assert.Equal(new[] { leaf, root }, contents.Chain);
        Assert.Throws<IOException>(() => Pkcs12Codec.Read(builder.Encode(), Password + "x"));
    }

    [Fact]
    public void The_wrong_password_is_refused()
    {
        var key = CompositeTestKeys.For(CompositeLane.MlDsa65EcdsaP384);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");
        var pkcs12 = Pkcs12Codec.Write("holder", key, [leaf, root], Password);

        foreach (var wrong in new[] { "", "correct horse battery stapl", Password + " ", Password.ToUpperInvariant() })
        {
            var refused = Assert.Throws<IOException>(() => Pkcs12Codec.Read(pkcs12, wrong));
            Assert.Contains("MAC does not verify", refused.Message);
        }
    }

    /// <summary>
    /// One bit changed anywhere the file can be changed: in the MAC, its salt, the encrypted key,
    /// the encrypted certificates, or the IV of either. The MAC covers every bag, so each is
    /// refused before anything is decrypted.
    /// </summary>
    [Theory]
    [InlineData("mac")]
    [InlineData("mac-salt")]
    [InlineData("key-ciphertext-start")]
    [InlineData("key-ciphertext-end")]
    [InlineData("key-iv")]
    [InlineData("key-salt")]
    [InlineData("certificate-ciphertext")]
    public void A_file_changed_after_it_was_written_is_refused(string where)
    {
        var key = CompositeTestKeys.For(CompositeLane.MlDsa65EcdsaP384);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");
        var pkcs12 = Pkcs12Codec.Write("holder", key, [leaf, root], Password);
        var (mac, shroudedKey, certificates) = Parts(pkcs12);
        var keyProtection = PbeS2Parameters.GetInstance(shroudedKey.EncryptionAlgorithm.Parameters);

        var index = where switch
        {
            "mac" => IndexOf(pkcs12, mac.Mac.Digest.GetOctets()) + 5,
            "mac-salt" => IndexOf(pkcs12, mac.GetSalt()) + 3,
            "key-ciphertext-start" => IndexOf(pkcs12, shroudedKey.GetEncryptedData()),
            "key-ciphertext-end" => IndexOf(pkcs12, shroudedKey.GetEncryptedData()) + shroudedKey.GetEncryptedData().Length - 1,
            "key-iv" => IndexOf(pkcs12, Asn1OctetString.GetInstance(keyProtection.EncryptionScheme.Parameters).GetOctets()),
            "key-salt" => IndexOf(pkcs12, Pbkdf2Params.GetInstance(keyProtection.KeyDerivationFunc.Parameters).GetSalt()),
            "certificate-ciphertext" => IndexOf(pkcs12, certificates.Content.GetOctets()) + 40,
            _ => throw new ArgumentOutOfRangeException(nameof(where)),
        };

        var refused = Assert.Throws<IOException>(() => Pkcs12Codec.Read(CompositeLane.WithBitFlipped(pkcs12, index), Password));
        Assert.Contains("MAC does not verify", refused.Message);
        Assert.NotNull(Pkcs12Codec.Read(pkcs12, Password));
    }

    [Fact]
    public void A_truncated_file_and_bytes_that_are_no_pkcs12_are_refused()
    {
        var key = CompositeTestKeys.For(CompositeLane.MlDsa65Ed25519);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");
        var pkcs12 = Pkcs12Codec.Write("holder", key, [leaf, root], Password);

        Assert.ThrowsAny<IOException>(() => Pkcs12Codec.Read(pkcs12[..^7], Password));
        Assert.ThrowsAny<IOException>(() => Pkcs12Codec.Read(leaf.GetEncoded(), Password));
        Assert.ThrowsAny<IOException>(() => Pkcs12Codec.Read([0x30, 0x00], Password));
    }

    /// <summary>A file may name any iteration count; the reader runs none above its bound, and says so at once.</summary>
    [Fact]
    public void A_file_that_asks_for_more_iterations_than_the_reader_runs_is_refused()
    {
        var key = CompositeTestKeys.For(CompositeLane.MlDsa65EcdsaP384);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");
        var pfx = Pfx.GetInstance(Asn1Object.FromByteArray(Pkcs12Codec.Write("holder", key, [leaf, root], Password)));
        var greedy = new Pfx(pfx.AuthSafe, new MacData(pfx.MacData.Mac, pfx.MacData.GetSalt(), int.MaxValue)).GetDerEncoded();

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var refused = Assert.Throws<IOException>(() => Pkcs12Codec.Read(greedy, Password));

        Assert.Contains("iterations", refused.Message);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), "the iterations were run before the file was refused");
    }

    [Fact]
    public void A_composite_key_is_not_written_under_an_empty_password_or_with_another_key_s_certificate()
    {
        var key = CompositeTestKeys.For(CompositeLane.MlDsa65EcdsaP384);
        var (leaf, root) = ChainFor(key.PublicKey, "holder.example.test");
        var (strangers, _) = ChainFor(CompositeTestKeys.For(CompositeLane.MlDsa65Ed25519).PublicKey, "stranger.example.test");

        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("holder", key, [leaf, root], ""));
        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("holder", key, [strangers, root], Password));
        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("holder", key, [root, leaf], Password));
        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("holder", key, [], Password));
        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("holder", key.PublicKey, [leaf, root], Password));
    }

    /// <summary>
    /// An ML-DSA or SLH-DSA key leaves in the same modern form as a composite key: PBES2 with
    /// AES-256 and an HMAC-SHA-256 MAC, never 3DES, RC2 or SHA-1. The codec reads it back to the
    /// same key, and a second implementation checks the MAC and decrypts the key bag.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    [InlineData("SLH-DSA-SHA2-128F")]
    public void An_ml_dsa_or_slh_dsa_key_is_written_in_the_modern_form_and_read_back(string algorithm)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, "");
        var (leaf, root) = ChainFor(keys.Public, "post-quantum.example.test");
        var expected = KeyCodec.PrivateKeyInfoOf(keys.Private).GetDerEncoded();

        var pkcs12 = Pkcs12Codec.Write("post-quantum", keys.Private, [leaf, root], Password);

        var (mac, shroudedKey, certificates) = Parts(pkcs12);
        Assert.Equal(NistObjectIdentifiers.IdSha256, mac.Mac.DigestAlgorithm.Algorithm);
        Assert.Equal(Pkcs12Codec.Iterations, mac.IterationCount.IntValue);
        AssertPbes2WithAes256AndSha256(shroudedKey.EncryptionAlgorithm);
        AssertPbes2WithAes256AndSha256(certificates.EncryptionAlgorithm);
        Assert.True(pkcs12.AsSpan().IndexOf(leaf.GetEncoded()) < 0, "the certificate is in the file in clear");

        var contents = Pkcs12Codec.Read(pkcs12, Password);
        Assert.Equal(expected, KeyCodec.PrivateKeyInfoOf(contents.PrivateKey).GetDerEncoded());
        Assert.Equal(new[] { leaf, root }, contents.Chain);
        Assert.Equal("post-quantum", contents.Alias);
        Assert.ThrowsAny<IOException>(() => Pkcs12Codec.Read(pkcs12, Password + "x"));

        var info = Pkcs12Info.Decode(pkcs12, out _, skipCopy: true);
        Assert.True(info.VerifyMac(Password));
        Assert.False(info.VerifyMac(Password + "x"));
        var keyBag = Assert.IsType<Pkcs12ShroudedKeyBag>(Assert.Single(info.AuthenticatedSafe[0].GetBags()));
        var pkcs8 = Pkcs8PrivateKeyInfo.DecryptAndDecode(Password, keyBag.EncryptedPkcs8PrivateKey, out _);
        Assert.Equal(leaf.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm.Id, pkcs8.AlgorithmId.Value);

        // The same refusals a composite key gets: no empty password, and the key's own certificate first.
        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("post-quantum", keys.Private, [leaf, root], ""));
        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("post-quantum", keys.Private, [root, leaf], Password));
    }

    /// <summary>
    /// A classical key leaves as it always has: BouncyCastle's store with its defaults, which
    /// are 3DES for the key, 40-bit RC2 for the certificates and a SHA-1 MAC. Pinned so that a
    /// change to that path is a decision and not a side effect.
    /// </summary>
    [Theory]
    [InlineData("ECDSA", "P-256")]
    [InlineData("RSA", "2048")]
    [InlineData("Ed25519", "")]
    public void A_classical_key_is_written_by_bouncycastle_as_before(string algorithm, string size)
    {
        var keys = algorithm == "RSA" ? CompositeTestKeys.Rsa(2048) : KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size);
        var (leaf, root) = ChainFor(keys.Public, "classical.example.test");

        var pkcs12 = Pkcs12Codec.Write("classical", keys.Private, [leaf, root], Password);

        var pfx = Pfx.GetInstance(Asn1Object.FromByteArray(pkcs12));
        Assert.Equal("1.3.14.3.2.26", pfx.MacData.Mac.DigestAlgorithm.Algorithm.Id);
        var safe = AuthenticatedSafe.GetInstance(Asn1Object.FromByteArray(Asn1OctetString.GetInstance(pfx.AuthSafe.Content).GetOctets())).GetContentInfo();
        var keyBag = SafeBag.GetInstance(Assert.Single(Asn1Sequence.GetInstance(Asn1Object.FromByteArray(
            Asn1OctetString.GetInstance(safe.Single(c => c.ContentType.Equals(PkcsObjectIdentifiers.Data)).Content).GetOctets()))));
        Assert.Equal(PkcsObjectIdentifiers.PbeWithShaAnd3KeyTripleDesCbc, EncryptedPrivateKeyInfo.GetInstance(keyBag.BagValue).EncryptionAlgorithm.Algorithm);
        Assert.Equal(PkcsObjectIdentifiers.PbewithShaAnd40BitRC2Cbc,
            EncryptedData.GetInstance(safe.Single(c => c.ContentType.Equals(PkcsObjectIdentifiers.EncryptedData)).Content).EncryptionAlgorithm.Algorithm);

        // BouncyCastle's own store opens it, and so does the codec, by handing it to that store.
        var store = new Pkcs12StoreBuilder().Build();
        store.Load(new MemoryStream(pkcs12), Password.ToCharArray());
        var alias = Assert.Single(store.Aliases, store.IsKeyEntry);
        Assert.Equal("classical", alias);
        var expected = KeyCodec.PrivateKeyInfoOf(keys.Private).GetDerEncoded();
        Assert.Equal(expected, KeyCodec.PrivateKeyInfoOf(store.GetKey(alias).Key).GetDerEncoded());

        var contents = Pkcs12Codec.Read(pkcs12, Password);
        Assert.Equal(expected, KeyCodec.PrivateKeyInfoOf(contents.PrivateKey).GetDerEncoded());
        Assert.Equal(new[] { leaf, root }, contents.Chain);
        Assert.Equal("classical", contents.Alias);
        Assert.ThrowsAny<IOException>(() => Pkcs12Codec.Read(pkcs12, Password + "x"));
    }

    /// <summary>
    /// The signer's own export: an end-entity key stored on its certificate row, wrapped under
    /// the issuing CA's key, leaves as PKCS#12 with the chain the caller supplies. With a
    /// composite key the file is the codec's, and the key in it is the key that was stored.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa44Rsa2048Pss)]
    public async Task The_signer_exports_a_stored_composite_end_entity_key_as_pkcs12(string algorithm)
    {
        var world = SignerTestWorld.Create();
        var key = CompositeTestKeys.For(algorithm);
        var ca = world["ca-rsa"];
        var leaf = IssuedBy(ca.Certificate, KeyCodec.PrivateKey(ca.PrivateKeyPkcs8), key.PublicKey, "stored-composite.example.test");
        var certificateId = Guid.NewGuid();
        using (var db = world.OpenDb())
        {
            var wrap = ModularCA.Tests.TestUtils.LegacyStoredKeyWrap.RsaOaep(ca.PublicKey, key);
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = certificateId,
                SerialNumber = CertificateUtil.FormatSerialNumber(leaf.SerialNumber),
                SubjectDN = leaf.SubjectDN.ToString(), Issuer = leaf.IssuerDN.ToString(), IsCA = false,
                Pem = CertificateUtil.ConvertDerToPem(leaf.GetEncoded(), "CERTIFICATE"), RawCertificate = leaf.GetEncoded(),
                NotBefore = leaf.NotBefore, NotAfter = leaf.NotAfter,
                EncryptedAesForPrivateKey = wrap.WrappedKey, AesKeyEncryptionIv = wrap.Iv, EncryptedPrivateKey = wrap.Ciphertext,
                EncryptionCertSerialNumber = CertificateUtil.FormatSerialNumber(ca.Certificate.SerialNumber),
            });
            db.SaveChanges();
        }
        var signer = TestSigner.Over(world.Keystore, world.DatabaseName, world.Persistence);

        var pkcs12 = await signer.ExportKeyAsync(new KeyRef(certificateId),
            new ExportWrap(ExportWrap.Pkcs12, Password, [ca.Certificate.GetEncoded()]),
            new SigningContext(nameof(CompositePkcs12Tests), SigningPurpose.Export, null, null));

        var contents = Pkcs12Codec.Read(pkcs12, Password);
        Assert.Equal(key.GetEncoded(), Assert.IsType<CompositeMlDsaPrivateKey>(contents.PrivateKey).GetEncoded());
        Assert.Equal(new[] { leaf, ca.Certificate }, contents.Chain);
        Assert.Equal("certificate", contents.Alias);
        Assert.True(Pkcs12Info.Decode(pkcs12, out _).VerifyMac(Password));
        Assert.Throws<IOException>(() => Pkcs12Codec.Read(pkcs12, "another password"));
    }
}
