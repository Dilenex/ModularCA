using System.Security.Cryptography;
using ModularCA.Bootstrap;
using ModularCA.Journal;
using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.Services;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// What setup makes when it is asked for a root with a Composite ML-DSA key (RFC 10073), with
/// the calls the wizard and <c>bootstrap.yaml</c> both make: the self-signed composite root,
/// the system signing CA, and the timestamp signer and OCSP responder the root signs. The
/// system key and the two helper keys are ML-DSA of the composite's own level, never composite:
/// the system key signs the keystore files and the journal's checkpoint key, and a timestamp
/// token is CMS. Setup's database work needs PostgreSQL and is not run here.
/// </summary>
public sealed class CompositeBootstrapTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "modularca-composite-bootstrap-tests", Guid.NewGuid().ToString("N"));

    /// <inheritdoc />
    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static CertificateRequestModel CaRequest(string commonName, string algorithm, int keySize) => new()
    {
        CommonName = commonName,
        Organization = "Example Lab",
        Country = "US",
        KeyAlgorithm = algorithm,
        KeySize = keySize,
        NotBefore = DateTime.UtcNow.AddMinutes(-5),
        NotAfter = DateTime.UtcNow.AddYears(10),
        IsCA = true,
        KeyUsages = ["Digital Signature", "Key Certificate Signing", "CRL Signing"],
        ExtendedKeyUsages = [],
    };

    /// <summary>What setup makes for a root, by the calls <c>BootstrapService</c> and <c>BootstrapModularCA</c> make, in their order.</summary>
    private sealed record SetUp(
        X509Certificate Root, AsymmetricKeyParameter RootKey, byte[] RootKeyDer,
        string SystemAlgorithm, X509Certificate System, AsymmetricKeyParameter SystemKey, byte[] SystemKeyDer,
        AsymmetricCipherKeyPair TsaKeys, X509Certificate Tsa, AsymmetricCipherKeyPair OcspKeys, X509Certificate Ocsp);

    private static SetUp RunSetupFor(string rootAlgorithmAsEntered, string? keySizeAsEntered = null)
    {
        var rootAlgorithm = SetupKeySizeParser.ResolveAlgorithm(rootAlgorithmAsEntered, keySizeAsEntered);
        var rootKeySize = SetupKeySizeParser.ParseToInt(rootAlgorithmAsEntered, keySizeAsEntered);
        BootstrapCertCreator.EnsureRootKeyAcceptable(rootAlgorithm, rootKeySize);

        var (root, rootKey, rootKeyDer) = BootstrapCertCreator.CreateSelfSignedCertificate(CaRequest("Example Lab Root CA", rootAlgorithm, rootKeySize));
        var (systemAlgorithm, systemKeySize) = BootstrapCertCreator.SystemSigningKeyFor(rootKey, rootAlgorithm, rootKeySize);
        var (system, systemKey, systemKeyDer) = BootstrapCertCreator.CreateSelfSignedCertificate(
            CaRequest(BootstrapCertCreator.SystemSigningCaName, systemAlgorithm, systemKeySize));

        var tsaKeys = BootstrapCertCreator.GenerateInfrastructureKeyPair(rootKey);
        var tsa = BootstrapCertCreator.SignTsaCertificate(tsaKeys, root, rootKey);
        var ocspKeys = BootstrapCertCreator.GenerateInfrastructureKeyPair(rootKey);
        var ocsp = BootstrapCertCreator.SignOcspResponderCertificate(ocspKeys, root, rootKey);
        return new SetUp(root, rootKey, rootKeyDer, systemAlgorithm, system, systemKey, systemKeyDer, tsaKeys, tsa, ocspKeys, ocsp);
    }

    private static X509Certificate WithSignatureBitFlipped(X509Certificate certificate, int index)
    {
        var signature = certificate.GetSignature();
        signature[index] ^= 0x01;
        return new X509Certificate(new X509CertificateStructure(
            certificate.CertificateStructure.TbsCertificate, certificate.CertificateStructure.SignatureAlgorithm, new DerBitString(signature)));
    }

    [Theory]
    [InlineData(CompositeLane.MlDsa44EcdsaP256, "ML-DSA-44")]
    [InlineData(CompositeLane.MlDsa65EcdsaP256, "ML-DSA-65")]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, "ML-DSA-65")]
    [InlineData(CompositeLane.MlDsa65Ed25519, "ML-DSA-65")]
    [InlineData(CompositeLane.MlDsa65Rsa3072Pss, "ML-DSA-65")]
    [InlineData(CompositeLane.MlDsa87EcdsaP384, "ML-DSA-87")]
    public void Setup_for_a_composite_root_makes_the_root_composite_and_its_helper_keys_ml_dsa_of_the_same_level(string algorithm, string mlDsa)
    {
        var made = RunSetupFor(algorithm);

        // The root: a composite key, self-signed with both halves.
        var composite = CompositeLane.Algorithm(algorithm);
        CompositeLane.AssertSubjectKey(algorithm, made.Root);
        CompositeLane.AssertSignedWith(algorithm, made.Root);
        SignatureVerification.VerifyCertificate(made.Root, KeyCodec.PublicKeyOf(made.Root));
        Assert.False(CompositeLane.Verifies(WithSignatureBitFlipped(made.Root, 100), KeyCodec.PublicKeyOf(made.Root)), "the ML-DSA half was changed");
        Assert.False(CompositeLane.Verifies(WithSignatureBitFlipped(made.Root, composite.MlDsaSignatureLength + 5), KeyCodec.PublicKeyOf(made.Root)), "the traditional half was changed");
        Assert.True(made.Root.GetBasicConstraints() >= 0);
        Assert.True(made.Root.GetKeyUsage()[5] && made.Root.GetKeyUsage()[6]);
        Assert.Null(made.Root.GetExtendedKeyUsage());

        // Its key as the keystore is given it: one PKCS#8 structure holding both halves.
        var rootKey = Assert.IsType<CompositeMlDsaPrivateKey>(made.RootKey);
        var stored = Assert.IsType<CompositeMlDsaPrivateKey>(KeyCodec.PrivateKey(made.RootKeyDer));
        Assert.Equal(rootKey.GetEncoded(), stored.GetEncoded());
        Assert.Equal(KeyCodec.PublicKeyOf(made.Root), stored.PublicKey);

        // The system signing CA: ML-DSA of the root's level, self-signed, and not composite.
        Assert.Equal(mlDsa, made.SystemAlgorithm);
        foreach (var (certificate, publicKey) in new[] { (made.System, KeyCodec.PublicKeyOf(made.System)), (made.Tsa, made.TsaKeys.Public), (made.Ocsp, made.OcspKeys.Public) })
        {
            Assert.Equal(mlDsa, Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(certificate)).Parameters.Name, ignoreCase: true);
            Assert.True(PublicKeyEquality.Same(publicKey, KeyCodec.PublicKeyOf(certificate)));
            Assert.Null(CompositeMlDsaAlgorithm.FindByOid(certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm.Id));
        }
        Assert.Equal(mlDsa, SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(made.System)).Name, ignoreCase: true);
        SignatureVerification.VerifyCertificate(made.System, KeyCodec.PublicKeyOf(made.System));
        Assert.Null(CompositeMlDsaAlgorithm.FindByOid(made.System.SigAlgOid));
        Assert.IsType<MLDsaPrivateKeyParameters>(KeyCodec.PrivateKey(made.SystemKeyDer));

        // The timestamp signer and the OCSP responder: ML-DSA keys the composite root signs with both halves.
        foreach (var leaf in new[] { made.Tsa, made.Ocsp })
        {
            CompositeLane.AssertSignedWith(algorithm, leaf);
            SignatureVerification.VerifyCertificate(leaf, KeyCodec.PublicKeyOf(made.Root));
            Assert.False(CompositeLane.Verifies(WithSignatureBitFlipped(leaf, 100), KeyCodec.PublicKeyOf(made.Root)));
            Assert.False(CompositeLane.Verifies(WithSignatureBitFlipped(leaf, composite.MlDsaSignatureLength + 5), KeyCodec.PublicKeyOf(made.Root)));
            Assert.False(CompositeLane.Verifies(leaf, KeyCodec.PublicKeyOf(made.System)));
            Assert.Equal(made.Root.SubjectDN, leaf.IssuerDN);
            Assert.Equal(-1, leaf.GetBasicConstraints());
        }
        Assert.Contains(X509Extensions.ExtendedKeyUsage.Id, made.Tsa.GetCriticalExtensionOids());
        Assert.Equal(new[] { "1.3.6.1.5.5.7.3.8" }, made.Tsa.GetExtendedKeyUsage().Select(usage => usage.Id));
        Assert.Equal(new[] { "1.3.6.1.5.5.7.3.9" }, made.Ocsp.GetExtendedKeyUsage().Select(usage => usage.Id));
        Assert.False(PublicKeyEquality.Same(made.TsaKeys.Public, made.OcspKeys.Public));

        // The journal names the system key's algorithm and would not name the root's, and its
        // checkpoint key follows the system key.
        Assert.True(JournalSignatures.IsKnownAlgorithm(SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(made.System)).Name));
        Assert.False(JournalSignatures.IsKnownAlgorithm(SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(made.Root)).Name));
        Assert.Equal(mlDsa, Assert.IsType<MLDsaPublicKeyParameters>(SignerJournalKeys.Generate(KeyCodec.PublicKeyOf(made.System)).Public).Parameters.Name, ignoreCase: true);
    }

    /// <summary>
    /// The keystore file as setup fills it under a composite root, signed with the ML-DSA system
    /// key and read back as a restart reads it: the file signature verifies against the pinned
    /// system key, the four entries decrypt, and each certificate is paired with its own key.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa87EcdsaP384)]
    public void The_keystore_setup_writes_under_a_composite_root_reads_back_with_each_certificate_s_own_key(string algorithm)
    {
        var made = RunSetupFor(algorithm);
        Directory.CreateDirectory(_dir);
        const string main = "main-passphrase-for-test";
        const string secondary = "secondary-passphrase-for-test";
        var path = Path.Combine(_dir, "ca-certs.keystore");
        byte[][] entries =
        [
            made.RootKeyDer, made.SystemKeyDer,
            KeyCodec.PrivateKeyInfoOf(made.TsaKeys.Private).GetDerEncoded(), KeyCodec.PrivateKeyInfoOf(made.OcspKeys.Private).GetDerEncoded(),
        ];
        using (var service = new KeystoreService(path, main, secondary, made.SystemKey))
        {
            service.SetTargetScryptParams(1 << 14, KeystoreService.DefaultScryptR, KeystoreService.DefaultScryptP);
            foreach (var entry in entries)
                service.AddEntry((byte[])entry.Clone(), secondary);
            service.Save();
        }

        using var db = InMemoryDbContextFactory.Create();
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "01", SubjectDN = made.System.SubjectDN.ToString(), Issuer = made.System.IssuerDN.ToString(), IsCA = true,
            RawCertificate = made.System.GetEncoded(),
            Pem = CertificateUtil.ConvertDerToPem(made.System.GetEncoded(), "CERTIFICATE"),
            NotBefore = made.System.NotBefore, NotAfter = made.System.NotAfter,
        });
        db.SaveChanges();
        var pin = KeystoreService.ComputeSpkiSha256Hex(made.System);

        var keystore = KeystoreFileParser.Parse(path);
        KeystoreService.VerifyKeystoreFileSignature(keystore, db, pin);
        Assert.ThrowsAny<Exception>(() => KeystoreService.VerifyKeystoreFileSignature(keystore, db, KeystoreService.ComputeSpkiSha256Hex(made.Root)));

        var fileKey = ScryptKeyDeriver.DeriveFileKey(main, secondary, keystore);
        var recovered = new Dictionary<int, byte[]>();
        try
        {
            KeystoreService.DecryptEntries(keystore, fileKey, db, pin, verifyEntrySignatures: true,
                (index, plaintext) => recovered[index] = plaintext.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
        Assert.Equal(entries, Enumerable.Range(0, entries.Length).Select(i => recovered[i]));

        var keys = recovered.OrderBy(e => e.Key).Select(e => new KeystoreService.CertKey(KeyCodec.PrivateKey(e.Value))).ToList();
        var pairs = KeystoreService.MatchCertsWithKeys(keys, [made.Root, made.System, made.Tsa, made.Ocsp]);

        Assert.Equal(4, pairs.Count);
        var rootKey = Assert.IsType<CompositeMlDsaPrivateKey>(pairs.Single(p => ReferenceEquals(p.Cert, made.Root)).PrivateKey);
        Assert.Equal(((CompositeMlDsaPrivateKey)made.RootKey).GetEncoded(), rootKey.GetEncoded());
        foreach (var (certificate, expected) in new[] { (made.System, made.SystemKey), (made.Tsa, made.TsaKeys.Private), (made.Ocsp, made.OcspKeys.Private) })
        {
            var paired = pairs.Single(p => ReferenceEquals(p.Cert, certificate)).PrivateKey;
            Assert.Equal(KeyCodec.PrivateKeyInfoOf(expected).GetDerEncoded(), KeyCodec.PrivateKeyInfoOf(paired).GetDerEncoded());
        }

        // The root's key, read back, signs a certificate that verifies with both halves.
        var reissued = BootstrapCertCreator.SignTsaCertificate(made.TsaKeys, made.Root, rootKey);
        CompositeLane.AssertSignedWith(algorithm, reissued);
        SignatureVerification.VerifyCertificate(reissued, KeyCodec.PublicKeyOf(made.Root));
    }

    /// <summary>
    /// The rows setup stores for the root's timestamp signer and OCSP responder: each carries a
    /// request over the ML-DSA key, signed with it, and names that key and not the root's.
    /// </summary>
    [Fact]
    public void The_helper_certificates_of_a_composite_root_are_stored_with_a_request_over_their_ml_dsa_key()
    {
        var made = RunSetupFor(CompositeLane.MlDsa65EcdsaP384);
        using var db = InMemoryDbContextFactory.Create();
        var rootRow = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(made.Root.SerialNumber),
            SubjectDN = made.Root.SubjectDN.ToString(), Issuer = made.Root.IssuerDN.ToString(), IsCA = true,
            RawCertificate = made.Root.GetEncoded(), Pem = CertificateUtil.ConvertDerToPem(made.Root.GetEncoded(), "CERTIFICATE"),
            NotBefore = made.Root.NotBefore, NotAfter = made.Root.NotAfter,
        };
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Example Lab Root CA", Label = "example-lab-root-ca", CertificateId = rootRow.CertificateId };
        var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "Example Lab Root CA Signing Profile", IssuerId = rootRow.CertificateId, AllowedAlgorithms = "[]" };
        var leafProfile = new CertProfileEntity { Name = "Main Certificate Profile", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        db.Certificates.Add(rootRow);
        db.CertificateAuthorities.Add(ca);
        db.SigningProfiles.Add(signing);
        db.CertProfiles.Add(leafProfile);
        db.SaveChanges();

        BootstrapCertCreator.StoreTsaCertificate(made.Tsa, made.TsaKeys, db, signing, leafProfile, ca);
        BootstrapCertCreator.StoreOcspResponderCertificate(made.Ocsp, made.OcspKeys, db, signing, leafProfile, ca);

        foreach (var (id, certificate) in new[] { (ca.TsaCertificateId, made.Tsa), (ca.OcspResponderCertificateId, made.Ocsp) })
        {
            Assert.NotNull(id);
            var row = db.CertificateRequests.Single(r => r.IssuedCertificateId == id);
            Assert.Equal("ML-DSA-65", row.KeyAlgorithm);
            Assert.Equal("ML-DSA-65", row.SignatureAlgorithm);
            Assert.True(row.IsInfrastructureCert);
            var request = Assert.IsType<Pkcs10CertificationRequest>(new PemReader(new StringReader(row.CSR)).ReadObject());
            Assert.True(SignatureVerification.VerifyRequest(request));
            Assert.True(PublicKeyEquality.Same(KeyCodec.PublicKeyOf(certificate), KeyCodec.PublicKeyOf(request)));
            Assert.Equal(rootRow.CertificateId, db.Certificates.Single(c => c.CertificateId == id).IssuerCertificateId);
        }
    }

    /// <summary>
    /// An ML-DSA or SLH-DSA root gets a system signing CA of its own algorithm, as always, and
    /// helper keys of its own parameter set. Before 0.4.7 its timestamp and OCSP keys were ECDSA
    /// P-256, which a break of classical algorithms would forge under a post-quantum root.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA", "65", "ML-DSA-65", 65)]
    [InlineData("ML-DSA-87", null, "ML-DSA-87", 0)]
    [InlineData("ML-DSA-44", null, "ML-DSA-44", 0)]
    [InlineData("SLH-DSA", "192f", "SLH-DSA-SHA2-192F", 192)]
    [InlineData("SLH-DSA-SHAKE-128F", "shake-128f", "SLH-DSA-SHAKE-128F", 128)]
    public void Setup_for_an_ml_dsa_or_slh_dsa_root_makes_its_helper_keys_of_the_root_s_own_set(string algorithmAsEntered, string? keySizeAsEntered, string systemAlgorithm, int systemKeySize)
    {
        var rootAlgorithm = SetupKeySizeParser.ResolveAlgorithm(algorithmAsEntered, keySizeAsEntered);
        var rootKeySize = SetupKeySizeParser.ParseToInt(algorithmAsEntered, keySizeAsEntered);
        var rootKeys = KeyAlgorithmPolicy.GenerateKeyPair(rootAlgorithm, rootKeySize);

        foreach (var rootKey in new[] { rootKeys.Private, rootKeys.Public })
        {
            Assert.Equal((systemAlgorithm, systemKeySize), BootstrapCertCreator.SystemSigningKeyFor(rootKey, rootAlgorithm, rootKeySize));
            Assert.Equal(systemAlgorithm, KeyAlgorithmPolicy.DetectKeyAlgorithm(BootstrapCertCreator.GenerateInfrastructureKeyPair(rootKey).Public));
        }

        var made = RunSetupFor(algorithmAsEntered, keySizeAsEntered);
        Assert.Equal(systemAlgorithm, KeyAlgorithmPolicy.DetectKeyAlgorithm(KeyCodec.PublicKeyOf(made.System)));
        foreach (var helper in new[] { made.Tsa, made.Ocsp })
        {
            Assert.Equal(systemAlgorithm, KeyAlgorithmPolicy.DetectKeyAlgorithm(KeyCodec.PublicKeyOf(helper)));
            SignatureVerification.VerifyCertificate(helper, KeyCodec.PublicKeyOf(made.Root));
        }
    }

    /// <summary>
    /// A classical root gets what it always got: a system signing CA of the root's own algorithm
    /// and size, and ECDSA P-256 helper keys.
    /// </summary>
    [Theory]
    [InlineData("ECDSA", "P-384", "ECDSA", 384)]
    [InlineData("Ed25519", null, "Ed25519", 0)]
    [InlineData("RSA", "3072", "RSA", 3072)]
    public void Setup_for_a_root_that_is_not_composite_is_unchanged(string algorithmAsEntered, string? keySizeAsEntered, string systemAlgorithm, int systemKeySize)
    {
        var rootAlgorithm = SetupKeySizeParser.ResolveAlgorithm(algorithmAsEntered, keySizeAsEntered);
        var rootKeySize = SetupKeySizeParser.ParseToInt(algorithmAsEntered, keySizeAsEntered);
        var rootKeys = KeyAlgorithmPolicy.GenerateKeyPair(rootAlgorithm, rootKeySize);

        foreach (var rootKey in new[] { rootKeys.Private, rootKeys.Public })
        {
            Assert.Equal((systemAlgorithm, systemKeySize), BootstrapCertCreator.SystemSigningKeyFor(rootKey, rootAlgorithm, rootKeySize));
            var helper = Assert.IsType<ECPublicKeyParameters>(BootstrapCertCreator.GenerateInfrastructureKeyPair(rootKey).Public);
            Assert.Equal("1.2.840.10045.3.1.7", helper.PublicKeyParamSet.Id);
        }

        var made = RunSetupFor(algorithmAsEntered, keySizeAsEntered);
        Assert.Equal(KeyAlgorithmPolicy.DetectKeyAlgorithm(KeyCodec.PublicKeyOf(made.Root)), KeyAlgorithmPolicy.DetectKeyAlgorithm(KeyCodec.PublicKeyOf(made.System)));
        SignatureVerification.VerifyCertificate(made.Tsa, KeyCodec.PublicKeyOf(made.Root));
        SignatureVerification.VerifyCertificate(made.Ocsp, KeyCodec.PublicKeyOf(made.Root));
    }

    /// <summary>
    /// The wizard and <c>bootstrap.yaml</c> each run inside setup's database work, which these
    /// tests do not: this reads that both ask <see cref="BootstrapCertCreator"/> for the system
    /// signing CA's key and for the two helper keys, after the root is made, and generate no key
    /// of their own choosing.
    /// </summary>
    [Theory]
    [InlineData("BootstrapService.cs")]
    [InlineData("BootstrapModularCA.cs")]
    public void Each_setup_path_takes_the_system_key_and_the_helper_keys_from_the_rule(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        var text = File.ReadAllText(Path.Combine(dir!.FullName, "ModularCA.Bootstrap", file));

        var root = text.IndexOf("BootstrapCertCreator.CreateSelfSignedCertificate(caCertRequest)", StringComparison.Ordinal);
        var systemKey = text.IndexOf("BootstrapCertCreator.SystemSigningKeyFor(caPrivKey,", StringComparison.Ordinal);
        var system = text.IndexOf("BootstrapCertCreator.CreateSelfSignedCertificate(sysCertRequest)", StringComparison.Ordinal);
        Assert.True(root > 0 && systemKey > root && system > systemKey, $"{file} must ask for the system signing CA's key after the root is made and before the system signing CA is");
        Assert.Contains("systemAlgorithm, systemKeySize,", text[systemKey..system]);

        const string helper = "BootstrapCertCreator.GenerateInfrastructureKeyPair(caPrivKey)";
        Assert.Equal(2, text.Split(helper).Length - 1);
        Assert.DoesNotContain("KeyPairGenerator(", text);
        Assert.DoesNotContain("GenerateKeyPair(", text);
    }

    /// <summary>
    /// What the wizard sends for a composite root, the product name with no key size, is what
    /// setup makes the root with; a size that rides along is ignored, and the RFC name with
    /// <c>id-</c> is the same algorithm. Each of the console's six passes the check setup makes
    /// before any work.
    /// </summary>
    [Fact]
    public void Setup_takes_a_composite_root_as_its_product_name_with_no_size()
    {
        foreach (var algorithm in KeyAlgorithmPolicy.ConsoleCompositeAlgorithms)
        {
            foreach (var keySize in new[] { null, "", "384", "P-384", "4096" })
            {
                Assert.Equal(algorithm, SetupKeySizeParser.ResolveAlgorithm(algorithm, keySize));
                Assert.Equal(0, SetupKeySizeParser.ParseToInt(algorithm, keySize));
            }
            Assert.Equal(algorithm, SetupKeySizeParser.ResolveAlgorithm("id-" + algorithm, null));
            BootstrapCertCreator.EnsureRootKeyAcceptable(algorithm, 0);
            BootstrapCertCreator.EnsureRootKeyAcceptable(algorithm, SetupKeySizeParser.ParseToInt(algorithm, "384"));
        }
    }

    /// <summary>A name that is not a Composite ML-DSA algorithm is refused before any setup work, with what a CA key may be.</summary>
    [Theory]
    [InlineData("MLDSA65-ECDSA-P384")]
    [InlineData("MLDSA65-ECDSA-P384-SHA256")]
    [InlineData("Composite ML-DSA")]
    public void Setup_refuses_a_root_algorithm_the_key_policy_does_not_know(string algorithm)
    {
        var refused = Assert.Throws<ConfigurationValidationException>(
            () => BootstrapCertCreator.EnsureRootKeyAcceptable(algorithm, SetupKeySizeParser.ParseToInt(algorithm, null)));

        Assert.StartsWith("The root CA key:", refused.Message);
        Assert.Contains(algorithm, refused.Message);
        Assert.Contains("Composite ML-DSA by name", refused.Message);
    }

    /// <summary>A composite whose RSA half is under 3072 bits is refused for a root.</summary>
    [Fact]
    public void Setup_refuses_a_composite_root_whose_rsa_half_is_under_3072_bits()
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() => RunSetupFor(CompositeLane.MlDsa44Rsa2048Pss));

        Assert.Contains("RSA half is 2048 bits", refused.Message);
    }
}
