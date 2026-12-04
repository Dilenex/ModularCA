using System.Security.Cryptography;
using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Area 9 of the post-quantum lane: the keystore files with post-quantum keys. A CA key
/// generated inside the signer is committed to real keystore files and signs again after the
/// files are locked and unlocked, and after they are backed up and restored; a keystore file whose system signer holds a post-quantum key
/// verifies, decrypts and refuses a changed byte; and a private key wrapped for a post-quantum
/// CA unwraps with the passphrase.
/// </summary>
public sealed class PostQuantumKeystoreTests(ITestOutputHelper output) : IDisposable
{
    private const string Caller = nameof(PostQuantumKeystoreTests);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "modularca-pq-keystore-tests", Guid.NewGuid().ToString("N"));

    /// <inheritdoc />
    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static SigningContext Context(SigningPurpose purpose, Guid? caId, Guid? spaceId) => new(Caller, purpose, spaceId, caId);

    /// <summary>A CA key generated in the signer of a world with keystore files, self-signed and committed to them.</summary>
    private sealed record CommittedCa(X509Certificate Certificate, KeyRef Key, Guid CaId, byte[] PublicKeyDer)
    {
        public Org.BouncyCastle.Crypto.AsymmetricKeyParameter PublicKey => Certificate.GetPublicKey();
        public SignatureAlgorithm Algorithm => SignatureAlgorithm.ForPublicKey(PublicKey);
    }

    /// <summary>
    /// Generates a key of <paramref name="algorithm"/> in the signer under a ceremony, self-signs
    /// a CA certificate over it through the signer, stores the CA's rows in space A and commits
    /// the key, which appends it to <c>ca-certs.keystore</c>.
    /// </summary>
    private static async Task<CommittedCa> CommitGeneratedCaAsync(SignerTestWorld world, ISigningService signer, string algorithm)
    {
        var ceremony = Context(SigningPurpose.Ceremony, null, world.SpaceA);
        var generated = await signer.GenerateKeyAsync(new KeySpec(algorithm, ""), ceremony);
        var publicKey = PublicKeyFactory.CreateKey(generated.PublicKeyDer);
        Pq.AssertKeyType(algorithm, publicKey);
        var subject = new X509Name($"CN={algorithm} Keystore CA, O=Example Lab");
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(DateTime.UtcNow.Ticks));
        gen.SetIssuerDN(subject);
        gen.SetSubjectDN(subject);
        gen.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetPublicKey(publicKey);
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
        var cert = gen.Generate(new SigningServiceSignatureFactory(signer, generated.Key, SignatureAlgorithm.ForPublicKey(publicKey), ceremony));
        var certificateId = Guid.NewGuid();
        var caId = Guid.NewGuid();
        using (var db = world.OpenDb())
        {
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = certificateId,
                SerialNumber = CertificateUtil.FormatSerialNumber(cert.SerialNumber),
                SubjectDN = cert.SubjectDN.ToString(), Issuer = cert.IssuerDN.ToString(), IsCA = true,
                RawCertificate = cert.GetEncoded(),
                Pem = CertificateUtil.ConvertDerToPem(cert.GetEncoded(), "CERTIFICATE"),
                NotBefore = cert.NotBefore, NotAfter = cert.NotAfter,
            });
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity
            {
                Id = caId, Name = $"keystore-{algorithm}", Label = $"keystore-{caId:N}", SpaceId = world.SpaceA, CertificateId = certificateId,
            });
            db.SaveChanges();
        }
        await signer.CommitKeyAsync(generated.Key, certificateId, ceremony);
        return new CommittedCa(cert, new KeyRef(certificateId), caId, generated.PublicKeyDer);
    }

    /// <summary>Asserts that <paramref name="signer"/> signs a certificate and a CRL with the committed key, under its CA.</summary>
    private static async Task AssertSignsAsync(ISigningService signer, SignerTestWorld world, CommittedCa ca, string algorithm)
    {
        var leafKey = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var tbs = TypedSigningData.Certificate(ca.Certificate.SubjectDN, leafKey, ca.Algorithm);
        var signature = await signer.SignAsync(ca.Key, ca.Algorithm, tbs, Context(SigningPurpose.Certificate, ca.CaId, world.SpaceA));
        Assert.Equal(Pq.SignatureLength(algorithm), signature.Length);
        Assert.True(Pq.Verifies(ca.PublicKey, algorithm, signature, tbs));
        var crl = TypedSigningData.Crl(ca.Certificate.SubjectDN, ca.Algorithm);
        Assert.True(Pq.Verifies(ca.PublicKey, algorithm, await signer.SignAsync(ca.Key, ca.Algorithm, crl, Context(SigningPurpose.Crl, ca.CaId, world.SpaceA)), crl));
    }

    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task A_generated_ca_key_is_written_to_the_keystore_files_and_signs_again_after_a_restart(string algorithm)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var certsFile = new FileInfo(world.Files!.Path(KeyRef.DefaultKeystore));
        var lengthBefore = certsFile.Length;

        var ca = await CommitGeneratedCaAsync(world, world.CreateInProcessSigner(), algorithm);

        certsFile.Refresh();
        Assert.True(certsFile.Length > lengthBefore, "the keystore file did not grow by the committed key");
        output.WriteLine($"Q0.4: {KeyRef.DefaultKeystore} grew by {certsFile.Length - lengthBefore} bytes for one {algorithm} key");

        // The files are unlocked again, as a signer that restarted finds them: the key is there and signs.
        var after = world.Restart().CreateInProcessSigner();
        var listed = Assert.Single(await after.ListKeysAsync(Context(SigningPurpose.Ocsp, ca.CaId, world.SpaceA)));
        Assert.Equal(ca.Key.CertificateId, listed.Key.CertificateId);
        Assert.Equal(KeyKind.Ca, listed.Kind);
        Assert.Equal(ca.PublicKeyDer, listed.PublicKeyDer);
        await AssertSignsAsync(after, world, ca, algorithm);
    }

    /// <summary>
    /// A backup takes the keystore files that hold the post-quantum key as they are, a restore
    /// puts them back through the signer, which verifies each file, and the key signs after the
    /// next unlock.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task The_keystore_files_holding_a_post_quantum_key_are_backed_up_and_restored_and_the_key_signs(string algorithm)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var signer = world.CreateInProcessSigner();
        var ca = await CommitGeneratedCaAsync(world, signer, algorithm);

        var backup = new List<(string Name, byte[] Bytes)>();
        foreach (var name in new[] { KeyRef.DefaultKeystore, KeyRef.TrustKeystore })
            backup.Add((name, await signer.ExportKeyAsync(KeyRef.ForKeystore(name), ExportWrap.ForKeystoreFile(), new SigningContext(Caller, SigningPurpose.Backup, null, null))));
        Assert.Equal(File.ReadAllBytes(world.Files!.Path(KeyRef.DefaultKeystore)), backup[0].Bytes);
        foreach (var (name, bytes) in backup)
            await signer.ImportKeyAsync(new KeyMaterial((byte[])bytes.Clone(), KeyMaterial.KeystoreFile, Guid.Empty, name), new SigningContext(Caller, SigningPurpose.Restore, null, null));

        await AssertSignsAsync(world.Restart().CreateInProcessSigner(), world, ca, algorithm);
    }

    /// <summary>
    /// A keystore file whose system signer holds a post-quantum key: the file signature and every
    /// entry signature verify against the pinned key, the entries decrypt to the keys that were
    /// stored, and a file with one byte of its signature changed is refused.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public void A_keystore_signed_by_a_post_quantum_system_signer_verifies_and_decrypts(string algorithm)
    {
        Directory.CreateDirectory(_dir);
        const string main = "main-passphrase-for-test";
        const string secondary = "secondary-passphrase-for-test";
        var system = TestCaMaterial.CreateCa($"CN={algorithm} System Signer, O=Example Lab", Pq.Keys(algorithm));
        var path = Path.Combine(_dir, $"{algorithm}.keystore");
        var firstKeys = Pq.Keys(algorithm);
        var first = PrivateKeyInfoFactory.CreatePrivateKeyInfo(firstKeys.Private).GetDerEncoded();
        var second = PrivateKeyInfoFactory.CreatePrivateKeyInfo(Pq.Keys(Pq.EcdsaP256).Private).GetDerEncoded();
        using (var service = new KeystoreService(path, main, secondary, system.KeyPair.Private))
        {
            service.SetTargetScryptParams(1 << 14, KeystoreService.DefaultScryptR, KeystoreService.DefaultScryptP);
            service.AddEntry((byte[])first.Clone(), secondary);
            service.AddEntry((byte[])second.Clone(), secondary);
            service.Save();
        }

        using var db = InMemoryDbContextFactory.Create();
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "01", SubjectDN = system.SubjectDn, Issuer = system.SubjectDn, IsCA = true,
            RawCertificate = system.Certificate.GetEncoded(),
            Pem = CertificateUtil.ConvertDerToPem(system.Certificate.GetEncoded(), "CERTIFICATE"),
            NotBefore = system.Certificate.NotBefore, NotAfter = system.Certificate.NotAfter,
        });
        db.SaveChanges();
        var pin = KeystoreService.ComputeSpkiSha256Hex(system.Certificate);

        var keystore = KeystoreFileParser.Parse(path);
        Assert.Equal(Pq.SignatureLength(algorithm), keystore.FileSignature!.Length);
        KeystoreService.VerifyKeystoreFileSignature(keystore, db, pin);

        var key = ScryptKeyDeriver.DeriveFileKey(main, secondary, keystore);
        var recovered = new Dictionary<int, byte[]>();
        try
        {
            KeystoreService.DecryptEntries(keystore, key, db, pin, verifyEntrySignatures: true,
                (index, plaintext) => recovered[index] = plaintext.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
        Assert.Equal(first, recovered[0]);
        Assert.Equal(second, recovered[1]);

        // The stored PKCS#8 parses back to the same key, and that key signs.
        var reread = PrivateKeyFactory.CreateKey(recovered[0]);
        Assert.True(PublicKeyEquality.Same(firstKeys.Public, KeystoreService.GetPublicFromPrivate(reread)));
        var message = "signed again after the keystore was re-read"u8.ToArray();
        var signer = SignerUtilities.GetSigner(algorithm);
        signer.Init(true, reread);
        signer.BlockUpdate(message, 0, message.Length);
        Assert.True(Pq.Verifies(firstKeys.Public, algorithm, signer.GenerateSignature(), message));

        // Another key of the same parameter set is not the pinned signer.
        var stranger = TestCaMaterial.CreateCa($"CN={algorithm} Stranger, O=Example Lab", Pq.Keys(algorithm));
        Assert.ThrowsAny<Exception>(() => KeystoreService.VerifyKeystoreFileSignature(keystore, db, KeystoreService.ComputeSpkiSha256Hex(stranger.Certificate)));

        // One changed byte in the file's signature and it no longer verifies.
        var bytes = File.ReadAllBytes(path);
        bytes[^1] ^= 0x01;
        var tamperedPath = Path.Combine(_dir, $"{algorithm}-tampered.keystore");
        File.WriteAllBytes(tamperedPath, bytes);
        Assert.ThrowsAny<Exception>(() => KeystoreService.VerifyKeystoreFileSignature(tamperedPath, db, pin));
        output.WriteLine($"Q0.4: keystore file with one {algorithm} key and one P-256 key, signed by a {algorithm} system key: {new FileInfo(path).Length} bytes; PKCS#8 of the {algorithm} key {first.Length} bytes");
    }

    /// <summary>
    /// A private key stored for a post-quantum CA is wrapped under a key derived from the
    /// secondary passphrase and bound to the CA's public key, since such a key cannot encrypt. It
    /// unwraps with the same passphrase and not with another.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public void A_private_key_wrapped_for_a_post_quantum_ca_unwraps_with_the_passphrase(string algorithm)
    {
        var ca = Pq.Keys(algorithm);
        var subject = Pq.Keys(Pq.MlDsa65);
        var passphrase = "secondary"u8.ToArray();

        Assert.Throws<ArgumentException>(() => KeyEncryptionUtil.EncryptPrivateKey(ca.Public, subject.Private, []));
        var wrap = KeyEncryptionUtil.EncryptPrivateKey(ca.Public, subject.Private, passphrase);
        var unwrapped = KeyEncryptionUtil.DecryptPrivateKey(wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, ca.Private, passphrase: passphrase);

        Assert.Equal(PrivateKeyInfoFactory.CreatePrivateKeyInfo(subject.Private).GetDerEncoded(), PrivateKeyInfoFactory.CreatePrivateKeyInfo(unwrapped).GetDerEncoded());
        Assert.ThrowsAny<Exception>(() => KeyEncryptionUtil.DecryptPrivateKey(
            wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, ca.Private, passphrase: "another"u8.ToArray()));
    }
}
