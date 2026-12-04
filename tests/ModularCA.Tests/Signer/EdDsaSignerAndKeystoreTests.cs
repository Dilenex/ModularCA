using System.Security.Cryptography;
using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The signer and the keystore with Ed25519 and Ed448 CA keys: a key generated inside the
/// in-process signer signs under its ceremony, is committed to real keystore files, and signs
/// again after the files are locked and unlocked; a key is imported from PKCS#8; a keystore
/// file whose system signer is an EdDSA key verifies and refuses a changed byte; and a private
/// key wrapped under an EdDSA CA's public key unwraps.
/// </summary>
public sealed class EdDsaSignerAndKeystoreTests : IDisposable
{
    private const string Caller = nameof(EdDsaSignerAndKeystoreTests);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "modularca-eddsa-keystore-tests", Guid.NewGuid().ToString("N"));

    public EdDsaSignerAndKeystoreTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    public static TheoryData<string, int> Curves() => new() { { "Ed25519", 64 }, { "Ed448", 114 } };

    private static SigningContext Context(SigningPurpose purpose, Guid? caId, Guid? spaceId) => new(Caller, purpose, spaceId, caId);

    private static bool Verifies(Org.BouncyCastle.Crypto.AsymmetricKeyParameter publicKey, string algorithm, byte[] signature, byte[] data)
    {
        var verifier = SignerUtilities.GetSigner(algorithm);
        verifier.Init(false, publicKey);
        verifier.BlockUpdate(data, 0, data.Length);
        return verifier.VerifySignature(signature);
    }

    /// <summary>Self-signs a CA certificate over a pending key through the signer and seeds its rows in space A.</summary>
    private static async Task<(X509Certificate Certificate, Guid CertificateId, Guid CaId)> SeedCaAsync(
        SignerTestWorld world, ISigningService signer, GeneratedKey generated, SigningContext ceremony, string curve)
    {
        var publicKey = PublicKeyFactory.CreateKey(generated.PublicKeyDer);
        var subject = new X509Name($"CN={curve} Generated Through The Signer, O=ModularCA");
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(DateTime.UtcNow.Ticks));
        gen.SetIssuerDN(subject);
        gen.SetSubjectDN(subject);
        gen.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetPublicKey(publicKey);
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
        var cert = gen.Generate(new SigningServiceSignatureFactory(signer, generated.Key, SignatureAlgorithm.ForPublicKey(publicKey), ceremony));
        cert.Verify(publicKey);

        var certificateId = Guid.NewGuid();
        var caId = Guid.NewGuid();
        using var db = world.OpenDb();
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
            Id = caId, Name = $"generated-{curve}", Label = $"generated-{caId:N}", SpaceId = world.SpaceA, CertificateId = certificateId,
        });
        await db.SaveChangesAsync();
        return (cert, certificateId, caId);
    }

    [Theory]
    [MemberData(nameof(Curves))]
    public async Task A_generated_ca_key_signs_is_committed_to_the_keystore_files_and_signs_again_after_a_restart(string curve, int signatureLength)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var signer = world.CreateInProcessSigner();
        var ceremony = Context(SigningPurpose.Ceremony, null, world.SpaceA);

        var generated = await signer.GenerateKeyAsync(new KeySpec(curve, ""), ceremony);
        var publicKey = PublicKeyFactory.CreateKey(generated.PublicKeyDer);
        Core.Services.EdDsa.AssertKeyType(curve, publicKey);
        var algorithm = SignatureAlgorithm.ForPublicKey(publicKey);
        Assert.Equal(curve, algorithm.Name);

        var (cert, certificateId, caId) = await SeedCaAsync(world, signer, generated, ceremony, curve);
        Assert.Equal(Core.Services.EdDsa.Oid(curve), cert.SigAlgOid);
        await signer.CommitKeyAsync(generated.Key, certificateId, ceremony);

        var committed = new KeyRef(certificateId);
        var leafKey = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var certificateContext = Context(SigningPurpose.Certificate, caId, world.SpaceA);
        var leafTbs = TypedSigningData.Certificate(cert.SubjectDN, leafKey, algorithm);
        var signature = await signer.SignAsync(committed, algorithm, leafTbs, certificateContext);
        Assert.Equal(signatureLength, signature.Length);
        Assert.True(Verifies(publicKey, curve, signature, leafTbs));
        var crlTbs = TypedSigningData.Crl(cert.SubjectDN, algorithm);
        Assert.True(Verifies(publicKey, curve, await signer.SignAsync(committed, algorithm, crlTbs, Context(SigningPurpose.Crl, caId, world.SpaceA)), crlTbs));

        // A hash-then-sign name is not this key's algorithm, and the signer says so.
        await Assert.ThrowsAnyAsync<Exception>(() => signer.SignAsync(committed, SignatureAlgorithm.FromName("SHA256withECDSA"), leafTbs, certificateContext));

        // The files are unlocked again, as a signer that restarted finds them: the key is there.
        var restarted = world.Restart();
        var after = restarted.CreateInProcessSigner();
        var listed = Assert.Single(await after.ListKeysAsync(Context(SigningPurpose.Ocsp, caId, world.SpaceA)));
        Assert.Equal(certificateId, listed.Key.CertificateId);
        Assert.Equal(KeyKind.Ca, listed.Kind);
        Assert.Equal(generated.PublicKeyDer, listed.PublicKeyDer);
        var again = TypedSigningData.Certificate(cert.SubjectDN, leafKey, algorithm);
        Assert.True(Verifies(publicKey, curve, await after.SignAsync(committed, algorithm, again, certificateContext), again));
    }

    [Theory]
    [MemberData(nameof(Curves))]
    public async Task A_ca_key_is_imported_from_pkcs8_and_signs(string curve, int signatureLength)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var signer = world.CreateInProcessSigner();
        var material = TestCaMaterial.CreateCa($"CN={curve} Imported, O=ModularCA", KeyAlgorithmPolicy.GenerateKeyPair(curve, ""));
        var certificateId = Guid.NewGuid();
        var caId = Guid.NewGuid();
        using (var db = world.OpenDb())
        {
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = certificateId,
                SerialNumber = CertificateUtil.FormatSerialNumber(material.Certificate.SerialNumber),
                SubjectDN = material.SubjectDn, Issuer = material.SubjectDn, IsCA = true,
                RawCertificate = material.Certificate.GetEncoded(),
                Pem = CertificateUtil.ConvertDerToPem(material.Certificate.GetEncoded(), "CERTIFICATE"),
                NotBefore = material.Certificate.NotBefore, NotAfter = material.Certificate.NotAfter,
            });
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity
            {
                Id = caId, Name = $"imported-{curve}", Label = $"imported-{caId:N}", SpaceId = world.SpaceA, CertificateId = certificateId,
            });
            db.SaveChanges();
        }
        var pkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(material.KeyPair.Private).GetDerEncoded();

        var imported = await signer.ImportKeyAsync(new KeyMaterial(pkcs8, KeyMaterial.Pkcs8, certificateId), Context(SigningPurpose.Ceremony, null, world.SpaceA));

        Assert.Equal(new KeyRef(certificateId), imported);
        var algorithm = SignatureAlgorithm.ForPublicKey(material.KeyPair.Public);
        var tbs = TypedSigningData.Certificate(material.Certificate.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, algorithm);
        var signature = await signer.SignAsync(imported, algorithm, tbs, Context(SigningPurpose.Certificate, caId, world.SpaceA));
        Assert.Equal(signatureLength, signature.Length);
        Assert.True(Verifies(material.KeyPair.Public, curve, signature, tbs));

        // A key that is not the certificate's is refused.
        var other = PrivateKeyInfoFactory.CreatePrivateKeyInfo(KeyAlgorithmPolicy.GenerateKeyPair(curve, "").Private).GetDerEncoded();
        await Assert.ThrowsAsync<SigningRefusedException>(() => world.Restart().CreateInProcessSigner()
            .ImportKeyAsync(new KeyMaterial(other, KeyMaterial.Pkcs8, world["keyless"].Ref.CertificateId), Context(SigningPurpose.Ceremony, null, world.SpaceA)));
    }

    /// <summary>
    /// A keystore file whose system signer holds an EdDSA key: the file signature and every
    /// entry signature verify against the pinned key, the entries decrypt, and a file with one
    /// byte of its signature changed is refused.
    /// </summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public void A_keystore_signed_by_an_eddsa_system_signer_verifies_and_decrypts(string curve, int signatureLength)
    {
        const string main = "main-passphrase-for-test";
        const string secondary = "secondary-passphrase-for-test";
        var system = TestCaMaterial.CreateCa($"CN={curve} System Signer, O=ModularCA", KeyAlgorithmPolicy.GenerateKeyPair(curve, ""));
        var path = Path.Combine(_dir, $"{curve}.keystore");
        var first = PrivateKeyInfoFactory.CreatePrivateKeyInfo(KeyAlgorithmPolicy.GenerateKeyPair(curve, "").Private).GetDerEncoded();
        var second = PrivateKeyInfoFactory.CreatePrivateKeyInfo(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Private).GetDerEncoded();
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
        Assert.Equal(signatureLength, keystore.FileSignature!.Length);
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
        Core.Services.EdDsa.AssertKeyType(curve, PublicOf(PrivateKeyFactory.CreateKey(recovered[0])));

        // Another EdDSA key of the same curve is not the pinned signer.
        var stranger = TestCaMaterial.CreateCa($"CN={curve} Stranger, O=ModularCA", KeyAlgorithmPolicy.GenerateKeyPair(curve, ""));
        Assert.ThrowsAny<Exception>(() => KeystoreService.VerifyKeystoreFileSignature(keystore, db, KeystoreService.ComputeSpkiSha256Hex(stranger.Certificate)));

        // One changed byte in the file's signature and it no longer verifies.
        var bytes = File.ReadAllBytes(path);
        bytes[^1] ^= 0x01;
        var tamperedPath = Path.Combine(_dir, $"{curve}-tampered.keystore");
        File.WriteAllBytes(tamperedPath, bytes);
        Assert.ThrowsAny<Exception>(() => KeystoreService.VerifyKeystoreFileSignature(tamperedPath, db, pin));
    }

    /// <summary>
    /// A private key wrapped for an EdDSA CA (the wrap key is derived from the secondary
    /// passphrase and bound to the CA's public key, since an EdDSA key cannot encrypt) unwraps
    /// with the same passphrase and not with another.
    /// </summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public void A_private_key_wrapped_under_an_eddsa_ca_key_unwraps_with_the_passphrase(string curve, int signatureLength)
    {
        _ = signatureLength;
        var ca = KeyAlgorithmPolicy.GenerateKeyPair(curve, "");
        var subject = KeyAlgorithmPolicy.GenerateKeyPair(curve, "");
        var passphrase = "secondary"u8.ToArray();

        Assert.Throws<ArgumentException>(() => KeyEncryptionUtil.EncryptPrivateKey(ca.Public, subject.Private, []));
        var wrap = KeyEncryptionUtil.EncryptPrivateKey(ca.Public, subject.Private, passphrase);
        var unwrapped = KeyEncryptionUtil.DecryptPrivateKey(wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, ca.Private, passphrase: passphrase);

        Assert.Equal(PrivateKeyInfoFactory.CreatePrivateKeyInfo(subject.Private).GetDerEncoded(), PrivateKeyInfoFactory.CreatePrivateKeyInfo(unwrapped).GetDerEncoded());
        Assert.ThrowsAny<Exception>(() => KeyEncryptionUtil.DecryptPrivateKey(
            wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, ca.Private, passphrase: "another"u8.ToArray()));
    }

    private static Org.BouncyCastle.Crypto.AsymmetricKeyParameter PublicOf(Org.BouncyCastle.Crypto.AsymmetricKeyParameter privateKey) => privateKey switch
    {
        Ed25519PrivateKeyParameters k => k.GeneratePublicKey(),
        Ed448PrivateKeyParameters k => k.GeneratePublicKey(),
        _ => throw new InvalidOperationException(privateKey.GetType().Name),
    };
}
