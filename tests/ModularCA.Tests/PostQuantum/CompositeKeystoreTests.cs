using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Signer;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The keystore files with a Composite ML-DSA CA key (roadmap Q3.5). A composite key generated
/// inside the signer is committed to real keystore files as one entry, the RFC 10073 PKCS#8
/// structure that holds both halves, and signs again after the files are locked and unlocked.
/// The files themselves stay signed by the world's classical system signer.
/// </summary>
public sealed class CompositeKeystoreTests(ITestOutputHelper output)
{
    private const string Caller = nameof(CompositeKeystoreTests);

    private static SigningContext Context(SigningPurpose purpose, Guid? caId, Guid? spaceId) => new(Caller, purpose, spaceId, caId);

    /// <summary>
    /// Generates a key of <paramref name="algorithm"/> in the signer under a ceremony, self-signs
    /// a CA certificate over it through the signer, stores the CA's rows in space A and commits
    /// the key, which appends it to <c>ca-certs.keystore</c>.
    /// </summary>
    private static async Task<(X509Certificate Certificate, KeyRef Key, Guid CaId, byte[] PublicKeyDer)> CommitGeneratedCaAsync(
        SignerTestWorld world, ISigningService signer, string algorithm)
    {
        var ceremony = Context(SigningPurpose.Ceremony, null, world.SpaceA);
        var generated = await signer.GenerateKeyAsync(new KeySpec(algorithm, ""), ceremony);
        var publicKey = Assert.IsType<CompositeMlDsaPublicKey>(KeyCodec.PublicKey(generated.PublicKeyDer));
        var cert = CompositeSignerContractTests.SelfSignedCa($"{algorithm} Keystore CA", publicKey,
            new SigningServiceSignatureFactory(signer, generated.Key, SignatureAlgorithm.ForPublicKey(publicKey), ceremony));
        var (certificateId, caId) = CompositeSignerContractTests.SeedCa(world, cert);
        await signer.CommitKeyAsync(generated.Key, certificateId, ceremony);
        return (cert, new KeyRef(certificateId), caId, generated.PublicKeyDer);
    }

    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task A_composite_ca_key_is_written_to_the_keystore_files_as_one_entry_and_signs_again_after_a_restart(string algorithm)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var certsFile = new FileInfo(world.Files!.Path(KeyRef.DefaultKeystore));
        var lengthBefore = certsFile.Length;
        var entriesBefore = KeystoreFileParser.Parse(certsFile.FullName).Entries.Count;

        var ca = await CommitGeneratedCaAsync(world, world.CreateInProcessSigner(), algorithm);

        certsFile.Refresh();
        Assert.True(certsFile.Length > lengthBefore, "the keystore file did not grow by the committed key");
        Assert.Equal(entriesBefore + 1, KeystoreFileParser.Parse(certsFile.FullName).Entries.Count);
        output.WriteLine($"Q0.4: {KeyRef.DefaultKeystore} grew by {certsFile.Length - lengthBefore} bytes for one {algorithm} key");

        // The one entry that was added loads as the CA's whole composite key: both halves, from one PKCS#8 structure.
        using (var db = world.OpenDb())
        {
            var loaded = KeystoreService.LoadCertKeys(certsFile.FullName, world.Files.YamlPath, db);
            Assert.Equal(entriesBefore + 1, loaded.Count);
            var storedKey = Assert.IsType<CompositeMlDsaPrivateKey>(Assert.Single(loaded, k => k.PrivateKey is CompositeMlDsaPrivateKey).PrivateKey);
            Assert.Same(CompositeLane.Algorithm(algorithm), storedKey.Algorithm);
            Assert.True(PublicKeyEquality.Same(KeyCodec.PublicKeyOf(ca.Certificate), storedKey.PublicKey));
        }

        // The files are unlocked again, as a signer that restarted finds them: the key is there and signs.
        var after = world.Restart().CreateInProcessSigner();
        var listed = Assert.Single(await after.ListKeysAsync(Context(SigningPurpose.Ocsp, ca.CaId, world.SpaceA)));
        Assert.Equal(ca.Key.CertificateId, listed.Key.CertificateId);
        Assert.Equal(KeyKind.Ca, listed.Kind);
        Assert.Equal(ca.PublicKeyDer, listed.PublicKeyDer);
        await CompositeSignerContractTests.AssertSignsACertificateAndACrlAsync(after, world, ca.Key, ca.Certificate, ca.CaId, algorithm);
        await CompositeSignerContractTests.AssertSignsUnderNoOtherNameAsync(after, world, ca.Key, ca.Certificate, ca.CaId, algorithm);
    }

    /// <summary>
    /// A backup takes the keystore files that hold the composite key as they are, a restore puts
    /// them back through the signer, which verifies each file, and the key signs after the next
    /// unlock.
    /// </summary>
    [Fact]
    public async Task The_keystore_files_holding_a_composite_key_are_backed_up_and_restored_and_the_key_signs()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var signer = world.CreateInProcessSigner();
        var ca = await CommitGeneratedCaAsync(world, signer, algorithm);

        var backup = new List<(string Name, byte[] Bytes)>();
        foreach (var name in new[] { KeyRef.DefaultKeystore, KeyRef.TrustKeystore })
            backup.Add((name, await signer.ExportKeyAsync(KeyRef.ForKeystore(name), ExportWrap.ForKeystoreFile(), new SigningContext(Caller, SigningPurpose.Backup, null, null))));
        Assert.Equal(File.ReadAllBytes(world.Files!.Path(KeyRef.DefaultKeystore)), backup[0].Bytes);
        foreach (var (name, bytes) in backup)
            await signer.ImportKeyAsync(new KeyMaterial((byte[])bytes.Clone(), KeyMaterial.KeystoreFile, Guid.Empty, name), new SigningContext(Caller, SigningPurpose.Restore, null, null));

        await CompositeSignerContractTests.AssertSignsACertificateAndACrlAsync(
            world.Restart().CreateInProcessSigner(), world, ca.Key, ca.Certificate, ca.CaId, algorithm);
    }
}
