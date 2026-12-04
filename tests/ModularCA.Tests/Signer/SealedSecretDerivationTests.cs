using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The current seal as the in-process signer writes it, checked against the construction
/// written down on <see cref="SealedSecretKey"/> and worked here by hand: the key needs the
/// secondary passphrase and the keystore key's PKCS#8 encoding together, and neither alone.
/// Also what a signer with no passphrase, or with another one, does.
/// </summary>
public class SealedSecretDerivationTests
{
    private static readonly byte[] Secret = Encoding.UTF8.GetBytes("\"a-jwt-signing-secret-that-is-long-enough-0123456789\"");
    private static readonly SigningContext Configuration = new("derivation-test", SigningPurpose.Configuration, null, null);
    private static readonly SigningContext Cmp = new("derivation-test", SigningPurpose.Cmp, null, null);
    private static readonly SigningContext Resealing = new("derivation-test", SigningPurpose.SecretReseal, null, null);
    private const string Binding = "setting:JWT_Secret";

    private sealed class Fixed(byte[] passphrase) : IKeyWrappingPassphraseProvider
    {
        public byte[] GetPassphrase() => passphrase;
    }

    private sealed class Lines : ILogger<InProcessSigningService>
    {
        public List<(LogLevel Level, string Text)> All { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => All.Add((logLevel, formatter(state, exception) + (exception == null ? string.Empty : " " + exception)));
    }

    private static InProcessSigningService Signer(SignerTestWorld world, IKeyWrappingPassphraseProvider? passphrase, ILogger<InProcessSigningService>? logger = null)
        => new(world.Keystore, world.Scopes, new DatabaseSignerAuditSink(world.Scopes), world.Persistence,
            logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<InProcessSigningService>.Instance, unlocked: true, keyWrapping: passphrase);

    /// <summary>The input key material of the construction: each input behind its length in four bytes, big-endian.</summary>
    private static byte[] Ikm(byte[] passphrase, byte[] pkcs8)
    {
        var ikm = new byte[4 + passphrase.Length + 4 + pkcs8.Length];
        BinaryPrimitives.WriteUInt32BigEndian(ikm, (uint)passphrase.Length);
        passphrase.CopyTo(ikm, 4);
        BinaryPrimitives.WriteUInt32BigEndian(ikm.AsSpan(4 + passphrase.Length), (uint)pkcs8.Length);
        pkcs8.CopyTo(ikm, 8 + passphrase.Length);
        return ikm;
    }

    /// <summary>Opens a version 3 envelope from <paramref name="ikm"/> by the construction, with nothing of the product but the envelope reader.</summary>
    private static byte[] OpenByHand(byte[] envelope, byte[] ikm)
    {
        Assert.True(WrappedSecretEnvelope.TryRead(envelope, out var header));
        var info = "ModularCA.SecretSeal.v3"u8.ToArray().Concat(header.AssociatedData).ToArray();
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, header.Salt, info);
        var secret = new byte[header.Ciphertext.Length];
        using var gcm = new AesGcm(key, 16);
        gcm.Decrypt(header.Nonce, header.Ciphertext, header.Tag, secret, header.AssociatedData);
        return secret;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_seal_is_laid_out_and_derived_as_written_down(bool bound)
    {
        var world = SignerTestWorld.Create();
        var signer = Signer(world, SignerTestWorld.KeyWrapping);
        var pkcs8 = world["ca-rsa"].PrivateKeyPkcs8;
        var keyId = LegacySealedSecret.KeyId(world["ca-rsa"].Certificate);

        var envelope = bound
            ? await signer.WrapBoundSecretAsync(SecretKind.SettingSecret, Binding, Secret, Configuration)
            : await signer.WrapSecretAsync(SecretKind.CmpSharedSecret, Secret, Cmp);

        // "MCAW" | 3 | kind | key id (32) | binding length (2) | binding | salt (32) | nonce (12) | ciphertext | tag (16)
        var binding = bound ? Encoding.UTF8.GetBytes(Binding) : [];
        var header = "MCAW"u8.ToArray()
            .Concat(new byte[] { 3, (byte)(bound ? SecretKind.SettingSecret : SecretKind.CmpSharedSecret) })
            .Concat(keyId)
            .Concat(new byte[] { (byte)(binding.Length >> 8), (byte)binding.Length })
            .Concat(binding).ToArray();
        Assert.Equal(header, envelope[..header.Length]);
        Assert.Equal(header.Length + 32 + 12 + Secret.Length + 16, envelope.Length);
        Assert.True(WrappedSecretEnvelope.TryRead(envelope, out var read));
        Assert.Equal(header, read.AssociatedData);
        Assert.Equal(envelope.AsSpan(header.Length, 32).ToArray(), read.Salt);
        Assert.Equal(envelope.AsSpan(header.Length + 32, 12).ToArray(), read.Nonce);

        Assert.Equal(Secret, OpenByHand(envelope, Ikm(SignerTestWorld.KeyWrappingPassphrase, pkcs8)));
        Assert.Equal(SealedSecretKey.Derive(SignerTestWorld.KeyWrappingPassphrase, pkcs8, read.Salt, read.AssociatedData),
            HKDF.DeriveKey(HashAlgorithmName.SHA256, Ikm(SignerTestWorld.KeyWrappingPassphrase, pkcs8), 32, read.Salt,
                "ModularCA.SecretSeal.v3"u8.ToArray().Concat(header).ToArray()));
    }

    /// <summary>
    /// The system key's PKCS#8 encoding alone does not open a seal, however it is offered: as
    /// the legacy input, in the construction with an empty or a guessed passphrase, or in the
    /// passphrase's place. The passphrase alone does not either. Both together do.
    /// </summary>
    [Fact]
    public async Task A_seal_opens_with_the_passphrase_and_the_system_key_together_and_with_neither_alone()
    {
        var world = SignerTestWorld.Create();
        var envelope = await Signer(world, SignerTestWorld.KeyWrapping).WrapBoundSecretAsync(SecretKind.SettingSecret, Binding, Secret, Configuration);
        var passphrase = SignerTestWorld.KeyWrappingPassphrase;
        var pkcs8 = world["ca-rsa"].PrivateKeyPkcs8;

        Assert.Equal(Secret, OpenByHand(envelope, Ikm(passphrase, pkcs8)));

        var withTheKeyAlone = new[]
        {
            pkcs8,
            Ikm([], pkcs8),
            Ikm(pkcs8, pkcs8),
            Ikm("signer-test-secondary-passphrasf"u8.ToArray(), pkcs8),
            Ikm(pkcs8, []),
        };
        var withThePassphraseAlone = new[]
        {
            passphrase,
            Ikm(passphrase, []),
            Ikm(passphrase, passphrase),
            Ikm(passphrase, world["ca-ec"].PrivateKeyPkcs8),
            Ikm([], passphrase),
        };
        foreach (var ikm in withTheKeyAlone.Concat(withThePassphraseAlone))
            Assert.ThrowsAny<CryptographicException>(() => OpenByHand(envelope, ikm));
        Assert.ThrowsAny<CryptographicException>(() => LegacySealedSecret.Open(envelope, pkcs8));
        Assert.ThrowsAny<CryptographicException>(() => LegacySealedSecret.Open(envelope, passphrase));

        // The two inputs are told apart by their lengths: moving a byte from one to the other gives another key.
        Assert.ThrowsAny<CryptographicException>(() => OpenByHand(envelope,
            Ikm([.. passphrase, pkcs8[0]], pkcs8[1..])));
        Assert.Throws<ArgumentException>(() => SealedSecretKey.Derive([], pkcs8, new byte[32], []));
        Assert.Throws<ArgumentException>(() => SealedSecretKey.Derive(passphrase, [], new byte[32], []));
    }

    /// <summary>
    /// The same through signers: one with the right key and another passphrase, one with the
    /// passphrase and another key, and one with the key and no passphrase at all each refuse
    /// what the signer with both opens. The last does not fall back to the legacy derivation.
    /// </summary>
    [Fact]
    public async Task A_signer_lacking_either_input_does_not_open_a_seal()
    {
        var world = SignerTestWorld.Create();
        var envelope = await Signer(world, SignerTestWorld.KeyWrapping).WrapBoundSecretAsync(SecretKind.SettingSecret, Binding, Secret, Configuration);
        Assert.Equal(Secret, await Signer(world, SignerTestWorld.KeyWrapping).UnwrapBoundSecretAsync(envelope, Binding, Configuration));

        var otherPassphrase = await Assert.ThrowsAsync<SigningRefusedException>(
            () => Signer(world, new Fixed("another-secondary-passphrase"u8.ToArray())).UnwrapBoundSecretAsync(envelope, Binding, Configuration));
        Assert.Equal(SigningRefusalReason.IntegrityFailure, otherPassphrase.Reason);

        var otherWorld = SignerTestWorld.Create();
        var withoutTheKey = new InProcessSigningService(
            new TestKeystore((otherWorld["ca-ec"].Certificate, new ModularCA.Keystore.Adapters.SoftwarePrivateKeyHandle(KeyCodec.PrivateKey(otherWorld["ca-ec"].PrivateKeyPkcs8)))),
            otherWorld.Scopes, new DatabaseSignerAuditSink(otherWorld.Scopes), otherWorld.Persistence,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<InProcessSigningService>.Instance, unlocked: true, keyWrapping: SignerTestWorld.KeyWrapping);
        var otherKey = await Assert.ThrowsAsync<SigningRefusedException>(() => withoutTheKey.UnwrapBoundSecretAsync(envelope, Binding, Configuration));
        Assert.Equal(SigningRefusalReason.UnknownKey, otherKey.Reason);

        var noPassphrase = await Assert.ThrowsAsync<SigningRefusedException>(
            () => Signer(world, null).UnwrapBoundSecretAsync(envelope, Binding, Configuration));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, noPassphrase.Reason);
        Assert.Contains("secondary passphrase", noPassphrase.Message);
    }

    /// <summary>
    /// A signer with no secondary passphrase seals as before, says so once in its log, opens
    /// what it sealed, and refuses to re-seal. Nothing it logs or audits holds the secret, the
    /// envelope or the key material.
    /// </summary>
    [Fact]
    public async Task A_signer_with_no_passphrase_seals_the_legacy_way_says_so_once_and_reseals_nothing()
    {
        var world = SignerTestWorld.Create();
        var log = new Lines();
        var signer = Signer(world, null, log);

        var setting = await signer.WrapBoundSecretAsync(SecretKind.SettingSecret, Binding, Secret, Configuration);
        var cmp = await signer.WrapSecretAsync(SecretKind.CmpSharedSecret, Secret, Cmp);

        Assert.Equal(WrappedSecretEnvelope.Version2, setting[4]);
        Assert.Equal(WrappedSecretEnvelope.Version1, cmp[4]);
        Assert.Equal(Secret, await signer.UnwrapBoundSecretAsync(setting, Binding, Configuration));
        Assert.Equal(Secret, LegacySealedSecret.Open(setting, world["ca-rsa"].PrivateKeyPkcs8));
        var warning = Assert.Single(log.All, l => l.Level == LogLevel.Warning);
        Assert.Contains("rest on the system key alone", warning.Text);

        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ResealSecretAsync(setting, Binding, Resealing));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, refused.Reason);
        Assert.Contains("no keystore secondary passphrase", refused.Message);

        // The signer that has the passphrase re-seals what this one sealed.
        var resealed = await Signer(world, SignerTestWorld.KeyWrapping).ResealSecretAsync(setting, Binding, Resealing);
        Assert.True(resealed.Resealed);
        Assert.Equal(WrappedSecretEnvelope.Version3, resealed.Wrapped[4]);

        using var db = world.OpenDb();
        var recorded = string.Join("\n", db.SignerAudit.ToList().Select(r => $"{r.Reason}|{r.Summary}|{r.DataHash}|{r.WrappingKeyId}"))
            + "\n" + string.Join("\n", log.All.Select(l => l.Text));
        foreach (var forbidden in new[] { Secret, setting, cmp, resealed.Wrapped, world["ca-rsa"].PrivateKeyPkcs8, SignerTestWorld.KeyWrappingPassphrase })
        {
            Assert.DoesNotContain(Convert.ToHexString(forbidden), recorded, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(forbidden), recorded);
        }
        Assert.DoesNotContain(Encoding.UTF8.GetString(Secret), recorded);
        Assert.DoesNotContain(Encoding.UTF8.GetString(SignerTestWorld.KeyWrappingPassphrase), recorded);
    }

    /// <summary>
    /// The signer of the settings step of a start, and of the command-line backup, is made over
    /// the unlocked keystores with no passphrase provider handed to it. It takes the passphrase
    /// from where the unlock took it, so what it seals is a version 3 envelope under the
    /// keystore's own secondary passphrase and the pinned system key.
    /// </summary>
    [Fact]
    public async Task A_signer_made_over_unlocked_keystores_seals_under_the_passphrase_that_unlocked_them()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var files = world.Files!;
        var signer = files.Bootstrap.CreateSigner(files.Directory, files.YamlPath, world.Scopes, new DatabaseSignerAuditSink(world.Scopes),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<InProcessSigningService>.Instance, keyWrapping: null);

        var envelope = await signer.WrapBoundSecretAsync(SecretKind.SettingSecret, Binding, Secret, Configuration);

        Assert.Equal(WrappedSecretEnvelope.Version3, envelope[4]);
        Assert.Equal(Secret, OpenByHand(envelope, Ikm(Encoding.UTF8.GetBytes(SignerKeystoreFiles.CertsSecondary), world["ca-rsa"].PrivateKeyPkcs8)));
        Assert.Equal(Secret, await signer.UnwrapBoundSecretAsync(envelope, Binding, Configuration));
        // The node's own signer over the same files, given the same passphrase by its provider, opens it.
        var nodes = files.Bootstrap.CreateSigner(files.Directory, files.YamlPath, world.Scopes, new DatabaseSignerAuditSink(world.Scopes),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<InProcessSigningService>.Instance,
            new ModularCA.Keystore.Config.KeystoreKeyWrappingPassphraseProvider(files.YamlPath));
        Assert.Equal(Secret, await nodes.UnwrapBoundSecretAsync(envelope, Binding, Configuration));
    }

    /// <summary>The key a seal names is the one the signer designates: here the first it holds, and the envelope says so.</summary>
    [Fact]
    public async Task A_reseal_moves_an_envelope_under_an_older_key_to_the_key_designated_now()
    {
        var world = SignerTestWorld.Create();
        var signer = Signer(world, SignerTestWorld.KeyWrapping);
        // Sealed, before, under a key the keystore still holds but no longer designates.
        var older = LegacySealedSecret.Seal(SecretKind.CmpSharedSecret, world["ca-ec"].Certificate, world["ca-ec"].PrivateKeyPkcs8, Secret);

        Assert.Equal(Secret, await signer.UnwrapSecretAsync(older, Cmp));
        var resealed = await signer.ResealSecretAsync(older, null, Resealing);

        Assert.True(WrappedSecretEnvelope.TryRead(resealed.Wrapped, out var header));
        Assert.Equal(LegacySealedSecret.KeyId(world["ca-rsa"].Certificate), header.KeyId);
        Assert.Equal(Secret, await signer.UnwrapSecretAsync(resealed.Wrapped, Cmp));
    }
}
