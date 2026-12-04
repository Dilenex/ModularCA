using System.Security.Cryptography;
using System.Text;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The contract of the current seal and of <see cref="ISigningService.ResealSecretAsync"/>: a
/// signer that has the secondary passphrase writes version 3 envelopes; an envelope a build up
/// to 0.4.6 wrote (version 1, or version 2 with a binding) still opens; a re-seal turns one into
/// a version 3 envelope of the same secret without returning the secret; nothing else is
/// re-sealed; every decision is audited. Bound to both implementations as the rest of the suite.
/// </summary>
public abstract partial class SigningServiceContractTests
{
    private static readonly SigningContext Resealing = new(Caller, SigningPurpose.SecretReseal, null, null);
    private const string JwtBinding = "setting:JWT_Secret";

    /// <summary>The key the signer of a test world designates for sealing: the first it holds, <c>ca-rsa</c>.</summary>
    private static SignerTestKey SealingKey(SignerTestWorld world) => world["ca-rsa"];

    /// <summary>An envelope as a build up to 0.4.6 sealed it under the world's sealing key.</summary>
    private static byte[] LegacyEnvelope(SignerTestWorld world, SecretKind kind, byte[] secret, string? binding = null)
        => LegacySealedSecret.Seal(kind, SealingKey(world).Certificate, SealingKey(world).PrivateKeyPkcs8, secret, binding);

    [Fact]
    public async Task A_new_seal_is_a_version_3_envelope_with_or_without_a_binding()
    {
        var world = SharedWorld;
        var signer = await CreateSignerAsync(world);

        var unbound = await signer.WrapSecretAsync(SecretKind.CmpSharedSecret, WrappableSecret, Context(SigningPurpose.Cmp, null, null));
        var bound = await signer.WrapBoundSecretAsync(SecretKind.SettingSecret, JwtBinding, WrappableSecret, Context(SigningPurpose.Configuration, null, null));
        var backup = await signer.WrapSecretAsync(SecretKind.BackupConfigSecret, WrappableSecret, Context(SigningPurpose.Backup, null, null));

        foreach (var blob in new[] { unbound, bound, backup })
        {
            Assert.Equal(WrappedSecretEnvelope.Version3, blob[4]);
            Assert.Equal(WrappedSecretEnvelope.CurrentVersion, WrappedSecretEnvelope.VersionOf(blob));
            Assert.True(WrappedSecretEnvelope.TryRead(blob, out var header));
            Assert.Equal(WrappedSecretEnvelope.Version3, header.Version);
            Assert.Equal(LegacySealedSecret.KeyId(SealingKey(world).Certificate), header.KeyId);
        }
        Assert.True(WrappedSecretEnvelope.TryRead(unbound, out var unboundHeader));
        Assert.Null(unboundHeader.Binding);
        Assert.True(WrappedSecretEnvelope.TryRead(bound, out var boundHeader));
        Assert.Equal(JwtBinding, boundHeader.Binding);

        // The keystore key alone, which is what the legacy derivation used, opens none of them.
        foreach (var blob in new[] { unbound, bound, backup })
            Assert.ThrowsAny<CryptographicException>(() => LegacySealedSecret.Open(blob, SealingKey(world).PrivateKeyPkcs8));
    }

    /// <summary>The old-version read path: what a build up to 0.4.6 sealed opens as it did.</summary>
    [Fact]
    public async Task An_envelope_sealed_before_the_passphrase_derivation_still_opens()
    {
        var world = SharedWorld;
        var signer = await CreateSignerAsync(world);
        var cmp = LegacyEnvelope(world, SecretKind.CmpSharedSecret, WrappableSecret);
        var setting = LegacyEnvelope(world, SecretKind.SettingSecret, WrappableSecret, JwtBinding);
        var backup = LegacyEnvelope(world, SecretKind.BackupConfigSecret, WrappableSecret);
        Assert.Equal(WrappedSecretEnvelope.Version1, cmp[4]);
        Assert.Equal(WrappedSecretEnvelope.Version2, setting[4]);

        Assert.Equal(WrappableSecret, await signer.UnwrapSecretAsync(cmp, Context(SigningPurpose.Cmp, null, null)));
        Assert.Equal(WrappableSecret, await signer.UnwrapBoundSecretAsync(setting, JwtBinding, Context(SigningPurpose.Configuration, null, null)));
        Assert.Equal(WrappableSecret, await signer.UnwrapSecretAsync(backup, Context(SigningPurpose.Restore, null, null)));

        // Still held to its place and to the policy of its kind.
        var moved = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.UnwrapBoundSecretAsync(setting, "setting:Email_Password", Context(SigningPurpose.Configuration, null, null)));
        Assert.Equal(SigningRefusalReason.IntegrityFailure, moved.Reason);
        var otherPurpose = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.UnwrapSecretAsync(cmp, Context(SigningPurpose.Export, null, null)));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, otherPurpose.Reason);
    }

    /// <summary>
    /// An envelope is opened the one way its version names. A legacy envelope relabelled as
    /// version 3, and a version 3 envelope relabelled as legacy, do not open: the other
    /// derivation is not tried, and the version is in the associated data.
    /// </summary>
    [Fact]
    public async Task An_envelope_relabelled_as_another_version_does_not_open()
    {
        var world = SharedWorld;
        var signer = await CreateSignerAsync(world);
        var configuration = Context(SigningPurpose.Configuration, null, null);

        var legacy = LegacyEnvelope(world, SecretKind.SettingSecret, WrappableSecret, JwtBinding);
        legacy[4] = WrappedSecretEnvelope.Version3;
        var asCurrent = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.UnwrapBoundSecretAsync(legacy, JwtBinding, configuration));
        Assert.Equal(SigningRefusalReason.IntegrityFailure, asCurrent.Reason);

        var current = await signer.WrapBoundSecretAsync(SecretKind.SettingSecret, JwtBinding, WrappableSecret, configuration);
        current[4] = WrappedSecretEnvelope.Version2;
        var asLegacy = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.UnwrapBoundSecretAsync(current, JwtBinding, configuration));
        Assert.Equal(SigningRefusalReason.IntegrityFailure, asLegacy.Reason);
    }

    /// <summary>
    /// One bit flipped anywhere in an envelope, in the magic, the version, the kind, the key id,
    /// the binding and its length, the salt, the nonce, the ciphertext or the tag, and the
    /// secret does not come back.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_bit_flipped_in_any_field_of_an_envelope_is_refused(bool bound)
    {
        var signer = await CreateSignerAsync(SharedWorld);
        var context = Context(bound ? SigningPurpose.Configuration : SigningPurpose.Cmp, null, null);
        var blob = bound
            ? await signer.WrapBoundSecretAsync(SecretKind.SettingSecret, JwtBinding, WrappableSecret, context)
            : await signer.WrapSecretAsync(SecretKind.CmpSharedSecret, WrappableSecret, context);
        Task<byte[]> Open(byte[] envelope) => bound
            ? signer.UnwrapBoundSecretAsync(envelope, JwtBinding, context)
            : signer.UnwrapSecretAsync(envelope, context);
        Assert.Equal(WrappableSecret, await Open(blob));

        for (var position = 0; position < blob.Length; position++)
        {
            var flipped = (byte[])blob.Clone();
            flipped[position] ^= (byte)(1 << (position % 8));
            var ex = await Assert.ThrowsAsync<SigningRefusedException>(() => Open(flipped));
            Assert.True(ex.Reason is SigningRefusalReason.IntegrityFailure or SigningRefusalReason.OperationUnsupported
                or SigningRefusalReason.UnknownKey or SigningRefusalReason.PurposeNotPermitted,
                $"A flip at byte {position} was refused as {ex.Reason}.");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_legacy_envelope_is_resealed_into_a_version_3_envelope_of_the_same_secret(bool bound)
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var binding = bound ? JwtBinding : null;
        var kind = bound ? SecretKind.SettingSecret : SecretKind.CmpSharedSecret;
        var open = Context(bound ? SigningPurpose.Configuration : SigningPurpose.Cmp, null, null);
        var legacy = LegacyEnvelope(world, kind, WrappableSecret, binding);

        var resealed = await signer.ResealSecretAsync(legacy, binding, Resealing);

        Assert.True(resealed.Resealed);
        Assert.NotEqual(legacy, resealed.Wrapped);
        Assert.True(WrappedSecretEnvelope.TryRead(resealed.Wrapped, out var header));
        Assert.Equal((WrappedSecretEnvelope.Version3, kind, binding), (header.Version, header.Kind, header.Binding));
        Assert.DoesNotContain(Convert.ToHexStringLower(WrappableSecret), Convert.ToHexStringLower(resealed.Wrapped));
        Assert.Equal(WrappableSecret, bound
            ? await signer.UnwrapBoundSecretAsync(resealed.Wrapped, binding!, open)
            : await signer.UnwrapSecretAsync(resealed.Wrapped, open));
        // The keystore key alone opened the old envelope and does not open the new one.
        Assert.Equal(WrappableSecret, LegacySealedSecret.Open(legacy, SealingKey(world).PrivateKeyPkcs8));
        Assert.ThrowsAny<CryptographicException>(() => LegacySealedSecret.Open(resealed.Wrapped, SealingKey(world).PrivateKeyPkcs8));

        // Offered again, the new envelope is current: it comes back as it went, and nothing is sealed.
        var again = await signer.ResealSecretAsync(resealed.Wrapped, binding, Resealing);
        Assert.False(again.Resealed);
        Assert.Equal(resealed.Wrapped, again.Wrapped);

        var rows = (await ReadAuditAsync(world)).Where(r => r.Operation == "ResealSecret").ToList();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, row =>
        {
            Assert.Equal(SignerAuditEntity.AllowedOutcome, row.Outcome);
            Assert.Equal(Caller, row.Caller);
            Assert.Equal(nameof(SigningPurpose.SecretReseal), row.Purpose);
            Assert.Equal(ExpectedPeerIdentity, row.PeerIdentity);
            Assert.Equal(kind.ToString(), row.SecretKind);
            Assert.Null(row.KeyCertificateId);
            Assert.DoesNotContain(Convert.ToHexStringLower(SHA256.HashData(WrappableSecret)), row.Summary);
            Assert.NotEqual(Convert.ToHexStringLower(SHA256.HashData(WrappableSecret)), row.DataHash);
        });
        // The first row ties the envelope that was offered to the one that was returned.
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(legacy)), rows[0].DataHash);
        Assert.Equal(WrappedSecretEnvelope.KeyIdText(LegacySealedSecret.KeyId(SealingKey(world).Certificate)), rows[0].WrappingKeyId);
        Assert.Equal($"{{\"outcome\":\"Resealed\",\"from\":{legacy[4]},\"to\":3,\"key\":\"{WrappedSecretEnvelope.KeyIdText(header.KeyId)}\","
            + $"\"sealed\":\"{Convert.ToHexStringLower(SHA256.HashData(resealed.Wrapped))}\"}}", rows[0].Summary);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(resealed.Wrapped)), rows[1].DataHash);
        Assert.Equal("{\"outcome\":\"AlreadyCurrent\",\"from\":3}", rows[1].Summary);
    }

    /// <summary>
    /// Re-sealing has one purpose, and that purpose does nothing else: it wraps no new secret
    /// and returns none in the clear. Only the kinds the node keeps in its database are re-sealed.
    /// </summary>
    [Fact]
    public async Task A_reseal_is_permitted_under_its_own_purpose_only_and_that_purpose_permits_nothing_else()
    {
        var world = SharedWorld;
        var signer = await CreateSignerAsync(world);
        var cmp = LegacyEnvelope(world, SecretKind.CmpSharedSecret, WrappableSecret);
        var setting = LegacyEnvelope(world, SecretKind.SettingSecret, WrappableSecret, JwtBinding);

        foreach (var purpose in Enum.GetValues<SigningPurpose>().Where(p => p != SigningPurpose.SecretReseal))
        {
            var ex = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ResealSecretAsync(cmp, null, Context(purpose, null, null)));
            Assert.Equal(SigningRefusalReason.PurposeNotPermitted, ex.Reason);
        }
        var nameless = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.ResealSecretAsync(cmp, null, new SigningContext(" ", SigningPurpose.SecretReseal, null, null)));
        Assert.Equal(SigningRefusalReason.ContextRequired, nameless.Reason);

        async Task Refused(Func<Task> call)
        {
            var ex = await Assert.ThrowsAsync<SigningRefusedException>(call);
            Assert.Equal(SigningRefusalReason.PurposeNotPermitted, ex.Reason);
        }
        await Refused(() => signer.UnwrapSecretAsync(cmp, Resealing));
        await Refused(() => signer.UnwrapBoundSecretAsync(setting, JwtBinding, Resealing));
        await Refused(() => signer.WrapSecretAsync(SecretKind.CmpSharedSecret, WrappableSecret, Resealing));
        await Refused(() => signer.WrapBoundSecretAsync(SecretKind.SettingSecret, JwtBinding, WrappableSecret, Resealing));

        // A backup's secrets are in an archive, and a held key is kept nowhere: neither is re-sealed.
        await Refused(() => signer.ResealSecretAsync(LegacyEnvelope(world, SecretKind.BackupConfigSecret, WrappableSecret), null, Resealing));
        await Refused(() => signer.ResealSecretAsync(LegacyEnvelope(world, SecretKind.HeldPrivateKey, WrappableSecret), null, Resealing));
    }

    /// <summary>What does not open is not re-sealed: nothing comes back, and the refusal is audited.</summary>
    [Fact]
    public async Task An_envelope_that_does_not_open_or_is_asked_for_from_another_place_is_not_resealed()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var setting = LegacyEnvelope(world, SecretKind.SettingSecret, WrappableSecret, JwtBinding);
        var cmp = LegacyEnvelope(world, SecretKind.CmpSharedSecret, WrappableSecret);

        async Task Refused(byte[] envelope, string? binding, SigningRefusalReason reason)
        {
            var ex = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ResealSecretAsync(envelope, binding, Resealing));
            Assert.Equal(reason, ex.Reason);
        }

        var tampered = (byte[])setting.Clone();
        tampered[^20] ^= 0x04;
        await Refused(tampered, JwtBinding, SigningRefusalReason.IntegrityFailure);
        await Refused(setting, "setting:Email_Password", SigningRefusalReason.IntegrityFailure);
        await Refused(setting, null, SigningRefusalReason.OperationUnsupported);
        await Refused(cmp, "token:1", SigningRefusalReason.OperationUnsupported);

        var otherKey = (byte[])cmp.Clone();
        RandomNumberGenerator.Fill(otherKey.AsSpan(6, WrappedSecretEnvelope.KeyIdLength));
        await Refused(otherKey, null, SigningRefusalReason.UnknownKey);
        await Refused(Encoding.ASCII.GetBytes("not a wrapped secret at all, but long enough to be taken for one by its length alone, which it is not"), null,
            SigningRefusalReason.OperationUnsupported);

        var rows = (await ReadAuditAsync(world)).Where(r => r.Operation == "ResealSecret").ToList();
        Assert.Equal(6, rows.Count);
        Assert.All(rows, r => Assert.Equal(SignerAuditEntity.RefusedOutcome, r.Outcome));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(tampered)), rows[0].DataHash);
        Assert.Equal(nameof(SecretKind.SettingSecret), rows[0].SecretKind);
        Assert.Equal("{\"from\":2}", rows[0].Summary);
        Assert.Null(rows[5].SecretKind);
    }
}
