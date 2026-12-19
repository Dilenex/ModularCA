using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using ModularCA.Shared.Signing;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The sealed secrets of the node: the current seal (a version 3
/// <see cref="WrappedSecretEnvelope"/>, whose key needs the keystore's secondary passphrase and
/// the keystore key together, <see cref="SealedSecretKey"/>), the one place an envelope of any
/// version is opened (<see cref="OpenEnvelope"/>), and the re-seal that moves a legacy envelope
/// onto the current seal without the secret leaving the signer (<see cref="ResealSecretAsync"/>).
/// </summary>
/// <remarks>
/// An envelope is opened the one way its version byte names: the legacy derivation for
/// versions 1 and 2, the passphrase derivation for version 3. Neither is tried for the other.
/// </remarks>
public sealed partial class InProcessSigningService
{
    private int _legacySealNoted;

    /// <summary>
    /// The kinds a re-seal reaches: the three the node keeps in its database. A backup's
    /// configuration secrets are in an archive, which nothing rewrites, and the other kinds are
    /// kept nowhere yet.
    /// </summary>
    private static readonly IReadOnlySet<SecretKind> ResealKinds =
        new HashSet<SecretKind> { SecretKind.CmpSharedSecret, SecretKind.SettingSecret, SecretKind.AcmeEabKey };

    /// <inheritdoc />
    /// <remarks>
    /// The envelope is read and the context judged (<see cref="JudgeReseal"/>) before anything
    /// is opened. A version 3 envelope answers that it is current and is returned as it came. A
    /// legacy one is opened under the key it names, sealed again under the passphrase and the
    /// key the signer designates now, and the new envelope is opened and compared with the
    /// secret before it is returned; one that does not open to the same bytes is dropped. The
    /// secret is zeroed and never leaves this method. The audit row carries the hash of the
    /// envelope offered, its kind and key id, and a summary with both versions and, for a
    /// re-seal, the key id and the hash of the envelope returned; a signer that runs
    /// fail-closed and cannot write the row returns nothing.
    /// </remarks>
    public async Task<ResealedSecret> ResealSecretAsync(byte[] wrapped, string? binding, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(wrapped);
        ArgumentNullException.ThrowIfNull(context);

        var dataHash = SHA256.HashData(wrapped);
        if (!WrappedSecretEnvelope.TryRead(wrapped, out var header))
        {
            var malformed = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "The bytes offered are not a wrapped secret this signer recognises.");
            await RecordAsync("ResealSecret", context, null, null, allowed: false, malformed.Message, dataHash, cancellationToken);
            throw malformed;
        }

        Task Record(SigningRefusedException? refused, string summary) => RecordAsync("ResealSecret", context, null, null,
            allowed: refused == null, refused?.Message, dataHash, cancellationToken,
            header.Kind, WrappedSecretEnvelope.KeyIdText(header.KeyId), summary);

        var refusal = JudgeReseal(context, header.Kind) ?? JudgeBinding(header.Kind, binding, bound: binding != null) ?? JudgeBindingMatches(header, binding);
        if (refusal == null && header.Version == WrappedSecretEnvelope.CurrentVersion)
        {
            await Record(null, $"{{\"outcome\":\"AlreadyCurrent\",\"from\":{header.Version}}}");
            return new ResealedSecret(wrapped, Resealed: false);
        }

        byte[]? secret = null;
        byte[]? check = null;
        byte[]? material = null;
        byte[]? blob = null;
        byte[]? keyId = null;
        try
        {
            var passphrase = refusal == null ? KeyWrappingPassphrase() : null;
            if (refusal == null && passphrase == null)
                refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                    "The signer has no keystore secondary passphrase, so it cannot seal a secret under one; the secret stays sealed under the keystore key alone.");
            if (refusal == null)
                (secret, refusal) = OpenEnvelope(header);
            if (refusal == null)
                (keyId, material, refusal) = ResolveWrappingKey(null);
            if (refusal == null)
            {
                blob = Seal(header.Kind, keyId!, material!, passphrase!, secret!, header.Binding);
                SigningRefusedException? unopened = null;
                if (WrappedSecretEnvelope.TryRead(blob, out var sealedHeader) && sealedHeader.Version == WrappedSecretEnvelope.CurrentVersion)
                    (check, unopened) = OpenEnvelope(sealedHeader);
                if (check == null || unopened != null || !CryptographicOperations.FixedTimeEquals(secret, check))
                    refusal = new SigningRefusedException(SigningRefusalReason.IntegrityFailure,
                        $"The new seal of the {header.Kind} did not open to the same secret; nothing was returned and the envelope offered stands.");
            }
        }
        finally
        {
            if (secret != null) CryptographicOperations.ZeroMemory(secret);
            if (check != null) CryptographicOperations.ZeroMemory(check);
            if (material != null) CryptographicOperations.ZeroMemory(material);
        }

        if (refusal != null)
        {
            await Record(refusal, $"{{\"from\":{header.Version}}}");
            throw refusal;
        }

        await Record(null, $"{{\"outcome\":\"Resealed\",\"from\":{header.Version},\"to\":{WrappedSecretEnvelope.CurrentVersion},"
            + $"\"key\":\"{WrappedSecretEnvelope.KeyIdText(keyId!)}\",\"sealed\":\"{Convert.ToHexStringLower(SHA256.HashData(blob!))}\"}}");
        return new ResealedSecret(blob!, Resealed: true);
    }

    /// <summary>
    /// What a re-seal needs of its context: the signer unlocked, a named caller, the one
    /// purpose that permits it, and a kind a re-seal reaches. Like a wrap it is held to no CA
    /// or space, because the sealing key belongs to the signer.
    /// </summary>
    private SigningRefusedException? JudgeReseal(SigningContext context, SecretKind kind)
    {
        if (!_unlocked)
            return new SigningRefusedException(SigningRefusalReason.SignerLocked, "The signer has not unlocked its keystore.");
        if (string.IsNullOrWhiteSpace(context.Caller))
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "A secret is re-sealed for a named caller; a context with no caller re-seals nothing.");
        if (context.Purpose != SigningPurpose.SecretReseal)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A secret is re-sealed only under a {SigningPurpose.SecretReseal} context, not {context.Purpose}.");
        if (!ResealKinds.Contains(kind))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A {kind} is not re-sealed: only the secrets the node keeps in its database are.");
        return null;
    }

    /// <summary>
    /// Whether the binding the caller names is the one the envelope carries; the decryption
    /// authenticates the one in the envelope.
    /// </summary>
    private static SigningRefusedException? JudgeBindingMatches(WrappedSecretHeader header, string? binding)
    {
        if (string.Equals(header.Binding, binding, StringComparison.Ordinal))
            return null;
        return new SigningRefusedException(SigningRefusalReason.IntegrityFailure,
            header.Binding == null ? $"The wrapped {header.Kind} is not bound to any place, and it was asked for as one that is."
            : binding == null ? $"The wrapped {header.Kind} is bound to a place, and it was asked for without naming one."
            : $"The wrapped {header.Kind} was wrapped for another place than the one it was read from.");
    }

    /// <summary>
    /// Opens an envelope the one way its version names, under the key its header names: the
    /// legacy derivation for versions 1 and 2 (<see cref="OpenLegacy"/>), the passphrase
    /// derivation for version 3. A version 3 envelope is refused by a signer that has no
    /// secondary passphrase; it is not tried the legacy way. The caller zeroes the secret.
    /// </summary>
    private (byte[]? Secret, SigningRefusedException? Refusal) OpenEnvelope(WrappedSecretHeader header)
    {
        byte[]? passphrase = null;
        if (!WrappedSecretEnvelope.IsLegacy(header.Version))
        {
            passphrase = KeyWrappingPassphrase();
            if (passphrase == null)
                return (null, new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                    $"The wrapped {header.Kind} is sealed under the keystore's secondary passphrase, which this signer does not have."));
        }

        var (_, material, refusal) = ResolveWrappingKey(header.KeyId);
        if (refusal != null)
            return (null, refusal);
        try
        {
            return (passphrase == null ? OpenLegacy(header, material!) : Open(header, material!, passphrase), null);
        }
        catch (CryptographicException)
        {
            return (null, new SigningRefusedException(SigningRefusalReason.IntegrityFailure,
                $"The wrapped {header.Kind} does not authenticate under the key {WrappedSecretEnvelope.KeyIdText(header.KeyId)} its header names."));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material!);
        }
    }

    /// <summary>
    /// The current seal, a version 3 envelope: the key is derived from the secondary passphrase
    /// and the keystore key's PKCS#8 encoding together (<see cref="SealedSecretKey.Derive"/>)
    /// with a fresh 32-byte salt, and the secret is encrypted with AES-256-GCM under a fresh
    /// nonce with the envelope's header as associated data. The derived key is zeroed before
    /// the blob is returned.
    /// </summary>
    private static byte[] Seal(SecretKind kind, byte[] keyId, byte[] material, byte[] passphrase, byte[] secret, string? binding)
    {
        var salt = RandomNumberGenerator.GetBytes(WrappedSecretEnvelope.SaltLength);
        var nonce = RandomNumberGenerator.GetBytes(WrappedSecretEnvelope.NonceLength);
        var aad = WrappedSecretEnvelope.SealedAssociatedData(kind, keyId, binding);
        var key = SealedSecretKey.Derive(passphrase, material, salt, aad);
        try
        {
            var ciphertext = new byte[secret.Length];
            var tag = new byte[WrappedSecretEnvelope.TagLength];
            using var gcm = new AesGcm(key, WrappedSecretEnvelope.TagLength);
            gcm.Encrypt(nonce, secret, ciphertext, tag, aad);
            return WrappedSecretEnvelope.BuildSealed(kind, keyId, binding, salt, nonce, ciphertext, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Opens a version 3 envelope: re-derives its key from the passphrase, the keystore key and
    /// the envelope's own salt and header, and decrypts. Throws
    /// <see cref="CryptographicException"/> when the blob does not authenticate.
    /// </summary>
    private static byte[] Open(WrappedSecretHeader header, byte[] material, byte[] passphrase)
    {
        var key = SealedSecretKey.Derive(passphrase, material, header.Salt, header.AssociatedData);
        try
        {
            var secret = new byte[header.Ciphertext.Length];
            using var gcm = new AesGcm(key, WrappedSecretEnvelope.TagLength);
            gcm.Decrypt(header.Nonce, header.Ciphertext, header.Tag, secret, header.AssociatedData);
            return secret;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Says once, in the log, that this signer seals the legacy way because it has no secondary passphrase.</summary>
    private void NoteLegacySeal()
    {
        if (Interlocked.Exchange(ref _legacySealNoted, 1) == 0)
            _logger.LogWarning("Signer: this signer has no keystore secondary passphrase, so the secrets it seals rest on the system key alone "
                + "(envelope versions 1 and 2): whoever can compute that key from its certificate can open them.");
    }
}
