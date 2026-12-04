using System.Security.Cryptography;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.X509;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// Seals and opens a secret the way a build up to 0.4.6 did: a version 1 envelope, or a
/// version 2 one with a binding, whose key is HKDF-SHA256 over the PKCS#8 encoding of the
/// keystore key and nothing else. The product writes such an envelope only where it has no
/// secondary passphrase, so the tests that need one from before write it here, from the format,
/// and <see cref="Open"/> is what somebody who has nothing but that PKCS#8 encoding can do.
/// </summary>
internal static class LegacySealedSecret
{
    /// <summary>The id an envelope names its key by: SHA-256 over the DER SubjectPublicKeyInfo.</summary>
    public static byte[] KeyId(X509Certificate certificate)
        => SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate)).GetDerEncoded());

    /// <summary>Seals <paramref name="secret"/> under the key whose certificate and PKCS#8 encoding are given; version 2 with a binding, version 1 without.</summary>
    public static byte[] Seal(SecretKind kind, X509Certificate keyCertificate, byte[] pkcs8, byte[] secret, string? binding = null)
    {
        var keyId = KeyId(keyCertificate);
        var salt = RandomNumberGenerator.GetBytes(WrappedSecretEnvelope.SaltLength);
        var nonce = RandomNumberGenerator.GetBytes(WrappedSecretEnvelope.NonceLength);
        var aad = binding == null ? WrappedSecretEnvelope.AssociatedData(kind, keyId) : WrappedSecretEnvelope.AssociatedData(kind, keyId, binding);
        var info = binding == null ? WrappedSecretEnvelope.DerivationInfo(kind, keyId) : WrappedSecretEnvelope.DerivationInfo(kind, keyId, binding);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, pkcs8, 32, salt, info);
        var ciphertext = new byte[secret.Length];
        var tag = new byte[WrappedSecretEnvelope.TagLength];
        using var gcm = new AesGcm(key, WrappedSecretEnvelope.TagLength);
        gcm.Encrypt(nonce, secret, ciphertext, tag, aad);
        return binding == null
            ? WrappedSecretEnvelope.Build(kind, keyId, salt, nonce, ciphertext, tag)
            : WrappedSecretEnvelope.Build(kind, keyId, binding, salt, nonce, ciphertext, tag);
    }

    /// <summary>
    /// Opens an envelope with the PKCS#8 encoding alone, by the legacy derivation, whatever
    /// version the envelope says it is. Throws <see cref="CryptographicException"/> when that
    /// does not open it.
    /// </summary>
    public static byte[] Open(byte[] envelope, byte[] pkcs8)
    {
        if (!WrappedSecretEnvelope.TryRead(envelope, out var header))
            throw new CryptographicException("Not an envelope.");
        var info = header.Binding == null
            ? WrappedSecretEnvelope.DerivationInfo(header.Kind, header.KeyId)
            : WrappedSecretEnvelope.DerivationInfo(header.Kind, header.KeyId, header.Binding);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, pkcs8, 32, header.Salt, info);
        var secret = new byte[header.Ciphertext.Length];
        using var gcm = new AesGcm(key, WrappedSecretEnvelope.TagLength);
        gcm.Decrypt(header.Nonce, header.Ciphertext, header.Tag, secret, header.AssociatedData);
        return secret;
    }
}
