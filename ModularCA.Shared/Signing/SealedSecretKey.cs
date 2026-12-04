using System.Buffers.Binary;
using System.Security.Cryptography;

namespace ModularCA.Shared.Signing;

/// <summary>
/// The key a version 3 <see cref="WrappedSecretEnvelope"/> is sealed under. It is derived from
/// two inputs and cannot be derived from either alone: the secondary passphrase of the
/// keystore, which is in no database and no certificate, and the PKCS#8 encoding of the
/// keystore key the envelope names, which is in the keystore only.
/// </summary>
/// <remarks>
/// <para>
/// The construction, byte for byte:
/// <code>
/// ikm  = u32be(len(passphrase)) | passphrase | u32be(len(pkcs8)) | pkcs8
/// salt = the envelope's 32 random bytes
/// info = "ModularCA.SecretSeal.v3" (23 bytes, ASCII) | associated data
/// key  = HKDF-SHA256(ikm, salt, info), 32 bytes
/// </code>
/// where <c>passphrase</c> is the UTF-8 secondary passphrase of <c>ca-certs.keystore</c>,
/// <c>pkcs8</c> is the DER PrivateKeyInfo of the keystore key whose SubjectPublicKeyInfo digest
/// is the envelope's key id, and the associated data is the envelope's own, exactly as
/// <see cref="WrappedSecretEnvelope.SealedAssociatedData"/> lays it out:
/// <c>"MCAW" | 3 | kind | key id (32) | u16be(len(binding)) | binding</c>. So the key is bound
/// to the envelope version, the secret's kind, the keystore key and the place the secret is
/// kept, and two envelopes never share one. The secret is then encrypted with AES-256-GCM under
/// a 12-byte random nonce, with a 16-byte tag and the same associated data.
/// </para>
/// <para>
/// Each input is written with its length, so no two pairs of inputs give the same input key
/// material. The passphrase is what a quantum adversary lacks: it can compute a classical
/// private key from the certificate in the database, and so the PKCS#8 encoding, and still
/// cannot derive this key. The PKCS#8 encoding is what whoever holds the passphrase alone
/// lacks. The legacy derivation (versions 1 and 2) used the PKCS#8 encoding only.
/// </para>
/// </remarks>
public static class SealedSecretKey
{
    /// <summary>The label that begins the HKDF <c>info</c>.</summary>
    public static readonly byte[] Label = "ModularCA.SecretSeal.v3"u8.ToArray();

    /// <summary>The length of the derived key: AES-256.</summary>
    public const int KeyLength = 32;

    /// <summary>
    /// Derives the key as the type's remarks lay out. The caller zeroes the result, and owns
    /// <paramref name="passphrase"/> and <paramref name="pkcs8"/>; the input key material built
    /// here is zeroed before this returns.
    /// </summary>
    /// <param name="passphrase">The keystore's secondary passphrase, UTF-8. Not empty.</param>
    /// <param name="pkcs8">The DER PKCS#8 encoding of the keystore key the envelope names. Not empty.</param>
    /// <param name="salt">The envelope's salt.</param>
    /// <param name="associatedData">The envelope's associated data.</param>
    public static byte[] Derive(ReadOnlySpan<byte> passphrase, ReadOnlySpan<byte> pkcs8, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> associatedData)
    {
        if (passphrase.IsEmpty) throw new ArgumentException("A sealing key is not derived without the passphrase.", nameof(passphrase));
        if (pkcs8.IsEmpty) throw new ArgumentException("A sealing key is not derived without the keystore key.", nameof(pkcs8));
        if (salt.Length != WrappedSecretEnvelope.SaltLength)
            throw new ArgumentException($"A salt is {WrappedSecretEnvelope.SaltLength} bytes.", nameof(salt));

        var ikm = new byte[4 + passphrase.Length + 4 + pkcs8.Length];
        var info = new byte[Label.Length + associatedData.Length];
        try
        {
            BinaryPrimitives.WriteUInt32BigEndian(ikm, (uint)passphrase.Length);
            passphrase.CopyTo(ikm.AsSpan(4));
            BinaryPrimitives.WriteUInt32BigEndian(ikm.AsSpan(4 + passphrase.Length), (uint)pkcs8.Length);
            pkcs8.CopyTo(ikm.AsSpan(8 + passphrase.Length));

            Label.CopyTo(info, 0);
            associatedData.CopyTo(info.AsSpan(Label.Length));

            var key = new byte[KeyLength];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, key, salt, info);
            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ikm);
        }
    }
}
