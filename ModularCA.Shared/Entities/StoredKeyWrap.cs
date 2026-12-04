namespace ModularCA.Shared.Entities;

/// <summary>
/// The values of <see cref="CertificateEntity.PrivateKeyWrap"/> and
/// <see cref="CertRequestEntity.PrivateKeyWrap"/>: how the AES key in
/// <c>EncryptedAesForPrivateKey</c> is wrapped. The column is what a reader goes by; nothing is
/// inferred from the length of the blob, and a wrap that does not open as the column says is
/// never tried another way.
/// </summary>
/// <remarks>
/// Null is a row written before the column existed (0.4.6 and earlier). Those builds chose the
/// wrap from the type of the wrapping CA key: RSA-OAEP under an RSA key, the passphrase-derived
/// wrap under any other. A null row is read by that same rule until the start-time re-wrap
/// (<c>StoredKeyRewrap</c>) has moved it to <see cref="Passphrase"/>.
/// </remarks>
public static class StoredKeyWrap
{
    /// <summary>
    /// AES-256-GCM under a key derived by HKDF-SHA256 from the <c>ca-certs</c> keystore's
    /// secondary passphrase, a random salt in the blob, and the wrapping CA's public key as
    /// info, whatever the type of that key. The only wrap this version writes.
    /// </summary>
    public const string Passphrase = "Passphrase";

    /// <summary>The longest value the column holds.</summary>
    public const int MaxLength = 16;
}
