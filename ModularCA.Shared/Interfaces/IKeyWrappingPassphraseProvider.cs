namespace ModularCA.Shared.Interfaces;

/// <summary>
/// Provides the secondary passphrase the wrap of a stored private key is derived from by HKDF,
/// whatever the type of the wrapping CA key.
/// </summary>
public interface IKeyWrappingPassphraseProvider
{
    /// <summary>
    /// Returns the secondary passphrase bytes used as IKM for HKDF key wrapping.
    /// </summary>
    byte[] GetPassphrase();
}
