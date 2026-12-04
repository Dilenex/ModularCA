using System.Text;
using ModularCA.Shared.Interfaces;

namespace ModularCA.Keystore.Config;

/// <summary>
/// Provides the secondary passphrase of <c>ca-certs.keystore</c>, from the environment variable
/// or keystore.yaml as <see cref="KeystoreYamlLoader.LoadSecondaryPassphrase(string, string)"/>
/// resolves it. The wrap of a stored private key is derived from it by HKDF, whatever the type
/// of the wrapping CA key, and so is the key of a sealed secret, together with the keystore key.
/// </summary>
public class KeystoreKeyWrappingPassphraseProvider : IKeyWrappingPassphraseProvider
{
    private readonly byte[] _passphrase;

    /// <summary>
    /// The provider over <paramref name="yamlPath"/>, or null when the passphrase cannot be
    /// resolved from the environment variable or the file. An install that keeps the passphrase
    /// in the environment variable only has no keystore.yaml, and still has the passphrase.
    /// </summary>
    /// <param name="yamlPath">Path to the keystore.yaml configuration file; it need not exist.</param>
    public static KeystoreKeyWrappingPassphraseProvider? TryCreate(string yamlPath)
    {
        try
        {
            return new KeystoreKeyWrappingPassphraseProvider(yamlPath);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or KeyNotFoundException or UnauthorizedAccessException
            or InvalidCastException or YamlDotNet.Core.YamlException)
        {
            return null;
        }
    }

    /// <summary>
    /// Initializes the provider by loading the secondary passphrase for the ca-certs keystore.
    /// </summary>
    /// <param name="yamlPath">Path to the keystore.yaml configuration file.</param>
    public KeystoreKeyWrappingPassphraseProvider(string yamlPath)
    {
        var passphrase = KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, "ca-certs.keystore");
        _passphrase = Encoding.UTF8.GetBytes(passphrase);
    }

    /// <summary>
    /// Returns the secondary passphrase bytes used as IKM for HKDF key wrapping.
    /// </summary>
    public byte[] GetPassphrase() => _passphrase;
}
