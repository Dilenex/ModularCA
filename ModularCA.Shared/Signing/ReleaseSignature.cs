using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace ModularCA.Shared.Signing;

/// <summary>
/// The checks behind a release's signed <c>SHA256SUMS</c>: the ML-DSA signature over the file's
/// bytes (pure, empty context, as OpenSSL 3.5's <c>pkeyutl</c> makes it), the fingerprint of the
/// verifying key, and the list itself. Used by <c>--verify-release</c>; the fingerprint is also the
/// one a signed package's trailer names (<see cref="SignedPackage"/>). No key is held here; the
/// caller names the one to verify with.
/// </summary>
public static class ReleaseSignature
{
    /// <summary>Whether <paramref name="signature"/> is the key's ML-DSA signature over <paramref name="message"/>; never throws for a bad one.</summary>
    /// <param name="publicKey">The verifying key.</param>
    /// <param name="message">The signed bytes.</param>
    /// <param name="signature">The signature.</param>
    public static bool Verify(MLDsaPublicKeyParameters publicKey, byte[] message, byte[] signature)
    {
        try
        {
            var verifier = new MLDsaSigner(publicKey.Parameters, deterministic: false);
            verifier.Init(false, publicKey);
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>The SHA-256 of a public key's DER SubjectPublicKeyInfo, in lowercase hex.</summary>
    /// <param name="publicKey">The key.</param>
    public static string Fingerprint(AsymmetricKeyParameter publicKey)
        => Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(publicKey).GetDerEncoded()));

    /// <summary>
    /// The entries of a <c>SHA256SUMS</c> file: file name (a leading <c>*</c>, binary mode, dropped)
    /// to the hash it lists. Lines that are not "hash name" are skipped.
    /// </summary>
    /// <param name="sums">The file's bytes, UTF-8.</param>
    /// <exception cref="ArgumentException">A file name is listed twice.</exception>
    public static IReadOnlyDictionary<string, string> ParseSums(byte[] sums)
        => System.Text.Encoding.UTF8.GetString(sums)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(line => line.Split(' ', 2, StringSplitOptions.TrimEntries))
            .Where(parts => parts.Length == 2)
            .ToDictionary(parts => parts[1].TrimStart('*'), parts => parts[0], StringComparer.Ordinal);
}
