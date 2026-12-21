using System.Security.Cryptography;
using System.Text;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Signing;

/// <summary>
/// The fingerprint a public key is matched on, whatever encoding carried it: 32 bytes, SHA-256 of
/// a canonical form. Stored on each certificate row
/// (<see cref="Entities.CertificateEntity.SubjectPublicKeySha256"/>), and the components of a
/// composite key in <see cref="Entities.CertificateKeyComponentEntity"/>.
/// </summary>
/// <remarks>
/// <para>
/// An RSA key is its modulus alone: two keys with one modulus share their factors, so a modulus
/// compromised under one exponent is compromised under every exponent. An EC key is its curve
/// order and its uncompressed point, so a compressed point or explicit curve parameters give the
/// same fingerprint. A composite ML-DSA key is its algorithm and its two components' fingerprints;
/// each component is fingerprinted as a key of its own (<see cref="ComponentsOf"/>). Any other key
/// is its re-encoded SubjectPublicKeyInfo, which for ML-DSA, SLH-DSA, ML-KEM, Ed25519 and Ed448 is
/// the algorithm and the raw key bytes, with nothing optional.
/// </para>
/// <para>
/// <see cref="Unreadable"/> (32 zero bytes, which no SHA-256 output is expected to be) marks a row
/// whose certificate could not be read, so it is not read again at every check; such a row has no
/// key to compare.
/// </para>
/// </remarks>
public static class KeyFingerprint
{
    /// <summary>The length of a fingerprint, in bytes.</summary>
    public const int Length = 32;

    /// <summary>The stored value of a row whose certificate could not be read: 32 zero bytes.</summary>
    public static byte[] Unreadable => new byte[Length];

    /// <summary>Whether <paramref name="stored"/> is <see cref="Unreadable"/>.</summary>
    public static bool IsUnreadable(byte[]? stored) => stored is { Length: Length } && stored.All(b => b == 0);

    /// <summary>The fingerprint of <paramref name="key"/>.</summary>
    /// <param name="key">A public key.</param>
    public static byte[] Of(AsymmetricKeyParameter key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] canonical = key switch
        {
            RsaKeyParameters rsa => Framed("RSA", rsa.Modulus.ToByteArrayUnsigned()),
            ECPublicKeyParameters ec => Framed("EC", ec.Parameters.N.ToByteArrayUnsigned(), ec.Q.Normalize().GetEncoded(false)),
            CompositeMlDsaPublicKey composite => Framed("COMPOSITE", Encoding.ASCII.GetBytes(composite.Algorithm.Oid),
                Of(composite.MlDsaKey), Of(composite.TraditionalKey)),
            _ => Framed("SPKI", KeyCodec.SubjectPublicKeyInfoOf(key).GetDerEncoded()),
        };
        return SHA256.HashData(canonical);
    }

    /// <summary>The fingerprints of the components of a composite key; empty for any other key.</summary>
    /// <param name="key">A public key.</param>
    public static IReadOnlyList<byte[]> ComponentsOf(AsymmetricKeyParameter key)
        => key is CompositeMlDsaPublicKey composite ? [Of(composite.MlDsaKey), Of(composite.TraditionalKey)] : [];

    /// <summary>
    /// The fingerprint and component fingerprints of a stored certificate's key: from
    /// <paramref name="raw"/> when it has bytes, else from <paramref name="pem"/>. Null when there
    /// is no certificate to read; throws when there is one and it cannot be read.
    /// </summary>
    /// <param name="raw">The certificate's DER, or null.</param>
    /// <param name="pem">The certificate's PEM, or null.</param>
    public static (byte[] Key, IReadOnlyList<byte[]> Components)? OfStored(byte[]? raw, string? pem)
    {
        X509Certificate? certificate = raw is { Length: > 0 }
            ? new X509CertificateParser().ReadCertificate(raw)
            : !string.IsNullOrWhiteSpace(pem) ? new X509CertificateParser().ReadCertificate(Encoding.ASCII.GetBytes(pem)) : null;
        if (certificate == null)
            return null;
        var key = KeyCodec.PublicKeyOf(certificate);
        return (Of(key), ComponentsOf(key));
    }

    /// <summary>As <see cref="OfStored"/>, with null for a certificate that cannot be read too.</summary>
    public static (byte[] Key, IReadOnlyList<byte[]> Components)? TryOfStored(byte[]? raw, string? pem)
    {
        try
        {
            return OfStored(raw, pem);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>The parts, each prefixed with its length, after a label: one byte string no other set of parts gives.</summary>
    private static byte[] Framed(string label, params byte[][] parts)
    {
        using var stream = new MemoryStream();
        var labelBytes = Encoding.ASCII.GetBytes(label);
        stream.Write(BitConverter.GetBytes(labelBytes.Length));
        stream.Write(labelBytes);
        foreach (var part in parts)
        {
            stream.Write(BitConverter.GetBytes(part.Length));
            stream.Write(part);
        }
        return stream.ToArray();
    }
}
