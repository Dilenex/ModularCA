using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Utils;

/// <summary>
/// Whether two public keys are the same key, judged from their SubjectPublicKeyInfo.
/// </summary>
/// <remarks>
/// BouncyCastle's <see cref="AsymmetricKeyParameter.Equals(object)"/> is only as good as the
/// key type's own override. RSA and EC keys compare their numbers. Ed25519 and Ed448 keys (and
/// the ML-DSA and SLH-DSA ones) have no override, so the base comparison answers for them, and
/// that compares nothing but whether both are public or both private: an Ed25519 public key
/// "equals" every other public key, an RSA one included. A comparison of keys that may be of
/// any type goes through here.
/// </remarks>
public static class PublicKeyEquality
{
    /// <summary>
    /// True when <paramref name="a"/> and <paramref name="b"/> are the same public key. RSA and
    /// EC keys are compared as BouncyCastle compares them (modulus and exponent; curve and
    /// point, however the curve is written), every other type by its DER-encoded
    /// SubjectPublicKeyInfo: the same algorithm, parameters and key. False when either is null,
    /// is a private key, is of another type than the other, or cannot be encoded.
    /// </summary>
    public static bool Same(AsymmetricKeyParameter? a, AsymmetricKeyParameter? b)
    {
        if (a == null || b == null || a.IsPrivate || b.IsPrivate)
            return false;
        if (ReferenceEquals(a, b))
            return true;
        if (a is RsaKeyParameters && b is RsaKeyParameters)
            return a.Equals(b);
        if (a is ECPublicKeyParameters && b is ECPublicKeyParameters)
            return a.Equals(b);
        if (a.GetType() != b.GetType())
            return false;
        try
        {
            var left = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(a).GetDerEncoded();
            var right = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(b).GetDerEncoded();
            return left.AsSpan().SequenceEqual(right);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException or IOException)
        {
            return false;
        }
    }
}
