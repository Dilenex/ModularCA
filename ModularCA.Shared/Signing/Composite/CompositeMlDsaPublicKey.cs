using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

namespace ModularCA.Shared.Signing.Composite;

/// <summary>
/// A Composite ML-DSA public key (RFC 10073 §4.1): an ML-DSA public key and a traditional public
/// key that are only ever used together, under one algorithm. It is a BouncyCastle key
/// parameter, so it travels wherever a public key does; BouncyCastle's own factories and signers
/// do not know it, and <see cref="KeyCodec"/> and <see cref="CompositeMlDsaSigner"/> are used
/// instead.
/// </summary>
public sealed class CompositeMlDsaPublicKey : AsymmetricKeyParameter
{
    internal CompositeMlDsaPublicKey(
        CompositeMlDsaAlgorithm algorithm,
        MLDsaPublicKeyParameters mlDsaKey,
        AsymmetricKeyParameter traditionalKey)
        : base(false)
    {
        Algorithm = algorithm;
        MlDsaKey = mlDsaKey;
        TraditionalKey = traditionalKey;
    }

    /// <summary>The composite algorithm the key belongs to.</summary>
    public CompositeMlDsaAlgorithm Algorithm { get; }

    /// <summary>The ML-DSA component. It is not for use on its own.</summary>
    internal MLDsaPublicKeyParameters MlDsaKey { get; }

    /// <summary>The traditional component. It is not for use on its own.</summary>
    internal AsymmetricKeyParameter TraditionalKey { get; }

    /// <summary>
    /// Serializes the key as <c>mldsaPK || tradPK</c> with no length prefixes (RFC 10073 §4.1).
    /// </summary>
    public byte[] GetEncoded()
    {
        byte[] mlDsaPart = MlDsaKey.GetEncoded();
        byte[] traditionalPart = CompositeTraditionalComponent.EncodePublicKey(Algorithm, TraditionalKey);

        byte[] encoded = new byte[mlDsaPart.Length + traditionalPart.Length];
        Buffer.BlockCopy(mlDsaPart, 0, encoded, 0, mlDsaPart.Length);
        Buffer.BlockCopy(traditionalPart, 0, encoded, mlDsaPart.Length, traditionalPart.Length);
        return encoded;
    }

    /// <summary>
    /// Encodes the key as a DER <c>SubjectPublicKeyInfo</c> (RFC 10073 §5): the algorithm
    /// identifier is the object identifier with the parameters absent, and the bit string holds
    /// the serialized composite key.
    /// </summary>
    public byte[] GetSubjectPublicKeyInfo()
    {
        var subjectPublicKeyInfo = new DerSequence(
            new DerSequence(new DerObjectIdentifier(Algorithm.Oid)),
            new DerBitString(GetEncoded()));
        return subjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der);
    }

    /// <summary>
    /// Deserializes <c>mldsaPK || tradPK</c> for the given algorithm, splitting on the fixed
    /// ML-DSA public key length. Returns false when either part is missing, malformed, of the
    /// wrong size or curve, or followed by extra bytes.
    /// </summary>
    public static bool TryDecode(
        CompositeMlDsaAlgorithm algorithm,
        byte[]? encoded,
        [NotNullWhen(true)] out CompositeMlDsaPublicKey? publicKey)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        publicKey = null;

        if (!algorithm.IsSupported || encoded is null)
            return false;
        if (encoded.Length <= algorithm.MlDsaPublicKeyLength)
            return false;

        byte[] mlDsaPart = new byte[algorithm.MlDsaPublicKeyLength];
        byte[] traditionalPart = new byte[encoded.Length - algorithm.MlDsaPublicKeyLength];
        Buffer.BlockCopy(encoded, 0, mlDsaPart, 0, mlDsaPart.Length);
        Buffer.BlockCopy(encoded, mlDsaPart.Length, traditionalPart, 0, traditionalPart.Length);

        MLDsaPublicKeyParameters mlDsaKey;
        try
        {
            mlDsaKey = MLDsaPublicKeyParameters.FromEncoding(CompositeMlDsaComponent.GetParameters(algorithm), mlDsaPart);
        }
        catch (Exception)
        {
            return false;
        }

        AsymmetricKeyParameter? traditionalKey = CompositeTraditionalComponent.DecodePublicKey(algorithm, traditionalPart);
        if (traditionalKey is null)
            return false;

        publicKey = new CompositeMlDsaPublicKey(algorithm, mlDsaKey, traditionalKey);
        return true;
    }

    /// <summary>
    /// Decodes a DER <c>SubjectPublicKeyInfo</c> that carries a Composite ML-DSA key. Returns
    /// false when the structure is not DER, the algorithm identifier has parameters or names
    /// another algorithm, the bit string has unused bits, or the key inside does not decode.
    /// </summary>
    public static bool TryDecodeSubjectPublicKeyInfo(
        byte[]? encoded,
        [NotNullWhen(true)] out CompositeMlDsaPublicKey? publicKey)
    {
        publicKey = null;
        if (encoded is null)
            return false;

        CompositeMlDsaAlgorithm? algorithm;
        byte[] keyBytes;
        try
        {
            if (Asn1Object.FromByteArray(encoded) is not Asn1Sequence subjectPublicKeyInfo || subjectPublicKeyInfo.Count != 2)
                return false;
            if (subjectPublicKeyInfo[0].ToAsn1Object() is not Asn1Sequence algorithmIdentifier || algorithmIdentifier.Count != 1)
                return false;
            if (algorithmIdentifier[0].ToAsn1Object() is not DerObjectIdentifier oid)
                return false;
            if (subjectPublicKeyInfo[1].ToAsn1Object() is not DerBitString bitString || bitString.PadBits != 0)
                return false;
            if (!CryptographicOperations.FixedTimeEquals(subjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der), encoded))
                return false;

            algorithm = CompositeMlDsaAlgorithm.FindByOid(oid.Id);
            keyBytes = bitString.GetOctets();
        }
        catch (Exception)
        {
            return false;
        }

        if (algorithm is null)
            return false;
        return TryDecode(algorithm, keyBytes, out publicKey);
    }

    /// <summary>
    /// True when <paramref name="obj"/> is a Composite ML-DSA public key of the same algorithm
    /// with the same serialized key. The base class would call any two public keys equal.
    /// </summary>
    public override bool Equals(object? obj)
    {
        if (obj is not CompositeMlDsaPublicKey other)
            return false;
        if (!ReferenceEquals(Algorithm, other.Algorithm))
            return false;
        return GetEncoded().AsSpan().SequenceEqual(other.GetEncoded());
    }

    /// <summary>A hash of the algorithm and the serialized key, consistent with <see cref="Equals(object)"/>.</summary>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Algorithm.Oid, StringComparer.Ordinal);
        hash.AddBytes(GetEncoded());
        return hash.ToHashCode();
    }
}
