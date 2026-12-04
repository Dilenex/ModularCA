using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace ModularCA.Shared.Signing.Composite;

/// <summary>
/// A Composite ML-DSA private key (RFC 10073 §4.2): an ML-DSA key held as its 32-byte seed and a
/// traditional private key. The two are generated together and are never used on their own or
/// in another composite key. It is a BouncyCastle key parameter, so it travels wherever a
/// private key does; BouncyCastle's own factories and signers do not know it, and
/// <see cref="KeyCodec"/> and <see cref="CompositeMlDsaSigner"/> are used instead.
/// </summary>
public sealed class CompositeMlDsaPrivateKey : AsymmetricKeyParameter
{
    private CompositeMlDsaPrivateKey(
        CompositeMlDsaAlgorithm algorithm,
        MLDsaPrivateKeyParameters mlDsaKey,
        AsymmetricKeyParameter traditionalKey)
        : base(true)
    {
        Algorithm = algorithm;
        MlDsaKey = mlDsaKey;
        TraditionalKey = traditionalKey;
        PublicKey = new CompositeMlDsaPublicKey(
            algorithm,
            mlDsaKey.GetPublicKey(),
            CompositeTraditionalComponent.DerivePublicKey(algorithm, traditionalKey));
    }

    /// <summary>The composite algorithm the key belongs to.</summary>
    public CompositeMlDsaAlgorithm Algorithm { get; }

    /// <summary>The public key that belongs to this private key.</summary>
    public CompositeMlDsaPublicKey PublicKey { get; }

    /// <summary>The ML-DSA component, built from the seed. It is not for use on its own.</summary>
    internal MLDsaPrivateKeyParameters MlDsaKey { get; }

    /// <summary>The traditional component. It is not for use on its own.</summary>
    internal AsymmetricKeyParameter TraditionalKey { get; }

    /// <summary>
    /// Generates a new key pair (RFC 10073 §3.1): a random 32-byte seed expanded into the ML-DSA
    /// key, and a fresh traditional key.
    /// </summary>
    /// <exception cref="NotSupportedException">The algorithm is not supported by this library.</exception>
    public static CompositeMlDsaPrivateKey Generate(CompositeMlDsaAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        if (!algorithm.IsSupported)
            throw new NotSupportedException(algorithm.UnsupportedReason);

        var random = new SecureRandom();
        byte[] seed = new byte[CompositeMlDsaAlgorithm.MlDsaSeedLength];
        random.NextBytes(seed);

        // BouncyCastle keeps this array as the key's seed, so it must not be cleared here.
        MLDsaPrivateKeyParameters mlDsaKey = MLDsaPrivateKeyParameters.FromSeed(CompositeMlDsaComponent.GetParameters(algorithm), seed);
        AsymmetricCipherKeyPair traditionalKeyPair = CompositeTraditionalComponent.GenerateKeyPair(algorithm, random);
        return new CompositeMlDsaPrivateKey(algorithm, mlDsaKey, traditionalKeyPair.Private);
    }

    /// <summary>
    /// Serializes the key as <c>mldsaSeed || tradSK</c> with no length prefixes (RFC 10073 §4.2).
    /// The caller clears the returned array when it is done with it.
    /// </summary>
    public byte[] GetEncoded()
    {
        byte[] seed = MlDsaKey.GetSeed();
        byte[] traditionalPart = CompositeTraditionalComponent.EncodePrivateKey(Algorithm, TraditionalKey);
        try
        {
            byte[] encoded = new byte[seed.Length + traditionalPart.Length];
            Buffer.BlockCopy(seed, 0, encoded, 0, seed.Length);
            Buffer.BlockCopy(traditionalPart, 0, encoded, seed.Length, traditionalPart.Length);
            return encoded;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(traditionalPart);
        }
    }

    /// <summary>
    /// Encodes the key as a DER PKCS#8 <c>OneAsymmetricKey</c> of version 0 (RFC 10073 §5): the
    /// algorithm identifier is the object identifier with the parameters absent, and the octet
    /// string holds the serialized composite key. The caller clears the returned array.
    /// </summary>
    public byte[] GetPkcs8()
    {
        byte[] keyBytes = GetEncoded();
        try
        {
            var oneAsymmetricKey = new DerSequence(
                DerInteger.ValueOf(0),
                new DerSequence(new DerObjectIdentifier(Algorithm.Oid)),
                new DerOctetString(keyBytes));
            return oneAsymmetricKey.GetEncoded(Asn1Encodable.Der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    /// <summary>
    /// Deserializes <c>mldsaSeed || tradSK</c> for the given algorithm, splitting after the
    /// 32-byte seed. Returns false when either part is missing, malformed, of the wrong size or
    /// curve, or followed by extra bytes.
    /// </summary>
    public static bool TryDecode(
        CompositeMlDsaAlgorithm algorithm,
        byte[]? encoded,
        [NotNullWhen(true)] out CompositeMlDsaPrivateKey? privateKey)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        privateKey = null;

        if (!algorithm.IsSupported || encoded is null)
            return false;
        if (encoded.Length <= CompositeMlDsaAlgorithm.MlDsaSeedLength)
            return false;

        byte[] traditionalPart = new byte[encoded.Length - CompositeMlDsaAlgorithm.MlDsaSeedLength];
        try
        {
            Buffer.BlockCopy(encoded, CompositeMlDsaAlgorithm.MlDsaSeedLength, traditionalPart, 0, traditionalPart.Length);

            AsymmetricKeyParameter? traditionalKey = CompositeTraditionalComponent.DecodePrivateKey(algorithm, traditionalPart);
            if (traditionalKey is null)
                return false;

            // BouncyCastle keeps this array as the key's seed, so it must not be cleared here.
            byte[] seed = new byte[CompositeMlDsaAlgorithm.MlDsaSeedLength];
            Buffer.BlockCopy(encoded, 0, seed, 0, seed.Length);
            MLDsaPrivateKeyParameters mlDsaKey = MLDsaPrivateKeyParameters.FromSeed(CompositeMlDsaComponent.GetParameters(algorithm), seed);

            privateKey = new CompositeMlDsaPrivateKey(algorithm, mlDsaKey, traditionalKey);
            return true;
        }
        catch (Exception)
        {
            privateKey = null;
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(traditionalPart);
        }
    }

    /// <summary>
    /// Decodes a DER PKCS#8 <c>OneAsymmetricKey</c> that carries a Composite ML-DSA key. Returns
    /// false when the structure is not DER, is not version 0, has attributes or a public key,
    /// the algorithm identifier has parameters or names another algorithm, or the key inside
    /// does not decode.
    /// </summary>
    public static bool TryDecodePkcs8(
        byte[]? encoded,
        [NotNullWhen(true)] out CompositeMlDsaPrivateKey? privateKey)
    {
        privateKey = null;
        if (encoded is null)
            return false;

        CompositeMlDsaAlgorithm? algorithm;
        byte[] keyBytes;
        try
        {
            if (Asn1Object.FromByteArray(encoded) is not Asn1Sequence oneAsymmetricKey || oneAsymmetricKey.Count != 3)
                return false;
            if (oneAsymmetricKey[0].ToAsn1Object() is not DerInteger version || !version.HasValue(0))
                return false;
            if (oneAsymmetricKey[1].ToAsn1Object() is not Asn1Sequence algorithmIdentifier || algorithmIdentifier.Count != 1)
                return false;
            if (algorithmIdentifier[0].ToAsn1Object() is not DerObjectIdentifier oid)
                return false;
            if (oneAsymmetricKey[2].ToAsn1Object() is not Asn1OctetString octetString)
                return false;

            byte[] canonical = oneAsymmetricKey.GetEncoded(Asn1Encodable.Der);
            bool isCanonical = CryptographicOperations.FixedTimeEquals(canonical, encoded);
            CryptographicOperations.ZeroMemory(canonical);
            if (!isCanonical)
                return false;

            algorithm = CompositeMlDsaAlgorithm.FindByOid(oid.Id);
            keyBytes = octetString.GetOctets();
        }
        catch (Exception)
        {
            return false;
        }

        try
        {
            if (algorithm is null)
                return false;
            return TryDecode(algorithm, keyBytes, out privateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    /// <summary>
    /// True when <paramref name="obj"/> is a Composite ML-DSA private key whose public key equals
    /// this one's. The base class would call any two private keys equal.
    /// </summary>
    public override bool Equals(object? obj)
        => obj is CompositeMlDsaPrivateKey other && PublicKey.Equals(other.PublicKey);

    /// <summary>The hash of the public key, consistent with <see cref="Equals(object)"/>.</summary>
    public override int GetHashCode() => PublicKey.GetHashCode();
}
