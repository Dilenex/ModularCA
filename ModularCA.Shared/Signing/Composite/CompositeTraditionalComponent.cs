using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace ModularCA.Shared.Signing.Composite;

/// <summary>
/// The traditional half of a Composite ML-DSA algorithm: key generation, the key and signature
/// encodings of RFC 10073 §4, and signing and verifying with the scheme the algorithm names.
/// </summary>
internal static class CompositeTraditionalComponent
{
    private const int RsaPublicExponent = 65537;
    private const int RsaPrimeCertainty = 100;
    private const int Ed25519KeyLength = 32;
    private const int Ed25519SignatureLength = 64;
    private const int Ed448KeyLength = 57;
    private const int Ed448SignatureLength = 114;
    private const byte UncompressedPointMarker = 0x04;

    /// <summary>Generates a fresh traditional key pair for the algorithm (RFC 10073 §3.1).</summary>
    internal static AsymmetricCipherKeyPair GenerateKeyPair(CompositeMlDsaAlgorithm algorithm, SecureRandom random)
    {
        switch (algorithm.TraditionalKind)
        {
            case CompositeTraditionalKind.RsaPss:
            case CompositeTraditionalKind.RsaPkcs1:
                var rsaGenerator = new RsaKeyPairGenerator();
                rsaGenerator.Init(new RsaKeyGenerationParameters(
                    BigInteger.ValueOf(RsaPublicExponent), random, algorithm.RsaModulusBits, RsaPrimeCertainty));
                return rsaGenerator.GenerateKeyPair();

            case CompositeTraditionalKind.Ecdsa:
                var ecGenerator = new ECKeyPairGenerator();
                ecGenerator.Init(new ECKeyGenerationParameters(GetDomainParameters(algorithm.Curve), random));
                return ecGenerator.GenerateKeyPair();

            case CompositeTraditionalKind.Ed25519:
                var ed25519Generator = new Ed25519KeyPairGenerator();
                ed25519Generator.Init(new Ed25519KeyGenerationParameters(random));
                return ed25519Generator.GenerateKeyPair();

            case CompositeTraditionalKind.Ed448:
                var ed448Generator = new Ed448KeyPairGenerator();
                ed448Generator.Init(new Ed448KeyGenerationParameters(random));
                return ed448Generator.GenerateKeyPair();

            default:
                throw new InvalidOperationException("Unknown traditional algorithm.");
        }
    }

    /// <summary>Returns the public key that belongs to a traditional private key.</summary>
    internal static AsymmetricKeyParameter DerivePublicKey(CompositeMlDsaAlgorithm algorithm, AsymmetricKeyParameter privateKey)
    {
        switch (algorithm.TraditionalKind)
        {
            case CompositeTraditionalKind.RsaPss:
            case CompositeTraditionalKind.RsaPkcs1:
                var rsaKey = (RsaPrivateCrtKeyParameters)privateKey;
                return new RsaKeyParameters(false, rsaKey.Modulus, rsaKey.PublicExponent);

            case CompositeTraditionalKind.Ecdsa:
                var ecKey = (ECPrivateKeyParameters)privateKey;
                Org.BouncyCastle.Math.EC.ECPoint point = new FixedPointCombMultiplier().Multiply(ecKey.Parameters.G, ecKey.D);
                return new ECPublicKeyParameters("ECDSA", point, ecKey.Parameters);

            case CompositeTraditionalKind.Ed25519:
                return ((Ed25519PrivateKeyParameters)privateKey).GeneratePublicKey();

            case CompositeTraditionalKind.Ed448:
                return ((Ed448PrivateKeyParameters)privateKey).GeneratePublicKey();

            default:
                throw new InvalidOperationException("Unknown traditional algorithm.");
        }
    }

    /// <summary>
    /// Encodes a traditional public key (RFC 10073 §4): DER <c>RSAPublicKey</c>, an uncompressed
    /// X9.62 point, or the raw RFC 8032 key.
    /// </summary>
    internal static byte[] EncodePublicKey(CompositeMlDsaAlgorithm algorithm, AsymmetricKeyParameter publicKey)
    {
        switch (algorithm.TraditionalKind)
        {
            case CompositeTraditionalKind.RsaPss:
            case CompositeTraditionalKind.RsaPkcs1:
                var rsaKey = (RsaKeyParameters)publicKey;
                return new RsaPublicKeyStructure(rsaKey.Modulus, rsaKey.Exponent).GetEncoded(Asn1Encodable.Der);

            case CompositeTraditionalKind.Ecdsa:
                return ((ECPublicKeyParameters)publicKey).Q.GetEncoded(false);

            case CompositeTraditionalKind.Ed25519:
                return ((Ed25519PublicKeyParameters)publicKey).GetEncoded();

            case CompositeTraditionalKind.Ed448:
                return ((Ed448PublicKeyParameters)publicKey).GetEncoded();

            default:
                throw new InvalidOperationException("Unknown traditional algorithm.");
        }
    }

    /// <summary>
    /// Decodes a traditional public key. Returns null when the bytes are not exactly the encoding
    /// the algorithm requires: wrong length, not DER, trailing bytes, the wrong modulus size or a
    /// point that is not on the algorithm's curve.
    /// </summary>
    internal static AsymmetricKeyParameter? DecodePublicKey(CompositeMlDsaAlgorithm algorithm, byte[] encoded)
    {
        try
        {
            switch (algorithm.TraditionalKind)
            {
                case CompositeTraditionalKind.RsaPss:
                case CompositeTraditionalKind.RsaPkcs1:
                    var structure = RsaPublicKeyStructure.GetInstance(Asn1Object.FromByteArray(encoded));
                    if (!CryptographicOperations.FixedTimeEquals(structure.GetEncoded(Asn1Encodable.Der), encoded))
                        return null;
                    if (structure.Modulus.BitLength != algorithm.RsaModulusBits)
                        return null;
                    if (!IsUsableRsaPublicExponent(structure.PublicExponent))
                        return null;
                    return new RsaKeyParameters(false, structure.Modulus, structure.PublicExponent);

                case CompositeTraditionalKind.Ecdsa:
                    if (encoded.Length != 1 + 2 * GetCurveFieldLength(algorithm.Curve))
                        return null;
                    if (encoded[0] != UncompressedPointMarker)
                        return null;
                    ECNamedDomainParameters domain = GetDomainParameters(algorithm.Curve);
                    return new ECPublicKeyParameters("ECDSA", domain.Curve.DecodePoint(encoded), domain);

                case CompositeTraditionalKind.Ed25519:
                    if (encoded.Length != Ed25519KeyLength)
                        return null;
                    return new Ed25519PublicKeyParameters(encoded);

                case CompositeTraditionalKind.Ed448:
                    if (encoded.Length != Ed448KeyLength)
                        return null;
                    return new Ed448PublicKeyParameters(encoded);

                default:
                    return null;
            }
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Encodes a traditional private key (RFC 10073 §4): DER <c>RSAPrivateKey</c>, DER
    /// <c>ECPrivateKey</c> with the named curve and without the public key, or the raw RFC 8032
    /// key. The caller clears the returned array.
    /// </summary>
    internal static byte[] EncodePrivateKey(CompositeMlDsaAlgorithm algorithm, AsymmetricKeyParameter privateKey)
    {
        switch (algorithm.TraditionalKind)
        {
            case CompositeTraditionalKind.RsaPss:
            case CompositeTraditionalKind.RsaPkcs1:
                var rsaKey = (RsaPrivateCrtKeyParameters)privateKey;
                var structure = new RsaPrivateKeyStructure(
                    rsaKey.Modulus, rsaKey.PublicExponent, rsaKey.Exponent,
                    rsaKey.P, rsaKey.Q, rsaKey.DP, rsaKey.DQ, rsaKey.QInv);
                return structure.GetEncoded(Asn1Encodable.Der);

            case CompositeTraditionalKind.Ecdsa:
                return EncodeEcPrivateKey(algorithm.Curve, ((ECPrivateKeyParameters)privateKey).D);

            case CompositeTraditionalKind.Ed25519:
                return ((Ed25519PrivateKeyParameters)privateKey).GetEncoded();

            case CompositeTraditionalKind.Ed448:
                return ((Ed448PrivateKeyParameters)privateKey).GetEncoded();

            default:
                throw new InvalidOperationException("Unknown traditional algorithm.");
        }
    }

    /// <summary>
    /// Decodes a traditional private key. Returns null when the bytes are not exactly the
    /// encoding the algorithm requires: wrong length, not DER, trailing bytes, a version other
    /// than the expected one, the wrong modulus size, the wrong curve or a public key field.
    /// </summary>
    internal static AsymmetricKeyParameter? DecodePrivateKey(CompositeMlDsaAlgorithm algorithm, byte[] encoded)
    {
        try
        {
            switch (algorithm.TraditionalKind)
            {
                case CompositeTraditionalKind.RsaPss:
                case CompositeTraditionalKind.RsaPkcs1:
                    return DecodeRsaPrivateKey(algorithm, encoded);

                case CompositeTraditionalKind.Ecdsa:
                    return DecodeEcPrivateKey(algorithm, encoded);

                case CompositeTraditionalKind.Ed25519:
                    if (encoded.Length != Ed25519KeyLength)
                        return null;
                    return new Ed25519PrivateKeyParameters(encoded);

                case CompositeTraditionalKind.Ed448:
                    if (encoded.Length != Ed448KeyLength)
                        return null;
                    return new Ed448PrivateKeyParameters(encoded);

                default:
                    return null;
            }
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Signs the message representative M' with the traditional scheme, which applies its own
    /// hash to it (RFC 10073 §3.2).
    /// </summary>
    internal static byte[] Sign(CompositeMlDsaAlgorithm algorithm, AsymmetricKeyParameter privateKey, byte[] messageRepresentative)
    {
        ISigner signer = CreateSigner(algorithm);
        signer.Init(true, privateKey);
        signer.BlockUpdate(messageRepresentative, 0, messageRepresentative.Length);
        return signer.GenerateSignature();
    }

    /// <summary>
    /// Verifies a traditional signature over the message representative M'. Returns false for a
    /// signature of the wrong length or encoding, and never throws for a bad signature.
    /// </summary>
    internal static bool Verify(
        CompositeMlDsaAlgorithm algorithm,
        AsymmetricKeyParameter publicKey,
        byte[] messageRepresentative,
        byte[] signature)
    {
        if (!HasValidSignatureEncoding(algorithm, signature))
            return false;

        try
        {
            ISigner signer = CreateSigner(algorithm);
            signer.Init(false, publicKey);
            signer.BlockUpdate(messageRepresentative, 0, messageRepresentative.Length);
            return signer.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// True when the bytes have the shape of the algorithm's traditional signature (RFC 10073
    /// §4): the modulus length for RSA, a DER <c>Ecdsa-Sig-Value</c> with nothing after it for
    /// ECDSA, and the fixed RFC 8032 length for Ed25519 and Ed448.
    /// </summary>
    internal static bool HasValidSignatureEncoding(CompositeMlDsaAlgorithm algorithm, byte[] signature)
    {
        switch (algorithm.TraditionalKind)
        {
            case CompositeTraditionalKind.RsaPss:
            case CompositeTraditionalKind.RsaPkcs1:
                return signature.Length == algorithm.RsaModulusBits / 8;

            case CompositeTraditionalKind.Ecdsa:
                return IsDerEcdsaSignature(signature);

            case CompositeTraditionalKind.Ed25519:
                return signature.Length == Ed25519SignatureLength;

            case CompositeTraditionalKind.Ed448:
                return signature.Length == Ed448SignatureLength;

            default:
                return false;
        }
    }

    private static AsymmetricKeyParameter? DecodeRsaPrivateKey(CompositeMlDsaAlgorithm algorithm, byte[] encoded)
    {
        var structure = RsaPrivateKeyStructure.GetInstance(Asn1Object.FromByteArray(encoded));

        byte[] canonical = structure.GetEncoded(Asn1Encodable.Der);
        bool isCanonical = CryptographicOperations.FixedTimeEquals(canonical, encoded);
        CryptographicOperations.ZeroMemory(canonical);
        if (!isCanonical)
            return null;

        if (structure.Modulus.BitLength != algorithm.RsaModulusBits)
            return null;
        if (!structure.Prime1.Multiply(structure.Prime2).Equals(structure.Modulus))
            return null;
        if (!IsUsableRsaPublicExponent(structure.PublicExponent))
            return null;

        return new RsaPrivateCrtKeyParameters(
            structure.Modulus, structure.PublicExponent, structure.PrivateExponent,
            structure.Prime1, structure.Prime2, structure.Exponent1, structure.Exponent2, structure.Coefficient);
    }

    /// <summary>
    /// True for an odd public exponent of at least 3. An exponent of 1 makes every signature
    /// verify, and an even one is not an RSA key.
    /// </summary>
    private static bool IsUsableRsaPublicExponent(BigInteger exponent)
        => exponent.SignValue > 0 && exponent.TestBit(0) && exponent.CompareTo(BigInteger.Three) >= 0;

    private static AsymmetricKeyParameter? DecodeEcPrivateKey(CompositeMlDsaAlgorithm algorithm, byte[] encoded)
    {
        if (Asn1Object.FromByteArray(encoded) is not Asn1Sequence sequence || sequence.Count != 3)
            return null;
        if (sequence[1].ToAsn1Object() is not Asn1OctetString scalarOctets)
            return null;

        byte[] scalar = scalarOctets.GetOctets();
        if (scalar.Length != GetCurveFieldLength(algorithm.Curve))
            return null;
        var d = new BigInteger(1, scalar);

        // The only accepted encoding is the one this class writes for the same scalar: version 1,
        // the algorithm's named curve and no public key.
        byte[] canonical = EncodeEcPrivateKey(algorithm.Curve, d);
        bool isCanonical = CryptographicOperations.FixedTimeEquals(canonical, encoded);
        CryptographicOperations.ZeroMemory(canonical);
        if (!isCanonical)
            return null;

        return new ECPrivateKeyParameters("ECDSA", d, GetDomainParameters(algorithm.Curve));
    }

    private static byte[] EncodeEcPrivateKey(CompositeCurve curve, BigInteger d)
    {
        byte[] scalar = BigIntegers.AsUnsignedByteArray(GetCurveFieldLength(curve), d);
        try
        {
            var ecPrivateKey = new DerSequence(
                DerInteger.ValueOf(1),
                new DerOctetString(scalar),
                new DerTaggedObject(true, 0, GetCurveOid(curve)));
            return ecPrivateKey.GetEncoded(Asn1Encodable.Der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scalar);
        }
    }

    private static bool IsDerEcdsaSignature(byte[] signature)
    {
        try
        {
            if (Asn1Object.FromByteArray(signature) is not Asn1Sequence sequence || sequence.Count != 2)
                return false;
            if (sequence[0].ToAsn1Object() is not DerInteger || sequence[1].ToAsn1Object() is not DerInteger)
                return false;
            return CryptographicOperations.FixedTimeEquals(sequence.GetEncoded(Asn1Encodable.Der), signature);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static ISigner CreateSigner(CompositeMlDsaAlgorithm algorithm)
    {
        switch (algorithm.TraditionalKind)
        {
            case CompositeTraditionalKind.RsaPss:
                return new PssSigner(
                    new RsaBlindedEngine(),
                    CreateHash(algorithm.TraditionalHash),
                    CreateHash(algorithm.TraditionalHash),
                    algorithm.PssSaltLength);

            case CompositeTraditionalKind.RsaPkcs1:
                return new RsaDigestSigner(CreateHash(algorithm.TraditionalHash), GetHashOid(algorithm.TraditionalHash));

            case CompositeTraditionalKind.Ecdsa:
                return new DsaDigestSigner(new ECDsaSigner(), CreateHash(algorithm.TraditionalHash), StandardDsaEncoding.Instance);

            case CompositeTraditionalKind.Ed25519:
                return new Ed25519Signer();

            case CompositeTraditionalKind.Ed448:
                return new Ed448Signer(Array.Empty<byte>());

            default:
                throw new InvalidOperationException("Unknown traditional algorithm.");
        }
    }

    private static IDigest CreateHash(CompositeTraditionalHash hash) => hash switch
    {
        CompositeTraditionalHash.Sha256 => new Sha256Digest(),
        CompositeTraditionalHash.Sha384 => new Sha384Digest(),
        CompositeTraditionalHash.Sha512 => new Sha512Digest(),
        _ => throw new InvalidOperationException("The traditional algorithm has no separate hash."),
    };

    private static DerObjectIdentifier GetHashOid(CompositeTraditionalHash hash) => hash switch
    {
        CompositeTraditionalHash.Sha256 => NistObjectIdentifiers.IdSha256,
        CompositeTraditionalHash.Sha384 => NistObjectIdentifiers.IdSha384,
        CompositeTraditionalHash.Sha512 => NistObjectIdentifiers.IdSha512,
        _ => throw new InvalidOperationException("The traditional algorithm has no separate hash."),
    };

    private static DerObjectIdentifier GetCurveOid(CompositeCurve curve) => curve switch
    {
        CompositeCurve.Secp256r1 => SecObjectIdentifiers.SecP256r1,
        CompositeCurve.Secp384r1 => SecObjectIdentifiers.SecP384r1,
        CompositeCurve.Secp521r1 => SecObjectIdentifiers.SecP521r1,
        CompositeCurve.BrainpoolP256r1 => TeleTrusTObjectIdentifiers.BrainpoolP256R1,
        CompositeCurve.BrainpoolP384r1 => TeleTrusTObjectIdentifiers.BrainpoolP384R1,
        _ => throw new InvalidOperationException("The traditional algorithm has no curve."),
    };

    /// <summary>The length in bytes of a field element, which is also the length of a private scalar.</summary>
    private static int GetCurveFieldLength(CompositeCurve curve) => curve switch
    {
        CompositeCurve.Secp256r1 => 32,
        CompositeCurve.Secp384r1 => 48,
        CompositeCurve.Secp521r1 => 66,
        CompositeCurve.BrainpoolP256r1 => 32,
        CompositeCurve.BrainpoolP384r1 => 48,
        _ => throw new InvalidOperationException("The traditional algorithm has no curve."),
    };

    private static ECNamedDomainParameters GetDomainParameters(CompositeCurve curve)
        => ECNamedDomainParameters.LookupOid(GetCurveOid(curve));
}
