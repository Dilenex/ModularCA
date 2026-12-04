using System.Collections.Concurrent;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace ModularCA.Tests.PostQuantum.Composite;

/// <summary>
/// The composite keys the tests share: one per algorithm for the whole test run. RSA key
/// generation is slow, so one RSA key is generated per modulus size and every composite key of
/// that size is assembled around it, from serialized parts. That sharing is for test speed
/// only; RFC 10073 forbids a component key in more than one composite key.
/// </summary>
internal static class CompositeTestKeys
{
    private static readonly Lazy<AsymmetricCipherKeyPair> Rsa2048 = new(() => GenerateRsa(2048));
    private static readonly Lazy<AsymmetricCipherKeyPair> Rsa3072 = new(() => GenerateRsa(3072));
    private static readonly Lazy<AsymmetricCipherKeyPair> Rsa4096 = new(() => GenerateRsa(4096));

    private static readonly ConcurrentDictionary<string, Lazy<CompositeMlDsaPrivateKey>> Keys = new();

    /// <summary>The names of the algorithms the library supports, as theory data.</summary>
    public static IEnumerable<object[]> SupportedNames =>
        CompositeMlDsaAlgorithm.All.Where(algorithm => algorithm.IsSupported).Select(algorithm => new object[] { algorithm.Name });

    /// <summary>Returns the shared composite private key of the named algorithm.</summary>
    public static CompositeMlDsaPrivateKey For(string algorithmName)
        => Keys.GetOrAdd(algorithmName, name => new Lazy<CompositeMlDsaPrivateKey>(() => Create(name))).Value;

    /// <summary>Returns the shared RSA key pair of the given modulus size.</summary>
    public static AsymmetricCipherKeyPair Rsa(int bits) => bits switch
    {
        2048 => Rsa2048.Value,
        3072 => Rsa3072.Value,
        4096 => Rsa4096.Value,
        _ => throw new ArgumentOutOfRangeException(nameof(bits)),
    };

    /// <summary>Serializes an RSA private key as a DER <c>RSAPrivateKey</c>.</summary>
    public static byte[] EncodeRsaPrivateKey(AsymmetricKeyParameter privateKey)
    {
        var rsa = (RsaPrivateCrtKeyParameters)privateKey;
        return new RsaPrivateKeyStructure(rsa.Modulus, rsa.PublicExponent, rsa.Exponent, rsa.P, rsa.Q, rsa.DP, rsa.DQ, rsa.QInv)
            .GetEncoded(Asn1Encodable.Der);
    }

    private static CompositeMlDsaPrivateKey Create(string algorithmName)
    {
        CompositeMlDsaAlgorithm algorithm = CompositeMlDsaAlgorithm.FindByName(algorithmName)
            ?? throw new ArgumentException($"Unknown algorithm {algorithmName}.");

        if (algorithm.RsaModulusBits == 0)
            return CompositeMlDsaPrivateKey.Generate(algorithm);

        byte[] seed = new byte[32];
        new SecureRandom().NextBytes(seed);
        byte[] encoded = [.. seed, .. EncodeRsaPrivateKey(Rsa(algorithm.RsaModulusBits).Private)];

        if (!CompositeMlDsaPrivateKey.TryDecode(algorithm, encoded, out CompositeMlDsaPrivateKey? privateKey))
            throw new InvalidOperationException($"The assembled {algorithmName} key did not decode.");
        return privateKey;
    }

    private static AsymmetricCipherKeyPair GenerateRsa(int bits)
    {
        var generator = new RsaKeyPairGenerator();
        generator.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(65537), new SecureRandom(), bits, 100));
        return generator.GenerateKeyPair();
    }
}
