using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Keystore.Adapters;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// Why a seal that rests on the PKCS#8 encoding of the system key rests on nothing a quantum
/// adversary lacks. The encoding holds no randomness of its own: for an RSA and an ECDSA key, as
/// this product encodes them (<see cref="KeyCodec.PrivateKeyInfoOf"/>), it is rebuilt byte for
/// byte from the mathematical private values, which are what computing the private key from the
/// public key yields. A legacy envelope then opens with the rebuilt encoding and nothing else;
/// a version 3 envelope does not.
/// </summary>
public class SystemKeyReconstructionTests
{
    private static byte[] Pkcs8(AsymmetricKeyParameter privateKey) => KeyCodec.PrivateKeyInfoOf(privateKey).GetDerEncoded();

    /// <summary>
    /// Every PKCS#8 encoding the two primes and the public exponent allow: the primes in either
    /// order, and the private exponent as the inverse modulo lcm(p-1, q-1) or modulo
    /// (p-1)(q-1). The CRT values follow from the primes.
    /// </summary>
    private static List<(string How, byte[] Pkcs8)> RsaCandidates(BigInteger prime1, BigInteger prime2, BigInteger e)
    {
        var candidates = new List<(string, byte[])>();
        var n = prime1.Multiply(prime2);
        foreach (var (p, q, order) in new[] { (prime1, prime2, "larger prime first"), (prime2, prime1, "smaller prime first") })
        {
            var pMinus1 = p.Subtract(BigInteger.One);
            var qMinus1 = q.Subtract(BigInteger.One);
            var phi = pMinus1.Multiply(qMinus1);
            var lambda = phi.Divide(pMinus1.Gcd(qMinus1));
            foreach (var (modulus, exponent) in new[] { (lambda, "d = e^-1 mod lcm(p-1, q-1)"), (phi, "d = e^-1 mod (p-1)(q-1)") })
            {
                var d = e.ModInverse(modulus);
                var key = new RsaPrivateCrtKeyParameters(n, e, d, p, q, d.Mod(pMinus1), d.Mod(qMinus1), q.ModInverse(p));
                candidates.Add(($"{order}, {exponent}", Pkcs8(key)));
            }
        }
        return candidates;
    }

    [Theory]
    [InlineData("2048")]
    [InlineData("3072")]
    public void An_rsa_keys_pkcs8_is_rebuilt_from_its_two_primes(string bits)
    {
        var pair = KeyAlgorithmPolicy.GenerateKeyPair("RSA", bits);
        var original = Pkcs8(pair.Private);
        // What the keystore holds and the signer derives from after an unlock is the same bytes.
        Assert.Equal(original, Pkcs8(KeyCodec.PrivateKey(original)));

        // What factoring the modulus yields: two primes, in no order. The exponent is public.
        var held = (RsaPrivateCrtKeyParameters)pair.Private;
        var larger = held.P.CompareTo(held.Q) > 0 ? held.P : held.Q;
        var smaller = held.P.CompareTo(held.Q) > 0 ? held.Q : held.P;
        var e = ((RsaKeyParameters)pair.Public).Exponent;

        var candidates = RsaCandidates(larger, smaller, e);

        // The encoding this product writes is always the same one of the four: no search is needed.
        Assert.Equal("larger prime first, d = e^-1 mod lcm(p-1, q-1)", candidates[0].How);
        Assert.Equal(original, candidates[0].Pkcs8);
        // The four are at most four encodings and at least two: the two exponents coincide for some keys, the two orders never.
        Assert.InRange(candidates.Select(c => Convert.ToHexString(c.Pkcs8)).Distinct().Count(), 2, 4);
        Assert.NotEqual(candidates[0].Pkcs8, candidates[2].Pkcs8);
    }

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    public void An_ecdsa_keys_pkcs8_is_rebuilt_from_its_private_scalar(string curve)
    {
        var pair = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", curve);
        var original = Pkcs8(pair.Private);
        Assert.Equal(original, Pkcs8(KeyCodec.PrivateKey(original)));

        // The curve is in the certificate; the scalar is what the discrete logarithm of the public point is.
        var x962 = X962Parameters.GetInstance(KeyCodec.SubjectPublicKeyInfoOf(pair.Public).Algorithm.Parameters);
        Assert.True(x962.IsNamedCurve);
        var curveOid = DerObjectIdentifier.GetInstance(x962.Parameters);
        var d = ((ECPrivateKeyParameters)pair.Private).D;

        // A private key object made from the scalar and the curve alone encodes to the same bytes.
        Assert.Equal(original, Pkcs8(new ECPrivateKeyParameters("ECDSA", d, curveOid)));

        // The same from the structure, with and without its two optional fields: one of the four is the original.
        var domain = ECNamedCurveTable.GetByOid(curveOid);
        var publicPoint = new DerBitString(domain.G.Multiply(d).Normalize().GetEncoded(false));
        var variants = new List<(bool WithPublicKey, bool WithParameters, byte[] Pkcs8)>();
        foreach (var withPublicKey in new[] { true, false })
        {
            foreach (var withParameters in new[] { true, false })
            {
                var structure = new ECPrivateKeyStructure(domain.N.BitLength, d, withPublicKey ? publicPoint : null, withParameters ? x962 : null);
                variants.Add((withPublicKey, withParameters,
                    new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, x962), structure).GetDerEncoded()));
            }
        }
        Assert.Equal(4, variants.Select(v => Convert.ToHexString(v.Pkcs8)).Distinct().Count());
        var match = Assert.Single(variants, v => v.Pkcs8.AsSpan().SequenceEqual(original));
        Assert.Equal((true, true), (match.WithPublicKey, match.WithParameters));
    }

    /// <summary>
    /// The one classical key this does not hold for as it stands. An Ed25519 key's PKCS#8
    /// encoding carries its 32-byte seed, and the private scalar, which is what the discrete
    /// logarithm of the public key yields, is a SHA-512 output of that seed: the scalar does
    /// not give the seed back. The current seal does not lean on this.
    /// </summary>
    [Fact]
    public void An_ed25519_keys_pkcs8_holds_its_seed_and_not_its_private_scalar()
    {
        var pair = KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", "");
        var original = Pkcs8(pair.Private);
        var seed = ((Ed25519PrivateKeyParameters)pair.Private).GetEncoded();

        var scalar = SHA512.HashData(seed)[..32];
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;

        Assert.True(original.AsSpan().IndexOf(seed) >= 0);
        Assert.True(original.AsSpan().IndexOf(scalar) < 0);
    }

    /// <summary>
    /// The whole of it, for a system key of each kind: a secret sealed the legacy way opens
    /// with the encoding rebuilt from the private values, with no keystore, no passphrase and
    /// no signer. The same secret under the current seal does not.
    /// </summary>
    [Theory]
    [InlineData("ca-rsa")]
    [InlineData("ca-ec")]
    public async Task A_legacy_envelope_opens_with_the_rebuilt_encoding_and_a_version_3_envelope_does_not(string systemKey)
    {
        var world = SignerTestWorld.Create();
        var key = world[systemKey];
        var keystore = new TestKeystore((key.Certificate, new SoftwarePrivateKeyHandle(KeyCodec.PrivateKey(key.PrivateKeyPkcs8))));
        InProcessSigningService Signer(bool withPassphrase) => new(keystore, world.Scopes, new DatabaseSignerAuditSink(world.Scopes), world.Persistence,
            NullLogger<InProcessSigningService>.Instance, unlocked: true, keyWrapping: withPassphrase ? SignerTestWorld.KeyWrapping : null);
        var secret = RandomNumberGenerator.GetBytes(48);
        var context = new SigningContext("reconstruction-test", SigningPurpose.Configuration, null, null);

        var legacy = await Signer(withPassphrase: false).WrapBoundSecretAsync(SecretKind.SettingSecret, "setting:JWT_Secret", secret, context);
        var current = await Signer(withPassphrase: true).WrapBoundSecretAsync(SecretKind.SettingSecret, "setting:JWT_Secret", secret, context);
        Assert.Equal(WrappedSecretEnvelope.Version2, legacy[4]);
        Assert.Equal(WrappedSecretEnvelope.Version3, current[4]);

        // The adversary's side: the certificate, and the private values computed from its public key.
        byte[] rebuilt;
        var held = KeyCodec.PrivateKey(key.PrivateKeyPkcs8);
        if (held is RsaPrivateCrtKeyParameters rsa)
        {
            var larger = rsa.P.CompareTo(rsa.Q) > 0 ? rsa.P : rsa.Q;
            var smaller = rsa.P.CompareTo(rsa.Q) > 0 ? rsa.Q : rsa.P;
            rebuilt = RsaCandidates(larger, smaller, rsa.PublicExponent)[0].Pkcs8;
        }
        else
        {
            var curveOid = DerObjectIdentifier.GetInstance(
                X962Parameters.GetInstance(KeyCodec.SubjectPublicKeyInfoOf(key.PublicKey).Algorithm.Parameters).Parameters);
            rebuilt = Pkcs8(new ECPrivateKeyParameters("ECDSA", ((ECPrivateKeyParameters)held).D, curveOid));
        }

        Assert.Equal(secret, LegacySealedSecret.Open(legacy, rebuilt));
        Assert.ThrowsAny<CryptographicException>(() => LegacySealedSecret.Open(current, rebuilt));
    }
}
