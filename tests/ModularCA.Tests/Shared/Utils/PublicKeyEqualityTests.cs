using ModularCA.Keystore.Services;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// Two public keys are the same key only when they are: <see cref="PublicKeyEquality.Same"/>
/// against BouncyCastle's own <c>Equals</c>, which for the key types with no override of it
/// (Ed25519, Ed448, ML-DSA, SLH-DSA) is true for any two public keys. The keystore loader
/// paired certificates with private keys by that <c>Equals</c>.
/// </summary>
public sealed class PublicKeyEqualityTests
{
    public static TheoryData<string, string> KeyTypes() => new()
    {
        { "RSA", "2048" }, { "ECDSA", "P-256" }, { "ECDSA", "P-384" },
        { "Ed25519", "" }, { "Ed448", "" }, { "ML-DSA-44", "" }, { "SLH-DSA-SHA2-128F", "" },
    };

    private static AsymmetricKeyParameter Reparsed(AsymmetricKeyParameter publicKey)
        => PublicKeyFactory.CreateKey(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey).GetDerEncoded());

    [Theory]
    [MemberData(nameof(KeyTypes))]
    public void A_key_is_the_same_as_itself_parsed_again_and_no_other(string algorithm, string size)
    {
        var key = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size);
        var another = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size);

        Assert.True(PublicKeyEquality.Same(key.Public, key.Public));
        Assert.True(PublicKeyEquality.Same(key.Public, Reparsed(key.Public)));
        Assert.False(PublicKeyEquality.Same(key.Public, another.Public));
        Assert.False(PublicKeyEquality.Same(key.Public, null));
        Assert.False(PublicKeyEquality.Same(null, key.Public));
        // A private key is never "the same public key", its own included.
        Assert.False(PublicKeyEquality.Same(key.Private, key.Private));
        Assert.False(PublicKeyEquality.Same(key.Public, key.Private));

        foreach (var (otherAlgorithm, otherSize) in KeyTypes().Select(row => ((string)row[0], (string)row[1])).Where(o => o != (algorithm, size)))
        {
            // Generating a key of every other type for every row is the slow part; one P-256
            // and one Ed25519 key stand for "another type".
            if (otherAlgorithm is not ("ECDSA" or "Ed25519") || otherSize == "P-384")
                continue;
            Assert.False(PublicKeyEquality.Same(key.Public, KeyAlgorithmPolicy.GenerateKeyPair(otherAlgorithm, otherSize).Public));
        }
    }

    /// <summary>
    /// Why the helper exists: BouncyCastle says two different EdDSA public keys are equal, and
    /// that an EdDSA public key equals an RSA one. Should a BouncyCastle upgrade change this, the
    /// helper stays right and this test says the remark on it is out of date.
    /// </summary>
    [Theory]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    public void BouncyCastle_equals_does_not_tell_eddsa_public_keys_apart_library_limit(string curve)
    {
        var one = KeyAlgorithmPolicy.GenerateKeyPair(curve, "").Public;
        var two = KeyAlgorithmPolicy.GenerateKeyPair(curve, "").Public;
        var rsa = KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048").Public;

#pragma warning disable xUnit2004 // The point is what Equals itself returns.
        Assert.True(one.Equals(two));
        Assert.True(one.Equals(rsa));
#pragma warning restore xUnit2004
        Assert.False(PublicKeyEquality.Same(one, two));
        Assert.False(PublicKeyEquality.Same(one, rsa));
    }

    /// <summary>
    /// The keystore loader pairs each certificate with its own private key whatever the order
    /// of the keys. An EdDSA certificate used to take the first private key in the keystore.
    /// </summary>
    [Theory]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    public void The_keystore_loader_pairs_an_eddsa_certificate_with_its_own_key(string curve)
    {
        var rsa = TestCaMaterial.CreateCa("CN=Pairing RSA");
        var ec = TestCaMaterial.CreateCa("CN=Pairing EC", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"));
        var first = TestCaMaterial.CreateCa($"CN=Pairing {curve} 1", KeyAlgorithmPolicy.GenerateKeyPair(curve, ""));
        var second = TestCaMaterial.CreateCa($"CN=Pairing {curve} 2", KeyAlgorithmPolicy.GenerateKeyPair(curve, ""));
        var keyless = TestCaMaterial.CreateCa($"CN=Pairing {curve} keyless", KeyAlgorithmPolicy.GenerateKeyPair(curve, ""));
        // The keys of the other types first, as a keystore that gained an EdDSA CA later holds them.
        var keys = new[] { rsa, ec, second, first }.Select(m => new KeystoreService.CertKey(m.KeyPair.Private)).ToList();
        var certificates = new List<X509Certificate> { first.Certificate, keyless.Certificate, rsa.Certificate, second.Certificate, ec.Certificate };

        var pairs = KeystoreService.MatchCertsWithKeys(keys, certificates);

        Assert.Equal(4, pairs.Count);
        foreach (var material in new[] { rsa, ec, first, second })
        {
            var pair = Assert.Single(pairs, p => ReferenceEquals(p.Cert, material.Certificate));
            Assert.Same(material.KeyPair.Private, pair.PrivateKey);
        }
        Assert.DoesNotContain(pairs, p => ReferenceEquals(p.Cert, keyless.Certificate));
    }
}
