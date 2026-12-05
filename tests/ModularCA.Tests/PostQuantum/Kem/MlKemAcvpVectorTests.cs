using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

/// <summary>
/// The product's ML-KEM (<see cref="MlKem"/>, and <see cref="KeyCodec"/> for keys that arrive
/// encoded) against the NIST ACVP vectors for FIPS 203: every case of both files.
/// </summary>
public sealed class MlKemAcvpVectorTests
{
    // Each case is named by its tcId, which the files keep unique, so every case is a test of its own.
    public static TheoryData<int> KeyGenerationCases() => [.. AcvpMlKemFile.KeyGeneration.Select(c => c.TcId)];
    public static TheoryData<int> EncapsulationCases() => [.. AcvpMlKemFile.Of("encapsulation").Select(c => c.TcId)];
    public static TheoryData<int> DecapsulationCases() => [.. AcvpMlKemFile.Of("decapsulation").Select(c => c.TcId)];
    public static TheoryData<int> EncapsulationKeyCheckCases() => [.. AcvpMlKemFile.Of("encapsulationKeyCheck").Select(c => c.TcId)];
    public static TheoryData<int> DecapsulationKeyCheckCases() => [.. AcvpMlKemFile.Of("decapsulationKeyCheck").Select(c => c.TcId)];

    private static AcvpMlKemCase KeyGeneration(int tcId) => AcvpMlKemFile.KeyGeneration.Single(c => c.TcId == tcId);
    private static AcvpMlKemCase EncapDecap(int tcId) => AcvpMlKemFile.EncapDecap.Single(c => c.TcId == tcId);

    [Fact]
    public void The_files_hold_the_cases_the_readme_counts()
    {
        Assert.Equal(75, AcvpMlKemFile.KeyGeneration.Count);
        Assert.Equal(25, AcvpMlKemFile.KeyGeneration.Count(c => c.ParameterSet == "ML-KEM-512"));
        Assert.Equal(25, AcvpMlKemFile.KeyGeneration.Count(c => c.ParameterSet == "ML-KEM-1024"));
        Assert.Equal(75, AcvpMlKemFile.Of("encapsulation").Count());
        Assert.Equal(30, AcvpMlKemFile.Of("decapsulation").Count());
        Assert.Equal(30, AcvpMlKemFile.Of("encapsulationKeyCheck").Count());
        Assert.Equal(30, AcvpMlKemFile.Of("decapsulationKeyCheck").Count());
        Assert.Equal(165, AcvpMlKemFile.EncapDecap.Count);
        Assert.Equal(MlKem.Names, AcvpMlKemFile.KeyGeneration.Select(c => c.ParameterSet).Distinct());
    }

    /// <summary>
    /// FIPS 203 ML-KEM.KeyGen_internal(d, z): the product's seed is <c>d</c> then <c>z</c>, 64 bytes.
    /// </summary>
    [Theory]
    [MemberData(nameof(KeyGenerationCases))]
    public void Seeds_d_and_z_give_the_encapsulation_key_and_the_decapsulation_key(int tcId)
    {
        var vector = KeyGeneration(tcId);
        var seed = vector["d"].Concat(vector["z"]).ToArray();

        var privateKey = MlKem.FromSeed(vector.ParameterSet, seed);

        Assert.Equal(vector["ek"], privateKey.GetPublicKey().GetEncoded());
        Assert.Equal(vector["dk"], privateKey.GetEncoded());
        Assert.Equal(seed, privateKey.GetSeed());
        Assert.Equal(vector.ParameterSet, MlKem.NameOf(privateKey));
    }

    [Fact]
    public void The_seed_is_d_then_z_and_not_z_then_d()
    {
        var vector = AcvpMlKemFile.KeyGeneration[0];
        var swapped = MlKem.FromSeed(vector.ParameterSet, vector["z"].Concat(vector["d"]).ToArray());
        Assert.NotEqual(vector["ek"], swapped.GetPublicKey().GetEncoded());
    }

    /// <summary>
    /// FIPS 203 ML-KEM.Encaps: the 32 random bytes <c>m</c> come from the randomness given to
    /// <see cref="MlKem.Encapsulate"/>, asked for once, 32 bytes, so the vector's <c>m</c> gives
    /// its ciphertext and shared secret. The key arrives encoded and is decoded by the product.
    /// </summary>
    [Theory]
    [MemberData(nameof(EncapsulationCases))]
    public void Encapsulation_with_the_vector_s_m_gives_its_ciphertext_and_shared_secret(int tcId)
    {
        var vector = EncapDecap(tcId);
        var publicKey = Assert.IsType<MLKemPublicKeyParameters>(KeyCodec.PublicKey(SubjectPublicKeyInfo(vector.ParameterSet, vector["ek"])));
        var random = new FixedSecureRandom(vector["m"]);

        var (ciphertext, secret) = MlKem.Encapsulate(publicKey, random);

        Assert.Equal([32], random.Requests);
        Assert.Equal(vector["c"], ciphertext);
        Assert.Equal(vector["k"], secret);
        Assert.Equal(vector["k"], MlKem.Decapsulate(DecapsulationKey(vector.ParameterSet, vector["dk"]), ciphertext));
    }

    /// <summary>
    /// FIPS 203 ML-KEM.Decaps, valid and modified ciphertexts: a modified one gives the implicit
    /// rejection secret the vector names, not an error.
    /// </summary>
    [Theory]
    [MemberData(nameof(DecapsulationCases))]
    public void Decapsulation_gives_the_vector_s_shared_secret(int tcId)
    {
        var vector = EncapDecap(tcId);
        var privateKey = DecapsulationKey(vector.ParameterSet, vector["dk"]);

        Assert.Equal(vector["k"], MlKem.Decapsulate(privateKey, vector["c"]));
        Assert.Equal(vector.Passed == true ? "valid decapsulation" : "modified ciphertext", vector.Reason);
    }

    [Fact]
    public void A_ciphertext_of_the_wrong_length_is_refused()
    {
        var vector = AcvpMlKemFile.Of("decapsulation").First();
        var privateKey = DecapsulationKey(vector.ParameterSet, vector["dk"]);
        Assert.Throws<ArgumentException>(() => MlKem.Decapsulate(privateKey, vector["c"][..^1]));
        Assert.Throws<ArgumentException>(() => MlKem.Decapsulate(privateKey, [.. vector["c"], 0]));
    }

    /// <summary>
    /// FIPS 203 section 7.2, the encapsulation key check (length and the modulus check): a key
    /// that arrives from outside is decoded by <see cref="KeyCodec.PublicKey(byte[])"/>, which
    /// refuses exactly the keys the vector says fail.
    /// </summary>
    [Theory]
    [MemberData(nameof(EncapsulationKeyCheckCases))]
    public void An_encapsulation_key_is_accepted_at_intake_exactly_when_it_passes_the_check(int tcId)
    {
        var vector = EncapDecap(tcId);
        var spki = SubjectPublicKeyInfo(vector.ParameterSet, vector["ek"]);
        if (vector.Passed == true)
        {
            Assert.Equal(vector["ek"], Assert.IsType<MLKemPublicKeyParameters>(KeyCodec.PublicKey(spki)).GetEncoded());
            Assert.Equal("valid encapsulation key", vector.Reason);
        }
        else
        {
            Assert.Throws<ArgumentException>(() => KeyCodec.PublicKey(spki));
            Assert.Equal("noisy linear system values too large", vector.Reason);
        }
    }

    /// <summary>
    /// FIPS 203 section 7.3, the decapsulation key check (length and the hash check of H(ek)): a
    /// decapsulation key in its expanded form, as PKCS#8, is decoded by
    /// <see cref="KeyCodec.PrivateKey(byte[])"/>, which refuses exactly the keys the vector says fail.
    /// </summary>
    [Theory]
    [MemberData(nameof(DecapsulationKeyCheckCases))]
    public void A_decapsulation_key_is_accepted_exactly_when_it_passes_the_check(int tcId)
    {
        var vector = EncapDecap(tcId);
        var pkcs8 = ExpandedPkcs8(vector.ParameterSet, vector["dk"]);
        if (vector.Passed == true)
        {
            var key = Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(pkcs8));
            Assert.Equal(vector["dk"], key.GetEncoded());
            Assert.Equal(vector["ek"], key.GetPublicKey().GetEncoded());
            Assert.Equal("valid decapsulation key", vector.Reason);
        }
        else
        {
            Assert.Throws<ArgumentException>(() => KeyCodec.PrivateKey(pkcs8));
            Assert.Equal("modified H", vector.Reason);
        }
    }

    [Fact]
    public void A_key_of_the_wrong_length_is_refused_at_intake()
    {
        var vector = AcvpMlKemFile.KeyGeneration.First(c => c.ParameterSet == "ML-KEM-768");
        Assert.Throws<ArgumentException>(() => KeyCodec.PublicKey(SubjectPublicKeyInfo("ML-KEM-768", vector["ek"][..^1])));
        Assert.Throws<ArgumentException>(() => KeyCodec.PublicKey(SubjectPublicKeyInfo("ML-KEM-512", vector["ek"])));
        Assert.Throws<ArgumentException>(() => KeyCodec.PrivateKey(ExpandedPkcs8("ML-KEM-768", vector["dk"][..^1])));
    }

    /// <summary>A SubjectPublicKeyInfo of the parameter set over the raw encapsulation key, parameters absent (RFC 9935).</summary>
    internal static byte[] SubjectPublicKeyInfo(string parameterSet, byte[] encapsulationKey)
        => new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(MlKem.OidOf(parameterSet))), encapsulationKey)
            .GetEncoded(Asn1Encodable.Der);

    /// <summary>A PKCS#8 of the parameter set holding the expanded decapsulation key (the <c>expandedKey</c> choice of RFC 9935).</summary>
    internal static byte[] ExpandedPkcs8(string parameterSet, byte[] decapsulationKey)
        => new PrivateKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(MlKem.OidOf(parameterSet))), new DerOctetString(decapsulationKey))
            .GetEncoded(Asn1Encodable.Der);

    private static MLKemPrivateKeyParameters DecapsulationKey(string parameterSet, byte[] decapsulationKey)
        => Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(ExpandedPkcs8(parameterSet, decapsulationKey)));
}
