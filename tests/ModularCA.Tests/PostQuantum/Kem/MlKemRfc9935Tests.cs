using System.Text.RegularExpressions;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

/// <summary>
/// The examples of RFC 9935 Appendix C, read out of the RFC's own text in
/// <c>PostQuantum/Kem/Vectors/rfc9935.txt</c>: the private keys of each parameter set in the seed,
/// expanded and both forms (all from the seed 00 01 .. 3f), the public keys, the certificates and
/// the four bad private keys of C.4, each through the product's <see cref="KeyCodec"/>.
/// </summary>
public sealed class MlKemRfc9935Tests
{
    /// <summary>One PEM block of the text: its label and its DER.</summary>
    internal sealed record PemBlock(string Label, byte[] Der);

    private static readonly Lazy<IReadOnlyList<PemBlock>> Blocks = new(() => Read("rfc9935.txt"));

    /// <summary>Every PEM block of an RFC text in the vectors folder, in the order of the text.</summary>
    internal static IReadOnlyList<PemBlock> Read(string file)
    {
        var text = File.ReadAllText(Path.Combine(AcvpMlKemFile.Folder, file));
        return Regex.Matches(text, @"-----BEGIN (?<label>[A-Z ]+)-----(?<body>.*?)-----END \k<label>-----", RegexOptions.Singleline)
            .Select(m => new PemBlock(m.Groups["label"].Value,
                Convert.FromBase64String(Regex.Replace(m.Groups["body"].Value, @"\s+", string.Empty))))
            .ToList();
    }

    private static List<PemBlock> Labeled(string label) => Blocks.Value.Where(b => b.Label == label).ToList();

    /// <summary>The nine private keys of C.1, the three public keys of C.2, the three certificates of C.3 and the four bad keys of C.4.</summary>
    [Fact]
    public void The_appendix_holds_the_blocks_this_test_reads()
    {
        Assert.Equal(13, Labeled("PRIVATE KEY").Count);
        Assert.Equal(3, Labeled("PUBLIC KEY").Count);
        Assert.Equal(3, Labeled("CERTIFICATE").Count);
    }

    private static readonly byte[] Seed = [.. Enumerable.Range(0, 64).Select(i => (byte)i)];

    public static TheoryData<int> ParameterSets() => [0, 1, 2];

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void The_seed_expanded_and_both_forms_decode_to_the_same_key(int set)
    {
        var name = MlKem.Names[set];
        var forms = Labeled("PRIVATE KEY").Skip(set * 3).Take(3).ToList();
        var keys = forms.Select(f => Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(f.Der))).ToList();

        foreach (var form in forms)
            Assert.Equal(MlKem.OidOf(name), PrivateKeyInfo.GetInstance(form.Der).PrivateKeyAlgorithm.Algorithm.Id);
        Assert.All(keys, k => Assert.Equal(name, MlKem.NameOf(k)));
        Assert.All(keys, k => Assert.Equal(keys[0].GetEncoded(), k.GetEncoded()));
        Assert.All(keys, k => Assert.Equal(keys[0].GetPublicKeyEncoded(), k.GetPublicKeyEncoded()));
        // The seed form and the both form carry the seed; the expanded form does not.
        Assert.Equal(Seed, keys[0].GetSeed());
        Assert.Null(keys[1].GetSeed());
        Assert.Equal(Seed, keys[2].GetSeed());
        // And the seed is the one the product expands itself.
        Assert.Equal(MlKem.FromSeed(name, Seed).GetEncoded(), keys[1].GetEncoded());

        // The forms are written back as they were read: the seed form as [0], the expanded form, and both.
        Assert.Equal(forms[0].Der, KeyCodec.PrivateKeyInfoOf(keys[0]).GetEncoded(Asn1Encodable.Der));
        Assert.Equal(forms[1].Der, KeyCodec.PrivateKeyInfoOf(keys[1]).GetEncoded(Asn1Encodable.Der));
        Assert.Equal(forms[2].Der, KeyCodec.PrivateKeyInfoOf(keys[2]).GetEncoded(Asn1Encodable.Der));
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void The_public_key_is_the_private_key_s_and_names_the_oid_with_absent_parameters(int set)
    {
        var name = MlKem.Names[set];
        var spki = Labeled("PUBLIC KEY")[set].Der;
        var privateKey = Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(Labeled("PRIVATE KEY")[set * 3].Der));

        var publicKey = Assert.IsType<MLKemPublicKeyParameters>(KeyCodec.PublicKey(spki));

        Assert.Equal(privateKey.GetPublicKeyEncoded(), publicKey.GetEncoded());
        AssertAbsentParameters(name, SubjectPublicKeyInfo.GetInstance(spki).Algorithm);
        Assert.Equal(spki, KeyCodec.SubjectPublicKeyInfoOf(publicKey).GetEncoded(Asn1Encodable.Der));
    }

    /// <summary>
    /// The certificates of C.3: each certifies the public key of C.2 under its own OID with the
    /// parameters absent, with keyEncipherment as its only key usage (RFC 9935 section 5). The
    /// appendix says each is signed with the ML-DSA key of RFC 9881 of the matching level; that key
    /// is not in this text, so it is derived here from the seed RFC 9881's examples use
    /// (00 01 .. 1f, recalled), and the signature is verified through
    /// <see cref="SignatureVerification.VerifyCertificate"/>.
    /// </summary>
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void The_certificate_certifies_the_key_and_verifies_under_the_rfc_9881_key(int set)
    {
        var name = MlKem.Names[set];
        var certificate = new X509CertificateParser().ReadCertificate(Labeled("CERTIFICATE")[set].Der);
        var expected = Assert.IsType<MLKemPublicKeyParameters>(KeyCodec.PublicKey(Labeled("PUBLIC KEY")[set].Der));

        var subjectKey = Assert.IsType<MLKemPublicKeyParameters>(KeyCodec.PublicKeyOf(certificate));
        Assert.Equal(expected.GetEncoded(), subjectKey.GetEncoded());
        AssertAbsentParameters(name, certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm);
        Assert.Equal([false, false, true, false, false, false, false, false, false], certificate.GetKeyUsage());

        var mlDsa = new[] { MLDsaParameters.ml_dsa_44, MLDsaParameters.ml_dsa_65, MLDsaParameters.ml_dsa_87 }[set];
        var issuerKey = MLDsaPrivateKeyParameters.FromSeed(mlDsa, [.. Enumerable.Range(0, 32).Select(i => (byte)i)]).GetPublicKey();
        SignatureVerification.VerifyCertificate(certificate, issuerKey);
        Assert.Equal(certificate.IssuerDN, certificate.SubjectDN);
    }

    /// <summary>
    /// C.4: four ML-KEM-512 keys that are bad on purpose. The first and the fourth carry both forms
    /// that disagree (the fourth only in z); the third has a mutated H(ek). The product's decoder
    /// refuses those three. The second has a mutated s_0 with a valid hash: FIPS 203's checks on an
    /// imported key are the length and the hash, both of which it passes, and BouncyCastle does not
    /// run the pairwise consistency check RFC 9935 mentions, so it decodes. Pinned as found.
    /// </summary>
    [Fact]
    public void The_bad_keys_of_the_appendix_are_refused_except_the_one_only_a_pairwise_check_finds()
    {
        var bad = Labeled("PRIVATE KEY").Skip(9).ToList();
        Assert.Equal(4, bad.Count);

        Assert.Throws<ArgumentException>(() => KeyCodec.PrivateKey(bad[0].Der));
        var mutatedS0 = Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(bad[1].Der));
        Assert.Throws<ArgumentException>(() => KeyCodec.PrivateKey(bad[2].Der));
        Assert.Throws<ArgumentException>(() => KeyCodec.PrivateKey(bad[3].Der));

        // What the pairwise check would have found: a secret encapsulated to its public key does not come back.
        var (ciphertext, secret) = MlKem.Encapsulate(mutatedS0.GetPublicKey());
        Assert.NotEqual(secret, MlKem.Decapsulate(mutatedS0, ciphertext));
    }

    /// <summary>A both-form key built here from one seed and another seed's expanded key is refused (RFC 9935 section 8).</summary>
    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void A_private_key_whose_seed_and_expanded_forms_disagree_is_refused(string name)
    {
        var one = MlKem.GenerateKeyPair(name);
        var other = (MLKemPrivateKeyParameters)MlKem.GenerateKeyPair(name).Private;
        var seed = ((MLKemPrivateKeyParameters)one.Private).GetSeed();
        var mismatched = new PrivateKeyInfo(
            new AlgorithmIdentifier(new DerObjectIdentifier(MlKem.OidOf(name))),
            new DerSequence(new DerOctetString(seed), new DerOctetString(other.GetEncoded()))).GetEncoded(Asn1Encodable.Der);
        var matched = new PrivateKeyInfo(
            new AlgorithmIdentifier(new DerObjectIdentifier(MlKem.OidOf(name))),
            new DerSequence(new DerOctetString(seed), new DerOctetString(((MLKemPrivateKeyParameters)one.Private).GetEncoded()))).GetEncoded(Asn1Encodable.Der);

        var refused = Assert.Throws<ArgumentException>(() => KeyCodec.PrivateKey(mismatched));
        Assert.Contains("invalid " + name + " private key", refused.Message);
        Assert.Equal(((MLKemPrivateKeyParameters)one.Private).GetEncoded(), Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(matched)).GetEncoded());
    }

    /// <summary>The algorithm identifier names the parameter set and has no parameters at all, not even NULL.</summary>
    internal static void AssertAbsentParameters(string name, AlgorithmIdentifier identifier)
    {
        Assert.Equal(MlKem.OidOf(name), identifier.Algorithm.Id);
        Assert.Null(identifier.Parameters);
        Assert.Single(Asn1Sequence.GetInstance(identifier.GetEncoded(Asn1Encodable.Der)));
    }
}
