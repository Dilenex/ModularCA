using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The PQC Only predicate (<see cref="PqcOnlyPolicy"/>): every name the product seeds, every
/// Composite ML-DSA algorithm, the three ML-KEM sets, and unknown, symmetric and blank names,
/// each with the answer the design gives it. The rule fails closed.
/// </summary>
public sealed class PqcOnlyPolicyTests
{
    /// <summary>Every name a seeded list holds: keys, end-entity keys and signature algorithms.</summary>
    public static TheoryData<string> SeededNames()
    {
        var data = new TheoryData<string>();
        foreach (var name in KeyAlgorithmPolicy.SeededKeyAlgorithms.Concat(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms)
                     .Concat(KeyAlgorithmPolicy.SeededSignatureAlgorithms).Distinct(StringComparer.Ordinal))
            data.Add(name);
        return data;
    }

    [Theory]
    [MemberData(nameof(SeededNames))]
    public void A_seeded_name_is_post_quantum_exactly_when_its_family_is(string name)
    {
        var family = AlgorithmFamily.OfName(name);
        Assert.Contains(family, new[] { AlgorithmFamily.Classical, AlgorithmFamily.PostQuantum, AlgorithmFamily.Composite });
        Assert.Equal(family != AlgorithmFamily.Classical, PqcOnlyPolicy.IsPostQuantum(name));
    }

    /// <summary>Every Composite ML-DSA algorithm of RFC 10073, by product name and by RFC name.</summary>
    public static TheoryData<string> CompositeNames()
    {
        var data = new TheoryData<string>();
        foreach (var algorithm in CompositeMlDsaAlgorithm.All)
        {
            data.Add(algorithm.ProductName);
            data.Add(algorithm.Name);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(CompositeNames))]
    public void Every_composite_counts_because_the_constant_says_so(string name)
    {
        Assert.True(PqcOnlyPolicy.AdmitsComposite);
        Assert.Equal(PqcOnlyPolicy.AdmitsComposite, PqcOnlyPolicy.IsPostQuantum(name));
        Assert.True(PqcOnlyPolicy.AdmitsCaKey(name));
    }

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ml-kem-1024")]
    public void An_ml_kem_set_is_a_post_quantum_subject_key_and_never_a_ca_key(string name)
    {
        Assert.True(PqcOnlyPolicy.IsPostQuantum(name));
        Assert.False(PqcOnlyPolicy.AdmitsCaKey(name));
        Assert.True(PqcOnlyPolicy.IsPostQuantum(MlKem.GenerateKeyPair(name.ToUpperInvariant()).Public));
    }

    [Theory]
    [InlineData("ML-DSA")]
    [InlineData("DILITHIUM")]
    [InlineData("SLH-DSA")]
    [InlineData("SPHINCSPLUS")]
    [InlineData(" ml-dsa-65 ")]
    [InlineData("slh-dsa-shake-256s")]
    public void A_family_name_or_spelling_the_key_policy_takes_is_post_quantum(string name)
    {
        Assert.True(PqcOnlyPolicy.IsPostQuantum(name));
        Assert.True(PqcOnlyPolicy.AdmitsCaKey(name));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("ML-DSA-99")]
    [InlineData("SLH-DSA-SHA2-512F")]
    [InlineData("ML-KEM-2048")]
    [InlineData("ML-KEM")]
    [InlineData("HMAC-SHA256")]
    [InlineData("AES-256")]
    [InlineData("AES-256-GCM")]
    [InlineData("Kyber768")]
    [InlineData("FALCON-512")]
    [InlineData("Unknown")]
    [InlineData("RSA")]
    [InlineData("ECDSA")]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    [InlineData("DSA")]
    [InlineData("SHA256withRSAandMGF1")]
    [InlineData("SHA384withECDSA")]
    public void Anything_else_is_not_the_rule_fails_closed(string? name)
    {
        Assert.False(PqcOnlyPolicy.IsPostQuantum(name));
        Assert.False(PqcOnlyPolicy.AdmitsCaKey(name));
    }

    [Theory]
    [InlineData("ECDSA", "P-256", false)]
    [InlineData("RSA", "2048", false)]
    [InlineData("Ed25519", "", false)]
    [InlineData("ML-DSA-44", "", true)]
    [InlineData("SLH-DSA-SHA2-128F", "", true)]
    [InlineData("MLDSA65-ECDSA-P256-SHA512", "", true)]
    public void A_key_is_judged_by_itself(string algorithm, string size, bool postQuantum)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size);
        Assert.Equal(postQuantum, PqcOnlyPolicy.IsPostQuantum(keys.Public));
        Assert.Equal(postQuantum, PqcOnlyPolicy.IsPostQuantum(keys.Private));
        Assert.False(PqcOnlyPolicy.IsPostQuantum((Org.BouncyCastle.Crypto.AsymmetricKeyParameter?)null));
    }

    [Fact]
    public void Narrow_keeps_the_post_quantum_entries_in_order_and_classical_takes_the_rest()
    {
        string[] list = ["RSA", "ML-DSA-65", "HMAC-SHA256", "MLDSA65-ECDSA-P384-SHA512", "ECDSA", "ML-KEM-768", "SLH-DSA-SHA2-128F", "ML-DSA-99"];

        Assert.Equal(["ML-DSA-65", "MLDSA65-ECDSA-P384-SHA512", "ML-KEM-768", "SLH-DSA-SHA2-128F"], PqcOnlyPolicy.Narrow(list));
        Assert.Equal(["RSA", "HMAC-SHA256", "ECDSA", "ML-DSA-99"], PqcOnlyPolicy.Classical(list));
        Assert.Empty(PqcOnlyPolicy.Narrow(null));
        Assert.Empty(PqcOnlyPolicy.Classical([]));
        Assert.DoesNotContain(PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededKeyAlgorithms), name => AlgorithmFamily.OfName(name) == AlgorithmFamily.Classical);
        Assert.Equal(["RSA", "ECDSA", "Ed25519", "Ed448"], PqcOnlyPolicy.Classical(KeyAlgorithmPolicy.SeededKeyAlgorithms));
    }

    [Theory]
    [InlineData("ML-DSA-65", "P-256", true)]
    [InlineData("SLH-DSA-SHA2-128F", "P-256", true)]
    [InlineData("MLDSA65-ECDSA-P256-SHA512", "P-256", true)]
    [InlineData("P-256", "ML-DSA-65", false)]
    [InlineData("RSA", "ML-DSA-65", false)]
    public void A_certificate_is_signed_post_quantum_by_its_signature_not_by_its_key(string issuerAlgorithm, string subjectAlgorithm, bool signedPostQuantum)
    {
        var certificate = ChainForge.Issue(new CertSpec { Subject = "CN=Subject" }, ChainForge.Keys(subjectAlgorithm, "pqc-only-subject").Public,
            "CN=Issuer", ChainForge.Keys(issuerAlgorithm, "pqc-only-issuer"));

        Assert.Equal(signedPostQuantum, PqcOnlyPolicy.IsSignedPostQuantum(certificate));
    }
}
