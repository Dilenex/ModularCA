using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// The family the post-quantum readiness report counts an algorithm under: classical,
/// post-quantum, composite, or unknown, and never post-quantum on a guess.
/// </summary>
public class AlgorithmFamilyTests
{
    [Theory]
    [InlineData("RSA", AlgorithmFamily.Classical)]
    [InlineData("rsa", AlgorithmFamily.Classical)]
    [InlineData("ECDSA", AlgorithmFamily.Classical)]
    [InlineData("EC", AlgorithmFamily.Classical)]
    [InlineData("Ed25519", AlgorithmFamily.Classical)]
    [InlineData("Ed448", AlgorithmFamily.Classical)]
    [InlineData("DSA", AlgorithmFamily.Classical)]
    [InlineData("RSA-2048", AlgorithmFamily.Classical)]
    [InlineData("ECDSA-P-256", AlgorithmFamily.Classical)]
    [InlineData("SHA256withRSA", AlgorithmFamily.Classical)]
    [InlineData("SHA1WithRSA", AlgorithmFamily.Classical)]
    [InlineData("SHA256withRSAandMGF1", AlgorithmFamily.Classical)]
    [InlineData("SHA384withECDSA", AlgorithmFamily.Classical)]
    [InlineData("SHA-256withRSA", AlgorithmFamily.Classical)]
    [InlineData("ML-DSA-44", AlgorithmFamily.PostQuantum)]
    [InlineData("ml-dsa-65", AlgorithmFamily.PostQuantum)]
    [InlineData("ML-DSA", AlgorithmFamily.PostQuantum)]
    [InlineData("SLH-DSA-SHA2-128F", AlgorithmFamily.PostQuantum)]
    [InlineData("SLH-DSA-SHAKE-256S", AlgorithmFamily.PostQuantum)]
    [InlineData("DILITHIUM", AlgorithmFamily.PostQuantum)]
    [InlineData("MLDSA65-ECDSA-P384-SHA512", AlgorithmFamily.Composite)]
    [InlineData("id-MLDSA65-RSA3072-PSS-SHA512", AlgorithmFamily.Composite)]
    [InlineData("mldsa87-ed448-shake256", AlgorithmFamily.Composite)]
    [InlineData("", AlgorithmFamily.Unknown)]
    [InlineData("   ", AlgorithmFamily.Unknown)]
    [InlineData(null, AlgorithmFamily.Unknown)]
    [InlineData("Unknown", AlgorithmFamily.Unknown)]
    [InlineData("GOST3410", AlgorithmFamily.Unknown)]
    [InlineData("MLDSA65-ECDSA-P999-SHA512", AlgorithmFamily.Unknown)]
    public void A_name_is_sorted_into_its_family(string? name, string family)
        => Assert.Equal(family, AlgorithmFamily.OfName(name));

    [Theory]
    [InlineData("RSA", "2048", AlgorithmFamily.Classical, "RSA 2048")]
    [InlineData("ECDSA", "P-384", AlgorithmFamily.Classical, "ECDSA P-384")]
    [InlineData("Ed25519", "", AlgorithmFamily.Classical, "Ed25519")]
    [InlineData("ML-DSA-87", "", AlgorithmFamily.PostQuantum, "ML-DSA-87")]
    [InlineData("SLH-DSA-SHA2-128F", "", AlgorithmFamily.PostQuantum, "SLH-DSA-SHA2-128F")]
    [InlineData("MLDSA65-Ed25519-SHA512", "", AlgorithmFamily.Composite, "MLDSA65-Ed25519-SHA512")]
    public void A_key_is_sorted_and_named_from_the_key_itself(string algorithm, string size, string family, string description)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size);

        Assert.Equal(family, AlgorithmFamily.OfKey(keys.Public));
        Assert.Equal(family, AlgorithmFamily.OfKey(keys.Private));
        Assert.Equal(description, AlgorithmFamily.Describe(keys.Public));
        Assert.Equal(AlgorithmFamily.Unknown, AlgorithmFamily.OfKey(null));
    }

    /// <summary>A certificate's signature is its issuer's: a classical leaf under an ML-DSA or composite CA is signed post-quantum.</summary>
    [Theory]
    [InlineData("ECDSA", "P-256", AlgorithmFamily.Classical)]
    [InlineData("ML-DSA-65", "", AlgorithmFamily.PostQuantum)]
    [InlineData("MLDSA65-ECDSA-P384-SHA512", "", AlgorithmFamily.Composite)]
    public void The_signature_on_a_certificate_is_sorted_by_its_object_identifier(string caAlgorithm, string size, string family)
    {
        var ca = TestCaMaterial.CreateCa("CN=Family CA", KeyAlgorithmPolicy.GenerateKeyPair(caAlgorithm, size));
        var leaf = ca.Issue(BigInteger.Two, "CN=leaf.example.test", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);

        Assert.Equal(family, AlgorithmFamily.OfSignatureOn(leaf));
        Assert.Equal(family, AlgorithmFamily.OfSignatureOn(ca.Certificate));
    }

    /// <summary>Both halves of every composite, spelled as <c>shared/common/src/compositeMlDsa.ts</c> spells them.</summary>
    [Theory]
    [InlineData("MLDSA65-ECDSA-P384-SHA512", "ML-DSA-65", "ECDSA P-384")]
    [InlineData("MLDSA65-ECDSA-P256-SHA512", "ML-DSA-65", "ECDSA P-256")]
    [InlineData("MLDSA87-ECDSA-P384-SHA512", "ML-DSA-87", "ECDSA P-384")]
    [InlineData("MLDSA65-Ed25519-SHA512", "ML-DSA-65", "Ed25519")]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", "ML-DSA-65", "RSA 3072 PSS")]
    [InlineData("MLDSA65-RSA4096-PSS-SHA512", "ML-DSA-65", "RSA 4096 PSS")]
    [InlineData("id-MLDSA44-RSA2048-PKCS15-SHA256", "ML-DSA-44", "RSA 2048 PKCS#1 v1.5")]
    [InlineData("MLDSA87-Ed448-SHAKE256", "ML-DSA-87", "Ed448")]
    [InlineData("MLDSA65-ECDSA-brainpoolP256r1-SHA512", "ML-DSA-65", "ECDSA brainpoolP256r1")]
    public void A_composite_is_named_by_both_halves(string name, string postQuantum, string classical)
        => Assert.Equal((postQuantum, classical), AlgorithmFamily.CompositeHalves(name));

    [Fact]
    public void Every_composite_of_the_rfc_has_two_halves_and_no_other_name_has_any()
    {
        foreach (var algorithm in CompositeMlDsaAlgorithm.All)
        {
            var halves = AlgorithmFamily.CompositeHalves(algorithm.ProductName);
            Assert.NotNull(halves);
            Assert.StartsWith("ML-DSA-", halves.Value.PostQuantum);
            Assert.Equal(AlgorithmFamily.Classical, AlgorithmFamily.OfName(halves.Value.Classical.Split(' ')[0]));
        }
        Assert.Null(AlgorithmFamily.CompositeHalves("ML-DSA-65"));
        Assert.Null(AlgorithmFamily.CompositeHalves("RSA"));
        Assert.Null(AlgorithmFamily.CompositeHalves(null));
    }
}

/// <summary>
/// A sunset rule as the readers that count certificates read it, held to the reading issuance
/// itself makes (<see cref="CertPolicyService"/>): the same rules are read or skipped, and a rule
/// names the same requests.
/// </summary>
public class AlgorithmSunsetRuleTests
{
    public static TheoryData<string, string, string, string> Cases() => new()
    {
        // rule, key algorithm, key size, signature algorithm
        { "RSA-2048:2020-01-01", "RSA", "2048", "SHA256withRSA" },
        { "RSA-2048:2020-01-01", "RSA", "4096", "SHA256withRSA" },
        { "rsa:2020-01-01", "RSA", "4096", "SHA256withRSA" },
        { "ECDSA-P-256:2020-01-01", "ECDSA", "P-256", "SHA256withECDSA" },
        { "ECDSA-P-256:2020-01-01", "ECDSA", "P-384", "SHA384withECDSA" },
        { "SHA256withRSA:2020-01-01", "RSA", "2048", "sha256WITHrsa" },
        { "SHA1withRSA:2020-01-01", "RSA", "2048", "SHA256withRSA" },
        { "ML-DSA-65:2020-01-01", "ML-DSA-65", "", "ML-DSA-65" },
        { "MLDSA65-ECDSA-P384-SHA512:2020-01-01", "MLDSA65-ECDSA-P384-SHA512", "", "MLDSA65-ECDSA-P384-SHA512" },
        { "Ed25519:2020-01-01", "Ed25519", "", "Ed25519" },
        { " RSA : 2020-01-01 ", "RSA", "2048", "SHA256withRSA" },
        { "RSA:2020-01-01", "", "", "" },
        { "RSA", "RSA", "2048", "SHA256withRSA" },
        { ":2020-01-01", "RSA", "2048", "SHA256withRSA" },
        { "RSA:", "RSA", "2048", "SHA256withRSA" },
        { "RSA:not-a-date", "RSA", "2048", "SHA256withRSA" },
        { "", "RSA", "2048", "SHA256withRSA" },
    };

    [Theory]
    [MemberData(nameof(Cases))]
    public void A_rule_names_what_issuance_refuses_under_it(string rule, string keyAlgorithm, string keySize, string signatureAlgorithm)
    {
        var config = new SystemConfig { CertPolicy = new CertPolicyConfig { Enabled = true, MinRsaKeySize = 1024, ForbiddenAlgorithms = [], RequireSans = false, AlgorithmSunsetRules = [rule] } };
        var refused = new CertPolicyService(config, NullLogger<CertPolicyService>.Instance)
            .Evaluate(new CertificateIssuanceContext { KeyAlgorithm = keyAlgorithm, KeySize = keySize, SignatureAlgorithm = signatureAlgorithm })
            .Any(v => v.Rule == "AlgorithmSunset");

        var named = AlgorithmSunsetRule.TryParse(rule, out var parsed) && parsed.Names(keyAlgorithm, keySize, signatureAlgorithm);

        Assert.Equal(refused, named);
    }

    [Fact]
    public void A_rule_is_split_at_its_last_colon_and_dated_in_utc()
    {
        Assert.True(AlgorithmSunsetRule.TryParse("1.2.840.113549.1.1.11:2030-01-01", out var rule));
        Assert.Equal("1.2.840.113549.1.1.11", rule.Algorithm);
        Assert.Equal(new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc), rule.Date);
        Assert.Equal(DateTimeKind.Utc, rule.Date.Kind);

        Assert.Equal(["RSA-2048", "ECDSA"],
            AlgorithmSunsetRule.ParseAll(["RSA-2048:2030-01-01", "nonsense", null, "ECDSA:2035-01-01"]).Select(r => r.Algorithm));
        Assert.Empty(AlgorithmSunsetRule.ParseAll(null));
    }

    /// <summary>A certificate with no recorded key algorithm is named by no rule, whatever the rule says.</summary>
    [Fact]
    public void Nothing_on_record_is_named_by_no_rule()
    {
        Assert.True(AlgorithmSunsetRule.TryParse("RSA:2030-01-01", out var rule));
        Assert.False(rule.Names(null, null, null));
        Assert.False(rule.Names(string.Empty, "2048", string.Empty));
        Assert.True(rule.Names("rsa", null, null));
    }
}
