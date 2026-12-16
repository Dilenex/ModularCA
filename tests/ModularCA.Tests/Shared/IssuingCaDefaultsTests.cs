using System.Text.Json;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>The defaults of the Issuing CA setup makes, and how a request or a bootstrap file states them.</summary>
public class IssuingCaDefaultsTests
{
    [Theory]
    [InlineData("ECDSA", 256, "ECDSA", 256)]
    [InlineData("ECDSA", 384, "ECDSA", 384)]
    [InlineData("ECDSA", 521, "ECDSA", 521)]
    [InlineData("RSA", 3072, "RSA", 3072)]
    [InlineData("RSA", 4096, "RSA", 4096)]
    [InlineData("RSA", 8192, "RSA", 4096)]
    [InlineData("Ed25519", 0, "Ed25519", 0)]
    [InlineData("ML-DSA-44", 0, "ML-DSA-44", 0)]
    [InlineData("ML-DSA-65", 65, "ML-DSA-65", 0)]
    [InlineData("ML-DSA-87", 0, "ML-DSA-87", 0)]
    [InlineData("SLH-DSA-SHA2-128F", 128, "ML-DSA-65", 0)]
    [InlineData("SLH-DSA-SHA2-192S", 0, "ML-DSA-65", 0)]
    [InlineData("SLH-DSA-SHA2-256F", 0, "ML-DSA-87", 0)]
    [InlineData("SLH-DSA-SHAKE-128S", 0, "ML-DSA-65", 0)]
    [InlineData("SLH-DSA-SHAKE-256S", 0, "ML-DSA-87", 0)]
    [InlineData("MLDSA65-ECDSA-P384-SHA512", 0, "MLDSA65-ECDSA-P384-SHA512", 0)]
    public void The_key_follows_the_roots(string root, int rootSize, string expected, int expectedSize)
        => Assert.Equal((expected, expectedSize), KeyFamilyDefaults.IssuingCaKey(root, rootSize));

    [Theory]
    [InlineData("Example Corp", "Example Corp Issuing CA 1")]
    [InlineData("  Example Corp ", "Example Corp Issuing CA 1")]
    [InlineData("", "ModularCA Issuing CA 1")]
    [InlineData("Example, Inc.", "Example Inc. Issuing CA 1")]
    [InlineData("Example ,  Holdings, Ltd", "Example Holdings Ltd Issuing CA 1")]
    [InlineData(" , ", "ModularCA Issuing CA 1")]
    [InlineData(null, "ModularCA Issuing CA 1")]
    [InlineData("A+B Corp", "A+B Corp Issuing CA 1")]
    [InlineData("#1 Cleaners", "#1 Cleaners Issuing CA 1")]
    [InlineData("Müller GmbH", "ModularCA Issuing CA 1")]
    [InlineData("Space Systems", "ModularCA Issuing CA 1")]
    [InlineData("System Integrators", "ModularCA Issuing CA 1")]
    [InlineData("Org Tools", "ModularCA Issuing CA 1")]
    [InlineData("Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abcdef", "Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abcdef Issuing CA 1")]
    [InlineData("Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abc.def", "Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abc.def Issuing CA 1")]
    [InlineData("Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abcdefg", "ModularCA Issuing CA 1")]
    [InlineData("Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abcdefgh", "ModularCA Issuing CA 1")]
    public void The_name_follows_the_organizations(string? organization, string expected)
        => Assert.Equal(expected, KeyFamilyDefaults.IssuingCaName(organization));

    /// <summary>
    /// The name from the organization is kept unless setup would refuse it as a CA name: more than
    /// 64 characters, or a label with a letter outside a to z, more than 63 characters or a
    /// reserved start. The fallback is a name setup takes.
    /// </summary>
    [Fact]
    public void The_name_falls_back_only_when_the_organizations_would_be_refused()
    {
        Assert.Equal(("Example Issuing CA 1", null, null), KeyFamilyDefaults.IssuingCaNameFor("Example"));
        var (name, refused, why) = KeyFamilyDefaults.IssuingCaNameFor("Müller GmbH");
        Assert.Equal(KeyFamilyDefaults.FallbackIssuingCaName, name);
        Assert.Equal("Müller GmbH Issuing CA 1", refused);
        Assert.Contains("müller-gmbh-issuing-ca-1", why);
        Assert.Contains("reserved prefix", KeyFamilyDefaults.IssuingCaNameFor("Space Systems").Why);
        Assert.Contains("65 characters", KeyFamilyDefaults.IssuingCaNameFor(new string('a', 52)).Why);
        Assert.Contains("at most 63", KeyFamilyDefaults.IssuingCaNameFor(new string('a', 51)).Why);
        Assert.Null(KeyFamilyDefaults.GeneratedCaNameRefusal(KeyFamilyDefaults.FallbackIssuingCaName));

        // Every name the table keeps passes the label rules CA creation enforces.
        foreach (var organization in new[] { "Example", "A+B Corp", "#1 Cleaners", "Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abcdef", "Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abc.def" })
            ModularCA.Core.Services.CaLabelRules.Validate(CaLabelText.LabelFor(KeyFamilyDefaults.IssuingCaName(organization)));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"issuingCa":{}}""")]
    public void A_request_that_says_nothing_makes_one_with_the_defaults(string json)
    {
        var issuing = Request(json).IssuingCa;
        Assert.True(issuing.Create);
        Assert.Null(issuing.CommonName);
        Assert.Equal(10, issuing.ValidityYears);
        Assert.Equal(("ML-DSA-65", 0), issuing.ResolveKey("ML-DSA-65", 0));
    }

    [Fact]
    public void A_request_names_the_key_as_the_root_does()
    {
        var full = Request("""{"issuingCa":{"create":true,"commonName":"Example CA R1 S1","keyAlgorithm":"ML-DSA","keySize":"87","validityYears":5}}""").IssuingCa;
        Assert.Equal("Example CA R1 S1", full.CommonName);
        Assert.Equal(5, full.ValidityYears);
        Assert.Equal("ML-DSA-87", full.ResolveKey("ECDSA", 384).Algorithm);

        Assert.Equal(("ECDSA", 384), Request("""{"issuingCa":{"keyAlgorithm":"ECDSA"}}""").IssuingCa.ResolveKey("RSA", 4096));
        Assert.Equal(("ECDSA", 256), Request("""{"issuingCa":{"keyAlgorithm":"ECDSA","keySize":"P-256"}}""").IssuingCa.ResolveKey("RSA", 4096));
        Assert.Equal(("RSA", 4096), Request("""{"issuingCa":{"keySize":"256"}}""").IssuingCa.ResolveKey("RSA", 8192));
        Assert.False(Request("""{"issuingCa":{"create":false}}""").IssuingCa.Create);
    }

    [Theory]
    [InlineData("CA:\n  ValidityYears: 20\n", true, 10)]
    [InlineData("IssuingCA:\n  ValidityYears: 5\n", true, 5)]
    [InlineData("IssuingCA:\n  Create: false\n", false, 10)]
    public void A_bootstrap_file_says_it_the_same_way(string yaml, bool create, int years)
    {
        var issuing = File(yaml).IssuingCA;
        Assert.Equal(create, issuing.Create);
        Assert.Equal(years, issuing.ValidityYears);
        Assert.Equal(("RSA", 4096), issuing.ResolveKey("RSA", 4096));
    }

    [Fact]
    public void A_bootstrap_file_names_the_key()
    {
        Assert.Equal(("ECDSA", 384), File("IssuingCA:\n  Algorithm: ECDSA\n").IssuingCA.ResolveKey("RSA", 4096));
        Assert.Equal(("ECDSA", 256), File("IssuingCA:\n  Algorithm: ECDSA\n  KeySize: 256\n").IssuingCA.ResolveKey("RSA", 4096));
        Assert.Equal(("ML-DSA-65", 0), File("IssuingCA:\n  Algorithm: ML-DSA-65\n").IssuingCA.ResolveKey("RSA", 4096));
    }

    private static SetupRequest Request(string json)
        => JsonSerializer.Deserialize<SetupRequest>(json, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;

    private static YamlBootstrapLoader.BootstrapConfig File(string yaml)
    {
        var path = Path.Combine(Path.GetTempPath(), $"issuing-ca-{Guid.NewGuid():N}.yaml");
        try
        {
            System.IO.File.WriteAllText(path, yaml);
            return YamlBootstrapLoader.Load(path);
        }
        finally
        {
            System.IO.File.Delete(path);
        }
    }
}
