using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// An end-entity certificate carries the profile's key usages its key can perform, and no others;
/// and from 0.4.6 no new CA takes an Ed448 key.
/// </summary>
public sealed class SubjectKeyUsageRulesTests
{
    private const int Signature = KeyUsage.DigitalSignature;
    private const int Encipher = KeyUsage.KeyEncipherment;
    private const int Data = KeyUsage.DataEncipherment;
    private const int Agree = KeyUsage.KeyAgreement;
    private static readonly string[] Names = ["digitalSignature", "keyEncipherment"];

    private static AsymmetricKeyParameter Key(string algorithm) => algorithm switch
    {
        "RSA" => KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048").Public,
        "ECDSA" => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public,
        _ => KeyAlgorithmPolicy.GenerateKeyPair(algorithm, "").Public,
    };

    [Theory]
    [InlineData("RSA", Signature | Encipher | Data | Agree, Signature | Encipher | Data | Agree)]
    [InlineData("ECDSA", Signature | Encipher | Data | Agree, Signature | Agree)]
    [InlineData("Ed25519", Signature | Encipher | Data | Agree, Signature)]
    [InlineData("Ed448", Signature | Encipher | Data | Agree, Signature)]
    [InlineData("ML-DSA-44", Signature | Encipher, Signature)]
    [InlineData("ECDSA", Signature | Encipher, Signature)]
    [InlineData("ECDSA", Signature, Signature)]
    public void A_certificate_carries_only_the_usages_its_key_can_perform(string algorithm, int asked, int carried)
    {
        var kept = SubjectKeyUsageRules.ForSubjectKey(isCa: false, Key(algorithm), asked, Names, out var removed);

        Assert.Equal(carried, kept);
        Assert.Equal(asked & ~carried, removed);
    }

    [Fact]
    public void A_ca_certificate_and_an_empty_list_are_left_as_they_are()
    {
        var key = Key("ECDSA");

        Assert.Equal(KeyUsage.KeyCertSign | Encipher, SubjectKeyUsageRules.ForSubjectKey(isCa: true, key, KeyUsage.KeyCertSign | Encipher, Names, out var removedOfCa));
        Assert.Equal(0, removedOfCa);
        Assert.Equal(0, SubjectKeyUsageRules.ForSubjectKey(isCa: false, key, 0, [], out var removedOfNone));
        Assert.Equal(0, removedOfNone);
    }

    [Theory]
    [InlineData("ECDSA", Encipher)]
    [InlineData("Ed25519", Encipher | Agree)]
    [InlineData("ML-DSA-44", Data)]
    public void A_profile_that_leaves_the_key_nothing_is_refused(string algorithm, int asked)
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() =>
            SubjectKeyUsageRules.ForSubjectKey(isCa: false, Key(algorithm), asked, ["keyEncipherment"], out _));

        Assert.Equal("MCA-CFG-024", refused.Code);
        Assert.Contains("keyEncipherment", refused.Message);
        Assert.Contains("digitalSignature", refused.Remediation);
    }

    /// <summary>
    /// The usages a profile's algorithm name rules out are those the key itself rules out when
    /// the certificate is built, so the save-time check and the signing-time check agree.
    /// </summary>
    [Theory]
    [InlineData("RSA")]
    [InlineData("ECDSA")]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-87")]
    [InlineData("SLH-DSA-SHA2-128F")]
    public void A_named_algorithm_rules_out_what_its_key_rules_out(string algorithm)
    {
        Assert.Equal(SubjectKeyUsageRules.UnusableMask(Key(algorithm)), SubjectKeyUsageRules.UnusableMaskForAlgorithm(algorithm));
        Assert.Equal(SubjectKeyUsageRules.UnusableMaskForAlgorithm(algorithm), SubjectKeyUsageRules.UnusableMaskForAlgorithm(" " + algorithm.ToLowerInvariant() + " "));
    }

    [Theory]
    [InlineData("DSA")]
    [InlineData("")]
    [InlineData(null)]
    public void An_algorithm_name_it_does_not_know_is_not_judged(string? algorithm)
        => Assert.Null(SubjectKeyUsageRules.UnusableMaskForAlgorithm(algorithm));

    /// <summary>
    /// A profile is refused when it is saved only when its usages leave every key it allows
    /// nothing: then no certificate at all could be issued from it. One that leaves some of its
    /// keys something is saved, and a certificate for a key it leaves nothing is refused when it
    /// is built.
    /// </summary>
    [Theory]
    [InlineData(Encipher, "ECDSA", true)]
    [InlineData(Encipher, "ECDSA,Ed25519,ML-DSA-65", true)]
    [InlineData(Encipher | Data, "Ed25519,Ed448", true)]
    [InlineData(Agree, "Ed25519,SLH-DSA-SHA2-128F", true)]
    [InlineData(Encipher | Agree, "Ed25519", true)]
    [InlineData(Encipher, "RSA,ECDSA", false)]
    [InlineData(Encipher | Agree, "ECDSA,Ed25519", false)]
    [InlineData(Signature | Encipher, "ECDSA,Ed25519", false)]
    [InlineData(Encipher, "", false)]
    [InlineData(Encipher, "ECDSA,DSA", false)]
    [InlineData(0, "ECDSA", false)]
    public void A_profile_is_refused_when_its_usages_leave_every_allowed_key_nothing(int usages, string algorithms, bool refused)
    {
        var allowed = algorithms.Split(',', StringSplitOptions.RemoveEmptyEntries);

        var refusal = SubjectKeyUsageRules.ProfileRefusal(isCaProfile: false, usages, ["keyEncipherment"], allowed);

        Assert.Equal(refused, refusal != null);
        if (refusal == null)
            return;
        Assert.Equal("MCA-CFG-024", refusal.Code);
        Assert.Contains("keyEncipherment", refusal.Message);
        Assert.All(allowed, a => Assert.Contains(a, refusal.Message));
        Assert.Contains("digitalSignature", refusal.Remediation);
    }

    [Fact]
    public void A_ca_profile_is_not_judged_by_the_end_entity_rule()
        => Assert.Null(SubjectKeyUsageRules.ProfileRefusal(isCaProfile: true, Encipher, ["keyEncipherment"], ["ECDSA"]));

    [Theory]
    [InlineData("Ed448", 0)]
    [InlineData("ed448", 384)]
    [InlineData(" ED448 ", 0)]
    public void A_new_ca_does_not_take_an_ed448_key(string algorithm, int size)
    {
        var refusal = CaKeyPolicy.RefusalForNewCa(algorithm, size);

        Assert.Equal(CaKeyPolicy.Ed448Refusal, refusal);
        Assert.Contains("Ed25519 or ECDSA P-384", refusal);
        Assert.Contains("Existing CAs are not affected", refusal);
        Assert.Equal(refusal, CaKeyPolicy.RefusalForNewCa(algorithm, size.ToString()));
        Assert.Equal(refusal, CaKeyPolicy.RefusalForNewCa(algorithm, (string?)null));
        // The algorithm itself stays known: an end-entity key, and a CA that has one, are not this rule's.
        Assert.True(KeyAlgorithmPolicy.IsAllowed(algorithm.Trim(), size));
    }
}
