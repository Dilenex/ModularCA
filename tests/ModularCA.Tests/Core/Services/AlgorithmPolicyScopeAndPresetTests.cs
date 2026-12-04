using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The scope of a rule of the algorithm policy (roadmap Q1.4a): a forbidden algorithm or a sunset
/// rule applies to every certificate, to CA certificates or to end-entity certificates. A rule
/// stored before scopes existed has none written and keeps its meaning.
/// </summary>
public class AlgorithmRuleScopeTests
{
    private static readonly DateTime Now = new(2030, 6, 15, 12, 0, 0, DateTimeKind.Utc);

    private static bool Blocked(CertPolicyConfig policy, string keyAlgorithm, string keySize, string signature, bool isCa)
        => AlgorithmPolicyEvaluation.Evaluate(policy, keyAlgorithm, keySize, signature, isCa, Now).Any(f => f.Blocks);

    private static List<PolicyViolation> ThroughTheService(CertPolicyConfig policy, string keyAlgorithm, string keySize, string signature, bool isCa)
        => new CertPolicyService(new SystemConfig { CertPolicy = policy }, NullLogger<CertPolicyService>.Instance)
            .Evaluate(new CertificateIssuanceContext
            {
                KeyAlgorithm = keyAlgorithm, KeySize = keySize, SignatureAlgorithm = signature, IsCaCertificate = isCa,
                SubjectAlternativeNames = ["DNS:host.example.test"],
            });

    /// <summary>
    /// CA or leaf, forbidden or sunset, before or after the date, for each of the three scopes:
    /// a rule refuses exactly when its scope covers the certificate and it is in force.
    /// </summary>
    [Fact]
    public void A_rule_refuses_when_its_scope_covers_the_certificate_and_it_is_in_force()
    {
        var cases = 0;
        foreach (var (prefix, coversCa, coversLeaf) in new[] { ("", true, true), ("CA:", true, false), ("EndEntity:", false, true), ("ca:", true, false), ("endentity:", false, true) })
            foreach (var kind in new[] { "forbidden", "sunset" })
                foreach (var afterDate in new[] { false, true })
                    foreach (var isCa in new[] { true, false })
                        foreach (var named in new[] { "RSA", "RSA-3072", "SHA256withRSAandMGF1" })
                        {
                            var policy = new CertPolicyConfig { ForbiddenAlgorithms = [], AlgorithmSunsetRules = [] };
                            if (kind == "forbidden")
                                policy.ForbiddenAlgorithms.Add(prefix + named);
                            else
                                policy.AlgorithmSunsetRules.Add($"{prefix}{named}:{(afterDate ? "2030-06-15" : "2031-06-15")}");

                            var expected = (isCa ? coversCa : coversLeaf) && (kind == "forbidden" || afterDate);
                            var what = $"{kind} '{prefix}{named}', {(afterDate ? "after" : "before")} the date, {(isCa ? "CA" : "leaf")} certificate";
                            Assert.True(expected == Blocked(policy, "RSA", "3072", "SHA256withRSAandMGF1", isCa), what);
                            // The same rule never touches a key it does not name.
                            Assert.False(Blocked(policy, "ML-DSA-65", "0", "ML-DSA-65", isCa), what + " (ML-DSA-65)");
                            Assert.False(Blocked(policy, "ECDSA", "P-256", "SHA256withECDSA", isCa), what + " (ECDSA)");
                            cases++;
                        }
        Assert.Equal(120, cases);
    }

    [Fact]
    public void Issuance_reads_the_scope_through_the_policy_service()
    {
        var past = DateTime.UtcNow.AddDays(-2).ToString("yyyy-MM-dd");
        var policy = new CertPolicyConfig
        {
            ForbiddenAlgorithms = ["CA:ECDSA"],
            AlgorithmSunsetRules = [$"EndEntity:Ed25519:{past}", $"CA:RSA:{DateTime.UtcNow.AddDays(30):yyyy-MM-dd}"],
        };

        var caEcdsa = Assert.Single(ThroughTheService(policy, "ECDSA", "P-384", "SHA384withECDSA", isCa: true));
        Assert.Equal(("ForbiddenAlgorithm", "Error", "Key algorithm \"ECDSA\" is forbidden for CA certificates by system policy."),
            (caEcdsa.Rule, caEcdsa.Severity, caEcdsa.Message));
        Assert.Empty(ThroughTheService(policy, "ECDSA", "P-384", "SHA384withECDSA", isCa: false));

        var leafEd = Assert.Single(ThroughTheService(policy, "Ed25519", "", "Ed25519", isCa: false));
        Assert.Equal(("AlgorithmSunset", "Error", $"Algorithm \"Ed25519\" has been sunset for end-entity certificates as of {past} and is no longer permitted for new certificates."),
            (leafEd.Rule, leafEd.Severity, leafEd.Message));
        Assert.Empty(ThroughTheService(policy, "Ed25519", "", "Ed25519", isCa: true));

        // Within 90 days of a scoped sunset: a warning for the certificates of its scope, nothing for the others.
        var pending = Assert.Single(ThroughTheService(policy, "RSA", "4096", "SHA256withRSAandMGF1", isCa: true));
        Assert.Equal(("AlgorithmSunsetPending", "Warning"), (pending.Rule, pending.Severity));
        Assert.Contains("will be sunset for CA certificates on", pending.Message);
        Assert.Empty(ThroughTheService(policy, "RSA", "4096", "SHA256withRSAandMGF1", isCa: false));

        // The policy off: nothing, as before.
        policy.Enabled = false;
        Assert.Empty(ThroughTheService(policy, "ECDSA", "P-384", "SHA384withECDSA", isCa: true));
    }

    /// <summary>
    /// What a policy stored before 0.4.7 held: signature algorithm names in the forbidden list
    /// and unscoped sunset rules. Each reads as scope "all" and refuses with the words it always
    /// used.
    /// </summary>
    [Fact]
    public void A_stored_rule_with_no_scope_means_what_it_meant()
    {
        var past = DateTime.UtcNow.AddDays(-400).ToString("yyyy-MM-dd");
        var near = DateTime.UtcNow.AddDays(45).ToString("yyyy-MM-dd");
        var policy = new CertPolicyConfig { AlgorithmSunsetRules = [$"RSA-2048:{past}", $"ECDSA-P-256 : {near}", "RSA:2048:2030-01-01", "nonsense", ""] };
        Assert.Equal(["SHA1WithRSA", "MD5WithRSA"], policy.ForbiddenAlgorithms);

        foreach (var isCa in new[] { false, true })
        {
            var sha1 = Assert.Single(ThroughTheService(policy, "RSA", "4096", "SHA1withRSA", isCa));
            Assert.Equal(("ForbiddenAlgorithm", "Error", "Signature algorithm \"SHA1withRSA\" is forbidden by system policy."), (sha1.Rule, sha1.Severity, sha1.Message));

            var sunset = Assert.Single(ThroughTheService(policy, "RSA", "2048", "SHA256withRSA", isCa));
            Assert.Equal(("AlgorithmSunset", "Error", $"Algorithm \"RSA-2048\" has been sunset as of {past} and is no longer permitted for new certificates."),
                (sunset.Rule, sunset.Severity, sunset.Message));

            var pending = Assert.Single(ThroughTheService(policy, "ECDSA", "P-256", "SHA256withECDSA", isCa));
            Assert.Equal(("AlgorithmSunsetPending", "Warning", $"Algorithm \"ECDSA-P-256\" will be sunset on {near}. Consider migrating to a stronger algorithm."),
                (pending.Rule, pending.Severity, pending.Message));

            Assert.Empty(ThroughTheService(policy, "RSA", "3072", "SHA256withRSA", isCa));
            Assert.Empty(ThroughTheService(policy, "ECDSA", "P-384", "SHA384withECDSA", isCa));
        }

        Assert.All(AlgorithmSunsetRule.ParseAll(policy.AlgorithmSunsetRules), rule => Assert.Equal(AlgorithmRuleScope.All, rule.Scope));
        Assert.All(ForbiddenAlgorithmRule.ParseAll(policy.ForbiddenAlgorithms), rule => Assert.Equal(AlgorithmRuleScope.All, rule.Scope));
    }

    /// <summary>
    /// New in 0.4.7: a forbidden entry names a key as a sunset rule does, so a key algorithm can
    /// be refused now and not only from a date. One refusal is reported, the signature's first.
    /// </summary>
    [Fact]
    public void A_forbidden_entry_names_a_key_algorithm_or_a_key_and_size_as_a_sunset_rule_does()
    {
        var policy = new CertPolicyConfig { ForbiddenAlgorithms = ["rsa-2048", "Ed448", "ECDSA", "SHA384withECDSA"] };

        Assert.Equal("Key algorithm \"rsa-2048\" is forbidden by system policy.", Assert.Single(ThroughTheService(policy, "RSA", "2048", "SHA256withRSA", false)).Message);
        Assert.Empty(ThroughTheService(policy, "RSA", "3072", "SHA256withRSA", false));
        // An EdDSA key signs under its own name, so the entry is met as a signature algorithm first.
        Assert.Equal("Signature algorithm \"Ed448\" is forbidden by system policy.", Assert.Single(ThroughTheService(policy, "Ed448", "", "Ed448", false)).Message);
        Assert.Equal("Key algorithm \"Ed448\" is forbidden by system policy.", Assert.Single(ThroughTheService(policy, "Ed448", "", "", false)).Message);
        Assert.Equal("Key algorithm \"ECDSA\" is forbidden by system policy.", Assert.Single(ThroughTheService(policy, "ECDSA", "P-256", "SHA256withECDSA", true)).Message);
        Assert.Equal("Signature algorithm \"SHA384withECDSA\" is forbidden by system policy.", Assert.Single(ThroughTheService(policy, "ECDSA", "P-384", "SHA384withECDSA", true)).Message);
    }

    [Theory]
    [InlineData("RSA-2048:2030-01-01", "RSA-2048", AlgorithmRuleScope.All)]
    [InlineData("CA:RSA-2048:2030-01-01", "RSA-2048", AlgorithmRuleScope.CaCertificates)]
    [InlineData("ca : ECDSA-P-256 : 2030-01-01", "ECDSA-P-256", AlgorithmRuleScope.CaCertificates)]
    [InlineData("EndEntity:SHA256withRSA:2030-01-01", "SHA256withRSA", AlgorithmRuleScope.EndEntityCertificates)]
    [InlineData("ENDENTITY:1.2.840.113549.1.1.4:2030-01-01", "1.2.840.113549.1.1.4", AlgorithmRuleScope.EndEntityCertificates)]
    public void A_sunset_rule_reads_with_or_without_a_scope(string stored, string algorithm, AlgorithmRuleScope scope)
    {
        Assert.True(AlgorithmSunsetRule.TryParse(stored, out var rule));
        Assert.Equal((algorithm, scope, new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc)), (rule.Algorithm, rule.Scope, rule.Date));
        Assert.Null(ConfigInputRules.AlgorithmSunsetRuleError(stored));

        var entry = stored[..stored.LastIndexOf(':')];
        Assert.True(ForbiddenAlgorithmRule.TryParse(entry, out var forbidden));
        Assert.Equal((algorithm, scope), (forbidden.Algorithm, forbidden.Scope));
        Assert.Equal(AlgorithmRuleScopes.Prefix(scope) + algorithm, forbidden.ToString());
        Assert.Null(ConfigInputRules.ForbiddenAlgorithmsError([entry]));
    }

    [Theory]
    [InlineData("Leaf:RSA:2030-01-01")]
    [InlineData("RSA:2048:2030-01-01")]
    [InlineData("CA::2030-01-01")]
    [InlineData("CA:EndEntity:RSA:2030-01-01")]
    [InlineData("CA:RSA 2048:2030-01-01")]
    public void A_scope_that_is_not_a_scope_is_refused_at_save_and_skipped_at_issuance(string stored)
    {
        Assert.NotNull(ConfigInputRules.AlgorithmSunsetRuleError(stored));
        var entry = stored[..stored.LastIndexOf(':')];
        if (!entry.Contains(' '))
        {
            Assert.False(AlgorithmSunsetRule.TryParse(stored, out _));
            Assert.False(ForbiddenAlgorithmRule.TryParse(entry, out _));
            Assert.NotNull(ConfigInputRules.ForbiddenAlgorithmsError(["SHA1withRSA", entry]));
        }
        var skipped = new List<string>();
        Assert.Empty(AlgorithmPolicyEvaluation.Evaluate(new CertPolicyConfig { ForbiddenAlgorithms = [entry], AlgorithmSunsetRules = [stored] },
            "RSA", "2048", "SHA256withRSA", isCaCertificate: true, Now.AddYears(5), skipped.Add));
        if (!entry.Contains(' '))
            Assert.Equal([stored], skipped);
    }

    [Fact]
    public void An_entry_with_no_colon_is_never_refused_at_save()
        => Assert.Null(ConfigInputRules.ForbiddenAlgorithmsError(["SHA1WithRSA", "MD5WithRSA", "SHA1 with RSA", "", "1.2.840.113549.1.1.4"]));

    /// <summary>The compliance scan's sunset finding follows a rule's scope, by the certificate's own basic constraints.</summary>
    [Fact]
    public void The_compliance_scan_applies_a_scoped_sunset_rule_to_the_certificates_of_its_scope()
    {
        var ca = TestCaMaterial.CreateCa("CN=Scope Test CA");
        var leaf = ca.Issue(BigInteger.Two, "CN=leaf.example.test");
        var subordinate = ca.Issue(BigInteger.Three, "CN=Subordinate CA", isCa: true);
        var until = leaf.NotAfter.ToUniversalTime();

        AlgorithmSunsetRule? Outlived(Org.BouncyCastle.X509.X509Certificate certificate, string rule)
            => ComplianceScanJob.OutlivedSunset(certificate, until, AlgorithmSunsetRule.ParseAll([rule]));

        Assert.NotNull(Outlived(leaf, "RSA:2020-01-01"));
        Assert.NotNull(Outlived(subordinate, "RSA:2020-01-01"));
        Assert.NotNull(Outlived(ca.Certificate, "RSA:2020-01-01"));

        Assert.Null(Outlived(leaf, "CA:RSA:2020-01-01"));
        Assert.NotNull(Outlived(subordinate, "CA:RSA:2020-01-01"));
        Assert.NotNull(Outlived(ca.Certificate, "CA:RSA:2020-01-01"));

        Assert.NotNull(Outlived(leaf, "EndEntity:RSA:2020-01-01"));
        Assert.Null(Outlived(subordinate, "EndEntity:RSA:2020-01-01"));
        Assert.Null(Outlived(ca.Certificate, "EndEntity:RSA:2020-01-01"));
    }

    /// <summary>
    /// The readiness report counts live end-entity certificates, so a rule for CA certificates
    /// only gives no date to count against and no count; one for end-entity certificates counts
    /// as an unscoped rule does. Every rule is listed with its scope.
    /// </summary>
    [Fact]
    public async Task The_readiness_report_counts_only_the_rules_that_apply_to_end_entity_certificates()
    {
        using var db = InMemoryDbContextFactory.Create();
        var world = PostQuantumReadinessWorld.Seed(db);
        world.Config.CertPolicy.ForbiddenAlgorithms = ["SHA1withRSA", "CA:RSA", "EndEntity:ECDSA-P-256"];

        world.Config.CertPolicy.AlgorithmSunsetRules = ["RSA:2020-01-01"];
        var unscoped = (await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance)).AlgorithmPolicy;
        var counted = unscoped.CertificatesOutlivingClassicalSunset;
        Assert.True(counted > 0);

        world.Config.CertPolicy.AlgorithmSunsetRules = ["EndEntity:RSA:2020-01-01"];
        var endEntity = (await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance)).AlgorithmPolicy;
        Assert.Equal(counted, endEntity.CertificatesOutlivingClassicalSunset);
        var endEntityRule = Assert.Single(endEntity.Rules, r => r.Kind == ReadinessPolicyRule.KindSunset);
        Assert.Equal(("RSA", ReadinessPolicyRule.ScopeEndEntity, AlgorithmFamily.Classical, counted), (endEntityRule.Algorithm, endEntityRule.Scope, endEntityRule.Family, endEntityRule.LiveCertificatesAfter));

        world.Config.CertPolicy.AlgorithmSunsetRules = ["CA:RSA:2020-01-01"];
        var caOnly = (await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance)).AlgorithmPolicy;
        Assert.Null(caOnly.CertificatesOutlivingClassicalSunset);
        Assert.Null(caOnly.EarliestClassicalSunset);
        var caRule = Assert.Single(caOnly.Rules, r => r.Kind == ReadinessPolicyRule.KindSunset);
        Assert.Equal(("RSA", ReadinessPolicyRule.ScopeCa, true, (int?)null), (caRule.Algorithm, caRule.Scope, caRule.InEffect, caRule.LiveCertificatesAfter));

        Assert.Equal(
            [("SHA1withRSA", ReadinessPolicyRule.ScopeAll, AlgorithmFamily.Classical), ("RSA", ReadinessPolicyRule.ScopeCa, AlgorithmFamily.Classical),
                ("ECDSA-P-256", ReadinessPolicyRule.ScopeEndEntity, AlgorithmFamily.Classical)],
            caOnly.Rules.Where(r => r.Kind == ReadinessPolicyRule.KindForbidden).Select(r => (r.Algorithm, r.Scope, r.Family)));
    }
}

/// <summary>
/// The two post-quantum presets of the algorithm policy (roadmap Q1.4a): what each writes, that
/// "post-quantum only" misses no classical algorithm the product can issue, and what a preset
/// stops beyond ordinary requests.
/// </summary>
public class AlgorithmPolicyPresetTests
{
    private static AlgorithmPolicyPreset Preset(string id) => AlgorithmPolicyPresets.All.Single(p => p.Id == id);

    /// <summary>The policy a new install holds with the preset filled in, as the console's editor fills it: what was there, then the preset's entries.</summary>
    private static CertPolicyConfig PostQuantumOnly() => new()
    {
        ForbiddenAlgorithms = [.. new CertPolicyConfig().ForbiddenAlgorithms, .. Preset(AlgorithmPolicyPresets.PostQuantumOnly).ForbiddenAlgorithms],
    };

    private static CertPolicyConfig PostQuantumCas(DateOnly leavesUntil)
    {
        var preset = Preset(AlgorithmPolicyPresets.PostQuantumCas);
        return new CertPolicyConfig
        {
            ForbiddenAlgorithms = [.. new CertPolicyConfig().ForbiddenAlgorithms, .. preset.ForbiddenAlgorithms],
            AlgorithmSunsetRules = preset.SunsetAlgorithms.Select(a => $"{a}:{leavesUntil:yyyy-MM-dd}").ToList(),
        };
    }

    private static bool Refused(CertPolicyConfig policy, string keyAlgorithm, string? keySize, string signature, bool isCa, DateTime? now = null)
        => AlgorithmPolicyEvaluation.Evaluate(policy, keyAlgorithm, keySize ?? string.Empty, signature, isCa, now ?? DateTime.UtcNow).Any(f => f.Blocks);

    /// <summary>Every classical key the key policy allows, with the sizes and curves a request row records for it.</summary>
    private static IEnumerable<(string Algorithm, string? KeySize)> ClassicalKeysTheProductIssues()
    {
        var sizes = new string?[] { null, "1024", "2048", "3072", "4096", "7680", "8192", "P-256", "P-384", "P-521", "256", "384", "521", "secp256r1" };
        foreach (var algorithm in new[] { "RSA", "ECDSA", "Ed25519", "Ed448" })
            foreach (var size in sizes)
            {
                if (KeyAlgorithmPolicy.IsAllowed(algorithm, size))
                    yield return (algorithm, size);
            }
        foreach (var (algorithm, size) in ServerKeyOptionsResolver.Catalog)
        {
            if (AlgorithmFamily.OfName(algorithm) == AlgorithmFamily.Classical)
                yield return (algorithm, size);
        }
    }

    [Fact]
    public void The_classical_names_come_from_the_seeded_lists_and_are_the_ones_expected()
    {
        Assert.Equal(
            ["RSA", "ECDSA", "Ed25519", "Ed448",
                "RSA-2048", "RSA-3072", "RSA-4096", "RSA-7680", "RSA-8192", "ECDSA-P-256", "ECDSA-P-384", "ECDSA-P-521",
                "SHA256withRSA", "SHA384withRSA", "SHA512withRSA", "SHA256withRSAandMGF1", "SHA384withRSAandMGF1", "SHA512withRSAandMGF1",
                "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA"],
            AlgorithmPolicyPresets.ClassicalAlgorithms);

        // Derived, not copied: each classical name of a seeded list is there, and nothing post-quantum or composite is.
        foreach (var name in KeyAlgorithmPolicy.SeededKeyAlgorithms.Concat(KeyAlgorithmPolicy.SeededSignatureAlgorithms))
            Assert.Equal(AlgorithmFamily.OfName(name) == AlgorithmFamily.Classical, AlgorithmPolicyPresets.ClassicalAlgorithms.Contains(name));
        foreach (var size in KeyAlgorithmPolicy.SeededKeySizes)
            Assert.Contains(AlgorithmPolicyPresets.ClassicalAlgorithms, a => a.EndsWith("-" + size, StringComparison.Ordinal));
        Assert.All(AlgorithmPolicyPresets.ClassicalAlgorithms, a => Assert.Equal(AlgorithmFamily.Classical, AlgorithmFamily.OfName(a)));
    }

    /// <summary>
    /// The completeness check: no classical key the product can issue, under either RSA padding
    /// or any hash, as a CA or as a leaf, gets past "post-quantum only".
    /// </summary>
    [Fact]
    public void Post_quantum_only_refuses_every_classical_key_the_product_can_issue()
    {
        var policy = PostQuantumOnly();
        var keys = ClassicalKeysTheProductIssues().Distinct().ToList();
        Assert.Contains(("RSA", "2048"), keys);
        Assert.Contains(("ECDSA", "P-521"), keys);
        Assert.Contains(("Ed25519", (string?)null), keys);
        Assert.Contains(("Ed448", (string?)null), keys);

        var classicalSignatures = KeyAlgorithmPolicy.SeededSignatureAlgorithms.Where(s => AlgorithmFamily.OfName(s) == AlgorithmFamily.Classical).ToList();
        Assert.Contains("SHA256withRSAandMGF1", classicalSignatures);
        Assert.Contains("SHA256withRSA", classicalSignatures);
        foreach (var (algorithm, size) in keys)
            foreach (var isCa in new[] { false, true })
            {
                // Under the signature the server gives the key, and under every other classical one: both RSA paddings, each hash.
                foreach (var signature in classicalSignatures.Append(KeyAlgorithmPolicy.ResolveSignatureAlgorithm(algorithm, size)))
                    Assert.True(Refused(policy, algorithm, size, signature, isCa), $"{algorithm} {size} signed {signature} was not refused");
                // A request signature the product has no seeded name for is still refused, by its key.
                Assert.True(Refused(policy, algorithm, size, "SHA3-256withSomethingNew", isCa), $"{algorithm} {size} was not refused by its key");
            }

        // And by the signature alone, whatever key a request row records.
        foreach (var signature in KeyAlgorithmPolicy.SeededSignatureAlgorithms.Where(s => AlgorithmFamily.OfName(s) == AlgorithmFamily.Classical))
            Assert.True(Refused(policy, "not-recorded", null, signature, isCa: false), signature);
    }

    [Fact]
    public void Post_quantum_only_leaves_ml_dsa_slh_dsa_and_every_composite_alone()
    {
        var policy = PostQuantumOnly();
        var postQuantum = new[] { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" }
            .Concat(KeyAlgorithmPolicy.SeededSlhDsaSets)
            .Concat(CompositeMlDsaAlgorithm.All.Where(c => c.IsSupported).Select(c => c.ProductName))
            .ToList();
        Assert.Equal(3 + 12 + CompositeMlDsaAlgorithm.All.Count(c => c.IsSupported), postQuantum.Count);

        foreach (var algorithm in postQuantum)
            foreach (var isCa in new[] { false, true })
                Assert.False(Refused(policy, algorithm, null, KeyAlgorithmPolicy.ResolveSignatureAlgorithm(algorithm, (string?)null), isCa), algorithm);

        // What the policy held before is kept: the preset adds, it does not replace.
        Assert.Equal(["SHA1WithRSA", "MD5WithRSA"], policy.ForbiddenAlgorithms.Take(2));
        Assert.Equal(2 + AlgorithmPolicyPresets.ClassicalAlgorithms.Count, policy.ForbiddenAlgorithms.Count);
        Assert.Empty(Preset(AlgorithmPolicyPresets.PostQuantumOnly).SunsetAlgorithms);
        Assert.Equal([AlgorithmPolicyPresets.PostQuantumOnly, AlgorithmPolicyPresets.PostQuantumCas], AlgorithmPolicyPresets.All.Select(p => p.Id));
    }

    [Fact]
    public void Post_quantum_cas_refuses_a_classical_ca_now_and_a_classical_leaf_from_the_date()
    {
        var date = new DateOnly(2031, 1, 1);
        var policy = PostQuantumCas(date);
        var before = new DateTime(2030, 6, 1, 0, 0, 0, DateTimeKind.Utc);
        var onTheDay = new DateTime(2031, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        Assert.All(policy.ForbiddenAlgorithms.Skip(2), entry => Assert.StartsWith("CA:", entry));
        Assert.All(policy.AlgorithmSunsetRules, rule => Assert.Matches(@"^EndEntity:[^:]+:2031-01-01$", rule));
        Assert.Equal(AlgorithmPolicyPresets.ClassicalAlgorithms.Count, policy.AlgorithmSunsetRules.Count);

        foreach (var (algorithm, size, signature) in new[] { ("RSA", "3072", "SHA256withRSAandMGF1"), ("ECDSA", "P-384", "SHA384withECDSA"), ("Ed25519", "", "Ed25519"), ("Ed448", "", "Ed448") })
        {
            Assert.True(Refused(policy, algorithm, size, signature, isCa: true, before), $"{algorithm} CA before the date");
            Assert.True(Refused(policy, algorithm, size, signature, isCa: true, onTheDay), $"{algorithm} CA from the date");
            Assert.False(Refused(policy, algorithm, size, signature, isCa: false, before), $"{algorithm} leaf before the date");
            Assert.True(Refused(policy, algorithm, size, signature, isCa: false, onTheDay), $"{algorithm} leaf from the date");
        }
        foreach (var algorithm in new[] { "ML-DSA-65", "SLH-DSA-SHAKE-256S", "MLDSA65-ECDSA-P384-SHA512" })
            foreach (var isCa in new[] { false, true })
                Assert.False(Refused(policy, algorithm, "", algorithm, isCa, onTheDay), algorithm);

        // What the preset writes passes the save-time checks.
        Assert.Null(ConfigInputRules.AlgorithmSunsetRulesError(policy.AlgorithmSunsetRules));
        Assert.Null(ConfigInputRules.ForbiddenAlgorithmsError(policy.ForbiddenAlgorithms));
    }

    /// <summary>
    /// What the editor's warning says, shown to be so: the policy looks at a certificate's own
    /// key, so under "post-quantum only" the certificates a classical CA issues to itself and the
    /// console's Web TLS certificate, which is RSA or ECDSA by rule, are refused like any other.
    /// Being an infrastructure certificate exempts nothing.
    /// </summary>
    [Theory]
    [InlineData("ECDSA", "P-256", "SHA256withECDSA")]
    [InlineData("RSA", "3072", "SHA256withRSAandMGF1")]
    [InlineData("RSA", "2048", "SHA256withRSA")]
    [InlineData("Ed25519", "", "Ed25519")]
    public void Post_quantum_only_refuses_an_infrastructure_certificate_with_a_classical_key(string algorithm, string size, string signature)
    {
        var violations = new CertPolicyService(new SystemConfig { CertPolicy = PostQuantumOnly() }, NullLogger<CertPolicyService>.Instance)
            .Evaluate(new CertificateIssuanceContext
            {
                KeyAlgorithm = algorithm, KeySize = size, SignatureAlgorithm = signature, IsInfrastructureCert = true,
                SubjectAlternativeNames = ["DNS:ca.example.test"],
            });

        Assert.Contains(violations, v => v.Rule == "ForbiddenAlgorithm" && v.Severity == "Error");
    }

    /// <summary>
    /// Through CA creation and issuance. A root is self-signed and used to meet no policy at all;
    /// it meets the algorithm rules now. Under "post-quantum only" a classical root and a
    /// classical intermediate are refused, an ML-DSA-65 hierarchy is made, and a classical CA
    /// made earlier cannot reissue its OCSP responder: its helper key follows its own family.
    /// </summary>
    [Fact]
    public async Task Post_quantum_only_through_ca_creation()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        w.EnforceConfiguredPolicy();
        var earlier = await w.Creation.CreateRootAsync("Earlier Classical Root", "Acme", null, null, null, "US", "ECDSA", 384, 5, null, w.SpaceId);

        w.Config.CertPolicy.ForbiddenAlgorithms = PostQuantumOnly().ForbiddenAlgorithms;

        var root = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() =>
            w.Creation.CreateRootAsync("Classical Root", "Acme", null, null, null, "US", "ECDSA", 384, 5, null, w.SpaceId));
        Assert.Contains("[ForbiddenAlgorithm]", root.Message);
        Assert.DoesNotContain(w.Db.CertificateAuthorities.Select(c => c.Name).ToList(), name => name == "Classical Root");

        var pqRoot = await w.Creation.CreateRootAsync("PQ Root", "Acme", null, null, null, "US", "ML-DSA-65", 0, 5, null, w.SpaceId);
        var pqRootRow = w.Db.Certificates.Single(c => c.CertificateId == pqRoot.CertificateId);
        await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => w.Creation.CreateIntermediateAsync(
            pqRoot, pqRootRow, "Classical Issuing", "Acme", null, null, null, "US", "RSA", 3072, 2, null, w.SpaceId));
        var issuing = await w.Creation.CreateIntermediateAsync(pqRoot, pqRootRow, "PQ Issuing", "Acme", null, null, null, "US", "ML-DSA-87", 0, 2, null, w.SpaceId);
        Assert.NotNull(issuing.OcspResponderCertificateId);

        var reissue = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() =>
            w.Creation.ReissueInfrastructureCertsAsync(earlier.Id, reissueOcsp: true, reissueTsa: false));
        Assert.Contains("ECDSA", reissue.Message);
    }

    [Fact]
    public async Task Post_quantum_cas_refuses_a_classical_root_and_still_lets_a_classical_ca_serve_itself_until_the_date()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        w.EnforceConfiguredPolicy();
        var earlier = await w.Creation.CreateRootAsync("Earlier Classical Root", "Acme", null, null, null, "US", "ECDSA", 384, 5, null, w.SpaceId);
        var policy = PostQuantumCas(DateOnly.FromDateTime(DateTime.UtcNow.AddYears(2)));
        w.Config.CertPolicy.ForbiddenAlgorithms = policy.ForbiddenAlgorithms;
        w.Config.CertPolicy.AlgorithmSunsetRules = policy.AlgorithmSunsetRules;

        await Assert.ThrowsAsync<CertificatePolicyViolationException>(() =>
            w.Creation.CreateRootAsync("Classical Root", "Acme", null, null, null, "US", "RSA", 4096, 5, null, w.SpaceId));
        var earlierRow = w.Db.Certificates.Single(c => c.CertificateId == earlier.CertificateId);
        await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => w.Creation.CreateIntermediateAsync(
            earlier, earlierRow, "Classical Issuing", "Acme", null, null, null, "US", "ECDSA", 256, 2, null, w.SpaceId));

        // The classical CA's own OCSP responder is an end-entity certificate: allowed until the date.
        var reissued = await w.Creation.ReissueInfrastructureCertsAsync(earlier.Id, reissueOcsp: true, reissueTsa: false);
        Assert.NotNull(reissued.NewOcspResponderSerial);
    }
}
