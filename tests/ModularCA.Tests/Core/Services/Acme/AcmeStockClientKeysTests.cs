using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// Whether certbot, acme.sh, Caddy and Traefik, which make RSA or ECDSA keys, can be issued a
/// certificate at a CA, judged the way issuance judges it: PQC Only mode, or an algorithm policy
/// that refuses every key they make. One key they make that is still issued is enough.
/// </summary>
public sealed class AcmeStockClientKeysTests
{
    private static ICertPolicyService Policy(Action<CertPolicyConfig>? change = null)
    {
        var config = new SystemConfig();
        change?.Invoke(config.CertPolicy);
        return new CertPolicyService(config, NullLogger<CertPolicyService>.Instance);
    }

    private static List<string> PostQuantumOnly()
        => [.. AlgorithmPolicyPresets.All.Single(p => p.Id == AlgorithmPolicyPresets.PostQuantumOnly).ForbiddenAlgorithms];

    [Fact]
    public void The_default_policy_issues_the_keys_the_common_clients_make()
        => Assert.Null(AcmeStockClientKeys.Refusal(Policy(), null));

    [Fact]
    public void Pqc_only_mode_refuses_them_and_says_where_it_is_on()
    {
        var refusal = AcmeStockClientKeys.Refusal(Policy(), "space 'Lab'");

        Assert.NotNull(refusal);
        Assert.Contains("PQC Only is on for space 'Lab'", refusal);
        Assert.Contains("certbot", refusal, StringComparison.OrdinalIgnoreCase);
        Assert.InRange(refusal!.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length, 20, 40);
    }

    [Fact]
    public void The_post_quantum_only_preset_refuses_them()
    {
        var refusal = AcmeStockClientKeys.Refusal(Policy(p => p.ForbiddenAlgorithms = PostQuantumOnly()), null);

        Assert.NotNull(refusal);
        Assert.Contains("algorithm policy", refusal);
        Assert.InRange(refusal!.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length, 20, 40);
    }

    [Fact]
    public void One_key_they_make_that_is_still_issued_is_enough()
    {
        var allButP256 = PostQuantumOnly()
            .Where(a => !string.Equals(a, "ECDSA", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(a, "ECDSA-P-256", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(a, "SHA256withECDSA", StringComparison.OrdinalIgnoreCase))
            .ToList();

        Assert.Null(AcmeStockClientKeys.Refusal(Policy(p => p.ForbiddenAlgorithms = allButP256), null));
    }

    [Fact]
    public void A_policy_that_is_switched_off_refuses_nothing()
        => Assert.Null(AcmeStockClientKeys.Refusal(Policy(p => { p.ForbiddenAlgorithms = PostQuantumOnly(); p.Enabled = false; }), null));

    [Fact]
    public void A_sunset_rule_past_its_date_refuses_as_a_forbidden_entry_does()
    {
        var sunset = AlgorithmPolicyPresets.All.Single(p => p.Id == AlgorithmPolicyPresets.PostQuantumCas).SunsetAlgorithms
            .Select(rule => $"{rule}:2020-01-01").ToList();

        Assert.NotNull(AcmeStockClientKeys.Refusal(Policy(p => p.AlgorithmSunsetRules = sunset), null));
    }

    private static IssuanceValidationService Validation()
        => new(InMemoryDbContextFactory.Create(), NullLogger<IssuanceValidationService>.Instance);

    [Fact]
    public void A_certificate_profile_that_admits_no_rsa_or_ecdsa_key_refuses_them_and_is_named()
    {
        var postQuantum = new EffectiveCertProfile { Name = "PQ servers", AllowedKeyAlgorithms = "[\"ML-DSA-65\",\"ML-DSA-87\"]" };

        var refusal = AcmeStockClientKeys.Refusal(Policy(), null, postQuantum, Validation());

        Assert.NotNull(refusal);
        Assert.Contains("\"PQ servers\"", refusal);
        Assert.InRange(refusal!.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length, 20, 40);
    }

    [Fact]
    public void A_certificate_profile_that_admits_one_of_their_keys_refuses_nothing()
    {
        var withEcdsa = new EffectiveCertProfile { Name = "Servers", AllowedKeyAlgorithms = "[\"ML-DSA-65\",\"ECDSA\"]" };
        var open = new EffectiveCertProfile { Name = "Any" };

        Assert.Null(AcmeStockClientKeys.Refusal(Policy(), null, withEcdsa, Validation()));
        Assert.Null(AcmeStockClientKeys.Refusal(Policy(), null, open, Validation()));
    }
}
