using ModularCA.Bootstrap;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The Issuing CA's name when setup is given none: the organization's own
/// (<see cref="KeyFamilyDefaults.IssuingCaName"/>), or "ModularCA Issuing CA 1" where setup would
/// refuse that, said on the console. A name the operator wrote is never replaced. In the console
/// capture collection, since <see cref="BootstrapIssuingCa.ReportNameFallback"/> writes to it.
/// </summary>
[Collection(ConsoleCaptureCollection.Name)]
public sealed class BootstrapIssuingCaNameTests
{
    /// <summary>A bootstrap.yaml with <paramref name="yaml"/>, loaded.</summary>
    private static YamlBootstrapLoader.BootstrapConfig LoadYaml(string yaml)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, yaml);
            return YamlBootstrapLoader.Load(path);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// A file or request that never mentions the Issuing CA is not stopped by the name made from
    /// its organization: where setup would refuse that name, the plan takes
    /// "ModularCA Issuing CA 1", which passes, and says so on the console.
    /// </summary>
    [Theory]
    [InlineData("Müller GmbH", "müller-gmbh-issuing-ca-1")]
    [InlineData("Space Systems", "reserved prefix")]
    [InlineData("System Integrators", "reserved prefix")]
    [InlineData("Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abcdefghij Abcdefghij", "characters")]
    public void An_organization_whose_name_would_be_refused_gets_the_fallback_name(string organization, string reason)
    {
        var config = LoadYaml($"CA:\n  Subject:\n    CN: \"Example CA R1\"\n    O: \"{organization}\"\n  Algorithm: ECDSA\n  KeySize: 384\n");
        var plan = BootstrapIssuingCa.PlanFrom(config)!;

        Assert.Equal(KeyFamilyDefaults.FallbackIssuingCaName, plan.CommonName);
        Assert.True(plan.NameDefaulted);
        Assert.Equal(KeyFamilyDefaults.IssuingCaNameFor(organization).Refused, plan.RefusedDefaultName);
        BootstrapIssuingCa.EnsureUsable(plan, "Example CA R1", false, "bootstrap.yaml's IssuingCA.", 20);

        var said = Console(() => BootstrapIssuingCa.ReportNameFallback(plan, "bootstrap.yaml's IssuingCA."));
        Assert.StartsWith("(i) The Issuing CA is named 'ModularCA Issuing CA 1'", said);
        Assert.Contains("bootstrap.yaml's IssuingCA.CN", said);
        Assert.Contains(reason, said);

        var request = new SetupRequest { Organization = new SetupOrganization { Name = organization } };
        var wizardPlan = BootstrapIssuingCa.PlanFrom(request)!;
        Assert.Equal(KeyFamilyDefaults.FallbackIssuingCaName, wizardPlan.CommonName);
        Assert.Contains("issuingCa.commonName", Console(() => BootstrapIssuingCa.ReportNameFallback(wizardPlan, "issuingCa.")));
    }

    [Fact]
    public void A_name_from_the_organization_that_passes_is_kept_and_nothing_is_said()
    {
        var plan = BootstrapIssuingCa.PlanFrom(LoadYaml("CA:\n  Subject:\n    CN: \"Example CA R1\"\n    O: \"A+B Corp\"\n"))!;

        Assert.Equal("A+B Corp Issuing CA 1", plan.CommonName);
        Assert.Null(plan.RefusedDefaultName);
        Assert.Equal(string.Empty, Console(() => BootstrapIssuingCa.ReportNameFallback(plan, "bootstrap.yaml's IssuingCA.")));
    }

    /// <summary>A name the operator wrote is refused as before, never replaced by the fallback.</summary>
    [Theory]
    [InlineData("Müller GmbH Issuing CA")]
    [InlineData("Space Issuing CA")]
    public void A_name_the_operator_wrote_is_still_refused(string name)
    {
        var plan = BootstrapIssuingCa.PlanFrom(LoadYaml($"CA:\n  Subject:\n    CN: \"Example CA R1\"\n    O: \"Example\"\nIssuingCA:\n  CN: \"{name}\"\n"))!;

        Assert.Equal(name, plan.CommonName);
        Assert.False(plan.NameDefaulted);
        Assert.Throws<ConfigurationValidationException>(() => BootstrapIssuingCa.EnsureUsable(plan, "Example CA R1", false, "bootstrap.yaml's IssuingCA.", 20));
    }

    /// <summary>When the generated name is the root's, the refusal names the field to set and the way to make no Issuing CA.</summary>
    [Fact]
    public void A_generated_name_that_is_the_roots_is_refused_naming_the_field_and_the_opt_out()
    {
        var plan = BootstrapIssuingCa.PlanFrom(LoadYaml("CA:\n  Subject:\n    CN: \"ModularCA Issuing CA 1\"\n    O: \"Müller GmbH\"\n"))!;

        var file = Assert.Throws<ConfigurationValidationException>(() =>
            BootstrapIssuingCa.EnsureUsable(plan, "ModularCA Issuing CA 1", false, "bootstrap.yaml's IssuingCA.", 20));
        Assert.Contains("bootstrap.yaml's IssuingCA.CN", file.Remediation);
        Assert.Contains("IssuingCA: Create: false", file.Remediation);
        Assert.Contains("generated", file.Message);

        var wizard = Assert.Throws<ConfigurationValidationException>(() =>
            BootstrapIssuingCa.EnsureUsable(plan, "ModularCA Issuing CA 1", false, "issuingCa.", 20));
        Assert.Contains("issuingCa.commonName", wizard.Remediation);
        Assert.Contains("issuingCa.create", wizard.Remediation);

        var written = new IssuingCaPlan("Example CA R1", "ECDSA", 384, 10);
        var refusal = Assert.Throws<ConfigurationValidationException>(() => BootstrapIssuingCa.EnsureUsable(written, "Example CA R1", false, "issuingCa.", 20));
        Assert.DoesNotContain("issuingCa.create", refusal.Remediation);
    }

    /// <summary>What <paramref name="action"/> writes to the console.</summary>
    private static string Console(Action action)
    {
        var before = System.Console.Out;
        using var writer = new StringWriter();
        System.Console.SetOut(writer);
        try
        {
            action();
        }
        finally
        {
            System.Console.SetOut(before);
        }
        return writer.ToString();
    }
}
