using ModularCA.Bootstrap;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// <see cref="BootstrapInputSections"/>: a setup request or bootstrap.yaml whose required section
/// deserialized to null is refused by name before the bootstrap changes anything, instead of
/// failing later with a null reference. Optional sections may be empty.
/// </summary>
public sealed class BootstrapInputSectionsTests
{
    [Fact]
    public void A_complete_setup_request_passes()
    {
        BootstrapInputSections.EnsureSetupSectionsPresent(new SetupRequest());
    }

    [Fact]
    public void A_setup_request_with_empty_sections_is_refused_naming_each()
    {
        var request = new SetupRequest { Admin = null!, WebTlsCertificate = null!, Security = null! };

        var ex = Assert.Throws<InvalidRequestException>(() => BootstrapInputSections.EnsureSetupSectionsPresent(request));

        Assert.Equal(ErrorCodes.RequestInvalid, ex.Code);
        Assert.Contains("admin", ex.Message);
        Assert.Contains("webTlsCertificate", ex.Message);
        Assert.DoesNotContain("security", ex.Message); // optional: the procedure reads it with ?.
    }

    /// <summary>
    /// The wizard's entry point answers the refusal as a failed setup response, before it reads
    /// any file or touches a database.
    /// </summary>
    [Fact]
    public void The_wizard_answers_an_empty_admin_section_with_a_refusal()
    {
        var response = BootstrapService.RunFromSetupRequest(new SetupRequest { Admin = null! });

        Assert.False(response.Success);
        Assert.Contains("admin", response.Message);
        Assert.Contains(ErrorCodes.RequestInvalid, response.Message);
    }

    [Fact]
    public void An_empty_issuing_ca_section_is_refused_and_a_missing_one_is_not()
    {
        var ex = Assert.Throws<InvalidRequestException>(() =>
            BootstrapInputSections.EnsureSetupSectionsPresent(new SetupRequest { IssuingCa = null! }));
        Assert.Contains("issuingCa", ex.Message);

        var path = Path.Combine(Path.GetTempPath(), $"bootstrap-{Guid.NewGuid():N}.yaml");
        try
        {
            File.WriteAllText(path, "CA:\n  ValidityYears: 10\nIssuingCA:\n");
            var bare = Assert.Throws<InvalidRequestException>(() => BootstrapInputSections.EnsureBootstrapSectionsPresent(YamlBootstrapLoader.Load(path)));
            Assert.Contains("IssuingCA", bare.Message);

            File.WriteAllText(path, "CA:\n  ValidityYears: 10\n");
            BootstrapInputSections.EnsureBootstrapSectionsPresent(YamlBootstrapLoader.Load(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// The wizard's entry point refuses an Issuing CA it could not make, and a root name with a
    /// comma, before it reads any file or touches a database.
    /// </summary>
    [Theory]
    [InlineData("Example CA R1", "Example CA R1", ErrorCodes.NameAlreadyTaken)]
    [InlineData("Example CA R1", "Example, CA R1 S1", ErrorCodes.RequestInvalid)]
    [InlineData("Example, CA R1", "Example CA R1 S1", ErrorCodes.RequestInvalid)]
    public void The_wizard_refuses_an_issuing_ca_it_could_not_make_before_any_change(string rootName, string issuingName, string code)
    {
        var request = new SetupRequest { IssuingCa = new SetupIssuingCa { CommonName = issuingName } };
        request.RootCa.CommonName = rootName;

        var response = BootstrapService.RunFromSetupRequest(request);

        Assert.False(response.Success);
        Assert.Contains(code, response.Message);
        Assert.Contains(code == ErrorCodes.RequestInvalid ? "comma" : "root CA's", response.Message);
    }

    [Fact]
    public void A_bootstrap_yaml_with_a_bare_section_key_is_refused_naming_it()
    {
        var path = Path.Combine(Path.GetTempPath(), $"bootstrap-{Guid.NewGuid():N}.yaml");
        File.WriteAllText(path, "CA:\n  ValidityYears: 10\nHttpsApi:\nAdministration:\n");
        try
        {
            var config = YamlBootstrapLoader.Load(path);
            Assert.Null(config.HttpsApi); // what the deserializer really does with a bare key

            var ex = Assert.Throws<InvalidRequestException>(() => BootstrapInputSections.EnsureBootstrapSectionsPresent(config));
            Assert.Contains("HttpsApi", ex.Message);
            Assert.DoesNotContain("Administration", ex.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
