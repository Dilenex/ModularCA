using ModularCA.Bootstrap;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>The console certificate's subject as bootstrap.yaml's HttpsApi section gives it.</summary>
public sealed class BootstrapWebTlsSubjectTests
{
    /// <summary>A name alone gives the subject it always gave.</summary>
    [Fact]
    public void A_name_alone_is_the_whole_subject()
        => Assert.Equal("CN=ca.example.com", BootstrapModularCA.PendingWebTlsSubject(new() { CN = "ca.example.com" }));

    /// <summary>Every field given is in the subject, and a comma in a value is escaped.</summary>
    [Fact]
    public void Every_field_is_in_the_subject()
        => Assert.Equal("CN=ca.example.com,OU=IT,O=Example\\, Inc.,L=Denver,ST=Colorado,C=US",
            BootstrapModularCA.PendingWebTlsSubject(new()
            {
                CN = "ca.example.com", Organization = "Example, Inc.", OrganizationalUnit = "IT",
                Locality = "Denver", State = "Colorado", Country = "US",
            }));

    /// <summary>A whole subject wins over the fields.</summary>
    [Fact]
    public void A_whole_subject_wins()
        => Assert.Equal("CN=a,O=b", BootstrapModularCA.PendingWebTlsSubject(new() { CN = "c", Organization = "d", SubjectDn = "CN=a,O=b" }));

    /// <summary>A country that is not two letters is refused; one that is, or none, passes.</summary>
    [Fact]
    public void A_country_must_be_two_letters()
    {
        foreach (var bad in new[] { "USA", "U", "1A" })
            Assert.Throws<InvalidRequestException>(() => BootstrapInputSections.EnsureWebTlsCountryUsable(new() { Country = bad }));
        BootstrapInputSections.EnsureWebTlsCountryUsable(new() { Country = "US" });
        BootstrapInputSections.EnsureWebTlsCountryUsable(new());
        BootstrapInputSections.EnsureWebTlsCountryUsable(new() { Country = "USA", SubjectDn = "CN=a,C=US" });
    }

    /// <summary>
    /// Values the subject parser used to refuse or change pass both setup paths' check and reach
    /// the subject the first start parses; one it cannot carry is refused before anything is
    /// changed, naming the field as the input names it.
    /// </summary>
    [Theory]
    [InlineData("A+B Corp")]
    [InlineData("#1 Cleaners")]
    [InlineData("Example, Inc.")]
    [InlineData("The \"Example\" Company")]
    [InlineData("Back\\slash")]
    [InlineData("Müller GmbH")]
    public void A_value_the_parser_used_to_refuse_passes_and_reaches_the_subject(string organization)
    {
        var webTls = new ModularCA.Shared.Models.Setup.SetupWebTlsCertificate { CommonName = "ca.example.test", Organization = organization, Country = "US" };
        BootstrapInputSections.EnsureWebTlsSubjectUsable(webTls);
        Assert.Equal([organization], new X509Name(BootstrapService.WebTlsSubjectDn(webTls)).GetValueList(X509Name.O).Select(Literal));

        var httpsApi = new YamlBootstrapLoader.HttpsApiConfig { CN = "ca.example.test", Organization = organization };
        BootstrapInputSections.EnsureWebTlsSubjectUsable(httpsApi);
        Assert.Equal([organization], new X509Name(BootstrapModularCA.PendingWebTlsSubject(httpsApi)).GetValueList(X509Name.O).Select(Literal));
    }

    /// <summary>A value from the parser's value list as encoded: it drops one leading backslash.</summary>
    private static string Literal(string value) => value.StartsWith('\\') ? value[1..] : value;

    [Fact]
    public void A_value_the_parser_cannot_carry_is_refused_naming_the_field()
    {
        var longName = new string('a', 65);
        var wizard = Assert.Throws<InvalidRequestException>(() => BootstrapInputSections.EnsureWebTlsSubjectUsable(
            new ModularCA.Shared.Models.Setup.SetupWebTlsCertificate { CommonName = longName, Organization = "Example" }));
        Assert.Contains("webTlsCertificate.commonName", wizard.Message);

        var file = Assert.Throws<InvalidRequestException>(() => BootstrapInputSections.EnsureWebTlsSubjectUsable(
            new YamlBootstrapLoader.HttpsApiConfig { CN = longName }));
        Assert.Contains("bootstrap.yaml's HttpsApi.CN", file.Message);

        var whole = Assert.Throws<InvalidRequestException>(() => BootstrapInputSections.EnsureWebTlsSubjectUsable(
            new YamlBootstrapLoader.HttpsApiConfig { CN = "ignored", SubjectDn = "CN=a,O=A+B Corp" }));
        Assert.Contains("bootstrap.yaml's HttpsApi.SubjectDn", whole.Message);
        BootstrapInputSections.EnsureWebTlsSubjectUsable(new YamlBootstrapLoader.HttpsApiConfig { CN = longName, SubjectDn = "CN=a,O=A\\+B Corp" });
    }

    /// <summary>Both setup paths check the console subject among the refusals made before anything is changed.</summary>
    [Theory]
    [InlineData("ModularCA.Bootstrap/BootstrapService.cs", "BootstrapInputSections.EnsureWebTlsSubjectUsable(request.WebTlsCertificate);", "var setupStartedAt")]
    [InlineData("ModularCA.Bootstrap/BootstrapModularCA.cs", "BootstrapInputSections.EnsureWebTlsSubjectUsable(bootstrapConfig.HttpsApi);", "catch (ModularCA.Shared.Errors.RequestValidationException ex)")]
    public void Each_setup_path_checks_the_subject_before_any_change(string relative, string call, string endOfRefusals)
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), relative.Replace('/', Path.DirectorySeparatorChar)));
        var at = text.IndexOf(call, StringComparison.Ordinal);
        Assert.True(at > 0, $"{relative} does not call {call}");
        Assert.True(at < text.IndexOf(endOfRefusals, StringComparison.Ordinal), $"{relative} checks the subject after its refusals");
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        return dir!.FullName;
    }
}
