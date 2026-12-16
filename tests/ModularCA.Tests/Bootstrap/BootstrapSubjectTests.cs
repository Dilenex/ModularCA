using ModularCA.Bootstrap;
using ModularCA.Core.Implementations;
using ModularCA.Core.Services;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Setup;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The subject setup gives the CAs it makes itself (<see cref="BouncyCastleCertificateAuthority"/>)
/// is built from attribute and value lists. For every input that worked when the subject was
/// joined as text and parsed, the encoding is the same byte for byte; an organization such as
/// "Example, Inc." and values with a plus sign, quote, equals sign or backslash now come through
/// as given. And the Web TLS subject setup writes as text carries such an organization through the
/// request profile check and the subject parser of the first start.
/// </summary>
public sealed class BootstrapSubjectTests
{
    /// <summary>The subject as setup built it before: joined as text, then parsed.</summary>
    private static X509Name AsParsedBefore(CertificateRequestModel req)
    {
        var sb = new System.Text.StringBuilder();
        if (!string.IsNullOrWhiteSpace(req.CommonName)) sb.Append($"CN={req.CommonName}, ");
        if (!string.IsNullOrWhiteSpace(req.Organization)) sb.Append($"O={req.Organization}, ");
        if (!string.IsNullOrWhiteSpace(req.OrganizationalUnit)) sb.Append($"OU={req.OrganizationalUnit}, ");
        if (!string.IsNullOrWhiteSpace(req.Locality)) sb.Append($"L={req.Locality}, ");
        if (!string.IsNullOrWhiteSpace(req.State)) sb.Append($"ST={req.State}, ");
        if (!string.IsNullOrWhiteSpace(req.Country)) sb.Append($"C={req.Country}, ");
        return new X509Name(sb.ToString().TrimEnd(',', ' '));
    }

    private static CertificateRequestModel Request(string? cn, string? o = null, string? ou = null, string? l = null, string? st = null, string? c = null)
        => new() { CommonName = cn!, Organization = o!, OrganizationalUnit = ou!, Locality = l!, State = st!, Country = c! };

    public static TheoryData<string?, string?, string?, string?, string?, string?> PlainInputs() => new()
    {
        { "ModularCA Root CA", "ModularCA", "Infrastructure", "Austin", "Texas", "US" },
        { "ModularCA System Signing CA", "ModularCA", null, "Austin", "Texas", "US" },
        { "Example CA R1", null, null, null, null, null },
        { "Example CA R1", "Example", null, null, null, "US" },
        { "  Example Root  ", " Example ", "", "  ", null, "DE" },
        { "Zürich Wurzel-CA", "Société Générale", "Équipe", "Zürich", "ZH", "CH" },
        { "Example Inc. Root CA", "Example Inc.", "Ops & Infra (East)", "St. Louis", "Missouri", "US" },
    };

    [Theory]
    [MemberData(nameof(PlainInputs))]
    public void Every_input_that_parsed_before_encodes_the_same(string? cn, string? o, string? ou, string? l, string? st, string? c)
    {
        var request = Request(cn, o, ou, l, st, c);

        Assert.Equal(AsParsedBefore(request).GetEncoded(), BouncyCastleCertificateAuthority.BuildSubject(request).GetEncoded());
    }

    [Theory]
    [InlineData("Example, Inc.")]
    [InlineData("Example+Partners")]
    [InlineData("The \"Example\" Company")]
    [InlineData("A=B Holdings")]
    [InlineData("Example\\Lab")]
    [InlineData("#1 Example")]
    [InlineData("\\Example")]
    public void Values_the_parser_would_split_or_change_come_through_as_given(string organization)
    {
        var subject = BouncyCastleCertificateAuthority.BuildSubject(Request("Example Root CA", organization, organization, organization, organization, "US"));

        Assert.Equal([organization], subject.GetValueList(X509Name.O));
        Assert.Equal([organization], subject.GetValueList(X509Name.OU));
        Assert.Equal([organization], subject.GetValueList(X509Name.L));
        Assert.Equal([organization], subject.GetValueList(X509Name.ST));
        Assert.Equal(["Example Root CA"], subject.GetValueList(X509Name.CN));
        Assert.Equal(6, subject.GetOidList().Count);
    }

    [Fact]
    public void Leading_and_trailing_spaces_are_trimmed_as_before()
    {
        var subject = BouncyCastleCertificateAuthority.BuildSubject(Request(" Example Root CA ", "  Example, Inc.  ", c: " US "));

        Assert.Equal(["Example Root CA"], subject.GetValueList(X509Name.CN));
        Assert.Equal(["Example, Inc."], subject.GetValueList(X509Name.O));
        Assert.Equal(["US"], subject.GetValueList(X509Name.C));
    }

    [Fact]
    public void The_web_tls_subject_carries_an_organization_with_a_comma_to_the_first_start()
    {
        var text = BootstrapService.WebTlsSubjectDn(new SetupWebTlsCertificate
        {
            CommonName = "ca.example.test", Organization = "Example, Inc.", OrganizationalUnit = "IT", Country = "US",
        });

        var read = RequestProfileValidationService.ParseSubjectDn(text);
        Assert.Equal("Example, Inc.", read["O"]);
        Assert.Equal("ca.example.test", read["CN"]);
        var rebuilt = RequestProfileValidationService.RebuildSubjectDn(read);
        var parsed = new X509Name(rebuilt);
        Assert.Equal(["Example, Inc."], parsed.GetValueList(X509Name.O));
        Assert.Equal(["ca.example.test"], parsed.GetValueList(X509Name.CN));
        Assert.Equal(["IT"], parsed.GetValueList(X509Name.OU));
    }

    [Fact]
    public void The_web_tls_subject_of_plain_values_is_written_as_before()
    {
        var text = BootstrapService.WebTlsSubjectDn(new SetupWebTlsCertificate
        {
            CommonName = "ca.example.test", OrganizationalUnit = "IT", Organization = "Example", Locality = "Austin", State = "Texas", Country = "US",
        });

        Assert.Equal("CN=ca.example.test,OU=IT,O=Example,L=Austin,ST=Texas,C=US", text);
    }
}
