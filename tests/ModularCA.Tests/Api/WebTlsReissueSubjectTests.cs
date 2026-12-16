using System.Security.Cryptography.X509Certificates;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Shared;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The console certificate's reissue (<c>POST /api/v1/admin/webtls/reissue</c>) writes the
/// subject so the CSR's parser gives back every field as typed: an organization with a comma
/// used to throw there and answer 500. A field the parser cannot carry is a 400 naming it, with
/// nothing changed, and a subject that worked before gives the same encoding.
/// </summary>
public sealed class WebTlsReissueSubjectTests
{
    private static (string Name, object? Value)[] Body(string commonName, string? organization, string? unit = null, string? locality = null, string? state = null, string? country = null) =>
    [
        ("CommonName", commonName), ("Organization", organization), ("OrganizationalUnit", unit),
        ("Locality", locality), ("State", state), ("Country", country),
        ("Sans", new List<string> { "DNS:console.test" }), ("ValidityDays", (int?)90),
    ];

    private static List<(string Oid, string Value)> ServingSubject(WebTlsWorld w)
        => SubjectDnTextTests.Der(X509Name.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(w.Provider.GetCertificate()!.SubjectName.RawData)));

    [Theory]
    [InlineData("Example, Inc.")]
    [InlineData("A+B Corp")]
    [InlineData("#1 Cleaners")]
    [InlineData("The \"Example\" Company")]
    [InlineData("Müller, \"Söhne\" + #2 \\ Co")]
    public async Task An_organization_the_parser_used_to_refuse_or_change_is_issued_as_typed(string organization)
    {
        using var w = await WebTlsWorld.CreateAsync();

        var (status, body) = await w.ReissueAsync(null, Body("console.test", organization, unit: organization, country: "US"));

        Assert.True(status == 200, body.ToString());
        Assert.Equal([(X509Name.CN.Id, "console.test"), (X509Name.OU.Id, organization), (X509Name.O.Id, organization), (X509Name.C.Id, "US")], ServingSubject(w));
        var (_, statusBody) = await w.StatusAsync();
        Assert.Equal(organization, statusBody.GetProperty("organization").GetString());
        Assert.Equal(organization, statusBody.GetProperty("organizationalUnit").GetString());
    }

    [Fact]
    public async Task A_field_the_parser_cannot_carry_is_refused_with_400_naming_it_and_nothing_changes()
    {
        using var w = await WebTlsWorld.CreateAsync();
        var serving = w.ServingSerial;
        var pfx = File.ReadAllBytes(w.PfxPath);

        var (status, body) = await w.ReissueAsync(null, Body(new string('c', 65), "Example, Inc."));

        Assert.Equal(400, status);
        Assert.Contains("commonName", body.GetProperty("error").GetString());
        Assert.Equal(serving, w.ServingSerial);
        Assert.Equal(pfx, File.ReadAllBytes(w.PfxPath));
    }

    /// <summary>AdminWebTlsController's reissue before: joined as text untrimmed.</summary>
    private static string OldReissueSubject(string cn, string? o, string? ou, string? l, string? st, string? c)
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(cn)) parts.Add($"CN={cn}");
        if (!string.IsNullOrWhiteSpace(ou)) parts.Add($"OU={ou}");
        if (!string.IsNullOrWhiteSpace(o)) parts.Add($"O={o}");
        if (!string.IsNullOrWhiteSpace(l)) parts.Add($"L={l}");
        if (!string.IsNullOrWhiteSpace(st)) parts.Add($"ST={st}");
        if (!string.IsNullOrWhiteSpace(c)) parts.Add($"C={c}");
        return string.Join(",", parts);
    }

    [Theory]
    [InlineData("console.test", "Acme", null, null, null, null)]
    [InlineData(" console.test ", " Acme Corp ", "IT", "St. Louis", "Missouri", "US")]
    [InlineData("console.test", "Société Générale", "Ops & Infra (East)", "Zürich", "ZH", "CH")]
    public async Task A_subject_that_worked_before_is_encoded_as_before(string cn, string? o, string? ou, string? l, string? st, string? c)
    {
        using var w = await WebTlsWorld.CreateAsync();

        var (status, body) = await w.ReissueAsync(null, Body(cn, o, ou, l, st, c));

        Assert.True(status == 200, body.ToString());
        Assert.Equal(new X509Name(OldReissueSubject(cn, o, ou, l, st, c)).GetEncoded(), w.Provider.GetCertificate()!.SubjectName.RawData);
    }

    [Fact]
    public async Task With_no_field_given_the_subject_in_service_is_kept_in_its_order()
    {
        using var w = await WebTlsWorld.CreateAsync();
        var before = w.Provider.GetCertificate()!.SubjectName.RawData;

        var (status, body) = await w.ReissueAsync(null, ("Sans", new List<string> { "DNS:console.test" }), ("ValidityDays", (int?)90));

        Assert.True(status == 200, body.ToString());
        Assert.Equal(before, w.Provider.GetCertificate()!.SubjectName.RawData);
    }
}
