using System.Reflection;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Issue and the three reissue actions answer a DER certificate labeled with the type the
/// <c>Accept</c> header asked for. They labeled every DER answer <c>application/x-x509-cert</c>,
/// even for a client that asked for <c>application/pkix-cert</c> or <c>application/octet-stream</c>.
/// Every Accept value that chose DER before still does.
/// </summary>
public sealed class IssuanceDerContentTypeTests
{
    private static string DerContentType(string accept)
        => (string)ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminIssuanceController")
            .GetMethod("DerContentType", BindingFlags.Static | BindingFlags.NonPublic)!.Invoke(null, [accept])!;

    [Theory]
    [InlineData("application/pkix-cert", "application/pkix-cert")]
    [InlineData("application/octet-stream", "application/octet-stream")]
    [InlineData("application/x-x509-cert", "application/x-x509-cert")]
    [InlineData("application/pkix-cert, application/octet-stream", "application/pkix-cert")]
    [InlineData("application/x-x509-cert, application/octet-stream", "application/x-x509-cert")]
    [InlineData("application/octet-stream;q=0.9, */*;q=0.1", "application/octet-stream")]
    [InlineData(".der", "application/x-x509-cert")]
    [InlineData(".cer", "application/x-x509-cert")]
    public void A_DER_answer_carries_the_type_asked_for(string accept, string expected)
        => Assert.Equal(expected, DerContentType(accept));

    [Fact]
    public void Every_DER_answer_of_issue_and_reissue_takes_its_type_from_the_Accept_header()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        var source = File.ReadAllText(Path.Combine(dir!.FullName, "ModularCA.API", "Controllers", "v1", "Admin", "AdminIssuanceController.cs"));

        Assert.Equal(4, source.Split("File(certDer.GetEncoded(), DerContentType(accept), fileName)").Length - 1);
        Assert.DoesNotContain("File(certDer.GetEncoded(), \"application/x-x509-cert\"", source);
    }
}
