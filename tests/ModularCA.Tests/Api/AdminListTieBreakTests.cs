using System.Reflection;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Every order of a paged list ends with a unique key, so that rows sharing the sort key keep one
/// order from page to page: the admin certificate list (a hub run paged 218 certificates issued
/// within one second and got one twice and another not at all) and the SSH certificate lists.
/// The PostgreSQL paging itself is <c>PostgresAdminListPagingTests</c>.
/// </summary>
public sealed class AdminListTieBreakTests
{
    private static readonly string?[] CertificateSorts =
        [null, "", "unknown", "notBefore", "-notBefore", "notAfter", "-notAfter", "subject", "-subject", "serial", "-serial", "issuer", "-issuer"];

    [Fact]
    public void Every_order_of_the_admin_certificate_list_ends_with_the_certificate_id()
    {
        var applySort = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCertificateController")
            .GetMethod("ApplySort", BindingFlags.NonPublic | BindingFlags.Static)!;
        foreach (var sort in CertificateSorts)
        {
            var ordered = (IQueryable<CertificateEntity>)applySort.Invoke(null, [new List<CertificateEntity>().AsQueryable(), sort])!;
            Assert.EndsWith(".ThenBy(c => c.CertificateId)", ordered.Expression.ToString());
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("createdAt")]
    [InlineData("-createdAt")]
    [InlineData("keyId")]
    [InlineData("-keyId")]
    [InlineData("validBefore")]
    [InlineData("-validBefore")]
    public void Every_order_of_the_ssh_certificate_lists_ends_with_the_row_id(string? sort)
    {
        var ordered = SshCaService.Ordered(new List<SshCertificateEntity>().AsQueryable(), sort);
        Assert.EndsWith(".ThenBy(c => c.Id)", ordered.Expression.ToString());
    }
}
