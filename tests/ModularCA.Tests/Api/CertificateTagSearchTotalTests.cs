using System.Text.Json;
using ModularCA.Shared.Entities;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>GET /api/v1/admin/certificates/tags/search</c> counts only what the caller may view. It
/// counted every certificate carrying the tag and then dropped the ones the caller could not view
/// from the page, so <c>total</c> and <c>totalPages</c> told a CA administrator how many tagged
/// certificates other CAs and spaces held.
/// </summary>
public sealed class CertificateTagSearchTotalTests
{
    [Fact]
    public async Task A_ca_administrator_counts_only_the_tagged_certificates_they_may_view()
    {
        var w = new World();
        foreach (var certificateId in new[] { w.A.Cert, w.A.CaCertId, w.B.Cert, w.B.CaCertId, w.Instance.RootCert })
            w.Db.CertificateTags.Add(new CertificateTagEntity { CertificateId = certificateId, Key = "service", Value = "billing" });
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, w.Users["CA-X admin"],
            Get("Admin.AdminCertificateController", "SearchCertificatesByTag", "/api/v1/admin/certificates/tags/search", ("key", "service")));

        Assert.Equal(200, status);
        var root = JsonDocument.Parse(body).RootElement;
        var found = root.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("CertificateId").GetGuid()).Order().ToList();
        Assert.Equal(new[] { w.A.Cert, w.A.CaCertId }.Order(), found);
        Assert.Equal(2, root.GetProperty("total").GetInt32());
        Assert.Equal(1, root.GetProperty("totalPages").GetInt32());
    }

    [Fact]
    public async Task A_caller_who_may_view_nothing_tagged_gets_an_empty_count()
    {
        var w = new World();
        w.Db.CertificateTags.Add(new CertificateTagEntity { CertificateId = w.B.Cert, Key = "service", Value = "billing" });
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, w.Users["CA-X admin"],
            Get("Admin.AdminCertificateController", "SearchCertificatesByTag", "/api/v1/admin/certificates/tags/search", ("value", "bill")));

        Assert.Equal(200, status);
        var root = JsonDocument.Parse(body).RootElement;
        Assert.Empty(root.GetProperty("items").EnumerateArray());
        Assert.Equal(0, root.GetProperty("total").GetInt32());
        Assert.Equal(0, root.GetProperty("totalPages").GetInt32());
    }
}
