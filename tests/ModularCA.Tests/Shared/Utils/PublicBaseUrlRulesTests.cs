using ModularCA.Core.Services;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// A CA's public base URL is the start of every CRL, OCSP and CA certificate address it writes
/// into a certificate: an absolute http or https URL with a host, a path allowed, and nothing that
/// would land in the middle of the derived addresses.
/// </summary>
public sealed class PublicBaseUrlRulesTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("http://pki.example.com")]
    [InlineData("http://pki.example.com/")]
    [InlineData("http://pki.example.com:8080/pki")]
    [InlineData("https://pki.example.com")]
    public void A_usable_url_or_none_is_accepted(string? url) => Assert.Null(PublicBaseUrlRules.Error(url));

    [Theory]
    [InlineData("pki.example.com", "not an absolute URL")]
    [InlineData("/pki", "not an absolute URL")]
    [InlineData("mailto:pki@example.com", "not an absolute URL")]
    [InlineData("ftp://pki.example.com", "http:// or https://")]
    [InlineData("ldap://pki.example.com", "http:// or https://")]
    [InlineData("http://user:secret@pki.example.com", "user name")]
    [InlineData("http://pki.example.com/?a=1", "query")]
    [InlineData("http://pki.example.com/pki#top", "fragment")]
    public void Anything_else_is_refused_with_the_reason(string url, string reason)
        => Assert.Contains(reason, PublicBaseUrlRules.Error(url), StringComparison.OrdinalIgnoreCase);

    [Fact]
    public async Task The_service_url_store_refuses_one_before_it_writes()
    {
        using var db = InMemoryDbContextFactory.Create();
        var service = new CaServiceUrlService(db);
        var caCertificateId = Guid.NewGuid();

        var refusal = await Assert.ThrowsAsync<InvalidRequestException>(() => service.CreateOrUpdateAsync(caCertificateId, "http://pki.example.com/?x=1"));
        Assert.Equal(ErrorCodes.PublicBaseUrlInvalid, refusal.Code);
        Assert.Empty(db.CaServiceUrls);

        var stored = await service.CreateOrUpdateAsync(caCertificateId, " http://pki.example.com/ ");
        Assert.Equal("http://pki.example.com", stored.PublicBaseUrl);
    }

    [Fact]
    public void A_new_ca_with_a_bad_one_is_refused_before_its_key_is_made()
    {
        var refusal = Assert.Throws<InvalidRequestException>(() => CaCreationService.EnsurePublicBaseUrl("ca.example.com"));
        Assert.Equal(ErrorCodes.PublicBaseUrlInvalid, refusal.Code);
        CaCreationService.EnsurePublicBaseUrl(null);
        CaCreationService.EnsurePublicBaseUrl("http://ca.example.com");
    }
}
