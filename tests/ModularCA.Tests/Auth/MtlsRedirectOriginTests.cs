using System.Reflection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Utils;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// The certificate host's redirect sign-ins (<c>login-redirect</c>, <c>verify-redirect</c>) send
/// the browser back to the instance's public address from configuration, whatever the request's
/// <c>Host</c> header names. With no public domain set, <c>auth-info</c> reports certificate
/// sign-in as not available, and the redirect routes refuse with a message that names no setting
/// instead of building an address from the header, reading or spending nothing.
/// </summary>
public sealed class MtlsRedirectOriginTests
{
    private const string MtlsControllerName = "ModularCA.API.Controllers.v1.Auth.MtlsController";

    private readonly SystemConfig _config = new();
    private readonly IDistributedCache _cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    /// <summary>Invokes <paramref name="action"/> with no client certificate on the connection, the <c>Host</c> header <paramref name="host"/> and <paramref name="cookies"/>.</summary>
    private async Task<IActionResult> InvokeAsync(string action, string host, string? cookies = null)
    {
        var type = ApiAssembly.TypeNamed(MtlsControllerName);
        var ctor = type.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();
        var available = new object[] { _config, _cache };
        var controller = ctor.Invoke(ctor.GetParameters()
            .Select(p => available.FirstOrDefault(a => p.ParameterType.IsInstanceOfType(a)))
            .ToArray());
        var http = new DefaultHttpContext();
        http.Request.Host = new HostString(host);
        http.Connection.LocalPort = 9443;
        if (cookies != null) http.Request.Headers.Cookie = cookies;
        type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        var result = type.GetMethod(action)!.Invoke(controller, null)!;
        return result as IActionResult ?? await (Task<IActionResult>)result;
    }

    /// <summary>The <c>enabled</c> and <c>subdomain</c> of <c>auth-info</c>.</summary>
    private async Task<(bool Enabled, string? Subdomain)> AuthInfoAsync()
    {
        var ok = Assert.IsType<OkObjectResult>(await InvokeAsync("GetAuthInfo", "ca.example.test"));
        var json = System.Text.Json.JsonSerializer.SerializeToElement(ok.Value);
        var subdomain = json.GetProperty("subdomain");
        return (json.GetProperty("enabled").GetBoolean(), subdomain.ValueKind == System.Text.Json.JsonValueKind.Null ? null : subdomain.GetString());
    }

    /// <summary>
    /// <c>auth-info</c> offers certificate sign-in only when it can finish: a certificate host and
    /// a public domain to come back to. A short certificate host name is joined to the public domain.
    /// </summary>
    [Theory]
    [InlineData("mtls", "ca.example.test", true, "https://mtls.ca.example.test")]
    [InlineData("mtls.ca.example.test", "ca.example.test", true, "https://mtls.ca.example.test")]
    [InlineData("mtls.ca.example.test", "", false, null)]
    [InlineData("mtls", "", false, null)]
    [InlineData("", "ca.example.test", false, null)]
    public async Task Auth_info_offers_certificate_sign_in_only_with_a_public_domain(string authSubdomain, string publicDomain, bool enabled, string? subdomain)
    {
        _config.Mtls.AuthSubdomain = authSubdomain;
        _config.Https.PublicDomain = publicDomain;

        Assert.Equal((enabled, subdomain), await AuthInfoAsync());
    }

    [Theory]
    [InlineData("LoginRedirect")]
    [InlineData("VerifyRedirect")]
    public async Task The_browser_goes_back_to_the_public_domain_whatever_the_Host_header_names(string action)
    {
        _config.Https.PublicDomain = "ca.example.test";
        _config.Https.Port = 8443;
        _config.Mtls.AuthSubdomain = "mtls";

        var redirect = Assert.IsType<RedirectResult>(await InvokeAsync(action, "attacker.example.net"));

        Assert.Equal("https://ca.example.test:8443/login?error=no_certificate", redirect.Url);
    }

    [Fact]
    public async Task The_public_port_is_the_one_in_the_address_and_443_is_left_out()
    {
        _config.Https.PublicDomain = "ca.example.test";
        _config.Https.Port = 8443;
        _config.Https.PublicPort = 443;

        var redirect = Assert.IsType<RedirectResult>(await InvokeAsync("LoginRedirect", "mtls.ca.example.test:8443"));

        Assert.Equal("https://ca.example.test/login?error=no_certificate", redirect.Url);
    }

    /// <summary>
    /// Without a public domain the old code built the address from the Host header (stripping the
    /// certificate host's first label when it matched). Now: 503, plain text that says certificate
    /// sign-in is not available and names no setting (the caller is anonymous), for a matching and
    /// a foreign Host header alike, and no redirect anywhere.
    /// </summary>
    [Theory]
    [InlineData("LoginRedirect", "mtls.ca.example.test")]
    [InlineData("LoginRedirect", "attacker.example.net")]
    [InlineData("VerifyRedirect", "mtls.ca.example.test")]
    [InlineData("VerifyRedirect", "attacker.example.net")]
    public async Task Without_a_public_domain_the_sign_in_is_refused_as_not_available(string action, string host)
    {
        _config.Mtls.AuthSubdomain = "mtls.ca.example.test";

        var refused = Assert.IsType<ContentResult>(await InvokeAsync(action, host));

        Assert.Equal(StatusCodes.Status503ServiceUnavailable, refused.StatusCode);
        Assert.StartsWith("text/plain", refused.ContentType);
        Assert.Equal("Certificate sign-in is not available on this server.", refused.Content);
    }

    [Fact]
    public async Task Without_a_public_domain_the_pending_sign_in_is_not_spent()
    {
        _config.Mtls.AuthSubdomain = "mtls.ca.example.test";
        var token = PendingMfaToken.NewToken();
        await PendingMfaToken.StoreAsync(_cache, token, Guid.NewGuid(), PendingMfaToken.Password, TimeSpan.FromMinutes(5), ModularCA.Auth.Utils.SessionEndTag.Of(null));

        Assert.IsType<ContentResult>(await InvokeAsync("VerifyRedirect", "mtls.ca.example.test",
            $"MfaMtlsHandoff={token}; MtlsFlowBinding={Guid.NewGuid():N}"));

        Assert.NotNull(await PendingMfaToken.PeekAsync(_cache, token));
    }
}
