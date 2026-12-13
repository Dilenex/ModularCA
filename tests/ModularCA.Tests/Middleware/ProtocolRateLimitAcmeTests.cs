using System.Net;
using System.Reflection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Middleware;

/// <summary>
/// The ACME directory advertises <c>/acme/{caLabel}/...</c>, which is therefore what clients
/// use, but only <c>/api/v1/acme</c> had a protocol-wide per-IP bucket: the routes clients use
/// had the per-operation buckets and nothing else. <c>ACME_SHORT</c> covers them with the ACME
/// default of 200 requests a minute, which a real client's issuance (a dozen requests or so, the
/// polling included) stays far below.
/// </summary>
public class ProtocolRateLimitAcmeTests
{
    private const string MiddlewareType = "ModularCA.API.Middleware.ProtocolRateLimitMiddleware";

    /// <summary>An address of its own per test, since the fallback limiter's state is process-wide.</summary>
    private static IPAddress FreshAddress()
    {
        var bytes = new byte[16];
        bytes[0] = 0x20; bytes[1] = 0x01; bytes[2] = 0x0d; bytes[3] = 0xb8;
        Guid.NewGuid().ToByteArray().AsSpan(0, 12).CopyTo(bytes.AsSpan(4));
        return new IPAddress(bytes);
    }

    /// <summary>Sends one request for <paramref name="path"/> from <paramref name="from"/>; returns its status and whether it reached the next handler.</summary>
    private static async Task<(int Status, bool Passed, HttpContext Http)> SendAsync(string path, IPAddress from)
    {
        var passed = false;
        var type = ApiAssembly.TypeNamed(MiddlewareType);
        var middleware = Activator.CreateInstance(type, (RequestDelegate)(_ => { passed = true; return Task.CompletedTask; }))!;
        var http = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
        http.Request.Path = path;
        http.Connection.RemoteIpAddress = from;
        await (Task)type.GetMethod("InvokeAsync")!.Invoke(middleware, [http])!;
        return (http.Response.StatusCode, passed, http);
    }

    [Fact]
    public void The_short_acme_bucket_is_a_known_protocol()
    {
        var known = (IReadOnlyCollection<string>)ApiAssembly.TypeNamed(MiddlewareType)
            .GetProperty("KnownProtocols", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
        Assert.Contains("ACME_SHORT", known);
    }

    [Fact]
    public async Task The_acme_route_clients_use_is_limited_per_ip_at_the_acme_default()
    {
        var client = FreshAddress();

        for (var i = 0; i < 200; i++)
        {
            var (status, passed, http) = await SendAsync("/acme/ci-root/directory", client);
            Assert.True(passed, $"request {i + 1} of 200 was held back with {status}");
            if (i == 0)
                Assert.Equal("200", http.Response.Headers["X-RateLimit-Limit"].ToString());
        }

        var (limited, through, last) = await SendAsync("/acme/ci-root/new-nonce", client);
        Assert.False(through);
        Assert.Equal(429, limited);
        Assert.Equal("60", last.Response.Headers.RetryAfter.ToString());

        // Another client is not affected.
        Assert.True((await SendAsync("/acme/ci-root/directory", FreshAddress())).Passed);
    }

    /// <summary>The long form keeps a bucket of its own; it is unchanged.</summary>
    [Fact]
    public async Task The_api_v1_acme_route_keeps_its_own_bucket()
    {
        var client = FreshAddress();
        for (var i = 0; i < 200; i++)
            Assert.True((await SendAsync("/acme/ci-root/directory", client)).Passed);

        Assert.True((await SendAsync("/api/v1/acme/directory", client)).Passed);
    }
}
