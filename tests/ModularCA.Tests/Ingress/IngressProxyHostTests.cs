using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services.Ingress;
using ModularCA.Shared.Models.Config;
using Xunit;
using ModularCA.Tests.TestUtils;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace ModularCA.Tests.Ingress;

/// <summary>
/// A node stood in for by a Kestrel host on a loopback port: answers the health probe,
/// echoes what it received on every other path, and on <c>/kerberos</c> challenges with
/// <c>WWW-Authenticate: Negotiate</c> until an <c>Authorization</c> header arrives, which it
/// echoes back in a response header. Every request it sees is recorded.
/// </summary>
internal sealed class StubNode : IAsyncDisposable
{
    private readonly WebApplication _app;

    public string Name { get; }
    public Uri Address { get; }
    public List<string> Paths { get; } = new();
    public List<long> BodyLengths { get; } = new();

    private StubNode(string name, WebApplication app, Uri address)
    {
        Name = name;
        _app = app;
        Address = address;
    }

    public static async Task<StubNode> StartAsync(string name)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        StubNode? self = null;

        app.MapGet("/health/live", () => Results.Json(new { status = "healthy" }));
        app.Map("/kerberos", (HttpContext context) =>
        {
            self!.Paths.Add(context.Request.Path);
            if (context.Request.Headers.TryGetValue("Authorization", out var authorization))
            {
                context.Response.Headers["X-Echo-Authorization"] = authorization.ToString();
                return Results.Text("ok");
            }
            context.Response.Headers.WWWAuthenticate = "Negotiate";
            return Results.StatusCode(StatusCodes.Status401Unauthorized);
        });
        // Reads a whole body and records its length: the update upload and a path standing for
        // every other one.
        foreach (var sink in new[] { "/api/v1/admin/update/upload", "/api/v1/admin/other/upload" })
        {
            app.MapPost(sink, async (HttpContext context) =>
            {
                context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()!.MaxRequestBodySize = null;
                long length = 0;
                var buffer = new byte[81920];
                int read;
                while ((read = await context.Request.Body.ReadAsync(buffer)) > 0)
                    length += read;
                lock (self!.BodyLengths)
                    self.BodyLengths.Add(length);
                return Results.Json(new { length });
            });
        }
        app.Map("/{**path}", (HttpContext context) =>
        {
            self!.Paths.Add(context.Request.Path);
            return Results.Json(new
            {
                node = name,
                path = context.Request.Path.Value,
                host = context.Request.Host.Value,
                forwardedHost = context.Request.Headers["X-Forwarded-Host"].ToString(),
                forwardedProto = context.Request.Headers["X-Forwarded-Proto"].ToString(),
                forwardedFor = context.Request.Headers["X-Forwarded-For"].ToString(),
                authorization = context.Request.Headers["Authorization"].ToString(),
            });
        });

        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        self = new StubNode(name, app, new Uri(address.Replace("[::1]", "127.0.0.1")));
        return self;
    }

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

/// <summary>
/// The real ingress wiring from the API (<c>IngressHosting.AddIngress</c> and
/// <c>UseIngress</c>, loaded by reflection) hosted on two loopback listeners, one standing
/// for the HTTPS listener and one for the plain-HTTP listener, in front of stub nodes, with
/// a local endpoint behind the branch standing for this process's own roles.
/// </summary>
internal sealed class IngressHost : IAsyncDisposable
{
    private readonly WebApplication _app;

    public int SecurePort { get; }
    public int PlainPort { get; }
    public IngressRouteTableService Table { get; }
    public IServiceProvider Services => _app.Services;

    private IngressHost(WebApplication app, int securePort, int plainPort, IngressRouteTableService table)
    {
        _app = app;
        SecurePort = securePort;
        PlainPort = plainPort;
        Table = table;
    }

    /// <summary>
    /// Starts the host. The listener standing for HTTPS binds port 0 and its port is read back.
    /// <c>UseIngress</c> has to be told the plain-HTTP port before anything is bound, so that
    /// one is a number from <see cref="TestPorts.Next"/>, and the start is repeated with another
    /// when the number turns out to be taken.
    /// </summary>
    public static Task<IngressHost> StartAsync(IngressConfig config) => TestPorts.StartAsync(async () =>
    {
        var plainPort = TestPorts.Next();
        var table = new IngressRouteTableService(config);
        var trust = Activator.CreateInstance(IngressApi.TrustPolicy, null, false)!;

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        ListenOptions secure = null!;
        builder.WebHost.ConfigureKestrel(k =>
        {
            // The product's listener cap.
            k.Limits.MaxRequestBodySize = 10 * 1024 * 1024;
            k.Listen(IPAddress.Loopback, 0, listen => secure = listen);
            k.Listen(IPAddress.Loopback, plainPort);
        });
        IngressApi.Call(IngressApi.Hosting, "AddIngress", builder.Services, config, table, trust);

        var app = builder.Build();
        try
        {
            IngressApi.Call(IngressApi.Hosting, "UseIngress", app, table, plainPort);
            app.UseRouting();
            app.Map("/{**path}", (HttpContext context) => Results.Text("local:" + context.Request.Host.Host));

            await app.StartAsync();
            return new IngressHost(app, TestPorts.BoundPort(secure), plainPort, table);
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    });

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

/// <summary>
/// The ingress in front of stub nodes: a host with an upstream is proxied with the forwarded
/// headers added and the Kerberos headers untouched in both directions; a host without one
/// is served locally; a plain-HTTP arrival reaches the node's plain listener when the route
/// names one; a node that fails its probes is answered 503 with a body naming the host; and the
/// health entry reports the configured routes and what each probe found.
/// </summary>
public sealed class IngressProxyHostTests : IAsyncLifetime
{
    private StubNode _secure = null!;
    private StubNode _plain = null!;
    private IngressHost _ingress = null!;
    private readonly ClosedPort _closedPort = TestPorts.Closed();
    private readonly HttpClient _client = new(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false });

    public async Task InitializeAsync()
    {
        _secure = await StubNode.StartAsync("secure");
        _plain = await StubNode.StartAsync("plain");
        var config = new IngressConfig
        {
            HealthCheckIntervalSeconds = 1,
            HealthCheckTimeoutSeconds = 1,
            Routes =
            {
                new IngressRouteConfig { Host = "both.test", Upstream = _secure.Address.ToString(), PlainHttpUpstream = _plain.Address.ToString() },
                new IngressRouteConfig { Host = "one.test", Upstream = _secure.Address.ToString() },
                new IngressRouteConfig { Host = "down.test", Upstream = $"http://127.0.0.1:{_closedPort.Port}" },
            },
        };
        _ingress = await IngressHost.StartAsync(config);
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _ingress.DisposeAsync();
        await _secure.DisposeAsync();
        await _plain.DisposeAsync();
        _closedPort.Dispose();
    }

    private HttpRequestMessage Request(int port, string host, string path, HttpMethod? method = null)
    {
        var request = new HttpRequestMessage(method ?? HttpMethod.Get, $"http://127.0.0.1:{port}{path}");
        request.Headers.Host = host;
        return request;
    }

    private static async Task<JsonElement> JsonOf(HttpResponseMessage response)
        => JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

    [Fact]
    public async Task A_host_with_an_upstream_is_proxied_with_the_forwarded_headers_added()
    {
        var response = await _client.SendAsync(Request(_ingress.SecurePort, "one.test", "/acme/directory"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await JsonOf(response);
        Assert.Equal("secure", body.GetProperty("node").GetString());
        Assert.Equal("/acme/directory", body.GetProperty("path").GetString());
        Assert.Equal("one.test", body.GetProperty("forwardedHost").GetString());
        Assert.Equal("http", body.GetProperty("forwardedProto").GetString());
        Assert.Equal("127.0.0.1", body.GetProperty("forwardedFor").GetString());
    }

    /// <summary>Posts <paramref name="length"/> zero bytes; a refusal while sending counts as not delivered.</summary>
    private async Task<HttpStatusCode?> PostAsync(int port, string path, int length)
    {
        using var request = Request(port, "one.test", path, HttpMethod.Post);
        request.Content = new ByteArrayContent(new byte[length]);
        try
        {
            using var response = await _client.SendAsync(request);
            await response.Content.ReadAsStringAsync();
            return response.StatusCode;
        }
        catch (HttpRequestException)
        {
            return null;
        }
    }

    [Fact]
    public async Task The_update_upload_alone_passes_the_listener_cap_and_reaches_the_node_whole()
    {
        const int length = 12 * 1024 * 1024;

        Assert.Equal(HttpStatusCode.OK, await PostAsync(_ingress.SecurePort, "/api/v1/admin/update/upload", length));
        Assert.Contains((long)length, _secure.BodyLengths);

        _secure.BodyLengths.Clear();
        Assert.NotEqual(HttpStatusCode.OK, await PostAsync(_ingress.SecurePort, "/api/v1/admin/other/upload", length));
        Assert.DoesNotContain((long)length, _secure.BodyLengths);

        // Not on the plain-HTTP listener either.
        Assert.NotEqual(HttpStatusCode.OK, await PostAsync(_ingress.PlainPort, "/api/v1/admin/update/upload", length));
        Assert.DoesNotContain((long)length, _secure.BodyLengths);
    }

    [Fact]
    public async Task The_audit_chain_verifications_reach_the_node_through_their_own_route_and_other_paths_are_unchanged()
    {
        foreach (var path in new[] { "/api/v1/admin/audit/verify", "/api/v1/admin/audit/verify/chains", "/api/v1/admin/audit/verify/restart" })
        {
            var response = await _client.SendAsync(Request(_ingress.SecurePort, "one.test", path, path.EndsWith("restart") ? HttpMethod.Post : HttpMethod.Get));

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var body = await JsonOf(response);
            Assert.Equal("secure", body.GetProperty("node").GetString());
            Assert.Equal(path, body.GetProperty("path").GetString());
            Assert.Equal("one.test", body.GetProperty("forwardedHost").GetString());
        }
    }

    [Fact]
    public async Task A_host_with_no_upstream_is_served_locally_and_no_node_sees_it()
    {
        var before = _secure.Paths.Count + _plain.Paths.Count;
        var response = await _client.SendAsync(Request(_ingress.SecurePort, "public.test", "/api/v1/version"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("local:public.test", await response.Content.ReadAsStringAsync());
        Assert.Equal(before, _secure.Paths.Count + _plain.Paths.Count);
    }

    [Fact]
    public async Task The_negotiate_authorization_header_reaches_the_node_untouched()
    {
        const string token = "Negotiate TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAKAGFKAAAADw==";
        var request = Request(_ingress.SecurePort, "one.test", "/kerberos");
        request.Headers.Authorization = AuthenticationHeaderValue.Parse(token);

        var response = await _client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(token, response.Headers.GetValues("X-Echo-Authorization").Single());
    }

    [Fact]
    public async Task The_www_authenticate_challenge_comes_back_through_the_ingress_untouched()
    {
        var response = await _client.SendAsync(Request(_ingress.SecurePort, "one.test", "/kerberos"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Equal("Negotiate", challenge.Scheme);
        Assert.Null(challenge.Parameter);
    }

    [Fact]
    public async Task A_plain_http_arrival_goes_to_the_plain_listener_of_the_node_when_the_route_names_one()
    {
        var plain = await JsonOf(await _client.SendAsync(Request(_ingress.PlainPort, "both.test", "/crl/space.crl")));
        var secure = await JsonOf(await _client.SendAsync(Request(_ingress.SecurePort, "both.test", "/crl/space.crl")));
        var noPlain = await JsonOf(await _client.SendAsync(Request(_ingress.PlainPort, "one.test", "/crl/space.crl")));

        Assert.Equal("plain", plain.GetProperty("node").GetString());
        Assert.Equal("secure", secure.GetProperty("node").GetString());
        Assert.Equal("secure", noPlain.GetProperty("node").GetString());
        Assert.Equal("both.test", plain.GetProperty("forwardedHost").GetString());
    }

    [Fact]
    public async Task A_node_that_fails_its_probes_is_answered_503_with_a_body_naming_the_host()
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        HttpResponseMessage? response = null;
        while (DateTime.UtcNow < deadline)
        {
            response = await _client.SendAsync(Request(_ingress.SecurePort, "down.test", "/ocsp"));
            if (response.StatusCode == HttpStatusCode.ServiceUnavailable && response.Content.Headers.ContentType?.MediaType == "application/json")
                break;
            await Task.Delay(250);
        }

        Assert.NotNull(response);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response!.StatusCode);
        var body = await JsonOf(response);
        Assert.Equal("down.test", body.GetProperty("host").GetString());
        Assert.Contains("down.test", body.GetProperty("error").GetString());
        Assert.Contains("health", body.GetProperty("error").GetString());
        Assert.Equal("10", response.Headers.RetryAfter!.Delta is { } d ? ((int)d.TotalSeconds).ToString() : response.Headers.RetryAfter.ToString());
    }

    /// <summary>The ingress's <c>/health/ready</c> entry, built from the running host's services.</summary>
    private static IHealthCheck HealthCheckOf(IngressHost host)
        => (IHealthCheck)ActivatorUtilities.CreateInstance(host.Services, ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.IngressHealthCheck"));

    private static JsonElement ReportOf(HealthCheckResult result)
        => JsonDocument.Parse(JsonSerializer.Serialize(result.Data["ingress"])).RootElement;

    [Fact]
    public async Task With_only_configured_routes_the_health_entry_reports_each_route_and_what_its_probe_found()
    {
        var check = HealthCheckOf(_ingress);
        var result = await check.CheckHealthAsync(new HealthCheckContext());
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            var states = ReportOf(result).GetProperty("upstreams").EnumerateArray().Select(u => u.GetProperty("health").GetString()).ToList();
            if (!states.Contains("unknown") && states.Contains("unhealthy"))
                break;
            await Task.Delay(250);
            result = await check.CheckHealthAsync(new HealthCheckContext());
        }

        Assert.Equal(HealthStatus.Healthy, result.Status);
        var report = ReportOf(result);
        Assert.Equal(new[] { "routeCount", "upstreams", "down" }, report.EnumerateObject().Select(p => p.Name));
        Assert.Equal(3, report.GetProperty("routeCount").GetInt32());

        var upstreams = report.GetProperty("upstreams").EnumerateArray()
            .Select(u => (Host: u.GetProperty("host").GetString()!, Destination: u.GetProperty("destination").GetString()!, Health: u.GetProperty("health").GetString()!))
            .OrderBy(u => u.Host).ThenBy(u => u.Destination)
            .ToList();
        Assert.Equal(
            new[] { ("both.test", "https", "healthy"), ("both.test", "plain", "healthy"), ("down.test", "https", "unhealthy"), ("one.test", "https", "healthy") },
            upstreams.Select(u => (u.Host, u.Destination, u.Health)));
        Assert.Equal("down.test (https)", Assert.Single(report.GetProperty("down").EnumerateArray()).GetString());
        Assert.Equal("3 route(s), 1 upstream(s) down: down.test (https)", result.Description);
    }

    [Fact]
    public async Task An_ingress_with_no_configured_route_serves_everything_locally_and_says_so_in_its_health_entry()
    {
        await using var empty = await IngressHost.StartAsync(new IngressConfig());

        var response = await _client.SendAsync(Request(empty.SecurePort, "one.test", "/acme/directory"));
        Assert.Equal("local:one.test", await response.Content.ReadAsStringAsync());

        var result = await HealthCheckOf(empty).CheckHealthAsync(new HealthCheckContext());
        Assert.Equal(HealthStatus.Healthy, result.Status);
        Assert.Equal("The ingress routes nothing; every name is served here", result.Description);
        Assert.Equal(0, ReportOf(result).GetProperty("routeCount").GetInt32());
    }
}
