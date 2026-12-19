using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;
using IPNetwork = System.Net.IPNetwork;

namespace ModularCA.Tests.Api;

/// <summary>
/// Real HTTP on a loopback Kestrel through the API's own pieces, loaded by reflection: the
/// forwarded-headers step as startup wires it (<c>ProxyProtocolHosting.UseForwardedHeadersUnlessProxyProtocol</c>),
/// the real <c>IpWhitelistMiddleware</c> over a real <see cref="WhitelistService"/> with the
/// seeded rules, and MVC routing, model binding and <c>AdminWhitelistController</c>. The test
/// client connects from loopback and plays the reverse proxy with <c>X-Forwarded-For</c>.
/// Authentication and the <c>CaOperator</c> and <c>CaAdmin</c> policies are stand-ins (any signed-in
/// user; the real policies are covered elsewhere), as is the space fence (instance-wide).
/// </summary>
public sealed class WhitelistPipelineTests
{
    private sealed class OnlyWhitelistController : ControllerFeatureProvider
    {
        protected override bool IsController(TypeInfo typeInfo)
            => typeInfo.FullName == "ModularCA.API.Controllers.v1.Admin.AdminWhitelistController";
    }

    private sealed class Host : IAsyncDisposable
    {
        public required WebApplication App { get; init; }
        public required HttpClient Client { get; init; }
        public required WhitelistService Service { get; init; }
        public required IDistributedCache Cache { get; init; }
        public required Guid Actor { get; init; }

        public async ValueTask DisposeAsync()
        {
            Client.Dispose();
            await App.StopAsync();
            await App.DisposeAsync();
        }

        public HttpRequestMessage Request(HttpMethod method, string path, string forwardedFor, object? body = null)
        {
            var request = new HttpRequestMessage(method, path);
            request.Headers.Add("X-Forwarded-For", forwardedFor);
            if (body != null) request.Content = JsonContent.Create(body);
            return request;
        }

        public string StepUp(string operation, Guid target)
        {
            var token = Guid.NewGuid().ToString("N");
            Cache.SetString($"mfa-stepup:{Actor}:{operation}:{target}", token);
            return token;
        }
    }

    /// <summary>Starts the host. <paramref name="trustLoopback"/> stands for a proxy listed in <c>Http.TrustedProxyCidrs</c>; without it the trusted network is elsewhere.</summary>
    private static async Task<Host> StartAsync(bool trustLoopback)
    {
        var (service, scopes) = await WhitelistLockoutTests.ServiceAsync(WhitelistLockoutTests.SeededRows());
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var actor = Guid.NewGuid();

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton<IWhitelistService>(service);
        builder.Services.AddSingleton(new SystemConfig());
        builder.Services.AddSingleton<IDistributedCache>(cache);
        builder.Services.AddSingleton<ICurrentUserService>(new WhitelistLockoutEndpointTests.CurrentUserStub(actor));
        builder.Services.AddSingleton<IAuditService>(new RecordingAuditService());
        builder.Services.AddScoped(_ => scopes.CreateScope().ServiceProvider.GetRequiredService<ModularCADbContext>());
        builder.Services.AddAuthentication();
        builder.Services.AddAuthorization(o =>
        {
            o.AddPolicy("CaOperator", p => p.RequireAuthenticatedUser());
            o.AddPolicy("CaAdmin", p => p.RequireAuthenticatedUser());
        });
        builder.Services.AddControllers()
            .AddJsonOptions(o => o.JsonSerializerOptions.Converters.Add(new JsonStringEnumConverter()))
            .ConfigureApplicationPartManager(parts =>
            {
                parts.ApplicationParts.Clear();
                parts.ApplicationParts.Add(new AssemblyPart(ApiAssembly.Instance));
                parts.FeatureProviders.Clear();
                parts.FeatureProviders.Add(new OnlyWhitelistController());
            });

        var app = builder.Build();

        var forwarded = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost,
        };
        forwarded.KnownIPNetworks.Clear();
        forwarded.KnownProxies.Clear();
        if (trustLoopback)
        {
            forwarded.KnownIPNetworks.Add(new IPNetwork(IPAddress.Loopback, 32));
            forwarded.KnownIPNetworks.Add(new IPNetwork(IPAddress.IPv6Loopback, 128));
        }
        else
        {
            forwarded.KnownIPNetworks.Add(IPNetwork.Parse("198.51.100.0/24"));
        }
        ApiAssembly.TypeNamed("ModularCA.API.ProxyProtocol.ProxyProtocolHosting")
            .GetMethod("UseForwardedHeadersUnlessProxyProtocol", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [app, forwarded]);

        app.Use((context, next) =>
        {
            context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", actor.ToString()), new Claim(ClaimTypes.NameIdentifier, actor.ToString())], "test"));
            SpaceFence.Store(context, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
            return next(context);
        });
        app.UseMiddleware(ApiAssembly.TypeNamed("ModularCA.API.Middleware.IpWhitelistMiddleware"));
        app.UseRouting();
        app.UseAuthorization();
        app.MapControllers();

        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return new Host { App = app, Client = new HttpClient { BaseAddress = new Uri(address) }, Service = service, Cache = cache, Actor = actor };
    }

    private static async Task<JsonElement> Json(HttpResponseMessage response)
        => JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

    [Fact]
    public async Task Behind_a_trusted_proxy_the_page_shows_the_forwarded_client_the_middleware_let_in()
    {
        await using var host = await StartAsync(trustLoopback: true);

        using var response = await host.Client.SendAsync(host.Request(HttpMethod.Get, "/api/v1/admin/whitelists/caller", "10.1.2.3"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("10.1.2.3", (await Json(response)).GetProperty("address").GetString());

        // The same step decides enforcement: an outside client behind the proxy is refused before MVC.
        using var outside = await host.Client.SendAsync(host.Request(HttpMethod.Get, "/api/v1/admin/whitelists/caller", "203.0.113.7"));
        Assert.Equal(HttpStatusCode.Forbidden, outside.StatusCode);
        Assert.Contains("203.0.113.7", await outside.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task From_a_peer_that_is_not_a_trusted_proxy_the_forwarded_header_is_ignored_by_both()
    {
        await using var host = await StartAsync(trustLoopback: false);

        using var response = await host.Client.SendAsync(host.Request(HttpMethod.Get, "/api/v1/admin/whitelists/caller", "203.0.113.7"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("127.0.0.1", (await Json(response)).GetProperty("address").GetString());
    }

    [Fact]
    public async Task A_lockout_is_refused_with_its_code_and_once_acknowledged_it_really_locks_the_caller_out()
    {
        await using var host = await StartAsync(trustLoopback: true);
        var admin = (await host.Service.GetAllAsync()).Single(r => r.Name == "Admin").Id;
        var token = host.StepUp(StepUpOps.UpdateWhitelist, admin);

        var refusedRequest = host.Request(HttpMethod.Put, $"/api/v1/admin/whitelists/{admin}", "10.1.2.3", new { cidrs = new[] { "192.168.50.0/24" } });
        refusedRequest.Headers.Add("X-MFA-Token", token);
        using var refused = await host.Client.SendAsync(refusedRequest);
        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        var body = await Json(refused);
        Assert.Equal(WhitelistLockout.ProblemCode, body.GetProperty("code").GetString());
        Assert.True(body.GetProperty("requiresAcknowledgement").GetBoolean());
        Assert.Equal("10.1.2.3", body.GetProperty("lockout").GetProperty("address").GetString());

        var acknowledgedRequest = host.Request(HttpMethod.Put, $"/api/v1/admin/whitelists/{admin}", "10.1.2.3",
            new { cidrs = new[] { "192.168.50.0/24" }, acknowledgeLockout = true });
        acknowledgedRequest.Headers.Add("X-MFA-Token", token);
        using var acknowledged = await host.Client.SendAsync(acknowledgedRequest);
        Assert.Equal(HttpStatusCode.OK, acknowledged.StatusCode);

        using var after = await host.Client.SendAsync(host.Request(HttpMethod.Get, "/api/v1/admin/whitelists/caller", "10.1.2.3"));
        Assert.Equal(HttpStatusCode.Forbidden, after.StatusCode);
    }

    [Fact]
    public async Task The_test_endpoint_binds_its_query_and_refuses_a_bad_address()
    {
        await using var host = await StartAsync(trustLoopback: true);

        using var ok = await host.Client.SendAsync(host.Request(HttpMethod.Get, "/api/v1/admin/whitelists/evaluate?address=2001:db8::7&path=/api/v1/admin/users", "10.1.2.3"));
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        var body = await Json(ok);
        Assert.Equal("Deny", body.GetProperty("decision").GetString());
        Assert.Equal("Admin", body.GetProperty("pathScope").GetString());
        Assert.Equal("Admin", body.GetProperty("rule").GetProperty("ruleName").GetString());

        using var bad = await host.Client.SendAsync(host.Request(HttpMethod.Get, "/api/v1/admin/whitelists/evaluate?address=10.1&path=/admin/", "10.1.2.3"));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
    }
}
