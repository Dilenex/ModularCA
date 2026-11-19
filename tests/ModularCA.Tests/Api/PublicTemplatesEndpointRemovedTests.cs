using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>GET /api/v1/public/templates</c> is gone. It gave the name and description of every
/// enabled certificate template, across all spaces, to anyone who asked, had no rate limit and
/// no feature gate, and nothing called it. The API's own controllers (loaded from its build
/// output) are mapped on a loopback listener and the path is requested: routing answers 404,
/// as it does for any path no controller serves.
/// </summary>
public sealed class PublicTemplatesEndpointRemovedTests
{
    private const string Removed = "/api/v1/public/templates";

    /// <summary>Starts a host that maps every controller the API declares and returns it with its address.</summary>
    private static async Task<(WebApplication App, Uri Address)> StartAsync()
    {
        var api = ApiAssembly.Instance;
        var apiDir = Path.GetDirectoryName(api.Location)!;
        // MVC loads the API's dependencies by name while it scans the controllers; resolve them
        // beside the API, which is where the test project does not look.
        System.Runtime.Loader.AssemblyLoadContext.Default.Resolving += (context, name) =>
            File.Exists(Path.Combine(apiDir, name.Name + ".dll")) ? context.LoadFromAssemblyPath(Path.Combine(apiDir, name.Name + ".dll")) : null;

        var root = Path.Combine(Path.GetTempPath(), "mca-routes-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = root, EnvironmentName = "Production" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddControllers().AddApplicationPart(api);
        var app = builder.Build();
        app.MapControllers();
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return (app, new Uri(address));
    }

    [Fact]
    public async Task The_anonymous_templates_path_answers_404_and_a_path_a_controller_serves_does_not()
    {
        var (app, address) = await StartAsync();
        try
        {
            using var client = new HttpClient { BaseAddress = address };

            foreach (var path in new[] { Removed, Removed + "/", Removed + "?page=1&pageSize=100" })
            {
                using var response = await client.GetAsync(path);
                Assert.True(response.StatusCode == HttpStatusCode.NotFound, $"GET {path} answered {(int)response.StatusCode}.");
            }
            using var post = await client.PostAsync(Removed, new StringContent(string.Empty));
            Assert.Equal(HttpStatusCode.NotFound, post.StatusCode);

            // The listener does map the API's controllers: a path one of them serves is matched.
            // (It then fails for want of the API's services, which this host does not register.)
            using var served = await client.GetAsync("/api/v1/public/info");
            Assert.NotEqual(HttpStatusCode.NotFound, served.StatusCode);
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }

    [Fact]
    public void No_action_of_the_api_has_a_route_under_the_templates_path()
    {
        var api = ApiAssembly.Instance;
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddControllers().AddApplicationPart(api);
        using var provider = services.BuildServiceProvider();

        var templates = provider.GetRequiredService<IActionDescriptorCollectionProvider>().ActionDescriptors.Items
            .Select(a => "/" + (a.AttributeRouteInfo?.Template ?? string.Empty).Trim('/'))
            .ToList();

        Assert.True(templates.Count > 100, $"Only {templates.Count} actions were found; the check is not seeing the controllers.");
        Assert.Contains(templates, t => t.StartsWith("/api/v1/public/", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(templates, t => t.StartsWith(Removed, StringComparison.OrdinalIgnoreCase));
        Assert.Null(api.GetType("ModularCA.API.Controllers.v1.Public.PublicTemplateController", throwOnError: false));
    }
}
