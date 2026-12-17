using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>GET /api/v1/public/templates</c> is gone. It gave the name and description of every
/// enabled certificate template, across all spaces, to anyone who asked, had no rate limit and
/// no feature gate, and nothing called it. No action of the API's own controllers (loaded from
/// its build output) has a route there.
/// </summary>
public sealed class PublicTemplatesEndpointRemovedTests
{
    private const string Removed = "/api/v1/public/templates";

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
