using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>GET /api/v1/version</c> tells the running version and commit only to a signed-in caller: the
/// management console reads it after sign-in, since its built files no longer carry them. The
/// controller asks for sign-in itself and nothing on it lets an anonymous caller through; under the
/// application's authorization (the fallback policy included) an anonymous caller is refused and a
/// signed-in one is let through.
/// </summary>
public sealed class VersionEndpointTests
{
    private static Type Controller => ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.VersionController");

    private static MethodInfo Get => Controller.GetMethod("Get")!;

    [Fact]
    public void The_controller_requires_sign_in_and_admits_no_anonymous_caller()
    {
        Assert.NotEmpty(Controller.GetCustomAttributes<AuthorizeAttribute>());
        Assert.Empty(Controller.GetCustomAttributes<AllowAnonymousAttribute>());
        Assert.Empty(Get.GetCustomAttributes<AllowAnonymousAttribute>());
    }

    [Fact]
    public async Task An_anonymous_caller_is_refused_and_a_signed_in_one_is_not()
    {
        Assert.False(await AllowsAsync(new ClaimsPrincipal(new ClaimsIdentity())));
        var signedIn = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", Guid.NewGuid().ToString())], "test"));
        Assert.True(await AllowsAsync(signedIn));
    }

    /// <summary>Whether the controller's and the action's authorization, with the application's fallback policy, lets <paramref name="user"/> through.</summary>
    private static async Task<bool> AllowsAsync(ClaimsPrincipal user)
    {
        var http = new DefaultHttpContext { User = user };
        var sp = new ServiceCollection().AddLogging().AddAuthorizationCore(options =>
        {
            ModularCA.Auth.Authorization.PolicyDefinitions.AddTo(options);
            options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
        }).BuildServiceProvider();
        var provider = sp.GetRequiredService<IAuthorizationPolicyProvider>();
        var attributes = Controller.GetCustomAttributes(true).Concat(Get.GetCustomAttributes(true)).OfType<IAuthorizeData>();
        var policy = await AuthorizationPolicy.CombineAsync(provider, attributes) ?? await provider.GetFallbackPolicyAsync();
        return (await sp.GetRequiredService<IAuthorizationService>().AuthorizeAsync(http.User, http, policy!)).Succeeded;
    }
}
