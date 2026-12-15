using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The console's software update endpoints: only a system administrator reaches any of them; every
/// change takes step-up MFA under its own operation (staging and discarding under one, applying
/// under another); only the upload accepts a large body; and the release key the service checks
/// against is the one built into the binary, with no route that names another.
/// </summary>
public sealed class AdminUpdateControllerTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminUpdateController";
    private static Type Controller => ApiAssembly.TypeNamed(ControllerName);

    private static IEnumerable<MethodInfo> Actions()
        => Controller.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .Where(m => m.GetCustomAttributes(true).Any(a => a.GetType().Name.StartsWith("Http", StringComparison.Ordinal)));

    private static Attribute? StepUpOn(string action)
        => Controller.GetMethod(action)!.GetCustomAttributes().SingleOrDefault(a => a.GetType().Name == "RequireStepUpAttribute");

    private static string? Field(object filter, string name)
        => (string?)filter.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(filter);

    [Fact]
    public void The_four_endpoints_are_the_ones_expected()
        => Assert.Equal(["Apply", "DiscardStaged", "GetStatus", "Upload"], Actions().Select(a => a.Name).Order(StringComparer.Ordinal));

    [Theory]
    [InlineData("Upload", StepUpOps.StageUpdate)]
    [InlineData("DiscardStaged", StepUpOps.StageUpdate)]
    [InlineData("Apply", StepUpOps.ApplyUpdate)]
    public void Every_change_asks_for_step_up_under_its_operation(string action, string operation)
    {
        var filter = StepUpOn(action);

        Assert.NotNull(filter);
        Assert.Equal(operation, Field(filter!, "_operation"));
        Assert.Contains(operation, StepUpOps.All);
    }

    [Fact]
    public void Reading_the_status_asks_for_none()
        => Assert.Null(StepUpOn("GetStatus"));

    [Fact]
    public void Only_the_upload_accepts_a_large_body_and_it_reads_no_form_before_step_up()
    {
        var upload = Controller.GetMethod("Upload")!;
        var limit = upload.GetCustomAttributes(true).Single(a => a.GetType().Name == "RequestSizeLimitAttribute");
        var bytes = (long)limit.GetType().GetField("_bytes", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(limit)!;

        Assert.InRange(bytes, 512L * 1024 * 1024, 513L * 1024 * 1024);
        Assert.All(upload.GetParameters(), p => Assert.Equal(typeof(CancellationToken), p.ParameterType));
        Assert.All(Actions().Where(a => a.Name != "Upload"),
            a => Assert.DoesNotContain(a.GetCustomAttributes(true), x => x.GetType().Name is "RequestSizeLimitAttribute" or "DisableRequestSizeLimitAttribute"));
    }

    [Fact]
    public void The_controller_is_the_control_plane_s_and_strictest_system_policy()
    {
        var authorize = Controller.GetCustomAttributes<AuthorizeAttribute>().Single();
        Assert.Equal("SystemAdmin", authorize.Policy);
        Assert.Contains(Controller.GetCustomAttributes(true), a => a.GetType().Name == "NodeRoleAttribute");
        Assert.All(Actions(), a => Assert.Empty(a.GetCustomAttributes<AllowAnonymousAttribute>()));
    }

    [Fact]
    public async Task Only_a_system_admin_reaches_any_endpoint()
    {
        var w = new ControlledUserWorld();
        await w.Db.SaveChangesAsync();
        var wrong = new List<string>();

        foreach (var action in Actions())
        {
            foreach (var (who, id, expected) in new[]
                     {
                         ("system admin", w.SystemAdmin, true),
                         ("super", w.Super, true),
                         ("operator", w.Operator, false),
                         ("auditor", w.Auditor, false),
                         ("CA admin", w.A1AdminUser, false),
                         ("plain", w.Plain, false),
                     })
            {
                if (await PolicyAllows(w, id, action) != expected)
                    wrong.Add($"{who} {action.Name}: expected {(expected ? "allowed" : "refused")}");
            }
        }

        Assert.Empty(wrong);
    }

    [Fact]
    public void The_service_is_given_the_built_in_release_key_and_nothing_else()
    {
        var program = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "StartModularCA.cs"));
        var registration = program[program.IndexOf("new ModularCA.Core.Services.Updates.SoftwareUpdateService(", StringComparison.Ordinal)..];
        registration = registration[..registration.IndexOf(";", StringComparison.Ordinal)];

        Assert.Contains("ReleaseSignatureCommand.BuiltInPublicKey()", registration);
        Assert.DoesNotContain("config", registration, StringComparison.OrdinalIgnoreCase);

        var controller = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "Controllers", "v1", "Admin", "AdminUpdateController.cs"));
        Assert.DoesNotContain("PublicKey", controller);
        Assert.DoesNotContain("no-verify", controller, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Whether the controller's and the action's policies let <paramref name="userId"/> through (as ScopedAuthorizationTests does).</summary>
    private static async Task<bool> PolicyAllows(ControlledUserWorld w, Guid userId, MethodInfo method)
    {
        var claims = new List<Claim> { new("sub", userId.ToString()), new(ClaimTypes.NameIdentifier, userId.ToString()) };
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")) };
        http.Request.Method = method.GetCustomAttributes(true).OfType<Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute>()
            .SelectMany(m => m.HttpMethods).FirstOrDefault() ?? "GET";
        var accessor = new HttpContextAccessor { HttpContext = http };
        var groupAuth = new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance, null, accessor);

        var services = new ServiceCollection().AddLogging().AddAuthorizationCore(options =>
        {
            PolicyDefinitions.AddTo(options);
            options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
        });
        services.AddSingleton<IAuthorizationHandler>(new CaGroupAuthorizationHandler(groupAuth, accessor, w.Db, NullLogger<CaGroupAuthorizationHandler>.Instance));
        services.AddSingleton<IAuthorizationHandler>(new AnyScopeCapabilityAuthorizationHandler(groupAuth));
        var sp = services.BuildServiceProvider();
        var provider = sp.GetRequiredService<IAuthorizationPolicyProvider>();
        var attributes = Controller.GetCustomAttributes(true).Concat(method.GetCustomAttributes(true)).OfType<IAuthorizeData>();
        var policy = await AuthorizationPolicy.CombineAsync(provider, attributes) ?? await provider.GetFallbackPolicyAsync();
        return (await sp.GetRequiredService<IAuthorizationService>().AuthorizeAsync(http.User, http, policy!)).Succeeded;
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("The repository root was not found.");
    }
}
