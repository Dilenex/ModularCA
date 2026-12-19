using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.CertificateTemplates;
using ModularCA.Tests.Roles;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// Who may see and change a certificate template: a manager of its CA, through the list, the
/// reads and the writes; a manager of another CA gets nothing of it; moving a template to another
/// CA needs the capability on both; a system operator keeps every CA's templates. The reads are
/// sent through the matrix pipeline; the writes run the capability filters they declare, as the
/// pipeline does before the action.
/// </summary>
public sealed class CertificateTemplateEndpointTests
{
    private const string Controller = "Admin.AdminCertificateTemplateController";

    private static Guid ManagerOfB(World w) => w.User("b-manager", w.Group("ca-b-admin", w.B.SpaceId, w.B.CaId, Capabilities.AdministratorTemplate));

    /// <summary>A member of a system group holding ca.manage, what the Operator role held before 0.4.7.</summary>
    private static Guid SystemCaManager(World w) => w.User("sys-ca-manager", w.Group("system-ca-managers", null, null, [Capabilities.CaView, Capabilities.CaManage], system: true));

    /// <summary>
    /// Runs every <c>RequireCaCapability</c> filter <paramref name="action"/> declares with
    /// <paramref name="arguments"/> bound, and says whether all of them let the call through.
    /// </summary>
    private static async Task<bool> PassesFiltersAsync(World w, Guid userId, string action, Dictionary<string, object?> arguments)
    {
        var method = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1." + Controller).GetMethod(action)!;
        var filters = method.GetCustomAttributes().Where(a => a.GetType().Name == "RequireCaCapabilityAttribute").Cast<IAsyncActionFilter>().ToList();
        Assert.NotEmpty(filters);
        var accessor = new HttpContextAccessor();
        var badges = new AccessBadgeContext(w.Db, accessor);
        var auth = new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance, null, accessor, badges);
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, userId.ToString())], "test")),
            RequestServices = new ServiceCollection().AddSingleton<ICaGroupAuthorizationService>(auth).AddSingleton(w.Db).BuildServiceProvider(),
        };
        accessor.HttpContext = http;
        foreach (var filter in filters)
        {
            var context = new ActionExecutingContext(new ActionContext(http, new RouteData(), new ActionDescriptor()), [], arguments, new object());
            var passed = false;
            await filter.OnActionExecutionAsync(context, () =>
            {
                passed = true;
                return Task.FromResult(new ActionExecutedContext(context, [], new object()));
            });
            if (!passed) return false;
        }
        return true;
    }

    private static UpdateCertificateTemplateRequest Moving(Guid caId) => new() { Name = "moved", CaId = caId };

    [Fact]
    public async Task A_manager_of_another_ca_gets_nothing_of_a_template()
    {
        var w = new World();
        var bManager = ManagerOfB(w);
        var aTemplate = w.A.Template.ToString();

        var (status, list) = await SendAsync(w, bManager, Get(Controller, "GetAll", "/api/v1/admin/templates"));
        Assert.Equal(200, status);
        Assert.DoesNotContain(aTemplate, list, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(w.B.Template.ToString(), list, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(404, (await SendAsync(w, bManager, Get(Controller, "GetById", $"/api/v1/admin/templates/{aTemplate}", ("id", w.A.Template)))).Status);
        Assert.Equal(404, (await SendAsync(w, bManager, Get(Controller, "GetByName", "/api/v1/admin/templates/by-name/a-template", ("name", "a-template")))).Status);

        Assert.False(await PassesFiltersAsync(w, bManager, "Update", new() { ["id"] = w.A.Template, ["request"] = Moving(w.A.CaId) }));
        Assert.False(await PassesFiltersAsync(w, bManager, "Delete", new() { ["id"] = w.A.Template }));
        Assert.False(await PassesFiltersAsync(w, bManager, "Create", new() { ["request"] = new CreateCertificateTemplateRequest { CaId = w.A.CaId } }));
    }

    [Fact]
    public async Task A_manager_of_the_ca_handles_its_templates_and_moving_one_needs_both_cas()
    {
        var w = new World();
        var aManager = w.Users["CA-X admin"];

        var (_, list) = await SendAsync(w, aManager, Get(Controller, "GetAll", "/api/v1/admin/templates"));
        Assert.Contains(w.A.Template.ToString(), list, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(w.B.Template.ToString(), list, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(200, (await SendAsync(w, aManager, Get(Controller, "GetById", $"/api/v1/admin/templates/{w.A.Template}", ("id", w.A.Template)))).Status);

        Assert.True(await PassesFiltersAsync(w, aManager, "Create", new() { ["request"] = new CreateCertificateTemplateRequest { CaId = w.A.CaId } }));
        Assert.True(await PassesFiltersAsync(w, aManager, "Update", new() { ["id"] = w.A.Template, ["request"] = Moving(w.A.CaId) }));
        Assert.True(await PassesFiltersAsync(w, aManager, "Delete", new() { ["id"] = w.A.Template }));
        Assert.False(await PassesFiltersAsync(w, aManager, "Update", new() { ["id"] = w.A.Template, ["request"] = Moving(w.B.CaId) }));

        var both = w.User("both", w.Db.CaGroups.Single(g => g.Name == "ca-a-admin").Id, w.Group("ca-b-admin-too", w.B.SpaceId, w.B.CaId, Capabilities.AdministratorTemplate));
        Assert.True(await PassesFiltersAsync(w, both, "Update", new() { ["id"] = w.A.Template, ["request"] = Moving(w.B.CaId) }));
        // An auditor of the CA holds no ca.manage: no list rows, no write.
        var auditor = w.Users["CA-X auditor"];
        Assert.DoesNotContain(w.A.Template.ToString(), (await SendAsync(w, auditor, Get(Controller, "GetAll", "/api/v1/admin/templates"))).Body, StringComparison.OrdinalIgnoreCase);
        Assert.False(await PassesFiltersAsync(w, auditor, "Delete", new() { ["id"] = w.A.Template }));
    }

    [Fact]
    public async Task A_system_operator_keeps_every_cas_templates()
    {
        var w = new World();
        var sysOperator = SystemCaManager(w);

        var (_, list) = await SendAsync(w, sysOperator, Get(Controller, "GetAll", "/api/v1/admin/templates"));
        Assert.Contains(w.A.Template.ToString(), list, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(w.B.Template.ToString(), list, StringComparison.OrdinalIgnoreCase);
        Assert.True(await PassesFiltersAsync(w, sysOperator, "Update", new() { ["id"] = w.A.Template, ["request"] = Moving(w.B.CaId) }));
        Assert.True(await PassesFiltersAsync(w, sysOperator, "Delete", new() { ["id"] = w.B.Template }));

        // Since 0.4.7 the built-in system-operator group holds no ca.manage: no templates, no change.
        var builtInOperator = w.User("sys-operator", w.Group("system-operator", null, null, Capabilities.OperatorTemplate, system: true));
        var (_, none) = await SendAsync(w, builtInOperator, Get(Controller, "GetAll", "/api/v1/admin/templates"));
        Assert.DoesNotContain(w.A.Template.ToString(), none, StringComparison.OrdinalIgnoreCase);
        Assert.False(await PassesFiltersAsync(w, builtInOperator, "Delete", new() { ["id"] = w.B.Template }));
    }

    [Fact]
    public void Every_write_asks_for_step_up_and_no_action_carries_a_ca_scoped_policy()
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1." + Controller);
        var classPolicies = type.GetCustomAttributes(true).OfType<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>().ToList();
        Assert.Single(classPolicies);
        Assert.Null(classPolicies[0].Policy);
        foreach (var name in new[] { "Create", "Update", "Delete" })
        {
            var action = type.GetMethod(name)!;
            Assert.Contains(action.GetCustomAttributes(), a => a.GetType().Name == "RequireStepUpAttribute");
            Assert.DoesNotContain(action.GetCustomAttributes(), a => a is Microsoft.AspNetCore.Authorization.IAuthorizeData);
        }
        Assert.Equal(2, type.GetMethod("Update")!.GetCustomAttributes().Count(a => a.GetType().Name == "RequireCaCapabilityAttribute"));
        Assert.DoesNotContain(StepUpOps.All, op => op == "manage-ssh-template");
    }
}
