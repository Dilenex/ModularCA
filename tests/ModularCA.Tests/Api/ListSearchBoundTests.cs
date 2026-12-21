using System.Reflection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Routing;
using ModularCA.Core;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Search and filter text has a length bound of its own: every text parameter a list binds from
/// the query takes at most <see cref="ListPage.MaxSearchLength"/> characters, or the bound the
/// parameter names (a DN search takes as much as a subject DN holds), and longer text is refused
/// with a 400 problem naming the parameter before the action reads anything. Parameters of
/// actions that are not lists (a SCEP message, a device name) are not bounded by it.
/// </summary>
public sealed class ListSearchBoundTests
{
    private const string Admin = "ModularCA.API.Controllers.v1.Admin.";

    private static MethodInfo Action(string controller, string action)
        => ApiAssembly.TypeNamed(controller).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly).First(m => m.Name == action);

    /// <summary>
    /// The filter's answer to a call of <paramref name="method"/> with <paramref name="arguments"/>,
    /// each parameter bound as its attributes say, as MVC binds a controller action's parameters.
    /// </summary>
    private static IActionResult? Run(MethodInfo method, params (string Name, object? Value)[] arguments)
    {
        var descriptor = new ControllerActionDescriptor
        {
            MethodInfo = method,
            ControllerTypeInfo = method.DeclaringType!.GetTypeInfo(),
            Parameters = method.GetParameters().Select(p => (Microsoft.AspNetCore.Mvc.Abstractions.ParameterDescriptor)new ControllerParameterDescriptor
            {
                Name = p.Name!,
                ParameterType = p.ParameterType,
                ParameterInfo = p,
                BindingInfo = BindingInfo.GetBindingInfo(p.GetCustomAttributes()),
            }).ToList(),
        };
        var context = new ActionExecutingContext(new ActionContext(new DefaultHttpContext(), new RouteData(), descriptor),
            new List<IFilterMetadata>(), arguments.ToDictionary(a => a.Name, a => a.Value), controller: new object());
        var filter = (IActionFilter)Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Filters.ListSearchBoundFilter"))!;
        filter.OnActionExecuting(context);
        return context.Result;
    }

    private static string Text(int length) => new('a', length);

    [Fact]
    public void The_shared_rule_names_the_parameter_and_the_bound()
    {
        Assert.Null(ListPage.SearchTextError("search", null));
        Assert.Null(ListPage.SearchTextError("search", Text(ListPage.MaxSearchLength)));
        var error = ListPage.SearchTextError("search", Text(ListPage.MaxSearchLength + 1));
        Assert.NotNull(error);
        Assert.Contains("'search'", error);
        Assert.Contains($"at most {ListPage.MaxSearchLength}", error);
        Assert.Null(ListPage.SearchTextError("subject", Text(1024), 1024));
        Assert.NotNull(ListPage.SearchTextError("subject", Text(1025), 1024));
    }

    [Theory]
    [InlineData(Admin + "AdminCertificateController", "ListCertificates", "search", 1024)]
    [InlineData(Admin + "AdminCertificateController", "ListCertificates", "subject", 1024)]
    [InlineData(Admin + "AdminCertificateController", "ListCertificates", "issuer", 1024)]
    [InlineData(Admin + "AdminCertificateController", "ListCertificates", "san", 1024)]
    [InlineData(Admin + "AdminCertificateController", "ListCertificates", "serial", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminCertificateController", "ListCertificates", "status", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminCertificateController", "ListCertificates", "sort", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminCertificateController", "SearchCertificatesByTag", "key", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminCertificateController", "SearchCertificatesByTag", "value", 500)]
    [InlineData(Admin + "AdminEnrollmentTokenController", "ListTokens", "search", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminAcmeController", "ListAccounts", "search", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminAuditController", "GetAuditLogs", "targetContains", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminAuditController", "GetNetworkAudit", "sourceIp", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminComplianceController", "GetFindings", "type", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminBulkReissueController", "Certificates", "reason", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminSshLoginNameController", "FindCertificates", "keyId", ListPage.MaxSearchLength)]
    [InlineData(Admin + "AdminSshLoginNameController", "FindCertificates", "caFingerprint", ListPage.MaxSearchLength)]
    public void A_list_takes_search_text_up_to_its_bound_and_refuses_longer(string controller, string action, string parameter, int bound)
    {
        var method = Action(controller, action);

        Assert.Null(Run(method, (parameter, Text(bound))));

        var refused = Assert.IsType<BadRequestObjectResult>(Run(method, (parameter, Text(bound + 1))));
        var problem = Assert.IsType<ValidationProblemDetails>(refused.Value);
        Assert.Equal(400, problem.Status);
        Assert.Contains($"'{parameter}'", problem.Detail);
        Assert.Contains($"at most {bound}", problem.Detail);
        Assert.Equal(problem.Detail, Assert.Single(problem.Errors[parameter]));
    }

    [Fact]
    public void Every_over_long_parameter_of_one_request_is_named()
    {
        var refused = Assert.IsType<BadRequestObjectResult>(Run(Action(Admin + "AdminCertificateController", "ListCertificates"),
            ("search", Text(1025)), ("status", Text(256)), ("serial", "01")));
        var problem = Assert.IsType<ValidationProblemDetails>(refused.Value);
        Assert.Equal(["search", "status"], problem.Errors.Keys.Order());
    }

    [Fact]
    public void Text_of_an_action_that_is_not_a_list_is_not_bounded_by_it()
    {
        var scep = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Scep.ScepController").GetMethods()
            .First(m => m.Name == "Get" && m.GetParameters().Any(p => p.Name == "message"));
        Assert.Null(Run(scep, ("operation", "PKIOperation"), ("message", Text(6000))));
        Assert.Null(Run(Action("ModularCA.API.Controllers.v1.Auth.WebAuthnController", "Register"), ("deviceName", Text(300))));
        Assert.Null(Run(Action(Admin + "AdminWhitelistController", "EvaluateAddress"), ("address", "192.0.2.1"), ("path", Text(300))));
    }
}
