using System.Reflection;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.OpenApi;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace ModularCA.API.Startup;

/// <summary>The OpenAPI document's generator settings, shared by the host and its tests.</summary>
public static class ApiSwagger
{
    /// <summary>
    /// Configures the <c>v1</c> document: its description and version (the product's own), the
    /// bearer scheme, the XML comments, <see cref="UnboundPathParameterFilter"/> and
    /// <see cref="AccessRecordFilter"/>.
    /// </summary>
    public static void Configure(SwaggerGenOptions c)
    {
        c.SwaggerDoc("v1", new OpenApiInfo
        {
            Title = "ModularCA API",
            Version = ProductVersion(),
            Description = "Enterprise Certificate Authority — REST API for certificate lifecycle management, PKI protocols, and administration.",
            Contact = new OpenApiContact { Name = "ModularCA" }
        });

        // JWT Bearer auth in Swagger UI
        c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
        {
            Description = "JWT Authorization header using the Bearer scheme. Enter 'Bearer {token}'",
            Name = "Authorization",
            In = ParameterLocation.Header,
            Type = SecuritySchemeType.ApiKey,
            Scheme = "Bearer"
        });
        // Security requirement applied globally — Swagger UI shows the lock icon on all endpoints

        // Include XML comments from the API project
        var xmlFile = $"{typeof(ApiSwagger).Assembly.GetName().Name}.xml";
        var xmlPath = Path.Combine(AppContext.BaseDirectory, xmlFile);
        if (File.Exists(xmlPath))
            c.IncludeXmlComments(xmlPath);

        c.OperationFilter<UnboundPathParameterFilter>();
        c.OperationFilter<AccessRecordFilter>();
        c.CustomSchemaIds(SchemaId);
    }

    /// <summary>
    /// The product's version, as every assembly carries it from the repo-root VERSION file
    /// (Directory.Build.props), without the commit the SDK appends after a <c>+</c>.
    /// </summary>
    internal static string ProductVersion()
    {
        var informational = typeof(ApiSwagger).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "";
        var plus = informational.IndexOf('+');
        var version = plus >= 0 ? informational[..plus] : informational;
        return version.Length > 0 ? version : typeof(ApiSwagger).Assembly.GetName().Version?.ToString() ?? "unknown";
    }

    /// <summary>ModularCA type names declared more than once (in different namespaces), over the API and the ModularCA assemblies it references.</summary>
    private static readonly Lazy<HashSet<string>> SharedNames = new(() =>
    {
        var api = typeof(ApiSwagger).Assembly;
        var assemblies = api.GetReferencedAssemblies()
            .Where(a => a.Name?.StartsWith("ModularCA.", StringComparison.Ordinal) == true)
            .Select(System.Reflection.Assembly.Load)
            .Append(api);
        return assemblies.SelectMany(a => a.GetTypes())
            .GroupBy(t => t.Name, StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            .Select(g => g.Key)
            .ToHashSet(StringComparer.Ordinal);
    });

    /// <summary>
    /// The schema id of <paramref name="type"/>: its name, as the default selector gives it, but
    /// its full name when another ModularCA type has the same name (an admin and a user
    /// <c>ParseCsrRequest</c>), which would otherwise fail the whole document. A generic type is
    /// named after its arguments, as the default does, and that holds for a type nested in a generic
    /// type too, whose name has no arity suffix. An array is its element's id followed by
    /// <c>Array</c>, as the default gives <c>Foo[]</c>; a multi-dimensional one adds its rank.
    /// </summary>
    internal static string SchemaId(Type type)
    {
        if (type.IsArray)
        {
            var rank = type.GetArrayRank();
            return SchemaId(type.GetElementType()!) + (rank == 1 && type.IsSZArray ? "Array" : $"Array{rank}D");
        }
        if (type.IsConstructedGenericType)
        {
            var tick = type.Name.IndexOf('`');
            var name = tick < 0 ? type.Name : type.Name[..tick];
            return string.Concat(type.GetGenericArguments().Select(SchemaId)) + name;
        }
        return SharedNames.Value.Contains(type.Name) && type.FullName is { } full
            ? full.Replace('+', '.')
            : type.Name;
    }
}

/// <summary>
/// Removes a path parameter from an operation whose route template does not name it. A controller
/// serving two routes, one with a route value and one without (the space and instance Kerberos
/// realm routes), binds that value from the route on both; on the route without it the parameter
/// is always null, and listing it there makes the document invalid, since every path parameter must
/// appear in the path.
/// </summary>
public sealed partial class UnboundPathParameterFilter : IOperationFilter
{
    /// <summary>Drops each path parameter of <paramref name="operation"/> that its path does not name.</summary>
    public void Apply(OpenApiOperation operation, OperationFilterContext context)
    {
        if (operation.Parameters is not { Count: > 0 } parameters)
            return;
        var named = RouteNames(context.ApiDescription.RelativePath);
        for (var i = parameters.Count - 1; i >= 0; i--)
        {
            if (parameters[i].In == ParameterLocation.Path && !named.Contains(parameters[i].Name ?? ""))
                parameters.RemoveAt(i);
        }
    }

    /// <summary>The route value names in <paramref name="template"/>, without constraints, defaults or catch-all marks.</summary>
    internal static HashSet<string> RouteNames(string? template) =>
        RouteValue().Matches(template ?? "").Select(m => m.Groups[1].Value).ToHashSet(StringComparer.OrdinalIgnoreCase);

    [GeneratedRegex(@"\{\**([^}:=?]+)")]
    private static partial Regex RouteValue();
}

/// <summary>
/// Records on each operation who may call it, read from the authorization attributes of the
/// controller and the action, as the vendor extension <see cref="Extension"/>. The documentation's
/// API reference shows it; nothing enforces it. The record has <c>access</c>: <c>anonymous</c> when
/// <see cref="IAllowAnonymous"/> is on either (it overrides every policy), <c>signed-in</c> when the
/// attributes name no policy, role or capability (the fallback policy, or a plain
/// <c>[Authorize]</c>), and <c>restricted</c> otherwise, with <c>policies</c> (each with the
/// capability it demands and its scope), <c>roles</c> and <c>capabilities</c>
/// (<see cref="RequireCaCapabilityAttribute"/>, checked after binding). Every one of them must be
/// met: a class-level policy stacks with an action-level one. <c>stepUp</c> names the
/// <see cref="RequireStepUpAttribute"/> operation when the action requires a step-up token.
/// <c>rule</c> (<c>badge</c> and <c>text</c>) is the <see cref="AccessRuleAttribute"/> of the
/// action, or else of its controller: who may call an action that checks rights in its own code.
/// </summary>
public sealed class AccessRecordFilter : IOperationFilter
{
    /// <summary>The name of the vendor extension the record is written to.</summary>
    public const string Extension = "x-modularca-access";

    /// <summary>Writes the access record of the operation's action to <paramref name="operation"/>.</summary>
    public void Apply(OpenApiOperation operation, OperationFilterContext context)
    {
        var controller = (context.ApiDescription.ActionDescriptor as ControllerActionDescriptor)?.ControllerTypeInfo
            ?? context.MethodInfo.ReflectedType;
        operation.Extensions ??= new Dictionary<string, IOpenApiExtension>();
        operation.Extensions[Extension] = new JsonNodeExtension(Describe(controller, context.MethodInfo));
    }

    /// <summary>
    /// The access record of <paramref name="action"/> on <paramref name="controller"/>: the
    /// controller's attributes first, then the action's, each policy, role and capability once,
    /// and the declared rule, the action's over the controller's.
    /// </summary>
    internal static JsonObject Describe(Type? controller, MethodInfo action)
    {
        var attributes = (controller?.GetCustomAttributes(inherit: true) ?? [])
            .Concat(action.GetCustomAttributes(inherit: true))
            .ToList();

        var record = new JsonObject();
        if (attributes.OfType<IAllowAnonymous>().Any())
        {
            record["access"] = "anonymous";
            return record;
        }

        var policies = new JsonArray();
        var roles = new JsonArray();
        var seenPolicies = new HashSet<string>(StringComparer.Ordinal);
        var seenRoles = new HashSet<string>(StringComparer.Ordinal);
        foreach (var data in attributes.OfType<IAuthorizeData>())
        {
            if (!string.IsNullOrWhiteSpace(data.Policy) && seenPolicies.Add(data.Policy))
                policies.Add(Policy(data.Policy));
            foreach (var role in (data.Roles ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (seenRoles.Add(role))
                    roles.Add(role);
        }

        var capabilities = new JsonArray();
        var seenCapabilities = new HashSet<string>(StringComparer.Ordinal);
        foreach (var required in attributes.OfType<RequireCaCapabilityAttribute>())
        {
            if (seenCapabilities.Add(required.Capability + "|" + required.Target))
                capabilities.Add(new JsonObject { ["capability"] = required.Capability, ["on"] = required.Target.ToString() });
        }

        record["access"] = policies.Count + roles.Count + capabilities.Count == 0 ? "signed-in" : "restricted";
        if (policies.Count > 0) record["policies"] = policies;
        if (roles.Count > 0) record["roles"] = roles;
        if (capabilities.Count > 0) record["capabilities"] = capabilities;
        if (attributes.OfType<RequireStepUpAttribute>().FirstOrDefault() is { } stepUp)
            record["stepUp"] = stepUp.Operation;
        if (attributes.OfType<AccessRuleAttribute>().LastOrDefault() is { } rule)
            record["rule"] = new JsonObject { ["badge"] = rule.Badge, ["text"] = rule.Rule };
        return record;
    }

    /// <summary>
    /// A named policy with the capability it demands and where: <c>system</c> (system scope only),
    /// <c>ca</c> (system, a space, or the CA the request names) or <c>some</c> (any scope; the
    /// action decides against its target). A name <see cref="PolicyDefinitions"/> does not know is
    /// recorded by name alone.
    /// </summary>
    private static JsonObject Policy(string name)
    {
        var policy = new JsonObject { ["name"] = name };
        if (PolicyDefinitions.All.TryGetValue(name, out var defined))
        {
            policy["capability"] = defined.Capability;
            policy["scope"] = defined.SystemOnly ? "system" : "ca";
        }
        else if (PolicyDefinitions.HeldAtSomeScope.TryGetValue(name, out var capability))
        {
            policy["capability"] = capability;
            policy["scope"] = "some";
        }
        return policy;
    }
}
