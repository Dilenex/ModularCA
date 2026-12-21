using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// No answer of the settings controller carries a secret the configuration holds. Every string
/// setting whose name says it is a secret (a password, a secret, a PIN, an API key, an access
/// token, a connection string, a token hash; not a file path) is set to a sentinel, a webhook endpoint gets a
/// sentinel signing secret, and then every action of <c>AdminConfigController</c> is called with
/// an empty body; each answer is serialized with MVC's own JSON options, as the browser would read
/// it, and must not contain the sentinel. <c>PUT /config/https</c> answered the raw HTTPS section,
/// certificate password included, until this held.
/// </summary>
public sealed class ConfigSecretsNeverAnsweredTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";
    private const string Sentinel = "sentinel-secret-5c1e9a";

    private static readonly Regex SecretName = new("(password|secret|pin$|apikey|accesstoken|connectionstring|tokensha256)", RegexOptions.IgnoreCase);

    /// <summary>
    /// The actions whose answer is checked here: those that answer the configuration or a section
    /// of it. Each must answer 200 to an empty body, so the check cannot pass by being refused.
    /// </summary>
    private static readonly string[] MustAnswer =
    [
        "GetConfig", "UpdateHttps", "UpdateHttp", "UpdateLogging", "UpdateScheduler", "UpdateTokens", "UpdateSecurity",
        "UpdateMetrics", "UpdateIpWhitelist", "UpdateBackup", "UpdateCertPolicy", "UpdateMtls", "UpdateAutoRenewal",
        "UpdateComplianceScan", "UpdateCertExpiryNotifications", "UpdateAcmePolicies", "UpdateTsa", "UpdateAlert",
        "UpdateNetworkAudit", "UpdatePolicySync", "UpdateWebhook", "UpdateCertManager", "UpdateIntegrationApi",
        "UpdateSyslog", "UpdateCaLifecycle", "UpdateEmail",
    ];

    private sealed class CurrentUserStub : ICurrentUserService
    {
        public Guid? UserId { get; } = Guid.NewGuid();
        public UserEntity? User { get; } = new UserEntity { Id = Guid.NewGuid(), Username = "sysadmin" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class SecurityPolicyStub : ISecurityPolicyService
    {
        public Task<SecurityPolicyEntity> GetAsync() => Task.FromResult(new SecurityPolicyEntity());
        public void InvalidateCache() { }
    }

    private sealed class LdapPublisherPolicyStub : ILdapPublisherPolicyService
    {
        public Task<LdapPublisherPolicyEntity> GetAsync() => Task.FromResult(new LdapPublisherPolicyEntity());
        public void InvalidateCache() { }
    }

    /// <summary>
    /// Sets every writable string property of <paramref name="node"/> and the ModularCA objects
    /// beneath it whose name says it is a secret to <see cref="Sentinel"/>; returns their paths.
    /// </summary>
    private static List<string> Plant(object node, string path, HashSet<object> seen)
    {
        var planted = new List<string>();
        if (!seen.Add(node))
            return planted;
        foreach (var property in node.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (property.GetIndexParameters().Length > 0 || !property.CanRead)
                continue;
            var here = $"{path}.{property.Name}";
            if (property.PropertyType == typeof(string))
            {
                if (property.CanWrite && SecretName.IsMatch(property.Name) && !property.Name.EndsWith("Path", StringComparison.Ordinal))
                {
                    property.SetValue(node, Sentinel);
                    planted.Add(here);
                }
            }
            else if (property.PropertyType.IsClass && property.PropertyType.Namespace?.StartsWith("ModularCA.", StringComparison.Ordinal) == true
                && property.GetValue(node) is { } child)
            {
                planted.AddRange(Plant(child, here, seen));
            }
        }
        return planted;
    }

    /// <summary>MVC's JSON options with the API's converters, as the host serializes an answer.</summary>
    private static JsonSerializerOptions MvcJson()
    {
        var services = new ServiceCollection().AddLogging();
        services.AddControllers().AddJsonOptions(o =>
            ApiAssembly.TypeNamed("ModularCA.API.Json.ApiJsonOptions").GetMethod("Apply")!.Invoke(null, [o.JsonSerializerOptions]));
        return services.BuildServiceProvider().GetRequiredService<IOptions<JsonOptions>>().Value.JsonSerializerOptions;
    }

    [Fact]
    public async Task No_settings_answer_carries_a_secret_of_the_configuration()
    {
        var config = new SystemConfig();
        var planted = Plant(config, "config", new HashSet<object>(ReferenceEqualityComparer.Instance));
        config.Webhook.Endpoints.Add(new WebhookEndpoint { Url = "https://hooks.example.com/in", Events = ["*"], Secret = Sentinel });
        Assert.Contains("config.Https.CertificatePassword", planted);
        Assert.Contains("config.JWT.Secret", planted);
        Assert.Contains("config.LdapAuth.BindPassword", planted);
        Assert.Contains("config.Email.Password", planted);
        Assert.Contains("config.CertManager.ApiKey", planted);
        Assert.Contains("config.Hsm.Pin", planted);

        var json = MvcJson();
        var type = ApiAssembly.TypeNamed(Ns + "AdminConfigController");
        var answered = new List<string>();
        var leaks = new List<string>();
        foreach (var action in type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                     .Where(m => m.GetCustomAttributes().Any(a => a is Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute)))
        {
            var controller = (ControllerBase)Activator.CreateInstance(type,
                config, null, new RecordingAuditService(), new CurrentUserStub(),
                new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
                new RecordingAlertService(), null, new EnvVarConfigOverlay(), new SecurityPolicyStub(),
                new LdapPublisherPolicyStub(), new SettingsTestSigner())!;
            controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = SettingsSaving.Writable(config) } };
            var args = action.GetParameters()
                .Select(p => p.ParameterType.IsValueType ? Activator.CreateInstance(p.ParameterType)
                    : p.ParameterType.GetConstructor(Type.EmptyTypes) is not null ? Activator.CreateInstance(p.ParameterType) : null)
                .ToArray();

            object? returned;
            try
            {
                returned = action.Invoke(controller, args);
                if (returned is Task<IActionResult> pending)
                    returned = await pending;
            }
            catch (Exception)
            {
                continue;
            }
            if (returned is not ObjectResult { Value: { } value } result)
                continue;
            if (result.StatusCode is null or 200)
                answered.Add(action.Name);
            var body = JsonSerializer.Serialize(value, value.GetType(), json);
            if (body.Contains(Sentinel, StringComparison.Ordinal))
                leaks.Add($"{action.Name}: {body}");
        }

        Assert.True(leaks.Count == 0, "These answers carry a configured secret:\n  " + string.Join("\n  ", leaks));
        var silent = MustAnswer.Except(answered).ToList();
        Assert.True(silent.Count == 0, "These actions did not answer 200 to an empty body, so their answer was not checked: " + string.Join(", ", silent));
    }
}
