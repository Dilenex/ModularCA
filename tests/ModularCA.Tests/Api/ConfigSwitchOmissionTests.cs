using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// A settings switch left out of a request body keeps its stored value, so a script or hub call
/// that sends a partial body cannot turn the IP allow-list, the ACME EAB requirement or CAA
/// checking off by accident; an explicit <c>false</c> still turns each off. The assertions read
/// the in-memory configuration the action changes; writing config.yaml is not exercised (the
/// controller has no <c>EnvVarConfigOverlay</c> here, so the persist step fails).
/// </summary>
public sealed class ConfigSwitchOmissionTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "sysadmin" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static object Controller(SystemConfig config)
    {
        var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminConfigController"),
            config, null, new RecordingAuditService(), new CurrentUserStub(Guid.NewGuid()),
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
            new RecordingAlertService(), null, null, null, null, null)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = ModularCA.Tests.TestUtils.SettingsSaving.Writable(config) } };
        return controller;
    }

    /// <summary>A request body of <paramref name="type"/> with only <paramref name="fields"/> set; the rest stay as a body that leaves them out binds them.</summary>
    private static object Body(string type, params (string Name, object? Value)[] fields)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + type))!;
        foreach (var (name, value) in fields)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    private static Task<IActionResult> Put(SystemConfig config, string action, object body)
    {
        var controller = Controller(config);
        return (Task<IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, [body])!;
    }

    [Fact]
    public async Task The_ip_allow_list_switch_is_kept_when_left_out_and_set_when_sent()
    {
        var config = new SystemConfig();
        config.IpWhitelist.Enabled = true;
        config.IpWhitelist.ExemptPaths = ["/health"];

        await Put(config, "UpdateIpWhitelist", Body("IpWhitelistUpdateRequest", ("ExemptPaths", new List<string> { "/metrics" })));
        Assert.True(config.IpWhitelist.Enabled);
        Assert.Equal(["/metrics"], config.IpWhitelist.ExemptPaths);

        await Put(config, "UpdateIpWhitelist", Body("IpWhitelistUpdateRequest", ("Enabled", false)));
        Assert.False(config.IpWhitelist.Enabled);
        Assert.Equal(["/metrics"], config.IpWhitelist.ExemptPaths);

        await Put(config, "UpdateIpWhitelist", Body("IpWhitelistUpdateRequest"));
        Assert.False(config.IpWhitelist.Enabled);

        await Put(config, "UpdateIpWhitelist", Body("IpWhitelistUpdateRequest", ("Enabled", true)));
        Assert.True(config.IpWhitelist.Enabled);
    }

    [Fact]
    public async Task The_acme_requirements_are_kept_when_left_out_and_set_when_sent()
    {
        var config = new SystemConfig();
        config.Acme.ExternalAccountRequired = true;
        config.Acme.EnforceCaa = true;
        config.Acme.TermsOfServiceUrl = "https://ca.example/terms";

        await Put(config, "UpdateAcmePolicies", Body("AcmePoliciesUpdateRequest"));
        Assert.True(config.Acme.ExternalAccountRequired);
        Assert.True(config.Acme.EnforceCaa);
        Assert.Equal("https://ca.example/terms", config.Acme.TermsOfServiceUrl);

        await Put(config, "UpdateAcmePolicies", Body("AcmePoliciesUpdateRequest", ("ExternalAccountRequired", false)));
        Assert.False(config.Acme.ExternalAccountRequired);
        Assert.True(config.Acme.EnforceCaa);

        await Put(config, "UpdateAcmePolicies", Body("AcmePoliciesUpdateRequest", ("EnforceCaa", false), ("TermsOfServiceUrl", "")));
        Assert.False(config.Acme.ExternalAccountRequired);
        Assert.False(config.Acme.EnforceCaa);
        Assert.Equal("", config.Acme.TermsOfServiceUrl);

        await Put(config, "UpdateAcmePolicies", Body("AcmePoliciesUpdateRequest", ("ExternalAccountRequired", true), ("EnforceCaa", true)));
        Assert.True(config.Acme.ExternalAccountRequired);
        Assert.True(config.Acme.EnforceCaa);
    }

    /// <summary>A malformed terms URL is still refused before anything changes.</summary>
    [Fact]
    public async Task A_bad_terms_url_is_refused_before_the_switches_change()
    {
        var config = new SystemConfig();
        config.Acme.ExternalAccountRequired = true;

        var result = await Put(config, "UpdateAcmePolicies",
            Body("AcmePoliciesUpdateRequest", ("ExternalAccountRequired", false), ("TermsOfServiceUrl", "not a url")));

        Assert.Equal(400, Assert.IsAssignableFrom<ObjectResult>(result).StatusCode);
        Assert.True(config.Acme.ExternalAccountRequired);
    }

    /// <summary>
    /// Every switch on these request bodies is nullable, so leaving one out is told apart from
    /// <c>false</c>. A plain <c>bool</c> binds <c>false</c> (or its initializer) when left out and
    /// overwrites the stored value.
    /// </summary>
    [Theory]
    [InlineData("IpWhitelistUpdateRequest")]
    [InlineData("AcmePoliciesUpdateRequest")]
    [InlineData("MtlsUpdateRequest")]
    [InlineData("AutoRenewalUpdateRequest")]
    [InlineData("ComplianceScanUpdateRequest")]
    [InlineData("CertExpiryNotificationUpdateRequest")]
    [InlineData("AlertUpdateRequest")]
    [InlineData("WebhookUpdateRequest")]
    [InlineData("NetworkAuditUpdateRequest")]
    [InlineData("PolicySyncUpdateRequest")]
    [InlineData("CertManagerUpdateRequest")]
    [InlineData("IntegrationApiUpdateRequest")]
    [InlineData("EmailConfigUpdateRequest")]
    [InlineData("ProtocolDefaultUpdateRequest")]
    [InlineData("ProtocolConfigUpdateRequest")]
    public void No_switch_on_the_request_is_a_plain_bool(string type)
    {
        var plain = ApiAssembly.TypeNamed(Ns + type).GetProperties()
            .Where(p => p.PropertyType == typeof(bool))
            .Select(p => p.Name)
            .ToList();
        Assert.Empty(plain);
    }
}
