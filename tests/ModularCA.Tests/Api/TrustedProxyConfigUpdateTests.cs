using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>PUT /api/v1/admin/config/http</c> and <c>/security</c> and the trusted proxy CIDRs: an entry
/// that does not parse is refused with 400 and the entry named, an empty value clears the list,
/// and neither save may leave BehindReverseProxy on with no proxy named, since startup refuses
/// both. Those assertions read the in-memory configuration. The last tests are about the save
/// itself: it goes through the request's settings services, to the <c>config.yaml</c> they name,
/// and a request without them is a 500 that writes no file anywhere.
/// </summary>
public sealed class TrustedProxyConfigUpdateTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "sysadmin" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static SystemConfig Configured(bool behindProxy, string cidrs)
    {
        var config = new SystemConfig();
        config.Security.BehindReverseProxy = behindProxy;
        config.Http.TrustedProxyCidrs = cidrs;
        return config;
    }

    private static object Controller(SystemConfig config, ModularCA.Shared.Utils.EnvVarConfigOverlay? overlay = null)
    {
        var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminConfigController"),
            config, null, new RecordingAuditService(), new CurrentUserStub(Guid.NewGuid()),
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
            new RecordingAlertService(), null, overlay, null, null, null)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = ModularCA.Tests.TestUtils.SettingsSaving.Writable(config) } };
        return controller;
    }

    private static Task<IActionResult> PutHttp(object controller, string? cidrs)
        => (Task<IActionResult>)controller.GetType().GetMethod("UpdateHttp")!.Invoke(controller,
            [new HttpUpdateRequest { TrustedProxyCidrs = cidrs }])!;

    private static Task<IActionResult> PutSecurity(object controller, bool behindProxy)
        => (Task<IActionResult>)controller.GetType().GetMethod("UpdateSecurity")!.Invoke(controller,
            [new SecurityUpdateRequest { BehindReverseProxy = behindProxy }])!;

    private static string Error(IActionResult result)
    {
        var bad = Assert.IsType<BadRequestObjectResult>(result);
        return (string)bad.Value!.GetType().GetProperty("error")!.GetValue(bad.Value)!;
    }

    [Fact]
    public async Task A_malformed_entry_is_refused_and_named()
    {
        var config = Configured(behindProxy: false, "10.0.1.0/24");

        var result = await PutHttp(Controller(config), "10.0.1.0/24, 10.0.2.7");

        Assert.Contains("10.0.2.7", Error(result));
        Assert.Equal("10.0.1.0/24", config.Http.TrustedProxyCidrs);
    }

    [Fact]
    public async Task An_empty_value_clears_the_list()
    {
        var config = Configured(behindProxy: false, "10.0.1.0/24");

        await PutHttp(Controller(config), "");

        Assert.Equal("", config.Http.TrustedProxyCidrs);
    }

    [Fact]
    public async Task Clearing_the_list_behind_a_proxy_is_refused()
    {
        var config = Configured(behindProxy: true, "10.0.1.0/24");

        var result = await PutHttp(Controller(config), " ");

        Assert.Contains("TrustedProxyCidrs", Error(result));
        Assert.Equal("10.0.1.0/24", config.Http.TrustedProxyCidrs);
    }

    [Fact]
    public async Task Turning_proxy_mode_on_with_no_proxy_named_is_refused()
    {
        var config = Configured(behindProxy: false, "");

        var result = await PutSecurity(Controller(config), behindProxy: true);

        Assert.Contains("Save the trusted proxy CIDRs first", Error(result));
        Assert.False(config.Security.BehindReverseProxy);
    }

    /// <summary>
    /// A save that fails for an unexpected reason answers with a generic message and the
    /// correlation id, not the exception's message, which can name paths and hosts. Here the
    /// save fails because the request carries no settings services.
    /// </summary>
    [Fact]
    public async Task A_failed_save_does_not_echo_the_exception_message()
    {
        var config = Configured(behindProxy: false, "");
        var controller = Controller(config);
        ((ControllerBase)controller).HttpContext.RequestServices = new ServiceCollection().BuildServiceProvider();
        ((ControllerBase)controller).HttpContext.TraceIdentifier = "trace-42";

        var result = Assert.IsAssignableFrom<ObjectResult>(await PutHttp(controller, ""));

        Assert.Equal(500, result.StatusCode);
        var body = result.Value!;
        Assert.Null(body.GetType().GetProperty("details"));
        Assert.Equal("trace-42", body.GetType().GetProperty("correlationId")!.GetValue(body));
        var error = (string)body.GetType().GetProperty("error")!.GetValue(body)!;
        Assert.Contains("trace-42", error);
        Assert.DoesNotContain("Object reference", error);
        Assert.DoesNotContain("SettingsPersistence", error);
    }

    /// <summary><c>config/config.yaml</c> under the directory every test shares: its bytes, or null when it is not there.</summary>
    private static byte[]? SharedConfigYaml()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "config", "config.yaml");
        return File.Exists(path) ? File.ReadAllBytes(path) : null;
    }

    /// <summary>
    /// A request without the settings services used to be saved by writing the whole
    /// configuration to <c>config/config.yaml</c> under the application directory, which
    /// succeeded whenever that directory existed. It is a failure now: 500, and no file. The
    /// harness has an environment overlay and the directory exists, so the old write would
    /// have gone through.
    /// </summary>
    [Fact]
    public async Task A_save_without_the_settings_services_is_a_500_and_writes_no_file()
    {
        Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, "config"));
        var before = SharedConfigYaml();
        var config = Configured(behindProxy: false, "");

        var controller = Controller(config, new ModularCA.Shared.Utils.EnvVarConfigOverlay());
        ((ControllerBase)controller).HttpContext.RequestServices = new ServiceCollection().BuildServiceProvider();
        var result = Assert.IsAssignableFrom<ObjectResult>(await PutHttp(controller, "10.9.8.0/24"));

        Assert.Equal(500, result.StatusCode);
        Assert.Equal(before, SharedConfigYaml());
        // The change is put back with the failed save.
        Assert.Equal("", config.Http.TrustedProxyCidrs);
    }

    /// <summary>With the settings services the same request is saved, to the file they name and to no other.</summary>
    [Fact]
    public async Task A_save_with_the_settings_services_writes_the_file_they_name()
    {
        var directory = Path.Combine(Path.GetTempPath(), $"mca-config-save-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var before = SharedConfigYaml();
            var path = Path.Combine(directory, "config.yaml");
            var config = Configured(behindProxy: false, "");
            var overlay = new ModularCA.Shared.Utils.EnvVarConfigOverlay();
            var controller = Controller(config, overlay);
            ((ControllerBase)controller).HttpContext.RequestServices = new ServiceCollection()
                .AddSingleton(new ModularCA.Core.Services.Settings.SettingsPersistence(config, overlay, path))
                .AddSingleton(System.Reflection.DispatchProxy.Create<ModularCA.Shared.Settings.ISettingsStore, ControlledUserBypassEndpointTests.UnusedSettingsStore>())
                .BuildServiceProvider();

            var result = await PutHttp(controller, "10.9.8.0/24");

            Assert.IsType<OkObjectResult>(result);
            Assert.Contains("10.9.8.0/24", File.ReadAllText(path));
            Assert.Equal(before, SharedConfigYaml());
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task Turning_proxy_mode_on_with_a_proxy_named_is_accepted()
    {
        var config = Configured(behindProxy: false, "10.0.1.5/32");

        await PutSecurity(Controller(config), behindProxy: true);

        Assert.True(config.Security.BehindReverseProxy);
    }
}
