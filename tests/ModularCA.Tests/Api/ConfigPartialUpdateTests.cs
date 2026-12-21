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
/// <c>PUT /api/v1/admin/config/http</c>, <c>/https</c> and <c>/syslog</c> write only the fields
/// a body carries, so the Settings page's HTTP card and its Reverse Proxy card no longer overwrite
/// each other; their validation still refuses what startup would refuse. These read the
/// in-memory configuration; the
/// save itself, which needs the settings services, is covered by
/// <see cref="TrustedProxyConfigUpdateTests"/>.
/// </summary>
public sealed class ConfigPartialUpdateTests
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

    private static Task<IActionResult> Put(object controller, string method, object body)
        => (Task<IActionResult>)controller.GetType().GetMethod(method)!.Invoke(controller, [body])!;

    private static string Error(IActionResult result)
    {
        var bad = Assert.IsType<BadRequestObjectResult>(result);
        return (string)bad.Value!.GetType().GetProperty("error")!.GetValue(bad.Value)!;
    }

    private static SystemConfig Http()
    {
        var config = new SystemConfig();
        config.Http.Port = 8081;
        config.Http.PublicPort = 80;
        config.Http.CorsOrigins = "https://app.example.com";
        config.Http.EnableCors = true;
        config.Http.SwaggerEnabled = true;
        config.Http.TrustedProxyCidrs = "10.0.1.0/24";
        return config;
    }

    [Fact]
    public async Task The_proxy_card_save_leaves_the_http_card_fields_alone()
    {
        var config = Http();

        await Put(Controller(config), "UpdateHttp", new HttpUpdateRequest { TrustedProxyCidrs = "10.0.2.0/24" });

        Assert.Equal("10.0.2.0/24", config.Http.TrustedProxyCidrs);
        Assert.Equal(8081, config.Http.Port);
        Assert.Equal(80, config.Http.PublicPort);
        Assert.Equal("https://app.example.com", config.Http.CorsOrigins);
        Assert.True(config.Http.EnableCors);
        Assert.True(config.Http.SwaggerEnabled);
    }

    [Fact]
    public async Task The_http_card_save_leaves_the_trusted_proxies_alone()
    {
        var config = Http();

        await Put(Controller(config), "UpdateHttp", new HttpUpdateRequest { Port = 8080, SwaggerEnabled = false, EnableCors = false, CorsOrigins = "" });

        Assert.Equal(8080, config.Http.Port);
        Assert.False(config.Http.SwaggerEnabled);
        Assert.False(config.Http.EnableCors);
        Assert.Equal("", config.Http.CorsOrigins);
        Assert.Equal("10.0.1.0/24", config.Http.TrustedProxyCidrs);
        Assert.Equal(80, config.Http.PublicPort);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(70000)]
    public async Task A_port_out_of_range_is_refused_and_nothing_changes(int port)
    {
        var config = Http();

        var result = await Put(Controller(config), "UpdateHttp", new HttpUpdateRequest { Port = port, SwaggerEnabled = false });

        Assert.Contains("Port", Error(result));
        Assert.Equal(8081, config.Http.Port);
        Assert.True(config.Http.SwaggerEnabled);
    }

    [Fact]
    public async Task A_cors_origin_with_a_path_is_still_refused()
    {
        var config = Http();

        var result = await Put(Controller(config), "UpdateHttp", new HttpUpdateRequest { CorsOrigins = "https://app.example.com/path" });

        Assert.IsType<BadRequestObjectResult>(result);
        Assert.Equal("https://app.example.com", config.Http.CorsOrigins);
    }

    [Fact]
    public async Task The_public_domain_save_keeps_the_https_listen_port()
    {
        var config = new SystemConfig();
        config.Https.Port = 8443;
        config.Https.Mode = "Auto";
        config.Https.PublicDomain = "old.example.com";

        await Put(Controller(config), "UpdateHttps", new HttpsUpdateRequest { PublicDomain = "ca.example.com", PublicPort = 443 });

        Assert.Equal("ca.example.com", config.Https.PublicDomain);
        Assert.Equal(443, config.Https.PublicPort);
        Assert.Equal(8443, config.Https.Port);
        Assert.Equal("Auto", config.Https.Mode);
    }

    [Fact]
    public async Task An_empty_public_domain_clears_it()
    {
        var config = new SystemConfig();
        config.Https.PublicDomain = "ca.example.com";

        await Put(Controller(config), "UpdateHttps", new HttpsUpdateRequest { PublicDomain = "" });

        Assert.Equal("", config.Https.PublicDomain);
    }

    /// <summary>
    /// The public domain must be a bare host name (or an IPv4 address): anything with a scheme,
    /// port, path, user name, spaces or control characters is refused with 400 and nothing is
    /// written; an international name must come in punycode, and the refusal says so.
    /// </summary>
    [Theory]
    [InlineData("https://ca.example.com")]
    [InlineData("ca.example.com:8443")]
    [InlineData("ca.example.com/console")]
    [InlineData("admin@ca.example.com")]
    [InlineData("ca example.com")]
    [InlineData("ca.example.com\r\nX-Injected: 1")]
    [InlineData("ca..example.com")]
    [InlineData("-ca.example.com")]
    [InlineData("ca.example.com.")]
    [InlineData("[::1]")]
    [InlineData("bücher.example")]
    public async Task A_public_domain_that_is_not_a_bare_host_name_is_refused(string sent)
    {
        var config = new SystemConfig();
        config.Https.PublicDomain = "ca.example.com";

        var error = Error(await Put(Controller(config), "UpdateHttps", new HttpsUpdateRequest { PublicDomain = sent }));

        Assert.StartsWith("PublicDomain must be", error);
        Assert.Equal("ca.example.com", config.Https.PublicDomain);
        if (sent.StartsWith("bü", StringComparison.Ordinal))
            Assert.Contains("punycode", error);
    }

    [Theory]
    [InlineData(" ca.example.com ", "ca.example.com")]
    [InlineData("xn--bcher-kva.example", "xn--bcher-kva.example")]
    [InlineData("ca-1.example.com", "ca-1.example.com")]
    [InlineData("192.0.2.10", "192.0.2.10")]
    [InlineData("localhost", "localhost")]
    public async Task A_bare_host_name_is_saved_trimmed(string sent, string saved)
    {
        var config = new SystemConfig();

        Assert.IsNotType<BadRequestObjectResult>(await Put(Controller(config), "UpdateHttps", new HttpsUpdateRequest { PublicDomain = sent }));

        Assert.Equal(saved, config.Https.PublicDomain);
    }

    [Fact]
    public async Task A_syslog_save_writes_only_what_it_carries()
    {
        var config = new SystemConfig();
        config.Logging.Syslog.AppName = "ca1";

        await Put(Controller(config), "UpdateSyslog", new SyslogUpdateRequest { Host = " siem.example.com ", Port = 6514, Protocol = "tcp", Facility = "local3" });

        Assert.Equal("siem.example.com", config.Logging.Syslog.Host);
        Assert.Equal(6514, config.Logging.Syslog.Port);
        Assert.Equal("TCP", config.Logging.Syslog.Protocol);
        Assert.Equal("Local3", config.Logging.Syslog.Facility);
        Assert.Equal("ca1", config.Logging.Syslog.AppName);
    }

    [Fact]
    public async Task An_empty_syslog_host_clears_it()
    {
        var config = new SystemConfig();
        config.Logging.Syslog.Host = "siem.example.com";

        await Put(Controller(config), "UpdateSyslog", new SyslogUpdateRequest { Host = "" });

        Assert.Equal("", config.Logging.Syslog.Host);
    }

    [Theory]
    [InlineData("udp://siem.example.com", null, null, null, null, "Host")]
    [InlineData("siem.example.com:514", null, null, null, null, "Host")]
    [InlineData("siem example", null, null, null, null, "Host")]
    [InlineData(null, 0, null, null, null, "Port")]
    [InlineData(null, null, "TLS", null, null, "Protocol")]
    [InlineData(null, null, null, "Modular CA", null, "AppName")]
    [InlineData(null, null, null, "", null, "AppName")]
    [InlineData(null, null, null, null, "Local9", "Facility")]
    public async Task A_bad_syslog_value_is_refused_and_nothing_changes(string? host, int? port, string? protocol, string? appName, string? facility, string named)
    {
        var config = new SystemConfig();
        config.Logging.Syslog.Host = "siem.example.com";

        var result = await Put(Controller(config), "UpdateSyslog",
            new SyslogUpdateRequest { Host = host, Port = port, Protocol = protocol, AppName = appName, Facility = facility });

        Assert.StartsWith(named, Error(result));
        Assert.Equal("siem.example.com", config.Logging.Syslog.Host);
    }

    [Theory]
    [InlineData("10.0.0.5")]
    [InlineData("fd00::5")]
    [InlineData("siem.example.com")]
    public async Task An_address_or_a_name_is_a_syslog_host(string host)
    {
        var config = new SystemConfig();

        await Put(Controller(config), "UpdateSyslog", new SyslogUpdateRequest { Host = host });

        Assert.Equal(host, config.Logging.Syslog.Host);
    }

    /// <summary>
    /// A backup body that leaves out <c>verifyOnSchedule</c> keeps the stored value; the endpoint
    /// bound <see cref="BackupConfig"/>, whose default is true, and turned verification back on.
    /// The console's body, the whole section as <c>GET /config</c> gave it, still saves every
    /// field it edits.
    /// </summary>
    [Fact]
    public async Task A_backup_body_without_verifyOnSchedule_keeps_the_stored_value()
    {
        var web = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        var config = new SystemConfig();
        config.Backup.VerifyOnSchedule = false;
        config.Backup.RetentionCount = 10;

        await Put(Controller(config), "UpdateBackup",
            System.Text.Json.JsonSerializer.Deserialize<BackupUpdateRequest>("""{"retentionCount":5}""", web)!);

        Assert.False(config.Backup.VerifyOnSchedule);
        Assert.Equal(5, config.Backup.RetentionCount);

        var console = """{"enabled":true,"outputPath":"archive","retentionCount":7,"schedule":"","maxBackupAgeDays":9,"verifyOnSchedule":true,"createOnSchedule":true,"verifyCount":2,"encryptionMode":"RandomKey","minimumRetentionDays":4}""";
        await Put(Controller(config), "UpdateBackup", System.Text.Json.JsonSerializer.Deserialize<BackupUpdateRequest>(console, web)!);

        Assert.True(config.Backup.VerifyOnSchedule);
        Assert.Equal(("archive", 7, 9, 2, 4, "0 2 * * *"),
            (config.Backup.OutputPath, config.Backup.RetentionCount, config.Backup.MaxBackupAgeDays, config.Backup.VerifyCount, config.Backup.MinimumRetentionDays, config.Backup.Schedule));
    }
}
