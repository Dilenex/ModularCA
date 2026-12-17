using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Services;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Modes;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The backup archive download and upload, and the DR status read. Their declarations are pinned (system administrators
/// only, step-up under their own operations, the upload alone takes a large body and reads no
/// form), and both are driven through the real MVC pipeline over HTTP: the real
/// <c>AdminBackupController</c> hosted with its own attributes and filters, step-up included,
/// over a temporary backup directory. A direct call to the controller would not show whether form
/// binding read the upload first.
/// </summary>
public sealed class BackupArchiveEndpointTests : IAsyncLifetime
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminBackupController";
    private static Type Controller => ApiAssembly.TypeNamed(ControllerName);
    private const string ArchiveName = "modularca-backup-20261201-020000-0123456789abcdef0123456789abcdef.enc";
    private const string StoredName = "modularca-upload-20261201-020000-0123456789abcdef0123456789abcdef.enc";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "mca-backup-ep-" + Guid.NewGuid().ToString("N"));
    private string BackupDir => Path.Combine(_root, "backups");
    private readonly Guid _user = Guid.NewGuid();
    private readonly RecordingAuditService _audit = new();
    private readonly IDistributedCache _cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
    private WebApplication? _app;
    private HttpClient? _client;

    // ---- declarations ----------------------------------------------------------------------

    private static Attribute? StepUpOn(string action)
        => Controller.GetMethod(action)!.GetCustomAttributes().SingleOrDefault(a => a.GetType().Name == "RequireStepUpAttribute");

    [Theory]
    [InlineData("DownloadBackup", StepUpOps.DownloadBackup)]
    [InlineData("UploadBackup", StepUpOps.UploadBackup)]
    [InlineData("DeleteUploadedBackup", StepUpOps.DeleteBackupUpload)]
    public void Each_asks_for_step_up_under_its_own_operation_and_declares_its_mode_class(string action, string operation)
    {
        var filter = StepUpOn(action);
        Assert.NotNull(filter);
        Assert.Equal(operation, (string?)filter!.GetType().GetField("_operation", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(filter));
        Assert.Contains(operation, StepUpOps.All);
        Assert.Equal(ModeOperation.Manage, Controller.GetMethod(action)!.GetCustomAttribute<ModeGateAttribute>()!.Operation);
        Assert.Empty(Controller.GetMethod(action)!.GetCustomAttributes<AllowAnonymousAttribute>());
    }

    [Fact]
    public void The_controller_is_the_control_plane_s_and_system_admin_only()
    {
        Assert.Equal("SystemAdmin", Controller.GetCustomAttributes<AuthorizeAttribute>().Single().Policy);
        Assert.Contains(Controller.GetCustomAttributes(true), a => a.GetType().Name == "NodeRoleAttribute");
    }

    [Fact]
    public void Only_the_upload_takes_a_large_body_and_it_reads_no_form_before_step_up()
    {
        var upload = Controller.GetMethod("UploadBackup")!;
        var limit = upload.GetCustomAttributes(true).Single(a => a.GetType().Name == "RequestSizeLimitAttribute");
        Assert.Equal(BackupArchiveFiles.MaxUploadRequestBytes, (long)limit.GetType().GetField("_bytes", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(limit)!);
        Assert.Contains(upload.GetCustomAttributes(true), a => a.GetType().FullName == "ModularCA.API.Filters.DisableFormValueModelBindingAttribute");
        Assert.All(upload.GetParameters(), p => Assert.Equal(typeof(CancellationToken), p.ParameterType));
        Assert.DoesNotContain(Controller.GetMethod("DownloadBackup")!.GetCustomAttributes(true), a => a.GetType().Name is "RequestSizeLimitAttribute" or "DisableRequestSizeLimitAttribute");
    }

    [Fact]
    public async Task Only_a_system_admin_reaches_the_download_the_upload_or_the_deletion()
    {
        var w = new ControlledUserWorld();
        await w.Db.SaveChangesAsync();
        var wrong = new List<string>();
        foreach (var action in new[] { "DownloadBackup", "UploadBackup", "DeleteUploadedBackup" })
        {
            foreach (var (who, id, expected) in new[]
                     {
                         ("system admin", w.SystemAdmin, true), ("super", w.Super, true), ("operator", w.Operator, false),
                         ("auditor", w.Auditor, false), ("CA admin", w.A1AdminUser, false), ("plain", w.Plain, false),
                     })
            {
                if (await PolicyAllows(w, id, Controller.GetMethod(action)!) != expected)
                    wrong.Add($"{who} {action}: expected {(expected ? "allowed" : "refused")}");
            }
        }
        Assert.Empty(wrong);
    }

    // ---- download, through the pipeline ------------------------------------------------------

    [Fact]
    public async Task An_archive_the_list_names_downloads_whole_and_the_download_is_audited()
    {
        var bytes = Archive(300_000);
        File.WriteAllBytes(Path.Combine(BackupDir, ArchiveName), bytes);

        using var response = await Send(HttpMethod.Post, "download", JsonContent.Create(new { fileName = ArchiveName }), StepUpOps.DownloadBackup);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(bytes, await response.Content.ReadAsByteArrayAsync());
        Assert.Equal("application/octet-stream", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("attachment", response.Content.Headers.ContentDisposition?.DispositionType);
        Assert.Equal(ArchiveName, response.Content.Headers.ContentDisposition?.FileNameStar ?? response.Content.Headers.ContentDisposition?.FileName?.Trim('"'));
        Assert.True(response.Headers.CacheControl?.NoStore);
        var row = Assert.Single(_audit.Entries, e => e.Action == AuditActionType.BackupDownloaded);
        Assert.Equal(ArchiveName, row.TargetId);
        Assert.Equal(300_000L, row.Details!.GetType().GetProperty("sizeBytes")!.GetValue(row.Details));
    }

    [Theory]
    [InlineData("../outside.enc")]
    [InlineData("..\\outside.enc")]
    [InlineData("modularca-backup-../../outside.enc")]
    [InlineData("/etc/passwd")]
    [InlineData("modularca-backup-nope.enc")]
    [InlineData("backup-verification.json")]
    [InlineData("pre-restore-20261201-020000.enc")]
    public async Task A_name_that_is_not_a_listed_archive_is_refused_and_nothing_is_sent(string name)
    {
        File.WriteAllBytes(Path.Combine(_root, "outside.enc"), Archive(1_000));
        File.WriteAllBytes(Path.Combine(BackupDir, "pre-restore-20261201-020000.enc"), Archive(1_000));
        File.WriteAllText(Path.Combine(BackupDir, "backup-verification.json"), "{}");

        using var response = await Send(HttpMethod.Post, "download", JsonContent.Create(new { fileName = name }), StepUpOps.DownloadBackup);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var row = Assert.Single(_audit.Entries, e => e.Action == AuditActionType.BackupDownloaded);
        Assert.Null(row.Details);
    }

    [Fact]
    public async Task A_plain_zip_archive_is_not_released()
    {
        File.WriteAllBytes(Path.Combine(BackupDir, "modularca-backup-20200101-000000.zip"), new byte[100]);

        using var response = await Send(HttpMethod.Post, "download", JsonContent.Create(new { fileName = "modularca-backup-20200101-000000.zip" }), StepUpOps.DownloadBackup);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // ---- the DR status ------------------------------------------------------------------------

    [Fact]
    public async Task The_dr_status_names_the_backup_directory_on_this_host()
    {
        File.WriteAllBytes(Path.Combine(BackupDir, ArchiveName), Archive(1_000));

        using var response = await Send(HttpMethod.Get, "dr-status", null, null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(Path.GetFullPath(BackupDir), body.RootElement.GetProperty("backupDirectory").GetString());
        Assert.Equal(1, body.RootElement.GetProperty("backupCount").GetInt32());
    }

    [Fact]
    public async Task The_dr_status_names_the_backup_directory_before_it_exists()
    {
        Directory.Delete(BackupDir, recursive: true);

        using var response = await Send(HttpMethod.Get, "dr-status", null, null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(Path.GetFullPath(BackupDir), body.RootElement.GetProperty("backupDirectory").GetString());
        Assert.Equal("Critical", body.RootElement.GetProperty("drReadiness").GetString());
        Assert.Equal(0, body.RootElement.GetProperty("backupCount").GetInt32());
    }

    [Fact]
    public async Task Without_step_up_neither_endpoint_acts()
    {
        File.WriteAllBytes(Path.Combine(BackupDir, ArchiveName), Archive(1_000));

        using var download = await Send(HttpMethod.Post, "download", JsonContent.Create(new { fileName = ArchiveName }), stepUp: null);
        using var upload = await Send(HttpMethod.Post, "upload", Upload(Archive(1_000), ArchiveName), stepUp: null);

        Assert.Equal(HttpStatusCode.Forbidden, download.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, upload.StatusCode);
        Assert.False(File.Exists(Path.Combine(BackupDir, StoredName)));
        Assert.Empty(_audit.Entries);
    }

    // ---- upload, through the pipeline --------------------------------------------------------

    [Fact]
    public async Task An_archive_streams_into_the_backup_directory_under_the_upload_prefix_and_the_list_shows_it()
    {
        var bytes = Archive(300_000);

        using var response = await Send(HttpMethod.Post, "upload", Upload(bytes, ArchiveName), StepUpOps.UploadBackup);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(BackupDir, StoredName)));
        Assert.Equal(new[] { StoredName }, Directory.GetFiles(BackupDir).Select(f => Path.GetFileName(f)));
        var row = Assert.Single(_audit.Entries, e => e.Action == AuditActionType.BackupUploaded);
        Assert.Equal(StoredName, row.TargetId);

        using var list = await Send(HttpMethod.Get, "", null, stepUp: null);
        var listed = await list.Content.ReadAsStringAsync();
        Assert.Contains($"\"fileName\":\"{StoredName}\"", listed);
        Assert.Contains("\"uploaded\":true", listed);
        Assert.Contains("\"source\":\"upload\"", listed);
    }

    [Fact]
    public async Task A_file_that_is_not_an_encrypted_archive_is_refused_and_nothing_is_kept()
    {
        var notAnArchive = new byte[10_000];
        Random.Shared.NextBytes(notAnArchive);
        notAnArchive[0] = (byte)'P';

        using var response = await Send(HttpMethod.Post, "upload", Upload(notAnArchive, ArchiveName), StepUpOps.UploadBackup);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(Directory.GetFiles(BackupDir));
        var row = Assert.Single(_audit.Entries, e => e.Action == AuditActionType.BackupUploaded);
        Assert.Null(row.TargetId);
    }

    [Fact]
    public async Task An_upload_never_replaces_an_archive_already_there()
    {
        var existing = Archive(2_000);
        File.WriteAllBytes(Path.Combine(BackupDir, StoredName), existing);

        using var response = await Send(HttpMethod.Post, "upload", Upload(Archive(3_000), ArchiveName), StepUpOps.UploadBackup);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal(existing, File.ReadAllBytes(Path.Combine(BackupDir, StoredName)));
        Assert.Single(Directory.GetFiles(BackupDir));
    }

    [Theory]
    [InlineData("backup.enc")]
    [InlineData("modularca-backup-20261201 (1).enc")]
    [InlineData("modularca-backup-20261201.zip")]
    [InlineData("../modularca-backup-20261201.enc")]
    [InlineData("pre-restore-20261201-020000.enc")]
    public async Task A_bad_name_is_refused_before_anything_is_written(string name)
    {
        using var response = await Send(HttpMethod.Post, "upload", Upload(Archive(1_000), name), StepUpOps.UploadBackup);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(Directory.GetFiles(BackupDir));
        Assert.Empty(Directory.GetFiles(_root));
    }

    [Fact]
    public async Task A_part_with_another_name_is_refused()
    {
        var content = new MultipartFormDataContent { { new ByteArrayContent(Archive(1_000)), "package", ArchiveName } };

        using var response = await Send(HttpMethod.Post, "upload", content, StepUpOps.UploadBackup);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(Directory.GetFiles(BackupDir));
    }

    // ---- deleting an upload, through the pipeline ---------------------------------------------

    [Fact]
    public async Task An_uploaded_archive_is_deleted_and_the_deletion_is_audited()
    {
        File.WriteAllBytes(Path.Combine(BackupDir, StoredName), Archive(2_000));
        File.WriteAllBytes(Path.Combine(BackupDir, ArchiveName), Archive(1_000));

        using var response = await Send(HttpMethod.Post, "delete-upload", JsonContent.Create(new { fileName = StoredName }), StepUpOps.DeleteBackupUpload);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(File.Exists(Path.Combine(BackupDir, StoredName)));
        Assert.True(File.Exists(Path.Combine(BackupDir, ArchiveName)));
        var row = Assert.Single(_audit.Entries, e => e.Action == AuditActionType.BackupUploadDeleted);
        Assert.Equal(StoredName, row.TargetId);
        Assert.Equal(2_000L, row.Details!.GetType().GetProperty("sizeBytes")!.GetValue(row.Details));
    }

    [Fact]
    public async Task A_backup_the_instance_made_is_never_deleted_from_the_console()
    {
        File.WriteAllBytes(Path.Combine(BackupDir, ArchiveName), Archive(1_000));

        using var response = await Send(HttpMethod.Post, "delete-upload", JsonContent.Create(new { fileName = ArchiveName }), StepUpOps.DeleteBackupUpload);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.True(File.Exists(Path.Combine(BackupDir, ArchiveName)));
        var row = Assert.Single(_audit.Entries, e => e.Action == AuditActionType.BackupUploadDeleted);
        Assert.Equal(ArchiveName, row.TargetId);
        Assert.Null(row.Details);
    }

    [Theory]
    [InlineData("../outside.enc")]
    [InlineData("..\\outside.enc")]
    [InlineData("modularca-upload-../../outside.enc")]
    [InlineData("modularca-upload-nope.enc")]
    [InlineData("backup-verification.json")]
    [InlineData("pre-restore-20261201-020000.enc")]
    public async Task A_name_that_is_not_a_listed_archive_is_not_deleted(string name)
    {
        File.WriteAllBytes(Path.Combine(_root, "outside.enc"), Archive(1_000));
        File.WriteAllBytes(Path.Combine(BackupDir, "pre-restore-20261201-020000.enc"), Archive(1_000));
        File.WriteAllText(Path.Combine(BackupDir, "backup-verification.json"), "{}");

        using var response = await Send(HttpMethod.Post, "delete-upload", JsonContent.Create(new { fileName = name }), StepUpOps.DeleteBackupUpload);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.True(File.Exists(Path.Combine(_root, "outside.enc")));
        Assert.True(File.Exists(Path.Combine(BackupDir, "pre-restore-20261201-020000.enc")));
        Assert.True(File.Exists(Path.Combine(BackupDir, "backup-verification.json")));
    }

    [Fact]
    public async Task Without_step_up_an_upload_is_not_deleted()
    {
        File.WriteAllBytes(Path.Combine(BackupDir, StoredName), Archive(1_000));

        using var response = await Send(HttpMethod.Post, "delete-upload", JsonContent.Create(new { fileName = StoredName }), stepUp: null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.True(File.Exists(Path.Combine(BackupDir, StoredName)));
        Assert.Empty(_audit.Entries);
    }

    // ---- the host ----------------------------------------------------------------------------

    /// <summary>A valid encrypted archive header (RandomKey mode) followed by ciphertext-sized filler.</summary>
    internal static byte[] Archive(int length)
    {
        var bytes = new byte[length];
        Random.Shared.NextBytes(bytes);
        "MCAB"u8.CopyTo(bytes);
        bytes[4] = 0x01;
        bytes[5] = 0x00;
        Array.Clear(bytes, 22, 16);
        return bytes;
    }

    private static MultipartFormDataContent Upload(byte[] bytes, string fileName)
    {
        var file = new ByteArrayContent(bytes);
        file.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        return new MultipartFormDataContent { { file, BackupArchiveFiles.UploadPart, fileName } };
    }

    private async Task<HttpResponseMessage> Send(HttpMethod method, string path, HttpContent? content, string? stepUp)
    {
        using var request = new HttpRequestMessage(method, "/api/v1/admin/backup" + (path.Length > 0 ? "/" + path : "")) { Content = content };
        if (stepUp != null)
        {
            var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
            await _cache.SetStringAsync($"mfa-stepup:{_user}:{stepUp}", "totp:" + token);
            request.Headers.Add("X-MFA-Token", token);
        }
        return await _client!.SendAsync(request);
    }

    private sealed class CurrentUserStub(Guid id) : ModularCA.Auth.Interfaces.ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "backup-admin" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>Signs every request in as the test's user; the policy itself is covered by <see cref="Only_a_system_admin_reaches_the_download_or_the_upload"/>.</summary>
    private sealed class TestAuthentication(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        public static Guid User { get; set; }

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var identity = new ClaimsIdentity([new Claim("sub", User.ToString()), new Claim(ClaimTypes.NameIdentifier, User.ToString())], "test");
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), "test")));
        }
    }

    /// <summary>Builds the real controller with the services the download, upload and list use; the rest are not reached.</summary>
    private sealed class Activator(Func<object> create) : IControllerActivator
    {
        public object Create(ControllerContext context) => create();
        public void Release(ControllerContext context, object controller) { }
    }

    private sealed class ControllerOnly(Type controller) : ControllerFeatureProvider
    {
        protected override bool IsController(TypeInfo typeInfo) => typeInfo.AsType() == controller;
    }

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(BackupDir);
        TestAuthentication.User = _user;
        var config = new SystemConfig();
        config.Backup.OutputPath = BackupDir;
        var type = Controller;

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(_cache);
        builder.Services.AddSingleton<IReplayGuard>(new InProcessReplayGuard());
        builder.Services.AddAuthentication("test").AddScheme<AuthenticationSchemeOptions, TestAuthentication>("test", _ => { });
        builder.Services.AddAuthorization(o => o.AddPolicy("SystemAdmin", p => p.RequireAuthenticatedUser()));
        builder.Services.AddSingleton<IControllerActivator>(new Activator(() => System.Activator.CreateInstance(type,
            config, _audit, new CurrentUserStub(_user), _cache, new RecordingAlertService(), null, null, null, null, null)!));
        builder.Services.AddControllers().ConfigureApplicationPartManager(parts =>
        {
            parts.ApplicationParts.Clear();
            parts.ApplicationParts.Add(new AssemblyPart(ApiAssembly.Instance));
            parts.FeatureProviders.Clear();
            parts.FeatureProviders.Add(new ControllerOnly(type));
        });
        _app = builder.Build();
        _app.UseAuthentication();
        _app.UseAuthorization();
        _app.MapControllers();
        await _app.StartAsync();
        var address = _app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        _client = new HttpClient { BaseAddress = new Uri(address) };
    }

    public async Task DisposeAsync()
    {
        _client?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    /// <summary>Whether the controller's and the action's policies let <paramref name="userId"/> through (as <see cref="AdminUpdateControllerTests"/> does).</summary>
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
}
