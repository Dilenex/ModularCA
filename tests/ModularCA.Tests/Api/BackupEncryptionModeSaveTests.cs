using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Setting a backup password and going back to the random key follow the rule every settings save
/// follows: a save that fails changes nothing. The mode in memory, the mode in <c>config.yaml</c>
/// and the password key file on disk never disagree, so a restart cannot quietly change how
/// backups are encrypted or leave them pointing at a key file that is gone.
/// </summary>
public sealed class BackupEncryptionModeSaveTests : IDisposable
{
    private const string Controller = "ModularCA.API.Controllers.v1.Admin.AdminBackupController";
    private const string Password = "correct horse battery staple";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "mca-backup-mode-" + Guid.NewGuid().ToString("N"));

    /// <summary>Creates the temporary folder the key files are written to.</summary>
    public BackupEncryptionModeSaveTests() => Directory.CreateDirectory(_root);

    /// <summary>Removes the temporary folder.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private string PasswordKeyPath => Path.Combine(_root, "backup-password.key");
    private string RandomKeyPath => Path.Combine(_root, "backup.key");

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>A configuration whose backup key files are in the temporary folder, in <paramref name="mode"/>.</summary>
    private SystemConfig Config(string mode)
    {
        var config = new SystemConfig();
        config.Backup.EncryptionMode = mode;
        config.Backup.PasswordFilePath = PasswordKeyPath;
        config.Backup.EncryptionKeyPath = RandomKeyPath;
        return config;
    }

    /// <summary>The backup controller over <paramref name="config"/>, its request carrying <paramref name="services"/>.</summary>
    private static object Backup(SystemConfig config, IServiceProvider services)
    {
        var type = ApiAssembly.TypeNamed(Controller);
        var actor = Guid.NewGuid();
        var controller = Activator.CreateInstance(type, config, new RecordingAuditService(), new CurrentUserStub(actor),
            null, null, null, new EnvVarConfigOverlay(), null, null, null)!;
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
            RequestServices = services,
        };
        type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static async Task<IActionResult> Call(object controller, string method, params object?[] args)
        => await (Task<IActionResult>)controller.GetType().GetMethod(method)!.Invoke(controller, args)!;

    private static object PasswordBody()
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.SetBackupPasswordRequest"))!;
        body.GetType().GetProperty("Password")!.SetValue(body, Password);
        return body;
    }

    private static int? Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    /// <summary>The <c>config.yaml</c> the settings services in <paramref name="services"/> write.</summary>
    private static string ConfigFile(IServiceProvider services)
        => ((ModularCA.Core.Services.Settings.SettingsPersistence)services.GetService(typeof(ModularCA.Core.Services.Settings.SettingsPersistence))!).ConfigPath;

    [Fact]
    public async Task A_password_whose_mode_cannot_be_saved_changes_nothing()
    {
        var config = Config("RandomKey");

        var result = await Call(Backup(config, SettingsSaving.Unwritable(config)), "SetBackupPassword", PasswordBody());

        Assert.Equal(500, Status(result));
        Assert.Contains("RandomKey", System.Text.Json.JsonSerializer.Serialize(((ObjectResult)result).Value));
        Assert.Equal("RandomKey", config.Backup.EncryptionMode);
        Assert.False(File.Exists(PasswordKeyPath), "the password key file of a mode that was not saved was left behind");
    }

    [Fact]
    public async Task A_saved_password_puts_backups_in_stored_password_mode_in_memory_and_in_the_file()
    {
        var config = Config("RandomKey");
        var services = SettingsSaving.Writable(config);

        var result = await Call(Backup(config, services), "SetBackupPassword", PasswordBody());

        Assert.Equal(200, Status(result));
        Assert.Equal("StoredPassword", config.Backup.EncryptionMode);
        Assert.True(File.Exists(PasswordKeyPath));
        Assert.Contains("StoredPassword", File.ReadAllText(ConfigFile(services)));
    }

    [Fact]
    public async Task A_revert_whose_mode_cannot_be_saved_keeps_the_mode_and_the_password_key_file()
    {
        var config = Config("StoredPassword");
        File.WriteAllBytes(RandomKeyPath, new byte[32]);
        File.WriteAllBytes(PasswordKeyPath, new byte[] { 1, 2, 3 });

        var result = await Call(Backup(config, SettingsSaving.Unwritable(config)), "RevertToRandomKey");

        Assert.Equal(500, Status(result));
        Assert.Equal("StoredPassword", config.Backup.EncryptionMode);
        Assert.True(File.Exists(PasswordKeyPath), "the password key file was deleted though the mode still names it");
    }

    [Fact]
    public async Task A_saved_revert_deletes_the_password_key_file()
    {
        var config = Config("StoredPassword");
        var services = SettingsSaving.Writable(config);
        File.WriteAllBytes(RandomKeyPath, new byte[32]);
        File.WriteAllBytes(PasswordKeyPath, new byte[] { 1, 2, 3 });

        var result = await Call(Backup(config, services), "RevertToRandomKey");

        Assert.Equal(200, Status(result));
        Assert.Equal("RandomKey", config.Backup.EncryptionMode);
        Assert.False(File.Exists(PasswordKeyPath));
        Assert.DoesNotContain("StoredPassword", File.ReadAllText(ConfigFile(services)));
    }

    [Fact]
    public async Task A_new_password_in_stored_password_mode_needs_no_save()
    {
        var config = Config("StoredPassword");

        var result = await Call(Backup(config, SettingsSaving.Unwritable(config)), "SetBackupPassword", PasswordBody());

        Assert.Equal(200, Status(result));
        Assert.Equal("StoredPassword", config.Backup.EncryptionMode);
        Assert.True(File.Exists(PasswordKeyPath));
    }
}
