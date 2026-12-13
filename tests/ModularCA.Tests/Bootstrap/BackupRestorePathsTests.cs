using System.IO.Compression;
using ModularCA.Bootstrap;
using ModularCA.Shared.Signing;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// Runs only when the test host's own <c>config/db.yaml</c> is absent: with one present, a
/// restore driven from a test would write into the databases it names.
/// </summary>
public sealed class NoLocalDbYamlFactAttribute : FactAttribute
{
    /// <summary>Skips when <c>config/db.yaml</c> exists beside the test assembly.</summary>
    public NoLocalDbYamlFactAttribute()
    {
        if (File.Exists(Path.Combine(AppContext.BaseDirectory, "config", "db.yaml")))
            Skip = "config/db.yaml exists beside the test assembly; a restore would target the databases it names.";
    }
}

/// <summary>
/// Where backup and restore write now that the program files are root's and only
/// <c>config/</c>, <c>keystores/</c>, <c>logs/</c> and <c>backups/</c> are the service's, and
/// which databases a restore writes into: this host's own <c>db.yaml</c>, never the archive's.
/// </summary>
/// <remarks>
/// Not run beside any other test (<see cref="ConsoleCaptureCollection"/>), for two reasons.
/// A restore is driven here against the test process's own application directory, which every
/// test shares, and one test asserts that <c>config/config.yaml</c> under it is as it was.
/// That holds only while nothing else writes there. One test did: a settings endpoint called
/// without the request's services saved the whole configuration to
/// <c>AppContext.BaseDirectory/config/config.yaml</c>, which
/// succeeded once another test had made <c>config/</c> there, and in parallel the assertion saw
/// the file appear and blamed the restore. That test now saves to a file of its own
/// (<c>ControlledUserBypassEndpointTests</c>), and the endpoint no longer has that fallback: a
/// request without the services fails and writes nothing (<c>ConfigSave</c>). And two tests here redirect
/// <see cref="Console.Out"/>, which is process-wide.
/// </remarks>
[Collection(ConsoleCaptureCollection.Name)]
public sealed class BackupRestorePathsTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"mca-backup-paths-{Guid.NewGuid():N}");
    private readonly string _base;
    private readonly string _config;

    /// <summary>Creates a scratch application directory with an empty <c>config/</c>.</summary>
    public BackupRestorePathsTests()
    {
        _base = Path.Combine(_root, "opt", "modularca");
        _config = Path.Combine(_base, "config");
        Directory.CreateDirectory(_config);
    }

    /// <summary>Removes the scratch directory.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static string RuntimeDirectoryOf(string baseDir, string path)
    {
        var relative = Path.GetRelativePath(baseDir, path).Replace('\\', '/');
        return relative.Split('/')[0];
    }

    [Fact]
    public void The_default_archive_goes_to_backups_not_beside_the_binary()
    {
        var path = BackupRestore.ResolveArchivePath(null, _base, null, "modularca-backup-20261005-000000");

        Assert.Equal(Path.Combine(_base, "backups", "modularca-backup-20261005-000000.zip"), path);
        Assert.Equal("backups", RuntimeDirectoryOf(_base, path));
    }

    [Fact]
    public void The_default_archive_follows_the_configured_output_path()
    {
        var path = BackupRestore.ResolveArchivePath(null, _base, "backups/nightly", "b");

        Assert.Equal(Path.Combine(_base, "backups", "nightly", "b.zip"), path);
    }

    [Fact]
    public void An_explicit_archive_path_under_backups_is_allowed()
    {
        var explicitPath = Path.Combine(_base, "backups", "mine.zip");

        Assert.Equal(explicitPath, BackupRestore.ResolveArchivePath(explicitPath, _base, null, "ignored"));
    }

    [Theory]
    [InlineData("sibling")]
    [InlineData("rooted")]
    public void An_archive_path_outside_the_application_directory_is_refused(string kind)
    {
        // A sibling that shares the prefix, and a rooted Backup.OutputPath elsewhere.
        var outside = Path.Combine(_root, "opt", "modularca-backups");
        Assert.Throws<InvalidOperationException>(() => kind == "sibling"
            ? BackupRestore.ResolveArchivePath(Path.Combine(outside, "x.zip"), _base, null, "x")
            : BackupRestore.ResolveArchivePath(null, _base, outside, "x"));
    }

    [Fact]
    public void The_pre_restore_snapshot_goes_to_backups_on_a_host_without_config_yaml()
    {
        var path = BackupRestore.PreRestoreSnapshotPath(_base, _config, new DateTime(2026, 10, 5, 1, 2, 3, DateTimeKind.Utc));

        Assert.Equal(Path.Combine(_base, "backups", "pre-restore-20261005-010203.enc"), path);
    }

    [Fact]
    public void The_pre_restore_snapshot_goes_to_the_backup_directory_this_hosts_config_names()
    {
        File.WriteAllText(Path.Combine(_config, "config.yaml"), "Backup:\n  OutputPath: backups/site-a\n");

        var path = BackupRestore.PreRestoreSnapshotPath(_base, _config, DateTime.UtcNow);

        Assert.Equal(Path.Combine(_base, "backups", "site-a"), Path.GetDirectoryName(path));
        Assert.StartsWith("pre-restore-", Path.GetFileName(path));
    }

    [Fact]
    public void An_unreadable_config_yaml_still_leaves_the_snapshot_a_place_in_backups()
    {
        File.WriteAllText(Path.Combine(_config, "config.yaml"), "Backup: [unclosed\n");

        var path = BackupRestore.PreRestoreSnapshotPath(_base, _config, DateTime.UtcNow);

        Assert.Equal("backups", RuntimeDirectoryOf(_base, path));
    }

    private void WriteDbYaml(string appDatabase, string appUser, string appPassword) =>
        File.WriteAllText(Path.Combine(_config, "db.yaml"), $"""
            App:
              Host: db.new-host.example
              Port: 5433
              Database: {appDatabase}
              Username: {appUser}
              Password: "{appPassword}"
              SslMode: VerifyFull
            Audit:
              Host: db.new-host.example
              Port: 5433
              Database: new-audit
              Username: new_audit
              Password: "audit-secret"
              SslMode: VerifyFull
            """);

    [Fact]
    public void A_restore_targets_this_hosts_db_yaml_not_the_db_section_of_a_config_yaml()
    {
        WriteDbYaml("new-app", "new_app", "new-secret");
        // An old, polluted config.yaml naming the host the backup was taken on.
        File.WriteAllText(Path.Combine(_config, "config.yaml"), """
            DB:
              App:
                Host: db.old-host.example
                Database: old-app
                Username: old_app
                Password: "old-secret"
            """);

        var target = BackupRestore.LoadRestoreTargetDatabases(_config, out var problem);

        Assert.Null(problem);
        Assert.NotNull(target);
        Assert.Equal("db.new-host.example", target!.DB.App.Host);
        Assert.Equal(5433, target.DB.App.Port);
        Assert.Equal("new-app", target.DB.App.Database);
        Assert.Equal("new_app", target.DB.App.Username);
        Assert.Equal("new-secret", target.DB.App.Password);
        Assert.Equal("VerifyFull", target.DB.App.SslMode);
        Assert.Equal("new-audit", target.DB.Audit.Database);
        Assert.Equal("audit-secret", target.DB.Audit.Password);
    }

    [Fact]
    public void A_host_without_db_yaml_has_no_restore_target_and_says_so()
    {
        File.WriteAllText(Path.Combine(_config, "config.yaml"), "DB:\n  App:\n    Database: old-app\n    Username: old_app\n");

        var target = BackupRestore.LoadRestoreTargetDatabases(_config, out var problem);

        Assert.Null(target);
        Assert.Contains("db.yaml", problem);
    }

    [Fact]
    public void A_db_yaml_naming_no_application_database_is_no_restore_target()
    {
        WriteDbYaml("", "new_app", "x");

        Assert.Null(BackupRestore.LoadRestoreTargetDatabases(_config, out var problem));
        Assert.Contains("names no application database", problem);
    }

    [NoLocalDbYamlFact]
    public async Task A_restore_on_a_host_without_db_yaml_stops_before_the_signer_or_anything_else_is_touched()
    {
        // A plain archive whose config.yaml names another host's database with credentials.
        var staging = Path.Combine(_root, "archive");
        Directory.CreateDirectory(Path.Combine(staging, "config"));
        File.WriteAllText(Path.Combine(staging, "manifest.json"), """{"Version":"1.0","AppDatabase":"old-app"}""");
        File.WriteAllText(Path.Combine(staging, "db-app.dump"), "PGDMP");
        File.WriteAllText(Path.Combine(staging, "config", "config.yaml"),
            "DB:\n  App:\n    Host: db.old-host.example\n    Database: old-app\n    Username: old_app\n    Password: \"old-secret\"\n");
        var archive = Path.Combine(_root, "modularca-backup-test.zip");
        ZipFile.CreateFromDirectory(staging, archive);

        var liveConfig = Path.Combine(AppContext.BaseDirectory, "config", "config.yaml");
        var before = File.Exists(liveConfig) ? File.ReadAllBytes(liveConfig) : null;
        var signerAsked = false;

        var exit = await BackupRestore.Restore(archive, _ =>
        {
            signerAsked = true;
            throw new InvalidOperationException("the signer must not be built");
        }, skipSchemaCheck: true, interactive: false, allowUnencryptedArchive: true);

        Assert.Equal(RestoreExit.Refused, exit);
        Assert.False(signerAsked);
        Assert.Equal(before, File.Exists(liveConfig) ? File.ReadAllBytes(liveConfig) : null);
        Assert.Empty(Directory.GetFiles(AppContext.BaseDirectory, "pre-restore-*"));
    }

    /// <summary>
    /// An archive whose backup could not dump the database used to restore its keystores and
    /// config over a database they did not belong to, and report success.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_archive_without_its_application_database_is_refused_before_anything_is_touched(bool emptyDump)
    {
        var staging = Path.Combine(_root, "archive");
        Directory.CreateDirectory(Path.Combine(staging, "config"));
        File.WriteAllText(Path.Combine(staging, "manifest.json"), """{"Version":"1.0","AppDatabase":"old-app"}""");
        File.WriteAllText(Path.Combine(staging, "config", "config.yaml"), "JWT:\n  Issuer: ModularCA\n");
        if (emptyDump)
            File.WriteAllBytes(Path.Combine(staging, "db-app.dump"), []);
        var archive = Path.Combine(_root, "modularca-backup-test.zip");
        ZipFile.CreateFromDirectory(staging, archive);
        var signerAsked = false;
        var output = new StringWriter();
        var console = Console.Out;
        Console.SetOut(output);
        int exit;
        try
        {
            exit = await BackupRestore.Restore(archive, _ =>
            {
                signerAsked = true;
                throw new InvalidOperationException("the signer must not be built");
            }, skipSchemaCheck: true, interactive: false, allowUnencryptedArchive: true);
        }
        finally
        {
            Console.SetOut(console);
        }

        Assert.Equal(RestoreExit.Refused, exit);
        Assert.False(signerAsked);
        Assert.Contains("holds no application database", output.ToString());
        // The last line says which status it was, in the fixed phrase a runner matches on.
        var last = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Last().TrimEnd('\r');
        Assert.StartsWith(RestoreExit.RefusedMarker, last);
        Assert.EndsWith("Nothing was changed.", last);
    }

    /// <summary>
    /// A restore read a plain ZIP as readily as an encrypted archive, so anyone who could put a
    /// file where the restore looks chose the keys and database it put back.
    /// </summary>
    [Fact]
    public async Task A_plain_zip_is_refused_without_the_command_line_flag_before_anything_is_touched()
    {
        var staging = Path.Combine(_root, "archive");
        Directory.CreateDirectory(Path.Combine(staging, "config"));
        File.WriteAllText(Path.Combine(staging, "manifest.json"), """{"Version":"1.0","AppDatabase":"old-app"}""");
        File.WriteAllText(Path.Combine(staging, "db-app.dump"), "PGDMP");
        File.WriteAllText(Path.Combine(staging, "config", "config.yaml"), "JWT:\n  Issuer: ModularCA\n");
        var archive = Path.Combine(_root, "modularca-backup-test.zip");
        ZipFile.CreateFromDirectory(staging, archive);
        var signerAsked = false;
        var output = new StringWriter();
        var console = Console.Out;
        Console.SetOut(output);
        int exit;
        try
        {
            exit = await BackupRestore.Restore(archive, _ =>
            {
                signerAsked = true;
                throw new InvalidOperationException("the signer must not be built");
            }, skipSchemaCheck: true, interactive: false);
        }
        finally
        {
            Console.SetOut(console);
        }

        Assert.Equal(RestoreExit.Refused, exit);
        Assert.False(signerAsked);
        Assert.Contains("not encrypted", output.ToString());
        Assert.Contains(BackupArchiveFile.AllowUnencryptedFlag, output.ToString());
        var last = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Last().TrimEnd('\r');
        Assert.StartsWith(RestoreExit.RefusedMarker, last);
        Assert.EndsWith("Nothing was changed.", last);
    }

    [Theory]
    [InlineData(null, 60)]
    [InlineData(0, 1)]
    [InlineData(-5, 1)]
    [InlineData(90, 90)]
    public void A_database_tool_may_run_for_the_configured_minutes_and_never_less_than_one(int? configured, int minutes)
    {
        var backup = configured is null ? null : new ModularCA.Shared.Models.Config.BackupConfig { DatabaseTimeoutMinutes = configured.Value };

        Assert.Equal(minutes * 60_000, BackupRestore.DatabaseToolTimeoutMs(backup));
    }

    [Fact]
    public void A_restored_config_yaml_loses_the_archives_db_section_and_keeps_the_rest()
    {
        var source = Path.Combine(_root, "archived-config.yaml");
        File.WriteAllText(source, "JWT:\n  Issuer: ModularCA\nDB:\n  App:\n    Password: \"old-secret\"\nBackup:\n  OutputPath: backups\n");
        var destination = Path.Combine(_config, "config.yaml");
        File.WriteAllText(destination, "old\n");

        BackupRestore.RestoreConfigFile(source, destination);

        var restored = File.ReadAllText(destination);
        Assert.DoesNotContain("old-secret", restored);
        Assert.DoesNotContain("DB:", restored);
        Assert.Contains("Issuer: ModularCA", restored);
        Assert.Contains("OutputPath: backups", restored);
    }

    [Fact]
    public void A_restored_config_file_keeps_the_mode_of_the_file_it_replaces_and_a_new_one_is_owner_only()
    {
        var source = Path.Combine(_root, "archived.yaml");
        File.WriteAllText(source, "Signer: {}\n");
        var existing = Path.Combine(_config, "config.yaml");
        File.WriteAllText(existing, "old\n");
        var created = Path.Combine(_config, "mail.yaml");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(existing, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);

        BackupRestore.RestoreConfigFile(source, existing);
        BackupRestore.RestoreConfigFile(source, created);

        Assert.Equal("Signer: {}\n", File.ReadAllText(existing));
        Assert.Equal("Signer: {}\n", File.ReadAllText(created));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(existing));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(created));
        }
    }

    [Fact]
    public void The_encrypted_archive_changes_only_the_file_names_extension_and_never_takes_the_archives_own_path()
    {
        var root = Path.Combine(Path.GetTempPath(), "mca-paths-" + Guid.NewGuid().ToString("N"));
        Assert.Equal(Path.Combine(root, "b.zip.d", "modularca-backup-1.enc"),
            BackupRestore.EncryptedArchivePath(Path.Combine(root, "b.zip.d", "modularca-backup-1.zip")));
        // A directory whose name holds ".zip" is not rewritten, and a name with no extension gets one.
        Assert.Equal(Path.Combine(root, "x.zip", "backup.enc"), BackupRestore.EncryptedArchivePath(Path.Combine(root, "x.zip", "backup")));
        Assert.Equal(Path.Combine(root, "a.zip.enc"), BackupRestore.EncryptedArchivePath(Path.Combine(root, "a.zip.tar")));
        // An output path that already ends in .enc would have the encrypted file written over the archive and deleted with it.
        Assert.Throws<InvalidOperationException>(() => BackupRestore.EncryptedArchivePath(Path.Combine(root, "backup.enc")));
        if (OperatingSystem.IsWindows())
            Assert.Throws<InvalidOperationException>(() => BackupRestore.EncryptedArchivePath(Path.Combine(root, "backup.ENC")));
    }
}
