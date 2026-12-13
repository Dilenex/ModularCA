using ModularCA.Bootstrap;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The command-line surface of the restore fixes: the flags only the command line can give
/// (<c>--allow-unencrypted-archive</c>, <c>--accept-keys-set-aside</c>,
/// <c>--snapshot-without-database</c>), the status 6 of a restore whose marker was not queued, and
/// <c>--queue-restore-marker</c>, which queues it. The API is the host executable and is read by
/// reflection and from its source, as elsewhere in these tests.
/// </summary>
public sealed class RestoreCommandLineTests
{
    private static string Constant(string type, string name) =>
        (string)ApiAssembly.TypeNamed(type).GetField(name)!.GetRawConstantValue()!;

    private static string Repo
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
                dir = dir.Parent;
            Assert.NotNull(dir);
            return dir!.FullName;
        }
    }

    [Fact]
    public void The_restore_usage_names_each_new_flag_and_status_6()
    {
        var usage = Constant("ModularCA.API.Startup.RestoreCommand", "Usage");

        Assert.Contains(BackupArchiveFile.AllowUnencryptedFlag, usage);
        Assert.Contains(BackupRestore.AcceptKeysSetAsideFlag, usage);
        Assert.Contains(BackupRestore.SnapshotWithoutDatabaseFlag, usage);
        Assert.Contains("6 restored, but the restore marker was not queued", usage);
        Assert.Contains(BackupRestore.QueueRestoreMarkerFlag, usage);
        Assert.Equal("--allow-unencrypted-archive", BackupArchiveFile.AllowUnencryptedFlag);
        Assert.Equal("--accept-keys-set-aside", BackupRestore.AcceptKeysSetAsideFlag);
        Assert.Equal("--snapshot-without-database", BackupRestore.SnapshotWithoutDatabaseFlag);
    }

    [Fact]
    public void The_requeue_command_is_dispatched_and_says_its_statuses()
    {
        Assert.Equal("--queue-restore-marker", Constant("ModularCA.API.Startup.QueueRestoreMarkerCommand", "Flag"));
        var usage = Constant("ModularCA.API.Startup.QueueRestoreMarkerCommand", "Usage");
        Assert.Contains("0 queued; 3 refused, nothing was changed; 75", usage);
        Assert.Contains("with the node stopped", usage);

        var start = File.ReadAllText(Path.Combine(Repo, "ModularCA.API", "StartModularCA.cs"));
        Assert.Contains("QueueRestoreMarkerCommand.IsNamedIn(args)", start);
        // A one-off command: the container's entrypoint runs it with exactly the arguments given.
        Assert.Contains("--queue-restore-marker", File.ReadAllText(Path.Combine(Repo, "deploy", "container", "entrypoint.sh")));
    }

    /// <summary>
    /// The flags that loosen a restore are the command line's alone: the console's restore never
    /// sets them, so a signed-in administrator cannot restore a plain ZIP, set keys aside without
    /// a person seeing them, or skip the databases in the snapshot.
    /// </summary>
    [Fact]
    public void The_console_restore_sets_none_of_the_command_line_only_options()
    {
        var controller = File.ReadAllText(Path.Combine(Repo, "ModularCA.API", "Controllers", "v1", "Admin", "AdminBackupController.cs"));

        Assert.DoesNotContain("AllowUnencryptedArchive", controller);
        Assert.DoesNotContain("SnapshotWithoutDatabase", controller);
        Assert.DoesNotContain(BackupArchiveFile.AllowUnencryptedFlag, controller);
    }
}
