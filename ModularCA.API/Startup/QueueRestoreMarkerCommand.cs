using ModularCA.Bootstrap;
using Serilog;

namespace ModularCA.API.Startup;

/// <summary>
/// <c>--queue-restore-marker &lt;archive&gt; [--key-file &lt;file&gt;] [--password-file &lt;file&gt;] [--allow-unencrypted-archive]</c>:
/// queues the restore marker for the signer's journal that a restore could not queue, after a
/// restore that ended <c>RESTORE: APPLIED, MARKER NOT QUEUED</c> (status 6) and before the node
/// starts (<see cref="BackupRestore.RequeueRestoreMarkerAsync"/>). Run as the service user on the
/// host the restore ran on, with the node stopped, naming the archive that restore restored and
/// the same key options. It reads <c>config/db.yaml</c>, takes the restore lock, and is refused
/// when a restore marker is queued already. The last line of standard output starts with
/// <see cref="BackupRestore.RequeueExit.Marker"/>.
/// </summary>
public static class QueueRestoreMarkerCommand
{
    /// <summary>The flag, followed by the archive's path.</summary>
    public const string Flag = BackupRestore.QueueRestoreMarkerFlag;

    /// <summary>The usage lines.</summary>
    public const string Usage =
        "Usage: --queue-restore-marker <archive> [--key-file <file>] [--password-file <file>] [--allow-unencrypted-archive]\n"
        + "  Run as the service user, with the node stopped, after a restore that ended \"RESTORE: APPLIED, MARKER NOT QUEUED\".\n"
        + "  Name the archive that restore restored, with the same key options. It queues the restore marker for the\n"
        + "  signer's journal, which the node hands to the signer at its next start; it is refused if one is queued already.\n"
        + "Exit status: 0 queued; 3 refused, nothing was changed; 75 the database could not be reached, try again.";

    /// <summary>True when <paramref name="args"/> ask for this command.</summary>
    /// <param name="args">The process arguments.</param>
    public static bool IsNamedIn(string[] args) => args.Contains(Flag, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Queues the marker for the archive the arguments name, writes the verdict as the last line of
    /// standard output after the log has been flushed, and returns the exit status (see <see cref="Usage"/>).
    /// </summary>
    /// <param name="args">The process arguments.</param>
    /// <param name="configDir">The installed config directory.</param>
    public static async Task<int> RunAsync(string[] args, string configDir)
    {
        int exitCode;
        string verdict;
        var archivePath = BackupManifestCommand.ValueOf(args, Flag, out _);
        if (archivePath == null)
        {
            Console.WriteLine(Usage);
            (exitCode, verdict) = (BackupRestore.RequeueExit.Refused, $"{BackupRestore.RequeueExit.Marker} REFUSED (no archive was named after {Flag}). Nothing was changed.");
        }
        else
        {
            try
            {
                var keys = BackupManifestCommand.KeysFrom(args);
                Log.Warning("Operator triggered {Flag} archive={ArchivePath}", Flag, archivePath);
                (exitCode, verdict) = await BackupRestore.RequeueRestoreMarkerAsync(archivePath, keys,
                    args.Contains(BackupArchiveFile.AllowUnencryptedFlag, StringComparer.OrdinalIgnoreCase), configDir);
            }
            catch (BackupArchiveException ex)
            {
                Console.WriteLine($"❌ {ex.Message}");
                (exitCode, verdict) = (BackupRestore.RequeueExit.Refused, $"{BackupRestore.RequeueExit.Marker} REFUSED ({ex.Message.TrimEnd('.')}). Nothing was changed.");
            }
        }

        try { await Log.CloseAndFlushAsync(); } catch (Exception) { /* the verdict still goes out */ }
        Console.Out.WriteLine(verdict);
        Console.Out.Flush();
        return exitCode;
    }
}
