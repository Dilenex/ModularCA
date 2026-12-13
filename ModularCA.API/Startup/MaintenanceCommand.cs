using ModularCA.Database;
using Serilog;

namespace ModularCA.API.Startup;

/// <summary>
/// <c>--run-maintenance</c>: runs the maintenance that follows a migration
/// (<see cref="PostMigrationSteps"/>), such as the one-time <c>VACUUM FULL</c> of
/// <c>Certificates</c>, with every node process of the instance stopped. A start of the control
/// role runs each step once; when that run fails, no start runs it again, and this command does.
/// Run as the service user on an installed node: it reads <c>config/db.yaml</c> and the
/// <c>Schema</c> budgets in <c>config/config.yaml</c>, and runs the steps on the migration
/// connection (<see cref="SchemaStartup.RunMaintenanceAsync"/>). The last line of standard output
/// starts with <see cref="SchemaStartup.MaintenanceMarker"/>.
/// </summary>
public static class MaintenanceCommand
{
    /// <summary>The flag.</summary>
    public const string Flag = PostMigrationSteps.RunFlag;

    /// <summary>The usage lines.</summary>
    public const string Usage =
        "Usage: --run-maintenance   (run as the service user, with every node process of this instance stopped)\n"
        + "  Runs the maintenance that follows a migration and did not complete at a start, such as the one-time\n"
        + "  VACUUM FULL of Certificates. It locks the table it rewrites until it ends, and needs about the table's\n"
        + "  size in free disk space on the database server; the size is printed first.\n"
        + "Exit status: 0 done or nothing to do; 3 refused or failed, the tables as they were; "
        + "75 the database could not be reached, or an older snapshot deferred a step: try again.";

    /// <summary>True when <paramref name="args"/> ask for the maintenance.</summary>
    /// <param name="args">The process arguments.</param>
    public static bool IsNamedIn(string[] args) => args.Contains(Flag, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Runs the due steps against the configuration in <paramref name="configDir"/> and returns
    /// the exit status (see <see cref="Usage"/>); 1 when there is no <c>db.yaml</c> to use. A stop
    /// asked for through <paramref name="ct"/> cancels the running statement on the server,
    /// leaves the table as it was, records a failed run, and returns
    /// <see cref="SchemaStartup.TempFailExitCode"/>.
    /// </summary>
    /// <param name="configDir">The installed config directory.</param>
    /// <param name="output">Where the report goes.</param>
    /// <param name="ct">Cancelled when the operator stops the command.</param>
    public static async Task<int> RunAsync(string configDir, TextWriter output, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(output);
        var loaded = UpgradeCheckCommand.LoadInstalledConfig(configDir);
        if (loaded.NoDbYaml)
        {
            Console.Error.WriteLine(loaded.DbYamlUnreadable
                ? $"{loaded.DbYamlPath} cannot be read by '{Environment.UserName}'. Run this as the account the service runs as."
                : $"{loaded.DbYamlPath} not found: run this on an installed node.");
            Console.Error.WriteLine(Usage);
            return 1;
        }
        if (loaded.Config is not { } config)
        {
            output.WriteLine($"{SchemaStartup.MaintenanceMarker} REFUSED ({loaded.Problem}) Nothing was changed.");
            return SchemaStartup.ExitCode;
        }
        try
        {
            return await SchemaStartup.RunMaintenanceAsync(
                new SchemaTarget("application", DatabaseKind.Application, config.DB.App), config.Schema, output, ct);
        }
        catch (Exception) when (ct.IsCancellationRequested)
        {
            Log.Warning("{Flag} was stopped while it ran", Flag);
            output.WriteLine($"{SchemaStartup.MaintenanceMarker} STOPPED (asked to stop: a statement that was running was cancelled on the server "
                + "and recorded as a run that did not complete; the tables are as they were); run this again.");
            return SchemaStartup.TempFailExitCode;
        }
    }
}
