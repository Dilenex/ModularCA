using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Hosting.Systemd;
using ModularCA.Database;
using ModularCA.Shared.Models.Config;
using Npgsql;
using Serilog;

namespace ModularCA.API.Startup;

// The maintenance that follows a migration (PostMigrationSteps): run once by the control role's
// start, by --run-maintenance after that run failed, and noted by --upgrade-check.
public static partial class SchemaStartup
{
    /// <summary>The last line of <c>--run-maintenance</c> starts with this.</summary>
    public const string MaintenanceMarker = "MAINTENANCE:";

    /// <summary>
    /// Runs the application database's due <see cref="PostMigrationSteps"/> on a migration
    /// connection, once the schema is current; never stops the start, and only cancellation
    /// throws. A step never run is run once. A step whose run failed is not run: one warning
    /// says it is outstanding and how to run it (<see cref="PostMigrationSteps.RunFlag"/>). A
    /// step that finds a snapshot older than its migration, after waiting
    /// <see cref="PostMigrationSteps.SnapshotWait"/> for it to end, is deferred unrecorded and
    /// tried at the next start. Before a run the size of the table it rewrites is logged; a run
    /// that fails is recorded, so the next start does not block on it again.
    /// </summary>
    private static async Task RunPostMigrationStepsAsync(
        IReadOnlyList<SchemaTarget> targets, SchemaConfig config, ISystemdNotifier? notifier, CancellationToken ct)
    {
        if (targets.FirstOrDefault(t => t.Kind == DatabaseKind.Application) is not { } target)
            return;
        var timeout = config.MigrationCommandTimeoutSeconds > 0 ? config.MigrationCommandTimeoutSeconds : (int?)null;
        string? running = null;
        try
        {
            await using var db = CreateMigrationContext(target, config);
            var state = await SchemaVersionGate.ReadAsync(db, ct);
            if (state.Presence != DatabasePresence.Managed || state.Pending.Count > 0)
                return;
            var due = await PostMigrationSteps.PendingAsync(db, state.Applied, ct);
            if (due.Count == 0)
                return;
            await using var heartbeat = new Heartbeat(notifier, "Running maintenance that follows a migration");
            foreach (var (step, record) in due)
            {
                running = step.Name;
                if (PostMigrationSteps.Decide(record, operatorAsked: false) == PostMigrationStepAction.LeaveForOperator)
                {
                    Warn(PostMigrationSteps.OutstandingWarning(step, record!));
                    continue;
                }
                var holders = await WaitForOlderSnapshotsAsync(db, step, heartbeat, ct);
                if (holders.Count > 0)
                {
                    Warn($"Maintenance {step.Name} is deferred: {string.Join(", ", holders)} hold a snapshot older than the migration it "
                        + "follows, so a rewrite now would keep the old row versions it is meant to remove. Nothing was locked or recorded. "
                        + $"The next start tries again; to run it sooner, end that transaction or snapshot, then run ModularCA.API {PostMigrationSteps.RunFlag} with the node stopped.");
                    continue;
                }
                var size = await PostMigrationSteps.TableSizeAsync(db, step, ct);
                Info($"{step.Doing}. {PostMigrationSteps.RewriteCost(step, size)}.");
                heartbeat.Update($"Running {step.Name}");
                var clock = Stopwatch.StartNew();
                var failure = await PostMigrationSteps.RunAsync(db, step, ex => SchemaFailure.Describe(ex, timeout), ct);
                if (failure is null)
                {
                    Info($"{step.Name} completed in {clock.Elapsed.TotalSeconds:0.#} s.");
                    continue;
                }
                Warn($"Maintenance {step.Name} did not complete after {clock.Elapsed.TotalSeconds:0} s: {failure.Reason}. "
                    + (failure.Recorded
                        ? $"The table is as it was. The failure is recorded and no start runs it again: the start goes on without it. "
                            + $"{MaintenanceAdvice(failure.Error)}Then run ModularCA.API {PostMigrationSteps.RunFlag} with the node stopped."
                        : "The table is as it was. The failure could not be recorded, so the next start runs it again."));
                Log.Warning(failure.Error, "Post-migration step {Step} failed", step.Name);
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            Warn($"Maintenance after the migrations could not be read or recorded ({running ?? "reading what is due"}): "
                + $"{SchemaFailure.Describe(ex, timeout)}. The start goes on, and the next start looks again.");
            Log.Warning(ex, "Post-migration step {Step} failed", running ?? "(none started)");
        }
    }

    /// <summary>
    /// The <c>--run-maintenance</c> verb: runs every due <see cref="PostMigrationSteps"/> step of
    /// the application database, whatever its record says, on the migration connection, and
    /// prints what it does and a last line starting with <see cref="MaintenanceMarker"/>.
    /// Returns 0 when every due step completed or none was due; <see cref="ExitCode"/> when it
    /// refused (migrations pending, a node serving from the database, a schema or configuration
    /// this build cannot use) or a step failed, which leaves its table as it was and is recorded;
    /// <see cref="TempFailExitCode"/> when the database cannot be reached, or a step was deferred
    /// because a snapshot older than its migration did not end within
    /// <see cref="PostMigrationSteps.SnapshotWait"/>. A cancellation through
    /// <paramref name="ct"/> cancels the running statement on the server, is recorded as a failed
    /// run, and is thrown.
    /// </summary>
    /// <param name="application">The application database, as the runtime role.</param>
    /// <param name="config">The migration time budgets the steps run under.</param>
    /// <param name="output">Where the report goes; the console when null.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<int> RunMaintenanceAsync(
        SchemaTarget application, SchemaConfig? config, TextWriter? output = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(application);
        config ??= new SchemaConfig();
        output ??= Console.Out;
        var timeout = config.MigrationCommandTimeoutSeconds > 0 ? config.MigrationCommandTimeoutSeconds : (int?)null;
        int Verdict(int exit, string line)
        {
            output.WriteLine($"{MaintenanceMarker} {line}");
            return exit;
        }

        var o = await ObserveAsync(application, appliesMigrations: true, ct);
        if (o.Failure is SchemaFailureKind.Unreachable or SchemaFailureKind.MigrationInProgress)
            return Verdict(TempFailExitCode, $"UNREACHABLE (the {application.Name} database: {SchemaFailure.Describe(o.Error!)}); try again. Nothing was changed.");
        if (o.Failure is not null)
            return Verdict(ExitCode, $"REFUSED ({MisconfiguredMessage(o)})");
        var state = o.State!;
        if (state.Presence is DatabasePresence.Missing or DatabasePresence.Empty)
            return Verdict(0, "NOTHING TO DO (the database has no schema yet).");
        if (o.Verdict is SchemaVerdict.NewerThanBuild or SchemaVerdict.Unmanaged)
            return Verdict(ExitCode, $"REFUSED ({SchemaVersionGate.RefusalMessage(o.Verdict.Value, state, application.Name)}) Nothing was changed.");
        if (state.Pending.Count > 0)
            return Verdict(ExitCode, $"REFUSED ({state.Pending.Count} migration(s) are pending: start this release first. Its first start applies "
                + "them and runs this maintenance once.) Nothing was changed.");

        var done = new List<string>();
        var deferred = new List<string>();
        var failed = new List<string>();
        try
        {
            if (await NodeServingAsync(application.Instance, ct))
                return Verdict(ExitCode, "REFUSED (a node is serving from this application database: stop every node process of this instance, "
                    + "on every host, then run this again). Nothing was changed.");
            await using var db = CreateMigrationContext(application, config);
            var due = await PostMigrationSteps.PendingAsync(db, state.Applied, ct);
            if (due.Count == 0)
                return Verdict(0, "NOTHING TO DO (every step has completed).");
            foreach (var (step, record) in due)
            {
                if (record is { Failed: true })
                    output.WriteLine($"{step.Name}: {PostMigrationSteps.FailedRunsText(record)}. Running it again.");
                var holders = await WaitForOlderSnapshotsAsync(db, step, null, ct);
                if (holders.Count > 0)
                {
                    output.WriteLine($"{step.Name}: deferred. {string.Join(", ", holders)} hold a snapshot older than the migration it follows, "
                        + "so a rewrite now would keep the old row versions it is meant to remove. Nothing was locked or recorded.");
                    deferred.Add($"{step.Name}: {string.Join(", ", holders)}");
                    continue;
                }
                var size = await PostMigrationSteps.TableSizeAsync(db, step, ct);
                output.WriteLine($"{step.Name}: {step.Doing}. {PostMigrationSteps.RewriteCost(step, size)}.");
                Log.Information("Maintenance {Step} started ({Size})", step.Name, PostMigrationSteps.SizeText(size));
                var clock = Stopwatch.StartNew();
                var failure = await PostMigrationSteps.RunAsync(db, step, ex => SchemaFailure.Describe(ex, timeout), ct);
                if (failure is null)
                {
                    output.WriteLine($"{step.Name}: completed in {clock.Elapsed.TotalSeconds:0.#} s.");
                    Log.Information("Maintenance {Step} completed in {Seconds} s", step.Name, Math.Round(clock.Elapsed.TotalSeconds, 1));
                    done.Add(step.Name);
                    continue;
                }
                output.WriteLine($"{step.Name}: did not complete after {clock.Elapsed.TotalSeconds:0} s: {failure.Reason}. The table is as it was. "
                    + MaintenanceAdvice(failure.Error));
                Log.Warning(failure.Error, "Maintenance {Step} failed", step.Name);
                failed.Add($"{step.Name}: {failure.Reason}");
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            return SchemaFailure.Transient(ex)
                ? Verdict(TempFailExitCode, $"UNREACHABLE ({SchemaFailure.Describe(ex, timeout)}); try again.")
                : Verdict(ExitCode, $"REFUSED ({SchemaFailure.Describe(ex, timeout)}).");
        }
        if (failed.Count > 0)
            return Verdict(ExitCode, $"FAILED ({string.Join("; ", failed)}). The tables are as they were; the failure is recorded.");
        if (deferred.Count > 0)
            return Verdict(TempFailExitCode, $"DEFERRED ({string.Join("; ", deferred)}). Nothing was changed for these; run this again once they have ended.");
        return Verdict(0, $"DONE ({string.Join(", ", done)}).");
    }

    /// <summary>
    /// The <c>--upgrade-check</c> notes about <see cref="PostMigrationSteps"/>
    /// (<see cref="PostMigrationSteps.UpgradeNote"/>), one per step this build would run that has
    /// not completed and whose table holds rows: before an upgrade that applies its migration, or
    /// after a run of it failed. Read-only, in one read-only transaction as the runtime role, on
    /// the read-only check connection with <paramref name="readOnlyCheck"/>. A database that
    /// cannot be read here is mentioned, not refused.
    /// </summary>
    private static async Task<IReadOnlyList<string>> MaintenanceUpgradeNotesAsync(
        SchemaTarget application, SchemaState state, bool readOnlyCheck, CancellationToken ct)
    {
        var steps = PostMigrationSteps.All
            .Where(s => state.Applied.Contains(s.AfterMigration) || state.Pending.Contains(s.AfterMigration))
            .ToList();
        if (steps.Count == 0)
            return [];
        var notes = new List<string>();
        try
        {
            await using var connection = new NpgsqlConnection(CheckReadConnectionString(application.Instance, readOnlyCheck));
            await connection.OpenAsync(ct);
            await using var transaction = await connection.BeginTransactionAsync(ct);
            await using (var readOnly = new NpgsqlCommand("SET TRANSACTION READ ONLY", connection, transaction))
                await readOnly.ExecuteNonQueryAsync(ct);
            bool recordsExist;
            await using (var probe = new NpgsqlCommand("SELECT to_regclass('\"PostMigrationSteps\"') IS NOT NULL", connection, transaction))
                recordsExist = await probe.ExecuteScalarAsync(ct) is true;
            foreach (var step in steps)
            {
                PostMigrationStepRecord? record = null;
                if (recordsExist)
                {
                    // As JSON, because the columns differ between the builds that wrote the table.
                    await using var read = new NpgsqlCommand(
                        "SELECT to_jsonb(s)::text FROM \"PostMigrationSteps\" s WHERE s.\"Name\" = @name", connection, transaction);
                    read.Parameters.AddWithValue("name", step.Name);
                    if (await read.ExecuteScalarAsync(ct) is string json)
                        record = RecordFromJson(json);
                }
                var table = ModularCA.Shared.Utils.PostgresConnection.QuoteIdentifier(step.Table);
                long? size = null;
                var hasRows = false;
                await using (var measure = new NpgsqlCommand("SELECT pg_total_relation_size(to_regclass(@table))", connection, transaction))
                {
                    measure.Parameters.AddWithValue("table", table);
                    if (await measure.ExecuteScalarAsync(ct) is long bytes)
                        size = bytes;
                }
                if (size is not null)
                {
                    await using var any = new NpgsqlCommand($"SELECT EXISTS (SELECT 1 FROM {table})", connection, transaction);
                    hasRows = await any.ExecuteScalarAsync(ct) is true;
                }
                if (PostMigrationSteps.UpgradeNote(step, record, size, hasRows) is { } note)
                    notes.Add(note);
            }
            await transaction.RollbackAsync(ct);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            return [$"The maintenance that follows the migrations could not be read from the {application.Name} database: "
                + $"{SchemaFailure.Describe(ex)}. Whether the first start rewrites a table, and how large it is, was not checked."];
        }
        return notes;
    }

    /// <summary>A record from a <c>PostMigrationSteps</c> row as <c>to_jsonb</c> gives it; a column the row lacks reads as absent.</summary>
    internal static PostMigrationStepRecord RecordFromJson(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        DateTime? Time(string name) =>
            root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetDateTimeOffset().UtcDateTime
                : null;
        var attempts = root.TryGetProperty("Attempts", out var count) && count.ValueKind == JsonValueKind.Number ? count.GetInt32() : 0;
        var failure = root.TryGetProperty("LastFailure", out var why) && why.ValueKind == JsonValueKind.String ? why.GetString() : null;
        return new PostMigrationStepRecord(Time("CompletedAt"), attempts, Time("LastAttemptAt"), failure);
    }

    /// <summary>
    /// The holders of a snapshot older than <paramref name="step"/>'s migration
    /// (<see cref="PostMigrationSteps.OlderSnapshotHoldersAsync"/>), asked again every second for
    /// up to <see cref="PostMigrationSteps.SnapshotWait"/> while there are any: the ones that
    /// remain, or none.
    /// </summary>
    private static async Task<IReadOnlyList<string>> WaitForOlderSnapshotsAsync(
        Microsoft.EntityFrameworkCore.DbContext db, PostMigrationStep step, Heartbeat? heartbeat, CancellationToken ct)
    {
        var clock = Stopwatch.StartNew();
        for (; ; )
        {
            var holders = await PostMigrationSteps.OlderSnapshotHoldersAsync(db, step, ct);
            if (holders.Count == 0 || clock.Elapsed >= PostMigrationSteps.SnapshotWait)
                return holders;
            heartbeat?.Update($"Waiting for snapshots older than the migration {step.Name} follows to end");
            await Task.Delay(TimeSpan.FromSeconds(1), ct);
        }
    }

    /// <summary>
    /// True when a node process holds its lock on the application database, read without asking
    /// for it (<see cref="RestoreLock.HeldAsync"/>).
    /// </summary>
    private static async Task<bool> NodeServingAsync(DbInstance instance, CancellationToken ct)
    {
        await using var connection = new NpgsqlConnection(GateReadConnectionString(instance));
        await connection.OpenAsync(ct);
        return await RestoreLock.HeldAsync(connection, RestoreLock.NodeKey, ct);
    }

    /// <summary>What to change before running a step again, for the failures that say; empty otherwise.</summary>
    private static string MaintenanceAdvice(Exception error) => SchemaFailure.SqlState(error) switch
    {
        "53100" => "Free disk space on the database server first: the rewrite needs about the table's size again. ",
        "55P03" => "Another session held the table: stop every node process of this instance first, "
            + "or raise Schema.MigrationLockTimeoutSeconds. ",
        _ when SchemaFailure.IsStatementTimeout(error) =>
            "Raise Schema.MigrationCommandTimeoutSeconds in config.yaml first (0 means no limit). ",
        _ => "",
    };
}
