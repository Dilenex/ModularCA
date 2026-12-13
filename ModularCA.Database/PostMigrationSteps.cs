using System.Globalization;
using Microsoft.EntityFrameworkCore;

namespace ModularCA.Database;

/// <summary>
/// A statement the control role runs once after <paramref name="AfterMigration"/> is applied,
/// outside a transaction.
/// </summary>
/// <param name="Name">The fixed name its record is kept under.</param>
/// <param name="AfterMigration">The migration id that makes the step due.</param>
/// <param name="Sql">The single statement to run.</param>
/// <param name="Doing">What the step does, for the start's progress line, as "Rewriting ...".</param>
/// <param name="Table">The table the statement rewrites, whose size says how much free space and time it needs.</param>
public sealed record PostMigrationStep(string Name, string AfterMigration, string Sql, string Doing, string Table);

/// <summary>What <c>PostMigrationSteps</c> holds for a step: completion, or the attempts that failed.</summary>
/// <param name="CompletedAt">When it completed, or null when it has not.</param>
/// <param name="Attempts">How many times it was run.</param>
/// <param name="LastAttemptAt">When it was last run, or null.</param>
/// <param name="LastFailure">Why the last run failed, or null.</param>
public sealed record PostMigrationStepRecord(DateTime? CompletedAt, int Attempts, DateTime? LastAttemptAt, string? LastFailure)
{
    /// <summary>True when the step completed.</summary>
    public bool Completed => CompletedAt is not null;

    /// <summary>True when the step was run and did not complete.</summary>
    public bool Failed => CompletedAt is null && Attempts > 0;
}

/// <summary>A step that is due, with its record, or null when it has never been run.</summary>
/// <param name="Step">The step.</param>
/// <param name="Record">Its record, or null.</param>
public sealed record DuePostMigrationStep(PostMigrationStep Step, PostMigrationStepRecord? Record);

/// <summary>A run of a step that did not complete.</summary>
/// <param name="Error">What the statement threw.</param>
/// <param name="Reason">The reason recorded.</param>
/// <param name="Recorded">False when the failed run could not be recorded, so the next start runs the step again.</param>
public sealed record PostMigrationStepFailure(Exception Error, string Reason, bool Recorded);

/// <summary>What to do with a due step.</summary>
public enum PostMigrationStepAction
{
    /// <summary>Run it.</summary>
    Run,

    /// <summary>Leave it: a run failed and only <c>--run-maintenance</c> tries again.</summary>
    LeaveForOperator,
}

/// <summary>
/// Maintenance that follows a migration and cannot be part of one, because it must run outside
/// a transaction (<c>VACUUM</c>). A step runs once for an instance. A start of the control role
/// runs a due step once, automatically; when that run fails, the failure is recorded (when, why,
/// how many runs) and no start runs the step again: each start says it is outstanding, and the
/// operator runs it with <c>--run-maintenance</c>, which runs it whatever its record says. A
/// step that removes the old row versions a migration left is deferred, unrecorded, while a
/// snapshot older than that migration's transaction exists
/// (<see cref="OlderSnapshotHoldersAsync"/>): run then, it would copy those versions and remove
/// nothing. Every step must be safe to run twice.
/// </summary>
public static class PostMigrationSteps
{
    /// <summary>The name of the step that rewrites <c>Certificates</c> after the CA key copies were cleared.</summary>
    public const string CompactCertificates = "CompactCertificatesAfterCaKeyCopyRemoval";

    /// <summary>The flag that runs the outstanding steps, with the node stopped.</summary>
    public const string RunFlag = "--run-maintenance";

    /// <summary>The longest a step waits for a snapshot older than its migration to end before it is deferred.</summary>
    public static readonly TimeSpan SnapshotWait = TimeSpan.FromSeconds(10);

    /// <summary>Every step this build knows, in the order they run.</summary>
    public static readonly IReadOnlyList<PostMigrationStep> All =
    [
        new(CompactCertificates,
            "20261129200115_RemoveBootstrapCaKeyCopies",
            "VACUUM (FULL) \"Certificates\";",
            "Rewriting the Certificates table once (VACUUM FULL), so the CA key copies an earlier migration cleared "
            + "leave its files. The table is locked until this ends",
            "Certificates"),
    ];

    /// <summary>
    /// Whether a due step with <paramref name="record"/> runs: always when the operator asked
    /// (<paramref name="operatorAsked"/>), otherwise only when no run of it has failed.
    /// </summary>
    public static PostMigrationStepAction Decide(PostMigrationStepRecord? record, bool operatorAsked) =>
        operatorAsked || record is not { Failed: true } ? PostMigrationStepAction.Run : PostMigrationStepAction.LeaveForOperator;

    /// <summary>"it did not complete in N run(s), the last at ... UTC (reason)", for a step whose runs failed.</summary>
    public static string FailedRunsText(PostMigrationStepRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        var last = record.LastAttemptAt is { } at ? string.Create(CultureInfo.InvariantCulture, $", the last at {at:yyyy-MM-dd HH:mm:ss} UTC") : "";
        return $"it did not complete in {record.Attempts} run(s){last} ({record.LastFailure ?? "no reason recorded"})";
    }

    /// <summary>The warning each start logs while <paramref name="step"/> is left for the operator.</summary>
    public static string OutstandingWarning(PostMigrationStep step, PostMigrationStepRecord record)
    {
        ArgumentNullException.ThrowIfNull(step);
        return $"Maintenance {step.Name} is outstanding: {FailedRunsText(record)}. No start runs it again, and this node serves without it. "
            + $"To run it, stop every node process of this instance, then run as the service user: ModularCA.API {RunFlag}";
    }

    /// <summary>A size in bytes as an operator reads it, or "of unknown size".</summary>
    public static string SizeText(long? bytes) => bytes switch
    {
        null => "of unknown size",
        < 1024L * 1024 => string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:0.#} KiB"),
        < 1024L * 1024 * 1024 => string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024):0.#} MiB"),
        _ => string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024 * 1024):0.##} GiB"),
    };

    /// <summary>
    /// What a run of <paramref name="step"/> costs: its table's size, the free space the copy
    /// needs, and the exclusive lock it holds. PostgreSQL cannot say how much disk space is free,
    /// so the operator compares.
    /// </summary>
    public static string RewriteCost(PostMigrationStep step, long? bytes)
    {
        ArgumentNullException.ThrowIfNull(step);
        return $"{step.Table} is {SizeText(bytes)} with its indexes and TOAST; the rewrite writes a new copy of about that size "
            + "before it frees the old one, so the database server needs that much free disk space (and WAL), "
            + $"and it holds an exclusive lock on {step.Table} until it ends, so nothing reads or writes it meanwhile";
    }

    /// <summary>
    /// The <c>--upgrade-check</c> note for <paramref name="step"/>, or null when there is nothing
    /// to say: it completed, or its table is empty or missing, where a run costs nothing.
    /// </summary>
    /// <param name="step">The step.</param>
    /// <param name="record">Its record, or null when it has none (or the record table does not exist yet).</param>
    /// <param name="bytes">Its table's size with indexes and TOAST, or null.</param>
    /// <param name="tableHasRows">Whether its table holds a row.</param>
    public static string? UpgradeNote(PostMigrationStep step, PostMigrationStepRecord? record, long? bytes, bool tableHasRows)
    {
        ArgumentNullException.ThrowIfNull(step);
        if (record is { Completed: true } || !tableHasRows)
            return null;
        if (record is { Failed: true })
            return $"{step.Name} is outstanding: {FailedRunsText(record)}. No start runs it again. Run ModularCA.API {RunFlag} "
                + $"with every node process stopped. {RewriteCost(step, bytes)}.";
        return $"{step.Name} is pending: the first start of the control role after the upgrade runs it (VACUUM FULL) before it serves. "
            + $"{RewriteCost(step, bytes)}. If that run fails, the start goes on without it, and it is left to {RunFlag}.";
    }

    /// <summary>
    /// The steps that are due: their migration is among <paramref name="applied"/> and they have
    /// not completed. Each comes with its record, or none when it was never run.
    /// </summary>
    public static async Task<IReadOnlyList<DuePostMigrationStep>> PendingAsync(
        DbContext db, IReadOnlyCollection<string> applied, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(applied);
        var due = All.Where(s => applied.Contains(s.AfterMigration)).ToList();
        if (due.Count == 0)
            return [];
        var records = await db.Set<ModularCA.Shared.Entities.PostMigrationStepEntity>().AsNoTracking().ToListAsync(ct);
        var result = new List<DuePostMigrationStep>();
        foreach (var step in due)
        {
            var row = records.FirstOrDefault(r => string.Equals(r.Name, step.Name, StringComparison.Ordinal));
            var record = row is null ? null : new PostMigrationStepRecord(row.CompletedAt, row.Attempts, row.LastAttemptAt, row.LastFailure);
            if (record is not { Completed: true })
                result.Add(new DuePostMigrationStep(step, record));
        }
        return result;
    }

    /// <summary>
    /// The size of <paramref name="step"/>'s table with its indexes and TOAST, in bytes
    /// (<c>pg_total_relation_size</c>), or null when the table does not exist. A rewrite writes a
    /// new copy of about this size beside the old one before it drops the old one.
    /// </summary>
    public static async Task<long?> TableSizeAsync(DbContext db, PostMigrationStep step, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(step);
        var table = ModularCA.Shared.Utils.PostgresConnection.QuoteIdentifier(step.Table);
        var sizes = await db.Database
            .SqlQuery<long?>($"SELECT pg_total_relation_size(to_regclass({table})) AS \"Value\"")
            .ToListAsync(ct);
        return sizes.FirstOrDefault();
    }

    /// <summary>
    /// The kinds of holder of a snapshot older than the transaction that applied
    /// <paramref name="step"/>'s migration, with how many of each, read once: a session or
    /// another backend of this database, or a walsender of any (a standby's
    /// <c>hot_standby_feedback</c>), with a transaction id or a snapshot that old; a replication
    /// slot whose <c>xmin</c> is that old; a prepared transaction of this database that old.
    /// Empty when there is none. The session that asks, and its parallel workers, are left out:
    /// they are the ones that run the step. Kinds only, never who.
    /// </summary>
    /// <remarks>
    /// Every age is read by <c>age()</c> in one statement, so all are counted back from the same
    /// transaction id and compare as distances; transaction ids themselves do not compare, because
    /// they wrap around. The migration's transaction is the <c>xmin</c> of its row in
    /// <c>__EFMigrationsHistory</c>, which the migration inserted in its own transaction. A
    /// replication slot's <c>catalog_xmin</c> is not read: it holds back the system catalogs, not a
    /// user table. Since PostgreSQL 14 a session of another database holds back no row of this one,
    /// so only walsenders, which belong to none, are read from other databases.
    /// </remarks>
    public static async Task<IReadOnlyList<string>> OlderSnapshotHoldersAsync(
        DbContext db, PostMigrationStep step, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(step);
        var rows = new List<(string Kind, int? Age)>();
        await db.Database.OpenConnectionAsync(ct);
        try
        {
            await using var command = db.Database.GetDbConnection().CreateCommand();
            command.CommandText = HoldersSql;
            var parameter = command.CreateParameter();
            parameter.ParameterName = "migration";
            parameter.Value = step.AfterMigration;
            command.Parameters.Add(parameter);
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
                rows.Add((reader.GetString(0), reader.IsDBNull(1) ? null : reader.GetInt32(1)));
        }
        finally
        {
            await db.Database.CloseConnectionAsync();
        }
        var migration = rows.Where(r => r.Kind == MigrationRow).Select(r => r.Age).FirstOrDefault();
        return OlderHolders(migration, rows.Where(r => r.Kind != MigrationRow));
    }

    /// <summary>The kind of the row of <see cref="HoldersSql"/> that carries the migration's own age.</summary>
    private const string MigrationRow = "migration";

    /// <summary>The migration's age, then each possible holder's kind and age; see <see cref="OlderSnapshotHoldersAsync"/>.</summary>
    private const string HoldersSql = """
        SELECT 'migration'::text, age(h.xmin)
          FROM "__EFMigrationsHistory" h WHERE h."MigrationId" = @migration
        UNION ALL
        SELECT coalesce(a.backend_type, 'session')::text, greatest(age(a.backend_xmin), age(a.backend_xid))
          FROM pg_stat_activity a
         WHERE (a.backend_xmin IS NOT NULL OR a.backend_xid IS NOT NULL)
           AND a.pid <> pg_backend_pid() AND coalesce(a.leader_pid, 0) <> pg_backend_pid()
           AND (a.datname = current_database() OR a.datid IS NULL)
        UNION ALL
        SELECT 'replication slot'::text, age(s.xmin) FROM pg_replication_slots s WHERE s.xmin IS NOT NULL
        UNION ALL
        SELECT 'prepared transaction'::text, age(p.transaction) FROM pg_prepared_xacts p WHERE p.database = current_database()
        """;

    /// <summary>
    /// The holders, among <paramref name="holders"/>, of a snapshot older than the migration's
    /// transaction, as "kind (count)": those whose age is at least <paramref name="migrationAge"/>.
    /// With no migration age every holder counts, since none can be ruled out. A negative
    /// migration age means the transaction is over 2^31 transactions old and long frozen, so none counts.
    /// </summary>
    /// <param name="migrationAge"><c>age()</c> of the migration's transaction, or null when it was not found.</param>
    /// <param name="holders">Each holder's kind and <c>age()</c> of its oldest transaction id or snapshot.</param>
    public static IReadOnlyList<string> OlderHolders(int? migrationAge, IEnumerable<(string Kind, int? Age)> holders)
    {
        ArgumentNullException.ThrowIfNull(holders);
        if (migrationAge is < 0)
            return [];
        return holders
            .Where(h => h.Age is int age && (migrationAge is null || age >= migrationAge))
            .GroupBy(h => KindName(h.Kind), StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => $"{g.Key} ({g.Count()})")
            .ToList();
    }

    /// <summary>A holder kind as an operator reads it.</summary>
    private static string KindName(string kind) => kind switch
    {
        "client backend" => "a database session",
        "walsender" => "a standby with hot_standby_feedback, through its walsender",
        "replication slot" => "a replication slot",
        "prepared transaction" => "a prepared transaction",
        "session" => "a session of another role",
        _ => kind,
    };

    /// <summary>
    /// Runs <paramref name="step"/>'s statement alone on <paramref name="db"/>'s connection, with
    /// no transaction, then records it completed. When the statement fails, or is cancelled,
    /// records the failed run (time, <paramref name="describe"/>'s reason, one more run) on a
    /// connection of its own, within a few seconds, and returns the failure; a cancellation
    /// through <paramref name="ct"/> is thrown once recorded. A failure to record completion
    /// throws: the statement ran, and the next start finds the step due again.
    /// </summary>
    /// <param name="db">The application database, on the migration connection.</param>
    /// <param name="step">The step.</param>
    /// <param name="describe">The reason recorded for a failure.</param>
    /// <param name="ct">Cancellation token; the cancel is sent to the server.</param>
    public static async Task<PostMigrationStepFailure?> RunAsync(
        DbContext db, PostMigrationStep step, Func<Exception, string> describe, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(step);
        ArgumentNullException.ThrowIfNull(describe);
        await db.Database.OpenConnectionAsync(ct);
        try
        {
            await using var command = db.Database.GetDbConnection().CreateCommand();
            command.CommandText = step.Sql;
            command.CommandTimeout = db.Database.GetCommandTimeout() ?? command.CommandTimeout;
            await command.ExecuteNonQueryAsync(ct);
        }
        catch (Exception ex)
        {
            await db.Database.CloseConnectionAsync();
            var stopped = ct.IsCancellationRequested;
            var reason = stopped ? "stopped while it ran: the process was asked to stop, and the statement was cancelled" : describe(ex);
            var recorded = false;
            try
            {
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await RecordFailureAsync(db, step, reason, limit.Token);
                recorded = true;
            }
            catch (Exception)
            {
                // Unrecorded, the step is due again at the next start.
            }
            if (stopped)
                throw;
            return new PostMigrationStepFailure(ex, reason, recorded);
        }
        try
        {
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "PostMigrationSteps" ("Name", "CompletedAt", "Attempts", "LastAttemptAt", "LastFailure")
                VALUES ({step.Name}, now(), 1, now(), NULL)
                ON CONFLICT ("Name") DO UPDATE SET "CompletedAt" = now(), "Attempts" = "PostMigrationSteps"."Attempts" + 1,
                    "LastAttemptAt" = now(), "LastFailure" = NULL
                """, ct);
        }
        finally
        {
            await db.Database.CloseConnectionAsync();
        }
        return null;
    }

    /// <summary>Records a run of <paramref name="step"/> that did not complete, with <paramref name="reason"/>.</summary>
    private static async Task RecordFailureAsync(DbContext db, PostMigrationStep step, string reason, CancellationToken ct)
    {
        var text = reason.Length > 1000 ? reason[..1000] : reason;
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO "PostMigrationSteps" ("Name", "CompletedAt", "Attempts", "LastAttemptAt", "LastFailure")
            VALUES ({step.Name}, NULL, 1, now(), {text})
            ON CONFLICT ("Name") DO UPDATE SET "Attempts" = "PostMigrationSteps"."Attempts" + 1,
                "LastAttemptAt" = now(), "LastFailure" = EXCLUDED."LastFailure"
            WHERE "PostMigrationSteps"."CompletedAt" IS NULL
            """, ct);
    }
}
