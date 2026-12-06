using Microsoft.EntityFrameworkCore;

namespace ModularCA.Database;

/// <summary>
/// A statement the control role runs once after <paramref name="AfterMigration"/> is applied,
/// outside a transaction.
/// </summary>
/// <param name="Name">The fixed name its completion is recorded under.</param>
/// <param name="AfterMigration">The migration id that makes the step due.</param>
/// <param name="Sql">The single statement to run.</param>
/// <param name="Doing">What the step does, for the start's progress line, as "Rewriting ...".</param>
public sealed record PostMigrationStep(string Name, string AfterMigration, string Sql, string Doing);

/// <summary>
/// Maintenance that follows a migration and cannot be part of one, because it must run outside
/// a transaction (<c>VACUUM</c>). Each step runs once for an instance: its completion is a row
/// in <c>PostMigrationSteps</c>, written after the statement returns, so a step that failed or
/// was interrupted is due again at the next start. Every step must be safe to run twice.
/// </summary>
public static class PostMigrationSteps
{
    /// <summary>The name of the step that rewrites <c>Certificates</c> after the CA key copies were cleared.</summary>
    public const string CompactCertificates = "CompactCertificatesAfterCaKeyCopyRemoval";

    /// <summary>Every step this build knows, in the order they run.</summary>
    public static readonly IReadOnlyList<PostMigrationStep> All =
    [
        new(CompactCertificates,
            "20261129200115_RemoveBootstrapCaKeyCopies",
            "VACUUM (FULL) \"Certificates\";",
            "Rewriting the Certificates table once (VACUUM FULL), so the CA key copies an earlier migration cleared "
            + "leave its files. The table is locked until this ends"),
    ];

    /// <summary>
    /// The steps that are due: their migration is among <paramref name="applied"/> and no row
    /// records them.
    /// </summary>
    public static async Task<IReadOnlyList<PostMigrationStep>> PendingAsync(
        DbContext db, IReadOnlyCollection<string> applied, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(applied);
        var due = All.Where(s => applied.Contains(s.AfterMigration)).ToList();
        if (due.Count == 0)
            return due;
        var done = await db.Database.SqlQueryRaw<string>("SELECT \"Name\" AS \"Value\" FROM \"PostMigrationSteps\"").ToListAsync(ct);
        return due.Where(s => !done.Contains(s.Name, StringComparer.Ordinal)).ToList();
    }

    /// <summary>
    /// Runs <paramref name="step"/>'s statement alone on <paramref name="db"/>'s connection, with
    /// no transaction, then records it. Throws what the statement throws, and records nothing.
    /// </summary>
    public static async Task RunAsync(DbContext db, PostMigrationStep step, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(step);
        await db.Database.OpenConnectionAsync(ct);
        try
        {
            await using (var command = db.Database.GetDbConnection().CreateCommand())
            {
                command.CommandText = step.Sql;
                command.CommandTimeout = db.Database.GetCommandTimeout() ?? command.CommandTimeout;
                await command.ExecuteNonQueryAsync(ct);
            }
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"INSERT INTO \"PostMigrationSteps\" (\"Name\", \"CompletedAt\") VALUES ({step.Name}, now()) ON CONFLICT (\"Name\") DO NOTHING",
                ct);
        }
        finally
        {
            await db.Database.CloseConnectionAsync();
        }
    }
}
