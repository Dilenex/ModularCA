using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The decisions of the maintenance that follows a migration (<see cref="PostMigrationSteps"/>)
/// that need no server: when a step runs, which snapshot holders defer it, what the start and
/// <c>--upgrade-check</c> say, and how a stop reaches the work. The runs themselves are in the
/// PostgreSQL harness (<c>PostgresUpgradeHarnessTests.RemoveBootstrapCaKeyCopies</c>).
/// </summary>
public sealed class PostMigrationStepsTests
{
    private static readonly PostMigrationStep Step = PostMigrationSteps.All.Single(s => s.Name == PostMigrationSteps.CompactCertificates);
    private static readonly DateTime At = new(2026, 12, 7, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void A_step_runs_once_by_itself_and_after_a_failed_run_only_when_the_operator_asks()
    {
        var failed = new PostMigrationStepRecord(null, 1, At, "lock timeout");

        Assert.Equal(PostMigrationStepAction.Run, PostMigrationSteps.Decide(null, operatorAsked: false));
        Assert.Equal(PostMigrationStepAction.Run, PostMigrationSteps.Decide(new PostMigrationStepRecord(null, 0, null, null), operatorAsked: false));
        Assert.Equal(PostMigrationStepAction.LeaveForOperator, PostMigrationSteps.Decide(failed, operatorAsked: false));
        Assert.Equal(PostMigrationStepAction.Run, PostMigrationSteps.Decide(failed, operatorAsked: true));
        Assert.True(new PostMigrationStepRecord(At, 1, At, null).Completed);
        Assert.False(new PostMigrationStepRecord(At, 1, At, null).Failed);
    }

    /// <summary>
    /// A holder defers the step when its oldest transaction id or snapshot is at least as old as
    /// the migration's transaction, ages being counted back from one reference; a younger one
    /// cannot see the cleared rows as alive and does not.
    /// </summary>
    [Fact]
    public void Only_holders_at_least_as_old_as_the_migration_defer_the_step()
    {
        (string, int?)[] holders =
        [
            ("client backend", 150), ("client backend", 120), ("walsender", 100), ("client backend", 99),
            ("replication slot", 20), ("prepared transaction", null),
        ];

        Assert.Equal(
            ["a database session (2)", "a standby with hot_standby_feedback, through its walsender (1)"],
            PostMigrationSteps.OlderHolders(100, holders));
        Assert.Empty(PostMigrationSteps.OlderHolders(200, holders));
        Assert.Empty(PostMigrationSteps.OlderHolders(-5, holders));
        Assert.Equal(
            ["a database session (3)", "a replication slot (1)", "a standby with hot_standby_feedback, through its walsender (1)"],
            PostMigrationSteps.OlderHolders(null, holders));
    }

    [Fact]
    public void The_start_names_an_outstanding_step_its_runs_its_last_failure_and_the_flag()
    {
        var warning = PostMigrationSteps.OutstandingWarning(Step, new PostMigrationStepRecord(null, 2, At, "statement timeout"));

        Assert.Contains(PostMigrationSteps.CompactCertificates, warning, StringComparison.Ordinal);
        Assert.Contains("2 run(s), the last at 2026-12-07 10:00:00 UTC (statement timeout)", warning, StringComparison.Ordinal);
        Assert.Contains("ModularCA.API --run-maintenance", warning, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "of unknown size")]
    [InlineData(8192L, "8 KiB")]
    [InlineData(5L * 1024 * 1024, "5 MiB")]
    [InlineData(3L * 1024 * 1024 * 1024 / 2, "1.5 GiB")]
    public void Sizes_read_in_binary_units(long? bytes, string expected) =>
        Assert.Equal(expected, PostMigrationSteps.SizeText(bytes));

    /// <summary>
    /// <c>--upgrade-check</c> says nothing of a step that completed or whose table is empty; of a
    /// pending one it says the first start rewrites the table under an exclusive lock, and its
    /// size; of a failed one, that it is left to <c>--run-maintenance</c>.
    /// </summary>
    [Fact]
    public void The_upgrade_check_notes_a_pending_or_failed_step_with_its_size_and_lock()
    {
        Assert.Null(PostMigrationSteps.UpgradeNote(Step, new PostMigrationStepRecord(At, 1, At, null), 1 << 20, tableHasRows: true));
        Assert.Null(PostMigrationSteps.UpgradeNote(Step, null, 8192, tableHasRows: false));

        var pending = PostMigrationSteps.UpgradeNote(Step, null, 2L * 1024 * 1024 * 1024, tableHasRows: true)!;
        Assert.Contains("first start", pending, StringComparison.Ordinal);
        Assert.Contains("exclusive lock on Certificates", pending, StringComparison.Ordinal);
        Assert.Contains("Certificates is 2 GiB", pending, StringComparison.Ordinal);
        Assert.Contains("free disk space", pending, StringComparison.Ordinal);

        var failed = PostMigrationSteps.UpgradeNote(Step, new PostMigrationStepRecord(null, 1, At, "disk full"), 1 << 20, tableHasRows: true)!;
        Assert.Contains("outstanding", failed, StringComparison.Ordinal);
        Assert.Contains("(disk full)", failed, StringComparison.Ordinal);
        Assert.Contains("--run-maintenance", failed, StringComparison.Ordinal);
    }

    /// <summary>
    /// The record is read as JSON because the table's columns differ between builds: a row of the
    /// first shape (name and completion only) is a completed step, one of the current shape
    /// without completion a failed one.
    /// </summary>
    [Fact]
    public void A_record_reads_from_either_shape_of_the_table()
    {
        var old = SchemaStartupApi.RecordFromJson("""{"Name": "CompactCertificatesAfterCaKeyCopyRemoval", "CompletedAt": "2026-12-06T18:30:22.5+00:00"}""");
        Assert.True(old.Completed);
        Assert.Equal(0, old.Attempts);

        var failed = SchemaStartupApi.RecordFromJson(
            """{"Name": "x", "CompletedAt": null, "Attempts": 3, "LastAttemptAt": "2026-12-07T11:00:00+01:00", "LastFailure": "lock timeout"}""");
        Assert.True(failed.Failed);
        Assert.Equal(3, failed.Attempts);
        Assert.Equal(At, failed.LastAttemptAt);
        Assert.Equal("lock timeout", failed.LastFailure);
    }

    /// <summary>
    /// The record table may hold a step that was tried and did not complete: completion is
    /// nullable, and the attempts, the last run and its failure are kept.
    /// </summary>
    [Fact]
    public void The_model_records_failed_runs()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var entity = db.Model.FindEntityType(typeof(PostMigrationStepEntity))!;

        Assert.True(entity.FindProperty(nameof(PostMigrationStepEntity.CompletedAt))!.IsNullable);
        Assert.False(entity.FindProperty(nameof(PostMigrationStepEntity.Attempts))!.IsNullable);
        Assert.Equal(1000, entity.FindProperty(nameof(PostMigrationStepEntity.LastFailure))!.GetMaxLength());
        Assert.Contains(db.Database.GetMigrations(), m => m.EndsWith("_PostMigrationStepAttempts", StringComparison.Ordinal));
    }

    /// <summary>
    /// A history read that fails after a migration committed is reported as such: the next
    /// migration did not run, the committed ones are listed, and the database counts as changed.
    /// </summary>
    [Fact]
    public void A_history_read_that_fails_between_migrations_says_the_next_one_did_not_run()
    {
        var failure = new MigrationFailure("m2", new InvalidOperationException("connection lost"), ["m1"], false) { Started = false };

        var message = SchemaVersionGate.MigrationFailedMessage("application", failure);

        Assert.True(failure.MayHaveChangedDatabase);
        Assert.Contains("before migration m2, which did not run", message, StringComparison.Ordinal);
        Assert.Contains("Committed in this run: m1.", message, StringComparison.Ordinal);
        Assert.DoesNotContain("rolled back", message, StringComparison.Ordinal);
    }

    /// <summary>
    /// The first SIGTERM or Ctrl+C during the schema step cancels it and keeps the process, so the
    /// running statement is cancelled on the server; a second is left to the runtime.
    /// </summary>
    [Fact]
    public void The_first_stop_signal_cancels_the_work_and_a_second_is_left_to_the_runtime()
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Startup.StopSignal");
        using var signal = (IDisposable)type.GetMethod("Listen", BindingFlags.Public | BindingFlags.Static)!.Invoke(null, null)!;
        var token = (CancellationToken)type.GetProperty("Token")!.GetValue(signal)!;
        var handle = type.GetMethod("Handle", BindingFlags.NonPublic | BindingFlags.Instance)!;

        var first = new PosixSignalContext(PosixSignal.SIGTERM);
        handle.Invoke(signal, [first]);
        var second = new PosixSignalContext(PosixSignal.SIGINT);
        handle.Invoke(signal, [second]);

        Assert.True(token.IsCancellationRequested);
        Assert.True(first.Cancel);
        Assert.False(second.Cancel);
    }
}
