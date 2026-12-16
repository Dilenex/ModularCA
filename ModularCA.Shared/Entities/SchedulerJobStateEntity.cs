using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// Persistent per-job scheduler state. Survives restarts
/// so cron history is not lost, records the last/next run time, the last outcome,
/// and a consecutive-failure counter used by the alert-escalation path.
/// </summary>
[Table("SchedulerJobStates")]
public class SchedulerJobStateEntity
{
    /// <summary>
    /// Logical job name (e.g. <c>"AutoRenewal"</c>, <c>"BackupVerification"</c>).
    /// Matches the dispatch name used by <c>SchedulerService.RunJobAsync</c>.
    /// </summary>
    [Key]
    [MaxLength(100)]
    public string JobName { get; set; } = string.Empty;

    /// <summary>
    /// UTC time the most recent successful, failed or timed-out run started. A run cancelled by
    /// shutdown is not recorded. Rows written by earlier versions may hold the scheduled occurrence
    /// that run covered instead.
    /// </summary>
    public DateTime? LastRunUtc { get; set; }

    /// <summary>
    /// For a job with one cron schedule, the first occurrence it still owes, on the cron grid:
    /// the next occurrence after its last run, or an older one while it catches up after
    /// downtime under <c>RunAll</c> or waits under <c>SkipMissed</c>. Per-row jobs leave it null;
    /// their next run lives on the row.
    /// </summary>
    public DateTime? NextRunUtc { get; set; }

    /// <summary>One of <c>success</c>, <c>failed</c>, <c>cancelled</c>, <c>skipped</c>.</summary>
    [MaxLength(32)]
    public string? LastResult { get; set; }

    /// <summary>Truncated error message on failure, null on success.</summary>
    [MaxLength(2048)]
    public string? LastError { get; set; }

    /// <summary>Wall-clock duration of the most recent run in milliseconds.</summary>
    public long? LastDurationMs { get; set; }

    /// <summary>
    /// Number of consecutive failed runs. Reset to 0 on success. Used by the alert path
    /// to escalate <c>Warning -&gt; Critical</c> after <c>ConsecutiveFailureThreshold</c>.
    /// </summary>
    public int ConsecutiveFailureCount { get; set; }
}
