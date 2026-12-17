using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using NCrontab;

namespace ModularCA.Core.Services.SchedulerJobs;

/// <summary>
/// Base class for jobs that have a single global cron schedule (Backup, AuditRetention,
/// AutoRenewal, Compliance, CertExpiryNotification, CertExpire, AcmeCleanup,
/// LdapGroupSync, TlsRenewal). Subclasses override <see cref="CronExpression"/> and
/// <see cref="ExecuteAsync"/>; the base class decides on each tick whether an occurrence is due,
/// applies <c>Scheduler.MissedRunPolicy</c> to occurrences that passed while the job did not
/// tick, and routes execution through <see cref="SchedulerJobRunner"/> for metrics, audit and
/// state.
/// </summary>
/// <remarks>
/// <para>
/// State lives in the job's <c>SchedulerJobStates</c> row: <c>LastRunUtc</c> is when the last
/// run started, and <c>NextRunUtc</c> is the first occurrence the job still owes, always a point
/// of the cron grid. Each run moves <c>NextRunUtc</c> past what it covered, so a clock that
/// steps back after a run cannot make the job owe that occurrence again, and a late poll or a
/// long run never moves the schedule off the grid.
/// </para>
/// <para>
/// Subclasses MUST also override <see cref="Name"/> with a stable short identifier matching
/// the <c>SchedulerJobStates.JobName</c> column convention (e.g. <c>"BackupCreation"</c>).
/// </para>
/// <para>
/// When <see cref="CronExpression"/> is empty/whitespace, the job is treated as disabled and
/// <see cref="TickAsync"/> returns without writing any state. Subclasses that have a
/// <c>.Enabled</c> master toggle should short-circuit there too — return <c>string.Empty</c>
/// from <see cref="CronExpression"/> when disabled.
/// </para>
/// </remarks>
public abstract class SingletonCronJob : ISchedulerJob
{
    /// <summary>Service provider used to resolve scoped services (DbContext, audit, etc.).</summary>
    protected readonly IServiceProvider ServiceProvider;

    /// <summary>Logger scoped to the concrete job class.</summary>
    protected readonly ILogger Logger;

    /// <summary>Solution-wide config snapshot.</summary>
    protected readonly SystemConfig Config;

    private readonly SchedulerJobRunner _runner;

    /// <summary>
    /// Time provider used by the base class for cron anchor math and exposed to subclasses
    /// that need to override <see cref="TickAsync"/> with custom dispatch logic. Tests inject
    /// a fake via the constructor; subclasses MUST read this rather than <c>DateTime.UtcNow</c>
    /// to keep deterministic behavior under test fakes.
    /// </summary>
    protected readonly TimeProvider TimeProvider;

    /// <summary>
    /// Initializes the base. Concrete jobs request these via constructor injection and pass
    /// them up via <c>: base(...)</c>.
    /// </summary>
    protected SingletonCronJob(
        IServiceProvider serviceProvider,
        ILogger logger,
        SystemConfig config,
        SchedulerJobRunner runner,
        TimeProvider? timeProvider = null)
    {
        ServiceProvider = serviceProvider;
        Logger = logger;
        Config = config;
        _runner = runner;
        TimeProvider = timeProvider ?? System.TimeProvider.System;
    }

    /// <inheritdoc />
    public abstract string Name { get; }

    /// <summary>
    /// Cron expression evaluated each tick. Return empty/whitespace to disable the job
    /// without unregistering it.
    /// </summary>
    protected abstract string CronExpression { get; }

    /// <summary>
    /// Actual work performed when the cron is past due. Receives a per-job cancellation
    /// token already linked to a configured timeout.
    /// </summary>
    protected abstract Task ExecuteAsync(CancellationToken cancellationToken);

    /// <summary>
    /// How long after it fell due an occurrence still counts as seen late rather than missed
    /// under <c>SkipMissed</c>: 15 minutes beyond the scheduler lease TTL. The lease TTL plus a
    /// poll covers a handover between instances; the rest covers the 30-second poll and the
    /// longest default job timeout (10 minutes) of a job ahead in the same poll cycle.
    /// </summary>
    public static TimeSpan SkipMissedGrace(SystemConfig config)
        => TimeSpan.FromMinutes(15) + TimeSpan.FromSeconds(Math.Max(15, config.Scheduler.LeaseTtlSeconds));

    /// <summary>
    /// Runs the job when an occurrence is due, as <c>Scheduler.MissedRunPolicy</c> says:
    /// <list type="bullet">
    /// <item><description><c>RunOnce</c> (the default, and any unknown value): one run however many occurrences passed, then the next occurrence after now.</description></item>
    /// <item><description><c>SkipMissed</c>: one run only when an owed occurrence fell due within <see cref="SkipMissedGrace"/>; occurrences older than that are not run, and the job waits for the next one without writing state.</description></item>
    /// <item><description><c>RunAll</c>: one run per owed occurrence, the oldest first, one per tick.</description></item>
    /// </list>
    /// A job with no history runs at once under <c>RunOnce</c> and <c>RunAll</c>, and under
    /// <c>SkipMissed</c> at the first occurrence it sees within the grace. A job that waits for
    /// another (<see cref="WaitsForAnotherJobAsync"/>) does not run this tick and writes nothing.
    /// </summary>
    public async Task TickAsync(CancellationToken cancellationToken)
    {
        var cron = CronExpression;
        if (string.IsNullOrWhiteSpace(cron))
            return;

        CrontabSchedule? schedule;
        try
        {
            schedule = CrontabSchedule.TryParse(cron);
        }
        catch (Exception ex)
        {
            Logger.LogWarning(ex,
                "SingletonCronJob({JobName}): invalid cron '{Cron}', skipping tick", Name, cron);
            await RaiseConfigurationInvalidAsync(cron, ex.Message);
            return;
        }

        if (schedule == null)
        {
            Logger.LogWarning(
                "SingletonCronJob({JobName}): cron '{Cron}' parsed to null, skipping tick", Name, cron);
            await RaiseConfigurationInvalidAsync(cron, "CrontabSchedule.TryParse returned null");
            return;
        }

        var now = TimeProvider.GetUtcNow().UtcDateTime;
        SchedulerJobStateEntity? state;
        await using (var scope = ServiceProvider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            state = await db.SchedulerJobStates.AsNoTracking()
                .FirstOrDefaultAsync(s => s.JobName == Name, cancellationToken);
        }

        var due = DueOccurrence(schedule, state);
        if (due > now)
            return;

        var policy = Config.Scheduler.MissedRunPolicy;
        if (!OwesRunNow(schedule, state, now, Config))
        {
            Logger.LogDebug(
                "SingletonCronJob({JobName}): occurrences missed while the job did not tick are skipped; waiting for {Next:o}",
                Name, Utc(schedule.GetNextOccurrence(now)));
            return;
        }

        if (await WaitsForAnotherJobAsync(now, cancellationToken))
        {
            Logger.LogDebug("SingletonCronJob({JobName}): due, and waiting for the job it follows", Name);
            return;
        }

        var nextRun = IsPolicy(policy, "RunAll") && due is { } owed
            ? Utc(schedule.GetNextOccurrence(owed))
            : Utc(schedule.GetNextOccurrence(now));
        await _runner.RunAsync(
            Name,
            ExecuteAsync,
            cancellationToken,
            nextRunOverride: nextRun);
    }

    /// <summary>
    /// The first occurrence of <paramref name="schedule"/> the job still owes, or null when it has
    /// no history. It is the earlier of the stored <c>NextRunUtc</c> and the first occurrence after
    /// <c>LastRunUtc</c>, moved to the first point of the current grid at or after it. The second
    /// term makes a cron changed since the last run apply from that run on, and reads rows written by
    /// earlier versions, whose <c>LastRunUtc</c> held the occurrence that run covered.
    /// </summary>
    internal static DateTime? DueOccurrence(CrontabSchedule schedule, SchedulerJobStateEntity? state)
    {
        DateTime? owed = state?.NextRunUtc;
        if (state?.LastRunUtc is { } last)
        {
            var afterLast = schedule.GetNextOccurrence(last);
            if (owed == null || afterLast < owed)
                owed = afterLast;
        }
        if (owed is not { } value)
            return null;
        return value == DateTime.MinValue ? Utc(value) : Utc(schedule.GetNextOccurrence(value.AddTicks(-1)));
    }

    /// <summary>
    /// Whether a tick at <paramref name="now"/> runs a job with <paramref name="schedule"/> and
    /// <paramref name="state"/>, as <see cref="TickAsync"/> decides before any wait: an occurrence
    /// is due (or the job has no history), and <c>SkipMissed</c> does not skip it.
    /// </summary>
    internal static bool OwesRunNow(CrontabSchedule schedule, SchedulerJobStateEntity? state, DateTime now, SystemConfig config)
    {
        var due = DueOccurrence(schedule, state);
        if (due > now)
            return false;
        return !IsPolicy(config.Scheduler.MissedRunPolicy, "SkipMissed") || SeenInTime(schedule, due, now, SkipMissedGrace(config));
    }

    /// <summary>
    /// The time the next tick will run the job, for display: the owed occurrence (in the past
    /// while the job waits for a poll), or the next occurrence after <paramref name="now"/> when
    /// it has no history or <c>SkipMissed</c> skips what it owes.
    /// </summary>
    public static DateTime NextRun(CrontabSchedule schedule, SchedulerJobStateEntity? state, DateTime now, SystemConfig config)
    {
        var due = DueOccurrence(schedule, state);
        if (due is { } owed && (owed > now || !IsPolicy(config.Scheduler.MissedRunPolicy, "SkipMissed")
                                || SeenInTime(schedule, owed, now, SkipMissedGrace(config))))
            return owed;
        return Utc(schedule.GetNextOccurrence(now));
    }

    /// <summary>
    /// How long after an occurrence fell due a job may still show no new start before it counts as
    /// overdue: <see cref="SkipMissedGrace"/> (the poll, a lease handover and a job ahead in the
    /// same cycle) plus <paramref name="timeoutSeconds"/>, the job's own timeout: a run records
    /// when it started only once it ends, and it ends by then.
    /// </summary>
    public static TimeSpan OverdueGrace(SystemConfig config, int timeoutSeconds)
        => SkipMissedGrace(config) + TimeSpan.FromSeconds(Math.Max(0, timeoutSeconds));

    /// <summary>
    /// The occurrence an enabled job has missed, judged from the schedule and its last real start:
    /// the first occurrence of <paramref name="schedule"/> after <c>LastRunUtc</c>, when that fell
    /// due more than <paramref name="grace"/> before <paramref name="now"/>. Null when it is not
    /// overdue, and for a job that has never started, which nothing has fallen due to yet. Whether
    /// the job is off or held by the instance mode is the caller's to decide.
    /// </summary>
    public static DateTime? OverdueSince(CrontabSchedule schedule, SchedulerJobStateEntity? state, DateTime now, TimeSpan grace)
    {
        if (state?.LastRunUtc is not { } last)
            return null;
        var expected = Utc(schedule.GetNextOccurrence(last));
        return expected + grace < now ? expected : null;
    }

    /// <summary>
    /// Whether this job waits, this tick, for another to run first. Called when an occurrence is
    /// due and before the job runs; a job that waits writes no state and is asked again on the next
    /// poll. No job waits unless it says so.
    /// </summary>
    protected virtual Task<bool> WaitsForAnotherJobAsync(DateTime now, CancellationToken cancellationToken)
        => Task.FromResult(false);

    /// <summary>
    /// Whether an occurrence the job owes fell due within <paramref name="grace"/> before
    /// <paramref name="now"/>. Every occurrence after <c>now - grace</c> is one it owes when
    /// <paramref name="due"/> is older, so one look at the grid answers.
    /// </summary>
    private static bool SeenInTime(CrontabSchedule schedule, DateTime? due, DateTime now, TimeSpan grace)
        => due > now - grace || schedule.GetNextOccurrence(now - grace) <= now;

    /// <summary>Whether <paramref name="policy"/> names the policy <paramref name="name"/>, ignoring case.</summary>
    private static bool IsPolicy(string? policy, string name)
        => string.Equals(policy, name, StringComparison.OrdinalIgnoreCase);

    /// <summary>Marks <paramref name="value"/> as UTC, as the database columns require.</summary>
    private static DateTime Utc(DateTime value) => DateTime.SpecifyKind(value, DateTimeKind.Utc);

    /// <summary>
    /// Raises a <c>SchedulerConfigurationInvalid</c> alert when the cron expression fails to
    /// parse. Best-effort — failures here are logged and swallowed so a misconfigured cron
    /// can't break the scheduler loop.
    /// </summary>
    private async Task RaiseConfigurationInvalidAsync(string cron, string parseError)
    {
        try
        {
            await using var scope = ServiceProvider.CreateAsyncScope();
            var alerts = scope.ServiceProvider.GetService<ISecurityAlertService>();
            if (alerts != null)
            {
                await alerts.RaiseAlertAsync(
                    "SchedulerConfigurationInvalid",
                    AlertSeverity.Warning,
                    $"Scheduled job '{Name}' has invalid cron '{cron}': {parseError}",
                    new { JobName = Name, CronExpression = cron, ParseError = parseError });
            }
        }
        catch
        {
            // Alert raise failed — don't cascade.
        }
    }
}
