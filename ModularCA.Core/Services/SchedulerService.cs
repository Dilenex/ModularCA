using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;

namespace ModularCA.Core.Services
{
    /// <summary>
    /// Background service that drives the scheduler poll loop. The scheduler is always-on:
    /// every replica runs this loop with a fixed 30-second poll, and the database-backed
    /// leader-election lease decides which replica actually dispatches jobs. Each poll cycle:
    /// <list type="number">
    /// <item><description>Takes or refreshes the MySQL-backed <c>SchedulerLease</c> leader-election lease.</description></item>
    /// <item><description>Skips the cycle when another instance holds the lease, or when the database has no CAs (post-reset / setup mode).</description></item>
    /// <item><description>Resolves every <see cref="ISchedulerJob"/> from a fresh DI scope and invokes its <see cref="ISchedulerJob.TickAsync"/>.</description></item>
    /// </list>
    /// <para>
    /// Past-due math, cron evaluation, per-row fan-out, and state persistence live on each
    /// job's base class (<c>SingletonCronJob</c> / <c>PerRowScheduledJob</c>) routed through
    /// <c>SchedulerJobRunner</c>. The dispatch loop in this class is now a thin
    /// enumerate-and-tick — adding a new job is a DI registration only, no edit to
    /// <c>PollCycleAsync</c> required.
    /// </para>
    /// <para>
    /// <c>ExecuteAsync</c> is already serial — there is no intra-process overlap. The real
    /// concurrency concern (multiple replicas pointed at the same MySQL database) is handled
    /// by the lease.
    /// </para>
    /// </summary>
    public class SchedulerService : BackgroundService
    {
        /// <summary>Unique ID for this scheduler instance (one GUID per process).</summary>
        public static readonly string InstanceId = Guid.NewGuid().ToString("N");

        /// <summary>The lease name every install has used; a process passes another when its job set is not the control plane's.</summary>
        public const string DefaultLeaseName = "scheduler";

        /// <summary>The actor every scheduled job writes its audit records under.</summary>
        public const string AuditActor = "scheduler";

        private readonly string _leaseName;

        private readonly IServiceProvider _serviceProvider;
        private readonly ILogger<SchedulerService> _logger;
        private readonly ModularCA.Shared.Models.Config.SystemConfig _config;
        private readonly TimeProvider _timeProvider;
        private readonly TimeSpan _pollInterval;

        private readonly ModularCA.Shared.Modes.IInstanceModeGate? _modeGate;
        private readonly Func<Type, ModularCA.Shared.Modes.ModeOperation>? _modeOperationOf;
        // The mode whose held jobs were last logged, so a hold is logged once per mode and not on every poll.
        private ModularCA.Shared.Modes.InstanceMode? _modeHoldLogged;

        // Why no job may run in this process right now (a restore beside or under it), or null.
        private readonly Func<string?>? _heldBecause;
        // The reason last logged, so a hold is logged once and not on every poll.
        private string? _heldBecauseLogged;
        // A ticket for one cycle, or null when no work may start (a restore started here).
        private readonly Func<IDisposable?>? _enterWork;

        private bool _firstRun = true;

        /// <summary>
        /// How long after the scheduler starts the jobs that need the signer are held for a
        /// signer that has not answered yet. A separate signer normally listens a few seconds
        /// after the node starts; one that is still silent after this long is an outage, and the
        /// jobs run and report it as they always have.
        /// </summary>
        public static readonly TimeSpan SignerStartGrace = TimeSpan.FromMinutes(5);

        /// <summary>How soon the scheduler looks again while it holds jobs for the signer's first answer.</summary>
        private static readonly TimeSpan HeldPollInterval = TimeSpan.FromSeconds(5);

        // True once the signer has answered a health call in this process, or the grace ran out:
        // from then on no job is held, whatever the signer does.
        private bool _signerHoldOver;
        private bool _holdAnnounced;
        private bool _holdingNow;
        private DateTimeOffset? _startedAt;

        // Cached list of concrete ISchedulerJob types, captured once on first poll cycle.
        // Each tick resolves each type in its own DI scope so jobs don't share a
        // ModularCADbContext (or any other scoped service) across the same poll cycle —
        // eliminates change-tracker leaks and SetCommandTimeout cross-contamination.
        private List<Type>? _jobTypes;

        /// <summary>
        /// Constructs the scheduler. The poll interval is hardcoded to 30 seconds —
        /// runs are gated by the leader-election lease, so a fixed cadence keeps
        /// scheduling deterministic across the fleet. <paramref name="timeProvider"/>
        /// is optional and defaults to <see cref="TimeProvider.System"/> so production
        /// code does not need to wire an explicit registration; tests may inject a fake.
        /// <paramref name="leaseName"/> names the lease this instance contends for; the default
        /// is the one every install has used, and a process whose job set is not the control
        /// plane's passes its own so the two sets do not starve each other.
        /// <paramref name="modeGate"/> and <paramref name="modeOperationOf"/> are the instance's
        /// mode and the class of each job type: before each job the scheduler asks whether the
        /// mode allows its class, and holds the job when it does not. With either null no job is
        /// ever held for the mode.
        /// <paramref name="heldBecause"/> answers why no job at all may run in this process right
        /// now, or null when jobs may run: the node passes the state of its restore lock, so
        /// nothing scheduled runs while a restore replaces the database, or after one has until
        /// the process is restarted. Held jobs are not marked as run.
        /// <paramref name="enterWork"/> takes a ticket for one poll cycle, held until the cycle
        /// ends, or returns null when no work may start: the node passes its restore gate, so a
        /// restore started from its console waits for a running cycle and no cycle starts under it.
        /// </summary>
        public SchedulerService(
            IServiceProvider serviceProvider,
            ILogger<SchedulerService> logger,
            ModularCA.Shared.Models.Config.SystemConfig config,
            TimeProvider? timeProvider = null,
            string? leaseName = null,
            ModularCA.Shared.Modes.IInstanceModeGate? modeGate = null,
            Func<Type, ModularCA.Shared.Modes.ModeOperation>? modeOperationOf = null,
            Func<string?>? heldBecause = null,
            Func<IDisposable?>? enterWork = null)
        {
            _heldBecause = heldBecause;
            _enterWork = enterWork;
            _modeGate = modeGate;
            _modeOperationOf = modeOperationOf;
            _serviceProvider = serviceProvider;
            _logger = logger;
            _config = config;
            _timeProvider = timeProvider ?? TimeProvider.System;
            _pollInterval = TimeSpan.FromSeconds(30);
            _leaseName = string.IsNullOrWhiteSpace(leaseName) ? DefaultLeaseName : leaseName;
        }

        /// <summary>
        /// Main polling loop. Each iteration: lease acquire → CA-exists check →
        /// enumerate <see cref="ISchedulerJob"/> implementations and call
        /// <see cref="ISchedulerJob.TickAsync"/>, except that the jobs that need the signer wait
        /// for its first answer after a start (<see cref="HoldSignerJobsAsync"/>). The scheduler is always running on every
        /// replica; the leader-election lease decides which replica actually executes jobs.
        /// <c>ExecuteAsync</c> is serial — multi-instance concurrency is owned by the lease.
        /// </summary>
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            _logger.LogInformation(
                "SchedulerService started. InstanceId={InstanceId} PollInterval={PollInterval}",
                InstanceId, _pollInterval);

            // Log the missed-run policy on startup. Each job's base class applies it on every
            // tick, from its SchedulerJobStates row.
            _logger.LogInformation(
                "SchedulerService: missed-run policy = {Policy}. InstanceId={InstanceId}",
                _config.Scheduler.MissedRunPolicy, InstanceId);

            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await PollCycleAsync(stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "SchedulerService main loop error");
                }

                try
                {
                    // While jobs wait for the signer's first answer, look again soon, so they run
                    // when it answers and not up to a poll interval later.
                    await Task.Delay(_holdingNow ? HeldPollInterval : _pollInterval, _timeProvider, stoppingToken);
                }
                catch (OperationCanceledException) { break; }
            }

            _logger.LogInformation("SchedulerService stopped. InstanceId={InstanceId}", InstanceId);
        }

        /// <summary>
        /// One poll cycle: acquire/refresh the lease, check CA presence, then enumerate every
        /// registered <see cref="ISchedulerJob"/> and call its <see cref="ISchedulerJob.TickAsync"/>.
        /// <para>
        /// Each job owns its own past-due gate, cron evaluation, per-row fan-out, audit, and
        /// state persistence via its base class (<c>SingletonCronJob</c> /
        /// <c>PerRowScheduledJob</c>) routed through <c>SchedulerJobRunner</c>. A throwing tick
        /// is logged and skipped — siblings still run in the same cycle.
        /// </para>
        /// </summary>
        private async Task PollCycleAsync(CancellationToken stoppingToken)
        {
            // A restore beside or under this process: nothing scheduled runs, and nothing is
            // read or written for the lease either.
            if (_heldBecause?.Invoke() is { } held)
            {
                if (_heldBecauseLogged != held)
                {
                    _heldBecauseLogged = held;
                    // A warning here: the restore lock itself logs an error when the cause is one.
                    _logger.LogWarning("SchedulerService: holding every scheduled job. {Reason}", held);
                }
                return;
            }
            // The cycle holds a ticket to its end; a restore that closed the gate since the look
            // above holds the cycle the same way, and the next poll says so.
            using var work = _enterWork?.Invoke();
            if (_enterWork != null && work == null)
                return;
            if (_heldBecauseLogged != null)
            {
                _heldBecauseLogged = null;
                _logger.LogInformation("SchedulerService: scheduled jobs are no longer held.");
            }

            // Short-lived scope used only for lease acquisition and table-existence checks.
            // Each job below owns its own scope inside its TickAsync via SchedulerJobRunner.
            await using var leaseScope = _serviceProvider.CreateAsyncScope();
            var db = leaseScope.ServiceProvider.GetRequiredService<ModularCADbContext>();

            // Skip all jobs if the system has no CAs (post-reset / pre-setup state).
            // Use raw SQL to check table existence first — avoids EF Core logging
            // noisy errors when the table doesn't exist yet during setup mode.
            bool hasCas = false;
            var conn = db.Database.GetDbConnection();
            try
            {
                if (conn.State != System.Data.ConnectionState.Open)
                    await conn.OpenAsync(stoppingToken);
                using (var cmd = conn.CreateCommand())
                {
                    // to_regclass resolves a name the way the server itself does, through the
                    // current search_path, and returns null rather than raising when there is
                    // nothing there. The previous form asked MySQL's information_schema: it
                    // filtered on TABLE_SCHEMA = DATABASE(), where DATABASE() is a MySQL function
                    // PostgreSQL does not have and TABLE_SCHEMA means a schema rather than a
                    // database. It threw on every poll — once every thirty seconds, forever —
                    // which stopped the scheduler main loop before any job ran.
                    cmd.CommandText = "SELECT COUNT(*) FROM pg_class c "
                        + "WHERE c.oid = to_regclass('\"CertificateAuthorities\"')";
                    var result = await cmd.ExecuteScalarAsync(stoppingToken);
                    if (Convert.ToInt64(result) > 0)
                        hasCas = await db.CertificateAuthorities.AnyAsync(stoppingToken);
                }
            }
            finally
            {
                if (conn.State == System.Data.ConnectionState.Open)
                    await conn.CloseAsync();
            }

            if (!hasCas)
            {
                if (_firstRun)
                {
                    _logger.LogInformation("SchedulerService: no CAs found — waiting for setup to complete.");
                    _firstRun = false;
                }
                return;
            }

            // Leader-election lease. Non-leaders skip this cycle.
            var leaseHeld = await TryAcquireLeaseAsync(db, stoppingToken);
            if (!leaseHeld)
            {
                _logger.LogDebug(
                    "SchedulerService: lease held by another instance. Skipping poll cycle. " +
                    "InstanceId={InstanceId}", InstanceId);
                return;
            }

            if (_firstRun)
            {
                _logger.LogInformation(
                    "SchedulerService: first poll cycle as lease holder. InstanceId={InstanceId}",
                    InstanceId);
                _firstRun = false;
            }

            // Resolve every registered ISchedulerJob in ITS OWN scope so jobs don't share
            // a ModularCADbContext across the same tick. The first cycle uses a probe scope
            // to capture concrete job types; subsequent cycles iterate the cached type list
            // and create one scope per job. Adding a new job is still a DI registration only.
            if (_jobTypes == null)
            {
                await using var probeScope = _serviceProvider.CreateAsyncScope();
                _jobTypes = probeScope.ServiceProvider.GetServices<ISchedulerJob>()
                    .Select(j => j.GetType())
                    .ToList();
            }

            var holdSignerJobs = await HoldSignerJobsAsync(leaseScope.ServiceProvider, stoppingToken);

            var heldForMode = HeldForMode(_jobTypes);

            foreach (var jobType in _jobTypes)
            {
                if (stoppingToken.IsCancellationRequested) break;
                // A hold that began during the cycle (a restore waits for it): no further job.
                if (_heldBecause?.Invoke() != null) break;

                if (holdSignerJobs && typeof(ISignerDependentJob).IsAssignableFrom(jobType))
                    continue;

                // Held jobs are not marked as run: once the mode allows them, the missed-run policy treats the hold as downtime.
                if (heldForMode.Contains(jobType))
                    continue;

                await using var perJobScope = _serviceProvider.CreateAsyncScope();
                ISchedulerJob job;
                try
                {
                    job = (ISchedulerJob)perJobScope.ServiceProvider.GetRequiredService(jobType);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex,
                        "SchedulerService: failed to resolve job type {JobType}; skipping this tick",
                        jobType.Name);
                    continue;
                }

                try
                {
                    await job.TickAsync(stoppingToken);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex,
                        "SchedulerService: ISchedulerJob '{JobName}' tick threw outside its runner; continuing with remaining jobs",
                        job.Name);
                }
            }
        }

        /// <summary>
        /// The jobs the instance's mode holds this cycle: those whose class the mode does not
        /// allow. Empty while the instance is full, and always when no gate was given. The set
        /// is logged once each time the mode changes.
        /// </summary>
        private HashSet<Type> HeldForMode(IReadOnlyList<Type> jobTypes)
        {
            var held = new HashSet<Type>();
            if (_modeGate == null || _modeOperationOf == null)
                return held;
            var mode = _modeGate.Current.Mode;
            foreach (var type in jobTypes)
            {
                if (!ModularCA.Shared.Modes.InstanceModeGate.Allows(mode, _modeOperationOf(type)))
                    held.Add(type);
            }
            if (_modeHoldLogged != mode)
            {
                _modeHoldLogged = mode;
                if (held.Count > 0)
                    _logger.LogWarning(
                        "SchedulerService: the instance is in {Mode}; holding the jobs it does not allow ({Jobs}) until the mode changes",
                        ModularCA.Shared.Modes.InstanceModeGate.DisplayName(mode), string.Join(", ", held.Select(t => t.Name)));
                else
                    _logger.LogInformation("SchedulerService: the instance is in {Mode}; no job is held for it",
                        ModularCA.Shared.Modes.InstanceModeGate.DisplayName(mode));
            }
            return held;
        }

        /// <summary>
        /// Whether the jobs that need the signer (<see cref="ISignerDependentJob"/>) are held this
        /// cycle: only between the scheduler's start and the signer's first answer, and for at
        /// most <see cref="SignerStartGrace"/>. With a separate signer the node is up a few
        /// seconds before the signer listens, and a CRL generation or a renewal run in that
        /// window failed with "the signer is unreachable" on every ordinary start. Held jobs are
        /// not marked as run, so they run in the first cycle after the signer answers.
        /// <para>
        /// The hold ends for good at the first answer. A signer that goes away later is a fault,
        /// and the jobs run and log it as an error as before; so does one that never answers
        /// within the grace. With the signer in process the first health call answers at once
        /// and nothing is ever held. No signing service registered (a process that does not
        /// sign) means nothing to wait for.
        /// </para>
        /// </summary>
        private async Task<bool> HoldSignerJobsAsync(IServiceProvider services, CancellationToken stoppingToken)
        {
            if (_signerHoldOver)
                return false;
            var held = _jobTypes!.Where(t => typeof(ISignerDependentJob).IsAssignableFrom(t)).Select(t => t.Name).ToList();
            var signer = services.GetService<ModularCA.Shared.Signing.ISigningService>();
            if (held.Count == 0 || signer == null)
                return EndSignerHold(null);

            _startedAt ??= _timeProvider.GetUtcNow();
            ModularCA.Shared.Signing.SignerHealth health;
            try
            {
                health = await signer.HealthAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                // A health call that throws is not "has not answered yet": do not hide it behind the hold.
                _logger.LogWarning(ex, "SchedulerService: the signer's health could not be read; running every job");
                return EndSignerHold(null);
            }

            if (!string.Equals(health.Backend, ModularCA.Shared.Signing.SignerHealth.UnreachableBackend, StringComparison.Ordinal))
                return EndSignerHold(_holdAnnounced ? "The signer answered; running the jobs that were waiting for it" : null);

            var waited = _timeProvider.GetUtcNow() - _startedAt.Value;
            if (waited >= SignerStartGrace)
            {
                _logger.LogWarning(
                    "SchedulerService: the signer has not answered in the {Grace} since the scheduler started. "
                    + "Its jobs ({Jobs}) run from now on and will fail until it does",
                    SignerStartGrace, string.Join(", ", held));
                return EndSignerHold(null);
            }

            if (!_holdAnnounced)
            {
                _logger.LogInformation(
                    "SchedulerService: the signer has not answered yet; holding the jobs that need it ({Jobs}) until it does, for at most {Grace}",
                    string.Join(", ", held), SignerStartGrace);
                _holdAnnounced = true;
            }
            _holdingNow = true;
            return true;
        }

        /// <summary>Ends the hold for the life of the process, logging <paramref name="message"/> when there is one. Always false.</summary>
        private bool EndSignerHold(string? message)
        {
            if (message != null)
                _logger.LogInformation("SchedulerService: {Message}", message);
            _signerHoldOver = true;
            _holdingNow = false;
            return false;
        }

        /// <summary>
        /// Atomic lease acquire/refresh. Preferred over MySQL <c>GET_LOCK</c> because it
        /// survives connection drops and is observable via a simple SELECT.
        /// </summary>
        private async Task<bool> TryAcquireLeaseAsync(ModularCADbContext db, CancellationToken cancellationToken)
        {
            var now = _timeProvider.GetUtcNow().UtcDateTime;
            var expires = now.AddSeconds(Math.Max(15, _config.Scheduler.LeaseTtlSeconds));

            try
            {
                // Ensure the lease row exists. INSERT IGNORE on the PK — if two instances
                // race, one succeeds, the other is ignored.
                var seed = await db.SchedulerLeases.FirstOrDefaultAsync(l => l.Name == _leaseName, cancellationToken);
                if (seed == null)
                {
                    try
                    {
                        db.SchedulerLeases.Add(new SchedulerLeaseEntity
                        {
                            Name = _leaseName,
                            OwnerInstanceId = InstanceId,
                            AcquiredAtUtc = now,
                            ExpiresAtUtc = expires
                        });
                        await db.SaveChangesAsync(cancellationToken);
                        _logger.LogInformation(
                            "SchedulerService: created and acquired lease {Lease} for instance {InstanceId}",
                            _leaseName, InstanceId);
                        return true;
                    }
                    catch (DbUpdateException)
                    {
                        // Another instance won the race. Fall through to the normal update path.
                        db.ChangeTracker.Clear();
                    }
                }

                // Atomic "take or refresh": rows-affected = 1 only when we already hold
                // the lease or it's expired. Uses ExecuteUpdateAsync so no row loading.
                var rows = await db.SchedulerLeases
                    .Where(l => l.Name == _leaseName
                                && (l.ExpiresAtUtc < now || l.OwnerInstanceId == InstanceId))
                    .ExecuteUpdateAsync(
                        setters => setters
                            .SetProperty(l => l.OwnerInstanceId, InstanceId)
                            .SetProperty(l => l.AcquiredAtUtc, now)
                            .SetProperty(l => l.ExpiresAtUtc, expires),
                        cancellationToken);

                if (rows < 1)
                    return false;

                // Owner verification read-back: under significant clock skew between replicas,
                // two instances could each compute their local 'now' such that both pass the
                // ExpiresAtUtc < now predicate against snapshots they each just wrote. The
                // last writer wins at the row level; this read confirms WE are that winner
                // before we proceed to dispatch jobs as the leader.
                var owner = await db.SchedulerLeases.AsNoTracking()
                    .Where(l => l.Name == _leaseName)
                    .Select(l => l.OwnerInstanceId)
                    .FirstOrDefaultAsync(cancellationToken);
                return owner == InstanceId;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex,
                    "SchedulerService: lease acquire failed. Treating as non-leader to be safe. InstanceId={InstanceId}",
                    InstanceId);
                return false;
            }
        }
    }
}
