using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Scheduler;
using ModularCA.Shared.Utils;
using NCrontab;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Aggregator admin endpoints powering the central Schedules page. Surfaces a unified
/// view of system jobs (singleton crons), per-row schedules (CRL configurations and
/// LDAP publishers), and scheduler-wide globals — plus per-job edit, manual-run, and
/// global config writeback. Per-row CRUD lives on
/// <c>AdminCrlScheduleController</c> / <c>AdminLdapPublishersController</c> and is
/// intentionally not duplicated here.
/// </summary>
[ApiController]
[Route("api/v1/admin/scheduler")]
[Authorize(Policy = "SystemOperator")]
[NodeRole(ProcessRole.Control)]
public class AdminSchedulerController(
    SystemConfig config,
    ISchedulerJobRegistry registry,
    ModularCADbContext db,
    IServiceProvider serviceProvider,
    IAuditService audit,
    ICurrentUserService currentUser,
    ILogger<AdminSchedulerController> logger,
    TimeProvider? timeProvider = null,
    ModularCA.Shared.Modes.IInstanceModeGate? modeGate = null) : ControllerBase
{
    private readonly SystemConfig _config = config;
    private readonly ISchedulerJobRegistry _registry = registry;
    private readonly ModularCADbContext _db = db;
    private readonly IServiceProvider _serviceProvider = serviceProvider;
    private readonly IAuditService _audit = audit;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly ILogger<AdminSchedulerController> _logger = logger;
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;
    private readonly ModularCA.Shared.Modes.IInstanceModeGate _modeGate = modeGate ?? ModularCA.Shared.Modes.FullInstanceModeGate.Instance;

    private const int PollIntervalSeconds = 30;
    private static readonly HashSet<string> AllowedMissedRunPolicies =
        new(StringComparer.OrdinalIgnoreCase) { "SkipMissed", "RunOnce", "RunAll" };

    /// <summary>
    /// Returns scheduler-wide health: current lease holder, hardcoded poll interval,
    /// and the operator-tunable globals (lease TTL, missed-run policy, default job
    /// timeout, consecutive-failure alert threshold).
    /// </summary>
    [HttpGet("health")]
    [ProducesResponseType(typeof(SchedulerHealth), 200)]
    public async Task<IActionResult> GetHealth()
    {
        var lease = await _db.SchedulerLeases
            .AsNoTracking()
            .FirstOrDefaultAsync(l => l.Name == "scheduler");

        return Ok(new
        {
            leaseHolder = lease == null ? null : new
            {
                instanceId = lease.OwnerInstanceId,
                acquiredAtUtc = lease.AcquiredAtUtc,
                expiresAtUtc = lease.ExpiresAtUtc
            },
            pollIntervalSeconds = PollIntervalSeconds,
            leaseTtlSeconds = _config.Scheduler.LeaseTtlSeconds,
            missedRunPolicy = _config.Scheduler.MissedRunPolicy,
            defaultJobTimeoutSeconds = _config.Scheduler.DefaultJobTimeoutSeconds,
            consecutiveFailureAlertThreshold = _config.Scheduler.ConsecutiveFailureAlertThreshold,
        });
    }

    /// <summary>
    /// Lists the system jobs with their schedule, switch, timeout, last run and next run.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each entry has <c>name</c>, <c>cronExpression</c>, <c>enabled</c>,
    /// <c>timeoutSeconds</c>, <c>lastRunUtc</c> (when the last run started), <c>lastResult</c>,
    /// <c>lastDurationMs</c>, <c>lastError</c>, <c>consecutiveFailureCount</c>,
    /// <c>nextRunUtc</c> and <c>overdueSinceUtc</c>. <c>nextRunUtc</c> is when the scheduler next
    /// runs the job under its schedule and the missed-run policy; it lies in the past while an
    /// owed run waits for the next poll, and is null when the schedule is empty or not a cron
    /// expression.
    /// </para>
    /// <para>
    /// <c>overdueSinceUtc</c> is the scheduled run an enabled job has missed, allowing for the
    /// poll, the lease and the job's timeout; null when it is not overdue, and always null for a
    /// job that is off, held by the instance's mode, or has never started.
    /// </para>
    /// </remarks>
    /// <returns>Every system job.</returns>
    [HttpGet("jobs")]
    [ProducesResponseType(typeof(List<SchedulerJobItem>), 200)]
    public async Task<IActionResult> ListJobs()
    {
        var states = await _db.SchedulerJobStates
            .AsNoTracking()
            .ToDictionaryAsync(s => s.JobName, StringComparer.OrdinalIgnoreCase);

        var rows = new List<object>(_registry.JobNames.Count);
        var now = _timeProvider.GetUtcNow().UtcDateTime;
        var mode = _modeGate.Current.Mode;

        foreach (var name in _registry.JobNames)
        {
            var cron = _registry.GetCron(name);
            var enabled = await _registry.GetEnabledAsync(name);
            var timeout = _registry.GetTimeoutSeconds(name);
            states.TryGetValue(name, out var state);

            DateTime? nextRun = null;
            DateTime? overdueSince = null;
            if (!string.IsNullOrWhiteSpace(cron))
            {
                try
                {
                    var sched = CrontabSchedule.TryParse(cron);
                    if (sched != null)
                    {
                        nextRun = SingletonCronJob.NextRun(sched, state, now, _config);
                        if (enabled && ModularCA.Shared.Modes.InstanceModeGate.Allows(mode, SchedulerJobRoles.ModeOperationOfName(name)))
                            overdueSince = SingletonCronJob.OverdueSince(sched, state, now, SingletonCronJob.OverdueGrace(_config, timeout));
                    }
                }
                catch
                {
                    // Bad cron — surfaced via lastError when state has one; nextRun stays null.
                }
            }

            rows.Add(new
            {
                name,
                cronExpression = cron,
                enabled,
                timeoutSeconds = timeout,
                lastRunUtc = state?.LastRunUtc,
                lastResult = state?.LastResult,
                lastDurationMs = state?.LastDurationMs,
                lastError = state?.LastError,
                consecutiveFailureCount = state?.ConsecutiveFailureCount ?? 0,
                nextRunUtc = nextRun,
                overdueSinceUtc = overdueSince,
            });
        }

        return Ok(rows);
    }

    /// <summary>
    /// Updates the cron expression and/or per-job timeout for a registered system job.
    /// Cron is validated via NCrontab before persistence; an invalid expression returns
    /// 400 without mutating anything. A refused request leaves the running settings as they were:
    /// a value the settings store refuses answers 400, a save that kept meeting other changes 409,
    /// and a save that fails 500 with a <c>correlationId</c>; each puts back what the request
    /// changed. 409 when another settings save kept this node's settings for 15 seconds.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("jobs/{name}")]
    [RequireStepUp(StepUpOps.UpdateSchedulerJob, "name")]
    [ProducesResponseType(typeof(SchedulerJobUpdateResult), 200)]
    public async Task<IActionResult> UpdateJob(string name, [FromBody] UpdateSchedulerJobRequest request)
    {
        if (!_registry.IsRegistered(name))
            return NotFound(new { error = $"Unknown scheduler job '{name}'." });
        if (request == null)
            return BadRequest(new { error = "Request body is required." });

        // Validate cron BEFORE entering the persist lock — failing fast on bad input
        // doesn't burn the lock for unrelated requests.
        if (request.CronExpression != null)
        {
            if (string.IsNullOrWhiteSpace(request.CronExpression))
                return BadRequest(new { error = "cronExpression must be non-empty when provided." });

            CrontabSchedule? parsed;
            try
            {
                parsed = CrontabSchedule.TryParse(request.CronExpression);
            }
            catch (Exception ex)
            {
                return BadRequest(new { error = $"Invalid cron expression: {ex.Message}" });
            }
            if (parsed == null)
                return BadRequest(new { error = "Invalid cron expression." });
        }

        if (request.TimeoutSeconds.HasValue
            && (request.TimeoutSeconds.Value < 1 || request.TimeoutSeconds.Value > 86_400))
            return BadRequest(new { error = "timeoutSeconds must be between 1 and 86400." });

        string? beforeCron;
        int beforeTimeout;
        string? afterCron;
        int afterTimeout;

        await using (var settingsChange = await ConfigSave.BeginAsync(HttpContext, _config, _currentUser, _audit))
        {
            if (settingsChange.Busy is { } busy)
                return busy;

            beforeCron = _registry.GetCron(name);
            beforeTimeout = _registry.GetTimeoutSeconds(name);

            if (request.CronExpression != null
                && !_registry.SetCron(name, request.CronExpression))
                return BadRequest(new { error = $"Job '{name}' has no operator-tunable cron expression." });

            if (request.TimeoutSeconds.HasValue)
                _registry.SetTimeoutSeconds(name, request.TimeoutSeconds.Value);

            if (await settingsChange.SaveAsync() is { } refused)
            {
                LogRefusedSave(name);
                return refused;
            }

            afterCron = _registry.GetCron(name);
            afterTimeout = _registry.GetTimeoutSeconds(name);
        }

        await _currentUser.EnsureLoadedAsync();

        await _audit.LogAsync(
            AuditActionType.SchedulerJobUpdated,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            "SchedulerJob", name,
            new
            {
                jobName = name,
                before = new { cronExpression = beforeCron, timeoutSeconds = beforeTimeout },
                after = new { cronExpression = afterCron, timeoutSeconds = afterTimeout }
            },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new
        {
            name,
            cronExpression = afterCron,
            timeoutSeconds = afterTimeout
        });
    }

    /// <summary>
    /// Turns a system job on or off.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body is <c>{ enabled }</c>. A job's switch is the setting that governs it, so the
    /// change shows on that setting too: <c>BackupCreation</c> and <c>BackupVerification</c> the
    /// scheduled backup and its verification, <c>AuditRetention</c> audit retention,
    /// <c>AutoRenewal</c> automatic renewal, <c>Compliance</c> the compliance scan,
    /// <c>CertExpiryNotification</c> the expiry warning emails, <c>LdapGroupSync</c> LDAP group
    /// sync, and <c>CertExpire</c> the expired-certificate count
    /// (<c>CertPolicy.ExpireCheckEnabled</c>); the certificate policy itself is enforced at
    /// issuance whether that job runs or not. The jobs that always run (<c>AcmeCleanup</c>,
    /// <c>ProtocolCleanup</c>, <c>SshLoginNameSweep</c>, <c>TlsRenewal</c>) have no switch: 400.
    /// Applies from the next poll.
    /// </para>
    /// <para>
    /// 404 for an unknown job; 400 without a body. Needs a step-up token for
    /// <c>update-scheduler-job</c>, issued for this job; 503 unless the instance is in full
    /// mode. A refused request leaves the running settings as they were: a value the settings store
    /// refuses answers 400, a save that kept meeting other changes 409, and a save that fails 500
    /// with a <c>correlationId</c>; each puts back what the request changed. 409 when another
    /// settings save kept this node's settings for 15 seconds. Writes a <c>SchedulerJobUpdated</c> audit
    /// record with the value before and after. Answers <c>{ name, enabled }</c>.
    /// </para>
    /// </remarks>
    /// <param name="name">The job's name, as the list gives it.</param>
    /// <param name="request">The new state.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("jobs/{name}/enabled")]
    [RequireStepUp(StepUpOps.UpdateSchedulerJob, "name")]
    [ProducesResponseType(typeof(SchedulerJobEnabledResult), 200)]
    public async Task<IActionResult> UpdateJobEnabled(string name, [FromBody] UpdateSchedulerJobEnabledRequest request)
    {
        if (!_registry.IsRegistered(name))
            return NotFound(new { error = $"Unknown scheduler job '{name}'." });
        if (request == null)
            return BadRequest(new { error = "Request body is required." });

        bool beforeEnabled;
        bool afterEnabled;

        await using (var settingsChange = await ConfigSave.BeginAsync(HttpContext, _config, _currentUser, _audit))
        {
            if (settingsChange.Busy is { } busy)
                return busy;

            beforeEnabled = await _registry.GetEnabledAsync(name);

            if (!_registry.SetEnabled(name, request.Enabled))
                return BadRequest(new { error = $"Job '{name}' has no operator-tunable enabled toggle (continuous job)." });

            if (await settingsChange.SaveAsync() is { } refused)
            {
                LogRefusedSave(name);
                return refused;
            }

            afterEnabled = await _registry.GetEnabledAsync(name);
        }

        await _currentUser.EnsureLoadedAsync();

        await _audit.LogAsync(
            AuditActionType.SchedulerJobUpdated,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            "SchedulerJob", name,
            new
            {
                jobName = name,
                before = new { enabled = beforeEnabled },
                after = new { enabled = afterEnabled }
            },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { name, enabled = afterEnabled });
    }

    /// <summary>
    /// Manually triggers a single run of the named system job. Returns 202 Accepted —
    /// the job runs on a background task with its own DI scope and timeout. Failures
    /// surface in the regular scheduler audit/alert path.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage, AnsweredByAction = true)]
    [HttpPost("jobs/{name}/run")]
    [RequireStepUp(StepUpOps.RunSchedulerJob, "name")]
    [ProducesResponseType(typeof(SchedulerJobDispatched), 202)]
    public async Task<IActionResult> RunJob(string name)
    {
        if (!_registry.IsRegistered(name))
            return NotFound(new { error = $"Unknown scheduler job '{name}'." });

        // A manual run is of the job's own class: the scheduler would hold it in the same mode.
        if (await ModularCA.Auth.Authorization.ModeGateFilter.RequireAsync(
                HttpContext, ModularCA.API.Startup.SchedulerJobRoles.ModeOperationOfName(name), $"Running the {name} job") is { } modeRefusal)
            return modeRefusal;

        await _currentUser.EnsureLoadedAsync();

        await _audit.LogAsync(
            AuditActionType.SchedulerJobManualRun,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            "SchedulerJob", name,
            new { jobName = name, trigger = "manual" },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        try
        {
            await _registry.RunNowAsync(name, HttpContext.RequestAborted);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "AdminSchedulerController: manual run dispatch failed for '{JobName}'", name);
            return StatusCode(500, new { error = "Failed to dispatch manual run." });
        }

        return Accepted(new { name, status = "dispatched" });
    }

    /// <summary>
    /// Returns the unified list of per-row schedules: every CRL configuration and
    /// every LDAP publisher row. Items are projected with stable shapes so the UI
    /// can render both groups side-by-side without parsing different schemas.
    /// </summary>
    [HttpGet("schedules")]
    [ProducesResponseType(typeof(SchedulerScheduleList), 200)]
    public async Task<IActionResult> ListSchedules()
    {
        // CRL configurations join CertificateAuthority.Label so the UI can group by CA.
        // CertificateAuthority.CertificateId is nullable (SSH-only CAs); cast to Guid?
        // on the CRL side so EF translates the join under MySQL's nullable equality.
        var crl = await (
            from cfg in _db.CrlConfigurations.AsNoTracking()
            join ca in _db.CertificateAuthorities.AsNoTracking()
                on (Guid?)cfg.CaCertificateId equals ca.CertificateId into caJoin
            from ca in caJoin.DefaultIfEmpty()
            orderby ca != null ? ca.Label : null, cfg.Name
            select new
            {
                taskId = cfg.TaskId,
                caCertificateId = cfg.CaCertificateId,
                caLabel = ca != null ? ca.Label : null,
                name = cfg.Name,
                enabled = cfg.Enabled,
                updateInterval = cfg.UpdateInterval,
                deltaInterval = cfg.DeltaInterval,
                isDelta = cfg.IsDelta,
                nextUpdateUtc = cfg.NextUpdateUtc,
                nextDeltaRunUtc = (DateTime?)null,
                lastUpdatedUtc = cfg.LastUpdatedUtc,
                lastGenerated = cfg.LastGenerated,
                lastCrlNumber = cfg.LastCrlNumber,
            }
        ).ToListAsync();

        var ldap = await (
            from cfg in _db.LdapConfigurations.AsNoTracking()
            join ca in _db.CertificateAuthorities.AsNoTracking()
                on cfg.CertificateAuthorityId equals ca.Id into caJoin
            from ca in caJoin.DefaultIfEmpty()
            orderby ca != null ? ca.Label : null, cfg.Name
            select new
            {
                id = cfg.Id,
                certificateAuthorityId = cfg.CertificateAuthorityId,
                caLabel = ca != null ? ca.Label : null,
                name = cfg.Name,
                host = cfg.Host,
                port = cfg.Port,
                baseDn = cfg.BaseDn,
                enabled = cfg.Enabled,
                updateInterval = cfg.UpdateInterval,
                nextUpdateUtc = cfg.NextUpdateUtc,
                lastUpdatedUtc = cfg.LastUpdatedUtc,
                publishCACert = cfg.PublishCACert,
                publishCRL = cfg.PublishCRL,
                publishDelta = cfg.PublishDelta,
                publishUserCerts = cfg.PublishUserCerts,
            }
        ).ToListAsync();

        return Ok(new { crl, ldap });
    }

    /// <summary>
    /// Manually triggers CRL export for the specified CRL configuration row. Returns
    /// 202 Accepted — the export runs on a background task and writes its own audit
    /// row on completion via <c>CrlExportJob</c>.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("schedules/crl/{taskId:guid}/run")]
    [RequireStepUp(StepUpOps.RunSchedulerSchedule, "taskId")]
    [ProducesResponseType(typeof(SchedulerCrlRunDispatched), 202)]
    public async Task<IActionResult> RunCrlSchedule(Guid taskId)
    {
        var cfg = await _db.CrlConfigurations
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.TaskId == taskId);

        if (cfg == null)
            return NotFound(new { error = "CRL configuration not found." });

        await _currentUser.EnsureLoadedAsync();
        await _audit.LogAsync(
            AuditActionType.SchedulerScheduleManualRun,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            "CrlSchedule", taskId.ToString(),
            new { kind = "crl", taskId, caCertificateId = cfg.CaCertificateId, trigger = "manual" },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        var taskIdLocal = cfg.TaskId;
        var caCertId = cfg.CaCertificateId;
        var cronHint = string.IsNullOrWhiteSpace(cfg.UpdateInterval) ? "0 * * * *" : cfg.UpdateInterval;

        // Route through SchedulerJobRunner with the same per-row jobName the cron-driven
        // path uses ("CrlExport:{taskId}"), so manual runs land in the same SchedulerJobStates
        // row as scheduled runs and get metrics, audit emission, and consecutive-failure
        // escalation. CancellationToken.None — operators expect a manual run to continue
        // even if their browser disconnects.
        var jobName = $"CrlExport:{taskIdLocal}";
        _ = Task.Run(async () =>
        {
            try
            {
                await using var scope = _serviceProvider.CreateAsyncScope();
                var runner = scope.ServiceProvider.GetRequiredService<SchedulerJobRunner>();
                await runner.RunAsync(
                    jobName,
                    ct =>
                    {
                        var job = scope.ServiceProvider.GetRequiredService<CrlExportJob>();
                        var options = new CrlExportScheduleOptions
                        {
                            TaskId = taskIdLocal,
                            CaCertificateId = caCertId
                        };
                        return job.RunAsync(options, cronHint, ct);
                    },
                    CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex,
                    "AdminSchedulerController: manual CRL export run failed for task {TaskId} outside the runner", taskIdLocal);
            }
        }, CancellationToken.None);

        return Accepted(new { taskId, status = "dispatched" });
    }

    /// <summary>
    /// Manually triggers an LDAP publish run for the specified LDAP publisher row.
    /// Returns 202 Accepted — the publish runs on a background task. <c>LdapPublisherJob</c>
    /// hydrates the connection/credential fields from the row when only <c>TaskId</c>
    /// is supplied.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("schedules/ldap/{id:guid}/run")]
    [RequireStepUp(StepUpOps.RunSchedulerSchedule, "id")]
    [ProducesResponseType(typeof(SchedulerLdapRunDispatched), 202)]
    public async Task<IActionResult> RunLdapSchedule(Guid id)
    {
        var cfg = await _db.LdapConfigurations
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == id);

        if (cfg == null)
            return NotFound(new { error = "LDAP publisher not found." });

        await _currentUser.EnsureLoadedAsync();
        await _audit.LogAsync(
            AuditActionType.SchedulerScheduleManualRun,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            "LdapSchedule", id.ToString(),
            new { kind = "ldap", id, certificateAuthorityId = cfg.CertificateAuthorityId, trigger = "manual" },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: cfg.CertificateAuthorityId);

        var taskIdLocal = cfg.Id;
        var cronHint = string.IsNullOrWhiteSpace(cfg.UpdateInterval) ? "0 * * * *" : cfg.UpdateInterval;

        // Route through SchedulerJobRunner with the same per-row jobName the cron-driven
        // path uses ("LdapPublisher:{id}"), so manual runs land in the same SchedulerJobStates
        // row as scheduled runs and get metrics, audit emission, and consecutive-failure
        // escalation.
        var jobName = $"LdapPublisher:{taskIdLocal}";
        _ = Task.Run(async () =>
        {
            try
            {
                await using var scope = _serviceProvider.CreateAsyncScope();
                var runner = scope.ServiceProvider.GetRequiredService<SchedulerJobRunner>();
                await runner.RunAsync(
                    jobName,
                    ct =>
                    {
                        var job = scope.ServiceProvider.GetRequiredService<LdapPublisherJob>();
                        var options = new LdapScheduleOptions { TaskId = taskIdLocal };
                        return job.RunAsync(options, cronHint, ct);
                    },
                    CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex,
                    "AdminSchedulerController: manual LDAP publish run failed for publisher {Id} outside the runner", taskIdLocal);
            }
        }, CancellationToken.None);

        return Accepted(new { id, status = "dispatched" });
    }

    /// <summary>
    /// Updates scheduler-wide configuration: lease TTL, missed-run policy, default
    /// job timeout, consecutive-failure alert threshold. Validates each field
    /// independently so a malformed request never partially mutates state. A refused save leaves
    /// the running settings as they were: a value the settings store refuses answers 400, a save
    /// that kept meeting other changes 409, and a save that fails 500 with a
    /// <c>correlationId</c>; each puts back what the request changed. 409 when another settings
    /// save kept this node's settings for 15 seconds.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("config")]
    [RequireStepUp(StepUpOps.UpdateSchedulerConfig)]
    [ProducesResponseType(typeof(SchedulerConfigSettings), 200)]
    public async Task<IActionResult> UpdateConfig([FromBody] UpdateSchedulerConfigRequest request)
    {
        if (request == null)
            return BadRequest(new { error = "Request body is required." });

        if (request.LeaseTtlSeconds.HasValue && request.LeaseTtlSeconds.Value < 15)
            return BadRequest(new { error = "leaseTtlSeconds must be >= 15." });

        if (request.MissedRunPolicy != null && !AllowedMissedRunPolicies.Contains(request.MissedRunPolicy))
            return BadRequest(new { error = "missedRunPolicy must be one of SkipMissed, RunOnce, RunAll." });

        if (request.DefaultJobTimeoutSeconds.HasValue
            && (request.DefaultJobTimeoutSeconds.Value < 1 || request.DefaultJobTimeoutSeconds.Value > 86_400))
            return BadRequest(new { error = "defaultJobTimeoutSeconds must be between 1 and 86400." });

        if (request.ConsecutiveFailureAlertThreshold.HasValue && request.ConsecutiveFailureAlertThreshold.Value < 1)
            return BadRequest(new { error = "consecutiveFailureAlertThreshold must be >= 1." });

        object before;
        object after;

        await using (var settingsChange = await ConfigSave.BeginAsync(HttpContext, _config, _currentUser, _audit))
        {
            if (settingsChange.Busy is { } busy)
                return busy;

            before = new
            {
                leaseTtlSeconds = _config.Scheduler.LeaseTtlSeconds,
                missedRunPolicy = _config.Scheduler.MissedRunPolicy,
                defaultJobTimeoutSeconds = _config.Scheduler.DefaultJobTimeoutSeconds,
                consecutiveFailureAlertThreshold = _config.Scheduler.ConsecutiveFailureAlertThreshold,
            };

            if (request.LeaseTtlSeconds.HasValue)
                _config.Scheduler.LeaseTtlSeconds = request.LeaseTtlSeconds.Value;
            if (request.MissedRunPolicy != null)
                _config.Scheduler.MissedRunPolicy = request.MissedRunPolicy;
            if (request.DefaultJobTimeoutSeconds.HasValue)
                _config.Scheduler.DefaultJobTimeoutSeconds = request.DefaultJobTimeoutSeconds.Value;
            if (request.ConsecutiveFailureAlertThreshold.HasValue)
                _config.Scheduler.ConsecutiveFailureAlertThreshold = request.ConsecutiveFailureAlertThreshold.Value;

            if (await settingsChange.SaveAsync() is { } refused)
            {
                LogRefusedSave("scheduler-wide settings");
                return refused;
            }

            after = new
            {
                leaseTtlSeconds = _config.Scheduler.LeaseTtlSeconds,
                missedRunPolicy = _config.Scheduler.MissedRunPolicy,
                defaultJobTimeoutSeconds = _config.Scheduler.DefaultJobTimeoutSeconds,
                consecutiveFailureAlertThreshold = _config.Scheduler.ConsecutiveFailureAlertThreshold,
            };
        }

        await _currentUser.EnsureLoadedAsync();

        await _audit.LogAsync(
            AuditActionType.SchedulerConfigUpdated,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            "SchedulerConfig", "scheduler",
            new { before, after },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(after);
    }

    /// <summary>Logs that a scheduler settings save of <paramref name="what"/> was refused and its change put back.</summary>
    private void LogRefusedSave(string what)
        => _logger.LogWarning("AdminSchedulerController: saving {What} was refused or failed; what the request changed was put back.", what);
}

/// <summary>Request body for <c>PUT /api/v1/admin/scheduler/jobs/{name}</c>.</summary>
public class UpdateSchedulerJobRequest
{
    /// <summary>Optional new cron expression. Validated via NCrontab before persistence.</summary>
    public string? CronExpression { get; set; }

    /// <summary>Optional new per-job timeout in seconds. Bounded to [1, 86400].</summary>
    public int? TimeoutSeconds { get; set; }
}

/// <summary>Request body for <c>PUT /api/v1/admin/scheduler/jobs/{name}/enabled</c>.</summary>
public class UpdateSchedulerJobEnabledRequest
{
    /// <summary>Target enabled state. Writes the corresponding <c>SystemConfig</c> boolean.</summary>
    public bool Enabled { get; set; }
}

/// <summary>Request body for <c>PUT /api/v1/admin/scheduler/config</c>.</summary>
public class UpdateSchedulerConfigRequest
{
    /// <summary>New lease TTL in seconds. Minimum 15s to survive one missed poll.</summary>
    public int? LeaseTtlSeconds { get; set; }

    /// <summary>New missed-run policy. Must be one of <c>SkipMissed</c>, <c>RunOnce</c>, <c>RunAll</c>.</summary>
    public string? MissedRunPolicy { get; set; }

    /// <summary>New fallback per-job timeout in seconds.</summary>
    public int? DefaultJobTimeoutSeconds { get; set; }

    /// <summary>New consecutive-failure threshold above which the scheduler escalates alerts to Critical.</summary>
    public int? ConsecutiveFailureAlertThreshold { get; set; }
}

/// <summary>Scheduler-wide health: the lease holder, the poll interval and the scheduler-wide settings.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="LeaseHolder">The node holding the scheduler lease; null when no lease is stored.</param>
/// <param name="PollIntervalSeconds">How often the scheduler polls, in seconds (fixed).</param>
/// <param name="LeaseTtlSeconds">The lease's lifetime in seconds.</param>
/// <param name="MissedRunPolicy">What a job does about runs it missed: <c>SkipMissed</c>, <c>RunOnce</c> or <c>RunAll</c>.</param>
/// <param name="DefaultJobTimeoutSeconds">The timeout of a job with none of its own, in seconds.</param>
/// <param name="ConsecutiveFailureAlertThreshold">The failures in a row after which a job's failure alert turns Critical.</param>
public sealed record SchedulerHealth(
    SchedulerLeaseHolder? LeaseHolder,
    int PollIntervalSeconds,
    int LeaseTtlSeconds,
    string MissedRunPolicy,
    int DefaultJobTimeoutSeconds,
    int ConsecutiveFailureAlertThreshold);

/// <summary>The node holding the scheduler lease.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="InstanceId">The holding node's instance id.</param>
/// <param name="AcquiredAtUtc">When it took the lease (UTC).</param>
/// <param name="ExpiresAtUtc">When the lease runs out unless renewed (UTC).</param>
public sealed record SchedulerLeaseHolder(string InstanceId, DateTime AcquiredAtUtc, DateTime ExpiresAtUtc);

/// <summary>One system job with its schedule, switch, timeout, last run and next run.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Name">The job's name.</param>
/// <param name="CronExpression">The job's cron schedule; null or empty for a job without one.</param>
/// <param name="Enabled">Whether the job is on.</param>
/// <param name="TimeoutSeconds">The job's timeout in seconds.</param>
/// <param name="LastRunUtc">When the last run started (UTC); null when it never ran.</param>
/// <param name="LastResult">The last run's result; null when it never ran.</param>
/// <param name="LastDurationMs">How long the last run took, in milliseconds.</param>
/// <param name="LastError">The last run's error; null when there was none.</param>
/// <param name="ConsecutiveFailureCount">Failed runs in a row.</param>
/// <param name="NextRunUtc">When the scheduler next runs the job (UTC); in the past while an owed run waits for the next poll, null when the schedule is empty or not a cron expression.</param>
/// <param name="OverdueSinceUtc">The scheduled run an enabled job has missed (UTC); null when it is not overdue.</param>
public sealed record SchedulerJobItem(
    string Name,
    string? CronExpression,
    bool Enabled,
    int TimeoutSeconds,
    DateTime? LastRunUtc,
    string? LastResult,
    long? LastDurationMs,
    string? LastError,
    int ConsecutiveFailureCount,
    DateTime? NextRunUtc,
    DateTime? OverdueSinceUtc);

/// <summary>A system job's schedule and timeout after a change.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Name">The job's name.</param>
/// <param name="CronExpression">The job's cron schedule now in force.</param>
/// <param name="TimeoutSeconds">The job's timeout in seconds now in force.</param>
public sealed record SchedulerJobUpdateResult(string Name, string? CronExpression, int TimeoutSeconds);

/// <summary>A system job's switch after a change.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Name">The job's name.</param>
/// <param name="Enabled">Whether the job is now on.</param>
public sealed record SchedulerJobEnabledResult(string Name, bool Enabled);

/// <summary>The 202 answer to a manual run of a system job.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Name">The job's name.</param>
/// <param name="Status">Always <c>dispatched</c>.</param>
public sealed record SchedulerJobDispatched(string Name, string Status);

/// <summary>Every per-row schedule: the CRL configurations and the LDAP publishers.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Crl">Each CRL configuration, by CA label and name.</param>
/// <param name="Ldap">Each LDAP publisher, by CA label and name.</param>
public sealed record SchedulerScheduleList(IReadOnlyList<SchedulerCrlSchedule> Crl, IReadOnlyList<SchedulerLdapSchedule> Ldap);

/// <summary>One CRL configuration's schedule.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="TaskId">The CRL configuration's id.</param>
/// <param name="CaCertificateId">The id of the CA certificate whose CRL it is.</param>
/// <param name="CaLabel">The CA's label; null when no CA has that certificate or the CA has no label.</param>
/// <param name="Name">The configuration's name.</param>
/// <param name="Enabled">Whether the configuration is on.</param>
/// <param name="UpdateInterval">The full CRL's schedule.</param>
/// <param name="DeltaInterval">The delta CRL's schedule.</param>
/// <param name="IsDelta">Whether delta CRLs are issued.</param>
/// <param name="NextUpdateUtc">When the next full CRL is due (UTC).</param>
/// <param name="NextDeltaRunUtc">Always null.</param>
/// <param name="LastUpdatedUtc">When the configuration last ran (UTC).</param>
/// <param name="LastGenerated">When a CRL was last generated (UTC).</param>
/// <param name="LastCrlNumber">The last CRL number issued.</param>
public sealed record SchedulerCrlSchedule(
    Guid TaskId,
    Guid CaCertificateId,
    string? CaLabel,
    string Name,
    bool Enabled,
    string UpdateInterval,
    string DeltaInterval,
    bool IsDelta,
    DateTime NextUpdateUtc,
    DateTime? NextDeltaRunUtc,
    DateTime LastUpdatedUtc,
    DateTime LastGenerated,
    long LastCrlNumber);

/// <summary>One LDAP publisher's schedule. No credential is included.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The publisher's id.</param>
/// <param name="CertificateAuthorityId">The CA it publishes for.</param>
/// <param name="CaLabel">The CA's label; null when the CA is not found or has no label.</param>
/// <param name="Name">The publisher's name.</param>
/// <param name="Host">The directory server.</param>
/// <param name="Port">The directory server's port.</param>
/// <param name="BaseDn">The DN it publishes under.</param>
/// <param name="Enabled">Whether the publisher is on.</param>
/// <param name="UpdateInterval">The publisher's schedule.</param>
/// <param name="NextUpdateUtc">When it next runs (UTC).</param>
/// <param name="LastUpdatedUtc">When it last ran (UTC).</param>
/// <param name="PublishCACert">Whether it publishes the CA certificate.</param>
/// <param name="PublishCRL">Whether it publishes the CRL.</param>
/// <param name="PublishDelta">Whether it publishes the delta CRL.</param>
/// <param name="PublishUserCerts">Whether it publishes user certificates.</param>
public sealed record SchedulerLdapSchedule(
    Guid Id,
    Guid CertificateAuthorityId,
    string? CaLabel,
    string? Name,
    string Host,
    int Port,
    string BaseDn,
    bool Enabled,
    string UpdateInterval,
    DateTime NextUpdateUtc,
    DateTime LastUpdatedUtc,
    bool PublishCACert,
    bool PublishCRL,
    bool PublishDelta,
    bool PublishUserCerts);

/// <summary>The 202 answer to a manual CRL export run.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="TaskId">The CRL configuration's id.</param>
/// <param name="Status">Always <c>dispatched</c>.</param>
public sealed record SchedulerCrlRunDispatched(Guid TaskId, string Status);

/// <summary>The 202 answer to a manual LDAP publish run.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The publisher's id.</param>
/// <param name="Status">Always <c>dispatched</c>.</param>
public sealed record SchedulerLdapRunDispatched(Guid Id, string Status);

/// <summary>The scheduler-wide settings now in force.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="LeaseTtlSeconds">The lease's lifetime in seconds.</param>
/// <param name="MissedRunPolicy">What a job does about runs it missed: <c>SkipMissed</c>, <c>RunOnce</c> or <c>RunAll</c>.</param>
/// <param name="DefaultJobTimeoutSeconds">The timeout of a job with none of its own, in seconds.</param>
/// <param name="ConsecutiveFailureAlertThreshold">The failures in a row after which a job's failure alert turns Critical.</param>
public sealed record SchedulerConfigSettings(int LeaseTtlSeconds, string MissedRunPolicy, int DefaultJobTimeoutSeconds, int ConsecutiveFailureAlertThreshold);
