using Microsoft.Extensions.Diagnostics.HealthChecks;
using ModularCA.Core.Services;
using ModularCA.Database;

namespace ModularCA.API.HealthChecks;

/// <summary>
/// Reports, under <c>restoreLock</c> in <c>/health/ready</c>, where this node stands with the
/// lock that keeps a restore and a running node apart (<see cref="ServingDatabaseLock"/>), and
/// with a restore started from its own console (<see cref="NodeRestoreGate"/>).
/// <para>
/// <c>status</c> is <c>held</c> in ordinary running; <c>not_taken</c> in setup mode or before the
/// database first answered; <c>reconnecting</c> while the lock's connection is down, which an
/// ordinary database restart causes and which the main check already reports. All three are
/// healthy. Three are not, so <c>/health/live</c> and <c>/health/ready</c> answer 503:
/// <c>restoring</c>, a restore started from this node's console runs and the node serves nothing
/// else; <c>restore_running</c>, a restore is replacing the database under this running process;
/// and <c>restart_needed</c>, one has done so, or this node's own restore changed the instance,
/// and the process still runs on what it read before. A restart cures the last two: the start
/// waits for a restore that is still running. <c>/health</c>, the liveness probe, runs no check
/// and stays up while a restore runs here.
/// </para>
/// </summary>
public sealed class RestoreLockHealthCheck : IHealthCheck
{
    /// <summary>The name the check is registered under.</summary>
    public const string Name = "restore-lock";

    private readonly ServingDatabaseLock _servingLock;
    private readonly NodeRestoreGate? _gate;

    /// <summary>Reports the lock alone, for a process without a restore gate.</summary>
    /// <param name="servingLock">This process's lock.</param>
    public RestoreLockHealthCheck(ServingDatabaseLock servingLock)
        : this(servingLock, null)
    {
    }

    /// <summary>Reports the lock and the node's restore gate.</summary>
    /// <param name="servingLock">This process's lock.</param>
    /// <param name="gate">The node's restore gate; null reports the lock alone.</param>
    [Microsoft.Extensions.DependencyInjection.ActivatorUtilitiesConstructor]
    public RestoreLockHealthCheck(ServingDatabaseLock servingLock, NodeRestoreGate? gate)
    {
        _servingLock = servingLock ?? throw new ArgumentNullException(nameof(servingLock));
        _gate = gate;
    }

    /// <summary>
    /// Which checks <c>/health/live</c>, <c>/health/ready</c> and the hub's <c>health.read</c> run:
    /// every one while the node serves; this one alone while a restore started here runs or has
    /// changed the instance, since the others read tables the restore drops and would wait for it.
    /// </summary>
    /// <param name="gate">The node's restore gate.</param>
    public static Func<HealthCheckRegistration, bool> ChecksToRun(NodeRestoreGate gate)
    {
        ArgumentNullException.ThrowIfNull(gate);
        return registration => gate.State == NodeRestoreState.Serving || registration.Name == Name;
    }

    /// <inheritdoc />
    public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        var state = _servingLock.State;
        var gateState = _gate?.State ?? NodeRestoreState.Serving;
        var status = state switch
        {
            ServingLockState.RestartNeeded => "restart_needed",
            ServingLockState.RestoreRunning => "restore_running",
            _ when gateState == NodeRestoreState.Restarting => "restart_needed",
            _ when gateState == NodeRestoreState.Restoring || _servingLock.RestoringHere => "restoring",
            ServingLockState.Reconnecting => "reconnecting",
            ServingLockState.NotTaken => "not_taken",
            _ => "held",
        };
        var detail = _servingLock.HoldReason ?? _gate?.HoldReason;
        var since = gateState != NodeRestoreState.Serving && state is not (ServingLockState.RestartNeeded or ServingLockState.RestoreRunning)
            ? _gate!.Since
            : _servingLock.Since;
        var data = new Dictionary<string, object>
        {
            ["restoreLock"] = new { status, since, scheduledJobsHeld = detail != null, detail },
        };
        return Task.FromResult(status is "restart_needed" or "restore_running" or "restoring"
            ? HealthCheckResult.Unhealthy(detail, data: data)
            : HealthCheckResult.Healthy("Restore lock", data));
    }
}
