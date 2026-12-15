using ModularCA.Core.Services.Updates;
using ModularCA.Shared.Interfaces;

namespace ModularCA.API.Services;

/// <summary>
/// Records the host update helper's last result in the audit log once the node has started: the
/// helper restarts the service when it installs, so the run that asked for an update is gone by
/// the time the result exists. The status endpoint does the same on each read, so a result this
/// misses, or one the helper writes while the service keeps running, is recorded there; the
/// service marks each result reported so it is recorded once.
/// </summary>
public sealed class SoftwareUpdateResultService(
    SoftwareUpdateService updates,
    IServiceScopeFactory scopes,
    IHostApplicationLifetime lifetime,
    ILogger<SoftwareUpdateResultService> logger) : BackgroundService
{
    /// <summary>How long after the start the result is recorded, so the database and the audit chain are up.</summary>
    private static readonly TimeSpan Delay = TimeSpan.FromSeconds(15);

    /// <summary>Waits for the start and the delay, then records the result; a failure is logged and left to the status endpoint.</summary>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            var started = new TaskCompletionSource();
            using (lifetime.ApplicationStarted.Register(() => started.TrySetResult()))
                await started.Task.WaitAsync(stoppingToken);
            await Task.Delay(Delay, stoppingToken);

            using var scope = scopes.CreateScope();
            var result = await updates.ReportResultOnceAsync(scope.ServiceProvider.GetRequiredService<IAuditService>(), stoppingToken);
            if (result != null)
                logger.LogInformation("Software update result recorded: {Outcome} {From} -> {To}: {Reason}",
                    result.Outcome, result.FromVersion, result.ToVersion, result.Reason);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "The software update result could not be recorded at start; the Software Update page records it when it is next opened.");
        }
    }
}
