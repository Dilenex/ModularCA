using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModularCA.Shared.Modes;

namespace ModularCA.Core.Services;

/// <summary>
/// Completes, after the node has started, every CA re-key that stopped part way
/// (<see cref="CaRekeyService.ReconcileAsync"/>, <c>docs/plans/ca-rekey-design.md</c> section 2.4):
/// a staged key the signer had already activated is recorded active, and an active later key
/// without its OCSP responder, timestamp or CMP signer gets them. It runs in the background like
/// <see cref="CaCertificateHistoryService"/>, waits out DR mode (what it writes is a fact the
/// signer already made true, <see cref="ModeOperation.Fact"/>), and stops after the first pass
/// that ran. A CA it cannot complete is logged and left for the reconcile call on its page.
/// </summary>
public sealed class CaRekeyReconcileService(IServiceScopeFactory scopes, IInstanceModeGate modeGate,
    ILogger<CaRekeyReconcileService> logger) : BackgroundService
{
    /// <summary>How long it waits before it looks at the mode again, or tries again after a failure.</summary>
    public static TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(15);

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                if (!await PassAsync(stoppingToken))
                    return;
                await Task.Delay(Interval, stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Stopping.
        }
    }

    /// <summary>
    /// One pass. Returns whether another is needed: true while the instance is in DR mode and
    /// after a pass that could not read the CAs; false once each CA was tried.
    /// </summary>
    public async Task<bool> PassAsync(CancellationToken cancellationToken)
    {
        if (!InstanceModeGate.Allows(modeGate.Current.Mode, ModeOperation.Fact))
            return true;
        List<Guid> caIds;
        try
        {
            using var scope = scopes.CreateScope();
            caIds = await scope.ServiceProvider.GetRequiredService<CaRekeyService>().CasToReconcileAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug(ex, "The CA re-keys to complete could not be read yet.");
            return true;
        }
        foreach (var caId in caIds)
        {
            try
            {
                using var scope = scopes.CreateScope();
                var result = await scope.ServiceProvider.GetRequiredService<CaRekeyService>().ReconcileAsync(caId, "system", cancellationToken);
                if (result.Changed)
                    logger.LogWarning("CA re-key reconciled at start for CA {CaId}: {Outcome}{Incomplete}", caId, result.Outcome,
                        result.Incomplete.Count == 0 ? string.Empty : " Not finished: " + string.Join(" ", result.Incomplete));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "The re-key of CA {CaId} could not be completed at start; complete it from the CA's page (reconcile).", caId);
            }
        }
        return false;
    }
}
