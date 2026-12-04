using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services.BulkReissue;

/// <summary>
/// Wakes whoever does the work of bulk reissues on this node when a plan was asked for or a run
/// started here, so that neither waits for the next poll. Another node finds the work by polling.
/// </summary>
public sealed class BulkReissueSignal
{
    private readonly SemaphoreSlim _work = new(0, 1);

    /// <summary>Says there is work.</summary>
    public void Raise()
    {
        try
        {
            _work.Release();
        }
        catch (SemaphoreFullException)
        {
        }
    }

    /// <summary>Waits until work was announced or <paramref name="timeout"/> passed.</summary>
    public Task WaitAsync(TimeSpan timeout, CancellationToken cancellationToken) => _work.WaitAsync(timeout, cancellationToken);
}

/// <summary>
/// Does the work of bulk reissues in the background: finds every plan being computed and every
/// run under way, and steps each in turn (<see cref="BulkReissueService.StepAsync"/>), one
/// bounded batch at a time, so two CAs' reissues advance side by side. The state is in the
/// database, so a restart continues every plan and run from its rows.
/// <para>
/// A step is taken under a PostgreSQL advisory lock of the source CA
/// (<see cref="BulkReissueService.LockClass"/>), held on a connection of its own for the length
/// of the step: of two nodes that poll, one steps a CA's reissue and the other passes it by.
/// </para>
/// </summary>
public sealed class BulkReissueWorker
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<BulkReissueWorker> _logger;

    /// <summary>Creates the worker.</summary>
    public BulkReissueWorker(IServiceScopeFactory scopes, ILogger<BulkReissueWorker> logger)
    {
        _scopes = scopes;
        _logger = logger;
    }

    /// <summary>
    /// Steps every plan and run that has work until none has a batch left to do now. Returns
    /// whether something is left for later: a run that waits for the signer or the instance's
    /// mode, or one another node holds.
    /// </summary>
    /// <param name="cancellationToken">Stops between two steps.</param>
    public async Task<bool> RunPendingAsync(CancellationToken cancellationToken)
    {
        var left = false;
        while (!cancellationToken.IsCancellationRequested)
        {
            List<(Guid Id, Guid SourceCaId)> work;
            using (var scope = _scopes.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
                work = (await db.BulkReissueRuns.AsNoTracking()
                        .Where(r => r.State == BulkReissueStates.Planning || r.State == BulkReissueStates.Running || r.State == BulkReissueStates.Canceling)
                        .OrderBy(r => r.CreatedAt)
                        .Select(r => new { r.Id, r.SourceCaId })
                        .ToListAsync(cancellationToken))
                    .Select(r => (r.Id, r.SourceCaId)).ToList();
            }
            if (work.Count == 0)
                return false;

            var more = false;
            left = false;
            foreach (var (id, sourceCaId) in work)
            {
                if (cancellationToken.IsCancellationRequested)
                    return true;
                switch (await StepUnderLockAsync(id, sourceCaId, cancellationToken))
                {
                    case BulkReissueStep.More: more = true; break;
                    case BulkReissueStep.Waiting: left = true; break;
                }
            }
            if (!more)
                return left;
        }
        return true;
    }

    /// <summary>
    /// Takes one step for a bulk reissue while holding its source CA's advisory lock.
    /// <see cref="BulkReissueStep.Waiting"/> when another node holds the lock, or the step failed
    /// and is to be tried again.
    /// </summary>
    internal async Task<BulkReissueStep> StepUnderLockAsync(Guid runId, Guid sourceCaId, CancellationToken cancellationToken)
    {
        try
        {
            using var lockScope = _scopes.CreateScope();
            var lockDb = lockScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            await using var held = await StartupPassLock.TryTakeAsync(lockDb, BulkReissueService.LockClass, BulkReissueService.LockKey(sourceCaId), cancellationToken);
            if (held == null)
                return BulkReissueStep.Waiting;

            using var scope = _scopes.CreateScope();
            return await scope.ServiceProvider.GetRequiredService<BulkReissueService>().StepAsync(runId, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return BulkReissueStep.Waiting;
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Bulk reissue {RunId}: a step failed ({Error}: {Message}); it is tried again.", runId, ex.GetType().Name, ex.Message);
            return BulkReissueStep.Waiting;
        }
    }
}
