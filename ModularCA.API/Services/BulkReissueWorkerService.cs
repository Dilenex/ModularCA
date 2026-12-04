using ModularCA.Core.Services.BulkReissue;

namespace ModularCA.API.Services;

/// <summary>
/// Runs the work of bulk reissues (<see cref="BulkReissueWorker"/>) in the background of the
/// control role: at start, which continues whatever a restart interrupted; whenever a plan was
/// asked for or a run started on this node; and every <see cref="PollInterval"/>, which is how
/// a second node finds work, and how a run that waits for the signer or for the instance's mode
/// goes on by itself.
/// </summary>
public sealed class BulkReissueWorkerService : BackgroundService
{
    /// <summary>How often the service looks for work nobody announced.</summary>
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(15);

    private readonly BulkReissueWorker _worker;
    private readonly BulkReissueSignal _signal;
    private readonly ILogger<BulkReissueWorkerService> _logger;
    private readonly TimeSpan _pollInterval;

    /// <summary>Creates the service with the interval it runs at.</summary>
    public BulkReissueWorkerService(BulkReissueWorker worker, BulkReissueSignal signal, ILogger<BulkReissueWorkerService> logger)
        : this(worker, signal, logger, PollInterval)
    {
    }

    /// <summary>Creates the service with an interval of the caller's choosing, for tests.</summary>
    public BulkReissueWorkerService(BulkReissueWorker worker, BulkReissueSignal signal, ILogger<BulkReissueWorkerService> logger, TimeSpan pollInterval)
    {
        _worker = worker;
        _signal = signal;
        _logger = logger;
        _pollInterval = pollInterval;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Let the host finish starting: the first pass must not run on the thread that starts it.
        await Task.Yield();
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _worker.RunPendingAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Bulk reissue: a pass failed ({Error}: {Message}); it is tried again.", ex.GetType().Name, ex.Message);
            }

            try
            {
                await _signal.WaitAsync(_pollInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}
