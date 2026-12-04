namespace ModularCA.API.Services;

/// <summary>
/// Runs a start-time pass once at every start of the control role, in the background so that it
/// does not hold up the start, and again for as long as the pass could not finish for a reason
/// that passes by itself: the signer locked or out of reach, or another process of the instance
/// running it. <see cref="StoredKeyRewrapService"/> and <see cref="SealedSecretResealService"/>
/// are the two passes.
/// </summary>
/// <remarks>
/// A pass that finishes ends the service, whatever it left: what the signer refuses is reported
/// and looked at again at the next start, not every few seconds. A restore brings old rows back
/// and is followed by a restart, which is the next pass.
/// </remarks>
public abstract class StartupPassService : BackgroundService
{
    /// <summary>How long a pass that has to be run again waits first.</summary>
    public static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(30);

    /// <summary>How many passes in a row may fail outright before the service leaves it to the next start.</summary>
    public const int MaxFailures = 10;

    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger _logger;
    private readonly TimeSpan _retryInterval;

    /// <summary>Creates the service with the interval it runs at.</summary>
    protected StartupPassService(IServiceScopeFactory scopes, ILogger logger, TimeSpan retryInterval)
    {
        _scopes = scopes;
        _logger = logger;
        _retryInterval = retryInterval;
    }

    /// <summary>How the pass is named at the start of its log lines, and what a pass of it is called: "Stored keys", "re-wrap".</summary>
    protected abstract (string Subject, string Pass) Names { get; }

    /// <summary>Runs one pass in a scope of its own and says whether it has to be run again.</summary>
    protected abstract Task<bool> RunPassAsync(IServiceProvider services, CancellationToken stoppingToken);

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Let the host finish starting: the first pass must not run on the thread that starts it.
        await Task.Yield();
        var (subject, pass) = Names;
        var failures = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = _scopes.CreateScope();
                if (!await RunPassAsync(scope.ServiceProvider, stoppingToken))
                    return;
                failures = 0;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                if (++failures >= MaxFailures)
                {
                    _logger.LogError("{Subject}: the {Pass} pass failed {Failures} times in a row ({Error}: {Message}); it runs again at the next start.",
                        subject, pass, failures, ex.GetType().Name, ex.Message);
                    return;
                }
                _logger.LogWarning("{Subject}: a {Pass} pass failed ({Error}: {Message}); it is tried again.", subject, pass, ex.GetType().Name, ex.Message);
            }

            try
            {
                await Task.Delay(_retryInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}
