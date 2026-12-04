using ModularCA.Core.Services;

namespace ModularCA.API.Services;

/// <summary>
/// Runs the re-wrap of stored end-entity keys (<see cref="StoredKeyRewrap"/>) once at every
/// start of the control role, in the background so that a table of such keys does not hold up
/// the start, and again for as long as a pass could not finish for a reason that passes by
/// itself (<see cref="StartupPassService"/>).
/// </summary>
public sealed class StoredKeyRewrapService : StartupPassService
{
    /// <summary>Creates the service with the interval it runs at.</summary>
    public StoredKeyRewrapService(IServiceScopeFactory scopes, ILogger<StoredKeyRewrapService> logger)
        : this(scopes, logger, RetryInterval)
    {
    }

    /// <summary>Creates the service with an interval of the caller's choosing, for tests.</summary>
    public StoredKeyRewrapService(IServiceScopeFactory scopes, ILogger<StoredKeyRewrapService> logger, TimeSpan retryInterval)
        : base(scopes, logger, retryInterval)
    {
    }

    /// <inheritdoc />
    protected override (string Subject, string Pass) Names => ("Stored keys", "re-wrap");

    /// <inheritdoc />
    protected override async Task<bool> RunPassAsync(IServiceProvider services, CancellationToken stoppingToken)
        => (await services.GetRequiredService<StoredKeyRewrap>().RunAsync(stoppingToken)).RunAgain;
}
