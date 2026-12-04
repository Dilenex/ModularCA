using ModularCA.Core.Services;

namespace ModularCA.API.Services;

/// <summary>
/// Runs the re-seal of the secrets the node keeps behind the signer
/// (<see cref="SealedSecretReseal"/>) once at every start of the control role, in the
/// background and after the node has read those secrets, and again for as long as a pass could
/// not finish for a reason that passes by itself (<see cref="StartupPassService"/>). The start
/// neither waits for it nor depends on it: a legacy envelope opens as it always did.
/// </summary>
public sealed class SealedSecretResealService : StartupPassService
{
    /// <summary>Creates the service with the interval it runs at.</summary>
    public SealedSecretResealService(IServiceScopeFactory scopes, ILogger<SealedSecretResealService> logger)
        : this(scopes, logger, RetryInterval)
    {
    }

    /// <summary>Creates the service with an interval of the caller's choosing, for tests.</summary>
    public SealedSecretResealService(IServiceScopeFactory scopes, ILogger<SealedSecretResealService> logger, TimeSpan retryInterval)
        : base(scopes, logger, retryInterval)
    {
    }

    /// <inheritdoc />
    protected override (string Subject, string Pass) Names => ("Sealed secrets", "re-seal");

    /// <inheritdoc />
    protected override async Task<bool> RunPassAsync(IServiceProvider services, CancellationToken stoppingToken)
        => (await services.GetRequiredService<SealedSecretReseal>().RunAsync(stoppingToken)).RunAgain;
}
