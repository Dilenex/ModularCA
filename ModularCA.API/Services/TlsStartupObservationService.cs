using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Net;

namespace ModularCA.API.Services;

/// <summary>
/// Says at start what is known of the TLS connections that no first handshake will report by
/// itself (<see cref="TlsObservations"/>): the database connection, read once from the server's
/// <c>pg_stat_ssl</c>; the signer channel and the mail server where this process has none; and
/// the directory connection, which no supported API describes. It runs in the background and
/// the start does not wait for it.
/// </summary>
/// <param name="scopes">Opens the scope the application database is read in.</param>
/// <param name="observations">Where each kind is recorded.</param>
/// <param name="signerChannel">Whether this process reaches a signer in another process.</param>
/// <param name="emailEnabled">Whether email is enabled.</param>
public sealed class TlsStartupObservationService(IServiceScopeFactory scopes, TlsObservations observations, bool signerChannel, bool emailEnabled) : BackgroundService
{
    /// <summary>Why the directory connection is not observed.</summary>
    public const string DirectoryNotObservable =
        "The directory library (System.DirectoryServices.Protocols) reports neither the cipher suite nor the key-exchange group of a connection.";

    /// <summary>What is said of the signer channel in a process that has none.</summary>
    public const string NoSignerChannel = "This process reaches no signer in another process.";

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!signerChannel)
            observations.DeclareNotInUse(TlsConnectionKind.Signer, NoSignerChannel);
        if (!emailEnabled)
            observations.DeclareNotInUse(TlsConnectionKind.Smtp, "Email is not enabled.");
        observations.DeclareNotObservable(TlsConnectionKind.Ldap, DirectoryNotObservable);

        // Nothing here may end the host: an exception that leaves a background service does.
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            if (scope.ServiceProvider.GetService<ModularCADbContext>() is { } db)
                await DatabaseTls.ObserveAsync(observations, db, stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            observations.DeclareNotObservable(TlsConnectionKind.Database, $"The database connection's TLS session could not be read ({ex.GetType().Name}).");
        }
    }
}
