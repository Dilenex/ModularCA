using System.Runtime.InteropServices;

namespace ModularCA.API.Startup;

/// <summary>
/// Turns SIGTERM and SIGINT (Ctrl+C) into a cancellation for a stretch of work that runs before
/// the web host exists, and so before the host's own handling of them: the schema step of a start,
/// or a one-off command. The first signal cancels <see cref="Token"/> and keeps the process
/// running, so the work can send its cancel to the database (Npgsql cancels the running statement
/// on the server) and end; a second is left to the runtime, which ends the process. Disposing it
/// gives the signals back, before the host registers its own.
/// </summary>
public sealed class StopSignal : IDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly List<PosixSignalRegistration> _registrations = [];

    private StopSignal()
    {
    }

    /// <summary>Cancelled by the first SIGTERM or SIGINT after <see cref="Listen"/>.</summary>
    public CancellationToken Token => _stop.Token;

    /// <summary>Starts listening for SIGTERM and SIGINT; a signal the platform cannot deliver is skipped.</summary>
    public static StopSignal Listen()
    {
        var signal = new StopSignal();
        foreach (var kind in new[] { PosixSignal.SIGTERM, PosixSignal.SIGINT })
        {
            try
            {
                signal._registrations.Add(PosixSignalRegistration.Create(kind, signal.Handle));
            }
            catch (PlatformNotSupportedException)
            {
            }
        }
        return signal;
    }

    /// <summary>Cancels on the first signal and keeps the process; lets the runtime handle any later one.</summary>
    internal void Handle(PosixSignalContext context)
    {
        if (_stop.IsCancellationRequested)
            return;
        try
        {
            _stop.Cancel();
            context.Cancel = true;
        }
        catch (AggregateException)
        {
            context.Cancel = true;
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>Stops listening.</summary>
    public void Dispose()
    {
        foreach (var registration in _registrations)
            registration.Dispose();
        _registrations.Clear();
        _stop.Dispose();
    }
}
