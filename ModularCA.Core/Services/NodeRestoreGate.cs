using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Interfaces;

namespace ModularCA.Core.Services;

/// <summary>Where a node stands with a restore started from its own console.</summary>
public enum NodeRestoreState
{
    /// <summary>No restore runs here: everything is served.</summary>
    Serving,

    /// <summary>A restore started from this node's console runs: nothing but the exempt requests is served.</summary>
    Restoring,

    /// <summary>
    /// That restore changed the instance. What the process holds in memory is from before it, so
    /// it serves nothing but the exempt requests and ends itself once the restore's answer is sent.
    /// </summary>
    Restarting,
}

/// <summary>What the gate does with one request.</summary>
public enum RestoreGateRoute
{
    /// <summary>Served, and not waited for by a restore: it reads nothing a restore replaces.</summary>
    Pass,

    /// <summary>Served, and a restore that begins waits for it to end (<see cref="NodeRestoreGate.TryEnterWork"/>).</summary>
    PassCounted,

    /// <summary>Answered by the gate (<see cref="NodeRestoreGate.Answer"/>) and not served.</summary>
    Refuse,
}

/// <summary>The gate's answer to a request it refuses.</summary>
/// <param name="Status">The HTTP status.</param>
/// <param name="ContentType">The content type of <paramref name="Body"/>.</param>
/// <param name="Body">The body.</param>
/// <param name="RetryAfterSeconds">The <c>Retry-After</c> header.</param>
public sealed record RestoreGateAnswer(int Status, string ContentType, byte[] Body, string RetryAfterSeconds);

/// <summary>
/// Keeps a node's own requests and jobs away from a restore started from its console
/// (<c>docs/architecture/restore-exclusion.md</c>, "A restore from the console"). The restore
/// lock keeps other processes out; this keeps the work of the process that runs the restore out.
/// </summary>
/// <remarks>
/// <para>
/// <b>Before the restore changes anything</b> it takes the restore lock through
/// <see cref="Around"/>: the gate is claimed for that one restore, every new request but the
/// exempt ones (<see cref="Route"/>) is refused, and the restore waits until the requests, hub
/// operations, scheduler cycles and backups already running (<see cref="TryEnterWork"/>) have
/// ended. When they have not ended after the drain timeout the restore is refused, with nothing
/// changed, and the node serves on.
/// </para>
/// <para>
/// <b>When the restore ends</b> the caller says whether it changed anything
/// (<see cref="GatedRestoreExclusion.End"/>). Nothing changed: the node serves as before.
/// Something changed: <see cref="NodeRestoreState.Restarting"/> for the rest of the process's
/// life, and <see cref="ExitAfter"/> ends the process once the restore's answer has been sent.
/// </para>
/// </remarks>
public sealed class NodeRestoreGate
{
    /// <summary>The console's restore endpoint, the one request that runs a restore.</summary>
    public const string RestorePath = "/api/v1/admin/backup/restore";

    /// <summary>The <c>code</c> of the answer to a request refused while a restore runs here.</summary>
    public const string RestoringCode = "restore_running";

    /// <summary>The <c>code</c> of the answer to a request refused after a restore changed the instance.</summary>
    public const string RestartingCode = "restore_restarting";

    /// <summary>
    /// The exit status after a restore that completed: the status that asks the service manager
    /// to start the process again (<c>SchemaStartup.TempFailExitCode</c>). The start runs on the
    /// restored state.
    /// </summary>
    public const int RestartExitCode = 75;

    /// <summary>
    /// The exit status after a restore that failed after it changed something: the status the
    /// packaged units do not restart on (<c>SchemaStartup.AppliedThenFailedExitCode</c>). The
    /// instance is part restored, and the restore's verdict says to put back the copy taken
    /// before it, or to restore again, before the node starts.
    /// </summary>
    public const int StopExitCode = 4;

    /// <summary>How long a restore waits for the work already running here before it is refused.</summary>
    public static readonly TimeSpan DefaultDrainTimeout = TimeSpan.FromSeconds(30);

    /// <summary>How long the exit waits for the restore's answer to be sent before it goes ahead regardless.</summary>
    public static readonly TimeSpan DefaultResponseWait = TimeSpan.FromSeconds(30);

    /// <summary>How long after the restore's answer has been sent the process ends.</summary>
    public static readonly TimeSpan DefaultExitDelay = TimeSpan.FromSeconds(1);

    /// <summary>The OCSP response <c>tryLater</c> (RFC 6960, status 3), unsigned: what the responder answers in DR mode.</summary>
    private static readonly byte[] OcspTryLater = [0x30, 0x03, 0x0A, 0x01, 0x03];

    private readonly ILogger? _logger;
    private readonly Action<int> _exit;
    private readonly TimeSpan _drainTimeout;
    private readonly TimeSpan _responseWait;
    private readonly TimeSpan _exitDelay;
    private int _state;
    private int _inFlight;
    private int _claimed;
    private int _exitScheduled;
    private DateTimeOffset _since = DateTimeOffset.UtcNow;

    /// <summary>Creates the gate, serving.</summary>
    /// <param name="logger">Where the restore's progress through the gate is logged; nowhere when null.</param>
    /// <param name="exit">Ends the process with a status; <see cref="Environment.Exit"/> when null. Replaced in tests.</param>
    /// <param name="drainTimeout">How long a restore waits for running work; <see cref="DefaultDrainTimeout"/> when null.</param>
    /// <param name="responseWait">How long the exit waits for the answer to be sent; <see cref="DefaultResponseWait"/> when null.</param>
    /// <param name="exitDelay">How long after the answer the process ends; <see cref="DefaultExitDelay"/> when null.</param>
    public NodeRestoreGate(ILogger? logger = null, Action<int>? exit = null, TimeSpan? drainTimeout = null,
        TimeSpan? responseWait = null, TimeSpan? exitDelay = null)
    {
        _logger = logger;
        _exit = exit ?? Environment.Exit;
        _drainTimeout = drainTimeout ?? DefaultDrainTimeout;
        _responseWait = responseWait ?? DefaultResponseWait;
        _exitDelay = exitDelay ?? DefaultExitDelay;
    }

    /// <summary>
    /// True on a node whose signer is a process of its own (<c>Signer.Mode: Remote</c>): a
    /// restore replaced the signer's files and pins under it, so the signer must be restarted too.
    /// </summary>
    public bool SignerIsRemote { get; set; }

    /// <summary>Where the node stands.</summary>
    public NodeRestoreState State => (NodeRestoreState)Volatile.Read(ref _state);

    /// <summary>Since when <see cref="State"/> is what it is.</summary>
    public DateTimeOffset Since => _since;

    /// <summary>How long a restore waits for the work already running here before it is refused.</summary>
    public TimeSpan DrainTimeout => _drainTimeout;

    /// <summary>How many requests, hub operations, scheduler cycles and backups hold a ticket now.</summary>
    public int InFlight => Volatile.Read(ref _inFlight);

    /// <summary>Why scheduled work must not run in this process now, or null when it may.</summary>
    public string? HoldReason => State switch
    {
        NodeRestoreState.Restoring => "A restore started from this node's console is running.",
        NodeRestoreState.Restarting => "A restore started from this node's console changed this instance. The node is restarting to run on the restored state.",
        _ => null,
    };

    /// <summary>
    /// The exit status the process ends with after a restore that ended with
    /// <paramref name="restoreExitCode"/> (a <c>RestoreExit</c> status), or null when the restore
    /// changed nothing and the node serves on: <see cref="RestartExitCode"/> after one that
    /// completed (0), <see cref="StopExitCode"/> after one that failed after it changed
    /// something (4) or that was applied without its restore marker queued (6), which is queued
    /// by hand before the node starts. Refused (3) and unreachable (75) changed nothing.
    /// </summary>
    /// <param name="restoreExitCode">How the restore ended.</param>
    public static int? ExitAfterRestore(int restoreExitCode) => restoreExitCode switch
    {
        0 => RestartExitCode,
        4 or 6 => StopExitCode,
        _ => null,
    };

    /// <summary>
    /// What the gate does with a request: <paramref name="method"/> and <paramref name="path"/>
    /// as received, in <paramref name="state"/>.
    /// </summary>
    /// <remarks>
    /// Exempt while a restore runs: the health paths (<c>/health</c>, the liveness probe of the
    /// packaged units and the pod, which must not fail during a long restore; <c>/health/live</c>
    /// and <c>/health/ready</c>, which report the restore) and the console's static files under
    /// <c>/admin</c> and <c>/user</c>, read from disk, so a console reloaded meanwhile can show
    /// what is happening. After a restore changed the instance <c>/health</c> is refused too, so
    /// the console can tell this process from the one that replaces it. The restore request
    /// itself is past the gate when the gate closes; while the node serves it is not counted, or
    /// the restore would wait for itself.
    /// </remarks>
    /// <param name="method">The HTTP method.</param>
    /// <param name="path">The request path.</param>
    /// <param name="state">The gate's state.</param>
    public static RestoreGateRoute Route(string method, string? path, NodeRestoreState state)
    {
        var p = path ?? string.Empty;
        var read = string.Equals(method, "GET", StringComparison.OrdinalIgnoreCase) || string.Equals(method, "HEAD", StringComparison.OrdinalIgnoreCase);
        var consoleFile = read && (Under(p, "/admin") || Under(p, "/user"));
        var reports = Is(p, "/health/live") || Is(p, "/health/ready");
        return state switch
        {
            NodeRestoreState.Serving when string.Equals(method, "POST", StringComparison.OrdinalIgnoreCase) && Is(p, RestorePath) => RestoreGateRoute.Pass,
            NodeRestoreState.Serving when reports || Is(p, "/health") || consoleFile => RestoreGateRoute.Pass,
            NodeRestoreState.Serving => RestoreGateRoute.PassCounted,
            NodeRestoreState.Restoring when reports || Is(p, "/health") || consoleFile => RestoreGateRoute.Pass,
            NodeRestoreState.Restarting when reports || consoleFile => RestoreGateRoute.Pass,
            _ => RestoreGateRoute.Refuse,
        };
    }

    /// <summary>
    /// The answer to a refused request: OCSP gets its protocol's <c>tryLater</c>, as in DR mode;
    /// everything else, the protocols' endpoints and the CRL and CA certificate downloads
    /// included, gets 503 with a problem body that says a restore runs here or the node restarts.
    /// </summary>
    /// <param name="path">The request path.</param>
    /// <param name="state">The gate's state.</param>
    public static RestoreGateAnswer Answer(string? path, NodeRestoreState state)
    {
        var restarting = state == NodeRestoreState.Restarting;
        var retryAfter = restarting ? "15" : "60";
        var p = path ?? string.Empty;
        if (Under(p, "/ocsp") || Under(p, "/api/v1/public/ocsp"))
            return new RestoreGateAnswer(200, "application/ocsp-response", (byte[])OcspTryLater.Clone(), retryAfter);

        var (title, code, detail, remediation) = restarting
            ? ("Restarting after a restore", RestartingCode,
                "A restore started from this node's console changed this instance. The node is restarting to run on the restored state.",
                "Try again once the node answers. Sign in again.")
            : ("Restore running", RestoringCode,
                "A restore of this instance, started from this node's console, is running. This node answers nothing else until the restore has ended.",
                "Try again in a few minutes.");
        var body = JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "about:blank",
            title,
            status = 503,
            detail,
            error = detail,
            code,
            remediation,
        });
        return new RestoreGateAnswer(503, "application/problem+json", body, retryAfter);
    }

    /// <summary>
    /// Takes a ticket for work a restore must not begin under: a request, a hub operation, a
    /// scheduler cycle, a backup. Null when a restore runs here or has changed the instance; the
    /// work must then not start. A restore that begins waits for every ticket to be disposed.
    /// </summary>
    public IDisposable? TryEnterWork()
    {
        // Counted first, then the state read: a restore sets the state, then reads the count, so
        // of a request and a restore that meet one of the two always sees the other.
        Interlocked.Increment(ref _inFlight);
        if (Volatile.Read(ref _state) == (int)NodeRestoreState.Serving)
            return new Ticket(this);
        Interlocked.Decrement(ref _inFlight);
        return null;
    }

    /// <summary>Wraps the restore lock of a console restore so that taking it also closes this gate. One per restore.</summary>
    /// <param name="inner">The node's own lock (<see cref="ServingDatabaseLock"/>).</param>
    public GatedRestoreExclusion Around(IRestoreExclusion inner) => new(this, inner);

    /// <summary>
    /// Ends the process with <paramref name="exitCode"/> once <paramref name="responseSent"/> has
    /// completed, or <see cref="DefaultResponseWait"/> has passed, and a short delay more, on a
    /// thread of its own and never on the request's: the way a node that finds a restore beside
    /// it ends itself. Only the first call does anything. Returns the task that ends the process,
    /// for tests.
    /// </summary>
    /// <param name="responseSent">Completes when the restore's answer has been sent.</param>
    /// <param name="exitCode"><see cref="RestartExitCode"/> or <see cref="StopExitCode"/>.</param>
    public Task ExitAfter(Task responseSent, int exitCode)
    {
        ArgumentNullException.ThrowIfNull(responseSent);
        if (Interlocked.Exchange(ref _exitScheduled, 1) == 1)
            return Task.CompletedTask;
        return Task.Run(async () =>
        {
            await Task.WhenAny(responseSent, Task.Delay(_responseWait));
            await Task.Delay(_exitDelay);
            _logger?.Log(exitCode == RestartExitCode ? LogLevel.Warning : LogLevel.Error, exitCode == RestartExitCode
                ? "Restore: a restore started from this node's console changed this instance. What this process holds in memory is from before it, so it stops now. Exiting with status {Status} so the service manager starts it on the restored state."
                : "Restore: a restore started from this node's console failed after it changed this instance, which is now part restored. Exiting with status {Status}, which the service manager does not restart: put back the copy taken before the restore, or restore again, before the node starts.",
                exitCode);
            _exit(exitCode);
        });
    }

    /// <summary>Claims the gate for one restore; false while another restore of this node runs or has changed the instance.</summary>
    internal bool TryClaim()
    {
        if (Interlocked.CompareExchange(ref _claimed, 1, 0) != 0)
            return false;
        if (State == NodeRestoreState.Serving)
            return true;
        Volatile.Write(ref _claimed, 0);
        return false;
    }

    /// <summary>Gives the claim back; the gate serves as before.</summary>
    internal void ReleaseClaim() => Volatile.Write(ref _claimed, 0);

    /// <summary>
    /// Closes the gate and waits for the work already running to end. False, with the gate open
    /// again, when work was still running after the drain timeout.
    /// </summary>
    /// <param name="cancellationToken">Cancels the wait; the gate opens again.</param>
    internal async Task<(bool Drained, int StillRunning)> CloseAsync(CancellationToken cancellationToken)
    {
        Interlocked.Exchange(ref _state, (int)NodeRestoreState.Restoring);
        _since = DateTimeOffset.UtcNow;
        var waited = Stopwatch.StartNew();
        var first = InFlight;
        try
        {
            while (InFlight > 0)
            {
                if (waited.Elapsed >= _drainTimeout)
                {
                    var still = InFlight;
                    Open();
                    _logger?.LogWarning("Restore: {Count} requests or jobs were still running on this node after {Seconds} s; the restore is refused and the node serves on.",
                        still, (int)_drainTimeout.TotalSeconds);
                    return (false, still);
                }
                await Task.Delay(TimeSpan.FromMilliseconds(25), cancellationToken);
            }
        }
        catch
        {
            Open();
            throw;
        }
        _logger?.LogWarning("Restore: a restore started from this node's console begins. This node now refuses every request but its health and the console's files; {Count} requests or jobs that were running ended first, after {Milliseconds} ms.",
            first, (int)waited.ElapsedMilliseconds);
        return (true, 0);
    }

    /// <summary>Ends the restore that holds the claim: serving again when nothing changed, restarting for good when something did.</summary>
    /// <param name="changed">Whether the restore changed anything.</param>
    internal void EndRestore(bool changed)
    {
        if (changed)
        {
            Interlocked.Exchange(ref _state, (int)NodeRestoreState.Restarting);
            _since = DateTimeOffset.UtcNow;
            return;
        }
        if (State == NodeRestoreState.Restoring)
            Open();
        ReleaseClaim();
    }

    /// <summary>Opens the gate: the node serves.</summary>
    private void Open()
    {
        Interlocked.Exchange(ref _state, (int)NodeRestoreState.Serving);
        _since = DateTimeOffset.UtcNow;
    }

    /// <summary>True when <paramref name="path"/> is <paramref name="name"/>, ignoring case and a trailing slash.</summary>
    private static bool Is(string path, string name) =>
        string.Equals(path.TrimEnd('/'), name, StringComparison.OrdinalIgnoreCase);

    /// <summary>True when <paramref name="path"/> is <paramref name="prefix"/> or lies under it, by whole segments.</summary>
    private static bool Under(string path, string prefix) =>
        Is(path, prefix) || path.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase);

    /// <summary>A ticket from <see cref="TryEnterWork"/>; disposing it more than once counts once.</summary>
    private sealed class Ticket(NodeRestoreGate gate) : IDisposable
    {
        private int _disposed;

        /// <inheritdoc />
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                Interlocked.Decrement(ref gate._inFlight);
        }
    }
}

/// <summary>
/// The restore lock of a console restore, wrapped so that taking it claims and closes the node's
/// <see cref="NodeRestoreGate"/>: no other restore of this node, no new request, and the running
/// work drained before the restore goes on. Made by <see cref="NodeRestoreGate.Around"/>.
/// </summary>
public sealed class GatedRestoreExclusion : IRestoreExclusion
{
    /// <summary>The refusal when another restore started from this node's console is running.</summary>
    public const string AnotherRestoreHere =
        "another restore started from this node's console is running: wait for it to end, then restore again";

    private readonly NodeRestoreGate _gate;
    private readonly IRestoreExclusion _inner;

    /// <summary>Wraps <paramref name="inner"/> for one restore.</summary>
    /// <param name="gate">The node's gate.</param>
    /// <param name="inner">The node's own lock.</param>
    internal GatedRestoreExclusion(NodeRestoreGate gate, IRestoreExclusion inner)
    {
        _gate = gate;
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    }

    /// <summary>Why the lock was refused, when it was: the lock's own reason or the gate's.</summary>
    public string? Refusal { get; private set; }

    /// <summary>True from the moment the lock was taken and the gate closed until <see cref="End"/>.</summary>
    public bool Entered { get; private set; }

    /// <summary>
    /// The refusal when work was still running after the drain timeout.
    /// </summary>
    /// <param name="stillRunning">How many requests or jobs were still running.</param>
    /// <param name="seconds">The drain timeout.</param>
    public static string StillRunning(int stillRunning, int seconds) =>
        $"{stillRunning} requests or jobs, a backup perhaps, were still running on this node after {seconds} s: wait for them to end, then restore again";

    /// <summary>
    /// Claims the gate, asks the node's lock for the database, and when it is granted closes the
    /// gate and waits for the running work. Refused, with the claim given back and the node
    /// serving, when another console restore runs here, the lock is refused, or the work does not
    /// end in time.
    /// </summary>
    /// <param name="appConnectionString">Passed to the node's lock.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<RestoreExclusionAttempt> TryTakeAsync(string appConnectionString, CancellationToken cancellationToken = default)
    {
        if (!_gate.TryClaim())
            return Refuse(AnotherRestoreHere);
        var handedOver = false;
        try
        {
            var attempt = await _inner.TryTakeAsync(appConnectionString, cancellationToken);
            if (attempt.Hold == null)
            {
                Refusal = attempt.Refusal;
                return attempt;
            }
            bool drained;
            int still;
            try
            {
                (drained, still) = await _gate.CloseAsync(cancellationToken);
            }
            catch
            {
                await attempt.Hold.DisposeAsync();
                throw;
            }
            if (!drained)
            {
                await attempt.Hold.DisposeAsync();
                return Refuse(StillRunning(still, (int)_gate.DrainTimeout.TotalSeconds));
            }
            Entered = true;
            handedOver = true;
            return attempt;
        }
        finally
        {
            if (!handedOver)
                _gate.ReleaseClaim();
        }
    }

    /// <summary>
    /// Ends this restore's hold on the gate: the node serves on when <paramref name="changed"/>
    /// is false, and is <see cref="NodeRestoreState.Restarting"/> for good when it is true, even
    /// for a restore that never closed the gate. A restore that never closed it and changed
    /// nothing leaves the gate as it is.
    /// </summary>
    /// <param name="changed">Whether the restore changed anything (<see cref="NodeRestoreGate.ExitAfterRestore"/>).</param>
    public void End(bool changed)
    {
        if (!Entered && !changed)
            return;
        Entered = false;
        _gate.EndRestore(changed);
    }

    /// <summary>A refused attempt, its reason kept.</summary>
    private RestoreExclusionAttempt Refuse(string reason)
    {
        Refusal = reason;
        return new RestoreExclusionAttempt(null, reason);
    }
}

/// <summary>
/// A backup through <see cref="IBackupArchiver"/>, the scheduled one and a manual run of it,
/// that holds a ticket of the <see cref="NodeRestoreGate"/>: none starts while a restore runs
/// here, and a restore waits for one that runs.
/// </summary>
/// <param name="inner">The archiver that writes the backup.</param>
/// <param name="gate">The node's gate.</param>
public sealed class RestoreGatedBackupArchiver(IBackupArchiver inner, NodeRestoreGate gate) : IBackupArchiver
{
    /// <inheritdoc />
    public async Task<int> CreateArchiveAsync(string outputPath, CancellationToken cancellationToken = default)
    {
        using var ticket = gate.TryEnterWork()
            ?? throw new InvalidOperationException("No backup is taken while a restore started from this node's console runs, or after it changed this instance.");
        return await inner.CreateArchiveAsync(outputPath, cancellationToken);
    }
}
