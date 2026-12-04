using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using Microsoft.Extensions.Logging;

namespace ModularCA.Shared.Net;

/// <summary>The kinds of TLS connection this process makes or accepts.</summary>
public enum TlsConnectionKind
{
    /// <summary>The HTTPS listener: the console, the API and the enrollment protocols.</summary>
    Console,

    /// <summary>The channel between a node and a signer in another process, from whichever end this process is.</summary>
    Signer,

    /// <summary>The connection to PostgreSQL.</summary>
    Database,

    /// <summary>The connection to the mail server.</summary>
    Smtp,

    /// <summary>The connection to a directory server.</summary>
    Ldap,

    /// <summary>Outgoing HTTPS: webhooks and certificate transparency logs.</summary>
    OutboundHttp,
}

/// <summary>What is known of one kind of TLS connection.</summary>
/// <param name="Kind">The kind's key: <c>console</c>, <c>signer</c>, <c>database</c>, <c>smtp</c>, <c>ldap</c> or <c>outboundHttp</c>.</param>
/// <param name="State">One of the <c>State</c> constants.</param>
/// <param name="Session">What the first handshake of the kind negotiated; null unless the state is <see cref="StateObserved"/>.</param>
/// <param name="Detail">A sentence that goes with the state: whose view the session is, or why there is none; null when there is nothing to add.</param>
/// <param name="AtUtc">When the state was recorded; null while awaiting.</param>
public sealed record TlsObservation(string Kind, string State, TlsSessionFacts? Session, string? Detail, DateTime? AtUtc)
{
    /// <summary>No connection of the kind has completed a handshake in this process yet.</summary>
    public const string StateAwaiting = "awaiting";

    /// <summary>The first handshake of the kind was observed.</summary>
    public const string StateObserved = "observed";

    /// <summary>A connection of the kind was made, without TLS.</summary>
    public const string StateNoTls = "noTls";

    /// <summary>This process makes no connection of the kind.</summary>
    public const string StateNotInUse = "notInUse";

    /// <summary>Connections of the kind are made, and no supported API says what they negotiated.</summary>
    public const string StateNotObservable = "notObservable";

    /// <summary>Whether nothing further is recorded for the kind: a handshake was observed, or a connection was seen to use no TLS.</summary>
    public bool Settled => State is StateObserved or StateNoTls;
}

/// <summary>
/// The first TLS handshake of each kind of connection, kept for the process's lifetime and
/// written to the log once. Recording is one compare-and-set; asking whether a kind still needs
/// an observation is one read, which is all a connection made after the first one costs.
/// </summary>
public sealed class TlsObservations
{
    private static readonly TlsConnectionKind[] Kinds = Enum.GetValues<TlsConnectionKind>();

    private readonly TlsObservation?[] _slots = new TlsObservation?[Kinds.Length];
    private readonly ILogger? _logger;
    private readonly TimeProvider _time;

    /// <summary>Creates an empty record.</summary>
    /// <param name="logger">Where the one line per kind is written; null to write none.</param>
    /// <param name="time">The clock; the system's when null.</param>
    public TlsObservations(ILogger<TlsObservations>? logger = null, TimeProvider? time = null)
    {
        _logger = logger;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>The key a kind has in health data and in the readiness report.</summary>
    /// <param name="kind">The kind.</param>
    public static string Key(TlsConnectionKind kind) => kind switch
    {
        TlsConnectionKind.Console => "console",
        TlsConnectionKind.Signer => "signer",
        TlsConnectionKind.Database => "database",
        TlsConnectionKind.Smtp => "smtp",
        TlsConnectionKind.Ldap => "ldap",
        _ => "outboundHttp",
    };

    /// <summary>What a kind is called in a log line.</summary>
    /// <param name="kind">The kind.</param>
    public static string Label(TlsConnectionKind kind) => kind switch
    {
        TlsConnectionKind.Console => "the HTTPS listener",
        TlsConnectionKind.Signer => "the signer channel",
        TlsConnectionKind.Database => "the database connection",
        TlsConnectionKind.Smtp => "the mail server connection",
        TlsConnectionKind.Ldap => "the directory connection",
        _ => "outgoing HTTPS",
    };

    /// <summary>
    /// Whether a connection to the host stays on this machine: a socket path, <c>localhost</c>,
    /// or a loopback address. A name is not resolved, so any other name counts as another host.
    /// </summary>
    /// <param name="host">The host as the connection names it.</param>
    public static bool IsLocalHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return false;
        var value = host.Trim();
        if (value.StartsWith('/') || value.StartsWith('@') || value.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            return true;
        return IPAddress.TryParse(value.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address);
    }

    /// <summary>The current time, for a caller that builds a <see cref="TlsSessionFacts"/> to record.</summary>
    public DateTime UtcNow => _time.GetUtcNow().UtcDateTime;

    /// <summary>
    /// Whether the kind needs nothing more: its first handshake is recorded, or it was seen to
    /// use no TLS. A connection asks this before doing any work for an observation.
    /// </summary>
    /// <param name="kind">The kind.</param>
    public bool IsSettled(TlsConnectionKind kind) => Volatile.Read(ref _slots[(int)kind]) is { Settled: true };

    /// <summary>
    /// Records the first handshake of a kind and writes its log line. Later calls for the same
    /// kind change nothing.
    /// </summary>
    /// <param name="kind">The kind.</param>
    /// <param name="session">What the handshake negotiated.</param>
    /// <param name="detail">Whose view it is, when not this process's own; null otherwise.</param>
    /// <returns>True when this call recorded the kind's first handshake.</returns>
    public bool Observe(TlsConnectionKind kind, TlsSessionFacts session, string? detail = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!Settle(kind, new TlsObservation(Key(kind), TlsObservation.StateObserved, session, detail, session.ObservedAtUtc)))
            return false;
        _logger?.LogInformation("TLS: {Connection} negotiated {Session}.{Detail}", Label(kind), session.Describe(), detail == null ? string.Empty : " " + detail);
        return true;
    }

    /// <summary>
    /// Records the first handshake of a kind from what the platform reports of the session and,
    /// where the connection's server hello was read, the group it names.
    /// </summary>
    /// <param name="kind">The kind.</param>
    /// <param name="protocol">The negotiated protocol.</param>
    /// <param name="cipherSuite">The negotiated cipher suite; null when not reported.</param>
    /// <param name="serverHello">The server hello read off the connection; null when none was.</param>
    /// <param name="detail">A sentence to add; null for none.</param>
    /// <returns>True when this call recorded the kind's first handshake.</returns>
    public bool Observe(TlsConnectionKind kind, SslProtocols protocol, TlsCipherSuite? cipherSuite, TlsHello? serverHello, string? detail = null)
    {
        if (IsSettled(kind))
            return false;
        var read = serverHello is { IsClientHello: false };
        var note = read && protocol == SslProtocols.Tls13 ? TlsSessionFacts.GroupNotSent : null;
        return Observe(kind, TlsSessionFacts.From(protocol, cipherSuite, read ? serverHello!.SelectedGroup : null, UtcNow, note), detail);
    }

    /// <summary>
    /// Records that a connection of the kind was made without TLS, and says so once: as a
    /// warning when the traffic leaves the host, as information when it does not.
    /// </summary>
    /// <param name="kind">The kind.</param>
    /// <param name="leavesHost">Whether the other end is another host.</param>
    /// <returns>True when this call recorded it.</returns>
    public bool ObserveNoTls(TlsConnectionKind kind, bool leavesHost)
    {
        var detail = leavesHost ? "The other end is another host: the traffic can be read on the network." : "The other end is this host.";
        if (!Settle(kind, new TlsObservation(Key(kind), TlsObservation.StateNoTls, null, detail, UtcNow)))
            return false;
        _logger?.Log(leavesHost ? LogLevel.Warning : LogLevel.Information, "TLS: {Connection} does not use TLS. {Detail}", Label(kind), detail);
        return true;
    }

    /// <summary>
    /// Says, once, that this process makes no connection of the kind. An observation made later
    /// replaces it.
    /// </summary>
    /// <param name="kind">The kind.</param>
    /// <param name="detail">Why not.</param>
    public void DeclareNotInUse(TlsConnectionKind kind, string detail)
        => Declare(kind, TlsObservation.StateNotInUse, detail, log: false);

    /// <summary>
    /// Says, once and in the log, that connections of the kind cannot be observed. An
    /// observation made later replaces it.
    /// </summary>
    /// <param name="kind">The kind.</param>
    /// <param name="detail">Why not, as a sentence.</param>
    public void DeclareNotObservable(TlsConnectionKind kind, string detail)
        => Declare(kind, TlsObservation.StateNotObservable, detail, log: true);

    /// <summary>What is known of one kind now.</summary>
    /// <param name="kind">The kind.</param>
    public TlsObservation Get(TlsConnectionKind kind)
        => Volatile.Read(ref _slots[(int)kind]) ?? new TlsObservation(Key(kind), TlsObservation.StateAwaiting, null, null, null);

    /// <summary>What is known of every kind now, in the order of <see cref="TlsConnectionKind"/>.</summary>
    public IReadOnlyList<TlsObservation> Snapshot() => Kinds.Select(Get).ToList();

    /// <summary>
    /// The snapshot as health data: one entry per kind under its key, each with its state, the
    /// session's protocol, cipher suite, group or the note for its absence, classification, and
    /// when it was observed.
    /// </summary>
    public Dictionary<string, object> ToHealthData()
        => Snapshot().ToDictionary(o => o.Kind, o => (object)new
        {
            state = o.State,
            protocol = o.Session?.Protocol,
            cipherSuite = o.Session?.CipherSuite,
            keyExchangeGroup = o.Session?.KeyExchangeGroup,
            keyExchangeGroupNote = o.Session?.KeyExchangeGroupNote,
            classification = o.Session?.Classification,
            observedAt = o.AtUtc,
            detail = o.Detail,
        });

    private void Declare(TlsConnectionKind kind, string state, string detail, bool log)
    {
        ref var slot = ref _slots[(int)kind];
        if (Interlocked.CompareExchange(ref slot, new TlsObservation(Key(kind), state, null, detail, UtcNow), null) == null && log)
            _logger?.LogInformation("TLS: {Connection} cannot be observed. {Detail}", Label(kind), detail);
    }

    private bool Settle(TlsConnectionKind kind, TlsObservation observation)
    {
        ref var slot = ref _slots[(int)kind];
        while (true)
        {
            var current = Volatile.Read(ref slot);
            if (current is { Settled: true })
                return false;
            if (ReferenceEquals(Interlocked.CompareExchange(ref slot, observation, current), current))
                return true;
        }
    }
}
