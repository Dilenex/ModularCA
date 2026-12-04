using System.Net.Security;
using System.Security.Authentication;

namespace ModularCA.Shared.Net;

/// <summary>
/// How a TLS session's key exchange stands against an attacker who records it now and breaks
/// the classical algorithms later.
/// </summary>
public static class TlsKeyExchangeClass
{
    /// <summary>A hybrid group: a classical exchange and ML-KEM together.</summary>
    public const string PostQuantumHybrid = "postQuantumHybrid";

    /// <summary>ML-KEM alone.</summary>
    public const string PostQuantum = "postQuantum";

    /// <summary>An elliptic-curve or finite-field exchange, or any exchange of TLS 1.2 and earlier.</summary>
    public const string Classical = "classical";

    /// <summary>The group was not learned, so nothing is claimed either way.</summary>
    public const string NotKnown = "notKnown";
}

/// <summary>
/// What one completed TLS handshake negotiated, as far as it could be learned: the protocol
/// version, the cipher suite, and the key-exchange group. A TLS 1.3 cipher suite does not name
/// the key exchange, and no .NET API names the group, so the group is known only where the
/// handshake's own hello message was read (<see cref="TlsHello"/>); without it the session is
/// <see cref="TlsKeyExchangeClass.NotKnown"/>, never classical and never post-quantum.
/// </summary>
/// <param name="Protocol">The protocol version, such as <c>TLS 1.3</c>; null when not learned.</param>
/// <param name="CipherSuite">The cipher suite as the source named it; null when not learned.</param>
/// <param name="KeyExchangeGroup">The group's registered name, or its number in hexadecimal when this version does not know the name; null when not learned.</param>
/// <param name="KeyExchangeGroupNote">Why the group is null, or that its number is unknown; null when the group is named.</param>
/// <param name="Classification">One of <see cref="TlsKeyExchangeClass"/>.</param>
/// <param name="ObservedAtUtc">When the handshake was observed.</param>
public sealed record TlsSessionFacts(
    string? Protocol,
    string? CipherSuite,
    string? KeyExchangeGroup,
    string? KeyExchangeGroupNote,
    string Classification,
    DateTime ObservedAtUtc)
{
    /// <summary>The note for a group no supported API gave and no hello message was read for.</summary>
    public const string GroupNotExposed = "not exposed by the platform API";

    /// <summary>The note for a TLS 1.3 handshake whose server hello carried no key share.</summary>
    public const string GroupNotSent = "the server hello carried no key share";

    /// <summary>
    /// The facts of a handshake from what the platform reports and, where a hello message was
    /// read, the group it selected.
    /// </summary>
    /// <param name="protocol">The negotiated protocol; <see cref="SslProtocols.None"/> or null when not learned.</param>
    /// <param name="cipherSuite">The negotiated cipher suite; null when not learned.</param>
    /// <param name="group">The selected group's number; null when no hello message gave one.</param>
    /// <param name="observedAtUtc">When the handshake was observed.</param>
    /// <param name="groupNote">The reason the group is null; <see cref="GroupNotExposed"/> when not given.</param>
    public static TlsSessionFacts From(SslProtocols? protocol, TlsCipherSuite? cipherSuite, int? group, DateTime observedAtUtc, string? groupNote = null)
        => From(ProtocolName(protocol), cipherSuite?.ToString(), group, observedAtUtc, groupNote);

    /// <summary>
    /// The facts of a handshake from names another party reported, such as a database server's
    /// account of its side of the connection.
    /// </summary>
    /// <param name="protocol">The protocol version in any common spelling (<c>TLSv1.3</c>, <c>TLS 1.3</c>); null when not learned.</param>
    /// <param name="cipherSuite">The cipher suite as reported; null when not learned.</param>
    /// <param name="group">The selected group's number; null when not learned.</param>
    /// <param name="observedAtUtc">When the handshake was observed.</param>
    /// <param name="groupNote">The reason the group is null; <see cref="GroupNotExposed"/> when not given.</param>
    public static TlsSessionFacts From(string? protocol, string? cipherSuite, int? group, DateTime observedAtUtc, string? groupNote = null)
    {
        var name = NormalizeProtocol(protocol);
        var suite = string.IsNullOrWhiteSpace(cipherSuite) ? null : cipherSuite.Trim();
        var groupName = group is { } id ? TlsGroups.Name(id) : null;
        var note = group is { } known
            ? TlsGroups.IsKnown(known) ? null : "a group number this version does not know"
            : groupNote ?? GroupNotExposed;
        return new TlsSessionFacts(name, suite, groupName, note, Classify(name, group), observedAtUtc);
    }

    /// <summary>The facts of a handshake whose server hello was read off the connection.</summary>
    /// <param name="hello">The server hello, or the hello retry request that fixed the group.</param>
    /// <param name="observedAtUtc">When the handshake was observed.</param>
    public static TlsSessionFacts From(TlsHello hello, DateTime observedAtUtc)
    {
        ArgumentNullException.ThrowIfNull(hello);
        return From(TlsHello.VersionName(hello.Version), TlsHello.CipherSuiteName(hello.CipherSuite), hello.SelectedGroup, observedAtUtc,
            hello.Version >= TlsHello.Tls13 ? GroupNotSent : GroupNotExposed);
    }

    /// <summary>
    /// Classifies a key exchange. TLS 1.2 and earlier is always classical: the hybrid and ML-KEM
    /// groups are defined for TLS 1.3 only. TLS 1.3 is classified by its group, and is
    /// <see cref="TlsKeyExchangeClass.NotKnown"/> without one; an unknown protocol is too.
    /// </summary>
    /// <param name="protocol">The protocol name as <see cref="NormalizeProtocol"/> returns it.</param>
    /// <param name="group">The selected group's number; null when not learned.</param>
    public static string Classify(string? protocol, int? group)
    {
        if (protocol == null)
            return TlsKeyExchangeClass.NotKnown;
        if (protocol != "TLS 1.3")
            return IsEarlierProtocol(protocol) ? TlsKeyExchangeClass.Classical : TlsKeyExchangeClass.NotKnown;
        return group is { } id ? TlsGroups.Classify(id) : TlsKeyExchangeClass.NotKnown;
    }

    /// <summary>The display name of a negotiated protocol; null for none or one this version does not name.</summary>
    /// <param name="protocol">The protocol as <see cref="SslStream.SslProtocol"/> reports it.</param>
    public static string? ProtocolName(SslProtocols? protocol)
    {
#pragma warning disable CS0618, SYSLIB0039 // Named only to report a session that negotiated one.
        return protocol switch
        {
            SslProtocols.Tls13 => "TLS 1.3",
            SslProtocols.Tls12 => "TLS 1.2",
            SslProtocols.Tls11 => "TLS 1.1",
            SslProtocols.Tls => "TLS 1.0",
            SslProtocols.Ssl3 => "SSL 3.0",
            SslProtocols.Ssl2 => "SSL 2.0",
            _ => null,
        };
#pragma warning restore CS0618, SYSLIB0039
    }

    /// <summary>
    /// One spelling for a protocol version however the source wrote it: <c>TLSv1.3</c> (OpenSSL,
    /// PostgreSQL), <c>Tls13</c> (.NET) and <c>TLS 1.3</c> all become <c>TLS 1.3</c>. A text that
    /// is none of the known versions is returned trimmed, and classifies as not known.
    /// </summary>
    /// <param name="protocol">The protocol as reported; null or blank gives null.</param>
    public static string? NormalizeProtocol(string? protocol)
    {
        if (string.IsNullOrWhiteSpace(protocol))
            return null;
        var compact = protocol.Trim().Replace(" ", "", StringComparison.Ordinal).Replace("v", "", StringComparison.OrdinalIgnoreCase).ToUpperInvariant();
        return compact switch
        {
            "TLS1.3" or "TLS13" => "TLS 1.3",
            "TLS1.2" or "TLS12" => "TLS 1.2",
            "TLS1.1" or "TLS11" => "TLS 1.1",
            "TLS1" or "TLS1.0" or "TLS10" or "TLS" => "TLS 1.0",
            "SSL3" or "SSL3.0" => "SSL 3.0",
            "SSL2" or "SSL2.0" => "SSL 2.0",
            _ => protocol.Trim(),
        };
    }

    /// <summary>
    /// One sentence fragment for a log line or a page: the protocol, the suite, and the group or
    /// why it is not known.
    /// </summary>
    public string Describe()
    {
        var head = CipherSuite == null ? Protocol ?? "an unknown protocol" : $"{Protocol ?? "an unknown protocol"}, {CipherSuite}";
        if (KeyExchangeGroup == null)
            return $"{head}; key exchange group {KeyExchangeGroupNote ?? GroupNotExposed}";
        return Classification switch
        {
            TlsKeyExchangeClass.PostQuantumHybrid => $"{head}; key exchange group {KeyExchangeGroup} (post-quantum hybrid)",
            TlsKeyExchangeClass.PostQuantum => $"{head}; key exchange group {KeyExchangeGroup} (post-quantum)",
            TlsKeyExchangeClass.Classical => $"{head}; key exchange group {KeyExchangeGroup} (classical)",
            _ => $"{head}; key exchange group {KeyExchangeGroup} ({KeyExchangeGroupNote ?? "not classified"})",
        };
    }

    private static bool IsEarlierProtocol(string protocol)
        => protocol is "TLS 1.2" or "TLS 1.1" or "TLS 1.0" or "SSL 3.0" or "SSL 2.0";
}

/// <summary>
/// The TLS supported groups this version knows by number (the IANA "TLS Supported Groups"
/// registry), with what each is against an attacker who can break the classical algorithms.
/// </summary>
public static class TlsGroups
{
    /// <summary><c>X25519MLKEM768</c>, the hybrid group OpenSSL 3.5 and current browsers prefer.</summary>
    public const int X25519MlKem768 = 0x11EC;

    private static readonly Dictionary<int, (string Name, string Class)> Known = new()
    {
        [0x0017] = ("secp256r1", TlsKeyExchangeClass.Classical),
        [0x0018] = ("secp384r1", TlsKeyExchangeClass.Classical),
        [0x0019] = ("secp521r1", TlsKeyExchangeClass.Classical),
        [0x001A] = ("brainpoolP256r1", TlsKeyExchangeClass.Classical),
        [0x001B] = ("brainpoolP384r1", TlsKeyExchangeClass.Classical),
        [0x001C] = ("brainpoolP512r1", TlsKeyExchangeClass.Classical),
        [0x001D] = ("x25519", TlsKeyExchangeClass.Classical),
        [0x001E] = ("x448", TlsKeyExchangeClass.Classical),
        [0x001F] = ("brainpoolP256r1tls13", TlsKeyExchangeClass.Classical),
        [0x0020] = ("brainpoolP384r1tls13", TlsKeyExchangeClass.Classical),
        [0x0021] = ("brainpoolP512r1tls13", TlsKeyExchangeClass.Classical),
        [0x0029] = ("curveSM2", TlsKeyExchangeClass.Classical),
        [0x0100] = ("ffdhe2048", TlsKeyExchangeClass.Classical),
        [0x0101] = ("ffdhe3072", TlsKeyExchangeClass.Classical),
        [0x0102] = ("ffdhe4096", TlsKeyExchangeClass.Classical),
        [0x0103] = ("ffdhe6144", TlsKeyExchangeClass.Classical),
        [0x0104] = ("ffdhe8192", TlsKeyExchangeClass.Classical),
        [0x0200] = ("MLKEM512", TlsKeyExchangeClass.PostQuantum),
        [0x0201] = ("MLKEM768", TlsKeyExchangeClass.PostQuantum),
        [0x0202] = ("MLKEM1024", TlsKeyExchangeClass.PostQuantum),
        [0x11EB] = ("SecP256r1MLKEM768", TlsKeyExchangeClass.PostQuantumHybrid),
        [X25519MlKem768] = ("X25519MLKEM768", TlsKeyExchangeClass.PostQuantumHybrid),
        [0x11ED] = ("SecP384r1MLKEM1024", TlsKeyExchangeClass.PostQuantumHybrid),
        [0x11EE] = ("curveSM2MLKEM768", TlsKeyExchangeClass.PostQuantumHybrid),
        [0x6399] = ("X25519Kyber768Draft00", TlsKeyExchangeClass.PostQuantumHybrid),
        [0x639A] = ("SecP256r1Kyber768Draft00", TlsKeyExchangeClass.PostQuantumHybrid),
    };

    /// <summary>Whether the number is a group this version names.</summary>
    /// <param name="group">The group's number.</param>
    public static bool IsKnown(int group) => Known.ContainsKey(group);

    /// <summary>
    /// Whether the number is one of the values RFC 8701 reserves for a client to send at random,
    /// which name no group.
    /// </summary>
    /// <param name="group">The group's number.</param>
    public static bool IsGrease(int group) => (group & 0x0F0F) == 0x0A0A && (group >> 8) == (group & 0xFF);

    /// <summary>The group's registered name, or its number as <c>0x1234</c> when this version does not know it.</summary>
    /// <param name="group">The group's number.</param>
    public static string Name(int group) => Known.TryGetValue(group, out var entry) ? entry.Name : $"0x{group:X4}";

    /// <summary>What the group is; <see cref="TlsKeyExchangeClass.NotKnown"/> for a number this version does not know.</summary>
    /// <param name="group">The group's number.</param>
    public static string Classify(int group) => Known.TryGetValue(group, out var entry) ? entry.Class : TlsKeyExchangeClass.NotKnown;
}
