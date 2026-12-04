using System.Buffers.Binary;
using System.Net.Security;

namespace ModularCA.Shared.Net;

/// <summary>
/// The first handshake message one side of a TLS connection sent, read from the bytes on the
/// wire: a client hello (what the client offers) or a server hello (what the server chose). Both
/// are sent in the clear in every TLS version, and in TLS 1.3 the server hello's key share names
/// the negotiated key-exchange group, which no .NET API reports.
/// </summary>
/// <param name="IsClientHello">True for a client hello, false for a server hello.</param>
/// <param name="IsHelloRetryRequest">True for a server hello that is a hello retry request: it fixes the group and the handshake goes on.</param>
/// <param name="Version">The protocol version as on the wire (<c>0x0304</c> is TLS 1.3): the selected one for a server hello, the highest offered for a client hello.</param>
/// <param name="CipherSuite">The selected cipher suite's number; 0 for a client hello.</param>
/// <param name="SelectedGroup">The group of the server's key share; null for a client hello, a TLS 1.2 server hello, and a TLS 1.3 one without a key share.</param>
/// <param name="OfferedGroups">The client's supported groups in its order of preference; empty for a server hello.</param>
/// <param name="KeyShareGroups">The groups the client sent a key share for; empty for a server hello.</param>
public sealed record TlsHello(
    bool IsClientHello,
    bool IsHelloRetryRequest,
    int Version,
    int CipherSuite,
    int? SelectedGroup,
    IReadOnlyList<int> OfferedGroups,
    IReadOnlyList<int> KeyShareGroups)
{
    /// <summary>TLS 1.3 as a protocol version on the wire.</summary>
    public const int Tls13 = 0x0304;

    /// <summary>The longest run of bytes <see cref="TryRead"/> is ever given: one full record and a second header.</summary>
    public const int MaxBytes = 16384 + 2048;

    private const byte HandshakeRecord = 22;
    private const byte ClientHelloMessage = 1;
    private const byte ServerHelloMessage = 2;
    private const int ExtensionSupportedGroups = 10;
    private const int ExtensionSupportedVersions = 43;
    private const int ExtensionKeyShare = 51;

    private static ReadOnlySpan<byte> HelloRetryRandom =>
    [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ];

    /// <summary>What reading the start of one direction of a connection came to.</summary>
    public enum ReadResult
    {
        /// <summary>The hello is not complete yet; give more bytes.</summary>
        NeedMore,

        /// <summary>A hello was read.</summary>
        Read,

        /// <summary>The bytes are not the start of a TLS handshake, or the hello is malformed. No more bytes will change that.</summary>
        NotAHello,
    }

    /// <summary>
    /// Reads the first handshake message from the bytes one side has sent so far, starting at
    /// the first byte of the connection. The message may span several records.
    /// </summary>
    /// <param name="sent">Everything that side has sent so far, from the first byte.</param>
    /// <param name="hello">The hello when the result is <see cref="ReadResult.Read"/>.</param>
    public static ReadResult TryRead(ReadOnlySpan<byte> sent, out TlsHello? hello)
    {
        hello = null;
        byte[]? joined = null;
        var joinedLength = 0;
        var offset = 0;
        var needed = -1;
        while (true)
        {
            if (sent.Length - offset >= 1 && sent[offset] != HandshakeRecord)
                return ReadResult.NotAHello;
            if (sent.Length - offset < 5)
                return ReadResult.NeedMore;
            var length = BinaryPrimitives.ReadUInt16BigEndian(sent[(offset + 3)..]);
            if (sent[offset + 1] != 3 || length == 0 || length > 16384 + 256)
                return ReadResult.NotAHello;
            var available = Math.Min(length, sent.Length - offset - 5);
            var fragment = sent.Slice(offset + 5, available);
            if (joined == null)
            {
                if (fragment.Length >= 1 && fragment[0] != ClientHelloMessage && fragment[0] != ServerHelloMessage)
                    return ReadResult.NotAHello;
                if (fragment.Length < 4)
                    return ReadResult.NeedMore;
                needed = 4 + ((fragment[1] << 16) | (fragment[2] << 8) | fragment[3]);
                if (needed > MaxBytes)
                    return ReadResult.NotAHello;
                if (fragment.Length >= needed)
                    return Parse(fragment[..needed], out hello) ? ReadResult.Read : ReadResult.NotAHello;
                joined = new byte[needed];
            }
            var take = Math.Min(fragment.Length, needed - joinedLength);
            fragment[..take].CopyTo(joined.AsSpan(joinedLength));
            joinedLength += take;
            if (joinedLength == needed)
                return Parse(joined, out hello) ? ReadResult.Read : ReadResult.NotAHello;
            if (available < length)
                return ReadResult.NeedMore;
            offset += 5 + length;
        }
    }

    /// <summary>The display name of a protocol version on the wire, such as <c>TLS 1.3</c> for <c>0x0304</c>.</summary>
    /// <param name="version">The version as on the wire.</param>
    public static string VersionName(int version) => version switch
    {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        0x0300 => "SSL 3.0",
        _ => $"0x{version:X4}",
    };

    /// <summary>The registered name of a cipher suite number, or the number as <c>0x1234</c> when .NET does not name it.</summary>
    /// <param name="cipherSuite">The cipher suite's number.</param>
    public static string CipherSuiteName(int cipherSuite)
        => Enum.IsDefined((TlsCipherSuite)cipherSuite) ? ((TlsCipherSuite)cipherSuite).ToString() : $"0x{cipherSuite:X4}";

    private static bool Parse(ReadOnlySpan<byte> message, out TlsHello? hello)
    {
        hello = null;
        var isClient = message[0] == ClientHelloMessage;
        var body = message[4..];
        if (body.Length < 2 + 32 + 1)
            return false;
        var version = (int)BinaryPrimitives.ReadUInt16BigEndian(body);
        var retry = !isClient && body.Slice(2, 32).SequenceEqual(HelloRetryRandom);
        var at = 2 + 32;
        if (!Skip(body, ref at, 1))
            return false;
        var cipherSuite = 0;
        if (isClient)
        {
            if (!Skip(body, ref at, 2) || !Skip(body, ref at, 1))
                return false;
        }
        else
        {
            if (body.Length < at + 3)
                return false;
            cipherSuite = BinaryPrimitives.ReadUInt16BigEndian(body[at..]);
            at += 3;
        }

        int? selected = null;
        var offered = new List<int>();
        var shares = new List<int>();
        if (body.Length >= at + 2)
        {
            var extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(body[at..]);
            at += 2;
            if (body.Length < at + extensionsLength)
                return false;
            var extensions = body.Slice(at, extensionsLength);
            while (extensions.Length >= 4)
            {
                var type = BinaryPrimitives.ReadUInt16BigEndian(extensions);
                var length = BinaryPrimitives.ReadUInt16BigEndian(extensions[2..]);
                if (extensions.Length < 4 + length)
                    return false;
                var data = extensions.Slice(4, length);
                extensions = extensions[(4 + length)..];
                switch (type)
                {
                    case ExtensionSupportedVersions when !isClient && data.Length >= 2:
                        version = BinaryPrimitives.ReadUInt16BigEndian(data);
                        break;
                    case ExtensionSupportedVersions when isClient && data.Length >= 1:
                        for (var i = 1; i + 1 < data.Length && i < 1 + data[0]; i += 2)
                        {
                            var offeredVersion = (int)BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
                            if (!TlsGroups.IsGrease(offeredVersion) && offeredVersion > version)
                                version = offeredVersion;
                        }
                        break;
                    case ExtensionKeyShare when !isClient && data.Length >= 2:
                        selected = BinaryPrimitives.ReadUInt16BigEndian(data);
                        break;
                    case ExtensionKeyShare when isClient && data.Length >= 2:
                        var entries = data[2..];
                        while (entries.Length >= 4)
                        {
                            var shareLength = BinaryPrimitives.ReadUInt16BigEndian(entries[2..]);
                            if (entries.Length < 4 + shareLength)
                                return false;
                            shares.Add(BinaryPrimitives.ReadUInt16BigEndian(entries));
                            entries = entries[(4 + shareLength)..];
                        }
                        break;
                    case ExtensionSupportedGroups when isClient && data.Length >= 2:
                        for (var i = 2; i + 1 < data.Length; i += 2)
                            offered.Add(BinaryPrimitives.ReadUInt16BigEndian(data[i..]));
                        break;
                }
            }
        }

        hello = new TlsHello(isClient, retry, version, cipherSuite, selected, offered, shares);
        return true;
    }

    private static bool Skip(ReadOnlySpan<byte> body, ref int at, int lengthBytes)
    {
        if (body.Length < at + lengthBytes)
            return false;
        var length = lengthBytes == 1 ? body[at] : BinaryPrimitives.ReadUInt16BigEndian(body[at..]);
        at += lengthBytes + length;
        return body.Length >= at;
    }
}
