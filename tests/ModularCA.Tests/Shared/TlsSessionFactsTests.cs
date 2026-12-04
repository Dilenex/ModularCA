using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Authentication;
using ModularCA.Shared.Net;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>Hello messages built byte by byte, as they are on the wire, for the tests of the reader.</summary>
internal static class TlsWire
{
    public const int Aes256GcmSha384 = 0x1302;
    public const int EcdheEcdsaAes256GcmSha384 = 0xC02C;

    private static byte[] U16(int value) => [(byte)(value >> 8), (byte)value];

    private static byte[] Extension(int type, params byte[][] parts)
    {
        var data = parts.SelectMany(p => p).ToArray();
        return [.. U16(type), .. U16(data.Length), .. data];
    }

    private static byte[] Handshake(byte type, byte[] body)
        => [type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];

    /// <summary>One handshake message split over records of at most <paramref name="fragment"/> bytes.</summary>
    public static byte[] Records(byte[] handshake, int fragment = 16384)
    {
        var records = new List<byte>();
        for (var at = 0; at < handshake.Length; at += fragment)
        {
            var take = Math.Min(fragment, handshake.Length - at);
            records.AddRange([22, 3, 3, .. U16(take)]);
            records.AddRange(handshake.AsSpan(at, take));
        }
        return [.. records];
    }

    /// <summary>A TLS 1.3 server hello; a hello retry request when <paramref name="retry"/>; no key share when <paramref name="group"/> is null.</summary>
    public static byte[] ServerHello13(int cipherSuite, int? group, bool retry = false, int keyLength = 32)
    {
        var random = retry
            ? Convert.FromHexString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
            : Enumerable.Repeat((byte)7, 32).ToArray();
        var share = group is not { } id ? []
            : retry ? Extension(51, U16(id))
            : Extension(51, U16(id), U16(keyLength), new byte[keyLength]);
        byte[] extensions = [.. Extension(43, U16(0x0304)), .. share];
        return Handshake(2, [3, 3, .. random, 32, .. new byte[32], .. U16(cipherSuite), 0, .. U16(extensions.Length), .. extensions]);
    }

    /// <summary>A TLS 1.2 server hello: no supported-versions extension and no key share.</summary>
    public static byte[] ServerHello12(int cipherSuite)
    {
        var extensions = Extension(0xFF01, [0]);
        return Handshake(2, [3, 3, .. Enumerable.Repeat((byte)9, 32), 0, .. U16(cipherSuite), 0, .. U16(extensions.Length), .. extensions]);
    }

    /// <summary>A client hello offering <paramref name="groups"/>, with a key share for each of <paramref name="shares"/>.</summary>
    public static byte[] ClientHello(int[] groups, int[] shares, bool tls13 = true)
    {
        var supported = Extension(10, U16(groups.Length * 2), groups.SelectMany(U16).ToArray());
        var entries = shares.SelectMany(g => (byte[])[.. U16(g), .. U16(32), .. new byte[32]]).ToArray();
        byte[] extensions = tls13
            ? [.. supported, .. Extension(43, [4], U16(0x0A0A), U16(0x0304)), .. Extension(51, U16(entries.Length), entries)]
            : supported;
        return Handshake(1, [3, 3, .. new byte[32], 0, .. U16(4), .. U16(Aes256GcmSha384), .. U16(EcdheEcdsaAes256GcmSha384), 1, 0, .. U16(extensions.Length), .. extensions]);
    }
}

/// <summary>
/// What a handshake is classified as, and what the hello reader makes of the bytes on the wire.
/// The rule under test: a TLS 1.3 session is post-quantum or classical only when its group is
/// known, and TLS 1.2 and earlier is always classical.
/// </summary>
public class TlsSessionFactsTests
{
    private static readonly DateTime At = new(2026, 12, 4, 10, 0, 0, DateTimeKind.Utc);

    [Theory]
    [InlineData(0x11EC, "X25519MLKEM768", TlsKeyExchangeClass.PostQuantumHybrid)]
    [InlineData(0x11EB, "SecP256r1MLKEM768", TlsKeyExchangeClass.PostQuantumHybrid)]
    [InlineData(0x11ED, "SecP384r1MLKEM1024", TlsKeyExchangeClass.PostQuantumHybrid)]
    [InlineData(0x0201, "MLKEM768", TlsKeyExchangeClass.PostQuantum)]
    [InlineData(0x001D, "x25519", TlsKeyExchangeClass.Classical)]
    [InlineData(0x0017, "secp256r1", TlsKeyExchangeClass.Classical)]
    [InlineData(0x0018, "secp384r1", TlsKeyExchangeClass.Classical)]
    [InlineData(0x0100, "ffdhe2048", TlsKeyExchangeClass.Classical)]
    public void Tls13_with_a_known_group_is_what_the_group_is(int group, string name, string classification)
    {
        var facts = TlsSessionFacts.From(SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, group, At);

        Assert.Equal(("TLS 1.3", "TLS_AES_256_GCM_SHA384", name, null, classification, At),
            (facts.Protocol, facts.CipherSuite, facts.KeyExchangeGroup, facts.KeyExchangeGroupNote, facts.Classification, facts.ObservedAtUtc));
    }

    [Fact]
    public void Tls13_without_a_group_is_not_known_and_never_classical()
    {
        var facts = TlsSessionFacts.From(SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, null, At);

        Assert.Null(facts.KeyExchangeGroup);
        Assert.Equal(TlsSessionFacts.GroupNotExposed, facts.KeyExchangeGroupNote);
        Assert.Equal(TlsKeyExchangeClass.NotKnown, facts.Classification);
        Assert.Equal("TLS 1.3, TLS_AES_256_GCM_SHA384; key exchange group not exposed by the platform API", facts.Describe());
    }

    [Fact]
    public void Tls13_with_a_group_number_this_version_does_not_know_is_not_known()
    {
        var facts = TlsSessionFacts.From(SslProtocols.Tls13, TlsCipherSuite.TLS_AES_128_GCM_SHA256, 0x4242, At);

        Assert.Equal("0x4242", facts.KeyExchangeGroup);
        Assert.Equal(TlsKeyExchangeClass.NotKnown, facts.Classification);
        Assert.NotNull(facts.KeyExchangeGroupNote);
    }

    [Theory]
    [InlineData(SslProtocols.Tls12, "TLS 1.2", null)]
    [InlineData(SslProtocols.Tls12, "TLS 1.2", 0x0017)]
    // A hybrid group number reported for TLS 1.2 does not make it post-quantum: no such exchange exists there.
    [InlineData(SslProtocols.Tls12, "TLS 1.2", 0x11EC)]
#pragma warning disable CS0618, SYSLIB0039 // The old protocols are named to classify a session that negotiated one.
    [InlineData(SslProtocols.Tls11, "TLS 1.1", null)]
    [InlineData(SslProtocols.Tls, "TLS 1.0", null)]
#pragma warning restore CS0618, SYSLIB0039
    public void Tls12_and_earlier_is_always_classical(SslProtocols protocol, string name, int? group)
    {
        var facts = TlsSessionFacts.From(protocol, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, group, At);

        Assert.Equal(name, facts.Protocol);
        Assert.Equal(TlsKeyExchangeClass.Classical, facts.Classification);
    }

    [Fact]
    public void Nothing_known_is_not_known()
    {
        var none = TlsSessionFacts.From((SslProtocols?)null, null, null, At);
        var noProtocol = TlsSessionFacts.From(SslProtocols.None, null, 0x11EC, At);

        Assert.Equal((null, null, null, TlsKeyExchangeClass.NotKnown), (none.Protocol, none.CipherSuite, none.KeyExchangeGroup, none.Classification));
        Assert.Equal((null, TlsKeyExchangeClass.NotKnown), (noProtocol.Protocol, noProtocol.Classification));
        Assert.Equal("an unknown protocol; key exchange group not exposed by the platform API", none.Describe());
    }

    [Theory]
    [InlineData("TLSv1.3", "TLS_AES_256_GCM_SHA384", "TLS 1.3", TlsKeyExchangeClass.NotKnown)]
    [InlineData("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384", "TLS 1.2", TlsKeyExchangeClass.Classical)]
    [InlineData("Tls13", "x", "TLS 1.3", TlsKeyExchangeClass.NotKnown)]
    [InlineData(" tlsv1.1 ", "x", "TLS 1.1", TlsKeyExchangeClass.Classical)]
    [InlineData("QUIC", "x", "QUIC", TlsKeyExchangeClass.NotKnown)]
    public void A_protocol_another_party_names_is_normalized_before_it_is_classified(string reported, string cipher, string protocol, string classification)
    {
        var facts = TlsSessionFacts.From(reported, cipher, null, At);

        Assert.Equal((protocol, cipher, classification), (facts.Protocol, facts.CipherSuite, facts.Classification));
    }

    [Fact]
    public void A_tls13_server_hello_names_the_group()
    {
        var bytes = TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, TlsGroups.X25519MlKem768, keyLength: 1120));

        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(bytes, out var hello));
        Assert.Equal((false, false, TlsHello.Tls13, TlsWire.Aes256GcmSha384, (int?)TlsGroups.X25519MlKem768),
            (hello!.IsClientHello, hello.IsHelloRetryRequest, hello.Version, hello.CipherSuite, hello.SelectedGroup));
        var facts = TlsSessionFacts.From(hello, At);
        Assert.Equal("TLS 1.3, TLS_AES_256_GCM_SHA384; key exchange group X25519MLKEM768 (post-quantum hybrid)", facts.Describe());
        Assert.Equal(TlsKeyExchangeClass.PostQuantumHybrid, facts.Classification);
    }

    [Fact]
    public void A_hello_retry_request_names_the_group_the_handshake_will_use()
    {
        var bytes = TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, 0x0018, retry: true));

        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(bytes, out var hello));
        Assert.True(hello!.IsHelloRetryRequest);
        Assert.Equal(0x0018, hello.SelectedGroup);
        Assert.Equal(TlsKeyExchangeClass.Classical, TlsSessionFacts.From(hello, At).Classification);
    }

    [Fact]
    public void A_tls13_server_hello_without_a_key_share_is_not_known()
    {
        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, null)), out var hello));

        var facts = TlsSessionFacts.From(hello!, At);
        Assert.Equal((null, TlsSessionFacts.GroupNotSent, TlsKeyExchangeClass.NotKnown), (facts.KeyExchangeGroup, facts.KeyExchangeGroupNote, facts.Classification));
    }

    [Fact]
    public void A_tls12_server_hello_names_no_group_and_is_classical()
    {
        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(TlsWire.Records(TlsWire.ServerHello12(TlsWire.EcdheEcdsaAes256GcmSha384)), out var hello));

        var facts = TlsSessionFacts.From(hello!, At);
        Assert.Equal(("TLS 1.2", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", null, TlsKeyExchangeClass.Classical),
            (facts.Protocol, facts.CipherSuite, facts.KeyExchangeGroup, facts.Classification));
    }

    [Fact]
    public void A_client_hello_lists_what_it_offers_and_what_it_sent_a_share_for()
    {
        var bytes = TlsWire.Records(TlsWire.ClientHello([0x2A2A, TlsGroups.X25519MlKem768, 0x001D, 0x0017], [0x2A2A, TlsGroups.X25519MlKem768, 0x001D]));

        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(bytes, out var hello));
        Assert.True(hello!.IsClientHello);
        Assert.Equal(TlsHello.Tls13, hello.Version);
        Assert.Equal([0x2A2A, TlsGroups.X25519MlKem768, 0x001D, 0x0017], hello.OfferedGroups);
        Assert.Equal([0x2A2A, TlsGroups.X25519MlKem768, 0x001D], hello.KeyShareGroups);
        Assert.Null(hello.SelectedGroup);
        Assert.True(TlsGroups.IsGrease(0x2A2A));
        Assert.False(TlsGroups.IsGrease(0x001D));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(100)]
    public void A_hello_split_over_records_and_fed_a_few_bytes_at_a_time_is_read_once_complete(int chunk)
    {
        var bytes = TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, TlsGroups.X25519MlKem768, keyLength: 1120), fragment: 300);
        var capture = new TlsHelloCapture();

        for (var at = 0; at < bytes.Length; at += chunk)
        {
            Assert.False(capture.Done);
            capture.Feed(bytes.AsSpan(at, Math.Min(chunk, bytes.Length - at)));
        }

        Assert.True(capture.Done);
        Assert.Equal(TlsGroups.X25519MlKem768, capture.Hello!.SelectedGroup);
        capture.Feed([1, 2, 3]);
        Assert.Equal(TlsGroups.X25519MlKem768, capture.Hello!.SelectedGroup);
    }

    [Fact]
    public void Bytes_that_are_not_a_handshake_end_the_capture_with_no_hello()
    {
        var http = new TlsHelloCapture();
        http.Feed("HTTP/1.1 200 Connection established\r\n\r\n"u8);
        var malformed = new TlsHelloCapture();
        var hello = TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, 0x001D));
        // The key share extension's length, made longer than the message.
        BinaryPrimitives.WriteUInt16BigEndian(hello.AsSpan(hello.Length - 38), 9999);
        malformed.Feed(hello);
        var endless = new TlsHelloCapture();
        for (var i = 0; i < 40 && !endless.Done; i++)
            endless.Feed(i == 0 ? [22, 3, 3, 0x40, 0x00, 2, 0x00, 0x40, 0x00] : new byte[1024]);

        Assert.True(http.Done);
        Assert.Null(http.Hello);
        Assert.True(malformed.Done);
        Assert.Null(malformed.Hello);
        Assert.True(endless.Done);
        Assert.Null(endless.Hello);
    }

    [Fact]
    public async Task The_tap_passes_every_byte_through_and_shows_each_direction_to_its_capture()
    {
        var hello = TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, 0x001D));
        var client = TlsWire.Records(TlsWire.ClientHello([0x001D], [0x001D]));
        var inner = new Duplex(hello);
        await using var tap = new TlsHandshakeTapStream(inner, new TlsHelloCapture(), new TlsHelloCapture());

        await tap.WriteAsync(client);
        tap.Write(new byte[] { 1, 2, 3 }, 0, 3);
        var read = new byte[hello.Length];
        var first = await tap.ReadAsync(read.AsMemory(0, 10));
        var rest = tap.Read(read, 10, read.Length - 10);

        Assert.Equal(hello, read);
        Assert.Equal(hello.Length, first + rest);
        Assert.Equal([.. client, 1, 2, 3], inner.Written.ToArray());
        Assert.Equal(0x001D, tap.Received!.Hello!.SelectedGroup);
        Assert.Equal([0x001D], tap.Sent!.Hello!.OfferedGroups);
    }

    private sealed class Duplex(byte[] toRead) : MemoryStream(toRead)
    {
        public MemoryStream Written { get; } = new();

        public override void Write(byte[] buffer, int offset, int count) => Written.Write(buffer, offset, count);

        public override void Write(ReadOnlySpan<byte> buffer) => Written.Write(buffer);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Written.Write(buffer.Span);
            return ValueTask.CompletedTask;
        }
    }
}
