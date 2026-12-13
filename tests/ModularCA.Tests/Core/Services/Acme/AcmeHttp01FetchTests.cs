using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ModularCA.Core.Services.Acme;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// The http-01 fetch reads a bounded body within one deadline. It used to read the body with no
/// size cap and no timeout once the headers were in (<see cref="HttpClient.Timeout"/> does not
/// cover a body read after <see cref="HttpCompletionOption.ResponseHeadersRead"/>), so a host that
/// sent headers and then dripped or flooded the body held a validation, its memory and a thread
/// for as long as it liked. Each case runs against a real listener on the loopback address.
/// </summary>
public class AcmeHttp01FetchTests
{
    private const string WellKnown = "/.well-known/acme-challenge/tok";
    private const string Expected = "tok.thumb";

    /// <summary>
    /// A minimal HTTP/1.1 server on the loopback addresses that hands each request's path and
    /// stream to <c>respond</c>. With both loopbacks it listens on <c>127.0.0.1</c> and
    /// <c>::1</c> on one port, so a redirect to <c>localhost</c> reaches it whichever address the
    /// name resolves to first.
    /// </summary>
    private sealed class StubServer : IAsyncDisposable
    {
        private readonly List<TcpListener> _listeners = [];
        private readonly CancellationTokenSource _stop = new();
        private readonly Func<string, Stream, CancellationToken, Task> _respond;

        public int Port { get; }

        public StubServer(Func<string, Stream, CancellationToken, Task> respond, bool bothLoopbacks = false)
        {
            _respond = respond;
            for (var attempt = 0; ; attempt++)
            {
                var v4 = new TcpListener(IPAddress.Loopback, 0);
                v4.Start();
                var port = ((IPEndPoint)v4.LocalEndpoint).Port;
                if (!bothLoopbacks)
                {
                    _listeners.Add(v4);
                    Port = port;
                    break;
                }
                try
                {
                    var v6 = new TcpListener(IPAddress.IPv6Loopback, port);
                    v6.Start();
                    _listeners.Add(v4);
                    _listeners.Add(v6);
                    Port = port;
                    break;
                }
                catch (SocketException) when (attempt < 20)
                {
                    v4.Stop();
                }
            }
            foreach (var listener in _listeners)
                _ = AcceptLoopAsync(listener);
        }

        private async Task AcceptLoopAsync(TcpListener listener)
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(_stop.Token); }
                catch { return; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        try
                        {
                            var stream = client.GetStream();
                            var path = await ReadRequestPathAsync(stream, _stop.Token);
                            await _respond(path, stream, _stop.Token);
                        }
                        catch
                        {
                            // The client hung up, which is the point of several of these tests.
                        }
                    }
                });
            }
        }

        private static async Task<string> ReadRequestPathAsync(Stream stream, CancellationToken ct)
        {
            var received = new List<byte>();
            var one = new byte[1];
            while (!(received.Count >= 4 && received[^4] == '\r' && received[^3] == '\n' && received[^2] == '\r' && received[^1] == '\n'))
            {
                if (await stream.ReadAsync(one, ct) == 0) break;
                received.Add(one[0]);
            }
            var requestLine = Encoding.ASCII.GetString(received.ToArray()).Split("\r\n")[0];
            return requestLine.Split(' ')[1];
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            foreach (var listener in _listeners)
                listener.Stop();
            _stop.Dispose();
        }
    }

    private static Task WriteAsync(Stream stream, string text, CancellationToken ct)
        => stream.WriteAsync(Encoding.ASCII.GetBytes(text), ct).AsTask();

    /// <summary>Headers with a declared length, then one byte every 200 ms, which would take minutes.</summary>
    private static async Task DripAsync(Stream stream, CancellationToken ct)
    {
        await WriteAsync(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n", ct);
        for (var i = 0; i < 1000; i++)
        {
            await WriteAsync(stream, "a", ct);
            await Task.Delay(200, ct);
        }
    }

    private static Task<(bool ok, bool conflicting, string detail)> FetchAsync(StubServer server, TimeSpan timeout)
        => AcmeChallengeService.FetchKeyAuthzAsync(IPAddress.Loopback, "localhost", WellKnown, Expected,
            timeout, allowPrivateAddresses: true, port: server.Port);

    [Fact]
    public async Task The_expected_key_authorization_is_accepted()
    {
        await using var server = new StubServer((_, s, ct) =>
            WriteAsync(s, $"HTTP/1.1 200 OK\r\nContent-Length: {Expected.Length + 1}\r\n\r\n{Expected}\n", ct));

        var (ok, conflicting, detail) = await FetchAsync(server, TimeSpan.FromSeconds(5));

        Assert.True(ok, detail);
        Assert.False(conflicting);
    }

    /// <summary>A body that declares a length over the limit is refused before any of it is read, as a conflicting answer.</summary>
    [Fact]
    public async Task A_body_declared_longer_than_the_limit_is_a_conflicting_answer()
    {
        await using var server = new StubServer(async (_, s, ct) =>
        {
            await WriteAsync(s, "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n", ct);
            await WriteAsync(s, Expected + new string('a', 1000000 - Expected.Length), ct);
        });

        var (ok, conflicting, detail) = await FetchAsync(server, TimeSpan.FromSeconds(5));

        Assert.False(ok);
        Assert.True(conflicting);
        Assert.Contains($"longer than {AcmeChallengeService.MaxKeyAuthorizationBodyBytes} bytes", detail);
    }

    /// <summary>A chunked body declares no length; it is read one byte past the limit and no further.</summary>
    [Fact]
    public async Task A_chunked_body_over_the_limit_is_a_conflicting_answer()
    {
        await using var server = new StubServer(async (_, s, ct) =>
        {
            await WriteAsync(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", ct);
            for (var i = 0; i < 1000; i++)
                await WriteAsync(s, $"400\r\n{new string('a', 1024)}\r\n", ct);
            await WriteAsync(s, "0\r\n\r\n", ct);
        });

        var (ok, conflicting, detail) = await FetchAsync(server, TimeSpan.FromSeconds(5));

        Assert.False(ok);
        Assert.True(conflicting, detail);
    }

    /// <summary>A body dripped after prompt headers is cut off at the deadline instead of being waited for.</summary>
    [Fact]
    public async Task A_dripped_body_is_cut_off_at_the_deadline()
    {
        await using var server = new StubServer((_, s, ct) => DripAsync(s, ct));
        var clock = Stopwatch.StartNew();

        var (ok, conflicting, detail) = await FetchAsync(server, TimeSpan.FromSeconds(2));

        Assert.False(ok);
        Assert.False(conflicting);
        Assert.Contains("no complete answer within 2 s", detail);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(15), $"the fetch took {clock.Elapsed}");
    }

    /// <summary>
    /// The redirect hop is under the same deadline and the same bound: the target of an allowed
    /// redirect that drips its body is cut off too.
    /// </summary>
    [Fact]
    public async Task A_redirect_target_that_drips_is_cut_off_at_the_deadline()
    {
        StubServer? server = null;
        server = new StubServer(async (path, s, ct) =>
        {
            if (path == WellKnown)
                await WriteAsync(s, $"HTTP/1.1 302 Found\r\nLocation: http://localhost:{server!.Port}{WellKnown}?hop=1\r\nContent-Length: 0\r\n\r\n", ct);
            else
                await DripAsync(s, ct);
        }, bothLoopbacks: true);
        await using var _ = server;
        var clock = Stopwatch.StartNew();

        var (ok, conflicting, detail) = await FetchAsync(server, TimeSpan.FromSeconds(2));

        Assert.False(ok);
        Assert.False(conflicting);
        Assert.Contains("no complete answer within 2 s", detail);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(15), $"the fetch took {clock.Elapsed}");
    }

    /// <summary>The redirect target's body is held to the same size limit.</summary>
    [Fact]
    public async Task A_redirect_target_over_the_limit_is_a_conflicting_answer()
    {
        StubServer? server = null;
        server = new StubServer(async (path, s, ct) =>
        {
            if (path == WellKnown)
                await WriteAsync(s, $"HTTP/1.1 301 Moved Permanently\r\nLocation: http://localhost:{server!.Port}{WellKnown}?hop=1\r\nContent-Length: 0\r\n\r\n", ct);
            else
                await WriteAsync(s, $"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n{new string('a', 5000)}", ct);
        }, bothLoopbacks: true);
        await using var _ = server;

        var (ok, conflicting, detail) = await FetchAsync(server, TimeSpan.FromSeconds(5));

        Assert.False(ok);
        Assert.True(conflicting, detail);
    }

    /// <summary>The reader itself: exactly the limit is read, one byte more is refused.</summary>
    [Fact]
    public async Task The_bounded_reader_reads_up_to_the_limit_and_refuses_one_byte_more()
    {
        using var atLimit = new StreamContent(new MemoryStream(new byte[16]));
        using var overLimit = new StreamContent(new MemoryStream(new byte[17]));

        Assert.Equal(16, (await AcmeChallengeService.ReadBoundedBodyAsync(atLimit, 16, CancellationToken.None))!.Length);
        Assert.Null(await AcmeChallengeService.ReadBoundedBodyAsync(overLimit, 16, CancellationToken.None));
    }
}
