using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace ModularCA.Shared.Net;

/// <summary>
/// Makes an HTTP handler report the first TLS handshake it completes. The handler's own
/// extension points are used: its connect callback opens the socket as the handler would and,
/// until the kind is recorded, places a <see cref="TlsHandshakeTapStream"/> under the TLS stack
/// to read the server hello; its plaintext stream filter, which runs once the handshake has
/// succeeded, reads the protocol and cipher suite from the <see cref="SslStream"/> and records
/// them with the group. After that a connection costs one flag read in each callback.
/// </summary>
public static class TlsObservingHttp
{
    /// <summary>
    /// A handler with the framework's defaults that reports its first TLS handshake, for a named
    /// client of the HTTP client factory. Its pooled connections live two minutes, as the
    /// factory's own default handler's do.
    /// </summary>
    /// <param name="observations">Where the first handshake is recorded.</param>
    /// <param name="kind">The kind of connection the handler makes.</param>
    public static SocketsHttpHandler CreateHandler(TlsObservations observations, TlsConnectionKind kind)
    {
        var handler = new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(2) };
        Attach(handler, observations, kind);
        return handler;
    }

    /// <summary>
    /// Attaches the observation to a handler that has no connect callback or plaintext stream
    /// filter of its own.
    /// </summary>
    /// <param name="handler">The handler, before its first request.</param>
    /// <param name="observations">Where the first handshake is recorded.</param>
    /// <param name="kind">The kind of connection the handler makes.</param>
    /// <exception cref="InvalidOperationException">The handler already has one of the two callbacks.</exception>
    public static void Attach(SocketsHttpHandler handler, TlsObservations observations, TlsConnectionKind kind)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(observations);
        if (handler.ConnectCallback != null || handler.PlaintextStreamFilter != null)
            throw new InvalidOperationException("The handler already has a connect callback or a plaintext stream filter.");

        var captures = new ConditionalWeakTable<HttpRequestMessage, TlsHelloCapture>();

        handler.ConnectCallback = async (context, cancellationToken) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(context.DnsEndPoint, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
            var stream = new NetworkStream(socket, ownsSocket: true);
            if (observations.IsSettled(kind) || context.InitialRequestMessage.RequestUri?.Scheme != Uri.UriSchemeHttps)
                return stream;
            var capture = new TlsHelloCapture();
            captures.AddOrUpdate(context.InitialRequestMessage, capture);
            return new TlsHandshakeTapStream(stream, capture, null);
        };

        handler.PlaintextStreamFilter = (context, _) =>
        {
            if (!observations.IsSettled(kind) && context.PlaintextStream is SslStream tls)
            {
                captures.TryGetValue(context.InitialRequestMessage, out var capture);
                captures.Remove(context.InitialRequestMessage);
                observations.Observe(kind, tls.SslProtocol, tls.NegotiatedCipherSuite, capture?.Hello);
            }
            return ValueTask.FromResult(context.PlaintextStream);
        };
    }
}
