using System.IO.Pipelines;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Shared.Net;

namespace ModularCA.Signer.Server;

/// <summary>
/// Makes a Kestrel HTTPS listener report the first TLS handshake it completes, to the
/// <see cref="TlsObservations"/> registered with the host. Two steps bracket <c>UseHttps</c>:
/// <see cref="UseTlsHelloTap"/> before it, which shows the server hello Kestrel writes to a
/// <see cref="TlsHelloCapture"/>, and <see cref="UseTlsObservation"/> after it, which runs once a
/// handshake has succeeded and records the protocol and cipher suite Kestrel reports with the
/// group of that hello. Once the kind is recorded each step is one flag read per connection. A
/// host with no <see cref="TlsObservations"/> registered gets neither step. It lives in this
/// assembly because both the signer's listener and the node's use it.
/// </summary>
public static class TlsObservationListener
{
    /// <summary>The sentence for a listener whose clients differ: the record is of one of them.</summary>
    public const string FirstClientOnly = "It is the listener's first connection: another client may negotiate differently.";

    /// <summary>
    /// Shows the first bytes the listener sends on each connection to a capture, until the
    /// kind's first handshake is recorded. Call it before <c>UseHttps</c>, and after anything
    /// that reads ahead of TLS.
    /// </summary>
    /// <param name="listenOptions">The listener.</param>
    /// <param name="kind">The kind of connection the listener accepts.</param>
    public static ListenOptions UseTlsHelloTap(this ListenOptions listenOptions, TlsConnectionKind kind)
    {
        ArgumentNullException.ThrowIfNull(listenOptions);
        listenOptions.Use(next =>
        {
            var observations = listenOptions.ApplicationServices.GetService<TlsObservations>();
            if (observations == null)
                return next;
            return context => observations.IsSettled(kind) ? next(context) : TapAsync(context, next);
        });
        return listenOptions;
    }

    /// <summary>
    /// Records the first completed handshake of the listener. Call it after <c>UseHttps</c>.
    /// </summary>
    /// <param name="listenOptions">The listener.</param>
    /// <param name="kind">The kind of connection the listener accepts.</param>
    /// <param name="detail">A sentence to add to the record; null for none.</param>
    public static ListenOptions UseTlsObservation(this ListenOptions listenOptions, TlsConnectionKind kind, string? detail = null)
    {
        ArgumentNullException.ThrowIfNull(listenOptions);
        listenOptions.Use(next =>
        {
            var observations = listenOptions.ApplicationServices.GetService<TlsObservations>();
            if (observations == null)
                return next;
            return context =>
            {
                if (!observations.IsSettled(kind) && context.Features.Get<ITlsHandshakeFeature>() is { } tls)
                    observations.Observe(kind, tls.Protocol, tls.NegotiatedCipherSuite, context.Features.Get<TlsHelloCapture>()?.Hello, detail);
                return next(context);
            };
        });
        return listenOptions;
    }

    private static async Task TapAsync(ConnectionContext context, ConnectionDelegate next)
    {
        var capture = new TlsHelloCapture();
        var transport = context.Transport;
        context.Features.Set(capture);
        context.Transport = new TappedTransport(transport.Input, new TapWriter(transport.Output, capture));
        try
        {
            await next(context);
        }
        finally
        {
            context.Transport = transport;
        }
    }

    private sealed class TappedTransport(PipeReader input, PipeWriter output) : IDuplexPipe
    {
        public PipeReader Input { get; } = input;

        public PipeWriter Output { get; } = output;
    }

    /// <summary>The connection's writer, unchanged in what it does, showing what is written to the capture until it is done.</summary>
    private sealed class TapWriter(PipeWriter inner, TlsHelloCapture capture) : PipeWriter
    {
        private Memory<byte> _handedOut;

        public override bool CanGetUnflushedBytes => inner.CanGetUnflushedBytes;

        public override long UnflushedBytes => inner.UnflushedBytes;

        public override Memory<byte> GetMemory(int sizeHint = 0)
        {
            var memory = inner.GetMemory(sizeHint);
            if (!capture.Done)
                _handedOut = memory;
            return memory;
        }

        public override Span<byte> GetSpan(int sizeHint = 0)
            => capture.Done ? inner.GetSpan(sizeHint) : GetMemory(sizeHint).Span;

        public override void Advance(int bytes)
        {
            if (!capture.Done && bytes > 0 && bytes <= _handedOut.Length)
                capture.Feed(_handedOut.Span[..bytes]);
            _handedOut = default;
            inner.Advance(bytes);
        }

        public override ValueTask<FlushResult> WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
        {
            if (!capture.Done)
                capture.Feed(source.Span);
            return inner.WriteAsync(source, cancellationToken);
        }

        public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default) => inner.FlushAsync(cancellationToken);

        public override void CancelPendingFlush() => inner.CancelPendingFlush();

        public override void Complete(Exception? exception = null) => inner.Complete(exception);

        public override ValueTask CompleteAsync(Exception? exception = null) => inner.CompleteAsync(exception);
    }
}
