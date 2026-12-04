namespace ModularCA.Shared.Net;

/// <summary>
/// Collects the first bytes one side of a connection sends until its hello message is read
/// (<see cref="TlsHello"/>), then stops looking. It never changes or holds back a byte: it is
/// given a copy of what passed. One instance watches one direction of one connection, and is
/// fed by one thread at a time, as a stream's reads or writes are.
/// </summary>
public sealed class TlsHelloCapture
{
    private byte[]? _buffer = new byte[2048];
    private int _length;
    private volatile bool _done;
    private volatile TlsHello? _hello;

    /// <summary>True once a hello was read or the bytes turned out not to be one; nothing is looked at after that.</summary>
    public bool Done => _done;

    /// <summary>The hello, once read; null before that and when the bytes were not a TLS handshake.</summary>
    public TlsHello? Hello => _hello;

    /// <summary>Gives the capture the bytes that just passed in its direction.</summary>
    /// <param name="bytes">The bytes, in order, with nothing skipped since the start of the connection.</param>
    public void Feed(ReadOnlySpan<byte> bytes)
    {
        if (_done || bytes.IsEmpty)
            return;
        var buffer = _buffer!;
        var take = Math.Min(bytes.Length, TlsHello.MaxBytes - _length);
        if (_length + take > buffer.Length)
        {
            Array.Resize(ref buffer, Math.Min(TlsHello.MaxBytes, Math.Max(buffer.Length * 2, _length + take)));
            _buffer = buffer;
        }
        bytes[..take].CopyTo(buffer.AsSpan(_length));
        _length += take;

        var result = TlsHello.TryRead(buffer.AsSpan(0, _length), out var hello);
        if (result == TlsHello.ReadResult.NeedMore && _length < TlsHello.MaxBytes)
            return;
        _hello = hello;
        _buffer = null;
        _done = true;
    }
}

/// <summary>
/// A stream that passes everything through to the stream under it and shows the first bytes of
/// each direction to a <see cref="TlsHelloCapture"/>. Placed between a socket and the TLS stack,
/// it learns the hello messages of the handshake that runs over it; once a capture is done the
/// cost is one flag read per call.
/// </summary>
public sealed class TlsHandshakeTapStream : Stream
{
    private readonly Stream _inner;

    /// <summary>Wraps a stream. The tap owns it: disposing the tap disposes the stream.</summary>
    /// <param name="inner">The transport the TLS handshake will run over.</param>
    /// <param name="received">Shown what is read from <paramref name="inner"/>; null to watch nothing.</param>
    /// <param name="sent">Shown what is written to <paramref name="inner"/>; null to watch nothing.</param>
    public TlsHandshakeTapStream(Stream inner, TlsHelloCapture? received, TlsHelloCapture? sent)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        Received = received;
        Sent = sent;
    }

    /// <summary>The capture of what the other side sent.</summary>
    public TlsHelloCapture? Received { get; }

    /// <summary>The capture of what this side sent.</summary>
    public TlsHelloCapture? Sent { get; }

    /// <inheritdoc />
    public override bool CanRead => _inner.CanRead;

    /// <inheritdoc />
    public override bool CanSeek => false;

    /// <inheritdoc />
    public override bool CanWrite => _inner.CanWrite;

    /// <inheritdoc />
    public override bool CanTimeout => _inner.CanTimeout;

    /// <inheritdoc />
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc />
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <inheritdoc />
    public override int ReadTimeout
    {
        get => _inner.ReadTimeout;
        set => _inner.ReadTimeout = value;
    }

    /// <inheritdoc />
    public override int WriteTimeout
    {
        get => _inner.WriteTimeout;
        set => _inner.WriteTimeout = value;
    }

    /// <inheritdoc />
    public override int Read(byte[] buffer, int offset, int count)
    {
        var read = _inner.Read(buffer, offset, count);
        if (Received is { Done: false } capture)
            capture.Feed(buffer.AsSpan(offset, read));
        return read;
    }

    /// <inheritdoc />
    public override int Read(Span<byte> buffer)
    {
        var read = _inner.Read(buffer);
        if (Received is { Done: false } capture)
            capture.Feed(buffer[..read]);
        return read;
    }

    /// <inheritdoc />
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc />
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => Received is { Done: false } capture ? ReadAndShowAsync(capture, buffer, cancellationToken) : _inner.ReadAsync(buffer, cancellationToken);

    /// <inheritdoc />
    public override void Write(byte[] buffer, int offset, int count)
    {
        if (Sent is { Done: false } capture)
            capture.Feed(buffer.AsSpan(offset, count));
        _inner.Write(buffer, offset, count);
    }

    /// <inheritdoc />
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (Sent is { Done: false } capture)
            capture.Feed(buffer);
        _inner.Write(buffer);
    }

    /// <inheritdoc />
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc />
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (Sent is { Done: false } capture)
            capture.Feed(buffer.Span);
        return _inner.WriteAsync(buffer, cancellationToken);
    }

    /// <inheritdoc />
    public override void Flush() => _inner.Flush();

    /// <inheritdoc />
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

    /// <inheritdoc />
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc />
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing)
            _inner.Dispose();
        base.Dispose(disposing);
    }

    /// <inheritdoc />
    public override async ValueTask DisposeAsync()
    {
        await _inner.DisposeAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    private async ValueTask<int> ReadAndShowAsync(TlsHelloCapture capture, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        capture.Feed(buffer.Span[..read]);
        return read;
    }
}
