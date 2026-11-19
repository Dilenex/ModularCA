using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// How a test gets a TCP port without the race of "bind port 0, read the number, close the
/// socket, bind the number later": between the close and the later bind the operating system
/// is free to give the same number to anyone, another test's listener or an outgoing
/// connection, and the later bind then fails with "address already in use". In order of
/// preference:
/// <list type="number">
/// <item>
/// A listener the test owns binds port 0 itself and the test reads the port back once it is
/// listening (<see cref="BoundPort"/> for a Kestrel endpoint). Nothing is released, so nothing
/// can be taken.
/// </item>
/// <item>
/// A port nothing may listen on is held for as long as the test needs it closed
/// (<see cref="Closed"/>).
/// </item>
/// <item>
/// Code that must be given a number before it binds gets one from <see cref="Next"/>, and a
/// start the test can repeat is repeated with new numbers when the bind still fails
/// (<see cref="StartAsync{T}"/>).
/// </item>
/// </list>
/// </summary>
internal static class TestPorts
{
    /// <summary>
    /// The first port <see cref="Next"/> hands out. The range 20000 to 31999 is below the ports
    /// an operating system gives to port-0 binds and outgoing connections (from 32768 on Linux,
    /// from 49152 on Windows), so neither a listener that binds port 0 nor a database
    /// connection is given one of these numbers by chance.
    /// </summary>
    private const int First = 20000;

    /// <summary>How many ports the range holds.</summary>
    private const int Count = 12000;

    private static readonly object Gate = new();
    private static readonly HashSet<int> Given = [];

    /// <summary>
    /// A loopback port number for code that has to be told its port before it binds. It is not
    /// held: it is a number nothing could bind a moment ago, from outside the range the
    /// operating system assigns from, and one this process has not handed out before and will
    /// not hand out again. The choice is random, so another test process on the same machine
    /// is unlikely to pick the same one. A collision is still possible (another process may bind
    /// the number first); a start that can be repeated should go through
    /// <see cref="StartAsync{T}"/>.
    /// </summary>
    public static int Next()
    {
        lock (Gate)
        {
            for (var attempt = 0; attempt < Count * 4 && Given.Count < Count; attempt++)
            {
                var port = First + Random.Shared.Next(Count);
                if (Given.Add(port) && CanBind(port))
                    return port;
            }
        }
        throw new InvalidOperationException($"No loopback port from {First} to {First + Count - 1} is left to hand out.");
    }

    /// <summary>
    /// Whether <paramref name="port"/> can be bound now, on loopback and on every address. False
    /// also for a port the operating system keeps back (a Windows excluded range refuses the
    /// bind).
    /// </summary>
    private static bool CanBind(int port)
    {
        foreach (var address in new[] { IPAddress.Loopback, IPAddress.Any })
        {
            try
            {
                using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
                probe.Bind(new IPEndPoint(address, port));
            }
            catch (SocketException)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// A loopback port that refuses connections until the returned object is disposed. Dispose
    /// it when the test no longer needs the port closed.
    /// </summary>
    public static ClosedPort Closed() => new();

    /// <summary>
    /// The port a Kestrel endpoint was given. For an endpoint added with port 0, call it after
    /// the host has started: Kestrel then puts the port it bound into the endpoint's options.
    /// </summary>
    /// <param name="listen">The options the endpoint's <c>Listen</c> callback received.</param>
    public static int BoundPort(ListenOptions listen)
    {
        var port = listen.IPEndPoint?.Port ?? 0;
        if (port == 0)
            throw new InvalidOperationException("The endpoint has no port yet: read it after the host has started.");
        return port;
    }

    /// <summary>
    /// Whether <paramref name="exception"/>, or one it wraps, says a listener could not bind
    /// because the address is taken (or, on Windows, has since been reserved).
    /// </summary>
    public static bool IsAddressInUse(Exception? exception)
    {
        for (var e = exception; e != null; e = e.InnerException)
        {
            if (e is AddressInUseException or SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse or SocketError.AccessDenied })
                return true;
            if (e is AggregateException aggregate && aggregate.InnerExceptions.Any(IsAddressInUse))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Runs <paramref name="start"/>, which takes its port numbers from <see cref="Next"/> and
    /// cleans up after itself when it throws, and runs it again when a bind fails because the
    /// address is taken. Any other failure, and the last of <paramref name="attempts"/>, is
    /// thrown as it is.
    /// </summary>
    /// <param name="start">Starts the listener; called once per attempt, so it must ask for new ports each time.</param>
    /// <param name="attempts">How many times to try in all.</param>
    public static async Task<T> StartAsync<T>(Func<Task<T>> start, int attempts = 5)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return await start();
            }
            catch (Exception ex) when (attempt < attempts && IsAddressInUse(ex))
            {
                // Another process bound the number first: the next attempt asks for new ones.
            }
        }
    }
}

/// <summary>
/// A loopback port that is closed and stays closed: a socket is bound to it and never listens,
/// so a connection to it is refused, and nothing else can bind it, until this is disposed. For a
/// test of what happens when nothing answers. A number that was only free when it was read can
/// be bound by another test before it is used; this one cannot.
/// </summary>
internal sealed class ClosedPort : IDisposable
{
    private readonly Socket _v4;
    private readonly Socket? _v6;

    /// <summary>Takes a port from the operating system and holds it on <c>127.0.0.1</c> and, where IPv6 is there, on <c>::1</c>.</summary>
    public ClosedPort()
    {
        // The same number is wanted on ::1, so a client given "localhost" finds it closed on
        // both. The number comes from the IPv4 bind; when ::1 has it taken, another is asked for.
        for (var attempt = 1; ; attempt++)
        {
            var v4 = Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var port = ((IPEndPoint)v4.LocalEndPoint!).Port;
            try
            {
                _v6 = Socket.OSSupportsIPv6 ? Bind(new IPEndPoint(IPAddress.IPv6Loopback, port)) : null;
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AddressAlreadyInUse && attempt < 20)
            {
                v4.Dispose();
                continue;
            }
            catch (SocketException)
            {
                // No usable IPv6 loopback on this host: IPv4 alone is held.
                _v6 = null;
            }
            _v4 = v4;
            Port = port;
            return;
        }
    }

    /// <summary>The port; connections to it are refused.</summary>
    public int Port { get; }

    private static Socket Bind(IPEndPoint endpoint)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
        try
        {
            socket.Bind(endpoint);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Releases the port.</summary>
    public void Dispose()
    {
        _v4.Dispose();
        _v6?.Dispose();
    }
}
