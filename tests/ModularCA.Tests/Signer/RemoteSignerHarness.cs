using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Signing;
using ModularCA.Signer.Client;
using ModularCA.Signer.Identity;
using ModularCA.Signer.Server;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The identities a test signer channel runs on, generated once per test run the way
/// <c>--init-identity</c> and <c>--issue-node-identity</c> generate them: one identity CA, a
/// server certificate for loopback, the node's client certificate, and a second client
/// certificate the same CA issued that no signer pins, to prove the pin is on the key and not
/// on the chain.
/// </summary>
internal sealed class RemoteSignerIdentity
{
    public static readonly RemoteSignerIdentity Instance = new();

    public X509Certificate2 IdentityCa { get; }
    public X509Certificate2 Server { get; }
    public X509Certificate2 Client { get; }
    public X509Certificate2 UnpinnedClient { get; }
    public string ServerPin => SpkiPin.Compute(Server);
    public string ClientPin => SpkiPin.Compute(Client);

    private RemoteSignerIdentity()
    {
        var now = DateTimeOffset.UtcNow;
        IdentityCa = SignerIdentity.CreateIdentityCa(now);
        Server = SignerIdentity.IssueServerCertificate(IdentityCa, "127.0.0.1", now);
        Client = SignerIdentity.IssueClientCertificate(IdentityCa, now);
        UnpinnedClient = SignerIdentity.IssueClientCertificate(IdentityCa, now);

        // .NET decodes a certificate's extended key usages on first read, and not safely when two
        // threads read first at once: one can see an empty list, and Kestrel then refuses the
        // server certificate. Signers start beside each other over these, so they are read here.
        foreach (var certificate in new[] { IdentityCa, Server, Client, UnpinnedClient })
            foreach (var usages in certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>())
                _ = usages.EnhancedKeyUsages.Count;
    }
}

/// <summary>
/// A signer role hosted in the test process on a loopback port: the real Kestrel listener
/// with mutual TLS, the real gRPC service, over whatever <see cref="ISigningService"/> the
/// test supplies. <see cref="Connect"/> opens a <see cref="RemoteSigningService"/> to it with
/// the identity and pin the test chooses, so a test can present the wrong client or expect the
/// wrong server and watch the handshake refuse it.
/// </summary>
internal sealed class HostedSigner : IAsyncDisposable
{
    private readonly WebApplication _app;

    public Uri Endpoint { get; }
    public int Port => Endpoint.Port;

    /// <summary>The hosted signer's configuration, for tests of how the host is built.</summary>
    internal Microsoft.Extensions.Configuration.IConfiguration Configuration => _app.Configuration;

    private HostedSigner(WebApplication app, Uri endpoint)
    {
        _app = app;
        Endpoint = endpoint;
    }

    /// <summary>
    /// Starts a signer over <paramref name="signer"/> on <paramref name="port"/> (0 for any
    /// free port), admitting the client whose pin is <paramref name="pinnedClientSpki"/>: the
    /// test node's by default. With <paramref name="journal"/> the host serves that journal of
    /// keystore events, as a signer in its own directory does; with <paramref name="hsm"/> its
    /// health answer carries those HSM settings, as the signer role's does.
    /// </summary>
    public static async Task<HostedSigner> StartAsync(ISigningService signer, int port = 0, string? pinnedClientSpki = null, ISignerEventJournal? journal = null, SignerHsmStatus? hsm = null)
    {
        var identity = RemoteSignerIdentity.Instance;
        var options = new SignerServerOptions(IPAddress.Loopback, port, identity.Server, pinnedClientSpki ?? identity.ClientPin);
        var app = SignerServerHost.Build(options, builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(signer);
            if (journal != null)
                builder.Services.AddSingleton(journal);
            if (hsm != null)
                builder.Services.AddSingleton(hsm);
        });
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return new HostedSigner(app, new Uri(address.Replace("[::1]", "127.0.0.1").Replace("0.0.0.0", "127.0.0.1")));
    }

    /// <summary>Starts the signer role's in-process signer over a test world, failing closed on its audit as the role does.</summary>
    public static Task<HostedSigner> StartAsync(SignerTestWorld world, ISignerAuditSink? audit = null, int port = 0, string? pinnedClientSpki = null, ISignerEventJournal? journal = null)
        => StartAsync(InProcessOver(world, audit), port, pinnedClientSpki, journal);

    /// <summary>The signer the signer role would run over a test world: over its keystore files when it has them.</summary>
    public static ISigningService InProcessOver(SignerTestWorld world, ISignerAuditSink? audit = null)
        => world.CreateInProcessSigner(audit, failClosedOnAuditFailure: true);

    /// <summary>Opens a client to this signer as the test node, or as whoever <paramref name="clientCertificate"/> is, trusting the pin given.</summary>
    public RemoteSigningService Connect(X509Certificate2? clientCertificate = null, string? pinnedServerSpki = null)
        => ConnectTo(Endpoint, clientCertificate, pinnedServerSpki);

    /// <summary>Opens a client to <paramref name="endpoint"/>, which need not be listening.</summary>
    public static RemoteSigningService ConnectTo(Uri endpoint, X509Certificate2? clientCertificate = null, string? pinnedServerSpki = null)
    {
        var identity = RemoteSignerIdentity.Instance;
        var options = new RemoteSignerOptions(endpoint, clientCertificate ?? identity.Client, pinnedServerSpki ?? identity.ServerPin)
        {
            CallTimeout = TimeSpan.FromSeconds(60),
            TransferTimeout = TimeSpan.FromSeconds(60),
            ConnectTimeout = TimeSpan.FromSeconds(3),
        };
        return new RemoteSigningService(options, NullLogger<RemoteSigningService>.Instance);
    }

    /// <summary>Stops the listener; the port is free again and the client sees the signer as down.</summary>
    public Task StopAsync() => _app.StopAsync();

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

/// <summary>
/// The test classes that host a gRPC signer on loopback. They run one at a time among
/// themselves, beside the rest of the suite. They used to run alone, after everything else,
/// because a starved thread pool let calls miss their deadline; the test project now starts
/// with enough thread pool threads (<c>ThreadPoolMinThreads</c> in its project file) that a
/// burst of blocked work elsewhere does not hold a handshake up.
/// </summary>
[CollectionDefinition(Name)]
public sealed class RemoteSignerCollection
{
    /// <summary>The collection's name.</summary>
    public const string Name = "Remote signer";
}

/// <summary>
/// The hosted signers of a remote contract class, one per test world, kept for the class: the
/// suite asks for a signer many times over the same world, and a Kestrel host per call would be
/// the slowest thing in the suite. A world that restarted is another world and gets a signer of
/// its own. The shared world and its signer are built before the first
/// test runs, so no test pays for them inside its call deadline; another world's signer is
/// started asynchronously on first use. All of them stop with the class.
/// </summary>
public sealed class RemoteSignerFixture : IAsyncLifetime
{
    private readonly ConcurrentDictionary<Guid, Task<(HostedSigner Host, RemoteSigningService Client)>> _byWorld = new();

    /// <summary>The world the class's read-only tests share.</summary>
    internal SignerTestWorld SharedWorld { get; private set; } = null!;

    /// <inheritdoc />
    public async Task InitializeAsync()
    {
        SharedWorld = SignerTestWorld.Create();
        await ForAsync(SharedWorld);
    }

    /// <summary>The remote client bound to the signer hosted over <paramref name="world"/>.</summary>
    internal async Task<RemoteSigningService> ForAsync(SignerTestWorld world)
        => (await _byWorld.GetOrAdd(world.Instance, _ => StartAsync(world))).Client;

    private static async Task<(HostedSigner Host, RemoteSigningService Client)> StartAsync(SignerTestWorld world)
    {
        var host = await HostedSigner.StartAsync(world);
        return (host, host.Connect());
    }

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        foreach (var started in _byWorld.Values)
        {
            var (host, client) = await started;
            client.Dispose();
            await host.DisposeAsync();
        }
    }
}

/// <summary>
/// A loopback TCP relay that holds its own port for its whole life and forwards each connection
/// to <see cref="Target"/>, or closes it at once while there is none. A test that needs a signer
/// to go away and come back at the same address points the client here and swaps the signer
/// behind it, so no port is released and rebound.
/// </summary>
internal sealed class LoopbackRelay : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<TcpClient, byte> _open = new();
    private readonly Task _accepting;
    private volatile Uri? _target;

    public LoopbackRelay()
    {
        _listener.Start();
        Endpoint = new Uri($"https://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");
        _accepting = AcceptAsync();
    }

    /// <summary>The relay's own address, stable for its life.</summary>
    public Uri Endpoint { get; }

    /// <summary>Where new connections are forwarded; null closes each as it arrives.</summary>
    public Uri? Target { get => _target; set => _target = value; }

    /// <summary>Closes every forwarded connection, as a signer that went away would.</summary>
    public void Drop()
    {
        foreach (var connection in _open.Keys)
            connection.Dispose();
    }

    private async Task AcceptAsync()
    {
        while (true)
        {
            TcpClient inbound;
            try
            {
                inbound = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception) when (_stop.IsCancellationRequested)
            {
                return;
            }
            _ = RelayAsync(inbound);
        }
    }

    private async Task RelayAsync(TcpClient inbound)
    {
        using (inbound)
        {
            if (Target is not { } target)
                return;
            using var outbound = new TcpClient();
            _open[inbound] = 0;
            _open[outbound] = 0;
            try
            {
                await outbound.ConnectAsync(target.Host, target.Port, _stop.Token);
                var client = inbound.GetStream();
                var server = outbound.GetStream();
                await Task.WhenAny(client.CopyToAsync(server, _stop.Token), server.CopyToAsync(client, _stop.Token));
            }
            catch (Exception)
            {
            }
            finally
            {
                _open.TryRemove(inbound, out _);
                _open.TryRemove(outbound, out _);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        _listener.Stop();
        Drop();
        await _accepting;
        _stop.Dispose();
    }
}
