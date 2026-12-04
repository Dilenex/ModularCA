using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Shared.Net;
using ModularCA.Shared.Signing;
using ModularCA.Signer.Server;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using Xunit;
using Xunit.Abstractions;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Which key-exchange group a TLS handshake over loopback negotiates, and what of it the product
/// can see (roadmap Q0.2). One side or both are the platform's TLS stack (<see cref="SslStream"/>:
/// Schannel on Windows, OpenSSL on Linux) with a classical ECDSA P-256 certificate; the group is
/// the platform's choice, not the product's, so these tests measure. Each prints everything it
/// observes, one fact per line prefixed <c>TLSFACT</c>, and asserts only what must hold on every
/// host: a protocol and a cipher suite are reported; what the platform API reports agrees with
/// the hello messages read off the wire; and a session is classified post-quantum only when a
/// group was read and is one.
/// </summary>
public sealed class TlsKeyExchangeLoopbackTests(ITestOutputHelper output)
{
    private const string Host = "ca.lab.example";

    private static readonly int[] HybridOnly = [TlsGroups.X25519MlKem768];
    private static readonly int[] HybridThenClassical = [TlsGroups.X25519MlKem768, 0x001D, 0x0017];

    private static (X509Certificate2 Certificate, BcCertificate Bc, AsymmetricKeyParameter Key) ClassicalServer()
    {
        var keys = ChainForge.Keys("P-256", "tls-facts-server");
        var name = $"O=Example Lab,CN={Host}";
        var spec = new CertSpec { Subject = name, KeyUsage = KeyUsage.DigitalSignature, Eku = [ChainForge.ServerAuth] };
        spec.Sans.Add(ChainForge.Dns(Host));
        spec.Sans.Add(ChainForge.Dns("localhost"));
        var certificate = ChainForge.Issue(spec, keys.Public, name, keys);
        return (X509CertificateLoader.LoadPkcs12(Pkcs12Codec.Write("loopback", keys.Private, [certificate], "pw"), "pw"), certificate, keys.Private);
    }

    private void Print(string scenario, string side, string name, object? value)
        => output.WriteLine($"TLSFACT {scenario} {side} {name}={value ?? "<null>"}");

    private static string Names(IEnumerable<int> groups)
        => string.Join(",", groups.Select(g => TlsGroups.IsGrease(g) ? "GREASE" : TlsGroups.Name(g)));

    private static string Text(Exception? exception)
    {
        if (exception == null)
            return "ok";
        var parts = new List<string>();
        for (var e = exception; e != null; e = e.InnerException)
            parts.Add($"{e.GetType().Name}: {e.Message.Trim()}");
        return string.Join(" <- ", parts);
    }

    private void Platform(string scenario)
    {
        Print(scenario, "host", "os", RuntimeInformation.OSDescription);
        Print(scenario, "host", "runtime", RuntimeInformation.FrameworkDescription);
        if (OperatingSystem.IsLinux())
            Print(scenario, "host", "openssl", $"0x{System.Security.Cryptography.SafeEvpPKeyHandle.OpenSslVersion:X}");
    }

    /// <summary>Every property <see cref="SslStream"/> has for the session, raw.</summary>
    private void PlatformSession(string scenario, string side, SslStream tls)
    {
        Print(scenario, side, "SslStream.SslProtocol", tls.SslProtocol);
        Print(scenario, side, "SslStream.NegotiatedCipherSuite", $"{tls.NegotiatedCipherSuite} (0x{(int)tls.NegotiatedCipherSuite:X4})");
#pragma warning disable SYSLIB0058 // The obsolete properties are printed because they are all the API has about the key exchange.
        Print(scenario, side, "SslStream.KeyExchangeAlgorithm", $"{tls.KeyExchangeAlgorithm} ({(int)tls.KeyExchangeAlgorithm})");
        Print(scenario, side, "SslStream.KeyExchangeStrength", tls.KeyExchangeStrength);
        Print(scenario, side, "SslStream.CipherAlgorithm", $"{tls.CipherAlgorithm} ({(int)tls.CipherAlgorithm})");
        Print(scenario, side, "SslStream.CipherStrength", tls.CipherStrength);
        Print(scenario, side, "SslStream.HashAlgorithm", $"{tls.HashAlgorithm} ({(int)tls.HashAlgorithm})");
        Print(scenario, side, "SslStream.HashStrength", tls.HashStrength);
#pragma warning restore SYSLIB0058
    }

    private void Hellos(string scenario, string side, TlsHello? client, TlsHello? server)
    {
        Print(scenario, side, "clientHello.read", client != null);
        if (client != null)
        {
            Print(scenario, side, "clientHello.highestVersion", TlsHello.VersionName(client.Version));
            Print(scenario, side, "clientHello.supported_groups", Names(client.OfferedGroups));
            Print(scenario, side, "clientHello.key_share", Names(client.KeyShareGroups));
        }
        Print(scenario, side, "serverHello.read", server != null);
        if (server != null)
        {
            Print(scenario, side, "serverHello.version", TlsHello.VersionName(server.Version));
            Print(scenario, side, "serverHello.cipher_suite", TlsHello.CipherSuiteName(server.CipherSuite));
            Print(scenario, side, "serverHello.helloRetryRequest", server.IsHelloRetryRequest);
            Print(scenario, side, "serverHello.key_share.group", server.SelectedGroup is { } group ? $"{TlsGroups.Name(group)} (0x{group:X4})" : null);
        }
    }

    private void Session(string scenario, string side, string source, TlsSessionFacts facts)
    {
        Print(scenario, side, $"{source}.protocol", facts.Protocol);
        Print(scenario, side, $"{source}.cipherSuite", facts.CipherSuite);
        Print(scenario, side, $"{source}.keyExchangeGroup", facts.KeyExchangeGroup);
        Print(scenario, side, $"{source}.keyExchangeGroupNote", facts.KeyExchangeGroupNote);
        Print(scenario, side, $"{source}.classification", facts.Classification);
    }

    /// <summary>What must hold of a session on every host, whatever was negotiated.</summary>
    private static void AssertSound(TlsSessionFacts fromApi, TlsSessionFacts withHello, TlsHello serverHello, TlsHello? clientHello)
    {
        Assert.NotNull(fromApi.Protocol);
        Assert.NotNull(fromApi.CipherSuite);
        Assert.NotEqual(TlsCipherSuite.TLS_NULL_WITH_NULL_NULL.ToString(), fromApi.CipherSuite);

        // The API names no group, so by itself it can never say post-quantum, and says classical only below TLS 1.3.
        Assert.Null(fromApi.KeyExchangeGroup);
        Assert.Equal(fromApi.Protocol == "TLS 1.3" ? TlsKeyExchangeClass.NotKnown : TlsKeyExchangeClass.Classical, fromApi.Classification);

        // The wire and the API describe the same session.
        Assert.Equal(fromApi.Protocol, TlsHello.VersionName(serverHello.Version));
        Assert.Equal(fromApi.CipherSuite, TlsHello.CipherSuiteName(serverHello.CipherSuite));
        Assert.Equal((fromApi.Protocol, fromApi.CipherSuite), (withHello.Protocol, withHello.CipherSuite));

        if (withHello.Classification is TlsKeyExchangeClass.PostQuantumHybrid or TlsKeyExchangeClass.PostQuantum)
        {
            Assert.Equal("TLS 1.3", withHello.Protocol);
            Assert.NotNull(serverHello.SelectedGroup);
            Assert.Equal(withHello.Classification, TlsGroups.Classify(serverHello.SelectedGroup.Value));
        }
        if (fromApi.Protocol == "TLS 1.3" && serverHello.SelectedGroup is { } selected && clientHello != null)
            Assert.Contains(selected, clientHello.OfferedGroups);
    }

    private static TlsSessionFacts WithHello(SslStream tls, TlsHello? serverHello)
    {
        var observations = new TlsObservations();
        observations.Observe(TlsConnectionKind.Signer, tls.SslProtocol, tls.NegotiatedCipherSuite, serverHello);
        return observations.Get(TlsConnectionKind.Signer).Session!;
    }

    private sealed record PlatformSide(TlsSessionFacts FromApi, TlsSessionFacts WithHello, TlsHello? ClientHello, TlsHello? ServerHello);

    private async Task<(PlatformSide? Side, TlsHello? ClientHello, Exception? Failure)> PlatformServerAsync(
        string scenario, TcpListener listener, X509Certificate2 certificate, SslProtocols protocols, CancellationToken cancel)
    {
        var received = new TlsHelloCapture();
        var sent = new TlsHelloCapture();
        try
        {
            using var tcp = await listener.AcceptTcpClientAsync(cancel);
            await using var tls = new SslStream(new TlsHandshakeTapStream(tcp.GetStream(), received, sent), false);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate, EnabledSslProtocols = protocols }, cancel);
            await tls.WriteAsync(new byte[] { 1 }, cancel);
            await tls.FlushAsync(cancel);
            if (await tls.ReadAsync(new byte[1], cancel) != 1)
                return (null, received.Hello, new IOException("The client closed the connection."));
            PlatformSession(scenario, "server", tls);
            return (new PlatformSide(TlsSessionFacts.From(tls.SslProtocol, tls.NegotiatedCipherSuite, null, DateTime.UtcNow), WithHello(tls, sent.Hello), received.Hello, sent.Hello), received.Hello, null);
        }
        catch (Exception ex)
        {
            return (null, received.Hello, ex);
        }
    }

    private async Task<(PlatformSide? Side, TlsHello? ClientHello, Exception? Failure)> PlatformClientAsync(
        string scenario, int port, SslProtocols protocols, CancellationToken cancel)
    {
        var received = new TlsHelloCapture();
        var sent = new TlsHelloCapture();
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port, cancel);
            await using var tls = new SslStream(new TlsHandshakeTapStream(tcp.GetStream(), received, sent), false);
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = Host,
                EnabledSslProtocols = protocols,
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            }, cancel);
            if (await tls.ReadAsync(new byte[1], cancel) != 1)
                return (null, sent.Hello, new IOException("The server closed the connection."));
            await tls.WriteAsync(new byte[] { 1 }, cancel);
            await tls.FlushAsync(cancel);
            PlatformSession(scenario, "client", tls);
            return (new PlatformSide(TlsSessionFacts.From(tls.SslProtocol, tls.NegotiatedCipherSuite, null, DateTime.UtcNow), WithHello(tls, received.Hello), sent.Hello, received.Hello), sent.Hello, null);
        }
        catch (Exception ex)
        {
            return (null, sent.Hello, ex);
        }
    }

    private void Report(string scenario, string side, PlatformSide session)
    {
        Hellos(scenario, side, session.ClientHello, session.ServerHello);
        Session(scenario, side, "fromApi", session.FromApi);
        Session(scenario, side, "withHello", session.WithHello);
    }

    public static TheoryData<string, SslProtocols> Protocols() => new()
    {
        { "platform-default", SslProtocols.None },
        { "platform-tls13", SslProtocols.Tls13 },
        { "platform-tls12", SslProtocols.Tls12 },
    };

    /// <summary>
    /// The platform's stack on both sides, as the node and the signer are. With the platform's
    /// default protocols the handshake must complete; with one protocol forced it may not be
    /// enabled on the host, which is printed and asserts nothing.
    /// </summary>
    [Theory]
    [MemberData(nameof(Protocols))]
    public async Task The_platform_on_both_sides_with_a_classical_certificate(string scenario, SslProtocols protocols)
    {
        Platform(scenario);
        var (certificate, _, _) = ClassicalServer();
        using var owned = certificate;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        var serving = PlatformServerAsync(scenario, listener, certificate, protocols, timeout.Token);
        var calling = PlatformClientAsync(scenario, ((IPEndPoint)listener.LocalEndpoint).Port, protocols, timeout.Token);
        await Task.WhenAll(serving, calling);
        var (server, _, serverFailure) = await serving;
        var (client, offered, clientFailure) = await calling;

        Print(scenario, "both", "outcome", server != null && client != null ? "completed" : $"failed (server: {Text(serverFailure)}; client: {Text(clientFailure)})");
        if (server == null || client == null)
        {
            if (offered != null)
                Hellos(scenario, "client", offered, null);
            Assert.True(protocols != SslProtocols.None, $"The platform's default protocols did not complete a handshake (server: {Text(serverFailure)}; client: {Text(clientFailure)}).");
            return;
        }

        Report(scenario, "server", server);
        Report(scenario, "client", client);

        Assert.NotNull(client.ServerHello);
        Assert.NotNull(server.ServerHello);
        AssertSound(client.FromApi, client.WithHello, client.ServerHello, client.ClientHello);
        AssertSound(server.FromApi, server.WithHello, server.ServerHello, server.ClientHello);
        Assert.Equal((client.FromApi.Protocol, client.FromApi.CipherSuite), (server.FromApi.Protocol, server.FromApi.CipherSuite));
        Assert.Equal((client.WithHello.KeyExchangeGroup, client.WithHello.Classification), (server.WithHello.KeyExchangeGroup, server.WithHello.Classification));
        if (client.FromApi.Protocol == "TLS 1.3")
            Assert.NotNull(client.WithHello.KeyExchangeGroup);
        else
            Assert.Equal(TlsKeyExchangeClass.Classical, client.WithHello.Classification);
    }

    /// <summary>
    /// A client on another TLS stack that prefers the hybrid group and also offers two classical
    /// ones, to the platform's server: what the platform picks when it is offered a hybrid group.
    /// </summary>
    [Fact]
    public async Task A_client_that_prefers_a_hybrid_group_to_the_platform_server()
    {
        const string scenario = "hybrid-offered-to-platform-server";
        Platform(scenario);
        var (certificate, _, _) = ClassicalServer();
        using var owned = certificate;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Print(scenario, "client", "offers", Names(HybridThenClassical));

        var serving = PlatformServerAsync(scenario, listener, certificate, SslProtocols.None, timeout.Token);
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var calling = Task.Run(() => CallWithBouncyCastle(port, new GroupClient(HybridThenClassical, HybridThenClassical[..2]), null));
        await Task.WhenAll(serving, calling);
        var (server, _, serverFailure) = await serving;

        Print(scenario, "both", "outcome", server != null && await calling == null ? "completed" : $"failed (server: {Text(serverFailure)}; client: {Text(await calling)})");
        if (server == null)
            return;
        Report(scenario, "server", server);

        Assert.NotNull(server.ServerHello);
        AssertSound(server.FromApi, server.WithHello, server.ServerHello, server.ClientHello);
        Assert.Equal("TLS 1.3", server.FromApi.Protocol);
        Assert.Contains(server.ServerHello.SelectedGroup!.Value, HybridThenClassical);
        Assert.Equal(server.ServerHello.SelectedGroup == TlsGroups.X25519MlKem768 ? TlsKeyExchangeClass.PostQuantumHybrid : TlsKeyExchangeClass.Classical,
            server.WithHello.Classification);
    }

    /// <summary>
    /// The platform's client to a server on another TLS stack that takes the hybrid group and
    /// nothing else: whether the platform's client can do a hybrid key exchange at all. Where it
    /// cannot, the handshake fails, and what the client offered is printed.
    /// </summary>
    [Fact]
    public async Task The_platform_client_to_a_server_that_takes_only_a_hybrid_group()
    {
        const string scenario = "platform-client-to-hybrid-only-server";
        Platform(scenario);
        var (_, bcCertificate, key) = ClassicalServer();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Print(scenario, "server", "takes", Names(HybridOnly));

        var serving = Task.Run(() => ServeWithBouncyCastle(listener, new GroupServer(bcCertificate, key, HybridOnly), null));
        var calling = PlatformClientAsync(scenario, ((IPEndPoint)listener.LocalEndpoint).Port, SslProtocols.None, timeout.Token);
        await Task.WhenAll(serving, calling);
        var (client, offered, clientFailure) = await calling;

        Print(scenario, "both", "outcome", client != null && await serving == null ? "completed" : $"failed (server: {Text(await serving)}; client: {Text(clientFailure)})");
        if (client == null)
        {
            Hellos(scenario, "client", offered, null);
            Print(scenario, "client", "offersHybrid", offered?.OfferedGroups.Contains(TlsGroups.X25519MlKem768));
            return;
        }
        Report(scenario, "client", client);

        Assert.NotNull(client.ServerHello);
        AssertSound(client.FromApi, client.WithHello, client.ServerHello, client.ClientHello);
        Assert.Equal(("X25519MLKEM768", TlsKeyExchangeClass.PostQuantumHybrid), (client.WithHello.KeyExchangeGroup, client.WithHello.Classification));
    }

    /// <summary>
    /// A hybrid key exchange between two peers that are not the platform's, so it completes on
    /// every host: the reader takes the group from a real hybrid server hello on both sides and
    /// the session is classified post-quantum hybrid.
    /// </summary>
    [Fact]
    public async Task A_hybrid_key_exchange_is_read_from_the_wire_and_classified()
    {
        const string scenario = "hybrid-both-sides-other-stack";
        var (_, bcCertificate, key) = ClassicalServer();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serverTap = (Received: new TlsHelloCapture(), Sent: new TlsHelloCapture());
        var clientTap = (Received: new TlsHelloCapture(), Sent: new TlsHelloCapture());

        var serving = Task.Run(() => ServeWithBouncyCastle(listener, new GroupServer(bcCertificate, key, HybridOnly), serverTap));
        var calling = Task.Run(() => CallWithBouncyCastle(port, new GroupClient(HybridOnly, HybridOnly), clientTap));
        await Task.WhenAll(serving, calling);

        Print(scenario, "both", "outcome", await serving == null && await calling == null ? "completed" : $"failed (server: {Text(await serving)}; client: {Text(await calling)})");
        Hellos(scenario, "server", serverTap.Received.Hello, serverTap.Sent.Hello);
        Hellos(scenario, "client", clientTap.Sent.Hello, clientTap.Received.Hello);
        Assert.Null(await serving);
        Assert.Null(await calling);

        foreach (var hello in new[] { serverTap.Sent.Hello, clientTap.Received.Hello })
        {
            Assert.NotNull(hello);
            var facts = TlsSessionFacts.From(hello, DateTime.UtcNow);
            Assert.Equal(("TLS 1.3", "X25519MLKEM768", null, TlsKeyExchangeClass.PostQuantumHybrid),
                (facts.Protocol, facts.KeyExchangeGroup, facts.KeyExchangeGroupNote, facts.Classification));
        }
        Assert.Equal(HybridOnly, serverTap.Received.Hello!.OfferedGroups);
        Assert.Equal(HybridOnly, clientTap.Sent.Hello!.KeyShareGroups);
    }

    /// <summary>
    /// The product's own wiring end to end: a Kestrel listener with the two steps around
    /// <c>UseHttps</c> and an HTTP handler with the observation attached, three connections.
    /// Each side records its first handshake once, with the group, and the two agree.
    /// </summary>
    [Theory]
    [InlineData("kestrel-http2", true)]
    [InlineData("kestrel-http11", false)]
    public async Task The_listener_and_the_http_handler_each_record_their_first_handshake_once(string scenario, bool http2)
    {
        Platform(scenario);
        var (certificate, _, _) = ClassicalServer();
        using var owned = certificate;
        var listenerLines = new Lines();
        var handlerLines = new Lines();
        var listenerSide = new TlsObservations(listenerLines);
        var handlerSide = new TlsObservations(handlerLines);

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = ["--hostBuilder:reloadConfigOnChange=false"] });
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(listenerSide);
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = HttpProtocols.Http1AndHttp2;
            listen.UseTlsHelloTap(TlsConnectionKind.Console);
            listen.UseHttps(https => https.ServerCertificate = certificate);
            listen.UseTlsObservation(TlsConnectionKind.Console, TlsObservationListener.FirstClientOnly);
        }));
        await using var app = builder.Build();
        app.MapGet("/", () => "ok");
        await app.StartAsync();
        var port = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;

        for (var i = 0; i < 3; i++)
        {
            using var handler = new SocketsHttpHandler { SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true } };
            TlsObservingHttp.Attach(handler, handlerSide, TlsConnectionKind.OutboundHttp);
            using var http = new HttpClient(handler);
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{port}/")
            {
                Version = http2 ? HttpVersion.Version20 : HttpVersion.Version11,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            };
            using var response = await http.SendAsync(request);
            Assert.Equal("ok", await response.Content.ReadAsStringAsync());
        }
        await app.StopAsync();

        var listener = listenerSide.Get(TlsConnectionKind.Console);
        var client = handlerSide.Get(TlsConnectionKind.OutboundHttp);
        foreach (var line in listenerLines.All.Concat(handlerLines.All))
            Print(scenario, "log", line.Level.ToString(), line.Text);
        Assert.Equal(TlsObservation.StateObserved, listener.State);
        Assert.Equal(TlsObservation.StateObserved, client.State);
        Session(scenario, "listener", "observed", listener.Session!);
        Session(scenario, "handler", "observed", client.Session!);

        Assert.Equal(LogLevel.Information, Assert.Single(listenerLines.All).Level);
        Assert.Equal(LogLevel.Information, Assert.Single(handlerLines.All).Level);
        Assert.StartsWith("TLS: the HTTPS listener negotiated ", listenerLines.All[0].Text);
        Assert.EndsWith(TlsObservationListener.FirstClientOnly, listenerLines.All[0].Text);
        Assert.StartsWith("TLS: outgoing HTTPS negotiated ", handlerLines.All[0].Text);
        Assert.Equal((listener.Session!.Protocol, listener.Session.CipherSuite, listener.Session.KeyExchangeGroup, listener.Session.Classification),
            (client.Session!.Protocol, client.Session.CipherSuite, client.Session.KeyExchangeGroup, client.Session.Classification));
        Assert.NotNull(listener.Session.Protocol);
        Assert.NotNull(listener.Session.CipherSuite);
        if (listener.Session.Protocol == "TLS 1.3")
            Assert.NotNull(listener.Session.KeyExchangeGroup);
        else
            Assert.Equal(TlsKeyExchangeClass.Classical, listener.Session.Classification);
        Assert.Equal(TlsObservation.StateAwaiting, listenerSide.Get(TlsConnectionKind.Signer).State);
    }

    private static Exception? CallWithBouncyCastle(int port, TlsClient client, (TlsHelloCapture Received, TlsHelloCapture Sent)? tap)
    {
        try
        {
            using var tcp = new TcpClient { ReceiveTimeout = 30000, SendTimeout = 30000 };
            tcp.Connect(IPAddress.Loopback, port);
            var protocol = new TlsClientProtocol(tap is { } t ? new TlsHandshakeTapStream(tcp.GetStream(), t.Received, t.Sent) : tcp.GetStream());
            protocol.Connect(client);
            if (protocol.Stream.ReadByte() != 1)
                return new IOException("The server closed the connection.");
            protocol.Stream.WriteByte(1);
            protocol.Stream.Flush();
            protocol.Close();
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    private static Exception? ServeWithBouncyCastle(TcpListener listener, TlsServer server, (TlsHelloCapture Received, TlsHelloCapture Sent)? tap)
    {
        try
        {
            using var tcp = listener.AcceptTcpClient();
            tcp.ReceiveTimeout = 30000;
            tcp.SendTimeout = 30000;
            var protocol = new TlsServerProtocol(tap is { } t ? new TlsHandshakeTapStream(tcp.GetStream(), t.Received, t.Sent) : tcp.GetStream());
            protocol.Accept(server);
            protocol.Stream.WriteByte(1);
            protocol.Stream.Flush();
            if (protocol.Stream.ReadByte() != 1)
                return new IOException("The client closed the connection.");
            protocol.Close();
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    private sealed class Lines : ILogger<TlsObservations>
    {
        public List<(LogLevel Level, string Text)> All { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (All)
                All.Add((logLevel, formatter(state, exception)));
        }
    }

    /// <summary>A TLS 1.3 client of BouncyCastle's that offers the groups it is given, accepting any server certificate.</summary>
    private sealed class GroupClient(int[] groups, int[] shares) : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
    {
        protected override ProtocolVersion[] GetSupportedVersions() => [ProtocolVersion.TLSv13];

        protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) => [.. groups];

        public override IList<int> GetEarlyKeyShareGroups() => [.. shares];

        public override TlsAuthentication GetAuthentication() => new AnyServer();

        private sealed class AnyServer : TlsAuthentication
        {
            public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
            {
            }

            public TlsCredentials? GetClientCredentials(Org.BouncyCastle.Tls.CertificateRequest certificateRequest) => null;
        }
    }

    /// <summary>A TLS 1.3 server of BouncyCastle's that takes only the groups it is given, with an ECDSA P-256 certificate.</summary>
    private sealed class GroupServer(BcCertificate certificate, AsymmetricKeyParameter key, int[] groups) : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
    {
        protected override ProtocolVersion[] GetSupportedVersions() => [ProtocolVersion.TLSv13];

        public override int[] GetSupportedGroups() => groups;

        public override TlsCredentials GetCredentials() => GetECDsaSignerCredentials();

        protected override TlsCredentialedSigner GetECDsaSignerCredentials()
        {
            var crypto = (BcTlsCrypto)Crypto;
            var chain = new Certificate(TlsUtilities.EmptyBytes, [new CertificateEntry(crypto.CreateCertificate(certificate.GetEncoded()), null)]);
            return new BcDefaultTlsCredentialedSigner(new TlsCryptoParameters(m_context), crypto, key, chain,
                SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha256, Org.BouncyCastle.Tls.SignatureAlgorithm.ecdsa));
        }
    }
}
