using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Ingress;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Tls;
using Xunit;
using Xunit.Abstractions;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// TLS over loopback with a classical (ECDSA P-256) certificate issued by a post-quantum root
/// that is in no operating system store: an <c>ML-DSA-65</c> root and two Composite ML-DSA roots.
/// One side is the platform's TLS stack (<see cref="SslStream"/>) with the product's validators as
/// its callbacks; the other is the platform's too, or BouncyCastle's (<see cref="BouncyCastleTls"/>),
/// which presents any certificate it is given.
/// <para>
/// These tests measure the platform. What a TLS stack and its chain engine do with a certificate
/// signed with an algorithm they do not know differs by host: on the Windows host this was
/// written on, the handshake fails inside the TLS stack before any validation callback is called.
/// So each test prints what it saw and asserts only what must hold on every host: a handshake
/// never completes with a certificate the product's validator should refuse, and where a
/// validator is reached, it answers correctly and through the managed validator.
/// </para>
/// </summary>
public sealed class PostQuantumTlsLoopbackTests(ITestOutputHelper output)
{
    private const string Host = "ca.lab.example";
    private const string RootName = "O=Example Lab,CN=Loopback Root";

    /// <summary>The classical control, which every platform's TLS stack carries end to end.</summary>
    private const string ClassicalRoot = "P-256";

    public static TheoryData<string> PostQuantumRoots() => [CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Rsa3072Pss, Pq.MlDsa65];

    public static TheoryData<string> PostQuantumRootsAndTheControl() => [CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Rsa3072Pss, Pq.MlDsa65, ClassicalRoot];

    /// <summary>What a validation callback was handed, and what it answered.</summary>
    private sealed record Seen(SslPolicyErrors Errors, int ChainElements, int SentWithIt, string Statuses, bool Accepted, string? Refusal);

    private static BcCertificate Root(AsymmetricCipherKeyPair keys)
        => ChainForge.Issue(new CertSpec { Subject = RootName, IsCa = true, KeyUsage = KeyUsage.KeyCertSign | KeyUsage.CrlSign, NotAfter = DateTime.UtcNow.AddDays(3650) },
            keys.Public, RootName, keys);

    private static BcCertificate Leaf(AsymmetricCipherKeyPair rootKeys, AsymmetricKeyParameter leafKey, string usage, Action<CertSpec>? change = null)
    {
        var spec = new CertSpec { Subject = $"O=Example Lab,CN={Host}", KeyUsage = KeyUsage.DigitalSignature, Eku = [usage] };
        spec.Sans.Add(ChainForge.Dns(Host));
        change?.Invoke(spec);
        return ChainForge.Issue(spec, leafKey, RootName, rootKeys);
    }

    /// <summary>The certificate with its key, loaded the way the TLS stack of every platform can use.</summary>
    private static X509Certificate2 WithKey(BcCertificate certificate, AsymmetricKeyParameter privateKey)
        => X509CertificateLoader.LoadPkcs12(Pkcs12Codec.Write("loopback", privateKey, [certificate], "pw"), "pw");

    /// <summary>A self-signed P-256 server certificate, for the tests that are about the client's certificate.</summary>
    private static X509Certificate2 ClassicalServer()
    {
        var keys = ChainForge.Keys("P-256", "plain-server");
        return WithKey(Leaf(keys, keys.Public, ChainForge.ServerAuth), keys.Private);
    }

    private static Seen Describe(SslPolicyErrors errors, X509Chain? chain, bool accepted, string? refusal)
        => new(errors, chain?.ChainElements.Count ?? -1, chain?.ChainPolicy.ExtraStore.Count ?? -1,
            chain == null ? "" : string.Join(",", chain.ChainStatus.Select(s => s.Status.ToString()).Distinct()), accepted, refusal);

    private static string Outcome((Exception? Server, Exception? Client) result)
        => result is (null, null) ? "completed" : $"failed (server: {Text(result.Server)}; client: {Text(result.Client)})";

    private static string Text(Exception? exception)
    {
        if (exception == null)
            return "ok";
        var parts = new List<string>();
        for (var e = exception; e != null; e = e.InnerException)
            parts.Add($"{e.GetType().Name}: {e.Message.Trim()}");
        return string.Join(" <- ", parts);
    }

    // ── One connection over loopback, a byte each way; what each side threw, or null ────────

    private static async Task<Exception?> ServeAsync(TcpListener listener, SslServerAuthenticationOptions options, CancellationToken cancel)
    {
        try
        {
            using var tcp = await listener.AcceptTcpClientAsync(cancel);
            await using var tls = new SslStream(tcp.GetStream(), false);
            await tls.AuthenticateAsServerAsync(options, cancel);
            await tls.WriteAsync(new byte[] { 1 }, cancel);
            await tls.FlushAsync(cancel);
            return await tls.ReadAsync(new byte[1], cancel) == 1 ? null : new IOException("The client closed the connection.");
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    private static async Task<Exception?> CallAsync(int port, SslClientAuthenticationOptions options, CancellationToken cancel)
    {
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port, cancel);
            await using var tls = new SslStream(tcp.GetStream(), false);
            await tls.AuthenticateAsClientAsync(options, cancel);
            if (await tls.ReadAsync(new byte[1], cancel) != 1)
                return new IOException("The server closed the connection.");
            await tls.WriteAsync(new byte[] { 1 }, cancel);
            await tls.FlushAsync(cancel);
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    private static Exception? CallWithBouncyCastle(int port, BouncyCastleTls.Client client)
    {
        try
        {
            using var tcp = new TcpClient { ReceiveTimeout = 30000, SendTimeout = 30000 };
            tcp.Connect(IPAddress.Loopback, port);
            var protocol = new TlsClientProtocol(tcp.GetStream());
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

    private static Exception? ServeWithBouncyCastle(TcpListener listener, TlsServer server)
    {
        try
        {
            using var tcp = listener.AcceptTcpClient();
            tcp.ReceiveTimeout = 30000;
            tcp.SendTimeout = 30000;
            var protocol = new TlsServerProtocol(tcp.GetStream());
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

    private static async Task<(Exception? Server, Exception? Client)> ConnectAsync(SslServerAuthenticationOptions server, SslClientAuthenticationOptions client)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var serving = ServeAsync(listener, server, timeout.Token);
        var calling = CallAsync(((IPEndPoint)listener.LocalEndpoint).Port, client, timeout.Token);
        await Task.WhenAll(serving, calling);
        return (await serving, await calling);
    }

    private static async Task<(Exception? Server, Exception? Client)> ConnectAsync(SslServerAuthenticationOptions server, BouncyCastleTls.Client client)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var serving = ServeAsync(listener, server, timeout.Token);
        var calling = Task.Run(() => CallWithBouncyCastle(port, client));
        await Task.WhenAll(serving, calling);
        return (await serving, await calling);
    }

    private static async Task<(Exception? Server, Exception? Client)> ConnectAsync(BouncyCastleTls.Server server, SslClientAuthenticationOptions client)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var serving = Task.Run(() => ServeWithBouncyCastle(listener, server));
        var calling = CallAsync(((IPEndPoint)listener.LocalEndpoint).Port, client, timeout.Token);
        await Task.WhenAll(serving, calling);
        return (await serving, await calling);
    }

    /// <summary>The ingress's shared-CA callback over <paramref name="anchor"/>: the product's judgment of a server certificate.</summary>
    private static RemoteCertificateValidationCallback SharedCaCallback(X509Certificate2 anchor)
    {
        var policy = Activator.CreateInstance(IngressApi.TrustPolicy, new X509Certificate2Collection { anchor }, false)!;
        return (RemoteCertificateValidationCallback)IngressApi.Call(policy, "CallbackFor", [null])!;
    }

    // ── The server's certificate ────────────────────────────────────────────────────────────

    /// <summary>
    /// A P-256 server certificate issued by a post-quantum root that is in no store, presented as
    /// the HTTPS listener presents the Web TLS certificate: the context
    /// <see cref="WebTlsCertificateFile.ServerContextFor"/> makes for it, offline and with no other
    /// certificate. Whether the platform can make that context at all is measured, and the
    /// product's answer must be the platform's: where the platform cannot, the product says so
    /// (so the certificate is never put in service) and no handshake can complete; where it can,
    /// a client on another TLS stack that completes the handshake was sent the certificate alone.
    /// </summary>
    [Theory]
    [MemberData(nameof(PostQuantumRoots))]
    public async Task The_listener_presents_a_certificate_under_a_post_quantum_root_where_the_platform_can(string rootAlgorithm)
    {
        var rootKeys = ChainForge.Keys(rootAlgorithm, "root");
        var serverKeys = ChainForge.Keys("P-256", "leaf");
        using var root = ChainForge.Net(Root(rootKeys));
        using var server = WithKey(Leaf(rootKeys, serverKeys.Public, ChainForge.ServerAuth), serverKeys.Private);

        string? platformRefusal = null;
        try
        {
            var made = SslStreamCertificateContext.Create(server, additionalCertificates: null, offline: true);
            output.WriteLine($"{rootAlgorithm}: SslStreamCertificateContext.Create(certificate, null, offline: true) made a context with {made.IntermediateCertificates.Count} intermediate(s)");
        }
        catch (CryptographicException ex)
        {
            platformRefusal = ex.Message.Trim();
            output.WriteLine($"{rootAlgorithm}: SslStreamCertificateContext.Create(certificate, null, offline: true) threw: {platformRefusal}");
        }

        var context = WebTlsCertificateFile.ServerContextFor(server, [root], out var failure);
        Assert.Equal(platformRefusal == null, failure == null);
        Assert.Equal(platformRefusal == null, context != null);
        if (failure != null)
            Assert.Contains("this server's TLS stack cannot present it", failure);

        var listenerOptions = new SslServerAuthenticationOptions { ServerCertificate = server, ServerCertificateContext = context };
        var other = new BouncyCastleTls.Client([], null, ProtocolVersion.TLSv13);
        var toAnotherStack = await ConnectAsync(listenerOptions, other);
        output.WriteLine($"{rootAlgorithm}: listener to a BouncyCastle client, TLS 1.3: {Outcome(toAnotherStack)}; the server sent {other.ServerCertificates.Count} certificate(s)");
        if (context == null)
            Assert.NotNull(toAnotherStack.Server);
        if (toAnotherStack is (null, null))
            Assert.Equal(server.RawData, Assert.Single(other.ServerCertificates));

        // The platform's own stack as the client, with the ingress's shared-CA callback.
        Seen? seen = null;
        var callback = SharedCaCallback(root);
        var toThePlatform = await ConnectAsync(listenerOptions, new SslClientAuthenticationOptions
        {
            TargetHost = Host,
            RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
            {
                var accepted = callback(sender, certificate, chain, errors);
                seen = Describe(errors, chain, accepted, null);
                return accepted;
            },
        });
        output.WriteLine($"{rootAlgorithm}: listener to the platform's client with the ingress's shared-CA callback: {Outcome(toThePlatform)}; "
            + (seen == null ? "the callback was not called" : $"the callback saw {seen}"));
        if (seen != null)
            Assert.True(seen.Accepted);
        if (toThePlatform is (null, null))
            Assert.NotNull(seen);
    }

    /// <summary>The algorithms of the root and the Issuing CA: the classical control, ML-DSA-65, a composite, and Ed25519 (classical, but not processed by every engine).</summary>
    public static TheoryData<string> IssuingCaChains() => [ClassicalRoot, Pq.MlDsa65, CompositeLane.MlDsa65Ed25519, "Ed25519"];

    /// <summary>
    /// A P-256 server certificate issued by an intermediate ("Issuing") CA under a root in no
    /// store, both of <paramref name="caAlgorithm"/>, presented with the context
    /// <see cref="WebTlsCertificateFile.ServerContextFor"/> makes from the chain as the database
    /// gives it (intermediate and root). A client on another TLS stack records what is sent: the
    /// certificate and the intermediate when the context holds the intermediate, the certificate
    /// alone when the platform could only present it so, and never the root. A server that can
    /// present the certificate alone (as before intermediates were sent) can still present it.
    /// The platform's client with the ingress's shared-CA callback, trusting the root alone,
    /// accepts it whenever its callback is reached. What each host does is printed.
    /// </summary>
    [Theory]
    [MemberData(nameof(IssuingCaChains))]
    public async Task A_certificate_under_an_issuing_ca_is_sent_with_it_and_never_with_the_root(string caAlgorithm)
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        var rootName = $"O=Example Lab,CN=Loopback Root {tag}";
        var issuingName = $"O=Example Lab,CN=Loopback Issuing {tag}";
        var rootKeys = ChainForge.Keys(caAlgorithm, "issuing-chain-root-" + tag);
        var issuingKeys = ChainForge.Keys(caAlgorithm, "issuing-chain-issuing-" + tag);
        var serverKeys = ChainForge.Keys("P-256", "leaf");
        var rootCertificate = ChainForge.Issue(new CertSpec { Subject = rootName, IsCa = true, KeyUsage = KeyUsage.KeyCertSign | KeyUsage.CrlSign, NotAfter = DateTime.UtcNow.AddDays(3650) },
            rootKeys.Public, rootName, rootKeys);
        var issuingCertificate = ChainForge.Issue(new CertSpec { Subject = issuingName, IsCa = true, PathLength = 0, KeyUsage = KeyUsage.KeyCertSign | KeyUsage.CrlSign, NamedIssuerKey = rootKeys.Public },
            issuingKeys.Public, rootName, rootKeys);
        var leafSpec = new CertSpec { Subject = $"O=Example Lab,CN={Host}", KeyUsage = KeyUsage.DigitalSignature, Eku = [ChainForge.ServerAuth], NamedIssuerKey = issuingKeys.Public };
        leafSpec.Sans.Add(ChainForge.Dns(Host));
        var leaf = ChainForge.Issue(leafSpec, serverKeys.Public, issuingName, issuingKeys);

        using var root = ChainForge.Net(rootCertificate);
        using var issuing = ChainForge.Net(issuingCertificate);
        using var guard = new WindowsCaStoreGuard([root, issuing]);
        using var server = WithKey(leaf, serverKeys.Private);

        string? aloneRefusal = null;
        try
        {
            SslStreamCertificateContext.Create(server, additionalCertificates: null, offline: true);
        }
        catch (CryptographicException ex)
        {
            aloneRefusal = ex.Message.Trim();
        }

        var context = WebTlsCertificateFile.ServerContextFor(server, [issuing, root], out var failure);
        var held = context?.IntermediateCertificates.Select(c => c.Subject).ToList() ?? [];
        output.WriteLine($"{caAlgorithm}: the certificate alone {(aloneRefusal == null ? "can be presented" : $"cannot be presented ({aloneRefusal})")}; "
            + $"ServerContextFor: {(context == null ? "no context" : $"a context holding [{string.Join(" | ", held)}]")}{(failure == null ? "" : $", failure: {failure}")}");
        Assert.DoesNotContain(root.Subject, held);
        if (aloneRefusal == null)
            Assert.Null(failure);
        if (failure != null)
            Assert.Null(context);
        var postQuantum = caAlgorithm is not (ClassicalRoot or "Ed25519");
        if (postQuantum && failure == null)
            Assert.NotNull(context);

        var other = new BouncyCastleTls.Client([], null, ProtocolVersion.TLSv13);
        var listenerOptions = new SslServerAuthenticationOptions { ServerCertificate = server, ServerCertificateContext = context };
        var toAnotherStack = await ConnectAsync(listenerOptions, other);
        output.WriteLine($"{caAlgorithm}: listener to a BouncyCastle client, TLS 1.3: {Outcome(toAnotherStack)}; the server sent "
            + $"[{string.Join(" | ", other.ServerCertificates.Select(d => X509CertificateLoader.LoadCertificate(d).Subject))}]");
        output.WriteLine($"{caAlgorithm}: added to the Windows CA stores: [{string.Join(", ", guard.Added())}]");
        Assert.DoesNotContain(other.ServerCertificates, d => d.AsSpan().SequenceEqual(root.RawData));
        if (toAnotherStack is (null, null) && context != null)
        {
            Assert.Equal(server.RawData, other.ServerCertificates[0]);
            Assert.Equal(held.Count == 1 ? [server.RawData, issuing.RawData] : new[] { server.RawData }, other.ServerCertificates);
        }
        if (caAlgorithm == ClassicalRoot)
        {
            Assert.True(toAnotherStack is (null, null), Outcome(toAnotherStack));
            Assert.Equal(new[] { server.RawData, issuing.RawData }, other.ServerCertificates);
        }

        Seen? seen = null;
        var callback = SharedCaCallback(root);
        var toThePlatform = await ConnectAsync(listenerOptions, new SslClientAuthenticationOptions
        {
            TargetHost = Host,
            RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
            {
                var accepted = callback(sender, certificate, chain, errors);
                seen = Describe(errors, chain, accepted, null);
                return accepted;
            },
        });
        output.WriteLine($"{caAlgorithm}: listener to the platform's client with the ingress's shared-CA callback over the root: {Outcome(toThePlatform)}; "
            + (seen == null ? "the callback was not called" : $"the callback saw {seen}"));
        if (seen != null && held.Count == 1)
            Assert.True(seen.Accepted);
        if (caAlgorithm == ClassicalRoot)
            Assert.True(toThePlatform is (null, null), Outcome(toThePlatform));
    }

    public static TheoryData<string, string> MlDsaServerKeys() => new()
    {
        { "ML-DSA-65", ClassicalRoot }, { "ML-DSA-65", "ML-DSA-87" }, { "ML-DSA-44", "ML-DSA-87" }, { "ML-DSA-87", "ML-DSA-87" },
    };

    /// <summary>
    /// A server certificate whose own key is ML-DSA, as a console certificate may now have, under
    /// a classical root and under an ML-DSA-87 root. Making the listener's context does not use
    /// the key, so <see cref="WebTlsCertificateFile.ServerContextFor"/> also presents it in a
    /// test handshake over loopback to a client that offers the ML-DSA signature schemes, and
    /// gives no context where that fails. On the Windows host this was written on, the context
    /// was made and Schannel then refused every handshake ("do not possess a common algorithm"),
    /// so before the test handshake such a certificate would have been put in service and locked
    /// every client out. A P-256 certificate through the same test handshake is the control that
    /// shows the test itself works on the host. What each host does is printed.
    /// </summary>
    [Theory]
    [MemberData(nameof(MlDsaServerKeys))]
    public async Task An_ml_dsa_server_key_is_presented_only_where_a_test_handshake_completes(string serverAlgorithm, string rootAlgorithm)
    {
        using (var control = ClassicalServer())
            Assert.Null(WebTlsCertificateFile.LoopbackHandshakeFailure(SslStreamCertificateContext.Create(control, null, offline: true)));

        var rootKeys = ChainForge.Keys(rootAlgorithm, "root");
        var serverKeys = KeyAlgorithmPolicy.GenerateKeyPair(serverAlgorithm, "");
        using var root = ChainForge.Net(Root(rootKeys));
        X509Certificate2 server;
        try
        {
            server = WithKey(Leaf(rootKeys, serverKeys.Public, ChainForge.ServerAuth), serverKeys.Private);
        }
        catch (CryptographicException ex)
        {
            // A platform that cannot load the key: Prepare refuses it before the context is asked for.
            output.WriteLine($"{serverAlgorithm} under {rootAlgorithm}: the platform does not load the key ({Text(ex)})");
            return;
        }
        using (server)
        {
            Assert.True(WebTlsCertificateFile.HasPostQuantumKey(server));
            var context = WebTlsCertificateFile.ServerContextFor(server, [root], out var failure);
            output.WriteLine($"{serverAlgorithm} under {rootAlgorithm}: " + (failure ?? "presented in the test handshake"));
            Assert.Equal(failure == null, context != null);
            if (failure != null)
                Assert.Contains("this server's TLS stack cannot present it: a test handshake over loopback failed", failure);

            var toThePlatform = await ConnectAsync(new SslServerAuthenticationOptions { ServerCertificate = server, ServerCertificateContext = context },
                new SslClientAuthenticationOptions { TargetHost = Host, RemoteCertificateValidationCallback = (_, _, _, _) => true });
            output.WriteLine($"{serverAlgorithm} under {rootAlgorithm}: listener to the platform's own client: {Outcome(toThePlatform)}");
        }
    }

    /// <summary>
    /// The client half of the test handshake does its part with ML-DSA on every host: against a
    /// BouncyCastle server that presents an ML-DSA certificate and signs the handshake with its
    /// key, it completes. So where the test handshake fails against this server's own TLS stack,
    /// that stack is what could not present the certificate, not the test's client.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public async Task The_test_handshake_client_completes_with_a_server_that_presents_ml_dsa(string serverAlgorithm)
    {
        var rootKeys = ChainForge.Keys("ML-DSA-87", "root");
        var serverKeys = KeyAlgorithmPolicy.GenerateKeyPair(serverAlgorithm, "");
        var leaf = Leaf(rootKeys, serverKeys.Public, ChainForge.ServerAuth);
        var scheme = serverAlgorithm switch
        {
            "ML-DSA-44" => SignatureAndHashAlgorithm.mldsa44,
            "ML-DSA-65" => SignatureAndHashAlgorithm.mldsa65,
            _ => SignatureAndHashAlgorithm.mldsa87,
        };

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serving = Task.Run(() => ServeWithBouncyCastle(listener, new BouncyCastleTls.MlDsaServer([leaf], serverKeys.Private, scheme)));
        var calling = Task.Run(() =>
        {
            try
            {
                using var tcp = new TcpClient { ReceiveTimeout = 30000, SendTimeout = 30000 };
                tcp.Connect(IPAddress.Loopback, port);
                var protocol = new TlsClientProtocol(tcp.GetStream());
                protocol.Connect(new WebTlsCertificateFile.LoopbackProbeClient());
                if (protocol.Stream.ReadByte() != 1)
                    return new IOException("The server closed the connection.");
                protocol.Stream.WriteByte(1);
                protocol.Stream.Flush();
                protocol.Close();
                return (Exception?)null;
            }
            catch (Exception ex)
            {
                return ex;
            }
        });
        await Task.WhenAll(serving, calling);
        (Exception? Server, Exception? Client) result = (await serving, await calling);
        output.WriteLine($"{serverAlgorithm}: BouncyCastle ML-DSA server to the test handshake client: {Outcome(result)}");
        Assert.True(result is (null, null), Outcome(result));
    }

    /// <summary>
    /// The ingress as a TLS client of an upstream node whose P-256 certificate a post-quantum root
    /// issued, the node on another TLS stack. Under the root the node's certificate chains to,
    /// the connection completes only if the shared-CA callback was reached and accepted; under a
    /// root of the same name and another key it never completes. Under the classical root the
    /// callback is always reached, which is what shows the harness works.
    /// </summary>
    [Theory]
    [MemberData(nameof(PostQuantumRootsAndTheControl))]
    public async Task The_ingress_judges_an_upstream_certificate_under_a_post_quantum_root(string rootAlgorithm)
    {
        var rootKeys = ChainForge.Keys(rootAlgorithm, "root");
        var serverKeys = ChainForge.Keys("P-256", "leaf");
        using var root = ChainForge.Net(Root(rootKeys));
        using var otherRoot = ChainForge.Net(Root(ChainForge.Keys(rootAlgorithm, "other")));
        var node = Leaf(rootKeys, serverKeys.Public, ChainForge.ServerAuth);

        Seen? seen = null;
        var engines = new List<ChainEngine>();
        var callback = SharedCaCallback(root);
        var good = await ConnectAsync(new BouncyCastleTls.Server([node], serverKeys.Private, ProtocolVersion.TLSv13), new SslClientAuthenticationOptions
        {
            TargetHost = Host,
            RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
            {
                using var observing = PlatformChainBuild.ObserveEngines(engines.Add);
                var accepted = callback(sender, certificate, chain, errors);
                seen = Describe(errors, chain, accepted, null);
                return accepted;
            },
        });
        output.WriteLine($"{rootAlgorithm}: upstream on BouncyCastle, the ingress holds its root: {Outcome(good)}; "
            + (seen == null ? "the callback was not called" : $"the callback saw {seen}, engine {string.Join(",", engines.Distinct())}"));
        if (seen != null)
        {
            Assert.True(seen.Accepted);
            Assert.Equal(new[] { rootAlgorithm == ClassicalRoot ? ChainEngine.Platform : ChainEngine.Managed }, engines.Distinct());
        }
        if (good is (null, null) || rootAlgorithm == ClassicalRoot)
            Assert.NotNull(seen);
        if (rootAlgorithm == ClassicalRoot)
            Assert.True(good is (null, null), Outcome(good));

        var wrongRoot = await ConnectAsync(new BouncyCastleTls.Server([node], serverKeys.Private, ProtocolVersion.TLSv13),
            new SslClientAuthenticationOptions { TargetHost = Host, RemoteCertificateValidationCallback = SharedCaCallback(otherRoot) });
        output.WriteLine($"{rootAlgorithm}: upstream on BouncyCastle, the ingress holds a root of the same name and another key: {Outcome(wrongRoot)}");
        Assert.NotNull(wrongRoot.Client);
    }

    // ── The client's certificate ────────────────────────────────────────────────────────────

    /// <summary>The kinds of client certificate presented.</summary>
    public enum Presented
    {
        Good,
        Tampered,
        Expired,
        FromAnotherCaOfTheSameName,
        ForServerAuthenticationOnly,
    }

    public static TheoryData<string, Presented> ClientCertificates()
    {
        var data = new TheoryData<string, Presented>();
        foreach (var root in new[] { CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Rsa3072Pss, Pq.MlDsa65, ClassicalRoot })
            foreach (var presented in Enum.GetValues<Presented>())
                data.Add(root, presented);
        return data;
    }

    private static BcCertificate ClientCertificate(string rootAlgorithm, Presented presented, AsymmetricKeyParameter clientKey)
    {
        var rootKeys = ChainForge.Keys(rootAlgorithm, "root");
        return presented switch
        {
            Presented.Good => Leaf(rootKeys, clientKey, ChainForge.ClientAuth),
            Presented.Tampered => ChainForge.WithSignatureBitFlipped(Leaf(rootKeys, clientKey, ChainForge.ClientAuth)),
            Presented.Expired => Leaf(rootKeys, clientKey, ChainForge.ClientAuth,
                s => { s.NotBefore = DateTime.UtcNow.AddDays(-10); s.NotAfter = DateTime.UtcNow.AddDays(-1); }),
            Presented.FromAnotherCaOfTheSameName => Leaf(ChainForge.Keys(rootAlgorithm, "other"), clientKey, ChainForge.ClientAuth),
            _ => Leaf(rootKeys, clientKey, ChainForge.ServerAuth),
        };
    }

    /// <summary>
    /// A client on another TLS stack presents a P-256 certificate issued by a post-quantum root
    /// to a server whose validation callback is the mTLS handshake validator or the EST one, over
    /// TLS 1.2 and TLS 1.3. Whether the platform's TLS stack lets the handshake reach the callback
    /// is measured. Where it does, the validator must accept the good certificate and refuse the
    /// tampered, the expired, the one from another CA of the same name and the one that is not
    /// for client authentication, and decide through the managed validator. In no case does a
    /// handshake complete with a certificate that should be refused. Under the classical root
    /// the callback is always reached, which is what shows the harness works.
    /// </summary>
    [Theory]
    [MemberData(nameof(ClientCertificates))]
    public async Task A_client_certificate_under_a_post_quantum_root_is_judged_at_the_handshake(string rootAlgorithm, Presented presented)
    {
        var accepted = presented == Presented.Good;
        var clientKeys = ChainForge.Keys("P-256", "client");
        using var root = ChainForge.Net(Root(ChainForge.Keys(rootAlgorithm, "root")));
        using var server = ClassicalServer();
        var client = ClientCertificate(rootAlgorithm, presented, clientKeys.Public);

        foreach (var est in new[] { false, true })
            foreach (var version in new[] { ProtocolVersion.TLSv12, ProtocolVersion.TLSv13 })
            {
                Seen? seen = null;
                var engines = new List<ChainEngine>();
                var result = await ConnectAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = server,
                        ClientCertificateRequired = true,
                        RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                        {
                            using var observing = PlatformChainBuild.ObserveEngines(engines.Add);
                            string? refusal = null;
                            var trusted = certificate is X509Certificate2 presentedCertificate
                                && (est
                                    ? EstClientCertValidator.IsIssuedByEstCa(presentedCertificate, [root], [], out refusal)
                                    : MtlsHandshakeValidator.IsTrusted(presentedCertificate, [root], chain?.ChainPolicy.ExtraStore, out refusal));
                            seen = Describe(errors, chain, trusted, certificate == null ? "no certificate reached the callback" : refusal);
                            return trusted;
                        },
                    },
                    new BouncyCastleTls.Client([client], clientKeys.Private, version));
                var which = $"{rootAlgorithm}, {(est ? "EST" : "mTLS")} validator, {version}, client certificate {presented}";
                output.WriteLine($"{which}: {Outcome(result)}; " + (seen == null ? "the callback was not called" : $"the callback saw {seen}, engine {string.Join(",", engines.Distinct())}"));

                if (seen != null)
                {
                    Assert.True(accepted == seen.Accepted, $"{which}: the validator answered {seen.Accepted} ({seen.Refusal})");
                    Assert.Equal(new[] { rootAlgorithm == ClassicalRoot ? ChainEngine.Platform : ChainEngine.Managed }, engines.Distinct());
                }
                if (result is (null, null))
                    Assert.True(accepted && seen is { Accepted: true }, $"{which}: the handshake completed");
                if (rootAlgorithm == ClassicalRoot)
                {
                    Assert.NotNull(seen);
                    Assert.Equal(accepted, result is (null, null));
                }
            }
    }

    /// <summary>
    /// The platform's own TLS stack as the client, presenting a P-256 certificate a post-quantum
    /// root issued, and as the server, with that root's P-256 certificate, in TLS 1.2 and TLS 1.3.
    /// Measured and printed. A connection that completes must have had its certificate accepted
    /// by the product's validator.
    /// </summary>
    [Theory]
    [MemberData(nameof(PostQuantumRoots))]
    public async Task What_the_platforms_own_tls_stack_does_at_both_ends_is_measured(string rootAlgorithm)
    {
        var rootKeys = ChainForge.Keys(rootAlgorithm, "root");
        var serverKeys = ChainForge.Keys("P-256", "leaf");
        var clientKeys = ChainForge.Keys("P-256", "client");
        using var root = ChainForge.Net(Root(rootKeys));
        using var classicalServer = ClassicalServer();
        using var serverUnderRoot = WithKey(Leaf(rootKeys, serverKeys.Public, ChainForge.ServerAuth), serverKeys.Private);
        using var clientUnderRoot = WithKey(Leaf(rootKeys, clientKeys.Public, ChainForge.ClientAuth), clientKeys.Private);

        foreach (var protocol in new[] { SslProtocols.Tls12, SslProtocols.Tls13 })
        {
            Seen? clientSaw = null;
            var callback = SharedCaCallback(root);
            var serving = await ConnectAsync(
                new SslServerAuthenticationOptions { ServerCertificate = serverUnderRoot, EnabledSslProtocols = protocol },
                new SslClientAuthenticationOptions
                {
                    TargetHost = Host,
                    EnabledSslProtocols = protocol,
                    RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
                    {
                        var ok = callback(sender, certificate, chain, errors);
                        clientSaw = Describe(errors, chain, ok, null);
                        return ok;
                    },
                });
            output.WriteLine($"{rootAlgorithm} {protocol}: the platform serves the certificate as it is (ServerCertificate) to the platform's client: {Outcome(serving)}; "
                + (clientSaw == null ? "the client's callback was not called" : $"the client's callback saw {clientSaw}"));
            if (serving is (null, null))
                Assert.True(clientSaw is { Accepted: true });

            Seen? serverSaw = null;
            var presenting = await ConnectAsync(
                new SslServerAuthenticationOptions
                {
                    ServerCertificate = classicalServer,
                    EnabledSslProtocols = protocol,
                    ClientCertificateRequired = true,
                    RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                    {
                        string? refusal = "no certificate reached the callback";
                        var trusted = certificate is X509Certificate2 presented
                            && MtlsHandshakeValidator.IsTrusted(presented, [root], chain?.ChainPolicy.ExtraStore, out refusal);
                        serverSaw = Describe(errors, chain, trusted, refusal);
                        return trusted;
                    },
                },
                new SslClientAuthenticationOptions
                {
                    TargetHost = Host,
                    EnabledSslProtocols = protocol,
                    RemoteCertificateValidationCallback = (_, _, _, _) => true,
                    ClientCertificates = [clientUnderRoot],
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => clientUnderRoot,
                });
            output.WriteLine($"{rootAlgorithm} {protocol}: the platform's client presents a certificate under the root to the mTLS validator: {Outcome(presenting)}; "
                + (serverSaw == null ? "the server's callback was not called" : $"the server's callback saw {serverSaw}"));
            if (presenting is (null, null))
                Assert.True(serverSaw is { Accepted: true });
        }
    }

    /// <summary>
    /// A certificate whose own key is ML-DSA or Composite ML-DSA, as a TLS server certificate. A
    /// TLS handshake signs with the certificate's key, so this needs a TLS stack that has the
    /// signature scheme; nothing here tries to supply one. What the platform does is printed.
    /// </summary>
    [Theory]
    [InlineData(Pq.MlDsa65)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    public async Task A_certificate_whose_own_key_is_post_quantum_is_left_to_the_tls_stack(string leafAlgorithm)
    {
        var rootKeys = ChainForge.Keys("P-256", "root");
        var leafKeys = ChainForge.Keys(leafAlgorithm, "tls-leaf");
        X509Certificate2 server;
        try
        {
            server = WithKey(Leaf(rootKeys, leafKeys.Public, ChainForge.ServerAuth), leafKeys.Private);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or NotSupportedException)
        {
            output.WriteLine($"{leafAlgorithm} key: the certificate and its key do not load on this platform: {Text(ex)}");
            return;
        }
        using (server)
        {
            output.WriteLine($"{leafAlgorithm} key: loaded, HasPrivateKey={server.HasPrivateKey}");
            var result = await ConnectAsync(
                new SslServerAuthenticationOptions { ServerCertificate = server },
                new SslClientAuthenticationOptions { TargetHost = Host, RemoteCertificateValidationCallback = (_, _, _, _) => true });
            output.WriteLine($"{leafAlgorithm} key: as the server certificate, to the platform's client that accepts anything: {Outcome(result)}");
        }
    }
}
