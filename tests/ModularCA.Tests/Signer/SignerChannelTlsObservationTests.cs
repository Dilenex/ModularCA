using System.Net;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Shared.Net;
using ModularCA.Signer.Client;
using ModularCA.Signer.Server;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The signer channel as the product builds it, over loopback with mutual TLS: the node's
/// <see cref="RemoteSigningService"/> and the signer's listener each record the channel's first
/// handshake once, with the key-exchange group read from the server hello, and the two ends
/// agree. What was negotiated is the platform's choice and is printed (<c>TLSFACT</c>).
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public sealed class SignerChannelTlsObservationTests(ITestOutputHelper output)
{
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

    [Fact]
    public async Task Both_ends_of_the_signer_channel_record_its_first_handshake_once_and_agree()
    {
        var identity = RemoteSignerIdentity.Instance;
        var world = SignerTestWorld.Create();
        var signerLines = new Lines();
        var nodeLines = new Lines();
        var signerSide = new TlsObservations(signerLines);
        var nodeSide = new TlsObservations(nodeLines);

        var app = SignerServerHost.Build(new SignerServerOptions(IPAddress.Loopback, 0, identity.Server, identity.ClientPin), builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(HostedSigner.InProcessOver(world));
            builder.Services.AddSingleton(signerSide);
        });
        await app.StartAsync();
        try
        {
            var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
            var options = new RemoteSignerOptions(new Uri(address), identity.Client, identity.ServerPin) { ConnectTimeout = TimeSpan.FromSeconds(3) };
            for (var i = 0; i < 2; i++)
            {
                using var client = new RemoteSigningService(options, NullLogger<RemoteSigningService>.Instance, nodeSide);
                var health = await client.HealthAsync();
                Assert.NotEqual(ModularCA.Shared.Signing.SignerHealth.UnreachableBackend, health.Backend);
                await client.HealthAsync();
            }
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }

        foreach (var line in signerLines.All.Concat(nodeLines.All))
            output.WriteLine($"TLSFACT signer-channel log {line.Level}={line.Text}");
        var signer = signerSide.Get(TlsConnectionKind.Signer);
        var node = nodeSide.Get(TlsConnectionKind.Signer);
        Assert.Equal(TlsObservation.StateObserved, signer.State);
        Assert.Equal(TlsObservation.StateObserved, node.State);
        foreach (var (side, session) in new[] { ("signer", signer.Session!), ("node", node.Session!) })
        {
            output.WriteLine($"TLSFACT signer-channel {side} protocol={session.Protocol}");
            output.WriteLine($"TLSFACT signer-channel {side} cipherSuite={session.CipherSuite}");
            output.WriteLine($"TLSFACT signer-channel {side} keyExchangeGroup={session.KeyExchangeGroup ?? "<null>"}");
            output.WriteLine($"TLSFACT signer-channel {side} keyExchangeGroupNote={session.KeyExchangeGroupNote ?? "<null>"}");
            output.WriteLine($"TLSFACT signer-channel {side} classification={session.Classification}");
        }

        Assert.StartsWith("TLS: the signer channel negotiated ", Assert.Single(signerLines.All).Text);
        Assert.StartsWith("TLS: the signer channel negotiated ", Assert.Single(nodeLines.All).Text);
        Assert.Equal((signer.Session!.Protocol, signer.Session.CipherSuite, signer.Session.KeyExchangeGroup, signer.Session.Classification),
            (node.Session!.Protocol, node.Session.CipherSuite, node.Session.KeyExchangeGroup, node.Session.Classification));
        Assert.NotNull(node.Session.Protocol);
        Assert.NotNull(node.Session.CipherSuite);
        if (node.Session.Protocol == "TLS 1.3")
            Assert.NotNull(node.Session.KeyExchangeGroup);
        else
            Assert.Equal(TlsKeyExchangeClass.Classical, node.Session.Classification);
    }
}
