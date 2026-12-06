using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using Xunit;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// <see cref="TestPorts"/>, which the tests that open listeners rely on: a number is never
/// handed out twice, a closed port refuses connections and cannot be bound, a Kestrel endpoint
/// on port 0 reports the port it got, and a start that finds its number taken is repeated.
/// </summary>
public sealed class TestPortsTests
{
    [Fact]
    public void A_number_is_never_handed_out_twice_and_is_outside_the_range_the_system_assigns_from()
    {
        var ports = Enumerable.Range(0, 200).AsParallel().Select(_ => TestPorts.Next()).ToList();

        Assert.Equal(ports.Count, ports.Distinct().Count());
        Assert.All(ports, port => Assert.InRange(port, 20000, 31999));
    }

    [Fact]
    public async Task A_closed_port_refuses_connections_and_cannot_be_bound_until_it_is_released()
    {
        int port;
        using (var closed = TestPorts.Closed())
        {
            port = closed.Port;
            using var client = new TcpClient();
            var refused = await Assert.ThrowsAnyAsync<SocketException>(() => client.ConnectAsync(IPAddress.Loopback, port));
            Assert.Equal(SocketError.ConnectionRefused, refused.SocketErrorCode);

            // Only Windows is held to this: on Linux a port that is bound and not listening can
            // be bound again (seen on the CI runner), and nothing a test does relies on it there.
            if (OperatingSystem.IsWindows())
            {
                var second = new TcpListener(IPAddress.Loopback, port);
                var taken = Assert.ThrowsAny<SocketException>(second.Start);
                Assert.True(TestPorts.IsAddressInUse(taken), taken.SocketErrorCode.ToString());
            }
        }

        // Released: it can be bound again.
        using var after = new TcpListener(IPAddress.Loopback, port);
        after.Start();
    }

    private static WebApplication Host(int port, Action<ListenOptions> configure)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, port, configure));
        return builder.Build();
    }

    [Fact]
    public async Task A_Kestrel_endpoint_on_port_0_reports_the_port_it_was_given_once_started()
    {
        ListenOptions endpoint = null!;
        await using var app = Host(0, listen => endpoint = listen);

        Assert.Throws<InvalidOperationException>(() => TestPorts.BoundPort(endpoint));
        await app.StartAsync();
        var port = TestPorts.BoundPort(endpoint);

        Assert.NotEqual(0, port);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        await app.StopAsync();
    }

    [Fact]
    public async Task A_start_that_finds_its_port_taken_is_repeated_and_any_other_failure_is_not()
    {
        // The first attempt is given a port something already listens on, as when another
        // process bound the number first; the second gets a number of its own.
        using var taken = new TcpListener(IPAddress.Loopback, 0);
        taken.Start();
        var attempts = 0;

        var started = await TestPorts.StartAsync(async () =>
        {
            var port = ++attempts == 1 ? ((IPEndPoint)taken.LocalEndpoint).Port : TestPorts.Next();
            var app = Host(port, _ => { });
            try
            {
                await app.StartAsync();
                return (App: app, Port: port);
            }
            catch
            {
                await app.DisposeAsync();
                throw;
            }
        });
        await using var _ = started.App;

        Assert.Equal(2, attempts);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, started.Port);
        await started.App.StopAsync();

        var other = 0;
        await Assert.ThrowsAsync<InvalidOperationException>(() => TestPorts.StartAsync<int>(() =>
        {
            other++;
            throw new InvalidOperationException("not a bind failure");
        }));
        Assert.Equal(1, other);
    }

    [Fact]
    public async Task A_port_that_stays_taken_fails_the_start_after_the_last_attempt()
    {
        using var taken = new TcpListener(IPAddress.Loopback, 0);
        taken.Start();
        var attempts = 0;

        var failure = await Assert.ThrowsAnyAsync<Exception>(() => TestPorts.StartAsync(async () =>
        {
            attempts++;
            await using var app = Host(((IPEndPoint)taken.LocalEndpoint).Port, _ => { });
            await app.StartAsync();
            return 0;
        }, attempts: 3));

        Assert.Equal(3, attempts);
        Assert.True(TestPorts.IsAddressInUse(failure), failure.ToString());
    }
}
