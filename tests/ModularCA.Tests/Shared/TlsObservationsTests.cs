using System.Net.Security;
using System.Security.Authentication;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Shared.Net;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// The record of the first TLS handshake of each kind of connection: one log line per kind
/// however many connections follow, the shape of the health data, and what the database
/// server's account of a connection is recorded as.
/// </summary>
public class TlsObservationsTests
{
    private static readonly DateTime At = new(2026, 12, 4, 10, 0, 0, DateTimeKind.Utc);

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

    private sealed class Clock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => At;
    }

    [Fact]
    public void The_first_handshake_of_a_kind_is_logged_once_and_later_ones_change_nothing()
    {
        var lines = new Lines();
        var observations = new TlsObservations(lines, new Clock());

        Assert.False(observations.IsSettled(TlsConnectionKind.Signer));
        Assert.True(observations.Observe(TlsConnectionKind.Signer, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, null));
        Assert.True(observations.IsSettled(TlsConnectionKind.Signer));
        for (var i = 0; i < 50; i++)
            Assert.False(observations.Observe(TlsConnectionKind.Signer, SslProtocols.Tls12, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, null));

        Assert.Equal([(LogLevel.Information, "TLS: the signer channel negotiated TLS 1.3, TLS_AES_256_GCM_SHA384; key exchange group not exposed by the platform API.")], lines.All);
        var kept = observations.Get(TlsConnectionKind.Signer);
        Assert.Equal(("signer", TlsObservation.StateObserved, "TLS 1.3", TlsKeyExchangeClass.NotKnown, (DateTime?)At),
            (kept.Kind, kept.State, kept.Session!.Protocol, kept.Session.Classification, kept.AtUtc));
    }

    [Fact]
    public async Task Handshakes_racing_to_be_first_leave_one_record_and_one_line()
    {
        var lines = new Lines();
        var observations = new TlsObservations(lines);

        var firsts = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(() =>
            observations.Observe(TlsConnectionKind.Console, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, null))));

        Assert.Single(firsts, first => first);
        Assert.Single(lines.All);
    }

    [Fact]
    public void A_group_read_off_the_connection_is_in_the_line_with_what_it_is()
    {
        var lines = new Lines();
        var observations = new TlsObservations(lines);
        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, TlsGroups.X25519MlKem768)), out var hybrid));
        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, 0x001D)), out var classical));

        observations.Observe(TlsConnectionKind.Signer, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, hybrid);
        observations.Observe(TlsConnectionKind.Console, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, classical, "It is the listener's first connection: another client may negotiate differently.");

        Assert.Equal(
        [
            "TLS: the signer channel negotiated TLS 1.3, TLS_AES_256_GCM_SHA384; key exchange group X25519MLKEM768 (post-quantum hybrid).",
            "TLS: the HTTPS listener negotiated TLS 1.3, TLS_AES_256_GCM_SHA384; key exchange group x25519 (classical). It is the listener's first connection: another client may negotiate differently.",
        ], lines.All.Select(l => l.Text));
        Assert.Equal(TlsKeyExchangeClass.PostQuantumHybrid, observations.Get(TlsConnectionKind.Signer).Session!.Classification);
    }

    [Fact]
    public void A_client_hello_is_never_taken_for_the_servers_choice()
    {
        var observations = new TlsObservations();
        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(TlsWire.Records(TlsWire.ClientHello([TlsGroups.X25519MlKem768], [TlsGroups.X25519MlKem768])), out var offer));

        observations.Observe(TlsConnectionKind.Signer, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, offer);

        var session = observations.Get(TlsConnectionKind.Signer).Session!;
        Assert.Equal((null, TlsSessionFacts.GroupNotExposed, TlsKeyExchangeClass.NotKnown), (session.KeyExchangeGroup, session.KeyExchangeGroupNote, session.Classification));
    }

    [Fact]
    public void A_connection_without_tls_warns_only_when_it_leaves_the_host()
    {
        var lines = new Lines();
        var observations = new TlsObservations(lines);

        observations.ObserveNoTls(TlsConnectionKind.Database, leavesHost: true);
        observations.ObserveNoTls(TlsConnectionKind.Database, leavesHost: true);
        observations.ObserveNoTls(TlsConnectionKind.Smtp, leavesHost: false);

        Assert.Equal(
        [
            (LogLevel.Warning, "TLS: the database connection does not use TLS. The other end is another host: the traffic can be read on the network."),
            (LogLevel.Information, "TLS: the mail server connection does not use TLS. The other end is this host."),
        ], lines.All);
        Assert.Equal(TlsObservation.StateNoTls, observations.Get(TlsConnectionKind.Database).State);
    }

    [Fact]
    public void A_kind_said_to_be_unobservable_or_unused_is_said_once_and_gives_way_to_an_observation()
    {
        var lines = new Lines();
        var observations = new TlsObservations(lines);

        observations.DeclareNotObservable(TlsConnectionKind.Ldap, "No API describes it.");
        observations.DeclareNotObservable(TlsConnectionKind.Ldap, "No API describes it.");
        observations.DeclareNotInUse(TlsConnectionKind.Signer, "This process reaches no signer in another process.");

        Assert.Equal([(LogLevel.Information, "TLS: the directory connection cannot be observed. No API describes it.")], lines.All);
        Assert.Equal(TlsObservation.StateNotObservable, observations.Get(TlsConnectionKind.Ldap).State);
        Assert.Equal(TlsObservation.StateNotInUse, observations.Get(TlsConnectionKind.Signer).State);
        Assert.False(observations.IsSettled(TlsConnectionKind.Ldap));
        Assert.False(observations.IsSettled(TlsConnectionKind.Signer));

        Assert.True(observations.Observe(TlsConnectionKind.Signer, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, null));
        Assert.Equal(TlsObservation.StateObserved, observations.Get(TlsConnectionKind.Signer).State);
    }

    [Fact]
    public void The_health_data_has_every_kind_with_the_same_fields()
    {
        var observations = new TlsObservations(null, new Clock());
        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, 0x0018)), out var hello));
        observations.Observe(TlsConnectionKind.Console, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, hello);
        observations.Observe(TlsConnectionKind.Signer, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, null);
        observations.DeclareNotObservable(TlsConnectionKind.Ldap, "No API describes it.");

        var json = JsonSerializer.SerializeToElement(observations.ToHealthData());

        Assert.Equal(["console", "signer", "database", "smtp", "ldap", "outboundHttp"], json.EnumerateObject().Select(p => p.Name));
        foreach (var kind in json.EnumerateObject())
            Assert.Equal(["state", "protocol", "cipherSuite", "keyExchangeGroup", "keyExchangeGroupNote", "classification", "observedAt", "detail"],
                kind.Value.EnumerateObject().Select(p => p.Name));

        var console = json.GetProperty("console");
        Assert.Equal(("observed", "TLS 1.3", "TLS_AES_256_GCM_SHA384", "secp384r1", JsonValueKind.Null, "classical", At),
            (console.GetProperty("state").GetString(), console.GetProperty("protocol").GetString(), console.GetProperty("cipherSuite").GetString(),
                console.GetProperty("keyExchangeGroup").GetString(), console.GetProperty("keyExchangeGroupNote").ValueKind,
                console.GetProperty("classification").GetString(), console.GetProperty("observedAt").GetDateTime()));
        var signer = json.GetProperty("signer");
        Assert.Equal((JsonValueKind.Null, "not exposed by the platform API", "notKnown"),
            (signer.GetProperty("keyExchangeGroup").ValueKind, signer.GetProperty("keyExchangeGroupNote").GetString(), signer.GetProperty("classification").GetString()));
        var database = json.GetProperty("database");
        Assert.Equal(("awaiting", JsonValueKind.Null, JsonValueKind.Null, JsonValueKind.Null),
            (database.GetProperty("state").GetString(), database.GetProperty("protocol").ValueKind, database.GetProperty("classification").ValueKind, database.GetProperty("observedAt").ValueKind));
        Assert.Equal(("notObservable", "No API describes it."), (json.GetProperty("ldap").GetProperty("state").GetString(), json.GetProperty("ldap").GetProperty("detail").GetString()));
    }

    [Theory]
    [InlineData("/var/run/postgresql", true)]
    [InlineData("localhost", true)]
    [InlineData("LOCALHOST", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("[::1]", true)]
    [InlineData("db.lab.example", false)]
    [InlineData("192.0.2.10", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void A_host_is_local_when_it_is_a_socket_path_localhost_or_a_loopback_address(string? host, bool local)
        => Assert.Equal(local, TlsObservations.IsLocalHost(host));

    [Fact]
    public void What_the_database_server_reports_is_recorded_as_its_view_with_the_group_not_known()
    {
        var lines = new Lines();
        var observations = new TlsObservations(lines);

        DatabaseTls.Record(observations, new DatabaseTlsReading(true, true, "TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, "db.lab.example"));

        Assert.Equal([(LogLevel.Information, "TLS: the database connection negotiated TLS 1.3, TLS_AES_256_GCM_SHA384; key exchange group not exposed by the platform API. As the database server reports it.")], lines.All);
        var kept = observations.Get(TlsConnectionKind.Database);
        Assert.Equal((TlsObservation.StateObserved, TlsKeyExchangeClass.NotKnown, DatabaseTls.ServerView), (kept.State, kept.Session!.Classification, kept.Detail));
    }

    [Theory]
    [InlineData("db.lab.example", LogLevel.Warning)]
    [InlineData("127.0.0.1", LogLevel.Information)]
    [InlineData("/var/run/postgresql", LogLevel.Information)]
    public void A_database_connection_without_tls_is_a_warning_only_for_another_host(string host, LogLevel level)
    {
        var lines = new Lines();
        var observations = new TlsObservations(lines);

        DatabaseTls.Record(observations, new DatabaseTlsReading(true, false, null, null, null, host));

        Assert.Equal(level, Assert.Single(lines.All).Level);
        Assert.StartsWith("TLS: the database connection does not use TLS.", lines.All[0].Text);
        Assert.Equal(TlsObservation.StateNoTls, observations.Get(TlsConnectionKind.Database).State);
    }

    [Fact]
    public void A_connection_the_server_does_not_list_is_not_observable()
    {
        var observations = new TlsObservations();

        DatabaseTls.Record(observations, new DatabaseTlsReading(false, false, null, null, null, "db.lab.example"));

        Assert.Equal(TlsObservation.StateNotObservable, observations.Get(TlsConnectionKind.Database).State);
    }
}
