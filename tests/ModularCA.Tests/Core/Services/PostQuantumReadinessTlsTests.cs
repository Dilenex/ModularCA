using System.Net.Security;
using System.Reflection;
using System.Security.Authentication;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Net;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;
using TlsWire = ModularCA.Tests.Shared.TlsWire;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Where the record of the process's TLS handshakes (<see cref="TlsObservations"/>) is shown:
/// the TLS key exchange row of the readiness report, the <c>tls</c> entry of the health data,
/// and what the service that runs at start says of the kinds no handshake will report.
/// </summary>
public sealed class PostQuantumReadinessTlsTests
{
    private static readonly DateTime Now = PostQuantumReadinessWorld.Now;

    private static async Task<ReadinessProtocol> RowAsync(TlsObservations? observations, PostQuantumReadinessScope scope)
    {
        using var db = InMemoryDbContextFactory.Create();
        var report = await new PostQuantumReadinessService(db, new SystemConfig(), time: new FixedTimeProvider(Now), tls: observations).ReadAsync(scope);
        return report.Protocols.Items.Single(p => p.Key == "tlsKeyExchange");
    }

    private static TlsHello ServerHello(int group)
    {
        Assert.Equal(TlsHello.ReadResult.Read, TlsHello.TryRead(TlsWire.Records(TlsWire.ServerHello13(TlsWire.Aes256GcmSha384, group)), out var hello));
        return hello!;
    }

    [Fact]
    public async Task With_nothing_measuring_the_connections_the_row_is_not_measured_and_carries_no_sessions()
    {
        var row = await RowAsync(null, PostQuantumReadinessScope.WholeInstance);

        Assert.Equal(ReadinessProtocol.StateNotMeasured, row.State);
        Assert.Null(row.TlsSessions);
    }

    [Fact]
    public async Task Before_any_connection_the_row_is_not_measured_and_lists_every_kind_as_awaiting()
    {
        var row = await RowAsync(new TlsObservations(), PostQuantumReadinessScope.WholeInstance);

        Assert.Equal(ReadinessProtocol.StateNotMeasured, row.State);
        Assert.Equal(["console", "signer", "database", "smtp", "ldap", "outboundHttp"], row.TlsSessions!.Select(s => s.Kind));
        Assert.All(row.TlsSessions!, s => Assert.Equal((TlsObservation.StateAwaiting, null, null, null), (s.State, s.Protocol, s.Classification, s.ObservedAt)));
    }

    [Fact]
    public async Task What_each_kind_negotiated_is_on_the_row_once_one_has_connected()
    {
        var observations = new TlsObservations(null, new FixedTimeProvider(Now));
        observations.Observe(TlsConnectionKind.Console, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, ServerHello(TlsGroups.X25519MlKem768), "First client only.");
        observations.DeclareNotInUse(TlsConnectionKind.Signer, "This process reaches no signer in another process.");
        DatabaseTls.Record(observations, new DatabaseTlsReading(true, true, "TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, "db.lab.example"));
        observations.DeclareNotObservable(TlsConnectionKind.Ldap, "No API describes it.");

        var row = await RowAsync(observations, PostQuantumReadinessScope.WholeInstance);

        Assert.Equal(ReadinessProtocol.StateMeasured, row.State);
        Assert.Equal("Q0.2, Q2.4", row.RoadmapItem);
        var sessions = row.TlsSessions!.ToDictionary(s => s.Kind);
        Assert.Equal((TlsObservation.StateObserved, "TLS 1.3", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768", null, TlsKeyExchangeClass.PostQuantumHybrid, (DateTime?)Now, "First client only."),
            (sessions["console"].State, sessions["console"].Protocol, sessions["console"].CipherSuite, sessions["console"].KeyExchangeGroup,
                sessions["console"].KeyExchangeGroupNote, sessions["console"].Classification, sessions["console"].ObservedAt, sessions["console"].Detail));
        Assert.Equal((TlsObservation.StateNotInUse, null, null), (sessions["signer"].State, sessions["signer"].Protocol, sessions["signer"].Classification));
        Assert.Equal((TlsObservation.StateObserved, "TLS 1.3", null, TlsSessionFacts.GroupNotExposed, TlsKeyExchangeClass.NotKnown, DatabaseTls.ServerView),
            (sessions["database"].State, sessions["database"].Protocol, sessions["database"].KeyExchangeGroup, sessions["database"].KeyExchangeGroupNote,
                sessions["database"].Classification, sessions["database"].Detail));
        Assert.Equal(TlsObservation.StateAwaiting, sessions["smtp"].State);
        Assert.Equal((TlsObservation.StateNotObservable, "No API describes it."), (sessions["ldap"].State, sessions["ldap"].Detail));
    }

    [Fact]
    public async Task A_caller_without_instance_wide_access_is_not_shown_the_sessions()
    {
        var observations = new TlsObservations();
        observations.Observe(TlsConnectionKind.Console, SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384, null);

        var row = await RowAsync(observations, PostQuantumReadinessScope.Of([Guid.NewGuid()]));

        Assert.Equal(ReadinessProtocol.StateNotVisible, row.State);
        Assert.Null(row.TlsSessions);
    }

    [Fact]
    public async Task The_readiness_check_reports_the_sessions_as_tls_and_stays_healthy_whatever_they_are()
    {
        using var db = InMemoryDbContextFactory.Create();
        var keystore = new TestKeystore();
        var scopes = new ServiceCollection().BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        ISigningService signer = new InProcessSigningService(keystore, scopes, new DatabaseSignerAuditSink(scopes),
            new InMemorySignerKeyPersistence(), NullLogger<InProcessSigningService>.Instance);
        var observations = new TlsObservations();
        IHealthCheck Check(TlsObservations? tls) => (IHealthCheck)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.ModularCAHealthCheck"),
            db, keystore, signer, new ApiCertificateProvider(), new SystemConfig(), null, null, null, tls)!;

        var without = await Check(null).CheckHealthAsync(new HealthCheckContext());
        var before = await Check(observations).CheckHealthAsync(new HealthCheckContext());
        observations.Observe(TlsConnectionKind.Console, SslProtocols.Tls12, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, null);
        observations.ObserveNoTls(TlsConnectionKind.Database, leavesHost: true);
        var after = await Check(observations).CheckHealthAsync(new HealthCheckContext());

        Assert.False(without.Data.ContainsKey("tls"));
        Assert.Equal(before.Status, after.Status);
        Assert.Equal(without.Status, after.Status);
        var tls = JsonSerializer.SerializeToElement(after.Data["tls"]);
        Assert.Equal(["console", "signer", "database", "smtp", "ldap", "outboundHttp"], tls.EnumerateObject().Select(p => p.Name));
        Assert.Equal(("observed", "TLS 1.2", "classical"),
            (tls.GetProperty("console").GetProperty("state").GetString(), tls.GetProperty("console").GetProperty("protocol").GetString(),
                tls.GetProperty("console").GetProperty("classification").GetString()));
        Assert.Equal("noTls", tls.GetProperty("database").GetProperty("state").GetString());
        Assert.Equal("awaiting", JsonSerializer.SerializeToElement(before.Data["tls"]).GetProperty("console").GetProperty("state").GetString());
    }

    [Fact]
    public async Task A_database_that_is_not_postgresql_is_left_awaiting()
    {
        using var db = InMemoryDbContextFactory.Create();
        var observations = new TlsObservations();

        await DatabaseTls.ObserveAsync(observations, db);

        Assert.Equal(TlsObservation.StateAwaiting, observations.Get(TlsConnectionKind.Database).State);
    }

    [Fact]
    public async Task At_start_the_kinds_no_handshake_will_report_are_said_once()
    {
        var services = new ServiceCollection().BuildServiceProvider();
        var observations = new TlsObservations();
        var type = ApiAssembly.TypeNamed("ModularCA.API.Services.TlsStartupObservationService");
        var service = (BackgroundService)Activator.CreateInstance(type, services.GetRequiredService<IServiceScopeFactory>(), observations, false, false)!;

        await service.StartAsync(CancellationToken.None);
        await service.ExecuteTask!;

        Assert.Equal((TlsObservation.StateNotInUse, "This process reaches no signer in another process."),
            (observations.Get(TlsConnectionKind.Signer).State, observations.Get(TlsConnectionKind.Signer).Detail));
        Assert.Equal((TlsObservation.StateNotInUse, "Email is not enabled."), (observations.Get(TlsConnectionKind.Smtp).State, observations.Get(TlsConnectionKind.Smtp).Detail));
        Assert.Equal((TlsObservation.StateNotObservable, (string?)type.GetField("DirectoryNotObservable", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)),
            (observations.Get(TlsConnectionKind.Ldap).State, observations.Get(TlsConnectionKind.Ldap).Detail));
        Assert.Equal(TlsObservation.StateAwaiting, observations.Get(TlsConnectionKind.Database).State);
        Assert.Equal(TlsObservation.StateAwaiting, observations.Get(TlsConnectionKind.Console).State);

        var remote = new TlsObservations();
        var withChannel = (BackgroundService)Activator.CreateInstance(type, services.GetRequiredService<IServiceScopeFactory>(), remote, true, true)!;
        await withChannel.StartAsync(CancellationToken.None);
        await withChannel.ExecuteTask!;
        Assert.Equal(TlsObservation.StateAwaiting, remote.Get(TlsConnectionKind.Signer).State);
        Assert.Equal(TlsObservation.StateAwaiting, remote.Get(TlsConnectionKind.Smtp).State);
    }
}
