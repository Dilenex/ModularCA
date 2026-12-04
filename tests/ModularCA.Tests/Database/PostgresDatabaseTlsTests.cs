using System.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Net;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.Database;

/// <summary>
/// What a real PostgreSQL server reports of the TLS session of the connection it is asked on
/// (<see cref="DatabaseTls"/>), and what the product records from it. Whether the test server
/// uses TLS is the server's and the connection string's choice, so both outcomes are accepted
/// and what was read is printed (<c>TLSFACT</c>), with the columns <c>pg_stat_ssl</c> has on
/// that server version. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Two)]
public sealed class PostgresDatabaseTlsTests(ITestOutputHelper output)
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    private sealed class Lines : ILogger<TlsObservations>
    {
        public List<(LogLevel Level, string Text)> All { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => All.Add((logLevel, formatter(state, exception)));
    }

    private static string Server => new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable(ServerVariable)!) { Pooling = false }.ConnectionString;

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_server_reports_this_connections_session_and_it_is_recorded_once()
    {
        await using var connection = new NpgsqlConnection(Server);

        var reading = await DatabaseTls.ReadAsync(connection);

        Assert.Equal(ConnectionState.Closed, connection.State);
        output.WriteLine($"TLSFACT database server ssl={reading.Ssl}");
        output.WriteLine($"TLSFACT database server version={reading.Version ?? "<null>"}");
        output.WriteLine($"TLSFACT database server cipher={reading.Cipher ?? "<null>"}");
        output.WriteLine($"TLSFACT database server bits={reading.Bits?.ToString() ?? "<null>"}");
        output.WriteLine($"TLSFACT database client hostIsLocal={TlsObservations.IsLocalHost(reading.Host)}");
        await connection.OpenAsync();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT current_setting('server_version'), string_agg(attname::text, ',' ORDER BY attnum) FROM pg_attribute "
                + "WHERE attrelid = 'pg_catalog.pg_stat_ssl'::regclass AND attnum > 0 AND NOT attisdropped";
            await using var reader = await command.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            output.WriteLine($"TLSFACT database server server_version={reader.GetString(0)}");
            output.WriteLine($"TLSFACT database server pg_stat_ssl.columns={reader.GetString(1)}");
        }

        Assert.True(reading.Found);
        Assert.Equal(reading.Ssl, reading.Version != null);
        Assert.Equal(reading.Ssl, reading.Cipher != null);

        var lines = new Lines();
        var observations = new TlsObservations(lines);
        DatabaseTls.Record(observations, reading);
        DatabaseTls.Record(observations, reading);

        var kept = observations.Get(TlsConnectionKind.Database);
        output.WriteLine($"TLSFACT database log {Assert.Single(lines.All).Level}={lines.All[0].Text}");
        if (reading.Ssl)
        {
            Assert.Equal((TlsObservation.StateObserved, DatabaseTls.ServerView), (kept.State, kept.Detail));
            Assert.Null(kept.Session!.KeyExchangeGroup);
            Assert.Equal(TlsSessionFacts.GroupNotExposed, kept.Session.KeyExchangeGroupNote);
            Assert.Contains(kept.Session.Classification, new[] { TlsKeyExchangeClass.NotKnown, TlsKeyExchangeClass.Classical });
            Assert.Equal(kept.Session.Protocol == "TLS 1.3" ? TlsKeyExchangeClass.NotKnown : TlsKeyExchangeClass.Classical, kept.Session.Classification);
            output.WriteLine($"TLSFACT database recorded protocol={kept.Session.Protocol}");
            output.WriteLine($"TLSFACT database recorded classification={kept.Session.Classification}");
        }
        else
        {
            Assert.Equal(TlsObservation.StateNoTls, kept.State);
            Assert.Equal(TlsObservations.IsLocalHost(reading.Host) ? LogLevel.Information : LogLevel.Warning, lines.All[0].Level);
        }
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_read_at_start_records_the_database_kind_through_the_application_context()
    {
        await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(Server).Options);
        var observations = new TlsObservations();

        await DatabaseTls.ObserveAsync(observations, db);

        Assert.Contains(observations.Get(TlsConnectionKind.Database).State, new[] { TlsObservation.StateObserved, TlsObservation.StateNoTls });
        Assert.True(observations.IsSettled(TlsConnectionKind.Database));
        Assert.Equal(ConnectionState.Closed, db.Database.GetDbConnection().State);
    }
}
