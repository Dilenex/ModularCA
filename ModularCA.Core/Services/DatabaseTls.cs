using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using ModularCA.Shared.Net;
using Npgsql;

namespace ModularCA.Core.Services;

/// <summary>What PostgreSQL says of the TLS session of one of this process's own connections.</summary>
/// <param name="Found">Whether the server listed the connection at all.</param>
/// <param name="Ssl">Whether the connection uses TLS.</param>
/// <param name="Version">The protocol version as the server names it, such as <c>TLSv1.3</c>; null without TLS.</param>
/// <param name="Cipher">The cipher as the server's TLS library names it; null without TLS.</param>
/// <param name="Bits">The strength of the cipher in bits; null without TLS.</param>
/// <param name="Host">The host the connection was made to; a path for a local socket.</param>
public sealed record DatabaseTlsReading(bool Found, bool Ssl, string? Version, string? Cipher, int? Bits, string? Host);

/// <summary>
/// Reads what the database server reports of this process's own connection. Npgsql gives no
/// account of the TLS session it negotiated, so the only supported view is the server's:
/// <c>pg_stat_ssl</c>, which has the protocol version, the cipher and its strength, and no
/// key-exchange group in any PostgreSQL version this product supports.
/// </summary>
public static class DatabaseTls
{
    /// <summary>The query: the row of the backend that serves the connection it is run on.</summary>
    public const string Query = "SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid()";

    /// <summary>The sentence that goes with a session read this way.</summary>
    public const string ServerView = "As the database server reports it.";

    /// <summary>Runs <see cref="Query"/> on a connection, opening and closing it when it is not open.</summary>
    /// <param name="connection">A connection to PostgreSQL.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public static async Task<DatabaseTlsReading> ReadAsync(DbConnection connection, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        var opened = connection.State != ConnectionState.Open;
        if (opened)
            await connection.OpenAsync(cancellationToken);
        try
        {
            var host = (connection as NpgsqlConnection)?.Host;
            await using var command = connection.CreateCommand();
            command.CommandText = Query;
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
                return new DatabaseTlsReading(false, false, null, null, null, host);
            var ssl = !reader.IsDBNull(0) && reader.GetBoolean(0);
            return new DatabaseTlsReading(true, ssl,
                reader.IsDBNull(1) ? null : reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetInt32(3),
                host);
        }
        finally
        {
            if (opened)
                await connection.CloseAsync();
        }
    }

    /// <summary>
    /// Reads the application database's connection and records it as the database kind: the
    /// session the server reports, or that the connection uses no TLS (a warning when the server
    /// is another host), or that the view could not be read. Does nothing on a provider other
    /// than PostgreSQL, and never throws for a failed read.
    /// </summary>
    /// <param name="observations">Where the result is recorded.</param>
    /// <param name="db">A context on the application database.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public static async Task ObserveAsync(TlsObservations observations, DbContext db, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(observations);
        ArgumentNullException.ThrowIfNull(db);
        if (!db.Database.IsNpgsql())
            return;
        DatabaseTlsReading reading;
        try
        {
            reading = await ReadAsync(db.Database.GetDbConnection(), cancellationToken);
        }
        catch (Exception ex) when (ex is DbException or InvalidOperationException or IOException or TimeoutException)
        {
            observations.DeclareNotObservable(TlsConnectionKind.Database, $"The server's pg_stat_ssl view could not be read ({ex.GetType().Name}).");
            return;
        }
        Record(observations, reading);
    }

    /// <summary>Records a reading as the database kind.</summary>
    /// <param name="observations">Where the result is recorded.</param>
    /// <param name="reading">What the server reported.</param>
    public static void Record(TlsObservations observations, DatabaseTlsReading reading)
    {
        ArgumentNullException.ThrowIfNull(observations);
        ArgumentNullException.ThrowIfNull(reading);
        if (!reading.Found)
            observations.DeclareNotObservable(TlsConnectionKind.Database, "The server's pg_stat_ssl view has no row for this connection.");
        else if (!reading.Ssl)
            observations.ObserveNoTls(TlsConnectionKind.Database, leavesHost: !TlsObservations.IsLocalHost(reading.Host));
        else
            observations.Observe(TlsConnectionKind.Database, TlsSessionFacts.From(reading.Version, reading.Cipher, null, observations.UtcNow), ServerView);
    }
}
