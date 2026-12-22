using System.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Helpers;

/// <summary>
/// Row locks on certificate rows for the writes that change revocation state. Revoke, hold and
/// release each read a row's state, decide, and write it back; without a lock two of them
/// interleave and one is lost, so a key-compromise revocation racing a hold could end as a hold
/// that a later release clears. On PostgreSQL <see cref="BeginAsync"/> opens the transaction the
/// locks live in and <see cref="LockAsync"/> takes <c>SELECT ... FOR UPDATE</c> on the rows and
/// reloads them, so the caller decides on the state as last committed. Other providers (the
/// in-memory and SQLite unit tests) take no lock.
/// </summary>
internal static class CertificateRowLock
{
    /// <summary>
    /// Opens a read-committed transaction on PostgreSQL when <paramref name="db"/> has none; the
    /// caller commits it. Null when a transaction is already open (the locks join it and the
    /// caller that opened it commits) or the provider is not PostgreSQL.
    /// </summary>
    public static async Task<IDbContextTransaction?> BeginAsync(ModularCADbContext db, CancellationToken ct = default)
        => db.Database.IsNpgsql() && db.Database.CurrentTransaction == null
            ? await db.Database.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct)
            : null;

    /// <summary>
    /// Locks the rows of <paramref name="rows"/> for update in one statement, CA certificates
    /// first and then by id, so two callers locking overlapping sets take them in the same order,
    /// a CA certificate before the leaves with it; then reloads each tracked row from the database.
    /// Does nothing off PostgreSQL or outside a transaction.
    /// </summary>
    public static async Task LockAsync(ModularCADbContext db, IEnumerable<CertificateEntity> rows, CancellationToken ct = default)
    {
        if (!db.Database.IsNpgsql() || db.Database.CurrentTransaction == null)
            return;
        var distinct = rows.DistinctBy(r => r.CertificateId).ToList();
        if (distinct.Count == 0)
            return;
        var ids = distinct.Select(r => r.CertificateId).ToArray();
        await db.Database.ExecuteSqlAsync(
            $"""SELECT 1 FROM "Certificates" WHERE "CertificateId" = ANY({ids}) ORDER BY "IsCA" DESC, "CertificateId" FOR UPDATE""", ct);
        foreach (var row in distinct)
        {
            var entry = db.Entry(row);
            if (entry.State != EntityState.Detached)
                await entry.ReloadAsync(ct);
        }
    }
}
