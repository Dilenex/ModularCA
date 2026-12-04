using Microsoft.EntityFrameworkCore;
using ModularCA.Database;

namespace ModularCA.Core.Services;

/// <summary>
/// The PostgreSQL advisory lock a start-time pass holds for its length, so that two processes of
/// one instance do not run the same pass at once: <see cref="StoredKeyRewrap"/> and
/// <see cref="SealedSecretReseal"/> each take their own key in one class.
/// </summary>
public static class StartupPassLock
{
    /// <summary>The first integer of every pass's lock: the ASCII bytes of "MCAW".</summary>
    public const int LockClass = 0x4D434157;

    /// <summary>
    /// Takes the lock (<see cref="LockClass"/>, <paramref name="lockKey"/>) on the context's
    /// connection, which stays open until the handle is disposed; null when another session
    /// holds it. A provider without advisory locks (the unit tests) gets a handle that does
    /// nothing.
    /// </summary>
    /// <param name="db">The context whose connection holds the lock.</param>
    /// <param name="lockKey">The second integer of the lock: the pass's own.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public static Task<IAsyncDisposable?> TryTakeAsync(ModularCADbContext db, int lockKey, CancellationToken cancellationToken)
        => TryTakeAsync(db, LockClass, lockKey, cancellationToken);

    /// <summary>
    /// <see cref="TryTakeAsync(ModularCADbContext, int, CancellationToken)"/> in a lock class of the
    /// caller's own, for work that is not a start-time pass and takes one key for each thing it
    /// works on (the bulk reissue: one for each source CA).
    /// </summary>
    /// <param name="db">The context whose connection holds the lock.</param>
    /// <param name="lockClass">The first integer of the lock.</param>
    /// <param name="lockKey">The second integer of the lock.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public static async Task<IAsyncDisposable?> TryTakeAsync(ModularCADbContext db, int lockClass, int lockKey, CancellationToken cancellationToken)
    {
        if (!db.Database.IsNpgsql())
            return new Held(null);

        await db.Database.OpenConnectionAsync(cancellationToken);
        var acquired = await db.Database
            .SqlQuery<bool>($"SELECT pg_try_advisory_lock({lockClass}, {lockKey}) AS \"Value\"")
            .SingleAsync(cancellationToken);
        if (!acquired)
        {
            await db.Database.CloseConnectionAsync();
            return null;
        }
        return new Held(async () =>
        {
            try
            {
                await db.Database.ExecuteSqlInterpolatedAsync($"SELECT pg_advisory_unlock({lockClass}, {lockKey})");
            }
            finally
            {
                await db.Database.CloseConnectionAsync();
            }
        });
    }

    private sealed class Held(Func<Task>? release) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            if (release != null)
                await release();
        }
    }
}
