using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using ModularCA.Shared.Entities;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// Once armed, fails a save that adds a refresh token (or, with <see cref="When"/>, any save it
/// matches) with the conflict the account row's concurrency token raises on PostgreSQL when the
/// account was written meanwhile (its sessions ended, it was locked): the race a sign-in's
/// completion or an enrollment can lose.
/// </summary>
public sealed class SessionSaveConflict : SaveChangesInterceptor
{
    /// <summary>Whether the next save adding a refresh token fails.</summary>
    public bool Armed { get; set; }

    /// <summary>Which saves fail when armed; null for a save adding a refresh token.</summary>
    public Func<DbContext, bool>? When { get; set; }

    /// <summary>How many saves were failed.</summary>
    public int Conflicts { get; private set; }

    /// <inheritdoc />
    public override InterceptionResult<int> SavingChanges(DbContextEventData eventData, InterceptionResult<int> result)
    {
        Fail(eventData.Context);
        return base.SavingChanges(eventData, result);
    }

    /// <inheritdoc />
    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
    {
        Fail(eventData.Context);
        return base.SavingChangesAsync(eventData, result, cancellationToken);
    }

    /// <summary>Throws the conflict when armed and <paramref name="context"/>'s save matches <see cref="When"/> (by default, it adds a refresh token).</summary>
    private void Fail(DbContext? context)
    {
        if (!Armed || context == null)
            return;
        if (!(When?.Invoke(context) ?? context.ChangeTracker.Entries<RefreshTokenEntity>().Any(e => e.State == EntityState.Added)))
            return;
        Conflicts++;
        throw new DbUpdateConcurrencyException("The account row was written meanwhile.");
    }
}
