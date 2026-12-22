using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Helpers;

/// <summary>The sessions ended for one account by <see cref="UserSessionTermination.EndAllSessionsAsync"/>.</summary>
/// <param name="UserId">The account.</param>
/// <param name="Username">The account's username, for audit records.</param>
/// <param name="RefreshTokensRevoked">How many live refresh tokens were revoked.</param>
public readonly record struct EndedSessions(Guid UserId, string Username, int RefreshTokensRevoked);

/// <summary>
/// Ends every session of an account: the security stamp rotates, so access tokens carrying the old
/// stamp are refused on their next request, and every live refresh token is revoked, so none can
/// mint a new access token. <c>/auth/refresh</c> does not read the stamp, so one without the other
/// leaves sessions alive; this class is the one place that assigns the stamp to end sessions, and
/// <c>SecurityStampGuardTests</c> fails on an assignment made anywhere else without a stated reason.
/// Each form also sets <see cref="UserEntity.SessionsNotValidBefore"/>, which <c>/auth/refresh</c>
/// checks against the session's sign-in time: a refresh rotated while the sessions were being
/// ended inserts a successor the revocation cannot see, and that successor is refused at its first
/// use. The instant is taken when the change is saved, not when it was made (a caller's clock
/// reading can be well before its save), and never moves back past the value stored
/// (<see cref="StampPendingEnds"/>), except that a stored instant more than
/// <see cref="FutureMargin"/> ahead of this node's clock is replaced with now, and is not applied
/// by readers (<see cref="InForce"/>).
/// <para>
/// Used wherever a credential or the account's standing changes (password change or reset, MFA
/// reset, recovery code, claim, disable, lock, unlock, password source change, a revoked sign-in
/// certificate): refresh tokens do not record which credential signed them in, so the sessions the
/// credential opened cannot be told apart from the account's others.
/// </para>
/// <para>
/// Three forms. The two <c>EndAllSessionsAsync</c> overloads change tracked entities and leave the
/// save to the caller, so they work on any provider and commit with whatever else the caller is
/// writing. <see cref="EndAllSessionsSetBasedAsync"/> saves and revokes with one UPDATE inside a
/// transaction, which needs a relational provider.
/// </para>
/// </summary>
public static class UserSessionTermination
{
    /// <summary>
    /// The distributed-cache key under which an account's current stamp and group hash are cached
    /// for access-token checks. Removing it makes a rotated stamp take effect on the next request.
    /// </summary>
    public static string StampCacheKey(Guid userId) => $"user-stamp:{userId:N}";

    /// <summary>
    /// Rotates the security stamp of each account in <paramref name="userIds"/> and revokes its live
    /// refresh tokens at <paramref name="nowUtc"/>, on the tracked context; the caller saves, so the
    /// change commits with whatever else the caller is writing. After the save, call
    /// <see cref="InvalidateStampCacheAsync"/>. Accounts that do not exist are skipped.
    /// </summary>
    public static async Task<IReadOnlyList<EndedSessions>> EndAllSessionsAsync(
        ModularCADbContext db, IReadOnlyCollection<Guid> userIds, DateTime nowUtc, CancellationToken ct = default)
    {
        if (userIds.Count == 0)
            return [];

        var users = await db.Users.Where(u => userIds.Contains(u.Id)).ToListAsync(ct);
        var tokens = await db.RefreshTokens.Where(t => userIds.Contains(t.UserId) && !t.IsRevoked).ToListAsync(ct);
        foreach (var token in tokens)
        {
            token.IsRevoked = true;
            token.RevokedAt = nowUtc;
        }

        var ended = new List<EndedSessions>(users.Count);
        foreach (var user in users)
        {
            user.SecurityStamp = Guid.NewGuid().ToString();
            MarkEnded(db, user, nowUtc);
            ended.Add(new EndedSessions(user.Id, user.Username, tokens.Count(t => t.UserId == user.Id)));
        }
        return ended;
    }

    /// <summary>
    /// Rotates the security stamp of <paramref name="user"/>, an entity the caller already loaded
    /// through <paramref name="db"/>, and revokes its live refresh tokens at
    /// <paramref name="nowUtc"/>, on the tracked context; the caller saves, so the change commits
    /// with whatever else the caller is writing to the account. After the save, call
    /// <see cref="InvalidateStampCacheAsync"/> where a cache is in reach.
    /// </summary>
    /// <param name="db">The context <paramref name="user"/> is tracked by.</param>
    /// <param name="user">The account whose sessions end.</param>
    /// <param name="nowUtc">The revocation instant.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The account and how many refresh tokens were revoked, for audit records.</returns>
    public static async Task<EndedSessions> EndAllSessionsAsync(
        ModularCADbContext db, UserEntity user, DateTime nowUtc, CancellationToken ct = default)
    {
        var tokens = await db.RefreshTokens.Where(t => t.UserId == user.Id && !t.IsRevoked).ToListAsync(ct);
        foreach (var token in tokens)
        {
            token.IsRevoked = true;
            token.RevokedAt = nowUtc;
        }
        user.SecurityStamp = Guid.NewGuid().ToString();
        MarkEnded(db, user, nowUtc);
        return new EndedSessions(user.Id, user.Username, tokens.Count);
    }

    /// <summary>
    /// Rotates the security stamp of <paramref name="user"/>, saves the context (so everything else
    /// the caller changed on it is written too) and then revokes the account's live refresh tokens
    /// at <paramref name="nowUtc"/> with one UPDATE. Both happen in one transaction: the one the
    /// caller already holds on <paramref name="db"/>, which the caller commits, or else one opened
    /// and committed here, so the stamp never rotates without the tokens going. Needs a relational
    /// provider. After it returns (and after the caller's commit), call
    /// <see cref="InvalidateStampCacheAsync"/> where a cache is in reach.
    /// </summary>
    /// <param name="db">The context <paramref name="user"/> is tracked by.</param>
    /// <param name="user">The account whose sessions end.</param>
    /// <param name="nowUtc">The revocation instant.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The account and how many refresh tokens were revoked, for audit records.</returns>
    public static async Task<EndedSessions> EndAllSessionsSetBasedAsync(
        ModularCADbContext db, UserEntity user, DateTime nowUtc, CancellationToken ct = default)
    {
        await using var own = db.Database.CurrentTransaction == null
            ? await db.Database.BeginTransactionAsync(ct)
            : null;

        user.SecurityStamp = Guid.NewGuid().ToString();
        MarkEnded(db, user, nowUtc);
        await db.SaveChangesAsync(ct);
        var userId = user.Id;
        var revoked = await db.RefreshTokens
            .Where(t => t.UserId == userId && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.IsRevoked, true)
                .SetProperty(t => t.RevokedAt, nowUtc), ct);

        if (own != null)
            await own.CommitAsync(ct);
        return new EndedSessions(user.Id, user.Username, revoked);
    }

    /// <summary>The saves <see cref="SaveChangesAsync"/> makes at most before it lets a conflict through.</summary>
    public const int SaveAttempts = 3;

    /// <summary>
    /// Saves <paramref name="db"/> after <see cref="EndAllSessionsAsync(ModularCADbContext, IReadOnlyCollection{Guid}, DateTime, CancellationToken)"/>,
    /// so that a write to one of those accounts made meanwhile (a sign-in, a failed sign-in, its
    /// last sign-in time) does not fail the whole save on the account row's concurrency token. On
    /// such a conflict, and only when every conflicting row is an account whose only changes in
    /// this save are its rotated stamp and its sessions-not-valid-before instant, every tracked
    /// account changed only that way is read again (not only the rows the conflict names: EF names
    /// those of the failing batch alone, and the others would fail the next attempt), what the other
    /// writer wrote is kept, the new stamp and instant are applied over it, refresh tokens issued to
    /// those accounts meanwhile are revoked too, and the save is made again, at most
    /// <see cref="SaveAttempts"/> times in all. Any other conflict, or one that outlasts the
    /// attempts, is thrown as before. A failed save writes nothing (EF rolls it back, to its
    /// savepoint inside a caller's transaction), and journal facts it queued are dropped before the
    /// next attempt queues them again.
    /// </summary>
    /// <param name="db">The context holding the change and the ended sessions.</param>
    /// <param name="nowUtc">The revocation instant for refresh tokens found on a retry, and the floor of the instant of an account whose stamp alone was changed.</param>
    /// <param name="acceptAllChangesOnSuccess">Passed to the save.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The rows the successful save wrote.</returns>
    public static async Task<int> SaveChangesAsync(ModularCADbContext db, DateTime nowUtc, bool acceptAllChangesOnSuccess = true, CancellationToken ct = default)
    {
        for (var attempt = 1; ; attempt++)
        {
            var factsBefore = db.ChangeTracker.Entries<SignerFactEntity>().Where(e => e.State == EntityState.Added).Select(e => e.Entity).ToHashSet();
            try
            {
                return await db.SaveChangesAsync(acceptAllChangesOnSuccess, ct);
            }
            catch (DbUpdateConcurrencyException ex) when (attempt < SaveAttempts && ex.Entries.Count > 0 && ex.Entries.All(OnlyStampRotated))
            {
                foreach (var fact in db.ChangeTracker.Entries<SignerFactEntity>().Where(e => e.State == EntityState.Added && !factsBefore.Contains(e.Entity)).ToList())
                    fact.State = EntityState.Detached;

                var userIds = new List<Guid>();
                foreach (var entry in db.ChangeTracker.Entries<UserEntity>().Where(OnlyStampRotated).ToList())
                {
                    var stamp = entry.Property(nameof(UserEntity.SecurityStamp)).CurrentValue;
                    var notBefore = entry.Property(nameof(UserEntity.SessionsNotValidBefore)).CurrentValue;
                    var stored = await entry.GetDatabaseValuesAsync(ct);
                    if (stored == null)
                    {
                        entry.State = EntityState.Detached;
                        continue;
                    }
                    entry.OriginalValues.SetValues(stored);
                    entry.CurrentValues.SetValues(stored);
                    entry.Property(nameof(UserEntity.SecurityStamp)).CurrentValue = stamp;
                    var instant = entry.Property(nameof(UserEntity.SessionsNotValidBefore));
                    instant.CurrentValue = NotValidBefore(stored.GetValue<DateTime?>(nameof(UserEntity.SessionsNotValidBefore)), notBefore as DateTime? ?? nowUtc);
                    instant.IsModified = true;
                    StampAtSave(db);
                    userIds.Add(entry.Entity.Id);
                }
                foreach (var token in await db.RefreshTokens.Where(t => userIds.Contains(t.UserId) && !t.IsRevoked).ToListAsync(ct))
                {
                    if (token.IsRevoked)
                        continue;
                    token.IsRevoked = true;
                    token.RevokedAt = nowUtc;
                }
            }
        }
    }

    /// <summary>The properties ending sessions changes on an account: its stamp and its sessions-not-valid-before instant.</summary>
    private static readonly string[] SessionEndProperties = [nameof(UserEntity.SecurityStamp), nameof(UserEntity.SessionsNotValidBefore)];

    /// <summary>
    /// Whether <paramref name="entry"/> is an account whose changes are a rotated stamp and, with
    /// it or not, its sessions-not-valid-before instant, and nothing else.
    /// </summary>
    private static bool OnlyStampRotated(EntityEntry entry)
    {
        if (entry.Entity is not UserEntity || entry.State != EntityState.Modified)
            return false;
        var modified = entry.Properties.Where(p => p.IsModified).Select(p => p.Metadata.Name).ToList();
        return modified.Contains(nameof(UserEntity.SecurityStamp)) && modified.All(SessionEndProperties.Contains);
    }

    /// <summary>
    /// Records an end of <paramref name="user"/>'s sessions at <paramref name="nowUtc"/> or later:
    /// sets the instant to the later of the two and marks it changed even when that leaves it as it
    /// was, so the save still stamps it with the save's own time (<see cref="StampPendingEnds"/>).
    /// </summary>
    /// <param name="db">The context <paramref name="user"/> is tracked by.</param>
    /// <param name="user">The account whose sessions end.</param>
    /// <param name="nowUtc">The caller's revocation instant.</param>
    private static void MarkEnded(ModularCADbContext db, UserEntity user, DateTime nowUtc)
    {
        user.SessionsNotValidBefore = NotValidBefore(user.SessionsNotValidBefore, nowUtc);
        db.Entry(user).Property(u => u.SessionsNotValidBefore).IsModified = true;
        StampAtSave(db);
    }

    /// <summary>The contexts <see cref="StampAtSave"/> has hooked, so each is hooked once.</summary>
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<DbContext, object> Hooked = new();

    /// <summary>
    /// Has every save of <paramref name="db"/> run <see cref="StampPendingEnds"/> first, so the
    /// instant an end records is the save's, whoever saves and however long after the end was made.
    /// </summary>
    /// <param name="db">The context the end is tracked by.</param>
    private static void StampAtSave(DbContext db)
    {
        if (Hooked.TryAdd(db, new object()))
            db.SavingChanges += (sender, _) =>
            {
                if (sender is DbContext saving)
                    StampPendingEnds(saving);
            };
    }

    /// <summary>
    /// Sets the sessions-not-valid-before instant of every tracked account whose instant this save
    /// changes to now, or to the value stored when that is later (another node's end, its clock
    /// ahead), so it is the moment the end commits rather than when it was made, and never moves back.
    /// </summary>
    /// <param name="db">The context about to save.</param>
    internal static void StampPendingEnds(DbContext db)
    {
        var at = DateTime.UtcNow;
        foreach (var entry in db.ChangeTracker.Entries<UserEntity>())
        {
            if (entry.State != EntityState.Modified)
                continue;
            var instant = entry.Property(u => u.SessionsNotValidBefore);
            if (instant.IsModified)
                instant.CurrentValue = NotValidBefore(instant.OriginalValue, at);
        }
    }

    /// <summary>
    /// How far ahead of this node's clock a sessions-not-valid-before instant may lie and still
    /// count: allowance for clocks that differ between nodes. One further ahead was recorded by a
    /// clock running fast; kept, it would end every session begun before it, new ones included.
    /// </summary>
    public static readonly TimeSpan FutureMargin = TimeSpan.FromMinutes(2);

    /// <summary>
    /// The sessions-not-valid-before instant that applies at <paramref name="nowUtc"/>: the stored
    /// one, or none when it lies more than <see cref="FutureMargin"/> ahead. Every reader of the
    /// instant (a refresh, a badge switch, a pending sign-in's completion) goes through this.
    /// </summary>
    /// <param name="stored">The account's stored instant, or null.</param>
    /// <param name="nowUtc">This node's clock.</param>
    public static DateTime? InForce(DateTime? stored, DateTime nowUtc)
        => stored is DateTime at && at <= nowUtc + FutureMargin ? at : null;

    /// <summary>
    /// The sessions-not-valid-before instant after ending sessions at <paramref name="nowUtc"/>:
    /// the later of the two, so an end recorded with an earlier clock reading never moves it back,
    /// but <paramref name="nowUtc"/> when the recorded one lies more than <see cref="FutureMargin"/>
    /// ahead of this node's clock. Whole microseconds, the precision every supported database
    /// keeps, and never the value already recorded: an end in the same microsecond as the last one,
    /// or under a later recorded instant, moves it one microsecond on, so every end changes it and
    /// the end tag of a session opened before it (<c>SessionEndTag</c>) no longer matches.
    /// </summary>
    /// <param name="current">The instant already recorded, or null.</param>
    /// <param name="nowUtc">The revocation instant.</param>
    internal static DateTime NotValidBefore(DateTime? current, DateTime nowUtc)
    {
        var next = WholeMicroseconds(current is DateTime at && at > nowUtc && InForce(at, DateTime.UtcNow) is not null ? at : nowUtc);
        if (current is DateTime was && InForce(was, DateTime.UtcNow) is not null && next <= WholeMicroseconds(was))
            return WholeMicroseconds(was).AddTicks(TimeSpan.TicksPerMicrosecond);
        if (current is DateTime same && next == WholeMicroseconds(same))
            return next.AddTicks(TimeSpan.TicksPerMicrosecond);
        return next;
    }

    /// <summary><paramref name="at"/> with anything below a microsecond dropped, its kind kept.</summary>
    private static DateTime WholeMicroseconds(DateTime at)
        => new(at.Ticks - at.Ticks % TimeSpan.TicksPerMicrosecond, at.Kind);

    /// <summary>
    /// Drops the cached stamp of each account so a stamp rotated by
    /// <see cref="EndAllSessionsAsync"/> refuses old access tokens on their next request rather than
    /// when the cache entry lapses. A null cache does nothing.
    /// </summary>
    public static async Task InvalidateStampCacheAsync(IDistributedCache? cache, IEnumerable<Guid> userIds, CancellationToken ct = default)
    {
        if (cache == null)
            return;
        foreach (var userId in userIds.Distinct())
            await cache.RemoveAsync(StampCacheKey(userId), ct);
    }
}
