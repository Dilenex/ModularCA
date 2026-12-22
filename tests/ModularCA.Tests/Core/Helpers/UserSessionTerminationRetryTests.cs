using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Helpers;

/// <summary>
/// <see cref="UserSessionTermination.SaveChangesAsync"/> on a conflict reads again every tracked
/// account whose only change is its ended sessions, not only the rows the conflict names. EF names
/// the rows of the failing batch alone, so with three accounts written meanwhile it read one per
/// attempt and used up its three attempts on the third, failing the change that ended the sessions.
/// </summary>
public sealed class UserSessionTerminationRetryTests
{
    /// <summary>
    /// Raises the conflict the account row's concurrency token raises on PostgreSQL for a save
    /// that writes an account still carrying the values read before another writer changed it
    /// (its last sign-in time is not <paramref name="writtenMeanwhile"/>), naming only the first such
    /// account, as EF names only the failing batch's rows.
    /// </summary>
    private sealed class FirstStaleAccountConflict(DateTime writtenMeanwhile) : SaveChangesInterceptor
    {
        public int Conflicts { get; private set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            var stale = eventData.Context!.ChangeTracker.Entries<UserEntity>()
                .Where(e => e.State == EntityState.Modified
                    && !Equals(e.OriginalValues[nameof(UserEntity.LastLoginAt)], writtenMeanwhile))
                .OrderBy(e => e.Entity.Username, StringComparer.Ordinal)
                .FirstOrDefault();
            if (stale != null)
            {
                Conflicts++;
#pragma warning disable EF1001
                var entry = (Microsoft.EntityFrameworkCore.Update.IUpdateEntry)Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions
                    .GetInfrastructure<Microsoft.EntityFrameworkCore.ChangeTracking.Internal.InternalEntityEntry>(stale);
#pragma warning restore EF1001
                throw new DbUpdateConcurrencyException("The account row was written meanwhile.", [entry]);
            }
            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }

    /// <summary>
    /// Three accounts signed in again (their last sign-in time written, a new refresh token each)
    /// after their sessions were ended on a context and before it saved: the save succeeds after
    /// one conflict, each account keeps what the sign-in wrote and has the new stamp and instant,
    /// and every refresh token, the new ones included, is revoked.
    /// </summary>
    [Fact]
    public async Task A_conflict_on_several_accounts_is_resolved_in_one_retry()
    {
        var database = $"session-retry-{Guid.NewGuid():N}";
        var signedInAt = new DateTime(2026, 12, 21, 9, 0, 0, DateTimeKind.Utc);
        var users = new[] { "alice", "bob", "carol" }.Select(n => new UserEntity { Id = Guid.NewGuid(), Username = n, Email = $"{n}@example.test", SecurityStamp = "before" }).ToList();
        var ids = users.Select(u => u.Id).ToList();
        using (var seed = InMemoryDbContextFactory.Create(database))
        {
            seed.Users.AddRange(users);
            foreach (var u in users)
                seed.RefreshTokens.Add(new RefreshTokenEntity { UserId = u.Id, Token = $"early-{u.Username}", ExpiresAt = DateTime.UtcNow.AddDays(1) });
            seed.SaveChanges();
        }

        var conflict = new FirstStaleAccountConflict(signedInAt);
        await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseInMemoryDatabase(database)
            .ConfigureWarnings(c => c.Ignore(InMemoryEventId.TransactionIgnoredWarning))
            .AddInterceptors(conflict)
            .Options);
        var endedAt = DateTime.UtcNow;
        await UserSessionTermination.EndAllSessionsAsync(db, ids, endedAt);
        using (var other = InMemoryDbContextFactory.Create(database))
        {
            foreach (var u in other.Users.Where(u => ids.Contains(u.Id)))
            {
                u.LastLoginAt = signedInAt;
                other.RefreshTokens.Add(new RefreshTokenEntity { UserId = u.Id, Token = $"late-{u.Username}", ExpiresAt = DateTime.UtcNow.AddDays(1) });
            }
            other.SaveChanges();
        }

        await UserSessionTermination.SaveChangesAsync(db, endedAt);
        var saved = DateTime.UtcNow;

        Assert.Equal(1, conflict.Conflicts);
        using var check = InMemoryDbContextFactory.Create(database);
        foreach (var u in check.Users.AsNoTracking().Where(u => ids.Contains(u.Id)).ToList())
        {
            Assert.NotEqual("before", u.SecurityStamp);
            Assert.Equal(signedInAt, u.LastLoginAt);
            Assert.InRange(u.SessionsNotValidBefore!.Value, endedAt, saved);
        }
        Assert.Equal(6, check.RefreshTokens.Count(t => ids.Contains(t.UserId)));
        Assert.All(check.RefreshTokens.AsNoTracking().Where(t => ids.Contains(t.UserId)).ToList(), t => Assert.True(t.IsRevoked));
    }

    /// <summary>
    /// Ending sessions records the instant on each form, in whole microseconds, never moves an
    /// instant already recorded back, and always moves it: an end at an earlier reading moves it
    /// one microsecond on.
    /// </summary>
    [Fact]
    public async Task Ending_sessions_records_when_and_never_moves_it_back()
    {
        await using var db = InMemoryDbContextFactory.Create();
        var later = Micro(DateTime.UtcNow);
        var user = new UserEntity { Username = "dora", Email = "dora@example.test" };
        db.Users.Add(user);
        await db.SaveChangesAsync();

        await UserSessionTermination.EndAllSessionsAsync(db, user, later.AddTicks(7));
        Assert.Equal(later, user.SessionsNotValidBefore);
        await UserSessionTermination.EndAllSessionsAsync(db, [user.Id], later.AddMinutes(-5));
        Assert.Equal(later.AddTicks(TimeSpan.TicksPerMicrosecond), user.SessionsNotValidBefore);
        await UserSessionTermination.EndAllSessionsAsync(db, [user.Id], later.AddMinutes(1));
        Assert.Equal(later.AddMinutes(1), user.SessionsNotValidBefore);
    }

    /// <summary>
    /// Every end changes the recorded instant, so the session-end tag of a session opened before it
    /// no longer matches: at the same reading, at an earlier one, under a later instant another node
    /// recorded, and in place of one recorded by a clock running fast.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(-60)]
    [InlineData(60)]
    [InlineData(3600)]
    public void Every_end_changes_the_instant(int recordedSecondsAhead)
    {
        var now = DateTime.UtcNow;
        var recorded = Micro(now.AddSeconds(recordedSecondsAhead));

        var next = UserSessionTermination.NotValidBefore(recorded, now);

        Assert.NotEqual(recorded, next);
        Assert.Equal(0, next.Ticks % TimeSpan.TicksPerMicrosecond);
        if (recordedSecondsAhead <= 60)
            Assert.True(next > recorded);
    }

    private static DateTime Micro(DateTime at) => new(at.Ticks - at.Ticks % TimeSpan.TicksPerMicrosecond, at.Kind);

    /// <summary>
    /// The instant recorded is when the end is saved, not the clock reading the caller passed: a
    /// caller that read the clock long before its save (a retirement's batches) would otherwise
    /// leave a session begun in between unrefused. A plain save of the context does the same.
    /// </summary>
    [Fact]
    public async Task The_instant_is_taken_when_the_end_is_saved()
    {
        await using var db = InMemoryDbContextFactory.Create();
        var user = new UserEntity { Username = "erin", Email = "erin@example.test" };
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var readLongBefore = DateTime.UtcNow.AddHours(-1);
        await UserSessionTermination.EndAllSessionsAsync(db, [user.Id], readLongBefore);
        var beforeSave = DateTime.UtcNow;
        await db.SaveChangesAsync();

        Assert.InRange(user.SessionsNotValidBefore!.Value, beforeSave, DateTime.UtcNow);
    }

    /// <summary>
    /// A conflict with another end that recorded a later instant (another node, its clock ahead)
    /// keeps that instant, moved one microsecond on so this end changes it too: the retry does not
    /// move it back to this end's.
    /// </summary>
    [Fact]
    public async Task A_retry_keeps_a_later_instant_another_end_recorded()
    {
        var database = $"session-retry-later-{Guid.NewGuid():N}";
        var signedInAt = new DateTime(2026, 12, 21, 9, 0, 0, DateTimeKind.Utc);
        var user = new UserEntity { Id = Guid.NewGuid(), Username = "fay", Email = "fay@example.test", SecurityStamp = "before" };
        using (var seed = InMemoryDbContextFactory.Create(database))
        {
            seed.Users.Add(user);
            seed.SaveChanges();
        }

        await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseInMemoryDatabase(database)
            .ConfigureWarnings(c => c.Ignore(InMemoryEventId.TransactionIgnoredWarning))
            .AddInterceptors(new FirstStaleAccountConflict(signedInAt))
            .Options);
        await UserSessionTermination.EndAllSessionsAsync(db, [user.Id], DateTime.UtcNow);
        var otherEnd = Micro(DateTime.UtcNow.AddMinutes(1));
        using (var other = InMemoryDbContextFactory.Create(database))
        {
            var row = other.Users.Single(u => u.Id == user.Id);
            row.LastLoginAt = signedInAt;
            row.SessionsNotValidBefore = otherEnd;
            other.SaveChanges();
        }

        await UserSessionTermination.SaveChangesAsync(db, DateTime.UtcNow);

        using var check = InMemoryDbContextFactory.Create(database);
        Assert.Equal(otherEnd.AddTicks(TimeSpan.TicksPerMicrosecond), check.Users.AsNoTracking().Single(u => u.Id == user.Id).SessionsNotValidBefore);
    }

    /// <summary>
    /// An end whose caller read the clock before the instant already stored is still stamped with
    /// its save's time: the later stored instant is not left as it was because the caller's reading
    /// did not change it.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_end_read_before_the_stored_instant_is_still_stamped_at_save(bool byId)
    {
        await using var db = InMemoryDbContextFactory.Create();
        var user = new UserEntity { Username = "gail", Email = "gail@example.test", SessionsNotValidBefore = DateTime.UtcNow.AddMinutes(-10) };
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var readLongBefore = DateTime.UtcNow.AddHours(-1);
        if (byId)
            await UserSessionTermination.EndAllSessionsAsync(db, [user.Id], readLongBefore);
        else
            await UserSessionTermination.EndAllSessionsAsync(db, user, readLongBefore);
        var beforeSave = DateTime.UtcNow;
        await UserSessionTermination.SaveChangesAsync(db, readLongBefore);

        Assert.InRange(user.SessionsNotValidBefore!.Value, beforeSave, DateTime.UtcNow);
    }

    /// <summary>
    /// A retry over an account whose stamp alone was changed on the context (no instant recorded)
    /// saves, with the instant set at the save, rather than failing on the missing instant.
    /// </summary>
    [Fact]
    public async Task A_retry_over_a_stamp_changed_alone_records_the_instant()
    {
        var database = $"session-retry-stamp-{Guid.NewGuid():N}";
        var signedInAt = new DateTime(2026, 12, 21, 9, 0, 0, DateTimeKind.Utc);
        var user = new UserEntity { Id = Guid.NewGuid(), Username = "hana", Email = "hana@example.test", SecurityStamp = "before" };
        using (var seed = InMemoryDbContextFactory.Create(database))
        {
            seed.Users.Add(user);
            seed.SaveChanges();
        }

        await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseInMemoryDatabase(database)
            .ConfigureWarnings(c => c.Ignore(InMemoryEventId.TransactionIgnoredWarning))
            .AddInterceptors(new FirstStaleAccountConflict(signedInAt))
            .Options);
        db.Users.Single(u => u.Id == user.Id).SecurityStamp = "rotated";
        using (var other = InMemoryDbContextFactory.Create(database))
        {
            other.Users.Single(u => u.Id == user.Id).LastLoginAt = signedInAt;
            other.SaveChanges();
        }

        var beforeSave = DateTime.UtcNow;
        await UserSessionTermination.SaveChangesAsync(db, beforeSave);

        using var check = InMemoryDbContextFactory.Create(database);
        var saved = check.Users.AsNoTracking().Single(u => u.Id == user.Id);
        Assert.Equal(("rotated", signedInAt), (saved.SecurityStamp, saved.LastLoginAt));
        Assert.InRange(saved.SessionsNotValidBefore!.Value, beforeSave, DateTime.UtcNow);
    }

    /// <summary>
    /// A stored instant further ahead than the margin (an end recorded while a clock ran fast) is
    /// replaced with the save's time by the next end, on a plain save and on a retry, rather than
    /// kept: kept, it would end every session begun before it, new ones included.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_instant_far_in_the_future_is_replaced_with_now(bool retry)
    {
        var database = $"session-future-{Guid.NewGuid():N}";
        var signedInAt = new DateTime(2026, 12, 21, 9, 0, 0, DateTimeKind.Utc);
        var user = new UserEntity { Id = Guid.NewGuid(), Username = "ines", Email = "ines@example.test", SecurityStamp = "before", SessionsNotValidBefore = DateTime.UtcNow.AddHours(1) };
        using (var seed = InMemoryDbContextFactory.Create(database))
        {
            seed.Users.Add(user);
            seed.SaveChanges();
        }

        var options = new DbContextOptionsBuilder<ModularCADbContext>()
            .UseInMemoryDatabase(database)
            .ConfigureWarnings(c => c.Ignore(InMemoryEventId.TransactionIgnoredWarning));
        if (retry)
            options.AddInterceptors(new FirstStaleAccountConflict(signedInAt));
        await using var db = new ModularCADbContext(options.Options);
        var beforeSave = DateTime.UtcNow;
        await UserSessionTermination.EndAllSessionsAsync(db, [user.Id], beforeSave);
        if (retry)
        {
            using var other = InMemoryDbContextFactory.Create(database);
            other.Users.Single(u => u.Id == user.Id).LastLoginAt = signedInAt;
            other.SaveChanges();
        }
        await UserSessionTermination.SaveChangesAsync(db, beforeSave);

        using var check = InMemoryDbContextFactory.Create(database);
        Assert.InRange(check.Users.AsNoTracking().Single(u => u.Id == user.Id).SessionsNotValidBefore!.Value, beforeSave, DateTime.UtcNow);
    }
}
