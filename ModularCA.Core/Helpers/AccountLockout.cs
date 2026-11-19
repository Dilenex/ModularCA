using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Helpers;

/// <summary>The temporary account lockout shared by every sign-in path.</summary>
public static class AccountLockout
{
    /// <summary>
    /// Clears <paramref name="user"/>'s temporary lockout when it has run out at
    /// <paramref name="nowUtc"/>: the failure count goes back to zero and the lockout end is
    /// removed, in the database as well as on the entity. Returns whether it cleared one.
    /// <para>
    /// The database row is written at once, and only while its lockout is still the elapsed one, so
    /// a lockout another request has just set is not cleared. Clearing the entity alone was not
    /// enough: a wrong password then incremented the count still stored in the database, reloaded it
    /// at or past the threshold, and locked the account again on its first attempt.
    /// </para>
    /// </summary>
    /// <param name="db">The main database.</param>
    /// <param name="user">The account, as loaded by the caller.</param>
    /// <param name="nowUtc">The current instant.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<bool> ClearElapsedAsync(ModularCADbContext db, UserEntity user, DateTime nowUtc, CancellationToken ct = default)
    {
        if (user.LockoutEndUtc is not { } lockoutEnd || lockoutEnd > nowUtc)
            return false;

        if (db.Database.IsRelational())
            await db.Users
                .Where(u => u.Id == user.Id && u.LockoutEndUtc != null && u.LockoutEndUtc <= nowUtc)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(u => u.FailedLoginAttempts, 0)
                    .SetProperty(u => u.LockoutEndUtc, (DateTime?)null), ct);
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;
        return true;
    }

    /// <summary>
    /// Whether <paramref name="user"/> is locked at <paramref name="nowUtc"/>: locked until an
    /// administrator unlocks it, or inside a temporary lockout that has not run out.
    /// </summary>
    /// <param name="user">The account.</param>
    /// <param name="nowUtc">The current instant.</param>
    public static bool IsLockedAt(UserEntity user, DateTime nowUtc) =>
        user.IsLocked || (user.LockoutEndUtc is { } lockoutEnd && lockoutEnd > nowUtc);

    /// <summary>
    /// Locks <paramref name="user"/> when a failed attempt has brought its count to the policy's
    /// threshold, and returns whether this attempt caused the lock, which is the one moment the
    /// account-locked notification is sent. Every path that counts failed attempts calls it after
    /// incrementing the count in the database and reloading the entity.
    /// <para>
    /// Below the threshold, or with lockout off (<paramref name="maxFailedAttempts"/> of 0 or
    /// less), it does nothing and returns false. At or above it, the entity is given the lock (a
    /// lockout end <paramref name="lockoutMinutes"/> from now, or the hard lock when that is 0 or
    /// less) for the caller to save, as every path did before: a failed attempt against an account
    /// already temporarily locked still moves the lockout end out. The return value is true only
    /// when the account was not locked before this attempt. An account already locked, by earlier
    /// attempts or by an administrator, returns false, so a client that keeps retrying a wrong
    /// password is reported once. A lockout that ran out was cleared by
    /// <see cref="ClearElapsedAsync"/>, or is no longer in force here, so the next one reports again.
    /// </para>
    /// <para>
    /// On a relational database the decision is one conditional UPDATE that locks the row only
    /// while it is still unlocked, so of several failed attempts arriving together exactly one
    /// causes the lock. Elsewhere it is read from the entity.
    /// </para>
    /// </summary>
    /// <param name="db">The main database.</param>
    /// <param name="user">The account, reloaded after its failed-attempt count was incremented.</param>
    /// <param name="maxFailedAttempts">The policy's threshold; 0 or less turns lockout off.</param>
    /// <param name="lockoutMinutes">The policy's lockout length; 0 or less is a lock until an administrator unlocks.</param>
    /// <param name="nowUtc">The current instant.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<bool> LockAtThresholdAsync(ModularCADbContext db, UserEntity user, int maxFailedAttempts, int lockoutMinutes, DateTime nowUtc, CancellationToken ct = default)
    {
        if (maxFailedAttempts <= 0 || user.FailedLoginAttempts < maxFailedAttempts)
            return false;

        DateTime? lockoutEnd = lockoutMinutes > 0 ? nowUtc.AddMinutes(lockoutMinutes) : null;
        bool causedLock;
        if (db.Database.IsRelational())
        {
            var stillUnlocked = db.Users.Where(u => u.Id == user.Id && !u.IsLocked
                && (u.LockoutEndUtc == null || u.LockoutEndUtc <= nowUtc));
            var rows = lockoutEnd != null
                ? await stillUnlocked.ExecuteUpdateAsync(s => s.SetProperty(u => u.LockoutEndUtc, lockoutEnd), ct)
                : await stillUnlocked.ExecuteUpdateAsync(s => s.SetProperty(u => u.IsLocked, true), ct);
            causedLock = rows > 0;
        }
        else
        {
            causedLock = !IsLockedAt(user, nowUtc);
        }

        if (lockoutEnd != null)
            user.LockoutEndUtc = lockoutEnd;
        else
            user.IsLocked = true;
        return causedLock;
    }

    /// <summary>
    /// The reason line of the account-locked notification for a lockout that a failed attempt
    /// just set, in the wording the password sign-in uses, with the credential that failed named
    /// in brackets: "Temporarily locked for 15 minutes after 5 failed attempts (client
    /// certificate) from 192.0.2.1". The address is left out when it is not known.
    /// </summary>
    /// <param name="lockoutMinutes">The policy's lockout length; 0 or less is a lock until an administrator unlocks.</param>
    /// <param name="failedAttempts">The account's failed-attempt count at the lockout.</param>
    /// <param name="credential">What was presented and failed, for example "client certificate".</param>
    /// <param name="sourceIp">The address the last failed attempt came from, if known.</param>
    public static string NotificationReason(int lockoutMinutes, int failedAttempts, string credential, string? sourceIp)
    {
        var from = string.IsNullOrWhiteSpace(sourceIp) ? string.Empty : $" from {sourceIp}";
        return lockoutMinutes > 0
            ? $"Temporarily locked for {lockoutMinutes} minutes after {failedAttempts} failed attempts ({credential}){from}"
            : $"Permanently locked after {failedAttempts} failed attempts ({credential}){from}";
    }
}
