using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;

namespace ModularCA.API.Controllers.v1.Auth;

/// <summary>
/// Counts a failed sign-in factor against an account, as a wrong password does: the count is
/// incremented in the database (so concurrent failures cannot overwrite each other; on a
/// non-relational provider, used only in tests, on the entity), the account
/// is locked at the security policy's threshold (<see cref="AccountLockout.LockAtThresholdAsync"/>)
/// and the lock saved, and the account-locked notification is sent once, by the attempt that
/// caused the lock. Shared by the certificate paths and the second-factor checks.
/// </summary>
internal static class SignInFailures
{
    /// <summary>
    /// Counts one failed attempt of <paramref name="credential"/> against <paramref name="user"/>.
    /// Returns whether the account is locked afterwards.
    /// </summary>
    /// <param name="db">The main database; <paramref name="user"/> must be tracked by it.</param>
    /// <param name="user">The account, as loaded by the caller; it is reloaded.</param>
    /// <param name="securityPolicy">The lockout threshold and length.</param>
    /// <param name="notifications">Sends the account-locked notification.</param>
    /// <param name="credential">What failed, for the notification, for example "client certificate".</param>
    /// <param name="sourceIp">Where the attempt came from, if known.</param>
    public static async Task<bool> CountAsync(ModularCADbContext db, UserEntity user, ISecurityPolicyService securityPolicy,
        INotificationService notifications, string credential, string? sourceIp)
    {
        if (db.Database.IsRelational())
        {
            await db.Users
                .Where(u => u.Id == user.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginAttempts, u => u.FailedLoginAttempts + 1));
            await db.Entry(user).ReloadAsync();
        }
        else
        {
            user.FailedLoginAttempts++;
        }

        var policy = await securityPolicy.GetAsync();
        var causedLock = await AccountLockout.LockAtThresholdAsync(db, user, policy.MaxFailedLoginAttempts, policy.LockoutMinutes, DateTime.UtcNow);
        await db.SaveChangesAsync();

        if (causedLock)
            await notifications.NotifyAccountLockedAsync(user.Username,
                AccountLockout.NotificationReason(policy.LockoutMinutes, user.FailedLoginAttempts, credential, sourceIp));
        return AccountLockout.IsLockedAt(user, DateTime.UtcNow);
    }
}
