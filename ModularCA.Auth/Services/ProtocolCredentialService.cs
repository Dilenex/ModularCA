using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Auth.Utils;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;

namespace ModularCA.Auth.Services;

/// <summary>
/// Verifies a username and password for a machine protocol that carries no session.
/// </summary>
/// <remarks>
/// <para>
/// EST (RFC 7030 section 3.2.3) authenticates enrollment with HTTP Basic, which means a password
/// check with none of the apparatus a browser login has — no MFA, no step-up, no refresh token,
/// no cookie. What it must keep is everything that makes a password check safe: lockout,
/// account-state gating, and an audit record. This exists so the EST handler cannot quietly get a
/// weaker version of those.
/// </para>
/// <para>
/// It is a deliberate extraction of the rules in <c>AuthController.Login</c> rather than a second
/// implementation of them, and the ordering below is copied from there on purpose:
/// </para>
/// <list type="bullet">
///   <item><description>
///     <b>Account state is evaluated before the password but applied after it.</b> Returning
///     "disabled" or "locked" to a caller who has not proved they know the password turns this
///     endpoint into an account enumerator.
///   </description></item>
///   <item><description>
///     <b>The account's password source decides</b>, by the same
///     <see cref="PasswordCredentialCheck"/> interactive login uses, so an environment that moved
///     authentication to a directory does not find EST still accepting a stale local hash: a Local
///     account checks the local hash only, a Directory account the directory only, and an Inherit
///     account asks the directory first when LDAP is on and uses the local hash only for an account
///     the directory does not know. A directory that cannot be reached refuses the request without
///     counting a failure. An Inherit account the directory accepts is learned as a Directory
///     account, as at interactive login. A forced password change or an expired password refuses
///     the request only when the local hash answered, since both concern the local password.
///   </description></item>
///   <item><description>
///     <b>Failed attempts increment and lock.</b> Basic auth over a protocol endpoint is the most
///     brute-forceable surface this product has: no CAPTCHA, no interactive delay, and a client
///     that retries by design. Sharing the counter with interactive login means an attacker cannot
///     use EST to grind passwords that the login page would have locked. The attempt that locks
///     the account sends the account-locked notification, as at the login page; further wrong
///     passwords against the locked account send none, so a device retrying a stale password
///     is reported once per lockout.
///   </description></item>
/// </list>
/// <para>
/// Every outcome is audited as a login event, so EST credential use appears in the same trail an
/// auditor already reads rather than in a protocol-specific corner.
/// </para>
/// </remarks>
public interface IProtocolCredentialService
{
    /// <summary>
    /// Verifies credentials presented by a protocol client.
    /// </summary>
    /// <param name="username">Username from the Authorization header.</param>
    /// <param name="password">Password from the Authorization header.</param>
    /// <param name="protocol">Protocol name for the audit record, e.g. "EST".</param>
    /// <param name="sourceIp">Caller address for the audit record and lockout notifications.</param>
    /// <returns>The verified username, or null when verification failed for any reason.</returns>
    Task<string?> VerifyAsync(string username, string password, string protocol, string? sourceIp);
}

/// <inheritdoc />
/// <param name="db">The main database.</param>
/// <param name="audit">The audit trail every outcome is written to.</param>
/// <param name="config">The instance configuration, for the LDAP rule.</param>
/// <param name="ldapAuth">The directory, asked by the account's password source.</param>
/// <param name="securityPolicy">The lockout threshold and length.</param>
/// <param name="notifications">Sends the account-locked notification when a wrong password locks an account.</param>
public class ProtocolCredentialService(
    ModularCADbContext db,
    IAuditService audit,
    SystemConfig config,
    ILdapAuthService ldapAuth,
    ISecurityPolicyService securityPolicy,
    ModularCA.Core.Services.INotificationService notifications) : IProtocolCredentialService
{
    /// <inheritdoc />
    public async Task<string?> VerifyAsync(string username, string password, string protocol, string? sourceIp)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
            return null;

        var user = await db.Users.FirstOrDefaultAsync(u => u.Username == username);
        if (user == null)
        {
            // Same constant-time dummy verify the login path performs, so an unknown username
            // cannot be told from a wrong password by how long the answer takes. EST clients
            // retry mechanically, which makes a timing oracle here cheaper to exploit than one
            // behind a login form.
            PasswordUtil.DummyVerify(password);

            // Audited without a user id so a spray against invented names is still visible, and
            // answered identically to a wrong password.
            await audit.LogAsync(AuditActionType.UserLoginFailed, null, username,
                sourceIp: sourceIp, success: false,
                details: new { reason = "unknown_user", protocol },
                errorMessage: "LoginFailed");
            return null;
        }

        // An elapsed temporary lockout clears itself on the next attempt, exactly as at login.
        var lockoutExpired = await ModularCA.Core.Helpers.AccountLockout.ClearElapsedAsync(db, user, DateTime.UtcNow);

        // Computed now, applied after the password check. See the remarks.
        var isDisabled = !user.IsActive || user.IsServiceIdentity;
        var isHardLocked = user.IsLocked;
        var isTempLocked = user.LockoutEndUtc.HasValue && user.LockoutEndUtc > DateTime.UtcNow;

        // A password the account is required to replace is not a credential for unattended
        // enrollment. Interactive login catches both of these and forces the change; a protocol
        // client has no way to complete that, so it is refused. Without this, the temporary
        // password an administrator hands out at reset time was a working EST credential until
        // the user got around to changing it. Both concern the local password, so they are applied
        // below only when the local hash answered; a password the directory accepted is the
        // directory's to rotate and expire.
        var mustChangePassword = user.PasswordChangeOnNextLogon;
        // Expiry follows the password policy as it stands: with no maximum age, no account is
        // expired, whatever date an earlier policy stamped on it. The policy is read only when a
        // stamped date has passed.
        var passwordExpired = ModularCA.Shared.Utils.PasswordExpiry.StampedDatePassed(user, DateTime.UtcNow)
            && ModularCA.Shared.Utils.PasswordExpiry.IsExpired(user,
                await db.PasswordPolicies.AsNoTracking().FirstOrDefaultAsync() ?? new ModularCA.Shared.Entities.PasswordPolicyEntity(),
                DateTime.UtcNow);

        var check = await PasswordCredentialCheck.VerifyAsync(config, ldapAuth, username, password, user.PasswordHash, user.PasswordSource);
        var viaLdap = check == PasswordCheckResult.ValidViaLdap;

        if (check == PasswordCheckResult.DirectoryUnavailable)
        {
            // The password was never checked, so this is not a failed attempt: counting it would
            // lock every EST client out during a directory outage.
            await audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                sourceIp: sourceIp, success: false,
                details: new { reason = "directory_unavailable", protocol },
                errorMessage: "LoginFailed");
            return null;
        }

        if (check is PasswordCheckResult.Invalid or PasswordCheckResult.NotInDirectory)
        {
            await db.Users
                .Where(u => u.Id == user.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginAttempts, u => u.FailedLoginAttempts + 1));
            await db.Entry(user).ReloadAsync();

            var policy = await securityPolicy.GetAsync();
            // Sets the lock on the entity when the threshold is reached, and says whether this
            // attempt caused it.
            var causedLock = await ModularCA.Core.Helpers.AccountLockout.LockAtThresholdAsync(
                db, user, policy.MaxFailedLoginAttempts, policy.LockoutMinutes, DateTime.UtcNow);
            if (policy.MaxFailedLoginAttempts > 0 && user.FailedLoginAttempts >= policy.MaxFailedLoginAttempts)
                await db.SaveChangesAsync();

            await audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                sourceIp: sourceIp, success: false,
                details: new
                {
                    reason = check == PasswordCheckResult.NotInDirectory ? "not_in_directory" : "invalid_password",
                    protocol,
                    attempts = user.FailedLoginAttempts,
                },
                errorMessage: "LoginFailed");
            // The same account-locked notification a lockout at password sign-in sends, and only
            // for the attempt that locked the account: a client retries by design.
            if (causedLock)
                await notifications.NotifyAccountLockedAsync(user.Username,
                    ModularCA.Core.Helpers.AccountLockout.NotificationReason(
                        policy.LockoutMinutes, user.FailedLoginAttempts, $"{protocol} password", sourceIp));
            return null;
        }

        // An Inherit account the directory just accepted is a directory account from now on,
        // exactly as at interactive login.
        if (viaLdap)
            await PasswordCredentialCheck.LearnDirectorySourceAsync(db, audit, user, sourceIp, protocol);

        // Password was correct — now the account state may be revealed, because the caller has
        // already demonstrated they hold the credential.
        if (viaLdap)
        {
            mustChangePassword = false;
            passwordExpired = false;
        }
        if (isDisabled || isHardLocked || isTempLocked || mustChangePassword || passwordExpired)
        {
            await audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                sourceIp: sourceIp, success: false,
                details: new
                {
                    reason = isDisabled ? "account_disabled"
                        : isHardLocked ? "hard_lockout"
                        : isTempLocked ? "temp_lockout"
                        : mustChangePassword ? "password_change_required"
                        : "password_expired",
                    protocol,
                },
                errorMessage: "LoginFailed");
            return null;
        }

        // lockoutExpired matters here: clearing an elapsed lockout above only touched the tracked
        // entity, which leaves this condition already false and the stale count unsaved. The
        // account would then carry its old failure total into the next window and lock again after
        // a single mistake. The interactive login path never showed this because it writes
        // LastLoginUtc on the way out and saves regardless.
        if (lockoutExpired || user.FailedLoginAttempts != 0 || user.LockoutEndUtc != null)
        {
            user.FailedLoginAttempts = 0;
            user.LockoutEndUtc = null;
            await db.SaveChangesAsync();
        }

        await audit.LogAsync(AuditActionType.UserLogin, user.Id, user.Username,
            sourceIp: sourceIp, success: true,
            details: new { protocol, method = viaLdap ? "ldap" : "password" });

        return user.Username;
    }
}
