using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Auth.Utils;

namespace ModularCA.API.Controllers.v1.Auth;

/// <summary>
/// The rule for enrolling an authenticator app or a security key. An account that already has a
/// factor step-up can use (an authenticator app or a security key) must step up with it. An account
/// without one is enrolling its first, which needs no step-up, so the session itself must carry the
/// weight: it must have been opened with a password (<see cref="SignInFactors.OpenedWithPassword"/>).
/// A session that began with a client certificate, or that records no factors because it was opened
/// before they were recorded, is refused with 403 <c>requiresPasswordSignIn</c>. Without this a
/// client certificate alone could open a session and enroll the holder's own authenticator.
/// </summary>
internal static class EnrollmentGate
{
    /// <summary>What a session confined to factor setup is told once its enrollment ended every session of the account.</summary>
    internal const string SignInAgainMessage = "Sign in again with your new authenticator.";

    /// <summary>What a user is told when the account was written while an enrollment was being saved: nothing was saved.</summary>
    internal const string SetupInterruptedMessage =
        "Your account changed while this was being saved, so nothing was set up. Start the setup again.";

    /// <summary>
    /// Saves an enrollment (and, from a session confined to factor setup, the end of every
    /// session with it). A save that loses to a concurrent write to the account (its sessions
    /// ended, it was locked) writes nothing; it is audited with the account's
    /// <paramref name="factor"/> and the request gets 409 with
    /// <see cref="SetupInterruptedMessage"/>. Returns that answer, or null when the save succeeded.
    /// </summary>
    /// <param name="db">The context holding the enrollment.</param>
    /// <param name="audit">The audit log.</param>
    /// <param name="http">The current request.</param>
    /// <param name="userId">The enrolling account.</param>
    /// <param name="username">Its username, for the record.</param>
    /// <param name="factor">The factor being enrolled.</param>
    internal static async Task<IActionResult?> SaveEnrollmentAsync(ModularCA.Database.ModularCADbContext db, ModularCA.Shared.Interfaces.IAuditService audit,
        HttpContext http, Guid userId, string? username, string factor)
    {
        try
        {
            await db.SaveChangesAsync();
            return null;
        }
        catch (Microsoft.EntityFrameworkCore.DbUpdateConcurrencyException)
        {
            await audit.LogAsync(ModularCA.Shared.Enums.AuditActionType.UserUpdated, userId, username,
                sourceIp: http.Connection.RemoteIpAddress?.ToString(), success: false,
                details: new { Action = "EnrollmentNotSaved", Reason = "account_changed_during_setup", Factor = factor });
            return new ConflictObjectResult(new { error = SetupInterruptedMessage, code = "MFA_SETUP_INTERRUPTED" });
        }
    }

    /// <summary>The audit reason of the end of every session after an enrollment from a session confined to factor setup.</summary>
    internal const string FactorSetupCompletedReason = "factor_setup_completed";

    /// <summary>
    /// Whether the request comes from a session confined to factor setup (the access token carries
    /// <c>mfa_setup_required</c>). Such a session proves only a password, so an enrollment it makes
    /// ends every session of the account and the new factor is used at a fresh sign-in; the session
    /// is never widened in place (<see cref="EndSessionsBeforeSaveAsync"/>).
    /// </summary>
    /// <param name="http">The current request.</param>
    internal static bool FromFactorSetupSession(HttpContext http)
        => http.User.FindFirst("mfa_setup_required")?.Value == "true";

    /// <summary>
    /// When the request comes from a session confined to factor setup, ends every session of
    /// <paramref name="userId"/> on <paramref name="db"/>, so the enrollment's own save commits the
    /// end with the new factor; returns whether it did. After the save, call
    /// <see cref="AfterSessionsEndedAsync"/>.
    /// </summary>
    /// <param name="db">The context the enrollment saves through.</param>
    /// <param name="http">The current request.</param>
    /// <param name="userId">The enrolling account.</param>
    internal static async Task<bool> EndSessionsBeforeSaveAsync(ModularCA.Database.ModularCADbContext db, HttpContext http, Guid userId)
    {
        if (!FromFactorSetupSession(http))
            return false;
        await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(db, [userId], DateTime.UtcNow);
        return true;
    }

    /// <summary>Drops the account's cached stamp and audits the end of its sessions after a confined session's enrollment.</summary>
    /// <param name="cache">The cache holding the stamp.</param>
    /// <param name="audit">The audit log.</param>
    /// <param name="http">The current request.</param>
    /// <param name="userId">The enrolling account.</param>
    /// <param name="username">Its username, for the record.</param>
    /// <param name="factor">The factor enrolled.</param>
    internal static async Task AfterSessionsEndedAsync(IDistributedCache cache, ModularCA.Shared.Interfaces.IAuditService audit, HttpContext http,
        Guid userId, string? username, string factor)
    {
        await ModularCA.Core.Helpers.UserSessionTermination.InvalidateStampCacheAsync(cache, [userId]);
        await audit.LogAsync(ModularCA.Shared.Enums.AuditActionType.UserSessionsEnded, userId, username,
            targetEntityType: "User", targetEntityId: userId.ToString(), sourceIp: http.Connection.RemoteIpAddress?.ToString(),
            details: new { reason = FactorSetupCompletedReason, factor, username });
    }

    /// <summary>The answer to a first enrollment from a session not opened with a password.</summary>
    internal const string PasswordSignInRequiredMessage =
        "Sign out and sign in with your password to set up your first authenticator app or security key.";

    /// <summary>
    /// The refusal for this enrollment request, or null when it may go ahead. With
    /// <paramref name="hasStepUpFactor"/> the step-up token for <paramref name="operation"/> is
    /// validated and spent; without, the session must have been opened with a password.
    /// </summary>
    /// <param name="cache">The step-up token cache.</param>
    /// <param name="http">The current request.</param>
    /// <param name="hasStepUpFactor">Whether the account has an authenticator app or a security key other than the one being enrolled.</param>
    /// <param name="mfaToken">The step-up token from the <c>X-MFA-Token</c> header.</param>
    /// <param name="operation">The step-up operation of this enrollment.</param>
    public static async Task<IActionResult?> RefusalAsync(IDistributedCache cache, HttpContext http, bool hasStepUpFactor, string? mfaToken, string operation)
    {
        if (hasStepUpFactor)
        {
            return await MfaStepUpController.ValidateStepUpTokenAsync(cache, http, mfaToken, operation)
                ? null
                : new ObjectResult(new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true }) { StatusCode = 403 };
        }

        return SignInFactors.OpenedWithPassword(http.User)
            ? null
            : new ObjectResult(new { error = PasswordSignInRequiredMessage, requiresPasswordSignIn = true }) { StatusCode = 403 };
    }
}
