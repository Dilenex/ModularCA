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
