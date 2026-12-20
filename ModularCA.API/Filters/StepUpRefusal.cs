namespace ModularCA.API.Filters;

/// <summary>
/// What every step-up refusal tells the caller to do, beside <see cref="RequireStepUpAttribute"/>:
/// the step-up routes that exist, so one place names them and one test checks them.
/// </summary>
public static class StepUpRefusal
{
    /// <summary>The sentence that ends each step-up refusal: where to get a step-up token by authenticator code or by security key.</summary>
    public const string Instruction =
        "Call /api/v1/auth/mfa/verify-stepup/totp, or /api/v1/auth/mfa/verify-stepup/webauthn-options and then /api/v1/auth/mfa/verify-stepup/webauthn, first.";
}
