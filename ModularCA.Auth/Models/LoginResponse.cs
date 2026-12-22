namespace ModularCA.Auth.Models
{
    /// <summary>The tokens of a session, from a sign-in or a refresh.</summary>
    public class LoginResponse
    {
        public string Token { get; set; } = string.Empty;
        public DateTime ExpiresAt { get; set; }
        public string RefreshToken { get; set; } = string.Empty;

        /// <summary>
        /// When true, the user must complete MFA enrollment before accessing admin functionality.
        /// The issued JWT contains a restricted <c>mfa_setup_required</c> claim.
        /// </summary>
        public bool? MfaSetupRequired { get; set; }

        /// <summary>
        /// When true, the user only has mTLS configured for MFA and should be prompted to
        /// also set up TOTP or WebAuthn for step-up verification of destructive operations.
        /// </summary>
        public bool? MtlsOnlyWarning { get; set; }

        /// <summary>
        /// True, with <see cref="MfaSetupRequired"/>, when the account's only second factor is a
        /// client certificate that a CA above it has stopped: the session is confined to setting
        /// up another factor in its place.
        /// </summary>
        public bool? CertificateFactorStopped { get; set; }

        /// <summary>
        /// The idle timeout in force, in minutes (0 = none), so the console can run the idle timer
        /// and sign out at the set time. Sent with every sign-in and every refresh, so a change to
        /// the setting reaches a console within one access-token renewal.
        /// </summary>
        public int? IdleTimeoutMinutes { get; set; }

        /// <summary>
        /// True when the session's refresh token is bound to the key of a <c>DPoP</c> proof: every
        /// refresh must then carry a proof from that key, or it is refused. False when the session
        /// is not bound (the sign-in carried no valid proof).
        /// </summary>
        public bool DpopBound { get; set; }

        /// <summary>The value of <see cref="DpopBound"/> for a refresh token bound to <paramref name="cnfJkt"/> (null or empty when unbound).</summary>
        public static bool BoundTo(string? cnfJkt) => !string.IsNullOrEmpty(cnfJkt);
    }
}
