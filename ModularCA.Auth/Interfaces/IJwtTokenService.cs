using ModularCA.Shared.Entities;

namespace ModularCA.Auth.Interfaces
{
    public interface IJwtTokenService
    {
        /// <summary>
        /// Generates a signed JWT for the given user and their group memberships.
        /// When <paramref name="mfaSetupRequired"/> is true, the token includes an
        /// <c>mfa_setup_required</c> claim that restricts access to admin endpoints.
        /// Group names are embedded as <c>groups</c> claims. The token lasts
        /// <see cref="ModularCA.Shared.Utils.SessionLifetime.AccessTokenMinutes"/> and never outlives
        /// <paramref name="notAfter"/>, the horizon of the session it belongs to, when one is given.
        /// <paramref name="factors"/>, when given, is recorded in the
        /// <see cref="ModularCA.Auth.Utils.SignInFactors.ClaimType"/> claim.
        /// </summary>
        (string Token, DateTime ExpiresAt) GenerateToken(UserEntity user, List<CaGroupEntity> groups, string? sourceIp = null, bool mfaSetupRequired = false, AccessBadgeClaim? badge = null, DateTime? notAfter = null, string? factors = null);

        /// <summary>
        /// Creates a cryptographically random refresh token for the specified user.
        /// Optionally stores a User-Agent hash for session fingerprint binding. The token expires
        /// after the refresh-token lifetime or when the session reaches
        /// <paramref name="maxSessionLifetimeHours"/> (0 = no maximum) counted from
        /// <paramref name="sessionStartedAt"/> (now, for a new sign-in), whichever comes first.
        /// The token handed to the client carries <paramref name="factors"/>, the factors that opened
        /// the session (<see cref="ModularCA.Auth.Utils.SignInFactors.TagRefreshToken"/>), so a refresh
        /// can record them again, and <paramref name="sessionEndTag"/>, which end of the account's
        /// sessions the session was opened after (<see cref="ModularCA.Auth.Utils.SessionEndTag"/>).
        /// </summary>
        RefreshTokenEntity GenerateRefreshToken(Guid userId, string? ip, int maxSessionLifetimeHours, string? userAgentHash = null, string? cnfJkt = null, DateTime? sessionStartedAt = null, string? factors = null, string? sessionEndTag = null);
    }
}
