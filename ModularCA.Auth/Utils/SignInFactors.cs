using System.Security.Claims;
using ModularCA.Shared.Entities;

namespace ModularCA.Auth.Utils;

/// <summary>
/// The one sign-in rule every path applies. A session needs two factors, and a client certificate
/// is at most one of them: it never opens a session on its own and never satisfies step-up. The
/// certificate may follow a password; it may come first only when an authenticator app or security
/// key follows it. A member of a system group, or of a group <c>WebAuthn.EnforceForGroups</c> names,
/// must use an authenticator app or security key once one is enrolled, so for them a password and a
/// certificate are refused; a system-group member with neither gets a session confined to enrolling
/// one (<see cref="SetupRequired"/>), and a member of an enforced group is refused.
/// <para>
/// The factors that opened a session are recorded in the access token's <see cref="ClaimType"/> claim
/// and, so they survive <c>/auth/refresh</c>, in a suffix of the refresh token the client holds
/// (<see cref="TagRefreshToken"/>). The stored hash covers the whole token, so the suffix cannot be
/// changed without making the token unknown. A session opened before the factors were recorded has
/// none, and is treated as not opened with a password.
/// </para>
/// </summary>
public static class SignInFactors
{
    /// <summary>A password, local or checked by the directory.</summary>
    public const string Password = PendingMfaToken.Password;

    /// <summary>A client certificate (mTLS).</summary>
    public const string Certificate = PendingMfaToken.Certificate;

    /// <summary>An authenticator app code.</summary>
    public const string Totp = "totp";

    /// <summary>A security key or passkey.</summary>
    public const string WebAuthn = "webauthn";

    /// <summary>The access-token claim recording the factors that opened the session, first factor first.</summary>
    public const string ClaimType = "auth_factors";

    /// <summary>Separates the factors in the claim value.</summary>
    private const char FactorSeparator = '+';

    /// <summary>Separates a refresh token's random part from its factor suffix; base64 never contains it.</summary>
    private const char RefreshSeparator = '.';

    private static readonly HashSet<string> KnownFactors = new(StringComparer.Ordinal) { Password, Certificate, Totp, WebAuthn };

    /// <summary>The recorded value for a sign-in by <paramref name="first"/>, then <paramref name="second"/> when there was one.</summary>
    /// <param name="first">The first factor.</param>
    /// <param name="second">The second factor, or null when the session was opened by one factor.</param>
    public static string Of(string first, string? second = null)
        => second == null ? first : $"{first}{FactorSeparator}{second}";

    /// <summary>The first factor of a recorded value, or null when there is none or it is malformed.</summary>
    /// <param name="factors">A value written by <see cref="Of"/>.</param>
    public static string? FirstOf(string? factors)
    {
        if (!IsWellFormed(factors)) return null;
        var sep = factors!.IndexOf(FactorSeparator);
        return sep < 0 ? factors : factors[..sep];
    }

    /// <summary>Whether a recorded value names <paramref name="factor"/>; false when it is missing or malformed.</summary>
    /// <param name="factors">A value written by <see cref="Of"/>.</param>
    /// <param name="factor">The factor to look for.</param>
    public static bool Includes(string? factors, string factor)
        => IsWellFormed(factors) && factors!.Split(FactorSeparator).Contains(factor);

    /// <summary>The factors recorded in <paramref name="principal"/>'s access token, or null.</summary>
    /// <param name="principal">The signed-in caller.</param>
    public static string? Read(ClaimsPrincipal? principal)
    {
        var value = principal?.FindFirst(ClaimType)?.Value;
        return IsWellFormed(value) ? value : null;
    }

    /// <summary>
    /// Whether <paramref name="principal"/>'s session was opened with a password as its first
    /// factor. False for a session that began with a client certificate and for one that records no
    /// factors.
    /// </summary>
    /// <param name="principal">The signed-in caller.</param>
    public static bool OpenedWithPassword(ClaimsPrincipal? principal) => FirstOf(Read(principal)) == Password;

    /// <summary>The client's refresh token, carrying <paramref name="factors"/> when there are any.</summary>
    /// <param name="plaintext">The random refresh token.</param>
    /// <param name="factors">The session's factors, or null.</param>
    public static string TagRefreshToken(string plaintext, string? factors)
        => IsWellFormed(factors) ? $"{plaintext}{RefreshSeparator}{factors}" : plaintext;

    /// <summary>The factors a refresh token carries, or null for a token issued before they were recorded.</summary>
    /// <param name="refreshToken">The refresh token the client presented.</param>
    public static string? FromRefreshToken(string? refreshToken)
    {
        if (string.IsNullOrEmpty(refreshToken)) return null;
        var sep = refreshToken.LastIndexOf(RefreshSeparator);
        if (sep < 0) return null;
        var value = refreshToken[(sep + 1)..];
        return IsWellFormed(value) ? value : null;
    }

    /// <summary>
    /// Whether <paramref name="group"/> is named by <paramref name="enforceForGroups"/>, by its name
    /// or by its capability template (a group with none matches <c>Custom</c>), compared without
    /// regard to case.
    /// </summary>
    /// <param name="enforceForGroups">The <c>WebAuthn.EnforceForGroups</c> setting.</param>
    /// <param name="group">A group of the account.</param>
    public static bool IsEnforcedGroup(IReadOnlyCollection<string> enforceForGroups, CaGroupEntity group)
        => enforceForGroups.Count > 0
           && (enforceForGroups.Contains(group.Name, StringComparer.OrdinalIgnoreCase)
               || enforceForGroups.Contains(group.TemplateName ?? "Custom", StringComparer.OrdinalIgnoreCase));

    /// <summary>Whether any of <paramref name="groups"/> is named by <paramref name="enforceForGroups"/> (<see cref="IsEnforcedGroup"/>).</summary>
    /// <param name="enforceForGroups">The <c>WebAuthn.EnforceForGroups</c> setting.</param>
    /// <param name="groups">The account's groups.</param>
    public static bool IsMfaEnforced(IReadOnlyCollection<string> enforceForGroups, IEnumerable<CaGroupEntity> groups)
        => enforceForGroups.Count > 0 && groups.Any(g => IsEnforcedGroup(enforceForGroups, g));

    /// <summary>
    /// Whether a client certificate may be the second factor after a password. Not for a member of
    /// an enforced group, and not for a system-group member who has an authenticator app or security
    /// key, who must use it.
    /// </summary>
    /// <param name="systemGroupMember">Whether the account is in a system group.</param>
    /// <param name="mfaEnforced">Whether one of its groups is named by <c>WebAuthn.EnforceForGroups</c>.</param>
    /// <param name="hasTotp">Whether it has a verified authenticator app.</param>
    /// <param name="hasWebAuthn">Whether it has a security key.</param>
    public static bool CertificateMayFollowPassword(bool systemGroupMember, bool mfaEnforced, bool hasTotp, bool hasWebAuthn)
        => !mfaEnforced && (!systemGroupMember || (!hasTotp && !hasWebAuthn));

    /// <summary>
    /// Whether a session must be confined to enrolling a factor (<c>mfa_setup_required</c>). A
    /// system-group member needs an authenticator app or security key; anyone else needs any factor.
    /// Computed from what the account has enrolled, the same way at every sign-in and refresh.
    /// </summary>
    /// <param name="systemGroupMember">Whether the account is in a system group.</param>
    /// <param name="hasTotp">Whether it has a verified authenticator app.</param>
    /// <param name="hasWebAuthn">Whether it has a security key.</param>
    /// <param name="hasCertificate">Whether it has a client certificate that would authenticate.</param>
    public static bool SetupRequired(bool systemGroupMember, bool hasTotp, bool hasWebAuthn, bool hasCertificate)
        => systemGroupMember
            ? !hasTotp && !hasWebAuthn
            : !hasTotp && !hasWebAuthn && !hasCertificate;

    private static bool IsWellFormed(string? factors)
    {
        if (string.IsNullOrEmpty(factors)) return false;
        var parts = factors.Split(FactorSeparator);
        return parts.Length <= 2 && parts.All(KnownFactors.Contains);
    }
}
