namespace ModularCA.Auth.Utils;

/// <summary>
/// Which end of an account's sessions a session was opened after: a tag of the account's
/// <c>SessionsNotValidBefore</c> as it was read when the session was opened, null included. Only
/// ending every session of the account (<c>UserSessionTermination</c>) changes that value, and
/// every such end changes it, so a session whose tag is not the current value's was opened before
/// an end, whatever the clocks say. A stamp rotation that ends no session (a rename, a group
/// change) leaves it as it was.
/// <para>
/// The refresh token a client holds carries the tag: <c>{random}~{tag}</c>, before the factor
/// suffix (<see cref="SignInFactors.TagRefreshToken"/>). The stored hash covers the whole token,
/// so the tag cannot be changed without the token becoming unknown, and no column is needed. A
/// token issued before the tag was carried has none and is not judged by it. A pending sign-in
/// records the same tag beside its token.
/// </para>
/// </summary>
public static class SessionEndTag
{
    /// <summary>Separates the random part from the tag; base64 never contains it.</summary>
    private const char Separator = '~';

    /// <summary>The length of a tag: 128 bits in hexadecimal.</summary>
    private const int TagLength = 32;

    /// <summary>
    /// The tag of an account's sessions-not-valid-before value, judged to the microsecond, the
    /// precision every supported database keeps.
    /// </summary>
    /// <param name="sessionsNotValidBefore">The account's value as read now, or null when its sessions were never ended.</param>
    public static string Of(DateTime? sessionsNotValidBefore)
    {
        var value = sessionsNotValidBefore is DateTime at
            ? (at.Ticks / TimeSpan.TicksPerMicrosecond).ToString(System.Globalization.CultureInfo.InvariantCulture)
            : "none";
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes("sessions-not-valid-before:" + value)))[..TagLength];
    }

    /// <summary>The random part of a refresh token with <paramref name="tag"/> appended, or unchanged when there is none.</summary>
    /// <param name="random">The random part.</param>
    /// <param name="tag">A tag from <see cref="Of"/>, or null.</param>
    public static string Append(string random, string? tag)
        => IsWellFormed(tag) ? $"{random}{Separator}{tag}" : random;

    /// <summary>The tag a presented refresh token carries, or null for a token issued before it was carried.</summary>
    /// <param name="refreshToken">The refresh token the client presented.</param>
    public static string? In(string? refreshToken)
    {
        if (string.IsNullOrEmpty(refreshToken)) return null;
        var body = SignInFactors.FromRefreshToken(refreshToken) is null ? refreshToken : refreshToken[..refreshToken.LastIndexOf('.')];
        var sep = body.LastIndexOf(Separator);
        if (sep < 0) return null;
        var tag = body[(sep + 1)..];
        return IsWellFormed(tag) ? tag : null;
    }

    /// <summary>
    /// Whether <paramref name="refreshToken"/> was issued before the account's sessions were last
    /// ended: it carries a tag that is not <paramref name="sessionsNotValidBefore"/>'s. False for a
    /// token that carries no tag.
    /// </summary>
    /// <param name="refreshToken">The refresh token the client presented.</param>
    /// <param name="sessionsNotValidBefore">The account's value, read now.</param>
    public static bool IssuedBeforeAnEnd(string? refreshToken, DateTime? sessionsNotValidBefore)
        => In(refreshToken) is string tag && !string.Equals(tag, Of(sessionsNotValidBefore), StringComparison.Ordinal);

    private static bool IsWellFormed(string? tag)
        => tag is { Length: TagLength } && tag.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
}
