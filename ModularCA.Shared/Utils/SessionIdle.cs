namespace ModularCA.Shared.Utils;

/// <summary>
/// The idle timeout (<see cref="ModularCA.Shared.Entities.SecurityPolicyEntity.SessionIdleTimeoutMinutes"/>):
/// a session ends once nobody has used it for that long. A refresh is not activity by itself,
/// because a console tab left open refreshes on its own; the client reports with each refresh how
/// long ago the user last gave real input, and only that moves the session's last activity.
/// The reported time is a claim by the client: this defends an unattended, honest browser, not a
/// session against whoever holds its refresh token and the key it is bound to.
/// </summary>
public static class SessionIdle
{
    /// <summary>
    /// The session's last activity after a refresh at <paramref name="nowUtc"/>: <paramref name="nowUtc"/>
    /// less <paramref name="idleMs"/>, held between <paramref name="storedUtc"/> and
    /// <paramref name="nowUtc"/>, so it never moves back and never into the future. An absent or
    /// negative value, or one reaching back to <paramref name="storedUtc"/> or beyond, leaves
    /// <paramref name="storedUtc"/>.
    /// </summary>
    public static DateTime LastActivity(DateTime storedUtc, long? idleMs, DateTime nowUtc)
    {
        if (idleMs is not long ms || ms < 0) return storedUtc;
        var sinceStored = nowUtc - storedUtc;
        if (sinceStored <= TimeSpan.Zero || ms >= sinceStored.TotalMilliseconds) return storedUtc;
        return nowUtc - TimeSpan.FromMilliseconds(ms);
    }

    /// <summary>
    /// Whether a refresh at <paramref name="nowUtc"/> comes too late: the last activity
    /// (<paramref name="lastActivityUtc"/>) is older than <paramref name="idleMinutes"/>, or so is
    /// the last time the server itself saw the session in use (<paramref name="lastSeenUtc"/>: the
    /// presented token's issue, or a later badge switch). Then nothing refreshed the session for a
    /// whole idle period, and activity reported now cannot show the gap was not idle. Never true
    /// when <paramref name="idleMinutes"/> is 0 or less (no idle timeout).
    /// </summary>
    public static bool IsOver(DateTime nowUtc, DateTime lastActivityUtc, DateTime lastSeenUtc, int idleMinutes)
    {
        if (idleMinutes <= 0) return false;
        var limit = TimeSpan.FromMinutes(idleMinutes);
        return nowUtc - lastActivityUtc > limit || nowUtc - lastSeenUtc > limit;
    }

    /// <summary>
    /// Why <paramref name="idleMinutes"/> cannot be the idle timeout beside an access-token
    /// lifetime of <paramref name="accessTokenMinutes"/>, or null when it can. A client renews its
    /// access token only near the end of its life, so an idle timeout shorter than that lifetime
    /// ends sessions at their first refresh however active the user is. 0 (no idle timeout) is
    /// always allowed.
    /// </summary>
    public static string? CheckAgainstAccessToken(int idleMinutes, int accessTokenMinutes)
    {
        if (idleMinutes <= 0 || idleMinutes >= accessTokenMinutes) return null;
        return $"The idle timeout ({idleMinutes} minutes) cannot be shorter than the access token's lifetime ({accessTokenMinutes} minutes): "
            + $"every session would end at its first refresh. Set it to {accessTokenMinutes} minutes or more, or 0 for no idle timeout.";
    }
}
