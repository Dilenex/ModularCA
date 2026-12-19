namespace ModularCA.Shared.Utils;

/// <summary>
/// The idle timeout (<see cref="ModularCA.Shared.Entities.SecurityPolicyEntity.SessionIdleTimeoutMinutes"/>):
/// a session ends once nobody has used it for that long. A refresh is not activity by itself,
/// because a console tab left open refreshes on its own; the client reports with each refresh how
/// long ago the user last gave real input, and only that moves the session's last activity.
/// The reported time is a claim by the client: this defends an unattended, honest browser, not a
/// session against whoever holds its refresh token and the key it is bound to. The console runs
/// the idle timer itself and signs out at the set time; this check is the backstop for a client
/// that does not.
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
    /// (<paramref name="lastActivityUtc"/>) is older than <paramref name="idleMinutes"/>, or the
    /// last time the server itself saw the session in use (<paramref name="lastSeenUtc"/>: the
    /// presented token's issue, or a later badge switch) is older than <paramref name="idleMinutes"/>
    /// plus <see cref="SessionLifetime.AccessTokenMinutes"/>. Then nothing refreshed the session for
    /// a whole idle period, and activity reported now cannot show the gap was not idle. The slack
    /// is there because input comes after the renewal that last reached the server: a client that
    /// renewed at 12:00, saw input at 12:04 and was reopened at 12:32 is 28 minutes idle, not 32.
    /// Never true when <paramref name="idleMinutes"/> is 0 or less (no idle timeout).
    /// </summary>
    public static bool IsOver(DateTime nowUtc, DateTime lastActivityUtc, DateTime lastSeenUtc, int idleMinutes)
    {
        if (idleMinutes <= 0) return false;
        var limit = TimeSpan.FromMinutes(idleMinutes);
        return nowUtc - lastActivityUtc > limit
            || nowUtc - lastSeenUtc > limit + TimeSpan.FromMinutes(SessionLifetime.AccessTokenMinutes);
    }

    /// <summary>
    /// The idle timeout in force for a stored <paramref name="storedMinutes"/>: 0 (none) for 0 or
    /// less, otherwise at least <see cref="SessionLifetime.MinimumIdleMinutes"/>, so a value stored
    /// before the minimum existed runs as the minimum.
    /// </summary>
    public static int Effective(int storedMinutes) =>
        storedMinutes <= 0 ? 0 : Math.Max(storedMinutes, SessionLifetime.MinimumIdleMinutes);

    /// <summary>
    /// Why <paramref name="idleMinutes"/> cannot be saved as the idle timeout, or null when it can:
    /// 0 (none) or at least <see cref="SessionLifetime.MinimumIdleMinutes"/>.
    /// </summary>
    public static string? CheckMinimum(int idleMinutes)
    {
        if (idleMinutes <= 0 || idleMinutes >= SessionLifetime.MinimumIdleMinutes) return null;
        return $"The idle timeout cannot be shorter than {SessionLifetime.MinimumIdleMinutes} minutes. "
            + $"Set it to {SessionLifetime.MinimumIdleMinutes} minutes or more, or 0 for no idle timeout.";
    }
}
