namespace ModularCA.Auth.Models
{
    /// <summary>
    /// The body of <c>POST /auth/session/end</c>: the refresh token of the session this browser is
    /// leaving, and why.
    /// </summary>
    public sealed class SessionEndRequest
    {
        /// <summary>The refresh token from the sign-in or the last refresh.</summary>
        public string? RefreshToken { get; init; }

        /// <summary>
        /// Why the session ends, as the client says: <c>user</c> when the user signed out, <c>idle</c>
        /// when the idle timer ran out. Optional; recorded in the audit row, and decides nothing.
        /// </summary>
        public string? Reason { get; init; }

        /// <summary>
        /// The reason as the audit row records it: <c>user</c> or <c>idle</c> when the client sent
        /// one of those (any case), otherwise <c>not given</c>. Anything else the client sent is not
        /// written to the log.
        /// </summary>
        /// <param name="reason">The <see cref="Reason"/> the client sent.</param>
        public static string RecordedReason(string? reason)
        {
            var given = reason?.Trim();
            if (string.Equals(given, "user", StringComparison.OrdinalIgnoreCase)) return "user";
            if (string.Equals(given, "idle", StringComparison.OrdinalIgnoreCase)) return "idle";
            return "not given";
        }
    }
}
