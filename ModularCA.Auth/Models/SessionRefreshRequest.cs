namespace ModularCA.Auth.Models
{
    /// <summary>
    /// The body of <c>POST /auth/refresh</c>: the refresh token to rotate and, optionally, how long
    /// ago the user last did something (<see cref="IdleMs"/>), which is what keeps the session from
    /// ending through the security policy's idle timeout.
    /// </summary>
    public sealed class SessionRefreshRequest
    {
        /// <summary>The refresh token from the sign-in or the last refresh.</summary>
        public required string RefreshToken { get; init; }

        /// <summary>
        /// Milliseconds since the user's last real input (a click, a key, a touch, a turn of the
        /// wheel, text entered), measured on the client's own clock, so clock skew between client
        /// and server does not matter. Background requests are not activity. Absent or negative,
        /// the session's last activity is left as it was. A number, or a string holding one, binds;
        /// any other value, or one beyond a 64-bit integer, is refused with 400.
        /// </summary>
        public long? IdleMs { get; init; }
    }
}
