namespace ModularCA.Auth.Models
{
    /// <summary>
    /// The body of <c>POST /auth/session/end</c>: the refresh token of the session this browser is
    /// leaving.
    /// </summary>
    public sealed class SessionEndRequest
    {
        /// <summary>The refresh token from the sign-in or the last refresh.</summary>
        public string? RefreshToken { get; init; }
    }
}
