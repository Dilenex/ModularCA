using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;

namespace ModularCA.Auth.Docs;

/// <summary>
/// What a documentation ticket says: who it was issued to, which audiences they read as, and
/// when it stops being honored.
/// </summary>
/// <param name="UserId">The account the ticket was issued to.</param>
/// <param name="Audiences">The account's documentation audiences when the ticket was issued.</param>
/// <param name="ExpiresUtc">The moment after which the ticket is refused.</param>
public sealed record DocsTicket(Guid UserId, IReadOnlyList<string> Audiences, DateTimeOffset ExpiresUtc);

/// <summary>
/// Issues and reads the documentation ticket: a short-lived value, kept in an HttpOnly cookie
/// scoped to <c>/docs</c>, that lets a browser's own script loads fetch the gated documentation
/// files, which carry no <c>Authorization</c> header.
/// </summary>
/// <remarks>
/// <para>
/// <b>The ticket authorizes nothing but GETs of documentation files.</b> The only code that
/// reads it is the documentation content gate. It is not an authentication scheme: no API
/// endpoint accepts it, it never populates <c>HttpContext.User</c>, and it must stay that way.
/// That is what makes a cookie acceptable here. The API is CSRF-safe because it authenticates by
/// a Bearer header that a browser never attaches by itself; a cookie that could call the API
/// would undo that. This one can only cause a static file to be read by the browser that already
/// holds it.
/// </para>
/// <para>
/// The value is protected (encrypted and authenticated) with the instance's Data Protection key
/// ring under a purpose of its own, so nothing else the ring protects can be passed off as a
/// ticket and a ticket can be passed off as nothing else. No new secret is configured. The expiry
/// travels inside the protected payload and is checked against this class's clock.
/// </para>
/// </remarks>
public sealed class DocsTicketProtector
{
    /// <summary>
    /// The cookie that carries the ticket. The <c>__Secure-</c> prefix makes a browser refuse it
    /// unless it is set with <c>Secure</c>.
    /// </summary>
    public const string CookieName = "__Secure-ModularCA-Docs";

    /// <summary>The only path the browser sends the cookie on.</summary>
    public const string CookiePath = "/docs";

    /// <summary>The Data Protection purpose; nothing else uses it.</summary>
    internal const string Purpose = "ModularCA.Docs.Ticket.v1";

    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private readonly IDataProtector _protector;
    private readonly TimeProvider _time;

    /// <summary>Creates the protector over the instance's key ring.</summary>
    /// <param name="provider">The Data Protection provider.</param>
    /// <param name="time">The clock expiry is judged by; the system clock when null.</param>
    public DocsTicketProtector(IDataProtectionProvider provider, TimeProvider? time = null)
    {
        _protector = provider.CreateProtector(Purpose);
        _time = time ?? TimeProvider.System;
    }

    /// <summary>
    /// Issues a ticket for an account, valid for <paramref name="lifetime"/> from now. Audiences
    /// that are not one of the four known ones are dropped.
    /// </summary>
    /// <param name="userId">The account.</param>
    /// <param name="audiences">Its documentation audiences.</param>
    /// <param name="lifetime">How long the ticket is honored.</param>
    /// <returns>The ticket and its protected, cookie-safe value.</returns>
    public (DocsTicket Ticket, string Value) Issue(Guid userId, IEnumerable<string> audiences, TimeSpan lifetime)
    {
        var ticket = new DocsTicket(
            userId,
            audiences.Where(DocsAudiences.IsKnown).Distinct(StringComparer.Ordinal).ToList(),
            _time.GetUtcNow().Add(lifetime));
        var payload = new Payload(1, ticket.UserId, ticket.Audiences.ToArray(), ticket.ExpiresUtc.ToUnixTimeSeconds());
        return (ticket, _protector.Protect(JsonSerializer.Serialize(payload, Json)));
    }

    /// <summary>
    /// Reads a ticket value. Returns null for anything that is not a ticket this instance issued
    /// and still honors: a missing, malformed, tampered or expired value, or one protected for
    /// another purpose.
    /// </summary>
    /// <param name="value">The cookie value.</param>
    public DocsTicket? Read(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 4096)
            return null;

        Payload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<Payload>(_protector.Unprotect(value), Json);
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            return null;
        }

        if (payload is not { V: 1 } || payload.Sub == Guid.Empty || payload.Aud == null)
            return null;

        var expires = DateTimeOffset.FromUnixTimeSeconds(payload.Exp);
        if (expires <= _time.GetUtcNow())
            return null;

        return new DocsTicket(payload.Sub, payload.Aud.Where(DocsAudiences.IsKnown).ToList(), expires);
    }

    /// <summary>
    /// The cookie's attributes: HttpOnly, Secure, SameSite=Strict, host-only and sent on
    /// <see cref="CookiePath"/> alone. Used to set the cookie and, with no expiry, to delete it:
    /// a browser deletes a cookie only when the path matches.
    /// </summary>
    /// <param name="expires">When the cookie expires; null for the options that delete it.</param>
    public static CookieOptions CookieOptions(DateTimeOffset? expires = null) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        Path = CookiePath,
        IsEssential = true,
        Expires = expires,
    };

    /// <summary>The protected payload. Short names keep the cookie small.</summary>
    /// <param name="V">The payload version.</param>
    /// <param name="Sub">The account id.</param>
    /// <param name="Aud">The audiences.</param>
    /// <param name="Exp">The expiry, in seconds since the Unix epoch.</param>
    private sealed record Payload(
        [property: JsonPropertyName("v")] int V,
        [property: JsonPropertyName("sub")] Guid Sub,
        [property: JsonPropertyName("aud")] string[]? Aud,
        [property: JsonPropertyName("exp")] long Exp);
}
