namespace ModularCA.Shared.Models.Config;

/// <summary>
/// Request body for <c>PUT /api/v1/admin/config/https</c>. Every member is nullable and
/// <c>null</c> means "not sent, leave it alone".
/// </summary>
/// <remarks>
/// The endpoint used to bind <see cref="HttpsConfig"/>, so a body naming only the public domain
/// wrote the listen port's constructor default (443) over the stored port. The console's Public
/// Domain card sends only the two fields it edits.
/// </remarks>
public class HttpsUpdateRequest
{
    /// <summary>The public hostname for console redirects and ACME URLs; an empty string clears it.</summary>
    public string? PublicDomain { get; set; }

    /// <summary>The port external clients reach HTTPS on, 1 to 65535. Cannot be cleared here.</summary>
    public int? PublicPort { get; set; }

    /// <summary>How the HTTPS certificate is provided. An empty string is ignored.</summary>
    public string? Mode { get; set; }

    /// <summary>HTTPS listen port, 1 to 65535.</summary>
    public int? Port { get; set; }

    /// <summary>How long before expiry the HTTPS certificate is renewed. An empty string is ignored.</summary>
    public string? RenewalWindow { get; set; }
}
