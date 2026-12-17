namespace ModularCA.Shared.Models.Config;

/// <summary>
/// Request body for <c>PUT /api/v1/admin/config/http</c>. Every member is nullable and
/// <c>null</c> means "not sent, leave it alone"; a list sent empty clears it.
/// </summary>
/// <remarks>
/// The endpoint used to bind <see cref="HttpConfig"/>, so a body without a field wrote that
/// field's constructor default over the stored value. The console's HTTP card and its Reverse
/// Proxy card both write this section, and each Save then sent the whole section, so one card's
/// Save overwrote the other's unsaved or newer values. See <see cref="SecurityUpdateRequest"/>.
/// </remarks>
public class HttpUpdateRequest
{
    /// <summary>Plain-HTTP listen port, 1 to 65535.</summary>
    public int? Port { get; set; }

    /// <summary>Port external clients use for CRL, OCSP and AIA URLs, 1 to 65535. Cannot be cleared here.</summary>
    public int? PublicPort { get; set; }

    /// <summary>Comma-separated HTTPS origins allowed by the CORS policy; empty clears the list.</summary>
    public string? CorsOrigins { get; set; }

    /// <summary>Whether the restricted CORS policy is on.</summary>
    public bool? EnableCors { get; set; }

    /// <summary>Whether Swagger UI is published.</summary>
    public bool? SwaggerEnabled { get; set; }

    /// <summary>Comma-separated CIDRs of trusted reverse proxies; empty clears them.</summary>
    public string? TrustedProxyCidrs { get; set; }
}
