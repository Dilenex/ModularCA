using ModularCA.Shared.Models.Config;

namespace ModularCA.Core.Services;

/// <summary>
/// The absolute address a client of one protocol is pointed at for one CA, built by the routes
/// the protocols are served on: the short, label-named paths, on the public HTTPS name. OCSP is
/// the exception: its address is the one the CA writes into the certificates it issues, from the
/// CA's public base URL, and it is served over plain HTTP as well.
/// </summary>
public static class ProtocolClientAddress
{
    /// <summary>
    /// The address for <paramref name="protocol"/> on the CA labeled <paramref name="caLabel"/>,
    /// or null when there is none to give: a CA with no label, an unknown protocol, or OCSP on a
    /// CA with no public base URL.
    /// </summary>
    /// <param name="protocol">ACME, EST, SCEP, CMP, MSAE or OCSP, in any case.</param>
    /// <param name="caLabel">The CA's label, which names it in every protocol path.</param>
    /// <param name="httpsBaseUrl">The public HTTPS base URL, without a trailing slash.</param>
    /// <param name="estClientCertificateBaseUrl">
    /// The HTTPS base URL of the EST host name (<c>Est.AuthSubdomain</c>), or null when none is
    /// configured. Only that name asks a client for its certificate, so an EST configuration that
    /// requires one is given that address.
    /// </param>
    /// <param name="estRequireClientCert">Whether the CA's EST configuration requires a client certificate.</param>
    /// <param name="caPublicBaseUrl">The CA's public base URL (its service URL), or null when it has none.</param>
    public static string? For(string protocol, string? caLabel, string httpsBaseUrl,
        string? estClientCertificateBaseUrl, bool estRequireClientCert, string? caPublicBaseUrl)
    {
        if (string.IsNullOrWhiteSpace(caLabel))
            return null;
        var label = Uri.EscapeDataString(caLabel.Trim());
        var https = httpsBaseUrl.TrimEnd('/');
        return protocol.Trim().ToUpperInvariant() switch
        {
            "ACME" => $"{https}/acme/{label}/directory",
            "EST" => $"{(estRequireClientCert && !string.IsNullOrWhiteSpace(estClientCertificateBaseUrl) ? estClientCertificateBaseUrl.TrimEnd('/') : https)}/.well-known/est/{label}",
            "SCEP" => $"{https}/scep/{label}",
            "CMP" => $"{https}/cmp/{label}",
            "MSAE" => $"{https}/msae/{label}/cep",
            "OCSP" => string.IsNullOrWhiteSpace(caPublicBaseUrl) ? null : $"{caPublicBaseUrl.Trim().TrimEnd('/')}/ocsp",
            _ => null,
        };
    }

    /// <summary>
    /// The public HTTPS base URL the addresses are built on, without a trailing slash: the
    /// configured public name, or while none is set the request's own HTTPS origin, or over plain
    /// HTTP the origin the request is redirected to, as <c>/api/v1/public/info</c> reports it.
    /// </summary>
    /// <param name="config">The system configuration.</param>
    /// <param name="requestIsHttps">Whether the request asking came over HTTPS.</param>
    /// <param name="requestAuthority">The request's host and port, as it named them.</param>
    /// <param name="requestHostName">The request's host name alone.</param>
    public static string HttpsBase(SystemConfig config, bool requestIsHttps, string requestAuthority, string? requestHostName)
    {
        var https = !string.IsNullOrWhiteSpace(config.Https.PublicDomain)
            ? config.Https.GetPublicHttpsBaseUrl()
            : requestIsHttps
                ? $"https://{requestAuthority}"
                : Hostnames.HttpsRedirectTarget.Build(requestHostName, string.Empty, config);
        return https.TrimEnd('/');
    }
}
