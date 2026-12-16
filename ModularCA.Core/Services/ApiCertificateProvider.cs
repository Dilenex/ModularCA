using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace ModularCA.Core.Services;

/// <summary>
/// Thread-safe holder for the management UI / API server's Web TLS certificate,
/// allowing runtime replacement (e.g., during scheduled renewal). The class name is
/// retained as <c>ApiCertificateProvider</c> for binary compatibility with existing
/// DI registrations across the codebase.
/// </summary>
public class ApiCertificateProvider
{
    private X509Certificate2? _certificate;
    private SslStreamCertificateContext? _serverContext;
    private readonly object _lock = new();

    /// <summary>The certificate in service, or null before one is set.</summary>
    public X509Certificate2? GetCertificate()
    {
        lock (_lock) { return _certificate; }
    }

    /// <summary>
    /// The context the HTTPS listener presents the certificate in service with, when one was
    /// made for it (<see cref="WebTlsCertificateFile.ServerContextFor"/>: a certificate issued
    /// under an intermediate CA, which the context sends with it, or of a post-quantum chain);
    /// null for every other certificate, which the listener presents as it is.
    /// </summary>
    public SslStreamCertificateContext? GetServerContext()
    {
        lock (_lock) { return _serverContext; }
    }

    /// <summary>Puts <paramref name="cert"/> in service, with no context of its own.</summary>
    public void SetCertificate(X509Certificate2 cert) => SetCertificate(cert, null);

    /// <summary>Puts <paramref name="cert"/> in service, to be presented with <paramref name="serverContext"/> when that is not null.</summary>
    public void SetCertificate(X509Certificate2 cert, SslStreamCertificateContext? serverContext)
    {
        lock (_lock)
        {
            _certificate = cert;
            _serverContext = serverContext;
        }
    }
}
