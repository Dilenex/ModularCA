using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Certificate Inventory says how many of its certificates are a CA's service certificates: those
/// issued under an infrastructure profile or from a request the system flagged as its own, among
/// the certificates in scope only. The console's own Web TLS certificate and an ordinary leaf are
/// not counted.
/// </summary>
public sealed class ServiceCertificateCountTests
{
    [Fact]
    public async Task Service_certificates_in_scope_are_counted_by_profile_or_flagged_request()
    {
        using var db = InMemoryDbContextFactory.Create();
        var ocsp = new CertProfileEntity { Id = Guid.NewGuid(), Name = InfrastructureCertProfiles.OcspResponder.DefaultProfileName };
        var webTls = new CertProfileEntity { Id = Guid.NewGuid(), Name = SystemCertProfiles.WebTls };
        var leafProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "TLS Server" };
        db.CertProfiles.AddRange(ocsp, webTls, leafProfile);

        CertificateEntity Cert(Guid? profile) => new()
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N")[..16], SubjectDN = "CN=host.example.com", Issuer = "CN=root",
            Pem = "stub", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1), CertProfileId = profile,
        };
        var byProfile = Cert(ocsp.Id);
        var byRequest = Cert(null);
        var tls = Cert(webTls.Id);
        var leaf = Cert(leafProfile.Id);
        var outOfScope = Cert(ocsp.Id);
        db.Certificates.AddRange(byProfile, byRequest, tls, leaf, outOfScope);
        CertRequestEntity Issued(CertificateEntity c, bool flagged, Guid? profile) => new()
        {
            Id = Guid.NewGuid(), Subject = c.SubjectDN, CSR = "stub", Status = "Issued", SubmittedAt = DateTime.UtcNow,
            IssuedCertificateId = c.CertificateId, IsInfrastructureCert = flagged, CertProfileId = profile,
        };
        db.CertificateRequests.AddRange(Issued(byRequest, true, null), Issued(tls, true, webTls.Id), Issued(leaf, false, leafProfile.Id));
        await db.SaveChangesAsync();

        var inScope = new[] { byProfile.CertificateId, byRequest.CertificateId, tls.CertificateId, leaf.CertificateId };
        var count = await InfrastructureCertificates.CountServiceCertificatesAsync(db, db.Certificates.Where(c => inScope.Contains(c.CertificateId)));

        Assert.Equal(2, count);
    }
}
