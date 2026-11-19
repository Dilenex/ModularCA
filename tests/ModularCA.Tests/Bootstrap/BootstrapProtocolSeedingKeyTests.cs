using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Bootstrap;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The protocol configurations the setup's own CA is given: a protocol that cannot run on the
/// CA's key starts switched off, as on a CA created later, and a key that cannot be read
/// switches nothing off.
/// </summary>
public class BootstrapProtocolSeedingKeyTests
{
    private static string CaPem(bool rsa)
    {
        using var rsaKey = RSA.Create(2048);
        using var ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = rsa
            ? new CertificateRequest("CN=Seed RSA CA", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=Seed EC CA", ecKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return cert.ExportCertificatePem();
    }

    private static Dictionary<string, bool> Seed(string? pem, bool attachCertificate)
    {
        using var db = InMemoryDbContextFactory.Create();
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Seed Root", Label = "seed-root" };
        if (pem != null)
        {
            var cert = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N"), Pem = pem,
                SubjectDN = "CN=Seed CA", Issuer = "CN=Seed CA", IsCA = true,
            };
            db.Certificates.Add(cert);
            db.SaveChanges();
            ca.CertificateId = cert.CertificateId;
            // The setup reads the CA back from the database; either way of reaching the certificate counts.
            if (attachCertificate) ca.Certificate = cert;
        }
        BootstrapProfileSeeder.SeedProtocolConfigs(db, ca,
            new SigningProfileEntity { Id = Guid.NewGuid() }, new CertProfileEntity { Id = Guid.NewGuid() });
        return db.CaProtocolConfigs.Where(c => c.CaId == ca.Id).ToDictionary(c => c.Protocol, c => c.IsEnabled);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void An_elliptic_curve_CA_starts_with_SCEP_off_and_everything_else_on(bool attachCertificate)
    {
        var configs = Seed(CaPem(rsa: false), attachCertificate);
        Assert.Equal(6, configs.Count);
        Assert.False(configs["SCEP"]);
        Assert.All(configs.Where(c => c.Key != "SCEP"), c => Assert.True(c.Value, c.Key));
    }

    [Fact]
    public void An_RSA_CA_starts_with_every_protocol_on()
        => Assert.All(Seed(CaPem(rsa: true), attachCertificate: true), c => Assert.True(c.Value, c.Key));

    [Fact]
    public void A_CA_whose_key_cannot_be_read_has_nothing_switched_off()
        => Assert.All(Seed(null, attachCertificate: false), c => Assert.True(c.Value, c.Key));
}
