using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The certificate list the self-service My Certificates page reads names a post-quantum key by
/// its parameter set, as the certificate's own signature line and the management pages do, never
/// by the library's type name ("MLDsa").
/// </summary>
public class CertificateStoreKeyNameTests
{
    /// <summary>An ML-DSA-65 certificate lists its key as ML-DSA-65.</summary>
    [Fact]
    public async Task An_ml_dsa_key_is_listed_by_its_parameter_set()
    {
        using var db = InMemoryDbContextFactory.Create();
        var key = new PqcKeyGenerationService().GenerateKeyPair("ML-DSA-65");
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.Two);
        generator.SetIssuerDN(new X509Name("CN=pq leaf"));
        generator.SetSubjectDN(new X509Name("CN=pq leaf"));
        generator.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
        generator.SetPublicKey(key.Public);
        var cert = generator.Generate(new Asn1SignatureFactory("ML-DSA-65", key.Private));
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = "02",
            SubjectDN = "CN=pq leaf",
            Issuer = "CN=pq leaf",
            NotBefore = cert.NotBefore,
            NotAfter = cert.NotAfter,
            Pem = CertificateUtil.ExportCertificateToPem(cert),
            RawCertificate = cert.GetEncoded(),
        });
        await db.SaveChangesAsync();

        var row = Assert.Single(await new CertificateStore(db).ListAsync());

        Assert.Equal("ML-DSA-65", row.KeyAlgorithm);
    }
}
