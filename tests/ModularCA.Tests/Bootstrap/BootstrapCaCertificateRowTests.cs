using ModularCA.Bootstrap;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The certificate row bootstrap writes for the Root CA and the System Signing CA carries the
/// certificate and no copy of the private key, which the keystore holds. Up to 0.4.5 the row
/// also held the key under AES-256-CBC, wrapped to the CA's own RSA key or, for any other
/// algorithm, to a key derived from the <c>ca-certs</c> secondary passphrase alone.
/// </summary>
public sealed class BootstrapCaCertificateRowTests
{
    [Theory]
    [InlineData("RSA", 3072)]
    [InlineData("ECDSA", 384)]
    public void The_row_of_a_bootstrap_ca_holds_no_private_key(string algorithm, int keySize)
    {
        var (root, _, _) = BootstrapCertCreator.CreateSelfSignedCertificate(new CertificateRequestModel
        {
            CommonName = "Row Test Root CA",
            Organization = "Acme",
            Country = "US",
            KeyAlgorithm = algorithm,
            KeySize = keySize,
            NotBefore = DateTime.UtcNow.AddMinutes(-5),
            NotAfter = DateTime.UtcNow.AddYears(10),
            IsCA = true,
            KeyUsages = ["Digital Signature", "Key Certificate Signing", "CRL Signing"],
            ExtendedKeyUsages = [],
        });
        using var db = InMemoryDbContextFactory.Create();

        var row = BootstrapCertCreator.CreateCertificateEntry(db, CertificateUtil.ConvertDerToPem(root.GetEncoded(), "CERTIFICATE"), root, "[]", "[]",
            new CertProfileEntity { Id = Guid.NewGuid(), Name = "row-test" }, new SigningProfileEntity { Id = Guid.NewGuid(), Name = "row-test" });

        Assert.True(row.IsCA);
        Assert.Null(row.EncryptedPrivateKey);
        Assert.Null(row.AesKeyEncryptionIv);
        Assert.Null(row.EncryptedAesForPrivateKey);
        Assert.False(row.HasExportablePrivateKey());
    }
}
