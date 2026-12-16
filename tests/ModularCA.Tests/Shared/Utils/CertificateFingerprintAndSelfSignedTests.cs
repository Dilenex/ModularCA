using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// <see cref="CertificateUtil.Sha256Fingerprint"/> gives the SHA-256 of the DER as colon-separated
/// uppercase pairs, the form <c>openssl x509 -noout -fingerprint -sha256</c> prints and the Trusted
/// CAs page shows. <see cref="CertificateUtil.IsSelfSigned"/> needs the certificate's own key to
/// have signed it, so a link certificate carrying the same name as issuer and subject is not.
/// </summary>
public sealed class CertificateFingerprintAndSelfSignedTests
{
    private static Org.BouncyCastle.X509.X509Certificate Bc(X509Certificate2 certificate)
        => CertificateUtil.ParseFromPem(certificate.ExportCertificatePem());

    [Fact]
    public void The_fingerprint_is_the_sha256_of_the_der_in_colon_separated_uppercase_pairs()
    {
        using var ca = TestCertificates.CreateCa();
        var expected = string.Join(':', ca.GetCertHashString(HashAlgorithmName.SHA256).Chunk(2).Select(pair => new string(pair)));

        var fingerprint = CertificateUtil.Sha256Fingerprint(Bc(ca));

        Assert.Equal(expected, fingerprint);
        Assert.Matches("^[0-9A-F]{2}(:[0-9A-F]{2}){31}$", fingerprint);
    }

    [Fact]
    public void A_root_is_self_signed_and_an_intermediate_is_signed_by_it()
    {
        using var root = TestCertificates.CreateCa("CN=Fingerprint Root");
        using var issuing = TestCertificates.IssueIntermediate(root, "CN=Fingerprint Issuing");

        Assert.True(CertificateUtil.IsSelfSigned(Bc(root)));
        Assert.False(CertificateUtil.IsSelfSigned(Bc(issuing)));
        Assert.True(CertificateUtil.IsSignedBy(Bc(issuing), Bc(root)));
        Assert.False(CertificateUtil.IsSignedBy(Bc(root), Bc(issuing)));
    }

    [Fact]
    public void A_link_certificate_with_the_same_name_as_issuer_and_subject_is_not_self_signed()
    {
        using var oldRoot = TestCertificates.CreateCa("CN=Rekeyed Root");
        using var newKey = RSA.Create(2048);
        var request = new CertificateRequest("CN=Rekeyed Root", newKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var link = request.Create(oldRoot, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddMonths(6), new byte[] { 4, 2 });

        Assert.Equal(link.Subject, link.Issuer);
        Assert.False(CertificateUtil.IsSelfSigned(Bc(link)));
        Assert.True(CertificateUtil.IsSignedBy(Bc(link), Bc(oldRoot)));
    }
}
