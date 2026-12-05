using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services;
using ModularCA.Tests.Api;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// After a restore onto a new host the Web TLS certificate file is missing (no backup holds it),
/// and <see cref="WebTlsProvisioningService"/> issues a replacement at start. It carried over the
/// subject, the names and the lifetime of the last Web TLS certificate and made the key ECDSA
/// P-256 whatever that certificate had. It now reads the key type as the scheduled renewal does
/// (<c>TlsRenewalJob.ResolveRenewalKey</c>). Each test writes under a temporary directory.
/// </summary>
public sealed class WebTlsReplacementKeyTests
{
    /// <summary>The state a restore onto a new host leaves: the certificate rows, and no file.</summary>
    private static async Task<WebTlsWorld> RestoredAsync(string algorithm, int size)
    {
        var w = await WebTlsWorld.CreateAsync(algorithm, size);
        File.Delete(w.PfxPath);
        Assert.True(WebTlsProvisioningService.NeedsProvisioning(w.Config.Https, w.Base));
        return w;
    }

    private static int KeySize(X509Certificate2 certificate)
        => certificate.GetRSAPublicKey()?.KeySize ?? certificate.GetECDsaPublicKey()!.KeySize;

    [Theory]
    [InlineData("RSA", 2048, "RSA")]
    [InlineData("RSA", 3072, "RSA")]
    [InlineData("ECDSA", 256, "ECC")]
    [InlineData("ECDSA", 384, "ECC")]
    [InlineData("ECDSA", 521, "ECC")]
    public async Task The_replacement_keeps_the_key_algorithm_and_size_of_the_certificate_it_replaces(string algorithm, int size, string keyName)
    {
        using var w = await RestoredAsync(algorithm, size);
        var replaced = w.ServingSerial;

        await w.Provisioning().StartAsync(CancellationToken.None);

        var serving = w.Provider.GetCertificate()!;
        Assert.NotEqual(replaced, w.ServingSerial);
        Assert.Equal(keyName, serving.PublicKey.Oid.FriendlyName);
        Assert.Equal(size, KeySize(serving));
        // What it already carried over: the subject and the names.
        Assert.Contains("CN=console.test", serving.Subject);
        var names = serving.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(["console.test"], names.EnumerateDnsNames().ToList());
        Assert.Equal(["127.0.0.1"], names.EnumerateIPAddresses().Select(a => a.ToString()).ToList());
        // The file is back, under the password config.yaml now records, and holds what is served.
        using var onDisk = w.OpenPfx(w.Config.Https.CertificatePassword);
        Assert.Equal(serving.Thumbprint, onDisk.Thumbprint);
        Assert.NotEqual(WebTlsWorld.FirstPassword, w.Config.Https.CertificatePassword);
        Assert.Contains(w.Config.Https.CertificatePassword, File.ReadAllText(w.ConfigYamlPath));
        Assert.False(WebTlsProvisioningService.NeedsProvisioning(w.Config.Https, w.Base));
    }

    [Fact]
    public async Task The_request_row_decides_before_the_certificate_as_for_a_renewal()
    {
        using var w = await RestoredAsync("ECDSA", 384);
        // The row of the certificate in service says what the administrator chose.
        var served = w.World.Db.Certificates.AsEnumerable().Single(c => c.SerialNumber == w.ServingSerial);
        var row = w.World.Db.CertificateRequests.Single(r => r.IssuedCertificateId == served.CertificateId);
        Assert.Equal(("ECDSA", "P-384"), (row.KeyAlgorithm, row.KeySize));
        row.KeyAlgorithm = "RSA";
        row.KeySize = "2048";
        w.World.Db.SaveChanges();

        await w.Provisioning().StartAsync(CancellationToken.None);

        Assert.Equal(2048, w.Provider.GetCertificate()!.GetRSAPublicKey()!.KeySize);
    }

    /// <summary>
    /// The last Web TLS certificate has a post-quantum or EdDSA key. The replacement at start never
    /// keeps one, an ML-DSA key included, which the scheduled renewal does keep: it runs unattended,
    /// often on another host, and a certificate that host cannot present would leave the temporary
    /// one in service, from which the console cannot reissue. So moving <c>config/api-tls.pfx</c>
    /// aside and restarting is also the way back from an ML-DSA console certificate a browser
    /// will not open.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    [InlineData("SLH-DSA-SHA2-128F")]
    [InlineData("Ed25519")]
    public async Task A_post_quantum_or_eddsa_certificate_is_replaced_with_the_default_key(string algorithm)
    {
        using var w = await RestoredAsync("ECDSA", 384);
        var (last, _) = await w.IssueAsync(algorithm, 0);
        var lastSerial = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(last.SerialNumber);
        var lastRow = w.World.Db.Certificates.AsEnumerable().Single(c => c.SerialNumber == lastSerial);
        // The last one is chosen by its start, which is whole seconds: keep it clear of the first.
        lastRow.NotBefore = lastRow.NotBefore.AddMinutes(1);
        w.World.Db.SaveChanges();
        var replaced = w.ServingSerial;

        await w.Provisioning().StartAsync(CancellationToken.None);

        var serving = w.Provider.GetCertificate()!;
        Assert.NotEqual(replaced, w.ServingSerial);
        Assert.Contains(w.Audit.Entries, e => System.Text.Json.JsonSerializer.Serialize(e.Details).Contains(lastSerial));
        Assert.Equal("ECC", serving.PublicKey.Oid.FriendlyName);
        Assert.Equal(256, serving.GetECDsaPublicKey()!.KeySize);
        Assert.True(File.Exists(w.PfxPath));
    }

    [Fact]
    public async Task A_pending_certificate_takes_the_key_setup_chose()
    {
        using var w = await WebTlsWorld.CreateAsync("ECDSA", 384);
        w.Config.Https.Mode = "Pending";
        w.Config.Https.PendingSubjectDn = "CN=console.test";
        w.Config.Https.PendingSans = ["DNS:console.test"];
        w.Config.Https.PendingKeyAlgorithm = "RSA";
        w.Config.Https.PendingKeySize = 2048;

        await w.Provisioning().StartAsync(CancellationToken.None);

        Assert.Equal(2048, w.Provider.GetCertificate()!.GetRSAPublicKey()!.KeySize);
        Assert.Equal("SelfIssued", w.Config.Https.Mode);
        Assert.Null(w.Config.Https.PendingKeyAlgorithm);
    }

    [Fact]
    public async Task A_pending_certificate_with_no_key_chosen_is_ecdsa_p256_as_before()
    {
        using var w = await WebTlsWorld.CreateAsync("RSA", 2048);
        w.Config.Https.Mode = "Pending";

        await w.Provisioning().StartAsync(CancellationToken.None);

        Assert.Equal(256, w.Provider.GetCertificate()!.GetECDsaPublicKey()!.KeySize);
    }
}
