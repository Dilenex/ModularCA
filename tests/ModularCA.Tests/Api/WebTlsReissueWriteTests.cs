using ModularCA.Tests.TestUtils;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The Web TLS reissue endpoint and the scheduled renewal, end to end over a temporary
/// directory: a new certificate is loaded and checked before any file is written, a success
/// changes the certificate file alone, and a failure changes nothing on disk. The endpoint used
/// to write the new <c>api-tls.pfx</c> and its password and only then load it, so a load that
/// failed left the old certificate in memory and a new, untested file for the next start.
/// </summary>
public sealed class WebTlsReissueWriteTests
{
    private static string Hash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

    [Fact]
    public async Task A_reissue_replaces_the_certificate_file_alone_and_serves_what_is_in_it()
    {
        using var w = await WebTlsWorld.CreateAsync();
        var earlierFile = File.ReadAllBytes(w.PfxPath);
        var configBefore = Hash(w.ConfigYamlPath);

        var (status, body) = await w.ReissueWithKeyAsync("ECDSA", 384);

        Assert.Equal(200, status);
        var newSerial = body.GetProperty("newSerialNumber").GetString();
        Assert.Equal(newSerial, w.ServingSerial);
        // The file opens with the password it always had, and holds the certificate in service.
        using var onDisk = w.OpenPfx(WebTlsWorld.FirstPassword);
        Assert.Equal(w.Provider.GetCertificate()!.Thumbprint, onDisk.Thumbprint);
        Assert.True(onDisk.HasPrivateKey);
        Assert.Equal(WebTlsWorld.FirstPassword, w.Config.Https.CertificatePassword);
        Assert.Equal(configBefore, Hash(w.ConfigYamlPath));
        // The file replaced is the backup; no temporary file is left.
        Assert.Equal(["api-tls.pfx", "api-tls.pfx.bak", "config.yaml"], w.ConfigFiles());
        Assert.Equal(earlierFile, File.ReadAllBytes(w.PfxPath + ".bak"));
        Assert.Equal(1, w.World.Db.Certificates.Count(c => c.Revoked));
    }

    /// <summary>
    /// An issuance service that issues as the real one does and then answers with another
    /// certificate, so the endpoint holds a certificate and a key that do not belong together.
    /// </summary>
    public class MismatchedIssuance : DispatchProxy
    {
        private ICertificateIssuanceService _inner = null!;
        private string _otherPem = null!;

        public static ICertificateIssuanceService Over(ICertificateIssuanceService inner, string otherPem)
        {
            var proxy = Create<ICertificateIssuanceService, MismatchedIssuance>();
            ((MismatchedIssuance)(object)proxy)._inner = inner;
            ((MismatchedIssuance)(object)proxy)._otherPem = otherPem;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            var result = targetMethod!.Invoke(_inner, args);
            if (targetMethod.Name is nameof(ICertificateIssuanceService.IssueCertificateAsync) or nameof(ICertificateIssuanceService.IssueWebTlsCertificateAsync)
                && result is Task<IssuanceResult> issuing)
                return Swap(issuing);
            return result;
        }

        private async Task<IssuanceResult> Swap(Task<IssuanceResult> issuing) => (await issuing) with { Pem = _otherPem };
    }

    [Fact]
    public async Task A_new_certificate_that_does_not_load_with_its_key_is_a_500_and_nothing_on_disk_changes()
    {
        using var w = await WebTlsWorld.CreateAsync();
        var (other, _) = await w.IssueAsync("ECDSA", 256);
        using var pem = new StringWriter();
        new Org.BouncyCastle.OpenSsl.PemWriter(pem).WriteObject(other);
        w.IssuanceOverride = MismatchedIssuance.Over(w.World.Issuance, pem.ToString());
        var serving = w.ServingSerial;
        var (pfxBefore, configBefore) = (Hash(w.PfxPath), Hash(w.ConfigYamlPath));

        var (status, body) = await w.ReissueWithKeyAsync("ECDSA", 256);

        Assert.Equal(500, status);
        Assert.Contains("current certificate stays in use", body.GetProperty("error").GetString());
        Assert.Equal(pfxBefore, Hash(w.PfxPath));
        Assert.Equal(configBefore, Hash(w.ConfigYamlPath));
        Assert.Equal(["api-tls.pfx", "config.yaml"], w.ConfigFiles());
        Assert.Equal(WebTlsWorld.FirstPassword, w.Config.Https.CertificatePassword);
        Assert.Equal(serving, w.ServingSerial);
        // The certificate in service is not revoked, and the failure is in the audit trail.
        Assert.Equal(0, w.World.Db.Certificates.Count(c => c.Revoked));
        using var onDisk = w.OpenPfx(WebTlsWorld.FirstPassword);
        Assert.Equal(w.Provider.GetCertificate()!.Thumbprint, onDisk.Thumbprint);
        Assert.Contains(w.Audit.Entries, e => e.Action == ModularCA.Shared.Enums.AuditActionType.CertificateReissued);
    }

    [ReadOnlyFileRefusesReplacementFact]
    public async Task A_password_that_cannot_be_saved_is_a_500_and_the_earlier_file_is_back()
    {
        using var w = await WebTlsWorld.CreateAsync();
        // The file in place does not open with the configured password, so the reissue needs a
        // new one, and config.yaml cannot be written.
        w.Config.Https.CertificatePassword = "stale";
        var serving = w.ServingSerial;
        var (pfxBefore, configBefore) = (Hash(w.PfxPath), Hash(w.ConfigYamlPath));
        File.SetAttributes(w.ConfigYamlPath, File.GetAttributes(w.ConfigYamlPath) | FileAttributes.ReadOnly);
        try
        {
            var (status, body) = await w.ReissueWithKeyAsync("ECDSA", 256);

            Assert.Equal(500, status);
            Assert.Contains("could not be saved to config.yaml", body.GetProperty("error").GetString());
        }
        finally
        {
            File.SetAttributes(w.ConfigYamlPath, File.GetAttributes(w.ConfigYamlPath) & ~FileAttributes.ReadOnly);
        }

        Assert.Equal(pfxBefore, Hash(w.PfxPath));
        Assert.Equal(configBefore, Hash(w.ConfigYamlPath));
        Assert.Equal(["api-tls.pfx", "config.yaml"], w.ConfigFiles());
        Assert.Equal("stale", w.Config.Https.CertificatePassword);
        Assert.Equal(serving, w.ServingSerial);
        Assert.Equal(0, w.World.Db.Certificates.Count(c => c.Revoked));
    }

    [Fact]
    public async Task A_new_password_is_saved_to_config_yaml_when_the_file_in_place_is_not_the_configured_password_s()
    {
        using var w = await WebTlsWorld.CreateAsync();
        w.Config.Https.CertificatePassword = "stale";

        var (status, _) = await w.ReissueWithKeyAsync("ECDSA", 256);

        Assert.Equal(200, status);
        var saved = w.Config.Https.CertificatePassword;
        Assert.NotEqual("stale", saved);
        Assert.NotEqual(WebTlsWorld.FirstPassword, saved);
        Assert.Contains(saved, File.ReadAllText(w.ConfigYamlPath));
        using var onDisk = w.OpenPfx(saved);
        Assert.Equal(w.Provider.GetCertificate()!.Thumbprint, onDisk.Thumbprint);
    }

    [Fact]
    public async Task A_request_without_the_settings_services_fails_as_before_with_the_earlier_file_back()
    {
        using var w = await WebTlsWorld.CreateAsync();
        w.Config.Https.CertificatePassword = "stale";
        var serving = w.ServingSerial;
        var pfxBefore = Hash(w.PfxPath);

        // SettingsServicesMissingException is an InvalidOperationException, which this endpoint
        // has always answered with a 400 carrying its message.
        var (status, body) = await w.ReissueAsync(new ServiceCollection().BuildServiceProvider(), ("KeyAlgorithm", "ECDSA"), ("KeySize", 256),
            ("Sans", new List<string> { "DNS:console.test" }));

        Assert.Equal(400, status);
        Assert.Contains("the request has no SettingsPersistence. Nothing was written.", body.GetProperty("error").GetString());
        Assert.Equal(pfxBefore, Hash(w.PfxPath));
        Assert.Equal(["api-tls.pfx", "config.yaml"], w.ConfigFiles());
        Assert.Equal("stale", w.Config.Https.CertificatePassword);
        Assert.Equal(serving, w.ServingSerial);
    }

    /// <summary>
    /// A reissue applies no request profile: it succeeds on an instance that has none, and the
    /// request it makes records none, so issuance has none to enforce. The endpoint's summary
    /// named "Web TLS (Internal)" and the console's notice "Web Server (ACME)"; neither was loaded.
    /// </summary>
    [Fact]
    public async Task A_reissue_applies_no_request_profile_and_the_page_does_not_say_it_does()
    {
        using var w = await WebTlsWorld.CreateAsync();
        Assert.Empty(w.World.Db.RequestProfiles);

        var (status, body) = await w.ReissueWithKeyAsync("ECDSA", 256);

        Assert.Equal(200, status);
        var issued = w.World.Db.Certificates.AsEnumerable().Single(c => c.SerialNumber == body.GetProperty("newSerialNumber").GetString());
        var request = w.World.Db.CertificateRequests.Single(r => r.IssuedCertificateId == issued.CertificateId);
        Assert.Null(request.RequestProfileId);
        Assert.True(request.IsInfrastructureCert);
        Assert.Equal(w.WebTlsProfile.Id, request.CertProfileId);
        Assert.Equal(w.Signing.Id, request.SigningProfileId);

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        var page = File.ReadAllText(Path.Combine(dir!.FullName, "modularca.adminui", "src", "pages", "WebTlsManagement.tsx"));
        Assert.DoesNotContain("Web Server (ACME)", page);
        Assert.DoesNotContain("Web TLS (Internal)", page);
        Assert.Contains("no request profile applies", page);
    }

    [Fact]
    public async Task A_scheduled_renewal_writes_through_the_same_routine()
    {
        using var w = await WebTlsWorld.CreateAsync("ECDSA", 384);
        var earlierFile = File.ReadAllBytes(w.PfxPath);
        var serving = w.ServingSerial;
        var configBefore = Hash(w.ConfigYamlPath);

        await w.RenewalJob().RunAsync(CancellationToken.None);

        Assert.NotEqual(serving, w.ServingSerial);
        using var onDisk = w.OpenPfx(WebTlsWorld.FirstPassword);
        Assert.Equal(w.Provider.GetCertificate()!.Thumbprint, onDisk.Thumbprint);
        Assert.Equal(384, w.Provider.GetCertificate()!.GetECDsaPublicKey()!.KeySize);
        Assert.Equal(configBefore, Hash(w.ConfigYamlPath));
        Assert.Equal(["api-tls.pfx", "api-tls.pfx.bak", "config.yaml"], w.ConfigFiles());
        Assert.Equal(earlierFile, File.ReadAllBytes(w.PfxPath + ".bak"));
    }

    /// <summary>
    /// A scheduled renewal of an ML-DSA console certificate keeps its parameter set, and goes into
    /// service only where this server presents it in a test handshake. Where it cannot (as on the
    /// Windows host this was written on), the renewal fails, which the job logs and notifies, and
    /// the file and the certificate in service are as they were. A platform that cannot load an
    /// ML-DSA private key (Linux with an OpenSSL older than 3.5) can have no such certificate in
    /// service, so there is nothing to renew and the test ends there.
    /// </summary>
    [Fact]
    public async Task A_scheduled_renewal_keeps_an_ml_dsa_key_and_puts_it_in_service_only_where_it_can_be_presented()
    {
        WebTlsWorld world;
        try
        {
            world = await WebTlsWorld.CreateAsync("ML-DSA-65", 0);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return;
        }
        using var w = world;
        var earlierFile = File.ReadAllBytes(w.PfxPath);
        var serving = w.ServingSerial;

        await w.RenewalJob().RunAsync(CancellationToken.None);

        var renewal = w.World.Db.CertificateRequests.OrderByDescending(r => r.SubmittedAt).First();
        Assert.Equal("ML-DSA-65", renewal.KeyAlgorithm);
        if (w.ServingSerial == serving)
        {
            Assert.Equal(earlierFile, File.ReadAllBytes(w.PfxPath));
            Assert.Equal(["api-tls.pfx", "config.yaml"], w.ConfigFiles());
        }
        else
        {
            Assert.True(ModularCA.Core.Services.WebTlsCertificateFile.HasPostQuantumKey(w.Provider.GetCertificate()!));
            Assert.Equal(earlierFile, File.ReadAllBytes(w.PfxPath + ".bak"));
        }
    }
}
