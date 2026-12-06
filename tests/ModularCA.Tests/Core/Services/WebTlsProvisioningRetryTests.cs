using ModularCA.Core.Services;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Api;
using ModularCA.Tests.PostQuantum.Kem;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The Web TLS certificate at a first start whose signer does not listen yet, as on a split
/// install whose node starts first (a hub run kept its 7-day setup certificate this way, until
/// someone restarted the node). A failure because the signer is unreachable or locked is tried
/// again once the signer's health answers, with the same request, so it yields one certificate,
/// hot-swapped into service without a restart. Any other failure is logged once with the restart
/// advice and not tried again. Each test writes under a temporary directory.
/// </summary>
public sealed class WebTlsProvisioningRetryTests
{
    /// <summary>A pending first start: the setup certificate is in service and the Web TLS certificate is to be issued.</summary>
    private static async Task<WebTlsWorld> PendingAsync()
    {
        var w = await WebTlsWorld.CreateAsync();
        w.Config.Https.Mode = "Pending";
        return w;
    }

    private static WebTlsProvisioningService Fast(WebTlsProvisioningService service)
    {
        service.RetryFirstDelay = TimeSpan.FromMilliseconds(10);
        service.RetryMaxDelay = TimeSpan.FromMilliseconds(40);
        return service;
    }

    [Fact]
    public async Task A_signer_that_answers_later_gets_the_certificate_issued_once_without_a_restart()
    {
        using var w = await PendingAsync();
        var signer = new SettingsTestSigner { Unreachable = true };
        var issuance = new FlakyIssuance(w.World.Issuance) { Refusal = () => signer.Unreachable ? Unreachable() : null };
        var logger = new MlKemChallengeTests.CapturingLogger<WebTlsProvisioningService>();
        var service = Fast(w.Provisioning(issuance, signer, logger));
        var setupSerial = w.ServingSerial;
        var requestsBefore = w.World.Db.CertificateRequests.Count();
        var certificatesBefore = w.World.Db.Certificates.Count();

        await service.StartAsync(CancellationToken.None);

        Assert.NotNull(service.Retrying);
        Assert.Equal("Pending", w.Config.Https.Mode);
        Assert.Equal(setupSerial, w.ServingSerial);
        Assert.Contains("will be tried again once the signer answers", logger.Text);
        Assert.DoesNotContain("restart the application", logger.Text);
        await Task.Delay(200);
        Assert.False(service.Retrying!.IsCompleted, "the wait must go on while the signer does not answer");
        Assert.Equal(1, issuance.Calls);

        signer.Unreachable = false;
        await service.Retrying.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(2, issuance.Calls);
        Assert.Equal(1, issuance.Issued);
        Assert.Equal("SelfIssued", w.Config.Https.Mode);
        // Hot-swapped: what the console serves, and what the health check reads, is the new certificate.
        Assert.NotEqual(setupSerial, w.ServingSerial);
        Assert.Equal(w.Provider.GetCertificate()!.Thumbprint, w.OpenPfx(w.Config.Https.CertificatePassword).Thumbprint);
        // One request for both tries, and one certificate.
        Assert.Equal(requestsBefore + 1, w.World.Db.CertificateRequests.Count());
        Assert.Equal(certificatesBefore + 1, w.World.Db.Certificates.Count());
        Assert.Single(w.Audit.Entries, e => e.Action == AuditActionType.TlsCertificateRenewed);
        Assert.False(WebTlsProvisioningService.NeedsProvisioning(w.Config.Https, w.Base));
    }

    [Fact]
    public async Task A_refusal_that_is_not_about_the_signer_is_logged_once_and_not_tried_again()
    {
        using var w = await PendingAsync();
        var signer = new SettingsTestSigner();
        var issuance = new FlakyIssuance(w.World.Issuance)
        {
            Refusal = () => new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted, "This kind of key never serves this purpose."),
        };
        var logger = new MlKemChallengeTests.CapturingLogger<WebTlsProvisioningService>();
        var service = Fast(w.Provisioning(issuance, signer, logger));
        var setupSerial = w.ServingSerial;

        await service.StartAsync(CancellationToken.None);
        await Task.Delay(200);

        Assert.Null(service.Retrying);
        Assert.Equal(1, issuance.Calls);
        Assert.Equal(0, issuance.Issued);
        Assert.Equal("Pending", w.Config.Https.Mode);
        Assert.Equal(setupSerial, w.ServingSerial);
        Assert.Equal(1, logger.Text.Split("Fix the issue and restart the application").Length - 1);
        Assert.DoesNotContain("tried again", logger.Text);
    }

    [Fact]
    public async Task A_missing_ca_key_with_the_signer_unlocked_is_not_tried_again()
    {
        using var w = await PendingAsync();
        var issuance = new FlakyIssuance(w.World.Issuance)
        {
            Refusal = () => new ConfigurationValidationException("Private key not found for CA: CN=Web TLS Root", ErrorCodes.IssuingCaKeyUnavailable),
        };
        var service = Fast(w.Provisioning(issuance, new SettingsTestSigner()));

        await service.StartAsync(CancellationToken.None);
        await Task.Delay(100);

        Assert.Null(service.Retrying);
        Assert.Equal(1, issuance.Calls);
    }

    [Fact]
    public async Task A_missing_ca_key_reported_while_the_signer_is_down_counts_as_the_signer_and_waits()
    {
        using var w = await PendingAsync();
        var service = w.Provisioning(signer: new SettingsTestSigner { Unreachable = true });
        var keyUnavailable = new ConfigurationValidationException("Private key not found for CA", ErrorCodes.IssuingCaKeyUnavailable);

        Assert.True(await service.IsSignerAvailabilityFailureAsync(keyUnavailable, CancellationToken.None));
        Assert.True(await service.IsSignerAvailabilityFailureAsync(new InvalidOperationException("wrapped", Unreachable()), CancellationToken.None));
        Assert.True(await service.IsSignerAvailabilityFailureAsync(new SigningRefusedException(SigningRefusalReason.SignerLocked, "locked"), CancellationToken.None));
        Assert.False(await service.IsSignerAvailabilityFailureAsync(new InvalidOperationException("No signing profile"), CancellationToken.None));
        Assert.False(await w.Provisioning(signer: new SettingsTestSigner()).IsSignerAvailabilityFailureAsync(keyUnavailable, CancellationToken.None));
    }

    [Fact]
    public async Task The_wait_ends_without_issuing_when_a_certificate_was_put_in_place_meanwhile()
    {
        using var w = await PendingAsync();
        var signer = new SettingsTestSigner { Unreachable = true };
        var issuance = new FlakyIssuance(w.World.Issuance) { Refusal = () => signer.Unreachable ? Unreachable() : null };
        var service = Fast(w.Provisioning(issuance, signer));

        await service.StartAsync(CancellationToken.None);
        Assert.NotNull(service.Retrying);
        // An administrator reissued it from the console: the file is there and the mode says so.
        w.Config.Https.Mode = "SelfIssued";
        signer.Unreachable = false;
        await service.Retrying!.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(1, issuance.Calls);
        Assert.Equal(0, issuance.Issued);
    }

    [Fact]
    public async Task Stopping_the_host_ends_the_wait()
    {
        using var w = await PendingAsync();
        var signer = new SettingsTestSigner { Unreachable = true };
        var issuance = new FlakyIssuance(w.World.Issuance) { Refusal = () => signer.Unreachable ? Unreachable() : null };
        var service = Fast(w.Provisioning(issuance, signer));

        await service.StartAsync(CancellationToken.None);
        await service.StopAsync(CancellationToken.None);

        Assert.True(service.Retrying!.IsCompleted);
        Assert.Equal(1, issuance.Calls);
    }

    private static SigningRefusedException Unreachable()
        => new(SigningRefusalReason.SignerUnavailable, "The signer at https://127.0.0.1:8446/ is unreachable (Unavailable): Connection refused");

    /// <summary>
    /// The world's issuance behind a refusal a test switches: while <see cref="Refusal"/> returns
    /// an exception, each Web TLS issuance throws it; otherwise it issues. Counts both.
    /// </summary>
    private sealed class FlakyIssuance(ICertificateIssuanceService inner) : ICertificateIssuanceService
    {
        private int _calls;
        private int _issued;

        public Func<Exception?> Refusal { get; init; } = () => null;
        public int Calls => Volatile.Read(ref _calls);
        public int Issued => Volatile.Read(ref _issued);

        public async Task<IssuanceResult> IssueWebTlsCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            if (Refusal() is { } refusal)
                throw refusal;
            var result = await inner.IssueWebTlsCertificateAsync(csrId, notBefore, notAfter, cancellationToken);
            Interlocked.Increment(ref _issued);
            return result;
        }

        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            X509Certificate caCert, KeyRef caKey, SigningContext caSigningContext, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<IssuanceResult> IssueCaCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<IssuanceResult> ReissueCertificateAsync(Guid? certId, string? certSN, Guid? csrId, DateTime? notBefore, DateTime? notAfter,
            string? newSubjectDn = null, List<string>? newSans = null, ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten)
            => throw new NotSupportedException();
    }
}
