using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Settings;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The health score's public TLS validity factor (<c>OverLongValidityPublicTls</c>: a TLS server
/// certificate valid for more than 398 days) is opt-in. Off, which is the default, it is neither
/// listed nor deducted; on, it costs 15 points as before. The setting is
/// <c>ComplianceScan.ScorePublicTlsValidity</c>, kept in the database and applied live.
/// </summary>
public sealed class CertHealthPublicTlsFactorTests
{
    private const string Factor = "OverLongValidityPublicTls";
    private const string TlsServer = "[\"1.3.6.1.5.5.7.3.1\"]";
    private const string TlsClient = "[\"1.3.6.1.5.5.7.3.2\"]";

    /// <summary>A named certificate of <paramref name="days"/> days with nothing else for the score to find.</summary>
    private static CertificateEntity Cert(int days, string ekus = TlsServer)
    {
        var notBefore = DateTime.UtcNow.AddDays(-10);
        return new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N"),
            SubjectDN = "CN=host.example.test", Issuer = "CN=ca",
            NotBefore = notBefore, NotAfter = notBefore.AddDays(days),
            // No expiry warning yet, so only the validity factors can speak.
            ExpiryWarningAt = notBefore.AddDays(days), ExpiryAlertAt = notBefore.AddDays(days),
            ExtendedKeyUsagesJson = ekus, SubjectAlternativeNamesJson = "[\"host.example.test\"]",
        };
    }

    private static async Task<CertHealthScore> ScoreAsync(SystemConfig config, CertificateEntity cert)
    {
        using var db = InMemoryDbContextFactory.Create();
        db.Certificates.Add(cert);
        db.SaveChanges();
        var service = new CertHealthScoreService(db, NullLogger<CertHealthScoreService>.Instance, config);
        var single = await service.CalculateScoreAsync(cert.CertificateId);
        // The bulk path, which the inventory summary and the compliance report use, answers the same.
        var bulk = Assert.Single(await service.CalculateBulkScoresAsync([cert.CertificateId]));
        Assert.Equal(single.Score, bulk.Score);
        Assert.Equal(single.Factors.Select(f => f.Name), bulk.Factors.Select(f => f.Name));
        return single;
    }

    /// <summary>The credit for a post-quantum key offsets deductions and never lifts a score above 100.</summary>
    [Fact]
    public async Task A_post_quantum_key_does_not_score_above_100()
    {
        var cert = Cert(90);
        var key = new PqcKeyGenerationService().GenerateKeyPair("ML-DSA-65");
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.One);
        generator.SetIssuerDN(new X509Name(cert.SubjectDN));
        generator.SetSubjectDN(new X509Name(cert.SubjectDN));
        generator.SetNotBefore(cert.NotBefore);
        generator.SetNotAfter(cert.NotAfter);
        generator.SetPublicKey(key.Public);
        cert.RawCertificate = generator.Generate(new Asn1SignatureFactory("ML-DSA-65", key.Private)).GetEncoded();

        var score = await ScoreAsync(new SystemConfig(), cert);

        Assert.Equal("PqcKey", Assert.Single(score.Factors).Name);
        Assert.Equal(100, score.Score);
    }

    [Fact]
    public void The_factor_is_off_by_default()
        => Assert.False(new SystemConfig().ComplianceScan.ScorePublicTlsValidity);

    [Fact]
    public void The_setting_is_kept_in_the_database_and_applies_live()
    {
        var definition = SettingsCatalog.Find("ComplianceScan_ScorePublicTlsValidity");

        Assert.NotNull(definition);
        Assert.Equal(SettingClass.InstanceWide, definition!.Class);
        Assert.Equal(SettingReload.Live, definition.Reload);
    }

    [Fact]
    public async Task By_default_a_two_year_TLS_certificate_scores_full_marks_with_no_factor()
    {
        var score = await ScoreAsync(new SystemConfig(), Cert(730));

        Assert.Empty(score.Factors);
        Assert.Equal(100, score.Score);
        Assert.Equal("A", score.Grade);
    }

    [Fact]
    public async Task Switched_off_it_neither_lists_nor_deducts_the_factor()
    {
        var config = new SystemConfig();
        config.ComplianceScan.ScorePublicTlsValidity = false;

        var score = await ScoreAsync(config, Cert(730));

        Assert.DoesNotContain(score.Factors, f => f.Name == Factor);
        Assert.Equal(100, score.Score);
    }

    [Fact]
    public async Task Switched_on_it_deducts_15_points_from_a_TLS_certificate_over_398_days()
    {
        var config = new SystemConfig();
        config.ComplianceScan.ScorePublicTlsValidity = true;

        var score = await ScoreAsync(config, Cert(730));

        var factor = Assert.Single(score.Factors);
        Assert.Equal(Factor, factor.Name);
        Assert.Equal(15, factor.Points);
        Assert.Equal(85, score.Score);
        Assert.Equal("B", score.Grade);
    }

    [Fact]
    public async Task Switched_on_it_still_leaves_a_short_or_a_non_TLS_certificate_alone()
    {
        var config = new SystemConfig();
        config.ComplianceScan.ScorePublicTlsValidity = true;

        Assert.Empty((await ScoreAsync(config, Cert(398))).Factors);
        Assert.Empty((await ScoreAsync(config, Cert(730, TlsClient))).Factors);
    }

    /// <summary>The instance's own threshold is not part of the opt-in: it is judged either way.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_configured_validity_threshold_is_judged_whatever_the_setting(bool scorePublicTls)
    {
        var config = new SystemConfig();
        config.ComplianceScan.ScorePublicTlsValidity = scorePublicTls;

        var score = await ScoreAsync(config, Cert(config.ComplianceScan.WarnOverValidityDays + 1));

        Assert.Equal("OverLongValidity", Assert.Single(score.Factors).Name);
        Assert.Equal(75, score.Score);
    }

    /// <summary>The service reads the setting at each evaluation, so a saved change needs no restart.</summary>
    [Fact]
    public async Task A_change_to_the_setting_applies_to_the_next_score()
    {
        using var db = InMemoryDbContextFactory.Create();
        var cert = Cert(730);
        db.Certificates.Add(cert);
        db.SaveChanges();
        var config = new SystemConfig();
        var service = new CertHealthScoreService(db, NullLogger<CertHealthScoreService>.Instance, config);

        Assert.Equal(100, (await service.CalculateScoreAsync(cert.CertificateId)).Score);
        config.ComplianceScan.ScorePublicTlsValidity = true;
        Assert.Equal(85, (await service.CalculateScoreAsync(cert.CertificateId)).Score);
        config.ComplianceScan.ScorePublicTlsValidity = false;
        Assert.Equal(100, (await service.CalculateScoreAsync(cert.CertificateId)).Score);
    }

    // ── The settings endpoint ───────────────────────────────────────────────────────────────

    private sealed class CurrentUserStub : ICurrentUserService
    {
        public Guid? UserId { get; } = Guid.NewGuid();
        public UserEntity? User => new() { Id = UserId!.Value, Username = "sysadmin" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>
    /// PUT /config/compliance-scan with the body the console sends, and
    /// <paramref name="scorePublicTls"/> as given: null is a body without the field.
    /// </summary>
    private static async Task<IActionResult> PutComplianceScanAsync(SystemConfig config, bool? scorePublicTls)
    {
        const string ns = "ModularCA.API.Controllers.v1.Admin.";
        var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed(ns + "AdminConfigController"),
            config, null, new RecordingAuditService(), new CurrentUserStub(),
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
            new RecordingAlertService(), null, null, null, null, null)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = ModularCA.Tests.TestUtils.SettingsSaving.Writable(config) } };
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(ns + "ComplianceScanUpdateRequest"))!;
        body.GetType().GetProperty("Enabled")!.SetValue(body, true);
        body.GetType().GetProperty("ScorePublicTlsValidity")!.SetValue(body, scorePublicTls);
        return await (Task<IActionResult>)controller.GetType().GetMethod("UpdateComplianceScan")!.Invoke(controller, [body])!;
    }

    /// <summary>The value reaches the live configuration; saving it (config.yaml or the store) is not exercised here, as in <c>CaCryptoperiodTests</c>.</summary>
    [Fact]
    public async Task The_endpoint_switches_it_on_and_off_and_a_body_without_it_keeps_it()
    {
        var config = new SystemConfig();

        await PutComplianceScanAsync(config, null);
        Assert.False(config.ComplianceScan.ScorePublicTlsValidity);

        await PutComplianceScanAsync(config, true);
        Assert.True(config.ComplianceScan.ScorePublicTlsValidity);

        // A client written before the setting existed sends no such field: nothing changes.
        await PutComplianceScanAsync(config, null);
        Assert.True(config.ComplianceScan.ScorePublicTlsValidity);

        await PutComplianceScanAsync(config, false);
        Assert.False(config.ComplianceScan.ScorePublicTlsValidity);
    }
}
