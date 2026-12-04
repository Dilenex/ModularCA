using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// The compliance scan's sunset finding: a certificate that stays valid after the sunset date
/// the certificate policy sets for its algorithm. It is raised only while the policy is enforced
/// and has a rule that names the certificate; an instance with no sunset rule gets no such
/// finding and its health scores are as they were.
/// </summary>
public sealed class ComplianceSunsetFindingTests
{
    private static readonly TestCaMaterial Ca = TestCaMaterial.CreateCa("CN=Sunset Test CA");

    /// <summary>An RSA 2048 certificate signed with SHA-256 and RSA, valid until 2049, as a row.</summary>
    private static CertificateEntity Row(Org.BouncyCastle.X509.X509Certificate certificate) => new()
    {
        CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
        SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), RawCertificate = certificate.GetEncoded(),
        NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
        ExpiryWarningAt = certificate.NotAfter.ToUniversalTime(), ExpiryAlertAt = certificate.NotAfter.ToUniversalTime(),
        SubjectAlternativeNamesJson = "[\"DNS:host.example.test\"]", ExtendedKeyUsagesJson = "[]",
    };

    private static CertificateEntity RsaLeaf(int serial = 2) => Row(Ca.Issue(BigInteger.ValueOf(serial), $"CN=host{serial}.example.test"));

    private static ComplianceScanJob Job(ModularCADbContext db, SystemConfig config)
    {
        var sp = new ServiceCollection().BuildServiceProvider();
        return new ComplianceScanJob(sp, db, new RecordingAlertService(), config, NullLogger<ComplianceScanJob>.Instance,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test"));
    }

    private static IReadOnlyList<AlgorithmSunsetRule> Rules(params string[] rules) => AlgorithmSunsetRule.ParseAll(rules);

    [Theory]
    [InlineData("RSA:2035-01-01", "RSA")]
    [InlineData("rsa-2048:2035-01-01", "rsa-2048")]
    [InlineData("SHA256withRSA:2035-01-01", "SHA256withRSA")]
    [InlineData("sha-256WITHrsa:2035-01-01", "sha-256WITHrsa")]
    [InlineData("RSA:2020-01-01", "RSA")]
    public void A_certificate_valid_after_the_sunset_of_its_algorithm_is_found(string rule, string named)
    {
        using var db = InMemoryDbContextFactory.Create();
        var config = new SystemConfig();
        var leaf = RsaLeaf();

        var finding = Assert.Single(Job(db, config).AnalyzeCertificate(leaf, config.ComplianceScan, DateTime.UtcNow, [], sunsetRules: Rules(rule)),
            f => f.Type == ComplianceScanJob.OutlivesSunsetType);

        Assert.Equal("Warning", finding.Severity);
        Assert.Equal(leaf.CertificateId, finding.CertificateId);
        Assert.Equal($"Certificate is valid until 2049-01-01, after the sunset of {named} on {rule[^10..]} set by the certificate policy", finding.Description);
    }

    [Theory]
    [InlineData("RSA-4096:2035-01-01")]
    [InlineData("ECDSA:2035-01-01")]
    [InlineData("SHA1withRSA:2035-01-01")]
    [InlineData("ML-DSA-65:2035-01-01")]
    [InlineData("RSA:2049-01-01")]
    [InlineData("RSA:2060-01-01")]
    public void A_rule_that_does_not_name_it_or_that_it_does_not_outlive_finds_nothing(string rule)
    {
        using var db = InMemoryDbContextFactory.Create();
        var config = new SystemConfig();

        Assert.DoesNotContain(Job(db, config).AnalyzeCertificate(RsaLeaf(), config.ComplianceScan, DateTime.UtcNow, [], sunsetRules: Rules(rule)),
            f => f.Type == ComplianceScanJob.OutlivesSunsetType);
    }

    [Fact]
    public void The_earliest_rule_it_outlives_is_the_one_named_and_other_keys_are_named_by_their_own()
    {
        var rules = Rules("RSA:2040-01-01", "RSA-2048:2030-06-01", "ECDSA-P-384:2031-01-01", "Ed25519:2032-01-01",
            "ML-DSA-65:2033-01-01", "MLDSA65-ECDSA-P384-SHA512:2034-01-01");
        var notAfter = new DateTime(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        AlgorithmSunsetRule? Outlived(string algorithm, string size)
            => ComplianceScanJob.OutlivedSunset(Ca.Issue(BigInteger.Three, "CN=x.example.test", KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size).Public), notAfter, rules);

        Assert.Equal("RSA-2048", Outlived("RSA", "2048")!.Algorithm);
        Assert.Equal("ECDSA-P-384", Outlived("ECDSA", "P-384")!.Algorithm);
        Assert.Null(Outlived("ECDSA", "P-256"));
        Assert.Equal("Ed25519", Outlived("Ed25519", string.Empty)!.Algorithm);
        Assert.Equal("ML-DSA-65", Outlived("ML-DSA-65", string.Empty)!.Algorithm);
        Assert.Null(Outlived("ML-DSA-87", string.Empty));
        Assert.Equal("MLDSA65-ECDSA-P384-SHA512", Outlived("MLDSA65-ECDSA-P384-SHA512", string.Empty)!.Algorithm);
    }

    /// <summary>With no sunset rule the check is not made, and neither is it when the scan is given none because the policy is off.</summary>
    [Fact]
    public async Task Without_a_sunset_rule_or_with_the_policy_off_the_scan_raises_nothing_of_the_kind()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.Certificates.Add(RsaLeaf());
        db.SaveChanges();
        var config = new SystemConfig();

        await Job(db, config).RunAsync(CancellationToken.None);
        Assert.DoesNotContain(db.CertComplianceFindings, f => f.Type == ComplianceScanJob.OutlivesSunsetType);

        config.CertPolicy.Enabled = false;
        config.CertPolicy.AlgorithmSunsetRules = ["RSA:2035-01-01"];
        await Job(db, config).RunAsync(CancellationToken.None);
        Assert.DoesNotContain(db.CertComplianceFindings, f => f.Type == ComplianceScanJob.OutlivesSunsetType);
    }

    [Fact]
    public async Task The_scan_raises_it_once_follows_the_rule_when_it_moves_and_resolves_it_when_no_rule_covers_the_certificate()
    {
        using var db = InMemoryDbContextFactory.Create();
        var leaf = RsaLeaf();
        var other = RsaLeaf(serial: 5);
        db.Certificates.AddRange(leaf, other);
        db.SaveChanges();
        var config = new SystemConfig();
        config.CertPolicy.AlgorithmSunsetRules = ["RSA-2048:2035-01-01"];
        List<CertComplianceFindingEntity> Sunset() => db.CertComplianceFindings.AsNoTracking()
            .Where(f => f.Type == ComplianceScanJob.OutlivesSunsetType).OrderBy(f => f.DetectedAt).ToList();

        await Job(db, config).RunAsync(CancellationToken.None);
        Assert.Equal(new[] { leaf.CertificateId, other.CertificateId }.Order(), Sunset().Select(f => f.CertificateId).Order());
        Assert.All(Sunset(), f => Assert.False(f.IsResolved));
        Assert.All(Sunset(), f => Assert.Contains("on 2035-01-01", f.Description));

        // A second scan reports nothing twice.
        await Job(db, config).RunAsync(CancellationToken.None);
        Assert.Equal(2, Sunset().Count);

        // The date moves: the same findings, saying the new date.
        config.CertPolicy.AlgorithmSunsetRules = ["RSA-2048:2030-01-01"];
        await Job(db, config).RunAsync(CancellationToken.None);
        Assert.Equal(2, Sunset().Count);
        Assert.All(Sunset(), f => Assert.Contains("on 2030-01-01", f.Description));
        Assert.All(Sunset(), f => Assert.False(f.IsResolved));

        // The health score takes the finding as it takes any other: five points.
        var score = await new CertHealthScoreService(db, NullLogger<CertHealthScoreService>.Instance, config).CalculateScoreAsync(leaf.CertificateId);
        var factor = Assert.Single(score.Factors, f => f.Name == $"Vulnerability:{ComplianceScanJob.OutlivesSunsetType}");
        Assert.Equal(5, factor.Points);

        // The rule is removed: nothing covers the certificates, and the findings are resolved without anyone's hand.
        config.CertPolicy.AlgorithmSunsetRules = [];
        await Job(db, config).RunAsync(CancellationToken.None);
        Assert.Equal(2, Sunset().Count);
        Assert.All(Sunset(), f => Assert.True(f.IsResolved));
        Assert.All(Sunset(), f => Assert.NotNull(f.ResolvedAt));

        // And raised again, as new findings, when a rule names them once more.
        config.CertPolicy.AlgorithmSunsetRules = ["RSA:2040-01-01"];
        await Job(db, config).RunAsync(CancellationToken.None);
        Assert.Equal(2, Sunset().Count(f => !f.IsResolved));
        Assert.Equal(4, Sunset().Count);
    }
}
