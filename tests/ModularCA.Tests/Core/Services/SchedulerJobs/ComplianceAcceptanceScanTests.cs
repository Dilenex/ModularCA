using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// The compliance scan and accepted findings: an accepted finding holds over later scans with no
/// alert, comes back open (with its alert, when critical) once its end date passes, and is closed
/// with every other finding when the problem is gone. The scan closes each finding of a type it
/// judged and did not find again; a certificate whose analysis threw closes nothing, and a check
/// that could not read the certificate judges nothing.
/// </summary>
public sealed class ComplianceAcceptanceScanTests
{
    private static readonly TestCaMaterial Ca = TestCaMaterial.CreateCa("CN=Acceptance Test CA");

    /// <summary>An RSA 2048 leaf signed with SHA-256 and RSA, valid until 2049, as a row with a SAN and no usages.</summary>
    private static CertificateEntity Leaf(int serial = 2)
    {
        var certificate = Ca.Issue(BigInteger.ValueOf(serial), $"CN=host{serial}.example.test");
        return new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), RawCertificate = certificate.GetEncoded(),
            NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
            ExpiryWarningAt = certificate.NotAfter.ToUniversalTime(), ExpiryAlertAt = certificate.NotAfter.ToUniversalTime(),
            SubjectAlternativeNamesJson = $"[\"DNS:host{serial}.example.test\"]", ExtendedKeyUsagesJson = "[]",
        };
    }

    /// <summary>A scan configuration under which <see cref="Leaf"/> has no finding at all.</summary>
    private static SystemConfig Quiet()
    {
        var config = new SystemConfig();
        config.ComplianceScan.WarnOverValidityDays = 100_000;
        return config;
    }

    private static ComplianceScanJob Job(ModularCADbContext db, SystemConfig config, RecordingAlertService alerts)
    {
        var sp = new ServiceCollection().BuildServiceProvider();
        return new ComplianceScanJob(sp, db, alerts, config, NullLogger<ComplianceScanJob>.Instance,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test"));
    }

    private static List<CertComplianceFindingEntity> Findings(ModularCADbContext db, string type)
        => db.CertComplianceFindings.AsNoTracking().Where(f => f.Type == type).ToList();

    private static void Accept(ModularCADbContext db, Guid findingId, DateTime? until)
    {
        var finding = db.CertComplianceFindings.Single(f => f.Id == findingId);
        finding.AcceptedAt = DateTime.UtcNow.AddDays(-1);
        finding.AcceptedByUserId = Guid.NewGuid();
        finding.AcceptedByUsername = "operator";
        finding.AcceptReason = "Replacement planned";
        finding.AcceptedUntil = until;
        db.SaveChanges();
    }

    [Fact]
    public async Task An_accepted_finding_holds_over_a_second_scan_and_raises_no_alert()
    {
        using var db = InMemoryDbContextFactory.Create();
        var leaf = Leaf();
        db.Certificates.Add(leaf);
        db.SaveChanges();
        var config = Quiet();
        config.ComplianceScan.MinRsaKeySize = 4096;

        var first = new RecordingAlertService();
        await Job(db, config, first).RunAsync(CancellationToken.None);
        var weak = Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType));
        Assert.Single(first.Raised);

        Accept(db, weak.Id, until: null);
        var second = new RecordingAlertService();
        await Job(db, config, second).RunAsync(CancellationToken.None);
        await Job(db, config, second).RunAsync(CancellationToken.None);

        var held = Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType));
        Assert.Equal(weak.Id, held.Id);
        Assert.False(held.IsResolved);
        Assert.NotNull(held.AcceptedAt);
        Assert.Equal("Replacement planned", held.AcceptReason);
        Assert.Empty(second.Raised);
    }

    [Fact]
    public async Task Once_the_end_date_passes_the_scan_opens_it_again_and_alerts_again()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.Certificates.Add(Leaf());
        db.SaveChanges();
        var config = Quiet();
        config.ComplianceScan.MinRsaKeySize = 4096;
        await Job(db, config, new RecordingAlertService()).RunAsync(CancellationToken.None);
        var weak = Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType));

        // Still ahead: nothing happens.
        Accept(db, weak.Id, until: DateTime.UtcNow.AddDays(3));
        var ahead = new RecordingAlertService();
        await Job(db, config, ahead).RunAsync(CancellationToken.None);
        Assert.NotNull(Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType)).AcceptedAt);
        Assert.Empty(ahead.Raised);

        // Passed: open again, the same row, with the alert of a critical finding.
        Accept(db, weak.Id, until: DateTime.UtcNow.AddMinutes(-1));
        var lapsed = new RecordingAlertService();
        await Job(db, config, lapsed).RunAsync(CancellationToken.None);
        var open = Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType));
        Assert.Equal(weak.Id, open.Id);
        Assert.False(open.IsResolved);
        Assert.Null(open.AcceptedAt);
        Assert.Null(open.AcceptedByUsername);
        Assert.Null(open.AcceptReason);
        Assert.Null(open.AcceptedUntil);
        var alert = Assert.Single(lapsed.Raised);
        Assert.Equal($"CertVulnerability_{ComplianceScanJob.WeakKeyType}", alert.EventType);
        Assert.Equal(AlertSeverity.Critical, alert.Severity);

        // And no more alerts after that: it is an open finding already reported.
        var later = new RecordingAlertService();
        await Job(db, config, later).RunAsync(CancellationToken.None);
        Assert.Empty(later.Raised);
    }

    [Fact]
    public async Task A_lapsed_acceptance_whose_problem_is_gone_is_closed_without_an_alert()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.Certificates.Add(Leaf());
        db.SaveChanges();
        var config = Quiet();
        config.ComplianceScan.MinRsaKeySize = 4096;
        await Job(db, config, new RecordingAlertService()).RunAsync(CancellationToken.None);
        var weak = Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType));
        Accept(db, weak.Id, until: DateTime.UtcNow.AddMinutes(-1));

        config.ComplianceScan.MinRsaKeySize = 2048;
        var alerts = new RecordingAlertService();
        await Job(db, config, alerts).RunAsync(CancellationToken.None);

        Assert.True(Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType)).IsResolved);
        Assert.Empty(alerts.Raised);
    }

    /// <summary>The change that fixes the problem a finding type reports, made between two scans.</summary>
    public static TheoryData<string> JudgedTypes() => new()
    {
        ComplianceScanJob.WeakKeyType,
        ComplianceScanJob.DeprecatedAlgorithmType,
        ComplianceScanJob.OverLongValidityType,
        ComplianceScanJob.MissingSansType,
        ComplianceScanJob.ExpiringWithoutRenewalType,
        ComplianceScanJob.WildcardType,
        ComplianceScanJob.OutlivesSunsetType,
    };

    [Theory]
    [MemberData(nameof(JudgedTypes))]
    public async Task A_fixed_problem_closes_its_finding_open_or_accepted(string type)
    {
        foreach (var accepted in new[] { false, true })
        {
            using var db = InMemoryDbContextFactory.Create();
            var leaf = Leaf();
            var config = Quiet();
            switch (type)
            {
                case ComplianceScanJob.WeakKeyType: config.ComplianceScan.MinRsaKeySize = 4096; break;
                case ComplianceScanJob.DeprecatedAlgorithmType: config.ComplianceScan.DeprecatedAlgorithms = ["SHA256withRSA"]; break;
                case ComplianceScanJob.OverLongValidityType: config.ComplianceScan.WarnOverValidityDays = 365; break;
                case ComplianceScanJob.MissingSansType:
                    leaf.ExtendedKeyUsagesJson = "[\"1.3.6.1.5.5.7.3.1\"]";
                    leaf.SubjectAlternativeNamesJson = "[]";
                    break;
                case ComplianceScanJob.ExpiringWithoutRenewalType: leaf.ExpiryWarningAt = DateTime.UtcNow.AddDays(-1); break;
                case ComplianceScanJob.WildcardType: leaf.SubjectAlternativeNamesJson = "[\"DNS:*.example.test\"]"; break;
                case ComplianceScanJob.OutlivesSunsetType: config.CertPolicy.AlgorithmSunsetRules = ["RSA:2035-01-01"]; break;
            }
            db.Certificates.Add(leaf);
            db.SaveChanges();

            await Job(db, config, new RecordingAlertService()).RunAsync(CancellationToken.None);
            var finding = Assert.Single(Findings(db, type));
            Assert.False(finding.IsResolved);
            if (accepted)
                Accept(db, finding.Id, until: null);

            // The fix.
            var row = db.Certificates.Single(c => c.CertificateId == leaf.CertificateId);
            switch (type)
            {
                case ComplianceScanJob.WeakKeyType: config.ComplianceScan.MinRsaKeySize = 2048; break;
                case ComplianceScanJob.DeprecatedAlgorithmType: config.ComplianceScan.DeprecatedAlgorithms = ["SHA1WithRSA"]; break;
                case ComplianceScanJob.OverLongValidityType: config.ComplianceScan.WarnOverValidityDays = 100_000; break;
                case ComplianceScanJob.MissingSansType: row.SubjectAlternativeNamesJson = "[\"DNS:host2.example.test\"]"; break;
                case ComplianceScanJob.ExpiringWithoutRenewalType:
                    db.CertificateRequests.Add(new CertRequestEntity
                    {
                        Subject = row.SubjectDN, SubjectAlternativeNames = "[]", CSR = "-", Status = "Pending", RenewalOfCertificateId = row.CertificateId,
                    });
                    break;
                case ComplianceScanJob.WildcardType: row.SubjectAlternativeNamesJson = "[\"DNS:host2.example.test\"]"; break;
                case ComplianceScanJob.OutlivesSunsetType: config.CertPolicy.AlgorithmSunsetRules = []; break;
            }
            db.SaveChanges();

            var alerts = new RecordingAlertService();
            await Job(db, config, alerts).RunAsync(CancellationToken.None);
            var closed = Assert.Single(Findings(db, type));
            Assert.True(closed.IsResolved, $"{type} (accepted: {accepted})");
            Assert.NotNull(closed.ResolvedAt);
            // An accepted row keeps the record of its acceptance as history.
            Assert.Equal(accepted, closed.AcceptReason != null);
            Assert.Empty(alerts.Raised);
        }
    }

    /// <summary>
    /// A certificate whose stored key does not decode: BouncyCastle reads the certificate, and the
    /// key check then throws when it asks for the key.
    /// </summary>
    private static byte[] CertificateWithAnUndecodableKey()
    {
        var signature = new AlgorithmIdentifier(PkcsObjectIdentifiers.Sha256WithRsaEncryption, DerNull.Instance);
        var tbs = new V3TbsCertificateGenerator();
        tbs.SetSerialNumber(DerInteger.ValueOf(77));
        tbs.SetIssuer(new X509Name("CN=Acceptance Test CA"));
        tbs.SetSubject(new X509Name("CN=broken.example.test"));
        tbs.SetStartDate(new Time(DateTime.UtcNow.AddDays(-1)));
        tbs.SetEndDate(new Time(DateTime.UtcNow.AddYears(1)));
        tbs.SetSignature(signature);
        tbs.SetSubjectPublicKeyInfo(new SubjectPublicKeyInfo(new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance), new byte[] { 1, 2, 3 }));
        return new X509CertificateStructure(tbs.GenerateTbsCertificate(), signature, new DerBitString(new byte[] { 0 })).GetEncoded();
    }

    private static CertComplianceFindingEntity OpenFinding(Guid certificateId, string type, string severity) => new()
    {
        CertificateId = certificateId, Type = type, Severity = severity, Description = "from an earlier scan",
    };

    [Fact]
    public async Task A_certificate_whose_analysis_threw_closes_nothing()
    {
        using var db = InMemoryDbContextFactory.Create();
        var broken = Leaf();
        broken.RawCertificate = CertificateWithAnUndecodableKey();
        db.Certificates.Add(broken);
        db.CertComplianceFindings.AddRange(
            OpenFinding(broken.CertificateId, ComplianceScanJob.WeakKeyType, AlertSeverity.Critical),
            OpenFinding(broken.CertificateId, ComplianceScanJob.WildcardType, AlertSeverity.Info));
        db.SaveChanges();

        Assert.ThrowsAny<Exception>(() => Job(db, Quiet(), new RecordingAlertService())
            .AnalyzeCertificate(broken, Quiet().ComplianceScan, DateTime.UtcNow, []));

        await Job(db, Quiet(), new RecordingAlertService()).RunAsync(CancellationToken.None);

        Assert.All(db.CertComplianceFindings.AsNoTracking().ToList(), f => Assert.False(f.IsResolved));
    }

    [Fact]
    public async Task A_check_that_cannot_read_the_certificate_judges_nothing_while_the_others_still_close()
    {
        using var db = InMemoryDbContextFactory.Create();
        var unreadable = Leaf();
        unreadable.RawCertificate = [1, 2, 3];
        db.Certificates.Add(unreadable);
        db.CertComplianceFindings.AddRange(
            OpenFinding(unreadable.CertificateId, ComplianceScanJob.WeakKeyType, AlertSeverity.Critical),
            OpenFinding(unreadable.CertificateId, ComplianceScanJob.WildcardType, AlertSeverity.Info),
            // A type this version does not judge stays as it is.
            OpenFinding(unreadable.CertificateId, "RetiredCheck", AlertSeverity.Warning));
        db.SaveChanges();

        await Job(db, Quiet(), new RecordingAlertService()).RunAsync(CancellationToken.None);

        Assert.False(Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType)).IsResolved);
        Assert.True(Assert.Single(Findings(db, ComplianceScanJob.WildcardType)).IsResolved);
        Assert.False(Assert.Single(Findings(db, "RetiredCheck")).IsResolved);
    }

    [Fact]
    public async Task The_findings_of_a_certificate_no_longer_active_are_closed_accepted_or_not()
    {
        using var db = InMemoryDbContextFactory.Create();
        var leaf = Leaf();
        leaf.Revoked = true;
        db.Certificates.Add(leaf);
        var accepted = OpenFinding(leaf.CertificateId, ComplianceScanJob.WeakKeyType, AlertSeverity.Critical);
        accepted.AcceptedAt = DateTime.UtcNow;
        accepted.AcceptReason = "Lab only";
        db.CertComplianceFindings.AddRange(accepted, OpenFinding(leaf.CertificateId, "RetiredCheck", AlertSeverity.Warning));
        db.SaveChanges();

        await Job(db, Quiet(), new RecordingAlertService()).RunAsync(CancellationToken.None);

        Assert.All(db.CertComplianceFindings.AsNoTracking().ToList(), f => Assert.True(f.IsResolved));
    }

    [Fact]
    public async Task The_health_score_still_counts_an_accepted_finding()
    {
        using var db = InMemoryDbContextFactory.Create();
        var leaf = Leaf();
        db.Certificates.Add(leaf);
        db.SaveChanges();
        var config = Quiet();
        config.ComplianceScan.MinRsaKeySize = 4096;
        await Job(db, config, new RecordingAlertService()).RunAsync(CancellationToken.None);
        var scorer = new CertHealthScoreService(db, NullLogger<CertHealthScoreService>.Instance, config);
        var before = await scorer.CalculateScoreAsync(leaf.CertificateId);

        Accept(db, Assert.Single(Findings(db, ComplianceScanJob.WeakKeyType)).Id, until: null);
        var after = await scorer.CalculateScoreAsync(leaf.CertificateId);

        Assert.Contains(after.Factors, f => f.Name == $"Vulnerability:{ComplianceScanJob.WeakKeyType}");
        Assert.Equal(before.Score, after.Score);
    }
}
