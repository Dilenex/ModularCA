using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// One definition for the certificate counts of the reporting pages: Total, Active, Expired and
/// Revoked count end-entity certificates, each in exactly one state (revoked, else expired, else
/// active). CA certificates are counted apart. The compliance report follows it, keeps CA
/// certificates in its rows and export, names a parameter-set algorithm without a size, and the
/// health summary leaves revoked certificates ungraded.
/// </summary>
public sealed class CertificateCountDefinitionTests
{
    private static readonly SecureRandom Random = new();

    private static AsymmetricCipherKeyPair MlDsa65()
    {
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(Random, MLDsaParameters.ml_dsa_65));
        return generator.GenerateKeyPair();
    }

    private static CertificateEntity Row(X509Certificate certificate, bool isCa, Guid? issuerId, bool revoked = false, DateTime? notAfter = null)
    {
        var row = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(),
            Issuer = certificate.IssuerDN.ToString(),
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
            RawCertificate = certificate.GetEncoded(),
            NotBefore = DateTime.UtcNow.AddDays(-10),
            NotAfter = notAfter ?? DateTime.UtcNow.AddYears(2),
            IsCA = isCa,
            IssuerCertificateId = issuerId,
            Revoked = revoked,
            RevocationDate = revoked ? DateTime.UtcNow.AddDays(-1) : null,
            RevocationReason = revoked ? "Superseded" : null,
        };
        row.ExpiryWarningAt = row.NotAfter;
        row.ExpiryAlertAt = row.NotAfter;
        return row;
    }

    /// <summary>The report sets a command timeout, which needs a relational provider: SQLite in memory.</summary>
    private static ModularCADbContext Sqlite(out Microsoft.Data.Sqlite.SqliteConnection connection)
    {
        connection = new Microsoft.Data.Sqlite.SqliteConnection("DataSource=:memory:");
        connection.Open();
        var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(connection).Options);
        db.Database.EnsureCreated();
        return db;
    }

    /// <summary>
    /// A root CA of ML-DSA-65 in its own space with <paramref name="leaves"/> leaves; the last one
    /// revoked when <paramref name="lastRevoked"/>.
    /// </summary>
    private static (CertificateAuthorityEntity Ca, CertificateEntity Root, List<CertificateEntity> Leaves) Seed(
        ModularCADbContext db, string name, int leaves, bool lastRevoked)
    {
        var material = TestCaMaterial.CreateCa($"CN={name} Root", MlDsa65(), serial: Random.Next(1, int.MaxValue));
        var root = Row(material.Certificate, isCa: true, issuerId: null);
        root.IssuerCertificateId = root.CertificateId;
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = name, Slug = name.ToLowerInvariant() };
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = $"{name} Root", Label = $"{name.ToLowerInvariant()}-root", SpaceId = space.Id, CertificateId = root.CertificateId };
        var rows = Enumerable.Range(0, leaves)
            .Select(i => Row(material.Issue(BigInteger.ValueOf(1000 + i), $"CN=host{i}.{name.ToLowerInvariant()}.example.test", MlDsa65().Public),
                isCa: false, issuerId: root.CertificateId, revoked: lastRevoked && i == leaves - 1))
            .ToList();
        db.Spaces.Add(space);
        db.Certificates.Add(root);
        db.Certificates.AddRange(rows);
        db.CertificateAuthorities.Add(ca);
        db.SaveChanges();
        return (ca, root, rows);
    }

    private static ComplianceReportService Service(ModularCADbContext db)
        => new(db, new CertHealthScoreService(db, NullLogger<CertHealthScoreService>.Instance, new SystemConfig()), NullLogger<ComplianceReportService>.Instance);

    private static ComplianceReportRequest Request(Guid? spaceId = null)
        => new() { SpaceId = spaceId, FromDate = DateTime.UtcNow.AddDays(-30), ToDate = DateTime.UtcNow.AddDays(1) };

    /// <summary>
    /// The instance seen live: two ML-DSA-65 roots, three valid leaves and one revoked. System Health
    /// and Certificate Inventory say 4 / 3 / 0 / 1; the compliance report now says the same, with
    /// the two CA certificates counted apart and still in its rows.
    /// </summary>
    [Fact]
    public async Task The_compliance_counts_are_of_end_entity_certificates_and_the_cas_are_counted_apart()
    {
        using var db = Sqlite(out var connection);
        using var _ = connection;
        Seed(db, "Alpha", leaves: 4, lastRevoked: true);
        Seed(db, "Bravo", leaves: 0, lastRevoked: false);

        var report = await Service(db).GenerateReportAsync(Request());

        Assert.Equal((4, 3, 0, 1), (report.Inventory.Total, report.Inventory.Active, report.Inventory.Expired, report.Inventory.Revoked));
        Assert.Equal((2, 2, 0, 0), (report.CaCertificates.Total, report.CaCertificates.Active, report.CaCertificates.Expired, report.CaCertificates.Revoked));
        Assert.Equal(6, report.CertificateRows.Count);
        Assert.Equal(2, report.CertificateRows.Count(r => r.IsCA));
        Assert.Equal(2, report.IssuanceHistory.Count(r => r.IsCA));
        Assert.Equal(0, report.ExpiryForecast.Within365Days);

        // ML-DSA-65 is named by its parameter set: no size, and never "Unknown".
        var entry = Assert.Single(report.AlgorithmDistribution);
        Assert.Equal(("ML-DSA-65", string.Empty, 4), (entry.Algorithm, entry.KeySize, entry.Count));
        Assert.All(report.CertificateRows, r => Assert.Equal(("ML-DSA-65", string.Empty), (r.Algorithm, r.KeySize)));
    }

    /// <summary>A revoked certificate that has also expired is counted once, as revoked, so the states add up to Total.</summary>
    [Fact]
    public void Each_certificate_is_counted_in_exactly_one_state()
    {
        var now = DateTime.UtcNow;
        CertificateEntity Cert(bool revoked, int days) => new() { CertificateId = Guid.NewGuid(), Revoked = revoked, NotAfter = now.AddDays(days) };
        var certs = new[] { Cert(false, 10), Cert(false, -10), Cert(true, 10), Cert(true, -10) };

        var counts = ComplianceReportService.InventoryOf(certs, now);

        Assert.Equal((4, 1, 1, 2), (counts.Total, counts.Active, counts.Expired, counts.Revoked));
        Assert.Equal(counts.Total, counts.Active + counts.Expired + counts.Revoked);
    }

    /// <summary>
    /// The CSV keeps every certificate in scope, CA certificates included, says which kind each row
    /// is in a last Type column, and leaves the health score empty for a revoked certificate.
    /// </summary>
    [Fact]
    public async Task The_csv_export_keeps_every_certificate_and_names_its_type()
    {
        using var db = Sqlite(out var connection);
        using var _ = connection;
        var alpha = Seed(db, "Alpha", leaves: 2, lastRevoked: true);
        var service = Service(db);

        var csv = Encoding.UTF8.GetString(await service.ExportCsvAsync(await service.GenerateReportAsync(Request()))).TrimEnd();
        var lines = csv.Split('\n').Select(l => l.TrimEnd('\r')).ToList();

        Assert.Equal("Serial,Subject,Issuer,Algorithm,KeySize,NotBefore,NotAfter,Status,HealthScore,Findings,Type", lines[0]);
        Assert.Equal(3, lines.Count - 1);
        Assert.Single(lines, l => l.EndsWith(",CA", StringComparison.Ordinal));
        Assert.Equal(2, lines.Count(l => l.EndsWith(",End entity", StringComparison.Ordinal)));
        var revoked = Assert.Single(lines, l => l.StartsWith(alpha.Leaves[1].SerialNumber + ",", StringComparison.Ordinal));
        Assert.Contains(",Revoked,,0,End entity", revoked);
        var active = Assert.Single(lines, l => l.StartsWith(alpha.Leaves[0].SerialNumber + ",", StringComparison.Ordinal));
        Assert.Matches(",Active,\\d+,0,End entity$", active);
    }

    /// <summary>A space scope counts what the CAs of that space issued, and nothing of another space.</summary>
    [Fact]
    public async Task A_space_scope_counts_only_that_space()
    {
        using var db = Sqlite(out var connection);
        using var _ = connection;
        var alpha = Seed(db, "Alpha", leaves: 3, lastRevoked: false);
        Seed(db, "Bravo", leaves: 2, lastRevoked: true);

        var report = await Service(db).GenerateReportAsync(Request(alpha.Ca.SpaceId));

        Assert.Equal((3, 3, 0, 0), (report.Inventory.Total, report.Inventory.Active, report.Inventory.Expired, report.Inventory.Revoked));
        Assert.Equal(1, report.CaCertificates.Total);
        Assert.Equal(alpha.Ca.Id, Assert.Single(report.CaHierarchy).CaId);
        var scoped = await (await ComplianceReportService.ScopedCertificatesAsync(db, null, alpha.Ca.SpaceId)).Select(c => c.CertificateId).ToListAsync();
        Assert.Equal(4, scoped.Count);
    }

    /// <summary>The findings and the certificate counts follow the same scope as the report, so the Compliance page covers one set of certificates.</summary>
    [Fact]
    public async Task The_findings_summary_follows_the_scope()
    {
        using var db = Sqlite(out var connection);
        using var _ = connection;
        var alpha = Seed(db, "Alpha", leaves: 1, lastRevoked: false);
        var bravo = Seed(db, "Bravo", leaves: 1, lastRevoked: false);
        db.CertComplianceFindings.AddRange(
            new CertComplianceFindingEntity { CertificateId = alpha.Leaves[0].CertificateId, Severity = "Critical", Type = "WeakKey" },
            new CertComplianceFindingEntity { CertificateId = alpha.Root.CertificateId, Severity = "Warning", Type = "OverLongValidity" },
            new CertComplianceFindingEntity { CertificateId = bravo.Leaves[0].CertificateId, Severity = "Critical", Type = "WeakKey" },
            new CertComplianceFindingEntity { CertificateId = bravo.Leaves[0].CertificateId, Severity = "Info", Type = "WildcardCert", IsResolved = true },
            new CertComplianceFindingEntity { CertificateId = alpha.Leaves[0].CertificateId, Severity = "Warning", Type = "MissingSANs", AcceptedAt = DateTime.UtcNow, AcceptReason = "x" });
        db.SaveChanges();
        var type = ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminComplianceController");
        var controller = Activator.CreateInstance(type, null, null, db, null, new SystemConfig(), null)!;

        async Task<(int Critical, int Warning, int Info, int Accepted, int Closed, int EndEntity, int CaCertificates)> SummaryAsync(Guid? caId, Guid? spaceId)
        {
            var result = await (Task<Microsoft.AspNetCore.Mvc.IActionResult>)type.GetMethod("GetSummary")!.Invoke(controller, [caId, spaceId])!;
            var value = Assert.IsType<Microsoft.AspNetCore.Mvc.OkObjectResult>(result).Value!;
            object Read(string name) => value.GetType().GetProperty(name)!.GetValue(value)!;
            return ((int)Read("critical"), (int)Read("warning"), (int)Read("info"), (int)Read("accepted"), (int)Read("closed"),
                ((CertificateInventory)Read("inventory")).Total, ((CertificateInventory)Read("caCertificates")).Total);
        }

        Assert.Equal((2, 1, 0, 1, 1, 2, 2), await SummaryAsync(null, null));
        Assert.Equal((1, 1, 0, 1, 0, 1, 1), await SummaryAsync(null, alpha.Ca.SpaceId));
        Assert.Equal((1, 0, 0, 0, 1, 1, 1), await SummaryAsync(bravo.Ca.Id, null));
    }

    /// <summary>A key is named by what it is: bits or a curve where the size is the strength, the parameter set otherwise.</summary>
    [Fact]
    public void A_key_algorithm_has_a_size_only_where_the_size_is_its_strength()
    {
        var rsa = new RsaKeyPairGenerator();
        rsa.Init(new KeyGenerationParameters(Random, 2048));
        var ec = new ECKeyPairGenerator();
        ec.Init(new ECKeyGenerationParameters(Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers.SecP256r1, Random));
        var ed = new Ed25519KeyPairGenerator();
        ed.Init(new Ed25519KeyGenerationParameters(Random));

        (string, string) Of(AsymmetricCipherKeyPair keys) => ComplianceReportService.KeyAlgorithmOf(TestCaMaterial.CreateCa("CN=Key Test", keys).Certificate);

        Assert.Equal(("RSA", "2048"), Of(rsa.GenerateKeyPair()));
        Assert.Equal(("ECDSA", "P-256"), Of(ec.GenerateKeyPair()));
        Assert.Equal(("Ed25519", string.Empty), Of(ed.GenerateKeyPair()));
        Assert.Equal(("ML-DSA-65", string.Empty), Of(MlDsa65()));
    }

    /// <summary>
    /// The health score describes certificates in use: a revoked certificate gets no grade and is
    /// left out of the average and the distribution. An expired certificate is graded, and the
    /// 50 points its expiry costs make it an F.
    /// </summary>
    [Fact]
    public async Task A_revoked_certificate_is_not_graded_and_an_expired_one_is()
    {
        using var db = InMemoryDbContextFactory.Create();
        var material = TestCaMaterial.CreateCa("CN=Health Root");
        CertificateEntity Leaf(int serial, bool revoked, DateTime? notAfter = null)
            => Row(material.Issue(BigInteger.ValueOf(serial), $"CN=host{serial}.example.test"), isCa: false, issuerId: null, revoked, notAfter);
        var valid = Enumerable.Range(1, 3).Select(i => Leaf(i, revoked: false)).ToList();
        var revokedLeaf = Leaf(4, revoked: true);
        var expiredLeaf = Leaf(5, revoked: false, notAfter: DateTime.UtcNow.AddDays(-1));
        db.Certificates.AddRange([.. valid, revokedLeaf, expiredLeaf]);
        db.SaveChanges();
        var service = new CertHealthScoreService(db, NullLogger<CertHealthScoreService>.Instance, new SystemConfig());

        var revokedScore = await service.CalculateScoreAsync(revokedLeaf.CertificateId);
        Assert.False(revokedScore.Graded);
        Assert.Equal(string.Empty, revokedScore.Grade);
        Assert.Contains(revokedScore.Factors, f => f.Name == "Revoked");

        var expiredScore = await service.CalculateScoreAsync(expiredLeaf.CertificateId);
        Assert.True(expiredScore.Graded);
        Assert.Equal("F", expiredScore.Grade);

        // The test leaves have RSA 2048-bit keys, which cost 10 points: each scores 90, an A.
        var summary = CertHealthSummary.Of(await service.CalculateBulkScoresAsync([.. valid.Select(c => c.CertificateId), revokedLeaf.CertificateId]));
        Assert.Equal((3, 1, 3, 0), (summary.Total, summary.NotGraded, summary.Distribution.A, summary.Distribution.F));
        Assert.Equal(90, summary.AverageScore);
    }

    /// <summary>The summary's average is of the graded certificates, to one decimal; with none graded it is 0.</summary>
    [Fact]
    public void The_summary_averages_the_graded_certificates_only()
    {
        CertHealthScore Score(int score, string grade, bool graded = true) => new() { CertificateId = Guid.NewGuid(), Score = score, Grade = graded ? grade : string.Empty, Graded = graded };

        var summary = CertHealthSummary.Of([Score(100, "A"), Score(95, "A"), Score(92, "A"), Score(0, "F", graded: false)]);
        Assert.Equal((3, 1, 95.7), (summary.Total, summary.NotGraded, summary.AverageScore));
        Assert.Equal((3, 0, 0, 0, 0), (summary.Distribution.A, summary.Distribution.B, summary.Distribution.C, summary.Distribution.D, summary.Distribution.F));

        var none = CertHealthSummary.Of([Score(0, "F", graded: false)]);
        Assert.Equal((0, 1, 0.0), (none.Total, none.NotGraded, none.AverageScore));
        Assert.Equal((0, 0, 0.0), (CertHealthSummary.Of([]).Total, CertHealthSummary.Of([]).NotGraded, CertHealthSummary.Of([]).AverageScore));
    }
}
