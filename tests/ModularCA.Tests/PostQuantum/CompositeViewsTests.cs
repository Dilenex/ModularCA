using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The views and reports that read a key algorithm from a certificate, shown a composite CA
/// (roadmap Q3.6): the certificate list, the admin certificate and CA pages, the compliance
/// report and scan, the health score and the CA key advisories. Each names a Composite ML-DSA
/// key and a composite signature by the product name, where it used to show nothing.
/// </summary>
public sealed class CompositeViewsTests
{
    private static CertificateEntity RowOf(CompositeWorld world, X509Certificate certificate)
    {
        var serial = CertificateUtil.FormatSerialNumber(certificate.SerialNumber);
        return world.W.Db.Certificates.AsNoTracking().Single(c => c.SerialNumber == serial);
    }

    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task The_views_name_a_composite_key_and_a_composite_signature_by_the_product_name(string algorithm)
    {
        var world = await CompositeWorld.CreateAsync(algorithm);
        var (compositeLeaf, _) = await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(algorithm), "composite-key.example.test")));
        var (classicalLeaf, _) = await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(CompositeLane.EcdsaP256), "classical-key.example.test")));
        world.W.Db.ChangeTracker.Clear();
        var rootRow = RowOf(world, world.RootCertificate);
        var issuingRow = RowOf(world, world.IssuingCertificate);
        var compositeRow = RowOf(world, compositeLeaf);
        var classicalRow = RowOf(world, classicalLeaf);

        // The name the helper gives a signature: the product name for a composite one, BouncyCastle's for every other.
        Assert.Equal(algorithm, CertificateUtil.SignatureAlgorithmNameOf(compositeLeaf));
        var classicalCa = TestCaMaterial.CreateCa("CN=Classical Views CA, O=Example Lab", CompositeLane.Keys(CompositeLane.EcdsaP256));
        Assert.Equal(classicalCa.Certificate.SigAlgName, CertificateUtil.SignatureAlgorithmNameOf(classicalCa.Certificate));

        // The certificate list.
        var listed = (await new CertificateStore(world.W.Db).ListAsync()).ToDictionary(m => m.CertificateId);
        foreach (var row in new[] { rootRow, issuingRow, compositeRow })
        {
            Assert.Equal(algorithm, listed[row.CertificateId].KeyAlgorithm);
            Assert.Equal(algorithm, listed[row.CertificateId].SignatureAlgorithm);
        }
        Assert.Equal("ECDSA", listed[classicalRow.CertificateId].KeyAlgorithm);
        Assert.Equal(algorithm, listed[classicalRow.CertificateId].SignatureAlgorithm);

        // The admin certificate pages: the list projection, the detail and the key-algorithm filter share one parser.
        var controller = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCertificateController");
        var parse = controller.GetMethod("ParseKeyInfo", BindingFlags.NonPublic | BindingFlags.Static)!;
        var matches = controller.GetMethod("KeyAlgorithmMatches", BindingFlags.NonPublic | BindingFlags.Static)!;
        var (parsedAlgorithm, _, parsedSignature) = ((string, string, string))parse.Invoke(null, [compositeRow.RawCertificate])!;
        Assert.Equal(algorithm, parsedAlgorithm);
        Assert.Equal(algorithm, parsedSignature);
        Assert.True((bool)matches.Invoke(null, [parsedAlgorithm, algorithm])!);
        var (classicalAlgorithm, _, classicalSignature) = ((string, string, string))parse.Invoke(null, [classicalRow.RawCertificate])!;
        Assert.Equal("ECDSA", classicalAlgorithm);
        Assert.Equal(algorithm, classicalSignature);

        // The admin CA pages and the protocol checks read the CA's key through this.
        Assert.Equal((algorithm, algorithm), ProtocolCompatibility.AlgorithmsOf(issuingRow));
        Assert.Equal(algorithm, ProtocolCompatibility.KeyAlgorithmOf(rootRow));

        // The CA key advisories: a composite CA has none, and nothing is said of an RSA size it does not have.
        Assert.Null(CaKeyPolicy.RsaBitsOf(issuingRow));
        Assert.Empty(CaKeyPolicy.Advisories(issuingRow));

        // The health score reads the key, and counts a composite key as a post-quantum one.
        var config = new SystemConfig();
        var health = new CertHealthScoreService(world.W.Db, NullLogger<CertHealthScoreService>.Instance, config);
        var compositeScore = await health.CalculateScoreAsync(compositeRow.CertificateId);
        Assert.Contains(compositeScore.Factors, f => f.Name == "PqcKey");
        Assert.DoesNotContain(compositeScore.Factors, f => f.Name is "WeakRsaKey" or "RsaKey2048" or "Md5Signature" or "Sha1Signature");
        var classicalScore = await health.CalculateScoreAsync(classicalRow.CertificateId);
        Assert.DoesNotContain(classicalScore.Factors, f => f.Name is "PqcKey" or "Md5Signature" or "Sha1Signature");

        // The compliance scan reads the key and the signature and finds neither weak nor deprecated.
        var services = new ServiceCollection().BuildServiceProvider();
        var scan = new ComplianceScanJob(services, world.W.Db, new RecordingAlertService(), config, NullLogger<ComplianceScanJob>.Instance,
            new SchedulerJobRunner(services, NullLogger<SchedulerJobRunner>.Instance, config, "test"));
        foreach (var row in new[] { rootRow, issuingRow, compositeRow, classicalRow })
        {
            var findings = scan.AnalyzeCertificate(row, config.ComplianceScan, DateTime.UtcNow, []);
            Assert.DoesNotContain(findings, f => f.Type is "WeakKey" or "DeprecatedAlgorithm");
        }
    }

    /// <summary>
    /// The compliance report's rows and its algorithm distribution, over a relational database
    /// (the report sets a command timeout): certificates with a composite key are counted under
    /// the product name.
    /// </summary>
    [Fact]
    public async Task The_compliance_report_counts_composite_keys_under_the_product_name()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var world = await CompositeWorld.CreateAsync(algorithm);
        var (compositeLeaf, _) = await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(algorithm), "composite-key.example.test")));
        var (classicalLeaf, _) = await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(CompositeLane.EcdsaP256), "classical-key.example.test")));

        using var connection = new Microsoft.Data.Sqlite.SqliteConnection("DataSource=:memory:");
        connection.Open();
        using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(connection).Options);
        db.Database.EnsureCreated();
        foreach (var certificate in new[] { world.RootCertificate, world.IssuingCertificate, compositeLeaf, classicalLeaf })
        {
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = Guid.NewGuid(),
                SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
                SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(),
                Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = certificate.GetEncoded(),
                NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
                IsCA = certificate.GetBasicConstraints() >= 0,
            });
        }
        db.SaveChanges();
        var service = new ComplianceReportService(db, null!, NullLogger<ComplianceReportService>.Instance);

        var report = await service.GenerateReportAsync(new ComplianceReportRequest { FromDate = DateTime.UtcNow.AddYears(-1), ToDate = DateTime.UtcNow.AddDays(1) });

        // The counts and the distribution are of end-entity certificates; the rows hold the two CAs as well.
        Assert.Equal(2, report.Inventory.Total);
        Assert.Equal(2, report.CaCertificates.Total);
        Assert.Equal(3, report.CertificateRows.Count(r => r.Algorithm == algorithm));
        Assert.Equal("ECDSA", report.CertificateRows.Single(r => r.SerialNumber == CertificateUtil.FormatSerialNumber(classicalLeaf.SerialNumber)).Algorithm);
        Assert.Equal(1, report.AlgorithmDistribution.Single(e => e.Algorithm == algorithm).Count);
        Assert.DoesNotContain(report.AlgorithmDistribution, e => e.Algorithm is "Unknown" or "");
    }
}
