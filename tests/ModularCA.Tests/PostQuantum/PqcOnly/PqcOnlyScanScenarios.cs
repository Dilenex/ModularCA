using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The breach scan and the readiness report's PQC Only group over rows written directly, on any
/// provider: the in-memory one here, PostgreSQL in <c>PostgresPqcOnlyBreachScanTests</c>, so the
/// scan's candidate query and the report's aggregates are translated for real. Space B is in the
/// mode from <see cref="Since"/>; space A and the instance are not.
/// </summary>
internal static class PqcOnlyScanScenarios
{
    /// <summary>When space B's mode began.</summary>
    public static readonly DateTime Since = new(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);

    private static readonly DateTime Before = Since.AddDays(-10);
    private static readonly DateTime After = Since.AddDays(1);
    private static long _serial = 0x5000;

    private sealed record Ca(Guid CaId, Guid CertificateId, X509Certificate Certificate, AsymmetricCipherKeyPair Keys);

    private static X509Certificate Issue(X509Name issuer, AsymmetricKeyParameter issuerKey, X509Name subject, AsymmetricKeyParameter subjectKey, bool isCa,
        KeyPurposeID? usage = null)
    {
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(Interlocked.Increment(ref _serial)));
        gen.SetIssuerDN(issuer);
        gen.SetSubjectDN(subject);
        gen.SetNotBefore(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        gen.SetNotAfter(new DateTime(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        gen.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(subjectKey));
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(isCa));
        if (usage != null)
            gen.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(usage));
        return gen.Generate(new Asn1SignatureFactory(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(issuerKey), issuerKey, new SecureRandom()));
    }

    private static CertificateEntity Row(X509Certificate certificate, Guid? issuerId, DateTime createdAt) => new()
    {
        CertificateId = Guid.NewGuid(),
        SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
        SubjectDN = certificate.SubjectDN.ToString(),
        Issuer = certificate.IssuerDN.ToString(),
        RawCertificate = certificate.GetEncoded(),
        Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
        NotBefore = certificate.NotBefore.ToUniversalTime(),
        NotAfter = certificate.NotAfter.ToUniversalTime(),
        ExpiryWarningAt = certificate.NotAfter.ToUniversalTime(),
        ExpiryAlertAt = certificate.NotAfter.ToUniversalTime(),
        IsCA = certificate.GetBasicConstraints() >= 0,
        IssuerCertificateId = issuerId,
        CreatedAt = createdAt,
    };

    private static Ca AddCa(ModularCADbContext db, string name, Guid? spaceId, AsymmetricCipherKeyPair keys, Ca? parent)
    {
        var subject = new X509Name($"CN={name}, O=Example Lab");
        var certificate = parent == null
            ? Issue(subject, keys.Private, subject, keys.Public, isCa: true)
            : Issue(parent.Certificate.SubjectDN, parent.Keys.Private, subject, keys.Public, isCa: true);
        var row = Row(certificate, parent?.CertificateId, Before);
        if (parent == null)
            row.IssuerCertificateId = row.CertificateId;
        db.Certificates.Add(row);
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = name, Label = name.Replace(' ', '-').ToLowerInvariant(), SpaceId = spaceId, CertificateId = row.CertificateId,
            ParentCaId = parent?.CaId, IsEnabled = true,
        };
        db.CertificateAuthorities.Add(ca);
        db.SaveChanges();
        return new Ca(ca.Id, row.CertificateId, certificate, keys);
    }

    private static Guid AddLeaf(ModularCADbContext db, Ca issuer, string name, AsymmetricKeyParameter key, DateTime createdAt,
        string? keyAlgorithm = null, Guid? webTlsProfile = null)
    {
        var certificate = Issue(issuer.Certificate.SubjectDN, issuer.Keys.Private, new X509Name($"CN={name}"), key, isCa: false,
            webTlsProfile != null ? KeyPurposeID.id_kp_serverAuth : null);
        var row = Row(certificate, issuer.CertificateId, createdAt);
        db.Certificates.Add(row);
        db.SaveChanges();
        if (keyAlgorithm != null || webTlsProfile != null)
        {
            db.CertificateRequests.Add(new CertRequestEntity
            {
                Id = Guid.NewGuid(), Status = "Issued", IssuedCertificateId = row.CertificateId, Subject = $"CN={name}",
                KeyAlgorithm = keyAlgorithm ?? KeyAlgorithmPolicy.DetectKeyAlgorithm(key), IsInfrastructureCert = webTlsProfile != null,
                CertProfileId = webTlsProfile, SubmittedAt = createdAt,
            });
            db.SaveChanges();
        }
        return row.CertificateId;
    }

    /// <summary>
    /// A classical instance root; space B with an ML-DSA root, an ML-DSA issuing CA under it and an
    /// ML-DSA CA under the classical instance root; certificates of every kind before and after B's
    /// start. The scan finds exactly the three breaches, passes over the console certificate, what
    /// was issued before the start and what is outside B, and the report counts B's stopped CA, its
    /// classical certificate issued before the start, and nothing in A.
    /// </summary>
    internal static async Task The_scan_and_the_report_read_the_mode_from_the_rows(ModularCADbContext db)
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        var spaceA = new SpaceEntity { Id = Guid.NewGuid(), Name = $"A {tag}", Slug = $"a-{tag}" };
        var spaceB = new SpaceEntity { Id = Guid.NewGuid(), Name = $"B {tag}", Slug = $"b-{tag}", PqcOnlySince = Since };
        db.Spaces.AddRange(spaceA, spaceB);
        var webTls = db.CertProfiles.FirstOrDefault(p => p.Name == SystemCertProfiles.WebTls);
        if (webTls == null)
            db.CertProfiles.Add(webTls = new CertProfileEntity
            {
                Id = Guid.NewGuid(), Name = SystemCertProfiles.WebTls, KeyUsages = "[]", ExtendedKeyUsages = "[]", AllowedKeyAlgorithms = "[]",
                AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]",
            });
        db.SaveChanges();

        var ecdsa = () => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var mlDsa = () => KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", "");
        var instanceRoot = AddCa(db, $"Scan Instance Root {tag}", null, ecdsa(), null);
        var rootB = AddCa(db, $"Scan B Root {tag}", spaceB.Id, mlDsa(), null);
        var issuingB = AddCa(db, $"Scan B Issuing {tag}", spaceB.Id, mlDsa(), rootB);
        var underInstanceB = AddCa(db, $"Scan B Under Instance {tag}", spaceB.Id, mlDsa(), instanceRoot);
        var classicalA = AddCa(db, $"Scan A Root {tag}", spaceA.Id, ecdsa(), null);

        var good = AddLeaf(db, issuingB, "good", mlDsa().Public, After, "ML-DSA-65");
        var classicalKey = AddLeaf(db, issuingB, "classical", ecdsa().Public, After, "ECDSA");
        var classicalPath = AddLeaf(db, underInstanceB, "chain", mlDsa().Public, After, "ML-DSA-65");
        var beforeMode = AddLeaf(db, issuingB, "before", ecdsa().Public, Before, "ECDSA");
        var console = AddLeaf(db, issuingB, "console", ecdsa().Public, After, webTlsProfile: webTls.Id);
        var pqConsoleUnderClassical = AddLeaf(db, underInstanceB, "pq-console", mlDsa().Public, After, webTlsProfile: webTls.Id);
        var outsideInstance = AddLeaf(db, instanceRoot, "instance", ecdsa().Public, After, "ECDSA");
        var outsideA = AddLeaf(db, classicalA, "space-a", ecdsa().Public, After, "ECDSA");

        var breaches = await new PqcOnlyBreachScan(db).ScanAsync();

        Assert.Equal(
            new[] { (classicalKey, PqcOnlyBreachReasons.SubjectKey), (classicalPath, PqcOnlyBreachReasons.Path), (pqConsoleUnderClassical, PqcOnlyBreachReasons.Path) }
                .OrderBy(b => b.Item1),
            breaches.Select(b => (b.CertificateId, b.Reason)).OrderBy(b => b.Item1));
        Assert.All(breaches, b => Assert.Equal(spaceB.Id, b.SpaceId));
        foreach (var passed in new[] { good, beforeMode, console, outsideInstance, outsideA })
            Assert.DoesNotContain(breaches, b => b.CertificateId == passed);

        var report = await new PostQuantumReadinessService(db, new SystemConfig()).ReadAsync(PostQuantumReadinessScope.WholeInstance);
        var b = report.PqcOnly.Scopes.Single(s => s.SpaceId == spaceB.Id);
        Assert.True(b.On);
        Assert.Equal(Since, b.Since);
        var stopped = Assert.Single(b.StoppedCas);
        Assert.Equal(underInstanceB.CaId, stopped.CaId);
        Assert.Equal(ReadinessPqcOnlyStoppedCa.ClassicalChain, stopped.Stopped);
        Assert.Equal(2, stopped.LiveCertificates);
        Assert.Equal(1, b.ClassicalBeforeMode);
        Assert.False(report.PqcOnly.Scopes.Single(s => s.SpaceId == spaceA.Id).On);
        Assert.False(report.PqcOnly.Scopes.Single(s => s.SpaceId == null).On);
    }
}

/// <summary>The scan scenarios on the in-memory provider.</summary>
public sealed class PqcOnlyScanScenarioTests
{
    [Fact]
    public Task The_scan_and_the_report_read_the_mode_from_the_rows()
    {
        var db = InMemoryDbContextFactory.Create();
        return PqcOnlyScanScenarios.The_scan_and_the_report_read_the_mode_from_the_rows(db);
    }
}
