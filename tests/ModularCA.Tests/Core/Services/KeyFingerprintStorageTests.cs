using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The stored key fingerprint the compromised-key check looks up: what a key is matched on (an
/// RSA key by its modulus, a composite key by itself and by each component, both ways), that every
/// saved certificate row gets it, that a row not yet backfilled is still checked, and that the
/// background backfill fills rows once, marks an unreadable one so it is not read again, and
/// resumes.
/// </summary>
public sealed class KeyFingerprintStorageTests
{
    private static readonly TestCaMaterial Ca = TestCaMaterial.CreateCa("CN=Fingerprint Test CA");
    private static int _serial = 100;

    /// <summary>A certificate row over <paramref name="key"/>, revoked for <paramref name="reason"/> when given.</summary>
    private static CertificateEntity Row(AsymmetricKeyParameter key, string? reason = null)
    {
        var certificate = Ca.Issue(BigInteger.ValueOf(Interlocked.Increment(ref _serial)), $"CN=host{_serial}.example.test", key);
        return new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), RawCertificate = certificate.GetEncoded(),
            NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
            Revoked = reason != null, RevocationReason = reason, RevocationDate = reason != null ? DateTime.UtcNow : null,
        };
    }

    private static CertificateEntity Save(ModularCADbContext db, CertificateEntity row)
    {
        db.Certificates.Add(row);
        db.SaveChanges();
        db.ChangeTracker.Clear();
        return row;
    }

    private static AsymmetricCipherKeyPair Composite() => KeyGenerationUtil.GenerateKeyPair("id-MLDSA44-ECDSA-P256-SHA256", "");

    /// <summary>Clears a row's fingerprint, as a row saved before the column existed has it.</summary>
    private static void Unfill(ModularCADbContext db, Guid id)
    {
        var row = db.Certificates.Single(c => c.CertificateId == id);
        row.SubjectPublicKeySha256 = null;
        db.CertificateKeyComponents.RemoveRange(db.CertificateKeyComponents.Where(k => k.CertificateId == id));
        db.SaveChanges();
        db.ChangeTracker.Clear();
    }

    [Fact]
    public void An_rsa_key_is_matched_on_its_modulus_alone()
    {
        var key = (RsaKeyParameters)KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048").Public;
        var otherExponent = new RsaKeyParameters(false, key.Modulus, BigInteger.Three);

        Assert.Equal(KeyFingerprint.Of(key), KeyFingerprint.Of(otherExponent));
        Assert.NotEqual(KeyFingerprint.Of(key), KeyFingerprint.Of(KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048").Public));
    }

    [Fact]
    public void A_composite_key_has_its_own_fingerprint_and_one_per_component()
    {
        var composite = (CompositeMlDsaPublicKey)Composite().Public;

        var components = KeyFingerprint.ComponentsOf(composite);

        Assert.Equal(2, components.Count);
        Assert.Contains(components, c => c.SequenceEqual(KeyFingerprint.Of(composite.TraditionalKey)));
        Assert.Contains(components, c => c.SequenceEqual(KeyFingerprint.Of(composite.MlDsaKey)));
        Assert.DoesNotContain(components, c => c.SequenceEqual(KeyFingerprint.Of(composite)));
        Assert.Empty(KeyFingerprint.ComponentsOf(composite.TraditionalKey));
    }

    [Fact]
    public void Every_saved_row_gets_its_fingerprint_and_a_composite_its_components()
    {
        using var db = InMemoryDbContextFactory.Create();
        var ec = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var composite = Composite().Public;

        var plain = Save(db, Row(ec));
        var combined = Save(db, Row(composite));
        var empty = Save(db, new CertificateEntity { CertificateId = Guid.NewGuid(), SerialNumber = "AB", SubjectDN = "CN=x", Issuer = "CN=y" });

        Assert.Equal(KeyFingerprint.Of(ec), db.Certificates.AsNoTracking().Single(c => c.CertificateId == plain.CertificateId).SubjectPublicKeySha256);
        Assert.Equal(KeyFingerprint.Of(composite), db.Certificates.AsNoTracking().Single(c => c.CertificateId == combined.CertificateId).SubjectPublicKeySha256);
        Assert.Equal(2, db.CertificateKeyComponents.Count(k => k.CertificateId == combined.CertificateId));
        Assert.Null(db.Certificates.AsNoTracking().Single(c => c.CertificateId == empty.CertificateId).SubjectPublicKeySha256);
    }

    [Fact]
    public async Task A_compromised_rsa_key_is_refused_under_any_exponent()
    {
        using var db = InMemoryDbContextFactory.Create();
        var key = (RsaKeyParameters)KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048").Public;
        Save(db, Row(key, "KeyCompromise"));

        Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(new RsaKeyParameters(false, key.Modulus, BigInteger.Three)));
    }

    /// <summary>A compromised composite compromises its components, and a compromised component every composite that holds it.</summary>
    [Fact]
    public async Task A_composite_and_its_components_are_matched_both_ways()
    {
        using (var db = InMemoryDbContextFactory.Create())
        {
            var composite = (CompositeMlDsaPublicKey)Composite().Public;
            Save(db, Row(composite, "KeyCompromise"));

            Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(composite.TraditionalKey));
            Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(composite.MlDsaKey));
            Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(composite));
        }

        using (var db = InMemoryDbContextFactory.Create())
        {
            var composite = (CompositeMlDsaPublicKey)Composite().Public;
            Save(db, Row(composite.TraditionalKey, "KeyCompromise"));

            Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(composite));
            Assert.Null(await new CompromisedKeyGuard(db).FindAsync(Composite().Public));
        }
    }

    /// <summary>A row the backfill has not reached (fingerprint NULL) is never taken as "no match": the check parses it.</summary>
    [Fact]
    public async Task A_row_not_yet_backfilled_is_still_checked_and_the_backfill_fills_it_once()
    {
        using var db = InMemoryDbContextFactory.Create();
        var ec = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var composite = (CompositeMlDsaPublicKey)Composite().Public;
        var revoked = Save(db, Row(ec, "KeyCompromise"));
        var combined = Save(db, Row(composite, "KeyCompromise"));
        var live = Save(db, Row(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public));
        foreach (var id in new[] { revoked.CertificateId, combined.CertificateId, live.CertificateId })
            Unfill(db, id);

        Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(ec));
        Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(composite.TraditionalKey));

        var (filled, unreadable) = await KeyFingerprintBackfill.RunAsync(db, batchSize: 1);
        Assert.Equal((3, 0), (filled, unreadable));
        Assert.Equal(KeyFingerprint.Of(ec), db.Certificates.AsNoTracking().Single(c => c.CertificateId == revoked.CertificateId).SubjectPublicKeySha256);
        Assert.Equal(2, db.CertificateKeyComponents.Count(k => k.CertificateId == combined.CertificateId));
        Assert.Equal((0, 0), await KeyFingerprintBackfill.RunAsync(db));
        Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(ec));
    }

    [Fact]
    public async Task The_backfill_fills_revoked_rows_first_and_resumes_after_the_last_row_it_read()
    {
        using var db = InMemoryDbContextFactory.Create();
        var rows = Enumerable.Range(0, 3).Select(_ => Save(db, Row(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public))).ToList();
        var revoked = Save(db, Row(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, "Superseded"));
        foreach (var row in rows.Append(revoked))
            Unfill(db, row.CertificateId);

        var first = await KeyFingerprintBackfill.RunBatchAsync(db, null, 10, revokedOnly: true);
        Assert.Equal(1, first.Filled);
        Assert.NotNull(db.Certificates.AsNoTracking().Single(c => c.CertificateId == revoked.CertificateId).SubjectPublicKeySha256);

        var one = await KeyFingerprintBackfill.RunBatchAsync(db, null, 1);
        var rest = await KeyFingerprintBackfill.RunBatchAsync(db, one.Last, 10);
        Assert.Equal(1, one.Filled);
        Assert.Equal(2, rest.Filled);
        Assert.Equal(0, db.Certificates.Count(c => c.SubjectPublicKeySha256 == null));
    }

    /// <summary>An unreadable row is marked so the check and the backfill do not read it again; it has no key to compare and refuses nothing.</summary>
    [Fact]
    public async Task An_unreadable_row_is_marked_once_and_refuses_nothing()
    {
        using var db = InMemoryDbContextFactory.Create();
        var broken = Save(db, new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0BAD", SubjectDN = "CN=broken", Issuer = "CN=y",
            RawCertificate = [0x30, 0x03, 0x02, 0x01, 0x01], Revoked = true, RevocationReason = "KeyCompromise", RevocationDate = DateTime.UtcNow,
        });

        Assert.True(KeyFingerprint.IsUnreadable(db.Certificates.AsNoTracking().Single(c => c.CertificateId == broken.CertificateId).SubjectPublicKeySha256));
        Unfill(db, broken.CertificateId);
        Assert.Null(await new CompromisedKeyGuard(db).FindAsync(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public));

        Assert.Equal((0, 1), await KeyFingerprintBackfill.RunAsync(db));
        Assert.True(KeyFingerprint.IsUnreadable(db.Certificates.AsNoTracking().Single(c => c.CertificateId == broken.CertificateId).SubjectPublicKeySha256));
        Assert.Equal((0, 0), await KeyFingerprintBackfill.RunAsync(db));
    }

    [Theory]
    [InlineData("KeyCompromise", false, true)]
    [InlineData("KeyCompromise", true, true)]
    [InlineData("CACompromise", true, true)]
    [InlineData("AaCompromise", true, true)]
    [InlineData("CACompromise", false, false)]
    [InlineData("AaCompromise", false, false)]
    [InlineData("CertificateHold", true, false)]
    [InlineData("Superseded", true, false)]
    [InlineData(null, true, false)]
    public void Key_compromise_always_counts_and_CA_or_AA_compromise_only_for_a_CA_certificate(string? reason, bool isCa, bool compromised)
        => Assert.Equal(compromised, CompromisedKeyGuard.IsCompromiseFor(reason, isCa));

    /// <summary>Counts the warnings logged.</summary>
    private sealed class WarningCounter : Microsoft.Extensions.Logging.ILogger
    {
        public int Warnings;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == Microsoft.Extensions.Logging.LogLevel.Warning)
                Interlocked.Increment(ref Warnings);
        }
    }

    /// <summary>
    /// The fallback finds an unfilled compromise revocation whatever the case or spacing of its
    /// stored reason, among many unfilled revocations for other reasons; once it has found none it
    /// remembers that, and a row revoked unfilled afterwards is still seen.
    /// </summary>
    [Fact]
    public async Task The_fallback_filters_the_reason_in_the_query_and_sees_a_row_revoked_after_it_found_none()
    {
        using var db = InMemoryDbContextFactory.Create();
        foreach (var _ in Enumerable.Range(0, 20))
            Unfill(db, Save(db, Row(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, "Superseded")).CertificateId);
        var ec = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var later = Save(db, Row(ec));
        Unfill(db, later.CertificateId);

        Assert.Null(await new CompromisedKeyGuard(db).FindAsync(ec));
        Assert.Null(await new CompromisedKeyGuard(db).FindAsync(ec));

        var row = db.Certificates.Single(c => c.CertificateId == later.CertificateId);
        row.Revoked = true;
        row.RevocationReason = " keyCompromise ";
        row.RevocationDate = DateTime.UtcNow;
        db.SaveChanges();
        db.ChangeTracker.Clear();

        Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(ec));
    }

    [Fact]
    public async Task An_unreadable_unfilled_row_is_read_and_warned_about_once()
    {
        using var db = InMemoryDbContextFactory.Create();
        var broken = Save(db, new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0BAE", SubjectDN = "CN=broken", Issuer = "CN=y",
            RawCertificate = [0x30, 0x03, 0x02, 0x01, 0x02], Revoked = true, RevocationReason = "KeyCompromise", RevocationDate = DateTime.UtcNow,
        });
        Unfill(db, broken.CertificateId);
        var logger = new WarningCounter();

        for (var i = 0; i < 3; i++)
            Assert.Null(await new CompromisedKeyGuard(db, null, logger).FindAsync(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public));

        Assert.Equal(1, logger.Warnings);
    }

    /// <summary>Every row the context stamps gets its components: an added row with its fingerprint already set, and a row whose certificate changed, whose old components go.</summary>
    [Fact]
    public void A_preset_or_changed_composite_row_gets_its_components()
    {
        using var db = InMemoryDbContextFactory.Create();
        var first = (CompositeMlDsaPublicKey)Composite().Public;
        var preset = Row(first);
        preset.SubjectPublicKeySha256 = KeyFingerprint.Of(first);
        Save(db, preset);
        Assert.Equal(2, db.CertificateKeyComponents.Count(k => k.CertificateId == preset.CertificateId));

        var second = (CompositeMlDsaPublicKey)Composite().Public;
        var row = db.Certificates.Single(c => c.CertificateId == preset.CertificateId);
        row.RawCertificate = Row(second).RawCertificate;
        db.SaveChanges();
        db.ChangeTracker.Clear();

        Assert.Equal(KeyFingerprint.Of(second), db.Certificates.AsNoTracking().Single(c => c.CertificateId == preset.CertificateId).SubjectPublicKeySha256);
        var components = db.CertificateKeyComponents.AsNoTracking().Where(k => k.CertificateId == preset.CertificateId).Select(k => k.KeySha256).ToList();
        Assert.Equal(2, components.Count);
        Assert.All(KeyFingerprint.ComponentsOf(second), c => Assert.Contains(components, k => k.SequenceEqual(c)));
    }

    /// <summary>A filled composite row whose components were lost is found and repaired, once; other rows are left alone.</summary>
    [Fact]
    public async Task The_repair_pass_restores_the_components_of_a_filled_composite_row_that_lacks_them()
    {
        using var db = InMemoryDbContextFactory.Create();
        var composite = (CompositeMlDsaPublicKey)Composite().Public;
        var combined = Save(db, Row(composite, "KeyCompromise"));
        Save(db, Row(KeyGenerationUtil.GenerateKeyPair("ML-DSA-44", "").Public));
        Save(db, Row(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public));
        db.CertificateKeyComponents.RemoveRange(db.CertificateKeyComponents.Where(k => k.CertificateId == combined.CertificateId));
        db.SaveChanges();
        db.ChangeTracker.Clear();
        Assert.Null(await new CompromisedKeyGuard(db).FindAsync(composite.TraditionalKey));

        Assert.Equal(1, await KeyFingerprintBackfill.RepairAsync(db, batchSize: 1));
        Assert.Equal(0, await KeyFingerprintBackfill.RepairAsync(db));

        Assert.Equal(2, db.CertificateKeyComponents.Count(k => k.CertificateId == combined.CertificateId));
        Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(composite.TraditionalKey));
    }
}
