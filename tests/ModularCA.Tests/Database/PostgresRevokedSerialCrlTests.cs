using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;
using static ModularCA.Tests.Database.PostgresCaFixture;

namespace ModularCA.Tests.Database;

/// <summary>
/// A serial revoked with no certificate row, on the CRL the service really signs. CRL generation
/// locks its counter with raw SQL, so it never runs on the in-memory provider: this is where a
/// tombstone meets the full and the delta CRL, the unique index beneath the service's own
/// refusal, and the pruning. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresRevokedSerialCrlTests
{
    private static int? ReasonOf(X509CrlEntry? entry)
    {
        var value = entry?.GetExtensionValue(X509Extensions.ReasonCode);
        return value == null ? null : DerEnumerated.GetInstance(X509ExtensionUtilities.FromExtensionValue(value)).IntValueExact;
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_tombstone_is_on_the_full_and_the_delta_crl_with_its_date_and_reason_until_it_is_pruned()
        => WithDatabaseAsync("modularca_tombstone", async connection =>
        {
            await using var db = Open(connection);
            var ca = await SeedCaAsync(db, "tombstone-ca");
            var crls = Crls(db, connection, ca.Material);
            var service = new RevokedSerialService(db, crls, NullLogger<RevokedSerialService>.Instance);
            var lost = new BigInteger("0A1B2C3D4E5F", 16);
            var compromisedAt = new DateTime(2026, 11, 9, 8, 0, 0, DateTimeKind.Utc);

            // A base full CRL first: the serial is not on it.
            var baseCrl = ParseCrl(await crls.GenerateCrlAsync(ca.CaCertificateId));
            Assert.Null(baseCrl.GetRevokedCertificate(lost));

            var recorded = await service.RecordTombstoneAsync(ca.CaId, "0A:1B:2C:3D:4E:5F", RevocationReason.KeyCompromise,
                compromisedAt, "issued after the snapshot that was rolled back to", Guid.NewGuid(), "admin");
            Assert.Equal(CrlNumberOf(baseCrl) + 1, recorded.CrlNumber);

            // Recording regenerated the CRL: the stored full CRL already lists the serial.
            var full = ParseCrl((await crls.GetLatestCrlAsync(ca.CaCertificateId))!);
            full.Verify(ca.Material.Certificate.GetPublicKey());
            var entry = full.GetRevokedCertificate(lost);
            Assert.NotNull(entry);
            Assert.Equal(CrlReason.KeyCompromise, ReasonOf(entry));
            Assert.InRange(Math.Abs((entry.RevocationDate.ToUniversalTime() - recorded.Tombstone.RevocationDate).TotalSeconds), 0.0, 1.0);
            Assert.NotNull(entry.GetExtensionValue(X509Extensions.InvalidityDate));

            // The delta carries what was recorded after its base. Record a second serial, date
            // the base before both, and ask for a delta.
            await service.RecordTombstoneAsync(ca.CaId, "77", RevocationReason.Superseded, null, "second", null, "admin");
            db.ChangeTracker.Clear();
            var fullRow = await db.Crls.SingleAsync(c => !c.IsDelta);
            fullRow.GeneratedAt = DateTime.UtcNow.AddMinutes(-10);
            await db.SaveChangesAsync();
            var delta = ParseCrl(await crls.GenerateDeltaCrlAsync(ca.CaCertificateId));
            delta.Verify(ca.Material.Certificate.GetPublicKey());
            Assert.NotNull(delta.GetExtensionValue(X509Extensions.DeltaCrlIndicator));
            Assert.Equal(CrlReason.KeyCompromise, ReasonOf(delta.GetRevokedCertificate(lost)));
            Assert.Equal(CrlReason.Superseded, ReasonOf(delta.GetRevokedCertificate(BigInteger.ValueOf(0x77))));

            // A second tombstone for the serial is refused by the service, and by the index beneath it.
            // The column is case-insensitive, as the certificates' serial column is; the index compares the text, so it is the
            // stored form (whole octets) in another case that it refuses.
            await Assert.ThrowsAsync<ResourceConflictException>(() =>
                service.RecordTombstoneAsync(ca.CaId, "A1B2C3D4E5F", RevocationReason.Superseded, null, "again", null, "admin"));
            db.RevokedSerialTombstones.Add(new RevokedSerialTombstoneEntity
            {
                CaCertificateId = ca.CaCertificateId, CertificateAuthorityId = ca.CaId, IssuerDN = ca.Material.SubjectDn, SerialNumber = "0a1b2c3d4e5f",
                RevocationDate = DateTime.UtcNow, RevocationReason = "Superseded", ListedUntil = DateTime.UtcNow.AddYears(1), Note = "direct",
            });
            var duplicate = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
            Assert.True(PostgresErrorUtil.IsUniqueViolation(duplicate));
            db.ChangeTracker.Clear();

            // Past its ListedUntil the entry leaves the CRL, as an expired certificate's does.
            var row = await db.RevokedSerialTombstones.SingleAsync(t => t.SerialNumber == "0A1B2C3D4E5F");
            row.ListedUntil = DateTime.UtcNow.AddMinutes(-1);
            await db.SaveChangesAsync();
            var pruned = ParseCrl(await crls.GenerateCrlAsync(ca.CaCertificateId));
            Assert.Null(pruned.GetRevokedCertificate(lost));
            Assert.NotNull(pruned.GetRevokedCertificate(BigInteger.ValueOf(0x77)));
        });

    /// <summary>
    /// The delta CRL takes a released hold off with <c>removeFromCRL</c>, which it decides by
    /// looking the base CRL's serials up among the certificate rows; and a serial that has both a
    /// certificate row and a tombstone is one entry, on the full CRL and on the delta. Both
    /// compare serial text, so both are driven here with the serials the forms differ for: a
    /// first octet below 0x10 in whole octets, the same in a row still in the minimal form of
    /// 0.4.5, and a serial with the top bit set. A miss on the lookup leaves a released
    /// certificate on hold for every relying party that reads deltas.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_released_hold_is_removed_by_the_delta_crl_and_a_serial_is_listed_once_whatever_form_its_rows_hold()
        => WithDatabaseAsync("modularca_delta_forms", async connection =>
        {
            await using var db = Open(connection);
            var ca = await SeedCaAsync(db, "delta-forms-ca");
            var crls = Crls(db, connection, ca.Material);

            // Each held certificate: its number, and the text its row holds.
            var held = new (string Number, string Stored)[]
            {
                ("02C06F12", "02C06F12"),
                ("0A1B2C", "A1B2C"),
                ("FF0102", "FF0102"),
                ("7A1B", "7A1B"),
            };
            CertificateEntity Row(string stored, string reason, DateTime revokedAt) => new()
            {
                CertificateId = Guid.NewGuid(), SerialNumber = stored, SubjectDN = $"CN=leaf-{stored}.example", Issuer = ca.Material.SubjectDn,
                IssuerCertificateId = ca.CaCertificateId, Pem = "-", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30),
                Revoked = true, RevocationReason = reason, RevocationDate = revokedAt,
            };
            var heldRows = held.Select(h => Row(h.Stored, nameof(RevocationReason.CertificateHold), DateTime.UtcNow.AddHours(-2))).ToList();
            db.Certificates.AddRange(heldRows);

            // One serial with a revoked certificate row in whole octets and a tombstone in the minimal form.
            var both = new BigInteger("0D15EA5E", 16);
            var revokedAt = DateTime.UtcNow.AddMinutes(-1);
            db.Certificates.Add(Row("0D15EA5E", nameof(RevocationReason.KeyCompromise), revokedAt));
            db.RevokedSerialTombstones.Add(new RevokedSerialTombstoneEntity
            {
                CaCertificateId = ca.CaCertificateId, CertificateAuthorityId = ca.CaId, IssuerDN = ca.Material.SubjectDn, SerialNumber = "D15EA5E",
                RevocationDate = revokedAt, RevocationReason = nameof(RevocationReason.Superseded), ListedUntil = DateTime.UtcNow.AddYears(1), Note = "the same serial, recorded alone",
            });
            await db.SaveChangesAsync();

            // The base: every hold, and the doubly recorded serial once, from its certificate row.
            var full = ParseCrl(await crls.GenerateCrlAsync(ca.CaCertificateId));
            Assert.Equal(held.Length + 1, full.GetRevokedCertificates().Count);
            foreach (var (number, _) in held)
                Assert.Equal(CrlReason.CertificateHold, ReasonOf(full.GetRevokedCertificate(new BigInteger(number, 16))));
            Assert.Equal(CrlReason.KeyCompromise, ReasonOf(full.GetRevokedCertificate(both)));

            // Every hold is released, and the base is dated before the revocation that stays.
            db.ChangeTracker.Clear();
            var fullRow = await db.Crls.SingleAsync(c => !c.IsDelta);
            fullRow.GeneratedAt = DateTime.UtcNow.AddMinutes(-10);
            var heldIds = heldRows.Select(r => r.CertificateId).ToList();
            foreach (var row in await db.Certificates.Where(c => heldIds.Contains(c.CertificateId)).ToListAsync())
            {
                row.Revoked = false;
                row.RevocationReason = null;
                row.RevocationDate = null;
            }
            await db.SaveChangesAsync();

            var delta = ParseCrl(await crls.GenerateDeltaCrlAsync(ca.CaCertificateId));
            delta.Verify(ca.Material.Certificate.GetPublicKey());
            Assert.NotNull(delta.GetExtensionValue(X509Extensions.DeltaCrlIndicator));
            foreach (var (number, stored) in held)
                Assert.True(CrlReason.RemoveFromCrl == ReasonOf(delta.GetRevokedCertificate(new BigInteger(number, 16))),
                    $"The released hold on {number} (row text {stored}) has no removeFromCRL entry on the delta.");
            Assert.Equal(CrlReason.KeyCompromise, ReasonOf(delta.GetRevokedCertificate(both)));
            Assert.Equal(held.Length + 1, delta.GetRevokedCertificates().Count);
        });

    [RequiresEnvironmentFact(ServerVariable)]
    public Task An_adopted_and_revoked_certificate_is_on_the_crl_as_a_certificate_and_its_tombstone_is_gone()
        => WithDatabaseAsync("modularca_adopt", async connection =>
        {
            await using var db = Open(connection);
            var ca = await SeedCaAsync(db, "adopt-ca");
            var crls = Crls(db, connection, ca.Material);
            var service = new RevokedSerialService(db, crls, NullLogger<RevokedSerialService>.Instance);
            var lost = new BigInteger("0A1B2C3D4E5F", 16);
            var certificate = ca.Material.Issue(lost, "CN=lost.example");
            var pem = ModularCA.Shared.Utils.CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE");

            var tombstone = await service.RecordTombstoneAsync(ca.CaId, "A1B2C3D4E5F", RevocationReason.KeyCompromise, null, "serial only, for now", null, "admin");
            var adopted = await service.AdoptCertificateAsync(ca.CaId, pem, "the subscriber sent it", null, null, "admin");

            Assert.True(adopted.FromTombstone);
            Assert.Empty(await db.RevokedSerialTombstones.AsNoTracking().ToListAsync());
            var row = await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == adopted.Certificate.CertificateId);
            Assert.True(row.Revoked);
            Assert.NotNull(row.AdoptedAt);
            // PostgreSQL keeps microseconds; the date moved across unchanged.
            Assert.InRange(Math.Abs((row.RevocationDate!.Value - tombstone.Tombstone.RevocationDate).TotalMilliseconds), 0.0, 1.0);

            // One entry for the serial, now from the certificate row; and a second adoption is refused.
            var full = ParseCrl(await crls.GenerateCrlAsync(ca.CaCertificateId));
            Assert.Single(full.GetRevokedCertificates());
            Assert.Equal(CrlReason.KeyCompromise, ReasonOf(full.GetRevokedCertificate(lost)));
            await Assert.ThrowsAsync<ResourceConflictException>(() => service.AdoptCertificateAsync(ca.CaId, pem, "again", null, null, "admin"));
        });
}
