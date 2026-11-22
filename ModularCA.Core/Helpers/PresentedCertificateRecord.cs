using Microsoft.EntityFrameworkCore;
using ModularCA.Database;

namespace ModularCA.Core.Helpers;

/// <summary>
/// What this instance has on record for a certificate presented as a credential, under the CA
/// that issued it.
/// </summary>
/// <param name="OnRecord">A certificate row with the serial exists under the issuer. False means nothing shows the certificate is still good.</param>
/// <param name="Revoked">A matching row is revoked or on hold, or the serial is recorded as revoked with no certificate row (a tombstone).</param>
/// <param name="Retired">A matching row is retired.</param>
public readonly record struct PresentedCertificateStanding(bool OnRecord, bool Revoked, bool Retired);

/// <summary>
/// The one read of a presented certificate's standing for the enrollment protocols that accept a
/// certificate this CA issued as the credential for a renewal (EST, SCEP, CMP).
/// <para>
/// It follows the rule <see cref="MtlsCredentialStatus.PresentedCertificateRefusalAsync"/> and
/// MSAE renewal already apply: a certificate is good only when its row is on record and not
/// revoked. A serial revoked with no certificate row, which is what a restore from an older backup
/// leaves (<c>RevokedSerialService</c>), is revoked, as the CRL and the OCSP responder already
/// answer; and a certificate with no row at all is not known to be good.
/// </para>
/// </summary>
public static class PresentedCertificateRecord
{
    /// <summary>
    /// Reads the standing of the certificate with <paramref name="storedSerial"/> issued under
    /// <paramref name="issuerScope"/>. Certificate rows with no issuer link (written before the
    /// link existed) are considered too, so the read fails closed for them. Tombstones are matched
    /// as the OCSP responder matches them: by the stored serial, under the issuer's certificates.
    /// </summary>
    /// <param name="db">The context to read through.</param>
    /// <param name="storedSerial">
    /// The serial in stored form, upper-case hex in whole octets
    /// (<see cref="ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup"/> or
    /// <see cref="ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(Org.BouncyCastle.Math.BigInteger)"/>).
    /// </param>
    /// <param name="issuerScope">
    /// Every certificate the issuing CA has had over its key
    /// (<see cref="IssuerChainResolver.SameKeyScopeAsync"/>); empty when the issuer is not known.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<PresentedCertificateStanding> ReadAsync(
        ModularCADbContext db, string storedSerial, List<Guid> issuerScope, CancellationToken ct = default)
    {
        var rows = await db.Certificates.AsNoTracking()
            .Where(c => c.SerialNumber == storedSerial
                && (c.IssuerCertificateId == null || issuerScope.Contains(c.IssuerCertificateId.Value)))
            .Select(c => new { c.Revoked, c.RetiredAt })
            .ToListAsync(ct);
        var tombstoned = issuerScope.Count > 0
            && await db.RevokedSerialTombstones.AsNoTracking()
                .AnyAsync(t => t.SerialNumber == storedSerial && issuerScope.Contains(t.CaCertificateId), ct);
        return new PresentedCertificateStanding(
            OnRecord: rows.Count > 0,
            Revoked: tombstoned || rows.Any(r => r.Revoked),
            Retired: rows.Any(r => r.RetiredAt != null));
    }
}
