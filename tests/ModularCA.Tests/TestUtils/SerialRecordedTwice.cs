using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// The upgrade to 0.4.6 as a revocation path's own test fixture is taken through it: given the
/// fixture's database and the two rows of a certificate recorded twice, it leaves the database
/// as the upgrade leaves it.
/// </summary>
/// <param name="db">The fixture's database.</param>
/// <param name="revokedRowId">The row that is revoked and holds the serial in the minimal form of 0.4.5.</param>
/// <param name="duplicateRowId">The row that is not revoked and holds the same serial in whole octets.</param>
internal delegate Task SerialUpgrade(ModularCADbContext db, Guid revokedRowId, Guid duplicateRowId);

/// <summary>
/// The state the 0.4.6 serial migration must never leave a revocation path looking at: one
/// certificate recorded twice under one issuer, revoked on the row in the form 0.4.5 wrote and
/// good on a second row in whole octets. A path that asks for the stored form alone finds the
/// second row and reads "not revoked".
/// </summary>
internal static class SerialRecordedTwice
{
    /// <summary>
    /// Records <paramref name="row"/> twice. The row itself becomes the old record: revoked, its
    /// serial in the minimal form. A copy of it, with a new id, is the second record: not
    /// revoked, the serial in whole octets. The serial must be one the two forms differ for (a
    /// first octet below <c>0x10</c>). Saves, and returns the two ids.
    /// </summary>
    /// <param name="db">The database the row is in, or has been added to.</param>
    /// <param name="row">A certificate row, not revoked.</param>
    public static (Guid Revoked, Guid Duplicate) Record(ModularCADbContext db, CertificateEntity row)
    {
        var whole = CertificateUtil.NormalizeSerialForLookup(row.SerialNumber);
        var minimal = CertificateUtil.MinimalSerial(whole);
        Assert.NotEqual(whole, minimal);
        Assert.False(row.Revoked);

        var duplicate = (CertificateEntity)db.Entry(row).CurrentValues.ToObject();
        duplicate.CertificateId = Guid.NewGuid();
        duplicate.SerialNumber = whole;
        db.Certificates.Add(duplicate);

        row.SerialNumber = minimal;
        row.Revoked = true;
        row.RevocationReason = nameof(RevocationReason.KeyCompromise);
        row.RevocationDate = DateTime.UtcNow.AddHours(-1);
        db.SaveChanges();
        return (row.CertificateId, duplicate.CertificateId);
    }
}
