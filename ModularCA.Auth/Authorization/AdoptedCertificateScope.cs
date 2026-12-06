using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Auth.Authorization;

/// <summary>
/// The CA an adopted or restored certificate belongs to. Every other certificate names its CA
/// through its signing profile; a certificate adopted from outside (<see cref="CertificateEntity.AdoptedAt"/>)
/// has none, and belongs to the CA whose current certificate verified it, which adoption stored
/// in <see cref="CertificateEntity.IssuerCertificateId"/>. A certificate the node wrote back from
/// the signer's journal (<see cref="CertificateEntity.JournalRestoredAt"/>) has none either: it
/// belongs to the CA whose certificate, of any key generation, verified it, which the restore
/// stored there. Without this the CA-scoped revocation endpoints could not place such a
/// certificate under any CA, and only a caller with the capability at system scope could revoke it.
/// <para>
/// It answers for adopted and restored rows only. A row with neither a signing profile nor one
/// of the two marks keeps the behavior it had.
/// </para>
/// </summary>
public static class AdoptedCertificateScope
{
    /// <summary>
    /// The CA and space of adopted or restored certificate <paramref name="certificate"/>, or null
    /// when the row is neither, or its issuer is no certificate of a CA (for an adopted row: no
    /// CA's current certificate).
    /// </summary>
    public static async Task<(Guid CaId, Guid? SpaceId)?> CaOfAsync(ModularCADbContext db, CertificateEntity? certificate)
    {
        ArgumentNullException.ThrowIfNull(db);
        if (certificate == null || certificate.SigningProfileId != null || certificate.IssuerCertificateId is not Guid issuer)
            return null;
        if (certificate.AdoptedAt == null && certificate.JournalRestoredAt == null)
            return null;
        var ca = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .Where(c => c.CertificateId == issuer)
            .Select(c => new { c.Id, c.SpaceId })
            .FirstOrDefaultAsync();
        if (ca == null && certificate.JournalRestoredAt != null)
            ca = await db.CaCertificates.AsNoTracking()
                .Where(h => h.CertificateId == issuer)
                .Join(db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters(), h => h.CertificateAuthorityId, c => c.Id, (h, c) => new { c.Id, c.SpaceId })
                .FirstOrDefaultAsync();
        return ca == null ? null : (ca.Id, ca.SpaceId);
    }
}
