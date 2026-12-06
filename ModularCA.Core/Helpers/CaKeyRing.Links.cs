using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Helpers;

/// <summary>
/// What a root re-key publishes (<c>docs/plans/ca-rekey-design.md</c>, section 2.3): the root's
/// certificates over each in-service key and the link certificates between them.
/// </summary>
public static partial class CaKeyRing
{
    /// <summary>
    /// The rollover set of root CA <paramref name="rootCaId"/> (RFC 4210 section 4.4): the head of
    /// every generation that is active, revocation-only or staged, oldest key first, then the
    /// <see cref="CaCertificateEntity.KindLinkOldWithNew"/> and
    /// <see cref="CaCertificateEntity.KindLinkNewWithOld"/> links between them. A certificate that
    /// is withdrawn, revoked or expired is left out. Empty for an intermediate, a CA with one key,
    /// and a context built for a schema without link certificates.
    /// </summary>
    public static async Task<List<CertificateEntity>> RolloverSetAsync(ModularCADbContext db, Guid rootCaId, DateTime now, CancellationToken ct = default)
    {
        if (!IsMapped(db) || !LinksAreMapped(db))
            return [];
        if (!await db.CertificateAuthorities.AsNoTracking().AnyAsync(c => c.Id == rootCaId && c.ParentCaId == null && !c.IsSshCa, ct))
            return [];
        var generations = await db.CaKeyGenerations.AsNoTracking()
            .Where(g => g.CertificateAuthorityId == rootCaId
                        && (g.State == CaKeyGenerationEntity.StateActive || g.State == CaKeyGenerationEntity.StateRevocationOnly || g.State == CaKeyGenerationEntity.StateStaged))
            .OrderBy(g => g.Generation)
            .ToListAsync(ct);
        if (generations.Count < 2)
            return [];
        var keys = generations.Select(g => g.KeyId).ToList();
        var heads = generations.Select(g => g.HeadCertificateId).ToList();
        var withdrawn = await db.CaCertificates.AsNoTracking()
            .Where(h => h.CertificateAuthorityId == rootCaId && h.WithdrawnAt != null)
            .Select(h => h.CertificateId)
            .ToListAsync(ct);
        var links = await (from h in db.CaCertificates.AsNoTracking()
                           join c in db.Certificates.AsNoTracking() on h.CertificateId equals c.CertificateId
                           where h.CertificateAuthorityId == rootCaId && h.WithdrawnAt == null
                                 && (h.Kind == CaCertificateEntity.KindLinkOldWithNew || h.Kind == CaCertificateEntity.KindLinkNewWithOld)
                                 && keys.Contains(h.KeyId) && h.SignerKeyId != null && keys.Contains(h.SignerKeyId)
                                 && !c.Revoked && c.NotAfter > now
                           orderby h.Kind == CaCertificateEntity.KindLinkOldWithNew ? 0 : 1, h.ActivatedAt
                           select c).ToListAsync(ct);
        var headRows = await db.Certificates.AsNoTracking().Where(c => heads.Contains(c.CertificateId)).ToListAsync(ct);
        var set = heads.Select(id => headRows.FirstOrDefault(c => c.CertificateId == id))
            .Where(c => c != null && !c.Revoked && c.NotAfter > now && !withdrawn.Contains(c.CertificateId))
            .Select(c => c!)
            .ToList();
        set.AddRange(links);
        return set;
    }

    /// <summary>
    /// The bridge an enrollment chain ending at root certificate
    /// <paramref name="rootHeadCertificateId"/> carries, while that certificate is the head of the
    /// root's active key. One bridge at most, chosen by the operator's switches: the
    /// <see cref="CaCertificateEntity.KindLinkNewWithOld"/> link (section 2.3) while the
    /// generation's <see cref="CaKeyGenerationEntity.LinkInChains"/> is on, an earlier key is still
    /// revocation-only (relying parties may hold only its certificate), and the link is neither
    /// withdrawn, revoked nor expired; else the newest cross-certificate of the root that is in
    /// service (<see cref="CrossCertificatesAsync"/>) with <see cref="CaCertificateEntity.InChains"/>
    /// on (section 8), which also holds for a root that has no generation row yet and whose
    /// current certificate this is. Null otherwise.
    /// </summary>
    public static async Task<CertificateEntity?> ChainBridgeAsync(ModularCADbContext db, Guid rootHeadCertificateId, DateTime now, CancellationToken ct = default)
    {
        if (!IsMapped(db) || !LinksAreMapped(db))
            return null;
        var active = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.HeadCertificateId == rootHeadCertificateId && g.State == CaKeyGenerationEntity.StateActive, ct);
        if (active == null)
        {
            // A root with no generation row yet has no links; its current certificate is its head.
            var unrecorded = await db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.CertificateId == rootHeadCertificateId && c.ParentCaId == null && !c.IsSshCa
                            && !db.CaKeyGenerations.Any(g => g.CertificateAuthorityId == c.Id))
                .Select(c => (Guid?)c.Id)
                .FirstOrDefaultAsync(ct);
            return unrecorded is Guid rootCaId
                ? (await CrossCertificatesAsync(db, rootCaId, now, ct)).FirstOrDefault(c => c.Row.InChains)?.Certificate
                : null;
        }
        if (!await db.CertificateAuthorities.AsNoTracking().AnyAsync(c => c.Id == active.CertificateAuthorityId && c.ParentCaId == null, ct))
            return null;
        if (active.LinkInChains && await LinkBridgeAsync(db, active, now, ct) is { } link)
            return link;
        return (await CrossCertificatesAsync(db, active.CertificateAuthorityId, now, ct)).FirstOrDefault(c => c.Row.InChains)?.Certificate;
    }

    /// <summary>The <c>NewWithOld</c> link of <paramref name="active"/>, the active generation of a root, while an earlier key is revocation-only; null otherwise.</summary>
    private static async Task<CertificateEntity?> LinkBridgeAsync(ModularCADbContext db, CaKeyGenerationEntity active, DateTime now, CancellationToken ct)
    {
        var earlier = await db.CaKeyGenerations.AsNoTracking()
            .Where(g => g.CertificateAuthorityId == active.CertificateAuthorityId && g.State == CaKeyGenerationEntity.StateRevocationOnly)
            .Select(g => g.KeyId)
            .ToListAsync(ct);
        if (earlier.Count == 0)
            return null;
        return await (from h in db.CaCertificates.AsNoTracking()
                      join c in db.Certificates.AsNoTracking() on h.CertificateId equals c.CertificateId
                      where h.CertificateAuthorityId == active.CertificateAuthorityId && h.Kind == CaCertificateEntity.KindLinkNewWithOld
                            && h.KeyId == active.KeyId && h.SignerKeyId != null && earlier.Contains(h.SignerKeyId)
                            && h.WithdrawnAt == null && !c.Revoked && c.NotAfter > now
                      orderby h.ActivatedAt descending
                      select c).FirstOrDefaultAsync(ct);
    }
}
