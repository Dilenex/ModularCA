using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Helpers;

/// <summary>
/// What cross-certification publishes (<c>docs/plans/ca-rekey-design.md</c>, section 8): a root's
/// cross-certificates, each its active key certified by another root of the instance.
/// </summary>
public static partial class CaKeyRing
{
    /// <summary>A cross-certificate in service: its certificate row and its <c>CaCertificates</c> row.</summary>
    /// <param name="Certificate">The certificate row.</param>
    /// <param name="Row">The <c>CaCertificates</c> row, owned by the subject root.</param>
    public sealed record ServedCrossCertificate(CertificateEntity Certificate, CaCertificateEntity Row);

    /// <summary>
    /// Whether <paramref name="db"/>'s model maps what cross-certificates need
    /// (<see cref="CaCertificateEntity.IssuerCertificateAuthorityId"/>, <see cref="CaCertificateEntity.InChains"/>);
    /// false only for a context built for an older schema.
    /// </summary>
    public static bool CrossIsMapped(ModularCADbContext db)
        => db.Model.FindEntityType(typeof(CaCertificateEntity))?.FindProperty(nameof(CaCertificateEntity.InChains)) != null;

    /// <summary>
    /// The cross-certificates of root CA <paramref name="rootCaId"/> that are in service, newest
    /// first: over the root's active key (the key of its current certificate while it has no
    /// generation row yet), neither withdrawn, revoked nor expired, while the root's current
    /// certificate is not revoked, and issued by a root of this instance that is not deleted and
    /// whose certificate that signed it is not revoked. Empty for an intermediate, a root whose
    /// current certificate is revoked, and a context built for a schema without
    /// cross-certificates. Served in the root's EST <c>cacerts</c>; the
    /// one with <see cref="CaCertificateEntity.InChains"/> on is the root's chain bridge
    /// (<see cref="ChainBridgeAsync"/>).
    /// </summary>
    public static async Task<List<ServedCrossCertificate>> CrossCertificatesAsync(ModularCADbContext db, Guid rootCaId, DateTime now, CancellationToken ct = default)
    {
        if (!IsMapped(db) || !LinksAreMapped(db) || !CrossIsMapped(db))
            return [];
        var root = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate)
            .FirstOrDefaultAsync(c => c.Id == rootCaId && c.ParentCaId == null && !c.IsSshCa, ct);
        // A root whose own certificate is revoked (a compromise) is served through no other root.
        if (root?.Certificate == null || root.Certificate.Revoked)
            return [];
        var activeKey = await db.CaKeyGenerations.AsNoTracking()
            .Where(g => g.CertificateAuthorityId == rootCaId && g.State == CaKeyGenerationEntity.StateActive)
            .Select(g => g.KeyId)
            .FirstOrDefaultAsync(ct)
            ?? CurrentKeyId(root.Certificate);
        if (activeKey == null)
            return [];
        var rows = await (from h in db.CaCertificates.AsNoTracking()
                          join c in db.Certificates.AsNoTracking() on h.CertificateId equals c.CertificateId
                          join issuer in db.CertificateAuthorities.AsNoTracking() on h.IssuerCertificateAuthorityId equals (Guid?)issuer.Id
                          join signer in db.Certificates.AsNoTracking() on c.IssuerCertificateId equals (Guid?)signer.CertificateId
                          where h.CertificateAuthorityId == rootCaId && h.Kind == CaCertificateEntity.KindCross && h.KeyId == activeKey
                                && h.WithdrawnAt == null && !c.Revoked && c.NotAfter > now
                                && issuer.Id != rootCaId && issuer.ParentCaId == null && !issuer.IsDeleted && !signer.Revoked
                          orderby h.ActivatedAt descending
                          select new { c, h }).ToListAsync(ct);
        return rows.Select(r => new ServedCrossCertificate(r.c, r.h)).ToList();
    }

    /// <summary>
    /// The CA certificate under which the CRL that lists cross-certificate <paramref name="history"/>
    /// is kept: the head of the signing root's key generation named by
    /// <see cref="CaCertificateEntity.SignerKeyId"/> while that key signs CRLs (active or
    /// revocation-only); <paramref name="issuerCertificateId"/>, the certificate's own issuer link,
    /// when no generation records the key; null when the key signs no CRL any more (retired or
    /// abandoned).
    /// </summary>
    public static async Task<Guid?> CrossCrlHeadAsync(ModularCADbContext db, CaCertificateEntity history, Guid? issuerCertificateId, CancellationToken ct = default)
    {
        var signerGeneration = history.IssuerCertificateAuthorityId is Guid issuerId && history.SignerKeyId is { } signerKeyId
            ? await GenerationOfKeyAsync(db, issuerId, signerKeyId, ct)
            : null;
        if (signerGeneration == null)
            return issuerCertificateId;
        return signerGeneration.State is CaKeyGenerationEntity.StateActive or CaKeyGenerationEntity.StateRevocationOnly
            ? signerGeneration.HeadCertificateId
            : null;
    }

    /// <summary>
    /// The cross-certificate rows not yet withdrawn that involve key <paramref name="keyId"/> of CA
    /// <paramref name="caId"/>, tracked for change: those over the key (the CA is the certified
    /// root) and those the key signed (the CA is the signing root). Empty for a context built for a
    /// schema without cross-certificates.
    /// </summary>
    public static async Task<List<CaCertificateEntity>> CrossCertificatesOfKeyAsync(ModularCADbContext db, Guid caId, string keyId, CancellationToken ct = default)
    {
        if (!CrossIsMapped(db))
            return [];
        return await db.CaCertificates
            .Where(h => h.Kind == CaCertificateEntity.KindCross && h.WithdrawnAt == null
                        && ((h.CertificateAuthorityId == caId && h.KeyId == keyId) || (h.IssuerCertificateAuthorityId == caId && h.SignerKeyId == keyId)))
            .ToListAsync(ct);
    }

    /// <summary>The key id of a stored certificate, read from its DER or else its PEM; null when it cannot be read.</summary>
    private static string? CurrentKeyId(CertificateEntity row)
    {
        try
        {
            var certificate = row.RawCertificate is { Length: > 0 }
                ? new Org.BouncyCastle.X509.X509Certificate(row.RawCertificate)
                : ModularCA.Shared.Utils.CertificateUtil.ParseFromPem(row.Pem);
            return KeyIdOf(certificate);
        }
        catch (Exception)
        {
            return null;
        }
    }
}
