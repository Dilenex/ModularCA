using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Middleware;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// The decisions the two address families of the public CA certificate and CRL downloads share:
/// the long ones (<c>/api/v1/public/ca/{serial}</c>, <c>/api/v1/public/crl/{serial}</c>) and the
/// short ones a CA writes into the certificates it issues (<c>/ca/{serialOrLabel}</c>,
/// <c>/crl/{serialOrLabel}</c>). Both find a CA certificate the same way and refuse a withdrawn one
/// the same way, so the address a client follows does not decide what it is given. The certificate
/// downloads also answer 503 while the CA or its space is disabled; the CRL downloads do not, since a
/// CA taken out of service must keep publishing revocations until its certificates expire.
/// </summary>
internal static class PublicCaLookup
{
    /// <summary>
    /// The CA certificate with serial <paramref name="serial"/>, or null when no certificate has
    /// it, it is not a CA's (the same answer, so a leaf serial cannot be told from an unknown one),
    /// or it is withdrawn (<see cref="WithdrawnAsync"/>).
    /// </summary>
    public static async Task<CertificateInfoModel?> BySerialAsync(
        ICertificateStore certStore, ModularCADbContext db, string serial, CancellationToken ct)
    {
        var cert = await certStore.GetCertificateInfoAsync(serial);
        if (cert == null || !cert.IsCA)
            return null;
        return await WithdrawnAsync(db, cert.CertificateId, ct) ? null : cert;
    }

    /// <summary>
    /// The CA certificate <paramref name="serialOrLabel"/> names: by serial as
    /// <see cref="BySerialAsync"/> finds it, else by CA label, where a label names the certificate
    /// of the key the CA was created with and <c>{label}.g{n}</c> that of its generation n
    /// (<see cref="CaKeyRing.ResolveLabelAsync"/>). A serial that names a CA certificate that is
    /// withdrawn is not read again as a label. Null when nothing matches.
    /// </summary>
    public static async Task<CertificateInfoModel?> BySerialOrLabelAsync(
        ICertificateStore certStore, ModularCADbContext db, string serialOrLabel, CancellationToken ct)
    {
        var cert = await certStore.GetCertificateInfoAsync(serialOrLabel);
        // A non-CA match falls through to the label lookup and ends as null, so leaf serials
        // cannot be enumerated.
        if (cert != null && cert.IsCA)
            return await WithdrawnAsync(db, cert.CertificateId, ct) ? null : cert;

        if (await CaKeyRing.ResolveLabelAsync(db, serialOrLabel, ct) is Guid caCertificateId)
        {
            var caCert = await certStore.GetCertificateByIdAsync(caCertificateId);
            if (caCert != null && caCert.IsCA && !await WithdrawnAsync(db, caCert.CertificateId, ct))
                return caCert;
        }
        return null;
    }

    /// <summary>
    /// Whether the CA's history records certificate <paramref name="certificateId"/> as withdrawn:
    /// a link certificate of a root re-key taken out of service, or a certificate of an abandoned
    /// root re-key. A withdrawn certificate is not served by serial or label at any address.
    /// </summary>
    public static Task<bool> WithdrawnAsync(ModularCADbContext db, Guid certificateId, CancellationToken ct)
        => CaKeyRing.LinksAreMapped(db)
            ? db.CaCertificates.AsNoTracking().AnyAsync(h => h.CertificateId == certificateId && h.WithdrawnAt != null, ct)
            : Task.FromResult(false);

    /// <summary>
    /// Whether certificate <paramref name="certificateId"/> belongs to a CA out of service, disabled
    /// itself or in a disabled space (<see cref="ModularCA.Core.Services.CaServiceRule"/>), whose
    /// anonymous certificate downloads stop. The owning CA is the one the CRL service and certificate access
    /// assign (<see cref="IssuerChainResolver.OwnerOf(ModularCADbContext, Guid)"/>): the CA whose
    /// current certificate it is, the one its history records it under, or, for a certificate
    /// superseded before that history existed, the CA with its subject and key. Where that gives no
    /// single CA, every CA row that names the certificate and every CA with a key generation it heads
    /// is a candidate, and the certificate is held back when any of them is disabled, so the answer
    /// does not depend on row order. A certificate of no CA, or of a deleted CA, is not held back.
    /// Revoked, expired and retired certificates are judged by their CA like any other.
    /// </summary>
    public static async Task<bool> CaDisabledAsync(ModularCADbContext db, Guid certificateId, CancellationToken ct)
    {
        List<Guid> candidates;
        if (IssuerChainResolver.OwnerOf(db, certificateId) is { } owner)
        {
            candidates = [owner.CaId];
        }
        else
        {
            candidates = await db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.CertificateId == certificateId)
                .Select(c => c.Id)
                .ToListAsync(ct);
            if (CaKeyRing.IsMapped(db))
                candidates.AddRange(await db.CaKeyGenerations.AsNoTracking()
                    .Where(g => g.HeadCertificateId == certificateId)
                    .Select(g => g.CertificateAuthorityId)
                    .ToListAsync(ct));
            if (candidates.Count == 0)
                return false;
        }

        var cas = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => candidates.Contains(c.Id))
            .ToListAsync(ct);
        foreach (var ca in cas)
            if (await ModularCA.Core.Services.CaServiceRule.OutOfServiceAsync(db, ca, ct))
                return true;
        return false;
    }

    /// <summary>
    /// The answer for a CA certificate download held back by <see cref="CaDisabledAsync"/>: 503 with
    /// the body and media type the instance-wide protocol switches answer with.
    /// </summary>
    public static IActionResult Unavailable() => new ContentResult
    {
        StatusCode = StatusCodes.Status503ServiceUnavailable,
        ContentType = ProtocolFeatureGateMiddleware.UnavailableContentType,
        Content = ProtocolFeatureGateMiddleware.UnavailableBody,
    };
}
