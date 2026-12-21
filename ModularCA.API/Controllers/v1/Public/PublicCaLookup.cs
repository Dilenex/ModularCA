using Microsoft.EntityFrameworkCore;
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
/// the same way, so the address a client follows does not decide what it is given. A CA out of
/// service (disabled, in a disabled space or beneath a disabled CA) is served like any other at
/// both: "A disabled CA stops issuing, but continues responding and revoking through the protocols
/// it has enabled", and providing its certificate and CRLs counts as answering.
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
}
