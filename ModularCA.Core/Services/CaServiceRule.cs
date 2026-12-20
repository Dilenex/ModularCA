using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services;

/// <summary>
/// The one rule for a CA that is taken out of service, by disabling it or the space that holds it:
/// "A disabled CA stops issuing, but continues responding and revoking through the protocols it has
/// enabled." It stops everything that issues or leads to issuance, and the anonymous downloads of
/// its certificates. It keeps, through the protocols switched on for it: revocation requests, CRLs
/// and OCSP, and answers about what already exists. A protocol switched off for the CA or the
/// instance stays off. Every protocol path asks this class, through <see cref="CaResolverService"/>.
/// </summary>
public static class CaServiceRule
{
    /// <summary>The detail a protocol gives when it refuses a request that would issue at a CA out of service.</summary>
    public const string NotIssuing =
        "This CA is not issuing: it, or the space that holds it, is disabled. It still answers revocation and status requests.";

    /// <summary>The CAs of <paramref name="cas"/> that are in service: enabled, and not in a disabled space; the query form of <see cref="OutOfServiceAsync"/>.</summary>
    public static IQueryable<CertificateAuthorityEntity> InService(ModularCADbContext db, IQueryable<CertificateAuthorityEntity> cas)
        => cas.Where(ca => ca.IsEnabled && !db.Spaces.Any(s => s.Id == ca.SpaceId && !s.IsEnabled));

    /// <summary>Whether <paramref name="ca"/> is out of service: disabled itself, or in a disabled space.</summary>
    public static async Task<bool> OutOfServiceAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
        => !ca.IsEnabled
            || (ca.SpaceId is Guid spaceId && await db.Spaces.AsNoTracking().AnyAsync(s => s.Id == spaceId && !s.IsEnabled, ct));
}
