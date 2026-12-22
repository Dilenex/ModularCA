using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Models;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// The expiry the enrollment protocols (<see cref="Enrollment.EnrollmentPipeline"/>), the public
/// enrollment page and cert-manager ask issuance for when the client names none.
/// <para>
/// When the effective certificate profile has a default validity in force
/// (<see cref="ValidityDefaultRule.InForce"/>, which gives an end-entity profile with none 365 days
/// when its maximum allows it), none: issuance gives the default, held within the profile's limits
/// (<see cref="IssuanceValidationService.DefaultNotAfter"/>). When it has none, the lesser of the effective maximum and the stored row's own maximum (a year
/// when the row's is blank), measured from <c>notBefore</c>. Until 0.4.7 these paths asked for the
/// stored row's maximum, so a profile that inherits a longer maximum and leaves its own blank was
/// issued a year; it still is, and a certificate is never longer than it was before an upgrade.
/// A row whose own maximum exceeded the effective one was refused before; it is now issued for the
/// effective maximum.
/// </para>
/// </summary>
public static class UnnamedExpiry
{
    /// <summary>
    /// The expiry to ask issuance for, or null to let it give the profile's default validity, for a
    /// certificate of <paramref name="stored"/> starting at <paramref name="notBefore"/>, with the
    /// profile's inheritance read from <paramref name="db"/>.
    /// </summary>
    /// <param name="db">The database, for the profile's ancestors.</param>
    /// <param name="stored">The certificate profile row the request names.</param>
    /// <param name="notBefore">The start the request is issued with.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<DateTime?> NotAfterAsync(ModularCADbContext db, CertProfileEntity stored, DateTime notBefore, CancellationToken ct = default)
    {
        var resolver = new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance);
        return For(stored, resolver.ResolveLoaded(stored, await resolver.EffectiveParentOfAsync(stored, ct)), notBefore);
    }

    /// <summary>
    /// <see cref="NotAfterAsync"/> for a profile already resolved to <paramref name="effective"/>.
    /// </summary>
    /// <param name="stored">The certificate profile row the request names.</param>
    /// <param name="effective">That row with its inheritance applied.</param>
    /// <param name="notBefore">The start the request is issued with.</param>
    public static DateTime? For(CertProfileEntity stored, EffectiveCertProfile effective, DateTime notBefore)
    {
        if (ValidityDefaultRule.InForce(effective.ValidityPeriodDefault, effective.Name, effective.IsCaProfile, effective.ValidityPeriodMax) != null)
            return null;
        var start = CertificateValidityUtil.AsUtc(notBefore);
        var own = start.Add(Iso8601ParserUtil.ParseIso8601(stored.ValidityPeriodMax ?? "P1Y"));
        var maximum = start.Add(Iso8601ParserUtil.ParseIso8601(effective.ValidityPeriodMax ?? "P1Y"));
        return own < maximum ? own : maximum;
    }
}
