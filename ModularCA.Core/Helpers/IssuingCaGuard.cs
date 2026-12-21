using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Helpers;

/// <summary>
/// The single refusal every path that signs beneath a CA runs first: issuance, reissue,
/// auto-renewal and intermediate creation. A CA that is revoked (any reason, including
/// certificateHold), outside its validity window, disabled, deleted or unregistered does not sign,
/// nor does a CA beneath a CA that is disabled or in a disabled space
/// (<see cref="ModularCA.Core.Services.CaServiceRule"/>), except for the CA's own OCSP responder
/// certificate (<see cref="ModularCA.Core.Services.CaServiceRule.OwnOcspResponderExceptionAsync"/>).
/// </summary>
public static class IssuingCaGuard
{
    /// <summary>
    /// Refuses with a <see cref="ConfigurationValidationException"/> when the CA whose certificate
    /// row is <paramref name="caCertRow"/> may not sign, and otherwise returns its authority row.
    /// A CA stopped by a CA above it is refused with <c>IssuingCaDisabled</c>, in words that name
    /// neither that CA nor its space (the log names them); the CA's own space is left to the
    /// issuance scope check, which refuses with <c>SpaceDisabled</c>.
    /// The authority row is looked up past the soft-delete query filter: the guard judges the
    /// CA's own state, a deleted CA included.
    /// </summary>
    /// <param name="db">Context to resolve the authority row through.</param>
    /// <param name="caCertRow">The issuing CA's certificate row.</param>
    /// <param name="caCert">The parsed issuing CA certificate, authoritative for the validity window.</param>
    /// <param name="requireAuthority">
    /// False only on the CA creation seam, where the new CA's authority row is not committed yet;
    /// every other caller must find one.
    /// </param>
    /// <param name="utcNow">The instant validity is judged at.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <param name="ownOcspResponderException">
    /// True only for the CA's own OCSP responder certificate admitted by
    /// <see cref="ModularCA.Core.Services.CaServiceRule.OwnOcspResponderExceptionAsync"/>: a CA
    /// disabled, or stopped from above, is not refused for it. Revocation, validity, deletion and
    /// registration are judged as always.
    /// </param>
    /// <returns>The authority row, or null when none exists and <paramref name="requireAuthority"/> is false.</returns>
    public static async Task<CertificateAuthorityEntity?> EnsureUsableAsync(
        ModularCADbContext db, CertificateEntity caCertRow, X509Certificate caCert,
        bool requireAuthority, DateTime utcNow, CancellationToken cancellationToken = default, bool ownOcspResponderException = false)
    {
        if (caCertRow.Revoked)
            throw new ConfigurationValidationException(
                $"The issuing CA '{caCertRow.SubjectDN}' is revoked ({caCertRow.RevocationReason ?? "unspecified"}) and cannot sign.",
                ErrorCodes.IssuingCaRevoked);

        if (!caCert.IsValid(utcNow))
            throw new ConfigurationValidationException(
                $"The issuing CA '{caCertRow.SubjectDN}' is outside its validity ({caCert.NotBefore:O} to {caCert.NotAfter:O}) and cannot sign.",
                ErrorCodes.IssuingCaOutsideValidity);

        var rows = await db.CertificateAuthorities.IgnoreQueryFilters()
            .Where(c => c.CertificateId == caCertRow.CertificateId)
            .ToListAsync(cancellationToken);
        var ca = rows.FirstOrDefault(c => !c.IsDeleted);
        if (ca == null)
        {
            if (rows.Count > 0)
                throw new ConfigurationValidationException(
                    $"The issuing CA '{caCertRow.SubjectDN}' has been deleted and cannot sign.", ErrorCodes.IssuingCaDisabled);
            if (requireAuthority)
                throw new ConfigurationValidationException(
                    $"No certificate authority record names CA certificate {caCertRow.CertificateId}; it cannot sign.",
                    ErrorCodes.IssuingCaUnregistered);
            return null;
        }

        if (ownOcspResponderException)
            return ca;

        if (!ca.IsEnabled)
            throw new ConfigurationValidationException(
                $"The issuing CA '{ca.Name}' is disabled and cannot sign.", ErrorCodes.IssuingCaDisabled);

        // Disabling cascades: a CA beneath a disabled CA, or beneath one in a disabled space, does
        // not sign either. The CA's own space is judged by the issuance scope check. The refusal
        // reaches whoever asked, so it names neither the CA above nor its space; the log does.
        if (ca.ParentCaId != null && await ModularCA.Core.Services.CaServiceRule.StatusAsync(db, ca, cancellationToken) is { StoppedFromAbove: true } status)
        {
            Serilog.Log.Information("The issuing CA {CaId} ('{CaName}') refused to sign: {Cause}", ca.Id, ca.Name, status.Sentence());
            throw new ConfigurationValidationException(
                $"The issuing CA '{ca.Name}' cannot sign. {status.Sentence(causeVisible: false)}",
                ErrorCodes.IssuingCaDisabled);
        }

        return ca;
    }
}
