using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;

namespace ModularCA.Shared.Interfaces;

/// <summary>
/// Reissue of one certificate with options: the entry point of a caller that reissues many
/// (the bulk reissue). The issuance service implements it over the same code as its single
/// reissue, so a certificate is checked, signed, stored, linked and journaled the same way.
/// </summary>
public interface ICertificateReissueService
{
    /// <summary>
    /// Reissues <paramref name="certificateId"/> from its stored request, over the same subject
    /// key, as <paramref name="options"/> say. With <see cref="ReissueOptions.DryRun"/> every
    /// check is made and nothing is signed or written. A refusal is thrown as the single reissue
    /// throws it.
    /// </summary>
    /// <param name="certificateId">The certificate to replace.</param>
    /// <param name="options">The signing profile to issue under, what happens to the predecessor, and whether this is a dry run.</param>
    /// <param name="cancellationToken">Cancellation, observed before anything is signed.</param>
    Task<ReissueOutcome> ReissueAsync(Guid certificateId, ReissueOptions options, CancellationToken cancellationToken = default);
}

/// <summary>
/// How one certificate is reissued when the caller is not the single reissue action of the
/// console: under which signing profile, what happens to the certificate it replaces, and
/// whether anything is written at all.
/// </summary>
public sealed record ReissueOptions
{
    /// <summary>The options of the single reissue action: the request's own signing profile, the predecessor revoked as superseded.</summary>
    public static ReissueOptions Default { get; } = new();

    /// <summary>
    /// The signing profile to issue under, when it is not the one the certificate was issued
    /// under: a signing profile of another CA moves the certificate to that CA. Null keeps the
    /// request's own.
    /// </summary>
    public Guid? TargetSigningProfileId { get; init; }

    /// <summary>
    /// Whether the certificate being replaced is revoked as superseded once its replacement is
    /// stored. When false it stays valid until it expires and is only marked as reissued.
    /// </summary>
    public bool RevokePredecessor { get; init; } = true;

    /// <summary>
    /// Runs every check that can refuse the reissue and stops before the signer is asked:
    /// nothing is signed, stored, reserved, revoked or audited, and no alert is raised.
    /// </summary>
    public bool DryRun { get; init; }

    /// <summary>Who the revocation of the predecessor is recorded under; the system when null.</summary>
    public RevocationActor? Actor { get; init; }

    /// <summary>
    /// Revokes the predecessor without its notification and without regenerating the CRL: the
    /// caller regenerates the CRL itself, once for many revocations
    /// (<see cref="ICertificateRevocationService.RegenerateCrlsOfCaAsync"/>).
    /// </summary>
    public bool QuietRevocation { get; init; }
}

/// <summary>What a reissue did, or in a dry run would do.</summary>
/// <param name="Issuance">The new certificate and what was adjusted while issuing it; null in a dry run.</param>
/// <param name="NewCertificateId">The new certificate's row; null in a dry run.</param>
/// <param name="NewSerialNumber">The new certificate's serial; null in a dry run.</param>
/// <param name="Diagnostics">What issuance adjusted or would adjust (a shortened validity, a removed usage).</param>
/// <param name="PredecessorRevoked">Whether the replaced certificate was revoked as superseded by this reissue.</param>
/// <param name="PredecessorRevocationFailure">
/// Set when the replacement was issued and stored but revoking the certificate it replaces
/// failed: the replacement stands, and the predecessor has to be revoked by hand.
/// </param>
public sealed record ReissueOutcome(
    IssuanceResult? Issuance,
    Guid? NewCertificateId,
    string? NewSerialNumber,
    IReadOnlyList<Diagnostic> Diagnostics,
    bool PredecessorRevoked = false,
    Exception? PredecessorRevocationFailure = null);
