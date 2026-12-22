using ModularCA.Shared.Enums;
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

    /// <summary>
    /// The console's reissue of one certificate, which may give it new names. A reissue that
    /// keeps the subject and subject alternative names of the certificate it replaces is issued
    /// at once and the predecessor revoked as superseded, as a single reissue always was. One
    /// that changes a name, when a request made by hand under the request's profiles needs an
    /// approver, is not issued: after every check a reissue makes, it is stored as a new request
    /// awaiting approval (<see cref="ReissueOutcome.HeldForApprovalRequestId"/>), made by
    /// <see cref="ReissueByHand.RequesterUserId"/>, over the same key, naming the certificate it
    /// replaces; the predecessor is left as it is. A refusal is thrown as the single reissue throws it.
    /// </summary>
    /// <param name="reissue">The certificate, the new validity and names, and who asks.</param>
    /// <param name="cancellationToken">Cancellation, observed before anything is signed.</param>
    Task<ReissueOutcome> ReissueByHandAsync(ReissueByHand reissue, CancellationToken cancellationToken = default);

    /// <summary>
    /// Issues a stored request as issuance does. For a request that supersedes a certificate
    /// (a reissue under new names that waited for approval), that certificate is marked reissued
    /// with the replacement and, when <paramref name="revokeReplaced"/>, revoked as superseded once
    /// the replacement has committed; one already revoked or expired is not revoked again, and one
    /// already replaced refuses the issuance. For any other request <paramref name="revokeReplaced"/>
    /// changes nothing.
    /// </summary>
    /// <param name="csrId">The request.</param>
    /// <param name="notBefore">The start, or null for now.</param>
    /// <param name="notAfter">The end, or null for the profile's default.</param>
    /// <param name="ceilingEnforcement">Whether the space's validity ceiling may refuse.</param>
    /// <param name="revokeReplaced">Whether the certificate the request supersedes is revoked.</param>
    /// <param name="actor">Who the revocation is recorded under.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    Task<IssuanceResult> IssueReplacementAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
        ValidityCeilingEnforcement ceilingEnforcement, bool revokeReplaced, RevocationActor? actor, CancellationToken cancellationToken = default);
}

/// <summary>
/// A reissue asked for in the console: the certificate (by id, serial or the request that issued
/// it, the first given), the new validity and names, and the person asking.
/// </summary>
public sealed record ReissueByHand
{
    /// <summary>The certificate to replace, by id.</summary>
    public Guid? CertificateId { get; init; }

    /// <summary>The certificate to replace, by serial.</summary>
    public string? SerialNumber { get; init; }

    /// <summary>The request whose certificate is replaced.</summary>
    public Guid? RequestId { get; init; }

    /// <summary>The replacement's start; null for now.</summary>
    public DateTime? NotBefore { get; init; }

    /// <summary>The replacement's end; null for the profile's default.</summary>
    public DateTime? NotAfter { get; init; }

    /// <summary>A new subject; null keeps the current one.</summary>
    public string? NewSubjectDn { get; init; }

    /// <summary>New subject alternative names; null keeps the current ones, an empty list removes them.</summary>
    public List<string>? NewSans { get; init; }

    /// <summary>Who asks: the requester of a request stored for approval, who cannot approve it.</summary>
    public Guid RequesterUserId { get; init; }

    /// <summary>Whether the space's validity ceiling may refuse rather than shorten.</summary>
    public ValidityCeilingEnforcement CeilingEnforcement { get; init; } = ValidityCeilingEnforcement.HonourSpacePolicy;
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
/// <param name="HeldForApprovalRequestId">
/// Set when nothing was issued because the reissue changes a name under a profile that needs an
/// approver: the request stored in its place, awaiting approval
/// (<see cref="ICertificateReissueService.ReissueByHandAsync"/>).
/// </param>
public sealed record ReissueOutcome(
    IssuanceResult? Issuance,
    Guid? NewCertificateId,
    string? NewSerialNumber,
    IReadOnlyList<Diagnostic> Diagnostics,
    bool PredecessorRevoked = false,
    Exception? PredecessorRevocationFailure = null,
    Guid? HeldForApprovalRequestId = null);
