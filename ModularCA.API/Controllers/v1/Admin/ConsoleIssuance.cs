using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Issues the certificate of a stored request from the management console: the checks and the
/// issuance of <c>POST /api/v1/admin/certificates/issue</c>, which the one-step submission of the
/// upload and server-key routes (<c>issue=true</c>) runs too, so the two cannot drift apart.
/// </summary>
internal sealed class ConsoleIssuance(
    ModularCADbContext db,
    ICertificateIssuanceService issuance,
    ICertificateAccessService access,
    IAuditService audit,
    ICaGroupAuthorizationService authService,
    IHeldKeyService heldKeys,
    IProfileResolutionService profiles,
    ILogger<ConsoleIssuance> logger)
{
    /// <summary>The reason recorded on a request withdrawn because its one-step issuance failed.</summary>
    internal const string WithdrawnReason = "Withdrawn: the certificate could not be issued in the same step as the request.";

    /// <summary>What a one-step submission answers when the row it is handed is not one the caller just stored and may issue.</summary>
    internal const string NotThisSubmission = "This request is not one you just submitted on a certificate authority you may issue on; nothing was issued.";

    /// <summary>A certificate issued from a request, with its row.</summary>
    /// <param name="Result">What issuance answered.</param>
    /// <param name="Certificate">The stored certificate.</param>
    internal sealed record Issued(IssuanceResult Result, CertificateEntity Certificate);

    /// <summary>
    /// Null when the caller's <c>cert.revoke</c> space fence admits the CA the signing profile
    /// issues from, else 404. A signing profile with no CA admits only a system administrator.
    /// </summary>
    /// <param name="controller">The calling controller, for its request and its answers.</param>
    /// <param name="signingProfileId">The signing profile of the request.</param>
    public async Task<IActionResult?> FenceAsync(ControllerBase controller, Guid? signingProfileId)
    {
        var fence = SpaceFence.From(controller.HttpContext, Capabilities.CertRevoke);
        var info = await CaOfAsync(signingProfileId);
        if (info == null)
            return fence.IsSystemAdmin ? null : controller.NotFound();
        return fence.Allows(info.Value.SpaceId) ? null : controller.NotFound();
    }

    /// <summary>
    /// Null when <paramref name="userId"/> holds <c>profile.use</c> on both profiles, else 403 with
    /// the profile it lacks.
    /// </summary>
    /// <param name="controller">The calling controller, for its answers.</param>
    /// <param name="userId">The caller.</param>
    /// <param name="certProfileId">The certificate profile, or null for none.</param>
    /// <param name="signingProfileId">The signing profile, or null for none.</param>
    public async Task<IActionResult?> ProfileUseRefusalAsync(ControllerBase controller, Guid userId, Guid? certProfileId, Guid? signingProfileId)
    {
        if (certProfileId is Guid cert && !await authService.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, "CertProfile", cert))
            return controller.StatusCode(403, new { error = "You do not have profile.use access on this certificate profile." });
        if (signingProfileId is Guid signing && !await authService.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, "SigningProfile", signing))
            return controller.StatusCode(403, new { error = "You do not have profile.use access on this signing profile." });
        return null;
    }

    /// <summary>
    /// Refuses a one-step submission that, made by hand, needs an approver
    /// (<see cref="RequestProfileEnforcement.ByHandNeedsApprovalAsync"/>: its request profile
    /// requires approval, or EST, SCEP or CMP uses it), before anything is stored: such a request
    /// is submitted and approved by someone else first. Throws
    /// <see cref="ConfigurationValidationException"/> (<see cref="ErrorCodes.RequestProfileRefused"/>).
    /// </summary>
    /// <param name="requestProfileId">The request profile the submission names.</param>
    /// <param name="certProfileId">The certificate profile the submission names.</param>
    public async Task EnsureNoApprovalNeededAsync(Guid requestProfileId, Guid certProfileId)
    {
        if (await new RequestProfileEnforcement(db, profiles).ByHandNeedsApprovalAsync(requestProfileId, certProfileId))
            throw new ConfigurationValidationException(
                "A request made by hand under this request profile needs approval, so the certificate cannot be issued in the same step. Submit it as a request; someone else approves it before it is issued.",
                ErrorCodes.RequestProfileRefused);
    }

    /// <summary>
    /// Refuses the requester issuing their own request while it is <c>Pending</c> and a request
    /// made by hand under its profiles now needs an approver (<see cref="RequestProfileEnforcement.ByHandNeedsApprovalAsync"/>):
    /// one stored before the rule applied to it, by an earlier version or before EST, SCEP or CMP
    /// was pointed at its request profile. Another operator may still issue it. Throws
    /// <see cref="ConfigurationValidationException"/> (<see cref="ErrorCodes.RequestProfileRefused"/>).
    /// </summary>
    /// <param name="userId">The caller.</param>
    /// <param name="requestorUserId">Who made the request.</param>
    /// <param name="status">The request's status.</param>
    /// <param name="requestProfileId">Its request profile, or null.</param>
    /// <param name="certProfileId">Its certificate profile, or null.</param>
    /// <param name="ct">Cancellation.</param>
    private async Task EnsureRequesterMayIssueAsync(Guid userId, Guid? requestorUserId, string status, Guid? requestProfileId, Guid? certProfileId, CancellationToken ct)
    {
        if (requestorUserId != userId || status != "Pending")
            return;
        if (await new RequestProfileEnforcement(db, profiles).ByHandNeedsApprovalAsync(requestProfileId, certProfileId, ct))
            throw new ConfigurationValidationException(
                "A request made by hand under this request profile needs approval by someone other than the requester, so you cannot issue your own request. It waits for approval, or another operator issues it.",
                ErrorCodes.RequestProfileRefused);
    }

    /// <summary>
    /// The checks of the issue route for a stored request, then its issuance: a request the system
    /// wrote for one of its own certificates is refused (409), and so is one without
    /// <c>profile.use</c> on its profiles (403) or under a certificate profile the system keeps for
    /// its own certificates (400), and the requester's own <c>Pending</c> request that a request
    /// made by hand now needs an approver for (400, <see cref="EnsureRequesterMayIssueAsync"/>). A date left out is the one recorded on the request. The caller
    /// is given access to the certificate, and the issuance is audited: as
    /// <see cref="AuditActionType.CsrIssuedByRequester"/> when the caller made the request,
    /// otherwise as <see cref="AuditActionType.CertificateIssued"/>. The space fence is the
    /// caller's to check first (<see cref="FenceAsync"/>). For a one-step submission the stored row
    /// itself is checked again before anything is signed: it must be the caller's own, and the
    /// caller must hold the issuing right (<c>cert.revoke</c>) on its CA inside their spaces, as the
    /// issue route's filter asks of a request (403 or 404 otherwise). The issuance is what matters
    /// once it is done: a failure to give the caller access to the certificate or to write the
    /// audit entry is logged and does not turn the answer into an error. A certificate that cannot
    /// be found after issuance is answered 500.
    /// </summary>
    /// <param name="controller">The calling controller, for its request and its answers.</param>
    /// <param name="user">The caller.</param>
    /// <param name="csrId">The request to issue.</param>
    /// <param name="notBefore">The start asked for, or null for the one recorded on the request.</param>
    /// <param name="notAfter">The end asked for, or null for the one recorded on the request.</param>
    /// <param name="oneStep">Whether the request was submitted in the same call.</param>
    /// <param name="revokeReplaced">
    /// For a request that supersedes a certificate (<see cref="CertRequestEntity.SupersedesCertificateId"/>):
    /// whether that certificate is revoked as superseded once the replacement is issued; null or
    /// true revokes it, false keeps it valid and is audited as <see cref="AuditActionType.ReplacedCertificateKeptValid"/>.
    /// Ignored for any other request.
    /// </param>
    /// <returns>The refusal, or the certificate issued.</returns>
    public async Task<(IActionResult? Refusal, Issued? Done)> IssueAsync(ControllerBase controller, UserEntity user, Guid csrId,
        DateTime? notBefore, DateTime? notAfter, bool oneStep, bool? revokeReplaced = null)
    {
        var ct = controller.HttpContext.RequestAborted;
        var requested = await db.CertificateRequests.AsNoTracking()
            .Where(c => c.Id == csrId)
            .Select(c => new
            {
                c.RequestedNotBefore, c.RequestedNotAfter, c.CertProfileId, c.SigningProfileId, c.IsInfrastructureCert,
                c.RequestorUserId, c.RequestProfileId, c.ApprovalCount, c.Status, c.SupersedesCertificateId,
            })
            .FirstOrDefaultAsync(ct);
        if (requested == null)
            return (controller.NotFound(), null);
        if (oneStep && await OneStepRowRefusalAsync(controller, user.Id, csrId, requested.RequestorUserId, requested.SigningProfileId) is IActionResult notThis)
            return (notThis, null);
        if (requested.IsInfrastructureCert)
            throw CaServiceCertificates.ServiceRequestRefusal();
        if (await ProfileUseRefusalAsync(controller, user.Id, requested.CertProfileId, requested.SigningProfileId) is IActionResult refused)
            return (refused, null);
        if (requested.CertProfileId is Guid certProfileId)
            await InfrastructureCertProfiles.EnsureRequestableAsync(db, certProfileId, ct);
        await EnsureRequesterMayIssueAsync(user.Id, requested.RequestorUserId, requested.Status, requested.RequestProfileId, requested.CertProfileId, ct);

        // HonourSpacePolicy: this is the interactive admin path, so a space configured to refuse
        // over-long validity refuses here rather than handing back a certificate quietly shorter
        // than the operator asked for; the pre-flight tells them the ceiling beforehand.
        // A request that supersedes a certificate is issued through the reissue service, which
        // marks that certificate reissued and revokes it unless the caller keeps it valid.
        var revokesReplaced = revokeReplaced ?? true;
        // Revoking it is the caller's revocation, so it needs the revoking right on that
        // certificate's CA, inside the caller's spaces, as revoking it by hand would.
        if (requested.SupersedesCertificateId is Guid replacedId && revokesReplaced
            && (!await BodyTargetAuthorization.IsAllowedAsync(authService, new CaTargetResolver(db), user.Id, Capabilities.CertRevoke, CaTarget.Certificate, replacedId)
                || await FenceAsync(controller, await db.Certificates.AsNoTracking().Where(c => c.CertificateId == replacedId).Select(c => c.SigningProfileId).FirstOrDefaultAsync(ct)) is not null))
            return (controller.StatusCode(403, new { error = "You may not revoke the certificate this request replaces. Issue it keeping that certificate valid, or ask someone who may revoke it." }), null);
        var result = requested.SupersedesCertificateId is null
            ? await issuance.IssueCertificateAsync(
                csrId,
                notBefore ?? requested.RequestedNotBefore,
                notAfter ?? requested.RequestedNotAfter,
                ValidityCeilingEnforcement.HonourSpacePolicy)
            : await controller.HttpContext.RequestServices.GetRequiredService<ICertificateReissueService>().IssueReplacementAsync(
                csrId,
                notBefore ?? requested.RequestedNotBefore,
                notAfter ?? requested.RequestedNotAfter,
                ValidityCeilingEnforcement.HonourSpacePolicy,
                revokesReplaced,
                new RevocationActor(user.Id, user.Username, controller.HttpContext.Connection.RemoteIpAddress?.ToString()),
                ct);

        var serial = CertificateUtil.FormatSerialNumber(CertificateUtil.ParseFromPem(result.Pem).SerialNumber);
        var certificate = await db.Certificates.ResolveBySerialOrNullAsync(serial);
        if (certificate == null)
            return (controller.StatusCode(500, new { error = "The certificate was issued but could not be found in the database; look for it under Leaf Certificates." }), null);

        try
        {
            await access.SetPermissionsOnNewCertificate(certificate.CertificateId, user.Id);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Certificate {Serial} was issued from request {CsrId}, but the issuer {UserId} could not be given access to it.",
                certificate.SerialNumber, csrId, user.Id);
        }

        var byRequester = requested.RequestorUserId == user.Id;
        try
        {
            var ca = await CaOfAsync(certificate.SigningProfileId);
            await audit.LogAsync(byRequester ? AuditActionType.CsrIssuedByRequester : AuditActionType.CertificateIssued,
                user.Id, user.Username, "Certificate", certificate.SerialNumber,
                byRequester
                    ? new { CsrId = csrId, SubjectDN = certificate.SubjectDN, requested.RequestProfileId, OneStep = oneStep, requested.ApprovalCount }
                    : new { CsrId = csrId, SubjectDN = certificate.SubjectDN },
                controller.HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: ca?.CaId, spaceId: ca?.SpaceId);
        }
        catch (Exception ex)
        {
            // The certificate exists; the issuance service has audited it as issued. Say so in the log
            // rather than answer an error for a certificate the caller would then not know of.
            logger.LogError(ex, "Certificate {Serial} was issued from request {CsrId} by {UserId} (requester: {ByRequester}, one step: {OneStep}), but the {Action} audit entry could not be written.",
                certificate.SerialNumber, csrId, user.Id, byRequester, oneStep,
                byRequester ? nameof(AuditActionType.CsrIssuedByRequester) : nameof(AuditActionType.CertificateIssued));
        }

        if (requested.SupersedesCertificateId is Guid kept && !revokesReplaced)
        {
            try
            {
                var ca = await CaOfAsync(certificate.SigningProfileId);
                var replaced = await db.Certificates.AsNoTracking().Where(c => c.CertificateId == kept)
                    .Select(c => new { c.SerialNumber, c.SubjectDN }).FirstOrDefaultAsync(ct);
                await audit.LogAsync(AuditActionType.ReplacedCertificateKeptValid, user.Id, user.Username, "Certificate", replaced?.SerialNumber ?? kept.ToString(),
                    new { CsrId = csrId, ReplacedCertificateId = kept, ReplacedSubjectDN = replaced?.SubjectDN, ReplacementSerial = certificate.SerialNumber },
                    controller.HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca?.CaId, spaceId: ca?.SpaceId);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Certificate {Serial} was issued from request {CsrId} and the certificate it replaces was kept valid, but the audit entry could not be written.",
                    certificate.SerialNumber, csrId);
            }
        }

        return (null, new Issued(result, certificate));
    }

    /// <summary>
    /// The second look at the row a one-step submission is about to issue, against the row as
    /// stored rather than the submission: the caller made it, and holds <c>cert.revoke</c> on its CA
    /// (<see cref="BodyTargetAuthorization"/> with <see cref="CaTarget.Csr"/>, the issue route's
    /// rule) inside their spaces (<see cref="FenceAsync"/>). Null when it may be issued.
    /// </summary>
    /// <param name="controller">The calling controller, for its request and its answers.</param>
    /// <param name="userId">The caller.</param>
    /// <param name="csrId">The stored request.</param>
    /// <param name="requestorUserId">Who made it.</param>
    /// <param name="signingProfileId">Its signing profile.</param>
    private async Task<IActionResult?> OneStepRowRefusalAsync(ControllerBase controller, Guid userId, Guid csrId, Guid? requestorUserId, Guid? signingProfileId)
    {
        if (requestorUserId != userId
            || !await BodyTargetAuthorization.IsAllowedAsync(authService, new CaTargetResolver(db), userId, Capabilities.CertRevoke, CaTarget.Csr, csrId)
            || await FenceAsync(controller, signingProfileId) is not null)
            return new NotThisSubmissionResult();
        return null;
    }

    /// <summary>
    /// The 403 of <see cref="OneStepRowRefusalAsync"/>: the row is not one this submission may
    /// issue, so it is not withdrawn either (<see cref="IssueSubmittedAsync"/>).
    /// </summary>
    private sealed class NotThisSubmissionResult : ObjectResult
    {
        /// <summary>A 403 that says so.</summary>
        public NotThisSubmissionResult() : base(new { error = NotThisSubmission }) => StatusCode = 403;
    }

    /// <summary>
    /// The checks a one-step submission passes before anything is stored, besides the route's own
    /// <c>cert.revoke</c> on the CA: the signer can sign (503 otherwise), the CA is within the
    /// caller's spaces (404), the caller holds <c>profile.use</c> on both profiles (403), and a
    /// request made by hand under the profiles needs no approval (400
    /// <see cref="ErrorCodes.RequestProfileRefused"/>, thrown; <see cref="EnsureNoApprovalNeededAsync"/>). Null when the submission may go ahead.
    /// </summary>
    /// <param name="controller">The calling controller, for its request and its answers.</param>
    /// <param name="userId">The caller.</param>
    /// <param name="signingProfileId">The signing profile the submission names.</param>
    /// <param name="certProfileId">The certificate profile the submission names.</param>
    /// <param name="requestProfileId">The request profile the submission names.</param>
    public async Task<IActionResult?> OneStepRefusalAsync(ControllerBase controller, Guid userId, Guid signingProfileId, Guid certProfileId, Guid requestProfileId)
    {
        if (await ModularCA.API.Filters.RequireUnlockedSignerAttribute.RefusalAsync(controller.HttpContext) is ObjectResult locked)
            return locked;
        if (await FenceAsync(controller, signingProfileId) is IActionResult fenced)
            return fenced;
        if (await ProfileUseRefusalAsync(controller, userId, certProfileId, signingProfileId) is IActionResult refused)
            return refused;
        await EnsureNoApprovalNeededAsync(requestProfileId, certProfileId);
        return null;
    }

    /// <summary>
    /// Issues a request submitted in the same call (<see cref="IssueAsync"/> with the window
    /// recorded on it) and answers <see cref="ConsoleSubmissionAnswer"/>. When the issuance is
    /// refused or fails, the request is withdrawn (<see cref="WithdrawAsync"/>) before the refusal
    /// is answered or the failure goes on, so a one-step submission either issues or leaves nothing.
    /// </summary>
    /// <remarks>
    /// An error answer to a one-step submission means no certificate was issued, except a 500:
    /// when the issuance fails but the request turns out to have its certificate after all, the
    /// answer is the certificate, with a warning, not the failure. A 500 is answered when the
    /// certificate was issued but could not be found, and for a failure the server could not
    /// examine; the Requests page then says what became of the request. A withdrawal that fails
    /// is logged and does not replace the refusal or failure being answered.
    /// </remarks>
    /// <param name="controller">The calling controller, for its request and its answers.</param>
    /// <param name="user">The caller.</param>
    /// <param name="requestId">The request just stored.</param>
    /// <param name="keyHeld">Whether the CA holds the request's private key.</param>
    /// <param name="csr">The PKCS#10 request the server built, or null.</param>
    public async Task<IActionResult> IssueSubmittedAsync(ControllerBase controller, UserEntity user, Guid requestId, bool keyHeld, string? csr)
    {
        (IActionResult? Refusal, Issued? Done) outcome;
        try
        {
            outcome = await IssueAsync(controller, user, requestId, null, null, oneStep: true);
        }
        catch (Exception failure)
        {
            if (await IssuedAfterAllAsync(requestId) is { } certificate)
            {
                logger.LogError(failure, "Request {CsrId} was issued as certificate {Serial} in one step, but a later step failed.", requestId, certificate.SerialNumber);
                return Answer(requestId, keyHeld, csr, certificate, ["The certificate was issued, but a step after its issuance failed; an administrator can find the details in the server log."]);
            }
            await TryWithdrawAsync(controller, user, requestId);
            throw;
        }
        if (outcome.Refusal != null)
        {
            // A 500 here is a certificate issued and then not found: there is nothing to withdraw.
            // A row this submission may not issue is not its own to withdraw either.
            if (outcome.Refusal is not (NotThisSubmissionResult or ObjectResult { StatusCode: >= 500 }))
                await TryWithdrawAsync(controller, user, requestId);
            return outcome.Refusal;
        }
        var issued = outcome.Done!;
        return Answer(requestId, keyHeld, csr, issued.Certificate, issued.Result.Warnings);
    }

    /// <summary>The answer to a one-step submission whose certificate was issued.</summary>
    private OkObjectResult Answer(Guid requestId, bool keyHeld, string? csr, CertificateEntity certificate, IReadOnlyList<string>? warnings)
        => new(new
        {
            message = keyHeld
                ? "The certificate was issued; this request profile needs no separate approval. Download the certificate and key as one .pfx from the request."
                : "The certificate was issued; this request profile needs no separate approval.",
            requestId,
            keyHeld,
            certificateIssued = true,
            csr,
            certificateId = certificate.CertificateId,
            serialNumber = certificate.SerialNumber,
            warnings,
        });

    /// <summary>The certificate of the request, when it has one despite a failure answered on the way; null otherwise or when it cannot be read.</summary>
    private async Task<CertificateEntity?> IssuedAfterAllAsync(Guid requestId)
    {
        try
        {
            db.ChangeTracker.Clear();
            var issuedId = await db.CertificateRequests.AsNoTracking().Where(c => c.Id == requestId).Select(c => c.IssuedCertificateId).FirstOrDefaultAsync();
            return issuedId is Guid id ? await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == id) : null;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Could not read whether request {CsrId} was issued after its one-step issuance failed.", requestId);
            return null;
        }
    }

    /// <summary><see cref="WithdrawAsync"/>, with a failure logged instead of thrown, so it never replaces the answer being given.</summary>
    private async Task TryWithdrawAsync(ControllerBase controller, UserEntity user, Guid requestId)
    {
        try
        {
            await WithdrawAsync(controller, user, requestId);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Request {CsrId} could not be withdrawn after its one-step issuance did not go ahead.", requestId);
        }
    }

    /// <summary>
    /// Withdraws a request whose one-step issuance failed, so nothing is left waiting: when it is
    /// still open and has no certificate, its status becomes <c>Cancelled</c> with
    /// <see cref="WithdrawnReason"/>, a key the CA held for it is discarded, and the cancellation
    /// is audited as the cancel route audits it. A request that was issued after all is left alone,
    /// and so is one the caller did not make: only a row this caller's submission stored is withdrawn.
    /// </summary>
    /// <param name="controller">The calling controller, for its request.</param>
    /// <param name="user">The caller.</param>
    /// <param name="csrId">The request.</param>
    public async Task WithdrawAsync(ControllerBase controller, UserEntity user, Guid csrId)
    {
        // A failed issuance may leave changes it could not save; they are not this request's.
        db.ChangeTracker.Clear();
        var csr = await db.CertificateRequests.FirstOrDefaultAsync(c => c.Id == csrId);
        if (csr == null || csr.RequestorUserId != user.Id || csr.IssuedCertificateId != null || csr.Status is not ("Pending" or "PendingApproval" or "PartiallyApproved" or "Approved"))
            return;
        csr.Status = "Cancelled";
        csr.RejectionReason = WithdrawnReason;
        var heldKeyDiscarded = heldKeys.Discard(csr);
        await db.SaveChangesAsync();
        var ca = await CaOfAsync(csr.SigningProfileId);
        await audit.LogAsync(AuditActionType.CsrRejected, user.Id, user.Username,
            "CertificateRequest", csrId.ToString(),
            new { Reason = WithdrawnReason, csr.Subject, Action = "Cancelled", HeldKeyDiscarded = heldKeyDiscarded },
            controller.HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: ca?.CaId, spaceId: ca?.SpaceId);
    }

    /// <summary>
    /// The CA and space a signing profile issues from, by the CA's protocol configuration; null
    /// when the profile is not linked to a CA.
    /// </summary>
    /// <param name="signingProfileId">The signing profile, or null for none.</param>
    public async Task<(Guid CaId, Guid? SpaceId)?> CaOfAsync(Guid? signingProfileId)
    {
        if (signingProfileId == null) return null;
        var config = await db.CaProtocolConfigs
            .Include(pc => pc.Ca)
            .AsNoTracking()
            .FirstOrDefaultAsync(pc => pc.SigningProfileId == signingProfileId);
        if (config?.Ca == null) return null;
        return (config.Ca.Id, config.Ca.SpaceId);
    }
}

/// <summary>A request submitted from the management console, and the certificate when it was issued in the same step.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened, in a sentence.</param>
/// <param name="RequestId">The request's id.</param>
/// <param name="KeyHeld">Whether the CA holds the private key it generated for the request.</param>
/// <param name="CertificateIssued">True when the certificate was issued in the same step (<c>issue=true</c>); false when the request waits.</param>
/// <param name="Csr">The request the server built, in PEM; null for an uploaded CSR's answer and for an ML-KEM key, which cannot sign.</param>
/// <param name="CertificateId">The certificate issued; null when none was.</param>
/// <param name="SerialNumber">Its serial in hex; null when none was issued.</param>
/// <param name="Warnings">The issuance's warnings, when a certificate was issued; absent otherwise.</param>
public sealed record ConsoleSubmissionAnswer(string Message, Guid RequestId, bool KeyHeld, bool CertificateIssued, string? Csr, Guid? CertificateId, string? SerialNumber, IReadOnlyList<string>? Warnings);
