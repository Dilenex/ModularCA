using ModularCA.Shared.Authorization;
using ModularCA.Auth.Authorization;
using ModularCA.API.Filters;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using ModularCA.Core.Services;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Revocation;
using ModularCA.Core.Helpers;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for revoking certificates and placing/removing certificate holds.
/// All endpoints require step-up MFA verification. KC-06: CA certificate revocation is
/// ceremony-gated when the space's <c>RequireKeyCeremony</c> flag is set.
/// </summary>
[ApiController]
[Route("api/v1/admin/certificates")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminRevocationController(
    ICertificateRevocationService revocationService,
    ICurrentUserService currentUser,
    IAuditService auditService,
    IDistributedCache cache,
    ISecurityAlertService alertService,
    ModularCADbContext dbContext,
    IKeyCeremonyService ceremonySvc
) : ControllerBase
{
    private readonly ICertificateRevocationService _revocationService = revocationService;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IAuditService _audit = auditService;
    private readonly IDistributedCache _cache = cache;
    private readonly ISecurityAlertService _alertService = alertService;
    private readonly ModularCADbContext _dbContext = dbContext;
    private readonly IKeyCeremonyService _ceremonySvc = ceremonySvc;

    /// <summary>
    /// Revokes a certificate, named by its ID, for good.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A <c>certificateId</c> in the body, when given, must be the one in the path (400
    /// otherwise).
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the certificate's CA and a step-up token in the
    /// <c>X-MFA-Token</c> header, issued for the certificate ID: for <c>revoke-cert</c>, or for
    /// <c>revoke-ca</c> when the certificate is a CA certificate (403 with
    /// <c>requiresStepUp: true</c> without one). A CA certificate, and a service certificate a CA
    /// uses (its OCSP responder, timestamp signer or CMP signer), also needs <c>ca.manage</c> on
    /// that CA, and a system administrator when it belongs to an instance CA such as the system
    /// signing CA; 403 otherwise. A certificate outside the caller's spaces answers 404.
    /// </para>
    /// <para>
    /// A certificate on hold is revoked permanently in place, without a release first: the reason
    /// changes, the revocation date becomes now so the next delta CRL carries the change, and the
    /// hold's date becomes the invalidity date unless one is given. The answer then carries
    /// <c>previousReason</c> set to <c>CertificateHold</c>. 409 with code <c>MCA-RES-009</c> when the
    /// certificate is already revoked permanently, or is on hold and the reason asked for is
    /// <c>CertificateHold</c>.
    /// </para>
    /// <para>
    /// Revoking a CA certificate revokes with it every other certificate that CA has over the same
    /// key; their serials are in <c>alsoSerialNumbers</c>. When the CA's space (or the instance,
    /// for an instance CA) requires key ceremonies, nothing is revoked yet: a key ceremony to
    /// revoke the CA is opened and the answer is <c>requiresCeremony: true</c> with its
    /// <c>ceremonyId</c>. When that ceremony could never reach its quorum, because too few
    /// accounts other than the caller can approve it, nothing is opened and the answer is 409
    /// (<c>MCA-CFG-020</c> when nobody else can approve, <c>MCA-CFG-021</c> when some can but too
    /// few).
    /// </para>
    /// <para>
    /// The revocation takes effect only once the signer's journal has recorded it. When it cannot,
    /// nothing changes and the answer is 503 with code <c>MCA-SGN-001</c> and
    /// <c>Retry-After: 30</c>; the body's <c>mayReappear</c> is true when the journal may hold
    /// the change all the same, so check the certificate before asking again. A signer that keeps
    /// no journal does not refuse. Refused with 503 while the instance is in DR mode.
    /// </para>
    /// <para>
    /// Answers <c>{ message, certificateId, serialNumber, newStatus, reason, previousReason, crlNumber, alsoSerialNumbers, effectiveAt }</c>;
    /// <c>crlNumber</c> is the CRL signed for
    /// the change, or null when none was, for one because the CA's CRL schedule is off. The
    /// revocation is audited, a failed attempt included, and raises a critical security alert.
    /// </para>
    /// </remarks>
    /// <param name="certId">The certificate's ID.</param>
    /// <param name="request">The reason, and optionally when the key is believed to have been compromised.</param>
    /// <param name="mfaToken">The step-up token for <c>revoke-cert</c>, or <c>revoke-ca</c> for a CA certificate, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{certId:guid}/revoke")]
    [Authorize(Policy = "CaOperator")]
    public async Task<IActionResult> RevokeByCertId(Guid certId, [FromBody] RevokeCertificateRequestByCertId request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        // The {certId} route segment was declared but never bound, so every one of these
        // actions operated on request.CertificateId from the BODY. That is an authorization
        // split: CaGroupAuthorizationHandler resolves the CA to authorize against from the
        // ROUTE's certId (see ResolveCaFromCertIdAsync), so an operator holding rights on one CA
        // could pass one of its certificates in the path to satisfy the policy and a different
        // CA's certificate in the body to act on. The space fence below checks the body id, so
        // this never crossed a space — but within one it crossed CAs freely.
        //
        // The route is the resource identity; a body field must not be able to redirect it.
        if (request.CertificateId != Guid.Empty && request.CertificateId != certId)
            return BadRequest(new { error = "Certificate id in the request body does not match the URL." });

        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        // KC-06: CA cert revocation uses RevokeCa step-up op; leaf certs use RevokeCert.
        var cert = await _dbContext.Certificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == certId);
        if (cert == null) return NotFound(new { error = "Certificate not found." });
        if (await CaOwnedCertificateForbiddenAsync(cert) is { } caForbidden) return caForbidden;

        var stepUpOp = cert.IsCA ? StepUpOps.RevokeCa : StepUpOps.RevokeCert;
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, stepUpOp, certId.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var fence = await EnforceSpaceFenceForCertAsync(certId, null);
        if (fence != null) return fence;

        // KC-06: if the cert is a CA cert, check if the space requires a ceremony.
        if (cert.IsCA)
        {
            var ceremonyResult = await TryCreateRevokeCaCeremonyAsync(cert, request.Reason);
            if (ceremonyResult != null) return ceremonyResult;
        }

        Shared.Interfaces.RevocationResult result;
        try
        {
            result = await _revocationService.RevokeCertificateAsync(
                certId, null, request.Reason, request.InvalidityDate, Actor());
        }
        catch (Exception ex)
        {
            // Audit findings #32: failed revocation attempts must be auditable. CA-cert
            // revocation uses a different action type than leaf-cert revocation so the
            // failure record matches the success-path emission on the corresponding cert
            // class (see CertificateRevocationService.cs for the success-path mapping).
            await TryAuditRevocationFailureAsync(cert, certId, null, request.Reason, ex);
            throw;
        }
        var caInfoById = await ResolveCaFromCertIdAsync(certId);
        await _audit.LogAsync(AuditActionType.CertificateRevoked, _currentUser.User?.Id, _currentUser.User?.Username,
            "Certificate", certId.ToString(), new { request.Reason, result.PreviousReason },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoById?.CaId, spaceId: caInfoById?.SpaceId);
        _ = _alertService.RaiseAlertAsync("CertificateRevoked", AlertSeverity.Critical, $"Certificate {certId} revoked by {_currentUser.User?.Username}", new { CertificateId = certId, request.Reason }, caInfoById?.CaId);
        return Ok(new
        {
            message = "Certificate revoked.",
            certificateId = result.CertificateId,
            serialNumber = result.SerialNumber,
            newStatus = result.NewStatus,
            reason = result.Reason?.ToString(),
            previousReason = result.PreviousReason?.ToString(),
            crlNumber = result.CrlNumber,
            alsoSerialNumbers = result.AlsoSerialNumbers,
            effectiveAt = result.EffectiveAt,
        });
    }

    /// <summary>
    /// Revokes a certificate, named by its serial number, for good.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The serial in the path and <c>serialNumber</c> in the body must name the same number (400
    /// otherwise); either may be written in whole octets or without a leading zero, in either
    /// case. A serial that matches certificates of more than one issuer is refused with 409, code
    /// <c>MCA-RES-010</c>: revoke that one by its ID. The audit record names the serial in its
    /// stored form, however it was typed.
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the certificate's CA and a step-up token in the
    /// <c>X-MFA-Token</c> header, issued for the serial as written in the body: for <c>revoke-cert</c>, or for
    /// <c>revoke-ca</c> when the certificate is a CA certificate (403 with
    /// <c>requiresStepUp: true</c> without one). A CA certificate, and a service certificate a CA
    /// uses (its OCSP responder, timestamp signer or CMP signer), also needs <c>ca.manage</c> on
    /// that CA, and a system administrator when it belongs to an instance CA such as the system
    /// signing CA; 403 otherwise. A certificate outside the caller's spaces answers 404.
    /// </para>
    /// <para>
    /// A certificate on hold is revoked permanently in place, without a release first: the reason
    /// changes, the revocation date becomes now so the next delta CRL carries the change, and the
    /// hold's date becomes the invalidity date unless one is given. The answer then carries
    /// <c>previousReason</c> set to <c>CertificateHold</c>. 409 with code <c>MCA-RES-009</c> when the
    /// certificate is already revoked permanently, or is on hold and the reason asked for is
    /// <c>CertificateHold</c>.
    /// </para>
    /// <para>
    /// Revoking a CA certificate revokes with it every other certificate that CA has over the same
    /// key; their serials are in <c>alsoSerialNumbers</c>. When the CA's space (or the instance,
    /// for an instance CA) requires key ceremonies, nothing is revoked yet: a key ceremony to
    /// revoke the CA is opened and the answer is <c>requiresCeremony: true</c> with its
    /// <c>ceremonyId</c>. When that ceremony could never reach its quorum, because too few
    /// accounts other than the caller can approve it, nothing is opened and the answer is 409
    /// (<c>MCA-CFG-020</c> when nobody else can approve, <c>MCA-CFG-021</c> when some can but too
    /// few).
    /// </para>
    /// <para>
    /// The revocation takes effect only once the signer's journal has recorded it. When it cannot,
    /// nothing changes and the answer is 503 with code <c>MCA-SGN-001</c> and
    /// <c>Retry-After: 30</c>; the body's <c>mayReappear</c> is true when the journal may hold
    /// the change all the same, so check the certificate before asking again. A signer that keeps
    /// no journal does not refuse. Refused with 503 while the instance is in DR mode.
    /// </para>
    /// <para>
    /// Answers <c>{ message, certificateId, serialNumber, newStatus, reason, previousReason, crlNumber, alsoSerialNumbers, effectiveAt }</c>;
    /// <c>crlNumber</c> is the CRL signed for
    /// the change, or null when none was, for one because the CA's CRL schedule is off. The
    /// revocation is audited, a failed attempt included, and raises a critical security alert.
    /// </para>
    /// </remarks>
    /// <param name="serial">The certificate's serial number, in hexadecimal.</param>
    /// <param name="request">The serial again, the reason, and optionally when the key is believed to have been compromised.</param>
    /// <param name="mfaToken">The step-up token for <c>revoke-cert</c>, or <c>revoke-ca</c> for a CA certificate, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("serial/{serial}/revoke")]
    [Authorize(Policy = "CaOperator")]
    public async Task<IActionResult> RevokeByCertSerial(string serial, [FromBody] RevokeCertificateRequestByCertSerial request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        // The {serial} route segment was declared but never bound, so the body's SerialNumber
        // governed entirely: a request to /serial/AAAA/revoke carrying BBBB acted on BBBB while
        // every access log, proxy trace and metric recorded AAAA. Step-up is validated against the
        // body value too, so this was never an authorization bypass — but on a CA, an audit trail
        // that names the wrong certificate is its own problem. Bind it and require agreement.
        // Agreement is of the number, not the text: the URL may carry the minimal form of 0.4.5
        // (an old link) and the body whole octets, or the other way round.
        if (!string.IsNullOrWhiteSpace(serial)
            && !ModularCA.Shared.Utils.CertificateUtil.SameSerial(serial, request.SerialNumber))
            return BadRequest(new { error = "Serial number in the URL does not match the request body." });

        // Resolve the target ONCE, then key every subsequent step off the primary key.
        //
        // This method used to look the serial up four separate times — here, inside the space
        // fence, inside the revocation service, and again for audit attribution. Because a serial
        // is unique only per issuer (the unique index is (SerialNumber, Issuer)), those were four
        // independent "give me any row with this serial" queries with no defined ordering, and
        // nothing guaranteed they agreed. A serial present under two issuers could therefore have
        // the step-up requirement and the space check evaluated against one certificate while the
        // revocation landed on the other — a confused deputy across the space boundary, not just
        // a cosmetically wrong row.
        var (cert, resolveError) = await ResolveUniqueCertBySerialAsync(request.SerialNumber);
        if (resolveError != null) return resolveError;
        if (await CaOwnedCertificateForbiddenAsync(cert!) is { } caForbidden) return caForbidden;

        // KC-06: CA cert revocation uses RevokeCa step-up op; leaf certs use RevokeCert.
        var stepUpOp = cert!.IsCA ? StepUpOps.RevokeCa : StepUpOps.RevokeCert;
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, stepUpOp, request.SerialNumber))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var fence = await EnforceSpaceFenceForCertAsync(cert.CertificateId, null);
        if (fence != null) return fence;

        // KC-06: if the cert is a CA cert, check if the space requires a ceremony.
        if (cert.IsCA)
        {
            var ceremonyResult = await TryCreateRevokeCaCeremonyAsync(cert, request.Reason);
            if (ceremonyResult != null) return ceremonyResult;
        }

        Shared.Interfaces.RevocationResult result;
        try
        {
            // Pass the resolved ID, not the serial, so the service acts on the exact row this
            // request authorized rather than re-resolving and possibly selecting a different one.
            result = await _revocationService.RevokeCertificateAsync(
                cert.CertificateId, null, request.Reason, request.InvalidityDate, Actor());
        }
        catch (Exception ex)
        {
            await TryAuditRevocationFailureAsync(cert, cert.CertificateId, request.SerialNumber, request.Reason, ex);
            throw;
        }
        var caInfoBySn = await ResolveCaFromCertIdAsync(cert.CertificateId);
        await _audit.LogAsync(AuditActionType.CertificateRevoked, _currentUser.User?.Id, _currentUser.User?.Username,
            "Certificate", CertificateUtil.SerialForAudit(request.SerialNumber), new { request.Reason, result.PreviousReason },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoBySn?.CaId, spaceId: caInfoBySn?.SpaceId);
        _ = _alertService.RaiseAlertAsync("CertificateRevoked", AlertSeverity.Critical, $"Certificate {request.SerialNumber} revoked by {_currentUser.User?.Username}", new { request.SerialNumber, request.Reason }, caInfoBySn?.CaId);
        return Ok(new
        {
            message = "Certificate revoked.",
            certificateId = result.CertificateId,
            serialNumber = result.SerialNumber,
            newStatus = result.NewStatus,
            reason = result.Reason?.ToString(),
            previousReason = result.PreviousReason?.ToString(),
            crlNumber = result.CrlNumber,
            alsoSerialNumbers = result.AlsoSerialNumbers,
            effectiveAt = result.EffectiveAt,
        });
    }

    /// <summary>
    /// Revokes several end-entity certificates, named by serial number, with one shared reason under one step-up token.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.revoke</c> on the CA of each certificate and a step-up token for
    /// <c>revoke-cert</c>, issued with no target, in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp: true</c> without one). 400 for an empty list; blank entries and
    /// repeats are ignored.
    /// </para>
    /// <para>
    /// Each serial is handled on its own and one failure does not stop the others. Its
    /// <c>status</c> is <c>revoked</c>; <c>not_found</c>; <c>ambiguous</c> (the serial names
    /// more than one certificate: revoke that one by its ID); <c>skipped_ca</c> (CA certificates
    /// are revoked one at a time, since they may need a key ceremony); <c>already_revoked</c>;
    /// <c>already_held</c> (the certificate is on hold and the reason asked for is
    /// <c>CertificateHold</c>); <c>denied</c> (outside the caller's spaces, or a CA's service
    /// certificate without <c>ca.manage</c> on that CA); or <c>failed</c>. A certificate on hold
    /// is revoked permanently with the given reason, and its entry carries
    /// <c>previousReason</c> set to <c>CertificateHold</c>.
    /// </para>
    /// <para>
    /// Each revocation takes effect only once the signer's journal has recorded it. The first one
    /// it does not record is <c>journal_refused</c> and unchanged; the serials after it are not
    /// tried and are <c>journal_refused</c> too. They count as <c>failed</c>, and
    /// <c>journalRefusal</c> and <c>journalRefusalCode</c> give the refusal and its code
    /// (<c>MCA-SGN-001</c>), null when there was none. What was revoked before it stays revoked.
    /// Refused with 503 while the instance is in DR mode.
    /// </para>
    /// <para>
    /// Answers <c>{ revoked, skipped, failed, results, journalRefusal, journalRefusalCode }</c>,
    /// where each result is <c>{ serialNumber, status }</c> and a revoked one also carries
    /// <c>previousReason</c>. Each revocation is audited, with the serial in its stored form.
    /// </para>
    /// </remarks>
    /// <param name="request">The serial numbers, the reason for all of them, and optionally when the keys are believed to have been compromised.</param>
    /// <param name="mfaToken">The step-up token for <c>revoke-cert</c>, issued with no target, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("bulk-revoke")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Serials, "request.SerialNumbers")]
    public async Task<IActionResult> BulkRevoke([FromBody] BulkRevokeRequest request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (request.SerialNumbers == null || request.SerialNumbers.Count == 0)
            return BadRequest(new { error = "At least one serial number is required." });

        // ONE RevokeCert token (no target) authorizes the whole leaf-cert batch.
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.RevokeCert))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var results = new List<object>();
        int revoked = 0, skipped = 0, failed = 0;
        RevocationNotJournaledException? journalRefusal = null;

        foreach (var serial in request.SerialNumbers.Where(s => !string.IsNullOrWhiteSpace(s)).Distinct())
        {
            if (journalRefusal != null)
            {
                results.Add(new { serialNumber = serial, status = JournalRefusedStatus });
                failed++;
                continue;
            }

            // Same resolve-once rule as the single-serial path. An ambiguous serial is reported
            // per-entry as "ambiguous" and skipped rather than aborting the batch — the operator
            // can re-submit that one by certificate ID.
            var resolution = await _dbContext.Certificates.AsNoTracking().ResolveBySerialAsync(serial);
            if (resolution.Outcome == SerialResolution.NotFound) { results.Add(new { serialNumber = serial, status = "not_found" }); skipped++; continue; }
            if (resolution.Outcome == SerialResolution.Ambiguous) { results.Add(new { serialNumber = serial, status = "ambiguous" }); skipped++; continue; }

            var cert = resolution.Certificate!;
            if (cert.IsCA) { results.Add(new { serialNumber = serial, status = "skipped_ca" }); skipped++; continue; }
            // A hold is not the end of the line: it can be made permanent with a real reason, as the
            // single revoke endpoints allow. Only a permanent revocation, or a hold asked to be held
            // again, is skipped.
            if (RevocationStatus.IsPermanentlyRevoked(cert.Revoked, cert.RevocationReason)) { results.Add(new { serialNumber = serial, status = "already_revoked" }); skipped++; continue; }
            if (RevocationStatus.IsOnHold(cert.Revoked, cert.RevocationReason) && request.Reason == RevocationReason.CertificateHold) { results.Add(new { serialNumber = serial, status = "already_held" }); skipped++; continue; }

            var fence = await EnforceSpaceFenceForCertAsync(cert.CertificateId, null);
            if (fence != null || await CaOwnedCertificateForbiddenAsync(cert) != null) { results.Add(new { serialNumber = serial, status = "denied" }); skipped++; continue; }

            try
            {
                var result = await _revocationService.RevokeCertificateAsync(cert.CertificateId, null, request.Reason, request.InvalidityDate, Actor());
                var caInfo = await ResolveCaFromCertIdAsync(cert.CertificateId);
                await _audit.LogAsync(AuditActionType.CertificateRevoked, _currentUser.User?.Id, _currentUser.User?.Username,
                    "Certificate", CertificateUtil.SerialForAudit(serial), new { request.Reason, result.PreviousReason, Bulk = true },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: caInfo?.CaId, spaceId: caInfo?.SpaceId);
                results.Add(new { serialNumber = serial, status = "revoked", previousReason = result.PreviousReason?.ToString() });
                revoked++;
            }
            catch (CertificateRevocationStateException ex)
            {
                // The certificate's state changed between the check above and the revoke (another
                // request revoked or held it): report it as the state it is now in, not as a failure.
                await TryAuditRevocationFailureAsync(cert, null, serial, request.Reason, ex);
                results.Add(new { serialNumber = serial, status = ex.CurrentReason == nameof(RevocationReason.CertificateHold) ? "already_held" : "already_revoked" });
                skipped++;
            }
            catch (ResourceNotFoundException ex)
            {
                // Deleted between the lookup above and the revoke: reported as the lookup would now report it.
                await TryAuditRevocationFailureAsync(cert, null, serial, request.Reason, ex);
                results.Add(new { serialNumber = serial, status = "not_found" });
                skipped++;
            }
            catch (RevocationNotJournaledException ex)
            {
                await TryAuditRevocationFailureAsync(cert, null, serial, request.Reason, ex);
                results.Add(new { serialNumber = serial, status = JournalRefusedStatus });
                failed++;
                journalRefusal = ex;
            }
            catch (Exception ex)
            {
                await TryAuditRevocationFailureAsync(cert, null, serial, request.Reason, ex);
                results.Add(new { serialNumber = serial, status = "failed" });
                failed++;
            }
        }

        if (revoked > 0)
            _ = _alertService.RaiseAlertAsync("CertificateRevoked", AlertSeverity.Critical,
                $"{revoked} certificate(s) bulk-revoked by {_currentUser.User?.Username}", new { Count = revoked, request.Reason });

        return Ok(new { revoked, skipped, failed, results, journalRefusal = journalRefusal?.Message, journalRefusalCode = journalRefusal?.Code });
    }

    /// <summary>The per-serial status of a bulk revocation the signer's journal did not record, and of those after it, which were not tried.</summary>
    public const string JournalRefusedStatus = "journal_refused";

    /// <summary>
    /// Places a certificate, named by its ID, on hold.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A <c>certificateId</c> in the body, when given, must be the one in the path (400
    /// otherwise).
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the certificate's CA and a step-up token for <c>hold-cert</c>,
    /// issued for the certificate ID, in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp: true</c> without one). A CA certificate, and a service certificate a CA
    /// uses, also needs <c>ca.manage</c> on that CA, and a system administrator when it belongs to
    /// an instance CA; 403 otherwise. A certificate outside the caller's spaces answers 404.
    /// </para>
    /// <para>
    /// A hold suspends the certificate: CRLs and OCSP report it revoked with the reason
    /// <c>certificateHold</c> until it is released or revoked for good. Holding a certificate
    /// already on hold changes nothing; 409 with code <c>MCA-RES-009</c> when it is revoked
    /// permanently. Holding a CA certificate holds every other certificate that CA has over the
    /// same key; their serials are in <c>alsoSerialNumbers</c>.
    /// </para>
    /// <para>
    /// The change takes effect only once the signer's journal has recorded it. When it cannot,
    /// nothing changes and the answer is 503 with code <c>MCA-SGN-001</c> and
    /// <c>Retry-After: 30</c>. A signer that keeps no journal does not refuse. Refused with 503
    /// while the instance is in DR mode.
    /// </para>
    /// <para>
    /// Answers <c>{ message, certificateId, serialNumber, newStatus, crlNumber, alsoSerialNumbers, effectiveAt }</c>;
    /// <c>crlNumber</c> is null when no CRL was signed for
    /// the change, for one because the CA's CRL schedule is off. The hold is audited, a failed
    /// attempt included, and raises a critical security alert.
    /// </para>
    /// </remarks>
    /// <param name="certId">The certificate's ID.</param>
    /// <param name="request">Optionally the certificate's ID again.</param>
    /// <param name="mfaToken">The step-up token for <c>hold-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{certId:guid}/hold")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(RevocationHoldAnswer), 200)]
    public async Task<IActionResult> HoldByCertId(Guid certId, [FromBody] HoldCertificateRequestByCertId request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        // The {certId} route segment was declared but never bound, so every one of these
        // actions operated on request.CertificateId from the BODY. That is an authorization
        // split: CaGroupAuthorizationHandler resolves the CA to authorize against from the
        // ROUTE's certId (see ResolveCaFromCertIdAsync), so an operator holding rights on one CA
        // could pass one of its certificates in the path to satisfy the policy and a different
        // CA's certificate in the body to act on. The space fence below checks the body id, so
        // this never crossed a space — but within one it crossed CAs freely.
        //
        // The route is the resource identity; a body field must not be able to redirect it.
        if (request.CertificateId != Guid.Empty && request.CertificateId != certId)
            return BadRequest(new { error = "Certificate id in the request body does not match the URL." });

        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        if (await CaOwnedCertificateForbiddenAsync(certId) is { } caForbidden) return caForbidden;
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.HoldCert, certId.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var fence = await EnforceSpaceFenceForCertAsync(certId, null);
        if (fence != null) return fence;

        Shared.Interfaces.RevocationResult holdResult;
        try
        {
            holdResult = await _revocationService.HoldCertificateAsync(certId, null, Actor());
        }
        catch (Exception ex)
        {
            await TryAuditHoldFailureAsync(AuditActionType.CertificateHeld, certId, null, ex);
            throw;
        }
        var caInfoHoldId = await ResolveCaFromCertIdAsync(certId);
        await _audit.LogAsync(AuditActionType.CertificateHeld, _currentUser.User?.Id, _currentUser.User?.Username,
            "Certificate", certId.ToString(),
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoHoldId?.CaId, spaceId: caInfoHoldId?.SpaceId);
        _ = _alertService.RaiseAlertAsync("CertificateHold", AlertSeverity.Critical, $"Certificate {certId} placed on hold by {_currentUser.User?.Username}", new { CertificateId = certId }, caInfoHoldId?.CaId);
        return Ok(new
        {
            message = "Certificate placed on hold.",
            certificateId = holdResult.CertificateId,
            serialNumber = holdResult.SerialNumber,
            newStatus = holdResult.NewStatus,
            crlNumber = holdResult.CrlNumber,
            alsoSerialNumbers = holdResult.AlsoSerialNumbers,
            effectiveAt = holdResult.EffectiveAt,
        });
    }

    /// <summary>
    /// Places a certificate, named by its serial number, on hold.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The serial in the path and <c>serialNumber</c> in the body must name the same number (400
    /// otherwise); either may be written in whole octets or without a leading zero, in either
    /// case. A serial that matches certificates of more than one issuer is refused with 409, code
    /// <c>MCA-RES-010</c>: use the certificate's ID. The audit record names the serial in its
    /// stored form, however it was typed.
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the certificate's CA and a step-up token for <c>hold-cert</c>,
    /// issued for the serial as written in the body, in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp: true</c> without one). A CA certificate, and a service certificate a CA
    /// uses, also needs <c>ca.manage</c> on that CA, and a system administrator when it belongs to
    /// an instance CA; 403 otherwise. A certificate outside the caller's spaces answers 404.
    /// </para>
    /// <para>
    /// A hold suspends the certificate: CRLs and OCSP report it revoked with the reason
    /// <c>certificateHold</c> until it is released or revoked for good. Holding a certificate
    /// already on hold changes nothing; 409 with code <c>MCA-RES-009</c> when it is revoked
    /// permanently. Holding a CA certificate holds every other certificate that CA has over the
    /// same key; their serials are in <c>alsoSerialNumbers</c>.
    /// </para>
    /// <para>
    /// The change takes effect only once the signer's journal has recorded it. When it cannot,
    /// nothing changes and the answer is 503 with code <c>MCA-SGN-001</c> and
    /// <c>Retry-After: 30</c>. A signer that keeps no journal does not refuse. Refused with 503
    /// while the instance is in DR mode.
    /// </para>
    /// <para>
    /// Answers <c>{ message, certificateId, serialNumber, newStatus, crlNumber, alsoSerialNumbers, effectiveAt }</c>;
    /// <c>crlNumber</c> is null when no CRL was signed for
    /// the change, for one because the CA's CRL schedule is off. The hold is audited, a failed
    /// attempt included, and raises a critical security alert.
    /// </para>
    /// </remarks>
    /// <param name="serial">The certificate's serial number, in hexadecimal.</param>
    /// <param name="request">The serial again.</param>
    /// <param name="mfaToken">The step-up token for <c>hold-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("serial/{serial}/hold")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(RevocationHoldAnswer), 200)]
    public async Task<IActionResult> HoldByCertSerial(string serial, [FromBody] HoldCertificateRequestByCertSerial request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        // Route/body agreement — see RevokeByCertSerial for why the {serial} segment is bound.
        if (!string.IsNullOrWhiteSpace(serial)
            && !ModularCA.Shared.Utils.CertificateUtil.SameSerial(serial, request.SerialNumber))
            return BadRequest(new { error = "Serial number in the URL does not match the request body." });

        if (await CaOwnedSerialForbiddenAsync(request.SerialNumber) is { } caForbidden) return caForbidden;
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.HoldCert, request.SerialNumber))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        // Resolve once, then key off the primary key — see RevokeByCertSerial for why a serial
        // is not a safe identifier to re-resolve at each step.
        var (holdCert, holdResolveError) = await ResolveUniqueCertBySerialAsync(request.SerialNumber);
        if (holdResolveError != null) return holdResolveError;

        var fence = await EnforceSpaceFenceForCertAsync(holdCert!.CertificateId, null);
        if (fence != null) return fence;

        Shared.Interfaces.RevocationResult holdSnResult;
        try
        {
            holdSnResult = await _revocationService.HoldCertificateAsync(holdCert.CertificateId, null, Actor());
        }
        catch (Exception ex)
        {
            await TryAuditHoldFailureAsync(AuditActionType.CertificateHeld, holdCert.CertificateId, request.SerialNumber, ex);
            throw;
        }
        var caInfoHoldSn = await ResolveCaFromCertIdAsync(holdCert.CertificateId);
        await _audit.LogAsync(AuditActionType.CertificateHeld, _currentUser.User?.Id, _currentUser.User?.Username,
            "Certificate", CertificateUtil.SerialForAudit(request.SerialNumber),
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoHoldSn?.CaId, spaceId: caInfoHoldSn?.SpaceId);
        _ = _alertService.RaiseAlertAsync("CertificateHold", AlertSeverity.Critical, $"Certificate {request.SerialNumber} placed on hold by {_currentUser.User?.Username}", new { request.SerialNumber }, caInfoHoldSn?.CaId);
        return Ok(new
        {
            message = "Certificate placed on hold.",
            certificateId = holdSnResult.CertificateId,
            serialNumber = holdSnResult.SerialNumber,
            newStatus = holdSnResult.NewStatus,
            crlNumber = holdSnResult.CrlNumber,
            alsoSerialNumbers = holdSnResult.AlsoSerialNumbers,
            effectiveAt = holdSnResult.EffectiveAt,
        });
    }

    /// <summary>
    /// Releases a certificate, named by its ID, from hold.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A <c>certificateId</c> in the body, when given, must be the one in the path (400
    /// otherwise).
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the certificate's CA and a step-up token for <c>unhold-cert</c>,
    /// issued for the certificate ID, in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp: true</c> without one). A CA certificate, and a service certificate a CA
    /// uses, also needs <c>ca.manage</c> on that CA, and a system administrator when it belongs to
    /// an instance CA; 403 otherwise. A certificate outside the caller's spaces answers 404.
    /// </para>
    /// <para>
    /// Releasing makes the certificate good again. 409 with code <c>MCA-RES-009</c> when it is not
    /// on hold, being not revoked or revoked permanently. Releasing a CA certificate releases every
    /// other certificate that CA has over the same key; their serials are in
    /// <c>alsoSerialNumbers</c>.
    /// </para>
    /// <para>
    /// The change takes effect only once the signer's journal has recorded it. When it cannot,
    /// nothing changes and the answer is 503 with code <c>MCA-SGN-001</c> and
    /// <c>Retry-After: 30</c>. A signer that keeps no journal does not refuse. Refused with 503
    /// unless the instance is in full mode.
    /// </para>
    /// <para>
    /// Answers <c>{ message, certificateId, serialNumber, newStatus, crlNumber, alsoSerialNumbers, effectiveAt }</c>;
    /// <c>crlNumber</c> is null when no CRL was signed for
    /// the change, for one because the CA's CRL schedule is off. The release is audited, a failed
    /// attempt included.
    /// </para>
    /// </remarks>
    /// <param name="certId">The certificate's ID.</param>
    /// <param name="request">Optionally the certificate's ID again.</param>
    /// <param name="mfaToken">The step-up token for <c>unhold-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("{certId:guid}/unhold")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(RevocationHoldAnswer), 200)]
    public async Task<IActionResult> UnholdByCertId(Guid certId, [FromBody] HoldCertificateRequestByCertId request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        // The {certId} route segment was declared but never bound, so every one of these
        // actions operated on request.CertificateId from the BODY. That is an authorization
        // split: CaGroupAuthorizationHandler resolves the CA to authorize against from the
        // ROUTE's certId (see ResolveCaFromCertIdAsync), so an operator holding rights on one CA
        // could pass one of its certificates in the path to satisfy the policy and a different
        // CA's certificate in the body to act on. The space fence below checks the body id, so
        // this never crossed a space — but within one it crossed CAs freely.
        //
        // The route is the resource identity; a body field must not be able to redirect it.
        if (request.CertificateId != Guid.Empty && request.CertificateId != certId)
            return BadRequest(new { error = "Certificate id in the request body does not match the URL." });

        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        if (await CaOwnedCertificateForbiddenAsync(certId) is { } caForbidden) return caForbidden;
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UnholdCert, certId.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var fence = await EnforceSpaceFenceForCertAsync(certId, null);
        if (fence != null) return fence;

        Shared.Interfaces.RevocationResult unholdResult;
        try
        {
            unholdResult = await _revocationService.UnholdCertificateAsync(certId, null, Actor());
        }
        catch (Exception ex)
        {
            await TryAuditHoldFailureAsync(AuditActionType.CertificateUnheld, certId, null, ex);
            throw;
        }
        var caInfoUnholdId = await ResolveCaFromCertIdAsync(certId);
        await _audit.LogAsync(AuditActionType.CertificateUnheld, _currentUser.User?.Id, _currentUser.User?.Username,
            "Certificate", certId.ToString(),
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoUnholdId?.CaId, spaceId: caInfoUnholdId?.SpaceId);
        return Ok(new
        {
            message = "Certificate reinstated from hold.",
            certificateId = unholdResult.CertificateId,
            serialNumber = unholdResult.SerialNumber,
            newStatus = unholdResult.NewStatus,
            crlNumber = unholdResult.CrlNumber,
            alsoSerialNumbers = unholdResult.AlsoSerialNumbers,
            effectiveAt = unholdResult.EffectiveAt,
        });
    }

    /// <summary>
    /// Releases a certificate, named by its serial number, from hold.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The serial in the path and <c>serialNumber</c> in the body must name the same number (400
    /// otherwise); either may be written in whole octets or without a leading zero, in either
    /// case. A serial that matches certificates of more than one issuer is refused with 409, code
    /// <c>MCA-RES-010</c>: use the certificate's ID. The audit record names the serial in its
    /// stored form, however it was typed.
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the certificate's CA and a step-up token for <c>unhold-cert</c>,
    /// issued for the serial as written in the body, in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp: true</c> without one). A CA certificate, and a service certificate a CA
    /// uses, also needs <c>ca.manage</c> on that CA, and a system administrator when it belongs to
    /// an instance CA; 403 otherwise. A certificate outside the caller's spaces answers 404.
    /// </para>
    /// <para>
    /// Releasing makes the certificate good again. 409 with code <c>MCA-RES-009</c> when it is not
    /// on hold, being not revoked or revoked permanently. Releasing a CA certificate releases every
    /// other certificate that CA has over the same key; their serials are in
    /// <c>alsoSerialNumbers</c>.
    /// </para>
    /// <para>
    /// The change takes effect only once the signer's journal has recorded it. When it cannot,
    /// nothing changes and the answer is 503 with code <c>MCA-SGN-001</c> and
    /// <c>Retry-After: 30</c>. A signer that keeps no journal does not refuse. Refused with 503
    /// unless the instance is in full mode.
    /// </para>
    /// <para>
    /// Answers <c>{ message, certificateId, serialNumber, newStatus, crlNumber, alsoSerialNumbers, effectiveAt }</c>;
    /// <c>crlNumber</c> is null when no CRL was signed for
    /// the change, for one because the CA's CRL schedule is off. The release is audited, a failed
    /// attempt included.
    /// </para>
    /// </remarks>
    /// <param name="serial">The certificate's serial number, in hexadecimal.</param>
    /// <param name="request">The serial again.</param>
    /// <param name="mfaToken">The step-up token for <c>unhold-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("serial/{serial}/unhold")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(RevocationHoldAnswer), 200)]
    public async Task<IActionResult> UnholdByCertSerial(string serial, [FromBody] HoldCertificateRequestByCertSerial request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        // Route/body agreement — see RevokeByCertSerial for why the {serial} segment is bound.
        if (!string.IsNullOrWhiteSpace(serial)
            && !ModularCA.Shared.Utils.CertificateUtil.SameSerial(serial, request.SerialNumber))
            return BadRequest(new { error = "Serial number in the URL does not match the request body." });

        if (await CaOwnedSerialForbiddenAsync(request.SerialNumber) is { } caForbidden) return caForbidden;
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UnholdCert, request.SerialNumber))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        // Resolve once, then key off the primary key — see RevokeByCertSerial for the rationale.
        var (unholdCert, unholdResolveError) = await ResolveUniqueCertBySerialAsync(request.SerialNumber);
        if (unholdResolveError != null) return unholdResolveError;

        var fence = await EnforceSpaceFenceForCertAsync(unholdCert!.CertificateId, null);
        if (fence != null) return fence;

        Shared.Interfaces.RevocationResult unholdSnResult;
        try
        {
            unholdSnResult = await _revocationService.UnholdCertificateAsync(unholdCert.CertificateId, null, Actor());
        }
        catch (Exception ex)
        {
            await TryAuditHoldFailureAsync(AuditActionType.CertificateUnheld, unholdCert.CertificateId, request.SerialNumber, ex);
            throw;
        }
        var caInfoUnholdSn = await ResolveCaFromCertIdAsync(unholdCert.CertificateId);
        await _audit.LogAsync(AuditActionType.CertificateUnheld, _currentUser.User?.Id, _currentUser.User?.Username,
            "Certificate", CertificateUtil.SerialForAudit(request.SerialNumber),
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoUnholdSn?.CaId, spaceId: caInfoUnholdSn?.SpaceId);
        return Ok(new
        {
            message = "Certificate reinstated from hold.",
            certificateId = unholdSnResult.CertificateId,
            serialNumber = unholdSnResult.SerialNumber,
            newStatus = unholdSnResult.NewStatus,
            crlNumber = unholdSnResult.CrlNumber,
            alsoSerialNumbers = unholdSnResult.AlsoSerialNumbers,
            effectiveAt = unholdSnResult.EffectiveAt,
        });
    }

    /// <summary>
    /// Null for a certificate that belongs to no CA's running, otherwise null only when the caller
    /// holds <c>ca.manage</c> where it does, and the 403 to answer when not:
    /// <list type="bullet">
    /// <item>A CA certificate needs <c>ca.manage</c> on the CA that issued it and on the CA whose
    /// certificate it is (at system scope when no CA of this instance is either): revoking or
    /// holding it takes a CA out of service, and lifting the hold puts it back.</item>
    /// <item>A service certificate a CA uses (its OCSP responder, TSA or CMP signer, under its
    /// current key or a key that still serves) needs <c>ca.manage</c> on that CA, which alone may
    /// replace it.</item>
    /// <item>Either one, when it is an instance CA's (a CA of no space, such as the system signing
    /// CA), needs a system administrator as well, as re-keying or renewing that CA does: a group
    /// of that CA alone does not take the instance's own CA out of service.</item>
    /// </list>
    /// Revoke, hold, unhold and bulk revoke ask it before the step-up.
    /// </summary>
    private async Task<IActionResult?> CaOwnedCertificateForbiddenAsync(Shared.Entities.CertificateEntity cert)
    {
        var use = cert.IsCA ? null : await CaServiceCertificates.UseOfAsync(_dbContext, cert.CertificateId, HttpContext?.RequestAborted ?? default);
        if (!cert.IsCA && use == null)
            return null;
        var auth = HttpContext!.RequestServices.GetRequiredService<ICaGroupAuthorizationService>();
        var userId = _currentUser.User!.Id;
        if (use != null)
        {
            if (await IsInstanceCaAsync(use.CaId) && !await auth.IsSystemAdminAsync(userId))
                return StatusCode(403, new { error = $"This certificate is a service certificate of {use.CaName}, an instance CA; revoking, holding or releasing it needs a system administrator." });
            return await auth.HasCaCapabilityAsync(userId, use.CaId, Capabilities.CaManage)
                ? null
                : StatusCode(403, new { error = $"This certificate is a service certificate of {use.CaName}; revoking, holding or releasing it needs {Capabilities.CaManage} on that certificate authority." });
        }
        var ownerIsInstanceCa = await _dbContext.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .AnyAsync(c => c.CertificateId == cert.CertificateId && c.SpaceId == null);
        if (ownerIsInstanceCa && !await auth.IsSystemAdminAsync(userId))
            return StatusCode(403, new { error = "Revoking, holding or releasing the certificate of an instance CA, such as the system signing CA, needs a system administrator." });
        var caIds = new List<Guid>();
        if (await ResolveCaFromCertIdAsync(cert.CertificateId) is { } issuer)
            caIds.Add(issuer.CaId);
        caIds.AddRange(await _dbContext.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .Where(c => c.CertificateId == cert.CertificateId).Select(c => c.Id).ToListAsync());
        var allowed = caIds.Count == 0
            ? await auth.IsSystemAdminAsync(userId) || await auth.HasSystemCapabilityAsync(userId, Capabilities.CaManage)
            : await AllHeldAsync(auth, userId, caIds.Distinct());
        return allowed ? null : StatusCode(403, new { error = $"Revoking, holding or releasing a CA certificate needs {Capabilities.CaManage} on the certificate authority." });

        static async Task<bool> AllHeldAsync(ICaGroupAuthorizationService auth, Guid userId, IEnumerable<Guid> caIds)
        {
            foreach (var caId in caIds)
                if (!await auth.HasCaCapabilityAsync(userId, caId, Capabilities.CaManage))
                    return false;
            return true;
        }
    }

    /// <summary>Whether <paramref name="caId"/> is an instance CA: one of no space, as re-keying reads it.</summary>
    private Task<bool> IsInstanceCaAsync(Guid caId)
        => _dbContext.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters().AnyAsync(c => c.Id == caId && c.SpaceId == null);

    /// <summary><see cref="CaOwnedCertificateForbiddenAsync(Shared.Entities.CertificateEntity)"/> by certificate id; null when there is no such certificate.</summary>
    private async Task<IActionResult?> CaOwnedCertificateForbiddenAsync(Guid certificateId)
    {
        var cert = await _dbContext.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == certificateId);
        return cert == null ? null : await CaOwnedCertificateForbiddenAsync(cert);
    }

    /// <summary><see cref="CaOwnedCertificateForbiddenAsync(Shared.Entities.CertificateEntity)"/> by serial; null when the serial names no single certificate.</summary>
    private async Task<IActionResult?> CaOwnedSerialForbiddenAsync(string? serial)
    {
        var (cert, error) = await ResolveUniqueCertBySerialAsync(serial);
        return error != null || cert == null ? null : await CaOwnedCertificateForbiddenAsync(cert);
    }

    /// <summary>
    /// KC-06: checks whether a CA certificate revocation requires a key ceremony. If the CA's
    /// scope (its space, or the instance for an instance CA such as the system signing CA) has
    /// <c>RequireKeyCeremony</c> set, creates a <c>RevokeCa</c> ceremony and returns an
    /// <see cref="IActionResult"/> with the ceremony details. Returns null if no ceremony is
    /// required, allowing the caller to proceed with direct revocation. A null space is never
    /// read as "no policy".
    /// </summary>
    private async Task<IActionResult?> TryCreateRevokeCaCeremonyAsync(
        Shared.Entities.CertificateEntity cert, RevocationReason reason)
    {
        var ca = await _dbContext.CertificateAuthorities
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == cert.CertificateId);

        if (ca == null)
            return null; // No CA linkage — allow direct revocation.

        var policy = await new EffectivePolicyResolver(_dbContext).ResolveAsync(ca.SpaceId);
        if (!policy.RequireKeyCeremony)
            return null; // The scope does not require ceremonies.

        // Create a RevokeCa ceremony.
        // camelCase so the stored blob matches the casing of the API envelope it is embedded in.
        var parametersJson = JsonSerializer.Serialize(new
        {
            CertificateId = cert.CertificateId,
            SerialNumber = cert.SerialNumber,
            Reason = reason.ToString(),
            SpaceId = ca.SpaceId,
        }, ModularCA.Shared.Utils.SafeJsonOptions.Stored);

        var ceremony = await _ceremonySvc.InitiateAsync(
            "RevokeCa",
            $"Revoke CA certificate {cert.SerialNumber} ({ca.Name})",
            ca.Id.ToString(),
            _currentUser.User!.Id,
            _currentUser.User.Username ?? string.Empty,
            parametersJson);

        await _audit.LogAsync(
            AuditActionType.KeyCeremonyInitiated,
            _currentUser.User.Id, _currentUser.User.Username,
            "KeyCeremony", ceremony.Id.ToString(),
            new { ceremony.OperationType, CertificateId = cert.CertificateId, cert.SerialNumber },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);

        _ = _alertService.RaiseAlertAsync(
            "KeyCeremonyInitiated", AlertSeverity.Critical,
            $"CA revocation ceremony created for {ca.Name} by {_currentUser.User.Username}",
            new { CeremonyId = ceremony.Id, CertificateId = cert.CertificateId, cert.SerialNumber }, ca.Id);

        return Ok(new
        {
            message = "CA certificate revocation requires a key ceremony. A ceremony has been created.",
            requiresCeremony = true,
            ceremonyId = ceremony.Id,
            ceremony.Status,
            ceremony.RequiredApprovals,
            ceremony.CurrentApprovals,
            certificateId = cert.CertificateId,
            serialNumber = cert.SerialNumber,
            caName = ca.Name,
        });
    }

    /// <summary>
    /// Returns what revoking, holding or releasing the certificate with this serial will reach, for the
    /// console to show before the administrator confirms. For a CA certificate that a CA owns,
    /// <c>certificates</c> lists every certificate that CA has over the same key (each with its
    /// serial, validity, whether it is the CA's current one, and whether it is revoked or on
    /// hold): they are revoked, held and released together, because a compromised key compromises
    /// each of them. For any other certificate the list holds that certificate alone.
    /// <c>renewed</c> lists the live certificates renewed from this one, directly or through other
    /// renewals, that a permanent revocation flags for review (nothing revokes them):
    /// <c>count</c>, whether the walk stopped at its cap (<c>truncated</c>), and up to 50 of them
    /// (<c>certificates</c>) in spaces the caller reaches; <c>flagReasons</c> names the revocation
    /// reasons that flag (every reason but certificateHold and superseded). <c>sameKey</c> has the
    /// same shape for the other live certificates over this certificate's key, under any CA, that
    /// a revocation making the key compromised flags; its <c>flagReasons</c> are those that do
    /// (<c>KeyCompromise</c>, and for a CA certificate <c>CACompromise</c> and
    /// <c>AaCompromise</c>; none for a cross-certificate). Both lists hold only certificates in
    /// spaces the caller reaches, and so do their counts. Reads only. A caller
    /// outside the CA's spaces gets 404.
    /// </summary>
    [HttpGet("serial/{serial}/revocation-scope")]
    [Authorize]
    [AccessRule("cert.revoke in the space", "A holder of cert.revoke that reaches the space of the certificate's CA: at system scope, space-wide, or on a CA of that space. 404 for anyone else.")]
    [ProducesResponseType(typeof(RevocationScopeAnswer), 200)]
    public async Task<IActionResult> GetRevocationScope(string serial)
    {
        var (cert, resolveError) = await ResolveUniqueCertBySerialAsync(serial);
        if (resolveError != null) return resolveError;

        var owner = cert!.IsCA ? ModularCA.Core.Helpers.IssuerChainResolver.OwnerOf(_dbContext, cert) : null;
        var fence = SpaceFence.From(HttpContext, Capabilities.CertRevoke);
        if (owner != null)
        {
            if (!fence.InstanceWide && !fence.Allows(owner.SpaceId)) return NotFound();
        }
        else if (await EnforceSpaceFenceForCertAsync(cert.CertificateId, null) is { } refused)
            return refused;

        var ids = owner == null
            ? [cert.CertificateId]
            : await ModularCA.Core.Helpers.IssuerChainResolver.SameKeyScopeAsync(_dbContext, cert.CertificateId, HttpContext.RequestAborted);
        var ca = owner == null ? null : await _dbContext.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == owner.CaId).Select(c => new { c.Id, c.Name, c.CertificateId, c.ParentCaId }).FirstOrDefaultAsync();
        var rows = await _dbContext.Certificates.AsNoTracking().Where(c => ids.Contains(c.CertificateId))
            .Select(c => new { c.CertificateId, c.SerialNumber, c.SubjectDN, c.NotBefore, c.NotAfter, c.Revoked, c.RevocationReason })
            .ToListAsync();
        var renewed = await VisibleRenewalsAsync(ids, fence);
        var sameKey = await VisibleSameKeyAsync(cert, ids, fence);
        return Ok(new
        {
            renewed = new
            {
                count = renewed.Count,
                truncated = renewed.Truncated,
                certificates = renewed.Shown,
                flagReasons = Enum.GetValues<RevocationReason>().Where(RenewalFlags.Flags).Select(r => r.ToString()).ToList(),
            },
            sameKey = new
            {
                count = sameKey.Count,
                truncated = sameKey.Truncated,
                certificates = sameKey.Shown,
                flagReasons = sameKey.Reasons,
            },
            isCaCertificate = owner != null,
            caId = ca?.Id,
            caName = ca?.Name,
            // A root lists its own certificates on its own CRL; an intermediate's are on its parent's.
            isRoot = ca != null && ca.ParentCaId == null,
            certificates = rows
                .OrderByDescending(r => ca != null && r.CertificateId == ca.CertificateId).ThenByDescending(r => r.NotAfter)
                .Select(r => new
                {
                    certificateId = r.CertificateId,
                    serialNumber = r.SerialNumber,
                    subjectDN = r.SubjectDN,
                    notBefore = r.NotBefore,
                    notAfter = r.NotAfter,
                    isCurrent = ca != null && r.CertificateId == ca.CertificateId,
                    isRequested = r.CertificateId == cert.CertificateId,
                    onHold = Shared.Utils.RevocationStatus.IsOnHold(r.Revoked, r.RevocationReason),
                    revoked = Shared.Utils.RevocationStatus.IsPermanentlyRevoked(r.Revoked, r.RevocationReason),
                }).ToList(),
        });
    }

    /// <summary>
    /// The live certificates renewed from any of <paramref name="certificateIds"/>
    /// (<see cref="RenewalFlags.LiveRenewalsAsync"/>) that <paramref name="fence"/> admits: how
    /// many, whether the walk was cut short, and the first 50 to show. A certificate whose space
    /// cannot be told is admitted only to an instance-wide caller.
    /// </summary>
    private async Task<(int Count, bool Truncated, List<RenewedCertificateView> Shown)> VisibleRenewalsAsync(IReadOnlyCollection<Guid> certificateIds, SpaceFence fence)
    {
        var now = DateTime.UtcNow;
        var found = new Dictionary<Guid, RenewedCertificate>();
        var truncated = false;
        foreach (var id in certificateIds)
        {
            var (live, cut) = await RenewalFlags.LiveRenewalsAsync(_dbContext, id, now, RenewalFlags.MaxFlagged, HttpContext.RequestAborted);
            truncated |= cut;
            foreach (var r in live)
                found.TryAdd(r.CertificateId, r);
        }
        var (count, shown) = await FencedAsync(found.Keys.ToList(), fence);
        return (count, truncated, shown);
    }

    /// <summary>
    /// The live certificates over the key of <paramref name="certificate"/>, other than
    /// <paramref name="ownIds"/>, that a revocation making the key compromised flags
    /// (<see cref="RenewalFlags.LiveSameKeyAsync"/>), as <paramref name="fence"/> admits them, with
    /// the reasons that would make it compromised: <c>KeyCompromise</c>, and for a CA certificate
    /// <c>CACompromise</c> and <c>AaCompromise</c>; none for a cross-certificate.
    /// </summary>
    private async Task<(int Count, bool Truncated, List<RenewedCertificateView> Shown, List<string> Reasons)> VisibleSameKeyAsync(
        Shared.Entities.CertificateEntity certificate, IReadOnlyCollection<Guid> ownIds, SpaceFence fence)
    {
        List<string> reasons = certificate.IsCA
            ? [nameof(RevocationReason.KeyCompromise), nameof(RevocationReason.CACompromise), nameof(RevocationReason.AaCompromise)]
            : [nameof(RevocationReason.KeyCompromise)];
        var (live, truncated) = await RenewalFlags.LiveSameKeyAsync(_dbContext, certificate, nameof(RevocationReason.KeyCompromise), DateTime.UtcNow,
            RenewalFlags.MaxFlagged, HttpContext.RequestAborted);
        if (live.Count == 0 && (await CompromisedKeyGuard.CrossCertificateIdsAsync(_dbContext, [certificate.CertificateId], HttpContext.RequestAborted)).Count > 0)
            reasons = [];
        var (count, shown) = await FencedAsync(live.Select(l => l.CertificateId).Where(id => !ownIds.Contains(id)).ToList(), fence);
        return (count, truncated, shown, reasons);
    }

    /// <summary>
    /// The certificates of <paramref name="liveIds"/> that <paramref name="fence"/> admits: how many,
    /// and the first 50 to show. A certificate whose space cannot be told is admitted only to an
    /// instance-wide caller.
    /// </summary>
    private async Task<(int Count, List<RenewedCertificateView> Shown)> FencedAsync(List<Guid> liveIds, SpaceFence fence)
    {
        if (liveIds.Count == 0)
            return (0, []);
        var rows = new List<(Guid Id, string Serial, string Subject, DateTime NotAfter, Guid? SigningProfileId)>();
        foreach (var chunk in liveIds.Chunk(500))
            rows.AddRange((await _dbContext.Certificates.AsNoTracking().Where(c => chunk.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.SerialNumber, c.SubjectDN, c.NotAfter, c.SigningProfileId }).ToListAsync())
                .Select(c => (c.CertificateId, c.SerialNumber, c.SubjectDN, c.NotAfter, c.SigningProfileId)));
        if (!fence.InstanceWide)
        {
            var profileIds = rows.Where(r => r.SigningProfileId != null).Select(r => r.SigningProfileId!.Value).Distinct().ToList();
            var spaceOfProfile = await (from sp in _dbContext.SigningProfiles.AsNoTracking()
                                        join ca in _dbContext.CertificateAuthorities.AsNoTracking() on sp.IssuerId equals ca.CertificateId
                                        where profileIds.Contains(sp.Id)
                                        select new { sp.Id, ca.SpaceId }).ToListAsync();
            var spaces = spaceOfProfile.GroupBy(x => x.Id).ToDictionary(g => g.Key, g => g.First().SpaceId);
            rows = rows.Where(r => r.SigningProfileId is Guid p && spaces.TryGetValue(p, out var space) && fence.Allows(space)).ToList();
        }
        var shown = rows.OrderBy(r => r.NotAfter).Take(50)
            .Select(r => new RenewedCertificateView(r.Id, r.Serial, r.Subject, r.NotAfter)).ToList();
        return (rows.Count, shown);
    }

    /// <summary>A live certificate renewed from the one a revocation dialog is about, as the dialog lists it.</summary>
    /// <param name="CertificateId">The renewed certificate.</param>
    /// <param name="SerialNumber">Its serial.</param>
    /// <param name="SubjectDN">Its subject.</param>
    /// <param name="NotAfter">When it expires.</param>
    public sealed record RenewedCertificateView(Guid CertificateId, string SerialNumber, string SubjectDN, DateTime NotAfter);

    /// <summary>The caller and the request's address, for the audit rows the service writes for the other certificates a CA revocation reaches.</summary>
    private Shared.Interfaces.RevocationActor Actor()
        => new(_currentUser.User?.Id, _currentUser.User?.Username, HttpContext.Connection.RemoteIpAddress?.ToString());

    /// <summary>
    /// Enforces space isolation for certificate operations. Resolves the certificate's CA
    /// space via the signing profile linkage (or, for a certificate adopted from outside, the CA
    /// that verified it: <see cref="AdoptedCertificateScope"/>) and checks that the caller's
    /// space fence admits it for cert.revoke. An instance-wide caller passes.
    /// Returns null on allow, NotFound on deny.
    /// </summary>
    private async Task<IActionResult?> EnforceSpaceFenceForCertAsync(Guid? certId, string? serial)
    {
        var fence = SpaceFence.From(HttpContext, Capabilities.CertRevoke);
        if (fence.InstanceWide) return null;

        Shared.Entities.CertificateEntity? cert = null;
        if (certId.HasValue)
        {
            cert = await _dbContext.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == certId.Value);
        }
        else if (!string.IsNullOrWhiteSpace(serial))
        {
            // Ambiguity denies. This method is the space isolation boundary, so resolving an
            // ambiguous serial to an arbitrary row could authorize against a certificate in a
            // space the caller can reach while the operation targets one they cannot.
            cert = await _dbContext.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial);
            if (cert == null)
                return NotFound();
        }
        if (cert == null)
            return NotFound();

        // An adopted certificate has no signing profile: its space is that of the CA that verified it.
        if (cert.SigningProfileId == null)
            return await AdoptedCertificateScope.CaOfAsync(_dbContext, cert) is { } adopted && fence.Allows(adopted.SpaceId) ? null : NotFound();
        var config = await _dbContext.CaProtocolConfigs
            .Include(pc => pc.Ca)
            .AsNoTracking()
            .FirstOrDefaultAsync(pc => pc.SigningProfileId == cert.SigningProfileId);
        if (config?.Ca == null) return NotFound();
        return fence.Allows(config.Ca.SpaceId) ? null : NotFound();
    }

    /// <summary>
    /// Resolves a serial number to exactly one certificate, or returns the error response to send.
    /// <para>
    /// X.509 scopes serial uniqueness to the issuer, and the schema follows suit — the unique
    /// index on <c>Certificates</c> is <c>(SerialNumber, Issuer)</c>. A serial is therefore a
    /// lookup key only when it happens to be unambiguous, and the caller has no way to know that
    /// without asking. Returning HTTP 409 on ambiguity keeps the operator in control: revoking
    /// the wrong certificate is unrecoverable, so "tell me which one" is the only safe answer.
    /// </para>
    /// </summary>
    /// <returns>
    /// The single matching certificate and a null error, or a null certificate and the
    /// <see cref="IActionResult"/> to return (404 when nothing matches, 409 with
    /// <see cref="ErrorCodes.CertificateSerialAmbiguous"/> when several do, as the revocation
    /// service answers the same ambiguity).
    /// </returns>
    private async Task<(Shared.Entities.CertificateEntity? Cert, IActionResult? Error)> ResolveUniqueCertBySerialAsync(string? serial)
    {
        if (string.IsNullOrWhiteSpace(serial))
            return (null, BadRequest(new { error = "A serial number is required." }));

        var resolution = await _dbContext.Certificates.AsNoTracking().ResolveBySerialAsync(serial);

        if (resolution.Outcome == SerialResolution.NotFound)
            return (null, NotFound(new { error = "Certificate not found." }));

        if (resolution.Outcome == SerialResolution.Ambiguous)
            return (null, Conflict(new
            {
                error = $"Serial number '{serial}' matches more than one certificate. "
                      + "Serial numbers are unique only within an issuer — retry using the certificate ID.",
                ambiguousSerial = serial,
                code = ErrorCodes.CertificateSerialAmbiguous,
            }));

        return (resolution.Certificate, null);
    }

    /// <summary>
    /// Resolves the CA ID and space ID from a certificate ID via its signing profile linkage,
    /// or, for an adopted certificate, the CA that verified it.
    /// </summary>
    private async Task<(Guid CaId, Guid? SpaceId)?> ResolveCaFromCertIdAsync(Guid certId)
    {
        var cert = await _dbContext.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == certId);
        if (cert?.SigningProfileId == null) return await AdoptedCertificateScope.CaOfAsync(_dbContext, cert);
        var config = await _dbContext.CaProtocolConfigs
            .Include(pc => pc.Ca)
            .AsNoTracking()
            .FirstOrDefaultAsync(pc => pc.SigningProfileId == cert.SigningProfileId);
        if (config?.Ca == null) return null;
        return (config.Ca.Id, config.Ca.SpaceId);
    }

    /// <summary>
    /// Resolves the CA ID and space ID from a certificate serial number via its signing profile
    /// linkage, or, for an adopted certificate, the CA that verified it.
    /// </summary>
    private async Task<(Guid CaId, Guid? SpaceId)?> ResolveCaFromSerialAsync(string serial)
    {
        var cert = await _dbContext.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial);
        if (cert?.SigningProfileId == null) return await AdoptedCertificateScope.CaOfAsync(_dbContext, cert);
        var config = await _dbContext.CaProtocolConfigs
            .Include(pc => pc.Ca)
            .AsNoTracking()
            .FirstOrDefaultAsync(pc => pc.SigningProfileId == cert.SigningProfileId);
        if (config?.Ca == null) return null;
        return (config.Ca.Id, config.Ca.SpaceId);
    }

    /// <summary>
    /// helper that emits a <c>CertificateRevoked</c>
    /// audit record with <c>success=false</c> when the revocation service throws. The emission
    /// is wrapped in its own try/catch so an audit-store failure does not shadow the original
    /// service error the caller is about to rethrow. The target is the certificate id when given,
    /// else the serial in its stored form (<see cref="CertificateUtil.SerialForAudit"/>).
    /// </summary>
    private async Task TryAuditRevocationFailureAsync(
        Shared.Entities.CertificateEntity cert,
        Guid? certificateId,
        string? serial,
        RevocationReason reason,
        Exception ex)
    {
        try
        {
            var caInfo = certificateId.HasValue
                ? await ResolveCaFromCertIdAsync(certificateId.Value)
                : (serial != null ? await ResolveCaFromSerialAsync(serial) : null);

            var targetId = certificateId?.ToString() ?? CertificateUtil.SerialForAudit(serial) ?? cert.CertificateId.ToString();

            await _audit.LogAsync(
                AuditActionType.CertificateRevoked,
                _currentUser.User?.Id, _currentUser.User?.Username,
                "Certificate", targetId,
                new { Reason = reason, IsCA = cert.IsCA, cert.SerialNumber },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                errorMessage: ex.Message,
                certificateAuthorityId: caInfo?.CaId,
                spaceId: caInfo?.SpaceId);
        }
        catch
        {
            // Swallow — original error is what the user needs.
        }
    }

    /// <summary>
    /// helper that emits a hold/unhold failure audit record. Picks the
    /// matching action type (<c>CertificateHeld</c> or
    /// <c>CertificateUnheld</c>) so SIEM can align failures with the
    /// success-path emissions on the same endpoints. The target is the certificate id when given,
    /// else the serial in its stored form (<see cref="CertificateUtil.SerialForAudit"/>).
    /// </summary>
    private async Task TryAuditHoldFailureAsync(
        string actionType,
        Guid? certificateId,
        string? serial,
        Exception ex)
    {
        try
        {
            var caInfo = certificateId.HasValue
                ? await ResolveCaFromCertIdAsync(certificateId.Value)
                : (serial != null ? await ResolveCaFromSerialAsync(serial) : null);

            var targetId = certificateId?.ToString() ?? CertificateUtil.SerialForAudit(serial) ?? string.Empty;

            await _audit.LogAsync(
                actionType,
                _currentUser.User?.Id, _currentUser.User?.Username,
                "Certificate", targetId,
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                errorMessage: ex.Message,
                certificateAuthorityId: caInfo?.CaId,
                spaceId: caInfo?.SpaceId);
        }
        catch
        {
            // Swallow — original error is what the user needs.
        }
    }
}

/// <summary>The result of placing a certificate on hold or releasing it from hold.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="CertificateId"/>
/// <param name="SerialNumber"/>
/// <param name="NewStatus">The certificate's status after the change.</param>
/// <param name="CrlNumber">The CRL signed for the change; null when none was, for one because the CA's CRL schedule is off.</param>
/// <param name="AlsoSerialNumbers">Serials of the other certificates of the same CA and key that the change also reached.</param>
/// <param name="EffectiveAt">When the change took effect.</param>
public sealed record RevocationHoldAnswer(
    string Message,
    Guid CertificateId,
    string SerialNumber,
    string NewStatus,
    long? CrlNumber,
    IReadOnlyList<string> AlsoSerialNumbers,
    DateTime EffectiveAt);

/// <summary>What revoking, holding or releasing a certificate will reach.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Renewed">Live certificates renewed from this one that a permanent revocation flags for review.</param>
/// <param name="SameKey">Other live certificates over this certificate's key that a revocation making the key compromised flags.</param>
/// <param name="IsCaCertificate">Whether the certificate is a CA certificate a CA owns.</param>
/// <param name="CaId">The owning CA; null for any other certificate.</param>
/// <param name="CaName">The owning CA's name; null for any other certificate.</param>
/// <param name="IsRoot">Whether the owning CA is a root.</param>
/// <param name="Certificates">The certificates revoked, held and released together: every certificate the CA has over the same key, or this certificate alone.</param>
public sealed record RevocationScopeAnswer(
    RevocationScopeFlagged Renewed,
    RevocationScopeFlagged SameKey,
    bool IsCaCertificate,
    Guid? CaId,
    string? CaName,
    bool IsRoot,
    IReadOnlyList<RevocationScopeCertificate> Certificates);

/// <summary>Certificates a revocation would flag for review, as far as the caller's spaces reach.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Count">How many there are in spaces the caller reaches.</param>
/// <param name="Truncated">Whether the walk stopped at its cap.</param>
/// <param name="Certificates">Up to 50 of them, earliest expiry first.</param>
/// <param name="FlagReasons">The revocation reasons that flag them.</param>
public sealed record RevocationScopeFlagged(
    int Count,
    bool Truncated,
    IReadOnlyList<AdminRevocationController.RenewedCertificateView> Certificates,
    IReadOnlyList<string> FlagReasons);

/// <summary>One certificate a revocation, hold or release reaches.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CertificateId"/>
/// <param name="SerialNumber"/>
/// <param name="SubjectDN"/>
/// <param name="NotBefore"/>
/// <param name="NotAfter"/>
/// <param name="IsCurrent">Whether it is the owning CA's current certificate.</param>
/// <param name="IsRequested">Whether it is the certificate the serial named.</param>
/// <param name="OnHold">Whether it is on hold.</param>
/// <param name="Revoked">Whether it is revoked permanently.</param>
public sealed record RevocationScopeCertificate(
    Guid CertificateId,
    string SerialNumber,
    string SubjectDN,
    DateTime NotBefore,
    DateTime NotAfter,
    bool IsCurrent,
    bool IsRequested,
    bool OnHold,
    bool Revoked);
