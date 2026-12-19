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
    /// Revokes a certificate by its ID. Requires step-up MFA verification.
    /// A certificate on hold is revoked permanently in place, without a release first (RFC 5280
    /// §5.3.1); the audit row and the response carry <c>previousReason</c> = <c>CertificateHold</c>.
    /// KC-06: when the certificate is a CA cert and the space requires key ceremonies,
    /// a <c>RevokeCa</c> ceremony is created instead of performing immediate revocation.
    /// Revoking a CA certificate, or opening its ceremony, or a service certificate a CA uses,
    /// needs <c>ca.manage</c> (<see cref="CaOwnedCertificateForbiddenAsync(Shared.Entities.CertificateEntity)"/>); <c>cert.revoke</c> alone is 403.
    /// Audit findings #32: emits the success-path action type with <c>success=false</c> when
    /// the underlying revocation service throws, so SIEM can correlate failed attempts.
    /// </summary>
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
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
    /// Revokes a certificate by its serial number. Requires step-up MFA verification.
    /// A certificate on hold is revoked permanently in place, without a release first (RFC 5280
    /// §5.3.1); the audit row and the response carry <c>previousReason</c> = <c>CertificateHold</c>.
    /// KC-06: when the certificate is a CA cert and the space requires key ceremonies,
    /// a <c>RevokeCa</c> ceremony is created instead of performing immediate revocation.
    /// A CA certificate or a CA's service certificate needs <c>ca.manage</c> as on <see cref="RevokeByCertId"/>.
    /// Audit findings #32: emits <see cref="AuditActionType.CertificateRevoked"/> with
    /// <c>success=false</c> when the revocation service throws so SIEM can correlate
    /// failed revocation attempts.
    /// The serial in the URL and the one in the body must name the same number; either may be in
    /// whole octets or in the minimal form of 0.4.5 and earlier, in either case. The audit record
    /// names the serial in its stored form, however it was typed.
    /// </summary>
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
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
    /// Bulk-revokes several LEAF certificates by serial with a single shared reason, authorized by ONE
    /// step-up token (<see cref="StepUpOps.RevokeCert"/>, batch-scoped / no target). CA certificates are
    /// skipped (status <c>skipped_ca</c>) because they use the RevokeCa op and may be ceremony-gated —
    /// they must be revoked individually. A certificate on hold is revoked permanently in place, as on
    /// the single revoke endpoints (RFC 5280 §5.3.1), and its entry carries <c>previousReason</c> =
    /// <c>CertificateHold</c>; asking to hold it again through revoke skips it as <c>already_held</c>.
    /// Permanently revoked (<c>already_revoked</c>), not-found and cross-space entries are skipped too,
    /// and so is a CA's service certificate without <c>ca.manage</c> on that CA (<c>denied</c>);
    /// a certificate deleted between the lookup and the revoke is skipped as <c>not_found</c>.
    /// Never aborts the batch on one failure; returns a per-serial summary. Each audit record names
    /// the serial in its stored form, however it was typed.
    /// <para>
    /// Each revocation is its own transaction and takes effect only once the signer's journal has
    /// recorded it. One the journal does not record is <c>journal_refused</c> and unchanged; the
    /// entries after it are not tried, since the journal that refused one refuses the next, and
    /// are <c>journal_refused</c> too. They count as <c>failed</c>, and <c>journalRefusal</c> gives
    /// the refusal's sentence (null when there was none). What was revoked before it stays revoked.
    /// </para>
    /// </summary>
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
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
    /// Places a certificate on hold by its ID. Requires step-up MFA verification.
    /// Audit findings #32: emits <see cref="AuditActionType.CertificateHeld"/> with
    /// <c>success=false</c> when the hold service call throws.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{certId:guid}/hold")]
    [Authorize(Policy = "CaOperator")]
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
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
    /// Places a certificate on hold by its serial number. Requires step-up MFA verification.
    /// Audit findings #32: emits <see cref="AuditActionType.CertificateHeld"/> with
    /// <c>success=false</c> when the hold service call throws.
    /// The serial in the URL and the one in the body must name the same number; either may be in
    /// whole octets or in the minimal form of 0.4.5 and earlier, in either case. The audit record
    /// names the serial in its stored form, however it was typed.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("serial/{serial}/hold")]
    [Authorize(Policy = "CaOperator")]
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
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
    /// Removes a certificate from hold by its ID. Requires step-up MFA verification.
    /// Audit findings #32: emits <see cref="AuditActionType.CertificateUnheld"/> with
    /// <c>success=false</c> when the unhold service call throws.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("{certId:guid}/unhold")]
    [Authorize(Policy = "CaOperator")]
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
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
    /// Removes a certificate from hold by its serial number. Requires step-up MFA verification.
    /// Audit findings #32: emits <see cref="AuditActionType.CertificateUnheld"/> with
    /// <c>success=false</c> when the unhold service call throws.
    /// The serial in the URL and the one in the body must name the same number; either may be in
    /// whole octets or in the minimal form of 0.4.5 and earlier, in either case. The audit record
    /// names the serial in its stored form, however it was typed.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("serial/{serial}/unhold")]
    [Authorize(Policy = "CaOperator")]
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
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
    /// Enforces space isolation for certificate operations. Resolves the certificate's CA
    /// space via the signing profile linkage (or, for a certificate adopted from outside, the CA
    /// that verified it: <see cref="AdoptedCertificateScope"/>) and checks that the caller's
    /// <see cref="SpaceFence"/> admits it for cert.revoke. An instance-wide caller passes.
    /// Returns null on allow, NotFound on deny.
    /// </summary>
    /// <summary>
    /// What revoking, holding or releasing the certificate with this serial will reach, for the
    /// console to show before the administrator confirms. For a CA certificate that a CA owns,
    /// <c>certificates</c> lists every certificate that CA has over the same key (each with its
    /// serial, validity, whether it is the CA's current one, and whether it is revoked or on
    /// hold): they are revoked, held and released together, because a compromised key compromises
    /// each of them. For any other certificate the list holds that certificate alone. Reads only.
    /// A caller whose space fence does not admit the CA gets 404.
    /// </summary>
    [HttpGet("serial/{serial}/revocation-scope")]
    [Authorize]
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
        return Ok(new
        {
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

    /// <summary>The caller and the request's address, for the audit rows the service writes for the other certificates a CA revocation reaches.</summary>
    private Shared.Interfaces.RevocationActor Actor()
        => new(_currentUser.User?.Id, _currentUser.User?.Username, HttpContext.Connection.RemoteIpAddress?.ToString());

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
    /// Audit findings #32: helper that emits a <see cref="AuditActionType.CertificateRevoked"/>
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
    /// Audit findings #32: helper that emits a hold/unhold failure audit record. Picks the
    /// matching action type (<see cref="AuditActionType.CertificateHeld"/> or
    /// <see cref="AuditActionType.CertificateUnheld"/>) so SIEM can align failures with the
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
