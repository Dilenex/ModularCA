using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using System.Text;
using System.Text.Json;
using ModularCA.Core.Helpers;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.User;


/// <summary>
/// User endpoints for viewing, downloading, and exporting certificates the user has access to.
/// </summary>
[ApiController]
[Route("api/v1/user/certificates")]
[Authorize(Policy = "CaUser")]
[NodeRole(ProcessRole.Control)]
public class UserCertificateController(
    ICertificateStore certStore,
    ICurrentUserService currentUser,
    ICertificateAccessEvaluator certificateAccessEvaluator,
    ICertificateExportService exportService,
    ICertificateRevocationService revocationService,
    ModularCADbContext dbContext,
    IAuditService auditService,
    IDistributedCache cache
) : ControllerBase
{
    private readonly ICertificateStore _certStore = certStore;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly ICertificateAccessEvaluator _certificateAccessEvaluator = certificateAccessEvaluator;
    private readonly ICertificateExportService _exportService = exportService;
    private readonly ICertificateRevocationService _revocationService = revocationService;
    private readonly ModularCADbContext _dbContext = dbContext;
    private readonly IAuditService _audit = auditService;
    private readonly IDistributedCache _cache = cache;

    /// <summary>
    /// Revocation reasons a user is permitted to select when self-revoking an owned
    /// end-entity certificate. CA-level reasons (<see cref="RevocationReason.CACompromise"/>,
    /// <see cref="RevocationReason.AaCompromise"/>) and the administrative hold state
    /// (<see cref="RevocationReason.CertificateHold"/>) are intentionally excluded — those are
    /// operator decisions, not subscriber-initiated ones.
    /// </summary>
    private static readonly HashSet<RevocationReason> SelfRevokeAllowedReasons =
    [
        RevocationReason.Unspecified,
        RevocationReason.KeyCompromise,
        RevocationReason.AffiliationChanged,
        RevocationReason.Superseded,
        RevocationReason.CessationOfOperation,
        RevocationReason.PrivilegeWithdrawn,
    ];

    /// <summary>
    /// Lists certificates the authenticated user has access to, filtered by space scope and access control, with pagination.
    /// With <paramref name="mine"/>, only the caller's own: those issued from a request the caller
    /// made, and those an access entry names the caller on. Without it the list is everything the
    /// caller may view, which for an operator or administrator is every certificate of their CAs;
    /// the self-service pages showed that under "My Certificates".
    /// </summary>
    /// <param name="page">Page number (1-based). Defaults to 1.</param>
    /// <param name="pageSize">Number of items per page. Defaults to 25, clamped to 1-100.</param>
    /// <param name="mine">True to list only the caller's own certificates. Defaults to false.</param>
    /// <returns>A paginated result containing accessible certificates and total count metadata.</returns>
    [HttpGet]
    public async Task<IActionResult> ListCertificates(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        [FromQuery] bool mine = false)
    {

        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        // Clamp pagination parameters
        if (page < 1) page = 1;
        if (pageSize < 1) pageSize = 1;
        if (pageSize > 100) pageSize = 100;

        var certs = await _certStore.ListAsync();

        // Filter to non-CA certs only
        var nonCaCerts = certs
            .Where(c => !c.IsCA && !(c.SubjectDN?.Contains("System Signing CA") ?? false))
            .ToList();

        var fence = ModularCA.Auth.Authorization.SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRequest);
        if (!fence.InstanceWide)
        {
            var accessibleCertIds = await _dbContext.CertificateAuthorities
                .Where(fence.Predicate<ModularCA.Shared.Entities.CertificateAuthorityEntity>(ca => ca.SpaceId))
                .Where(ca => ca.CertificateId != null)
                .Select(ca => ca.CertificateId!.Value)
                .ToListAsync();

            // Get all certificate IDs issued by accessible CAs via signing profiles
            var accessibleSigningProfileIssuerIds = new HashSet<Guid>(accessibleCertIds);
            var accessibleIssuedCertIds = await _dbContext.Certificates
                .Where(c => c.SigningProfileId != null
                    && c.SigningProfile != null
                    && c.SigningProfile.IssuerId != null
                    && accessibleSigningProfileIssuerIds.Contains(c.SigningProfile.IssuerId.Value))
                .Select(c => c.CertificateId)
                .ToListAsync();
            var accessibleSet = new HashSet<Guid>(accessibleIssuedCertIds);
            nonCaCerts = nonCaCerts.Where(c => accessibleSet.Contains(c.CertificateId)).ToList();
        }

        if (mine)
        {
            // Narrowing only: every certificate kept here still passes the view check below.
            var own = await ModularCA.Auth.Authorization.CertificateOwnership.OwnedByAsync(_dbContext, _currentUser.User.Id);
            nonCaCerts = nonCaCerts.Where(c => own.Contains(c.CertificateId)).ToList();
        }

        var allowedCerts = new List<CertificateInfoModel>();
        foreach (var nonCaCert in nonCaCerts)
        {
            // check certificate access permissions
            var isAllowed = _certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, nonCaCert.CertificateId);
            if (isAllowed)
            {
                allowedCerts.Add(nonCaCert);
            }
        }

        // Order before paging. CertificateStore.ListAsync issues an unordered query, so
        // "page 1" was whatever order MySQL happened to return -- typically insertion order,
        // which puts the NEWEST certificates last. A user with more than pageSize visible
        // certificates therefore never saw a certificate they had just been issued, and rows
        // could repeat or vanish between pages because the underlying order was not stable.
        // Newest first, with the serial, then the id (serials repeat across CAs), as tie-breaks so the sequence is total.
        var ordered = allowedCerts
            .OrderByDescending(c => c.NotBefore)
            .ThenBy(c => c.SerialNumber, StringComparer.Ordinal)
            .ThenBy(c => c.CertificateId)
            .ToList();

        // Apply pagination after access control filtering
        var total = ordered.Count;
        var pagedItems = ordered
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToList();
        await AnnotateReplacementsAsync(pagedItems, _currentUser.User.Id);

        return Ok(new
        {
            total,
            page,
            pageSize,
            totalPages = (int)Math.Ceiling((double)total / pageSize),
            items = pagedItems
        });
    }

    /// <summary>
    /// Details of an end-entity certificate the caller may view (through a CA-scoped role or an ACL
    /// entry), marked when it has been replaced, with the successor's serial when the caller may view
    /// that too. Requires the <c>CaUser</c> policy. CA certificates, the System Signing CA and
    /// certificates the caller may not view all answer 404.
    /// </summary>
    /// <param name="serial">Serial number of the certificate.</param>
    [HttpGet("{serial}")]
    public async Task<ActionResult<CertificateInfoModel>> GetCertificateInfo(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        var cert = await _certStore.GetCertificateInfoAsync(serial);
        if (cert == null)
            return NotFound();
        // Hide CA certs and System cert
        if (cert.IsCA || cert.SubjectDN?.Contains("System Signing CA") == true)
            return NotFound();
        var isAllowed = _certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId);
        if (!isAllowed)
            return NotFound();

        await AnnotateReplacementsAsync([cert], _currentUser.User.Id);
        return Ok(cert);
    }

    /// <summary>
    /// Sets <see cref="CertificateInfoModel.Replaced"/> and, when the caller may view the
    /// successor, <see cref="CertificateInfoModel.ReplacedBySerial"/> on each certificate.
    /// </summary>
    private async Task AnnotateReplacementsAsync(List<CertificateInfoModel> certs, Guid userId)
    {
        if (certs.Count == 0)
            return;
        var ids = certs.Select(c => c.CertificateId).ToList();
        var caMap = await CertificateLifecycle.IssuingCaMap.LoadAsync(_dbContext,
            await IssuerChainResolver.ResolveCaCertificateOwnersAsync(_dbContext));
        var found = await CertificateLifecycle.ResolveReplacementsAsync(_dbContext,
            _dbContext.Certificates.AsNoTracking().Where(c => ids.Contains(c.CertificateId)), caMap, DateTime.UtcNow);
        foreach (var cert in certs)
        {
            if (!found.TryGetValue(cert.CertificateId, out var r))
                continue;
            cert.Replaced = true;
            cert.ReplacedBySerial = r.SuccessorId is { } successor && _certificateAccessEvaluator.CanViewCertificate(userId, successor)
                ? r.SuccessorSerial
                : null;
        }
    }

    /// <summary>
    /// Downloads an end-entity certificate the caller may view: PEM when <c>Accept</c> names
    /// <c>application/x-pem-file</c>, DER (<c>application/pkix-cert</c>) otherwise. Requires the
    /// <c>CaUser</c> policy. CA certificates, the System Signing CA and certificates the caller may not
    /// view all answer 404.
    /// </summary>
    /// <param name="serial">Serial number of the certificate.</param>
    [HttpGet("{serial}/file")]
    public async Task<IActionResult> GetCertificate(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var raw = await _certStore.GetCertificateInfoAsync(serial);
        // Hide CA certs and System cert
        if (raw == null || raw.IsCA || raw.SubjectDN?.Contains("System Signing CA") == true)
            return NotFound();

        var isAllowed = _certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, raw.CertificateId);
        if (!isAllowed)
            return NotFound();

        var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
        var certName = CertificateUtil.ParseCnFromPem(raw.Pem);

        if (accept.Contains("application/x-pem-file"))
        {
            var pemBytes = System.Text.Encoding.UTF8.GetBytes(raw.Pem);
            return File(pemBytes, "application/x-pem-file", $"{certName}.pem");
        }

        // Default: DER
        var cert = CertificateUtil.ParseFromPem(raw.Pem);
        return File(cert.GetEncoded(), "application/pkix-cert", $"{certName}.cer");
    }

    /// <summary>
    /// Exports a user-accessible certificate as a PKCS#12 (PFX) file with the private key.
    /// Requires Manage-level access and step-up MFA verification since the export includes the private key.
    /// The audit record names the serial in its stored form, however it was typed.
    /// </summary>
    /// <param name="serial">The serial number of the certificate to export.</param>
    /// <param name="request">Export request containing the password to protect the PFX file.</param>
    /// <param name="mfaToken">Step-up MFA token from X-MFA-Token header.</param>
    /// <returns>The PKCS#12 file as a download, or an error if the certificate is not found or not exportable.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{serial}/export")]
    public async Task<IActionResult> ExportCertificate(string serial, [FromBody] UserCertExportRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ExportCert, serial))
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

        var cert = await _certStore.GetCertificateInfoAsync(serial);
        if (cert == null)
            return NotFound();

        // Hide CA certs and System cert
        if (cert.IsCA || cert.SubjectDN?.Contains("System Signing CA") == true)
            return NotFound();

        // Require Manage-level access since we are exporting the private key
        if (!_certificateAccessEvaluator.CanManageCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound();

        if (string.IsNullOrWhiteSpace(request.Password))
            return BadRequest(new { error = "Password is required for PFX export." });

        var export = await _exportService.ExportPfxAsync(serial, request.Password, _currentUser.User.Username, includeChain: true);
        switch (export.Outcome)
        {
            case CertificateExportOutcome.NotFound:
                return NotFound(new { error = "Certificate not found." });
            case CertificateExportOutcome.KeyNotHeld:
                // Not a missing certificate: the holder is told where their key went.
                return Conflict(new { error = export.Detail });
            case CertificateExportOutcome.Refused:
                return StatusCode(403, new { error = "The signer refused the export.", detail = export.Detail });
        }
        var pfxBytes = export.Pkcs12!;

        // Audit log the PFX export
        await _audit.LogAsync(
            AuditActionType.CertificateExported,
            _currentUser.User.Id,
            _currentUser.User.Username,
            "Certificate", CertificateUtil.SerialForAudit(serial),
            new { Format = "pfx", IncludeChain = true },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return File(pfxBytes, "application/x-pkcs12", $"{serial}.pfx");
    }

    /// <summary>
    /// Downloads the PEM trust chain for an end-entity certificate, including the leaf and
    /// all intermediate CA certificates. The self-signed root is excluded per RFC 8446 best
    /// practice unless it is the direct issuer.
    /// </summary>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <returns>A PEM bundle containing the certificate and its issuer chain.</returns>
    [HttpGet("{serial}/chain")]
    public async Task<IActionResult> GetCertificateChain(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var cert = await _certStore.GetCertificateInfoAsync(serial);
        if (cert == null)
            return NotFound();

        // Hide CA certs and System cert
        if (cert.IsCA || cert.SubjectDN?.Contains("System Signing CA") == true)
            return NotFound();

        if (!_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound();

        var chainPems = new List<string> { cert.Pem.Trim() };

        // Find the issuing CA and walk up the hierarchy.
        //
        // Keyed on the ID already resolved above, not on the serial again. The access check a few
        // lines up authorized cert.CertificateId; re-resolving the serial could select a different
        // row (serials are unique only per issuer), and the chain returned would then describe a
        // certificate the caller was never granted.
        var certEntity = await _dbContext.Certificates
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == cert.CertificateId);

        if (certEntity != null)
        {
            var issuers = await IssuerChainResolver.ResolveIssuerCertificatesAsync(_dbContext, certEntity);
            chainPems.AddRange(issuers.Select(i => i.Pem.Trim()));
        }

        var bundle = string.Join("\n", chainPems) + "\n";
        var certName = CertificateUtil.ParseCnFromPem(cert.Pem);
        var fileName = $"{certName}-fullchain.pem";

        return File(Encoding.UTF8.GetBytes(bundle), "application/x-pem-file", fileName);
    }

    /// <summary>
    /// Initiates renewal of an existing certificate by creating a new CSR request
    /// pre-filled with the same subject, SANs, cert profile, and signing profile.
    /// The user must own the certificate and it must not be revoked. A certificate under a
    /// profile the system keeps for its own certificates is refused before any request is written
    /// (<see cref="ModularCA.Core.Services.InfrastructureCertProfiles.EnsureRequestableAsync"/>, 400 <c>MCA-CFG-025</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("{serial}/renew")]
    public async Task<IActionResult> RenewCertificate(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        // Load certificate info
        var certInfo = await _certStore.GetCertificateInfoAsync(serial);
        if (certInfo == null)
            return NotFound(new { error = "Certificate not found." });

        // Require Manage-level access — renewal creates a new request that carries forward the
        // original CSR / encrypted private-key references, so it is an ownership-level action and
        // must not be available to view-only grantees. Mirrors the export/revoke access checks.
        if (!_certificateAccessEvaluator.CanManageCertificate(_currentUser.User.Id, certInfo.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        // Verify the certificate is not revoked
        if (certInfo.Revoked)
            return BadRequest(new { error = "Cannot renew a revoked certificate." });

        if (certInfo.RetiredAt != null)
            return Conflict(new { error = CertificateIssuanceService.RetiredMessage, code = ModularCA.Shared.Errors.ErrorCodes.CertificateRetired });

        // Load the certificate entity to get profile IDs
        var certEntity = await _dbContext.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);
        if (certEntity == null)
            return NotFound(new { error = "Certificate not found." });

        // Load the original CSR request that produced this certificate
        var originalRequest = await _dbContext.CertificateRequests
            .AsNoTracking()
            .ThatIssued(certEntity.CertificateId)
            .FirstOrDefaultAsync();

        // Use subject and SANs from the certificate itself (may have overrides from the original CSR)
        var subjectDn = certEntity.SubjectDN;
        var sanJson = certEntity.SubjectAlternativeNamesJson;

        // Get profile IDs from the certificate entity; fall back to the original request if needed
        var certProfileId = certEntity.CertProfileId
            ?? originalRequest?.CertProfileId;
        var signingProfileId = certEntity.SigningProfileId
            ?? originalRequest?.SigningProfileId;

        if (certProfileId == null || signingProfileId == null)
            return BadRequest(new { error = "Cannot determine certificate or signing profile for renewal." });

        // A certificate under a profile the system keeps for its own is renewed by the system, not by a request.
        await ModularCA.Core.Services.InfrastructureCertProfiles.EnsureRequestableAsync(_dbContext, certProfileId, HttpContext.RequestAborted);

        // Carry forward key parameters from the original request when available
        var keyAlgorithm = originalRequest?.KeyAlgorithm ?? string.Empty;
        var keySize = originalRequest?.KeySize ?? string.Empty;
        var signatureAlgorithm = originalRequest?.SignatureAlgorithm ?? string.Empty;

        // Create the renewal CSR request entity
        var renewalRequest = new CertRequestEntity
        {
            Subject = subjectDn,
            SubjectAlternativeNames = sanJson,
            KeyAlgorithm = keyAlgorithm,
            KeySize = keySize,
            SignatureAlgorithm = signatureAlgorithm,
            SubmittedAt = DateTime.UtcNow,
            Status = "Pending",
            CertProfileId = certProfileId.Value,
            SigningProfileId = signingProfileId.Value,
            RequestorUserId = _currentUser.User.Id,
            RenewalOfCertificateId = certEntity.CertificateId
        };
        // The same key again: the CSR, or the public key of an ML-KEM request.
        CertificateRequestKey.CarryTo(originalRequest, renewalRequest);
        CertificateRequestLineage.CarryForward(originalRequest, renewalRequest, reusesCsr: true);
        renewalRequest.Status = await new RequestProfileEnforcement(_dbContext,
            HttpContext.RequestServices.GetRequiredService<IProfileResolutionService>()).InitialStatusAsync(renewalRequest.RequestProfileId);

        _dbContext.CertificateRequests.Add(renewalRequest);
        await _dbContext.SaveChangesAsync();

        return Ok(new { requestId = renewalRequest.Id, message = "Renewal request submitted" });
    }

    /// <summary>
    /// Revokes an end-entity certificate the authenticated user owns (Manage-level access).
    /// Requires step-up MFA. The revocation is permanent and triggers a best-effort CRL
    /// regeneration. CA certificates, the System signing cert, and CA-level revocation reasons
    /// are not permitted through this self-service path.
    /// <para>
    /// A certificate an administrator has put on hold can be revoked permanently here, under the
    /// same rules as the admin revoke (RFC 5280 §5.3.1, <see cref="ICertificateRevocationService.RevokeCertificateAsync(Guid?, string?, RevocationReason, DateTime?)"/>):
    /// the reason changes in place and the response carries <c>previousReason</c> =
    /// <c>CertificateHold</c>. A certificate already revoked permanently answers 409 with
    /// <see cref="ModularCA.Shared.Errors.ErrorCodes.CertificateRevocationState"/>.
    /// </para>
    /// A certificate that disappears between the ownership check and the revoke answers 404, as a
    /// missing one does; the revocation service's not-found refusal used to come back as a 400.
    /// The audit record names the serial in its stored form, however it was typed.
    /// <para>
    /// A revocation the signer's journal does not record changes nothing and answers 503 with
    /// <see cref="ModularCA.Shared.Errors.ErrorCodes.RevocationNotJournaled"/>; the attempt is
    /// audited with <c>success=false</c>.
    /// </para>
    /// </summary>
    /// <param name="serial">The serial number of the certificate to revoke.</param>
    /// <param name="request">Revocation request containing the reason and optional invalidity date.</param>
    /// <param name="mfaToken">Step-up MFA token from the X-MFA-Token header.</param>
    /// <returns>The revocation result, or an error if the certificate is not found or not revocable by this user.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{serial}/revoke")]
    public async Task<IActionResult> RevokeOwnCertificate(string serial, [FromBody] UserCertRevokeRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.RevokeSelfCert, serial))
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

        if (!SelfRevokeAllowedReasons.Contains(request.Reason))
            return BadRequest(new { error = "The selected revocation reason is not permitted for self-service revocation." });

        var cert = await _certStore.GetCertificateInfoAsync(serial);
        if (cert == null)
            return NotFound();

        // Hide CA certs and System cert — these are never self-revocable.
        if (cert.IsCA || cert.SubjectDN?.Contains("System Signing CA") == true)
            return NotFound();

        // Require Manage-level access since revocation is a destructive, ownership-level action.
        if (!_certificateAccessEvaluator.CanManageCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound();

        // A hold is not final: it can be made permanent with one of the permitted reasons, as on the
        // admin path. Only a permanent revocation is refused.
        if (RevocationStatus.IsPermanentlyRevoked(cert.Revoked, cert.RevocationReason))
            return Conflict(new { error = "Certificate is already revoked.", code = ModularCA.Shared.Errors.ErrorCodes.CertificateRevocationState });

        RevocationResult result;
        try
        {
            // By id: the certificate whose ownership was checked above, not whichever row the serial resolves to.
            result = await _revocationService.RevokeCertificateAsync(cert.CertificateId, null, request.Reason, request.InvalidityDate);
        }
        catch (ModularCA.Shared.Errors.CertificateRevocationStateException ex)
        {
            // A concurrent revoke got there first.
            return Conflict(new { error = ex.Message, code = ex.Code });
        }
        catch (ModularCA.Shared.Errors.ResourceNotFoundException)
        {
            // Gone between the ownership check and the revoke: answered as the other not-found cases above.
            return NotFound();
        }
        catch (ModularCA.Shared.Errors.RevocationNotJournaledException ex)
        {
            // Nothing changed; the refusal is audited as an unsuccessful revocation and answered 503 by the middleware.
            try
            {
                await _audit.LogAsync(
                    AuditActionType.CertificateRevoked,
                    _currentUser.User.Id,
                    _currentUser.User.Username,
                    "Certificate", CertificateUtil.SerialForAudit(serial),
                    new { Reason = request.Reason.ToString(), SelfService = true, ex.Code, ex.MayReappear },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message);
            }
            catch (Exception auditEx) when (auditEx is not OutOfMemoryException)
            {
                // The refusal itself is what the caller needs.
            }
            throw;
        }

        await _audit.LogAsync(
            AuditActionType.CertificateRevoked,
            _currentUser.User.Id,
            _currentUser.User.Username,
            "Certificate", CertificateUtil.SerialForAudit(serial),
            new { Reason = request.Reason.ToString(), PreviousReason = result.PreviousReason?.ToString(), SelfService = true, request.InvalidityDate },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new
        {
            serialNumber = result.SerialNumber,
            status = result.NewStatus,
            reason = result.Reason?.ToString(),
            previousReason = result.PreviousReason?.ToString(),
            revocationDate = result.EffectiveAt,
            crlNumber = result.CrlNumber
        });
    }

}

/// <summary>
/// Request model for user-level PKCS#12 certificate export.
/// </summary>
public class UserCertExportRequest
{
    /// <summary>
    /// The password used to protect the exported PFX file. Must not be empty.
    /// </summary>
    public string Password { get; set; } = string.Empty;
}

/// <summary>
/// Request model for user self-service certificate revocation.
/// </summary>
public class UserCertRevokeRequest
{
    /// <summary>
    /// The reason for revocation. Restricted to subscriber-permissible reasons; CA-level
    /// reasons and the administrative hold state are rejected server-side.
    /// </summary>
    public RevocationReason Reason { get; set; } = RevocationReason.Unspecified;

    /// <summary>
    /// Optional RFC 5280 §5.3.2 invalidity date — when the compromise is believed to have
    /// actually occurred. May precede the revocation date.
    /// </summary>
    public DateTime? InvalidityDate { get; set; }
}

