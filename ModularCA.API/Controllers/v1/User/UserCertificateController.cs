using ModularCA.Core;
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
    /// Lists the end-entity certificates the caller may view, newest first, one page at a time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Without <c>mine</c> the list is every certificate the caller may view, which for an
    /// operator or administrator is every certificate of their CAs, inside the spaces they work
    /// in. With <c>mine=true</c> it is only the caller's own: those issued from a request the
    /// caller made, and those a certificate access entry names the caller on. CA certificates are
    /// never listed.
    /// </para>
    /// <para>
    /// Answers <c>{ total, page, pageSize, totalPages, items }</c>. Each item carries the
    /// certificate's subject, serial, validity and status, and is marked <c>replaced</c> when a
    /// newer certificate has taken its place, with <c>replacedBySerial</c> when the caller may
    /// view that one too.
    /// </para>
    /// </remarks>
    /// <param name="page">Page number, from 1. Defaults to 1.</param>
    /// <param name="pageSize">Certificates per page, 1 to 100. Defaults to 25.</param>
    /// <param name="mine">True to list only the caller's own certificates. Defaults to false.</param>
    /// <returns>A page of the certificates the caller may view.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(UserCertificatePage), 200)]
    public async Task<IActionResult> ListCertificates(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        [FromQuery] bool mine = false)
    {

        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var window = ListPage.Of(page, pageSize);
        page = window.Page;
        pageSize = window.PageSize;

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
        var pagedItems = window.Apply(ordered).ToList();
        await AnnotateReplacementsAsync(pagedItems, _currentUser.User.Id);

        return Ok(new
        {
            total,
            page,
            pageSize,
            totalPages = window.TotalPages(total),
            items = pagedItems
        });
    }

    /// <summary>
    /// Returns the details of an end-entity certificate the caller may view.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The caller may view a certificate through a role on its CA or through a certificate access
    /// entry. The answer is marked <c>replaced</c> when a newer certificate has taken its place,
    /// with <c>replacedBySerial</c> when the caller may view that one too.
    /// </para>
    /// <para>
    /// 404 for an unknown serial, a CA certificate, the instance's own signing certificate, and a
    /// certificate the caller may not view, so the answer does not tell them apart.
    /// </para>
    /// </remarks>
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
    /// Downloads an end-entity certificate the caller may view, as PEM or DER.
    /// </summary>
    /// <remarks>
    /// <para>
    /// PEM (<c>application/x-pem-file</c>, a <c>.pem</c> file) when the <c>Accept</c> header names
    /// <c>application/x-pem-file</c>; DER (<c>application/pkix-cert</c>, a <c>.cer</c> file)
    /// otherwise. The file is named after the certificate's common name.
    /// </para>
    /// <para>
    /// 404 for an unknown serial, a CA certificate, the instance's own signing certificate, and a
    /// certificate the caller may not view.
    /// </para>
    /// </remarks>
    /// <param name="serial">Serial number of the certificate.</param>
    [HttpGet("{serial}/file")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file", "application/pkix-cert")]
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
    /// Exports a certificate the caller manages, with the private key the CA holds for it, as a password-protected PKCS#12 (PFX) file.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs a step-up token for <c>export-cert</c>, issued for this serial, in the
    /// <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c> without one), and manage
    /// access to the certificate (404 otherwise, as for an unknown serial or a CA certificate).
    /// 400 when the password is empty.
    /// </para>
    /// <para>
    /// Only keys the CA stored for a certificate can be exported. A key the CA generates for a
    /// request is delivered from that request instead; when the CA holds no key for the
    /// certificate the answer is 409 with a sentence that says where the key went. 403 when the
    /// signer refuses the export, with its reason in <c>detail</c>.
    /// </para>
    /// <para>
    /// The file holds the certificate and its issuer, and the root only when the root is the
    /// direct issuer. Its protection follows the key: an ML-DSA, SLH-DSA, ML-KEM or Composite ML-DSA key
    /// is written with PBES2 (PBKDF2 with HMAC-SHA-256, AES-256-CBC) and an HMAC-SHA-256 MAC,
    /// 200,000 iterations each; any other key with 3DES for the key, 40-bit RC2 for the
    /// certificates and a SHA-1 MAC, for readers that take nothing newer. The export is audited.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the certificate to export.</param>
    /// <param name="request">The password that protects the file.</param>
    /// <param name="mfaToken">The step-up token for <c>export-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
    /// <returns>The PKCS#12 file.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{serial}/export")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pkcs12")]
    public async Task<IActionResult> ExportCertificate(string serial, [FromBody] UserCertExportRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ExportCert, serial))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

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
    /// Downloads an end-entity certificate the caller may view together with its issuing CAs, as one PEM file.
    /// </summary>
    /// <remarks>
    /// The file (<c>&lt;common name&gt;-fullchain.pem</c>) starts with the certificate and follows
    /// it with its issuing CA certificates, nearest first; the root is left out unless it is the
    /// direct issuer. 404 for an unknown serial, a CA certificate, the
    /// instance's own signing certificate, and a certificate the caller may not view.
    /// </remarks>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <returns>A PEM bundle holding the certificate and its issuers.</returns>
    [HttpGet("{serial}/chain")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file")]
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
    /// Submits a renewal request for a certificate the caller manages, with the same subject, alternative names, key and profiles.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The new request reuses the original request's key, so no new CSR is needed. It starts as
    /// <c>PendingApproval</c> when a request made by hand under its profiles needs an approver
    /// (the request profile requires approval, or EST, SCEP or CMP uses it) and <c>Pending</c>
    /// otherwise, and is issued like any other request. Answers <c>{ requestId, message }</c>.
    /// </para>
    /// <para>
    /// 404 when the certificate is unknown or the caller does not manage it; 400 when it is
    /// revoked, when its certificate or signing profile cannot be found, or when it was issued
    /// under a certificate profile the system keeps for its own certificates (code
    /// <c>MCA-CFG-025</c>, such as a CA's OCSP responder or timestamp certificate); 409 with
    /// code <c>MCA-RES-008</c> when it has been retired. Refused with 503 while the instance is in
    /// maintenance or DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("{serial}/renew")]
    [ProducesResponseType(typeof(UserCertificateRenewAnswer), 200)]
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
        // A renewal asked for here is a request made by hand.
        renewalRequest.Status = await new RequestProfileEnforcement(_dbContext,
            HttpContext.RequestServices.GetRequiredService<IProfileResolutionService>())
            .InitialStatusByHandAsync(renewalRequest.RequestProfileId, renewalRequest.CertProfileId);

        _dbContext.CertificateRequests.Add(renewalRequest);
        await _dbContext.SaveChangesAsync();

        return Ok(new { requestId = renewalRequest.Id, message = "Renewal request submitted" });
    }

    /// <summary>
    /// Revokes, permanently, an end-entity certificate the caller manages.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs a step-up token for <c>revoke-self-cert</c>, issued for the serial as written in the
    /// path, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c> without one),
    /// and manage access to the certificate. The reason must be <c>Unspecified</c>,
    /// <c>KeyCompromise</c>, <c>AffiliationChanged</c>, <c>Superseded</c>,
    /// <c>CessationOfOperation</c> or <c>PrivilegeWithdrawn</c>; any other is refused with 400,
    /// since CA-level reasons and holds are an administrator's decision.
    /// </para>
    /// <para>
    /// A certificate an administrator has put on hold can be revoked permanently here: the reason
    /// changes in place and the answer carries <c>previousReason</c> set to <c>CertificateHold</c>. 409
    /// with code <c>MCA-RES-009</c> when the certificate is already revoked permanently. 404 for
    /// an unknown serial, a CA certificate, the instance's own signing certificate, and a
    /// certificate the caller does not manage.
    /// </para>
    /// <para>
    /// The revocation takes effect only once the signer's journal has recorded it. When it cannot,
    /// nothing changes, the attempt is audited as unsuccessful, and the answer is 503 with code
    /// <c>MCA-SGN-001</c> and <c>Retry-After: 30</c>. Refused with 503 while the instance is in
    /// DR mode.
    /// </para>
    /// <para>
    /// Answers <c>{ serialNumber, status, reason, previousReason, revocationDate, crlNumber }</c>.
    /// The revocation is audited.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the certificate to revoke.</param>
    /// <param name="request">The reason, and when the key is believed to have been compromised.</param>
    /// <param name="mfaToken">The step-up token for <c>revoke-self-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
    /// <returns>The revocation's outcome.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{serial}/revoke")]
    [ProducesResponseType(typeof(UserCertificateRevokeAnswer), 200)]
    public async Task<IActionResult> RevokeOwnCertificate(string serial, [FromBody] UserCertRevokeRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.RevokeSelfCert, serial))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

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
/// The body of a self-service PKCS#12 export.
/// </summary>
public class UserCertExportRequest
{
    /// <summary>
    /// The password that protects the exported file. Must not be empty.
    /// </summary>
    public string Password { get; set; } = string.Empty;
}

/// <summary>
/// The body of a self-service revocation.
/// </summary>
public class UserCertRevokeRequest
{
    /// <summary>
    /// Why the certificate is revoked: <c>Unspecified</c> (the default), <c>KeyCompromise</c>,
    /// <c>AffiliationChanged</c>, <c>Superseded</c>, <c>CessationOfOperation</c> or
    /// <c>PrivilegeWithdrawn</c>. Any other reason is refused.
    /// </summary>
    public RevocationReason Reason { get; set; } = RevocationReason.Unspecified;

    /// <summary>
    /// Optional: when the key is believed to have been compromised (the invalidity date of
    /// RFC 5280, section 5.3.2). May be earlier than the revocation.
    /// </summary>
    public DateTime? InvalidityDate { get; set; }
}

/// <summary>A page of the end-entity certificates the caller may view.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Total">How many certificates the caller may view in all.</param>
/// <param name="Page">The page number, from 1.</param>
/// <param name="PageSize">Certificates per page.</param>
/// <param name="TotalPages">How many pages there are.</param>
/// <param name="Items">The certificates of this page.</param>
public sealed record UserCertificatePage(int Total, int Page, int PageSize, int TotalPages, IReadOnlyList<CertificateInfoModel> Items);

/// <summary>A renewal request submitted for a certificate.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="RequestId">The id of the new request.</param>
/// <param name="Message"/>
public sealed record UserCertificateRenewAnswer(Guid RequestId, string Message);

/// <summary>The outcome of revoking one's own certificate.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="SerialNumber"/>
/// <param name="Status">The certificate's status after the revocation.</param>
/// <param name="Reason">The revocation reason.</param>
/// <param name="PreviousReason"><c>CertificateHold</c> when the certificate was on hold; null otherwise.</param>
/// <param name="RevocationDate">When the revocation took effect.</param>
/// <param name="CrlNumber">The CRL signed for the change; null when none was.</param>
public sealed record UserCertificateRevokeAnswer(
    string SerialNumber,
    string Status,
    string? Reason,
    string? PreviousReason,
    DateTime RevocationDate,
    long? CrlNumber);

