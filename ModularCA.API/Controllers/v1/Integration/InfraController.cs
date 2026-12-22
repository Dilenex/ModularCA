using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Utils;
using Serilog;
using ModularCA.Core.Helpers;
using ModularCA.Shared.Errors;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Integration;

/// <summary>
/// Infrastructure-as-code integration endpoints for Terraform, Ansible, and similar tools.
/// Provides a predictable, idempotent REST API for certificate lifecycle management,
/// profile discovery, and CA enumeration. Authenticated via a static API key
/// in the X-API-Key header (configured in IntegrationApi.ApiKey).
/// AUTH-06: when <see cref="IntegrationApiConfig.SpaceId"/> is configured, all operations
/// are scoped to CAs belonging to that space, or with <c>instance</c> to the instance's CAs.
/// </summary>
[ApiController]
[Route("api/v1/integration/infra")]
[AllowAnonymous]
[ApiKeyAuth]
[NodeRole(ProcessRole.Enrollment)]
public class InfraController(
    ICsrService csrService,
    ICertificateIssuanceService issuanceService,
    ICertificateStore certStore,
    ICertificateRevocationService revocationService,
    ICertProfileService certProfileService,
    ISigningProfileService signingProfileService,
    RequestProfileService requestProfileService,
    ModularCADbContext db,
    SystemConfig config
) : ControllerBase
{
    private readonly ICsrService _csrService = csrService;
    private readonly ICertificateIssuanceService _issuanceService = issuanceService;
    private readonly ICertificateStore _certStore = certStore;
    private readonly ICertificateRevocationService _revocationService = revocationService;
    private readonly ICertProfileService _certProfileService = certProfileService;
    private readonly ISigningProfileService _signingProfileService = signingProfileService;
    private readonly RequestProfileService _requestProfileService = requestProfileService;
    private readonly ModularCADbContext _db = db;
    private readonly SystemConfig _config = config;

    // ───────────────────────── Certificate Lifecycle ─────────────────────────

    /// <summary>
    /// Not available in this release: meant to issue a certificate from a PEM-encoded CSR, it is refused with 500.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Not available in 0.5.0. A request that passes the checks below is refused with 500 and no
    /// certificate is issued: issue through ACME, EST, SCEP, CMP or the console instead. The other
    /// integration actions (read, renew, revoke) work. What follows describes the intended behavior.
    /// </para>
    /// <para>
    /// For infrastructure-as-code tools such as Terraform and Ansible. Authenticated by an
    /// integration API key in the <c>X-API-Key</c> header, not a session: 503 while the integration
    /// API is off or has no key, 401 for a missing or wrong key, 403 for a key scoped outside the
    /// integration's own scope. A key reaches the CAs of its scope: every CA, the instance's own
    /// CAs (<c>instance</c>), or one space's.
    /// </para>
    /// <para>
    /// The body takes <c>csr</c> (PEM PKCS#10), <c>certProfileId</c>, <c>signingProfileId</c>,
    /// and optionally <c>subjectOverrides</c> (subject attributes such as CN or O that replace the
    /// CSR's) and <c>sanOverrides</c> (a list of <c>type</c> and <c>value</c> that replaces the
    /// CSR's SANs). The certificate is recorded as a request with no requesting user.
    /// </para>
    /// <para>
    /// 400 when <c>csr</c>, <c>certProfileId</c> or <c>signingProfileId</c> is missing. For a key
    /// restricted to a scope, 403 when the signing profile's issuing CA is outside the scope or
    /// cannot be determined. 400 with <c>MCA-CFG-025</c> for a certificate profile the system keeps
    /// for its own certificates, before anything is recorded. 400 with a generic message when the
    /// CSR, the profiles, their validity limits or the issuing CA refuse the request (the cause goes
    /// to the server log), and 500 for any
    /// other failure. 502 when the certificate was issued but could not be read back: fetch it by
    /// serial rather than retry, which would issue a second one.
    /// </para>
    /// <para>
    /// Answers 200 with <c>id</c> (the serial, for Terraform state), <c>serialNumber</c>,
    /// <c>subjectDn</c>, <c>issuer</c>, <c>notBefore</c>, <c>notAfter</c>, <c>pem</c>,
    /// <c>chainPem</c> (the issuers up to the root, without the certificate), <c>revoked</c> and
    /// <c>subjectAlternativeNames</c>. Refused with 503 while the instance is in maintenance or DR
    /// mode.
    /// </para>
    /// </remarks>
    /// <param name="request">The certificate issuance request containing the CSR and profile IDs.</param>
    /// <returns>The issued certificate details including PEM, chain, and metadata.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("certificates")]
    [ProducesResponseType(typeof(InfraCertificateResponse), 200)]
    public async Task<IActionResult> IssueCertificate([FromBody] InfraIssueCertificateRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Csr))
            return BadRequest(new { error = "CSR is required." });

        if (request.CertProfileId == Guid.Empty)
            return BadRequest(new { error = "certProfileId is required." });

        if (request.SigningProfileId == Guid.Empty)
            return BadRequest(new { error = "signingProfileId is required." });

        // AUTH-06: verify the signing profile's CA belongs to the configured space
        var spaceCheck = await VerifySigningProfileSpaceAsync(request.SigningProfileId);
        if (spaceCheck != null)
            return spaceCheck;

        // A profile the system keeps for its own certificates is refused before the request row is written.
        if (await InfrastructureCertProfiles.RequestRefusalAsync(_db, request.CertProfileId, HttpContext.RequestAborted) is string serviceProfile)
            return BadRequest(new { error = serviceProfile, code = ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault });

        try
        {
            // Upload CSR with optional overrides. Use a zero GUID as the system user for API key auth.
            var csrIdString = await _csrService.UploadCsrAsync(
                request.Csr,
                request.CertProfileId,
                request.SigningProfileId,
                Guid.Empty,
                request.SubjectOverrides,
                request.SanOverrides);

            if (!Guid.TryParse(csrIdString, out var csrId))
                return StatusCode(502, new { error = "CSR was uploaded but the returned ID could not be parsed; try fetching by serial later." });

            // Auto-approve and issue
            var issuanceResult = await _issuanceService.IssueCertificateAsync(csrId, null, null);
            var certPem = issuanceResult.Pem;

            // Look up the issued certificate
            var certDer = CertificateUtil.ParseFromPem(certPem);
            var serial = CertificateUtil.FormatSerialNumber(certDer.SerialNumber);
            var certInfo = await _certStore.GetCertificateInfoAsync(serial);

            if (certInfo == null)
                return StatusCode(502, new { error = "Certificate was issued but the follow-up state read failed; fetch by serial later to retrieve it." });

            var chainPem = await BuildChainPemAsync(certInfo.CertificateId);

            return Ok(new InfraCertificateResponse
            {
                Id = certInfo.SerialNumber,
                SerialNumber = certInfo.SerialNumber,
                SubjectDn = certInfo.SubjectDN,
                Issuer = certInfo.Issuer,
                NotBefore = certInfo.NotBefore,
                NotAfter = certInfo.NotAfter,
                Pem = certInfo.Pem,
                ChainPem = chainPem,
                Revoked = certInfo.Revoked,
                SubjectAlternativeNames = certInfo.SubjectAlternativeNames
            });
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            Log.Error(ex, "Infrastructure certificate issuance failed (invalid operation)");
            return BadRequest(new { error = "Certificate issuance failed. Contact administrator if the problem persists." });
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Infrastructure certificate issuance failed");
            return StatusCode(500, new { error = "Certificate issuance failed. Contact administrator if the problem persists." });
        }
    }

    /// <summary>
    /// Returns a certificate by serial number, with its PEM and chain, for a Terraform state
    /// refresh.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Authenticated by an integration API key in the <c>X-API-Key</c> header (503 while the
    /// integration API is off or has no key, 401 for a missing or wrong key, 403 for a key scoped
    /// outside the integration's own scope).
    /// </para>
    /// <para>
    /// The answer has the fields the issue call returns, and <c>revocationReason</c> when the
    /// certificate is revoked. 404 for a certificate that does not exist, and with the same answer
    /// for one outside the key's scope: issued by a CA of another space, or one whose issuing CA
    /// cannot be determined.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <returns>The certificate details, or 404 if it is missing or outside the key's scope.</returns>
    [HttpGet("certificates/{serial}")]
    [ProducesResponseType(typeof(InfraCertificateResponse), 200)]
    public async Task<IActionResult> GetCertificate(string serial)
    {
        var certInfo = await _certStore.GetCertificateInfoAsync(serial);
        if (certInfo == null || !await CertificateInScopeBySerialAsync(serial))
            return NotFound(new { error = "Certificate not found." });

        var chainPem = await BuildChainPemAsync(certInfo.CertificateId);

        return Ok(new InfraCertificateResponse
        {
            Id = certInfo.SerialNumber,
            SerialNumber = certInfo.SerialNumber,
            SubjectDn = certInfo.SubjectDN,
            Issuer = certInfo.Issuer,
            NotBefore = certInfo.NotBefore,
            NotAfter = certInfo.NotAfter,
            Pem = certInfo.Pem,
            ChainPem = chainPem,
            Revoked = certInfo.Revoked,
            RevocationReason = certInfo.Revoked ? certInfo.RevocationReason : null,
            SubjectAlternativeNames = certInfo.SubjectAlternativeNames
        });
    }

    /// <summary>
    /// Revokes a certificate by serial number; repeating the call changes nothing.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Authenticated by an integration API key in the <c>X-API-Key</c> header (503 while the
    /// integration API is off or has no key, 401 for a missing or wrong key, 403 for a key scoped
    /// outside the integration's own scope).
    /// </para>
    /// <para>
    /// The optional body is <c>{ "reason": "..." }</c>: an RFC 5280 reason by name, in any case
    /// (<c>keyCompromise</c>, <c>superseded</c>, <c>cessationOfOperation</c>, ...), and
    /// <c>unspecified</c> when left out. A number, a comma list or any other name is 400 with
    /// <c>MCA-REQ-000</c>, listing the accepted names.
    /// </para>
    /// <para>
    /// A certificate already revoked for good answers 200 with its reason and changes nothing. A
    /// certificate on hold is revoked for good with the reason given, as an administrator's revoke
    /// does, and the answer carries <c>previousReason</c> set to <c>CertificateHold</c>; asking for
    /// <c>certificateHold</c> on a certificate already on hold answers 200 and changes nothing.
    /// The answer has <c>id</c>, <c>serialNumber</c>, <c>revoked</c>, <c>revocationReason</c> and
    /// <c>message</c>, and after a revocation <c>previousReason</c>.
    /// </para>
    /// <para>
    /// 404 for a certificate that does not exist, and with the same answer for one outside the
    /// key's scope or one that is gone by the time the revocation runs; the scope is checked before
    /// anything about the certificate's state is said. 403 with <c>MCA-RES-027</c> for a CA
    /// certificate, a CA's OCSP responder, timestamp or CMP signer certificate (current or
    /// replaced), or the console's own Web TLS certificate, revoked or not: those are revoked in
    /// the console, with a step-up and, where the space requires one, a ceremony. Nothing changes
    /// and the refusal is audited. 409 with <c>MCA-RES-009</c> when its
    /// revocation state changed under the request. 503 with <c>MCA-SGN-001</c> and a
    /// <c>Retry-After</c> when the signer's journal did not record the revocation: nothing changed,
    /// and the same request succeeds once the journal records again. 500 for any other failure.
    /// Refused with 503 while the instance is in DR mode.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the certificate to revoke.</param>
    /// <param name="request">Optional revocation reason.</param>
    /// <returns>Confirmation of revocation with the certificate's current state.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpDelete("certificates/{serial}")]
    public async Task<IActionResult> RevokeCertificate(string serial, [FromBody] InfraRevokeCertificateRequest? request)
    {
        var certInfo = await _certStore.GetCertificateInfoAsync(serial);
        if (certInfo == null || !await CertificateInScopeBySerialAsync(serial))
            return NotFound(new { error = "Certificate not found." });

        if (await CaOwnedKindAsync(certInfo.CertificateId) is { } caOwned)
            return await RefuseCaOwnedAsync(certInfo, caOwned, "revoke", request?.Reason);

        // Idempotent: a permanent revocation is final, so a repeat returns success. A hold is not
        // final: it falls through and is made permanent with the reason given.
        if (RevocationStatus.IsPermanentlyRevoked(certInfo.Revoked, certInfo.RevocationReason))
        {
            return Ok(new
            {
                id = certInfo.SerialNumber,
                serialNumber = certInfo.SerialNumber,
                revoked = true,
                revocationReason = certInfo.RevocationReason,
                message = "Certificate was already revoked."
            });
        }

        // The reason is taken by name only. Enum.TryParse also accepts a number, defined or not,
        // and a comma list whose values it ORs together, so "8", "99" or
        // "KeyCompromise,CACompromise" (= AffiliationChanged) used to be stored as given.
        if (!TryParseRevocationReason(request?.Reason, out var reasonEnum))
        {
            return BadRequest(new
            {
                error = $"Invalid revocation reason '{request!.Reason}'. Expected one of: {string.Join(", ", RevocationReasonNames)}.",
                code = ErrorCodes.RequestInvalid,
            });
        }

        var onHold = RevocationStatus.IsOnHold(certInfo.Revoked, certInfo.RevocationReason);
        if (onHold && reasonEnum == ModularCA.Shared.Enums.RevocationReason.CertificateHold)
        {
            return Ok(new
            {
                id = certInfo.SerialNumber,
                serialNumber = certInfo.SerialNumber,
                revoked = true,
                revocationReason = certInfo.RevocationReason,
                message = "Certificate is already on hold."
            });
        }

        try
        {
            // By ID: the certificate that was looked up and scope-checked above, not whichever row
            // the serial resolves to now.
            var result = await _revocationService.RevokeCertificateAsync(certInfo.CertificateId, null, reasonEnum);

            return Ok(new
            {
                id = certInfo.SerialNumber,
                serialNumber = certInfo.SerialNumber,
                revoked = true,
                revocationReason = reasonEnum.ToString(),
                previousReason = result.PreviousReason?.ToString(),
                message = result.PreviousReason == ModularCA.Shared.Enums.RevocationReason.CertificateHold
                    ? "Certificate on hold revoked permanently."
                    : "Certificate revoked."
            });
        }
        catch (CertificateRevocationStateException ex)
        {
            // The certificate's state changed between the read above and the revoke.
            return Conflict(new { error = ex.Message, code = ex.Code });
        }
        catch (ResourceNotFoundException)
        {
            // Gone between the lookup and the revoke. The same answer as a missing or out-of-scope
            // certificate, so nothing here tells them apart.
            return NotFound(new { error = "Certificate not found." });
        }
        catch (RevocationNotJournaledException ex)
        {
            // Nothing changed: the same request succeeds once the signer's journal records again.
            Log.Warning("Infrastructure certificate revocation of serial {Serial} refused: {Message}", serial, ex.Message);
            Response.Headers.RetryAfter = "30";
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { error = ex.Message, code = ex.Code, remediation = ex.Remediation, mayReappear = ex.MayReappear });
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Infrastructure certificate revocation failed for serial {Serial}", serial);
            return StatusCode(500, new { error = "Certificate revocation failed. Contact administrator if the problem persists." });
        }
    }

    /// <summary>
    /// Renews a certificate by serial number: issues a new one with the same subject, SANs and
    /// profiles, at once.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Authenticated by an integration API key in the <c>X-API-Key</c> header (503 while the
    /// integration API is off or has no key, 401 for a missing or wrong key, 403 for a key scoped
    /// outside the integration's own scope). The profiles are the certificate's own, or those of
    /// the request it was issued for.
    /// </para>
    /// <para>
    /// 404 for a certificate that does not exist, and with the same answer for one outside the
    /// key's scope; the scope is checked before anything about the certificate's state is said.
    /// 403 with <c>MCA-RES-027</c>, before anything else about the certificate is said, for a CA
    /// certificate, a CA's OCSP responder, timestamp or CMP signer certificate (current or
    /// replaced), or the console's own Web TLS certificate, revoked or not: a renewal revokes the
    /// certificate it replaces, and those are renewed or reissued in the console. Nothing changes
    /// and the refusal is audited. 400 for a revoked certificate (one on hold included) and when
    /// its profiles cannot be determined. 409 with <c>MCA-RES-008</c> for a retired certificate.
    /// 400 with <c>MCA-CFG-025</c> for a certificate under a
    /// profile the system keeps for its own certificates that the system did not issue. 502 when the
    /// new certificate was issued but could not be read back: fetch it by serial rather than retry,
    /// which would issue another. A refusal the renewal itself makes (the profile's validity
    /// limits, the issuing CA, the space) answers 400 (409 for a conflict) with a fixed
    /// <c>error</c> and its <c>code</c>. 500 for any other failure.
    /// </para>
    /// <para>
    /// Answers 200 with the new certificate, in the fields the issue call returns. Refused with 503
    /// while the instance is in maintenance or DR mode.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the certificate to renew.</param>
    /// <returns>The newly issued certificate details.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("certificates/{serial}/renew")]
    [ProducesResponseType(typeof(InfraCertificateResponse), 200)]
    public async Task<IActionResult> RenewCertificate(string serial)
    {
        var certInfo = await _certStore.GetCertificateInfoAsync(serial);
        if (certInfo == null)
            return NotFound(new { error = "Certificate not found." });

        // Look up the certificate entity to get profile IDs
        var certEntity = await _db.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);
        if (certEntity == null)
            return NotFound(new { error = "Certificate not found." });

        // Find the original CSR request to carry forward profile and key info
        var originalRequest = await _db.CertificateRequests
            .AsNoTracking()
            .FirstOrDefaultAsync(r => r.IssuedCertificateId == certEntity.CertificateId);

        var certProfileId = certEntity.CertProfileId ?? originalRequest?.CertProfileId;
        var signingProfileId = certEntity.SigningProfileId ?? originalRequest?.SigningProfileId;

        // AUTH-06, before anything about the certificate is told: its revoked or retired state,
        // or its profiles. A certificate outside the key's scope, including one whose space
        // cannot be established, is answered exactly as one that does not exist.
        if (!await RenewalSourceInScopeAsync(signingProfileId))
            return NotFound(new { error = "Certificate not found." });

        if (await CaOwnedKindAsync(certEntity.CertificateId) is { } caOwned)
            return await RefuseCaOwnedAsync(certInfo, caOwned, "renew", null);

        if (certInfo.Revoked)
            return BadRequest(new { error = "Cannot renew a revoked certificate." });

        if (certInfo.RetiredAt != null)
            return Conflict(new { error = CertificateIssuanceService.RetiredMessage, code = ModularCA.Shared.Errors.ErrorCodes.CertificateRetired });

        if (certProfileId == null || signingProfileId == null)
            return BadRequest(new { error = "Cannot determine certificate or signing profile for renewal." });

        // Nor is a certificate under a profile the system keeps for its own renewed here, unless the system issued it.
        if (originalRequest?.IsInfrastructureCert != true
            && await InfrastructureCertProfiles.RequestRefusalAsync(_db, certProfileId, HttpContext.RequestAborted) is string serviceProfile)
            return BadRequest(new { error = serviceProfile, code = ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault });

        try
        {
            // Reissue using the existing certificate
            var reissueResult = await _issuanceService.ReissueCertificateAsync(
                certEntity.CertificateId, null, null, null, null);
            var newCertPem = reissueResult.Pem;

            var newCertDer = CertificateUtil.ParseFromPem(newCertPem);
            var newSerial = CertificateUtil.FormatSerialNumber(newCertDer.SerialNumber);
            var newCertInfo = await _certStore.GetCertificateInfoAsync(newSerial);

            if (newCertInfo == null)
                return StatusCode(502, new { error = "Renewal succeeded but the follow-up state read failed; fetch by serial later to retrieve the new certificate." });

            var chainPem = await BuildChainPemAsync(newCertInfo.CertificateId);

            return Ok(new InfraCertificateResponse
            {
                Id = newCertInfo.SerialNumber,
                SerialNumber = newCertInfo.SerialNumber,
                SubjectDn = newCertInfo.SubjectDN,
                Issuer = newCertInfo.Issuer,
                NotBefore = newCertInfo.NotBefore,
                NotAfter = newCertInfo.NotAfter,
                Pem = newCertInfo.Pem,
                ChainPem = chainPem,
                Revoked = newCertInfo.Revoked,
                SubjectAlternativeNames = newCertInfo.SubjectAlternativeNames
            });
        }
        catch (RequestValidationException ex)
        {
            Log.Warning(ex, "Infrastructure certificate renewal refused for serial {Serial}", serial);
            return StatusCode(ex.Status, new { error = "Certificate renewal refused: the certificate's profiles or its issuing CA do not permit the renewal.", code = ex.Code });
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Infrastructure certificate renewal failed for serial {Serial}", serial);
            return StatusCode(500, new { error = "Certificate renewal failed. Contact administrator if the problem persists." });
        }
    }

    /// <summary>What kind of certificate the integration API leaves alone.</summary>
    private enum CaOwnedKind
    {
        /// <summary>A CA certificate.</summary>
        CaCertificate,
        /// <summary>A CA's OCSP responder, timestamp or CMP signer certificate, current or replaced.</summary>
        ServiceCertificate,
        /// <summary>The console's own TLS certificate, current or replaced.</summary>
        WebTls,
    }

    /// <summary>
    /// A certificate the integration API leaves alone.
    /// </summary>
    /// <param name="Kind">What it is.</param>
    /// <param name="Words">What it is, in a sentence: "a CA certificate", "a CA's OCSP responder certificate".</param>
    private sealed record CaOwnedCertificate(CaOwnedKind Kind, string Words);

    /// <summary>
    /// Whether certificate <paramref name="certificateId"/> is one this API key does not revoke or
    /// renew: a CA certificate (flagged as one, or the certificate of a CA row), a certificate a
    /// CA names as its OCSP responder, TSA or CMP signer under a key that still serves
    /// (<see cref="CaServiceCertificates.UseOfAsync"/>), one issued as such a service certificate
    /// (<see cref="CaServiceCertificates.IssuedAsServiceCertificatesAsync"/>), or one under the
    /// console's Web TLS profile (<see cref="SystemCertProfiles.WebTls"/>), named by the
    /// certificate or by the request it was issued for. Null for any other certificate, and for
    /// one that does not exist.
    /// </summary>
    /// <param name="certificateId">The certificate.</param>
    private async Task<CaOwnedCertificate?> CaOwnedKindAsync(Guid certificateId)
    {
        var ct = HttpContext?.RequestAborted ?? CancellationToken.None;
        var cert = await _db.Certificates.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == certificateId, ct);
        if (cert == null)
            return null;
        if (cert.IsCA || await _db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking().AnyAsync(c => c.CertificateId == certificateId, ct))
            return new CaOwnedCertificate(CaOwnedKind.CaCertificate, "a CA certificate");
        if (await CaServiceCertificates.UseOfAsync(_db, certificateId, ct) is { } use)
            return new CaOwnedCertificate(CaOwnedKind.ServiceCertificate, $"a CA's {CaServiceCertificates.RoleWords(use.Role)} certificate");
        if ((await CaServiceCertificates.IssuedAsServiceCertificatesAsync(_db, [cert], ct)).Contains(certificateId))
            return new CaOwnedCertificate(CaOwnedKind.ServiceCertificate, "a CA's service certificate (OCSP responder, timestamp or CMP signer)");
        var profileIds = await _db.CertificateRequests.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.IssuedCertificateId == certificateId && r.CertProfileId != null)
            .Select(r => r.CertProfileId!.Value)
            .ToListAsync(ct);
        if (cert.CertProfileId is Guid own)
            profileIds.Add(own);
        if (profileIds.Count > 0 && await _db.CertProfiles.IgnoreQueryFilters().AsNoTracking()
                .AnyAsync(p => profileIds.Contains(p.Id) && p.Name == SystemCertProfiles.WebTls, ct))
            return new CaOwnedCertificate(CaOwnedKind.WebTls, "the console's own Web TLS certificate");
        return null;
    }

    /// <summary>Longest revocation reason, as the request gave it, an audit row of a refusal keeps.</summary>
    private const int AuditedReasonMaxLength = 64;

    /// <summary>
    /// The 403 (<see cref="ErrorCodes.CaCertificateNotForIntegration"/>) for a revoke or renewal
    /// of a certificate <see cref="CaOwnedKindAsync"/> found, with a failed audit row naming the
    /// key and the CA that issued the certificate (<see cref="IssuerChainResolver.OwnerOf(ModularCADbContext, Guid)"/>,
    /// which knows a CA's earlier certificates; a root's own CA for a root). Nothing is changed.
    /// The audit row is best effort: a failure to write it does not turn the refusal into an error.
    /// </summary>
    /// <param name="certInfo">The certificate, already found inside the key's scope.</param>
    /// <param name="kind">What it is.</param>
    /// <param name="operation"><c>revoke</c> or <c>renew</c>.</param>
    /// <param name="reason">The revocation reason the request gave: kept by its name when it is one, else cut to <see cref="AuditedReasonMaxLength"/> characters.</param>
    private async Task<IActionResult> RefuseCaOwnedAsync(ModularCA.Shared.Models.CertificateInfoModel certInfo, CaOwnedCertificate kind, string operation, string? reason)
    {
        var error = $"This certificate is {kind.Words}, which the integration API does not {operation}; nothing was changed.";
        var remediation = kind.Kind switch
        {
            CaOwnedKind.CaCertificate => $"CA certificates are {(operation == "revoke" ? "revoked" : "renewed")} in the console, on the CA's page, by an administrator with a step-up and, where the space requires one, a ceremony.",
            CaOwnedKind.ServiceCertificate => $"A CA's service certificates are {(operation == "revoke" ? "revoked or replaced" : "reissued")} in the console: Authorities, the CA, Services tab.",
            _ => "The console's TLS certificate is renewed or replaced in the console, under Web TLS.",
        };
        Log.Warning("Integration API key {Actor} refused: {Operation} of {Kind} {Serial}",
            Caller.Actor(ApiKeyIntegrations.Infrastructure), operation, kind.Words, certInfo.SerialNumber);
        try
        {
            if (HttpContext?.RequestServices.GetService(typeof(ModularCA.Shared.Interfaces.IAuditService)) is ModularCA.Shared.Interfaces.IAuditService audit)
            {
                var issuer = await IssuingCaOfAsync(certInfo.CertificateId);
                await audit.LogAsync(
                    operation == "revoke" ? ModularCA.Shared.Enums.AuditActionType.CertificateRevoked : ModularCA.Shared.Enums.AuditActionType.CertificateReissued,
                    null, Caller.Actor(ApiKeyIntegrations.Infrastructure),
                    "Certificate", certInfo.CertificateId.ToString(),
                    new { certInfo.SerialNumber, Operation = operation, Refused = kind.Words, Reason = AuditedReason(reason), Via = "integration API" },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: error,
                    certificateAuthorityId: issuer?.CaId,
                    spaceId: issuer?.SpaceId);
            }
            else
            {
                Log.Error("No audit service to record the refused integration {Operation} of {Serial}", operation, certInfo.SerialNumber);
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not audit the refused integration {Operation} of {Serial}", operation, certInfo.SerialNumber);
        }
        return new ObjectResult(new { error, code = ErrorCodes.CaCertificateNotForIntegration, remediation }) { StatusCode = StatusCodes.Status403Forbidden };
    }

    /// <summary>
    /// The CA that issued certificate <paramref name="certificateId"/>, with its space: the owner
    /// of its issuer link (any certificate of the CA, earlier generations included), else of its
    /// signing profile's issuer, else, for a CA certificate with neither, of the certificate
    /// itself. Null when none resolves.
    /// </summary>
    /// <param name="certificateId">The certificate.</param>
    private async Task<IssuerChainResolver.CaOwner?> IssuingCaOfAsync(Guid certificateId)
    {
        var cert = await _db.Certificates.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.CertificateId == certificateId)
            .Select(c => new { c.IssuerCertificateId, c.SigningProfileId, c.IsCA })
            .FirstOrDefaultAsync();
        if (cert == null)
            return null;
        var issuerId = cert.IssuerCertificateId;
        if (issuerId == null && cert.SigningProfileId is Guid profileId)
            issuerId = await _db.SigningProfiles.AsNoTracking().Where(p => p.Id == profileId).Select(p => p.IssuerId).FirstOrDefaultAsync();
        return (issuerId is Guid issuer ? IssuerChainResolver.OwnerOf(_db, issuer) : null)
            ?? (cert.IsCA ? IssuerChainResolver.OwnerOf(_db, certificateId) : null);
    }

    /// <summary>
    /// The revocation reason as an audit row keeps it: its name when it parses as one
    /// (<see cref="TryParseRevocationReason"/>), null when none was given, otherwise the text as
    /// given, without control characters and cut to <see cref="AuditedReasonMaxLength"/> characters.
    /// </summary>
    /// <param name="reason">The reason the request gave.</param>
    internal static string? AuditedReason(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
            return null;
        if (TryParseRevocationReason(reason, out var parsed))
            return parsed.ToString();
        var clean = new string(reason.Where(c => !char.IsControl(c)).Take(AuditedReasonMaxLength).ToArray());
        return $"(not a reason name) {clean}";
    }

    /// <summary>
    /// The RFC 5280 §5.3.1 names of the reasons <see cref="RevokeCertificate"/> accepts, in code
    /// order, as the refusal lists them.
    /// </summary>
    private static readonly string[] RevocationReasonNames =
    [
        "unspecified", "keyCompromise", "cACompromise", "affiliationChanged", "superseded",
        "cessationOfOperation", "certificateHold", "privilegeWithdrawn", "aACompromise",
    ];

    /// <summary>
    /// Parses a revocation reason given by name: one of the defined
    /// <see cref="ModularCA.Shared.Enums.RevocationReason"/> names, compared without regard to case,
    /// so the RFC 5280 spelling (<c>keyCompromise</c>, <c>cACompromise</c>) and the enum's both
    /// match. Null, empty or blank is <see cref="ModularCA.Shared.Enums.RevocationReason.Unspecified"/>.
    /// A number, a comma list or any other name is refused, where <c>Enum.TryParse</c> would accept
    /// it.
    /// </summary>
    /// <param name="value">The reason as the client sent it.</param>
    /// <param name="reason">The parsed reason; <see cref="ModularCA.Shared.Enums.RevocationReason.Unspecified"/> when refused.</param>
    /// <returns>Whether <paramref name="value"/> names a defined reason or is empty.</returns>
    internal static bool TryParseRevocationReason(string? value, out ModularCA.Shared.Enums.RevocationReason reason)
    {
        reason = ModularCA.Shared.Enums.RevocationReason.Unspecified;
        if (string.IsNullOrWhiteSpace(value))
            return true;
        var name = Enum.GetNames<ModularCA.Shared.Enums.RevocationReason>()
            .FirstOrDefault(n => string.Equals(n, value.Trim(), StringComparison.OrdinalIgnoreCase));
        if (name == null)
            return false;
        reason = Enum.Parse<ModularCA.Shared.Enums.RevocationReason>(name);
        return true;
    }

    // ───────────────────────── Profile Read Endpoints��────────────────────────

    /// <summary>
    /// Lists the certificate profiles the API key may issue under, for Terraform data sources.
    /// </summary>
    /// <remarks>
    /// Authenticated by an integration API key in the <c>X-API-Key</c> header (503 while the
    /// integration API is off or has no key, 401 for a missing or wrong key, 403 for a key scoped
    /// outside the integration's own scope). A key that reaches every CA sees every profile. A key
    /// restricted to a space or to the instance sees the profiles bound to a CA of its scope and
    /// those bound to no CA, which are instance-wide; a key whose configured scope is neither a
    /// space id nor <c>instance</c> sees none. Each profile has the fields of the console's
    /// certificate profile list; <c>inUse</c> is always false here.
    /// </remarks>
    /// <returns>The certificate profiles inside the key's scope.</returns>
    [HttpGet("cert-profiles")]
    [ProducesResponseType(typeof(List<ModularCA.Shared.Models.CertProfiles.CertProfileDto>), 200)]
    public async Task<IActionResult> ListCertProfiles()
    {
        var profiles = await _certProfileService.GetAllAsync(Caller.Scope.Allows);
        var inScope = await ProfileCaInScopeAsync();
        return Ok(profiles.Where(p => inScope.ByCaId(p.CertificateAuthorityId, unbound: true)).ToList());
    }

    /// <summary>
    /// Lists the signing profiles the API key may issue under, for Terraform data sources.
    /// </summary>
    /// <remarks>
    /// Authenticated by an integration API key in the <c>X-API-Key</c> header (503 while the
    /// integration API is off or has no key, 401 for a missing or wrong key, 403 for a key scoped
    /// outside the integration's own scope). A key that reaches every CA sees every profile. A key
    /// restricted to a space or to the instance sees the profiles whose issuing CA is in its scope,
    /// and not one with no issuing CA, which it could not issue under. Each profile has the fields of
    /// the console's signing profile list; <c>inUse</c> is always false here.
    /// </remarks>
    /// <returns>The signing profiles inside the key's scope.</returns>
    [HttpGet("signing-profiles")]
    [ProducesResponseType(typeof(List<ModularCA.Shared.Models.SigningProfiles.SigningProfileDto>), 200)]
    public async Task<IActionResult> ListSigningProfiles()
    {
        var profiles = await _signingProfileService.GetAllAsync();
        var inScope = await ProfileCaInScopeAsync();
        return Ok(profiles.Where(p => inScope.ByCertificateId(p.IssuerId)).ToList());
    }

    /// <summary>
    /// Lists the request profiles inside the key's space scope. Used by Terraform data sources to
    /// discover available request profiles and their enrollment constraints. A profile bound to no
    /// CA is listed to every key whose scope is valid; one bound to a CA only when that CA is inside
    /// the scope.
    /// </summary>
    /// <returns>The request profiles inside the key's scope.</returns>
    [HttpGet("request-profiles")]
    [ProducesResponseType(typeof(List<ModularCA.Shared.Models.RequestProfiles.RequestProfileDto>), 200)]
    public async Task<IActionResult> ListRequestProfiles()
    {
        var profiles = await _requestProfileService.GetAllAsync();
        var inScope = await ProfileCaInScopeAsync();
        return Ok(profiles.Where(p => inScope.ByCaId(p.CertificateAuthorityId, unbound: true)).ToList());
    }

    // ──���────────────────────── CA Read Endpoints ────��────────────────────

    /// <summary>
    /// Lists the Certificate Authorities inside the key's space scope that issue: a CA that is
    /// disabled, in a disabled space or beneath a disabled CA is left out. Returns CA metadata
    /// including certificate serial number and subject DN for Terraform data source lookups.
    /// </summary>
    /// <remarks>
    /// Each CA has <c>id</c>, its label (its GUID as text when it has no label), the key the
    /// lookup by label takes; <c>caId</c>, its GUID; and <c>name</c>, <c>label</c>, <c>type</c>,
    /// <c>isRoot</c>, <c>isDefault</c>, <c>certificateSerial</c>, <c>subjectDn</c> and
    /// <c>notAfter</c>.
    /// </remarks>
    /// <returns>A list of the issuing CAs with their basic metadata.</returns>
    [HttpGet("authorities")]
    [ProducesResponseType(typeof(List<InfraAuthorityItem>), 200)]
    public async Task<IActionResult> ListAuthorities()
    {
        var service = await CaServiceMap.LoadAsync(_db, HttpContext?.RequestAborted ?? CancellationToken.None);
        var cas = (await InScope(_db.CertificateAuthorities
            .Include(ca => ca.Certificate)
            .AsNoTracking()
            .Where(ca => ca.IsEnabled))
            .ToListAsync())
            .Where(ca => !service.OutOfService(ca.Id))
            .ToList();

        var result = cas.Select(ca => new
        {
            id = ca.Label ?? ca.Id.ToString(),
            CaId = ca.Id,
            ca.Name,
            ca.Label,
            ca.Type,
            IsRoot = ca.Type == "Root",
            ca.IsDefault,
            certificateSerial = ca.Certificate?.SerialNumber,
            subjectDn = ca.Certificate?.SubjectDN,
            notAfter = ca.Certificate?.NotAfter
        });

        return Ok(result);
    }

    /// <summary>
    /// Retrieves a Certificate Authority by its label, inside the key's space scope. Returns CA
    /// metadata and the CA certificate PEM for trust anchor configuration in Terraform. A CA out
    /// of service (disabled, in a disabled space or beneath a disabled CA) is returned too, since
    /// its certificate still anchors what it issued, with <c>issuing</c> false.
    /// </summary>
    /// <param name="label">The unique label of the Certificate Authority.</param>
    /// <remarks>
    /// The object has <c>id</c> (the label), <c>caId</c> (the CA's GUID), <c>name</c>,
    /// <c>label</c>, <c>type</c>, <c>isRoot</c>, <c>isDefault</c>, <c>issuing</c>,
    /// <c>certificateSerial</c>, <c>subjectDn</c>, <c>notBefore</c>, <c>notAfter</c> and
    /// <c>pem</c>.
    /// </remarks>
    /// <returns>The CA details including certificate PEM, or 404 if not found.</returns>
    [HttpGet("authorities/{label}")]
    [ProducesResponseType(typeof(InfraAuthorityDetail), 200)]
    public async Task<IActionResult> GetAuthorityByLabel(string label)
    {
        var ca = await InScope(_db.CertificateAuthorities
            .Include(ca => ca.Certificate)
            .AsNoTracking())
            .FirstOrDefaultAsync(ca => ca.Label == label);

        if (ca == null)
            return NotFound(new { error = $"CA with label '{label}' not found." });

        return Ok(new
        {
            id = ca.Label ?? ca.Id.ToString(),
            CaId = ca.Id,
            ca.Name,
            ca.Label,
            ca.Type,
            IsRoot = ca.Type == "Root",
            ca.IsDefault,
            Issuing = !await CaServiceRule.OutOfServiceAsync(_db, ca, HttpContext?.RequestAborted ?? CancellationToken.None),
            certificateSerial = ca.Certificate?.SerialNumber,
            subjectDn = ca.Certificate?.SubjectDN,
            notBefore = ca.Certificate?.NotBefore,
            notAfter = ca.Certificate?.NotAfter,
            pem = ca.Certificate?.Pem
        });
    }

    // ���──────────────────────── Helpers ─────────────────────────

    /// <summary>
    /// The key this request was admitted with, and the CAs it reaches: a named key's own scope
    /// within the integration's, or the integration's (<see cref="IntegrationApiConfig.SpaceScope"/>).
    /// </summary>
    private ModularCA.Core.Services.IntegrationCaller Caller =>
        ModularCA.API.Filters.IntegrationKeyGate.CallerOf(HttpContext, _config.IntegrationApi.SpaceScope());

    /// <summary>
    /// AUTH-06: the CAs inside the key's space scope: every CA when it is unset, the instance's
    /// with <c>instance</c>, one space's with a space id, and none for any other value.
    /// </summary>
    private IQueryable<ModularCA.Shared.Entities.CertificateAuthorityEntity> InScope(IQueryable<ModularCA.Shared.Entities.CertificateAuthorityEntity> cas)
    {
        var scope = Caller.Scope;
        var everything = scope.Kind == IntegrationScopeKind.Everything;
        var instanceOnly = scope.Kind == IntegrationScopeKind.Instance;
        var spaceId = scope.Kind == IntegrationScopeKind.Space ? scope.SpaceId : null;
        return cas.Where(ca => everything || (instanceOnly && ca.SpaceId == null) || (spaceId != null && ca.SpaceId == spaceId));
    }

    /// <summary>
    /// Which profiles a listing may return to this key, by the CA each is bound to. A key that
    /// reaches everything sees every profile. A restricted key sees a profile bound to a CA inside
    /// its scope (<see cref="InScope"/>), and a certificate or request profile bound to no CA; a
    /// scope that is neither a space nor <c>instance</c> sees none.
    /// </summary>
    /// <param name="Scope">The key's scope.</param>
    /// <param name="CaIds">The ids of the CAs inside a restricted scope.</param>
    /// <param name="CaCertificateIds">The certificate ids of the CAs inside a restricted scope.</param>
    private sealed record ProfileCaInScope(IntegrationSpaceScope Scope, HashSet<Guid> CaIds, HashSet<Guid> CaCertificateIds)
    {
        /// <summary>Whether a profile bound to CA <paramref name="caId"/> (null for none) is listed; <paramref name="unbound"/> says whether one bound to none is.</summary>
        public bool ByCaId(Guid? caId, bool unbound) =>
            !Scope.IsRestricted || (Scope.Kind != IntegrationScopeKind.Invalid && (caId is Guid id ? CaIds.Contains(id) : unbound));

        /// <summary>Whether a profile issuing from CA certificate <paramref name="issuerId"/> is listed; a restricted key does not see one with no issuer.</summary>
        public bool ByCertificateId(Guid? issuerId) =>
            !Scope.IsRestricted || (issuerId is Guid id && CaCertificateIds.Contains(id));
    }

    /// <summary>
    /// The CAs inside this key's scope, for filtering the profile listings; see
    /// <see cref="ProfileCaInScope"/>. Reads nothing when the key reaches everything.
    /// </summary>
    private async Task<ProfileCaInScope> ProfileCaInScopeAsync()
    {
        var scope = Caller.Scope;
        if (!scope.IsRestricted)
            return new ProfileCaInScope(scope, [], []);
        var cas = await InScope(_db.CertificateAuthorities.AsNoTracking())
            .Select(ca => new { ca.Id, ca.CertificateId })
            .ToListAsync();
        return new ProfileCaInScope(scope,
            cas.Select(ca => ca.Id).ToHashSet(),
            cas.Where(ca => ca.CertificateId != null).Select(ca => ca.CertificateId!.Value).ToHashSet());
    }

    /// <summary>
    /// AUTH-06 for <see cref="RenewCertificate"/>: whether the certificate being renewed, issued
    /// under <paramref name="signingProfileId"/>, is inside the key's space scope. An unrestricted
    /// key reaches everything; for a restricted key, a certificate with no signing profile, or one
    /// whose issuing CA cannot be resolved, is outside the scope, as
    /// <see cref="VerifySigningProfileSpaceAsync"/> decides.
    /// </summary>
    /// <param name="signingProfileId">The certificate's signing profile, or its original request's; null when neither has one.</param>
    private async Task<bool> RenewalSourceInScopeAsync(Guid? signingProfileId)
    {
        if (!Caller.Scope.IsRestricted)
            return true;
        return signingProfileId != null && await VerifySigningProfileSpaceAsync(signingProfileId.Value) == null;
    }

    /// <summary>
    /// AUTH-06: verifies that the signing profile's issuing CA is inside the configured space
    /// scope (<see cref="IntegrationApiConfig.SpaceScope"/>). Returns null if the check passes (or
    /// no space restriction is configured), or an <see cref="IActionResult"/> to short-circuit the
    /// action if it does not.
    /// </summary>
    private async Task<IActionResult?> VerifySigningProfileSpaceAsync(Guid signingProfileId)
    {
        var scope = Caller.Scope;
        if (!scope.IsRestricted)
            return null;

        var signingProfile = await _db.SigningProfiles
            .AsNoTracking()
            .FirstOrDefaultAsync(sp => sp.Id == signingProfileId);

        if (signingProfile?.IssuerId == null)
            return SpaceFenceDenied("the target's issuing CA could not be determined.");

        var ca = await _db.CertificateAuthorities
            .AsNoTracking()
            .FirstOrDefaultAsync(ca => ca.CertificateId == signingProfile.IssuerId);

        if (ca == null)
            return SpaceFenceDenied("the target's issuing CA could not be determined.");

        if (!scope.Allows(ca.SpaceId))
        {
            Log.Warning("AUTH-06: integration API space isolation violation — API key scoped to {ConfiguredSpace} attempted to use CA {CaId} belonging to space {CaSpace}",
                scope.ToString(), ca.Id, ca.SpaceId?.ToString() ?? "instance");
            return new ObjectResult(new { error = "Access denied: the target CA does not belong to the configured space." })
            {
                StatusCode = 403
            };
        }

        return null;
    }

    /// <summary>
    /// The space fence's DENY result. Used wherever the fence cannot positively establish that
    /// the target belongs to the configured space.
    /// </summary>
    /// <remarks>
    /// Every "cannot determine" path in this fence used to `return null`, which is the ALLOW
    /// sentinel — so a certificate the lookup could not resolve, or one with no SigningProfileId,
    /// sailed through. MtlsController persists mTLS login certificates without a
    /// SigningProfileId at all, so a key scoped to space A could read another space's admin
    /// mTLS certificate and revoke it. An unestablished space is not a matching space.
    /// </remarks>
    private static IActionResult SpaceFenceDenied(string reason) =>
        new ObjectResult(new { error = $"Access denied: {reason}" }) { StatusCode = 403 };

    /// <summary>
    /// AUTH-06 for the certificate read and revoke: whether the certificate with
    /// <paramref name="serial"/> was issued by a CA inside the key's space scope. An unrestricted
    /// key reaches everything. For a restricted key, a certificate the lookup cannot resolve, one
    /// with no signing profile, or one whose issuing CA cannot be established is outside the
    /// scope, as <see cref="VerifySigningProfileSpaceAsync"/> decides.
    /// </summary>
    /// <remarks>
    /// The callers answer false with the same 404 as a certificate that does not exist. A 403
    /// for a certificate outside the scope, against 404 for one that is missing, told a key scoped
    /// to one space which serials exist in every other.
    /// </remarks>
    /// <param name="serial">The certificate's serial number.</param>
    private async Task<bool> CertificateInScopeBySerialAsync(string serial)
    {
        if (!Caller.Scope.IsRestricted)
            return true;

        var certEntity = await _db.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);

        // Walk from the cert's signing profile to the issuing CA. A certificate the lookup cannot
        // resolve, or one with no signing profile, has no establishable space.
        var signingProfileId = certEntity?.SigningProfileId;
        return signingProfileId != null && await VerifySigningProfileSpaceAsync(signingProfileId.Value) == null;
    }

    /// <summary>
    /// Builds the PEM chain of certificate <paramref name="certificateId"/>: its issuers, nearest
    /// first, up to and including the root, without the certificate itself. The issuers are the
    /// certificate's own, followed through <see cref="IssuerChainResolver.ResolveIssuerCertificatesAsync"/>,
    /// never a CA certificate found by issuer DN, which another CA can share. Empty when no issuer
    /// can be resolved.
    /// </summary>
    private async Task<string> BuildChainPemAsync(Guid certificateId)
    {
        try
        {
            var cert = await _db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == certificateId);
            if (cert == null)
                return string.Empty;

            var chain = await IssuerChainResolver.ResolveIssuerCertificatesAsync(_db, cert);
            if (chain.Count == 0)
                return string.Empty;

            // The resolver stops below a root that is not the direct issuer; this response has
            // always carried the root too.
            var seen = chain.Select(c => c.CertificateId).Append(cert.CertificateId).ToHashSet();
            foreach (var root in await IssuerChainResolver.ResolveIssuerCertificatesAsync(_db, chain[^1]))
                if (seen.Add(root.CertificateId))
                    chain.Add(root);

            return string.Join("\n", chain.Select(c => c.Pem.Trim())) + "\n";
        }
        catch
        {
            return string.Empty;
        }
    }
}

// ──��────────────────────── Request / Response Models ─────────────────────────

/// <summary>
/// Request body for issuing a certificate from a PEM-encoded CSR via the infrastructure API.
/// </summary>
public class InfraIssueCertificateRequest
{
    /// <summary>PEM-encoded PKCS#10 certificate signing request.</summary>
    public string Csr { get; set; } = string.Empty;

    /// <summary>ID of the certificate profile that defines extensions, key usage, and validity constraints.</summary>
    public Guid CertProfileId { get; set; }

    /// <summary>ID of the signing profile that determines the issuing CA and signature algorithm.</summary>
    public Guid SigningProfileId { get; set; }

    /// <summary>
    /// Optional subject DN component overrides. Keys are RDN types (CN, O, OU, L, ST, C).
    /// When provided, these replace the corresponding values from the CSR subject.
    /// </summary>
    public Dictionary<string, string>? SubjectOverrides { get; set; }

    /// <summary>
    /// Optional SAN overrides. When provided, these replace the SANs embedded in the CSR.
    /// Each entry specifies a type (DNS, IP, Email, URI) and value.
    /// </summary>
    public List<SanOverride>? SanOverrides { get; set; }
}

/// <summary>
/// Request body for revoking a certificate via the infrastructure API.
/// </summary>
public class InfraRevokeCertificateRequest
{
    /// <summary>
    /// Revocation reason per RFC 5280, by name and in any case (e.g., "keyCompromise",
    /// "cessationOfOperation", "unspecified"). Defaults to "unspecified" when omitted. A numeric
    /// code, a comma list or an undefined name is refused with 400.
    /// </summary>
    public string? Reason { get; set; }
}

/// <summary>
/// Terraform-compatible certificate response with an id field for state tracking.
/// All fields use consistent naming for HCL attribute mapping.
/// </summary>
public class InfraCertificateResponse
{
    /// <summary>Unique identifier for Terraform state tracking. Set to the certificate serial number.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Certificate serial number in colon-delimited hex format.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Full subject distinguished name (e.g., "CN=example.com, O=Acme Corp").</summary>
    public string SubjectDn { get; set; } = string.Empty;

    /// <summary>Issuer distinguished name.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Certificate validity start time (UTC).</summary>
    public DateTime NotBefore { get; set; }

    /// <summary>Certificate validity end time (UTC).</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>PEM-encoded leaf certificate.</summary>
    public string Pem { get; set; } = string.Empty;

    /// <summary>PEM-encoded issuer certificate chain (does not include the leaf).</summary>
    public string ChainPem { get; set; } = string.Empty;

    /// <summary>Whether the certificate has been revoked.</summary>
    public bool Revoked { get; set; }

    /// <summary>Revocation reason if the certificate is revoked, null otherwise.</summary>
    public string? RevocationReason { get; set; }

    /// <summary>Subject alternative names on the certificate.</summary>
    public List<string> SubjectAlternativeNames { get; set; } = new();
}

/// <summary>One issuing CA of <c>GET /api/v1/integration/infra/authorities</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The CA's label, or its GUID as text when it has no label: the key the lookup by label takes.</param>
/// <param name="CaId">The CA's GUID.</param>
/// <param name="Name">The CA's name.</param>
/// <param name="Label">The CA's label, or null.</param>
/// <param name="Type"><c>Root</c> or <c>Intermediate</c>.</param>
/// <param name="IsRoot">True for a root CA.</param>
/// <param name="IsDefault">True for the instance's default CA.</param>
/// <param name="CertificateSerial">The CA certificate's serial number.</param>
/// <param name="SubjectDn">The CA certificate's subject.</param>
/// <param name="NotAfter">When the CA certificate expires.</param>
public sealed record InfraAuthorityItem(
    string Id,
    Guid CaId,
    string Name,
    string? Label,
    string Type,
    bool IsRoot,
    bool IsDefault,
    string? CertificateSerial,
    string? SubjectDn,
    DateTime? NotAfter);

/// <summary>One CA of <c>GET /api/v1/integration/infra/authorities/{label}</c>, with its certificate.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The CA's label.</param>
/// <param name="CaId">The CA's GUID.</param>
/// <param name="Name">The CA's name.</param>
/// <param name="Label">The CA's label.</param>
/// <param name="Type"><c>Root</c> or <c>Intermediate</c>.</param>
/// <param name="IsRoot">True for a root CA.</param>
/// <param name="IsDefault">True for the instance's default CA.</param>
/// <param name="Issuing">False when the CA is out of service: disabled, in a disabled space or beneath a disabled CA.</param>
/// <param name="CertificateSerial">The CA certificate's serial number.</param>
/// <param name="SubjectDn">The CA certificate's subject.</param>
/// <param name="NotBefore">When the CA certificate became valid.</param>
/// <param name="NotAfter">When the CA certificate expires.</param>
/// <param name="Pem">The CA certificate, PEM.</param>
public sealed record InfraAuthorityDetail(
    string Id,
    Guid CaId,
    string Name,
    string? Label,
    string Type,
    bool IsRoot,
    bool IsDefault,
    bool Issuing,
    string? CertificateSerial,
    string? SubjectDn,
    DateTime? NotBefore,
    DateTime? NotAfter,
    string? Pem);
