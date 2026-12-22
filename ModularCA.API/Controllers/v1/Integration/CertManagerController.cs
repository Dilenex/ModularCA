using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using System.Text.Json;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Integration;

/// <summary>
/// Integration endpoints for Kubernetes cert-manager external issuer.
/// Authenticates via <c>X-API-Key</c> header (no JWT/MFA) to support
/// machine-to-machine certificate signing workflows.
/// </summary>
[ApiController]
[Route("api/v1/integration/cert-manager")]
[AllowAnonymous]
[ServiceFilter(typeof(CertManagerApiKeyFilter))]
[NodeRole(ProcessRole.Enrollment)]
public class CertManagerController : ControllerBase
{
    private readonly ModularCADbContext _db;
    private readonly ICertificateIssuanceService _issuanceService;
    private readonly SystemConfig _config;
    private readonly IAuditService _audit;
    private readonly ILogger<CertManagerController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="CertManagerController"/>.
    /// </summary>
    /// <param name="db">Database context for CSR and certificate operations.</param>
    /// <param name="issuanceService">Service for issuing certificates from CSRs.</param>
    /// <param name="config">System configuration containing cert-manager settings.</param>
    /// <param name="audit">Audit logging service.</param>
    /// <param name="logger">Logger instance.</param>
    public CertManagerController(
        ModularCADbContext db,
        ICertificateIssuanceService issuanceService,
        SystemConfig config,
        IAuditService audit,
        ILogger<CertManagerController> logger)
    {
        _db = db;
        _issuanceService = issuanceService;
        _config = config;
        _audit = audit;
        _logger = logger;
    }

    /// <summary>
    /// Signs a CSR for the Kubernetes cert-manager external issuer and returns the certificate
    /// and its CA chain.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The call cert-manager's external issuer makes for each <c>CertificateRequest</c> it is handed.
    /// Authenticated by a cert-manager integration API key in the <c>X-API-Key</c> header, not a
    /// session: 503 while the integration is off or has no key, 401 for a missing or wrong key,
    /// 403 for a key scoped outside the integration's own scope. The certificate is issued at once,
    /// with no approval step, from the integration's configured signing profile.
    /// </para>
    /// <para>
    /// The body takes <c>csr</c> (a PEM PKCS#10 request, base64-encoded as cert-manager sends it,
    /// or as plain PEM), and optionally <c>profileId</c> (the certificate profile; the integration's
    /// configured default without it), <c>duration</c> (a Go duration such as <c>8760h</c> or an
    /// ISO 8601 one such as <c>P365D</c>), and <c>namespace</c> and <c>name</c> of the Kubernetes
    /// Certificate resource, which the audit log records. Without a duration the certificate gets
    /// the profile's default validity; for a profile with none, its own maximum validity (a year
    /// when it sets none itself), held within the maximum it inherits.
    /// </para>
    /// <para>
    /// 400 for a missing or unreadable CSR, for a CSR whose key cannot sign (ML-KEM), for an
    /// unreadable duration, when no certificate or signing profile is given or configured, and for
    /// a profile that does not exist. 400 with <c>MCA-CFG-025</c> for a certificate profile the
    /// system keeps for its own certificates, before anything is recorded. 400 with
    /// <c>MCA-CFG-022</c>, audited and before anything is recorded, for a certificate profile that
    /// a request profile requiring approval designates (as its default or among those it allows). For a key restricted to a
    /// space or to the instance, 403 when the signing profile's issuing CA is outside its scope or
    /// cannot be determined. 400 with the <c>MCA-POL</c> code of the refusal when the CA issues
    /// only post-quantum certificates (PQC Only) and the CSR's key or the CA's chain is not
    /// post-quantum. 400 with <c>MCA-ISS-006</c> or <c>MCA-ISS-007</c> for a duration longer than
    /// the certificate profile's maximum or shorter than its minimum, <c>MCA-ISS-005</c> for one
    /// past the space's validity ceiling, and <c>MCA-CFG-008</c> when the issuing CA ends too soon
    /// for the profile's minimum. 500 for any other issuance failure.
    /// </para>
    /// <para>
    /// Answers 200 with <c>certificate</c>, the issued certificate, and <c>ca</c>, the issuing CA's
    /// certificate followed by its issuers, both base64-encoded PEM. An issuance, or an issuance
    /// that failed, is written to the audit log. Refused with 503 while the instance is in maintenance or DR mode.
    /// </para>
    /// </remarks>
    /// <param name="request">The signing request containing the CSR and metadata.</param>
    /// <returns>The signed certificate and CA certificate in base64 PEM format.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("sign")]
    [ProducesResponseType(typeof(CertManagerSignResponse), 200)]
    public async Task<IActionResult> Sign([FromBody] CertManagerSignRequest request)
    {
        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

        if (string.IsNullOrWhiteSpace(request.Csr))
            return BadRequest(new { error = "CSR is required" });

        // Decode the CSR from base64 — cert-manager sends the PEM as base64
        string csrPem;
        try
        {
            var csrBytes = Convert.FromBase64String(request.Csr);
            csrPem = System.Text.Encoding.UTF8.GetString(csrBytes);

            // If the decoded result is not PEM, treat the original input as raw PEM
            if (!csrPem.Contains("BEGIN CERTIFICATE REQUEST"))
                csrPem = request.Csr;
        }
        catch (FormatException)
        {
            // Not valid base64 — assume it is already PEM
            csrPem = request.Csr;
        }

        if (!csrPem.Contains("BEGIN CERTIFICATE REQUEST"))
            return BadRequest(new { error = "Invalid CSR: expected PEM-encoded PKCS#10 certificate request" });

        // Parse the CSR to extract metadata
        CertificateUtil.ParsedCsrInfo parsedCsr;
        try
        {
            parsedCsr = CertificateUtil.ParseCsr(csrPem);
        }
        catch (ModularCA.Shared.Errors.InvalidRequestException ex) when (ex.Code == ModularCA.Shared.Errors.ErrorCodes.CsrKeyCannotSign)
        {
            _logger.LogWarning("cert-manager sign request asked to certify a key that cannot sign: {Reason}", ex.Message);
            return BadRequest(new { error = "Invalid CSR. It asks to certify an ML-KEM key, which cannot sign; cert-manager issues certificates for signature keys only.", code = ex.Code });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "cert-manager sign request contained invalid CSR");
            return BadRequest(new { error = "Invalid CSR. The submitted certificate signing request could not be parsed." });
        }

        // Resolve cert profile: request > config default
        var certProfileId = request.ProfileId ?? _config.CertManager.DefaultCertProfileId;
        if (certProfileId == null)
            return BadRequest(new { error = "No certificate profile specified and no default configured" });

        var certProfile = await _db.CertProfiles.FindAsync(certProfileId.Value);
        if (certProfile == null)
            return BadRequest(new { error = $"Certificate profile not found: {certProfileId}" });

        // A profile the system keeps for its own certificates is refused before the request row is written.
        if (await ModularCA.Core.Services.InfrastructureCertProfiles.RequestRefusalAsync(_db, certProfile.Id, HttpContext.RequestAborted) is string serviceProfile)
            return BadRequest(new { error = serviceProfile, code = ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault });

        // cert-manager issues with no approval step and under no request profile, so a certificate
        // profile a request profile that requires approval designates is refused before the row is
        // written: the key holder cannot choose its way past the approver.
        if (await new RequestProfileEnforcement(_db, new ProfileResolutionService(_db, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProfileResolutionService>.Instance))
                .UnattendedIssuanceNeedsApprovalAsync(null, certProfile.Id, HttpContext.RequestAborted))
        {
            var refusal = $"The certificate profile '{certProfile.Name}' is one a request profile that requires approval uses, and cert-manager issues with no approval step. Choose another certificate profile.";
            _logger.LogWarning("cert-manager sign request refused: certificate profile {CertProfileId} needs approval", certProfile.Id);
            await _audit.LogAsync(AuditActionType.CertManagerSignFailed, null, Caller.Actor("cert-manager"),
                "CertProfile", certProfile.Id.ToString(),
                new { Subject = parsedCsr.SubjectName, Namespace = request.Namespace, Name = request.Name, Error = "Certificate profile needs approval" },
                sourceIp, success: false, errorMessage: refusal);
            return BadRequest(new { error = refusal, code = ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused });
        }

        // Resolve signing profile from config default
        var signingProfileId = _config.CertManager.DefaultSigningProfileId;
        if (signingProfileId == null)
            return BadRequest(new { error = "No signing profile configured for cert-manager integration" });

        var signingProfile = await _db.SigningProfiles.FindAsync(signingProfileId.Value);
        if (signingProfile == null)
            return BadRequest(new { error = $"Signing profile not found: {signingProfileId}" });

        // AUTH-06: verify the signing profile's issuing CA belongs to the configured space
        var spaceCheck = await VerifySigningProfileSpaceAsync(signingProfile);
        if (spaceCheck != null)
            return spaceCheck;

        // The duration asked for, or the expiry for one that names none (UnnamedExpiry).
        var notBefore = DateTime.UtcNow;
        DateTime? notAfter;

        if (!string.IsNullOrWhiteSpace(request.Duration))
        {
            var duration = ParseGoDuration(request.Duration);
            if (duration == null)
                return BadRequest(new { error = $"Invalid duration format: {request.Duration}. Expected Go-style (e.g., '8760h') or ISO 8601 (e.g., 'P365D')." });
            notAfter = notBefore.Add(duration.Value);
        }
        else
        {
            notAfter = await ModularCA.Core.Services.UnnamedExpiry.NotAfterAsync(_db, certProfile, notBefore, HttpContext.RequestAborted);
        }

        // Create the CSR entity in the database
        var sanJson = JsonSerializer.Serialize(parsedCsr.SubjectAlternativeNames);
        var csrEntity = new CertRequestEntity
        {
            Subject = parsedCsr.SubjectName,
            SubjectAlternativeNames = sanJson,
            CSR = csrPem,
            KeyAlgorithm = parsedCsr.KeyAlgorithm,
            KeySize = parsedCsr.KeySize,
            SignatureAlgorithm = parsedCsr.SignatureAlgorithm,
            SubmittedAt = DateTime.UtcNow,
            Status = "Pending",
            CertProfileId = certProfileId.Value,
            CertProfile = certProfile,
            SigningProfileId = signingProfileId.Value,
            SigningProfile = signingProfile
        };

        _db.CertificateRequests.Add(csrEntity);
        await _db.SaveChangesAsync();

        // Issue the certificate
        string certPem;
        try
        {
            var issuanceResult = await _issuanceService.IssueCertificateAsync(
                csrEntity.Id, notBefore, notAfter);
            certPem = issuanceResult.Pem;
        }
        catch (ModularCA.Shared.Errors.CertificatePolicyViolationException ex)
            when (ModularCA.Core.Services.PqcOnly.PqcOnlyGuard.IsPqcOnlyRefusal(ex))
        {
            // A refusal the issuer can act on, so it is a 400 with its code, not the 500 of a failure.
            _logger.LogWarning(ex, "cert-manager certificate issuance refused by PQC Only for CSR {CsrId}", csrEntity.Id);
            await _audit.LogAsync(AuditActionType.CertManagerSignFailed, null, Caller.Actor("cert-manager"),
                "CertificateRequest", csrEntity.Id.ToString(),
                new { Subject = parsedCsr.SubjectName, Namespace = request.Namespace, Name = request.Name, Error = "Refused by PQC Only" },
                sourceIp, success: false, errorMessage: ex.Message);
            return BadRequest(new
            {
                error = "Certificate issuance refused: this CA issues only post-quantum certificates (PQC Only), and the request's key "
                    + "or the CA's chain is not post-quantum. Use an ML-DSA, SLH-DSA or Composite ML-DSA key, or another issuer.",
                code = ex.Code,
            });
        }
        catch (ModularCA.Shared.Errors.RequestValidationException ex)
            when (ModularCA.Shared.Errors.ErrorCodes.IsValidityRefusal(ex.Code))
        {
            _logger.LogWarning(ex, "cert-manager certificate issuance refused for its validity, CSR {CsrId}", csrEntity.Id);
            await _audit.LogAsync(AuditActionType.CertManagerSignFailed, null, Caller.Actor("cert-manager"),
                "CertificateRequest", csrEntity.Id.ToString(),
                new { Subject = parsedCsr.SubjectName, Namespace = request.Namespace, Name = request.Name, Error = "Refused for its validity" },
                sourceIp, success: false, errorMessage: ex.Message);
            return BadRequest(new
            {
                error = ex.Code switch
                {
                    ModularCA.Shared.Errors.ErrorCodes.ValidityExceedsSpaceCeiling =>
                        "Certificate issuance refused: the requested duration is longer than the space's validity ceiling. Ask for a shorter duration, or leave it out.",
                    ModularCA.Shared.Errors.ErrorCodes.IssuingCaExpiresTooSoon =>
                        "Certificate issuance refused: the issuing CA ends too soon for the certificate profile's minimum validity. Renew the CA or use another issuer.",
                    _ => "Certificate issuance refused: the requested duration is outside the certificate profile's validity limits. Ask for a duration within them, or leave it out.",
                },
                code = ex.Code,
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "cert-manager certificate issuance failed for CSR {CsrId}", csrEntity.Id);

            await _audit.LogAsync(AuditActionType.CertManagerSignFailed, null, Caller.Actor("cert-manager"),
                "CertificateRequest", csrEntity.Id.ToString(),
                new { Subject = parsedCsr.SubjectName, Namespace = request.Namespace, Name = request.Name, Error = "Certificate issuance failed" },
                sourceIp, success: false, errorMessage: "Certificate issuance failed");

            return StatusCode(500, new { error = "Certificate issuance failed. Contact administrator if the problem persists." });
        }

        // Retrieve the CA certificate PEM for the response
        string caPem = await GetCaCertPemAsync(signingProfile);

        // Encode both as base64 for the cert-manager response
        var certBase64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(certPem));
        var caBase64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(caPem));

        // Retrieve issued cert serial for audit
        var issuedCert = await _db.CertificateRequests
            .Where(c => c.Id == csrEntity.Id)
            .Select(c => c.IssuedCertificate)
            .FirstOrDefaultAsync();

        await _audit.LogAsync(AuditActionType.CertManagerSignCompleted, null, Caller.Actor("cert-manager"),
            "Certificate", issuedCert?.SerialNumber,
            new { Subject = parsedCsr.SubjectName, Namespace = request.Namespace, Name = request.Name },
            sourceIp);

        MetricsService.ProtocolRequestsTotal.WithLabels("CertManager", "ok").Inc();

        _logger.LogInformation("cert-manager: issued certificate for {Subject} (ns={Namespace}, name={Name})",
            parsedCsr.SubjectName, request.Namespace, request.Name);

        return Ok(new CertManagerSignResponse
        {
            Certificate = certBase64,
            Ca = caBase64
        });
    }

    /// <summary>
    /// Health check endpoint for cert-manager. Returns a simple readiness status
    /// that cert-manager uses to verify the external issuer is operational.
    /// </summary>
    [HttpGet("health")]
    [ProducesResponseType(typeof(CertManagerHealthAnswer), 200)]
    public IActionResult Health()
    {
        return Ok(new { ready = true });
    }

    /// <summary>
    /// The key this request was admitted with, and the CAs it reaches: a named key's own scope
    /// within the integration's, or the integration's (<see cref="CertManagerConfig.SpaceScope"/>).
    /// </summary>
    private ModularCA.Core.Services.IntegrationCaller Caller =>
        ModularCA.API.Filters.IntegrationKeyGate.CallerOf(HttpContext, _config.CertManager.SpaceScope());

    /// <summary>
    /// AUTH-06: verifies that the signing profile's issuing CA is inside the configured space
    /// scope (<see cref="CertManagerConfig.SpaceScope"/>). Returns null if the check passes (or no
    /// space restriction is configured), or an <see cref="IActionResult"/> to short-circuit the
    /// action: 403 when the CA is outside the scope, or when the profile names no issuer or its CA
    /// cannot be resolved, since an unestablished space is not a matching one.
    /// </summary>
    private async Task<IActionResult?> VerifySigningProfileSpaceAsync(SigningProfileEntity signingProfile)
    {
        var scope = Caller.Scope;
        if (!scope.IsRestricted)
            return null;

        var ca = signingProfile.IssuerId == null
            ? null
            : await _db.CertificateAuthorities
                .AsNoTracking()
                .FirstOrDefaultAsync(ca => ca.CertificateId == signingProfile.IssuerId);

        if (ca == null)
        {
            _logger.LogWarning("AUTH-06: cert-manager request refused — signing profile {SigningProfileId} resolves to no CA, so its space cannot be established for a key scoped to {ConfiguredSpace}",
                signingProfile.Id, scope.ToString());
            return new ObjectResult(new { error = "Access denied: the target's issuing CA could not be determined." })
            {
                StatusCode = 403
            };
        }

        if (!scope.Allows(ca.SpaceId))
        {
            _logger.LogWarning("AUTH-06: cert-manager space isolation violation — API key scoped to {ConfiguredSpace} attempted to use CA {CaId} belonging to space {CaSpace}",
                scope.ToString(), ca.Id, ca.SpaceId?.ToString() ?? "instance");
            return new ObjectResult(new { error = "Access denied: the target CA does not belong to the configured space." })
            {
                StatusCode = 403
            };
        }

        return null;
    }

    /// <summary>
    /// Retrieves the PEM-encoded CA certificate for the signing profile's issuer.
    /// Walks the issuer chain to collect the full CA chain if intermediate CAs exist.
    /// </summary>
    /// <param name="signingProfile">The signing profile whose issuer chain to resolve.</param>
    /// <returns>The PEM-encoded CA certificate chain.</returns>
    private async Task<string> GetCaCertPemAsync(SigningProfileEntity signingProfile)
    {
        var pems = new List<string>();
        var visited = new HashSet<Guid>();
        var issuerId = signingProfile.IssuerId;

        while (issuerId.HasValue && visited.Add(issuerId.Value))
        {
            var issuerEntity = await _db.Certificates
                .Include(c => c.SigningProfile)
                .FirstOrDefaultAsync(c => c.CertificateId == issuerId.Value);
            if (issuerEntity == null) break;

            pems.Add(issuerEntity.Pem);
            issuerId = issuerEntity.SigningProfile?.IssuerId;
        }

        return string.Join("\n", pems);
    }

    /// <summary>
    /// Parses a Go-style duration string (e.g., "8760h", "30m", "24h30m") or ISO 8601 duration
    /// into a <see cref="TimeSpan"/>. Returns null if the format is unrecognized.
    /// </summary>
    /// <param name="duration">The duration string to parse.</param>
    /// <returns>A <see cref="TimeSpan"/> or null if parsing fails.</returns>
    private static TimeSpan? ParseGoDuration(string duration)
    {
        if (string.IsNullOrWhiteSpace(duration))
            return null;

        // Try ISO 8601 first (P1Y, P365D, etc.)
        if (duration.StartsWith("P", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                return Iso8601ParserUtil.ParseIso8601(duration);
            }
            catch
            {
                return null;
            }
        }

        // Go-style duration: combinations of "Nh", "Nm", "Ns"
        var match = Regex.Match(duration, @"^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$");
        if (!match.Success || match.Length == 0 || match.Value != duration)
            return null;

        int hours = match.Groups[1].Success ? int.Parse(match.Groups[1].Value) : 0;
        int minutes = match.Groups[2].Success ? int.Parse(match.Groups[2].Value) : 0;
        int seconds = match.Groups[3].Success ? int.Parse(match.Groups[3].Value) : 0;

        if (hours == 0 && minutes == 0 && seconds == 0)
            return null;

        return new TimeSpan(hours, minutes, seconds);
    }
}

/// <summary>
/// Request body for the cert-manager sign endpoint.
/// </summary>
public class CertManagerSignRequest
{
    /// <summary>Base64-encoded PEM CSR generated by cert-manager.</summary>
    [Required, MaxLength(65536)]
    public string Csr { get; set; } = string.Empty;

    /// <summary>Kubernetes namespace of the Certificate resource.</summary>
    [MaxLength(255)]
    public string? Namespace { get; set; }

    /// <summary>Name of the Certificate resource in Kubernetes.</summary>
    [MaxLength(255)]
    public string? Name { get; set; }

    /// <summary>
    /// Requested certificate validity duration in Go format (e.g., "8760h")
    /// or ISO 8601 format (e.g., "P365D"). Falls back to profile default if omitted.
    /// </summary>
    [MaxLength(50)]
    public string? Duration { get; set; }

    /// <summary>
    /// Optional certificate profile id. Without it, the cert-manager integration's configured
    /// default certificate profile is used.
    /// </summary>
    public Guid? ProfileId { get; set; }
}

/// <summary>
/// Response body for the cert-manager sign endpoint.
/// </summary>
public class CertManagerSignResponse
{
    /// <summary>Base64-encoded PEM of the issued certificate.</summary>
    public string Certificate { get; set; } = string.Empty;

    /// <summary>Base64-encoded PEM of the issuing CA certificate chain.</summary>
    public string Ca { get; set; } = string.Empty;
}

/// <summary>The readiness answer of the cert-manager external issuer.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Ready">Always true when the endpoint answers.</param>
public sealed record CertManagerHealthAnswer(bool Ready);
