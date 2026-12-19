using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using Serilog;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using System.Text.Json;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing certificate signing requests including approval, rejection,
/// multi-person approval workflows, CSR parsing, and profile validation.
/// Approve/reject/cancel resolve the target CA and enforce the caller's
/// <see cref="SpaceFence"/>: approving and rejecting need <c>cert.approve</c> on the request's CA,
/// cancelling and issuing <c>cert.revoke</c>. The <c>system-super</c> self-approval bypass is gated on
/// <c>SecurityPolicyEntity.AllowSystemSuperSelfApproval</c> (DB-backed, see <c>/admin/security-policy</c>).
/// </summary>
[ApiController]
[Route("api/v1/admin/requests")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminCertSignRequestController(
    ICsrService csrService,
    ICertificateStore certService,
    ICurrentUserService currentUser,
    IAuditService auditService,
    ModularCADbContext db,
    SystemConfig systemConfig,
    ICaGroupAuthorizationService authService,
    ISecurityPolicyService securityPolicy,
    IProfileResolutionService profiles,
    IHeldKeyService heldKeys,
    ICertificateAccessEvaluator certificateAccessEvaluator
) : ControllerBase
{
    private readonly ICsrService _csrService = csrService;
    private readonly ICertificateStore _certService = certService;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IAuditService _audit = auditService;
    private readonly ModularCADbContext _db = db;
    private readonly SystemConfig _systemConfig = systemConfig;
    private readonly ICaGroupAuthorizationService _authService = authService;
    private readonly ISecurityPolicyService _securityPolicy = securityPolicy;
    private readonly IHeldKeyService _heldKeys = heldKeys;
    private readonly ICertificateAccessEvaluator _certificateAccessEvaluator = certificateAccessEvaluator;

    /// <summary>
    /// Retrieves all pending certificate signing requests. CLM-022: the service-layer
    /// <c>accessibleCaIds</c> parameter now filters at the database level so non-system-admin
    /// callers only receive CSRs belonging to CAs they can access. System admins receive all.
    /// </summary>
    /// <param name="caId">Optional: only requests routed to this CA (the console's scope).</param>
    /// <param name="spaceId">Optional: only requests routed to CAs of this space. The pre-0.4.0 <c>tenantId</c> is refused (400).</param>
    [HttpGet]
    [Authorize(Policy = "CaAuditor")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> RetrievePendingRequests([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        List<Guid>? accessibleCaIds = null;
        if (HttpContext.Items["IsSystemAdmin"] is not true)
        {
            accessibleCaIds = await _authService.GetAccessibleCaIdsAsync(
                _currentUser.User.Id, Capabilities.CertView);
        }

        var scoped = ModularCA.Core.Authorization.CaScope.Narrow(accessibleCaIds, caId);
        if (spaceId.HasValue)
        {
            var spaceCaIds = await HttpContext.RequestServices.GetRequiredService<ModularCA.Database.ModularCADbContext>()
                .CertificateAuthorities.AsNoTracking().Where(ca => ca.SpaceId == spaceId.Value).Select(ca => ca.Id).ToListAsync();
            scoped = ModularCA.Core.Authorization.CaScope.NarrowToSpace(scoped, spaceCaIds);
        }
        var requests = await _csrService.GetPendingRequests(scoped);
        if (requests == null)
            return NotFound();

        return Ok(requests);
    }

    private const string RequestProfileRequired = "A request profile is required: name the one this request is made under as requestProfileId.";

    /// <summary>
    /// Generates a new certificate signing request from the provided parameters, with a key
    /// pair the server generates. The private key is held on the request until the certificate
    /// is issued and downloaded as PKCS#12 from <c>{id}/pkcs12</c>. Requires CaOperator
    /// (state-changing: persists a CsrSubmitted record) — overrides the read-only CaAuditor
    /// class policy so an auditor cannot seed the issuance pipeline. The request names its
    /// request profile (400 without one) and is held to it (<see cref="RequestProfileEnforcement"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.SigningProfile, "request.SigningProfileId")]
    public async Task<IActionResult> Generate([FromBody] CreateCsrRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        if (request.RequestProfileId is not Guid requestProfileId)
            return BadRequest(new { error = RequestProfileRequired });
        request.SubjectName = await new RequestProfileEnforcement(_db, profiles).SettleSubjectNameAsync(
            requestProfileId, request.CertificateProfileId, request.SigningProfileId, selfService: false,
            request.SubjectName, request.SubjectAlternativeNames);
        var generated = await _csrService.GenerateCsrAsync(request, _currentUser.User.Id);
        await _audit.LogAsync(AuditActionType.CsrSubmitted, _currentUser.User.Id, _currentUser.User.Username,
            "CertificateRequest", generated.RequestId.ToString(), new { request.SubjectName, RequestProfileId = requestProfileId },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        return Ok(new { csrId = generated.RequestId, csr = generated.CsrPem, keyHeld = generated.KeyHeld });
    }

    /// <summary>
    /// Downloads an issued request's certificate, its chain and the private key the CA held for
    /// it as one PKCS#12 under the caller's password, and deletes the held key. Gated as
    /// certificate export is: CaOperator on the request's CA, manage rights on the certificate,
    /// and step-up MFA. Answers 409 with the reason when the certificate is not issued yet, the
    /// key was already delivered, or no key was ever held.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id:guid}/pkcs12")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.ExportCert, "id")]
    public async Task<IActionResult> DownloadPkcs12(Guid id, [FromBody] HeldKeyPkcs12Request request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var csr = await _db.CertificateRequests.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id);
        if (csr == null)
            return NotFound(new { error = "Certificate request not found" });

        var fence = await EnforceSpaceFenceAsync(csr.SigningProfileId, Capabilities.CertRevoke);
        if (fence != null) return fence;

        // Step-up re-authenticates the caller; it does not authorize the object. The same
        // per-certificate check certificate export applies.
        if (csr.IssuedCertificateId is { } certId && !_certificateAccessEvaluator.CanManageCertificate(_currentUser.User.Id, certId))
            return NotFound(new { error = "Certificate request not found" });

        var delivery = await _heldKeys.DeliverAsync(id, request.Password,
            new HeldKeyRequester(_currentUser.User.Id, _currentUser.User.Username, HttpContext.Connection.RemoteIpAddress?.ToString(), MustOwnRequest: false));
        return HeldKeyDeliveryResults.ToResult(this, delivery);
    }

    /// <summary>
    /// The other form of the one delivery: the held key encrypted, as CMS AuthEnvelopedData
    /// (<c>application/cms</c>), to an ML-KEM-768 or ML-KEM-1024 certificate the calling
    /// operator's own account holds and proved by challenge. Gated exactly as
    /// <see cref="DownloadPkcs12"/>: CaOperator on the request's CA, manage rights on the issued
    /// certificate, step-up MFA. The held key is deleted in the same save; 400 with the reason
    /// when the recipient certificate is refused (<see cref="KemRecipientResolver"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id:guid}/key-cms")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.ExportCert, "id")]
    public async Task<IActionResult> DownloadKeyCms(Guid id, [FromBody] HeldKeyCmsRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var csr = await _db.CertificateRequests.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id);
        if (csr == null)
            return NotFound(new { error = "Certificate request not found" });

        var fence = await EnforceSpaceFenceAsync(csr.SigningProfileId, Capabilities.CertRevoke);
        if (fence != null) return fence;

        if (csr.IssuedCertificateId is { } certId && !_certificateAccessEvaluator.CanManageCertificate(_currentUser.User.Id, certId))
            return NotFound(new { error = "Certificate request not found" });

        var delivery = await _heldKeys.DeliverToRecipientAsync(id, request.RecipientSerial,
            new HeldKeyRequester(_currentUser.User.Id, _currentUser.User.Username, HttpContext.Connection.RemoteIpAddress?.ToString(), MustOwnRequest: false));
        return HeldKeyDeliveryResults.ToResult(this, delivery);
    }

    /// <summary>
    /// The calling operator's own certificates a held key may be encrypted to
    /// (<see cref="KemRecipientResolver.EligibleAsync"/>). Own rows only: the recipient of a
    /// delivery is always the caller's own certificate.
    /// </summary>
    [HttpGet("kem-recipients")]
    [Authorize(Policy = "CaOperator")]
    public async Task<IActionResult> GetKemRecipients()
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        return Ok(await new KemRecipientResolver(_db).EligibleAsync(_currentUser.User.Id, HttpContext.RequestAborted));
    }

    /// <summary>
    /// Parses a PEM-encoded CSR and returns structured data including subject DN components,
    /// SANs, key information, requested extensions, and signature validation status.
    /// This is a read-only operation that does not store anything.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("parse-csr")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertView, CaTarget.AnyCa)]
    public IActionResult ParseCsr([FromBody] ParseCsrRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Pem))
            return BadRequest(new { error = "PEM CSR string is required." });

        try
        {
            var result = CertificateUtil.ParseCsrDetailed(request.Pem);
            if (result.ValidationErrors.Count > 0 && !result.Valid)
                return BadRequest(new { error = "Failed to parse CSR", details = result.ValidationErrors });
            return Ok(result);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Failed to parse CSR in admin CSR detail endpoint");
            return BadRequest(new { error = "Failed to parse CSR. The submitted data may be malformed." });
        }
    }

    /// <summary>
    /// Validates parsed CSR subject and SAN fields against a request profile's SubjectDnRules
    /// and SanRules. Returns per-field validation results (valid/warning/error) without storing anything.
    /// This is a preview endpoint, but the profile patterns it runs are operator-authored and the
    /// values are caller-supplied, so every match goes through <see cref="ProfileRegex"/> under a
    /// bounded timeout. A pattern that times out or does not compile yields "error" (never "valid")
    /// with a message pointing at the profile, so a broken profile surfaces as broken here instead
    /// of previewing as a pass and then behaving differently at issuance time.
    /// Requirements and per-type SAN rules are compared ignoring case (<see cref="RequestProfileRules"/>), as issuance compares them.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("validate-against-profile")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertView, CaTarget.AnyCa)]
    public async Task<IActionResult> ValidateAgainstProfile([FromBody] ValidateAgainstProfileRequest request)
    {
        // The rules issuance applies are the effective profile's, after inheritance; validating
        // against the profile's own rows let the form and the CA disagree for every profile
        // that inherits from a system profile.
        if (!await SpaceFence.From(HttpContext, Capabilities.CertView).AllowsRequestProfileAsync(_db, request.RequestProfileId))
            return NotFound(new { error = "Request profile not found." });
        Core.Models.EffectiveRequestProfile profile;
        try { profile = await profiles.ResolveRequestProfileAsync(request.RequestProfileId); }
        catch (InvalidOperationException) { return NotFound(new { error = "Request profile not found." }); }

        // Read whatever the case of the stored keys: bootstrap writes camel case, the console Pascal case.
        var dnRules = JsonSerializer.Deserialize<List<SubjectDnFieldRule>>(profile.SubjectDnRules, SafeJsonOptions.Stored) ?? new();
        var sanRules = JsonSerializer.Deserialize<SanRules>(profile.SanRules, SafeJsonOptions.Stored) ?? new();

        var response = new ValidateAgainstProfileResponse { Valid = true };

        // Validate subject DN fields against rules
        foreach (var rule in dnRules)
        {
            var hasValue = request.Subject.TryGetValue(rule.Field, out var value) && !string.IsNullOrWhiteSpace(value);
            var result = new FieldValidationResult { Field = rule.Field };

            if (RequestProfileRules.IsForbidden(rule.Requirement))
            {
                if (hasValue)
                {
                    result.Status = "error";
                    result.Message = "This field is not allowed by the profile.";
                    response.Valid = false;
                }
                else
                {
                    result.Status = "valid";
                    result.Message = "Forbidden (correctly absent).";
                }
            }
            else if (RequestProfileRules.IsRequired(rule.Requirement))
            {
                if (!hasValue)
                {
                    result.Status = "error";
                    result.Message = "This field is required.";
                    response.Valid = false;
                }
                else
                {
                    result = ValidateFieldValue(rule, value!);
                    if (result.Status == "error")
                        response.Valid = false;
                }
            }
            else // Optional
            {
                if (!hasValue)
                {
                    result.Status = "warning";
                    result.Message = "Optional field, not provided.";
                }
                else
                {
                    result = ValidateFieldValue(rule, value!);
                    if (result.Status == "error")
                        response.Valid = false;
                }
            }

            response.FieldResults.Add(result);
        }

        // Check for subject fields not covered by any rule (treat as warning)
        foreach (var kvp in request.Subject)
        {
            if (!string.IsNullOrWhiteSpace(kvp.Value) && !dnRules.Any(r => r.Field == kvp.Key))
            {
                response.FieldResults.Add(new FieldValidationResult
                {
                    Field = kvp.Key,
                    Status = "warning",
                    Message = "No rule defined for this field in the profile."
                });
            }
        }

        // Validate SANs
        var sanCountsByType = new Dictionary<string, int>();
        foreach (var san in request.Sans)
        {
            var sanResult = new SanValidationResult { Type = san.Type, Value = san.Value };

            if (!sanRules.AllowedTypes.Contains(san.Type, StringComparer.OrdinalIgnoreCase))
            {
                sanResult.Status = "error";
                sanResult.Message = $"SAN type '{san.Type}' is not allowed by the profile.";
                response.Valid = false;
            }
            else
            {
                // Check regex
                if (RequestProfileRules.TryGetSanRule(sanRules, san.Type, out var typeRule))
                {
                    if (!string.IsNullOrWhiteSpace(typeRule.Regex))
                    {
                        // ProfileRegex bounds the match (ReDoS guard) and tells us *why* a pattern
                        // did not pass. A pattern that cannot be evaluated used to be reported as
                        // "valid" so as not to penalise the user — but that made a broken profile
                        // look like a passing one, and the same value would then be rejected (or
                        // silently unchecked) at issuance time. A non-evaluable pattern is now an
                        // error against the profile, with a message that blames the profile.
                        switch (ProfileRegex.Evaluate(san.Value, typeRule.Regex))
                        {
                            case ProfileRegexOutcome.Match:
                                sanResult.Status = "valid";
                                break;
                            case ProfileRegexOutcome.NoMatch:
                                sanResult.Status = "error";
                                sanResult.Message = $"Value does not match required pattern: {typeRule.Regex}";
                                response.Valid = false;
                                break;
                            case ProfileRegexOutcome.Timeout:
                                Log.Warning(
                                    "ValidateAgainstProfile: SAN pattern for type '{SanType}' in profile {ProfileId} timed out after {Timeout}ms; reporting as unevaluable.",
                                    san.Type, request.RequestProfileId, ProfileRegex.MatchTimeout.TotalMilliseconds);
                                sanResult.Status = "error";
                                sanResult.Message = $"The profile's pattern for SAN type '{san.Type}' took too long to evaluate and may be unsafe; this value could not be validated. Ask an administrator to review the profile.";
                                response.Valid = false;
                                break;
                            default:
                                Log.Warning(
                                    "ValidateAgainstProfile: SAN pattern for type '{SanType}' in profile {ProfileId} is not a valid regular expression ('{Pattern}'); reporting as unevaluable.",
                                    san.Type, request.RequestProfileId, typeRule.Regex);
                                sanResult.Status = "error";
                                sanResult.Message = $"The profile's pattern for SAN type '{san.Type}' is not a valid regular expression; this value could not be validated. Ask an administrator to review the profile.";
                                response.Valid = false;
                                break;
                        }
                    }
                    else
                    {
                        sanResult.Status = "valid";
                    }
                }
                else
                {
                    sanResult.Status = "valid";
                }
            }

            // Type-shape gate: catch IP-typed SANs holding non-IP values (and DNS-typed
            // SANs holding malformed FQDNs) here instead of letting BouncyCastle's
            // GeneralName ctor throw ArgumentException deep in issuance. Only runs when
            // we haven't already errored on type-allow / pattern.
            if (sanResult.Status != "error")
            {
                var shapeError = SanShapeValidator.ValidateShape(san.Type, san.Value);
                if (shapeError != null)
                {
                    sanResult.Status = "error";
                    sanResult.Message = shapeError;
                    response.Valid = false;
                }
            }

            // Track counts
            sanCountsByType.TryGetValue(san.Type, out var count);
            sanCountsByType[san.Type] = count + 1;

            response.SanResults.Add(sanResult);
        }

        // Check max counts
        foreach (var kvp in sanCountsByType)
        {
            if (RequestProfileRules.TryGetSanRule(sanRules, kvp.Key, out var typeRule) && kvp.Value > typeRule.MaxCount)
            {
                // Mark the last entries as errors
                var overCount = kvp.Value - typeRule.MaxCount;
                var sanResultsOfType = response.SanResults.Where(s => s.Type == kvp.Key).Reverse().Take(overCount);
                foreach (var sr in sanResultsOfType)
                {
                    sr.Status = "error";
                    sr.Message = $"Exceeds maximum count of {typeRule.MaxCount} for type {kvp.Key}.";
                    response.Valid = false;
                }
            }
        }

        // Check if SANs are required but none provided
        if (sanRules.Required && request.Sans.Count == 0)
        {
            response.SanResults.Add(new SanValidationResult
            {
                Type = "",
                Value = "",
                Status = "error",
                Message = "At least one SAN is required by the profile."
            });
            response.Valid = false;
        }

        return Ok(response);
    }

    /// <summary>
    /// Validates a single subject DN field value against its rule's regex and max length constraints.
    /// The pattern comes from the profile (operator-authored) and the value from the requester, so
    /// the match runs through <see cref="ProfileRegex"/> under a bounded timeout — an untimed match
    /// here would let a crafted value plus a backtracking-prone pattern pin a CPU core.
    /// A pattern that cannot be evaluated (uncompilable, or so expensive it times out) is reported
    /// as an error naming the profile as the cause. It previously swallowed the exception and left
    /// the field marked "valid", which presented a broken profile as a passing one.
    /// </summary>
    private static FieldValidationResult ValidateFieldValue(SubjectDnFieldRule rule, string value)
    {
        var result = new FieldValidationResult { Field = rule.Field, Status = "valid" };

        if (rule.MaxLength.HasValue && value.Length > rule.MaxLength.Value)
        {
            result.Status = "error";
            result.Message = $"Value exceeds maximum length of {rule.MaxLength.Value}.";
            return result;
        }

        if (!string.IsNullOrWhiteSpace(rule.Regex))
        {
            switch (ProfileRegex.Evaluate(value, rule.Regex))
            {
                case ProfileRegexOutcome.Match:
                    break;
                case ProfileRegexOutcome.NoMatch:
                    result.Status = "error";
                    result.Message = $"Value does not match required pattern: {rule.Regex}";
                    return result;
                default:
                    Log.Warning(
                        "ValidateFieldValue: profile pattern for field '{Field}' could not be evaluated ('{Pattern}'); reporting the field as unevaluable.",
                        rule.Field, rule.Regex);
                    result.Status = "error";
                    result.Message = $"The profile's pattern for '{rule.Field}' could not be evaluated (invalid or too slow); this value could not be validated. Ask an administrator to review the profile.";
                    return result;
            }
        }

        if (!string.IsNullOrWhiteSpace(rule.FixedValue) && value != rule.FixedValue)
        {
            result.Status = "error";
            result.Message = $"Value must be '{rule.FixedValue}' (fixed by profile).";
            return result;
        }

        return result;
    }

    /// <summary>
    /// Uploads an externally-generated PEM-encoded CSR for processing, with optional
    /// subject and SAN overrides that replace the CSR's original values during issuance.
    /// Requires CaOperator (state-changing: persists a CsrSubmitted record) — overrides the
    /// read-only CaAuditor class policy so an auditor cannot seed the issuance pipeline.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("upload")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.SigningProfile, "request.SigningProfileId")]
    public async Task<IActionResult> UploadCsrRequest([FromBody] UploadCsrRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        if (request.RequestProfileId is not Guid requestProfileId)
            return BadRequest(new { error = RequestProfileRequired });
        var subjectOverrides = await new RequestProfileEnforcement(_db, profiles).SettleUploadAsync(
            requestProfileId, request.CertificateProfileId, request.SigningProfileId, selfService: false,
            request.Pem, request.SubjectOverrides, request.SanOverrides);
        var pem = await _csrService.UploadCsrAsync(
            request.Pem, request.CertificateProfileId, request.SigningProfileId,
            _currentUser.User.Id, subjectOverrides, request.SanOverrides,
            request.NotBefore, request.NotAfter, requestProfileId);
        if (pem == null)
            return BadRequest(new { error = "Failed to upload CSR" });
        await _audit.LogAsync(AuditActionType.CsrSubmitted, _currentUser.User.Id, _currentUser.User.Username,
            "CertificateRequest", null, new { Source = "Upload", HasOverrides = request.SubjectOverrides != null || request.SanOverrides != null, RequestProfileId = requestProfileId },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        return Ok();
    }

    /// <summary>
    /// Records an approval for a pending CSR. When the required approval count is met,
    /// the CSR status transitions to "Approved" and is ready for issuance. A requester may approve
    /// their own request only under <see cref="RequestApprovals.MaySelfApproveAsync"/>, and that
    /// approval completes it whatever the count: it is audited and answered as <c>selfApproved</c>.
    /// Needs <c>cert.approve</c> on the request's CA and <c>profile.use</c> on its profiles. A
    /// person's request under a certificate profile the system keeps for its own certificates is
    /// refused, whenever it was made (<see cref="InfrastructureCertProfiles.EnsureRequestableAsync"/>,
    /// 400 <c>MCA-CFG-025</c>); reject it instead. A request the system wrote for one of its own
    /// certificates (flagged <see cref="ModularCA.Shared.Entities.CertRequestEntity.IsInfrastructureCert"/>)
    /// is refused outright, 409 <c>MCA-RES-017</c>
    /// (<see cref="ModularCA.Core.Services.CaServiceCertificates.ServiceRequestRefusal"/>): no
    /// person approves it, and the path that wrote it issues it without an approval.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("{id:guid}/approve")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertApprove, CaTarget.Csr, "id")]
    [RequireStepUp(StepUpOps.ApproveRequest, "id")]
    public async Task<IActionResult> Approve(Guid id, [FromBody] ApproveCsrRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var csr = await _db.CertificateRequests
            .Include(c => c.Approvals)
            .FirstOrDefaultAsync(c => c.Id == id);

        if (csr == null) return NotFound();

        // Space fence.
        var fence = await EnforceSpaceFenceAsync(csr.SigningProfileId, Capabilities.CertApprove);
        if (fence != null) return fence;
        if (await NoCaRefusalAsync(csr.SigningProfileId) is { } noCa) return noCa;
        if (csr.IsInfrastructureCert)
            throw ModularCA.Core.Services.CaServiceCertificates.ServiceRequestRefusal();

        // Enforce profile.use capability on both profiles referenced by the CSR
        if (csr.CertProfileId.HasValue)
        {
            if (!await _authService.HasResourceCapabilityAsync(_currentUser.User.Id, Capabilities.ProfileUse, "CertProfile", csr.CertProfileId.Value))
                return StatusCode(403, new { error = "You do not have profile.use access on this certificate profile." });
        }
        if (csr.SigningProfileId.HasValue)
        {
            if (!await _authService.HasResourceCapabilityAsync(_currentUser.User.Id, Capabilities.ProfileUse, "SigningProfile", csr.SigningProfileId.Value))
                return StatusCode(403, new { error = "You do not have profile.use access on this signing profile." });
        }

        if (csr.Status != "Pending" && csr.Status != "PendingApproval" && csr.Status != "PartiallyApproved")
            return BadRequest(new { error = $"CSR is already {csr.Status}" });

        await InfrastructureCertProfiles.EnsureRequestableAsync(_db, csr.CertProfileId, HttpContext.RequestAborted);

        // The request profile may have changed since the request was made, and the names an
        // approver agrees to are the ones issuance will hold to it.
        if (await new RequestProfileEnforcement(_db, profiles).WhyRefusedAsync(csr) is string refusedByProfile)
            return Conflict(new { error = refusedByProfile + " Reject the request, or change the request profile and approve again.", code = ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused });

        // Prevent same user approving twice
        if (csr.Approvals.Any(a => a.ApproverId == _currentUser.User.Id && a.Decision == "Approved"))
            return BadRequest(new { error = "You have already approved this request" });

        var selfApproved = RequestApprovals.IsSelfApproval(csr, _currentUser.User.Id);
        if (selfApproved && !await RequestApprovals.MaySelfApproveAsync(_db, await _securityPolicy.GetAsync(), _currentUser.User.Id))
            return BadRequest(new { error = "You cannot approve your own request" });

        // Record approval
        var approval = new CsrApprovalEntity
        {
            CertRequestId = id,
            ApproverId = _currentUser.User.Id,
            ApproverUsername = _currentUser.User.Username,
            Decision = "Approved",
            Comment = request.Comment,
        };
        _db.CsrApprovals.Add(approval);
        csr.ApprovalCount++;

        var requiredCount = await RequestApprovals.RequiredCountAsync(_db, profiles, csr);
        csr.Status = selfApproved || csr.ApprovalCount >= requiredCount ? "Approved" : "PartiallyApproved";

        await _db.SaveChangesAsync();

        var caInfoApprove = await ResolveCaFromSigningProfileAsync(csr.SigningProfileId);
        await _audit.LogAsync(AuditActionType.CsrApproved, _currentUser.User.Id, _currentUser.User.Username,
            "CertificateRequest", id.ToString(),
            new { csr.ApprovalCount, RequiredCount = requiredCount, SelfApproved = selfApproved, request.Comment },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoApprove?.CaId, spaceId: caInfoApprove?.SpaceId);

        return Ok(new
        {
            message = selfApproved ? "Self-approved — ready for issuance"
                : csr.Status == "Approved" ? "CSR fully approved — ready for issuance"
                : $"Approval recorded ({csr.ApprovalCount}/{requiredCount})",
            status = csr.Status,
            approvalCount = csr.ApprovalCount,
            requiredCount,
            selfApproved,
        });
    }

    /// <summary>
    /// Returns all approval records for a given certificate signing request.
    /// Requires CaAuditor policy and enforces space isolation via the CSR's signing profile.
    /// </summary>
    [HttpGet("{id:guid}/approvals")]
    [Authorize(Policy = "CaAuditor")]
    public async Task<IActionResult> GetApprovals(Guid id)
    {
        var csr = await _db.CertificateRequests.FirstOrDefaultAsync(c => c.Id == id);
        if (csr == null)
            return NotFound(new { error = "Certificate request not found" });

        // Enforce space isolation on the CSR's CA
        var fence = await EnforceSpaceFenceAsync(csr.SigningProfileId, Capabilities.CertView);
        if (fence != null) return fence;

        var approvals = await _db.CsrApprovals
            .Where(a => a.CertRequestId == id)
            .OrderBy(a => a.Timestamp)
            .Select(a => new
            {
                a.Id,
                a.ApproverId,
                a.ApproverUsername,
                a.Decision,
                a.Comment,
                a.Timestamp,
            })
            .ToListAsync();

        return Ok(approvals);
    }

    /// <summary>
    /// How the request's approval stands: the approvals it needs and has, how many other accounts
    /// could still approve it, whether its requester's own approval would complete it, and whether
    /// those together can complete it (<see cref="ApprovalOutlook"/>). CaAuditor, fenced to the
    /// request's CA as <see cref="GetApprovals"/> is.
    /// </summary>
    [HttpGet("{id:guid}/approval-outlook")]
    [Authorize(Policy = "CaAuditor")]
    public async Task<IActionResult> GetApprovalOutlook(Guid id)
    {
        var csr = await _db.CertificateRequests.AsNoTracking().Include(c => c.Approvals).FirstOrDefaultAsync(c => c.Id == id);
        if (csr == null)
            return NotFound(new { error = "Certificate request not found" });
        var fence = await EnforceSpaceFenceAsync(csr.SigningProfileId, Capabilities.CertView);
        if (fence != null) return fence;

        var approvedBy = csr.Approvals.Where(a => a.Decision == "Approved").Select(a => a.ApproverId).Distinct().ToList();
        var outlook = await RequestApprovers.OutlookAsync(
            _db, await _securityPolicy.GetAsync(), await RequestApprovals.RequiredCountAsync(_db, profiles, csr),
            csr.SigningProfileId, csr.CertProfileId, csr.RequestorUserId, approvedBy);
        return Ok(new
        {
            outlook.RequiredCount,
            outlook.ApprovalCount,
            outlook.OthersWhoCanApprove,
            outlook.RequesterMaySelfApprove,
            outlook.CanComplete,
            selfApproved = csr.Approvals.Any(a => a.Decision == "Approved" && RequestApprovals.IsSelfApproval(csr, a.ApproverId)),
        });
    }

    /// <summary>
    /// How a request the caller is about to make would be approved: whether the request profile
    /// requires approval, how many approvals it needs, how many other accounts could approve a
    /// request on the signing profile's CA under these profiles, and whether the caller's own
    /// approval would complete it. The request form shows it before the request is made, so a
    /// request nobody could approve is known up front. Needs the capability submitting needs.
    /// </summary>
    /// <param name="requestProfileId">The request profile the request would be made under.</param>
    /// <param name="signingProfileId">The signing profile it would name.</param>
    /// <param name="certProfileId">The certificate profile it would name.</param>
    [HttpGet("approval-outlook")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.SigningProfile, "signingProfileId")]
    public async Task<IActionResult> GetSubmissionApprovalOutlook([FromQuery] Guid requestProfileId, [FromQuery] Guid signingProfileId, [FromQuery] Guid? certProfileId = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        var draft = new CertRequestEntity { RequestProfileId = requestProfileId, SigningProfileId = signingProfileId, CertProfileId = certProfileId };
        var requiresApproval = await new RequestProfileEnforcement(_db, profiles).InitialStatusAsync(requestProfileId) != "Pending";
        if (!requiresApproval)
            return Ok(new { requiresApproval, requiredCount = 0, othersWhoCanApprove = 0, requesterMaySelfApprove = false, canComplete = true });
        var outlook = await RequestApprovers.OutlookAsync(
            _db, await _securityPolicy.GetAsync(), await RequestApprovals.RequiredCountAsync(_db, profiles, draft),
            signingProfileId, certProfileId, _currentUser.User.Id, []);
        return Ok(new
        {
            requiresApproval,
            outlook.RequiredCount,
            outlook.OthersWhoCanApprove,
            outlook.RequesterMaySelfApprove,
            outlook.CanComplete,
        });
    }

    /// <summary>
    /// Rejects a pending certificate signing request with a reason. Needs <c>cert.approve</c> on
    /// the request's CA, as approving does. A request the system wrote for one of its own
    /// certificates is refused, 409 <c>MCA-RES-017</c>, as approving it is.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{id:guid}/reject")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertApprove, CaTarget.Csr, "id")]
    [RequireStepUp(StepUpOps.RejectRequest, "id")]
    public async Task<IActionResult> Reject(Guid id, [FromBody] RejectCsrRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var csr = await _db.CertificateRequests.FirstOrDefaultAsync(c => c.Id == id);
        if (csr == null)
            return NotFound(new { error = "Certificate request not found" });

        // Space fence.
        var fenceReject = await EnforceSpaceFenceAsync(csr.SigningProfileId, Capabilities.CertApprove);
        if (fenceReject != null) return fenceReject;
        if (await NoCaRefusalAsync(csr.SigningProfileId) is { } noCa) return noCa;
        if (csr.IsInfrastructureCert)
            throw ModularCA.Core.Services.CaServiceCertificates.ServiceRequestRefusal();

        // A request an approver owns (PendingApproval, or PartiallyApproved under a quorum) is
        // exactly the kind that gets rejected; only a decided one is refused here.
        if (csr.Status != "Pending" && csr.Status != "PendingApproval" && csr.Status != "PartiallyApproved")
            return BadRequest(new { error = $"Request is already {csr.Status}" });

        csr.Status = "Rejected";
        csr.RejectionReason = request.Reason;
        // A key held for a request that will never be issued has nothing to wait for.
        var heldKeyDiscarded = _heldKeys.Discard(csr);
        await _db.SaveChangesAsync();

        var caInfoReject = await ResolveCaFromSigningProfileAsync(csr.SigningProfileId);
        await _audit.LogAsync(AuditActionType.CsrRejected, _currentUser.User.Id, _currentUser.User.Username,
            "CertificateRequest", id.ToString(),
            new { request.Reason, csr.Subject, HeldKeyDiscarded = heldKeyDiscarded },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoReject?.CaId, spaceId: caInfoReject?.SpaceId);

        return Ok(new { message = "Request rejected", id, reason = request.Reason });
    }

    /// <summary>
    /// Cancels an approved (but not yet issued) certificate signing request.
    /// Sets the status to "Cancelled" so it no longer appears as actionable. Needs
    /// <c>cert.revoke</c> on the request's CA (the <c>CaOperator</c> policy), as issuing does. A
    /// request the system wrote for one of its own certificates is refused, 409 <c>MCA-RES-017</c>:
    /// canceling the one the Web TLS provisioning is still trying would stop it until a restart.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{id:guid}/cancel")]
    [Authorize(Policy = "CaOperator")]
    public async Task<IActionResult> Cancel(Guid id, [FromBody] CancelCsrRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var csr = await _db.CertificateRequests.FirstOrDefaultAsync(c => c.Id == id);
        if (csr == null)
            return NotFound(new { error = "Certificate request not found" });

        // Space fence.
        var fenceCancel = await EnforceSpaceFenceAsync(csr.SigningProfileId, Capabilities.CertRevoke);
        if (fenceCancel != null) return fenceCancel;
        if (csr.IsInfrastructureCert)
            throw ModularCA.Core.Services.CaServiceCertificates.ServiceRequestRefusal();

        if (csr.Status != "Approved" && csr.Status != "Pending" && csr.Status != "PendingApproval" && csr.Status != "PartiallyApproved")
            return BadRequest(new { error = $"Only requests that are still open can be cancelled. Current status: {csr.Status}" });

        if (csr.IssuedCertificateId != null)
            return BadRequest(new { error = "Cannot cancel a request that has already been issued." });

        csr.Status = "Cancelled";
        csr.RejectionReason = request.Reason;
        var heldKeyDiscarded = _heldKeys.Discard(csr);
        await _db.SaveChangesAsync();

        var caInfoCancel = await ResolveCaFromSigningProfileAsync(csr.SigningProfileId);
        await _audit.LogAsync(AuditActionType.CsrRejected, _currentUser.User.Id, _currentUser.User.Username,
            "CertificateRequest", id.ToString(),
            new { request.Reason, csr.Subject, Action = "Cancelled", HeldKeyDiscarded = heldKeyDiscarded },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caInfoCancel?.CaId, spaceId: caInfoCancel?.SpaceId);

        return Ok(new { message = "Request cancelled", id, reason = request.Reason });
    }

    /// <summary>
    /// Resolves the CA ID and space ID from a signing profile via the CaProtocolConfig linkage.
    /// Returns null if the signing profile is not linked to a CA.
    /// </summary>
    private async Task<(Guid CaId, Guid? SpaceId)?> ResolveCaFromSigningProfileAsync(Guid? signingProfileId)
    {
        if (signingProfileId == null) return null;
        var config = await _db.CaProtocolConfigs
            .Include(pc => pc.Ca)
            .AsNoTracking()
            .FirstOrDefaultAsync(pc => pc.SigningProfileId == signingProfileId);
        if (config?.Ca == null) return null;
        return (config.Ca.Id, config.Ca.SpaceId);
    }

    /// <summary>
    /// Returns null when the caller may act on the CSR, or an <see cref="IActionResult"/>
    /// (NotFound) when the CSR's CA is outside the caller's <see cref="SpaceFence"/> for
    /// <paramref name="capability"/>. The CA is the one the signing profile's issuer is, a deleted
    /// one included, as the capability check reads it (<see cref="RequestApprovers.CaOfAsync"/>).
    /// An instance-wide caller always passes; anyone else is refused a CSR whose CA cannot be resolved.
    /// </summary>
    private async Task<IActionResult?> EnforceSpaceFenceAsync(Guid? signingProfileId, string capability)
    {
        var fence = SpaceFence.From(HttpContext, capability);
        if (fence.InstanceWide)
            return null;
        var ca = await RequestApprovers.CaOfAsync(_db, signingProfileId);
        if (ca.CaId is not Guid caId)
            return NotFound();
        var spaceId = await _db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .Where(c => c.Id == caId).Select(c => c.SpaceId).FirstOrDefaultAsync();
        return fence.Allows(spaceId) ? null : NotFound();
    }

    /// <summary>
    /// 403 when the request names no CA (no signing profile, or one with no issuer) and the caller
    /// is not a system administrator: such a request was only ever a system administrator's to
    /// decide, whatever system-scope capability another account holds. Null otherwise.
    /// </summary>
    private async Task<IActionResult?> NoCaRefusalAsync(Guid? signingProfileId)
    {
        if ((await RequestApprovers.CaOfAsync(_db, signingProfileId)).Unscoped
            && !await _authService.IsSystemAdminAsync(_currentUser.User!.Id))
            return StatusCode(403, new { error = "This request names no certificate authority; only a system administrator may decide it." });
        return null;
    }
}

/// <summary>
/// Request body for parsing a PEM-encoded CSR without storing it.
/// </summary>
public class ParseCsrRequest
{
    /// <summary>
    /// PEM-encoded CSR string to parse.
    /// </summary>
    public string Pem { get; set; } = string.Empty;
}

/// <summary>
/// Request body for approving a certificate signing request.
/// </summary>
public class ApproveCsrRequest
{
    /// <summary>
    /// Optional comment explaining the approval decision.
    /// </summary>
    public string? Comment { get; set; }
}

/// <summary>
/// Request body for cancelling a certificate signing request.
/// </summary>
public class CancelCsrRequest
{
    /// <summary>
    /// Reason for cancellation.
    /// </summary>
    public string Reason { get; set; } = string.Empty;
}

/// <summary>
/// Request body for rejecting a certificate signing request.
/// </summary>
public class RejectCsrRequest
{
    /// <summary>
    /// Reason for the rejection.
    /// </summary>
    public string Reason { get; set; } = "Unspecified";
}
