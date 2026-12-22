using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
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
/// space fence: approving and rejecting need <c>cert.approve</c> on the request's CA,
/// canceling and issuing <c>cert.revoke</c>. The <c>system-super</c> self-approval bypass is gated on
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
    /// Lists the certificate requests of the CAs the caller can view, in every status, newest
    /// first.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.view</c>. A system administrator sees every request; anyone else sees the
    /// requests of the CAs they hold <c>cert.view</c> on. Requests the system writes for its own
    /// certificates are not listed. The list is not paged and has no search parameter.
    /// </para>
    /// <para>
    /// Each row has the subject, names, key, status, submission time, requester, CA, request and
    /// certificate profile names, the rejection reason, whether the CA holds a key for it, and
    /// <c>approvalCount</c> with, while it awaits approval, <c>requiredCount</c>. An issued request also carries
    /// <c>issuedCertificateId</c>, <c>issuedCertificateSerial</c> and
    /// <c>issuedCertificateStatus</c>: what the certificate is now, <c>active</c>,
    /// <c>revoked</c> or <c>expired</c>; they are null when no certificate was issued.
    /// </para>
    /// </remarks>
    /// <param name="caId">Optional: only requests routed to this CA (the console's scope).</param>
    /// <param name="spaceId">Optional: only requests routed to CAs of this space. A <c>tenantId</c> parameter is refused (400).</param>
    [HttpGet]
    [Authorize(Policy = "CaAuditor")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(List<CertRequestDto>), 200)]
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
    /// Submits a certificate request on an operator's behalf for a key pair the server
    /// generates, from a subject name.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.revoke</c> on the CA of the signing profile, the operator's right; viewing
    /// requests alone is not enough. The request names its request profile in
    /// <c>requestProfileId</c> (400 without one), and its subject and names are held to that
    /// profile's rules (400 with code <c>MCA-CFG-022</c> and the reason otherwise). A request
    /// profile that names no certificate profile accepts any for an operator. A certificate
    /// profile the system keeps for its own certificates is refused with 400 and code
    /// <c>MCA-CFG-025</c>; a CA's service certificates are issued on its page.
    /// </para>
    /// <para>
    /// Answers <c>csrId</c>, <c>csr</c> (the request in PEM, empty for an ML-KEM key, which
    /// cannot sign) and <c>keyHeld</c>. The private key is not in the answer: the CA holds it
    /// until the certificate is issued and it is downloaded from
    /// <c>POST /api/v1/admin/requests/{id}/pkcs12</c>. The submission is audited. Refused with
    /// 503 in maintenance and DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.SigningProfile, "request.SigningProfileId")]
    [ProducesResponseType(typeof(CsrGeneratedAnswer), 200)]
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
    /// Downloads an issued request's certificate, its chain and the private key the CA generated
    /// for it as one PKCS#12 file.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Gated as exporting a certificate is: <c>cert.revoke</c> on the request's CA, manage
    /// access to the issued certificate, and a step-up for exporting a certificate, issued for
    /// the request id. The file is protected with the password in the body (8 to 256
    /// characters). The key can be downloaded once: the CA deletes it in the same step, and the
    /// delivery is audited.
    /// </para>
    /// <para>
    /// Answers the file as <c>application/x-pkcs12</c>. 404 when the request does not exist, its
    /// CA is in a space the caller cannot reach, or the caller may not manage the certificate;
    /// 400 for a password that is too short; 409 with <c>error</c> and <c>outcome</c> when the
    /// certificate is not issued yet, the key was already delivered, or no key was ever held.
    /// Refused with 503 in DR mode. The file's protection follows the key, as described for
    /// <c>POST /api/v1/user/requests/{id}/pkcs12</c>, and the key can instead be taken
    /// encrypted to the caller's own ML-KEM certificate from
    /// <c>POST /api/v1/admin/requests/{id}/key-cms</c>; the two are one delivery.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id:guid}/pkcs12")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.ExportCert, "id")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pkcs12")]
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
    /// Downloads the private key the CA generated for an issued request, encrypted as CMS to an
    /// ML-KEM certificate the calling account holds.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The other form of the one delivery of <c>POST /api/v1/admin/requests/{id}/pkcs12</c>,
    /// gated the same way and refused the same way (404, 409, 503 in DR mode), with the same
    /// audit record naming the delivery form and the recipient serial. The CA deletes the held
    /// key in the same step.
    /// </para>
    /// <para>
    /// The recipient, named by <c>recipientSerial</c>, is always a certificate of the calling
    /// account's own: issued here to the caller's request for an ML-KEM-768 or ML-KEM-1024 key
    /// the caller made and proved by challenge, with <c>keyEncipherment</c>, unrevoked and within
    /// its validity. Otherwise 400 with <c>error</c> and <c>outcome</c> set to <c>RecipientRefused</c>,
    /// and the key stays held. Answers <c>application/cms</c>, as described for
    /// <c>POST /api/v1/user/requests/{id}/key-cms</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id:guid}/key-cms")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.ExportCert, "id")]
    [ProducesResponseType(typeof(FileResult), 200, "application/cms")]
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
    /// Lists the calling account's own certificates that a held private key may be encrypted to.
    /// </summary>
    /// <remarks>
    /// Only the caller's own: the recipient of a delivery is always a certificate of the caller's.
    /// The rows and the rule are those of <c>GET /api/v1/user/requests/kem-recipients</c>.
    /// Needs <c>cert.revoke</c>.
    /// </remarks>
    [HttpGet("kem-recipients")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(IReadOnlyList<KemRecipientCandidate>), 200)]
    public async Task<IActionResult> GetKemRecipients()
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        return Ok(await new KemRecipientResolver(_db).EligibleAsync(_currentUser.User.Id, HttpContext.RequestAborted));
    }

    /// <summary>
    /// Reads a PEM certificate signing request and returns its subject, names, key, requested
    /// extensions and whether its signature verifies.
    /// </summary>
    /// <remarks>
    /// Nothing is stored. Needs <c>cert.view</c> on any CA. 400 for an empty or malformed
    /// request; when it parses but is not valid, 400 with <c>error</c> and <c>details</c>. A
    /// request over a Composite ML-DSA key is read with the composite's name as its key and
    /// signature algorithm, and is valid only when both halves of its signature verify. Allowed
    /// in every instance mode.
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("parse-csr")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertView, CaTarget.AnyCa)]
    [ProducesResponseType(typeof(ParseCsrResponse), 200)]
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
    /// Checks subject fields and subject alternative names against a request profile's rules,
    /// as a preview before a request is submitted.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Nothing is stored. Needs <c>cert.view</c> on any CA. The rules are the profile's after
    /// inheritance, the ones issuance applies; requirements and name types are compared ignoring
    /// case, as issuance compares them. A pattern in the profile that does not compile or takes
    /// too long to match is reported as an error naming the profile, never as valid. 404 when
    /// the request profile does not exist or is in a space the caller cannot reach. Allowed in
    /// every instance mode.
    /// </para>
    /// <para>
    /// Answers <c>valid</c>, <c>fieldResults</c> (each <c>field</c>, <c>status</c>,
    /// <c>message</c>) and <c>sanResults</c> (each <c>type</c>, <c>value</c>, <c>status</c>,
    /// <c>message</c>). A status is <c>valid</c>, <c>warning</c> or <c>error</c>, and
    /// <c>valid</c> is false when any result is an error.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("validate-against-profile")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertView, CaTarget.AnyCa)]
    [ProducesResponseType(typeof(ValidateAgainstProfileResponse), 200)]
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
    /// Submits a certificate signing request (CSR) made elsewhere, with optional subject and name
    /// overrides that replace the CSR's own values at issuance.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.revoke</c> on the CA of the signing profile, the operator's right; viewing
    /// requests alone is not enough. The request names its request profile in
    /// <c>requestProfileId</c> (400 without one); the CSR's names, with the overrides applied,
    /// are held to it (400 with code <c>MCA-CFG-022</c> and the reason otherwise). A certificate
    /// profile the system keeps for its own certificates is refused with 400 and code
    /// <c>MCA-CFG-025</c>. <c>notBefore</c> and <c>notAfter</c> optionally ask for a validity.
    /// </para>
    /// <para>
    /// The CSR must be signed by the key it asks to have certified. One that cannot be read is
    /// refused with 400 and code <c>MCA-REQ-005</c>, one whose signature does not verify with
    /// <c>MCA-REQ-001</c>, and one over an ML-KEM key, which cannot sign, with
    /// <c>MCA-REQ-006</c> (an ML-KEM certificate is requested with a key the CA generates, from
    /// <c>POST /api/v1/admin/certificates/issue-with-key</c>); nothing is stored. For a Composite
    /// ML-DSA key both halves of the signature must verify.
    /// </para>
    /// <para>
    /// Answers 200 with no body; the submission is audited. Refused with 503 in maintenance and
    /// DR mode.
    /// </para>
    /// <para>
    /// With the query parameter <c>issue=true</c> the certificate is issued in the same call, with
    /// the checks and the audit of <c>POST /api/v1/admin/certificates/issue</c>
    /// (<c>CsrIssuedByRequester</c>), and the answer has <c>requestId</c>,
    /// <c>certificateIssued: true</c>, <c>certificateId</c>, <c>serialNumber</c>,
    /// <c>warnings</c> and a <c>message</c>. Only under a request profile that requires no
    /// approval: one that requires approval is refused with 400 <c>MCA-CFG-022</c> before
    /// anything is stored, and so are a locked signer (503), a CA outside the caller's spaces
    /// (404) and a missing <c>profile.use</c> on either profile (403). Exactly the request this
    /// call stores is issued. When the issuance is refused or fails, the request is canceled (the
    /// cancellation audited) and the refusal is answered as the issue route answers it, so nothing
    /// is left waiting; an error answer of 400-499 means nothing was issued. A certificate issued
    /// before a later step failed is answered 200 with a warning.
    /// </para>
    /// </remarks>
    /// <param name="request">The CSR, its profiles, overrides and validity.</param>
    /// <param name="issue">Issue the certificate in the same step; only under a request profile that requires no approval.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("upload")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.SigningProfile, "request.SigningProfileId")]
    [ProducesResponseType(typeof(ConsoleSubmissionAnswer), 200)]
    public async Task<IActionResult> UploadCsrRequest([FromBody] UploadCsrRequest request, [FromQuery] bool issue = false)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        if (request.RequestProfileId is not Guid requestProfileId)
            return BadRequest(new { error = RequestProfileRequired });
        var oneStep = issue ? ActivatorUtilities.CreateInstance<ConsoleIssuance>(HttpContext.RequestServices) : null;
        if (oneStep != null && await oneStep.OneStepRefusalAsync(this, _currentUser.User.Id,
                request.SigningProfileId, request.CertificateProfileId, requestProfileId) is IActionResult refused)
            return refused;
        var subjectOverrides = await new RequestProfileEnforcement(_db, profiles).SettleUploadAsync(
            requestProfileId, request.CertificateProfileId, request.SigningProfileId, selfService: false,
            request.Pem, request.SubjectOverrides, request.SanOverrides);
        var stored = await _csrService.UploadCsrForIdAsync(
            request.Pem, request.CertificateProfileId, request.SigningProfileId,
            _currentUser.User.Id, subjectOverrides, request.SanOverrides,
            request.NotBefore, request.NotAfter, requestProfileId);
        await _audit.LogAsync(AuditActionType.CsrSubmitted, _currentUser.User.Id, _currentUser.User.Username,
            "CertificateRequest", stored.ToString(), new { Source = "Upload", HasOverrides = request.SubjectOverrides != null || request.SanOverrides != null, RequestProfileId = requestProfileId },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        if (oneStep == null)
            return Ok();
        // Exactly the row this call stored: never another request for the same CSR.
        return await oneStep.IssueSubmittedAsync(this, _currentUser.User, stored, keyHeld: false, csr: null);
    }

    /// <summary>
    /// Records the caller's approval of an open certificate request.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.approve</c> on the request's CA, <c>profile.use</c> on its certificate and
    /// signing profiles (403 otherwise), and a step-up for approving a request, issued for the
    /// request id. A request whose CA is in a space the caller cannot reach is 404. A request
    /// that names no CA is decided only by a system administrator (403 for anyone else).
    /// </para>
    /// <para>
    /// When the approvals reach the count the request needs, its status becomes
    /// <c>Approved</c> and it is ready to issue; until then it is <c>PartiallyApproved</c>. A
    /// request that is no longer open (<c>Pending</c>, <c>PendingApproval</c> or
    /// <c>PartiallyApproved</c>) is 400, and so is a second approval by the same person. A requester may not approve their own request (400), unless they are in the
    /// system-super group and the security policy allows a system-super to approve their own; such
    /// an approval completes the request whatever its count and is audited as a self-approval.
    /// </para>
    /// <para>
    /// A request under a certificate profile the system keeps for its own certificates is
    /// refused with 400 and code <c>MCA-CFG-025</c>, whenever it was made; reject it instead.
    /// When the request no longer satisfies its request profile (which may have changed since it
    /// was made), the answer is 409 with code <c>MCA-CFG-022</c> and the reason. A request the
    /// system wrote for one of its own certificates is refused with 409 and code
    /// <c>MCA-RES-017</c>: no person approves it.
    /// </para>
    /// <para>
    /// Answers <c>message</c>, <c>status</c>, <c>approvalCount</c>, <c>requiredCount</c> and
    /// <c>selfApproved</c>. The approval is audited. Refused with 503 in maintenance and DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("{id:guid}/approve")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertApprove, CaTarget.Csr, "id")]
    [RequireStepUp(StepUpOps.ApproveRequest, "id")]
    [ProducesResponseType(typeof(CsrApprovalAnswer), 200)]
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
    /// Lists the approvals recorded for a certificate request, oldest first.
    /// </summary>
    /// <remarks>
    /// Needs <c>cert.view</c> on the request's CA. 404 when the request does not exist or its CA
    /// is in a space the caller cannot reach. Each row is <c>id</c>, <c>approverId</c>,
    /// <c>approverUsername</c>, <c>decision</c>, <c>comment</c> and <c>timestamp</c>.
    /// </remarks>
    [HttpGet("{id:guid}/approvals")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(List<CsrApprovalItem>), 200)]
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
    /// Returns how a certificate request's approval stands and whether the people who can
    /// approve it are enough to complete it.
    /// </summary>
    /// <remarks>
    /// Needs <c>cert.view</c> on the request's CA; 404 when the request does not exist or its CA
    /// is in a space the caller cannot reach. Answers <c>requiredCount</c>,
    /// <c>approvalCount</c>, <c>othersWhoCanApprove</c> (how many other accounts could still
    /// approve it), <c>requesterMaySelfApprove</c> (whether the requester's own approval would
    /// complete it), <c>canComplete</c> and <c>selfApproved</c>.
    /// </remarks>
    [HttpGet("{id:guid}/approval-outlook")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(CsrApprovalOutlookAnswer), 200)]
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
    /// Returns how a request the caller is about to submit would be approved, so a request nobody
    /// could approve is known before it is made.
    /// </summary>
    /// <remarks>
    /// Needs what submitting needs: <c>cert.revoke</c> on the CA of the signing profile. Answers
    /// <c>requiresApproval</c> (whether a request made by hand under these profiles needs an
    /// approver: the request profile requires approval, or EST, SCEP or CMP uses it),
    /// <c>requiredCount</c>, <c>othersWhoCanApprove</c> (how many other accounts could approve
    /// a request on that CA under these profiles), <c>requesterMaySelfApprove</c> (whether the
    /// caller's own approval would complete it) and <c>canComplete</c>. When no approval is
    /// required the counts are 0 and <c>canComplete</c> is true.
    /// </remarks>
    /// <param name="requestProfileId">The request profile the request would be made under.</param>
    /// <param name="signingProfileId">The signing profile it would name.</param>
    /// <param name="certProfileId">The certificate profile it would name.</param>
    [HttpGet("approval-outlook")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.SigningProfile, "signingProfileId")]
    [ProducesResponseType(typeof(CsrSubmissionOutlookAnswer), 200)]
    public async Task<IActionResult> GetSubmissionApprovalOutlook([FromQuery] Guid requestProfileId, [FromQuery] Guid signingProfileId, [FromQuery] Guid? certProfileId = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        var draft = new CertRequestEntity { RequestProfileId = requestProfileId, SigningProfileId = signingProfileId, CertProfileId = certProfileId };
        var requiresApproval = await new RequestProfileEnforcement(_db, profiles).ByHandNeedsApprovalAsync(requestProfileId, certProfileId);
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
    /// Rejects an open certificate request with a reason.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.approve</c> on the request's CA, as approving does, and a step-up for
    /// rejecting a request, issued for the request id. 404 when the request does not exist or
    /// its CA is in a space the caller cannot reach; 403 for a request that names no CA unless
    /// the caller is a system administrator. Only an open request (<c>Pending</c>,
    /// <c>PendingApproval</c> or <c>PartiallyApproved</c>) can be rejected; any other is 400. A
    /// request the system wrote for one of its own certificates is refused with 409 and code
    /// <c>MCA-RES-017</c>.
    /// </para>
    /// <para>
    /// The status becomes <c>Rejected</c> with the reason, and a key the CA held for the request
    /// is discarded. Audited. Answers <c>message</c>, <c>id</c> and <c>reason</c>. Refused with
    /// 503 in DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{id:guid}/reject")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertApprove, CaTarget.Csr, "id")]
    [RequireStepUp(StepUpOps.RejectRequest, "id")]
    [ProducesResponseType(typeof(CsrDecisionAnswer), 200)]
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
    /// Cancels an open or approved certificate request that has not been issued.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.revoke</c> on the request's CA, as issuing does. 404 when the request does
    /// not exist or its CA is in a space the caller cannot reach. Only a request that is
    /// <c>Pending</c>, <c>PendingApproval</c>, <c>PartiallyApproved</c> or <c>Approved</c> and
    /// has no certificate yet can be canceled; any other is 400. A request the system wrote for
    /// one of its own certificates is refused with 409 and code <c>MCA-RES-017</c>.
    /// </para>
    /// <para>
    /// The status becomes <c>Cancelled</c> (the value as stored) with the reason, so the request
    /// is no longer actionable, and a key the CA held for it is discarded. Audited. Answers
    /// <c>message</c>, <c>id</c> and <c>reason</c>. Refused with 503 in DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{id:guid}/cancel")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(CsrDecisionAnswer), 200)]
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
        // Canceling the request Web TLS provisioning is still trying would stop it until a restart.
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
    /// (NotFound) when the CSR's CA is outside the caller's space fence for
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
/// Request body for reading a certificate signing request without storing it.
/// </summary>
public class ParseCsrRequest
{
    /// <summary>
    /// The PKCS#10 certificate signing request to read, PEM-encoded.
    /// </summary>
    public string Pem { get; set; } = string.Empty;
}

/// <summary>
/// Request body for approving a certificate request.
/// </summary>
public class ApproveCsrRequest
{
    /// <summary>
    /// Optional comment explaining the approval, kept with the approval record.
    /// </summary>
    public string? Comment { get; set; }
}

/// <summary>
/// Request body for canceling a certificate request.
/// </summary>
public class CancelCsrRequest
{
    /// <summary>
    /// Why the request is canceled; recorded on the request and in the audit record.
    /// </summary>
    public string Reason { get; set; } = string.Empty;
}

/// <summary>
/// Request body for rejecting a certificate request.
/// </summary>
public class RejectCsrRequest
{
    /// <summary>
    /// Why the request is rejected; recorded on the request and in the audit record.
    /// <c>Unspecified</c> when left out.
    /// </summary>
    public string Reason { get; set; } = "Unspecified";
}

/// <summary>A certificate request submitted for a key pair the server generated.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CsrId">The id of the stored request.</param>
/// <param name="Csr">The request in PEM; empty for an ML-KEM key, which cannot sign.</param>
/// <param name="KeyHeld">Whether the CA holds the private key until the certificate is issued.</param>
public sealed record CsrGeneratedAnswer(Guid CsrId, string Csr, bool KeyHeld);

/// <summary>The result of recording an approval of a certificate request.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">A sentence describing the outcome.</param>
/// <param name="Status">The request's status after the approval: <c>Approved</c> or <c>PartiallyApproved</c>.</param>
/// <param name="ApprovalCount">The approvals the request has now.</param>
/// <param name="RequiredCount">The approvals it needs.</param>
/// <param name="SelfApproved">Whether this was a system-super's approval of their own request.</param>
public sealed record CsrApprovalAnswer(string Message, string Status, int ApprovalCount, int RequiredCount, bool SelfApproved);

/// <summary>One approval or rejection decision recorded for a certificate request.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="ApproverId"/>
/// <param name="ApproverUsername"/>
/// <param name="Decision"><c>Approved</c> or <c>Rejected</c>.</param>
/// <param name="Comment"/>
/// <param name="Timestamp"/>
public sealed record CsrApprovalItem(Guid Id, Guid ApproverId, string ApproverUsername, string Decision, string? Comment, DateTime Timestamp);

/// <summary>How a certificate request's approval stands and whether it can still be completed.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="RequiredCount"/>
/// <param name="ApprovalCount"/>
/// <param name="OthersWhoCanApprove">How many other accounts could still approve it.</param>
/// <param name="RequesterMaySelfApprove">Whether the requester's own approval would complete it.</param>
/// <param name="CanComplete">Whether the people who can approve it are enough to complete it.</param>
/// <param name="SelfApproved">Whether it was approved by its own requester.</param>
public sealed record CsrApprovalOutlookAnswer(int RequiredCount, int ApprovalCount, int OthersWhoCanApprove, bool RequesterMaySelfApprove, bool CanComplete, bool SelfApproved);

/// <summary>How a request the caller is about to submit would be approved.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="RequiresApproval">Whether the request profile requires approval; when false the counts are 0 and <c>canComplete</c> is true.</param>
/// <param name="RequiredCount"/>
/// <param name="OthersWhoCanApprove">How many other accounts could approve the request.</param>
/// <param name="RequesterMaySelfApprove">Whether the caller's own approval would complete it.</param>
/// <param name="CanComplete">Whether the people who can approve it are enough to complete it.</param>
public sealed record CsrSubmissionOutlookAnswer(bool RequiresApproval, int RequiredCount, int OthersWhoCanApprove, bool RequesterMaySelfApprove, bool CanComplete);

/// <summary>The result of rejecting or canceling a certificate request.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="Id">The request's id.</param>
/// <param name="Reason">The reason recorded on the request.</param>
public sealed record CsrDecisionAnswer(string Message, Guid Id, string Reason);
