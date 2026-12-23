using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using Serilog;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// Enrollment by link or QR code: the enrollment token in the address is the whole
/// authorization, and no sign-in is needed. These addresses are served over HTTPS only, since the
/// token travels in the URL.
/// </summary>
[ApiController]
[Route("api/v1/public/enroll")]
[AllowAnonymous]
[NodeRole(ProcessRole.Enrollment)]
public class PublicEnrollmentController(
    IEnrollmentTokenService tokenService,
    ICertificateIssuanceService issuanceService,
    RequestProfileValidationService requestProfileValidation,
    IProfileResolutionService profileResolution,
    ModularCADbContext db,
    IAuditService audit) : ControllerBase
{
    /// <summary>
    /// Checks an enrollment token and returns what a client needs to show an enrollment form for it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in: the token is the authorization. The answer is <c>caName</c>,
    /// <c>certProfileName</c>, <c>certProfileDescription</c>, <c>signingProfileName</c>,
    /// <c>subjectRestriction</c>, <c>sanRestriction</c>, <c>expiresAt</c> and
    /// <c>usesRemaining</c> (null for a token with no use limit). The CA is the token's own, or for
    /// an older token that names none, the issuer of its signing profile. Reading the token does
    /// not use it up.
    /// </para>
    /// <para>
    /// 404 when the token is unknown, revoked, expired or used up, with one message for all four.
    /// A token made before 0.5.0 without a CA (it names neither a CA nor both a signing and a
    /// certificate profile) is expired from 0.5.0 on, and gets that answer too.
    /// </para>
    /// </remarks>
    /// <param name="token">The enrollment token from the link or QR code.</param>
    [HttpGet("{token}")]
    [ProducesResponseType(typeof(PublicEnrollmentTokenInfo), 200)]
    public async Task<IActionResult> GetEnrollmentInfo(string token)
    {
        var entity = await tokenService.GetByTokenAsync(token);
        if (entity == null || CaLessEnrollmentTokens.Is(entity))
            return NotFound(new { error = "Invalid, expired, or exhausted enrollment token." });

        // Resolve profile names for display
        string? certProfileName = null;
        string? certProfileDescription = null;
        string? signingProfileName = null;
        string? caName = null;

        if (entity.CertProfileId != null)
        {
            var cp = await db.CertProfiles.AsNoTracking()
                .FirstOrDefaultAsync(p => p.Id == entity.CertProfileId);
            certProfileName = cp?.Name;
            certProfileDescription = cp?.Description;
        }

        if (entity.CertificateAuthorityId != null)
            caName = await TokenCaNameAsync(entity);

        if (entity.SigningProfileId != null)
        {
            var sp = await db.SigningProfiles.AsNoTracking()
                .FirstOrDefaultAsync(p => p.Id == entity.SigningProfileId);
            signingProfileName = sp?.Name;

            // Try to resolve the CA name from the signing profile's issuer
            if (caName == null && sp?.IssuerId != null)
            {
                var caCert = await db.Certificates.AsNoTracking()
                    .FirstOrDefaultAsync(c => c.CertificateId == sp.IssuerId);
                if (caCert != null)
                {
                    var caEntity = await db.CertificateAuthorities.AsNoTracking()
                        .FirstOrDefaultAsync(ca => ca.CertificateId == caCert.CertificateId);
                    caName = caEntity?.Name;
                }
            }
        }

        return Ok(new
        {
            caName,
            certProfileName,
            certProfileDescription,
            signingProfileName,
            subjectRestriction = entity.SubjectRestriction,
            sanRestriction = entity.SANRestriction,
            expiresAt = entity.ExpiresAt,
            usesRemaining = entity.MaxUses > 0 ? entity.UsesRemaining : (int?)null
        });
    }

    /// <summary>
    /// Submits a certificate signing request with an enrollment token, and issues the certificate
    /// or queues the request for approval.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in: the token is the authorization. The body is <c>{ csrPem }</c>, a PEM PKCS#10
    /// request. The token issues under the signing, certificate and request profiles it names,
    /// through the CA that issues for its signing profile; the request must stay within the
    /// token's subject and SAN restrictions and its request profile's rules. An older token that
    /// does not name all three profiles uses its own profiles when it names both the signing and
    /// certificate profile, and otherwise an enabled protocol configuration of the CA it names
    /// (EST first). An older token that names neither a CA nor both profiles is expired from 0.5.0
    /// on: it is refused as an expired token is, and the audit records why.
    /// </para>
    /// <para>
    /// One use of the token is spent only after every check passes, and only when the token is
    /// scoped to the CA that will issue. When the request profile requires approval the answer is
    /// 202 with <c>status</c> set to <c>pending_approval</c> and the request's <c>csrId</c>; otherwise
    /// the certificate is issued at once and the answer is 200 with <c>status</c> set to
    /// <c>issued</c>, <c>certificatePem</c>, <c>serialNumber</c>, <c>subject</c>,
    /// <c>notBefore</c> and <c>notAfter</c>.
    /// </para>
    /// <para>
    /// 400 when the token is unknown, revoked, expired or used up; when no CSR is sent or it
    /// cannot be read; when its key is one the system key policy refuses (code
    /// <c>MCA-POL-000</c>, checked before the token is spent); when its key is the key of a
    /// certificate revoked as compromised, under any CA (code <c>MCA-REQ-009</c>, naming no
    /// certificate; checked only once the CSR is shown to be signed by its own key, and before the
    /// token is spent, except that a second such refusal on one token spends a use, and when that
    /// use cannot be spent the answer is the token's own error); when the CSR
    /// is not signed by its own key (its code, before the token is spent); when a name is outside the token's
    /// restrictions; when the token is restricted to another protocol or is not scoped to the CA
    /// that would issue; when the request profile
    /// refuses the request; and when the certificate policy refuses it at issuance (with its
    /// code). 503 when what the token issues under is missing or no longer usable: no profiles
    /// named, a signing profile that is gone or issues from no CA, a certificate profile that is
    /// gone or kept for the system's own certificates, a CA out of service (disabled, in a
    /// disabled space or beneath a disabled CA) or one whose certificate is missing, revoked or out of date, or a request profile that is gone, bound to another CA or
    /// does not allow the certificate profile. Nothing is spent or stored on any of these. 400 (409
    /// for a conflict such as a used-up quota) with a fixed <c>error</c> and the refusal's
    /// <c>code</c> when issuance refuses on its own rules, such as the certificate profile's
    /// validity limits or an issuing CA that ends too soon. 500 when issuance fails for another
    /// reason. In maintenance and DR mode the route answers 503, and
    /// past the per-address rate limit, 429.
    /// </para>
    /// <para>
    /// Every refusal is written to the audit log as a rejected token enrollment that names the
    /// token by its id, never by its value. The stored request records the token it was made with.
    /// </para>
    /// </remarks>
    /// <param name="token">The enrollment token from the link or QR code.</param>
    /// <param name="request">The certificate signing request, in PEM.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("{token}")]
    [ProducesResponseType(typeof(PublicEnrollmentIssued), 200)]
    [ProducesResponseType(typeof(PublicEnrollmentPending), 202)]
    public async Task<IActionResult> SubmitEnrollment(string token, [FromBody] QrEnrollmentRequest request)
    {
        // Validate the token exists and is still usable. A token made before 0.4.7 that names no
        // CA is expired: the caller gets an expired token's answer, the audit the real reason.
        var entity = await tokenService.GetByTokenAsync(token);
        if (entity == null || CaLessEnrollmentTokens.Is(entity))
        {
            var ended = entity ?? await CaLessEnrollmentTokens.FindEndedByRuleAsync(db, token, HttpContext.RequestAborted);
            await AuditRejectionAsync(ended, null, ended != null ? CaLessEnrollmentTokens.Reason : "Invalid, expired, or exhausted enrollment token.");
            return BadRequest(new { error = "Invalid, expired, or exhausted enrollment token." });
        }

        if (string.IsNullOrWhiteSpace(request.CsrPem))
        {
            await AuditRejectionAsync(entity, null, "No CSR was submitted.");
            return BadRequest(new { error = "CSR (PEM-encoded PKCS#10) is required." });
        }

        // Parse the CSR
        CertificateUtil.ParsedCsrInfo parsedCsr;
        try
        {
            parsedCsr = CertificateUtil.ParseCsr(request.CsrPem);
        }
        catch (Exception ex)
        {
            // Anonymous endpoint: do NOT log raw CSR content or exception message, since a hostile
            // caller could otherwise grow the log with attacker-chosen bytes. Log a short fingerprint
            // of the CSR plus caller IP + exception class for correlation only.
            var csrHash = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(request.CsrPem ?? string.Empty)))[..16];
            var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            Log.Warning(
                "Public enrollment received invalid CSR. ExceptionType={ExceptionType} RemoteIp={RemoteIp} CsrHash={CsrHash}",
                ex.GetType().Name, remoteIp, csrHash);
            await AuditRejectionAsync(entity, null, $"The CSR could not be parsed ({ex.GetType().Name}, SHA-256 prefix {csrHash}).");
            return BadRequest(new { error = "Enrollment failed. Contact administrator if the problem persists." });
        }

        var subject = parsedCsr.SubjectName;
        var sanJson = JsonSerializer.Serialize(parsedCsr.SubjectAlternativeNames);

        var keyRefusal = SystemKeyPolicyRefusal(parsedCsr);
        if (keyRefusal != null)
        {
            await AuditRejectionAsync(entity, subject, $"{keyRefusal} ({ErrorCodes.PolicyViolation})");
            return BadRequest(new { error = $"Enrollment rejected: {keyRefusal}", code = ErrorCodes.PolicyViolation });
        }

        // Enforce the token's name restrictions. Possession of the token is the ENTIRE
        // authorization on this anonymous endpoint, so these are the only thing binding it to a
        // set of names.
        //
        // The subject check used to skip itself when the CSR carried no subject — routine for a
        // SAN-only TLS certificate, and therefore the simplest way to ignore the restriction —
        // and matched by raw substring, so 'example.com' was satisfied by
        // 'CN=evil-example.com.attacker.net'. SANRestriction was not enforced at all: accepted by
        // the admin API, stored, echoed back on the token-info endpoint, read by nothing.
        if (!EnrollmentNameRestriction.SubjectSatisfies(subject, entity.SubjectRestriction, out var subjectFailure))
        {
            Log.Warning(
                "Public enrollment rejected on subject restriction. TokenId={TokenId} RemoteIp={RemoteIp} Reason={Reason}",
                entity.Id, HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", subjectFailure);
            await AuditRejectionAsync(entity, subject, $"Subject restriction: {subjectFailure}.");
            return BadRequest(new { error = $"Enrollment rejected: {subjectFailure}." });
        }

        if (!EnrollmentNameRestriction.SansSatisfy(parsedCsr.SubjectAlternativeNames, entity.SANRestriction, out var sanFailure))
        {
            Log.Warning(
                "Public enrollment rejected on SAN restriction. TokenId={TokenId} RemoteIp={RemoteIp} Reason={Reason}",
                entity.Id, HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", sanFailure);
            await AuditRejectionAsync(entity, subject, $"SAN restriction: {sanFailure}.");
            return BadRequest(new { error = $"Enrollment rejected: {sanFailure}." });
        }

        Guid signingProfileId;
        Guid certProfileId;
        Guid? requestProfileId;

        if (entity.NamedTarget)
        {
            // A token made from 0.4.7 on names everything it issues under, and nothing is chosen
            // for it here. One restricted to another protocol is refused before anything is read.
            if (!EnrollmentTokenService.ProtocolAccepts(entity.Protocol, EnrollmentTokenService.QrProtocol))
            {
                await AuditRejectionAsync(entity, subject, $"Enrollment token is restricted to protocol '{entity.Protocol}'.");
                return BadRequest(new { error = $"Enrollment token is restricted to protocol '{entity.Protocol}'" });
            }
            if (entity.SigningProfileId is not Guid namedSigning || entity.CertProfileId is not Guid namedCert || entity.RequestProfileId is not Guid namedRequest)
            {
                await AuditRejectionAsync(entity, subject, "The enrollment token names no signing, certificate or request profile.");
                return StatusCode(503, new { error = "This enrollment token names no profiles to issue under. Ask the administrator for a new one." });
            }
            (signingProfileId, certProfileId, requestProfileId) = (namedSigning, namedCert, namedRequest);
        }
        else
        {
            var legacy = await LegacyProfilesAsync(entity, subject);
            if (legacy.Refusal != null)
                return legacy.Refusal;
            (signingProfileId, certProfileId, requestProfileId) = (legacy.SigningProfileId, legacy.CertProfileId, entity.RequestProfileId ?? legacy.RequestProfileId);
        }

        var signingProfile = await db.SigningProfiles.FindAsync(signingProfileId);
        if (signingProfile == null)
        {
            await AuditRejectionAsync(entity, subject, "The configured signing profile was not found.");
            return StatusCode(503, new { error = "Configured signing profile not found. The system is not ready to accept enrollments." });
        }

        // The CA that will issue is the signing profile's issuer; the token must be scoped to it.
        var issuingCa = signingProfile.IssuerId == null ? null
            : await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(ca => ca.CertificateId == signingProfile.IssuerId);
        if (issuingCa == null)
        {
            await AuditRejectionAsync(entity, subject, "The configured signing profile does not issue from a Certificate Authority.");
            return StatusCode(503, new { error = "Configured signing profile does not issue from a Certificate Authority. The system is not ready to accept enrollments." });
        }

        var certProfile = await db.CertProfiles.FindAsync(certProfileId);
        if (certProfile == null)
        {
            await AuditRejectionAsync(entity, subject, "The configured certificate profile was not found.", issuingCa);
            return StatusCode(503, new { error = "Configured certificate profile not found. The system is not ready to accept enrollments." });
        }

        // What a token names is checked again here, before anything is spent: the CA or a profile
        // may have changed since it was made.
        var unusable = entity.NamedTarget
            ? await NamedTargetRefusalAsync(issuingCa.Id, certProfile.Id, requestProfileId!.Value)
            : requestProfileId is Guid legacyRequestProfile && !await db.RequestProfiles.AsNoTracking().AnyAsync(p => p.Id == legacyRequestProfile)
                ? "The request profile the token names no longer exists."
                : await CaServiceRule.StatusAsync(db, issuingCa) is { OutOfService: true } legacyCaState
                    ? $"The CA that would issue is not issuing. {legacyCaState.Sentence()}"
                    : null;
        // A token made before 0.4.7 takes its certificate profile from the CA's protocol
        // configuration; it is held to the token's request profile, or when it names none the
        // configuration's, as every other path is (MCA-CFG-022), and nothing else is chosen in its
        // place. Under neither, a certificate profile behind an approval is refused: nothing would
        // hold the request for an approver.
        if (unusable == null && !entity.NamedTarget && requestProfileId is Guid pairRequestProfile
            && (await RequestProfileCertProfiles.CheckAsync(db, pairRequestProfile, certProfile.Id,
                await RequestProfileCertProfiles.UsableIdsAsync(db, issuingCa.Id, issuingCa.SpaceId))).Refusal is string pairRefusal)
            unusable = pairRefusal;
        if (unusable == null && !entity.NamedTarget && requestProfileId == null
            && await new RequestProfileEnforcement(db, profileResolution).UnattendedIssuanceNeedsApprovalAsync(null, certProfile.Id, caId: issuingCa.Id))
            unusable = $"The certificate profile '{certProfile.Name}' is one a request profile that requires approval uses, and neither the token nor the CA's protocol configuration names a request profile, so nothing would hold the request for an approver.";
        // A token made before 0.4.7, or one whose profile became one the system keeps for its own
        // certificates since, is refused before it is spent or any row is written.
        unusable ??= await InfrastructureCertProfiles.WhyInfrastructureAsync(db, certProfile);
        if (unusable != null)
        {
            await AuditRejectionAsync(entity, subject, unusable, issuingCa);
            return StatusCode(503, new { error = "This enrollment token can no longer be used: what it issues under has changed. Ask the administrator for a new one." });
        }

        // Validate against request profile if one is configured on the token
        bool requireApproval = false;
        string? subjectOverrides = null;
        if (requestProfileId != null)
        {
            var (isValid, error, modifiedSubject) = await requestProfileValidation
                .ValidateAsync(requestProfileId.Value, subject, sanJson);
            if (!isValid)
            {
                await AuditRejectionAsync(entity, subject, $"Request profile: {error ?? "validation failed"}", issuingCa);
                return BadRequest(new { error = error ?? "Request profile validation failed." });
            }
            if (modifiedSubject != null)
                subject = modifiedSubject;

            // Read RequireApproval from the RESOLVED profile. Against the raw row, a CA-scoped
            // child can set RequireApproval=false under a parent that requires it, and the
            // inheritance clamp never runs — so anonymous token enrollment would issue without
            // the approval the parent policy mandates.
            var requestProfile = await profileResolution.ResolveRequestProfileAsync(requestProfileId.Value);
            if (requestProfile.RequireApproval)
                requireApproval = true;

            // The certificate is built from the CSR's subject; what the profile fixed or
            // defaulted reaches it as an override (see EnrollmentPipeline).
            subjectOverrides = RequestProfileEnforcement.ProtocolSubjectOverrides(
                requestProfile, request.CsrPem, sanJson, subject);
        }

        // Consume the token (validate + decrement uses)
        // "QR" is what this endpoint is; the token's own protocol is what it is restricted to.
        // Passing entity.Protocol here compared the restriction to itself, so it never applied:
        // a CMP shared secret or a SCEP challenge (same table, same column) redeemed here and,
        // carrying no profile of its own, fell back to the default CA's configuration.
        Task<(bool IsValid, string? Error)> ConsumeTokenAsync()
            => tokenService.ValidateAndConsumeAsync(token, subject, EnrollmentTokenService.QrProtocol, issuingCa);

        // Possession first: the key is looked up only once the CSR is shown to be signed by it.
        try
        {
            CertificateUtil.ParseSignedCsr(request.CsrPem!);
        }
        catch (InvalidRequestException ex)
        {
            await AuditRejectionAsync(entity, subject, $"The CSR is not signed by its own key ({ex.Code}).", issuingCa);
            return BadRequest(new { error = ex.Message, code = ex.Code });
        }

        // A key revoked as compromised under any CA is refused before the token is spent, so the
        // holder can try again with a new key; a second such refusal on one token spends a use,
        // and is answered as such only when the use could be spent, so a token cannot ask about
        // many keys for free. Issuance checks again.
        try
        {
            if (parsedCsr.PublicKeyDer != null)
                await new CompromisedKeyGuard(db, audit).EnsureNotCompromisedAsync(
                    parsedCsr.PublicKeyDer, "PublicEnrollment", HttpContext.RequestAborted, issuingCa.Id, issuingCa.SpaceId, null, "QR-Enrollment");
        }
        catch (InvalidRequestException ex) when (ex.Code == ErrorCodes.KeyRevokedForCompromise)
        {
            if (!CompromisedKeyProbes.RecordRefusal(entity.Id, entity.ExpiresAt, DateTime.UtcNow))
            {
                await AuditRejectionAsync(entity, subject, "The CSR's key was revoked as compromised.", issuingCa);
                return BadRequest(new { error = CompromisedKeyGuard.RefusalMessage, code = ex.Code });
            }
            // A repeat answers about the key only once it has spent a use of the token: a token
            // that cannot be spent gets the token's own error, and no verdict on the key.
            var (spent, spendError) = await ConsumeTokenAsync();
            if (!spent)
            {
                await AuditRejectionAsync(entity, subject, spendError ?? "Token validation failed.", issuingCa);
                return BadRequest(new { error = spendError ?? "Token validation failed." });
            }
            await AuditRejectionAsync(entity, subject, "The CSR's key was revoked as compromised; a repeated refusal on this token spent a use.", issuingCa);
            return BadRequest(new { error = CompromisedKeyGuard.RefusalMessage, code = ex.Code });
        }

        var (consumed, consumeError) = await ConsumeTokenAsync();
        if (!consumed)
        {
            await AuditRejectionAsync(entity, subject, consumeError ?? "Token validation failed.", issuingCa);
            return BadRequest(new { error = consumeError ?? "Token validation failed." });
        }

        // Create the CSR entity
        var csrEntity = new CertRequestEntity
        {
            Subject = subject,
            SubjectAlternativeNames = sanJson,
            CSR = request.CsrPem,
            KeyAlgorithm = parsedCsr.KeyAlgorithm,
            KeySize = parsedCsr.KeySize,
            SignatureAlgorithm = parsedCsr.SignatureAlgorithm,
            SubmittedAt = DateTime.UtcNow,
            Status = requireApproval ? "PendingApproval" : "Pending",
            CertProfileId = certProfileId,
            CertProfile = certProfile,
            SigningProfileId = signingProfileId,
            SigningProfile = signingProfile,
            RequestProfileId = requestProfileId,
            SubjectOverrides = subjectOverrides,
            EnrollmentTokenId = entity.Id,
        };
        ModularCA.Core.Services.Journal.IssuanceNotes.TakeUsedEnrollmentTokenId(db);

        db.CertificateRequests.Add(csrEntity);
        await db.SaveChangesAsync();

        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

        if (requireApproval)
        {
            await audit.LogAsync(AuditActionType.CsrSubmitted, null, "QR-Enrollment",
                "CertificateRequest", csrEntity.Id.ToString(),
                new { Subject = subject, Protocol = "QR", Status = "PendingApproval" },
                sourceIp, certificateAuthorityId: issuingCa.Id, spaceId: issuingCa.SpaceId);

            return Accepted(new
            {
                status = "pending_approval",
                message = "Your certificate request has been submitted and requires administrator approval.",
                csrId = csrEntity.Id
            });
        }

        // Issue the certificate immediately; the client names no expiry (UnnamedExpiry).
        var notBefore = DateTime.UtcNow;
        var notAfter = await UnnamedExpiry.NotAfterAsync(db, certProfile, notBefore);

        string certPem;
        try
        {
            var issuanceResult = await issuanceService.IssueCertificateAsync(
                csrEntity.Id, notBefore, notAfter);
            certPem = issuanceResult.Pem;
        }
        catch (CertificatePolicyViolationException ex)
        {
            await AuditRejectionAsync(entity, subject, ex.Message, issuingCa);
            return BadRequest(new { error = "Enrollment rejected: the request is not permitted by the certificate policy.", code = ex.Code });
        }
        catch (InvalidRequestException ex) when (ex.Code == ErrorCodes.KeyRevokedForCompromise)
        {
            await AuditRejectionAsync(entity, subject, "The CSR's key was revoked as compromised.", issuingCa);
            return BadRequest(new { error = CompromisedKeyGuard.RefusalMessage, code = ex.Code });
        }
        catch (RequestValidationException ex)
        {
            // A refusal issuance made on its own rules (the profile's validity, the issuing CA, the
            // space): the caller's error, said without the profile or CA it names.
            await AuditRejectionAsync(entity, subject, ex.Message, issuingCa);
            return StatusCode(ex.Status, new { error = "Enrollment rejected: the certificate this token issues is not permitted by its profiles or its issuing CA. Ask the administrator who gave you the token.", code = ex.Code });
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Public enrollment certificate issuance failed for CSR {CsrId}", csrEntity.Id);
            await audit.LogAsync(AuditActionType.QrEnrollmentCompleted, null, "QR-Enrollment",
                "CertificateRequest", csrEntity.Id.ToString(),
                new { Subject = subject, Error = "Certificate issuance failed" },
                sourceIp, success: false, errorMessage: "Certificate issuance failed");

            return StatusCode(500, new { error = "Enrollment failed. Contact administrator if the problem persists." });
        }

        // Retrieve the issued cert info for audit
        var issuedCert = await db.CertificateRequests
            .Where(c => c.Id == csrEntity.Id)
            .Select(c => c.IssuedCertificate)
            .FirstOrDefaultAsync();

        await audit.LogAsync(AuditActionType.QrEnrollmentCompleted, null, "QR-Enrollment",
            "Certificate", issuedCert?.SerialNumber,
            new { Subject = subject, Protocol = "QR", TokenId = entity.Id },
            sourceIp);

        return Ok(new
        {
            status = "issued",
            certificatePem = certPem,
            serialNumber = issuedCert?.SerialNumber,
            subject = issuedCert?.SubjectDN,
            notBefore = issuedCert?.NotBefore ?? notBefore,
            notAfter = issuedCert?.NotAfter
        });
    }

    /// <summary>The profiles a token made before 0.4.7 issues under, or the refusal that ends the enrollment.</summary>
    /// <param name="SigningProfileId">The signing profile.</param>
    /// <param name="CertProfileId">The certificate profile.</param>
    /// <param name="Refusal">The answer to give instead, already audited; null when the profiles were found.</param>
    /// <param name="RequestProfileId">The request profile of the protocol configuration used, if one was and it names one.</param>
    private sealed record LegacyProfiles(Guid SigningProfileId, Guid CertProfileId, IActionResult? Refusal, Guid? RequestProfileId = null);

    /// <summary>
    /// The resolution a token made before 0.4.7 (<see cref="EnrollmentTokenEntity.NamedTarget"/>
    /// false) keeps until it expires, is used up or is revoked: the token's own signing and
    /// certificate profiles when it names both; otherwise an enabled protocol configuration with
    /// both profiles, EST first, of the CA the token names, with the token's own profile taking the
    /// place of either one it names, and that configuration's request profile with them. That CA must be in service (<see cref="CaServiceRule"/>). A
    /// token that names neither a CA nor both profiles is expired
    /// (<see cref="CaLessEnrollmentTokens"/>) and is refused before this; no other CA is ever
    /// chosen for it. A token made since never reaches this.
    /// </summary>
    /// <param name="entity">The token.</param>
    /// <param name="subject">The requested subject, for the audit of a refusal.</param>
    private async Task<LegacyProfiles> LegacyProfilesAsync(EnrollmentTokenEntity entity, string? subject)
    {
        if (entity.SigningProfileId != null && entity.CertProfileId != null)
            return new LegacyProfiles(entity.SigningProfileId.Value, entity.CertProfileId.Value, null);

        if (entity.CertificateAuthorityId is not Guid caId)
        {
            await AuditRejectionAsync(entity, subject, CaLessEnrollmentTokens.Reason);
            return new LegacyProfiles(default, default, BadRequest(new { error = "Invalid, expired, or exhausted enrollment token." }));
        }

        var tokenCa = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(ca => ca.Id == caId);
        var tokenCaState = tokenCa == null ? null : await CaServiceRule.StatusAsync(db, tokenCa);
        if (tokenCa == null || tokenCaState!.OutOfService)
        {
            await AuditRejectionAsync(entity, subject,
                tokenCa == null ? "The CA the token names no longer exists." : $"The CA the token names is not issuing. {tokenCaState!.Sentence()}", tokenCa);
            return new LegacyProfiles(default, default,
                StatusCode(503, new { error = "No enabled Certificate Authority is configured. The system is not ready to accept enrollments." }));
        }

        var protocolConfig = await db.CaProtocolConfigs.AsNoTracking()
            .Where(c => c.CaId == tokenCa.Id && c.IsEnabled &&
                        c.SigningProfileId != null && c.CertProfileId != null)
            .OrderByDescending(c => c.Protocol == "EST")
            .FirstOrDefaultAsync();

        if (protocolConfig?.SigningProfileId == null || protocolConfig?.CertProfileId == null)
        {
            await AuditRejectionAsync(entity, subject, "No signing or certificate profile is configured for enrollment.", tokenCa);
            return new LegacyProfiles(default, default,
                StatusCode(503, new { error = "No signing or certificate profile is configured for enrollment. The system is not ready to accept enrollments." }));
        }

        return new LegacyProfiles(entity.SigningProfileId ?? protocolConfig.SigningProfileId.Value,
            entity.CertProfileId ?? protocolConfig.CertProfileId.Value, null, protocolConfig.RequestProfileId);
    }

    /// <summary>
    /// Why a token made from 0.4.7 on can no longer issue under what it names, or null when it
    /// can: its CA is out of service (disabled, in a disabled space or beneath a disabled CA,
    /// <see cref="CaServiceRule"/>), or its certificate is missing, revoked or outside its validity;
    /// the certificate profile is no longer a leaf profile of the CA's scope that is not kept for
    /// the system's own certificates; the request profile is gone or bound to another CA; or the
    /// request profile does not allow the certificate profile
    /// (<see cref="EnrollmentTokenRules.CertProfileRefusalAsync"/>). The reason goes to the audit,
    /// never to the anonymous caller.
    /// </summary>
    /// <param name="caId">The CA that would issue: the signing profile's issuer.</param>
    /// <param name="certProfileId">The certificate profile the token names.</param>
    /// <param name="requestProfileId">The request profile the token names.</param>
    private async Task<string?> NamedTargetRefusalAsync(Guid caId, Guid certProfileId, Guid requestProfileId)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == caId);
        if (ca == null)
            return "The CA the token names is gone.";
        if (await CaServiceRule.StatusAsync(db, ca) is { OutOfService: true } caState)
            return $"The CA the token names is not issuing. {caState.Sentence()}";
        if (ca.Certificate == null || ca.Certificate.Revoked)
            return "The CA's certificate is missing or revoked.";
        var now = DateTime.UtcNow;
        if (ModularCA.Shared.Enrollment.ProtocolRunnability.ValidityOf(ca.Certificate) is { } validity && (now < validity.NotBefore || now > validity.NotAfter))
            return "The CA's certificate is outside its validity.";
        if (!await EnrollmentTokenRules.CertProfileUsableAsync(db, ca, certProfileId))
            return "The certificate profile the token names is no longer one this CA can issue under.";
        if (!await EnrollmentTokenRules.RequestProfileUsableAsync(db, ca, requestProfileId))
            return "The request profile the token names no longer exists or is bound to another CA.";
        return await EnrollmentTokenRules.CertProfileRefusalAsync(db, requestProfileId, certProfileId);
    }

    /// <summary>The name of the CA a token is bound to, or null when it is bound to none or that CA is gone.</summary>
    /// <param name="entity">The token.</param>
    private async Task<string?> TokenCaNameAsync(EnrollmentTokenEntity entity)
        => entity.CertificateAuthorityId is Guid caId
            ? await db.CertificateAuthorities.AsNoTracking().Where(c => c.Id == caId).Select(c => c.Name).FirstOrDefaultAsync()
            : null;

    /// <summary>
    /// Why the CSR's public key is refused by the system key policy
    /// (<see cref="KeyAlgorithmPolicy.IsAllowedPublicKey"/>), or null when it is allowed. Checked
    /// before the token is spent, so a key the CA would refuse at issuance does not use up a
    /// single-use token.
    /// </summary>
    /// <param name="parsedCsr">The parsed CSR.</param>
    private static string? SystemKeyPolicyRefusal(CertificateUtil.ParsedCsrInfo parsedCsr)
    {
        var description = "none";
        if (parsedCsr.PublicKeyDer != null
            && KeyAlgorithmPolicy.IsAllowedPublicKey(
                ModularCA.Shared.Signing.KeyCodec.PublicKey(parsedCsr.PublicKeyDer), out description))
            return null;
        return $"the key ({description}) is not permitted by the system key policy. " +
               $"Allowed: {KeyAlgorithmPolicy.AllowedPublicKeysText}.";
    }

    /// <summary>
    /// Writes a <c>QrEnrollmentRejected</c> row for a refused token
    /// enrollment. Every refusal on this anonymous endpoint (unusable token, unreadable CSR, a
    /// name outside the token's restrictions, a key outside the system key policy, a request-profile
    /// refusal, a CA or profile not configured, a token that could not be consumed, a certificate
    /// policy refusal at issuance) was answered and recorded only in the
    /// application log. The row names the token by its id, never by its value. An audit failure is
    /// logged and does not change the answer.
    /// </summary>
    /// <param name="token">The token row, or null when the presented token matched none.</param>
    /// <param name="subject">The requested subject, once read.</param>
    /// <param name="reason">Why the enrollment was refused.</param>
    /// <param name="ca">The CA that would have issued, when known; otherwise the token's own.</param>
    private async Task AuditRejectionAsync(EnrollmentTokenEntity? token, string? subject, string reason,
        CertificateAuthorityEntity? ca = null)
    {
        try
        {
            await audit.LogAsync(AuditActionType.QrEnrollmentRejected, null, "QR-Enrollment",
                "EnrollmentToken", token?.Id.ToString(),
                new { Subject = subject, Protocol = "QR", TokenId = token?.Id, Reason = reason },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false, errorMessage: reason,
                certificateAuthorityId: ca?.Id ?? token?.CertificateAuthorityId,
                spaceId: ca?.SpaceId ?? token?.SpaceId);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Audit emission for a refused token enrollment failed.");
        }
    }

    /// <summary>
    /// Serves a small HTML enrollment page for an enrollment token, for a phone or browser.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in. The page names the CA and the certificate profile, takes a pasted CSR, submits
    /// it to <c>POST /api/v1/public/enroll/{token}</c> and shows the certificate issued. The CA
    /// shown is found as on <c>GET /api/v1/public/enroll/{token}</c>. An unknown, revoked,
    /// expired or used-up token gets an HTML error page, with HTTP 200. The answer is
    /// <c>text/html</c> with a Content Security Policy of its own that admits only the page's
    /// script.
    /// </para>
    /// </remarks>
    /// <param name="token">The enrollment token from the link or QR code.</param>
    [HttpGet("{token}/page")]
    [Produces("text/html")]
    [ProducesResponseType(typeof(string), 200, "text/html")]
    public async Task<IActionResult> GetEnrollmentPage(string token)
    {
        var entity = await tokenService.GetByTokenAsync(token);
        if (entity == null || CaLessEnrollmentTokens.Is(entity))
            return Content(BuildErrorPage("Invalid, expired, or exhausted enrollment token."), "text/html");

        // Resolve CA name for display
        string caName = "ModularCA";
        string certType = "Certificate";

        if (entity.CertProfileId != null)
        {
            var cp = await db.CertProfiles.AsNoTracking()
                .FirstOrDefaultAsync(p => p.Id == entity.CertProfileId);
            certType = cp?.Name ?? "Certificate";
        }

        if (await TokenCaNameAsync(entity) is string tokenCaName)
            caName = tokenCaName;
        else if (entity.SigningProfileId != null)
        {
            var sp = await db.SigningProfiles.AsNoTracking()
                .FirstOrDefaultAsync(p => p.Id == entity.SigningProfileId);
            if (sp?.IssuerId != null)
            {
                var caCert = await db.Certificates.AsNoTracking()
                    .FirstOrDefaultAsync(c => c.CertificateId == sp.IssuerId);
                if (caCert != null)
                {
                    var caEntity = await db.CertificateAuthorities.AsNoTracking()
                        .FirstOrDefaultAsync(ca => ca.CertificateId == caCert.CertificateId);
                    if (caEntity != null) caName = caEntity.Name;
                }
            }
        }

        // This page carries its own script, and the global CSP is script-src 'self' with no
        // inline allowance, so without a nonce the Submit button did nothing in any browser.
        // A per-response nonce admits exactly this script and nothing else. SecurityHeadersMiddleware
        // adds its header with TryAdd, so the one set here wins for this response only; the
        // alternative, 'unsafe-inline' globally, would remove the control that makes the SPAs'
        // token storage survivable.
        var nonce = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        Response.Headers["Content-Security-Policy"] =
            "default-src 'self'; " +
            $"script-src 'nonce-{nonce}'; " +
            "style-src 'unsafe-inline'; " +
            "img-src 'self' data:; " +
            "connect-src 'self'; " +
            "frame-ancestors 'none'; " +
            "base-uri 'self'; " +
            "form-action 'self'; " +
            "object-src 'none'; " +
            "report-uri /api/v1/public/csp-report";

        var html = BuildEnrollmentPage(token, caName, certType, entity.SubjectRestriction, nonce);
        return Content(html, "text/html");
    }

    /// <summary>
    /// Builds a minimal responsive HTML enrollment page that works on mobile browsers.
    /// </summary>
    private static string BuildEnrollmentPage(string token, string caName, string certType, string? subjectHint, string nonce)
    {
        var apiBase = $"api/v1/public/enroll/{Uri.EscapeDataString(token)}";
        return $$"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Certificate Enrollment - {{System.Net.WebUtility.HtmlEncode(caName)}}</title>
            <style>
                * { box-sizing: border-box; margin: 0; padding: 0; }
                body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                       background: #0f172a; color: #e2e8f0; min-height: 100vh;
                       display: flex; align-items: center; justify-content: center; padding: 1rem; }
                .card { background: #1e293b; border-radius: 12px; padding: 2rem; max-width: 500px;
                        width: 100%; box-shadow: 0 4px 24px rgba(0,0,0,0.3); }
                h1 { font-size: 1.25rem; margin-bottom: 0.25rem; color: #f1f5f9; }
                .subtitle { color: #94a3b8; font-size: 0.875rem; margin-bottom: 1.5rem; }
                .badge { display: inline-block; background: #1d4ed8; color: #dbeafe; font-size: 0.75rem;
                         padding: 2px 8px; border-radius: 4px; margin-bottom: 1rem; }
                label { display: block; font-size: 0.875rem; color: #94a3b8; margin-bottom: 0.25rem; }
                textarea { width: 100%; min-height: 160px; background: #0f172a; border: 1px solid #334155;
                           color: #e2e8f0; border-radius: 8px; padding: 0.75rem; font-family: monospace;
                           font-size: 0.8rem; resize: vertical; }
                textarea:focus { outline: none; border-color: #3b82f6; }
                .hint { font-size: 0.75rem; color: #64748b; margin-top: 0.25rem; margin-bottom: 1rem; }
                .btn { width: 100%; padding: 0.75rem; border: none; border-radius: 8px; font-size: 1rem;
                       font-weight: 600; cursor: pointer; transition: background 0.2s; }
                .btn-primary { background: #2563eb; color: white; }
                .btn-primary:hover { background: #1d4ed8; }
                .btn-primary:disabled { background: #334155; color: #64748b; cursor: not-allowed; }
                .btn-download { background: #059669; color: white; margin-top: 0.75rem; }
                .btn-download:hover { background: #047857; }
                .result { margin-top: 1.5rem; }
                .result-success { background: #064e3b; border: 1px solid #059669; border-radius: 8px; padding: 1rem; }
                .result-error { background: #450a0a; border: 1px solid #dc2626; border-radius: 8px; padding: 1rem; }
                .result textarea { min-height: 120px; background: #022c22; border-color: #065f46; }
                .spinner { display: inline-block; width: 16px; height: 16px; border: 2px solid #64748b;
                           border-top-color: white; border-radius: 50%; animation: spin 0.6s linear infinite;
                           vertical-align: middle; margin-right: 0.5rem; }
                @keyframes spin { to { transform: rotate(360deg); } }
                .info-row { display: flex; justify-content: space-between; font-size: 0.8rem;
                            padding: 0.25rem 0; border-bottom: 1px solid #1e293b; }
                .info-label { color: #64748b; }
                .info-value { color: #e2e8f0; font-family: monospace; font-size: 0.75rem; }
            </style>
        </head>
        <body>
            <div class="card">
                <h1>{{System.Net.WebUtility.HtmlEncode(caName)}}</h1>
                <p class="subtitle">Certificate Enrollment</p>
                <span class="badge">{{System.Net.WebUtility.HtmlEncode(certType)}}</span>
                {{(subjectHint != null ? $"<p class=\"hint\">Subject must include: <strong>{System.Net.WebUtility.HtmlEncode(subjectHint)}</strong></p>" : "")}}

                <div id="form-section">
                    <label for="csr">Paste your CSR (PEM format)</label>
                    <textarea id="csr" placeholder="-----BEGIN CERTIFICATE REQUEST-----&#10;...&#10;-----END CERTIFICATE REQUEST-----"></textarea>
                    <p class="hint">Generate a CSR using: openssl req -new -newkey rsa:2048 -nodes -keyout key.pem -out csr.pem</p>
                    <button class="btn btn-primary" id="submit-btn">Submit CSR &amp; Get Certificate</button>
                </div>

                <div id="result-section" class="result" style="display:none;"></div>
            </div>
            <script nonce="{{nonce}}">
                document.getElementById('submit-btn').addEventListener('click', submitCSR);
                function el(tag, attrs, children) {
                    const e = document.createElement(tag);
                    if (attrs) Object.entries(attrs).forEach(([k, v]) => {
                        if (k === 'style' && typeof v === 'object') Object.assign(e.style, v);
                        else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
                        else e.setAttribute(k, v);
                    });
                    if (children) (Array.isArray(children) ? children : [children]).forEach(c => {
                        e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
                    });
                    return e;
                }
                function infoRow(label, value, extraStyle) {
                    const row = el('div', { class: 'info-row', style: extraStyle || {} });
                    row.appendChild(el('span', { class: 'info-label' }, label));
                    row.appendChild(el('span', { class: 'info-value' }, value));
                    return row;
                }
                async function submitCSR() {
                    const csrPem = document.getElementById('csr').value.trim();
                    if (!csrPem) { alert('Please paste a PEM-encoded CSR.'); return; }
                    if (!csrPem.includes('BEGIN CERTIFICATE REQUEST')) {
                        alert('CSR must be in PEM format (BEGIN CERTIFICATE REQUEST).'); return;
                    }
                    const btn = document.getElementById('submit-btn');
                    btn.disabled = true;
                    btn.textContent = '';
                    const spinner = el('span', { class: 'spinner' });
                    btn.appendChild(spinner);
                    btn.appendChild(document.createTextNode('Submitting...'));
                    try {
                        const resp = await fetch('/{{apiBase}}', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ csrPem: csrPem })
                        });
                        const data = await resp.json();
                        const section = document.getElementById('result-section');
                        section.style.display = 'block';
                        section.textContent = '';
                        if (resp.ok && data.status === 'issued') {
                            const wrapper = el('div', { class: 'result-success' });
                            wrapper.appendChild(el('p', { style: { fontWeight: '600', color: '#34d399', marginBottom: '0.5rem' } }, 'Certificate Issued'));
                            wrapper.appendChild(infoRow('Serial', data.serialNumber || '-'));
                            wrapper.appendChild(infoRow('Subject', data.subject || '-'));
                            wrapper.appendChild(infoRow('Valid Until', new Date(data.notAfter).toLocaleDateString(), { marginBottom: '0.75rem' }));
                            wrapper.appendChild(el('label', null, 'Certificate (PEM)'));
                            const ta = el('textarea', { readonly: 'readonly' });
                            ta.value = data.certificatePem || '';
                            ta.addEventListener('click', function() { this.select(); });
                            wrapper.appendChild(ta);
                            const dlBtn = el('button', { class: 'btn btn-download', onclick: function() { downloadCert(); } }, 'Download Certificate');
                            wrapper.appendChild(dlBtn);
                            const cpBtn = el('button', { class: 'btn btn-primary', style: { marginTop: '0.5rem' } }, 'Copy to Clipboard');
                            cpBtn.addEventListener('click', function() { copyCert(this); });
                            wrapper.appendChild(cpBtn);
                            section.appendChild(wrapper);
                            window._certPem = data.certificatePem;
                            window._certSubject = data.subject || 'certificate';
                        } else if (resp.status === 202) {
                            const wrapper = el('div', { class: 'result-success' });
                            wrapper.appendChild(el('p', { style: { fontWeight: '600', color: '#fbbf24' } }, 'Pending Approval'));
                            wrapper.appendChild(el('p', { style: { fontSize: '0.875rem', color: '#94a3b8', marginTop: '0.5rem' } }, data.message || ''));
                            section.appendChild(wrapper);
                        } else {
                            const wrapper = el('div', { class: 'result-error' });
                            wrapper.appendChild(el('p', { style: { fontWeight: '600', color: '#f87171' } }, 'Error'));
                            wrapper.appendChild(el('p', { style: { fontSize: '0.875rem', color: '#fca5a5', marginTop: '0.5rem' } }, data.error || 'Unknown error'));
                            section.appendChild(wrapper);
                        }
                    } catch (e) {
                        const section = document.getElementById('result-section');
                        section.style.display = 'block';
                        section.textContent = '';
                        const wrapper = el('div', { class: 'result-error' });
                        wrapper.appendChild(el('p', { style: { color: '#f87171' } }, 'Network error: ' + e.message));
                        section.appendChild(wrapper);
                    }
                    btn.disabled = false;
                    btn.textContent = 'Submit CSR & Get Certificate';
                }
                function downloadCert() {
                    if (!window._certPem) return;
                    const cn = (window._certSubject || 'certificate').replace(/.*CN=([^,]+).*/, '$1').trim();
                    const blob = new Blob([window._certPem], { type: 'application/x-pem-file' });
                    const a = document.createElement('a');
                    a.href = URL.createObjectURL(blob);
                    a.download = cn + '.pem';
                    a.click();
                }
                function copyCert(btnEl) {
                    if (!window._certPem) return;
                    navigator.clipboard.writeText(window._certPem).then(() => {
                        btnEl.textContent = 'Copied!';
                        setTimeout(() => btnEl.textContent = 'Copy to Clipboard', 2000);
                    });
                }
            </script>
        </body>
        </html>
        """;
    }

    /// <summary>
    /// Builds a minimal error page for invalid token scenarios.
    /// </summary>
    private static string BuildErrorPage(string message)
    {
        return $$"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Enrollment Error</title>
            <style>
                body { font-family: -apple-system, sans-serif; background: #0f172a; color: #e2e8f0;
                       display: flex; align-items: center; justify-content: center; min-height: 100vh; }
                .card { background: #1e293b; border-radius: 12px; padding: 2rem; max-width: 400px;
                        text-align: center; }
                .icon { font-size: 3rem; margin-bottom: 1rem; }
                h1 { font-size: 1.25rem; color: #f87171; margin-bottom: 0.5rem; }
                p { color: #94a3b8; font-size: 0.875rem; }
            </style>
        </head>
        <body>
            <div class="card">
                <div class="icon">&#9888;</div>
                <h1>Enrollment Unavailable</h1>
                <p>{{System.Net.WebUtility.HtmlEncode(message)}}</p>
            </div>
        </body>
        </html>
        """;
    }
}

/// <summary>
/// A certificate signing request submitted with an enrollment token.
/// </summary>
public class QrEnrollmentRequest
{
    /// <summary>The certificate signing request: PKCS#10, PEM-encoded.</summary>
    public string CsrPem { get; set; } = string.Empty;
}

/// <summary>What a client needs to show an enrollment form for an enrollment token.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CaName">The CA that issues for the token; null when it cannot be found.</param>
/// <param name="CertProfileName">The certificate profile the token issues under; null when it names none.</param>
/// <param name="CertProfileDescription">That certificate profile's description; null when it names none.</param>
/// <param name="SigningProfileName">The signing profile the token issues with; null when it names none.</param>
/// <param name="SubjectRestriction">The patterns the CSR subject must match; null when unrestricted.</param>
/// <param name="SanRestriction">The DNS-name patterns every SAN must fall under; null when unrestricted.</param>
/// <param name="ExpiresAt"/>
/// <param name="UsesRemaining">How many uses are left; null for a token with no use limit.</param>
public sealed record PublicEnrollmentTokenInfo(
    string? CaName,
    string? CertProfileName,
    string? CertProfileDescription,
    string? SigningProfileName,
    string? SubjectRestriction,
    string? SanRestriction,
    DateTime ExpiresAt,
    int? UsesRemaining);

/// <summary>A certificate issued at once through the public enrollment page.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Status">Always <c>issued</c>.</param>
/// <param name="CertificatePem">The issued certificate, in PEM.</param>
/// <param name="SerialNumber">The certificate's serial number, in hex.</param>
/// <param name="Subject">The certificate's subject DN.</param>
/// <param name="NotBefore"/>
/// <param name="NotAfter"/>
public sealed record PublicEnrollmentIssued(
    string Status,
    string CertificatePem,
    string? SerialNumber,
    string? Subject,
    DateTime NotBefore,
    DateTime? NotAfter);

/// <summary>A certificate request made through the public enrollment page that waits for an administrator's approval.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Status">Always <c>pending_approval</c>.</param>
/// <param name="Message">A sentence for the person enrolling.</param>
/// <param name="CsrId">The id of the stored certificate request.</param>
public sealed record PublicEnrollmentPending(
    string Status,
    string Message,
    Guid CsrId);
