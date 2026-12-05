using ModularCA.Shared.Authorization;
using ModularCA.Auth.Authorization;
using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using Serilog;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using System.Text.Json;
using System.ComponentModel.DataAnnotations;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.User;

/// <summary>
/// User endpoints for submitting and viewing certificate signing requests,
/// including CSR parsing and profile validation.
/// </summary>
[ApiController]
[Route("api/v1/user/requests")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class UserCertSignRequestController(
    ICsrService csrService,
    ICertificateStore certService,
    ICurrentUserService currentUser,
    ModularCADbContext db,
    IProfileResolutionService profiles,
    IHeldKeyService heldKeys
) : ControllerBase
{
    private readonly ICsrService _csrService = csrService;
    private readonly ICertificateStore _certService = certService;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly ModularCADbContext _db = db;
    private readonly IHeldKeyService _heldKeys = heldKeys;

    /// <summary>
    /// Lists all certificate signing requests submitted by the authenticated user, ordered by most recent first.
    /// </summary>
    [HttpGet]
    [Authorize(Policy = "CaUser")]
    public async Task<IActionResult> GetMyRequests()
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var requests = await _db.CertificateRequests
            .Where(r => r.RequestorUserId == _currentUser.User.Id)
            .OrderByDescending(r => r.SubmittedAt)
            .Select(r => new
            {
                r.Id,
                SubjectDN = r.Subject,
                r.Status,
                r.SubmittedAt,
                r.CertProfileId,
                r.SigningProfileId,
                IssuedCertificateSerial = r.IssuedCertificate != null ? r.IssuedCertificate.SerialNumber : null,
                // Whether the CA still holds the key it generated for this request, and when it
                // was handed over; the My Requests page offers the .pfx from these.
                KeyHeld = r.HeldPrivateKey != null,
                r.HeldKeyDeliveredAt,
            })
            .ToListAsync();

        return Ok(requests);
    }

    /// <summary>
    /// Downloads the caller's issued request as one PKCS#12: the certificate, its chain and the
    /// private key the CA held for it, under the caller's password. The held key is deleted in
    /// the same save. The request must belong to the caller; step-up MFA is required as for
    /// certificate export. Answers 409 with the reason when the certificate is not issued yet,
    /// the key was already delivered, or no key was ever held.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id:guid}/pkcs12")]
    [Authorize(Policy = "CaUser")]
    [RequireStepUp(StepUpOps.ExportCert, "id")]
    public async Task<IActionResult> DownloadPkcs12(Guid id, [FromBody] HeldKeyPkcs12Request request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var delivery = await _heldKeys.DeliverAsync(id, request.Password,
            new HeldKeyRequester(_currentUser.User.Id, _currentUser.User.Username, HttpContext.Connection.RemoteIpAddress?.ToString(), MustOwnRequest: true));
        return HeldKeyDeliveryResults.ToResult(this, delivery);
    }

    /// <summary>
    /// The other form of the one delivery: the private key the CA held for the caller's issued
    /// request, encrypted to one of the caller's own ML-KEM-768 or ML-KEM-1024 certificates (a key
    /// they made and proved by challenge), as CMS AuthEnvelopedData (<c>application/cms</c>). The
    /// held key is deleted in the same save; after this or the PKCS#12 download the key is gone.
    /// Same rights as <see cref="DownloadPkcs12"/>; 400 with the reason when the recipient
    /// certificate is refused (<see cref="KemRecipientResolver"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id:guid}/key-cms")]
    [Authorize(Policy = "CaUser")]
    [RequireStepUp(StepUpOps.ExportCert, "id")]
    public async Task<IActionResult> DownloadKeyCms(Guid id, [FromBody] HeldKeyCmsRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var delivery = await _heldKeys.DeliverToRecipientAsync(id, request.RecipientSerial,
            new HeldKeyRequester(_currentUser.User.Id, _currentUser.User.Username, HttpContext.Connection.RemoteIpAddress?.ToString(), MustOwnRequest: true));
        return HeldKeyDeliveryResults.ToResult(this, delivery);
    }

    /// <summary>
    /// The caller's own certificates a held key may be encrypted to (<see cref="KemRecipientResolver.EligibleAsync"/>):
    /// ML-KEM-768 or ML-KEM-1024, issued here to the caller's request proven by challenge, unrevoked
    /// and within validity. Own rows only.
    /// </summary>
    [HttpGet("kem-recipients")]
    [Authorize(Policy = "CaUser")]
    public async Task<IActionResult> GetKemRecipients()
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        return Ok(await new KemRecipientResolver(_db).EligibleAsync(_currentUser.User.Id, HttpContext.RequestAborted));
    }

    /// <summary>
    /// Generates a certificate signing request with a key pair the server generates. The
    /// private key is held on the request until the certificate is issued and downloaded as
    /// PKCS#12 from <c>{id}/pkcs12</c>; it is not in this response. The request names its
    /// request profile (400 without one) and is held to it (<see cref="RequestProfileEnforcement"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "request.SigningProfileId")]
    public async Task<IActionResult> Generate([FromBody] CreateCsrRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        if (request.RequestProfileId is not Guid requestProfileId)
            return BadRequest(new { error = RequestProfileRequired });
        request.SubjectName = await new RequestProfileEnforcement(_db, profiles).SettleSubjectNameAsync(
            requestProfileId, request.CertificateProfileId, request.SigningProfileId, selfService: true,
            request.SubjectName, request.SubjectAlternativeNames);
        var generated = await _csrService.GenerateCsrAsync(request, _currentUser.User.Id);
        return Ok(new { csrId = generated.RequestId, csr = generated.CsrPem, keyHeld = generated.KeyHeld });
    }

    private const string RequestProfileRequired = "A request profile is required: name the one this request is made under as requestProfileId.";

    /// <summary>What request-with-key answers for an ML-KEM key, which no CSR is made for.</summary>
    internal const string KeyEstablishmentSubmittedMessage =
        "Certificate request submitted with a server-generated ML-KEM key pair. An ML-KEM key cannot sign, so no CSR was made. "
        + "The CA holds the private key until the certificate is issued; download the certificate and key as one .pfx from My Requests once it is approved.";

    /// <summary>
    /// Submits a CSR the requester generated. The request names its request profile (400 without
    /// one); the CSR's names, with the overrides applied, are held to it, and the fields it
    /// fixes or gives a default for are added to the overrides.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("upload")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "request.SigningProfileId")]
    public async Task<IActionResult> UploadCsrRequest([FromBody] UploadCsrRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        if (request.RequestProfileId is not Guid requestProfileId)
            return BadRequest(new { error = RequestProfileRequired });
        var subjectOverrides = await new RequestProfileEnforcement(_db, profiles).SettleUploadAsync(
            requestProfileId, request.CertificateProfileId, request.SigningProfileId, selfService: true,
            request.Pem, request.SubjectOverrides, request.SanOverrides);
        var pem = await _csrService.UploadCsrAsync(request.Pem, request.CertificateProfileId, request.SigningProfileId, _currentUser.User.Id,
            subjectOverrides, request.SanOverrides, requestProfileId: requestProfileId);
        if (pem == null)
            return BadRequest(new { error = "Failed to upload CSR" });
        return Ok();
    }

    /// <summary>What the KEM request endpoint answers once the request is stored.</summary>
    internal const string KemRequestSubmittedMessage =
        "Certificate request submitted for your ML-KEM key. The CA never had the private key, so there is no .pfx: download the certificate from My Certificates once it is issued.";

    /// <summary>
    /// The first step of proving possession of an ML-KEM key the holder made (a challenge
    /// specific to this product; no standard defines one outside CMP). The key, given as PEM or
    /// base64 DER, is decoded through <see cref="ModularCA.Shared.Signing.KeyCodec"/> (FIPS 203 input checks; 400 for a
    /// malformed or non-ML-KEM key), encapsulated to, and answered with the ciphertext and a token
    /// sealing the shared secret, the key's hash, the caller and a ten-minute expiry
    /// (<see cref="KemPossessionChallenge"/>). Nothing is stored. Needs <c>cert.request</c> on any CA.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("kem/challenge")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.AnyCa)]
    public async Task<IActionResult> KemChallenge([FromBody] KemChallengeRequest request, [FromServices] KemPossessionChallenge challenges)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        var (key, der) = KemPossessionChallenge.ReadKey(request.SubjectPublicKeyInfo);
        var issued = challenges.Issue(key, der, _currentUser.User.Id);
        return Ok(new
        {
            token = issued.Token,
            ciphertext = Convert.ToBase64String(issued.Ciphertext),
            algorithm = issued.Algorithm,
            expiresAt = issued.ExpiresAt,
        });
    }

    /// <summary>
    /// The second step: a request for a certificate over the holder's ML-KEM key, with the token
    /// and <c>proof = HMAC-SHA-256(shared secret, token)</c>. The token is opened and checked
    /// (this instance's, unexpired, the caller's, for this key) and the proof compared in
    /// constant time (<see cref="KemPossessionChallenge.Check"/>); 400 with MCA-REQ-007 otherwise.
    /// The names and profiles are held to the request profile as request-with-key holds them,
    /// then the row is written by <see cref="ICsrService.SubmitKeyEstablishmentRequestAsync"/>
    /// with proof <c>KemChallenge</c> and no held key; the challenge is spent once, through the
    /// atomic replay guard, only after every other check passed. Audited as CsrSubmitted with the
    /// key algorithm; the token, proof and secret are never recorded.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("kem")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "request.SigningProfileId")]
    public async Task<IActionResult> SubmitKemRequest(
        [FromBody] KemRequestSubmission request,
        [FromServices] KemPossessionChallenge challenges,
        [FromServices] ModularCA.Auth.Services.IReplayGuard replayGuard,
        [FromServices] IAuditService audit)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        if (request.RequestProfileId is not Guid requestProfileId)
            return BadRequest(new { error = RequestProfileRequired });

        var userId = _currentUser.User.Id;
        var (key, der) = KemPossessionChallenge.ReadKey(request.SubjectPublicKeyInfo);
        var accepted = challenges.Check(request.Token, der, userId, request.Proof);

        var sans = (request.SanOverrides ?? []).Where(s => !string.IsNullOrWhiteSpace(s.Value)).ToList();
        var subject = await new RequestProfileEnforcement(_db, profiles).SettleKeyRequestAsync(
            requestProfileId, request.CertificateProfileId, request.SigningProfileId, selfService: true,
            request.SubjectOverrides ?? [], sans);
        var subjectDn = string.Join(",", subject.Where(kvp => !string.IsNullOrWhiteSpace(kvp.Value))
            .Select(kvp => $"{kvp.Key}={EscapeDnValue(kvp.Value)}"));
        if (string.IsNullOrWhiteSpace(subjectDn))
            return BadRequest(new { error = "Subject DN must contain at least one field." });
        foreach (var san in sans)
        {
            try { SanGeneralNames.Build(san.Type, san.Value); }
            catch (ArgumentException ex) { return BadRequest(new { error = $"Subject alternative name '{san.Type}: {san.Value}' is not valid: {ex.Message}" }); }
        }

        var algorithm = ModularCA.Shared.Signing.Kem.MlKem.NameOf(key);
        var requestId = await _csrService.SubmitKeyEstablishmentRequestAsync(new KeyEstablishmentRequest
        {
            SubjectDn = subjectDn,
            SubjectAlternativeNames = sans.Select(s => ModularCA.Core.Helpers.SanOverrideJson.Format(s.Type ?? string.Empty, s.Value)).ToList(),
            SubjectOverrides = subject,
            SanOverrides = sans.Select(s => new SanOverride { Type = s.Type, Value = s.Value }).ToList(),
            KeyAlgorithm = algorithm,
            CertProfileId = request.CertificateProfileId,
            SigningProfileId = request.SigningProfileId,
            RequestProfileId = requestProfileId,
        }, der, userId, () => replayGuard.TryClaimAsync(KemPossessionChallenge.ClaimKey(accepted.ChallengeId), KemPossessionChallenge.ClaimLifetime));

        await audit.LogAsync(AuditActionType.CsrSubmitted, userId, _currentUser.User.Username,
            "CertificateRequest", requestId.ToString(),
            new { Source = "KemChallenge", KeyAlgorithm = algorithm, KeyHeld = false, RequestProfileId = requestProfileId },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        return Ok(new
        {
            message = KemRequestSubmittedMessage,
            requestId,
            keyHeld = false,
            certificateIssued = false,
            algorithm,
        });
    }

    /// <summary>
    /// Requests a certificate with a server-generated key pair. The server generates the key,
    /// builds a PKCS#10 CSR and submits it for approval; the certificate is NOT issued
    /// immediately, an admin must approve and issue it. The private key is held on the request
    /// under Data Protection until then, and delivered once as PKCS#12 with the certificate
    /// from <c>{id}/pkcs12</c>; it is not in this response. For an ML-KEM key, which cannot sign
    /// a CSR, the request holds the public key instead
    /// (<see cref="ICsrService.GenerateKeyEstablishmentRequestAsync"/>) and <c>csr</c> is null.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("request-with-key")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "req.SigningProfileId")]
    public async Task<IActionResult> RequestWithServerKey([FromBody] IssueWithKeyRequest req)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (req.Subject == null || req.Subject.Count == 0)
            return BadRequest(new { error = "Subject fields are required." });
        if (req.CertProfileId == Guid.Empty)
            return BadRequest(new { error = "Certificate profile ID is required." });
        if (req.SigningProfileId == Guid.Empty)
            return BadRequest(new { error = "Signing profile ID is required." });

        // Validate signing profile exists and user has access to its CA
        var signingProfile = await _db.SigningProfiles.AsNoTracking()
            .FirstOrDefaultAsync(sp => sp.Id == req.SigningProfileId);
        if (signingProfile == null)
            return BadRequest(new { error = "Signing profile not found." });

        if (signingProfile.IssuerId != null)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking()
                .FirstOrDefaultAsync(c => c.CertificateId == signingProfile.IssuerId);
            if (ca != null)
            {
                if (!SpaceFence.From(HttpContext, Capabilities.CertRequest).Allows(ca.SpaceId))
                    return BadRequest(new { error = "You do not have access to the CA associated with this signing profile." });
            }
        }

        if (req.RequestProfileId is not Guid requestProfileId)
            return BadRequest(new { error = RequestProfileRequired });
        req.Subject = await new RequestProfileEnforcement(_db, profiles).SettleKeyRequestAsync(
            requestProfileId, req.CertProfileId, req.SigningProfileId, selfService: true, req.Subject, req.Sans);

        // An ML-KEM key cannot sign a CSR: its request holds the public key instead.
        if (KeyAlgorithmPolicy.IsKeyEstablishmentOnly(req.KeyAlgorithm))
        {
            var kemSubjectDn = string.Join(",", req.Subject.Where(kvp => !string.IsNullOrWhiteSpace(kvp.Value))
                .Select(kvp => $"{kvp.Key}={EscapeDnValue(kvp.Value)}"));
            if (string.IsNullOrWhiteSpace(kemSubjectDn))
                return BadRequest(new { error = "Subject DN must contain at least one field." });
            foreach (var san in req.Sans ?? [])
            {
                if (string.IsNullOrWhiteSpace(san.Value)) continue;
                try { SanGeneralNames.Build(san.Type, san.Value); }
                catch (ArgumentException ex) { return BadRequest(new { error = $"Subject alternative name '{san.Type}: {san.Value}' is not valid: {ex.Message}" }); }
            }
            var kemRequestId = await _csrService.GenerateKeyEstablishmentRequestAsync(
                ModularCA.API.Controllers.v1.Admin.AdminIssuanceController.KeyEstablishmentRequestOf(req, kemSubjectDn, requestProfileId, withValidity: false),
                _currentUser.User.Id);
            return Ok(new
            {
                message = KeyEstablishmentSubmittedMessage,
                requestId = kemRequestId,
                keyHeld = true,
                certificateIssued = false,
                csr = (string?)null,
            });
        }

        string? signatureAlgorithm;
        try
        {
            signatureAlgorithm = KeyAlgorithmPolicy.ResolveSignatureAlgorithm(req.KeyAlgorithm, req.KeySize);
        }
        catch (ArgumentException)
        {
            signatureAlgorithm = null;
        }
        if (signatureAlgorithm == null)
            return BadRequest(new { error = $"Unsupported key algorithm: {req.KeyAlgorithm}" });

        // Build subject DN (escape values per RFC 4514 to prevent DN injection)
        var dnParts = req.Subject.Where(kvp => !string.IsNullOrWhiteSpace(kvp.Value))
            .Select(kvp => $"{kvp.Key}={EscapeDnValue(kvp.Value)}");
        var subjectDn = string.Join(",", dnParts);
        if (string.IsNullOrWhiteSpace(subjectDn))
            return BadRequest(new { error = "Subject DN must contain at least one field." });

        var keySize = req.KeyAlgorithm.ToUpperInvariant() == "ED25519" ? "Ed25519" : req.KeySize;
        var keyPair = KeyGenerationUtil.GenerateKeyPair(req.KeyAlgorithm, keySize);

        // Build PKCS#10 CSR
        var subject = new X509Name(subjectDn);
        DerSet? attributes = null;

        if (req.Sans != null && req.Sans.Count > 0)
        {
            var sanGeneralNames = new List<GeneralName>();
            foreach (var san in req.Sans)
            {
                // The same builder the admin path uses: a type it does not know (or a malformed
                // value) is refused, where this loop used to turn it into a DNS name silently.
                try { sanGeneralNames.Add(SanGeneralNames.Build(san.Type, san.Value)); }
                catch (ArgumentException ex) { return BadRequest(new { error = $"Subject alternative name '{san.Type}: {san.Value}' is not valid: {ex.Message}" }); }
            }
            var sanExtension = new GeneralNames(sanGeneralNames.ToArray());
            var extGen = new X509ExtensionsGenerator();
            extGen.AddExtension(X509Extensions.SubjectAlternativeName, false, sanExtension);
            var attr = new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extGen.Generate()));
            attributes = new DerSet(attr);
        }

        var csr = ModularCA.Shared.Signing.CertificationRequests.CreateSelfSigned(
            ModularCA.Shared.Signing.SignatureAlgorithm.FromName(signatureAlgorithm), subject, keyPair, attributes);

        string csrPem;
        using (var sw = new StringWriter())
        {
            var pemWriter = new PemWriter(sw);
            pemWriter.WriteObject(csr);
            csrPem = sw.ToString();
        }

        var sanOverrides = req.Sans?.Where(s => !string.IsNullOrWhiteSpace(s.Value))
            .Select(s => new SanOverride { Type = s.Type, Value = s.Value }).ToList();

        // Upload through the standard CSR pipeline (validates, stores entity)
        await _csrService.UploadCsrAsync(csrPem, req.CertProfileId, req.SigningProfileId,
            _currentUser.User.Id, req.Subject, sanOverrides, requestProfileId: requestProfileId);

        var csrEntity = await _db.CertificateRequests
            .Where(c => c.CSR == csrPem && c.RequestorUserId == _currentUser.User.Id)
            .OrderByDescending(c => c.SubmittedAt)
            .FirstOrDefaultAsync();
        if (csrEntity == null)
            return StatusCode(500, new { error = "Failed to locate the uploaded CSR entity." });

        // The key is held on the request, wrapped, until the certificate is issued and the
        // PKCS#12 is downloaded from My Requests. It is not in this response.
        await _heldKeys.HoldAsync(csrEntity.Id, keyPair.Private, req.KeyAlgorithm);

        return Ok(new
        {
            message = "Certificate request submitted with a server-generated key pair. The CA holds the private key until the certificate is issued; download the certificate and key as one .pfx from My Requests once it is approved.",
            requestId = csrEntity.Id,
            keyHeld = true,
            certificateIssued = false,
            csr = csrPem,
        });
    }

    /// <summary>
    /// Pre-flight: the keys the CA may generate for a request under a signing profile and
    /// certificate profile, and the ones the pair refuses with the reason for each. Needs
    /// <c>cert.request</c> on the signing profile's CA, inside the caller's space fence.
    /// </summary>
    /// <param name="signingProfileId">The signing profile the request would name.</param>
    /// <param name="certProfileId">The certificate profile the request would name.</param>
    /// <param name="keyOptions">Resolves the answer.</param>
    [HttpGet("key-options")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "signingProfileId")]
    public async Task<IActionResult> GetKeyOptions(
        [FromQuery] Guid signingProfileId,
        [FromQuery] Guid certProfileId,
        [FromServices] IServerKeyOptionsService keyOptions)
    {
        var issuerId = await _db.SigningProfiles.AsNoTracking()
            .Where(sp => sp.Id == signingProfileId)
            .Select(sp => sp.IssuerId)
            .FirstOrDefaultAsync();
        if (issuerId != null)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking()
                .FirstOrDefaultAsync(c => c.CertificateId == issuerId);
            if (ca != null && !SpaceFence.From(HttpContext, Capabilities.CertRequest).Allows(ca.SpaceId))
                return NotFound(new { error = "Signing profile or certificate profile not found." });
        }

        var options = await keyOptions.ResolveAsync(signingProfileId, certProfileId, HttpContext.RequestAborted);
        if (options == null)
            return NotFound(new { error = "Signing profile or certificate profile not found." });

        return Ok(options);
    }

    /// <summary>
    /// Parses a PEM-encoded CSR and returns subject, SANs, key info, and signature validation.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("parse-csr")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.AnyCa)]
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
            Log.Warning(ex, "Failed to parse CSR in user CSR detail endpoint");
            return BadRequest(new { error = "Failed to parse CSR. The submitted data may be malformed." });
        }
    }

    /// <summary>
    /// Validates parsed CSR subject and SAN fields against a request profile's rules.
    /// Preview only (nothing is stored), but the patterns are operator-authored and the values are
    /// caller-supplied, so matching goes through <see cref="ProfileRegex"/> under a bounded timeout.
    /// A pattern that times out or does not compile is reported as an error against the profile —
    /// never as "valid" — so a broken profile is visible here instead of previewing as a pass.
    /// Requirements and per-type SAN rules are compared ignoring case (<see cref="RequestProfileRules"/>), as issuance compares them.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("validate-against-profile")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.AnyCa)]
    public async Task<IActionResult> ValidateAgainstProfile([FromBody] ValidateAgainstProfileRequest request)
    {
        // The rules issuance applies are the effective profile's, after inheritance; validating
        // against the profile's own rows let the form and the CA disagree for every profile
        // that inherits from a system profile.
        if (!await SpaceFence.From(HttpContext, Capabilities.CertRequest).AllowsRequestProfileAsync(_db, request.RequestProfileId))
            return NotFound(new { error = "Request profile not found." });
        Core.Models.EffectiveRequestProfile profile;
        try { profile = await profiles.ResolveRequestProfileAsync(request.RequestProfileId); }
        catch (InvalidOperationException) { return NotFound(new { error = "Request profile not found." }); }

        // Read whatever the case of the stored keys: bootstrap writes camel case, the console Pascal case.
        var dnRules = JsonSerializer.Deserialize<List<SubjectDnFieldRule>>(profile.SubjectDnRules, SafeJsonOptions.Stored) ?? new();
        var sanRules = JsonSerializer.Deserialize<SanRules>(profile.SanRules, SafeJsonOptions.Stored) ?? new();

        var response = new ValidateAgainstProfileResponse { Valid = true };

        foreach (var rule in dnRules)
        {
            var hasValue = request.Subject.TryGetValue(rule.Field, out var value) && !string.IsNullOrWhiteSpace(value);
            var result = new FieldValidationResult { Field = rule.Field };

            if (RequestProfileRules.IsForbidden(rule.Requirement))
            {
                result.Status = hasValue ? "error" : "valid";
                result.Message = hasValue ? "This field is not allowed by the profile." : "Forbidden (correctly absent).";
                if (hasValue) response.Valid = false;
            }
            else if (RequestProfileRules.IsRequired(rule.Requirement))
            {
                if (!hasValue) { result.Status = "error"; result.Message = "This field is required."; response.Valid = false; }
                else { result = ValidateFieldValue(rule, value!); if (result.Status == "error") response.Valid = false; }
            }
            else
            {
                if (!hasValue) { result.Status = "warning"; result.Message = "Optional field, not provided."; }
                else { result = ValidateFieldValue(rule, value!); if (result.Status == "error") response.Valid = false; }
            }
            response.FieldResults.Add(result);
        }

        foreach (var kvp in request.Subject)
        {
            if (!string.IsNullOrWhiteSpace(kvp.Value) && !dnRules.Any(r => r.Field == kvp.Key))
                response.FieldResults.Add(new FieldValidationResult { Field = kvp.Key, Status = "warning", Message = "No rule defined for this field in the profile." });
        }

        var sanCountsByType = new Dictionary<string, int>();
        foreach (var san in request.Sans)
        {
            var sanResult = new SanValidationResult { Type = san.Type, Value = san.Value };
            if (!sanRules.AllowedTypes.Contains(san.Type, StringComparer.OrdinalIgnoreCase))
            {
                sanResult.Status = "error"; sanResult.Message = $"SAN type '{san.Type}' is not allowed."; response.Valid = false;
            }
            else if (RequestProfileRules.TryGetSanRule(sanRules, san.Type, out var typeRule) && !string.IsNullOrWhiteSpace(typeRule.Regex))
            {
                // Bounded, fail-closed match. A pattern that cannot be evaluated used to report
                // "valid" so as not to penalise the user; that presented a broken profile as a
                // passing one, so it is now an error that names the profile as the cause.
                switch (ProfileRegex.Evaluate(san.Value, typeRule.Regex))
                {
                    case ProfileRegexOutcome.Match:
                        sanResult.Status = "valid";
                        break;
                    case ProfileRegexOutcome.NoMatch:
                        sanResult.Status = "error";
                        sanResult.Message = $"Does not match pattern: {typeRule.Regex}";
                        response.Valid = false;
                        break;
                    default:
                        Log.Warning(
                            "ValidateAgainstProfile: SAN pattern for type '{SanType}' in profile {ProfileId} could not be evaluated ('{Pattern}'); reporting as unevaluable.",
                            san.Type, request.RequestProfileId, typeRule.Regex);
                        sanResult.Status = "error";
                        sanResult.Message = $"The profile's pattern for SAN type '{san.Type}' could not be evaluated (invalid or too slow); this value could not be validated. Ask an administrator to review the profile.";
                        response.Valid = false;
                        break;
                }
            }
            else { sanResult.Status = "valid"; }

            // Type-shape gate: see Admin controller comment. Catches IP/DNS swaps so
            // BouncyCastle's GeneralName ctor doesn't throw at issuance time.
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

            sanCountsByType.TryGetValue(san.Type, out var count);
            sanCountsByType[san.Type] = count + 1;
            response.SanResults.Add(sanResult);
        }

        foreach (var kvp in sanCountsByType)
        {
            if (RequestProfileRules.TryGetSanRule(sanRules, kvp.Key, out var typeRule) && kvp.Value > typeRule.MaxCount)
            {
                foreach (var sr in response.SanResults.Where(s => s.Type == kvp.Key).Reverse().Take(kvp.Value - typeRule.MaxCount))
                { sr.Status = "error"; sr.Message = $"Exceeds max count of {typeRule.MaxCount} for {kvp.Key}."; response.Valid = false; }
            }
        }

        if (sanRules.Required && request.Sans.Count == 0)
        {
            response.SanResults.Add(new SanValidationResult { Type = "", Value = "", Status = "error", Message = "At least one SAN is required." });
            response.Valid = false;
        }

        return Ok(response);
    }

    /// <summary>
    /// Escapes DN special characters in a value per RFC 4514.
    /// </summary>
    private static string EscapeDnValue(string value)
    {
        return value
            .Replace("\\", "\\\\")
            .Replace(",", "\\,")
            .Replace("+", "\\+")
            .Replace("\"", "\\\"")
            .Replace("<", "\\<")
            .Replace(">", "\\>")
            .Replace(";", "\\;");
    }

    /// <summary>
    /// Validates a subject DN field value against its profile rule.
    /// A malformed admin-supplied regex (bad escape, unterminated group) previously had its
    /// <see cref="ArgumentException"/> swallowed, which meant the rule was treated as passing —
    /// effectively matching everything. The fail-closed contract is: any pattern that cannot be
    /// evaluated marks the field as an error so the profile author can fix it.
    /// Matching goes through <see cref="ProfileRegex"/>, which also bounds the match with a
    /// timeout — without one, an operator pattern with nested quantifiers plus a crafted field
    /// value pins a CPU core (ReDoS), and a timeout now lands in the same fail-closed branch as an
    /// uncompilable pattern rather than being reported as a pass.
    /// </summary>
    private static FieldValidationResult ValidateFieldValue(SubjectDnFieldRule rule, string value)
    {
        var result = new FieldValidationResult { Field = rule.Field, Status = "valid" };
        if (rule.MaxLength.HasValue && value.Length > rule.MaxLength.Value)
        { result.Status = "error"; result.Message = $"Exceeds max length of {rule.MaxLength.Value}."; return result; }
        if (!string.IsNullOrWhiteSpace(rule.Regex))
        {
            switch (ProfileRegex.Evaluate(value, rule.Regex))
            {
                case ProfileRegexOutcome.Match:
                    break;
                case ProfileRegexOutcome.NoMatch:
                    result.Status = "error";
                    result.Message = $"Does not match pattern: {rule.Regex}";
                    return result;
                default:
                    Log.Warning(
                        "ValidateFieldValue: profile regex for field '{Field}' pattern '{Pattern}' could not be evaluated (invalid or timed out); failing closed (rejecting value).",
                        rule.Field, rule.Regex);
                    result.Status = "error";
                    result.Message = $"Profile regex for field '{rule.Field}' could not be evaluated; value cannot be validated.";
                    return result;
            }
        }
        if (!string.IsNullOrWhiteSpace(rule.FixedValue) && value != rule.FixedValue)
        { result.Status = "error"; result.Message = $"Must be '{rule.FixedValue}' (fixed by profile)."; return result; }
        return result;
    }
}

/// <summary>Request body for the CSR parse endpoint.</summary>
public class ParseCsrRequest
{
    /// <summary>The PKCS#10 certificate signing request, PEM-encoded; at most 65,536 characters.</summary>
    [Required, MaxLength(65536)]
    public string Pem { get; set; } = string.Empty;
}
