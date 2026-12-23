using ModularCA.Shared.Authorization;
using ModularCA.Auth.Authorization;
using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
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
    IHeldKeyService heldKeys,
    IAuditService auditService
) : ControllerBase
{
    private readonly ICsrService _csrService = csrService;
    private readonly ICertificateStore _certService = certService;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly ModularCADbContext _db = db;
    private readonly IHeldKeyService _heldKeys = heldKeys;
    private readonly IAuditService _audit = auditService;

    /// <summary>
    /// Lists the certificate requests the caller has submitted, newest first.
    /// </summary>
    /// <remarks>
    /// Each row has the request id, <c>subjectDN</c> (the subject the certificate gets or got, with
    /// the changes made to the request's names applied), <c>status</c>, <c>submittedAt</c>, the
    /// certificate and signing profile ids, <c>issuedCertificateSerial</c> (null until a
    /// certificate is issued), <c>keyHeld</c> (whether the CA still holds a key it generated for
    /// the request), <c>heldKeyDeliveredAt</c> (when that key was downloaded, if it was) and
    /// <c>requiresApproval</c> (whether it waits for approval rather than only for an operator to
    /// issue it).
    /// </remarks>
    [HttpGet]
    [Authorize(Policy = "CaUser")]
    [ProducesResponseType(typeof(List<CsrUserRequestItem>), 200)]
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
                r.Subject,
                r.SubjectOverrides,
                // Read only where a changed subject is worked out from them; the list is not paged.
                SubjectAlternativeNames = r.SubjectOverrides != null && r.SubjectOverrides != "" ? r.SubjectAlternativeNames : null,
                CSR = r.SubjectOverrides != null && r.SubjectOverrides != "" ? r.CSR : null,
                SubjectPublicKeyInfo = r.SubjectOverrides != null && r.SubjectOverrides != "" ? r.SubjectPublicKeyInfo : null,
                r.Status,
                r.SubmittedAt,
                r.CertProfileId,
                r.SigningProfileId,
                IssuedCertificateSerial = r.IssuedCertificate != null ? r.IssuedCertificate.SerialNumber : null,
                // Whether the CA still holds the key it generated for this request, and when it
                // was handed over; the My Requests page offers the .pfx from these.
                KeyHeld = r.HeldPrivateKey != null,
                r.HeldKeyDeliveredAt,
                r.RequestProfileId,
            })
            .ToListAsync();

        var requireApproval = await new RequestProfileEnforcement(_db, profiles).RequireApprovalAsync(
            requests.Where(r => r.Status == "Pending").Select(r => r.RequestProfileId).OfType<Guid>());
        return Ok(requests.Select(r => new
        {
            r.Id,
            SubjectDN = string.IsNullOrEmpty(r.SubjectOverrides) ? r.Subject : CertificateIssuanceService.NamesToShow(new CertRequestEntity
            {
                Subject = r.Subject, SubjectAlternativeNames = r.SubjectAlternativeNames!, CSR = r.CSR!, SubjectPublicKeyInfo = r.SubjectPublicKeyInfo,
                SubjectOverrides = r.SubjectOverrides, Status = r.Status,
            }, [])?.Subject ?? r.Subject,
            r.Status, r.SubmittedAt, r.CertProfileId, r.SigningProfileId,
            r.IssuedCertificateSerial, r.KeyHeld, r.HeldKeyDeliveredAt,
            RequiresApproval = RequestProfileEnforcement.AwaitsApproval(r.Status, r.RequestProfileId, requireApproval),
        }));
    }

    /// <summary>
    /// Downloads the certificate, its chain and the private key the CA generated for one of the
    /// caller's requests as one PKCS#12 file.
    /// </summary>
    /// <remarks>
    /// <para>
    /// For a request whose key pair the server generated, once its certificate is issued. The
    /// file is protected with the password in the body (8 to 256 characters). The key can be
    /// downloaded once: the CA deletes it in the same step, and the delivery is audited. Needs a
    /// step-up for exporting a certificate, issued for the request id.
    /// </para>
    /// <para>
    /// Answers the file as <c>application/x-pkcs12</c>. 404 when the request does not exist or
    /// is not the caller's; 400 for a password that is too short; 409 with <c>error</c> and
    /// <c>outcome</c> when the certificate is not issued yet, the key was already delivered, or
    /// no key was ever held. Refused with 503 in DR mode.
    /// </para>
    /// <para>
    /// A post-quantum key (ML-DSA, SLH-DSA, ML-KEM or Composite ML-DSA) is written with PBES2
    /// (PBKDF2 with HMAC-SHA-256 and AES-256-CBC) for the key and the certificates and an
    /// HMAC-SHA-256 MAC, each with 200,000 iterations. Any other key is written in the older form
    /// most readers take: 3DES for the key, 40-bit RC2 for the certificates and a SHA-1 MAC. The
    /// key can instead be taken encrypted to one of the caller's ML-KEM certificates from
    /// <c>POST /api/v1/user/requests/{id}/key-cms</c>; the two are one delivery.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id:guid}/pkcs12")]
    [Authorize(Policy = "CaUser")]
    [RequireStepUp(StepUpOps.ExportCert, "id")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pkcs12")]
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
    /// Downloads the private key the CA generated for one of the caller's issued requests,
    /// encrypted as CMS to one of the caller's own ML-KEM certificates.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The other form of the one delivery of <c>POST /api/v1/user/requests/{id}/pkcs12</c>: the
    /// same step-up (a token for <c>export-cert</c>, issued for the request id, in the
    /// <c>X-MFA-Token</c> header), the same refusals (404 for an unknown request or another
    /// account's, 409 when the certificate is not issued yet, the key was already delivered or no
    /// key was ever held, 503 in DR mode) and the same audit entry, naming the delivery form and
    /// the recipient serial. The CA deletes the held key in the same step, so after either
    /// download it holds no copy.
    /// </para>
    /// <para>
    /// The recipient, named by <c>recipientSerial</c>, must be a certificate this instance issued
    /// to one of the caller's requests for an ML-KEM-768 or ML-KEM-1024 key the caller made and
    /// proved with <c>POST /api/v1/user/requests/kem/challenge</c>, with <c>keyEncipherment</c>,
    /// unrevoked and within its validity; <c>GET /api/v1/user/requests/kem-recipients</c> lists
    /// them. Otherwise 400 with <c>error</c> and <c>outcome</c> set to <c>RecipientRefused</c>, and the
    /// key stays held.
    /// </para>
    /// <para>
    /// Answers <c>application/cms</c>, DER, named after the certificate's common name with
    /// <c>-key.p7m</c>: a CMS <c>AuthEnvelopedData</c> (RFC 5083) holding the one private key,
    /// without the certificate or its chain.
    /// </para>
    /// </remarks>
    /// <param name="id">The request whose held key is downloaded.</param>
    /// <param name="request">The serial number of the recipient certificate (<c>recipientSerial</c>).</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id:guid}/key-cms")]
    [Authorize(Policy = "CaUser")]
    [RequireStepUp(StepUpOps.ExportCert, "id")]
    [ProducesResponseType(typeof(FileResult), 200, "application/cms")]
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
    /// Lists the caller's own certificates that a held private key may be encrypted to.
    /// </summary>
    /// <remarks>
    /// Only the caller's: certificates this instance issued to the caller's requests proven with
    /// the ML-KEM challenge, for an ML-KEM-768 or ML-KEM-1024 key with <c>keyEncipherment</c>,
    /// unrevoked and within validity. Each row is <c>serialNumber</c>, <c>subject</c>,
    /// <c>algorithm</c> and <c>notAfter</c>, latest expiry first, and is one
    /// <c>POST /api/v1/user/requests/{id}/key-cms</c> accepts.
    /// </remarks>
    [HttpGet("kem-recipients")]
    [Authorize(Policy = "CaUser")]
    [ProducesResponseType(typeof(IReadOnlyList<KemRecipientCandidate>), 200)]
    public async Task<IActionResult> GetKemRecipients()
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        return Ok(await new KemRecipientResolver(_db).EligibleAsync(_currentUser.User.Id, HttpContext.RequestAborted));
    }

    /// <summary>
    /// Submits a certificate request for a key pair the server generates, from a subject name.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.request</c> on the CA of the signing profile. The request names its request
    /// profile in <c>requestProfileId</c> (400 without one), and its subject and names are held
    /// to that profile's rules: a refusal is 400 with code <c>MCA-CFG-022</c> and the reason. A
    /// certificate profile the system keeps for its own certificates (a CA's OCSP responder, TSA
    /// or CMP signer profile) is refused with 400 and code <c>MCA-CFG-025</c>.
    /// </para>
    /// <para>
    /// Answers <c>csrId</c> (the request id), <c>csr</c> (the request in PEM) and
    /// <c>keyHeld</c>. The private key is not in the answer: the CA holds it until the
    /// certificate is issued, and hands it over once, with the certificate, from
    /// <c>POST /api/v1/user/requests/{id}/pkcs12</c>. An ML-KEM key cannot sign a request, so
    /// for one the request holds the public key instead and <c>csr</c> is empty. A subject that
    /// is not a distinguished name is 400. The submission is audited. Refused with 503 in
    /// maintenance and DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "request.SigningProfileId")]
    [ProducesResponseType(typeof(ModularCA.API.Controllers.v1.Admin.CsrGeneratedAnswer), 200)]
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
        await AuditSubmittedAsync(_audit, _currentUser.User, generated.RequestId, request.SigningProfileId,
            new { request.SubjectName, SelfService = true, RequestProfileId = requestProfileId });
        return Ok(new { csrId = generated.RequestId, csr = generated.CsrPem, keyHeld = generated.KeyHeld });
    }

    private const string RequestProfileRequired = "A request profile is required: name the one this request is made under as requestProfileId.";

    /// <summary>What request-with-key answers for an ML-KEM key, which no CSR is made for.</summary>
    internal const string KeyEstablishmentSubmittedMessage =
        "Certificate request submitted with a server-generated ML-KEM key pair. An ML-KEM key cannot sign, so no CSR was made. "
        + "The CA holds the private key until the certificate is issued; download the certificate and key as one .pfx from My Requests once it is approved.";

    /// <summary>
    /// Submits a certificate signing request (CSR) the requester made with their own key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.request</c> on the CA of the signing profile. The request names its request
    /// profile in <c>requestProfileId</c> (400 without one). The CSR's names, with
    /// <c>subjectOverrides</c> and <c>sanOverrides</c> applied, are held to that profile's rules
    /// (400 with code <c>MCA-CFG-022</c> and the reason otherwise), and the subject fields the
    /// profile fixes or gives a default for are added. A certificate profile the system keeps for
    /// its own certificates is refused with 400 and code <c>MCA-CFG-025</c>.
    /// </para>
    /// <para>
    /// The CSR must be signed by the key it asks to have certified. One that cannot be read is
    /// refused with 400 and code <c>MCA-REQ-005</c>, one whose signature does not verify with
    /// <c>MCA-REQ-001</c>, and one over an ML-KEM key, which cannot sign, with
    /// <c>MCA-REQ-006</c> (request such a key from <c>request-with-key</c>, or prove it with
    /// <c>POST /api/v1/user/requests/kem/challenge</c>); nothing is stored. For a Composite
    /// ML-DSA key both halves of the signature must verify.
    /// </para>
    /// <para>
    /// Answers 200 with no body; the submission is audited. Refused with 503 in maintenance and DR
    /// mode.
    /// </para>
    /// </remarks>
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
        var stored = await _csrService.UploadCsrForIdAsync(request.Pem, request.CertificateProfileId, request.SigningProfileId, _currentUser.User.Id,
            subjectOverrides, request.SanOverrides, requestProfileId: requestProfileId);
        await AuditSubmittedAsync(_audit, _currentUser.User, stored, request.SigningProfileId,
            new { Source = "Upload", SelfService = true, HasOverrides = request.SubjectOverrides != null || request.SanOverrides != null, RequestProfileId = requestProfileId });
        return Ok();
    }

    /// <summary>
    /// Audits a request the caller submitted for themselves (<see cref="AuditActionType.CsrSubmitted"/>),
    /// in the scope of the CA its signing profile issues from (<see cref="RequestApprovers.AuditScopeAsync"/>).
    /// </summary>
    private async Task AuditSubmittedAsync(IAuditService audit, UserEntity user, Guid requestId, Guid? signingProfileId, object details)
    {
        var scope = await RequestApprovers.AuditScopeAsync(_db, signingProfileId);
        await audit.LogAsync(AuditActionType.CsrSubmitted, user.Id, user.Username, "CertificateRequest", requestId.ToString(), details,
            HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: scope.CaId, spaceId: scope.SpaceId);
    }

    /// <summary>What the KEM request endpoint answers once the request is stored.</summary>
    internal const string KemRequestSubmittedMessage =
        "Certificate request submitted for your ML-KEM key. The CA never had the private key, so there is no .pfx: download the certificate from My Certificates once it is issued.";

    /// <summary>
    /// Starts a certificate request for an ML-KEM key the caller made: encapsulates to the key and
    /// answers a challenge that proves the caller holds its private key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The first of two steps; the second is <c>POST /api/v1/user/requests/kem</c>. This
    /// challenge is specific to this product: no standard defines a proof of possession for an
    /// ML-KEM key outside CMP. Needs <c>cert.request</c> on any CA. Nothing is stored.
    /// </para>
    /// <para>
    /// <c>subjectPublicKeyInfo</c> is the ML-KEM-512, ML-KEM-768 or ML-KEM-1024 public key as
    /// PEM or base64 DER. It is decoded with the FIPS 203 input checks: a key that cannot be
    /// read, has algorithm parameters, has the wrong length or fails the check is refused with
    /// 400 and code <c>MCA-REQ-005</c>, a key that is not ML-KEM with 400 and code
    /// <c>MCA-REQ-000</c>.
    /// </para>
    /// <para>
    /// Answers <c>token</c> (an opaque string to send back unchanged), <c>ciphertext</c> (the
    /// ML-KEM ciphertext in base64), <c>algorithm</c> and <c>expiresAt</c>, ten minutes ahead.
    /// To answer, decapsulate the ciphertext with the private key and compute
    /// <c>proof = HMAC-SHA-256(shared secret, token)</c> over the token's ASCII bytes. The token
    /// seals the shared secret, a hash of the key, the caller's account and the expiry; only this
    /// instance can open it.
    /// </para>
    /// <para>
    /// This path and the second step share a budget of 30 requests per 5 minutes per address
    /// (429 beyond). Refused with 503 in maintenance and DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("kem/challenge")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.AnyCa)]
    [ProducesResponseType(typeof(CsrKemChallengeAnswer), 200)]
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
    /// Submits a certificate request for an ML-KEM key the caller made, with the answer to its
    /// challenge.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The second step after <c>POST /api/v1/user/requests/kem/challenge</c>. Send the
    /// <c>token</c> unchanged, the same <c>subjectPublicKeyInfo</c>, and
    /// <c>proof = HMAC-SHA-256(shared secret, token)</c> (64 hexadecimal characters or base64).
    /// The token must be one this instance issued, unaltered and unexpired, to the calling
    /// account for this key, and the proof must match (compared in constant time); otherwise 400
    /// with code <c>MCA-REQ-007</c> and the reason. A token is accepted once: using it again is
    /// refused the same way.
    /// </para>
    /// <para>
    /// Needs <c>cert.request</c> on the CA of the signing profile, and a <c>requestProfileId</c>
    /// (400 without one). There is no CSR, so <c>subjectOverrides</c> and <c>sanOverrides</c>,
    /// with the fields the request profile fixes or defaults, are the whole subject and all the
    /// names; they are held to the request profile, and an empty subject or a name that is not
    /// valid is 400. A refusal there leaves the token unused, so the corrected request can send
    /// it again within its ten minutes.
    /// </para>
    /// <para>
    /// The request waits for approval like any other. It stores the public key and no private
    /// key: the CA never had it, so <c>POST /api/v1/user/requests/{id}/pkcs12</c> answers 409.
    /// Download the issued certificate from the certificate endpoints. Audited as a submitted
    /// request with the key algorithm; the token, proof and shared secret are never recorded.
    /// Answers <c>message</c>, <c>requestId</c>, <c>keyHeld</c> (false),
    /// <c>certificateIssued</c> (false) and <c>algorithm</c>. Refused with 503 in maintenance and
    /// DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("kem")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "request.SigningProfileId")]
    [ProducesResponseType(typeof(CsrKemSubmittedAnswer), 200)]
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
        var subjectDn = RequestProfileEnforcement.SubjectDnOf(subject);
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
            SubjectOverrides = RequestProfileEnforcement.StoredSubjectOverrides(subject, refuseEmpty: false),
            SanOverrides = sans.Select(s => new SanOverride { Type = s.Type, Value = s.Value }).ToList(),
            KeyAlgorithm = algorithm,
            CertProfileId = request.CertificateProfileId,
            SigningProfileId = request.SigningProfileId,
            RequestProfileId = requestProfileId,
        }, der, userId, () => replayGuard.TryClaimAsync(KemPossessionChallenge.ClaimKey(accepted.ChallengeId), KemPossessionChallenge.ClaimLifetime));

        await AuditSubmittedAsync(audit, _currentUser.User, requestId, request.SigningProfileId,
            new { Source = "KemChallenge", KeyAlgorithm = algorithm, KeyHeld = false, RequestProfileId = requestProfileId });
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
    /// Submits a certificate request for a key pair the server generates, from subject fields.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The server generates the key, builds a PKCS#10 request signed with it and submits it. No
    /// certificate is issued by this call: an administrator approves and issues it. The private
    /// key is not in the answer; the CA holds it, encrypted, until the certificate is issued and
    /// hands it over once, with the certificate, from
    /// <c>POST /api/v1/user/requests/{id}/pkcs12</c>.
    /// </para>
    /// <para>
    /// Needs <c>cert.request</c> on the CA of the signing profile. <c>subject</c> holds the
    /// subject fields by name (at least one), <c>sans</c> the subject alternative names, and
    /// <c>keyAlgorithm</c> with <c>keySize</c> the key; <c>GET /api/v1/user/requests/key-options</c>
    /// lists what the profiles accept. The subject and names are held to the request profile in
    /// <c>requestProfileId</c>, which also supplies the fields it fixes or gives a default for.
    /// Answers 400 for an empty subject, a missing profile id, an unknown signing profile, a CA
    /// in a space the caller cannot reach, an unsupported key algorithm, or a name that is not
    /// valid; a request profile refusal is 400 with code <c>MCA-CFG-022</c>, and a certificate
    /// profile the system keeps for its own certificates 400 with code <c>MCA-CFG-025</c>.
    /// </para>
    /// <para>
    /// For an ML-KEM-512, ML-KEM-768 or ML-KEM-1024 key, for an encryption certificate, no CSR
    /// is made, because the key cannot sign: the request holds the public key and <c>csr</c> is
    /// null.
    /// </para>
    /// <para>
    /// Answers <c>message</c>, <c>requestId</c>, <c>keyHeld</c> (true),
    /// <c>certificateIssued</c> (false) and <c>csr</c>, the request the server built in PEM.
    /// The submission is audited. Refused with 503 in maintenance and DR mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("request-with-key")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "req.SigningProfileId")]
    [ProducesResponseType(typeof(CsrServerKeyAnswer), 200)]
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
            var kemSubjectDn = RequestProfileEnforcement.SubjectDnOf(req.Subject);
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
            await AuditSubmittedAsync(_audit, _currentUser.User, kemRequestId, req.SigningProfileId,
                new { Source = "ServerKeyGen", SelfService = true, KeyAlgorithm = req.KeyAlgorithm, KeySize = (string?)null, KeyHeld = true, RequestProfileId = requestProfileId });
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

        // Built from the fields' OIDs, each value escaped, so no value or field name adds a field.
        var subjectDn = RequestProfileEnforcement.SubjectDnOf(req.Subject);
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
            _currentUser.User.Id, RequestProfileEnforcement.StoredSubjectOverrides(req.Subject, refuseEmpty: false), sanOverrides, requestProfileId: requestProfileId);

        var csrEntity = await _db.CertificateRequests
            .Where(c => c.CSR == csrPem && c.RequestorUserId == _currentUser.User.Id)
            .OrderByDescending(c => c.SubmittedAt)
            .FirstOrDefaultAsync();
        if (csrEntity == null)
            return StatusCode(500, new { error = "Failed to locate the uploaded CSR entity." });

        // The key is held on the request, wrapped, until the certificate is issued and the
        // PKCS#12 is downloaded from My Requests. It is not in this response.
        await _heldKeys.HoldAsync(csrEntity.Id, keyPair.Private, req.KeyAlgorithm);
        await AuditSubmittedAsync(_audit, _currentUser.User, csrEntity.Id, req.SigningProfileId,
            new { Source = "ServerKeyGen", SelfService = true, KeyAlgorithm = req.KeyAlgorithm, KeySize = req.KeySize, KeyHeld = true, RequestProfileId = requestProfileId });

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
    /// Lists the keys the CA may generate for a request under a signing profile and certificate
    /// profile, and the ones the pair refuses, with the reason for each.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A check for a request form; nothing is stored. Needs <c>cert.request</c> on the signing
    /// profile's CA. 404 when either profile does not exist or the CA is in a space the caller
    /// cannot reach.
    /// </para>
    /// <para>
    /// Answers <c>signingProfileName</c>, <c>certProfileName</c>, <c>options</c> (the accepted
    /// keys, each <c>algorithm</c>, <c>keySize</c> and <c>signatureAlgorithm</c>),
    /// <c>refused</c> (each <c>algorithm</c>, <c>keySize</c> and <c>reason</c>),
    /// <c>constraints</c> (the issuing CA's name, its name constraints, the key usages and
    /// extended key usages, the validity bounds and whether a wildcard name is allowed),
    /// <c>preferred</c> (the key a form selects first), <c>defaultKeyFamily</c> and
    /// <c>pqcOnly</c>. When the CA is in a scope in PQC Only mode, every classical key is among
    /// the refused ones.
    /// </para>
    /// </remarks>
    /// <param name="signingProfileId">The signing profile the request would name.</param>
    /// <param name="certProfileId">The certificate profile the request would name.</param>
    /// <param name="keyOptions">Resolves the answer.</param>
    [HttpGet("key-options")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.SigningProfile, "signingProfileId")]
    [ProducesResponseType(typeof(ServerKeyOptions), 200)]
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
    /// Reads a PEM certificate signing request and returns its subject, names, key and whether
    /// its signature verifies.
    /// </summary>
    /// <remarks>
    /// Nothing is stored. Needs <c>cert.request</c> on any CA. 400 for an empty or malformed
    /// request; when it parses but is not valid, 400 with <c>error</c> and <c>details</c>. A
    /// request over a Composite ML-DSA key is read with the composite's name as its key and
    /// signature algorithm, and is valid only when both halves of its signature verify. Allowed
    /// in every instance mode.
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("parse-csr")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.AnyCa)]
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
            Log.Warning(ex, "Failed to parse CSR in user CSR detail endpoint");
            return BadRequest(new { error = "Failed to parse CSR. The submitted data may be malformed." });
        }
    }

    /// <summary>
    /// Checks subject fields and subject alternative names against a request profile's rules, as
    /// a preview before a request is submitted.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Nothing is stored. Needs <c>cert.request</c> on any CA. The rules are the profile's after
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
    [RequireCaCapability(Capabilities.CertRequest, CaTarget.AnyCa)]
    [ProducesResponseType(typeof(ValidateAgainstProfileResponse), 200)]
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

/// <summary>One certificate request the caller submitted.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="SubjectDN">The subject the certificate gets or got, with the changes made to the request's names applied; the requested subject when those cannot be read.</param>
/// <param name="Status"/>
/// <param name="SubmittedAt"/>
/// <param name="CertProfileId"/>
/// <param name="SigningProfileId"/>
/// <param name="IssuedCertificateSerial">The issued certificate's serial number; null until a certificate is issued.</param>
/// <param name="KeyHeld">Whether the CA still holds a private key it generated for the request.</param>
/// <param name="HeldKeyDeliveredAt">When that key was downloaded, if it was.</param>
/// <param name="RequiresApproval">Whether the request waits for approval: true while it is <c>PendingApproval</c> or <c>PartiallyApproved</c>, and for a <c>Pending</c> request whose request profile now requires approval; false for one that waits only for an operator to issue it.</param>
public sealed record CsrUserRequestItem(
    Guid Id,
    string SubjectDN,
    string Status,
    DateTime SubmittedAt,
    Guid? CertProfileId,
    Guid? SigningProfileId,
    string? IssuedCertificateSerial,
    bool KeyHeld,
    DateTime? HeldKeyDeliveredAt,
    bool RequiresApproval);

/// <summary>A challenge proving possession of an ML-KEM key, the first step of a request for it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Token">An opaque string to send back unchanged.</param>
/// <param name="Ciphertext">The ML-KEM ciphertext, base64.</param>
/// <param name="Algorithm">The ML-KEM parameter set of the key.</param>
/// <param name="ExpiresAt">When the challenge expires, ten minutes ahead.</param>
public sealed record CsrKemChallengeAnswer(string Token, string Ciphertext, string Algorithm, DateTimeOffset ExpiresAt);

/// <summary>A certificate request stored for an ML-KEM key the caller proved.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="RequestId"/>
/// <param name="KeyHeld">Always false: the CA never had the private key.</param>
/// <param name="CertificateIssued">Always false: the request waits for approval.</param>
/// <param name="Algorithm">The ML-KEM parameter set of the key.</param>
public sealed record CsrKemSubmittedAnswer(string Message, Guid RequestId, bool KeyHeld, bool CertificateIssued, string Algorithm);

/// <summary>A certificate request submitted for a key pair the server generated, from subject fields.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="RequestId"/>
/// <param name="KeyHeld">Always true: the CA holds the private key until the certificate is issued.</param>
/// <param name="CertificateIssued">Always false: the request waits for approval.</param>
/// <param name="Csr">The request the server built, in PEM; null for an ML-KEM key, which cannot sign.</param>
public sealed record CsrServerKeyAnswer(string Message, Guid RequestId, bool KeyHeld, bool CertificateIssued, string? Csr);
