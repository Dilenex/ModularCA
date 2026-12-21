using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Auth.Authorization;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using System.Text;
using System.Text.Json;
using ModularCA.Core.Helpers;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin
{
    /// <summary>
    /// Admin endpoints for issuing and reissuing certificates from approved CSRs.
    /// </summary>
    [ApiController]
    [Route("api/v1/admin/certificates")]
    [Authorize]

    [RequireUnlockedSigner]

    [NodeRole(ProcessRole.Control)]

    public class AdminIssuanceController(ModularCADbContext dbContext,
        ICertificateIssuanceService certificateIssuanceService,
        ICurrentUserService currentUser,
        ICertificateStore certificateStore,
        ICertificateAccessService certificateAccessService,
        IAuditService auditService,
        ICsrService csrService,
        IDistributedCache cache,
        ICaGroupAuthorizationService authService,
        IValidityCeilingService validityCeiling,
        IHeldKeyService heldKeys) : ControllerBase
    {
        private readonly ModularCADbContext _dbContext = dbContext;
        private readonly ICertificateIssuanceService _certificateIssuanceService = certificateIssuanceService;
        private readonly ICurrentUserService _currentUser = currentUser;
        private readonly ICertificateStore _certificateStore = certificateStore;
        private readonly ICertificateAccessService _certificateAccessService = certificateAccessService;
        private readonly IAuditService _audit = auditService;
        private readonly ICsrService _csrService = csrService;
        private readonly IDistributedCache _cache = cache;
        private readonly ICaGroupAuthorizationService _authService = authService;
        private readonly IValidityCeilingService _validityCeiling = validityCeiling;
        private readonly IHeldKeyService _heldKeys = heldKeys;

        /// <summary>
        /// Resolve the CA via CSR → SigningProfile → IssuerId → CA, then
        /// enforce that the caller's space fence admits the CA's space.
        /// Returns null on allow, an <see cref="IActionResult"/>
        /// (404) on deny. Collapses cross-space mismatches to 404 to avoid existence oracles.
        /// </summary>
        private async Task<IActionResult?> EnforceSpaceFenceForCsrAsync(Guid csrId)
        {
            var csr = await _dbContext.CertificateRequests
                .AsNoTracking()
                .Include(c => c.SigningProfile)
                .FirstOrDefaultAsync(c => c.Id == csrId);
            if (csr == null)
                return NotFound();
            var info = await ResolveCaFromSigningProfileAsync(csr.SigningProfileId);
            return EnforceSpaceFence(info);
        }

        /// <summary>
        /// Resolve the CA via Certificate → SigningProfile → IssuerId → CA,
        /// then enforce space access. Handles both cert-id and serial-number variants.
        /// </summary>
        private async Task<IActionResult?> EnforceSpaceFenceForCertAsync(Guid? certId, string? serial)
        {
            Shared.Entities.CertificateEntity? cert = null;
            if (certId.HasValue)
            {
                cert = await _dbContext.Certificates
                    .AsNoTracking()
                    .FirstOrDefaultAsync(c => c.CertificateId == certId.Value);
            }
            else if (!string.IsNullOrWhiteSpace(serial))
            {
                cert = await _dbContext.Certificates
                    .AsNoTracking()
                    .ResolveBySerialOrNullAsync(serial);
            }
            if (cert == null)
                return NotFound();
            var info = await ResolveCaFromSigningProfileAsync(cert.SigningProfileId);
            return EnforceSpaceFence(info);
        }

        /// <summary>
        /// Null when the caller's cert.revoke space fence admits the CA's space, else
        /// 404. A signing profile with no CA link is system-wide and admits only a system admin.
        /// </summary>
        private IActionResult? EnforceSpaceFence((Guid CaId, Guid? SpaceId)? info)
        {
            var fence = SpaceFence.From(HttpContext, Capabilities.CertRevoke);
            if (info == null)
                return fence.IsSystemAdmin ? null : NotFound();
            return fence.Allows(info.Value.SpaceId) ? null : NotFound();
        }

        /// <summary>
        /// Reports the longest validity a signing profile and certificate profile could issue for,
        /// and which limit sets it.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Ask before issuing, so a certificate is not issued shorter than intended: three limits
        /// apply, the certificate profile's maximum validity (one year when it sets none), the
        /// space's ceiling, and the issuing CA's own expiry, and the narrowest one wins. The answer
        /// names it, because the number alone does not say which setting to change.
        /// </para>
        /// <para>
        /// The answer has <c>resolution</c>: <c>notBefore</c> (the start measured from),
        /// <c>effectiveNotAfter</c> (the latest expiry issued unchanged), <c>effectiveMaxDays</c>
        /// (whole days, rounded down), <c>boundBy</c> (<c>CertProfile</c>, <c>Space</c> or
        /// <c>IssuingCa</c>) and where each limit alone would put the expiry
        /// (<c>certProfileNotAfter</c>, <c>spaceNotAfter</c>, <c>issuingCaNotAfter</c>, null when
        /// that limit does not apply). Beside it: the two profiles' names, the certificate
        /// profile's maximum and default validity as written (ISO 8601, null when unset), the
        /// issuing CA's name and expiry, the space's name, its ceiling in days
        /// (<c>spaceMaxValidityDays</c>, 0 for none), <c>spaceBehavior</c> (<c>Shorten</c>: a
        /// longer request is issued shorter with the <c>MCA-ISS-004</c> advisory; <c>Refuse</c>:
        /// it is refused with <c>MCA-ISS-005</c>), and <c>spaceCeilingApplies</c>, false for a CA
        /// profile, which the space ceiling never shortens.
        /// </para>
        /// <para>
        /// The checks are those of issuance: 404 when the signing profile's CA is outside the
        /// spaces where the caller holds <c>cert.revoke</c> (a signing profile with no CA is open
        /// to a system administrator only), 403 without <c>profile.use</c> on either profile, and
        /// 404 for a profile that does not exist.
        /// </para>
        /// </remarks>
        /// <param name="signingProfileId">The signing profile, which determines the issuing CA and space.</param>
        /// <param name="certProfileId">The certificate profile whose maximum validity is the baseline.</param>
        /// <param name="notBefore">Optional proposed start; defaults to what issuance would use.</param>
        [HttpGet("validity-ceiling")]
        [Authorize(Policy = "CaOperator")]
        [ProducesResponseType(typeof(ValidityCeilingPreflight), 200)]
        public async Task<IActionResult> GetValidityCeiling(
            [FromQuery] Guid signingProfileId,
            [FromQuery] Guid certProfileId,
            [FromQuery] DateTime? notBefore = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var fence = EnforceSpaceFence(await ResolveCaFromSigningProfileAsync(signingProfileId));
            if (fence != null)
                return fence;

            if (!await _authService.HasResourceCapabilityAsync(_currentUser.User.Id, Capabilities.ProfileUse, "SigningProfile", signingProfileId))
                return StatusCode(403, new { error = "You do not have profile.use access on this signing profile." });
            if (!await _authService.HasResourceCapabilityAsync(_currentUser.User.Id, Capabilities.ProfileUse, "CertProfile", certProfileId))
                return StatusCode(403, new { error = "You do not have profile.use access on this certificate profile." });

            var preflight = await _validityCeiling.ResolveAsync(signingProfileId, certProfileId, notBefore, HttpContext.RequestAborted);
            if (preflight == null)
                return NotFound(new { error = "Signing profile or certificate profile not found." });

            return Ok(preflight);
        }

        /// <summary>
        /// Lists the keys the CA may generate for a request under a signing profile and
        /// certificate profile, and the ones the pair refuses.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Each key is run through the checks a request with a server-generated key meets: the
        /// system key policy, the two profiles, and PQC Only where the CA's scope has it on. The
        /// answer has the two profiles' names; <c>options</c>, the accepted keys in the order a
        /// form offers them, each with <c>algorithm</c>, <c>keySize</c> (the RSA size or ECDSA
        /// curve, null otherwise) and the <c>signatureAlgorithm</c> the generated request is signed
        /// with; <c>refused</c>, the other keys with the reason for each; <c>constraints</c>, what
        /// the pair imposes on the certificate besides its key; <c>preferred</c>, the key a form
        /// pre-selects; <c>defaultKeyFamily</c>, the instance's default key family
        /// (<c>Classical</c> or <c>PostQuantum</c>, always <c>PostQuantum</c> under PQC Only); and
        /// <c>pqcOnly</c>.
        /// </para>
        /// <para>
        /// The checks are those of the validity-ceiling call: 404 when the signing profile's CA is
        /// outside the caller's <c>cert.revoke</c> spaces, 403 without <c>profile.use</c> on either
        /// profile, and 404 for a profile that does not exist or a certificate profile outside the
        /// scope of the signing profile's CA.
        /// </para>
        /// </remarks>
        /// <param name="signingProfileId">The signing profile the request would name.</param>
        /// <param name="certProfileId">The certificate profile the request would name.</param>
        /// <param name="keyOptions">Supplied by the server; not part of the request.</param>
        [HttpGet("key-options")]
        [Authorize(Policy = "CaOperator")]
        [ProducesResponseType(typeof(ServerKeyOptions), 200)]
        public async Task<IActionResult> GetKeyOptions(
            [FromQuery] Guid signingProfileId,
            [FromQuery] Guid certProfileId,
            [FromServices] IServerKeyOptionsService keyOptions)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var fence = EnforceSpaceFence(await ResolveCaFromSigningProfileAsync(signingProfileId));
            if (fence != null)
                return fence;

            if (!await _authService.HasResourceCapabilityAsync(_currentUser.User.Id, Capabilities.ProfileUse, "SigningProfile", signingProfileId))
                return StatusCode(403, new { error = "You do not have profile.use access on this signing profile." });
            if (!await _authService.HasResourceCapabilityAsync(_currentUser.User.Id, Capabilities.ProfileUse, "CertProfile", certProfileId))
                return StatusCode(403, new { error = "You do not have profile.use access on this certificate profile." });

            var options = await keyOptions.ResolveAsync(signingProfileId, certProfileId, HttpContext.RequestAborted);
            if (options == null)
                return NotFound(new { error = "Signing profile or certificate profile not found." });

            return Ok(options);
        }

        /// <summary>
        /// The content type a DER certificate answer carries: the one the <c>Accept</c> header asked
        /// for, <c>application/pkix-cert</c> or <c>application/octet-stream</c>, otherwise
        /// <c>application/x-x509-cert</c> (asked for by name, or by <c>.der</c> or <c>.cer</c>).
        /// </summary>
        /// <param name="accept">The request's <c>Accept</c> header, lower case.</param>
        internal static string DerContentType(string accept)
            => accept.Contains("application/pkix-cert") ? "application/pkix-cert"
                : accept.Contains("application/x-x509-cert") ? "application/x-x509-cert"
                : accept.Contains("application/octet-stream") ? "application/octet-stream"
                : "application/x-x509-cert";

        /// <summary>
        /// Issues the certificate of a pending or approved certificate request.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The body names the request (<c>csrId</c>) and optionally the validity
        /// (<c>notBefore</c>, <c>notAfter</c>); a date left out is the one recorded when the
        /// request was submitted, and with neither the certificate profile's default applies. A
        /// validity past the space's ceiling is refused with <c>MCA-ISS-005</c> where the space is
        /// set to refuse, and shortened with the <c>MCA-ISS-004</c> advisory where it is set to
        /// shorten; the validity-ceiling call tells beforehand. A validity longer than the
        /// certificate profile's maximum is refused with 400 <c>MCA-ISS-006</c>, one shorter than
        /// its minimum with 400 <c>MCA-ISS-007</c>, and one the issuing CA's own end would cut below
        /// that minimum with 400 <c>MCA-CFG-008</c>.
        /// </para>
        /// <para>
        /// Needs <c>cert.revoke</c> on the request's CA, and <c>profile.use</c> on its certificate
        /// and signing profiles (403). 404 for an unknown request and for one whose CA is outside
        /// the caller's spaces. A request the system wrote for one of its own certificates is
        /// refused with 409 <c>MCA-RES-017</c>; those are issued from the CA's page. A request under
        /// a certificate profile the system keeps for its own certificates is refused with 400
        /// <c>MCA-CFG-025</c>. A request that is neither pending nor approved, or already has its
        /// certificate, is refused with 409 <c>MCA-RES-005</c>. Refused with 503 while the signer
        /// is locked, and unless the instance is in full or restricted mode.
        /// </para>
        /// <para>
        /// The answer follows the <c>Accept</c> header: <c>application/pkix-cert</c>,
        /// <c>application/x-x509-cert</c> or <c>application/octet-stream</c> return the DER
        /// certificate as a <c>.cer</c> file, labeled with the type asked for; <c>application/x-pem-file</c> returns a <c>.pem</c>
        /// file with the chain; anything else returns JSON with <c>pem</c>, <c>serialNumber</c>,
        /// <c>certificateId</c>, <c>warnings</c> and <c>diagnostics</c>. The caller is given access
        /// to the new certificate, and a <c>CertificateIssued</c> audit entry is written.
        /// </para>
        /// </remarks>
        /// <param name="req">The request to issue, and optionally its validity.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
        [HttpPost("issue")]
        [Authorize]
        [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Csr, "req.CsrId")]
        public async Task<IActionResult> IssueCertificate([FromBody] IssueCertificateRequest req)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            // Enforce space access on the target CSR's CA before issuance.
            var fenceResult = await EnforceSpaceFenceForCsrAsync(req.CsrId);
            if (fenceResult != null)
                return fenceResult;

            // Fall back to the window recorded when the request was submitted. An issuer who
            // passes an explicit window still wins; this only fills in what was asked for.
            var requested = await _dbContext.CertificateRequests
                .AsNoTracking()
                .Where(c => c.Id == req.CsrId)
                .Select(c => new { c.RequestedNotBefore, c.RequestedNotAfter, c.CertProfileId, c.IsInfrastructureCert })
                .FirstOrDefaultAsync();
            if (requested?.IsInfrastructureCert == true)
                throw CaServiceCertificates.ServiceRequestRefusal();

            // Enforce profile.use capability on both the cert profile and signing profile
            var profileCheck = await EnforceProfileUseForCsrAsync(_currentUser.User.Id, req.CsrId);
            if (profileCheck != null)
                return profileCheck;

            if (requested != null)
                await InfrastructureCertProfiles.EnsureRequestableAsync(_dbContext, requested.CertProfileId, HttpContext.RequestAborted);

            // HonourSpacePolicy: this is the interactive admin path, so a space configured to
            // refuse over-long validity refuses here rather than handing back a certificate quietly
            // shorter than the operator asked for. They can see the ceiling (the pre-flight endpoint
            // below tells them before they submit) and they can act on the refusal — neither of
            // which is true of ACME, EST, SCEP, CMP or the renewal jobs, which always shorten.
            var result = await _certificateIssuanceService.IssueCertificateAsync(
                req.CsrId,
                req.NotBefore ?? requested?.RequestedNotBefore,
                req.NotAfter ?? requested?.RequestedNotAfter,
                ValidityCeilingEnforcement.HonourSpacePolicy);
            var cert = result.Pem;
            var certDer = CertificateUtil.ParseFromPem(cert);
            var certName = CertificateUtil.ParseCnFromPem(cert);
            var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
            var certSerial = CertificateUtil.FormatSerialNumber(certDer.SerialNumber);
            var certEntry = await _dbContext.Certificates.ResolveBySerialOrNullAsync(certSerial);

            if (certEntry == null)
            {
                return NotFound("Newly generated certificate not found in the database.");
            }

            await _certificateAccessService.SetPermissionsOnNewCertificate(certEntry.CertificateId, _currentUser.User.Id);

            var caInfo = await ResolveCaFromSigningProfileAsync(certEntry.SigningProfileId);
            await _audit.LogAsync(AuditActionType.CertificateIssued, _currentUser.User.Id, _currentUser.User.Username,
                "Certificate", certEntry.SerialNumber,
                new { CsrId = req.CsrId, SubjectDN = certEntry.SubjectDN },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: caInfo?.CaId, spaceId: caInfo?.SpaceId);

            if (accept.Contains("application/x-x509-cert") || accept.Contains("application/pkix-cert") || accept.Contains("application/octet-stream") || accept.Contains(".der") || accept.Contains(".cer"))
            {
                var fileName = $"{certName}.cer";
                return File(certDer.GetEncoded(), DerContentType(accept), fileName);
            }
            else if (accept.Contains("application/x-pem-file"))
            {
                var fileName = $"{certName}.pem";
                return File(Encoding.UTF8.GetBytes(cert), "application/x-pem-file", fileName);
            }
            else
            {
                // One shape, chosen by content negotiation rather than by whether this
                // particular issuance happened to raise a diagnostic. The previous split —
                // JSON when warnings existed, a bare PEM file otherwise — meant the client
                // could not know what it was about to parse, so callers read .newSerialNumber
                // off a string on the common path and silently reported "serial unknown".
                return Ok(new
                {
                    pem = cert,
                    // The console links straight to the certificate it just issued; without the
                    // serial here it had to parse the PEM's DER to find it.
                    serialNumber = certSerial,
                    certificateId = certEntry.CertificateId,
                    warnings = result.Warnings,
                    diagnostics = result.Diagnostics,
                });
            }



        }

        /// <summary>
        /// Submits a certificate request for a key pair the server generates and holds.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The server generates the key pair, builds and signs a PKCS#10 request with it, and
        /// submits that as a pending request, checked like any other; nothing is issued yet. The
        /// private key is not in the answer: it is held, encrypted, on the request. Approve and
        /// issue the request from the Requests page, then download the certificate and key
        /// together as PKCS#12 with <c>POST /api/v1/admin/requests/{id}/pkcs12</c>, which deletes
        /// the held key. An ML-KEM key (<c>ML-KEM-512</c>, <c>ML-KEM-768</c>, <c>ML-KEM-1024</c>)
        /// cannot sign, so no PKCS#10 request is made for it: the request holds its public key
        /// instead, and <c>csr</c> is null.
        /// </para>
        /// <para>
        /// The body has <c>subject</c>, the subject fields by name (<c>CN</c>, <c>O</c>, <c>OU</c>,
        /// <c>L</c>, <c>ST</c>, <c>C</c>; required); <c>sans</c>, each with a <c>type</c> and a
        /// <c>value</c>; <c>keyAlgorithm</c> and <c>keySize</c> (the RSA size, or the ECDSA curve
        /// such as <c>P-256</c>; defaults RSA 2048); <c>certProfileId</c>, <c>signingProfileId</c>
        /// and <c>requestProfileId</c> (all three required); and optionally <c>notBefore</c> and
        /// <c>notAfter</c>, kept on the request for its issuance. The request profile's rules apply
        /// to the subject and SANs, and it fills in the fields it fixes or gives a default for.
        /// </para>
        /// <para>
        /// 400 for a missing subject or profile, a subject with no fields, a key algorithm the
        /// server cannot generate, or a request the profiles refuse. Needs <c>cert.revoke</c> on the
        /// signing profile's CA and <c>profile.use</c> on both profiles (403); 404 when the CA is
        /// outside the caller's spaces. Refused with 503 while the signer is locked, and unless the
        /// instance is in full or restricted mode. Writes a <c>CsrSubmitted</c> audit entry.
        /// </para>
        /// </remarks>
        /// <param name="req">The subject, names, key, profiles and validity of the request.</param>
        /// <returns>The request's id (<c>requestId</c>), the PKCS#10 request (<c>csr</c>), <c>keyHeld: true</c>, <c>certificateIssued: false</c> and a <c>message</c>.</returns>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
        [HttpPost("issue-with-key")]
        [Authorize]
        [RequireCaCapability(Capabilities.CertRevoke, CaTarget.SigningProfile, "req.SigningProfileId")]
        [ProducesResponseType(typeof(ModularCA.API.Controllers.v1.User.CsrServerKeyAnswer), 200)]
        public async Task<IActionResult> IssueWithServerKey([FromBody] IssueWithKeyRequest req)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            // Validate required fields
            if (req.Subject == null || req.Subject.Count == 0)
                return BadRequest(new { error = "Subject fields are required." });
            if (req.CertProfileId == Guid.Empty)
                return BadRequest(new { error = "Certificate profile ID is required." });
            if (req.SigningProfileId == Guid.Empty)
                return BadRequest(new { error = "Signing profile ID is required." });

            // Enforce space access against the chosen signing profile's CA.
            var caInfoForFence = await ResolveCaFromSigningProfileAsync(req.SigningProfileId);
            var fence = EnforceSpaceFence(caInfoForFence);
            if (fence != null) return fence;

            // Enforce profile.use capability on both profiles
            if (!await _authService.HasResourceCapabilityAsync(_currentUser.User.Id, Capabilities.ProfileUse, "CertProfile", req.CertProfileId))
                return StatusCode(403, new { error = "You do not have profile.use access on this certificate profile." });
            if (!await _authService.HasResourceCapabilityAsync(_currentUser.User.Id, Capabilities.ProfileUse, "SigningProfile", req.SigningProfileId))
                return StatusCode(403, new { error = "You do not have profile.use access on this signing profile." });

            if (req.RequestProfileId is not Guid requestProfileId)
                return BadRequest(new { error = "A request profile is required: name the one this request is made under as requestProfileId." });
            req.Subject = await new RequestProfileEnforcement(_dbContext, HttpContext.RequestServices.GetRequiredService<IProfileResolutionService>())
                .SettleKeyRequestAsync(requestProfileId, req.CertProfileId, req.SigningProfileId, selfService: false, req.Subject, req.Sans);

            // An ML-KEM key cannot sign a CSR: its request holds the public key instead.
            if (KeyAlgorithmPolicy.IsKeyEstablishmentOnly(req.KeyAlgorithm))
            {
                var kemSubjectDn = BuildSubjectDn(req.Subject);
                if (string.IsNullOrWhiteSpace(kemSubjectDn))
                    return BadRequest(new { error = "Subject DN must contain at least one field." });
                var kemRequestId = await _csrService.GenerateKeyEstablishmentRequestAsync(
                    KeyEstablishmentRequestOf(req, kemSubjectDn, requestProfileId, withValidity: true), _currentUser.User.Id);
                await _audit.LogAsync(AuditActionType.CsrSubmitted, _currentUser.User.Id, _currentUser.User.Username,
                    "CertificateRequest", kemRequestId.ToString(),
                    new { Source = "ServerKeyGen", KeyAlgorithm = req.KeyAlgorithm, KeySize = (string?)null, KeyHeld = true },
                    HttpContext.Connection.RemoteIpAddress?.ToString());
                return Ok(new
                {
                    requestId = kemRequestId,
                    keyHeld = true,
                    certificateIssued = false,
                    csr = (string?)null,
                    message = KeyEstablishmentSubmittedMessage,
                });
            }

            // Determine the signature algorithm from the key algorithm
            var signatureAlgorithm = ResolveSignatureAlgorithm(req.KeyAlgorithm, req.KeySize);
            if (signatureAlgorithm == null)
                return BadRequest(new { error = $"Unsupported key algorithm: {req.KeyAlgorithm}" });

            // Build the subject DN string from the dictionary
            var subjectDn = BuildSubjectDn(req.Subject);
            if (string.IsNullOrWhiteSpace(subjectDn))
                return BadRequest(new { error = "Subject DN must contain at least one field." });

            // Resolve key size string for the CSR service
            var keySize = req.KeyAlgorithm.ToUpperInvariant() == "ED25519" ? "Ed25519" : req.KeySize;

            // Generate key pair
            var keyPair = KeyGenerationUtil.GenerateKeyPair(req.KeyAlgorithm, keySize);

            // Build PKCS#10 CSR with SANs
            var subject = new X509Name(subjectDn);
            DerSet? attributes = null;

            if (req.Sans != null && req.Sans.Count > 0)
            {
                var sanGeneralNames = new List<GeneralName>();
                foreach (var san in req.Sans)
                {
                    // Shared with the runtime and bootstrap builders. The local switch this
                    // replaces fell back to DnsName for any unrecognised type, so a UPN — or a
                    // typo — was signed into the certificate as a DNS name with nothing reported.
                    sanGeneralNames.Add(SanGeneralNames.Build(san.Type, san.Value));
                }

                var sanExtension = new GeneralNames(sanGeneralNames.ToArray());
                var extGen = new X509ExtensionsGenerator();
                extGen.AddExtension(X509Extensions.SubjectAlternativeName, false, sanExtension);
                var extensions = extGen.Generate();
                var attr = new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions));
                attributes = new DerSet(attr);
            }

            var csr = ModularCA.Shared.Signing.CertificationRequests.CreateSelfSigned(
                ModularCA.Shared.Signing.SignatureAlgorithm.FromName(signatureAlgorithm), subject, keyPair, attributes);

            // PEM encode the CSR
            string csrPem;
            using (var sw = new StringWriter())
            {
                var pemWriter = new PemWriter(sw);
                pemWriter.WriteObject(csr);
                csrPem = sw.ToString();
            }

            // Build subject and SAN overrides for the upload
            var sanOverrides = req.Sans?
                .Where(s => !string.IsNullOrWhiteSpace(s.Value))
                .Select(s => new SanOverride { Type = s.Type, Value = s.Value })
                .ToList();

            // Upload the CSR through the standard pipeline (validates against profiles, encrypts key, stores entity)
            await _csrService.UploadCsrAsync(
                csrPem,
                req.CertProfileId,
                req.SigningProfileId,
                _currentUser.User.Id,
                req.Subject,
                sanOverrides,
                // Carry the requested validity window onto the request. Issuance happens later
                // from the Requests page, so without persisting these the operator's Not Before
                // / Not After choices were accepted by the DTO and then discarded.
                req.NotBefore,
                req.NotAfter,
                requestProfileId);

            // Find the CSR entity that was just created
            var csrEntity = await _dbContext.CertificateRequests
                .Where(c => c.CSR == csrPem && c.RequestorUserId == _currentUser.User.Id)
                .OrderByDescending(c => c.SubmittedAt)
                .FirstOrDefaultAsync();

            if (csrEntity == null)
                return StatusCode(500, new { error = "Failed to locate the uploaded CSR entity." });

            // The key is held on the request, wrapped, until the certificate is issued and the
            // PKCS#12 is downloaded. It is not in this response.
            await _heldKeys.HoldAsync(csrEntity.Id, keyPair.Private, req.KeyAlgorithm);

            // Do NOT issue immediately — the request stays pending for approval/issuance
            await _audit.LogAsync(AuditActionType.CsrSubmitted, _currentUser.User.Id, _currentUser.User.Username,
                "CertificateRequest", csrEntity.Id.ToString(),
                new { Source = "ServerKeyGen", KeyAlgorithm = req.KeyAlgorithm, KeySize = req.KeySize, KeyHeld = true },
                HttpContext.Connection.RemoteIpAddress?.ToString());

            return Ok(new
            {
                requestId = csrEntity.Id,
                keyHeld = true,
                certificateIssued = false,
                csr = csrPem,
                message = "Certificate request submitted with a server-generated key pair. The CA holds the private key until the certificate is issued; approve and issue from the Requests page, then download the certificate and key as one .pfx from the request."
            });
        }

        /// <summary>
        /// Refuses a reissue, from this console, of a certificate issued under a profile the system
        /// keeps for its own certificates (<see cref="InfrastructureCertProfiles.EnsureRequestableAsync"/>).
        /// The certificate is named by id, serial or the request that issued it; the profile is the
        /// request's, or the certificate's when no request is found. A certificate a CA uses now is
        /// left to the issuance service, whose refusal (<c>MCA-RES-017</c>) names the CA's page.
        /// </summary>
        private async Task EnsureReissuableProfileAsync(Guid? certificateId, string? serial, Guid? csrId)
        {
            Guid? certId = certificateId;
            Guid? profileId = null;
            if (csrId is Guid requestId)
            {
                var row = await _dbContext.CertificateRequests.AsNoTracking().Where(c => c.Id == requestId)
                    .Select(c => new { c.IssuedCertificateId, c.CertProfileId }).FirstOrDefaultAsync(HttpContext.RequestAborted);
                (certId, profileId) = (row?.IssuedCertificateId, row?.CertProfileId);
            }
            else
            {
                var cert = certId is Guid id
                    ? await _dbContext.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == id, HttpContext.RequestAborted)
                    : string.IsNullOrWhiteSpace(serial) ? null : await _dbContext.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial);
                certId = cert?.CertificateId;
                profileId = cert == null ? null
                    : await _dbContext.CertificateRequests.AsNoTracking().ThatIssued(cert.CertificateId)
                        .Select(c => c.CertProfileId).FirstOrDefaultAsync(HttpContext.RequestAborted) ?? cert.CertProfileId;
            }
            if (certId is Guid issued && await CaServiceCertificates.UseOfAsync(_dbContext, issued, HttpContext.RequestAborted) != null)
                return;
            await InfrastructureCertProfiles.EnsureRequestableAsync(_dbContext, profileId, HttpContext.RequestAborted);
        }

        /// <summary>What the admin issue-with-key answers for an ML-KEM key, which no CSR is made for.</summary>
        internal const string KeyEstablishmentSubmittedMessage =
            "Certificate request submitted with a server-generated ML-KEM key pair. An ML-KEM key cannot sign, so no CSR was made. "
            + "The CA holds the private key until the certificate is issued; approve and issue from the Requests page, then download "
            + "the certificate and key as one .pfx from the request.";

        /// <summary>
        /// The request for an ML-KEM key that <paramref name="req"/> describes: the subject as
        /// <paramref name="subjectDn"/> with the fields kept as overrides, and the names as
        /// <c>TYPE:value</c> entries kept as overrides too, as the request with a CSR keeps them.
        /// </summary>
        internal static KeyEstablishmentRequest KeyEstablishmentRequestOf(IssueWithKeyRequest req, string subjectDn, Guid requestProfileId, bool withValidity)
        {
            var sans = (req.Sans ?? []).Where(s => !string.IsNullOrWhiteSpace(s.Value)).ToList();
            return new KeyEstablishmentRequest
            {
                SubjectDn = subjectDn,
                SubjectAlternativeNames = sans.Select(s => ModularCA.Core.Helpers.SanOverrideJson.Format(s.Type ?? string.Empty, s.Value)).ToList(),
                SubjectOverrides = req.Subject,
                SanOverrides = sans.Select(s => new SanOverride { Type = s.Type, Value = s.Value }).ToList(),
                KeyAlgorithm = req.KeyAlgorithm,
                CertProfileId = req.CertProfileId,
                SigningProfileId = req.SigningProfileId,
                RequestProfileId = requestProfileId,
                RequestedNotBefore = withValidity ? req.NotBefore : null,
                RequestedNotAfter = withValidity ? req.NotAfter : null,
            };
        }

        /// <summary>
        /// Resolves the CA ID and space ID from a signing profile via the CaProtocolConfig linkage.
        /// Returns null if the signing profile is not linked to a CA.
        /// </summary>
        private async Task<(Guid CaId, Guid? SpaceId)?> ResolveCaFromSigningProfileAsync(Guid? signingProfileId)
        {
            if (signingProfileId == null) return null;
            var config = await _dbContext.CaProtocolConfigs
                .Include(pc => pc.Ca)
                .AsNoTracking()
                .FirstOrDefaultAsync(pc => pc.SigningProfileId == signingProfileId);
            if (config?.Ca == null) return null;
            return (config.Ca.Id, config.Ca.SpaceId);
        }

        /// <summary>
        /// Resolves the appropriate signature algorithm string for BouncyCastle CSR signing
        /// based on the key algorithm and key size. Delegates to
        /// <see cref="KeyAlgorithmPolicy.ResolveSignatureAlgorithm(string, string?)"/> so
        /// the RSA-PSS padding mode from <see cref="KeyAlgorithmPolicy.UseRsaPss"/> is honoured.
        /// </summary>
        private static string? ResolveSignatureAlgorithm(string keyAlgorithm, string keySize)
        {
            try
            {
                return KeyAlgorithmPolicy.ResolveSignatureAlgorithm(keyAlgorithm, keySize);
            }
            catch (ArgumentException)
            {
                return null;
            }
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
        /// Builds a distinguished name string from a dictionary of subject DN field values.
        /// Values are escaped per RFC 4514 to prevent DN injection.
        /// </summary>
        private static string BuildSubjectDn(Dictionary<string, string> fields)
        {
            var parts = new List<string>();
            // Process in standard order
            var orderedKeys = new[] { "CN", "O", "OU", "L", "ST", "C" };
            foreach (var key in orderedKeys)
            {
                if (fields.TryGetValue(key, out var value) && !string.IsNullOrWhiteSpace(value))
                    parts.Add($"{key}={EscapeDnValue(value)}");
            }
            // Include any additional fields not in the standard set
            foreach (var kvp in fields)
            {
                if (!orderedKeys.Contains(kvp.Key, StringComparer.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(kvp.Value))
                    parts.Add($"{kvp.Key}={EscapeDnValue(kvp.Value)}");
            }
            return string.Join(",", parts);
        }

        /// <summary>
        /// Reissues a certificate, named by its id: issues a replacement and revokes the original as
        /// superseded.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The replacement is issued from the original's request, with the same key. The body may
        /// set <c>notBefore</c> and <c>notAfter</c>, a new subject (<c>newSubjectDn</c>, for
        /// example <c>CN=api.example.com,O=Example,C=US</c>) and new SANs (<c>newSans</c>, entries
        /// such as <c>DNS:host.example.com</c> or <c>IP:10.0.0.1</c>; left out keeps the current
        /// ones, an empty list removes them, refused with 400 where a certificate needs them);
        /// both must still pass the request profile's rules. <c>certificateId</c> in the body may be
        /// left out; if given it must match the route (400 otherwise).
        /// </para>
        /// <para>
        /// The original is revoked as <c>Superseded</c> only once the replacement is stored, so a
        /// refused reissue leaves it in service. An original already revoked must carry the reason
        /// <c>Superseded</c> or <c>CessationOfOperation</c> (400 <c>MCA-CFG-010</c> otherwise:
        /// after a key compromise, make a new request); an expired one is not revoked. 409
        /// <c>MCA-RES-004</c> for a certificate already reissued, and <c>MCA-RES-017</c> for the
        /// OCSP responder, timestamp or CMP signer certificate a CA still uses, which is replaced
        /// from the CA's page; 400 <c>MCA-CFG-025</c>
        /// for one under a certificate profile the system keeps for its own certificates. A
        /// validity past the space's ceiling is refused or shortened as on issuance, and one outside
        /// the certificate profile's maximum or minimum is refused with 400 as on issuance.
        /// </para>
        /// <para>
        /// 404 for an unknown certificate, one with no request, and one whose CA is outside the
        /// spaces where the caller holds <c>cert.revoke</c>; 403 without <c>profile.use</c> on the
        /// request's profiles. Needs a step-up token for <c>reissue-cert</c>, issued for the
        /// certificate's id, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c>
        /// without one). Refused with 503 while the signer is locked, and unless the instance is in
        /// full or restricted mode.
        /// </para>
        /// <para>
        /// The answer follows the <c>Accept</c> header as on issuance: a <c>.cer</c> or <c>.pem</c>
        /// file, or JSON with <c>pem</c>, <c>warnings</c> and <c>diagnostics</c>. Writes a
        /// <c>CertificateReissued</c> audit entry.
        /// </para>
        /// </remarks>
        /// <param name="certId">The id of the certificate to reissue.</param>
        /// <param name="request">The optional new validity, subject and SANs.</param>
        /// <param name="mfaToken">The step-up token for <c>reissue-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
        [HttpPost("{certId:guid}/reissue")]
        [Authorize(Policy = "CaOperator")]
        public async Task<IActionResult> ReissueCertId(Guid certId, [FromBody] ReissueCertificateRequestByCertId request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            // The {certId} route segment was declared but never bound, so this action reissued
            // request.CertificateId from the BODY while CaGroupAuthorizationHandler authorized the
            // CA of the ROUTE's certificate. An operator on one CA could name one of its
            // certificates in the path and another CA's in the body (within the space fence).
            // The same split was closed in AdminRevocationController; the route is the identity.
            if (request.CertificateId != Guid.Empty && request.CertificateId != certId)
                return BadRequest(new { error = "Certificate id in the request body does not match the URL." });
            request.CertificateId = certId;

            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            // Space fence.
            var fence = await EnforceSpaceFenceForCertAsync(request.CertificateId, null);
            if (fence != null) return fence;

            // Enforce profile.use capability on the profiles referenced by the original CSR
            var profileCheckReissue = await EnforceProfileUseForCertAsync(_currentUser.User.Id, request.CertificateId, null);
            if (profileCheckReissue != null)
                return profileCheckReissue;

            await EnsureReissuableProfileAsync(request.CertificateId, null, null);

            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ReissueCert, request.CertificateId.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            // Interactive admin reissue: same reasoning as the issue path above — an operator who
            // can see the space ceiling is refused by it rather than handed a shorter certificate.
            var reissueResult = await _certificateIssuanceService.ReissueCertificateAsync(
                request.CertificateId,
                null,
                null,
                request.NotBefore,
                request.NotAfter,
                request.NewSubjectDn,
                request.NewSans,
                ValidityCeilingEnforcement.HonourSpacePolicy);
            var newCertPem = reissueResult.Pem;

            var certDer = CertificateUtil.ParseFromPem(newCertPem);
            var certName = CertificateUtil.ParseCnFromPem(newCertPem);
            var certSerial2 = CertificateUtil.FormatSerialNumber(certDer.SerialNumber);
            var certEntry = await _dbContext.Certificates.ResolveBySerialOrNullAsync(certSerial2);

            if (certEntry == null)
            {
                return NotFound("Newly generated certificate not found in the database.");
            }

            // ACL inheritance is done inside ReissueCertificateAsync, which is the only place
            // that still knows which certificate was replaced. Calling it again from here was a
            // duplicate of the same operation, and it had no way to identify the predecessor —
            // which is why the service used to guess by subject DN.

            var caInfoReissue = await ResolveCaFromSigningProfileAsync(certEntry.SigningProfileId);
            await _audit.LogAsync(AuditActionType.CertificateReissued, _currentUser.User.Id, _currentUser.User.Username,
                "Certificate", certEntry.SerialNumber,
                new
                {
                    OriginalCertId = request.CertificateId,
                    SubjectDN = certEntry.SubjectDN,
                    NewSubjectDn = request.NewSubjectDn,
                    NewSans = request.NewSans,
                    OverridesApplied = request.NewSubjectDn != null || request.NewSans != null
                },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: caInfoReissue?.CaId, spaceId: caInfoReissue?.SpaceId);

            var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
            if (accept.Contains("application/x-x509-cert") || accept.Contains("application/pkix-cert") || accept.Contains("application/octet-stream") || accept.Contains(".der") || accept.Contains(".cer"))
            {
                var fileName = $"{certName}.cer";
                return File(certDer.GetEncoded(), DerContentType(accept), fileName);
            }
            else if (accept.Contains("application/x-pem-file"))
            {
                var fileName = $"{certName}.pem";
                return File(Encoding.UTF8.GetBytes(newCertPem), "application/x-pem-file", fileName);
            }
            else
            {
                // One shape, chosen by content negotiation rather than by whether this
                // particular issuance happened to raise a diagnostic. The previous split —
                // JSON when warnings existed, a bare PEM file otherwise — meant the client
                // could not know what it was about to parse, so callers read .newSerialNumber
                // off a string on the common path and silently reported "serial unknown".
                return Ok(new
                {
                    pem = newCertPem,
                    warnings = reissueResult.Warnings,
                    diagnostics = reissueResult.Diagnostics,
                });
            }
        }
        /// <summary>
        /// Reissues a certificate, named by its serial number: issues a replacement and revokes the
        /// original as superseded.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The same operation as reissuing by id, with the same body, rules, answers and audit
        /// entry, but the certificate is named by its serial. <c>serialNumber</c> in the body is
        /// required and must be the same number as the route's (400 otherwise); either may be
        /// written in whole octets or without leading zeros, and the audit entry records the serial
        /// as stored, however it was typed. The step-up token for <c>reissue-cert</c> is issued for
        /// the serial number.
        /// </para>
        /// </remarks>
        /// <param name="serial">The serial number of the certificate to reissue, in hex.</param>
        /// <param name="request">The serial number again, and the optional new validity, subject and SANs.</param>
        /// <param name="mfaToken">The step-up token for <c>reissue-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
        [HttpPost("serial/{serial}/reissue")]
        [Authorize(Policy = "CaOperator")]
        public async Task<IActionResult> ReissueCertSn(string serial, [FromBody] ReissueCertificateRequestByCertSn request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            // See ReissueCertId: the policy authorizes the route's serial, so the body may not
            // name a different one. The two are compared as numbers: either may be in the minimal
            // form of 0.4.5 or in whole octets.
            if (string.IsNullOrWhiteSpace(serial)
                || !CertificateUtil.SameSerial(serial, request.SerialNumber))
                return BadRequest(new { error = "Serial number in the URL does not match the request body." });

            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            // Space fence.
            var fence = await EnforceSpaceFenceForCertAsync(null, request.SerialNumber);
            if (fence != null) return fence;

            // Enforce profile.use capability on the profiles referenced by the original CSR
            var profileCheckReissueSn = await EnforceProfileUseForCertAsync(_currentUser.User.Id, null, request.SerialNumber);
            if (profileCheckReissueSn != null)
                return profileCheckReissueSn;

            await EnsureReissuableProfileAsync(null, request.SerialNumber, null);

            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ReissueCert, request.SerialNumber))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            // Interactive admin reissue; see ReissueCertId.
            var reissueResult = await _certificateIssuanceService.ReissueCertificateAsync(
                null,
                request.SerialNumber,
                null,
                request.NotBefore,
                request.NotAfter,
                request.NewSubjectDn,
                request.NewSans,
                ValidityCeilingEnforcement.HonourSpacePolicy);
            var newCertPem = reissueResult.Pem;
            var certDer = CertificateUtil.ParseFromPem(newCertPem);
            var certName = CertificateUtil.ParseCnFromPem(newCertPem);
            var certEntry = await _dbContext.Certificates.ResolveBySerialOrNullAsync(CertificateUtil.FormatSerialNumber(certDer.SerialNumber));

            if (certEntry == null)
            {
                return NotFound("Newly generated certificate not found in the database.");
            }

            // ACL inheritance is done inside ReissueCertificateAsync, which is the only place
            // that still knows which certificate was replaced. Calling it again from here was a
            // duplicate of the same operation, and it had no way to identify the predecessor —
            // which is why the service used to guess by subject DN.

            // Emit CertificateReissued so reissue-by-serial
            // matches the audit coverage already present on reissue-by-id.
            var caInfoReissueSn = await ResolveCaFromSigningProfileAsync(certEntry.SigningProfileId);
            await _audit.LogAsync(AuditActionType.CertificateReissued, _currentUser.User.Id, _currentUser.User.Username,
                "Certificate", certEntry.SerialNumber,
                new
                {
                    OriginalSerial = CertificateUtil.SerialForAudit(request.SerialNumber),
                    SubjectDN = certEntry.SubjectDN,
                    NewSubjectDn = request.NewSubjectDn,
                    NewSans = request.NewSans,
                    OverridesApplied = request.NewSubjectDn != null || request.NewSans != null
                },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: caInfoReissueSn?.CaId, spaceId: caInfoReissueSn?.SpaceId);

            var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
            if (accept.Contains("application/x-x509-cert") || accept.Contains("application/pkix-cert") || accept.Contains("application/octet-stream") || accept.Contains(".der") || accept.Contains(".cer"))
            {
                var fileName = $"{certName}.cer";
                return File(certDer.GetEncoded(), DerContentType(accept), fileName);
            }
            else if (accept.Contains("application/x-pem-file"))
            {
                var fileName = $"{certName}.pem";
                return File(Encoding.UTF8.GetBytes(newCertPem), "application/x-pem-file", fileName);
            }
            else
            {
                // One shape, chosen by content negotiation rather than by whether this
                // particular issuance happened to raise a diagnostic. The previous split —
                // JSON when warnings existed, a bare PEM file otherwise — meant the client
                // could not know what it was about to parse, so callers read .newSerialNumber
                // off a string on the common path and silently reported "serial unknown".
                return Ok(new
                {
                    pem = newCertPem,
                    warnings = reissueResult.Warnings,
                    diagnostics = reissueResult.Diagnostics,
                });
            }
        }

        /// <summary>
        /// Reissues a certificate from an existing CSR. Emits a
        /// <c>CertificateReissued</c> record (target type
        /// <c>CertificateRequest</c>) after the new cert is persisted. Enforces space fence,
        /// profile.use capability, and step-up MFA before delegating to the issuance service.
        /// A body <c>CsrId</c> must be empty or match the route, which is what the CA-scoped
        /// policy authorized.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
        [HttpPost("csr/{csrId:guid}/reissue")]
        [Authorize(Policy = "CaOperator")]
        public async Task<IActionResult> ReissueCsrId(Guid csrId, [FromBody] ReissueCertificateRequestByCsrId request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            // See ReissueCertId: the policy authorizes the route's request, so the body may not
            // name a different one.
            if (request.CsrId != Guid.Empty && request.CsrId != csrId)
                return BadRequest(new { error = "Request id in the request body does not match the URL." });
            request.CsrId = csrId;

            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            // Space fence.
            var fence = await EnforceSpaceFenceForCsrAsync(request.CsrId);
            if (fence != null) return fence;

            // Enforce profile.use capability on the profiles referenced by the CSR
            var profileCheckReissueCsr = await EnforceProfileUseForCsrAsync(_currentUser.User.Id, request.CsrId);
            if (profileCheckReissueCsr != null)
                return profileCheckReissueCsr;

            await EnsureReissuableProfileAsync(null, null, request.CsrId);

            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ReissueCert, request.CsrId.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            // Interactive admin reissue; see ReissueCertId.
            var reissueResult = await _certificateIssuanceService.ReissueCertificateAsync(
                null,
                null,
                request.CsrId,
                request.NotBefore,
                request.NotAfter,
                request.NewSubjectDn,
                request.NewSans,
                ValidityCeilingEnforcement.HonourSpacePolicy);
            var newCertPem = reissueResult.Pem;
            var certDer = CertificateUtil.ParseFromPem(newCertPem);
            var certName = CertificateUtil.ParseCnFromPem(newCertPem);
            var certEntry = await _dbContext.Certificates.ResolveBySerialOrNullAsync(CertificateUtil.FormatSerialNumber(certDer.SerialNumber));

            if (certEntry == null)
            {
                return NotFound("Newly generated certificate not found in the database.");
            }

            // ACL inheritance is done inside ReissueCertificateAsync, which is the only place
            // that still knows which certificate was replaced. Calling it again from here was a
            // duplicate of the same operation, and it had no way to identify the predecessor —
            // which is why the service used to guess by subject DN.

            // Emit CertificateReissued for the CSR-id reissue
            // path. Target entity is the CertificateRequest because that is the input
            // identifier the operator chose; the issued cert serial appears in the details
            // payload for cross-reference.
            var caInfoReissueCsr = await ResolveCaFromSigningProfileAsync(certEntry.SigningProfileId);
            await _audit.LogAsync(AuditActionType.CertificateReissued, _currentUser.User.Id, _currentUser.User.Username,
                "CertificateRequest", request.CsrId.ToString(),
                new
                {
                    CsrId = request.CsrId,
                    IssuedSerial = certEntry.SerialNumber,
                    SubjectDN = certEntry.SubjectDN,
                    NewSubjectDn = request.NewSubjectDn,
                    NewSans = request.NewSans,
                    OverridesApplied = request.NewSubjectDn != null || request.NewSans != null
                },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: caInfoReissueCsr?.CaId, spaceId: caInfoReissueCsr?.SpaceId);

            var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
            if (accept.Contains("application/x-x509-cert") || accept.Contains("application/pkix-cert") || accept.Contains("application/octet-stream") || accept.Contains(".der") || accept.Contains(".cer"))
            {
                var fileName = $"{certName}.cer";
                return File(certDer.GetEncoded(), DerContentType(accept), fileName);
            }
            else if (accept.Contains("application/x-pem-file"))
            {
                var fileName = $"{certName}.pem";
                return File(Encoding.UTF8.GetBytes(newCertPem), "application/x-pem-file", fileName);
            }
            else
            {
                // One shape, chosen by content negotiation rather than by whether this
                // particular issuance happened to raise a diagnostic. The previous split —
                // JSON when warnings existed, a bare PEM file otherwise — meant the client
                // could not know what it was about to parse, so callers read .newSerialNumber
                // off a string on the common path and silently reported "serial unknown".
                return Ok(new
                {
                    pem = newCertPem,
                    warnings = reissueResult.Warnings,
                    diagnostics = reissueResult.Diagnostics,
                });
            }
        }

        /// <summary>
        /// Enforces profile.use capability on both the CertProfile and SigningProfile
        /// referenced by a CSR. Returns null on allow, a 403 result on deny.
        /// </summary>
        private async Task<IActionResult?> EnforceProfileUseForCsrAsync(Guid userId, Guid csrId)
        {
            var csr = await _dbContext.CertificateRequests
                .AsNoTracking()
                .FirstOrDefaultAsync(c => c.Id == csrId);
            if (csr == null)
                return NotFound();

            if (csr.CertProfileId.HasValue)
            {
                if (!await _authService.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, "CertProfile", csr.CertProfileId.Value))
                    return StatusCode(403, new { error = "You do not have profile.use access on this certificate profile." });
            }

            if (csr.SigningProfileId.HasValue)
            {
                if (!await _authService.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, "SigningProfile", csr.SigningProfileId.Value))
                    return StatusCode(403, new { error = "You do not have profile.use access on this signing profile." });
            }

            return null;
        }

        /// <summary>
        /// Enforces profile.use capability on both profiles referenced by a certificate's
        /// original CSR. Looks up the certificate by ID or serial number, then finds the
        /// associated CSR. Returns null on allow, a 403 result on deny.
        /// </summary>
        private async Task<IActionResult?> EnforceProfileUseForCertAsync(Guid userId, Guid? certId, string? serial)
        {
            Shared.Entities.CertificateEntity? cert = null;
            if (certId.HasValue)
                cert = await _dbContext.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == certId.Value);
            else if (!string.IsNullOrWhiteSpace(serial))
                cert = await _dbContext.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial);
            if (cert == null)
                return NotFound();

            var csr = await _dbContext.CertificateRequests
                .AsNoTracking()
                .FirstOrDefaultAsync(c => c.IssuedCertificateId == cert.CertificateId);
            if (csr == null)
                return NotFound();

            if (csr.CertProfileId.HasValue)
            {
                if (!await _authService.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, "CertProfile", csr.CertProfileId.Value))
                    return StatusCode(403, new { error = "You do not have profile.use access on this certificate profile." });
            }

            if (csr.SigningProfileId.HasValue)
            {
                if (!await _authService.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, "SigningProfile", csr.SigningProfileId.Value))
                    return StatusCode(403, new { error = "You do not have profile.use access on this signing profile." });
            }

            return null;
        }
    }
}
