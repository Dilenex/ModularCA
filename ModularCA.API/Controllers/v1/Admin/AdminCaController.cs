using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Authorization;
using ModularCA.Core.Authorization;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using Serilog;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using ModularCA.Shared.Errors;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin
{
    /// <summary>
    /// Admin endpoints for managing Certificate Authorities including creation, listing, and hierarchy management.
    /// Class-level <c>[Authorize]</c> ensures no action falls through the
    /// permissive branch where a forgotten attribute meant an anonymous caller could reach
    /// a handler. Every action names its own policy; the class carries none, because policies
    /// stack rather than override, and a class-level CA-scoped policy would fail closed on any
    /// mutation whose target comes from the body (CA creation) before the action's own check ran.
    /// </summary>
    [ApiController]
    [Route("api/v1/admin/authorities")]
    [Authorize]
    [NodeRole(ProcessRole.Control)]
    public class AdminCaController(ICertificateStore certService, ICurrentUserService currentUser, ModularCADbContext db, IAuditService audit, CaCreationService caCreationService, IDistributedCache cache, ISecurityAlertService alertService, ICaGroupAuthorizationService groupAuth, IKeyCeremonyService ceremonySvc, IFeatureFlagService featureFlags, ModularCA.Core.Services.Ocsp.IOcspResponderReadiness ocspReadiness) : ControllerBase
    {
        private readonly ICertificateStore _certService = certService;
        private readonly ICurrentUserService _currentUser = currentUser;
        private readonly ModularCADbContext _db = db;
        private readonly IAuditService _audit = audit;
        private readonly CaCreationService _caCreation = caCreationService;
        private readonly IDistributedCache _cache = cache;
        private readonly ISecurityAlertService _alertService = alertService;
        private readonly ICaGroupAuthorizationService _groupAuth = groupAuth;
        private readonly IKeyCeremonyService _ceremonySvc = ceremonySvc;
        private readonly IFeatureFlagService _featureFlags = featureFlags;
        private readonly ModularCA.Core.Services.Ocsp.IOcspResponderReadiness _ocspReadiness = ocspReadiness;

        /// <summary>
        /// Lists the X.509 CAs the caller's <see cref="SpaceFence"/> lets them see, with each CA's
        /// type, default and enabled flags, parent, and its certificate's id, serial, subject DN
        /// and expiry. SSH CAs are left out; they are listed under <c>/api/v1/admin/ssh</c>.
        /// A parent outside the caller's fence is not identified: <c>parentCaId</c> is null and
        /// <c>parentHidden</c> is true (<see cref="ParentsOutsideFenceAsync"/>).
        /// Requires the <c>CaAuditor</c> policy.
        /// </summary>
        [HttpGet]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetCertificateAuthorities()
        {
            var query = _db.CertificateAuthorities
                .Include(ca => ca.Certificate)
                .Where(ca => !ca.IsSshCa) // SSH CAs are managed separately via /api/v1/admin/ssh
                .AsNoTracking()
                .AsQueryable();

            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            query = query.Where(fence.Predicate<ModularCA.Shared.Entities.CertificateAuthorityEntity>(ca => ca.SpaceId));

            var cas = await query.ToListAsync();
            var hiddenParents = await ParentsOutsideFenceAsync(cas, fence);

            var result = cas.Select(ca => new
            {
                ca.Id,
                ca.Name,
                ca.Label,
                ca.Type,
                IsRoot = ca.Type == "Root",
                ca.IsDefault,
                ca.IsEnabled,
                ParentCaId = ca.ParentCaId is Guid parentId && hiddenParents.Contains(parentId) ? null : ca.ParentCaId,
                ParentHidden = ca.ParentCaId is Guid hiddenId && hiddenParents.Contains(hiddenId),
                // The CA's certificate id, not just its serial. CRL schedules and several other
                // resources key on CaCertificateId, and without this the admin UI had no way to
                // resolve one from an authority — the Create CRL Schedule form was posting the
                // CA's own id into a CaCertificateId field and always 404ing.
                ca.CertificateId,
                CertificateSerial = ca.Certificate?.SerialNumber,
                CertificateSubjectDN = ca.Certificate?.SubjectDN,
                CertificateNotAfter = ca.Certificate?.NotAfter,
            });

            return Ok(result);
        }

        /// <summary>
        /// The parents of <paramref name="cas"/> that the caller may not see: those that are not
        /// among <paramref name="cas"/> and whose space <paramref name="fence"/> does not admit, or
        /// that no longer exist. A CA whose parent is one of them is returned with no id, name or
        /// label of that parent, and nothing of the parent's certificate: the same rule the list
        /// itself applies, so one fact about a CA outside the fence does not cross it. The parent's
        /// subject DN stays readable as the issuer of the child's own certificate, which the child
        /// carries wherever it goes.
        /// </summary>
        /// <param name="cas">The CAs being returned to the caller, already limited by the fence.</param>
        /// <param name="fence">The caller's fence for <c>cert.view</c>.</param>
        private async Task<HashSet<Guid>> ParentsOutsideFenceAsync(
            IReadOnlyCollection<ModularCA.Shared.Entities.CertificateAuthorityEntity> cas, SpaceFence fence)
        {
            var listed = cas.Select(ca => ca.Id).ToHashSet();
            var others = cas.Where(ca => ca.ParentCaId is Guid p && !listed.Contains(p))
                .Select(ca => ca.ParentCaId!.Value).Distinct().ToList();
            if (others.Count == 0)
                return [];
            // Past the soft-delete filter, as the lifetime facts read a parent: its space decides.
            var spaces = await _db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
                .Where(ca => others.Contains(ca.Id))
                .Select(ca => new { ca.Id, ca.SpaceId })
                .ToListAsync(HttpContext.RequestAborted);
            var admitted = spaces.Where(s => fence.Allows(s.SpaceId)).Select(s => s.Id).ToHashSet();
            return others.Where(id => !admitted.Contains(id)).ToHashSet();
        }

        /// <summary>
        /// Returns all CA certificates including system CAs, filtered by the caller's
        /// <see cref="SpaceFence"/>: an instance-wide caller sees all, others those of CAs inside it.
        /// </summary>
        [HttpGet("include-system-ca")]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetAllCaCertificates()
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var certs = await _certService.GetAllCertificatesAsync();
            var caCerts = certs.Where(c => c.IsCA).ToList();

            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (!fence.InstanceWide)
            {
                var accessibleCertIds = await _db.CertificateAuthorities
                    .Where(fence.Predicate<ModularCA.Shared.Entities.CertificateAuthorityEntity>(ca => ca.SpaceId))
                    .Where(ca => ca.CertificateId != null)
                    .Select(ca => ca.CertificateId!.Value)
                    .ToListAsync();
                var accessibleCertIdSet = new HashSet<Guid>(accessibleCertIds);
                caCerts = caCerts.Where(c => accessibleCertIdSet.Contains(c.CertificateId)).ToList();
            }

            return Ok(caCerts);
        }

        /// <summary>
        /// Returns system signing CA certificates. Requires CaAuditor policy.
        /// </summary>
        [HttpGet("system-ca")]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetSystemCaCertificates()
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();
            var certs = await _certService.GetAllCertificatesAsync();
            var caCerts = certs
                .Where(c => c.IsCA && (c.SubjectDN?.Contains("System Signing CA") ?? false))
                .ToList();
            return Ok(caCerts);
        }

        /// <summary>
        /// Retrieves CA certificate metadata by serial number. Enforces that
        /// the caller has access to the owning CA's space before returning the record, and
        /// collapses cross-space mismatches to 404 to avoid existence oracles.
        /// </summary>
        [HttpGet("{serial}")]
        [Authorize(Policy = "CaAuditor")]
        public async Task<ActionResult<CertificateInfoModel>> GetCertificateInfo(string serial)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();
            var cert = await _certService.GetCertificateInfoAsync(serial);
            if (cert == null)
                return NotFound();
            if (!await CallerCanSeeCaCertAsync(cert.CertificateId))
                return NotFound();
            return Ok(cert);
        }

        /// <summary>
        /// Downloads a CA certificate file by serial. Applies the same
        /// space gate as <see cref="GetCertificateInfo"/> and returns 404 on mismatch.
        /// </summary>
        [HttpGet("{serial}/file")]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetCertificateFile(string serial)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();
            var cert = await _certService.GetCertificateInfoAsync(serial);
            if (cert == null)
                return NotFound();
            if (!await CallerCanSeeCaCertAsync(cert.CertificateId))
                return NotFound();

            var acceptHeader = Request.Headers["Accept"].ToString();
            if (acceptHeader.Contains("application/x-pem-file", StringComparison.OrdinalIgnoreCase) ||
                acceptHeader.Contains("text/plain", StringComparison.OrdinalIgnoreCase))
            {
                var certName = cert.SubjectDN.Split(',')[0].Trim();
                var fileName = certName.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)
                    ? certName.Substring(3).Trim()
                    : certName;
                var pemBytes = System.Text.Encoding.UTF8.GetBytes(cert.Pem);
                return File(pemBytes, "application/x-pem-file", fileName);
            }
            else if (acceptHeader.Contains("application/x-x509-ca-cert", StringComparison.OrdinalIgnoreCase) ||
                     acceptHeader.Contains("application/pkix-cert", StringComparison.OrdinalIgnoreCase) ||
                     acceptHeader.Contains("application/octet-stream", StringComparison.OrdinalIgnoreCase))
            {
                var certDer = CertificateUtil.ParseFromPem(cert.Pem);
                var certName = cert.SubjectDN.Split(',')[0].Trim();
                var fileName = certName.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)
                    ? certName.Substring(3).Trim()
                    : certName;
                return File(certDer.GetEncoded(), "application/x-x509-ca-cert", fileName);
            }
            else
            {
                var certName = cert.SubjectDN.Split(',')[0].Trim();
                var fileName = certName.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)
                    ? certName.Substring(3).Trim()
                    : certName;
                var pemBytes = System.Text.Encoding.UTF8.GetBytes(cert.Pem);
                return File(pemBytes, "application/x-pem-file", fileName);
            }
        }

        /// <summary>
        /// Returns the CA hierarchy tree with each CA's space, full certificate details, protocol configs, and service URLs.
        /// Each CA carries <c>ocspResponder</c>: how it answers OCSP (<c>mode</c>), when every request for it
        /// is refused, why (<c>problem</c>), and the responder certificate it points at
        /// (<c>responderSerial</c>, <c>responderSubject</c>, <c>responderNotAfter</c>); null for a CA that is
        /// disabled or has no certificate. <c>certificate.carriesDigitalSignature</c> says whether the CA
        /// certificate's key usage includes digitalSignature; null when the certificate cannot be read.
        /// Each of <c>protocolConfigs</c> carries <c>advisories</c>: every reason that protocol cannot serve
        /// a request on this CA (<see cref="ModularCA.Shared.Enrollment.ProtocolRunnability.Blockers"/>),
        /// empty when nothing is known to be wrong, and <c>certProfileInfrastructure</c>: whether the
        /// certificate profile it names is kept for the system's own certificates
        /// (<see cref="InfrastructureCertProfiles.InfrastructureIdsAsync"/>). System Health lists the
        /// enabled ones that carry any, and the protocol map draws them as unable to run.
        /// Each CA also carries <c>keyAdvisories</c> (<see cref="CaKeyPolicy.Advisories"/>): what an operator
        /// should know about the CA's own key, today that an RSA key under 3072 bits should be replaced
        /// before 2031, and the notices of <see cref="CaCryptoperiod.Advisories"/> about its certificate
        /// and key over time (its certificate nearing its end, profiles asking for more time than it has
        /// left, a key past the configured usage period, a certificate that outlives its parent's); each
        /// has a <c>reason</c>, a <c>message</c>, a <c>severity</c> (<c>notice</c>, <c>warning</c>,
        /// <c>critical</c>) and a short <c>title</c>. Empty otherwise. The CA page and System Health show
        /// them. <c>cryptoperiod</c> carries the facts behind them (<see cref="CaCryptoperiodFacts"/>):
        /// since when the key has signed, the certificate's validity, the latest end of validity among
        /// the certificates it issued, and the longest validity its profiles allow.
        /// System admins see all CAs; other users see only CAs belonging to their accessible spaces.
        /// A parent CA outside the caller's fence is not identified anywhere in the answer
        /// (<see cref="ParentsOutsideFenceAsync"/>): <c>parentCaId</c> is null and
        /// <c>parentHidden</c> true, <c>cryptoperiod.parentName</c> and
        /// <c>cryptoperiod.parentCertificateNotAfter</c> are null, and the "outlives its parent"
        /// notice names no parent and gives no date of the parent's certificate.
        /// </summary>
        [HttpGet("hierarchy")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(200)]
        [ProducesResponseType(401)]
        public async Task<IActionResult> GetHierarchy()
        {
            var caQuery = _db.CertificateAuthorities
                .Include(ca => ca.Certificate)
                .Include(ca => ca.Space)
                .AsNoTracking()
                .Where(ca => !ca.IsSshCa) // SSH CAs are managed separately via /api/v1/admin/ssh — keep them out of the X.509 hierarchy
                .AsQueryable();

            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            caQuery = caQuery.Where(fence.Predicate<ModularCA.Shared.Entities.CertificateAuthorityEntity>(ca => ca.SpaceId));

            var cas = await caQuery.ToListAsync();
            var caIds = cas.Select(ca => ca.Id).ToHashSet();
            var hiddenParents = await ParentsOutsideFenceAsync(cas, fence);

            var protocolConfigs = await _db.CaProtocolConfigs
                .Include(pc => pc.SigningProfile)
                .Include(pc => pc.CertProfile)
                .Where(pc => caIds.Contains(pc.CaId))
                .AsNoTracking()
                .ToListAsync();

            var caCertIds = cas.Where(ca => ca.CertificateId != null).Select(ca => ca.CertificateId!.Value).ToHashSet();
            var serviceUrls = await _db.CaServiceUrls
                .Where(su => caCertIds.Contains(su.CaCertificateId))
                .AsNoTracking()
                .ToListAsync();

            var ocspStates = await _ocspReadiness.AssessAsync(caIds, HttpContext.RequestAborted);
            var infrastructureProfiles = await InfrastructureCertProfiles.InfrastructureIdsAsync(_db,
                protocolConfigs.Where(pc => pc.CertProfile != null).Select(pc => pc.CertProfile!).DistinctBy(p => p.Id).ToList(),
                HttpContext.RequestAborted);
            var utcNow = DateTime.UtcNow;
            // Asked of the request's services, like the OCSP service on the public controller: the
            // feed still answers, without the lifetime facts, where the service is not registered.
            // The fence decides whether a parent that is not in the list may be named.
            var lifecycle = HttpContext.RequestServices?.GetService<CaLifecycleService>() is { } caLifecycle
                ? await caLifecycle.DescribeAsync(cas, utcNow, HttpContext.RequestAborted, fence.Allows)
                : new Dictionary<Guid, CaLifecycleReport>();

            // Guard against a malformed parent chain (a ParentCaId cycle) causing unbounded
            // recursion → StackOverflowException → 500 that would blank the entire CA tree (and with
            // it the CA detail page and the Distribution service-URL tab, which both read this feed).
            var visited = new HashSet<Guid>();

            // Each CA's key and the signature on its certificate, read once: the chain notice
            // below walks them upward through the CAs in this answer.
            var chainLinks = cas.ToDictionary(ca => ca.Id, ca =>
            {
                var (key, signature) = ModularCA.Shared.Enrollment.ProtocolCompatibility.AlgorithmsOf(ca.Certificate);
                return new CaChainLink(key, signature, ca.ParentCaId);
            });

            object MapCa(Shared.Entities.CertificateAuthorityEntity ca)
            {
                visited.Add(ca.Id);

                var keyAlgorithm = chainLinks[ca.Id].KeyAlgorithm;
                var caValidity = ModularCA.Shared.Enrollment.ProtocolRunnability.ValidityOf(ca.Certificate);

                // Protocols disabled system-wide are left out here as they are on the protocol
                // configuration page: the row stays in the table, but a protocol this deployment
                // does not serve is not listed as configured on the CA.
                var caProtocols = protocolConfigs
                    .Where(pc => pc.CaId == ca.Id
                        && _featureFlags.IsEnabled(ModularCA.Shared.Enrollment.ProtocolCompatibility.FeatureFlagName(pc.Protocol)))
                    .Select(pc => new
                    {
                        pc.Protocol,
                        Enabled = pc.IsEnabled,
                        SigningProfileId = pc.SigningProfileId,
                        SigningProfileName = pc.SigningProfile?.Name,
                        CertProfileId = pc.CertProfileId,
                        CertProfileName = pc.CertProfile?.Name,
                        CertProfileInfrastructure = pc.CertProfileId is Guid profileId && infrastructureProfiles.Contains(profileId),
                        // The console warns on the CA page when SCEP takes requests without one.
                        pc.ScepChallengeRequired,
                        Advisories = ModularCA.Shared.Enrollment.ProtocolRunnability.Blockers(
                            ModularCA.Shared.Enrollment.ProtocolRunFacts.Of(ca, pc, pc.SigningProfile?.IssuerId, servedInstanceWide: true, keyAlgorithm, caValidity,
                                pc.Protocol == "OCSP" && ocspStates.TryGetValue(ca.Id, out var ocspState) ? ocspState.Problem : null),
                            utcNow),
                    })
                    .ToList();

                var urls = serviceUrls.FirstOrDefault(su => su.CaCertificateId == ca.CertificateId);

                return new
                {
                    ca.Id,
                    ca.Name,
                    ca.Label,
                    ca.SpaceId,
                    SpaceName = ca.Space?.Name,
                    ca.Type,
                    IsRoot = ca.Type == "Root",
                    ca.IsDefault,
                    ca.IsEnabled,
                    // A parent outside the caller's fence is not identified: no id here, no name below.
                    ParentCaId = ca.ParentCaId is Guid parentId && hiddenParents.Contains(parentId) ? null : ca.ParentCaId,
                    ParentHidden = ca.ParentCaId is Guid hiddenId && hiddenParents.Contains(hiddenId),
                    ca.OcspResponderCertificateId,
                    OcspResponder = ocspStates.TryGetValue(ca.Id, out var ocsp)
                        ? new { ocsp.Mode, ocsp.Problem, ocsp.ResponderSerial, ocsp.ResponderSubject, ocsp.ResponderNotAfter }
                        : null,
                    ca.CmpSigningCertificateId,
                    ca.CertificateId,
                    Certificate = ca.Certificate != null ? new
                    {
                        ca.Certificate.SerialNumber,
                        ca.Certificate.SubjectDN,
                        ca.Certificate.Issuer,
                        ca.Certificate.NotBefore,
                        ca.Certificate.NotAfter,
                        ca.Certificate.Thumbprints,
                        ca.Certificate.IsCA,
                        ca.Certificate.Revoked,
                        ca.Certificate.RevocationReason,
                        ca.Certificate.KeyUsagesJson,
                        ca.Certificate.ExtendedKeyUsagesJson,
                        ca.Certificate.Pem,
                        // Read from the certificate itself: it decides whether a CA without a CMP
                        // signer can sign CMP responses that OpenSSL-based clients accept.
                        CarriesDigitalSignature = CarriesDigitalSignature(ca.Certificate.Pem),
                    } : null,
                    // The key algorithm the CA actually has, read from its certificate. The console
                    // needs it to say, before anything is saved, that SCEP cannot run here.
                    KeyAlgorithm = keyAlgorithm,
                    // What to know about the CA's own key: an RSA key under 3072 bits should be replaced.
                    // and what its certificate and key have to say over time (CaCryptoperiod).
                    // And one about this host: it cannot check a chain signed with Ed25519 or Ed448.
                    KeyAdvisories = CaKeyPolicy.Advisories(ca.Certificate)
                        .Concat(lifecycle.TryGetValue(ca.Id, out var period) ? period.Advisories : [])
                        .Concat(CaKeyPolicy.ChainAdvisories(CaKeyPolicy.EdDsaInChain(ca.Id, chainLinks))).ToList(),
                    Cryptoperiod = lifecycle.TryGetValue(ca.Id, out var report) ? new
                    {
                        report.Facts.IsRoot,
                        report.Facts.KeyInUseSince,
                        KeyInUseSinceSource = CaCryptoperiodFacts.KeyInUseSinceSource,
                        KeyInUseDays = report.Facts.KeyInUseSince is DateTime since ? (int?)Math.Max(0, (int)(utcNow - since).TotalDays) : null,
                        report.Facts.CertificateCount,
                        report.Facts.CertificateNotBefore,
                        report.Facts.CertificateNotAfter,
                        DaysRemaining = report.Facts.CertificateNotAfter is DateTime end ? (int?)(int)Math.Floor((end - utcNow).TotalDays) : null,
                        report.Facts.LatestIssuedNotAfter,
                        LongestProfileValidityDays = report.Facts.LongestProfileValidity is TimeSpan longest ? (int?)(int)longest.TotalDays : null,
                        report.Facts.LongestProfileName,
                        // True when the only profile with a maximum is one of the CA's own infrastructure profiles.
                        report.Facts.LongestProfileIsInfrastructure,
                        report.Facts.ParentName,
                        report.Facts.ParentCertificateNotAfter,
                    } : null,
                    ProtocolConfigs = caProtocols,
                    ServiceUrls = urls != null ? new
                    {
                        urls.PublicBaseUrl,
                    } : null,
                    // Recursively nest children. Skip any already-visited CA so a cycle can't loop forever.
                    Children = cas.Where(c => c.ParentCaId == ca.Id && !visited.Contains(c.Id)).Select(c => MapCa(c)).ToList()
                };
            }

            // Top level = true roots (no parent) PLUS "orphans" whose parent is not in the visible set
            // (e.g. filtered out by the space fence or the SSH-CA exclusion). Surfacing orphans here
            // means a CA never silently disappears from the tree just because its parent isn't visible —
            // which previously made a freshly-created sub-CA (and the apparent loss of the whole list)
            // look like the data had vanished.
            var roots = cas.Where(ca => ca.ParentCaId == null || !caIds.Contains(ca.ParentCaId.Value));
            var result = roots.Select(ca => MapCa(ca)).ToList();

            return Ok(result);
        }

        /// <summary>Whether the certificate in <paramref name="pem"/> carries digitalSignature; null when it cannot be read.</summary>
        private static bool? CarriesDigitalSignature(string? pem)
        {
            if (string.IsNullOrWhiteSpace(pem)) return null;
            try { return CertificateUtil.CarriesDigitalSignature(CertificateUtil.ParseFromPem(pem)); }
            catch (Exception) { return null; }
        }

        /// <summary>
        /// Update CA properties. Runtime fields (Name, Label, IsDefault, IsEnabled) take effect immediately.
        /// A new label must match the label pattern and carry no reserved prefix (400); a label or
        /// name another CA of the instance has, soft-deleted CAs included, is a conflict (409), as is
        /// a new label while anything references the current one: issued certificates, ACME accounts
        /// or orders, or protocol audit records (<see cref="CaLabelRules.EnsureLabelChangeableAsync"/>,
        /// 409 <see cref="ErrorCodes.CaLabelLocked"/> naming them). A label once used is fixed for good.
        /// Making a CA the default clears the default on every other CA of the instance.
        /// Enabling a CA whose key, or the key of a CA above it, is classical while its scope is in
        /// PQC Only mode is allowed, and the answer carries an advisory in <c>advisories</c>: the CA
        /// issues nothing new there (<see cref="PqcOnlyEnableAdvisoryAsync"/>).
        /// Requires step-up MFA verification.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
        [HttpPut("{id:guid}")]
        [Authorize(Policy = "SystemOperator")]
        [RequireStepUp(StepUpOps.UpdateCa, "id")]
        public async Task<IActionResult> UpdateCa(Guid id, [FromBody] UpdateCaRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();

            var ca = await _db.CertificateAuthorities.FindAsync(id);
            if (ca == null)
                return NotFound(new { error = $"CA with ID {id} not found" });

            var newLabel = request.Label != null && request.Label != ca.Label ? request.Label : null;
            var newName = request.Name != null && request.Name != ca.Name ? request.Name : null;

            // The instance's mode: disabling a CA is a restriction, which a restricted instance
            // still accepts. Renaming, relabelling, changing the default or enabling a CA waits
            // for full mode. (DR mode has already refused the request at the filter.)
            var onlyDisables = newLabel == null && newName == null
                && (!request.IsDefault.HasValue || request.IsDefault.Value == ca.IsDefault)
                && (!request.IsEnabled.HasValue || !request.IsEnabled.Value || ca.IsEnabled);
            if (!onlyDisables && await ModularCA.Auth.Authorization.ModeGateFilter.RequireAsync(
                    HttpContext, ModularCA.Shared.Modes.ModeOperation.Frozen, "Changing a CA's name, label or default, or enabling it,") is { } modeRefusal)
                return modeRefusal;
            if (newLabel != null)
            {
                try
                {
                    CaLabelRules.Validate(newLabel);
                }
                catch (ArgumentException ex)
                {
                    return BadRequest(new { error = ex.Message });
                }
                try
                {
                    // The audit database is optional, so it is resolved here rather than injected.
                    await CaLabelRules.EnsureLabelChangeableAsync(_db, HttpContext.RequestServices.GetService<AuditDbContext>(), id, ca.Label);
                }
                catch (ResourceConflictException ex)
                {
                    return Conflict(new { error = ex.Message, code = ex.Code });
                }
            }
            try
            {
                await CaLabelRules.EnsureUniqueAsync(_db, newLabel, newName, exceptCaId: id);
            }
            catch (ResourceConflictException ex)
            {
                return Conflict(new { error = ex.Message, code = ex.Code });
            }

            var changes = new List<string>();

            if (request.Name != null && request.Name != ca.Name)
            {
                ca.Name = request.Name;
                changes.Add("Name");
            }
            if (request.Label != null && request.Label != ca.Label)
            {
                ca.Label = request.Label;
                changes.Add("Label");
            }
            if (request.IsDefault.HasValue && request.IsDefault.Value != ca.IsDefault)
            {
                if (request.IsDefault.Value)
                {
                    // Clear other defaults
                    var others = await _db.CertificateAuthorities
                        .Where(c => c.IsDefault && c.Id != id)
                        .ToListAsync();
                    foreach (var other in others) other.IsDefault = false;
                }
                ca.IsDefault = request.IsDefault.Value;
                changes.Add("IsDefault");
            }
            var advisories = new List<string>();
            if (request.IsEnabled.HasValue && request.IsEnabled.Value != ca.IsEnabled)
            {
                ca.IsEnabled = request.IsEnabled.Value;
                changes.Add("IsEnabled");
                if (ca.IsEnabled && await PqcOnlyEnableAdvisoryAsync(ca) is string advisory)
                    advisories.Add(advisory);
            }

            try
            {
                await _db.SaveChangesAsync();
            }
            catch (DbUpdateException ex) when (CaLabelRules.IsNameRace(ex))
            {
                var conflict = CaLabelRules.NameRaceConflict(newLabel, newName);
                return Conflict(new { error = conflict.Message, code = conflict.Code });
            }

            if (changes.Count > 0)
            {
                await _currentUser.EnsureLoadedAsync();
                await _audit.LogAsync(AuditActionType.CaUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CertificateAuthority", id.ToString(), new { Changes = changes, ca.Name, ca.Label },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
            }

            return Ok(new
            {
                message = changes.Count > 0 ? $"CA updated: {string.Join(", ", changes)}" : "No changes",
                changes,
                reissueRequired = false,
                advisories,
            });
        }

        /// <summary>
        /// The advisory for enabling <paramref name="ca"/> while its scope is in PQC Only mode and its
        /// key, or the key of a CA above it, is classical; null otherwise. Enabling is not refused:
        /// the CA keeps publishing CRLs and answering OCSP, and issuance refuses what it would sign.
        /// </summary>
        private async Task<string?> PqcOnlyEnableAdvisoryAsync(ModularCA.Shared.Entities.CertificateAuthorityEntity ca)
        {
            if (ca.IsSshCa || ca.CertificateId is not Guid certificateId)
                return null;
            var guard = new ModularCA.Core.Services.PqcOnly.PqcOnlyGuard(_db);
            if (await guard.InModeAsync([ca.SpaceId], HttpContext.RequestAborted) is not { Found: true })
                return null;
            var certificate = await _db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == certificateId, HttpContext.RequestAborted);
            if (certificate == null || await guard.ChainFindingAsync(certificate, HttpContext.RequestAborted) is null)
                return null;
            return PqcOnlyEnableAdvisory;
        }

        /// <summary>The advisory <see cref="UpdateCa"/> returns when a classical CA in a PQC Only scope is enabled.</summary>
        public const string PqcOnlyEnableAdvisory =
            "The CA is enabled, but its key or a CA above it is classical and its scope is PQC Only, so it issues nothing new. "
            + "It still publishes CRLs and answers OCSP for the certificates it issued before.";

        /// <summary>
        /// The key a new CA gets when its request names none, and what the create form
        /// pre-selects: the instance's <c>CertPolicy.DefaultKeyFamily</c> (<c>Classical</c> or
        /// <c>PostQuantum</c>) with the key algorithm and size it stands for
        /// (<see cref="KeyFamilyDefaults.NewCaKey"/>). Open to any signed-in administrator, since a
        /// space administrator creates CAs and cannot read the instance's settings. With
        /// <paramref name="spaceId"/>, or <paramref name="scope"/> <c>instance</c>, the default for a CA of
        /// that scope: post-quantum when the scope is in PQC Only mode, and <c>pqcOnly</c> true. A
        /// space outside the caller's fence (<c>cert.view</c>) is answered as no scope, so nothing is
        /// said about it.
        /// </summary>
        /// <param name="spaceId">The space the new CA would belong to.</param>
        /// <param name="scope"><c>instance</c> for an instance CA.</param>
        [HttpGet("key-defaults")]
        [Authorize]
        [RefuseQueryKey("tenantId", "spaceId")]
        public async Task<IActionResult> GetKeyDefaults([FromQuery] Guid? spaceId = null, [FromQuery] string? scope = null)
        {
            var family = ModularCA.API.Services.InstanceKeyDefault.Of(HttpContext);
            var pqcOnly = false;
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            var asked = spaceId != null || string.Equals(scope, ModularCA.Shared.Models.KeyCeremonyParameters.InstanceScope, StringComparison.OrdinalIgnoreCase);
            if (asked && fence.Allows(spaceId))
            {
                pqcOnly = (await HttpContext.RequestServices.GetRequiredService<IEffectivePolicyResolver>().ResolveAsync(spaceId, HttpContext.RequestAborted)).IsPqcOnly;
                if (pqcOnly)
                    family = ModularCA.Shared.Models.Config.DefaultKeyFamily.PostQuantum;
            }
            var (keyAlgorithm, keySize) = KeyFamilyDefaults.NewCaKey(family);
            return Ok(new { defaultKeyFamily = family.ToString(), keyAlgorithm, keySize, pqcOnly });
        }

        /// <summary>
        /// Create an intermediate CA signed by a parent CA. Requires step-up MFA verification.
        /// Open to a space administrator: <c>ca.manage</c> held space-wide for the target space,
        /// with a parent in that space or one the caller holds <c>ca.manage</c> on. The space
        /// and parent come from the body, so the check is made here rather than by a route policy
        /// (see <see cref="CaCreationAccess"/>). A parent that is disabled, revoked or outside its
        /// validity is refused before any ceremony is opened, as is a name constraint
        /// <see cref="NameConstraintRules"/> refuses (400). The body names the new CA's scope
        /// explicitly, a space id or scope "instance"; neither is a 400. A body that names no key
        /// algorithm gets the instance's default key (<see cref="GetKeyDefaults"/>).
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("create-intermediate")]
        [Authorize]
        [RequireStepUp(StepUpOps.CreateCa)]
        public async Task<IActionResult> CreateIntermediate([FromBody] CreateIntermediateCaRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            request.UseDefaultKeyWhenNoneNamed(await ModularCA.API.Services.InstanceKeyDefault.ForScopeAsync(HttpContext, request.SpaceId, HttpContext.RequestAborted));
            if (ModularCA.Shared.Models.KeyCeremonyParameters.ScopeError(request.SpaceId, request.Scope) is string scopeError)
                return BadRequest(new { error = scopeError });

            if (!await CaCreationAccess.MayCreateIntermediateAsync(_groupAuth, _db, _currentUser.User.Id, request.SpaceId, request.ParentCaId))
            {
                Log.Warning("Authorization denied for user {UserId} ({Username}) creating an intermediate CA in space {SpaceId} under parent {ParentCaId}",
                    _currentUser.User.Id, _currentUser.User.Username, request.SpaceId, request.ParentCaId);
                return StatusCode(403, new { error = "You need ca.manage for the target space, and for the parent CA when it belongs to another space." });
            }

            var parentCa = await _db.CertificateAuthorities
                .Include(ca => ca.Certificate)
                .FirstOrDefaultAsync(ca => ca.Id == request.ParentCaId && ca.IsEnabled);

            if (parentCa == null)
                return BadRequest(new { error = "Parent CA not found or disabled" });

            if (parentCa.Certificate == null)
                return BadRequest(new { error = "Parent CA has no certificate" });

            if (parentCa.Certificate.Revoked)
                return BadRequest(new { error = "Parent CA is revoked and cannot sign an intermediate." });
            var utcNow = DateTime.UtcNow;
            if (utcNow < parentCa.Certificate.NotBefore || utcNow > parentCa.Certificate.NotAfter)
                return BadRequest(new { error = "Parent CA is outside its validity and cannot sign an intermediate." });

            // An intermediate carries path length 0 and cannot sign another CA. The signer
            // refuses that certificate, but only once a ceremony has been approved and a key
            // generated; this says so first. A certificate that cannot be read here is left to
            // the creation service, which reads it again and refuses with its own reason.
            Org.BouncyCastle.X509.X509Certificate? parentBc = null;
            try { parentBc = CertificateUtil.ParseFromPem(parentCa.Certificate.Pem); }
            catch (Exception ex) when (ex is not OutOfMemoryException) { }
            if (parentBc != null && !CaCreationService.MaySignSubordinateCa(parentBc))
                return BadRequest(new { error = CaCreationService.ParentCannotSignCaMessage(parentCa.Name), code = ErrorCodes.ParentCaCannotSignCa });

            // The System Signing CA signs keystore entries only — never sub-CAs or
            // end-entity certs. Refuse to let it parent a new CA.
            if (string.Equals(parentCa.Label, "system-signing-ca", StringComparison.OrdinalIgnoreCase))
                return BadRequest(new { error = "The system signing CA cannot parent sub-CAs. Select a non-system CA as the parent." });

            // Enforce central key-algorithm policy before touching the service layer
            if (!KeyAlgorithmPolicy.IsAllowed(request.KeyAlgorithm, request.KeySize))
                return BadRequest(new { error = $"Key algorithm '{request.KeyAlgorithm}' with size/curve '{request.KeySize}' is not permitted. Allowed: {KeyAlgorithmPolicy.AllowedCaKeysText}." });
            // A new CA's RSA key is at least 3072 bits; refused before any ceremony is opened.
            if (CaKeyPolicy.RefusalForNewCa(request.KeyAlgorithm, request.KeySize) is { } keyRefusal)
                return BadRequest(new { error = keyRefusal });

            // Before any ceremony is opened, so approvers never vote on constraints that cannot build.
            if ((NameConstraintRules.ListError(request.NameConstraintsPermitted, nameof(request.NameConstraintsPermitted))
                ?? NameConstraintRules.ListError(request.NameConstraintsExcluded, nameof(request.NameConstraintsExcluded))) is string ncError)
                return BadRequest(new { error = ncError });

            // Check ceremony-first enforcement for this scope; an instance CA gets the instance's policy.
            var space = await new EffectivePolicyResolver(_db).ResolveAsync(request.SpaceId);
            if (!space.Found)
                return NotFound(new { error = $"Space '{request.SpaceId}' not found." });
            if (space.RequireKeyCeremony)
            {
                var parameters = new ModularCA.Shared.Models.KeyCeremonyParameters
                {
                    SubjectCN = request.SubjectCN,
                    SubjectO = request.SubjectO,
                    SubjectOU = request.SubjectOU,
                    SubjectL = request.SubjectL,
                    SubjectST = request.SubjectST,
                    SubjectC = request.SubjectC,
                    KeyAlgorithm = request.KeyAlgorithm,
                    KeySize = request.KeySize,
                    ValidityYears = request.ValidityYears,
                    SpaceId = request.SpaceId,
                    Scope = request.SpaceId == null ? ModularCA.Shared.Models.KeyCeremonyParameters.InstanceScope : null,
                    ParentCaId = request.ParentCaId,
                    Label = request.Label,
                    PublicBaseUrl = request.PublicBaseUrl,
                    CertProfileId = request.CertProfileId,
                    NameConstraintsPermitted = request.NameConstraintsPermitted,
                    NameConstraintsExcluded = request.NameConstraintsExcluded,
                };
                if (await AdminKeyCeremonyController.RefuseCaCreationParametersAsync(_caCreation, parameters) is { } refused)
                    return refused;
                var ceremony = await _ceremonySvc.InitiateAsync(
                    "CreateIntermediateCA",
                    $"Create intermediate CA '{request.SubjectCN}' under {parentCa.Name}",
                    string.Empty,
                    _currentUser.User.Id,
                    _currentUser.User.Username ?? string.Empty,
                    System.Text.Json.JsonSerializer.Serialize(parameters));
                return Ok(new
                {
                    requiresCeremony = true,
                    ceremonyId = ceremony.Id,
                    ceremony.Status,
                    ceremony.RequiredApprovals,
                    message = $"Key ceremony required for {space.Describe()}. A ceremony has been created and requires {ceremony.RequiredApprovals} approval(s)."
                });
            }

            try
            {
                var newCa = await _caCreation.CreateIntermediateAsync(
                    parentCa, parentCa.Certificate,
                    request.SubjectCN, request.SubjectO, request.SubjectOU,
                    request.SubjectL, request.SubjectST, request.SubjectC,
                    request.KeyAlgorithm, request.KeySize, request.ValidityYears,
                    request.Label, request.SpaceId,
                    publicBaseUrl: request.PublicBaseUrl,
                    certProfileId: request.CertProfileId,
                    nameConstraintsPermittedJson: request.NameConstraintsPermitted is { Count: > 0 } perm
                        ? System.Text.Json.JsonSerializer.Serialize(perm)
                        : null,
                    nameConstraintsExcludedJson: request.NameConstraintsExcluded is { Count: > 0 } excl
                        ? System.Text.Json.JsonSerializer.Serialize(excl)
                        : null);

                await _currentUser.EnsureLoadedAsync();
                await _audit.LogAsync(AuditActionType.CaCreated, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CertificateAuthority", newCa.Id.ToString(),
                    new { newCa.Name, newCa.Label, newCa.Type, request.KeyAlgorithm, request.KeySize },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: newCa.Id, spaceId: request.SpaceId);

                return Ok(new
                {
                    newCa.Id,
                    newCa.Name,
                    newCa.Label,
                    newCa.Type,
                    newCa.CertificateId,
                    newCa.ParentCaId,
                    message = $"Intermediate CA '{request.SubjectCN}' created successfully"
                });
            }
            catch (Exception ex)
            {
                Log.Warning(ex, "Failed to create intermediate CA");

                // Every CA creation attempt — including
                // failures — must produce an audit trail. Wrapped so the audit emission
                // cannot mask the original error response.
                try
                {
                    await _currentUser.EnsureLoadedAsync();
                    await _audit.LogAsync(AuditActionType.CaCreated, _currentUser.User?.Id, _currentUser.User?.Username,
                        "CertificateAuthority", request.ParentCaId.ToString(),
                        new
                        {
                            Type = "Intermediate",
                            request.SubjectCN,
                            request.Label,
                            request.KeyAlgorithm,
                            request.KeySize,
                            request.ParentCaId,
                            request.SpaceId,
                        },
                        HttpContext.Connection.RemoteIpAddress?.ToString(),
                        success: false,
                        errorMessage: ex.Message,
                        spaceId: request.SpaceId);
                }
                catch (Exception auditEx)
                {
                    Log.Warning(auditEx, "Audit emission for failed intermediate CA creation failed");
                }

                return DescribeCreationFailure(ex, "intermediate");
            }
        }

        /// <summary>Request body for POST /authorities/{caId}/renew-certificate.</summary>
        public class RenewCaCertificateRequest
        {
            /// <summary>Validity of the new certificate in years from now, 1 to 50. An intermediate's is shortened to its parent's certificate.</summary>
            [Range(1, CaCertificateRenewalService.MaxValidityYears)]
            public int ValidityYears { get; set; } = 10;

            /// <summary>
            /// The reason codes of the validity warnings the administrator has read and accepts
            /// (<see cref="CaKeyPolicy.ValidityAdvisories"/>). Today one warning has to be
            /// acknowledged: <c>CaRsaKeyBelow3072Past2030</c>. Without it the call answers 409 with
            /// the warnings and renews nothing.
            /// </summary>
            public List<string>? Acknowledge { get; set; }
        }

        /// <summary>
        /// Renews a CA's certificate over the key it has
        /// (<c>docs/architecture/ca-certificate-renewal.md</c>): the same key, subject and
        /// extensions, a new serial and a new validity of <c>validityYears</c> from now (1 to 50; an
        /// intermediate's is shortened to its parent's certificate, and the response says so). A root
        /// signs its own; an intermediate's is signed by its parent CA of this instance. The earlier
        /// certificate stays valid and served and is not revoked. A root needs a system
        /// administrator; an intermediate, <c>ca.manage</c> for its space. Where the CA's scope
        /// requires a key ceremony the call opens a <c>RenewCaCertificate</c> ceremony instead
        /// (<c>requiresCeremony: true</c>) that records the exact expiry, and the renewal happens
        /// when the approved ceremony is executed. The system signing CA is renewed like any root.
        /// A validity warning that has to be acknowledged answers 409 until its reason is sent in
        /// <c>acknowledge</c>; a notice travels in <c>advisories</c>. Refused with 400 for a
        /// revoked CA certificate, an intermediate whose issuer is not a CA of this instance, a
        /// parent that cannot sign, and a validity that would not end after the current
        /// certificate's. A refusal names the parent CA only to a caller who may see it (a system
        /// administrator, or one whose space fence admits the parent's space); to anyone else it
        /// says "the parent CA". Requires step-up MFA bound to the CA.
        /// </summary>
        /// <param name="caId">The CA whose certificate is renewed.</param>
        /// <param name="request">The validity asked for.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/renew-certificate")]
        [Authorize]
        [RequireStepUp(StepUpOps.RenewCaCertificate, "caId")]
        public async Task<IActionResult> RenewCertificate(Guid caId, [FromBody] RenewCaCertificateRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();

            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });

            // As creation: a root is a system administrator's; an intermediate, its space's ca.manage.
            var userId = _currentUser.User.Id;
            var systemAdmin = await _groupAuth.IsSystemAdminAsync(userId);
            var allowed = systemAdmin
                || (ca.ParentCaId != null && await _groupAuth.HasScopeCapabilityAsync(userId, ca.SpaceId, Capabilities.CaManage));
            if (!allowed)
            {
                Log.Warning("Authorization denied for user {UserId} ({Username}) renewing the certificate of CA {CaId}", userId, _currentUser.User.Username, caId);
                return StatusCode(403, new { error = ca.ParentCaId == null
                    ? "Renewing a root CA's certificate needs a system administrator."
                    : "You need ca.manage for the CA's space to renew its certificate." });
            }

            // A refusal names the parent CA only to a caller who may see it: a system administrator,
            // or one whose fence admits the parent's space.
            var renewalFence = SpaceFence.From(HttpContext, Capabilities.CertView);
            bool MayNameParentIn(Guid? spaceId) => systemAdmin || renewalFence.Allows(spaceId);

            var renewal = HttpContext.RequestServices.GetRequiredService<CaCertificateRenewalService>();
            var plan = await renewal.PlanAsync(caId, request.ValidityYears, DateTime.UtcNow, HttpContext.RequestAborted, MayNameParentIn);

            // What to know about the validity chosen. A warning has to be acknowledged before
            // anything is signed or any ceremony opened; a notice only travels with the answer.
            var validityAdvisories = CaKeyPolicy.ValidityAdvisories(plan.IsRoot, DateTime.UtcNow, plan.NotAfter, CaKeyPolicy.RsaBitsOf(plan.CurrentRow));
            var unacknowledged = validityAdvisories
                .Where(a => a.Severity != CaKeyAdvisory.Notice && request.Acknowledge?.Contains(a.Reason, StringComparer.Ordinal) != true)
                .ToList();
            if (unacknowledged.Count > 0)
                return Conflict(new
                {
                    error = "This renewal carries a warning that has to be acknowledged. Send its reason in 'acknowledge' to go ahead.",
                    requiresAcknowledgement = true,
                    advisories = unacknowledged,
                    notAfter = plan.NotAfter,
                });
            var policy = await new EffectivePolicyResolver(_db).ResolveAsync(ca.SpaceId);
            if (policy.RequireKeyCeremony)
            {
                var parametersJson = System.Text.Json.JsonSerializer.Serialize(new ModularCA.Shared.Models.RenewCaCertificateCeremonyParameters
                {
                    CaId = ca.Id,
                    CaName = ca.Name,
                    CurrentCertificateId = plan.CurrentRow.CertificateId,
                    CurrentSerialNumber = plan.CurrentRow.SerialNumber,
                    NotAfter = plan.NotAfter,
                    SpaceId = ca.SpaceId,
                    // What the initiator was told, and what they acknowledged, for the approvers.
                    Advisories = validityAdvisories.Select(a => new ModularCA.Shared.Models.RenewalAdvisory
                        { Reason = a.Reason, Severity = a.Severity, Title = a.Title, Message = a.Message }).ToList(),
                    Acknowledged = validityAdvisories.Where(a => a.Severity != CaKeyAdvisory.Notice).Select(a => a.Reason).ToList(),
                }, ModularCA.Shared.Utils.SafeJsonOptions.Stored);
                var ceremony = await _ceremonySvc.InitiateAsync(
                    ModularCA.Shared.Models.RenewCaCertificateCeremonyParameters.OperationType,
                    $"Renew the certificate of CA '{ca.Name}' over the same key, valid until {plan.NotAfter:yyyy-MM-dd}",
                    ca.Id.ToString(),
                    userId,
                    _currentUser.User.Username ?? string.Empty,
                    parametersJson);
                _ = _alertService.RaiseAlertAsync("KeyCeremonyInitiated", AlertSeverity.Critical,
                    $"CA certificate renewal ceremony created for {ca.Name} by {_currentUser.User.Username}",
                    new { CeremonyId = ceremony.Id, CaId = ca.Id, plan.NotAfter });
                return Ok(new
                {
                    requiresCeremony = true,
                    ceremonyId = ceremony.Id,
                    ceremony.Status,
                    ceremony.RequiredApprovals,
                    notAfter = plan.NotAfter,
                    shortenedToParent = plan.ShortenedToParent,
                    advisories = validityAdvisories,
                    message = $"Key ceremony required for {policy.Describe()}. A ceremony has been created and requires {ceremony.RequiredApprovals} approval(s).",
                });
            }

            try
            {
                var result = await renewal.RenewAsync(caId, plan.NotAfter, ceremonyId: null, _currentUser.User.Username, HttpContext.RequestAborted, MayNameParentIn);
                await _audit.LogAsync(AuditActionType.CaCertificateRenewed, userId, _currentUser.User.Username,
                    "CertificateAuthority", caId.ToString(),
                    new
                    {
                        result.Ca.Name, result.Ca.Label,
                        PreviousSerial = result.Previous.SerialNumber, NewSerial = result.Renewed.SerialNumber,
                        result.Renewed.NotBefore, result.Renewed.NotAfter, SameKey = true,
                    },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return Ok(new
                {
                    requiresCeremony = false,
                    caId = result.Ca.Id,
                    certificateId = result.Renewed.CertificateId,
                    serialNumber = result.Renewed.SerialNumber,
                    previousSerialNumber = result.Previous.SerialNumber,
                    notBefore = result.Renewed.NotBefore,
                    notAfter = result.Renewed.NotAfter,
                    shortenedToParent = plan.ShortenedToParent,
                    advisories = validityAdvisories,
                    message = $"The certificate of CA '{result.Ca.Name}' was renewed. The earlier certificate (serial {result.Previous.SerialNumber}) stays valid until it expires and was not revoked.",
                });
            }
            catch (Exception ex) when (ex is RequestValidationException or ModularCA.Shared.Signing.SigningRefusedException)
            {
                // A refused renewal leaves a trail too; the rendering is the middleware's or, for
                // a signer refusal, the message the signer gave.
                await _audit.LogAsync(AuditActionType.CaCertificateRenewed, userId, _currentUser.User.Username,
                    "CertificateAuthority", caId.ToString(), new { ca.Name, ca.Label, request.ValidityYears },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                if (ex is ModularCA.Shared.Signing.SigningRefusedException refused)
                    return refused.Reason is ModularCA.Shared.Signing.SigningRefusalReason.SignerLocked or ModularCA.Shared.Signing.SigningRefusalReason.SignerUnavailable
                        ? StatusCode(503, new { error = refused.Message })
                        : BadRequest(new { error = $"The signer refused the renewal: {refused.Message}", reason = refused.Reason.ToString() });
                throw;
            }
        }

        /// <summary>
        /// The certificates a CA has had, newest first: the current one and every earlier one a
        /// renewal superseded. Each carries its serial, validity, SHA-256 thumbprint, the id of its
        /// key (<c>keyId</c>, SHA-256 of the public key, the same for every certificate of a CA
        /// renewed over its key), whether it is the current one, how it became the CA's
        /// (<c>origin</c>: <c>Initial</c> or <c>Renewal</c>), when, by whom and under which
        /// ceremony when recorded, whether it is revoked or expired, and its PEM for download. An
        /// earlier certificate is also served publicly at <c>/ca/{serial}</c>.
        /// </summary>
        /// <param name="caId">The CA.</param>
        [HttpGet("{caId:guid}/certificates")]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetCertificateHistory(Guid caId)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (!fence.InstanceWide && !fence.Allows(ca.SpaceId))
                return NotFound(new { error = "Certificate authority not found." });

            var ids = await IssuerChainResolver.CaCertificateIdsAsync(_db, caId, HttpContext.RequestAborted);
            var rows = await _db.Certificates.AsNoTracking().Where(c => ids.Contains(c.CertificateId)).ToListAsync();
            var history = await _db.CaCertificates.AsNoTracking().Where(h => h.CertificateAuthorityId == caId).ToListAsync();
            var now = DateTime.UtcNow;

            var result = rows
                .Select(row =>
                {
                    var recorded = history.FirstOrDefault(h => h.CertificateId == row.CertificateId);
                    string? keyId = recorded?.KeyId;
                    string? sha256 = null;
                    try
                    {
                        var parsed = CertificateUtil.ParseFromPem(row.Pem);
                        keyId ??= Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(
                            ModularCA.Shared.Signing.KeyCodec.SubjectPublicKeyInfoOf(ModularCA.Shared.Signing.KeyCodec.PublicKeyOf(parsed)).GetDerEncoded()));
                        sha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(parsed.GetEncoded()));
                    }
                    catch (Exception)
                    {
                        // An unreadable row is listed with what the row itself says.
                    }
                    return new
                    {
                        row.CertificateId,
                        row.SerialNumber,
                        row.SubjectDN,
                        row.Issuer,
                        row.NotBefore,
                        row.NotAfter,
                        Sha256 = sha256,
                        KeyId = keyId,
                        IsCurrent = row.CertificateId == ca.CertificateId,
                        Origin = recorded?.Origin ?? ModularCA.Shared.Entities.CaCertificateEntity.OriginInitial,
                        ActivatedAt = recorded?.ActivatedAt ?? row.CreatedAt,
                        recorded?.SupersededAt,
                        recorded?.CeremonyId,
                        recorded?.Actor,
                        row.Revoked,
                        Expired = row.NotAfter <= now,
                        row.Pem,
                    };
                })
                .OrderByDescending(c => c.IsCurrent).ThenByDescending(c => c.ActivatedAt)
                .ToList();
            return Ok(result);
        }

        /// <summary>
        /// Chooses the response for a failed CA creation: the exception's own message when the
        /// operator can act on it, and the sanitized 500 otherwise.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Both creation endpoints previously answered every failure with "An unexpected error
        /// occurred … Please try again." That is not merely unhelpful, it is wrong: the failures
        /// an operator actually hits here are configuration refusals — an ExtendedKeyUsage on a
        /// CA certificate, a key usage RFC 5480 forbids for the chosen key type, a parent CA with
        /// no usable private key — and retrying reproduces them exactly. The guards raising them
        /// already carry a sentence naming the rule and the fix; the catch discarded it.
        /// </para>
        /// <para>
        /// The type filter is the security control, not the message text. Only the three
        /// exception families that mean "the request asked for something not allowed" are
        /// forwarded; everything else keeps the sanitized 500, because arbitrary exception text
        /// carries SQL, file paths and occasionally key material. This mirrors
        /// <c>ReissueInfrastructure</c>, which already made the same trade for the same reason.
        /// </para>
        /// <para>
        /// A <see cref="RequestValidationException"/> is rethrown rather than formatted here, so
        /// <c>RequestValidationMiddleware</c> stays the single renderer for that family and its
        /// per-type fields (<c>violations</c>, <c>allowed</c>, <c>parameter</c>, <c>code</c>)
        /// survive. That is now the common case rather than a future one: the CA rules in
        /// <c>CaCertificateRules</c> and most of <c>CaCreationService</c> raise that family, so
        /// an EKU-on-a-CA refusal arrives as a coded 400 and only the stragglers still take the
        /// <see cref="InvalidOperationException"/> branch below.
        /// </para>
        /// </remarks>
        /// <param name="ex">The exception the creation attempt failed with.</param>
        /// <param name="kind">"root" or "intermediate", for the fallback message.</param>
        private IActionResult DescribeCreationFailure(Exception ex, string kind)
        {
            if (ex is RequestValidationException)
            {
                // Capture-and-throw rather than `throw ex`, which would reset the stack trace.
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex).Throw();
            }

            if (ex is InvalidOperationException or ArgumentException or NotSupportedException)
            {
                return BadRequest(new { error = ex.Message });
            }

            var correlationId = HttpContext.Items.TryGetValue("CorrelationId", out var cid) && cid is string s
                ? s
                : HttpContext.TraceIdentifier;

            return StatusCode(500, new
            {
                error = $"An unexpected error occurred while creating the {kind} CA. "
                      + "Contact your administrator with the correlation id below.",
                correlationId,
            });
        }

        /// <summary>
        /// Shared space gate for CA certificate lookups. Returns true when the caller's
        /// <see cref="SpaceFence"/> is instance-wide, or when the owning CA's scope is inside it
        /// (an instance CA needs instance scope). An unbound cert is refused to everyone else.
        /// </summary>
        private async Task<bool> CallerCanSeeCaCertAsync(Guid certificateId)
        {
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (fence.InstanceWide)
                return true;

            // If the certificate is not bound to any CertificateAuthorities row, fall back
            // to denying — admin callers should never reach here through an unbound cert.
            // The CA whose certificate it is, current or an earlier one a renewal superseded.
            var owner = IssuerChainResolver.OwnerOf(_db, certificateId);
            return owner != null && fence.Allows(owner.SpaceId);
        }

        /// <summary>
        /// Create a new self-signed root CA. Requires step-up MFA verification. The body names the
        /// CA's scope explicitly, a space id or scope "instance"; neither is a 400. A name
        /// constraint <see cref="NameConstraintRules"/> refuses is a 400, before any ceremony is opened.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("create-root")]
        [Authorize(Policy = "SystemAdmin")]
        [RequireStepUp(StepUpOps.CreateCa)]
        public async Task<IActionResult> CreateRoot([FromBody] CreateRootCaRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            request.UseDefaultKeyWhenNoneNamed(await ModularCA.API.Services.InstanceKeyDefault.ForScopeAsync(HttpContext, request.SpaceId, HttpContext.RequestAborted));
            if (ModularCA.Shared.Models.KeyCeremonyParameters.ScopeError(request.SpaceId, request.Scope) is string scopeError)
                return BadRequest(new { error = scopeError });

            if (string.IsNullOrWhiteSpace(request.SubjectCN))
                return BadRequest(new { error = "Common Name is required" });

            // Enforce central key-algorithm policy before touching the service layer
            if (!KeyAlgorithmPolicy.IsAllowed(request.KeyAlgorithm, request.KeySize))
                return BadRequest(new { error = $"Key algorithm '{request.KeyAlgorithm}' with size/curve '{request.KeySize}' is not permitted. Allowed: {KeyAlgorithmPolicy.AllowedCaKeysText}." });
            // A new CA's RSA key is at least 3072 bits; refused before any ceremony is opened.
            if (CaKeyPolicy.RefusalForNewCa(request.KeyAlgorithm, request.KeySize) is { } keyRefusal)
                return BadRequest(new { error = keyRefusal });

            // Before any ceremony is opened, so approvers never vote on constraints that cannot build.
            if ((NameConstraintRules.ListError(request.NameConstraintsPermitted, nameof(request.NameConstraintsPermitted))
                ?? NameConstraintRules.ListError(request.NameConstraintsExcluded, nameof(request.NameConstraintsExcluded))) is string ncError)
                return BadRequest(new { error = ncError });

            // Check ceremony-first enforcement for this scope; an instance CA gets the instance's policy.
            var rootSpace = await new EffectivePolicyResolver(_db).ResolveAsync(request.SpaceId);
            if (!rootSpace.Found)
                return NotFound(new { error = $"Space '{request.SpaceId}' not found." });
            if (rootSpace.RequireKeyCeremony)
            {
                var parameters = new ModularCA.Shared.Models.KeyCeremonyParameters
                {
                    SubjectCN = request.SubjectCN,
                    SubjectO = request.SubjectO,
                    SubjectOU = request.SubjectOU,
                    SubjectL = request.SubjectL,
                    SubjectST = request.SubjectST,
                    SubjectC = request.SubjectC,
                    KeyAlgorithm = request.KeyAlgorithm,
                    KeySize = request.KeySize,
                    ValidityYears = request.ValidityYears,
                    SpaceId = request.SpaceId,
                    Scope = request.SpaceId == null ? ModularCA.Shared.Models.KeyCeremonyParameters.InstanceScope : null,
                    Label = request.Label,
                    PublicBaseUrl = request.PublicBaseUrl,
                    NameConstraintsPermitted = request.NameConstraintsPermitted,
                    NameConstraintsExcluded = request.NameConstraintsExcluded,
                };
                if (await AdminKeyCeremonyController.RefuseCaCreationParametersAsync(_caCreation, parameters) is { } refused)
                    return refused;
                var ceremony = await _ceremonySvc.InitiateAsync(
                    "CreateRootCA",
                    $"Create root CA '{request.SubjectCN}'",
                    string.Empty,
                    _currentUser.User.Id,
                    _currentUser.User.Username ?? string.Empty,
                    System.Text.Json.JsonSerializer.Serialize(parameters));
                return Ok(new
                {
                    requiresCeremony = true,
                    ceremonyId = ceremony.Id,
                    ceremony.Status,
                    ceremony.RequiredApprovals,
                    message = $"Key ceremony required for {rootSpace.Describe()}. A ceremony has been created and requires {ceremony.RequiredApprovals} approval(s)."
                });
            }

            try
            {
                var newCa = await _caCreation.CreateRootAsync(
                    request.SubjectCN, request.SubjectO, request.SubjectOU,
                    request.SubjectL, request.SubjectST, request.SubjectC,
                    request.KeyAlgorithm, request.KeySize, request.ValidityYears,
                    request.Label, request.SpaceId,
                    publicBaseUrl: request.PublicBaseUrl,
                    nameConstraintsPermittedJson: request.NameConstraintsPermitted is { Count: > 0 } perm
                        ? System.Text.Json.JsonSerializer.Serialize(perm)
                        : null,
                    nameConstraintsExcludedJson: request.NameConstraintsExcluded is { Count: > 0 } excl
                        ? System.Text.Json.JsonSerializer.Serialize(excl)
                        : null);

                await _currentUser.EnsureLoadedAsync();
                await _audit.LogAsync(AuditActionType.CaCreated, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CertificateAuthority", newCa.Id.ToString(),
                    new { newCa.Name, newCa.Label, Type = "Root", request.KeyAlgorithm, request.KeySize },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: newCa.Id, spaceId: request.SpaceId);

                _ = _alertService.RaiseAlertAsync("RootCaCreated", AlertSeverity.Warning, $"Root CA '{request.SubjectCN}' created by {_currentUser.User?.Username}", new { CaId = newCa.Id, newCa.Name, request.KeyAlgorithm, request.KeySize });
                return Ok(new
                {
                    newCa.Id,
                    newCa.Name,
                    newCa.Label,
                    newCa.Type,
                    newCa.CertificateId,
                    message = $"Root CA '{request.SubjectCN}' created successfully"
                });
            }
            catch (Exception ex)
            {
                Log.Warning(ex, "Failed to create root CA");

                // Mirror the success-path CaCreated audit
                // with success=false on the failure branch so SIEM has a single action
                // type to filter on for "CA creation attempt." Wrapped so audit failure
                // cannot mask the user-facing 500.
                try
                {
                    await _currentUser.EnsureLoadedAsync();
                    await _audit.LogAsync(AuditActionType.CaCreated, _currentUser.User?.Id, _currentUser.User?.Username,
                        "CertificateAuthority", request.SubjectCN,
                        new
                        {
                            Type = "Root",
                            request.SubjectCN,
                            request.Label,
                            request.KeyAlgorithm,
                            request.KeySize,
                            request.SpaceId,
                        },
                        HttpContext.Connection.RemoteIpAddress?.ToString(),
                        success: false,
                        errorMessage: ex.Message,
                        spaceId: request.SpaceId);
                }
                catch (Exception auditEx)
                {
                    Log.Warning(auditEx, "Audit emission for failed root CA creation failed");
                }

                return DescribeCreationFailure(ex, "root");
            }
        }

        /// <summary>
        /// Reissues a CA's delegated OCSP responder and/or TSA certificate.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Use this rather than the generic certificate-reissue flow. That flow revokes the old
        /// certificate and issues a replacement, but nothing updates
        /// <c>CertificateAuthorities.OcspResponderCertificateId</c> — those pointers were only
        /// ever written by bootstrap and by CA creation. The CA is left pointing at a revoked
        /// certificate, the OCSP resolver filters revoked certificates out, finds nothing, and
        /// refuses to fall back to CA-direct signing because a responder was configured. Every
        /// request to that CA then answers <c>unauthorized</c>, and restarting does not help
        /// because the stale pointer is in the database.
        /// </para>
        /// <para>
        /// This action performs the whole operation: issue, repoint, write the key to the
        /// keystore, register the identity in the runtime registry, and revoke the predecessor as
        /// Superseded. It also repairs a CA already left in the broken state, which is its most
        /// likely first use.
        /// </para>
        /// </remarks>
        /// <param name="caId">The CA to operate on.</param>
        /// <param name="request">Which certificates to reissue.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/reissue-infrastructure")]
        [Authorize(Policy = "SystemOperator")]
        [RequireStepUp(StepUpOps.ReissueInfrastructureCerts, "caId")]
        public async Task<IActionResult> ReissueInfrastructure(Guid caId, [FromBody] ReissueInfrastructureRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();

            var ca = await _db.CertificateAuthorities.FirstOrDefaultAsync(c => c.Id == caId && !c.IsDeleted);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });

            // CA-scoped authorization: reissuing a CA's responder is a change to that CA.
            if (!await _groupAuth.HasCaCapabilityAsync(_currentUser.User.Id, ca.Id, ModularCA.Shared.Authorization.Capabilities.CaManage))
                return StatusCode(403, new { error = "You are not authorized to manage this certificate authority." });

            if (!request.ReissueOcspResponder && !request.ReissueTsa && !request.ReissueCmpSigner)
                return BadRequest(new { error = "Select the OCSP responder, the TSA, the CMP signer, or any combination." });

            try
            {
                var result = await _caCreation.ReissueInfrastructureCertsAsync(
                    caId,
                    request.ReissueOcspResponder,
                    request.ReissueTsa,
                    request.RevokeSuperseded,
                    request.ReissueCmpSigner);

                await _audit.LogAsync(
                    AuditActionType.CertificateReissued,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "CertificateAuthority", caId.ToString(),
                    new
                    {
                        Action = "ReissueInfrastructureCerts",
                        result.CaLabel,
                        result.NewOcspResponderSerial,
                        result.NewTsaSerial,
                        result.NewCmpSignerSerial,
                        SupersededRevoked = result.SupersededSerialsRevoked,
                    },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);

                return Ok(new
                {
                    message = "Infrastructure certificates reissued. The responder is live immediately — no restart required.",
                    caLabel = result.CaLabel,
                    newOcspResponderSerial = result.NewOcspResponderSerial,
                    newTsaSerial = result.NewTsaSerial,
                    newCmpSignerSerial = result.NewCmpSignerSerial,
                    supersededRevoked = result.SupersededSerialsRevoked,
                });
            }
            catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException
                                          or ArgumentException or NotSupportedException)
            {
                // These carry operator-actionable messages (CA revoked, no private key available,
                // HSM-backed signer). Surface them rather than collapsing to a correlation id.
                //
                // RequestValidationException is listed first and deliberately: most of this
                // path's refusals have been migrated to that family, and without it in the
                // filter they would sail past this block to the middleware — correctly answered,
                // but with the failure audit record silently skipped. A reissue attempt must
                // leave a trail whether it succeeded or not, so the audit happens here either
                // way and only the rendering differs.
                await _audit.LogAsync(
                    AuditActionType.CertificateReissued,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "CertificateAuthority", caId.ToString(),
                    new { Action = "ReissueInfrastructureCerts", Success = false, Error = ex.Message },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);

                if (ex is RequestValidationException)
                {
                    // Let RequestValidationMiddleware render it, so the status (404 for a missing
                    // CA, 409 for a conflict) and the per-type fields survive.
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex).Throw();
                }

                return BadRequest(new { error = ex.Message });
            }
        }

        /// <summary>
        /// The certificate profile each of a CA's own certificates is issued under: its OCSP
        /// responder, its timestamp signer and its CMP signer. Each role carries the profile the
        /// CA names (<c>chosenProfileId</c>, null for the seeded default), the profile in effect
        /// and, when that profile cannot do the job, why (<c>problem</c>). <c>candidates</c> are
        /// the end-entity profiles the CA may issue under, each with the roles it suits and what
        /// it gives a certificate (key usages, extended key usages, validity range), with inheritance
        /// resolved the whole chain up as issuance resolves it.
        /// <c>subjectKey</c>, <c>lifetimeYears</c> and <c>caNotAfter</c> are what these
        /// certificates get whatever their profile: the key follows the CA's, and the lifetime
        /// is that many years unless the profile's longest validity or the CA's expiry is sooner.
        /// </summary>
        /// <param name="caId">The CA.</param>
        [HttpGet("{caId:guid}/infrastructure-profiles")]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetInfrastructureProfiles(Guid caId)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsDeleted && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });

            var allProfiles = await _db.CertProfiles.AsNoTracking().OrderBy(p => p.Name).ToListAsync();
            var byId = allProfiles.ToDictionary(p => p.Id);
            // Each profile's parent as issuance sees it, its own ancestors applied; resolved once per profile.
            var parents = new Dictionary<Guid, ModularCA.Shared.Entities.CertProfileEntity?>();
            ModularCA.Shared.Entities.CertProfileEntity? ParentOf(ModularCA.Shared.Entities.CertProfileEntity p)
            {
                if (!parents.TryGetValue(p.Id, out var parent))
                    parents[p.Id] = parent = InfrastructureCertProfiles.ParentOf(p, byId, _db);
                return parent;
            }
            var profiles = allProfiles.Where(p => !p.IsCaProfile && CertProfileScope.Admits(p, ca)).ToList();

            var roles = new List<object>();
            foreach (var role in InfrastructureCertProfiles.All)
            {
                var chosenId = InfrastructureCertProfiles.ChosenId(ca, role);
                var inEffect = await InfrastructureCertProfiles.ResolveAsync(_db, chosenId, role, HttpContext.RequestAborted);
                roles.Add(new
                {
                    role.Key,
                    Name = role.CertType,
                    role.DefaultProfileName,
                    DefaultProfileId = profiles.FirstOrDefault(p => p.Name == role.DefaultProfileName)?.Id,
                    ChosenProfileId = chosenId,
                    ProfileId = inEffect?.Id,
                    ProfileName = inEffect?.Name,
                    Problem = inEffect == null
                        ? $"The certificate profile '{role.DefaultProfileName}' does not exist yet. It is created the first time this certificate is issued."
                        : chosenId != null
                            ? InfrastructureCertProfiles.WhyNotChoosable(inEffect, role, ca, ParentOf(inEffect), _db)
                            : InfrastructureCertProfiles.WhyUnsuitable(inEffect, role, ParentOf(inEffect), _db),
                });
            }

            // What every one of these certificates gets whatever its profile: the key follows the
            // CA's, and the lifetime is ten years unless the profile or the CA ends sooner.
            var caCertificate = await _db.Certificates.AsNoTracking()
                .Where(c => c.CertificateId == ca.CertificateId)
                .Select(c => new { c.Pem, c.NotAfter })
                .FirstOrDefaultAsync();
            string? subjectKey = null;
            if (!string.IsNullOrWhiteSpace(caCertificate?.Pem))
            {
                try { subjectKey = CaCreationService.InfrastructureKeyFor(CertificateUtil.ParseFromPem(caCertificate.Pem)); }
                catch (Exception) { subjectKey = null; }
            }

            var candidates = new List<object>();
            foreach (var p in profiles)
            {
                var effective = InfrastructureCertProfiles.Effective(p, ParentOf(p), _db);
                candidates.Add(new
                {
                    p.Id,
                    p.Name,
                    Suits = InfrastructureCertProfiles.All
                        .Where(role => InfrastructureCertProfiles.WhyUnsuitable(p, role, ParentOf(p), _db) == null)
                        .Select(role => role.Key)
                        .ToList(),
                    KeyUsages = ProfileConstraintReader.ReadList(effective.KeyUsages),
                    ExtendedKeyUsages = await ProfileConstraintReader.ExtendedKeyUsageNamesAsync(
                        _db, ProfileConstraintReader.ReadList(effective.ExtendedKeyUsages), HttpContext.RequestAborted),
                    p.ValidityPeriodMin,
                    p.ValidityPeriodMax,
                });
            }

            return Ok(new
            {
                Roles = roles,
                Candidates = candidates,
                SubjectKey = subjectKey,
                LifetimeYears = CaCreationService.InfrastructureLifetimeYears,
                CaNotAfter = caCertificate?.NotAfter,
            });
        }

        /// <summary>
        /// Names the certificate profile each of a CA's own certificates is issued under. A null
        /// id names the seeded default. A profile must be an end-entity profile the CA may issue
        /// under that lists the usage the certificate exists for (400 otherwise). Nothing is
        /// reissued: the choice applies the next time that certificate is issued. A profile named
        /// here cannot be deleted while it is named. Requires step-up MFA verification.
        /// </summary>
        /// <param name="caId">The CA.</param>
        /// <param name="request">The profile of each role; a role left out keeps the seeded default.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPut("{caId:guid}/infrastructure-profiles")]
        [Authorize(Policy = "SystemOperator")]
        [RequireStepUp(StepUpOps.UpdateCa, "caId")]
        public async Task<IActionResult> SetInfrastructureProfiles(Guid caId, [FromBody] SetInfrastructureProfilesRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();

            var ca = await _db.CertificateAuthorities.FirstOrDefaultAsync(c => c.Id == caId && !c.IsDeleted && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });

            if (!await _groupAuth.HasCaCapabilityAsync(_currentUser.User.Id, ca.Id, Capabilities.CaManage))
                return StatusCode(403, new { error = "You are not authorized to manage this certificate authority." });

            var asked = new (InfrastructureCertRole Role, Guid? ProfileId)[]
            {
                (InfrastructureCertProfiles.OcspResponder, request.OcspResponderCertProfileId),
                (InfrastructureCertProfiles.Tsa, request.TsaCertProfileId),
                (InfrastructureCertProfiles.CmpSigner, request.CmpSignerCertProfileId),
            };
            var changes = new List<object>();
            foreach (var (role, profileId) in asked)
            {
                if (profileId == InfrastructureCertProfiles.ChosenId(ca, role))
                    continue;
                string? profileName = null;
                if (profileId is Guid id)
                {
                    var profile = await _db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id);
                    if (profile == null)
                        return BadRequest(new { error = $"The certificate profile named for the {role.CertType} certificate does not exist." });
                    var parent = await InfrastructureCertProfiles.ParentOfAsync(_db, profile, HttpContext.RequestAborted);
                    if (InfrastructureCertProfiles.WhyNotChoosable(profile, role, ca, parent, _db) is string reason)
                        return BadRequest(new { error = reason });
                    profileName = profile.Name;
                }
                InfrastructureCertProfiles.Choose(ca, role, profileId);
                changes.Add(new { Role = role.Key, ProfileId = profileId, ProfileName = profileName ?? role.DefaultProfileName, Default = profileId == null });
            }

            if (changes.Count > 0)
            {
                await _db.SaveChangesAsync();
                await _audit.LogAsync(AuditActionType.CaUpdated, _currentUser.User.Id, _currentUser.User.Username,
                    "CertificateAuthority", caId.ToString(), new { Action = "SetInfrastructureProfiles", Changes = changes, ca.Name, ca.Label },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
            }

            return Ok(new
            {
                message = changes.Count > 0
                    ? "Saved. The choice applies the next time each certificate is issued; reissue to apply it now."
                    : "No changes",
                changed = changes.Count,
            });
        }
    }

    /// <summary>
    /// Request body for updating an existing Certificate Authority's runtime properties.
    /// </summary>
    public class UpdateCaRequest
    {
        /// <summary>New display name; null leaves it unchanged. Must be unique across the instance, deleted CAs included.</summary>
        [MaxLength(255)]
        public string? Name { get; set; }

        /// <summary>
        /// New label, the path segment of the CA's CRL, OCSP, AIA and enrollment URLs; null leaves it
        /// unchanged. Refused once anything references the current label.
        /// </summary>
        [MaxLength(255)]
        public string? Label { get; set; }

        /// <summary>True makes this the instance's default CA and clears the flag on every other CA; null leaves it unchanged.</summary>
        public bool? IsDefault { get; set; }
        /// <summary>Enables or disables the CA; null leaves it unchanged.</summary>
        public bool? IsEnabled { get; set; }
    }

    /// <summary>
    /// Request body for creating an intermediate Certificate Authority under an existing parent CA.
    /// An unknown member (a pre-0.4.0 <c>tenantId</c>) is refused with 400, never read as no space.
    /// </summary>
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public class CreateIntermediateCaRequest
    {
        /// <summary>Subject common name of the new CA certificate. Also becomes the CA's name, and its label when <see cref="Label"/> is omitted.</summary>
        [Required, MaxLength(256)]
        public string SubjectCN { get; set; } = string.Empty;

        /// <summary>Subject organisation (O).</summary>
        [MaxLength(256)]
        public string SubjectO { get; set; } = string.Empty;

        /// <summary>Subject organisational unit (OU), optional.</summary>
        [MaxLength(256)]
        public string? SubjectOU { get; set; }

        /// <summary>Subject locality (L), optional.</summary>
        [MaxLength(256)]
        public string? SubjectL { get; set; }

        /// <summary>Subject state or province (ST), optional.</summary>
        [MaxLength(256)]
        public string? SubjectST { get; set; }

        /// <summary>Subject country (C), optional; a two-letter ISO 3166 code.</summary>
        [MaxLength(256)]
        public string? SubjectC { get; set; }

        /// <summary>The CA that signs the new intermediate. It must have a certificate that is unrevoked and within its validity, and may not be the system signing CA.</summary>
        public Guid ParentCaId { get; set; }
        /// <summary>Space that owns this CA. <see cref="Guid.Empty"/> reads as none; with none, <see cref="Scope"/> must be "instance".</summary>
        public Guid? SpaceId { get => _spaceId; set => _spaceId = value == Guid.Empty ? null : value; }
        private Guid? _spaceId;
        /// <summary>"instance" for an instance CA (no <see cref="SpaceId"/>); omitted with a space.</summary>
        [MaxLength(20)]
        public string? Scope { get; set; }

        /// <summary>
        /// Key algorithm of the new CA key: <c>RSA</c>, <c>ECDSA</c>, <c>Ed25519</c>, an ML-DSA or an SLH-DSA parameter set,
        /// or a Composite ML-DSA algorithm by name. Left out, it is the instance's default (<c>CertPolicy.DefaultKeyFamily</c>):
        /// <c>ECDSA</c> with <see cref="KeySize"/> (384 when that is left out too), or <c>ML-DSA-65</c>.
        /// </summary>
        [Required, MaxLength(50)]
        public string KeyAlgorithm
        {
            get => _keyAlgorithmNamed ? _keyAlgorithm! : "ECDSA";
            set { _keyAlgorithm = value; _keyAlgorithmNamed = true; }
        }
        private string? _keyAlgorithm;
        private bool _keyAlgorithmNamed;

        /// <summary>
        /// Gives the request the instance's default CA key (<see cref="KeyFamilyDefaults.NewCaKey"/>) when it
        /// named no key algorithm and the default is post-quantum. A request that names one, and every
        /// request while the default is classical, is left as it is.
        /// </summary>
        /// <param name="family">The instance's <c>CertPolicy.DefaultKeyFamily</c>.</param>
        public void UseDefaultKeyWhenNoneNamed(ModularCA.Shared.Models.Config.DefaultKeyFamily family)
        {
            if (_keyAlgorithmNamed || family != ModularCA.Shared.Models.Config.DefaultKeyFamily.PostQuantum)
                return;
            (KeyAlgorithm, KeySize) = KeyFamilyDefaults.NewCaKey(family);
        }

        /// <summary>RSA modulus length in bits (3072, 4096, 7680 or 8192; a new CA may not have an RSA key under 3072) or ECDSA curve size (256, 384 or 521 for P-256, P-384, P-521). Ignored for EdDSA and post-quantum algorithms.</summary>
        public int KeySize { get; set; } = 384;
        /// <summary>Requested validity in years from issuance; clamped to the parent CA certificate's expiry.</summary>
        public int ValidityYears { get; set; } = 10;

        /// <summary>CA label, the path segment of its CRL, OCSP, AIA and enrollment URLs. Must match <c>^[a-z0-9][a-z0-9-]{0,62}$</c> without a reserved prefix; omitted, it is derived from <see cref="SubjectCN"/>.</summary>
        [MaxLength(255)]
        public string? Label { get; set; }
        /// <summary>Optional CA certificate profile ID. Defaults to "Main CA Certificate Profile" when not specified.</summary>
        public Guid? CertProfileId { get; set; }
        /// <summary>
        /// Public base URL for this CA (e.g. <c>http://path2.ca.example.com</c>). CDP, OCSP, and
        /// AIA endpoints are auto-generated from this base URL at cert-build time. Leave null to
        /// issue certs without CDP/AIA extensions until a base URL is set later.
        /// </summary>
        [MaxLength(2048)]
        public string? PublicBaseUrl { get; set; }

        /// <summary>
        /// Optional list of permitted name subtrees (NameConstraints, RFC 5280 §4.2.1.10) baked
        /// into the CA cert and copied onto the per-CA signing profile. Format matches the
        /// signing-profile column: a JSON array of <c>"DNS:.example.com"</c>, <c>"IP:10.0.0.0/8"</c>,
        /// <c>"Email:@example.com"</c>, <c>"URI:https://example.com"</c>, or <c>"DN:CN=...,O=..."</c> entries.
        /// Leave null to omit the extension entirely.
        /// </summary>
        public List<string>? NameConstraintsPermitted { get; set; }

        /// <summary>
        /// Optional list of excluded name subtrees, same format as <see cref="NameConstraintsPermitted"/>.
        /// </summary>
        public List<string>? NameConstraintsExcluded { get; set; }
    }

    /// <summary>
    /// Request body for creating a new self-signed root Certificate Authority.
    /// An unknown member (a pre-0.4.0 <c>tenantId</c>) is refused with 400, never read as no space.
    /// </summary>
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public class CreateRootCaRequest
    {
        /// <summary>Subject common name of the new CA certificate. Also becomes the CA's name, and its label when <see cref="Label"/> is omitted.</summary>
        [Required, MaxLength(256)]
        public string SubjectCN { get; set; } = string.Empty;

        /// <summary>Subject organisation (O), optional.</summary>
        [MaxLength(256)]
        public string? SubjectO { get; set; }

        /// <summary>Subject organisational unit (OU), optional.</summary>
        [MaxLength(256)]
        public string? SubjectOU { get; set; }

        /// <summary>Subject locality (L), optional.</summary>
        [MaxLength(256)]
        public string? SubjectL { get; set; }

        /// <summary>Subject state or province (ST), optional.</summary>
        [MaxLength(256)]
        public string? SubjectST { get; set; }

        /// <summary>Subject country (C), optional; a two-letter ISO 3166 code.</summary>
        [MaxLength(256)]
        public string? SubjectC { get; set; }

        /// <summary>Space that owns this CA. <see cref="Guid.Empty"/> reads as none; with none, <see cref="Scope"/> must be "instance".</summary>
        public Guid? SpaceId { get => _spaceId; set => _spaceId = value == Guid.Empty ? null : value; }
        private Guid? _spaceId;
        /// <summary>"instance" for an instance CA (no <see cref="SpaceId"/>); omitted with a space.</summary>
        [MaxLength(20)]
        public string? Scope { get; set; }

        /// <summary>
        /// Key algorithm of the new CA key: <c>RSA</c>, <c>ECDSA</c>, <c>Ed25519</c>, an ML-DSA or an SLH-DSA parameter set,
        /// or a Composite ML-DSA algorithm by name. Left out, it is the instance's default (<c>CertPolicy.DefaultKeyFamily</c>):
        /// <c>ECDSA</c> with <see cref="KeySize"/> (384 when that is left out too), or <c>ML-DSA-65</c>.
        /// </summary>
        [Required, MaxLength(50)]
        public string KeyAlgorithm
        {
            get => _keyAlgorithmNamed ? _keyAlgorithm! : "ECDSA";
            set { _keyAlgorithm = value; _keyAlgorithmNamed = true; }
        }
        private string? _keyAlgorithm;
        private bool _keyAlgorithmNamed;

        /// <summary>
        /// Gives the request the instance's default CA key (<see cref="KeyFamilyDefaults.NewCaKey"/>) when it
        /// named no key algorithm and the default is post-quantum. A request that names one, and every
        /// request while the default is classical, is left as it is.
        /// </summary>
        /// <param name="family">The instance's <c>CertPolicy.DefaultKeyFamily</c>.</param>
        public void UseDefaultKeyWhenNoneNamed(ModularCA.Shared.Models.Config.DefaultKeyFamily family)
        {
            if (_keyAlgorithmNamed || family != ModularCA.Shared.Models.Config.DefaultKeyFamily.PostQuantum)
                return;
            (KeyAlgorithm, KeySize) = KeyFamilyDefaults.NewCaKey(family);
        }

        /// <summary>RSA modulus length in bits (3072, 4096, 7680 or 8192; a new CA may not have an RSA key under 3072) or ECDSA curve size (256, 384 or 521 for P-256, P-384, P-521). Ignored for EdDSA and post-quantum algorithms.</summary>
        public int KeySize { get; set; } = 384;
        /// <summary>Validity of the self-signed certificate in years from issuance.</summary>
        public int ValidityYears { get; set; } = 25;

        /// <summary>CA label, the path segment of its CRL, OCSP, AIA and enrollment URLs. Must match <c>^[a-z0-9][a-z0-9-]{0,62}$</c> without a reserved prefix; omitted, it is derived from <see cref="SubjectCN"/>.</summary>
        [MaxLength(255)]
        public string? Label { get; set; }
        /// <summary>Optional CA certificate profile ID. Defaults to "Main CA Certificate Profile" when not specified.</summary>
        public Guid? CertProfileId { get; set; }
        /// <summary>
        /// Public base URL for this CA (e.g. <c>http://path2.ca.example.com</c>). CDP, OCSP, and
        /// AIA endpoints are auto-generated from this base URL at cert-build time. Leave null to
        /// issue certs without CDP/AIA extensions until a base URL is set later.
        /// </summary>
        [MaxLength(2048)]
        public string? PublicBaseUrl { get; set; }

        /// <summary>
        /// Optional list of permitted name subtrees (NameConstraints, RFC 5280 §4.2.1.10) baked
        /// into the CA cert and copied onto the per-CA signing profile. Format matches the
        /// signing-profile column: a JSON array of <c>"DNS:.example.com"</c>, <c>"IP:10.0.0.0/8"</c>,
        /// <c>"Email:@example.com"</c>, <c>"URI:https://example.com"</c>, or <c>"DN:CN=...,O=..."</c> entries.
        /// Leave null to omit the extension entirely. Most root CAs leave this empty and apply
        /// constraints only on their immediate intermediates.
        /// </summary>
        public List<string>? NameConstraintsPermitted { get; set; }

        /// <summary>
        /// Optional list of excluded name subtrees, same format as <see cref="NameConstraintsPermitted"/>.
        /// </summary>
        public List<string>? NameConstraintsExcluded { get; set; }
    }

    /// <summary>
    /// Body for <c>POST /api/v1/admin/authorities/{caId}/reissue-infrastructure</c>.
    /// </summary>
    public class ReissueInfrastructureRequest
    {
        /// <summary>Reissue the delegated OCSP responder certificate.</summary>
        public bool ReissueOcspResponder { get; set; } = true;

        /// <summary>Reissue the TSA signer certificate.</summary>
        public bool ReissueTsa { get; set; }

        /// <summary>
        /// Issue or reissue the dedicated CMP message-signing certificate. Not issued at CA
        /// creation; see <c>CertificateAuthorityEntity.CmpSigningCertificateId</c> for why one is
        /// needed at all.
        /// </summary>
        public bool ReissueCmpSigner { get; set; }

        /// <summary>
        /// Revoke the certificate being replaced when it is still valid. Leave true unless you
        /// have a reason to keep two valid responders for one CA. A predecessor that is already
        /// revoked is untouched either way.
        /// </summary>
        public bool RevokeSuperseded { get; set; } = true;
    }

    /// <summary>
    /// Body for <c>PUT /api/v1/admin/authorities/{caId}/infrastructure-profiles</c>. Each id names
    /// the certificate profile one of the CA's own certificates is issued under; null names the
    /// seeded default.
    /// </summary>
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public class SetInfrastructureProfilesRequest
    {
        /// <summary>Profile of the delegated OCSP responder certificate.</summary>
        public Guid? OcspResponderCertProfileId { get; set; }

        /// <summary>Profile of the timestamp signer certificate.</summary>
        public Guid? TsaCertProfileId { get; set; }

        /// <summary>Profile of the CMP message-signing certificate.</summary>
        public Guid? CmpSignerCertProfileId { get; set; }
    }

}
