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

        /// <summary>Who may renew or re-certify a CA's certificate, as the API reference states it.</summary>
        private const string RenewalRule = "A root needs a system administrator; an intermediate, a system administrator or a holder of ca.manage across its scope (space-wide, or at system scope for an instance CA). 403 otherwise.";

        /// <summary>Who may re-key a CA and manage its key generations, as the API reference states it.</summary>
        private const string RekeyRule = "A root or an instance CA needs a system administrator; an intermediate of a space, a system administrator or a holder of ca.manage space-wide in that space. 403 otherwise.";

        /// <summary>Who may cross-certify and manage cross-certificates, as the API reference states it.</summary>
        private const string CrossRule = "A system administrator, since a cross-certification joins two roots and may join two spaces. 403 otherwise.";

        /// <summary>
        /// Lists the X.509 CAs the caller can see, each with a summary of its certificate.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A caller who views certificates instance-wide sees every CA; any other caller sees the
        /// CAs inside their spaces. SSH CAs are left out; they are listed under
        /// <c>/api/v1/admin/ssh</c>.
        /// </para>
        /// <para>
        /// Each entry carries <c>id</c>, <c>name</c>, <c>label</c>, <c>type</c>, <c>isRoot</c>,
        /// <c>isDefault</c>, <c>isEnabled</c>, <c>issuing</c>, <c>notIssuing</c>, <c>parentCaId</c>,
        /// and its certificate's <c>certificateId</c>, <c>certificateSerial</c>,
        /// <c>certificateSubjectDN</c> and <c>certificateNotAfter</c>. A parent outside the caller's
        /// spaces is not identified: <c>parentCaId</c> is null and <c>parentHidden</c> is true.
        /// </para>
        /// <para>
        /// "A disabled CA stops issuing, but continues responding and revoking through the
        /// protocols it has enabled." Disabling cascades to the CAs it issued. <c>issuing</c> is
        /// false for a CA that is disabled, in a disabled space, or beneath a CA that is either;
        /// <c>notIssuing</c> then says why in a sentence such as "Not issuing: Example Root is
        /// disabled." (null while it issues). A CA above it that the caller cannot see is not
        /// named: "Not issuing: a CA above it is disabled."
        /// </para>
        /// </remarks>
        [HttpGet]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(List<AdminCaListItem>), 200)]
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
            var service = await ModularCA.Core.Services.CaServiceMap.LoadAsync(_db, HttpContext.RequestAborted);

            var result = cas.Select(ca => new
            {
                ca.Id,
                ca.Name,
                ca.Label,
                ca.Type,
                IsRoot = ca.Type == "Root",
                ca.IsDefault,
                ca.IsEnabled,
                Issuing = !service.OutOfService(ca.Id),
                NotIssuing = service.SentenceFor(ca, fence.Allows),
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
        /// Returns all CA certificates including system CAs: a caller who views certificates
        /// instance-wide sees all, others those of the CAs inside their spaces.
        /// </summary>
        [HttpGet("include-system-ca")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(List<CertificateInfoModel>), 200)]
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
        /// Returns the system signing CA certificates.
        /// </summary>
        [HttpGet("system-ca")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(List<CertificateInfoModel>), 200)]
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
        /// Returns the details of a CA's certificate, current or earlier, by serial number.
        /// </summary>
        /// <remarks>
        /// The details carry the certificate's subject, issuer, validity, subject alternative
        /// names, key usage and thumbprints. A caller who views certificates instance-wide is
        /// answered for any certificate; any other caller only for the certificate of a CA inside
        /// their spaces. Every other case, an unknown serial included, answers 404, so the answer
        /// does not tell them apart.
        /// </remarks>
        /// <param name="serial">The certificate's serial number, in hexadecimal.</param>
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
        /// Downloads a CA's certificate, current or earlier, by serial number, as PEM or DER.
        /// </summary>
        /// <remarks>
        /// <para>
        /// DER (<c>application/x-x509-ca-cert</c>) when the <c>Accept</c> header names
        /// <c>application/x-x509-ca-cert</c>, <c>application/pkix-cert</c> or
        /// <c>application/octet-stream</c>; PEM (<c>application/x-pem-file</c>) otherwise, including
        /// for <c>application/x-pem-file</c>, <c>text/plain</c> or no <c>Accept</c> at all. The file
        /// is named after the certificate's common name, with no extension.
        /// </para>
        /// <para>
        /// Serves the same certificates as the CA certificate details: 404 for an unknown serial
        /// and for a certificate the caller may not see.
        /// </para>
        /// </remarks>
        /// <param name="serial">The certificate's serial number, in hexadecimal.</param>
        [HttpGet("{serial}/file")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file", "application/x-x509-ca-cert")]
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
        /// For the protocol configurations whose request profile does not allow their certificate
        /// profile, so that every enrollment is refused: <c>Refused</c>, the ids of every such row
        /// whose request profile leads (ACME, EST, SCEP, CMP), for the advisory the protocol map and
        /// System Health show; and <c>Advice</c>, the MCA-CFG-022 advice
        /// (<see cref="ModularCA.Core.Helpers.RequestProfileCertProfiles.AdviceAsync"/>: the sentence
        /// and the allowed profiles) keyed by the row's id, only for enabled rows of a protocol this
        /// instance serves on a CA the caller holds <c>ca.manage</c> on: the sentence names the
        /// request profile and what it allows, which is for those who can fix it. Each
        /// (request profile, certificate profile) pair is checked once, and the CA's usable
        /// profiles are read once per CA. Both empty when there is no such row.
        /// </summary>
        private async Task<(Dictionary<Guid, ModularCA.Core.Helpers.ProtocolPairAdvice> Advice, HashSet<Guid> Refused)> CertProfilesNotAllowedAsync(
            List<Shared.Entities.CertificateAuthorityEntity> cas, List<Shared.Entities.CaProtocolConfigEntity> protocolConfigs)
        {
            var notAllowed = new Dictionary<Guid, ModularCA.Core.Helpers.ProtocolPairAdvice>();
            var refused = new HashSet<Guid>();
            var ct = HttpContext.RequestAborted;
            var leading = protocolConfigs
                .Where(pc => pc.CertProfileId != null && pc.RequestProfileId != null && ProtocolDefaults.RequestProfileLeads(pc.Protocol))
                .ToList();
            var pairs = new Dictionary<(Guid Request, Guid Cert), bool>();
            foreach (var pc in leading)
            {
                var pair = (pc.RequestProfileId!.Value, pc.CertProfileId!.Value);
                if (!pairs.TryGetValue(pair, out var isRefused))
                    pairs[pair] = isRefused = (await ModularCA.Core.Helpers.RequestProfileCertProfiles.CheckAsync(_db, pair.Item1, pair.Item2, ct: ct)).Refusal != null;
                if (isRefused)
                    refused.Add(pc.Id);
            }

            var rows = leading
                .Where(pc => refused.Contains(pc.Id) && pc.IsEnabled
                    && _featureFlags.IsEnabled(ModularCA.Shared.Enrollment.ProtocolCompatibility.FeatureFlagName(pc.Protocol)))
                .ToList();
            if (rows.Count == 0 || _currentUser?.UserId is not Guid userId || _groupAuth == null)
                return (notAllowed, refused);

            var manageable = (await _groupAuth.GetAccessibleCaIdsAsync(userId, Capabilities.CaManage)).ToHashSet();
            var checks = new Dictionary<(Guid Ca, Guid Request, Guid Cert), ModularCA.Core.Helpers.ProtocolPairAdvice?>();
            foreach (var group in rows.Where(pc => manageable.Contains(pc.CaId)).GroupBy(pc => pc.CaId))
            {
                var owner = cas.First(c => c.Id == group.Key);
                var usable = await ModularCA.Core.Helpers.RequestProfileCertProfiles.UsableIdsAsync(_db, owner.Id, owner.SpaceId, ct);
                foreach (var pc in group)
                {
                    var key = (owner.Id, pc.RequestProfileId!.Value, pc.CertProfileId!.Value);
                    if (!checks.TryGetValue(key, out var advice))
                        checks[key] = advice = await ModularCA.Core.Helpers.RequestProfileCertProfiles.AdviceAsync(_db, key.Item2, key.Item3, usable, ct);
                    if (advice != null)
                        notAllowed[pc.Id] = advice;
                }
            }
            return (notAllowed, refused);
        }

        /// <summary>
        /// Returns the tree of X.509 CAs the caller can see, each with its space, certificate, protocol settings, service address and the notices about its key and certificate.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A caller who views certificates instance-wide sees every CA; any other caller sees the
        /// CAs inside their spaces. SSH CAs are left out. A CA whose parent the caller cannot see
        /// is placed at the top of the tree, beside the roots, and its parent is not identified
        /// anywhere in the answer: <c>parentCaId</c> is null and <c>parentHidden</c> true,
        /// <c>cryptoperiod.parentName</c> and <c>cryptoperiod.parentCertificateNotAfter</c> are
        /// null, and the <c>CaCertificateOutlivesParent</c> notice says only that the parent's
        /// certificate ends earlier or has ended.
        /// </para>
        /// <para>
        /// Each CA carries <c>ocspResponder</c>: how it answers OCSP (<c>mode</c>: <c>delegated</c>,
        /// <c>direct</c>, <c>none</c> or <c>off</c>), <c>problem</c>, the reason every OCSP request
        /// for it is refused (null when it is answered), and the responder certificate it points at
        /// (<c>responderSerial</c>, <c>responderSubject</c>, <c>responderNotAfter</c>, null when it
        /// has none); null for a CA that has no certificate. A disabled CA keeps answering OCSP, so
        /// it is assessed like any other; <c>off</c> means OCSP is switched off for the instance or
        /// on the CA, or the CA certificate is revoked or expired.
        /// <c>certificate.carriesDigitalSignature</c> says whether the CA certificate's key usage
        /// includes digitalSignature (null when the certificate cannot be read); a CA without it
        /// and without a CMP signer certificate signs CMP responses that OpenSSL-based clients
        /// refuse. <c>keyAlgorithm</c> is the key algorithm read from the CA's certificate.
        /// <c>spaceEnabled</c> is false while the CA's space is disabled, true for an instance CA.
        /// </para>
        /// <para>
        /// "A disabled CA stops issuing, but continues responding and revoking through the
        /// protocols it has enabled." Disabling cascades to the CAs it issued. <c>issuing</c> is
        /// false for a CA that is disabled, in a disabled space, or beneath a CA that is either;
        /// <c>notIssuing</c> then says why ("Not issuing: Example Root is disabled."; null while it
        /// issues), naming a CA above it only where the caller can see it. Such a CA's protocol
        /// configurations carry the <c>CaDisabled</c> advisory. Its certificate is served to
        /// anonymous callers as before.
        /// </para>
        /// <para>
        /// Each of <c>protocolConfigs</c>, for the protocols this instance serves, names its
        /// request, certificate and signing profile and carries <c>advisories</c>, a code and
        /// sentence for each reason the protocol cannot serve a request on this CA (the same
        /// reasons as <c>GET /api/v1/admin/protocol-configs/{caId}</c>), or none; <c>certProfileInfrastructure</c>, true
        /// when its certificate profile is kept for the system's own certificates;
        /// <c>requestProfileId</c>, the request profile that holds its requests (null for none);
        /// and <c>certProfileNotAllowed</c>, for an enabled ACME, EST, SCEP or CMP row on a CA the
        /// caller holds <c>ca.manage</c> on, the advice (code <c>MCA-CFG-022</c>) given when that
        /// request profile does not allow its certificate profile, null otherwise, with
        /// <c>allowedCertProfileNames</c> (default first). Every enrollment under such a pair is
        /// refused, and its <c>advisories</c> carry <c>CertProfileNotAllowedByRequestProfile</c>
        /// whoever reads it. An MSAE row carries that advisory when the request profile of every
        /// enabled Windows template of the CA does not allow the template's certificate profile;
        /// the Windows readiness checklist names those templates. System Health lists the enabled ones that carry an advisory or that advice.
        /// </para>
        /// <para>
        /// <c>keyAdvisories</c> lists what an operator should know about the CA's own key and
        /// certificate, each with a <c>reason</c>, a <c>message</c>, a <c>severity</c>
        /// (<c>notice</c>, <c>warning</c> or <c>critical</c>) and a short <c>title</c>: that an RSA
        /// key under 3072 bits should be replaced before 2031; that the certificate is nearing its
        /// end, that profiles ask for more time than it has left, that the key is past the
        /// configured usage period, or that the certificate outlives its parent's; and
        /// <c>CaChainNotVerifiedHere</c>, when the CA's chain has an Ed25519 or Ed448 key that this
        /// host cannot check, so a certificate from the CA is refused at certificate sign-in, mTLS,
        /// EST re-enrollment and SCEP renewal. <c>cryptoperiod</c> carries the facts behind them:
        /// since when the key has signed, the certificate's validity and days remaining, the latest
        /// end of validity among the certificates it issued, and the longest validity its
        /// end-entity profiles allow.
        /// </para>
        /// </remarks>
        [HttpGet("hierarchy")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(List<AdminCaHierarchyNode>), 200)]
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
                .Include(pc => pc.RequestProfile)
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
            var (notAllowed, refusedPairs) = await CertProfilesNotAllowedAsync(cas, protocolConfigs);
            // MSAE issues under its templates' pairs: it cannot run on a CA where every enabled template's is refused.
            var msaeCaIds = protocolConfigs.Where(pc => pc.Protocol == "MSAE").Select(pc => pc.CaId).ToHashSet();
            var templatesRefused = msaeCaIds.Count == 0 ? new HashSet<Guid>() : (await ModularCA.Core.Helpers.RequestProfileCertProfiles.TemplatesNotAllowedAsync(_db, msaeCaIds, HttpContext.RequestAborted))
                .Where(kv => kv.Value.Refused.Count == kv.Value.Enabled).Select(kv => kv.Key).ToHashSet();
            var service = await ModularCA.Core.Services.CaServiceMap.LoadAsync(_db, HttpContext.RequestAborted);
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
                var notIssuing = service.SentenceFor(ca, fence.Allows);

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
                        // The protocol page marks an enabled protocol that holds its requests to none.
                        pc.RequestProfileId,
                        // Needs attention lists an enabled protocol whose request profile does not allow this profile.
                        CertProfileNotAllowed = notAllowed.GetValueOrDefault(pc.Id)?.Refusal,
                        // With it, what the request profile allows.
                        AllowedCertProfileNames = notAllowed.GetValueOrDefault(pc.Id)?.AllowedCertProfileNames,
                        // The CA page names it first: for a protocol the request profile leads the certificate profile.
                        RequestProfileName = pc.RequestProfile?.Name,
                        // The console warns on the CA page when SCEP takes requests without one.
                        pc.ScepChallengeRequired,
                        Advisories = ModularCA.Shared.Enrollment.ProtocolRunnability.Blockers(
                            ModularCA.Shared.Enrollment.ProtocolRunFacts.Of(ca, pc, pc.SigningProfile?.IssuerId, servedInstanceWide: true, keyAlgorithm, caValidity,
                                pc.Protocol == "OCSP" && ocspStates.TryGetValue(ca.Id, out var ocspState) ? ocspState.Problem : null, notIssuing)
                                with { CertProfileNotAllowed = refusedPairs.Contains(pc.Id), EveryTemplateNotAllowed = templatesRefused.Contains(ca.Id) },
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
                    SpaceEnabled = ca.Space == null || ca.Space.IsEnabled,
                    ca.Type,
                    IsRoot = ca.Type == "Root",
                    ca.IsDefault,
                    ca.IsEnabled,
                    Issuing = notIssuing == null,
                    NotIssuing = notIssuing,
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
                        // True when that latest certificate is one of the CA's own service certificates.
                        report.Facts.LatestIssuedIsServiceCertificate,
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
        /// Changes a CA's name, label or default flag, or enables or disables it.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Each field of the body (<c>name</c>, <c>label</c>, <c>isDefault</c>, <c>isEnabled</c>) is
        /// optional; one left out is unchanged, and changes take effect at once. A new label must
        /// match the label pattern and carry no reserved prefix (400). A label or name another CA of
        /// the instance has, deleted CAs included, is 409, and so is a new label while anything
        /// references the current one: issued certificates, ACME accounts or orders, or protocol
        /// audit records (409 <c>MCA-RES-006</c>, naming them), so a label once used is fixed for
        /// good. Making a CA the default clears the default on every other CA of the instance.
        /// Enabling a CA whose key, or the key of a CA above it, is classical while its scope is in
        /// PQC Only mode is allowed, with an advisory in <c>advisories</c>: the CA issues nothing
        /// new there, and still publishes CRLs and answers OCSP.
        /// </para>
        /// <para>
        /// "A disabled CA stops issuing, but continues responding and revoking through the protocols it has enabled."
        /// Disabling cascades to the CAs it issued: while a CA is disabled, it and every CA beneath it
        /// (each reported with <c>issuing</c> false) issue nothing, on any protocol or API, and a new
        /// CA cannot be created under them. Their certificates and chains are still served to
        /// anonymous callers (the short and the long addresses, EST <c>cacerts</c>, SCEP
        /// <c>GetCACert</c>). Through each protocol switched on for it, a CA out of service still takes revocation requests
        /// (ACME revoke-cert, CMP <c>rr</c>) and answers about what exists (ACME order, authorization and
        /// certificate reads, SCEP CertPoll, CMP <c>certConf</c>); a request that would issue is refused
        /// saying the CA is not issuing. Its CRLs are still signed and served, and it answers OCSP while
        /// its OCSP is on, with its delegated responder or, where the security policy allows, its own
        /// key. Disabling therefore does not stop revocation publishing: to stop OCSP answers, switch
        /// OCSP off for the CA or revoke its certificate. Disabling changes no protocol setting and
        /// no setting of the CAs beneath: enabling the CA again brings them back as they were, and a
        /// CA beneath that was disabled on its own stays disabled. Signed-in downloads and revocation in
        /// the console keep working.
        /// </para>
        /// <para>
        /// Needs <c>ca.manage</c> at system scope and a step-up token for <c>update-ca</c>, issued
        /// for the CA's id, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c>
        /// without one). 404 for an unknown CA. Disabling a CA is accepted in every mode but DR
        /// mode; any other change is refused with 503 unless the instance is in full mode.
        /// </para>
        /// <para>
        /// The answer gives a <c>message</c>, <c>changes</c> (the fields that changed),
        /// <c>reissueRequired</c> (always false), <c>advisories</c>, <c>casBeneathStopIssuing</c>
        /// (when the CA is disabled, how many CAs beneath it issued until then and stop now) and
        /// <c>casBeneathResumeIssuing</c> (when it is enabled, how many CAs beneath it issue again).
        /// Disabling writes a <c>CaDisabled</c> audit entry and enabling a <c>CaEnabled</c> one,
        /// each with its count; any other change writes a <c>CaUpdated</c> entry naming the fields.
        /// </para>
        /// <para>
        /// Client certificates signed by a CA that is not issuing do not sign in. A disable also
        /// answers <c>mtlsSigningCasStopping</c> (the CAs groups name for mTLS, or that signed
        /// enrolled client certificates, that stop now), <c>mtlsGroupsAffected</c> (the groups that
        /// name one of them) and <c>mtlsCredentialsAffected</c> (the unrevoked, unexpired client
        /// certificates they signed), all recorded in the audit entry. When mTLS is on,
        /// <c>Mtls.RequiredPaths</c> lists a path, and the disable would leave no such CA in
        /// service, every client certificate would be refused on those paths, the request that
        /// enables the CA again included: the disable is refused with 409, with
        /// <c>requiresAcknowledgement: "acknowledgeMtlsSignInStops"</c> and the three counts, and
        /// nothing is changed, unless the body carries <c>acknowledgeMtlsSignInStops: true</c>.
        /// </para>
        /// <para>
        /// A disable also ends every session of each account whose client certificate signed in
        /// until now and stops with it, as revoking the certificate would; sessions do not record
        /// which factor opened them. <c>mtlsUsersSignedOut</c> counts the accounts,
        /// <c>mtlsSessionsEnded</c> their sessions, both recorded in the audit entry, and each
        /// account gets a <c>UserSessionsEnded</c> entry. <c>callerSignedOut</c> is true when the
        /// administrator making the change is one of them: this answer still arrives, and the next
        /// request needs a new sign-in. Enabling the CA again lets the certificates sign in again
        /// and restores no session.
        /// </para>
        /// </remarks>
        /// <param name="id">The CA's id.</param>
        /// <param name="request">The fields to change.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
        [HttpPut("{id:guid}")]
        [Authorize(Policy = "SystemOperator")]
        [RequireStepUp(StepUpOps.UpdateCa, "id")]
        [ProducesResponseType(typeof(AdminCaUpdateResult), 200)]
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
            // Disabling cascades: the CAs beneath that issue now, read before the change, stop.
            var stopBeneath = 0;
            var enabling = false;
            var mtls = ModularCA.Core.Services.MtlsDisableImpact.None;
            ModularCA.Core.Services.MtlsIssuerSignOut? signedOut = null;
            if (request.IsEnabled.HasValue && request.IsEnabled.Value != ca.IsEnabled)
            {
                if (!request.IsEnabled.Value)
                {
                    // Client certificates signed beneath it stop signing in; where Mtls.RequiredPaths
                    // requires one and none would be left, the disable must be acknowledged.
                    mtls = await ModularCA.Core.Services.MtlsDisableImpact.OfDisablingAsync(_db, ca.Id, null, HttpContext.RequestAborted);
                    var config = HttpContext.RequestServices.GetRequiredService<ModularCA.Shared.Models.Config.SystemConfig>();
                    if (request.AcknowledgeMtlsSignInStops != true && mtls.NeedsAcknowledgement(config.Mtls.Enabled, config.Mtls.RequiredPaths))
                        return Conflict(new
                        {
                            error = ModularCA.Core.Services.MtlsDisableImpact.AcknowledgementRefusal,
                            requiresAcknowledgement = "acknowledgeMtlsSignInStops",
                            mtlsSigningCasStopping = mtls.SigningCasStopping,
                            mtlsGroupsAffected = mtls.GroupsAffected,
                            mtlsCredentialsAffected = mtls.CredentialsAffected,
                        });
                    stopBeneath = (await ModularCA.Core.Services.CaServiceMap.LoadAsync(_db, HttpContext.RequestAborted)).InServiceBeneath(ca.Id);
                    // The holders of those certificates are signed out, committed with the disable.
                    signedOut = await ModularCA.Core.Services.MtlsIssuerSignOut.EndAsync(_db, ca.Id, null, DateTime.UtcNow, HttpContext.RequestAborted);
                }
                enabling = request.IsEnabled.Value;
                ca.IsEnabled = request.IsEnabled.Value;
                changes.Add("IsEnabled");
                if (ca.IsEnabled && await PqcOnlyEnableAdvisoryAsync(ca) is string advisory)
                    advisories.Add(advisory);
            }

            try
            {
                // A sign-in by a holder at the same moment does not fail the disable.
                await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(_db, DateTime.UtcNow);
            }
            catch (DbUpdateException ex) when (CaLabelRules.IsNameRace(ex))
            {
                var conflict = CaLabelRules.NameRaceConflict(newLabel, newName);
                return Conflict(new { error = conflict.Message, code = conflict.Code });
            }

            if (signedOut != null)
                await signedOut.RecordAsync(_cache, _audit, _currentUser.User?.Id, _currentUser.User?.Username);

            // Enabling brings back the CAs beneath that nothing else stops.
            var resumeBeneath = enabling
                ? (await ModularCA.Core.Services.CaServiceMap.LoadAsync(_db, HttpContext.RequestAborted)).InServiceBeneath(ca.Id)
                : 0;

            // The state change is recorded first: it is the row a failed write must not lose.
            if (enabling)
                await _audit.LogAsync(AuditActionType.CaEnabled, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CertificateAuthority", id.ToString(),
                    new { ca.Name, ca.Label, CasBeneathResumeIssuing = resumeBeneath },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
            else if (changes.Contains("IsEnabled"))
                await _audit.LogAsync(AuditActionType.CaDisabled, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CertificateAuthority", id.ToString(),
                    new
                    {
                        ca.Name, ca.Label, CasBeneathStopIssuing = stopBeneath,
                        MtlsSigningCasStopping = mtls.SigningCasStopping, MtlsGroupsAffected = mtls.GroupsAffected, MtlsCredentialsAffected = mtls.CredentialsAffected,
                        MtlsSignInStopsAcknowledged = request.AcknowledgeMtlsSignInStops == true && mtls.LeavesNoMtlsSigningCa,
                        MtlsSessionsEnded = signedOut?.SessionsEnded ?? 0, MtlsUsersSignedOut = signedOut?.UsersSignedOut ?? 0,
                    },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
            var otherChanges = changes.Where(c => c != "IsEnabled").ToList();
            if (otherChanges.Count > 0)
                await _audit.LogAsync(AuditActionType.CaUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CertificateAuthority", id.ToString(),
                    new { Changes = otherChanges, ca.Name, ca.Label },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);

            var message = changes.Count > 0 ? $"CA updated: {string.Join(", ", changes)}" : "No changes";
            if (stopBeneath > 0)
                message += stopBeneath == 1 ? ". 1 CA beneath it stops issuing." : $". {stopBeneath} CAs beneath it stop issuing.";
            else if (resumeBeneath > 0)
                message += resumeBeneath == 1 ? ". 1 CA beneath it issues again." : $". {resumeBeneath} CAs beneath it issue again.";
            if (mtls.CredentialsAffected > 0)
                message += mtls.CredentialsAffected == 1 ? " 1 client certificate no longer signs in." : $" {mtls.CredentialsAffected} client certificates no longer sign in.";
            if (signedOut?.UsersSignedOut > 0)
                message += signedOut.UsersSignedOut == 1 ? " 1 user who signed in with one was signed out." : $" {signedOut.UsersSignedOut} users who signed in with one were signed out.";
            return Ok(new
            {
                message,
                changes,
                reissueRequired = false,
                advisories,
                casBeneathStopIssuing = stopBeneath,
                casBeneathResumeIssuing = resumeBeneath,
                mtlsSigningCasStopping = mtls.SigningCasStopping,
                mtlsGroupsAffected = mtls.GroupsAffected,
                mtlsCredentialsAffected = mtls.CredentialsAffected,
                mtlsSessionsEnded = signedOut?.SessionsEnded ?? 0,
                mtlsUsersSignedOut = signedOut?.UsersSignedOut ?? 0,
                callerSignedOut = signedOut?.Includes(_currentUser.User?.Id) == true,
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
        /// Returns the key a new CA gets when its request names none.
        /// </summary>
        /// <remarks>
        /// <para>
        /// This is also the key the create form pre-selects. The answer gives
        /// <c>defaultKeyFamily</c>, the instance's default key family set on the Settings page
        /// (<c>Classical</c> or <c>PostQuantum</c>), the <c>keyAlgorithm</c> and <c>keySize</c> it
        /// stands for (ECDSA 384, or ML-DSA-65 with size 0), and <c>pqcOnly</c>. Open to any
        /// signed-in user, since a space administrator creates CAs without reading the instance's
        /// settings.
        /// </para>
        /// <para>
        /// With <c>spaceId</c>, or <c>scope=instance</c>, the answer is for a CA of that scope: when
        /// the scope is in PQC Only mode the family is <c>PostQuantum</c> and <c>pqcOnly</c> is
        /// true. A space outside those where the caller holds <c>cert.view</c> is answered as if no
        /// scope were named, so nothing is said about it. A <c>tenantId</c> query key is refused
        /// with 400.
        /// </para>
        /// </remarks>
        /// <param name="spaceId">The space the new CA would belong to.</param>
        /// <param name="scope"><c>instance</c> for an instance CA.</param>
        [HttpGet("key-defaults")]
        [Authorize]
        [RefuseQueryKey("tenantId", "spaceId")]
        [AccessRule("Signed in", "Any signed-in account, since a space administrator creates CAs without reading the instance's settings.")]
        [ProducesResponseType(typeof(AdminCaKeyDefaults), 200)]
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
        /// and parent come from the body, so the check is made here rather than by a route policy.
        /// A parent that is disabled, in a disabled space or beneath a disabled CA, revoked or outside
        /// its validity is refused before any ceremony is opened, as is a name constraint the name constraint rules refuse (400). The body names the new CA's scope
        /// explicitly, a space id or scope "instance"; neither is a 400. A body that names no key
        /// algorithm gets the instance's default key (as <c>GET key-defaults</c> gives it).
        /// The CA's timestamp signer and OCSP responder certificates are issued with it: a key or
        /// signature algorithm their certificate profile does not allow is a 400
        /// (<c>MCA-PRF-000</c>) that names the profile, and no CA is created.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("create-intermediate")]
        [Authorize]
        [RequireStepUp(StepUpOps.CreateCa)]
        [AccessRule("ca.manage in the scope", "A system administrator, or a holder of ca.manage across the new CA's scope (space-wide, or at system scope for an instance CA) who also holds ca.manage on the parent when it belongs to another scope. 403 otherwise.")]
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

            // Signing a new CA is issuance: a parent out of service, in a disabled space or beneath
            // a disabled CA, signs none (CaServiceRule).
            if (await ModularCA.Core.Services.CaServiceRule.SentenceAsync(_db, parentCa, SpaceFence.From(HttpContext, Capabilities.CertView).Allows, HttpContext.RequestAborted) is string parentState)
                return BadRequest(new { error = $"The parent CA cannot sign a new CA. {parentState}" });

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
            /// Today one warning has to be
            /// acknowledged: <c>CaRsaKeyBelow3072Past2030</c>. Without it the call answers 409 with
            /// the warnings and renews nothing.
            /// </summary>
            public List<string>? Acknowledge { get; set; }
        }

        /// <summary>
        /// Renews a CA's certificate over the key it has: the same key, subject and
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
        /// revoked CA certificate, a CA that is not issuing (disabled, in a disabled space or
        /// beneath a disabled CA; <c>MCA-CFG-015</c>) whoever would sign
        /// its certificate, an intermediate whose issuer is not a CA of this instance, a
        /// parent that cannot sign, and a validity that would not end after the current
        /// certificate's. A refusal names the parent CA, or a space or CA above, only to a caller who may see it (a system
        /// administrator, or one whose space fence admits that space); to anyone else it
        /// says "the parent CA" or "a CA above it". Requires step-up MFA bound to the CA.
        /// </summary>
        /// <param name="caId">The CA whose certificate is renewed.</param>
        /// <param name="request">The validity asked for.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/renew-certificate")]
        [Authorize]
        [RequireStepUp(StepUpOps.RenewCaCertificate, "caId")]
        [AccessRule("Depends on the CA", RenewalRule)]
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
                    new { CeremonyId = ceremony.Id, CaId = ca.Id, plan.NotAfter }, ca.Id);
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

        /// <summary>Request body for POST /authorities/{caId}/rekey.</summary>
        public class RekeyCaRequest
        {
            /// <summary>The new key's algorithm: RSA, ECDSA, Ed25519, ML-DSA-44/65/87, an SLH-DSA set or a Composite ML-DSA name. The CA key policy and the profiles decide which are allowed.</summary>
            [Required]
            [StringLength(64)]
            public string KeyAlgorithm { get; set; } = string.Empty;

            /// <summary>The RSA size or ECDSA curve size; 0 for an algorithm that has none.</summary>
            public int KeySize { get; set; }

            /// <summary>Validity of the certificate over the new key in years from now, 1 to 50, shortened to the parent's certificate.</summary>
            [Range(1, CaRekeyService.MaxValidityYears)]
            public int ValidityYears { get; set; } = 5;

            /// <summary>Whether the new key becomes the CA's active key as soon as it is staged. False, the default, stages it only.</summary>
            public bool ActivateOnExecute { get; set; }

            /// <summary>The reason codes of the warnings the administrator has read and accepts. Without them the call answers 409 with the warnings and changes nothing.</summary>
            public List<string>? Acknowledge { get; set; }

            /// <summary>A root only: whether the new key also signs a link certificate over the earlier key (<c>OldWithNew</c>). The link the other way (<c>NewWithOld</c>) is always signed. Ignored for an intermediate.</summary>
            public bool IssueOldWithNew { get; set; } = true;

            /// <summary>A root only: the validity of the link certificates in years, 1 to 3, shortened to the current root certificate and to the earlier algorithm's sunset date.</summary>
            [Range(1, CaRekeyService.MaxLinkValidityYears)]
            public int LinkValidityYears { get; set; } = 1;
        }

        /// <summary>
        /// Whether the caller may re-key <paramref name="ca"/>, at least as strictly as a renewal:
        /// a system administrator for a root or an instance CA, <c>ca.manage</c> in the space for an
        /// intermediate of a space. Null when allowed, else the 403 to answer.
        /// </summary>
        private async Task<IActionResult?> RekeyForbiddenAsync(ModularCA.Shared.Entities.CertificateAuthorityEntity ca)
        {
            var userId = _currentUser.User!.Id;
            if (await _groupAuth.IsSystemAdminAsync(userId))
                return null;
            if (ca.ParentCaId != null && ca.SpaceId != null && await _groupAuth.HasScopeCapabilityAsync(userId, ca.SpaceId, Capabilities.CaManage))
                return null;
            Log.Warning("Authorization denied for user {UserId} ({Username}) re-keying CA {CaId}", userId, _currentUser.User.Username, ca.Id);
            return StatusCode(403, new { error = ca.ParentCaId == null || ca.SpaceId == null
                ? "Re-keying a root or an instance CA needs a system administrator."
                : "You need ca.manage for the CA's space to re-key it." });
        }

        /// <summary>The answer to a signer's refusal: 503 while it is locked or unreachable, else 400 with its reason.</summary>
        private IActionResult SignerRefused(ModularCA.Shared.Signing.SigningRefusedException refused, string what)
            => refused.Reason is ModularCA.Shared.Signing.SigningRefusalReason.SignerLocked or ModularCA.Shared.Signing.SigningRefusalReason.SignerUnavailable
                ? StatusCode(503, new { error = refused.Message })
                : BadRequest(new { error = $"The signer refused {what}: {refused.Message}", reason = refused.Reason.ToString() });

        /// <summary>
        /// Gives a CA a new key: the CA keeps its name, label
        /// and subject; its parent certifies a new key of <c>keyAlgorithm</c> and <c>keySize</c> for
        /// <c>validityYears</c> (shortened to the parent's certificate). A root's new key certifies
        /// itself, and once it is staged two link certificates are signed (RFC 4210 4.4):
        /// <c>NewWithOld</c> (the new key, signed by the earlier) and, with <c>issueOldWithNew</c>,
        /// <c>OldWithNew</c>, valid <c>linkValidityYears</c> (1 to 3). Under PQC Only no link is
        /// signed by or over a classical key; that warning (<c>CaRekeyNoLinkCertificates</c>) has to
        /// be acknowledged. The root's children keep their certificates until each is re-certified
        /// (<c>POST .../recertify</c>). The new
        /// key is staged: it signs nothing, and the CA goes on issuing with its earlier key, until
        /// it is activated (<c>POST .../rekey/activate</c>, or <c>activateOnExecute</c>). Where the
        /// CA's scope requires a key ceremony the call opens a <c>RekeyCa</c> ceremony instead
        /// (<c>requiresCeremony: true</c>) that records the CA, its current certificate, the key and
        /// the exact expiry, at the stricter of the scope's quorum and the CA administrators'; the
        /// key is staged when the approved ceremony is executed. A warning (SCEP stopping at
        /// activation, post-quantum TLS client certificates, a validity past what an RSA key under
        /// 3072 bits is accepted for) answers 409 until its reason is sent in <c>acknowledge</c>.
        /// The system signing CA is re-keyed as a root with no link certificates (it issues
        /// nothing), never to a Composite ML-DSA key, and its plan carries the warning
        /// <c>CaRekeySystemKeyMove</c>: activating its new key designates it the system key, and
        /// the keystore files and the journal move to it at the signer's next restart.
        /// Refused with 400 for a Composite ML-DSA key for the system signing CA, a key on a token, a CA with no
        /// public base URL or with certificates not linked to their issuer, a disabled or revoked CA,
        /// a parent that cannot sign a CA, and a key the policy, the profiles or PQC Only refuse; with
        /// 409 while another re-key of the CA is under way. Needs a system administrator for an
        /// instance CA, <c>ca.manage</c> in the space for a space's CA, and step-up MFA bound to the CA.
        /// </summary>
        /// <param name="caId">The CA to re-key.</param>
        /// <param name="request">The new key and the validity asked for.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/rekey")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("Depends on the CA", RekeyRule)]
        public async Task<IActionResult> Rekey(Guid caId, [FromBody] RekeyCaRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await RekeyForbiddenAsync(ca) is { } forbidden) return forbidden;

            var userId = _currentUser.User.Id;
            var systemAdmin = await _groupAuth.IsSystemAdminAsync(userId);
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            bool MayNameParentIn(Guid? spaceId) => systemAdmin || fence.Allows(spaceId);
            var rekey = HttpContext.RequestServices.GetRequiredService<CaRekeyService>();

            CaRekeyPlan plan;
            try
            {
                plan = await rekey.PlanAsync(caId, request.KeyAlgorithm, request.KeySize, request.ValidityYears, DateTime.UtcNow, HttpContext.RequestAborted, MayNameParentIn,
                    request.IssueOldWithNew, request.LinkValidityYears);
            }
            catch (RequestValidationException ex)
            {
                await _audit.LogAsync(AuditActionType.CaRekeyRequested, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, request.KeyAlgorithm, request.KeySize, request.ValidityYears },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                throw;
            }

            var unacknowledged = plan.Advisories
                .Where(a => a.Severity != CaKeyAdvisory.Notice && request.Acknowledge?.Contains(a.Reason, StringComparer.Ordinal) != true)
                .ToList();
            if (unacknowledged.Count > 0)
                return Conflict(new
                {
                    error = "This re-key carries a warning that has to be acknowledged. Send its reason in 'acknowledge' to go ahead.",
                    requiresAcknowledgement = true,
                    advisories = unacknowledged,
                    notAfter = plan.NotAfter,
                });
            var parameters = plan.ToParameters(request.ActivateOnExecute, request.Acknowledge);

            var policy = await new EffectivePolicyResolver(_db).ResolveAsync(ca.SpaceId);
            if (policy.RequireKeyCeremony)
            {
                var ceremony = await _ceremonySvc.InitiateAsync(
                    RekeyCaCeremonyParameters.OperationType,
                    $"Re-key CA '{ca.Name}': a new {plan.KeyAlgorithm} key, its certificate valid until {plan.NotAfter:yyyy-MM-dd}{(request.ActivateOnExecute ? ", active at once" : ", staged")}",
                    ca.Id.ToString(),
                    userId,
                    _currentUser.User.Username ?? string.Empty,
                    System.Text.Json.JsonSerializer.Serialize(parameters, SafeJsonOptions.Stored));
                _ = _alertService.RaiseAlertAsync("KeyCeremonyInitiated", AlertSeverity.Critical,
                    $"CA re-key ceremony created for {ca.Name} by {_currentUser.User.Username}",
                    new { CeremonyId = ceremony.Id, CaId = ca.Id, plan.KeyAlgorithm, plan.NotAfter }, ca.Id);
                await _audit.LogAsync(AuditActionType.CaRekeyRequested, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, plan.KeyAlgorithm, plan.KeySize, plan.NotAfter, CeremonyId = ceremony.Id },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return Ok(new
                {
                    requiresCeremony = true,
                    ceremonyId = ceremony.Id,
                    ceremony.Status,
                    ceremony.RequiredApprovals,
                    notAfter = plan.NotAfter,
                    shortenedToParent = plan.ShortenedToParent,
                    advisories = plan.Advisories,
                    message = $"Key ceremony required for {policy.Describe()}. A ceremony has been created and requires {ceremony.RequiredApprovals} approval(s).",
                });
            }

            try
            {
                var staged = await rekey.StageAsync(caId, parameters, null, _currentUser.User.Username, HttpContext.RequestAborted, MayNameParentIn);
                await _audit.LogAsync(AuditActionType.CaRekeyStaged, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, staged.Generation.Generation, staged.Generation.KeyAlgorithm, staged.Generation.KeyId, NewSerial = staged.Head.SerialNumber, staged.Head.NotAfter, staged.Resumed },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                CaRekeyActivationResult? activated = null;
                if (request.ActivateOnExecute)
                    activated = await ActivateAndAuditAsync(rekey, ca);
                return Ok(new
                {
                    requiresCeremony = false,
                    caId = ca.Id,
                    generation = staged.Generation.Generation,
                    state = activated == null ? staged.Generation.State : activated.Active.State,
                    certificateId = staged.Head.CertificateId,
                    serialNumber = staged.Head.SerialNumber,
                    notBefore = staged.Head.NotBefore,
                    notAfter = staged.Head.NotAfter,
                    shortenedToParent = plan.ShortenedToParent,
                    advisories = plan.Advisories,
                    links = (staged.Links ?? []).Select(LinkView),
                    incomplete = activated?.Incomplete ?? [],
                    message = activated == null
                        ? $"The new key of CA '{ca.Name}' is staged (key generation {staged.Generation.Generation}). The CA still issues with its earlier key until the new one is activated."
                        : $"The new key of CA '{ca.Name}' is active (key generation {activated.Active.Generation}). The earlier key signs revocation for what it issued and nothing new.",
                });
            }
            catch (Exception ex) when (ex is RequestValidationException or ModularCA.Shared.Signing.SigningRefusedException)
            {
                await _audit.LogAsync(AuditActionType.CaRekeyStaged, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, request.KeyAlgorithm, request.KeySize, request.ValidityYears },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                if (ex is ModularCA.Shared.Signing.SigningRefusedException refused)
                    return SignerRefused(refused, "the re-key");
                throw;
            }
        }

        /// <summary>Activates the staged key of <paramref name="ca"/> and audits it, success or failure.</summary>
        private async Task<CaRekeyActivationResult> ActivateAndAuditAsync(CaRekeyService rekey, ModularCA.Shared.Entities.CertificateAuthorityEntity ca)
        {
            try
            {
                var systemAdmin = await _groupAuth.IsSystemAdminAsync(_currentUser.User!.Id);
                var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
                var result = await rekey.ActivateAsync(ca.Id, _currentUser.User.Username, HttpContext.RequestAborted, spaceId => systemAdmin || fence.Allows(spaceId));
                await _audit.LogAsync(AuditActionType.CaRekeyActivated, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", ca.Id.ToString(),
                    new { ca.Name, ca.Label, Active = result.Active.Generation, Replaced = result.Replaced.Generation, NewCertificateId = result.Ca.CertificateId, result.Incomplete },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return result;
            }
            catch (Exception ex) when (ex is RequestValidationException or ModularCA.Shared.Signing.SigningRefusedException)
            {
                await _audit.LogAsync(AuditActionType.CaRekeyActivated, _currentUser.User!.Id, _currentUser.User.Username, "CertificateAuthority", ca.Id.ToString(),
                    new { ca.Name, ca.Label }, HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                throw;
            }
        }

        /// <summary>
        /// Makes the staged new key of a CA its active key: the signer first, which from then on
        /// refuses the earlier key for everything but its CRLs, OCSP answers and OCSP responder; then
        /// the CA, its signing profiles, a copy of its CRL schedules and service URLs move to the
        /// new key's certificate; then the new key gets its OCSP responder, timestamp and CMP
        /// signers, and both keys sign a CRL (<c>incomplete</c> lists what did not finish; reconcile
        /// repeats it). The earlier key keeps its CRL at <c>/crl/{label}</c> (or <c>/crl/{label}.gN</c>
        /// for a later key) and its OCSP responder. No second ceremony: the one that staged the key
        /// approved the change. For the system signing CA no helpers are issued, and the signer is
        /// then asked to designate the new key the system key (<c>incomplete</c> says when it
        /// refused; reconcile asks again): the keystore files and the journal move to it at the
        /// signer's next restart, which the administrator must then do. 409 when the CA has no
        /// staged key. Same rights and step-up as the re-key.
        /// </summary>
        /// <param name="caId">The CA.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/rekey/activate")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("Depends on the CA", RekeyRule)]
        [ProducesResponseType(typeof(AdminCaRekeyActivation), 200)]
        public async Task<IActionResult> ActivateRekey(Guid caId)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await RekeyForbiddenAsync(ca) is { } forbidden) return forbidden;
            try
            {
                var result = await ActivateAndAuditAsync(HttpContext.RequestServices.GetRequiredService<CaRekeyService>(), ca);
                return Ok(new
                {
                    caId = ca.Id,
                    generation = result.Active.Generation,
                    certificateId = result.Ca.CertificateId,
                    replacedGeneration = result.Replaced.Generation,
                    incomplete = result.Incomplete,
                    message = $"The new key of CA '{ca.Name}' is active (key generation {result.Active.Generation}). Key generation {result.Replaced.Generation} signs revocation for what it issued and nothing new.",
                });
            }
            catch (ModularCA.Shared.Signing.SigningRefusedException refused)
            {
                return SignerRefused(refused, "the activation");
            }
        }

        /// <summary>
        /// Abandons a CA's re-key before activation: the signer records the new key abandoned (it
        /// signs nothing from then on and stays in the keystore), the key generation becomes
        /// abandoned and the certificate the parent signed for it is revoked (cessation of
        /// operation). The CA keeps issuing with its key. 409 when no re-key is under way, or when
        /// the signer has already activated the new key (reconcile it instead). Same rights and
        /// step-up as the re-key; no ceremony, since it takes nothing into use.
        /// </summary>
        /// <param name="caId">The CA.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/rekey/abort")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("Depends on the CA", RekeyRule)]
        [ProducesResponseType(typeof(AdminCaRekeyAbort), 200)]
        public async Task<IActionResult> AbortRekey(Guid caId)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await RekeyForbiddenAsync(ca) is { } forbidden) return forbidden;
            try
            {
                var result = await HttpContext.RequestServices.GetRequiredService<CaRekeyService>().AbortAsync(caId, _currentUser.User.Username, HttpContext.RequestAborted);
                await _audit.LogAsync(AuditActionType.CaRekeyAborted, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, result.Generation.Generation, result.Generation.KeyId, result.RevokedSerial },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return Ok(new
                {
                    caId = ca.Id,
                    generation = result.Generation.Generation,
                    state = result.Generation.State,
                    revokedSerialNumber = result.RevokedSerial,
                    message = $"The re-key of CA '{ca.Name}' was abandoned: key generation {result.Generation.Generation} signs nothing. The CA keeps issuing with its key.",
                });
            }
            catch (Exception ex) when (ex is RequestValidationException or ModularCA.Shared.Signing.SigningRefusedException)
            {
                await _audit.LogAsync(AuditActionType.CaRekeyAborted, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label }, HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                if (ex is ModularCA.Shared.Signing.SigningRefusedException refused)
                    return SignerRefused(refused, "the abandonment");
                throw;
            }
        }

        /// <summary>
        /// Completes a CA re-key that stopped part way: a staged key the signer had already
        /// activated is recorded active (with its after-steps), and an active later key that lacks
        /// its OCSP responder, timestamp or CMP signer gets them. Nothing changes when there is
        /// nothing to complete; the answer says what was found. The node runs the same at start.
        /// Same rights and step-up as the re-key.
        /// </summary>
        /// <param name="caId">The CA.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/rekey/reconcile")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("Depends on the CA", RekeyRule)]
        [ProducesResponseType(typeof(AdminCaRekeyReconcile), 200)]
        public async Task<IActionResult> ReconcileRekey(Guid caId)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await RekeyForbiddenAsync(ca) is { } forbidden) return forbidden;
            try
            {
                var result = await HttpContext.RequestServices.GetRequiredService<CaRekeyService>().ReconcileAsync(caId, _currentUser.User.Username, HttpContext.RequestAborted);
                if (result.Changed)
                    await _audit.LogAsync(AuditActionType.CaRekeyReconciled, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                        new { ca.Name, ca.Label, result.Outcome, result.Incomplete },
                        HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return Ok(new { caId = ca.Id, changed = result.Changed, incomplete = result.Incomplete, message = result.Outcome });
            }
            catch (ModularCA.Shared.Signing.SigningRefusedException refused)
            {
                return SignerRefused(refused, "the reconcile");
            }
        }

        /// <summary>
        /// The keys a CA has had (its key generations), by number: each with its state
        /// (<c>Pending</c>, <c>Staged</c>, <c>Active</c>, <c>RevocationOnly</c>, <c>Retired</c>,
        /// <c>Abandoned</c>), key id (SHA-256 of the public key), algorithm, head certificate and its
        /// serial, when it was staged, activated and superseded, and <c>linkInChains</c> (whether
        /// enrollment chains carry the root's <c>NewWithOld</c> link once the key is active). Each
        /// generation's entry carries the link certificates to or from its key. For the system
        /// signing CA, <c>isSystemKey</c> marks the key the keystores are pinned to and
        /// <c>nextSystemKey</c> the key they are moving to, which the signer completes at its next
        /// restart (both read from the <c>Keystores</c> row for display). Empty for a CA the
        /// start-time pass has not reached yet.
        /// </summary>
        /// <param name="caId">The CA.</param>
        [HttpGet("{caId:guid}/keys")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(List<AdminCaKeyGenerationItem>), 200)]
        public async Task<IActionResult> GetKeyGenerations(Guid caId)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (!fence.InstanceWide && !fence.Allows(ca.SpaceId))
                return NotFound(new { error = "Certificate authority not found." });
            var rekey = HttpContext.RequestServices.GetRequiredService<CaRekeyService>();
            var generations = await rekey.GenerationsAsync(caId, HttpContext.RequestAborted);
            var links = await rekey.LinksAsync(caId, HttpContext.RequestAborted);
            var systemCa = string.Equals(ca.Label, ModularCA.Core.Services.PostQuantumReadinessService.SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase);
            var pins = systemCa
                ? await _db.Keystores.AsNoTracking().Where(k => k.Name == ModularCA.Shared.Signing.KeyRef.DefaultKeystore)
                    .Select(k => new { k.SigningCaSpkiSha256, k.NextSigningCaSpkiSha256 }).FirstOrDefaultAsync(HttpContext.RequestAborted)
                : null;
            return Ok(generations.Select(g => new
            {
                g.Generation.Generation,
                g.Generation.State,
                g.Generation.KeyId,
                g.Generation.KeyAlgorithm,
                g.Generation.HeadCertificateId,
                HeadSerialNumber = g.HeadSerial,
                g.Generation.RekeyCeremonyId,
                g.Generation.StagedAt,
                g.Generation.ActivatedAt,
                g.Generation.SupersededAt,
                g.Generation.Actor,
                g.Generation.LinkInChains,
                g.Generation.RetireCeremonyId,
                g.Generation.RetiredAt,
                g.Generation.FinalCrlNumber,
                g.Generation.FinalCrlNextUpdate,
                IsRoot = ca.ParentCaId == null,
                IsSystemKey = pins != null && string.Equals(pins.SigningCaSpkiSha256, g.Generation.KeyId, StringComparison.OrdinalIgnoreCase),
                NextSystemKey = pins != null && string.Equals(pins.NextSigningCaSpkiSha256, g.Generation.KeyId, StringComparison.OrdinalIgnoreCase),
                Links = links.Where(l => l.History.KeyId == g.Generation.KeyId && l.History.SignerKeyId != null).Select(LinkView),
            }));
        }

        /// <summary>
        /// What retiring key generation <paramref name="generation"/> of a CA would do, a dry run:
        /// the certificates the key issued that
        /// are still valid, each with the reason it would be revoked with (<c>Superseded</c> for a
        /// leaf or the key's timestamp or CMP signer, <c>CessationOfOperation</c> for a child CA's
        /// certificate or a link certificate), a child CA's certificate with the count of unexpired
        /// certificates below it (<c>validBelow</c>, totaled on the plan), which the retirement
        /// proceeds over only with <c>acknowledgeOldChains</c>; what stops the retirement now
        /// (<c>blocking</c>: a child CA not yet certified again by the active key, or a key
        /// generation of a child CA left with no certificate but those this key signed while it
        /// has unexpired certificates below it); the nextUpdate the key's last CRL would carry; and
        /// when its OCSP responder certificate ends. 409 for a generation that is not
        /// revocation-only, 400 for the system signing CA or a key on a token. Same rights as the
        /// re-key; nothing changes.
        /// </summary>
        /// <param name="caId">The CA.</param>
        /// <param name="generation">The key generation.</param>
        [HttpGet("{caId:guid}/keys/{generation:int}/retirement")]
        [Authorize]
        [AccessRule("Depends on the CA", RekeyRule)]
        [ProducesResponseType(typeof(AdminCaKeyRetirementPlan), 200)]
        public async Task<IActionResult> PlanKeyRetirement(Guid caId, int generation)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await RekeyForbiddenAsync(ca) is { } forbidden) return forbidden;
            var plan = await HttpContext.RequestServices.GetRequiredService<CaRekeyService>()
                .PlanRetirementAsync(caId, generation, DateTime.UtcNow, HttpContext.RequestAborted);
            var policy = await new EffectivePolicyResolver(_db).ResolveAsync(ca.SpaceId);
            return Ok(RetirementPlanView(plan, policy.RequireKeyCeremony));
        }

        /// <summary>What the API shows of a retirement plan.</summary>
        private static object RetirementPlanView(CaKeyRetirementPlan plan, bool requiresCeremony) => new
        {
            caId = plan.Ca.Id,
            generation = plan.Generation.Generation,
            state = plan.Generation.State,
            keyId = plan.Generation.KeyId,
            headCertificateId = plan.Generation.HeadCertificateId,
            headSerialNumber = plan.HeadSerialNumber,
            stillValid = plan.StillValid,
            ownCertificates = plan.OwnCertificates,
            blocking = plan.Blocking,
            validBelow = plan.ValidBelow,
            finalCrlNextUpdate = plan.FinalCrlNextUpdate,
            ocspResponderNotAfter = plan.OcspResponderNotAfter,
            requiresCeremony,
        };

        /// <summary>
        /// Retires key generation <paramref name="generation"/> of a CA, a key a re-key replaced.
        /// Irreversible: every certificate the key
        /// issued that is still valid is revoked (as in the dry run), its link certificates are
        /// withdrawn, it signs its last CRL (every unexpired revoked certificate it issued, valid
        /// until the latest of their expiry dates), and the signer then refuses the key for
        /// everything, ever. The last CRL stays served at the key's CRL address; its OCSP responder
        /// keeps answering until its certificate ends; the status of a certificate it issued can no
        /// longer change. Where the CA's scope requires a key ceremony the call opens a
        /// <c>RetireCaKey</c> ceremony for exactly this generation and key instead
        /// (<c>requiresCeremony: true</c>), at the stricter of the scope's quorum and the CA
        /// administrators'; the key is retired when the approved ceremony is executed. When
        /// unexpired certificates sit below the child CA certificates it revokes, the request must
        /// carry <c>acknowledgeOldChains</c>; the ceremony carries the count and the
        /// acknowledgment, and the count is taken again when it is executed. 409 when the
        /// generation is not revocation-only or is already retired; 400 when a child CA still
        /// depends on the key or the old chains are not acknowledged (<c>MCA-CFG-035</c>), for the
        /// system signing CA, a key on a token, or a signer refusal. Same rights and step-up as the re-key.
        /// </summary>
        /// <param name="caId">The CA.</param>
        /// <param name="generation">The key generation.</param>
        /// <param name="request">The acknowledgment of the old chains; an empty body acknowledges nothing.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/keys/{generation:int}/retire")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("Depends on the CA", RekeyRule)]
        public async Task<IActionResult> RetireKey(Guid caId, int generation,
            [FromBody(EmptyBodyBehavior = Microsoft.AspNetCore.Mvc.ModelBinding.EmptyBodyBehavior.Allow)] RetireCaKeyRequest? request = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await RekeyForbiddenAsync(ca) is { } forbidden) return forbidden;
            var userId = _currentUser.User.Id;
            var rekey = HttpContext.RequestServices.GetRequiredService<CaRekeyService>();
            var acknowledgeOldChains = request?.AcknowledgeOldChains == true;

            CaKeyRetirementPlan plan;
            try
            {
                plan = await rekey.PlanRetirementAsync(caId, generation, DateTime.UtcNow, HttpContext.RequestAborted);
                if (plan.Blocking.Count > 0)
                    throw new ConfigurationValidationException(
                        $"Key generation {generation} of CA '{ca.Name}' is not retired yet: {string.Join(" ", plan.Blocking)}", ErrorCodes.CaKeyRetirementBlocked);
                if (plan.ValidBelow > 0 && !acknowledgeOldChains)
                    throw new ConfigurationValidationException(
                        $"Key generation {generation} of CA '{ca.Name}' is not retired yet: {CaRekeyService.OldChainsRefusal(plan.ValidBelow)}", ErrorCodes.CaKeyRetirementBlocked);
            }
            catch (RequestValidationException ex)
            {
                await _audit.LogAsync(AuditActionType.CaKeyRetirementRequested, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, Generation = generation, AcknowledgeOldChains = acknowledgeOldChains }, HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                throw;
            }

            var policy = await new EffectivePolicyResolver(_db).ResolveAsync(ca.SpaceId);
            if (policy.RequireKeyCeremony)
            {
                var parameters = plan.ToParameters(acknowledgeOldChains);
                var ceremony = await _ceremonySvc.InitiateAsync(
                    RetireCaKeyCeremonyParameters.OperationType,
                    $"Retire key generation {generation} of CA '{ca.Name}': {plan.StillValid.Count} certificate(s) still valid are revoked, its last CRL is signed and the key signs nothing ever again"
                    + (plan.ValidBelow > 0 ? $"; {plan.ValidBelow} certificate(s) below the child CA certificates it revokes lose their old chains (acknowledged)" : string.Empty),
                    ca.Id.ToString(),
                    userId,
                    _currentUser.User.Username ?? string.Empty,
                    System.Text.Json.JsonSerializer.Serialize(parameters, SafeJsonOptions.Stored));
                _ = _alertService.RaiseAlertAsync("KeyCeremonyInitiated", AlertSeverity.Critical,
                    $"CA key retirement ceremony created for {ca.Name} by {_currentUser.User.Username}",
                    new { CeremonyId = ceremony.Id, CaId = ca.Id, Generation = generation }, ca.Id);
                await _audit.LogAsync(AuditActionType.CaKeyRetirementRequested, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, Generation = generation, plan.Generation.KeyId, StillValid = plan.StillValid.Count, plan.ValidBelow, AcknowledgeOldChains = acknowledgeOldChains, CeremonyId = ceremony.Id },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return Ok(new
                {
                    requiresCeremony = true,
                    ceremonyId = ceremony.Id,
                    ceremony.Status,
                    ceremony.RequiredApprovals,
                    message = $"Key ceremony required for {policy.Describe()}. A ceremony has been created and requires {ceremony.RequiredApprovals} approval(s).",
                });
            }

            try
            {
                var result = await rekey.RetireKeyAsync(caId, generation, null, _currentUser.User.Username, HttpContext.RequestAborted,
                    acknowledgeOldChains, plan.ValidBelow);
                await _audit.LogAsync(AuditActionType.CaKeyRetired, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, Generation = generation, result.Generation.KeyId, result.Revoked, result.FinalCrlNumber, result.FinalCrlNextUpdate, result.Resumed, result.Incomplete,
                        result.ValidBelow, AcknowledgeOldChains = acknowledgeOldChains },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return Ok(RetirementView(ca, result));
            }
            catch (Exception ex) when (ex is RequestValidationException or ModularCA.Shared.Signing.SigningRefusedException)
            {
                await _audit.LogAsync(AuditActionType.CaKeyRetired, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, Generation = generation, AcknowledgeOldChains = acknowledgeOldChains }, HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                if (ex is ModularCA.Shared.Signing.SigningRefusedException refused)
                    return SignerRefused(refused, "the retirement");
                throw;
            }
        }

        /// <summary>What the API shows of a retired key.</summary>
        internal static object RetirementView(ModularCA.Shared.Entities.CertificateAuthorityEntity ca, CaKeyRetirementResult result) => new
        {
            requiresCeremony = false,
            caId = ca.Id,
            generation = result.Generation.Generation,
            state = result.Generation.State,
            revoked = result.Revoked,
            finalCrlNumber = result.FinalCrlNumber,
            finalCrlNextUpdate = result.FinalCrlNextUpdate,
            resumed = result.Resumed,
            incomplete = result.Incomplete,
            validBelow = result.ValidBelow,
            message = $"Key generation {result.Generation.Generation} of CA '{ca.Name}' is retired: it signs nothing ever again. Its last CRL (number {result.FinalCrlNumber}) stays served until {result.FinalCrlNextUpdate:yyyy-MM-dd}.",
        };

        /// <summary>Request body for POST /authorities/{caId}/keys/{generation}/retire; optional.</summary>
        public class RetireCaKeyRequest
        {
            /// <summary>
            /// Whether the operator acknowledges that the chains through the child CA certificates
            /// the retirement revokes stop validating for the certificates below them. Needed
            /// whenever the dry run counts any (<c>validBelow</c> above zero).
            /// </summary>
            public bool AcknowledgeOldChains { get; set; }
        }

        /// <summary>What the API shows of a root re-key's link certificate.</summary>
        private static object LinkView(CaRekeyLink link) => new
        {
            kind = link.Kind,
            certificateId = link.Row.CertificateId,
            serialNumber = link.Row.SerialNumber,
            subjectKeyId = link.History.KeyId,
            signerKeyId = link.History.SignerKeyId,
            notBefore = link.Row.NotBefore,
            notAfter = link.Row.NotAfter,
            revoked = link.Row.Revoked,
            withdrawnAt = link.History.WithdrawnAt,
            expired = link.Row.NotAfter <= DateTime.UtcNow,
            pem = link.Row.Pem,
        };

        /// <summary>
        /// Withdraws one link certificate of a re-keyed root: it is revoked (cessation of operation), leaves the EST bundle and enrollment
        /// chains, is no longer served at <c>/ca/{serial}</c>, and the CRL of the key that signed it is
        /// generated. Nothing else is revoked. 404 for a certificate that is not one of the CA's
        /// links; 409 when it is already withdrawn. Same rights and step-up as the re-key.
        /// </summary>
        /// <param name="caId">The root CA.</param>
        /// <param name="certificateId">The link certificate.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/links/{certificateId:guid}/withdraw")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("Depends on the CA", RekeyRule)]
        [ProducesResponseType(typeof(AdminCaLinkWithdrawal), 200)]
        public async Task<IActionResult> WithdrawLink(Guid caId, Guid certificateId)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await RekeyForbiddenAsync(ca) is { } forbidden) return forbidden;
            var (link, incomplete) = await HttpContext.RequestServices.GetRequiredService<CaRekeyService>()
                .WithdrawLinkAsync(caId, certificateId, _currentUser.User.Username, HttpContext.RequestAborted);
            await _audit.LogAsync(AuditActionType.CaRekeyLinkWithdrawn, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                new { ca.Name, ca.Label, link.Kind, link.Row.SerialNumber, CertificateId = certificateId, incomplete },
                HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
            return Ok(new
            {
                caId = ca.Id,
                link = LinkView(link),
                incomplete,
                message = $"The {link.Kind} link certificate {link.Row.SerialNumber} of CA '{ca.Name}' was withdrawn and revoked. Nothing else was revoked.",
            });
        }

        /// <summary>Request body for PUT /authorities/{caId}/keys/{generation}/link-in-chains.</summary>
        public class LinkInChainsRequest
        {
            /// <summary>Whether enrollment chains carry the root's <c>NewWithOld</c> link while this key is active.</summary>
            public bool LinkInChains { get; set; } = true;
        }

        /// <summary>
        /// Whether enrollment chains carry a re-keyed root's <c>NewWithOld</c> link while key
        /// generation <paramref name="generation"/> is active (on by default). The link stays in the
        /// EST bundle and at <c>/ca/{serial}</c> either way. Same rights and step-up as the re-key.
        /// </summary>
        /// <param name="caId">The root CA.</param>
        /// <param name="generation">The key generation.</param>
        /// <param name="request">The switch.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPut("{caId:guid}/keys/{generation:int}/link-in-chains")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("Depends on the CA", RekeyRule)]
        [ProducesResponseType(typeof(AdminCaLinkInChains), 200)]
        public async Task<IActionResult> SetLinkInChains(Guid caId, int generation, [FromBody] LinkInChainsRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await RekeyForbiddenAsync(ca) is { } forbidden) return forbidden;
            var row = await HttpContext.RequestServices.GetRequiredService<CaRekeyService>()
                .SetLinkInChainsAsync(caId, generation, request.LinkInChains, HttpContext.RequestAborted);
            await _audit.LogAsync(AuditActionType.CaRekeyLinkInChainsChanged, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                new { ca.Name, ca.Label, row.Generation, row.LinkInChains },
                HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
            return Ok(new { caId = ca.Id, generation = row.Generation, linkInChains = row.LinkInChains });
        }

        /// <summary>
        /// The rollover set of a re-keyed root as PEM (RFC 4210 4.4): its certificate over each key
        /// that is active, revocation-only or staged, and the link certificates between them that
        /// are not withdrawn, revoked or expired, as the EST <c>cacerts</c> answer carries them.
        /// 404 when the CA has none (an intermediate, or a root with one key).
        /// </summary>
        /// <param name="caId">The root CA.</param>
        [HttpGet("{caId:guid}/rollover-bundle")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file")]
        public async Task<IActionResult> GetRolloverBundle(Guid caId)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (!fence.InstanceWide && !fence.Allows(ca.SpaceId))
                return NotFound(new { error = "Certificate authority not found." });
            var set = await ModularCA.Core.Helpers.CaKeyRing.RolloverSetAsync(_db, caId, DateTime.UtcNow, HttpContext.RequestAborted);
            if (set.Count == 0)
                return NotFound(new { error = "This CA has no rollover set: it is not a root with more than one key in service." });
            var pem = string.Join("", set.Select(c => c.Pem.TrimEnd() + "\n"));
            var name = ModularCA.Shared.Utils.DownloadFilenameUtil.SafeDownloadFilename($"{ca.Label}-rollover", fallback: "rollover");
            return File(System.Text.Encoding.UTF8.GetBytes(pem), "application/x-pem-file", $"{name}.pem");
        }

        /// <summary>Request body for POST /authorities/{caId}/cross-certify.</summary>
        public class CrossCertifyRequest
        {
            /// <summary>The other root of this instance, whose active key signs the cross-certificate over this root's key.</summary>
            [Required]
            public Guid IssuerCaId { get; set; }

            /// <summary>Whether this root also certifies the other root's key (both directions).</summary>
            public bool Reverse { get; set; }

            /// <summary>Validity of each cross-certificate in years from now, 1 to 10, shortened to both root certificates.</summary>
            [Range(1, CaCrossCertificationService.MaxValidityYears)]
            public int ValidityYears { get; set; } = 3;

            /// <summary>The path length of the cross-certificate over this root's key; by default the depth of this root's hierarchy.</summary>
            [Range(0, 16)]
            public int? PathLength { get; set; }

            /// <summary>With <c>reverse</c>, the path length of the cross-certificate over the other root's key; by default the depth of its hierarchy.</summary>
            [Range(0, 16)]
            public int? ReversePathLength { get; set; }

            /// <summary>The reason codes of the warnings the administrator has read and accepts. Without them the call answers 409 with the warnings and changes nothing.</summary>
            public List<string>? Acknowledge { get; set; }
        }

        /// <summary>
        /// Whether the caller may cross-certify, withdraw a cross-certificate or change where one is
        /// served: a system administrator, since a cross-certification joins two roots and may join
        /// two spaces. Null when allowed, else the 403 to answer.
        /// </summary>
        private async Task<IActionResult?> CrossForbiddenAsync(Guid caId)
        {
            var userId = _currentUser.User!.Id;
            if (await _groupAuth.IsSystemAdminAsync(userId))
                return null;
            Log.Warning("Authorization denied for user {UserId} ({Username}) cross-certifying CA {CaId}", userId, _currentUser.User.Username, caId);
            return StatusCode(403, new { error = "Cross-certification joins two roots and needs a system administrator." });
        }

        /// <summary>What the API shows of a cross-certificate, naming the other root only where <paramref name="mayName"/> admits its space.</summary>
        private static object CrossView(CaCrossCertificate cross, Guid caId, IReadOnlyDictionary<Guid, (string Name, Guid? SpaceId)> cas, Func<Guid?, bool> mayName)
        {
            var subjectId = cross.History.CertificateAuthorityId;
            var issuerId = cross.History.IssuerCertificateAuthorityId ?? Guid.Empty;
            string? NameOf(Guid id) => cas.TryGetValue(id, out var ca) && (id == caId || mayName(ca.SpaceId)) ? ca.Name : null;
            return new
            {
                certificateId = cross.Row.CertificateId,
                serialNumber = cross.Row.SerialNumber,
                role = subjectId == caId ? "Subject" : "Issuer",
                subjectCaId = subjectId,
                subjectCaName = NameOf(subjectId),
                issuerCaId = issuerId,
                issuerCaName = NameOf(issuerId),
                subjectKeyId = cross.History.KeyId,
                signerKeyId = cross.History.SignerKeyId,
                notBefore = cross.Row.NotBefore,
                notAfter = cross.Row.NotAfter,
                revoked = cross.Row.Revoked,
                withdrawnAt = cross.History.WithdrawnAt,
                expired = cross.Row.NotAfter <= DateTime.UtcNow,
                inChains = cross.History.InChains,
                ceremonyId = cross.History.CeremonyId,
                pem = cross.Row.Pem,
            };
        }

        /// <summary>The names and spaces of the CAs <paramref name="crosses"/> name, for <see cref="CrossView"/>.</summary>
        private async Task<Dictionary<Guid, (string Name, Guid? SpaceId)>> CrossCasAsync(IEnumerable<CaCrossCertificate> crosses)
        {
            var ids = crosses.SelectMany(c => new[] { c.History.CertificateAuthorityId, c.History.IssuerCertificateAuthorityId ?? Guid.Empty }).Distinct().ToList();
            return (await _db.CertificateAuthorities.AsNoTracking().Where(c => ids.Contains(c.Id)).Select(c => new { c.Id, c.Name, c.SpaceId }).ToListAsync(HttpContext.RequestAborted))
                .ToDictionary(c => c.Id, c => (c.Name, c.SpaceId));
        }

        /// <summary>
        /// Cross-certifies this root by another root of the instance: the other root's active key signs a
        /// <c>cA=TRUE</c> certificate over this root's active key, repeating this root's subject,
        /// subject key identifier, key usage and name constraints, with a path length (by default
        /// the depth of this root's hierarchy), valid <c>validityYears</c> (shortened to both root
        /// certificates). With <c>reverse</c> this root certifies the other's key too. A client that
        /// trusts the other root then builds a path to what this root issues, once the
        /// cross-certificate is in its chains or bundle. A cross-certificate is served in this
        /// root's EST <c>cacerts</c> and at <c>/ca/{serial}</c>; enrollment chains carry it only
        /// once it is turned on (<c>PUT .../cross-certificates/{id}/in-chains</c>). A warning (a
        /// classical key joined to a post-quantum root, a path length shorter than the hierarchy)
        /// answers 409 until its reason is sent in <c>acknowledge</c>. Where either root's scope
        /// requires a key ceremony the call opens a <c>CrossCertifyCa</c> ceremony of the instance
        /// instead (<c>requiresCeremony: true</c>), at the strictest quorum of both scopes and both
        /// roots' administrators; it is issued when the approved ceremony is executed by a system
        /// administrator. Refused with 400 when either CA is not an enabled root of this instance
        /// with a software key and a current, unrevoked certificate, is the system signing CA, or
        /// both have one subject (<c>MCA-CFG-036</c>), for a path length out of bounds, and when
        /// PQC Only refuses a classical key on either side (<c>MCA-POL-002</c>); with 409 when a
        /// cross-certificate over the same keys is in service (<c>MCA-RES-016</c>). Needs a system
        /// administrator and step-up MFA bound to this CA.
        /// </summary>
        /// <param name="caId">The root whose key is certified.</param>
        /// <param name="request">The other root, the directions, the validity and the path lengths.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/cross-certify")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("System administrator", CrossRule)]
        public async Task<IActionResult> CrossCertify(Guid caId, [FromBody] CrossCertifyRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await CrossForbiddenAsync(caId) is { } forbidden) return forbidden;
            var userId = _currentUser.User.Id;
            var cross = HttpContext.RequestServices.GetRequiredService<CaCrossCertificationService>();

            CaCrossCertificationPlan plan;
            try
            {
                plan = await cross.PlanAsync(caId, request.IssuerCaId, request.Reverse, request.ValidityYears, request.PathLength, request.ReversePathLength,
                    DateTime.UtcNow, HttpContext.RequestAborted);
            }
            catch (RequestValidationException ex)
            {
                await _audit.LogAsync(AuditActionType.CaCrossCertificationRequested, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, request.IssuerCaId, request.Reverse, request.ValidityYears, request.PathLength, request.ReversePathLength },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                throw;
            }

            var unacknowledged = plan.Advisories
                .Where(a => a.Severity != CaKeyAdvisory.Notice && request.Acknowledge?.Contains(a.Reason, StringComparer.Ordinal) != true)
                .ToList();
            if (unacknowledged.Count > 0)
                return Conflict(new
                {
                    error = "This cross-certification carries a warning that has to be acknowledged. Send its reason in 'acknowledge' to go ahead.",
                    requiresAcknowledgement = true,
                    advisories = unacknowledged,
                    notAfter = plan.NotAfter,
                });
            var parameters = plan.ToParameters(request.Acknowledge);

            var resolver = new EffectivePolicyResolver(_db);
            var subjectPolicy = await resolver.ResolveAsync(plan.Subject.SpaceId);
            var issuerPolicy = await resolver.ResolveAsync(plan.Issuer.SpaceId);
            if (subjectPolicy.RequireKeyCeremony || issuerPolicy.RequireKeyCeremony)
            {
                var ceremony = await _ceremonySvc.InitiateAsync(
                    CrossCertifyCeremonyParameters.OperationType,
                    $"Cross-certify root CA '{plan.Subject.Name}' by '{plan.Issuer.Name}'{(plan.Reverse ? " and the reverse" : "")}, valid until {plan.NotAfter:yyyy-MM-dd}",
                    ca.Id.ToString(),
                    userId,
                    _currentUser.User.Username ?? string.Empty,
                    System.Text.Json.JsonSerializer.Serialize(parameters, SafeJsonOptions.Stored));
                _ = _alertService.RaiseAlertAsync("KeyCeremonyInitiated", AlertSeverity.Critical,
                    $"Cross-certification ceremony created for {plan.Subject.Name} and {plan.Issuer.Name} by {_currentUser.User.Username}",
                    new { CeremonyId = ceremony.Id, SubjectCaId = plan.Subject.Id, IssuerCaId = plan.Issuer.Id, plan.Reverse, plan.NotAfter }, ca.Id);
                await _audit.LogAsync(AuditActionType.CaCrossCertificationRequested, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, IssuerCaId = plan.Issuer.Id, IssuerName = plan.Issuer.Name, plan.Reverse, plan.NotAfter, plan.SubjectPathLength, plan.IssuerPathLength, CeremonyId = ceremony.Id },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return Ok(new
                {
                    requiresCeremony = true,
                    ceremonyId = ceremony.Id,
                    ceremony.Status,
                    ceremony.RequiredApprovals,
                    notAfter = plan.NotAfter,
                    advisories = plan.Advisories,
                    message = $"Key ceremony required by {(subjectPolicy.RequireKeyCeremony ? subjectPolicy.Describe() : issuerPolicy.Describe())}. A ceremony of the instance has been created and requires {ceremony.RequiredApprovals} approval(s).",
                });
            }

            try
            {
                var issued = await cross.IssueAsync(parameters, null, _currentUser.User.Username, HttpContext.RequestAborted);
                foreach (var certificate in issued)
                    await _audit.LogAsync(AuditActionType.CaCrossCertificateIssued, userId, _currentUser.User.Username, "CertificateAuthority", certificate.History.CertificateAuthorityId.ToString(),
                        new { SubjectCaId = certificate.History.CertificateAuthorityId, IssuerCaId = certificate.History.IssuerCertificateAuthorityId, certificate.Row.SerialNumber, certificate.Row.CertificateId, certificate.Row.NotAfter },
                        HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: certificate.History.CertificateAuthorityId,
                        spaceId: certificate.History.CertificateAuthorityId == plan.Subject.Id ? plan.Subject.SpaceId : plan.Issuer.SpaceId);
                var names = await CrossCasAsync(issued);
                return Ok(new
                {
                    requiresCeremony = false,
                    caId = ca.Id,
                    notAfter = plan.NotAfter,
                    advisories = plan.Advisories,
                    crossCertificates = issued.Select(c => CrossView(c, caId, names, _ => true)),
                    message = plan.Reverse
                        ? $"Root CAs '{plan.Subject.Name}' and '{plan.Issuer.Name}' now certify each other."
                        : $"Root CA '{plan.Subject.Name}' is now certified by '{plan.Issuer.Name}'.",
                });
            }
            catch (Exception ex) when (ex is RequestValidationException or ModularCA.Shared.Signing.SigningRefusedException)
            {
                await _audit.LogAsync(AuditActionType.CaCrossCertificateIssued, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, IssuerCaId = plan.Issuer.Id, plan.Reverse, plan.NotAfter },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                if (ex is ModularCA.Shared.Signing.SigningRefusedException refused)
                    return SignerRefused(refused, "the cross-certificate");
                throw;
            }
        }

        /// <summary>
        /// The other roots of this instance this root may be cross-certified by, for the console's
        /// form: enabled X.509 roots outside any disabled space, with a current certificate, other than this one and the system
        /// signing CA, each with its key algorithm and whether it is post-quantum. Whether a pair
        /// is eligible in full is decided by <c>POST .../cross-certify</c>. System administrators only.
        /// </summary>
        /// <param name="caId">The root.</param>
        [HttpGet("{caId:guid}/cross-certify/candidates")]
        [Authorize]
        [AccessRule("System administrator", CrossRule)]
        [ProducesResponseType(typeof(List<AdminCaCrossCandidate>), 200)]
        public async Task<IActionResult> GetCrossCertifyCandidates(Guid caId)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            if (await CrossForbiddenAsync(caId) is { } forbidden) return forbidden;
            var roots = await _db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate)
                .Where(c => c.Id != caId && c.ParentCaId == null && !c.IsSshCa && !c.IsDeleted && c.IsEnabled && c.Certificate != null
                            && c.Label != ModularCA.Core.Services.PostQuantumReadinessService.SystemSigningCaLabel)
                .OrderBy(c => c.Name)
                .ToListAsync(HttpContext.RequestAborted);
            var service = await ModularCA.Core.Services.CaServiceMap.LoadAsync(_db, HttpContext.RequestAborted);
            roots = roots.Where(r => !service.OutOfService(r.Id)).ToList();
            return Ok(roots.Select(r =>
            {
                var certificate = CertificateUtil.ParseFromPem(r.Certificate!.Pem);
                var key = ModularCA.Shared.Signing.KeyCodec.PublicKeyOf(certificate);
                return new
                {
                    caId = r.Id,
                    name = r.Name,
                    spaceId = r.SpaceId,
                    keyAlgorithm = AlgorithmFamily.Describe(key),
                    postQuantum = PqcOnlyPolicy.IsPostQuantum(key),
                    notAfter = r.Certificate.NotAfter,
                };
            }));
        }

        /// <summary>
        /// The cross-certificates a root takes part in, newest first, withdrawn ones included: those
        /// over its key (<c>role: Subject</c>, issued by another root) and those its key signed
        /// (<c>role: Issuer</c>). Each with its serial, both roots (the other one named only where
        /// the caller's fence admits its space), the key ids, its validity, whether it is revoked,
        /// withdrawn, expired or in chains, and its PEM.
        /// </summary>
        /// <param name="caId">The root.</param>
        [HttpGet("{caId:guid}/cross-certificates")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(List<AdminCaCrossCertificateItem>), 200)]
        public async Task<IActionResult> GetCrossCertificates(Guid caId)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (!fence.InstanceWide && !fence.Allows(ca.SpaceId))
                return NotFound(new { error = "Certificate authority not found." });
            var crosses = await HttpContext.RequestServices.GetRequiredService<CaCrossCertificationService>().ListAsync(caId, HttpContext.RequestAborted);
            var names = await CrossCasAsync(crosses);
            return Ok(crosses.Select(c => CrossView(c, caId, names, space => fence.InstanceWide || fence.Allows(space))));
        }

        /// <summary>
        /// Withdraws one cross-certificate a root takes part in, as subject or issuer: it is revoked (cessation of
        /// operation), the CRL of the root that signed it is generated and lists it, it leaves the
        /// EST bundle and enrollment chains, and it is no longer served at <c>/ca/{serial}</c>.
        /// Nothing else is revoked. 404 for a certificate that is not one of the root's
        /// cross-certificates; 409 when it is already withdrawn (<c>MCA-RES-016</c>). Needs a system
        /// administrator and step-up MFA bound to the CA.
        /// </summary>
        /// <param name="caId">The root.</param>
        /// <param name="certificateId">The cross-certificate.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/cross-certificates/{certificateId:guid}/withdraw")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("System administrator", CrossRule)]
        [ProducesResponseType(typeof(AdminCaCrossWithdrawal), 200)]
        public async Task<IActionResult> WithdrawCrossCertificate(Guid caId, Guid certificateId)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await CrossForbiddenAsync(caId) is { } forbidden) return forbidden;
            CaCrossCertificate withdrawn;
            IReadOnlyList<string> incomplete;
            try
            {
                (withdrawn, incomplete) = await HttpContext.RequestServices.GetRequiredService<CaCrossCertificationService>()
                    .WithdrawAsync(caId, certificateId, _currentUser.User.Username, HttpContext.RequestAborted);
            }
            catch (RequestValidationException ex)
            {
                await _audit.LogAsync(AuditActionType.CaCrossCertificateWithdrawn, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, CertificateId = certificateId }, HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                throw;
            }
            await _audit.LogAsync(AuditActionType.CaCrossCertificateWithdrawn, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                new { ca.Name, ca.Label, withdrawn.Row.SerialNumber, CertificateId = certificateId, SubjectCaId = withdrawn.History.CertificateAuthorityId,
                      IssuerCaId = withdrawn.History.IssuerCertificateAuthorityId, incomplete },
                HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
            var names = await CrossCasAsync([withdrawn]);
            return Ok(new
            {
                caId = ca.Id,
                crossCertificate = CrossView(withdrawn, caId, names, _ => true),
                incomplete,
                message = $"Cross-certificate {withdrawn.Row.SerialNumber} was withdrawn and revoked. Nothing else was revoked.",
            });
        }

        /// <summary>Request body for PUT /authorities/{caId}/cross-certificates/{certificateId}/in-chains.</summary>
        public class CrossInChainsRequest
        {
            /// <summary>Whether the chains served under the root carry this cross-certificate as their bridge to the other root.</summary>
            public bool InChains { get; set; }
        }

        /// <summary>
        /// Turns on or off the serving of a cross-certificate in the chains of the root it
        /// certifies.
        /// </summary>
        /// <remarks>
        /// <para>
        /// With <c>inChains</c> true, the chains served under the root (the ACME, EST, SCEP, CMP and
        /// MSAE enrollment answers, the SCEP <c>GetCACert</c> answer and EST <c>cacerts</c>) carry
        /// this cross-certificate as the bridge to the root that signed it; it is off when issued.
        /// One bridge is served per root: turning a cross-certificate on turns off the root's other
        /// cross-certificates and its re-key link (<c>linkInChains</c>), and turning a re-key link
        /// on turns this off. The cross-certificate stays in the EST bundle and at
        /// <c>/ca/{serial}</c> either way.
        /// </para>
        /// <para>
        /// Needs a system administrator (403) and a step-up token for <c>rekey-ca</c>, issued for
        /// the CA's id, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c>
        /// without one). 404 for an unknown or SSH CA, and unless the root is the
        /// cross-certificate's subject; 409 to turn on a withdrawn one. Refused with 503 unless the
        /// instance is in full mode. The answer gives <c>caId</c>, <c>certificateId</c> and
        /// <c>inChains</c>. Every attempt writes a <c>CaCrossCertificateInChainsChanged</c> audit
        /// entry, a refused one marked as failed.
        /// </para>
        /// </remarks>
        /// <param name="caId">The root the cross-certificate certifies.</param>
        /// <param name="certificateId">The cross-certificate.</param>
        /// <param name="request">The switch.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPut("{caId:guid}/cross-certificates/{certificateId:guid}/in-chains")]
        [Authorize]
        [RequireStepUp(StepUpOps.RekeyCa, "caId")]
        [AccessRule("System administrator", CrossRule)]
        [ProducesResponseType(typeof(AdminCaCrossInChains), 200)]
        public async Task<IActionResult> SetCrossInChains(Guid caId, Guid certificateId, [FromBody] CrossInChainsRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            if (await CrossForbiddenAsync(caId) is { } forbidden) return forbidden;
            CaCrossCertificate changed;
            try
            {
                changed = await HttpContext.RequestServices.GetRequiredService<CaCrossCertificationService>()
                    .SetInChainsAsync(caId, certificateId, request.InChains, HttpContext.RequestAborted);
            }
            catch (RequestValidationException ex)
            {
                await _audit.LogAsync(AuditActionType.CaCrossCertificateInChainsChanged, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, CertificateId = certificateId, request.InChains }, HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                throw;
            }
            await _audit.LogAsync(AuditActionType.CaCrossCertificateInChainsChanged, _currentUser.User.Id, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                new { ca.Name, ca.Label, changed.Row.SerialNumber, CertificateId = certificateId, changed.History.InChains },
                HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
            return Ok(new { caId = ca.Id, certificateId, inChains = changed.History.InChains });
        }

        /// <summary>Request body for POST /authorities/{caId}/recertify.</summary>
        public class RecertifyCaRequest
        {
            /// <summary>The reason codes of the warnings the administrator has read and accepts.</summary>
            public List<string>? Acknowledge { get; set; }
        }

        /// <summary>
        /// Re-certifies an intermediate CA after its parent was re-keyed: the parent's active key signs a certificate over the same key, subject and
        /// extensions, ending when the current certificate ends (shortened to the parent's). The CA
        /// then chains to the parent's new certificate; the earlier certificate stays valid and is
        /// not revoked. Where the scope requires a key ceremony a <c>RenewCaCertificate</c> ceremony
        /// marked <c>recertification</c> is opened instead. Refused with 400 for a root and for a CA
        /// that is not issuing (disabled, in a disabled space or beneath a disabled CA), and with
        /// <c>MCA-CFG-034</c> when the certificate is already signed by the parent's active key.
        /// Same rights and step-up as a renewal.
        /// </summary>
        /// <param name="caId">The CA to re-certify.</param>
        /// <param name="request">The warnings the administrator acknowledges.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/recertify")]
        [Authorize]
        [RequireStepUp(StepUpOps.RenewCaCertificate, "caId")]
        [AccessRule("Depends on the CA", RenewalRule)]
        public async Task<IActionResult> Recertify(Guid caId, [FromBody] RecertifyCaRequest? request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            var userId = _currentUser.User.Id;
            var systemAdmin = await _groupAuth.IsSystemAdminAsync(userId);
            if (!systemAdmin && !(ca.ParentCaId != null && await _groupAuth.HasScopeCapabilityAsync(userId, ca.SpaceId, Capabilities.CaManage)))
                return StatusCode(403, new { error = "You need ca.manage for the CA's space to re-certify it." });
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            bool MayNameParentIn(Guid? spaceId) => systemAdmin || fence.Allows(spaceId);
            var renewal = HttpContext.RequestServices.GetRequiredService<CaCertificateRenewalService>();
            var plan = await renewal.PlanRecertificationAsync(caId, DateTime.UtcNow, HttpContext.RequestAborted, MayNameParentIn);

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
                    Recertification = true,
                    Acknowledged = request?.Acknowledge ?? [],
                }, ModularCA.Shared.Utils.SafeJsonOptions.Stored);
                var ceremony = await _ceremonySvc.InitiateAsync(
                    ModularCA.Shared.Models.RenewCaCertificateCeremonyParameters.OperationType,
                    $"Re-certify CA '{ca.Name}' by its parent's active key, valid until {plan.NotAfter:yyyy-MM-dd}",
                    ca.Id.ToString(), userId, _currentUser.User.Username ?? string.Empty, parametersJson);
                _ = _alertService.RaiseAlertAsync("KeyCeremonyInitiated", AlertSeverity.Critical,
                    $"CA re-certification ceremony created for {ca.Name} by {_currentUser.User.Username}",
                    new { CeremonyId = ceremony.Id, CaId = ca.Id, plan.NotAfter }, ca.Id);
                return Ok(new
                {
                    requiresCeremony = true,
                    ceremonyId = ceremony.Id,
                    ceremony.Status,
                    ceremony.RequiredApprovals,
                    notAfter = plan.NotAfter,
                    message = $"Key ceremony required for {policy.Describe()}. A ceremony has been created and requires {ceremony.RequiredApprovals} approval(s).",
                });
            }

            try
            {
                var result = await renewal.RecertifyAsync(caId, null, null, _currentUser.User.Username, HttpContext.RequestAborted, MayNameParentIn);
                await _audit.LogAsync(AuditActionType.CaCertificateRenewed, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { result.Ca.Name, result.Ca.Label, PreviousSerial = result.Previous.SerialNumber, NewSerial = result.Renewed.SerialNumber,
                        result.Renewed.NotBefore, result.Renewed.NotAfter, SameKey = true, Recertification = true },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return Ok(new
                {
                    requiresCeremony = false,
                    caId = result.Ca.Id,
                    certificateId = result.Renewed.CertificateId,
                    serialNumber = result.Renewed.SerialNumber,
                    previousSerialNumber = result.Previous.SerialNumber,
                    notAfter = result.Renewed.NotAfter,
                    message = $"CA '{result.Ca.Name}' was re-certified by its parent's active key. The earlier certificate (serial {result.Previous.SerialNumber}) stays valid until it expires and was not revoked.",
                });
            }
            catch (ModularCA.Shared.Signing.SigningRefusedException refused)
            {
                await _audit.LogAsync(AuditActionType.CaCertificateRenewed, userId, _currentUser.User.Username, "CertificateAuthority", caId.ToString(),
                    new { ca.Name, ca.Label, Recertification = true }, HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false, errorMessage: refused.Message, certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
                return SignerRefused(refused, "the re-certification");
            }
        }

        /// <summary>
        /// The CAs under a CA whose current certificate its active key did not sign: what is left
        /// to re-certify after it was re-keyed. Each with its id, name and current serial.
        /// </summary>
        /// <param name="caId">The parent CA.</param>
        [HttpGet("{caId:guid}/children-to-recertify")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(List<AdminCaChildToRecertify>), 200)]
        public async Task<IActionResult> GetChildrenToRecertify(Guid caId)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa);
            if (ca == null) return NotFound(new { error = "Certificate authority not found." });
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (!fence.InstanceWide && !fence.Allows(ca.SpaceId))
                return NotFound(new { error = "Certificate authority not found." });
            var children = await HttpContext.RequestServices.GetRequiredService<CaCertificateRenewalService>().ChildrenToRecertifyAsync(caId, HttpContext.RequestAborted);
            return Ok(children.Where(c => fence.InstanceWide || fence.Allows(c.SpaceId))
                .Select(c => new { caId = c.Id, c.Name, c.Label, serialNumber = c.Certificate!.SerialNumber, notAfter = c.Certificate.NotAfter }));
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
        [ProducesResponseType(typeof(List<AdminCaCertificateHistoryItem>), 200)]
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
        /// space fence is instance-wide, or when the owning CA's scope is inside it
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
        /// constraint the name constraint rules refuse is a 400, before any ceremony is opened.
        /// The CA's timestamp signer and OCSP responder certificates are issued with it: a key or
        /// signature algorithm their certificate profile does not allow is a 400
        /// (<c>MCA-PRF-000</c>) that names the profile, and no CA is created.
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
        /// Reissues a CA's own service certificates: its OCSP responder, timestamp (TSA) signer and
        /// CMP signer certificates.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Use this, not the ordinary certificate reissue, which refuses these certificates: the CA
        /// must be pointed at the replacement, or its OCSP answers would stop. This call issues
        /// each certificate asked for, points the CA at it, stores its key, puts it in service at
        /// once with no restart, and by default revokes the certificate it replaces as
        /// <c>Superseded</c>. It also repairs a CA left pointing at a revoked responder
        /// certificate, whose OCSP requests are answered <c>unauthorized</c> until then.
        /// </para>
        /// <para>
        /// The body chooses: <c>reissueOcspResponder</c> (default true), <c>reissueTsa</c>,
        /// <c>reissueCmpSigner</c> (the CMP signer is not issued when a CA is created; this issues
        /// the first one too), and <c>revokeSuperseded</c> (default true; a predecessor already
        /// revoked keeps its own reason and date). Choosing none is 400.
        /// </para>
        /// <para>
        /// Needs <c>ca.manage</c> at system scope and on the CA (403), and a step-up token for
        /// <c>reissue-infrastructure-certs</c>, issued for the CA's id, in the <c>X-MFA-Token</c>
        /// header (403 with <c>requiresStepUp: true</c> without one). 404 for an unknown or deleted
        /// CA. A refusal (a revoked CA, a key the instance cannot use) is answered with its
        /// status, 400 when it has none of its own. Refused with 503 unless the instance is in full
        /// mode.
        /// </para>
        /// <para>
        /// A CA that is not issuing (disabled, in a disabled space or beneath a disabled CA) still
        /// has its OCSP responder certificate reissued, so that it keeps answering OCSP, while OCSP
        /// is on for the instance and for the CA: that is the one certificate such a CA signs. Its
        /// timestamp and CMP signer certificates are refused (400), and so is the responder while
        /// OCSP is switched off for the instance or the CA. The audit entry of a responder issued
        /// this way says so.
        /// </para>
        /// <para>
        /// The answer gives a <c>message</c>, <c>caLabel</c>, the new serials
        /// (<c>newOcspResponderSerial</c>, <c>newTsaSerial</c>, <c>newCmpSignerSerial</c>, null
        /// for one not reissued) and <c>supersededRevoked</c>, the serials revoked. Success and
        /// failure both write a <c>CertificateReissued</c> audit entry.
        /// </para>
        /// </remarks>
        /// <param name="caId">The CA to operate on.</param>
        /// <param name="request">Which certificates to reissue.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{caId:guid}/reissue-infrastructure")]
        [Authorize(Policy = "SystemOperator")]
        [RequireStepUp(StepUpOps.ReissueInfrastructureCerts, "caId")]
        [ProducesResponseType(typeof(AdminCaInfrastructureReissue), 200)]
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
                        result.OutOfServiceException,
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
        /// Each role also carries the certificate the CA points at for it (<c>certificate</c>: serial,
        /// expiry, whether revoked and why), null when it has none.
        /// <c>subjectKey</c>, <c>lifetimeYears</c> and <c>caNotAfter</c> are what these
        /// certificates get whatever their profile: the key follows the CA's, and the lifetime
        /// is that many years unless the profile's longest validity or the CA's expiry is sooner.
        /// </summary>
        /// <param name="caId">The CA.</param>
        [HttpGet("{caId:guid}/infrastructure-profiles")]
        [Authorize(Policy = "CaAuditor")]
        [ProducesResponseType(typeof(AdminCaInfrastructureProfiles), 200)]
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

            // The certificate the CA points at for each role, as the merged table on the CA page shows it.
            Guid? CertificateOf(InfrastructureCertRole role)
                => role == InfrastructureCertProfiles.OcspResponder ? ca.OcspResponderCertificateId
                    : role == InfrastructureCertProfiles.Tsa ? ca.TsaCertificateId
                    : ca.CmpSigningCertificateId;
            var serviceIds = InfrastructureCertProfiles.All.Select(CertificateOf).OfType<Guid>().ToList();
            var serviceCertificates = await _db.Certificates.AsNoTracking()
                .Where(c => serviceIds.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.SerialNumber, c.NotAfter, c.Revoked, c.RevocationReason })
                .ToDictionaryAsync(c => c.CertificateId, HttpContext.RequestAborted);

            var roles = new List<object>();
            foreach (var role in InfrastructureCertProfiles.All)
            {
                var chosenId = InfrastructureCertProfiles.ChosenId(ca, role);
                var current = CertificateOf(role) is Guid currentId && serviceCertificates.TryGetValue(currentId, out var found) ? found : null;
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
                    Certificate = current == null ? null : new { current.SerialNumber, current.NotAfter, current.Revoked, current.RevocationReason },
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
        /// under that lists the usage the certificate exists for (400 otherwise). A profile that is
        /// not already one the system keeps for its own certificates and that anything else uses
        /// is refused with 400 and
        /// <c>MCA-RES-007</c>: naming it would refuse every request and issuance under it. Nothing is
        /// reissued: the choice applies the next time that certificate is issued. A profile named
        /// here cannot be deleted while it is named. Requires step-up MFA verification.
        /// </summary>
        /// <param name="caId">The CA.</param>
        /// <param name="request">The profile of each role; a role left out keeps the seeded default.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPut("{caId:guid}/infrastructure-profiles")]
        [Authorize(Policy = "SystemOperator")]
        [RequireStepUp(StepUpOps.UpdateCa, "caId")]
        [ProducesResponseType(typeof(AdminCaInfrastructureProfilesSaved), 200)]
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
                    if (await InfrastructureCertProfiles.UsesBlockingNamingAsync(_db, profile, ca.Id, HttpContext.RequestAborted) is { Count: > 0 } uses)
                        return BadRequest(new
                        {
                            error = $"The certificate profile '{profile.Name}' is used by {string.Join("; ", uses)}. Naming it for the {role.CertType} certificate "
                                + "would keep it for the system's own certificates, and every request, renewal and issuance under it would be refused. "
                                + "Name a profile nothing else uses, or copy this one.",
                            code = ModularCA.Shared.Errors.ErrorCodes.CertProfileInUse,
                        });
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

        /// <summary>
        /// True to disable the CA even though no CA that signs client certificates for sign-in
        /// would stay in service while <c>Mtls.RequiredPaths</c> requires a client certificate;
        /// without it that disable is refused with 409. Ignored otherwise.
        /// </summary>
        public bool? AcknowledgeMtlsSignInStops { get; set; }
    }

    /// <summary>
    /// Request body for creating an intermediate Certificate Authority under an existing parent CA.
    /// An unknown member, such as <c>tenantId</c>, is refused with 400, never read as no space.
    /// </summary>
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public class CreateIntermediateCaRequest
    {
        /// <summary>Subject common name of the new CA certificate. Also becomes the CA's name, and its label when <c>label</c> is omitted.</summary>
        [Required, MaxLength(256)]
        public string SubjectCN { get; set; } = string.Empty;

        /// <summary>Subject organization (O).</summary>
        [MaxLength(256)]
        public string SubjectO { get; set; } = string.Empty;

        /// <summary>Subject organizational unit (OU), optional.</summary>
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
        /// <summary>Space that owns this CA. The all-zero id reads as none; with none, <c>scope</c> must be "instance".</summary>
        public Guid? SpaceId { get => _spaceId; set => _spaceId = value == Guid.Empty ? null : value; }
        private Guid? _spaceId;
        /// <summary>"instance" for an instance CA (no <c>spaceId</c>); omitted with a space.</summary>
        [MaxLength(20)]
        public string? Scope { get; set; }

        /// <summary>
        /// Key algorithm of the new CA key: <c>RSA</c>, <c>ECDSA</c>, <c>Ed25519</c>, an ML-DSA or an SLH-DSA parameter set,
        /// or a Composite ML-DSA algorithm by name. Left out, it is the instance's default key family:
        /// <c>ECDSA</c> with <c>keySize</c> (384 when that is left out too), or <c>ML-DSA-65</c>.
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

        /// <summary>CA label, the path segment of its CRL, OCSP, AIA and enrollment URLs. Must match <c>^[a-z0-9][a-z0-9-]{0,62}$</c> without a reserved prefix; omitted, it is derived from <c>subjectCN</c>.</summary>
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
        /// Optional list of excluded name subtrees, same format as <c>nameConstraintsPermitted</c>.
        /// </summary>
        public List<string>? NameConstraintsExcluded { get; set; }
    }

    /// <summary>
    /// Request body for creating a new self-signed root Certificate Authority.
    /// An unknown member, such as <c>tenantId</c>, is refused with 400, never read as no space.
    /// </summary>
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public class CreateRootCaRequest
    {
        /// <summary>Subject common name of the new CA certificate. Also becomes the CA's name, and its label when <c>label</c> is omitted.</summary>
        [Required, MaxLength(256)]
        public string SubjectCN { get; set; } = string.Empty;

        /// <summary>Subject organization (O), optional.</summary>
        [MaxLength(256)]
        public string? SubjectO { get; set; }

        /// <summary>Subject organizational unit (OU), optional.</summary>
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

        /// <summary>Space that owns this CA. The all-zero id reads as none; with none, <c>scope</c> must be "instance".</summary>
        public Guid? SpaceId { get => _spaceId; set => _spaceId = value == Guid.Empty ? null : value; }
        private Guid? _spaceId;
        /// <summary>"instance" for an instance CA (no <c>spaceId</c>); omitted with a space.</summary>
        [MaxLength(20)]
        public string? Scope { get; set; }

        /// <summary>
        /// Key algorithm of the new CA key: <c>RSA</c>, <c>ECDSA</c>, <c>Ed25519</c>, an ML-DSA or an SLH-DSA parameter set,
        /// or a Composite ML-DSA algorithm by name. Left out, it is the instance's default key family:
        /// <c>ECDSA</c> with <c>keySize</c> (384 when that is left out too), or <c>ML-DSA-65</c>.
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

        /// <summary>CA label, the path segment of its CRL, OCSP, AIA and enrollment URLs. Must match <c>^[a-z0-9][a-z0-9-]{0,62}$</c> without a reserved prefix; omitted, it is derived from <c>subjectCN</c>.</summary>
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
        /// Optional list of excluded name subtrees, same format as <c>nameConstraintsPermitted</c>.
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
        /// Issue or reissue the CA's CMP signer certificate, which signs its signature-protected
        /// CMP responses. Not issued when a CA is created; without one those responses are signed
        /// with the CA certificate, which OpenSSL refuses as a message signer.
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

    /// <summary>One X.509 CA in the list of <c>GET /api/v1/admin/authorities</c>, with a summary of its certificate.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Id"/>
    /// <param name="Name"/>
    /// <param name="Label"/>
    /// <param name="Type"/>
    /// <param name="IsRoot"/>
    /// <param name="IsDefault"/>
    /// <param name="IsEnabled"/>
    /// <param name="Issuing">False for a CA that is disabled, in a disabled space, or beneath a CA that is either.</param>
    /// <param name="NotIssuing">Why the CA is not issuing, in a sentence; null while it issues.</param>
    /// <param name="ParentCaId">The CA above it; null for a root and for a parent outside the caller's spaces.</param>
    /// <param name="ParentHidden">True when the CA has a parent outside the caller's spaces, which is not identified.</param>
    /// <param name="CertificateId">The id of the CA's current certificate, which CRL schedules and other resources key on.</param>
    /// <param name="CertificateSerial"/>
    /// <param name="CertificateSubjectDN"/>
    /// <param name="CertificateNotAfter"/>
    public sealed record AdminCaListItem(
        Guid Id,
        string Name,
        string? Label,
        string Type,
        bool IsRoot,
        bool IsDefault,
        bool IsEnabled,
        bool Issuing,
        string? NotIssuing,
        Guid? ParentCaId,
        bool ParentHidden,
        Guid? CertificateId,
        string? CertificateSerial,
        string? CertificateSubjectDN,
        DateTime? CertificateNotAfter);

    /// <summary>One CA in the tree of <c>GET /api/v1/admin/authorities/hierarchy</c>, with the CAs beneath it in <c>children</c>.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Id"/>
    /// <param name="Name"/>
    /// <param name="Label"/>
    /// <param name="SpaceId"/>
    /// <param name="SpaceName"/>
    /// <param name="SpaceEnabled">False while the CA's space is disabled; true for an instance CA.</param>
    /// <param name="Type"/>
    /// <param name="IsRoot"/>
    /// <param name="IsDefault"/>
    /// <param name="IsEnabled"/>
    /// <param name="Issuing">False for a CA that is disabled, in a disabled space, or beneath a CA that is either.</param>
    /// <param name="NotIssuing">Why the CA is not issuing, in a sentence; null while it issues.</param>
    /// <param name="ParentCaId">The CA above it; null for a root and for a parent the caller cannot see.</param>
    /// <param name="ParentHidden">True when the CA's parent is outside the caller's spaces and is not identified.</param>
    /// <param name="OcspResponderCertificateId"/>
    /// <param name="OcspResponder">How the CA answers OCSP; null for a CA the OCSP readiness check leaves out, such as one without a certificate.</param>
    /// <param name="CmpSigningCertificateId"/>
    /// <param name="CertificateId"/>
    /// <param name="Certificate">The CA's current certificate; null when it has none.</param>
    /// <param name="KeyAlgorithm">The key algorithm read from the CA's certificate; null when it cannot be read.</param>
    /// <param name="KeyAdvisories">What an operator should know about the CA's own key and certificate.</param>
    /// <param name="Cryptoperiod">The facts behind the key advisories; null where they are not available.</param>
    /// <param name="ProtocolConfigs">The CA's protocol configurations, for the protocols this instance serves.</param>
    /// <param name="ServiceUrls">The CA's service address; null when none is set.</param>
    /// <param name="Children">The CAs it issued that the caller can see.</param>
    public sealed record AdminCaHierarchyNode(
        Guid Id,
        string Name,
        string? Label,
        Guid? SpaceId,
        string? SpaceName,
        bool SpaceEnabled,
        string Type,
        bool IsRoot,
        bool IsDefault,
        bool IsEnabled,
        bool Issuing,
        string? NotIssuing,
        Guid? ParentCaId,
        bool ParentHidden,
        Guid? OcspResponderCertificateId,
        AdminCaHierarchyOcspResponder? OcspResponder,
        Guid? CmpSigningCertificateId,
        Guid? CertificateId,
        AdminCaHierarchyCertificate? Certificate,
        string? KeyAlgorithm,
        IReadOnlyList<CaKeyAdvisory> KeyAdvisories,
        AdminCaHierarchyCryptoperiod? Cryptoperiod,
        IReadOnlyList<AdminCaHierarchyProtocolConfig> ProtocolConfigs,
        AdminCaHierarchyServiceUrls? ServiceUrls,
        IReadOnlyList<AdminCaHierarchyNode> Children);

    /// <summary>How a CA in the hierarchy answers OCSP.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Mode"><c>delegated</c>, <c>direct</c>, <c>none</c> or <c>off</c>.</param>
    /// <param name="Problem">The reason every OCSP request for the CA is refused; null when it is answered.</param>
    /// <param name="ResponderSerial">Serial of the responder certificate it points at; null when it has none.</param>
    /// <param name="ResponderSubject">Subject of that responder certificate; null when it has none.</param>
    /// <param name="ResponderNotAfter">End of validity of that responder certificate; null when it has none.</param>
    public sealed record AdminCaHierarchyOcspResponder(
        string Mode,
        string? Problem,
        string? ResponderSerial,
        string? ResponderSubject,
        DateTime? ResponderNotAfter);

    /// <summary>The current certificate of a CA in the hierarchy.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="SerialNumber"/>
    /// <param name="SubjectDN"/>
    /// <param name="Issuer"/>
    /// <param name="NotBefore"/>
    /// <param name="NotAfter"/>
    /// <param name="Thumbprints"/>
    /// <param name="IsCA"/>
    /// <param name="Revoked"/>
    /// <param name="RevocationReason"/>
    /// <param name="KeyUsagesJson">The key usages, as a JSON array in a string.</param>
    /// <param name="ExtendedKeyUsagesJson">The extended key usages, as a JSON array in a string.</param>
    /// <param name="Pem"/>
    /// <param name="CarriesDigitalSignature">Whether the key usage includes digitalSignature; null when the certificate cannot be read.</param>
    public sealed record AdminCaHierarchyCertificate(
        string SerialNumber,
        string SubjectDN,
        string Issuer,
        DateTime NotBefore,
        DateTime NotAfter,
        string? Thumbprints,
        bool IsCA,
        bool Revoked,
        string? RevocationReason,
        string KeyUsagesJson,
        string ExtendedKeyUsagesJson,
        string Pem,
        bool? CarriesDigitalSignature);

    /// <summary>The facts about a CA's key and certificate over time, behind its key advisories.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="IsRoot"/>
    /// <param name="KeyInUseSince">Since when the CA's current key has signed; null when unknown.</param>
    /// <param name="KeyInUseSinceSource">Where <c>keyInUseSince</c> comes from, in a sentence.</param>
    /// <param name="KeyInUseDays">Whole days the key has signed; null when unknown.</param>
    /// <param name="CertificateCount"/>
    /// <param name="CertificateNotBefore"/>
    /// <param name="CertificateNotAfter"/>
    /// <param name="DaysRemaining">Whole days left on the CA's certificate; null when unknown.</param>
    /// <param name="LatestIssuedNotAfter">The latest end of validity among the unexpired, unrevoked certificates the key issued.</param>
    /// <param name="LatestIssuedIsServiceCertificate">True when that latest certificate is one of the CA's own service certificates.</param>
    /// <param name="LongestProfileValidityDays">The longest validity, in days, an end-entity profile linked to the CA allows; null when none sets a maximum.</param>
    /// <param name="LongestProfileName"/>
    /// <param name="LongestProfileIsInfrastructure">True when the only profile with a maximum is one of the CA's own infrastructure profiles.</param>
    /// <param name="ParentName">The name of the CA above; null for a root and for a parent the caller cannot see.</param>
    /// <param name="ParentCertificateNotAfter">End of validity of the parent's certificate; null like <c>parentName</c>.</param>
    public sealed record AdminCaHierarchyCryptoperiod(
        bool IsRoot,
        DateTime? KeyInUseSince,
        string KeyInUseSinceSource,
        int? KeyInUseDays,
        int CertificateCount,
        DateTime? CertificateNotBefore,
        DateTime? CertificateNotAfter,
        int? DaysRemaining,
        DateTime? LatestIssuedNotAfter,
        bool LatestIssuedIsServiceCertificate,
        int? LongestProfileValidityDays,
        string? LongestProfileName,
        bool LongestProfileIsInfrastructure,
        string? ParentName,
        DateTime? ParentCertificateNotAfter);

    /// <summary>One protocol configuration of a CA in the hierarchy.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Protocol"/>
    /// <param name="Enabled"/>
    /// <param name="SigningProfileId"/>
    /// <param name="SigningProfileName"/>
    /// <param name="CertProfileId"/>
    /// <param name="CertProfileName"/>
    /// <param name="CertProfileInfrastructure">True when its certificate profile is kept for the system's own certificates.</param>
    /// <param name="RequestProfileId">The request profile that holds its requests; null for none.</param>
    /// <param name="CertProfileNotAllowed">The sentence (code <c>MCA-CFG-022</c>) given when the request profile does not allow the certificate profile, so every enrollment is refused; null otherwise.</param>
    /// <param name="AllowedCertProfileNames">With <paramref name="CertProfileNotAllowed"/>: the profiles the request profile allows that the CA can use, default first; null otherwise.</param>
    /// <param name="RequestProfileName"/>
    /// <param name="ScepChallengeRequired"/>
    /// <param name="Advisories">A code and sentence for each reason the protocol cannot serve a request on this CA; empty when none.</param>
    public sealed record AdminCaHierarchyProtocolConfig(
        string Protocol,
        bool Enabled,
        Guid? SigningProfileId,
        string? SigningProfileName,
        Guid? CertProfileId,
        string? CertProfileName,
        bool CertProfileInfrastructure,
        Guid? RequestProfileId,
        string? CertProfileNotAllowed,
        IReadOnlyList<string>? AllowedCertProfileNames,
        string? RequestProfileName,
        bool ScepChallengeRequired,
        IReadOnlyList<ModularCA.Shared.Enrollment.ProtocolAdvisory> Advisories);

    /// <summary>The service address of a CA in the hierarchy.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    public sealed record AdminCaHierarchyServiceUrls(string? PublicBaseUrl);

    /// <summary>The answer to <c>PUT /api/v1/admin/authorities/{id}</c>: what changed, and what a disable or enable does beneath the CA.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message"/>
    /// <param name="Changes">The fields that changed.</param>
    /// <param name="ReissueRequired">Always false.</param>
    /// <param name="Advisories"/>
    /// <param name="CasBeneathStopIssuing">When the CA is disabled, how many CAs beneath it issued until then and stop now.</param>
    /// <param name="CasBeneathResumeIssuing">When the CA is enabled, how many CAs beneath it issue again.</param>
    /// <param name="MtlsSigningCasStopping">On a disable, the CAs groups name for mTLS, or that signed enrolled client certificates, that stop now.</param>
    /// <param name="MtlsGroupsAffected">On a disable, the groups that name one of them.</param>
    /// <param name="MtlsCredentialsAffected">On a disable, the unrevoked, unexpired client certificates they signed.</param>
    public sealed record AdminCaUpdateResult(
        string Message,
        IReadOnlyList<string> Changes,
        bool ReissueRequired,
        IReadOnlyList<string> Advisories,
        int CasBeneathStopIssuing,
        int CasBeneathResumeIssuing,
        int MtlsSigningCasStopping,
        int MtlsGroupsAffected,
        int MtlsCredentialsAffected);

    /// <summary>The key a new CA gets when its request names none.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="DefaultKeyFamily"><c>Classical</c> or <c>PostQuantum</c>.</param>
    /// <param name="KeyAlgorithm"/>
    /// <param name="KeySize">The key size; 0 for an algorithm that has none.</param>
    /// <param name="PqcOnly">True when the scope asked about is in PQC Only mode.</param>
    public sealed record AdminCaKeyDefaults(
        string DefaultKeyFamily,
        string KeyAlgorithm,
        int KeySize,
        bool PqcOnly);

    /// <summary>The answer to activating a CA's staged key.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaId"/>
    /// <param name="Generation">The key generation now active.</param>
    /// <param name="CertificateId">The CA's certificate over the new key.</param>
    /// <param name="ReplacedGeneration">The key generation it replaced, now revocation-only.</param>
    /// <param name="Incomplete">What of the after-steps did not finish, each with its reason.</param>
    /// <param name="Message"/>
    public sealed record AdminCaRekeyActivation(
        Guid CaId,
        int Generation,
        Guid? CertificateId,
        int ReplacedGeneration,
        IReadOnlyList<string> Incomplete,
        string Message);

    /// <summary>The answer to abandoning a CA's re-key.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaId"/>
    /// <param name="Generation">The abandoned key generation.</param>
    /// <param name="State">Its state.</param>
    /// <param name="RevokedSerialNumber">The serial of the certificate the parent signed for it, now revoked; null when there was none to revoke.</param>
    /// <param name="Message"/>
    public sealed record AdminCaRekeyAbort(
        Guid CaId,
        int Generation,
        string State,
        string? RevokedSerialNumber,
        string Message);

    /// <summary>The answer to completing a CA re-key that stopped part way.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaId"/>
    /// <param name="Changed">Whether anything was completed.</param>
    /// <param name="Incomplete">What still did not finish, each with its reason.</param>
    /// <param name="Message">What was found and done.</param>
    public sealed record AdminCaRekeyReconcile(
        Guid CaId,
        bool Changed,
        IReadOnlyList<string> Incomplete,
        string Message);

    /// <summary>One key a CA has had (a key generation).</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Generation"/>
    /// <param name="State"><c>Pending</c>, <c>Staged</c>, <c>Active</c>, <c>RevocationOnly</c>, <c>Retired</c> or <c>Abandoned</c>.</param>
    /// <param name="KeyId">SHA-256 of the public key.</param>
    /// <param name="KeyAlgorithm"/>
    /// <param name="HeadCertificateId"/>
    /// <param name="HeadSerialNumber"/>
    /// <param name="RekeyCeremonyId"/>
    /// <param name="StagedAt"/>
    /// <param name="ActivatedAt"/>
    /// <param name="SupersededAt"/>
    /// <param name="Actor"/>
    /// <param name="LinkInChains">Whether enrollment chains carry the root's <c>NewWithOld</c> link once the key is active.</param>
    /// <param name="RetireCeremonyId"/>
    /// <param name="RetiredAt"/>
    /// <param name="FinalCrlNumber"/>
    /// <param name="FinalCrlNextUpdate"/>
    /// <param name="IsRoot"/>
    /// <param name="IsSystemKey">For the system signing CA, the key the keystores are pinned to.</param>
    /// <param name="NextSystemKey">For the system signing CA, the key the keystores are moving to at the signer's next restart.</param>
    /// <param name="Links">The link certificates to or from this key.</param>
    public sealed record AdminCaKeyGenerationItem(
        int Generation,
        string State,
        string KeyId,
        string KeyAlgorithm,
        Guid HeadCertificateId,
        string? HeadSerialNumber,
        Guid? RekeyCeremonyId,
        DateTime? StagedAt,
        DateTime? ActivatedAt,
        DateTime? SupersededAt,
        string? Actor,
        bool LinkInChains,
        Guid? RetireCeremonyId,
        DateTime? RetiredAt,
        long? FinalCrlNumber,
        DateTime? FinalCrlNextUpdate,
        bool IsRoot,
        bool IsSystemKey,
        bool NextSystemKey,
        IReadOnlyList<AdminCaLinkCertificate> Links);

    /// <summary>A link certificate of a re-keyed root.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Kind"><c>NewWithOld</c> or <c>OldWithNew</c>.</param>
    /// <param name="CertificateId"/>
    /// <param name="SerialNumber"/>
    /// <param name="SubjectKeyId">The key id of the key it certifies.</param>
    /// <param name="SignerKeyId">The key id of the key that signed it.</param>
    /// <param name="NotBefore"/>
    /// <param name="NotAfter"/>
    /// <param name="Revoked"/>
    /// <param name="WithdrawnAt">When it was withdrawn; null while it is in service.</param>
    /// <param name="Expired"/>
    /// <param name="Pem"/>
    public sealed record AdminCaLinkCertificate(
        string Kind,
        Guid CertificateId,
        string SerialNumber,
        string SubjectKeyId,
        string? SignerKeyId,
        DateTime NotBefore,
        DateTime NotAfter,
        bool Revoked,
        DateTime? WithdrawnAt,
        bool Expired,
        string Pem);

    /// <summary>What retiring a CA's key generation would do, a dry run.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaId"/>
    /// <param name="Generation"/>
    /// <param name="State"/>
    /// <param name="KeyId"/>
    /// <param name="HeadCertificateId"/>
    /// <param name="HeadSerialNumber"/>
    /// <param name="StillValid">The certificates the key issued that the retirement revokes, each with its reason.</param>
    /// <param name="OwnCertificates">An intermediate's own certificates over the key, revoked once the key is retired; empty for a root.</param>
    /// <param name="Blocking">What stops the retirement now; empty when nothing does.</param>
    /// <param name="ValidBelow">How many unexpired certificates sit below the child CA certificates it revokes, all together.</param>
    /// <param name="FinalCrlNextUpdate">The nextUpdate the key's last CRL would carry; null when it lists nothing.</param>
    /// <param name="OcspResponderNotAfter">When the key's OCSP responder certificate ends; null when it has none.</param>
    /// <param name="RequiresCeremony">Whether the retirement opens a key ceremony.</param>
    public sealed record AdminCaKeyRetirementPlan(
        Guid CaId,
        int Generation,
        string State,
        string KeyId,
        Guid HeadCertificateId,
        string? HeadSerialNumber,
        IReadOnlyList<CaKeyRetirementCertificate> StillValid,
        IReadOnlyList<CaKeyRetirementCertificate> OwnCertificates,
        IReadOnlyList<string> Blocking,
        int ValidBelow,
        DateTime? FinalCrlNextUpdate,
        DateTime? OcspResponderNotAfter,
        bool RequiresCeremony);

    /// <summary>The answer to withdrawing a re-keyed root's link certificate.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaId"/>
    /// <param name="Link"/>
    /// <param name="Incomplete">What of the after-steps did not finish, each with its reason.</param>
    /// <param name="Message"/>
    public sealed record AdminCaLinkWithdrawal(
        Guid CaId,
        AdminCaLinkCertificate Link,
        IReadOnlyList<string> Incomplete,
        string Message);

    /// <summary>Whether enrollment chains carry a re-keyed root's link while a key generation is active.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    public sealed record AdminCaLinkInChains(Guid CaId, int Generation, bool LinkInChains);

    /// <summary>A root this root may be cross-certified by.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaId"/>
    /// <param name="Name"/>
    /// <param name="SpaceId"/>
    /// <param name="KeyAlgorithm"/>
    /// <param name="PostQuantum">Whether its key is post-quantum.</param>
    /// <param name="NotAfter">End of validity of its current certificate.</param>
    public sealed record AdminCaCrossCandidate(
        Guid CaId,
        string Name,
        Guid? SpaceId,
        string KeyAlgorithm,
        bool PostQuantum,
        DateTime NotAfter);

    /// <summary>A cross-certificate a root takes part in.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CertificateId"/>
    /// <param name="SerialNumber"/>
    /// <param name="Role"><c>Subject</c> when it is over this root's key, <c>Issuer</c> when this root's key signed it.</param>
    /// <param name="SubjectCaId"/>
    /// <param name="SubjectCaName">The certified root's name; null for a root the caller may not see.</param>
    /// <param name="IssuerCaId"/>
    /// <param name="IssuerCaName">The signing root's name; null for a root the caller may not see.</param>
    /// <param name="SubjectKeyId"/>
    /// <param name="SignerKeyId"/>
    /// <param name="NotBefore"/>
    /// <param name="NotAfter"/>
    /// <param name="Revoked"/>
    /// <param name="WithdrawnAt">When it was withdrawn; null while it is in service.</param>
    /// <param name="Expired"/>
    /// <param name="InChains">Whether the chains served under the certified root carry it.</param>
    /// <param name="CeremonyId"/>
    /// <param name="Pem"/>
    public sealed record AdminCaCrossCertificateItem(
        Guid CertificateId,
        string SerialNumber,
        string Role,
        Guid SubjectCaId,
        string? SubjectCaName,
        Guid IssuerCaId,
        string? IssuerCaName,
        string SubjectKeyId,
        string? SignerKeyId,
        DateTime NotBefore,
        DateTime NotAfter,
        bool Revoked,
        DateTime? WithdrawnAt,
        bool Expired,
        bool InChains,
        Guid? CeremonyId,
        string Pem);

    /// <summary>The answer to withdrawing a cross-certificate.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaId"/>
    /// <param name="CrossCertificate"/>
    /// <param name="Incomplete">What of the after-steps did not finish, each with its reason.</param>
    /// <param name="Message"/>
    public sealed record AdminCaCrossWithdrawal(
        Guid CaId,
        AdminCaCrossCertificateItem CrossCertificate,
        IReadOnlyList<string> Incomplete,
        string Message);

    /// <summary>Whether a cross-certificate is served in the chains of the root it certifies.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    public sealed record AdminCaCrossInChains(Guid CaId, Guid CertificateId, bool InChains);

    /// <summary>A CA under a re-keyed CA whose current certificate the parent's active key did not sign.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaId"/>
    /// <param name="Name"/>
    /// <param name="Label"/>
    /// <param name="SerialNumber">Serial of its current certificate.</param>
    /// <param name="NotAfter">End of validity of its current certificate.</param>
    public sealed record AdminCaChildToRecertify(
        Guid CaId,
        string Name,
        string? Label,
        string SerialNumber,
        DateTime NotAfter);

    /// <summary>One certificate a CA has had, current or earlier.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CertificateId"/>
    /// <param name="SerialNumber"/>
    /// <param name="SubjectDN"/>
    /// <param name="Issuer"/>
    /// <param name="NotBefore"/>
    /// <param name="NotAfter"/>
    /// <param name="Sha256">SHA-256 thumbprint of the certificate; null when it cannot be read.</param>
    /// <param name="KeyId">SHA-256 of the public key; null when it is not recorded and cannot be read.</param>
    /// <param name="IsCurrent"/>
    /// <param name="Origin"><c>Initial</c> or <c>Renewal</c>, how it became the CA's.</param>
    /// <param name="ActivatedAt">When it became the CA's certificate.</param>
    /// <param name="SupersededAt">When a later certificate replaced it; null when it is current or not recorded.</param>
    /// <param name="CeremonyId">The ceremony under which it was issued, when recorded.</param>
    /// <param name="Actor">Who issued it, when recorded.</param>
    /// <param name="Revoked"/>
    /// <param name="Expired"/>
    /// <param name="Pem"/>
    public sealed record AdminCaCertificateHistoryItem(
        Guid CertificateId,
        string SerialNumber,
        string SubjectDN,
        string Issuer,
        DateTime NotBefore,
        DateTime NotAfter,
        string? Sha256,
        string? KeyId,
        bool IsCurrent,
        string Origin,
        DateTime ActivatedAt,
        DateTime? SupersededAt,
        Guid? CeremonyId,
        string? Actor,
        bool Revoked,
        bool Expired,
        string Pem);

    /// <summary>The answer to reissuing a CA's own service certificates.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message"/>
    /// <param name="CaLabel"/>
    /// <param name="NewOcspResponderSerial">The new OCSP responder certificate's serial; null when it was not reissued.</param>
    /// <param name="NewTsaSerial">The new timestamp signer certificate's serial; null when it was not reissued.</param>
    /// <param name="NewCmpSignerSerial">The new CMP signer certificate's serial; null when it was not reissued.</param>
    /// <param name="SupersededRevoked">The serials of the replaced certificates that were revoked.</param>
    public sealed record AdminCaInfrastructureReissue(
        string Message,
        string CaLabel,
        string? NewOcspResponderSerial,
        string? NewTsaSerial,
        string? NewCmpSignerSerial,
        IReadOnlyList<string> SupersededRevoked);

    /// <summary>The certificate profile each of a CA's own certificates is issued under, and the profiles it may choose.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Roles">The OCSP responder, timestamp signer and CMP signer.</param>
    /// <param name="Candidates">The end-entity profiles the CA may issue under.</param>
    /// <param name="SubjectKey">The key these certificates get, which follows the CA's; null when the CA certificate cannot be read.</param>
    /// <param name="LifetimeYears">The years these certificates are valid for, unless the profile or the CA ends sooner.</param>
    /// <param name="CaNotAfter">End of validity of the CA's certificate.</param>
    public sealed record AdminCaInfrastructureProfiles(
        IReadOnlyList<AdminCaInfrastructureRole> Roles,
        IReadOnlyList<AdminCaInfrastructureCandidate> Candidates,
        string? SubjectKey,
        int LifetimeYears,
        DateTime? CaNotAfter);

    /// <summary>One of a CA's own certificates and the profile it is issued under.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Key"><c>ocspResponder</c>, <c>tsa</c> or <c>cmpSigner</c>.</param>
    /// <param name="Name">What the certificate is called.</param>
    /// <param name="DefaultProfileName"/>
    /// <param name="DefaultProfileId"/>
    /// <param name="ChosenProfileId">The profile the CA names; null for the seeded default.</param>
    /// <param name="ProfileId">The profile in effect; null when the default does not exist yet.</param>
    /// <param name="ProfileName"/>
    /// <param name="Problem">Why the profile in effect cannot do the job; null when it can.</param>
    /// <param name="Certificate">The certificate the CA points at for this role; null when it has none.</param>
    public sealed record AdminCaInfrastructureRole(
        string Key,
        string Name,
        string DefaultProfileName,
        Guid? DefaultProfileId,
        Guid? ChosenProfileId,
        Guid? ProfileId,
        string? ProfileName,
        string? Problem,
        AdminCaInfrastructureRoleCertificate? Certificate);

    /// <summary>The certificate a CA points at for one of its own roles.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    public sealed record AdminCaInfrastructureRoleCertificate(
        string SerialNumber,
        DateTime NotAfter,
        bool Revoked,
        string? RevocationReason);

    /// <summary>An end-entity profile a CA may issue its own certificates under.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Id"/>
    /// <param name="Name"/>
    /// <param name="Suits">The roles it suits: <c>ocspResponder</c>, <c>tsa</c>, <c>cmpSigner</c>.</param>
    /// <param name="KeyUsages">The key usages it gives a certificate, inheritance resolved.</param>
    /// <param name="ExtendedKeyUsages">The extended key usages it gives a certificate, each with its value and name.</param>
    /// <param name="ValidityPeriodMin"/>
    /// <param name="ValidityPeriodMax"/>
    public sealed record AdminCaInfrastructureCandidate(
        Guid Id,
        string Name,
        IReadOnlyList<string> Suits,
        IReadOnlyList<string> KeyUsages,
        IReadOnlyList<ModularCA.Shared.Models.Issuance.NamedUsage> ExtendedKeyUsages,
        string? ValidityPeriodMin,
        string? ValidityPeriodMax);

    /// <summary>The answer to naming the profiles a CA's own certificates are issued under.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message"/>
    /// <param name="Changed">How many roles changed.</param>
    public sealed record AdminCaInfrastructureProfilesSaved(string Message, int Changed);

}
