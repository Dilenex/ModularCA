using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Authorization;
using ModularCA.Database;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.User
{
    /// <summary>
    /// User endpoints for viewing available Certificate Authorities and their certificates.
    /// </summary>
    [ApiController]
    [Route("api/v1/user/authorities")]
    [Authorize(Policy = "CaUser")]
    [NodeRole(ProcessRole.Control)]
    public class UserCaController(ICertificateStore certService, ModularCADbContext db) : ControllerBase
    {
        private readonly ICertificateStore _certService = certService;
        private readonly ModularCADbContext _db = db;

        /// <summary>
        /// Lists valid CA certificates visible to the user, filtered by space scope, with pagination.
        /// Each item carries <see cref="CertificateInfoModel.SelfSigned"/>, which the Trusted CAs
        /// page uses to tell a root to install from an intermediate, a link or a cross-certificate.
        /// </summary>
        /// <param name="page">Page number (1-based). Defaults to 1.</param>
        /// <param name="pageSize">Number of items per page. Defaults to 25, clamped to 1-100.</param>
        /// <returns>A paginated result containing CA certificates and total count metadata.</returns>
        [HttpGet]
        public async Task<IActionResult> GetValidCaCertificates(
            [FromQuery] int page = 1,
            [FromQuery] int pageSize = 25)
        {
            // Clamp pagination parameters
            if (page < 1) page = 1;
            if (pageSize < 1) pageSize = 1;
            if (pageSize > 100) pageSize = 100;

            var certs = await _certService.GetAllCertificatesAsync();

            // Filter to CA certs only, and exclude those with "System Signing CA" in SubjectDN
            var caCerts = certs
                .Where(c => c.IsCA && !(c.SubjectDN?.Contains("System Signing CA") ?? false))
                .ToList();

            var fence = SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRequest);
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

            // Order before paging, for the same reason as UserCertificateController: the
            // underlying store query is unordered, so page boundaries were not stable and rows
            // could repeat or disappear between pages. Alphabetical by subject is the useful
            // order for a trust list; the serial, then the id (serials repeat across CAs), make the sequence total.
            var ordered = caCerts
                .OrderBy(c => c.SubjectDN, StringComparer.OrdinalIgnoreCase)
                .ThenBy(c => c.SerialNumber, StringComparer.Ordinal)
                .ThenBy(c => c.CertificateId)
                .ToList();

            // Apply pagination after filtering
            var total = ordered.Count;
            var pagedItems = ordered
                .Skip((page - 1) * pageSize)
                .Take(pageSize)
                .ToList();
            await MarkSelfSignedAsync(pagedItems);

            return Ok(new
            {
                total,
                page,
                pageSize,
                totalPages = (int)Math.Ceiling((double)total / pageSize),
                items = pagedItems
            });
        }

        /// <summary>
        /// Sets <see cref="CertificateInfoModel.SelfSigned"/> on each of <paramref name="items"/>
        /// from its stored certificate; false when the certificate cannot be read.
        /// </summary>
        private async Task MarkSelfSignedAsync(List<CertificateInfoModel> items)
        {
            var ids = items.Select(c => c.CertificateId).ToList();
            var stored = await _db.Certificates.AsNoTracking()
                .Where(c => ids.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.Pem, c.RawCertificate })
                .ToDictionaryAsync(c => c.CertificateId);
            foreach (var item in items)
            {
                item.SelfSigned = false;
                if (!stored.TryGetValue(item.CertificateId, out var row))
                    continue;
                try
                {
                    var parsed = row.RawCertificate is { Length: > 0 }
                        ? new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(row.RawCertificate)
                        : CertificateUtil.ParseFromPem(row.Pem);
                    item.SelfSigned = CertificateUtil.IsSelfSigned(parsed);
                }
                catch
                {
                    // An unreadable certificate is not offered as a root.
                }
            }
        }

        /// <summary>
        /// Returns true when the caller's <see cref="SpaceFence"/> admits the CA's space; an
        /// instance-wide caller always passes. Otherwise false when the certificate is not bound to
        /// any CA row — legacy/standalone trust anchors are not exposed through this API surface.
        /// </summary>
        private async Task<bool> CallerCanSeeCaCertAsync(Guid certificateId)
        {
            var fence = SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRequest);
            if (fence.InstanceWide)
                return true;
            // The CA whose certificate it is, current or an earlier one a renewal superseded.
            var owner = ModularCA.Core.Helpers.IssuerChainResolver.OwnerOf(_db, certificateId);
            return owner != null && fence.Allows(owner.SpaceId);
        }

        /// <summary>
        /// Whether <paramref name="cert"/> is a certificate this controller serves: it is a CA
        /// certificate, it is not the System Signing CA, and the caller's <see cref="SpaceFence"/> admits
        /// its CA (<see cref="CallerCanSeeCaCertAsync"/>). Every miss gets the same 404, so the route is
        /// no existence oracle for leaf certificates or for other spaces' CAs.
        /// </summary>
        /// <param name="cert">The certificate the serial resolved to.</param>
        private async Task<bool> IsVisibleCaCertificateAsync(CertificateInfoModel cert)
        {
            if (!cert.IsCA)
                return false;
            if (cert.SubjectDN?.Contains("System Signing CA") ?? false)
                return false;
            return await CallerCanSeeCaCertAsync(cert.CertificateId);
        }

        /// <summary>
        /// Details of a CA certificate by serial. Requires the <c>CaUser</c> policy. 404 for an unknown
        /// serial, for a certificate that is not a CA certificate, for the System Signing CA, and, for a
        /// caller who is not instance-wide, for anything but the certificate of a CA inside their
        /// <see cref="SpaceFence"/> (<see cref="IsVisibleCaCertificateAsync"/>). An instance-wide caller
        /// gets the details of any CA certificate, as <see cref="GetValidCaCertificates"/> lists them.
        /// </summary>
        /// <param name="serial">Serial number of the certificate.</param>
        [HttpGet("{serial}")]
        public async Task<ActionResult<CertificateInfoModel>> GetCertificateInfo(string serial)
        {
            var cert = await _certService.GetCertificateInfoAsync(serial);
            if (cert == null || !await IsVisibleCaCertificateAsync(cert))
                return NotFound();

            return Ok(cert);
        }

        /// <summary>
        /// Downloads a CA certificate, as PEM when <c>Accept</c> names PEM or as DER for
        /// <c>application/pkix-cert</c>, <c>application/x-x509-ca-cert</c> or <c>application/octet-stream</c>
        /// (404 for any other <c>Accept</c>). Serves the certificates <see cref="GetCertificateInfo"/>
        /// does (<see cref="IsVisibleCaCertificateAsync"/>): 404 for a certificate that is not a CA
        /// certificate, for the System Signing CA, and for a CA outside the caller's <see cref="SpaceFence"/>.
        /// Requires the <c>CaUser</c> policy.
        /// </summary>
        /// <param name="serial">Serial number of the certificate.</param>
        [HttpGet("{serial}/file")]
        public async Task<IActionResult> GetCertificate(string serial)
        {
            var raw = await _certService.GetCertificateInfoAsync(serial);
            if (raw == null || !await IsVisibleCaCertificateAsync(raw))
                return NotFound();

            var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
            if (accept.Contains("application/x-pem-file") || accept.Contains("application/pem-certificate-chain") || accept.Contains("pem"))
            {
                var certName = CertificateUtil.ParseCnFromPem(raw.Pem);
                var fileName = $"{certName}.pem";
                var pemBytes = System.Text.Encoding.UTF8.GetBytes(raw.Pem);
                return File(pemBytes, "application/x-pem-file", fileName);
            }
            else if (accept.Contains("application/x-x509-ca-cert") || accept.Contains("application/pkix-cert") || accept.Contains("der") || accept.Contains("application/octet-stream"))
            {
                var cert = CertificateUtil.ParseFromPem(raw.Pem);
                var cetName = CertificateUtil.ParseCnFromPem(raw.Pem);
                var fileName = $"{cetName}.cer";
                return File(cert.GetEncoded(), "application/x-x509-ca-cert", fileName);
            }
            return NotFound();
        }

        /// <summary>
        /// Downloads the PEM trust chain for a CA certificate, including the specified CA and all
        /// intermediate issuers. The self-signed root CA is excluded per RFC 8446 best practice.
        /// Every hop in the chain is space-checked so a low-privilege user
        /// cannot walk up the hierarchy into another space's CA. The walk stops at the first
        /// cross-space parent so the caller still receives the in-scope portion of the chain.
        /// </summary>
        [HttpGet("{serial}/chain")]
        public async Task<IActionResult> GetCaChain(string serial)
        {
            var caCert = await _certService.GetCertificateInfoAsync(serial);
            if (caCert == null || !caCert.IsCA)
                return NotFound();

            // Hide System Signing CA
            if (caCert.SubjectDN?.Contains("System Signing CA") ?? false)
                return NotFound();

            // Start-of-chain space fence.
            if (!await CallerCanSeeCaCertAsync(caCert.CertificateId))
                return NotFound();

            var chainFence = SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRequest);

            var chainPems = new List<string> { caCert.Pem.Trim() };

            // Materialise every CA (and its public certificate) in a single
            // query then walk the ParentCaId chain in memory. Previously this loop issued one
            // DB round-trip per hop up the hierarchy. O(N) hops now cost a single query.
            var allCas = await _db.CertificateAuthorities
                .AsNoTracking()
                .Include(ca => ca.Certificate)
                .ToDictionaryAsync(ca => ca.Id);

            var currentCa = allCas.Values.FirstOrDefault(ca => ca.CertificateId == caCert.CertificateId);

            if (currentCa != null)
            {
                var visited = new HashSet<Guid> { currentCa.Id };
                var parentCaId = currentCa.ParentCaId;
                var directParentIsRoot = false;

                if (parentCaId != null && allCas.TryGetValue(parentCaId.Value, out var directParent))
                    directParentIsRoot = directParent.ParentCaId == null;

                while (parentCaId != null)
                {
                    if (!visited.Add(parentCaId.Value))
                        break;

                    if (!allCas.TryGetValue(parentCaId.Value, out var parentCa) || parentCa.Certificate == null)
                        break;

                    // Skip root when intermediates exist; include when it's the direct parent
                    if (parentCa.ParentCaId == null && !directParentIsRoot)
                        break;

                    // Space check every hop — stop the walk at the first
                    // cross-space parent instead of adding that parent's PEM to the bundle.
                    if (!chainFence.Allows(parentCa.SpaceId))
                        break;

                    chainPems.Add(parentCa.Certificate.Pem.Trim());

                    if (parentCa.ParentCaId == null)
                        break;

                    parentCaId = parentCa.ParentCaId;
                }
            }

            var bundle = string.Join("\n", chainPems) + "\n";
            var certName = CertificateUtil.ParseCnFromPem(caCert.Pem);
            var fileName = $"{certName}-chain.pem";

            return File(Encoding.UTF8.GetBytes(bundle), "application/x-pem-file", fileName);
        }

        /// <summary>
        /// Redirects to the public CRL distribution point for the specified CA certificate.
        /// </summary>
        [HttpGet("{serial}/crl")]
        public IActionResult GetCaCrl(string serial)
        {
            return Redirect($"/crl/{serial}");
        }
    }

}
