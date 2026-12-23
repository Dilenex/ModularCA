using ModularCA.Core;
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
        /// Lists the CA certificates the caller can see, sorted by subject, one page at a time.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A caller who requests certificates instance-wide sees every CA certificate; any other
        /// caller sees those of the CAs inside their spaces. The instance's own signing
        /// certificate is never listed, and neither is a self-signed CA certificate that no CA holds.
        /// </para>
        /// <para>
        /// Answers <c>{ total, page, pageSize, totalPages, items }</c>. Each item carries
        /// <c>selfSigned</c>: true when the certificate names itself as its issuer and its
        /// signature verifies under its own key, which is how the Trusted CAs page tells a root to
        /// install from an intermediate, a link or a cross-certificate.
        /// </para>
        /// </remarks>
        /// <param name="page">Page number, from 1. Defaults to 1.</param>
        /// <param name="pageSize">Certificates per page, 1 to 100. Defaults to 25.</param>
        /// <returns>A page of CA certificates.</returns>
        [HttpGet]
        [ProducesResponseType(typeof(UserCaCertificatePage), 200)]
        public async Task<IActionResult> GetValidCaCertificates(
            [FromQuery] int page = 1,
            [FromQuery] int pageSize = 25)
        {
            var window = ListPage.Of(page, pageSize);
            page = window.Page;
            pageSize = window.PageSize;

            var certs = await _certService.GetAllCertificatesAsync();

            // Filter to CA certs only, and exclude those with "System Signing CA" in SubjectDN
            var caCerts = certs
                .Where(c => c.IsCA && !(c.SubjectDN?.Contains("System Signing CA") ?? false))
                .ToList();

            // A self-signed CA certificate no CA holds is what a failed CA creation left behind
            // before 0.5.0: it is not a trust anchor of this instance and is not offered as one.
            var held = (await _db.CertificateAuthorities.AsNoTracking().Where(ca => ca.CertificateId != null)
                    .Select(ca => ca.CertificateId!.Value).ToListAsync())
                .Concat(await _db.CaKeyGenerations.AsNoTracking().Select(g => g.HeadCertificateId).ToListAsync())
                .ToHashSet();
            // Issued to its own name is not enough: a re-keyed root's link certificate is too, and stays.
            var unheld = caCerts
                .Where(c => !held.Contains(c.CertificateId) && string.Equals(c.SubjectDN, c.Issuer, StringComparison.Ordinal))
                .ToList();
            await MarkSelfSignedAsync(unheld);
            var leftBehind = unheld.Where(c => c.SelfSigned == true).Select(c => c.CertificateId).ToHashSet();
            caCerts = caCerts.Where(c => !leftBehind.Contains(c.CertificateId)).ToList();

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
            var pagedItems = window.Apply(ordered).ToList();
            await MarkSelfSignedAsync(pagedItems);

            return Ok(new
            {
                total,
                page,
                pageSize,
                totalPages = window.TotalPages(total),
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
        /// Returns true when the caller's space fence admits the CA's space; an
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
        /// certificate, it is not the System Signing CA, and the caller's space fence admits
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
        /// Returns the details of a CA certificate the caller can see.
        /// </summary>
        /// <remarks>
        /// Serves CA certificates only, the ones the list of CA certificates shows. 404 for an
        /// unknown serial, a certificate that is not a CA certificate, the instance's own signing
        /// certificate, and, for a caller who does not request certificates instance-wide, the
        /// certificate of a CA outside their spaces. A CA's earlier certificate, from before a
        /// renewal, counts as that CA's.
        /// </remarks>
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
        /// Downloads a CA certificate the caller can see, as PEM or DER.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The <c>Accept</c> header chooses the form: PEM (<c>application/x-pem-file</c>) when it
        /// names PEM, such as <c>application/x-pem-file</c> or
        /// <c>application/pem-certificate-chain</c>; DER (<c>application/x-x509-ca-cert</c>, a
        /// <c>.cer</c> file) for <c>application/pkix-cert</c>, <c>application/x-x509-ca-cert</c>
        /// or <c>application/octet-stream</c>. Any other <c>Accept</c>, or none, gets 404.
        /// </para>
        /// <para>
        /// Serves the same certificates as the CA certificate details: 404 for a certificate that
        /// is not a CA certificate, the instance's own signing certificate, and a CA outside the
        /// caller's spaces.
        /// </para>
        /// </remarks>
        /// <param name="serial">Serial number of the certificate.</param>
        [HttpGet("{serial}/file")]
        [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file", "application/x-x509-ca-cert")]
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
        /// Downloads a CA certificate the caller can see together with the CAs above it, as one PEM file.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The file (<c>&lt;common name&gt;-chain.pem</c>) starts with the CA's certificate and
        /// follows it with its parent CAs' certificates, nearest first. The root is left out unless
        /// it is the direct parent.
        /// </para>
        /// <para>
        /// Each parent must be inside the caller's spaces too: the chain stops at the first parent
        /// that is not, so the caller gets the part they can see. 404 for an unknown serial, a
        /// certificate that is not a CA certificate, the instance's own signing certificate, and a
        /// CA outside the caller's spaces.
        /// </para>
        /// </remarks>
        [HttpGet("{serial}/chain")]
        [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file")]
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
        /// Redirects to the public CRL of the CA with this certificate serial.
        /// </summary>
        /// <remarks>
        /// Answers 302 to <c>/crl/{serial}</c>, which serves the CA's latest full CRL in DER
        /// without sign-in. The serial is not checked here; the public address answers for it.
        /// </remarks>
        [HttpGet("{serial}/crl")]
        public IActionResult GetCaCrl(string serial)
        {
            return Redirect($"/crl/{serial}");
        }
    }

    /// <summary>A page of the CA certificates the caller can see, from <c>GET /api/v1/user/authorities</c>.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Total">How many CA certificates the caller can see in all.</param>
    /// <param name="Page">The page returned, from 1.</param>
    /// <param name="PageSize">Certificates per page.</param>
    /// <param name="TotalPages">How many pages there are.</param>
    /// <param name="Items">The certificates on this page, sorted by subject; each carries <c>selfSigned</c>.</param>
    public sealed record UserCaCertificatePage(
        int Total,
        int Page,
        int PageSize,
        int TotalPages,
        IReadOnlyList<CertificateInfoModel> Items);

}
