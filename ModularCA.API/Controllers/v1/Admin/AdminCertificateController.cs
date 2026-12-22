using ModularCA.Core;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Shared.Models.Config;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Serilog;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using System.Text.Json;
using ModularCA.Core.Helpers;
using ModularCA.API.Startup;
using ModularCA.Shared.Signing;

namespace ModularCA.API.Controllers.v1.Admin;
/// <summary>
/// Admin endpoints for managing certificates including listing, export, and download.
/// </summary>
[ApiController]
[Route("api/v1/admin/certificates")]
[Authorize(Policy = "CaAuditor")]
[NodeRole(ProcessRole.Control)]
public class AdminCertificateController(
    ICertificateStore certStore,
    ICurrentUserService currentUser,
    ICertificateAccessEvaluator certificateAccessEvaluator,
    ModularCADbContext dbContext,
    IDistributedCache cache,
    ISecurityAlertService alertService,
    ICertHealthScoreService healthScoreService,
    IAuditService auditService,
    ICaGroupAuthorizationService groupAuth
) : ControllerBase
{
    private readonly ICertificateStore _certStore = certStore;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly ICertificateAccessEvaluator _certificateAccessEvaluator = certificateAccessEvaluator;
    private readonly ModularCADbContext _dbContext = dbContext;
    private readonly IDistributedCache _cache = cache;
    private readonly ISecurityAlertService _alertService = alertService;
    private readonly ICertHealthScoreService _healthScoreService = healthScoreService;
    private readonly IAuditService _audit = auditService;
    private readonly ICaGroupAuthorizationService _groupAuth = groupAuth;

    /// <summary>
    /// Lists the end-entity certificates the caller may view, filtered and sorted on the server, one page at a time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A caller who views certificates instance-wide sees every end-entity certificate; any other
    /// caller sees those issued by a CA they view certificates of, those they requested, and
    /// those a certificate access entry names them on. CA certificates are never listed. With no
    /// <c>status</c> the list holds every status.
    /// </para>
    /// <para>
    /// Answers <c>{ total, totalPages, page, pageSize, items }</c>. Each item carries the
    /// certificate's subject, issuer, serial, validity, revocation, key and signature algorithm,
    /// and the certificate profile it was issued under (<c>certProfileName</c>, null for an
    /// adopted certificate or a profile that no longer exists); <c>replaced</c>, with
    /// <c>replacedBySerial</c> when the caller may view the successor; the retirement and
    /// dismissed-warning fields; <c>expiryWarningAt</c> and <c>expiryAlertAt</c>, when its expiry
    /// warning and alert start; and <c>caServiceUse</c> when a CA names it as its OCSP responder,
    /// timestamp signer or CMP signer (null otherwise), so the console can warn before such a
    /// certificate is revoked; and <c>renewalFlag</c> when a revocation flagged it for review, of a
    /// certificate it was renewed from or of one over its key revoked as compromised (type,
    /// severity, a description that names no certificate, and when; the revoked certificate, its
    /// reason and date only when the caller may view it; null otherwise); and <c>caId</c>, the CA
    /// that issued it (null when it resolves to none), on which <c>cert.revoke</c> is what its
    /// revoke, hold, reissue, retire and other actions ask.
    /// </para>
    /// <para>
    /// <c>search</c>, <c>subject</c>, <c>issuer</c> and <c>san</c> take up to 1024 characters, as
    /// long as a subject DN may be; every other text parameter up to 255. Longer text is 400.
    /// The <c>tenantId</c> query parameter is refused with 400; use <c>spaceId</c>.
    /// </para>
    /// </remarks>
    /// <param name="search">Free text, matched against the subject, serial, subject alternative names and issuer. A serial matches however it is written: with a leading zero, in lower case or with separators.</param>
    /// <param name="subject">Part of the subject DN.</param>
    /// <param name="serial">Part of the serial number, written in any of the forms <c>search</c> accepts.</param>
    /// <param name="issuer">Part of the issuer DN.</param>
    /// <param name="caId">Only certificates issued by this CA, under any of its certificates, current or earlier.</param>
    /// <param name="spaceId">Only certificates issued by the CAs of this space.</param>
    /// <param name="sort">Order: <c>notBefore</c> (the default, newest first), <c>notAfter</c>, <c>subject</c>, <c>serial</c> or <c>issuer</c>, with a leading <c>-</c> for descending.</param>
    /// <param name="status"><c>active</c> (not revoked and not expired), <c>revoked</c>, <c>expired</c> (expired and not revoked),
    /// <c>expiring</c> (in its expiry warning: not revoked, not expired, past its <c>expiryWarningAt</c>) or <c>alert</c> (likewise past its
    /// <c>expiryAlertAt</c>). <c>expiring</c> returns the certificates the lifecycle summary counts as in their expiry warning, and with
    /// <c>replaced=no</c> those it counts as in their warning and not replaced; <c>alert</c> likewise.</param>
    /// <param name="replaced"><c>yes</c> or <c>no</c>: certificates that have, or have not, been replaced by a newer one;
    /// <c>no</c> also leaves out retired certificates and those whose expiry warning was dismissed, as the lifecycle summary does.
    /// Either value matches only certificates still valid or expired within the last 90 days.</param>
    /// <param name="keyAlgorithm">The key algorithm read from each certificate, ignoring case: an exact name (<c>RSA</c>, <c>ECDSA</c>, <c>Ed25519</c>, <c>ML-DSA-65</c>,
    /// <c>MLDSA65-ECDSA-P384-SHA512</c>) or a family (<c>ML-DSA</c>, <c>SLH-DSA</c>, <c>Composite ML-DSA</c>). <c>Composite ML-DSA</c> finds every composite key and
    /// <c>ML-DSA</c> finds none of them, since a composite name starts with its ML-DSA level written without hyphens.</param>
    /// <param name="san">Part of the subject alternative names.</param>
    /// <param name="notAfterFrom">Earliest expiry (notAfter) to include.</param>
    /// <param name="notAfterTo">Latest expiry (notAfter) to include.</param>
    /// <param name="issuedFrom">Earliest issue date (notBefore) to include.</param>
    /// <param name="issuedTo">Latest issue date (notBefore) to include.</param>
    /// <param name="page">Page number, from 1. Defaults to 1.</param>
    /// <param name="pageSize">Certificates per page, 1 to 100. Defaults to 25.</param>
    /// <param name="restored"><c>yes</c> or <c>no</c>: certificates the instance did, or did not, write back from the signer's journal after the database had lost them. Such a certificate carries <c>journalRestoredAt</c> and <c>journalRestoredSeq</c>.</param>
    /// <returns>A page of matching certificates.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(ModularCA.API.Controllers.v1.User.UserCertificatePage), 200)]
    [ProducesResponseType(401)]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> ListCertificates(
        [FromQuery, SearchLength(CertificateEntity.SubjectDnMaxLength)] string? search,
        [FromQuery, SearchLength(CertificateEntity.SubjectDnMaxLength)] string? subject,
        [FromQuery] string? serial,
        [FromQuery, SearchLength(CertificateEntity.SubjectDnMaxLength)] string? issuer,
        [FromQuery] Guid? caId,
        [FromQuery] Guid? spaceId,
        [FromQuery] string? sort,
        [FromQuery] string? status,
        [FromQuery] string? keyAlgorithm,
        [FromQuery, SearchLength(CertificateEntity.SubjectDnMaxLength)] string? san,
        [FromQuery] DateTime? notAfterFrom,
        [FromQuery] DateTime? notAfterTo,
        [FromQuery] DateTime? issuedFrom,
        [FromQuery] DateTime? issuedTo,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        [FromQuery] string? replaced = null,
        [FromQuery] string? restored = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var window = ListPage.Of(page, pageSize);
        page = window.Page;
        pageSize = window.PageSize;

        // Push the access-control filter into the database query so
        // pagination returns exactly pageSize results (previous code applied Skip/Take first
        // and then filtered in memory, producing short or empty pages and a mismatched
        // `total`). We materialise the user's allowed CAs and explicit ACL grants once, then
        // apply them as Where predicates on the IQueryable.
        var userId = _currentUser.User.Id;

        // Build the access-controlled base query (excludes CA certs, applies per-CA / ACL
        // visibility). Shared with the expiry-histogram endpoint so the security filter is
        // single-sourced.
        var query = await BuildAccessibleCertificatesQueryAsync(userId);

        // Free-text search — OR match across the fields people actually search by.
        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            // A serial is found however it was written: with a leading zero, in lower case or with separators.
            var asSerial = ModularCA.Shared.Utils.CertificateUtil.SerialSearchTerm(s) ?? s;
            query = query.Where(c =>
                c.SubjectDN.Contains(s)
                || c.SerialNumber.Contains(asSerial)
                || c.SubjectAlternativeNamesJson.Contains(s)
                || c.Issuer.Contains(s));
        }

        query = await ApplyScopeFiltersAsync(query, caId, spaceId);

        // Subject filter
        if (!string.IsNullOrWhiteSpace(subject))
            query = query.Where(c => c.SubjectDN.Contains(subject));

        // Serial number filter
        if (!string.IsNullOrWhiteSpace(serial))
        {
            var asSerial = ModularCA.Shared.Utils.CertificateUtil.SerialSearchTerm(serial) ?? serial;
            query = query.Where(c => c.SerialNumber.Contains(asSerial));
        }

        // Issuer filter
        if (!string.IsNullOrWhiteSpace(issuer))
            query = query.Where(c => c.Issuer.Contains(issuer));

        // Status filter
        if (!string.IsNullOrWhiteSpace(status))
        {
            var now = DateTime.UtcNow;
            switch (status.ToLowerInvariant())
            {
                case "active":
                    query = query.Where(c => !c.Revoked && c.NotAfter >= now);
                    break;
                case "revoked":
                    query = query.Where(c => c.Revoked);
                    break;
                case "expired":
                    query = query.Where(c => !c.Revoked && c.NotAfter < now);
                    break;
                case "expiring":
                    query = query.Where(CertificateExpiry.InWarning(now));
                    break;
                case "alert":
                    query = query.Where(CertificateExpiry.InAlert(now));
                    break;
            }
        }

        // Key-algorithm filter is applied in memory below (the algorithm is derived from the
        // raw certificate, not a queryable column).

        // Subject alternative name filter
        if (!string.IsNullOrWhiteSpace(san))
            query = query.Where(c => c.SubjectAlternativeNamesJson.Contains(san));

        // Date range filters on NotAfter (expiry)
        if (notAfterFrom.HasValue)
            query = query.Where(c => c.NotAfter >= notAfterFrom.Value);
        if (notAfterTo.HasValue)
            query = query.Where(c => c.NotAfter <= notAfterTo.Value);

        // Date range filters on NotBefore (issued date)
        if (issuedFrom.HasValue)
            query = query.Where(c => c.NotBefore >= issuedFrom.Value);
        if (issuedTo.HasValue)
            query = query.Where(c => c.NotBefore <= issuedTo.Value);

        var restoredFilter = restored?.Trim().ToLowerInvariant();
        if (restoredFilter == "yes")
            query = query.Where(c => c.JournalRestoredAt != null);
        else if (restoredFilter == "no")
            query = query.Where(c => c.JournalRestoredAt == null);

        var replacedFilter = replaced?.Trim().ToLowerInvariant();
        if (replacedFilter is "yes" or "no")
        {
            var checkedAt = DateTime.UtcNow;
            var windowStart = checkedAt.AddDays(-CertificateLifecycle.ReplacementWindowDays);
            query = query.Where(c => c.NotAfter >= windowStart);
            var replacedIds = (await CertificateLifecycle.ResolveReplacementsAsync(_dbContext, query, await IssuingCaMapAsync(), checkedAt))
                .Keys.ToList();
            query = replacedFilter == "yes"
                ? query.Where(c => replacedIds.Contains(c.CertificateId))
                : query.Where(c => !replacedIds.Contains(c.CertificateId) && c.RetiredAt == null && c.ExpiryWarningDismissedAt == null);
        }

        List<ModularCA.Shared.Entities.CertificateEntity> entities;
        int total;

        if (!string.IsNullOrWhiteSpace(keyAlgorithm))
        {
            // Key algorithm isn't a queryable column (it's derived from the raw certificate),
            // so materialise the DB-filtered set, parse each, filter, then page in memory. The
            // other filters narrow the set first; the common no-algorithm path below still pages
            // in the database.
            var dbFiltered = await ApplySort(query, sort).ToListAsync();
            var matched = dbFiltered
                .Where(c => KeyAlgorithmMatches(ParseKeyInfo(c.RawCertificate).Algorithm, keyAlgorithm))
                .ToList();
            total = matched.Count;
            entities = window.Apply(matched).ToList();
        }
        else
        {
            total = await query.CountAsync();
            entities = await window.Apply(ApplySort(query, sort)).ToListAsync();
        }

        // Access control already applied by the IQueryable predicates above,
        // so we just map every page row. No more in-memory filtering after Skip/Take.
        var allowedItems = new List<CertificateInfoModel>();
        var pageIds = entities.Select(e => e.CertificateId).ToList();
        var pageReplacements = pageIds.Count == 0
            ? new Dictionary<Guid, CertificateLifecycle.Replacement>()
            : await ResolveVisibleReplacementsAsync(
                _dbContext.Certificates.AsNoTracking().Where(c => pageIds.Contains(c.CertificateId)), userId);
        var pageProfileNames = await CertProfileNamesAsync(entities);
        var pageServiceUses = await CaServiceCertificates.UsesOfAsync(_dbContext, pageIds, HttpContext?.RequestAborted ?? default);
        var pageRenewalFlags = await RenewalFlags.OpenFlagsAsync(_dbContext, pageIds, DateTime.UtcNow,
            source => _certificateAccessEvaluator.CanViewCertificate(userId, source), HttpContext?.RequestAborted ?? default);

        var pageCaMap = await IssuingCaMapAsync();
        foreach (var c in entities)
        {
            pageReplacements.TryGetValue(c.CertificateId, out var replacement);
            // Extract key algorithm/size/signature from the raw certificate (shared with the
            // key-algorithm filter above).
            var (certKeyAlgo, certKeySize, certSigAlgo) = ParseKeyInfo(c.RawCertificate);

            allowedItems.Add(new CertificateInfoModel
            {
                CertificateId = c.CertificateId,
                SerialNumber = c.SerialNumber,
                SubjectDN = c.SubjectDN,
                Issuer = c.Issuer,
                NotBefore = c.NotBefore,
                NotAfter = c.NotAfter,
                Thumbprints = c.Thumbprints,
                IsCA = c.IsCA,


                Revoked = c.Revoked,
                RevocationReason = c.RevocationReason ?? string.Empty,
                RevocationDate = c.RevocationDate,
                SigningProfileId = c.SigningProfileId ?? Guid.Empty,
                CertProfileName = pageProfileNames.GetValueOrDefault(c.CertificateId),
                KeyAlgorithm = certKeyAlgo,
                KeySize = certKeySize,
                SignatureAlgorithm = certSigAlgo,
                SubjectAlternativeNames = UpnSanEncoding.DeserializeStoredSans(c.SubjectAlternativeNamesJson),
                KeyUsages = string.IsNullOrWhiteSpace(c.KeyUsagesJson)
                    ? new List<string>()
                    : JsonSerializer.Deserialize<List<string>>(c.KeyUsagesJson)!,
                ExtendedKeyUsages = string.IsNullOrWhiteSpace(c.ExtendedKeyUsagesJson)
                    ? new List<string>()
                    : JsonSerializer.Deserialize<List<string>>(c.ExtendedKeyUsagesJson)!,
                Replaced = replacement != null,
                ReplacedBySerial = replacement?.SuccessorSerial,
                RetiredAt = c.RetiredAt,
                RetiredBy = c.RetiredBy,
                RetiredReason = c.RetiredReason,
                ExpiryWarningDismissedAt = c.ExpiryWarningDismissedAt,
                ExpiryWarningDismissedBy = c.ExpiryWarningDismissedBy,
                ExpiryWarningAt = c.ExpiryWarningAt,
                ExpiryAlertAt = c.ExpiryAlertAt,
                JournalRestoredAt = c.JournalRestoredAt,
                JournalRestoredSeq = c.JournalRestoredSeq,
                CaServiceUse = pageServiceUses.GetValueOrDefault(c.CertificateId),
                CaId = pageCaMap.CaOf(c.IssuerCertificateId, c.SigningProfileId),
                RenewalFlag = pageRenewalFlags.GetValueOrDefault(c.CertificateId),
            });
        }

        var totalPages = window.TotalPages(total);

        return Ok(new
        {
            total,
            totalPages,
            page,
            pageSize,
            items = allowedItems
        });
    }

    /// <summary>
    /// The certificate profile name of each of <paramref name="certificates"/>, by certificate id:
    /// the profile the certificate row names, or for a row that names none the profile of the
    /// request it was issued from. A certificate with neither, such as an adopted one, or whose
    /// profile no longer exists, is left out.
    /// </summary>
    /// <param name="certificates">The certificates of one list page.</param>
    private async Task<Dictionary<Guid, string>> CertProfileNamesAsync(IReadOnlyCollection<CertificateEntity> certificates)
    {
        var profileOf = certificates.Where(c => c.CertProfileId != null).ToDictionary(c => c.CertificateId, c => c.CertProfileId!.Value);
        var unnamed = certificates.Where(c => c.CertProfileId == null).Select(c => c.CertificateId).ToList();
        if (unnamed.Count > 0)
        {
            var fromRequests = await _dbContext.CertificateRequests.AsNoTracking()
                .Where(r => r.IssuedCertificateId != null && unnamed.Contains(r.IssuedCertificateId.Value) && r.CertProfileId != null)
                .Select(r => new { CertificateId = r.IssuedCertificateId!.Value, ProfileId = r.CertProfileId!.Value })
                .ToListAsync();
            foreach (var r in fromRequests)
                profileOf.TryAdd(r.CertificateId, r.ProfileId);
        }
        if (profileOf.Count == 0)
            return new Dictionary<Guid, string>();
        var profileIds = profileOf.Values.Distinct().ToList();
        var names = await _dbContext.CertProfiles.AsNoTracking()
            .Where(p => profileIds.Contains(p.Id))
            .ToDictionaryAsync(p => p.Id, p => p.Name);
        return profileOf.Where(kv => names.ContainsKey(kv.Value)).ToDictionary(kv => kv.Key, kv => names[kv.Value]);
    }

    /// <summary>
    /// Whether a certificate's key algorithm is the one filtered for: the exact name, or its
    /// family, so <c>ML-DSA</c> finds <c>ML-DSA-65</c>. A Composite ML-DSA name starts with its
    /// ML-DSA level (<c>MLDSA65-ECDSA-P384-SHA512</c>), so no prefix stands for that family: the
    /// filter <see cref="KeyAlgorithmPolicy.CompositeFamilyName"/> finds every composite key, and
    /// <c>ML-DSA</c> finds none of them.
    /// </summary>
    internal static bool KeyAlgorithmMatches(string algorithm, string filter) =>
        string.Equals(algorithm, filter, StringComparison.OrdinalIgnoreCase)
        || algorithm.StartsWith(filter + "-", StringComparison.OrdinalIgnoreCase)
        || (string.Equals(filter.Trim(), KeyAlgorithmPolicy.CompositeFamilyName, StringComparison.OrdinalIgnoreCase)
            && ModularCA.Shared.Signing.Composite.CompositeMlDsaAlgorithm.FindByName(algorithm) is not null);

    /// <summary>
    /// Parses a certificate's key algorithm, key size, and signature algorithm from its raw
    /// (DER) bytes. Returns empties when the cert is missing or unparseable. Shared by the
    /// list projection, the in-memory key-algorithm filter and the inventory summary's key counts.
    /// </summary>
    private static (string Algorithm, string KeySize, string SignatureAlgorithm) ParseKeyInfo(byte[]? raw)
    {
        if (raw == null || raw.Length == 0)
            return (string.Empty, string.Empty, string.Empty);
        try
        {
            var bcCert = new X509CertificateParser().ReadCertificate(raw);
            var pubKey = KeyCodec.PublicKeyOf(bcCert);
            string algo = string.Empty, size = string.Empty;
            if (pubKey is RsaKeyParameters rsa) { algo = "RSA"; size = rsa.Modulus.BitLength.ToString(); }
            else if (pubKey is ECPublicKeyParameters ec) { algo = "ECDSA"; size = ec.Parameters.Curve.FieldSize.ToString(); }
            else if (pubKey is Ed25519PublicKeyParameters) { algo = "Ed25519"; size = "256"; }
            else if (pubKey is Ed448PublicKeyParameters) { algo = "Ed448"; size = "456"; }
            else if (pubKey is DsaPublicKeyParameters dsa) { algo = "DSA"; size = dsa.Parameters?.P?.BitLength.ToString() ?? string.Empty; }
            else if (pubKey is MLDsaPublicKeyParameters mlDsa) { algo = mlDsa.Parameters.Name; }
            else if (pubKey is SlhDsaPublicKeyParameters slhDsa) { algo = slhDsa.Parameters.Name; }
            else if (pubKey is ModularCA.Shared.Signing.Composite.CompositeMlDsaPublicKey composite) { algo = composite.Algorithm.ProductName; }
            else if (pubKey is MLKemPublicKeyParameters mlKem) { algo = ModularCA.Shared.Signing.Kem.MlKem.NameOf(mlKem); }
            return (algo, size, CertificateUtil.SignatureAlgorithmNameOf(bcCert) ?? string.Empty);
        }
        catch
        {
            return (string.Empty, string.Empty, string.Empty);
        }
    }

    /// <summary>
    /// Builds the access-controlled certificate query: excludes CA certificates unless
    /// <paramref name="includeCaCertificates"/> and, for callers without system-level cert.view,
    /// restricts to certificates issued by an accessible CA, requested by the caller, or granted
    /// via an explicit ACL. Shared by the list, expiry-histogram and tag-search endpoints so the
    /// visibility rules stay single-sourced.
    /// </summary>
    /// <param name="userId">The id of the current user whose visibility should be applied.</param>
    /// <param name="includeCaCertificates">True to keep CA certificates, which the tag search finds too.</param>
    /// <returns>An <see cref="IQueryable{T}"/> of certificates the user may view.</returns>
    private async Task<IQueryable<CertificateEntity>> BuildAccessibleCertificatesQueryAsync(Guid userId, bool includeCaCertificates = false)
    {
        // System-level cert.view — full visibility, no per-CA restriction. Uses the authorization
        // service which checks all four grant sources (direct group grants, group role
        // assignments, direct user grants, user role assignments).
        var hasSystemAccess = await _groupAuth.HasSystemCapabilityAsync(userId, Capabilities.CertView);

        var query = _dbContext.Certificates.AsNoTracking();
        if (!includeCaCertificates)
            query = query.Where(c => !c.IsCA);

        if (hasSystemAccess)
            return query;

        var allowedCaIdList = await _groupAuth.GetAccessibleCaIdsAsync(userId, Capabilities.CertView);

        var aclCertIdList = await _dbContext.CertificateAccessLists
            .Where(a => a.UserId == userId && a.AccessLevel >= CertificateAccessLevel.View)
            .Select(a => a.CertificateId)
            .ToListAsync();

        var allowedCaIds = allowedCaIdList.ToHashSet();
        var allowedIssuerIds = (await CaCertificateOwnersAsync())
            .Where(o => allowedCaIds.Contains(o.Value.CaId))
            .Select(o => o.Key)
            .ToList();

        // The CA arm mirrors CertificateAccessEvaluator.ResolveCertScope: the issuer certificate
        // belongs to an allowed CA, current or superseded. No signing-profile fallback, so the list
        // is never wider than CanViewCertificate; legacy rows are covered by the IssuerCertificateId
        // backfill instead.
        return query.Where(c =>
            (c.IssuerCertificateId != null && allowedIssuerIds.Contains(c.IssuerCertificateId.Value))
            || _dbContext.CertificateRequests.Any(r => r.IssuedCertificateId == c.CertificateId && r.RequestorUserId == userId)
            || aclCertIdList.Contains(c.CertificateId));
    }

    private Dictionary<Guid, IssuerChainResolver.CaOwner>? _caCertificateOwners;

    /// <summary>
    /// Every CA certificate, current or superseded, mapped to the CA that owns it
    /// (<see cref="IssuerChainResolver.ResolveCaCertificateOwnersAsync"/>), computed once per request.
    /// </summary>
    private async Task<Dictionary<Guid, IssuerChainResolver.CaOwner>> CaCertificateOwnersAsync()
        => _caCertificateOwners ??= await IssuerChainResolver.ResolveCaCertificateOwnersAsync(_dbContext);

    /// <summary>
    /// Applies the console's space and issuing-CA scope. A certificate is a CA's when its
    /// <c>IssuerCertificateId</c> is any certificate that CA owns, current or superseded, as
    /// <c>CertificateAccessEvaluator.ResolveCertScope</c> resolves it. Only legacy rows with no
    /// <c>IssuerCertificateId</c> fall back to the signing profile; this filter only narrows the
    /// already access-controlled query. Shared by the list, expiry-histogram and health-summary endpoints.
    /// </summary>
    private async Task<IQueryable<CertificateEntity>> ApplyScopeFiltersAsync(IQueryable<CertificateEntity> query, Guid? caId, Guid? spaceId)
    {
        if (!spaceId.HasValue && !caId.HasValue)
            return query;

        var owners = await CaCertificateOwnersAsync();
        if (spaceId.HasValue)
            query = WhereIssuedBy(query, owners.Where(o => o.Value.SpaceId == spaceId.Value).Select(o => o.Key).ToList());
        if (caId.HasValue)
            query = WhereIssuedBy(query, owners.Where(o => o.Value.CaId == caId.Value).Select(o => o.Key).ToList());
        return query;
    }

    /// <summary>
    /// Restricts <paramref name="query"/> to certificates issued by one of <paramref name="issuerCertIds"/>,
    /// or, for a legacy row with no issuer link, whose signing profile names one of them.
    /// </summary>
    private IQueryable<CertificateEntity> WhereIssuedBy(IQueryable<CertificateEntity> query, List<Guid> issuerCertIds)
        => query.Where(c =>
            (c.IssuerCertificateId != null && issuerCertIds.Contains(c.IssuerCertificateId.Value))
            || (c.IssuerCertificateId == null && c.SigningProfileId != null
                && _dbContext.SigningProfiles.Any(sp => sp.Id == c.SigningProfileId && sp.IssuerId != null && issuerCertIds.Contains(sp.IssuerId.Value))));

    private CertificateLifecycle.IssuingCaMap? _issuingCaMap;

    /// <summary>The issuing-CA resolution the replacement rule uses, computed once per request.</summary>
    private async Task<CertificateLifecycle.IssuingCaMap> IssuingCaMapAsync()
        => _issuingCaMap ??= await CertificateLifecycle.IssuingCaMap.LoadAsync(_dbContext, await CaCertificateOwnersAsync());

    /// <summary>
    /// Replacements of <paramref name="certs"/> (a page or one certificate), with the successor's
    /// serial withheld when the caller may not view the successor.
    /// </summary>
    private async Task<Dictionary<Guid, CertificateLifecycle.Replacement>> ResolveVisibleReplacementsAsync(
        IQueryable<CertificateEntity> certs, Guid userId)
    {
        var found = await CertificateLifecycle.ResolveReplacementsAsync(_dbContext, certs, await IssuingCaMapAsync(), DateTime.UtcNow);
        foreach (var (id, r) in found.ToList())
            if (r.SuccessorId is { } successor && !_certificateAccessEvaluator.CanViewCertificate(userId, successor))
                found[id] = new CertificateLifecycle.Replacement(null, null);
        return found;
    }

    /// <summary>
    /// Orders the certificate list by the <c>sort</c> parameter (<c>field</c> / <c>-field</c>):
    /// notBefore, notAfter, subject, serial, issuer. Default: newest first. Every order ends with
    /// the certificate id, so that rows sharing the sort key (certificates issued in the same
    /// second, say) keep one order from page to page and none is repeated or skipped.
    /// </summary>
    private static IOrderedQueryable<ModularCA.Shared.Entities.CertificateEntity> ApplySort(
        IQueryable<ModularCA.Shared.Entities.CertificateEntity> query, string? sort)
    {
        var parsed = ModularCA.Core.ListSort.Parse(sort, "notBefore", "notAfter", "subject", "serial", "issuer");
        var (field, desc) = parsed ?? ("notBefore", true);
        var ordered = field switch
        {
            "notAfter" => desc ? query.OrderByDescending(c => c.NotAfter) : query.OrderBy(c => c.NotAfter),
            "subject" => desc ? query.OrderByDescending(c => c.SubjectDN) : query.OrderBy(c => c.SubjectDN),
            "serial" => desc ? query.OrderByDescending(c => c.SerialNumber) : query.OrderBy(c => c.SerialNumber),
            "issuer" => desc ? query.OrderByDescending(c => c.Issuer) : query.OrderBy(c => c.Issuer),
            _ => desc ? query.OrderByDescending(c => c.NotBefore) : query.OrderBy(c => c.NotBefore),
        };
        return ordered.ThenBy(c => c.CertificateId);
    }

    /// <summary>
    /// Returns certificate-expiry counts bucketed by month (or by day) and segmented by status,
    /// for the expiry calendar's timeline histogram and month-grid drill-down. Honors the same
    /// access control as the certificate list, so callers only see buckets for
    /// certificates they can view. Buckets are sparse — only periods containing certificates are
    /// returned. <c>expiringSoon</c> counts the certificates in their expiry warning,
    /// <c>active</c> the other unexpired, unrevoked ones.
    /// A certificate is counted on the day and month its notAfter falls on in
    /// <paramref name="timeZone"/>, UTC when none is given; the zone used is returned as <c>timeZone</c>.
    /// </summary>
    /// <param name="caId">Optional issuing-CA filter (same semantics as the certificate list).</param>
    /// <param name="from">Optional earliest expiry (notAfter) to include.</param>
    /// <param name="to">Optional latest expiry (notAfter) to include (inclusive).</param>
    /// <param name="granularity">Bucket size: "month" (default) or "day".</param>
    /// <param name="spaceId">Optional space filter (same semantics as the certificate list).</param>
    /// <param name="timeZone">
    /// Optional IANA time zone name (for example <c>America/Denver</c>) whose local days and months
    /// the buckets follow, across daylight saving changes. An unknown name is refused with 400. On a
    /// host that cannot resolve IANA names at all the buckets are UTC.
    /// </param>
    /// <returns>Sparse buckets with per-status counts plus grand totals.</returns>
    [HttpGet("expiry-histogram")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AdminCertificateExpiryHistogram), 200)]
    [ProducesResponseType(400)]
    [ProducesResponseType(401)]
    public async Task<IActionResult> ExpiryHistogram(
        [FromQuery] Guid? caId,
        [FromQuery] DateTime? from,
        [FromQuery] DateTime? to,
        [FromQuery] string? granularity,
        [FromQuery] Guid? spaceId = null,
        [FromQuery] string? timeZone = null)
    {
        if (RequestedTimeZone(timeZone, out var zone, out var zoneName) is { } refused)
            return refused;

        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var userId = _currentUser.User.Id;
        var query = await BuildAccessibleCertificatesQueryAsync(userId);
        query = await ApplyScopeFiltersAsync(query, caId, spaceId);

        if (from.HasValue) query = query.Where(c => c.NotAfter >= from.Value);
        if (to.HasValue) query = query.Where(c => c.NotAfter <= to.Value);

        // Pull only the columns we need and bucket in memory. Three scalars per row keeps this
        // cheap even with large inventories and avoids provider-specific GroupBy translation.
        var rows = await query
            .Select(c => new { c.NotAfter, c.Revoked, c.ExpiryWarningAt })
            .ToListAsync();

        var now = DateTime.UtcNow;
        bool Warned(DateTime notAfter, bool revoked, DateTime warningAt) => CertificateExpiry.IsInWarning(revoked, notAfter, warningAt, now);
        var byDay = string.Equals(granularity, "day", StringComparison.OrdinalIgnoreCase);

        DateTime Local(DateTime notAfter) => TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(notAfter, DateTimeKind.Utc), zone);
        var buckets = rows
            .GroupBy(r => { var local = Local(r.NotAfter); return byDay ? local.Date : new DateTime(local.Year, local.Month, 1); })
            .Select(g => new
            {
                period = byDay ? g.Key.ToString("yyyy-MM-dd") : g.Key.ToString("yyyy-MM"),
                year = g.Key.Year,
                month = g.Key.Month,
                day = byDay ? g.Key.Day : 0,
                active = g.Count(r => !r.Revoked && r.NotAfter >= now && !Warned(r.NotAfter, r.Revoked, r.ExpiryWarningAt)),
                expiringSoon = g.Count(r => Warned(r.NotAfter, r.Revoked, r.ExpiryWarningAt)),
                expired = g.Count(r => !r.Revoked && r.NotAfter < now),
                revoked = g.Count(r => r.Revoked),
                total = g.Count()
            })
            .OrderBy(b => b.period)
            .ToList();

        return Ok(new
        {
            granularity = byDay ? "day" : "month",
            timeZone = zoneName,
            buckets,
            totals = new
            {
                active = buckets.Sum(b => b.active),
                expiringSoon = buckets.Sum(b => b.expiringSoon),
                expired = buckets.Sum(b => b.expired),
                revoked = buckets.Sum(b => b.revoked),
                total = buckets.Sum(b => b.total)
            }
        });
    }

    /// <summary>
    /// Reads the optional <c>timeZone</c> query value of the histogram and the inventory summary:
    /// none counts in UTC; a name the host knows is used and reported as given; on a host that
    /// resolves no IANA names (<see cref="ResolveTimeZone"/>) the count is UTC and reported so.
    /// </summary>
    /// <param name="timeZone">The value sent, or null.</param>
    /// <param name="zone">The zone to count in.</param>
    /// <param name="zoneName">The name to report for <paramref name="zone"/>.</param>
    /// <returns>A 400 for a name the host does not know, otherwise null.</returns>
    private IActionResult? RequestedTimeZone(string? timeZone, out TimeZoneInfo zone, out string zoneName)
    {
        zone = TimeZoneInfo.Utc;
        zoneName = "UTC";
        if (string.IsNullOrWhiteSpace(timeZone))
            return null;
        var name = timeZone.Trim();
        if (name.Length > 100 || ResolveTimeZone(name, out var hostKnowsNoNames) is not { } resolved)
            return BadRequest(new { error = $"'{name}' is not a time zone this server knows. Send an IANA time zone name such as America/Denver, or leave timeZone out to count in UTC." });
        zone = resolved;
        if (!hostKnowsNoNames)
            zoneName = name;
        return null;
    }

    /// <summary>A name every host that resolves IANA time zone names knows, to tell such a host from one that resolves none.</summary>
    private const string IanaProbeZone = "America/New_York";

    /// <summary>
    /// The time zone named <paramref name="name"/> (an IANA name, or on Windows also a Windows
    /// name), or null when the host knows no such zone. A host that cannot resolve IANA names at
    /// all (no time zone data, or no ICU on Windows) cannot tell a real name from a wrong one: then
    /// UTC is returned and <paramref name="hostKnowsNoNames"/> is set, so the caller counts in UTC
    /// and says so rather than refusing every request.
    /// </summary>
    internal static TimeZoneInfo? ResolveTimeZone(string name, out bool hostKnowsNoNames)
    {
        hostKnowsNoNames = false;
        if (TimeZoneInfo.TryFindSystemTimeZoneById(name, out var zone))
            return zone;
        if (TimeZoneInfo.TryFindSystemTimeZoneById(IanaProbeZone, out _))
            return null;
        hostKnowsNoNames = true;
        return TimeZoneInfo.Utc;
    }

    /// <summary>Most attention items the lifecycle summary returns.</summary>
    private const int AttentionCap = 20;

    /// <summary>
    /// Expiry and replacement counts over every certificate the caller may view, scoped exactly
    /// like the certificate list (access control, then <paramref name="caId"/> / <paramref name="spaceId"/>),
    /// plus a capped list of certificates that need attention: expired in the last 30 days, or in
    /// their expiry warning, with no replacement. Counts never depend on paging.
    /// </summary>
    /// <param name="caId">Optional issuing-CA filter (same semantics as the certificate list).</param>
    /// <param name="spaceId">Optional space filter (same semantics as the certificate list).</param>
    /// <returns>The lifecycle counts and the certificates that need attention.</returns>
    [HttpGet("lifecycle-summary")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(CertificateLifecycleSummaryModel), 200)]
    [ProducesResponseType(401)]
    public async Task<IActionResult> GetLifecycleSummary([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var userId = _currentUser.User.Id;
        var query = await BuildAccessibleCertificatesQueryAsync(userId);
        query = await ApplyScopeFiltersAsync(query, caId, spaceId);

        var now = DateTime.UtcNow;
        var in7 = now.AddDays(7);
        var in30 = now.AddDays(30);
        var recentStart = now.AddDays(-30);
        var windowStart = now.AddDays(-CertificateLifecycle.ReplacementWindowDays);

        var counts = await query
            .GroupBy(_ => 1)
            .Select(g => new
            {
                Total = g.Count(),
                Revoked = g.Count(c => c.Revoked),
                Expired = g.Count(c => !c.Revoked && c.NotAfter < now),
                ExpiredInWindow = g.Count(c => !c.Revoked && c.NotAfter < now && c.NotAfter >= windowStart),
                Expiring7 = g.Count(c => !c.Revoked && c.NotAfter >= now && c.NotAfter <= in7),
                Expiring30 = g.Count(c => !c.Revoked && c.NotAfter >= now && c.NotAfter <= in30),
            })
            .FirstOrDefaultAsync();

        // The replacement check runs over a bounded band: certificates that expired within the
        // window, are in their expiry warning, or expire within 30 days.
        var band = query.Where(CertificateExpiry.InReplacementBand(now, windowStart, in30));
        var rows = await band
            .Select(c => new { c.CertificateId, c.SerialNumber, c.SubjectDN, c.NotBefore, c.NotAfter, c.IssuerCertificateId, c.SigningProfileId,
                c.RetiredAt, c.ExpiryWarningDismissedAt, c.ExpiryWarningAt, c.ExpiryAlertAt })
            .ToListAsync();
        var caMap = await IssuingCaMapAsync();
        HashSet<Guid> replaced = rows.Count == 0 ? [] : await CertificateExpiry.ReplacedAsync(_dbContext, band, now, caMap);

        var expiredInBand = rows.Where(r => r.NotAfter < now).ToList();
        var expiringInBand = rows.Where(r => r.NotAfter >= now && r.NotAfter <= in30).ToList();
        var warned = rows.Where(r => CertificateExpiry.IsInWarning(false, r.NotAfter, r.ExpiryWarningAt, now)).ToList();
        var alerted = warned.Where(r => CertificateExpiry.IsInAlert(false, r.NotAfter, r.ExpiryAlertAt, now)).ToList();
        var silenced = rows.Where(r => r.RetiredAt != null || r.ExpiryWarningDismissedAt != null).Select(r => r.CertificateId).ToHashSet();
        bool NotReplaced(Guid id) => !replaced.Contains(id) && !silenced.Contains(id);

        var attentionRows = expiredInBand
            .Where(r => r.NotAfter >= recentStart && NotReplaced(r.CertificateId))
            .OrderByDescending(r => r.NotAfter)
            .Concat(warned.Where(r => NotReplaced(r.CertificateId)).OrderBy(r => r.NotAfter))
            .ToList();
        var shown = attentionRows.Take(AttentionCap).ToList();

        var shownIds = shown.Select(r => r.CertificateId).ToList();
        var channels = await CertificateLifecycle.ResolveIssuanceChannelsAsync(_dbContext,
            HttpContext?.RequestServices?.GetService<AuditDbContext>(),
            shown.Select(r => (r.CertificateId, r.SerialNumber)).ToList());
        var pendingRenewals = await CertificateLifecycle.PendingRenewalsAsync(_dbContext, shownIds);
        var autoRenewal = HttpContext?.RequestServices?.GetService<SystemConfig>()?.AutoRenewal;
        var cas = await _dbContext.CertificateAuthorities.AsNoTracking()
            .Select(ca => new { ca.Id, ca.Label, ca.Name })
            .ToDictionaryAsync(ca => ca.Id);

        var attention = shown.Select(r =>
        {
            var ca = caMap.CaOf(r.IssuerCertificateId, r.SigningProfileId);
            var info = ca != null && cas.TryGetValue(ca.Value, out var found) ? found : null;
            var expired = r.NotAfter < now;
            return new CertificateAttentionItemModel
            {
                CertificateId = r.CertificateId,
                SerialNumber = r.SerialNumber,
                SubjectDN = r.SubjectDN,
                CommonName = CertificateLifecycle.CommonNameOf(r.SubjectDN) ?? r.SerialNumber,
                NotBefore = r.NotBefore,
                NotAfter = r.NotAfter,
                State = expired ? "expired" : "expiring",
                ExpiryWarningAt = r.ExpiryWarningAt,
                ExpiryAlertAt = r.ExpiryAlertAt,
                CaId = ca,
                CaLabel = info?.Label,
                CaName = info?.Name,
                IssuanceChannel = channels.GetValueOrDefault(r.CertificateId),
                AutoRenewal = autoRenewal == null ? null : !expired && autoRenewal.Enabled,
                RenewalPending = pendingRenewals.Contains(r.CertificateId),
            };
        }).ToList();

        var byIssuer = await query
            .GroupBy(c => new { c.IssuerCertificateId, c.SigningProfileId })
            .Select(g => new { g.Key.IssuerCertificateId, g.Key.SigningProfileId, Count = g.Count() })
            .ToListAsync();
        var byCa = byIssuer
            .Select(g => new { CaId = caMap.CaOf(g.IssuerCertificateId, g.SigningProfileId), g.Count })
            .Where(g => g.CaId != null)
            .GroupBy(g => g.CaId!.Value)
            .Select(g => new CertificateCountByCaModel { CaId = g.Key, Total = g.Sum(x => x.Count) })
            .OrderByDescending(g => g.Total)
            .ToList();

        var expiredReplaced = expiredInBand.Count(r => replaced.Contains(r.CertificateId));
        var total = counts?.Total ?? 0;
        var revoked = counts?.Revoked ?? 0;
        var expiredTotal = counts?.Expired ?? 0;
        return Ok(new CertificateLifecycleSummaryModel
        {
            GeneratedAt = now,
            ReplacementWindowDays = CertificateLifecycle.ReplacementWindowDays,
            Total = total,
            Revoked = revoked,
            Expired = expiredTotal,
            Active = total - revoked - expiredTotal,
            InExpiryWarning = warned.Count,
            InExpiryWarningNotReplaced = warned.Count(r => NotReplaced(r.CertificateId)),
            InExpiryAlert = alerted.Count,
            InExpiryAlertNotReplaced = alerted.Count(r => NotReplaced(r.CertificateId)),
            ExpiringWithin7Days = counts?.Expiring7 ?? 0,
            ExpiringWithin30Days = counts?.Expiring30 ?? 0,
            ExpiringWithin7DaysNotReplaced = expiringInBand.Count(r => r.NotAfter <= in7 && NotReplaced(r.CertificateId)),
            ExpiringWithin30DaysNotReplaced = expiringInBand.Count(r => NotReplaced(r.CertificateId)),
            ExpiredReplaced = expiredReplaced,
            ExpiredNotReplaced = expiredInBand.Count(r => NotReplaced(r.CertificateId)),
            RetiredOrDismissed = expiredInBand.Concat(warned).Count(r => silenced.Contains(r.CertificateId) && !replaced.Contains(r.CertificateId)),
            ExpiredUnchecked = expiredTotal - (counts?.ExpiredInWindow ?? 0),
            RecentlyExpiredNotReplaced = expiredInBand.Count(r => r.NotAfter >= recentStart && NotReplaced(r.CertificateId)),
            AttentionTotal = attentionRows.Count,
            Attention = attention,
            ByCa = byCa,
        });
    }

    /// <summary>
    /// The counts behind Certificate Inventory over every end-entity certificate the caller may view,
    /// scoped exactly like the certificate list (access control, then <paramref name="caId"/> /
    /// <paramref name="spaceId"/>) and counted in the database, so each count equals the list it links
    /// to: the states, the expiring bands of whole local days, active certificates by key, the expiry
    /// timeline, the counts per issuing CA and the recently issued and revoked certificates,
    /// and how many of them are a CA's service certificates.
    /// </summary>
    /// <param name="caId">Optional issuing-CA filter (same semantics as the certificate list).</param>
    /// <param name="spaceId">Optional space filter (same semantics as the certificate list).</param>
    /// <param name="timeZone">
    /// Optional IANA time zone name whose local days and months the expiring bands and the timeline
    /// follow, as on the expiry histogram; UTC when none is given. An unknown name is refused with 400.
    /// </param>
    /// <returns>The inventory counts.</returns>
    [HttpGet("inventory-summary")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(CertificateInventorySummaryModel), 200)]
    [ProducesResponseType(400)]
    [ProducesResponseType(401)]
    public async Task<IActionResult> GetInventorySummary([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null,
        [FromQuery] string? timeZone = null)
    {
        if (RequestedTimeZone(timeZone, out var zone, out var zoneName) is { } refused)
            return refused;

        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var query = await BuildAccessibleCertificatesQueryAsync(_currentUser.User.Id);
        query = await ApplyScopeFiltersAsync(query, caId, spaceId);

        var caNames = await _dbContext.CertificateAuthorities.AsNoTracking()
            .Select(ca => new { ca.Id, ca.Label, ca.Name })
            .ToDictionaryAsync(ca => ca.Id, ca => ((string?)ca.Label, (string?)ca.Name));
        var summary = await CertificateInventoryCounts.SummarizeAsync(query, await IssuingCaMapAsync(), caNames,
            raw => { var (algorithm, keySize, _) = ParseKeyInfo(raw); return (algorithm, keySize); },
            DateTime.UtcNow, zone, zoneName, HttpContext?.RequestAborted ?? default);
        summary.ServiceCertificates = await InfrastructureCertificates.CountServiceCertificatesAsync(_dbContext, query, HttpContext?.RequestAborted ?? default);
        return Ok(summary);
    }

    /// <summary>
    /// Returns the details of a certificate the caller may view.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The details carry, besides the list's fields, <c>issuanceChannel</c> (<c>ACME</c>,
    /// <c>EST</c>, <c>SCEP</c>, <c>CMP</c>, <c>MSAE</c> or <c>Manual</c>; null when nothing on
    /// record says) and <c>caServiceUse</c>: when a CA names the certificate as its OCSP
    /// responder, timestamp signer or CMP signer, the CA, the role, and whether the CA's current
    /// key names it; null otherwise. <c>renewalFlag</c> is the open review flag a revocation raised,
    /// of a certificate this one was renewed from or of one over its key revoked as compromised,
    /// or null: its type, severity, a description that names no certificate, when it was raised
    /// and, only when the caller may view it, the revoked certificate it came from (id, serial,
    /// reason, date) and whether this certificate has the same key. <c>pendingReissue</c> is the
    /// reissue of this certificate under new names that waits to be approved or issued: its
    /// request's id, status, the subject to be issued and when it was made; null when none waits,
    /// and when the caller does not hold <c>cert.view</c> on that request's CA.
    /// </para>
    /// <para>
    /// 404 for an unknown serial and for a certificate the caller may not view.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <returns>The certificate's details.</returns>
    [HttpGet("{serial}")]
    public async Task<ActionResult<CertificateInfoModel>> GetCertificateInfo(string serial)
    {

        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        var cert = await _certStore.GetCertificateInfoAsync(serial);
        if (cert == null)
            return NotFound();
        // check certificate access permissions
        var isAllowed = _certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId);
        if (!isAllowed)
            return NotFound();

        var certId = cert.CertificateId;
        var replacements = await ResolveVisibleReplacementsAsync(
            _dbContext.Certificates.AsNoTracking().Where(c => c.CertificateId == certId), _currentUser.User.Id);
        if (replacements.TryGetValue(certId, out var replacement))
        {
            cert.Replaced = true;
            cert.ReplacedBySerial = replacement.SuccessorSerial;
        }
        var channels = await CertificateLifecycle.ResolveIssuanceChannelsAsync(
            _dbContext, HttpContext?.RequestServices?.GetService<AuditDbContext>(), [(certId, cert.SerialNumber)]);
        cert.IssuanceChannel = channels.GetValueOrDefault(certId);
        cert.CaServiceUse = await CaServiceCertificates.UseOfAsync(_dbContext, certId, HttpContext?.RequestAborted ?? default);

        var stored = await _dbContext.Certificates.AsNoTracking()
            .Where(c => c.CertificateId == certId)
            .Select(c => new { c.RawCertificate, c.IssuerCertificateId, c.SigningProfileId })
            .FirstOrDefaultAsync();
        (cert.KeyAlgorithm, cert.KeySize, cert.SignatureAlgorithm) = ParseKeyInfo(stored?.RawCertificate);
        cert.CaId = stored == null ? null : (await IssuingCaMapAsync()).CaOf(stored.IssuerCertificateId, stored.SigningProfileId);
        cert.RenewalFlag = await RenewalFlagForViewerAsync(certId, _currentUser.User.Id);
        cert.PendingReissue = await PendingReissueForViewerAsync(certId, _currentUser.User.Id);

        return Ok(cert);
    }

    /// <summary>
    /// The open reissue under new names of <paramref name="certificateId"/>
    /// (<see cref="CertificateRequestLineage.OpenReissuesOf"/>), or null when there is none or
    /// <paramref name="userId"/> would not find it in the certificate request list: a system
    /// administrator sees every request, anyone else those of the CAs they hold <c>cert.view</c> on.
    /// </summary>
    /// <param name="certificateId">The certificate the request would replace.</param>
    /// <param name="userId">The caller.</param>
    private async Task<PendingReissueInfo?> PendingReissueForViewerAsync(Guid certificateId, Guid userId)
    {
        var request = await _dbContext.CertificateRequests.AsNoTracking()
            .Where(r => !r.IsInfrastructureCert)
            .OpenReissuesOf(certificateId)
            .FirstOrDefaultAsync(HttpContext?.RequestAborted ?? default);
        if (request == null)
            return null;
        if (HttpContext?.Items["IsSystemAdmin"] is not true)
        {
            var visibleCaIds = await _groupAuth.GetAccessibleCaIdsAsync(userId, Capabilities.CertView);
            var visible = await (
                    from sp in _dbContext.SigningProfiles.AsNoTracking()
                    join ca in _dbContext.CertificateAuthorities.AsNoTracking() on sp.IssuerId equals ca.CertificateId
                    where sp.Id == request.SigningProfileId && visibleCaIds.Contains(ca.Id)
                    select ca.Id)
                .AnyAsync(HttpContext?.RequestAborted ?? default);
            if (!visible)
                return null;
        }
        return new PendingReissueInfo
        {
            RequestId = request.Id,
            Status = request.Status,
            SubjectName = CertificateIssuanceService.NamesToShow(request, [])?.Subject,
            SubmittedAt = request.SubmittedAt,
        };
    }

    /// <summary>
    /// Downloads a certificate the caller may view, as PEM or DER.
    /// </summary>
    /// <remarks>
    /// PEM (<c>application/x-pem-file</c>, a <c>.pem</c> file) when the <c>Accept</c> header names
    /// <c>application/x-pem-file</c>; DER (<c>application/pkix-cert</c>, a <c>.cer</c> file)
    /// otherwise. CA certificates are served too; only the public certificate is ever returned.
    /// 404 for an unknown serial and for a certificate the caller may not view.
    /// </remarks>
    /// <param name="serial">The serial number of the certificate to download.</param>
    /// <returns>The certificate file.</returns>
    [HttpGet("{serial}/file")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file", "application/pkix-cert")]
    public async Task<IActionResult> GetCertificate(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        var raw = await _certStore.GetCertificateInfoAsync(serial);
        if (raw == null)
            return NotFound();

        var isAllowed = _certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, raw.CertificateId);
        if (!isAllowed)
            return NotFound();
        var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
        var certName = CertificateUtil.ParseCnFromPem(raw.Pem);

        if (accept.Contains("application/x-pem-file"))
        {
            var pemBytes = System.Text.Encoding.UTF8.GetBytes(raw.Pem);
            return File(pemBytes, "application/x-pem-file", $"{certName}.pem");
        }

        // Default: DER
        var cert = CertificateUtil.ParseFromPem(raw.Pem);
        return File(cert.GetEncoded(), "application/pkix-cert", $"{certName}.cer");
    }

    /// <summary>
    /// Downloads a certificate the caller may view together with its issuers, as one PEM file.
    /// </summary>
    /// <remarks>
    /// The file (<c>&lt;common name&gt;-fullchain.pem</c>) starts with the certificate and follows
    /// it with its issuers, nearest first; the root is left out unless it is the direct issuer.
    /// CA certificates are served too. 404 for an unknown serial and for a certificate the caller
    /// may not view.
    /// </remarks>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <returns>A PEM bundle.</returns>
    [HttpGet("{serial}/chain")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file")]
    public async Task<IActionResult> GetCertificateChain(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        var cert = await _certStore.GetCertificateInfoAsync(serial);
        if (cert == null)
            return NotFound();
        if (!_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound();

        var certEntity = await _dbContext.Certificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == cert.CertificateId);
        if (certEntity == null)
            return NotFound();

        var issuers = await IssuerChainResolver.ResolveIssuerCertificatesAsync(_dbContext, certEntity);
        var chainPems = new List<string> { cert.Pem.Trim() };
        chainPems.AddRange(issuers.Select(i => i.Pem.Trim()));

        var bundle = string.Join("\n", chainPems) + "\n";
        var certName = CertificateUtil.ParseCnFromPem(cert.Pem);
        return File(System.Text.Encoding.UTF8.GetBytes(bundle), "application/x-pem-file", $"{certName}-fullchain.pem");
    }

    /// <summary>
    /// Exports an end-entity certificate the caller manages as PEM, DER or PKCS#7, optionally with its issuers, never with a private key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs a step-up token for <c>export-cert</c>, issued for this serial, in the
    /// <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c> without one), and manage
    /// access to the certificate. 404 for an unknown serial, a CA certificate, the instance's own
    /// signing certificate, and a certificate the caller does not manage.
    /// </para>
    /// <para>
    /// <c>format</c> is <c>pem</c> (a <c>.pem</c> file, <c>-fullchain.pem</c> with the chain),
    /// <c>der</c> (<c>application/pkix-cert</c>, a <c>.cer</c> file) or <c>pkcs7</c>, also
    /// written <c>p7b</c> (<c>application/pkcs7-mime</c>, a certificates-only <c>.p7b</c>). With
    /// <c>includeChain</c> the PEM and PKCS#7 files also carry the issuers, nearest first, the
    /// root only when it is the direct issuer; DER holds one certificate, so DER with the chain is
    /// refused with 400. <c>pem-key</c> and PKCS#12 (<c>pkcs12</c>, <c>pfx</c>, <c>p12</c>) are
    /// refused with 400 and the reason: the holder of a key the CA stored exports it as PKCS#12
    /// from the self-service certificate export. Any other format is refused with 400.
    /// </para>
    /// <para>
    /// Refused with 503 while the instance is in DR mode.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the certificate to export.</param>
    /// <param name="request">The format, and whether to include the issuers.</param>
    /// <param name="mfaToken">The step-up token for <c>export-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
    /// <returns>The exported file.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{serial}/export")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pem-file", "application/pkix-cert", "application/pkcs7-mime")]
    public async Task<IActionResult> ExportCertificate(string serial, [FromBody] CertExportRequest request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ExportCert, serial))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        // Resolve the target BEFORE exporting anything. This endpoint had neither of the two
        // guards every sibling on this controller applies, and step-up MFA is not a substitute:
        // it re-authenticates the caller, it does not authorize the object — the caller names
        // its own targetId when minting the token.
        //
        // Without these checks, any holder of cert.revoke on the root CA (the CaOperator policy
        // this endpoint already requires) could POST the ROOT CA's own serial with
        // format=pem-key and receive the root private key in PEM. Bootstrap writes the root and
        // System Signing CA rows with a non-null SigningProfileId, so the CA-scoped policy
        // handler resolves a CA for those serials and the policy passes. The same call against
        // the System Signing CA returns the key that wraps every stored end-entity private key.
        var target = await _certStore.GetCertificateInfoAsync(serial);
        if (target == null)
            return NotFound(new { error = "Certificate not found" });

        // CA private keys are never exportable over the API. They live in the keystore, and the
        // break-glass path for them is the offline Unlocker, deliberately.
        if (target.IsCA || (target.SubjectDN?.Contains("System Signing CA", StringComparison.OrdinalIgnoreCase) ?? false))
            return NotFound(new { error = "Certificate not found" });

        // Per-object ownership, matching GetCertificate/Renew/Revoke on this controller.
        if (!_certificateAccessEvaluator.CanManageCertificate(_currentUser.User.Id, target.CertificateId))
            return NotFound(new { error = "Certificate not found" });

        // A stored private key leaves the signer as PKCS#12 under a password and in no other
        // form; the clear-text PEM export this endpoint offered is gone with it. The holder
        // exports PKCS#12 from the User Portal; keys generated since re-download ended were
        // delivered once at request time and are not held at all.
        var format = (request.Format ?? string.Empty).Trim().ToLowerInvariant();
        if (format == "pem-key")
            return BadRequest(new { error = "Clear-text PEM export of a stored private key is no longer offered. The certificate holder exports it as PKCS#12 from the User Portal; a key generated since the CA stopped keeping keys was delivered once, with the request." });

        // PKCS#12 exists to carry a private key, and this endpoint never hands one out: the CA
        // does not hold the keys of certificates issued from a CSR, and a stored key leaves the
        // signer only to its holder, through the User Portal.
        if (format is "pkcs12" or "pfx" or "p12")
            return BadRequest(new { error = "PKCS#12 is not offered here: it carries a private key, and the admin export returns only the public certificate. The CA holds no key for a certificate issued from a CSR; where it does hold one, the certificate holder exports it as PKCS#12 from the User Portal. Use pem, der or pkcs7 for the certificate and its chain." });

        if (format is not ("pem" or "der" or "pkcs7" or "p7b"))
            return BadRequest(new { error = $"Unsupported format '{request.Format}'. Supported: pem, der, pkcs7 (p7b)." });

        var includeChain = request.IncludeChain == true;
        if (format == "der" && includeChain)
            return BadRequest(new { error = "DER holds one certificate, so it cannot carry the chain. Use pem or PKCS#7 (pkcs7) with includeChain." });

        var certEntity = await _dbContext.Certificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == target.CertificateId);
        if (certEntity == null)
            return NotFound(new { error = "Certificate not found" });

        // The chain is the one the chain download and PKCS#12 carry: the issuers, nearest first,
        // with the root only when it is the direct issuer.
        var pems = new List<string> { certEntity.Pem.Trim() };
        if (includeChain)
            pems.AddRange((await IssuerChainResolver.ResolveIssuerCertificatesAsync(_dbContext, certEntity)).Select(i => i.Pem.Trim()));

        var certName = CertificateUtil.ParseCnFromPem(certEntity.Pem);
        return format switch
        {
            "pem" => File(System.Text.Encoding.UTF8.GetBytes(string.Join("\n", pems) + "\n"), "application/x-pem-file",
                includeChain ? $"{certName}-fullchain.pem" : $"{certName}.pem"),
            "der" => File(CertificateUtil.ParseFromPem(certEntity.Pem).GetEncoded(), "application/pkix-cert", $"{certName}.cer"),
            _ => File(Pkcs7Util.BuildCertsOnly(pems.Select(CertificateUtil.ParseFromPem)), "application/pkcs7-mime", $"{certName}.p7b"),
        };
    }

    /// <summary>
    /// Initiates renewal of an existing certificate by creating a new CSR request
    /// pre-filled with the same subject, SANs, cert profile, and signing profile.
    /// The caller must be able to view the certificate. The audit record names the serial in its
    /// stored form, however it was typed. A certificate under a profile the system keeps for its
    /// own certificates is refused before any request is written (400 <c>MCA-CFG-025</c>); a
    /// retired one with 409 <c>MCA-RES-008</c>.
    /// </summary>
    /// <param name="serial">The serial number of the certificate to renew.</param>
    /// <returns>The new request ID for tracking the renewal.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("{serial}/renew")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(ModularCA.API.Controllers.v1.User.UserCertificateRenewAnswer), 200)]
    public async Task<IActionResult> RenewCertificate(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        // Load certificate info
        var certInfo = await _certStore.GetCertificateInfoAsync(serial);
        if (certInfo == null)
            return NotFound(new { error = "Certificate not found." });

        // Verify the caller has access to this certificate
        if (!_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, certInfo.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        // Verify the certificate is not revoked
        if (certInfo.Revoked)
            return BadRequest(new { error = "Cannot renew a revoked certificate." });

        if (certInfo.RetiredAt != null)
            return Conflict(new { error = CertificateIssuanceService.RetiredMessage, code = ModularCA.Shared.Errors.ErrorCodes.CertificateRetired });

        // Load the certificate entity to get profile IDs
        var certEntity = await _dbContext.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);
        if (certEntity == null)
            return NotFound(new { error = "Certificate not found." });

        // Load the original CSR request that produced this certificate
        var originalRequest = await _dbContext.CertificateRequests
            .AsNoTracking()
            .ThatIssued(certEntity.CertificateId)
            .FirstOrDefaultAsync();

        // Use subject and SANs from the certificate itself (may have overrides from the original CSR)
        var subjectDn = certEntity.SubjectDN;
        var sanJson = certEntity.SubjectAlternativeNamesJson;

        // Get profile IDs from the certificate entity; fall back to the original request if needed
        var certProfileId = certEntity.CertProfileId
            ?? originalRequest?.CertProfileId;
        var signingProfileId = certEntity.SigningProfileId
            ?? originalRequest?.SigningProfileId;

        if (certProfileId == null || signingProfileId == null)
            return BadRequest(new { error = "Cannot determine certificate or signing profile for renewal." });

        // A certificate under a profile the system keeps for its own is renewed by the system, not by a request.
        await ModularCA.Core.Services.InfrastructureCertProfiles.EnsureRequestableAsync(_dbContext, certProfileId, HttpContext.RequestAborted);

        // Carry forward key parameters from the original request when available
        var keyAlgorithm = originalRequest?.KeyAlgorithm ?? string.Empty;
        var keySize = originalRequest?.KeySize ?? string.Empty;
        var signatureAlgorithm = originalRequest?.SignatureAlgorithm ?? string.Empty;

        // Create the renewal CSR request entity
        var renewalRequest = new CertRequestEntity
        {
            Subject = subjectDn,
            SubjectAlternativeNames = sanJson,
            KeyAlgorithm = keyAlgorithm,
            KeySize = keySize,
            SignatureAlgorithm = signatureAlgorithm,
            SubmittedAt = DateTime.UtcNow,
            Status = "Pending",
            CertProfileId = certProfileId.Value,
            SigningProfileId = signingProfileId.Value,
            RequestorUserId = _currentUser.User.Id,
            RenewalOfCertificateId = certEntity.CertificateId
        };
        // The same key again: the CSR, or the public key of an ML-KEM request.
        CertificateRequestKey.CarryTo(originalRequest, renewalRequest);
        CertificateRequestLineage.CarryForward(originalRequest, renewalRequest, reusesCsr: true);
        // A renewal asked for here is a request made by hand.
        renewalRequest.Status = await new RequestProfileEnforcement(_dbContext,
            HttpContext.RequestServices.GetRequiredService<IProfileResolutionService>())
            .InitialStatusByHandAsync(renewalRequest.RequestProfileId, renewalRequest.CertProfileId);

        _dbContext.CertificateRequests.Add(renewalRequest);
        await _dbContext.SaveChangesAsync();

        await _audit.LogAsync(
            AuditActionType.CertificateRenewalInitiated,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            "Certificate", CertificateUtil.SerialForAudit(serial),
            new
            {
                NewRequestId = renewalRequest.Id,
                OriginalCertificateId = certEntity.CertificateId,
                SubjectDN = subjectDn,
                CertProfileId = certProfileId,
                SigningProfileId = signingProfileId
            },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { requestId = renewalRequest.Id, message = "Renewal request submitted" });
    }

    /// <summary>
    /// Retires a certificate: it stays valid until it expires, raises no expiry warning, and is
    /// never renewed, reissued or re-enrolled from; its subject needs a new enrollment. Not a
    /// revocation: CRLs and OCSP are unchanged. Repeating it changes nothing. Requires a step-up
    /// token for <c>retire-cert</c>, issued for the serial.
    /// </summary>
    /// <param name="serial">The certificate's serial number.</param>
    /// <param name="request">An optional reason, kept with the certificate and in the audit row.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("{serial}/retire")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.RetireCert, "serial")]
    [ProducesResponseType(typeof(AdminCertificateExpiryHandling), 200)]
    public Task<IActionResult> RetireCertificate(string serial,
        [FromBody(EmptyBodyBehavior = Microsoft.AspNetCore.Mvc.ModelBinding.EmptyBodyBehavior.Allow)] RetireCertificateRequest? request)
    {
        var reason = string.IsNullOrWhiteSpace(request?.Reason) ? null : request.Reason.Trim();
        if (reason is { Length: > 500 })
            return Task.FromResult<IActionResult>(BadRequest(new { error = "The reason is longer than 500 characters." }));
        return ChangeExpiryHandlingAsync(serial, AuditActionType.CertificateRetired, (cert, by) =>
        {
            if (cert.RetiredAt != null) return false;
            (cert.RetiredAt, cert.RetiredBy, cert.RetiredReason) = (DateTime.UtcNow, by, reason);
            return true;
        }, reason);
    }

    /// <summary>
    /// Undoes a retirement: the certificate can be renewed again and warns before
    /// it expires. Requires a step-up token for <c>undo-retire-cert</c>, issued for the serial.
    /// </summary>
    /// <param name="serial">The certificate's serial number.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{serial}/retire")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.UndoRetireCert, "serial")]
    [ProducesResponseType(typeof(AdminCertificateExpiryHandling), 200)]
    public Task<IActionResult> UndoRetireCertificate(string serial)
        => ChangeExpiryHandlingAsync(serial, AuditActionType.CertificateRetirementUndone, (cert, _) =>
        {
            if (cert.RetiredAt == null) return false;
            (cert.RetiredAt, cert.RetiredBy, cert.RetiredReason) = (null, null, null);
            return true;
        });

    /// <summary>
    /// Dismisses a certificate's expiry warning: it leaves the dashboard's warnings and the expiry
    /// notifications, and can still be renewed, by hand, by auto-renewal or by its client.
    /// </summary>
    /// <param name="serial">The certificate's serial number.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{serial}/expiry-warning/dismiss")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(AdminCertificateExpiryHandling), 200)]
    public Task<IActionResult> DismissExpiryWarning(string serial)
        => ChangeExpiryHandlingAsync(serial, AuditActionType.CertificateExpiryWarningDismissed, (cert, by) =>
        {
            if (cert.ExpiryWarningDismissedAt != null) return false;
            (cert.ExpiryWarningDismissedAt, cert.ExpiryWarningDismissedBy) = (DateTime.UtcNow, by);
            return true;
        });

    /// <summary>Brings back a certificate's dismissed expiry warning.</summary>
    /// <param name="serial">The certificate's serial number.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{serial}/expiry-warning/dismiss")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(AdminCertificateExpiryHandling), 200)]
    public Task<IActionResult> RestoreExpiryWarning(string serial)
        => ChangeExpiryHandlingAsync(serial, AuditActionType.CertificateExpiryWarningRestored, (cert, _) =>
        {
            if (cert.ExpiryWarningDismissedAt == null) return false;
            (cert.ExpiryWarningDismissedAt, cert.ExpiryWarningDismissedBy) = (null, null);
            return true;
        });

    /// <summary>
    /// Clears a certificate's review flag: the flag a revocation raised, of a certificate it was
    /// renewed from or of one over the same key revoked as compromised
    /// (<c>RenewedFromRevoked</c>, <c>SharesCompromisedKey</c>). Every open flag of the certificate
    /// is accepted, with no end date, under the
    /// reason given, and the change is audited as <c>ComplianceFindingAccepted</c> under the
    /// certificate's CA. Clearing revokes nothing and changes no CRL or OCSP answer. A renewal of
    /// a certificate whose flag was cleared does not carry the flag.
    /// </summary>
    /// <remarks>
    /// 400 when the reason is missing or longer than 500 characters; 404 for an unknown serial, a
    /// certificate the caller may not view, or one with no open flag. Answers the serial number and
    /// the number of flags cleared.
    /// </remarks>
    /// <param name="serial">The certificate's serial number.</param>
    /// <param name="request">Why the flag is cleared.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{serial}/renewal-flag/clear")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(ClearRenewalFlagResponse), 200)]
    public async Task<IActionResult> ClearRenewalFlag(string serial, [FromBody] ClearRenewalFlagRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();
        var reason = request?.Reason?.Trim();
        if (string.IsNullOrEmpty(reason))
            return BadRequest(new { error = "Say why the flag is cleared." });
        if (reason.Length > 500)
            return BadRequest(new { error = "The reason is longer than 500 characters." });

        var cert = await _dbContext.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial);
        if (cert == null || !_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        var now = DateTime.UtcNow;
        var open = await _dbContext.CertComplianceFindings
            .Where(f => f.CertificateId == cert.CertificateId && (f.Type == RenewalFlags.FindingType || f.Type == RenewalFlags.SameKeyType))
            .Where(CertComplianceFindingEntity.IsOpenAt(now))
            .ToListAsync();
        if (open.Count == 0)
            return NotFound(new { error = "The certificate has no open review flag." });
        foreach (var finding in open)
        {
            finding.AcceptedAt = now;
            finding.AcceptedByUserId = _currentUser.User.Id;
            finding.AcceptedByUsername = _currentUser.User.Username;
            finding.AcceptReason = reason;
            finding.AcceptedUntil = null;
        }
        await _dbContext.SaveChangesAsync();

        var caId = (await IssuingCaMapAsync()).CaOf(cert.IssuerCertificateId, cert.SigningProfileId);
        var spaceId = caId == null ? null : await _dbContext.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId).Select(c => c.SpaceId).FirstOrDefaultAsync();
        foreach (var finding in open)
        {
            await _audit.LogAsync(AuditActionType.ComplianceFindingAccepted, _currentUser.User.Id, _currentUser.User.Username,
                "ComplianceFinding", finding.Id.ToString(),
                new { FindingId = finding.Id, cert.SerialNumber, finding.Type, finding.Severity, Reason = reason, AcceptedUntil = (DateTime?)null, Via = "renewal-flag/clear" },
                HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: caId, spaceId: spaceId);
        }
        return Ok(new ClearRenewalFlagResponse(cert.SerialNumber, open.Count));
    }

    /// <summary>
    /// The open review flag of <paramref name="certificateId"/> (<see cref="RenewalFlags.OpenFlagsAsync"/>),
    /// naming the revoked certificate it came from only when <paramref name="userId"/> may view it.
    /// </summary>
    private async Task<RenewalFlagInfo?> RenewalFlagForViewerAsync(Guid certificateId, Guid userId)
    {
        var flags = await RenewalFlags.OpenFlagsAsync(_dbContext, [certificateId], DateTime.UtcNow,
            source => _certificateAccessEvaluator.CanViewCertificate(userId, source), HttpContext?.RequestAborted ?? default);
        return flags.GetValueOrDefault(certificateId);
    }

    /// <summary>
    /// Applies <paramref name="change"/> to a visible, unrevoked end-entity certificate and audits
    /// it under its CA when it changed anything. Answers the certificate's retire and dismiss state.
    /// </summary>
    private async Task<IActionResult> ChangeExpiryHandlingAsync(
        string serial, string auditAction, Func<CertificateEntity, string, bool> change, string? reason = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var cert = await _dbContext.Certificates.ResolveBySerialOrNullAsync(serial);
        if (cert == null || cert.IsCA || !_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound(new { error = "Certificate not found." });
        if (cert.Revoked)
            return BadRequest(new { error = "The certificate is revoked, so there is no expiry to handle." });

        if (change(cert, _currentUser.User.Username))
        {
            await _dbContext.SaveChangesAsync();
            var caId = (await IssuingCaMapAsync()).CaOf(cert.IssuerCertificateId, cert.SigningProfileId);
            var spaceId = caId == null ? null : await _dbContext.CertificateAuthorities.AsNoTracking()
                .Where(c => c.Id == caId).Select(c => c.SpaceId).FirstOrDefaultAsync();
            await _audit.LogAsync(auditAction, _currentUser.User.Id, _currentUser.User.Username,
                "Certificate", cert.SerialNumber, new { cert.SubjectDN, cert.NotAfter, Reason = reason },
                HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: caId, spaceId: spaceId);
        }

        return Ok(new
        {
            cert.SerialNumber,
            cert.RetiredAt,
            cert.RetiredBy,
            cert.RetiredReason,
            cert.ExpiryWarningDismissedAt,
            cert.ExpiryWarningDismissedBy,
        });
    }

    /// <summary>
    /// Lists all key-value tags associated with a certificate.
    /// </summary>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <returns>A list of tags for the certificate.</returns>
    [HttpGet("{serial}/tags")]
    [ProducesResponseType(typeof(List<AdminCertificateTag>), 200)]
    public async Task<IActionResult> GetCertificateTags(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var cert = await _dbContext.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);
        if (cert == null)
            return NotFound(new { error = "Certificate not found." });

        if (!_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        var tags = await _dbContext.CertificateTags
            .AsNoTracking()
            .Where(t => t.CertificateId == cert.CertificateId)
            .OrderBy(t => t.Key)
            .ThenBy(t => t.Value)
            .Select(t => new
            {
                t.Id,
                t.Key,
                t.Value,
                t.CreatedAt
            })
            .ToListAsync();

        return Ok(tags);
    }

    /// <summary>
    /// Adds a key-value tag to a certificate.
    /// The combination of certificate and tag key must be unique. Requires manage access to the
    /// certificate; 404 otherwise.
    /// </summary>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <param name="request">The tag key and value to add.</param>
    /// <returns>The created tag.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{serial}/tags")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(AdminCertificateTag), 201)]
    public async Task<IActionResult> AddCertificateTag(string serial, [FromBody] CertificateTagRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (string.IsNullOrWhiteSpace(request.Key) || string.IsNullOrWhiteSpace(request.Value))
            return BadRequest(new { error = "Both key and value are required." });

        if (request.Key.Length > 100)
            return BadRequest(new { error = "Tag key must not exceed 100 characters." });
        if (request.Value.Length > 500)
            return BadRequest(new { error = "Tag value must not exceed 500 characters." });

        var cert = await _dbContext.Certificates
            .ResolveBySerialOrNullAsync(serial);
        if (cert == null)
            return NotFound(new { error = "Certificate not found." });

        if (!_certificateAccessEvaluator.CanManageCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        // Check for duplicate key on this certificate
        var exists = await _dbContext.CertificateTags
            .AnyAsync(t => t.CertificateId == cert.CertificateId && t.Key == request.Key);
        if (exists)
            return Conflict(new { error = $"Tag with key '{request.Key}' already exists on this certificate." });

        var tag = new CertificateTagEntity
        {
            CertificateId = cert.CertificateId,
            Key = request.Key.Trim(),
            Value = request.Value.Trim()
        };

        _dbContext.CertificateTags.Add(tag);
        await _dbContext.SaveChangesAsync();

        return Created($"api/v1/admin/certificates/{serial}/tags", new
        {
            tag.Id,
            tag.Key,
            tag.Value,
            tag.CreatedAt
        });
    }

    /// <summary>
    /// Removes a tag from a certificate by tag ID. Requires manage access to the certificate,
    /// as adding a tag does; 404 otherwise.
    /// </summary>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <param name="tagId">The unique identifier of the tag to remove.</param>
    /// <returns>No content on success.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{serial}/tags/{tagId}")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> RemoveCertificateTag(string serial, Guid tagId)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var cert = await _dbContext.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);
        if (cert == null)
            return NotFound(new { error = "Certificate not found." });

        if (!_certificateAccessEvaluator.CanManageCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        var tag = await _dbContext.CertificateTags
            .FirstOrDefaultAsync(t => t.Id == tagId && t.CertificateId == cert.CertificateId);
        if (tag == null)
            return NotFound(new { error = "Tag not found." });

        _dbContext.CertificateTags.Remove(tag);
        await _dbContext.SaveChangesAsync();

        return NoContent();
    }

    /// <summary>
    /// Searches for certificates matching a specific tag key and/or value.
    /// Both parameters are optional but at least one must be provided. <c>key</c> takes up to 255
    /// characters and <c>value</c> up to 500, as long as a tag's; longer text is 400. Only the
    /// certificates the caller may view are found, and <c>total</c> and <c>totalPages</c> count
    /// only those.
    /// </summary>
    /// <param name="key">The tag key to filter on (exact match).</param>
    /// <param name="value">The tag value to filter on (partial match).</param>
    /// <param name="page">Page number (1-based). Defaults to 1.</param>
    /// <param name="pageSize">Number of items per page. Defaults to 25, clamped to 1-100.</param>
    /// <returns>A paginated list of certificates matching the tag criteria.</returns>
    [HttpGet("tags/search")]
    [ProducesResponseType(typeof(AdminCertificateTagSearchPage), 200)]
    public async Task<IActionResult> SearchCertificatesByTag(
        [FromQuery] string? key,
        [FromQuery, SearchLength(CertificateTagEntity.ValueMaxLength)] string? value,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (string.IsNullOrWhiteSpace(key) && string.IsNullOrWhiteSpace(value))
            return BadRequest(new { error = "At least one of 'key' or 'value' must be provided." });

        var window = ListPage.Of(page, pageSize);
        page = window.Page;
        pageSize = window.PageSize;

        var tagQuery = _dbContext.CertificateTags.AsNoTracking().AsQueryable();

        if (!string.IsNullOrWhiteSpace(key))
            tagQuery = tagQuery.Where(t => t.Key == key);
        if (!string.IsNullOrWhiteSpace(value))
            tagQuery = tagQuery.Where(t => t.Value.Contains(value));

        var userId = _currentUser.User.Id;
        var visible = await BuildAccessibleCertificatesQueryAsync(userId, includeCaCertificates: true);
        var certIdsQuery = visible
            .Where(c => tagQuery.Any(t => t.CertificateId == c.CertificateId))
            .Select(c => c.CertificateId);

        var total = await certIdsQuery.CountAsync();

        // Ordered, so that each page is the next slice of one order and none repeats or skips a certificate.
        var certIds = await window.Apply(certIdsQuery.OrderBy(id => id)).ToListAsync();

        var certs = await _dbContext.Certificates
            .AsNoTracking()
            .Where(c => certIds.Contains(c.CertificateId))
            .ToListAsync();

        var results = new List<object>();

        foreach (var c in certs)
        {
            if (!_certificateAccessEvaluator.CanViewCertificate(userId, c.CertificateId))
                continue;

            var tags = await _dbContext.CertificateTags
                .AsNoTracking()
                .Where(t => t.CertificateId == c.CertificateId)
                .Select(t => new { t.Id, t.Key, t.Value, t.CreatedAt })
                .ToListAsync();

            results.Add(new
            {
                c.CertificateId,
                c.SerialNumber,
                c.SubjectDN,
                c.Issuer,
                c.NotBefore,
                c.NotAfter,
                c.IsCA,
                c.Revoked,
                tags
            });
        }

        var totalPages = window.TotalPages(total);

        return Ok(new
        {
            total,
            totalPages,
            page,
            pageSize,
            items = results
        });
    }

    /// <summary>
    /// Reports what revoking a certificate would affect: the certificates it signed and the
    /// services tagged on it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer gives <c>certificate</c> (its id, serial, subject, issuer, validity, whether it
    /// is a CA certificate, and its revocation), <c>tags</c>, <c>dependentServices</c> (the values
    /// of its tags with the key <c>service</c>), and for a CA certificate
    /// <c>signedCertificates</c>, the certificates it signed that the caller may view, newest
    /// first, each with <c>isActive</c> (neither revoked nor expired). <c>impact</c> sums it up:
    /// <c>totalSignedCertificates</c>, <c>activeSignedCertificates</c>,
    /// <c>wouldAffectActiveCerts</c> and <c>affectedServices</c>. A certificate it signed is
    /// found by its link to this certificate as issuer; one stored without that link is matched by
    /// issuer name, and only when no other CA certificate has the same name.
    /// </para>
    /// <para>
    /// 404 for an unknown serial and for a certificate the caller may not view.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the certificate, in hex.</param>
    /// <returns>What revoking the certificate would affect.</returns>
    [HttpGet("{serial}/impact")]
    [ProducesResponseType(typeof(AdminCertificateImpact), 200)]
    public async Task<IActionResult> GetCertificateImpact(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var cert = await _dbContext.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);
        if (cert == null)
            return NotFound(new { error = "Certificate not found." });

        if (!_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        // Get all tags on this certificate
        var tags = await _dbContext.CertificateTags
            .AsNoTracking()
            .Where(t => t.CertificateId == cert.CertificateId)
            .Select(t => new { t.Id, t.Key, t.Value, t.CreatedAt })
            .ToListAsync();

        // Get dependent services from tags with key "service"
        var dependentServices = tags
            .Where(t => string.Equals(t.Key, "service", StringComparison.OrdinalIgnoreCase))
            .Select(t => t.Value)
            .ToList();

        // Find certificates signed by this cert (if it's a CA)
        var signedCertificates = new List<object>();
        var activeSignedCount = 0;

        if (cert.IsCA)
        {
            // Issued under this certificate by its issuer link. A legacy row without one matches by
            // issuer DN only when no other CA's certificate carries the DN: two CAs in different
            // spaces can share one. Each row is still checked against the caller's own access.
            var legacyIssuerDn = await IssuerChainResolver.UnambiguousIssuerDnAsync(_dbContext, cert.CertificateId);
            var issuedCerts = await _dbContext.Certificates
                .AsNoTracking()
                .Where(c => c.CertificateId != cert.CertificateId
                    && (c.IssuerCertificateId == cert.CertificateId
                        || (c.IssuerCertificateId == null && legacyIssuerDn != null && c.Issuer == legacyIssuerDn)))
                .OrderByDescending(c => c.NotBefore)
                .ToListAsync();

            var userId = _currentUser.User.Id;
            var now = DateTime.UtcNow;
            foreach (var ic in issuedCerts)
            {
                if (!_certificateAccessEvaluator.CanViewCertificate(userId, ic.CertificateId))
                    continue;
                var isActive = !ic.Revoked && ic.NotAfter >= now;
                if (isActive) activeSignedCount++;

                signedCertificates.Add(new
                {
                    ic.CertificateId,
                    ic.SerialNumber,
                    ic.SubjectDN,
                    ic.NotBefore,
                    ic.NotAfter,
                    ic.IsCA,
                    ic.Revoked,
                    IsActive = isActive
                });
            }
        }

        var wouldAffectActiveCerts = activeSignedCount > 0;

        var certInfo = new
        {
            cert.CertificateId,
            cert.SerialNumber,
            cert.SubjectDN,
            cert.Issuer,
            cert.NotBefore,
            cert.NotAfter,
            cert.IsCA,
            cert.Revoked,
            cert.RevocationReason,
            cert.RevocationDate
        };

        return Ok(new
        {
            certificate = certInfo,
            tags,
            dependentServices,
            signedCertificates,
            impact = new
            {
                totalSignedCertificates = signedCertificates.Count,
                activeSignedCertificates = activeSignedCount,
                wouldAffectActiveCerts,
                affectedServices = dependentServices
            }
        });
    }

    /// <summary>
    /// Returns the X.509 extensions of a certificate the caller may view, parsed.
    /// </summary>
    /// <remarks>
    /// The answer covers basic constraints, key usage, extended key usage, subject alternative
    /// names, authority information access (OCSP and CA issuer addresses), CRL distribution
    /// points, subject and authority key identifiers, and certificate policies. 404 for an
    /// unknown serial, a certificate the caller may not view, and one with no stored PEM; 400
    /// when the stored certificate cannot be parsed.
    /// </remarks>
    /// <param name="serial">The serial number of the certificate.</param>
    /// <returns>The certificate's extensions.</returns>
    [HttpGet("{serial}/extensions")]
    [ProducesResponseType(typeof(CertificateExtensionsModel), 200)]
    public async Task<IActionResult> GetCertificateExtensions(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var cert = await _dbContext.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);
        if (cert == null)
            return NotFound(new { error = "Certificate not found." });

        if (!_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        if (string.IsNullOrWhiteSpace(cert.Pem))
            return NotFound(new { error = "Certificate PEM data not available." });

        try
        {
            var extensions = CertificateUtil.ParseCertificateExtensions(cert.Pem);
            return Ok(extensions);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Failed to parse certificate extensions for serial {Serial}", serial);
            return BadRequest(new { error = "Failed to parse certificate extensions. The certificate data may be malformed." });
        }
    }

    /// <summary>
    /// Returns a health score (0-100) for a single certificate identified by serial number.
    /// The score accounts for key strength, signature algorithm, validity period,
    /// revocation status, active vulnerabilities, CT submission, and wildcard usage.
    /// </summary>
    /// <param name="serial">The serial number of the certificate to evaluate.</param>
    /// <returns>A health score object containing the numeric score, letter grade, and contributing factors.</returns>
    [HttpGet("{serial}/health")]
    [ProducesResponseType(typeof(CertHealthScore), 200)]
    public async Task<IActionResult> GetCertificateHealth(string serial)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var cert = await _dbContext.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(serial);
        if (cert == null)
            return NotFound(new { error = "Certificate not found." });

        if (!_certificateAccessEvaluator.CanViewCertificate(_currentUser.User.Id, cert.CertificateId))
            return NotFound(new { error = "Certificate not found." });

        var score = await _healthScoreService.CalculateScoreAsync(cert.CertificateId);
        return Ok(score);
    }

    /// <summary>
    /// Returns an aggregate health summary across the non-CA certificates the caller may view,
    /// with the same access control and CA and space scope as the certificate list.
    /// A revoked certificate is not graded: it is counted in
    /// <c>notGraded</c> and left out of the average and the grade distribution. Expired certificates are graded.
    /// </summary>
    /// <param name="caId">Optional issuing-CA filter (same semantics as the certificate list).</param>
    /// <param name="spaceId">Optional space filter (same semantics as the certificate list).</param>
    /// <returns>total (graded), notGraded, averageScore (one decimal) and the grade distribution.</returns>
    [HttpGet("health/summary")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(CertHealthSummary), 200)]
    public async Task<IActionResult> GetHealthSummary([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var query = await BuildAccessibleCertificatesQueryAsync(_currentUser.User.Id);
        query = await ApplyScopeFiltersAsync(query, caId, spaceId);
        var certIds = await query
            .Select(c => c.CertificateId)
            .ToListAsync();

        List<CertHealthScore> scores = certIds.Count == 0 ? [] : await _healthScoreService.CalculateBulkScoresAsync(certIds);
        return Ok(CertHealthSummary.Of(scores));
    }

}

/// <summary>Request body for clearing a certificate's review flag.</summary>
public class ClearRenewalFlagRequest
{
    /// <summary>Why the flag is cleared; required, at most 500 characters. Kept on the flag and in the audit row.</summary>
    public string? Reason { get; set; }
}

/// <summary>The answer to clearing a certificate's review flag.</summary>
/// <param name="SerialNumber">The certificate's serial number.</param>
/// <param name="Cleared">How many open flags were cleared.</param>
public sealed record ClearRenewalFlagResponse(string SerialNumber, int Cleared);

/// <summary>Request body for retiring a certificate.</summary>
public class RetireCertificateRequest
{
    /// <summary>Why the certificate is retired; optional, at most 500 characters.</summary>
    public string? Reason { get; set; }
}

/// <summary>
/// The body of an administrator's certificate export, which returns the public certificate only:
/// the holder of a key the CA stored exports it as PKCS#12 from the self-service export.
/// </summary>
public class CertExportRequest
{
    /// <summary>
    /// Export format, case-insensitive: <c>pem</c> (the default), <c>der</c>, or <c>pkcs7</c> (alias
    /// <c>p7b</c>). <c>pem-key</c> and PKCS#12 (<c>pkcs12</c>, <c>pfx</c>, <c>p12</c>) are refused with
    /// the reason, and anything else as unsupported.
    /// </summary>
    public string Format { get; set; } = "pem";
    /// <summary>
    /// Not read: only PKCS#12 takes a password, and the admin export does not produce PKCS#12.
    /// Kept so existing clients that send it are not refused.
    /// </summary>
    public string? Password { get; set; }
    /// <summary>
    /// Whether the PEM or PKCS#7 file also carries the issuer chain (nearest issuer first, the root
    /// only when it is the direct issuer). DER holds one certificate, so DER with this set is refused.
    /// </summary>
    public bool? IncludeChain { get; set; }
}

/// <summary>
/// Request body for adding a key-value tag to a certificate.
/// </summary>
public class CertificateTagRequest
{
    /// <summary>
    /// Tag key describing the category (e.g., "service", "environment", "team", "owner", "application").
    /// </summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>
    /// Tag value (e.g., "nginx", "production", "devops").
    /// </summary>
    public string Value { get; set; } = string.Empty;
}

/// <summary>Certificate expiry counts bucketed by month or by day and segmented by status.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Granularity"><c>month</c> or <c>day</c>.</param>
/// <param name="TimeZone">The time zone the buckets follow: the name sent, or <c>UTC</c>.</param>
/// <param name="Buckets">The periods that hold certificates, in order; periods with none are left out.</param>
/// <param name="Totals">The counts over every bucket.</param>
public sealed record AdminCertificateExpiryHistogram(
    string Granularity,
    string TimeZone,
    IReadOnlyList<AdminCertificateExpiryBucket> Buckets,
    AdminCertificateExpiryTotals Totals);

/// <summary>The certificates that expire in one month or day, by status.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Period"><c>yyyy-MM</c> for a month, <c>yyyy-MM-dd</c> for a day.</param>
/// <param name="Year"/>
/// <param name="Month"/>
/// <param name="Day">The day of the month; 0 for a month bucket.</param>
/// <param name="Active">Unexpired, unrevoked certificates not in their expiry warning.</param>
/// <param name="ExpiringSoon">Certificates in their expiry warning.</param>
/// <param name="Expired">Expired certificates that are not revoked.</param>
/// <param name="Revoked">Revoked certificates.</param>
/// <param name="Total"/>
public sealed record AdminCertificateExpiryBucket(
    string Period,
    int Year,
    int Month,
    int Day,
    int Active,
    int ExpiringSoon,
    int Expired,
    int Revoked,
    int Total);

/// <summary>The expiry histogram's counts over every bucket.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record AdminCertificateExpiryTotals(int Active, int ExpiringSoon, int Expired, int Revoked, int Total);

/// <summary>A certificate's retirement and dismissed-warning state after a change.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="SerialNumber"/>
/// <param name="RetiredAt">When it was retired; null when it is not.</param>
/// <param name="RetiredBy"/>
/// <param name="RetiredReason"/>
/// <param name="ExpiryWarningDismissedAt">When its expiry warning was dismissed; null when it is not.</param>
/// <param name="ExpiryWarningDismissedBy"/>
public sealed record AdminCertificateExpiryHandling(
    string SerialNumber,
    DateTime? RetiredAt,
    string? RetiredBy,
    string? RetiredReason,
    DateTime? ExpiryWarningDismissedAt,
    string? ExpiryWarningDismissedBy);

/// <summary>A key-value tag on a certificate.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record AdminCertificateTag(Guid Id, string Key, string Value, DateTime CreatedAt);

/// <summary>A page of the certificates that carry a matching tag.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Total">How many certificates carry a matching tag, before the view check.</param>
/// <param name="TotalPages"/>
/// <param name="Page"/>
/// <param name="PageSize"/>
/// <param name="Items">The certificates of this page the caller may view.</param>
public sealed record AdminCertificateTagSearchPage(
    int Total,
    int TotalPages,
    int Page,
    int PageSize,
    IReadOnlyList<AdminCertificateTagSearchItem> Items);

/// <summary>A certificate found by tag, with all its tags.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record AdminCertificateTagSearchItem(
    Guid CertificateId,
    string SerialNumber,
    string SubjectDN,
    string Issuer,
    DateTime NotBefore,
    DateTime NotAfter,
    bool IsCA,
    bool Revoked,
    IReadOnlyList<AdminCertificateTag> Tags);

/// <summary>What revoking a certificate would affect.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Certificate"/>
/// <param name="Tags"/>
/// <param name="DependentServices">The values of the certificate's tags with the key <c>service</c>.</param>
/// <param name="SignedCertificates">For a CA certificate, the certificates it signed that the caller may view, newest first; empty otherwise.</param>
/// <param name="Impact"/>
public sealed record AdminCertificateImpact(
    AdminCertificateImpactCertificate Certificate,
    IReadOnlyList<AdminCertificateTag> Tags,
    IReadOnlyList<string> DependentServices,
    IReadOnlyList<AdminCertificateImpactSigned> SignedCertificates,
    AdminCertificateImpactSummary Impact);

/// <summary>The certificate an impact report is about.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record AdminCertificateImpactCertificate(
    Guid CertificateId,
    string SerialNumber,
    string SubjectDN,
    string Issuer,
    DateTime NotBefore,
    DateTime NotAfter,
    bool IsCA,
    bool Revoked,
    string? RevocationReason,
    DateTime? RevocationDate);

/// <summary>A certificate signed by the CA certificate an impact report is about.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CertificateId"/>
/// <param name="SerialNumber"/>
/// <param name="SubjectDN"/>
/// <param name="NotBefore"/>
/// <param name="NotAfter"/>
/// <param name="IsCA"/>
/// <param name="Revoked"/>
/// <param name="IsActive">Neither revoked nor expired.</param>
public sealed record AdminCertificateImpactSigned(
    Guid CertificateId,
    string SerialNumber,
    string SubjectDN,
    DateTime NotBefore,
    DateTime NotAfter,
    bool IsCA,
    bool Revoked,
    bool IsActive);

/// <summary>The sums of an impact report.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="TotalSignedCertificates"/>
/// <param name="ActiveSignedCertificates"/>
/// <param name="WouldAffectActiveCerts"/>
/// <param name="AffectedServices">The same values as <c>dependentServices</c>.</param>
public sealed record AdminCertificateImpactSummary(
    int TotalSignedCertificates,
    int ActiveSignedCertificates,
    bool WouldAffectActiveCerts,
    IReadOnlyList<string> AffectedServices);
