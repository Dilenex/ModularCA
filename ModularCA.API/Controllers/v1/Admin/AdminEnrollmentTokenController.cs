using ModularCA.Core;
using ModularCA.Shared.Authorization;
using ModularCA.Auth.Authorization;
using ModularCA.API.Filters;
using ModularCA.Shared.Entities;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Errors;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Enrollment credentials: the tokens the public enrollment page and SCEP accept, and CMP shared
/// secrets.
/// </summary>
[ApiController]
[Route("api/v1/admin/enrollment-tokens")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminEnrollmentTokenController(
    IEnrollmentTokenService tokenService,
    ICurrentUserService currentUser,
    IAuditService audit,
    ModularCADbContext db,
    ICaGroupAuthorizationService auth,
    IFeatureFlagService featureFlags) : ControllerBase
{
    /// <summary>
    /// The enrollment credentials the caller may see and revoke: every one (<see cref="All"/>),
    /// or those bound to one of <see cref="CaIds"/> and those bound to no CA but to one of
    /// <see cref="SpaceIds"/>. A credential bound to neither a CA nor a space needs
    /// <see cref="All"/>.
    /// </summary>
    private sealed record ManageScope(Guid UserId, bool All, List<Guid> CaIds, List<Guid> SpaceIds)
    {
        /// <summary>Whether <paramref name="token"/> is one the caller may see and revoke.</summary>
        public bool Admits(EnrollmentTokenEntity token)
            => All || (token.CertificateAuthorityId is Guid caId ? CaIds.Contains(caId) : token.SpaceId is Guid spaceId && SpaceIds.Contains(spaceId));
    }

    /// <summary>
    /// What the caller may manage, by cert.revoke: everything for a system administrator or a
    /// holder of it at system scope; otherwise each CA they hold it on, and each space they hold
    /// it across, inside their space fence. Holding it on one CA of a space opens
    /// that CA's credentials, not the space's. Null when the caller cannot be loaded.
    /// </summary>
    private async Task<ManageScope?> ManageScopeAsync()
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User is not { } user)
            return null;
        var fence = SpaceFence.From(HttpContext, Capabilities.CertRevoke);
        if (HttpContext.Items["IsSystemAdmin"] is true || fence.InstanceWide)
            return new ManageScope(user.Id, true, [], []);
        var held = await auth.GetAccessibleCaIdsAsync(user.Id, Capabilities.CertRevoke);
        var caIds = (await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
                .Where(c => held.Contains(c.Id)).Select(c => new { c.Id, c.SpaceId }).ToListAsync())
            .Where(c => fence.Allows(c.SpaceId)).Select(c => c.Id).ToList();
        var spaceIds = (await auth.GetSpaceIdsWithCapabilityAsync(user.Id, Capabilities.CertRevoke))
            .Where(id => fence.Allows(id)).ToList();
        return new ManageScope(user.Id, false, caIds, spaceIds);
    }

    /// <summary>
    /// Resolves the CA + space for a signing profile (or cert/request
    /// profile as a secondary path). Returns null if no CA can be resolved — the caller
    /// should treat null as "system-wide target" and require SystemOperator policy.
    /// A signing profile names its CA by its issuer, the CA <c>RequireCaCapability</c> authorized
    /// against; a protocol configuration that happens to name the profile does not.
    /// </summary>
    private async Task<(Guid CaId, Guid? SpaceId)?> ResolveCaFromProfilesAsync(
        Guid? signingProfileId, Guid? certProfileId, Guid? requestProfileId)
    {
        if (signingProfileId.HasValue)
        {
            var sp = await db.SigningProfiles.AsNoTracking().FirstOrDefaultAsync(s => s.Id == signingProfileId.Value);
            if (sp?.IssuerId != null)
            {
                var ca = await db.CertificateAuthorities
                    .AsNoTracking()
                    .IgnoreQueryFilters()
                    .FirstOrDefaultAsync(c => c.CertificateId == sp.IssuerId);
                if (ca != null)
                    return (ca.Id, ca.SpaceId);
            }
        }
        if (certProfileId.HasValue)
        {
            var cp = await db.CertProfiles
                .AsNoTracking()
                .FirstOrDefaultAsync(p => p.Id == certProfileId.Value);
            if (cp?.CertificateAuthorityId != null)
            {
                var ca = await db.CertificateAuthorities
                    .AsNoTracking()
                    .FirstOrDefaultAsync(c => c.Id == cp.CertificateAuthorityId.Value);
                if (ca != null)
                    return (ca.Id, ca.SpaceId);
            }
        }
        if (requestProfileId.HasValue)
        {
            var rp = await db.RequestProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == requestProfileId.Value);
            if (rp?.CertificateAuthorityId != null)
            {
                var ca = await db.CertificateAuthorities
                    .AsNoTracking()
                    .FirstOrDefaultAsync(c => c.Id == rp.CertificateAuthorityId.Value);
                if (ca != null)
                    return (ca.Id, ca.SpaceId);
            }
        }
        return null;
    }

    /// <summary>The longest lifetime a new token or credential may be given: ten years, in hours.</summary>
    private const double MaxLifetimeHours = 24 * 3653;

    /// <summary>
    /// Why <paramref name="hours"/> cannot be a lifetime, or null when it can: a number of hours
    /// above zero and at most ten years. Null is not checked here; it takes the endpoint's default.
    /// </summary>
    private static string? LifetimeProblem(double? hours)
        => hours is double h && (double.IsNaN(h) || h <= 0 || h > MaxLifetimeHours)
            ? "expiresInHours must be a number of hours above zero and at most ten years (87672)."
            : null;

    /// <summary>
    /// The name to store for <paramref name="requested"/>: trimmed, or null when blank. False when
    /// it is longer than <see cref="EnrollmentTokenRules.NameMaxLength"/>.
    /// </summary>
    private static bool TryName(string? requested, out string? name)
    {
        name = string.IsNullOrWhiteSpace(requested) ? null : requested.Trim();
        return name == null || name.Length <= EnrollmentTokenRules.NameMaxLength;
    }

    /// <summary>A refusal with an error code.</summary>
    private static ObjectResult Refusal(int status, string error, string code)
        => new(new { error, code }) { StatusCode = status };

    /// <summary>
    /// The public HTTPS base URL clients are pointed at (<see cref="ProtocolClientAddress.HttpsBase"/>),
    /// or null when the configuration cannot be read here, so no address is given rather than a
    /// wrong one.
    /// </summary>
    private string? HttpsBase()
        => HttpContext?.RequestServices?.GetService(typeof(ModularCA.Shared.Models.Config.SystemConfig)) is ModularCA.Shared.Models.Config.SystemConfig config
            ? ProtocolClientAddress.HttpsBase(config, Request.IsHttps, Request.Host.ToString(), Request.Host.Host)
            : null;

    /// <summary>The address of the public enrollment page for <paramref name="token"/> on <paramref name="https"/>.</summary>
    private static string EnrollmentPageAddress(string https, string token)
        => $"{https.TrimEnd('/')}/api/v1/public/enroll/{Uri.EscapeDataString(token)}/page";

    /// <summary>Where a token or credential stands: Revoked, Expired, UsedUp or Active, in that order.</summary>
    private static string StatusOf(EnrollmentTokenEntity t, DateTime now)
        => t.IsRevoked ? "Revoked"
            : t.ExpiresAt < now ? "Expired"
            : t.MaxUses > 0 && t.UsesRemaining <= 0 ? "UsedUp"
            : "Active";

    /// <summary>
    /// Lists one page of the enrollment credentials the caller may manage, newest first.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Lists enrollment tokens (for the public enrollment page and SCEP) and CMP shared secrets:
    /// the usable ones, or with <c>includeInactive</c> the expired, used-up and revoked ones too.
    /// The caller sees a credential bound to a CA when they hold <c>cert.revoke</c> on that CA,
    /// one bound to a space when they hold it across that space, and one bound to neither only
    /// when they hold it at system scope. The console's CA or space view narrows this and never
    /// widens it.
    /// </para>
    /// <para>
    /// The answer is <c>{ items, totalCount, page, pageSize, totalPages }</c>. Each item carries
    /// <c>id</c>, <c>name</c>, <c>status</c> (<c>Active</c>, <c>UsedUp</c>, <c>Expired</c> or
    /// <c>Revoked</c>), <c>createdAt</c>, <c>createdBy</c> (the creator's username, given only to
    /// the creator and to a holder of <c>cert.revoke</c> at system scope), <c>expiresAt</c>,
    /// <c>revokedAt</c>, <c>maxUses</c>, <c>usesRemaining</c>, <c>issued</c> (the requests made
    /// with it), the subject and SAN restrictions, <c>protocol</c>, the CA and profiles it names
    /// with their names, and <c>namedTarget</c>, false for an older token that keeps the earlier
    /// profile choice on the public enrollment page.
    /// </para>
    /// <para>
    /// <c>token</c> is always null: only a hash of a token is stored, so its value is returned
    /// once, by the call that created it. A CMP credential also shows <c>cmpReferenceValue</c> and
    /// <c>lastFourOfToken</c>, the last four characters of its secret, to tell it apart.
    /// </para>
    /// </remarks>
    /// <param name="caId">Optional CA view: only the credentials bound to this CA.</param>
    /// <param name="spaceId">Optional space view: the credentials of this space and of its CAs. A <c>tenantId</c> query key is refused with 400.</param>
    /// <param name="includeInactive">Whether expired, used-up and revoked credentials are listed too.</param>
    /// <param name="search">Optional: part of a credential's name or CMP reference value, without regard to case.</param>
    /// <param name="page">The 1-based page. Defaults to 1.</param>
    /// <param name="pageSize">Credentials per page. Defaults to 25, clamped to 1-100.</param>
    [HttpGet]
    [Authorize(Policy = "CaOperator")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> ListTokens([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null, [FromQuery] bool includeInactive = false,
        [FromQuery] string? search = null, [FromQuery] int page = 1, [FromQuery] int pageSize = 25)
    {
        var window = ListPage.Of(page, pageSize);
        page = window.Page;
        pageSize = window.PageSize;
        var scope = await ManageScopeAsync();
        if (scope == null)
            return Unauthorized();

        var now = DateTime.UtcNow;
        var query = db.EnrollmentTokens.AsNoTracking();
        if (!scope.All)
        {
            var heldCas = scope.CaIds;
            var heldSpaces = scope.SpaceIds;
            query = query.Where(t => (t.CertificateAuthorityId != null && heldCas.Contains(t.CertificateAuthorityId.Value))
                || (t.CertificateAuthorityId == null && t.SpaceId != null && heldSpaces.Contains(t.SpaceId.Value)));
        }
        if (!includeInactive)
            query = query.Where(t => !t.IsRevoked && t.ExpiresAt > now && (t.MaxUses <= 0 || t.UsesRemaining > 0));
        if (caId.HasValue)
            query = query.Where(t => t.CertificateAuthorityId == caId.Value);
        if (spaceId.HasValue)
        {
            var spaceCas = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
                .Where(c => c.SpaceId == spaceId.Value).Select(c => c.Id).ToListAsync();
            query = query.Where(t => t.SpaceId == spaceId.Value || (t.CertificateAuthorityId != null && spaceCas.Contains(t.CertificateAuthorityId.Value)));
        }
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().ToLowerInvariant();
            query = query.Where(t => (t.Name != null && t.Name.ToLower().Contains(term))
                || (t.CmpReferenceValue != null && t.CmpReferenceValue.ToLower().Contains(term)));
        }

        var totalCount = await query.CountAsync();
        var tokens = await window.Apply(query.OrderByDescending(t => t.CreatedAt).ThenBy(t => t.Id)).ToListAsync();

        var tokenIds = tokens.Select(t => t.Id).ToList();
        var boundCaIds = tokens.Where(t => t.CertificateAuthorityId != null).Select(t => t.CertificateAuthorityId!.Value).Distinct().ToList();
        var caNames = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .Where(c => boundCaIds.Contains(c.Id)).ToDictionaryAsync(c => c.Id, c => c.Name);
        var creatorIds = tokens.Where(t => scope.All || t.CreatedByUserId == scope.UserId).Select(t => t.CreatedByUserId).Distinct().ToList();
        var creators = await db.Users.AsNoTracking().IgnoreQueryFilters()
            .Where(u => creatorIds.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => u.Username);
        var signingIds = tokens.Where(t => t.SigningProfileId != null).Select(t => t.SigningProfileId!.Value).Distinct().ToList();
        var signingNames = await db.SigningProfiles.AsNoTracking().Where(p => signingIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.Name);
        var certIds = tokens.Where(t => t.CertProfileId != null).Select(t => t.CertProfileId!.Value).Distinct().ToList();
        var certNames = await db.CertProfiles.AsNoTracking().Where(p => certIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.Name);
        var requestIds = tokens.Where(t => t.RequestProfileId != null).Select(t => t.RequestProfileId!.Value).Distinct().ToList();
        var requestNames = await db.RequestProfiles.AsNoTracking().Where(p => requestIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.Name);
        var issued = await db.CertificateRequests.AsNoTracking()
            .Where(r => r.EnrollmentTokenId != null && tokenIds.Contains(r.EnrollmentTokenId.Value))
            .GroupBy(r => r.EnrollmentTokenId!.Value)
            .Select(g => new { Id = g.Key, Count = g.Count() })
            .ToDictionaryAsync(g => g.Id, g => g.Count);

        // No token value leaves this endpoint, for any row: only a hash is stored. CMP rows keep
        // the last four characters of their secret, which is how an operator tells two
        // credentials on the same reference value apart, and is the one deliberate exception.
        var items = tokens.Select(t => new
        {
            t.Id,
            Token = (string?)null,
            LastFourOfToken = t.UsedForCmp ? t.CmpSecretLastFour : null,
            t.UsedForCmp,
            t.CmpReferenceValue,
            t.Name,
            Status = StatusOf(t, now),
            t.CreatedAt,
            CreatedBy = creators.GetValueOrDefault(t.CreatedByUserId),
            t.ExpiresAt,
            t.RevokedAt,
            t.MaxUses,
            t.UsesRemaining,
            Issued = issued.GetValueOrDefault(t.Id),
            t.SubjectRestriction,
            t.SANRestriction,
            t.Protocol,
            t.IsRevoked,
            t.NamedTarget,
            t.RequestProfileId,
            RequestProfileName = t.RequestProfileId is Guid rp ? requestNames.GetValueOrDefault(rp) : null,
            t.CertProfileId,
            CertProfileName = t.CertProfileId is Guid cp ? certNames.GetValueOrDefault(cp) : null,
            t.SigningProfileId,
            SigningProfileName = t.SigningProfileId is Guid sp ? signingNames.GetValueOrDefault(sp) : null,
            t.CertificateAuthorityId,
            CaName = t.CertificateAuthorityId is Guid ca ? caNames.GetValueOrDefault(ca) : null,
            t.SpaceId
        }).ToList();
        return Ok(new { items, totalCount, page, pageSize, totalPages = window.TotalPages(totalCount) });
    }

    /// <summary>
    /// Lists the certificate requests made with one enrollment token or CMP credential, newest
    /// first.
    /// </summary>
    /// <remarks>
    /// <para>
    /// At most 200 requests, each with <c>id</c>, <c>subject</c>, <c>status</c>,
    /// <c>submittedAt</c>, and the <c>serialNumber</c> and <c>notAfter</c> of the certificate
    /// issued for it (null while none is). Requests made with older releases did not record their
    /// credential and are not listed.
    /// </para>
    /// <para>
    /// 404 for a credential that does not exist and for one the caller may not manage (the rule of
    /// the list), with the same answer.
    /// </para>
    /// </remarks>
    /// <param name="id">The credential's id.</param>
    [HttpGet("{id:guid}/requests")]
    [Authorize]
    public async Task<IActionResult> ListRequests(Guid id)
    {
        var token = await tokenService.GetByIdAsync(id);
        if (token == null || await ManageScopeAsync() is not { } scope || !scope.Admits(token))
            return NotFound(new { error = "Token not found" });

        var requests = await db.CertificateRequests.AsNoTracking()
            .Where(r => r.EnrollmentTokenId == id)
            .OrderByDescending(r => r.SubmittedAt)
            .Take(200)
            .Select(r => new
            {
                r.Id,
                r.Subject,
                r.Status,
                r.SubmittedAt,
                SerialNumber = r.IssuedCertificate != null ? r.IssuedCertificate.SerialNumber : null,
                NotAfter = r.IssuedCertificate != null ? r.IssuedCertificate.NotAfter : (DateTime?)null,
            })
            .ToListAsync();
        return Ok(requests);
    }

    /// <summary>
    /// Returns what a new enrollment credential at one CA starts with and may name.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer has <c>caId</c>, <c>caName</c>, <c>caLabel</c> and:
    /// <c>page</c>, the signing, certificate and request profiles a token for the public
    /// enrollment page is given when the create request leaves them out, with
    /// <c>fromProtocol</c>, the protocol configuration they were read from (null when none gave
    /// them); <c>signingProfiles</c>, <c>certProfiles</c> and <c>requestProfiles</c>, the profiles
    /// a token may name; <c>enrollmentPageBase</c>, the address enrollment links are built on;
    /// <c>scep</c>, with <c>unavailable</c> (why a SCEP challenge password could never be used at
    /// this CA, null when nothing lasting stops it), whether SCEP is on for the CA, and its client
    /// address; and <c>cmp</c>, the signing profile a CMP credential starts on, the profiles the
    /// CA's CMP configuration issues under, whether CMP is on for the CA and for the instance, and
    /// its client address. Addresses use the public HTTPS name clients reach.
    /// </para>
    /// <para>
    /// The defaults come from the first of the CA's protocol configurations, in the order EST,
    /// ACME, CMP, SCEP, MSAE with those switched on first, whose signing and certificate profiles
    /// a token could name. When that configuration's request profile does not allow its
    /// certificate profile, the request profile leads and the certificate profile is the first one
    /// it designates. When no configuration qualifies, a CA with exactly one signing profile is
    /// given that one alone. The lists hold what the create call accepts: signing profiles that
    /// issue from the CA's current certificate; end-entity certificate profiles of the CA's scope
    /// that are not kept for the system's own certificates; request profiles bound to no CA or to
    /// this one. SCEP is unavailable when it is switched off for the instance, when the CA's key is
    /// not RSA, and in PQC Only mode.
    /// </para>
    /// <para>
    /// 404 for a CA that does not exist, an SSH CA, and a CA outside the spaces where the caller
    /// holds <c>cert.revoke</c>.
    /// </para>
    /// </remarks>
    /// <param name="caId">The CA.</param>
    [HttpGet("by-ca/{caId:guid}/defaults")]
    [Authorize(Policy = "CaOperator")]
    public async Task<IActionResult> Defaults(Guid caId)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == caId);
        if (ca == null || ca.IsSshCa
            || (HttpContext.Items["IsSystemAdmin"] is not true && !SpaceFence.From(HttpContext, Capabilities.CertRevoke).Allows(ca.SpaceId)))
            return NotFound(new { error = "CA not found." });

        var page = await EnrollmentTokenRules.PageDefaultsAsync(db, ca);
        var configs = await db.CaProtocolConfigs.AsNoTracking()
            .Include(c => c.CertProfile).Include(c => c.RequestProfile)
            .Where(c => c.CaId == ca.Id && (c.Protocol == "SCEP" || c.Protocol == "CMP"))
            .ToListAsync();
        var scepConfig = configs.FirstOrDefault(c => c.Protocol == "SCEP");
        var cmpConfig = configs.FirstOrDefault(c => c.Protocol == "CMP");
        var https = HttpsBase();
        var keyAlgorithm = ProtocolCompatibility.KeyAlgorithmOf(ca.Certificate);

        return Ok(new
        {
            CaId = ca.Id,
            CaName = ca.Name,
            CaLabel = ca.Label,
            Page = page,
            SigningProfiles = await EnrollmentTokenRules.SigningProfilesAsync(db, ca),
            CertProfiles = await EnrollmentTokenRules.CertProfilesAsync(db, ca),
            RequestProfiles = await EnrollmentTokenRules.RequestProfilesAsync(db, ca),
            EnrollmentPageBase = https == null ? null : $"{https.TrimEnd('/')}/api/v1/public/enroll/",
            Scep = new
            {
                Unavailable = await EnrollmentTokenRules.ScepUnavailableAsync(db, featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName("SCEP")), ca.SpaceId, keyAlgorithm),
                EnabledAtCa = scepConfig?.IsEnabled == true,
                ClientAddress = https == null ? null : ProtocolClientAddress.For("SCEP", ca.Label, https, null, false, null),
            },
            Cmp = new
            {
                SigningProfileId = await EnrollmentTokenRules.CmpSigningProfileAsync(db, ca),
                CertProfileName = cmpConfig?.CertProfile?.Name,
                RequestProfileName = cmpConfig?.RequestProfile?.Name,
                EnabledAtCa = cmpConfig?.IsEnabled == true,
                ServedInstanceWide = featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName("CMP")),
                ClientAddress = https == null ? null : ProtocolClientAddress.For("CMP", ca.Label, https, null, false, null),
            },
        });
    }

    /// <summary>
    /// Creates a CMP shared-secret credential for one client reference value, and returns the
    /// secret once.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.revoke</c> on the CA of the signing profile, and a step-up. The client
    /// presents <c>referenceValue</c> as its CMP <c>senderKID</c> and protects its messages with
    /// the secret (password-based MAC). The credential is accepted at one CA, the issuer of
    /// <c>signingProfileId</c>, and CMP issues under that CA's CMP configuration.
    /// </para>
    /// <para>
    /// The answer has <c>id</c>, <c>cmpReferenceValue</c>, <c>sharedSecret</c>, <c>expiresAt</c>,
    /// <c>maxUses</c>, <c>name</c>, <c>certificateAuthorityId</c>, <c>clientAddress</c> (the CA's
    /// CMP address on the public HTTPS name, or null when there is none to give) and a warning to
    /// record the secret. The secret is returned only here and never stored in the clear; the
    /// list shows its last four characters. The creation is written to the audit log.
    /// </para>
    /// <para>
    /// 400 when <c>referenceValue</c> is missing; with <c>MCA-REQ-000</c> for a lifetime or name
    /// out of range; with <c>MCA-CFG-054</c> for a signing profile of the System Signing CA, which
    /// issues nothing to a client. A signing profile that issues from no CA is 400 with
    /// <c>MCA-CFG-050</c> for a system administrator and 404 for anyone else; 404 too for a CA
    /// outside the caller's spaces. 409 with <c>MCA-RES-025</c> when a usable credential of the
    /// same CA already has the reference value (an expired, used-up or revoked one does not count),
    /// and 409 when the server cannot store the secret protected. Refused unless the instance is
    /// in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("cmp-secret")]
    [Authorize]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.SigningProfile, "request.SigningProfileId")]
    [RequireStepUp(StepUpOps.CreateEnrollmentSecret)]
    public async Task<IActionResult> GenerateCmpSharedSecret([FromBody] GenerateCmpSharedSecretRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();

        if (string.IsNullOrWhiteSpace(request.ReferenceValue))
            return BadRequest(new { error = "referenceValue is required" });
        if (LifetimeProblem(request.ExpiresInHours) is string lifetimeProblem)
            return Refusal(400, lifetimeProblem, ErrorCodes.RequestInvalid);
        if (!TryName(request.Name, out var name))
            return Refusal(400, $"name must be at most {EnrollmentTokenRules.NameMaxLength} characters.", ErrorCodes.RequestInvalid);

        var caInfo = await ResolveCaFromProfilesAsync(request.SigningProfileId, null, null);
        if (caInfo == null)
        {
            if (HttpContext.Items["IsSystemAdmin"] is not true)
                return NotFound(new { error = "CMP target CA not found." });
            return Refusal(400, "A CMP credential is accepted at one CA: name a signing profile that issues from it.", ErrorCodes.EnrollmentTokenNeedsOneCa);
        }
        if (HttpContext.Items["IsSystemAdmin"] is not true
            && !SpaceFence.From(HttpContext, Capabilities.CertRevoke).Allows(caInfo.Value.SpaceId))
            return NotFound(new { error = "CMP target CA not found." });
        var targetCa = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters().FirstOrDefaultAsync(c => c.Id == caInfo.Value.CaId);
        if (targetCa != null && EnrollmentTokenRules.IsSystemSigningCa(targetCa))
            return Refusal(400, EnrollmentTokenRules.SystemSigningCaRefusal, ErrorCodes.EnrollmentCredentialAtSystemCa);

        var expiresIn = TimeSpan.FromHours(request.ExpiresInHours ?? 24 * 30);
        try
        {
            var (entity, plaintext) = await tokenService.GenerateCmpSharedSecretAsync(
                currentUser.User.Id, request.ReferenceValue, expiresIn, request.MaxUses ?? 0,
                caInfo.Value.CaId, caInfo.Value.SpaceId, name);

            await audit.LogAsync(AuditActionType.EnrollmentTokenGenerated, currentUser.User.Id, currentUser.User.Username,
                "CmpSharedSecret", entity.Id.ToString(),
                new { request.ReferenceValue, Name = name, ExpiresInHours = expiresIn.TotalHours, TargetCaId = caInfo.Value.CaId, TargetSpaceId = caInfo.Value.SpaceId },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: caInfo.Value.CaId, spaceId: caInfo.Value.SpaceId);

            var caLabel = targetCa?.Label;
            var https = HttpsBase();
            return Ok(new
            {
                entity.Id,
                entity.CmpReferenceValue,
                SharedSecret = plaintext,  // returned exactly once
                entity.ExpiresAt,
                entity.MaxUses,
                entity.Name,
                entity.CertificateAuthorityId,
                ClientAddress = https == null ? null : ProtocolClientAddress.For("CMP", caLabel, https, null, false, null),
                Warning = "Record this shared secret now — it will not be shown again."
            });
        }
        catch (ResourceConflictException ex)
        {
            return Refusal(409, ex.Message, ex.Code);
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new { error = ex.Message });
        }
    }

    /// <summary>
    /// Creates an enrollment token for the public enrollment page and its QR code, or for use as a
    /// SCEP challenge password.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>cert.revoke</c> where the token is accepted, and a step-up. <c>protocol</c> set to
    /// <c>QR</c> makes a token for the public enrollment page, <c>SCEP</c> one for a SCEP challenge
    /// password, and none one both accept, held to the rules of a page token. Where it is accepted:
    /// <c>scope</c> set to <c>Ca</c> with the CA's id, or without a scope the CA a signing, certificate or
    /// request profile in the request names. Only a SCEP token may be accepted across a space
    /// (<c>Space</c>) or the CAs in no space (<c>Instance</c>).
    /// </para>
    /// <para>
    /// A page token names a signing, a certificate and a request profile, and the page issues
    /// under exactly those. Each one the request leaves out is taken, when the token is made, from
    /// the CA's protocol settings, as <c>GET by-ca/{caId}/defaults</c> shows; a request that names a
    /// request profile and leaves the certificate profile out gets the one that request profile
    /// designates. A SCEP token issues under the CA's SCEP configuration and names no profile; a
    /// signing profile in its request only names the CA.
    /// </para>
    /// <para>
    /// The answer has <c>id</c>, <c>token</c> (its value, returned only here), <c>expiresIn</c>
    /// (hours), <c>expiresAt</c>, <c>name</c>, <c>protocol</c>, <c>certificateAuthorityId</c>,
    /// <c>spaceId</c>, the three profile ids, <c>enrollmentUrl</c> (the public enrollment page on
    /// the public HTTPS name, for a page token) and <c>clientAddress</c> (the CA's SCEP address,
    /// for a SCEP token of one CA); each address is null when there is none to give. The creation
    /// is written to the audit log.
    /// </para>
    /// <para>
    /// 400 for a protocol no enrollment path reads a token under (EST authenticates with a client
    /// certificate or HTTP Basic, and a CMP credential is made with
    /// <c>POST /api/v1/admin/enrollment-tokens/cmp-secret</c>), for a subject or SAN restriction
    /// that cannot be read, and for a signing profile that issues from outside the scope. With a
    /// code: <c>MCA-REQ-000</c> for a lifetime or name out of range; <c>MCA-CFG-050</c> for a page
    /// token not bound to one CA, or any token at an SSH CA; <c>MCA-CFG-052</c> for a profile left
    /// out that the settings do not give; <c>MCA-CFG-051</c> for a signing profile that does not
    /// issue from the CA's current certificate, a certificate profile outside the CA's scope or
    /// kept for the system's own certificates, and a certificate or request profile on a SCEP
    /// token; <c>MCA-CFG-039</c> for a request profile that does not exist or is bound to another
    /// CA; <c>MCA-CFG-022</c> for a request profile that designates certificate profiles but not
    /// the token's; <c>MCA-CFG-053</c> for a SCEP token where SCEP could never run (switched off
    /// for the instance, a CA key that is not RSA, PQC Only); <c>MCA-CFG-054</c> for the System
    /// Signing CA, which issues nothing to a client.
    /// </para>
    /// <para>
    /// 404, as for one that does not exist, when the scope or signing profile names nothing, when
    /// the caller holds no <c>cert.revoke</c> on the CA, space or signing profile named, and when
    /// the target is outside the caller's spaces. 403 when the caller lacks <c>cert.revoke</c>
    /// where the token would be accepted. Refused unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [Authorize]
    [RequireStepUp(StepUpOps.CreateEnrollmentSecret)]
    public async Task<IActionResult> GenerateToken([FromBody] GenerateEnrollmentTokenRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var userId = currentUser.User.Id;
        var refused = new ObjectResult(new { error = $"You need {Capabilities.CertRevoke} where this token is accepted." }) { StatusCode = 403 };

        // A token restricted to a protocol nothing presents a token under could never be used.
        if (!EnrollmentTokenService.TryNormalizeProtocol(request.Protocol, out var protocol))
            return BadRequest(new
            {
                error = $"No enrollment protocol reads a token restricted to '{request.Protocol!.Trim()}'. "
                    + $"Protocol must be one of {string.Join(", ", EnrollmentTokenService.ConsumedProtocols)}, or omitted for a token every one of them accepts. "
                    + "EST authenticates with a client certificate or HTTP Basic; a CMP credential is made with POST /api/v1/admin/enrollment-tokens/cmp-secret."
            });
        var scepOnly = protocol == EnrollmentTokenService.ScepProtocol;

        if (LifetimeProblem(request.ExpiresInHours) is string lifetimeProblem)
            return Refusal(400, lifetimeProblem, ErrorCodes.RequestInvalid);
        if (!TryName(request.Name, out var name))
            return Refusal(400, $"name must be at most {EnrollmentTokenRules.NameMaxLength} characters.", ErrorCodes.RequestInvalid);
        if ((ModularCA.Shared.Utils.EnrollmentNameRestriction.RestrictionError(request.SubjectRestriction, forSans: false, maxLength: 255)
            ?? ModularCA.Shared.Utils.EnrollmentNameRestriction.RestrictionError(request.SANRestriction, forSans: true, maxLength: 500)) is string restrictionError)
            return BadRequest(new { error = restrictionError });
        if (scepOnly && (request.CertProfileId != null || request.RequestProfileId != null))
            return Refusal(400, "A SCEP token issues under the CA's SCEP configuration and names no certificate or request profile: leave certProfileId and requestProfileId out.",
                ErrorCodes.EnrollmentTokenProfileNotUsable);

        Guid? targetCaId, targetSpaceId;
        if (request.Scope is EnrollmentTokenScope scope)
        {
            // Rights first, so the answer tells nothing of a CA, space or signing profile the
            // caller holds nothing on: such an id answers as a missing one.
            var targetMissing = NotFound(new { error = "Enrollment target not found." });
            if (scope != EnrollmentTokenScope.Instance && request.ScopeId is Guid scopeId)
            {
                var mayAct = scope == EnrollmentTokenScope.Ca
                    ? await auth.HasCaCapabilityAsync(userId, scopeId, Capabilities.CertRevoke)
                    : await auth.HasScopeCapabilityAsync(userId, scopeId, Capabilities.CertRevoke);
                if (!mayAct)
                    return targetMissing;
            }
            if (request.SigningProfileId != null
                && !await BodyTargetAuthorization.IsAllowedAsync(auth, new CaTargetResolver(db), userId, Capabilities.CertRevoke, CaTarget.SigningProfile, request.SigningProfileId))
                return targetMissing;

            var target = await EnrollmentTokenTarget.ResolveAsync(db, scope, request.ScopeId, request.SigningProfileId);
            if (target.NotFound)
                return targetMissing;
            if (target.Error != null)
                return BadRequest(new { error = target.Error });
            var allowed = target.CaId is Guid boundCa
                ? await auth.HasCaCapabilityAsync(userId, boundCa, Capabilities.CertRevoke)
                : await auth.HasScopeCapabilityAsync(userId, target.SpaceId, Capabilities.CertRevoke);
            if (!allowed)
                return refused;
            (targetCaId, targetSpaceId) = (target.CaId, target.SpaceId);
        }
        else
        {
            if (!await BodyTargetAuthorization.IsAllowedAsync(auth, new CaTargetResolver(db), userId, Capabilities.CertRevoke, CaTarget.SigningProfile, request.SigningProfileId))
                return refused;
            var caInfo = await ResolveCaFromProfilesAsync(request.SigningProfileId, request.CertProfileId, request.RequestProfileId);
            (targetCaId, targetSpaceId) = (caInfo?.CaId, caInfo?.SpaceId);
        }

        // An instance token needs an instance-wide caller; any other, the caller's SpaceFence.
        if (HttpContext.Items["IsSystemAdmin"] is not true)
        {
            var unbound = targetCaId == null && targetSpaceId == null;
            if (unbound || !SpaceFence.From(HttpContext, Capabilities.CertRevoke).Allows(targetSpaceId))
                return NotFound(new { error = "Enrollment target not found." });
        }

        var ca = targetCaId is Guid caId
            ? await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == caId)
            : null;
        if ((!scepOnly && ca == null) || ca?.IsSshCa == true)
            return Refusal(400, "A token the public enrollment page accepts is for one CA, since the profiles it issues under belong to one: send scope Ca with the CA's id. "
                + "Only a token restricted to SCEP may be accepted across a space or the instance's CAs. SSH CAs take no enrollment token.",
                ErrorCodes.EnrollmentTokenNeedsOneCa);
        if (ca != null && EnrollmentTokenRules.IsSystemSigningCa(ca))
            return Refusal(400, EnrollmentTokenRules.SystemSigningCaRefusal, ErrorCodes.EnrollmentCredentialAtSystemCa);

        Guid? signingProfileId = null, certProfileId = null, requestProfileId = null;
        if (scepOnly)
        {
            if (await EnrollmentTokenRules.ScepUnavailableAsync(db, featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName("SCEP")),
                    ca?.SpaceId ?? targetSpaceId, ca == null ? null : ProtocolCompatibility.KeyAlgorithmOf(ca.Certificate)) is string scepUnavailable)
                return Refusal(400, scepUnavailable, ErrorCodes.EnrollmentProtocolUnavailable);
        }
        else
        {
            var at = ca!;
            var caName = at.Name;
            // A request that names its request profile and leaves the certificate profile out gets the one that request profile leads to.
            var defaults = await EnrollmentTokenRules.PageDefaultsAsync(db, at, request.CertProfileId == null ? request.RequestProfileId : null);
            signingProfileId = request.SigningProfileId ?? defaults.SigningProfileId;
            certProfileId = request.CertProfileId ?? defaults.CertProfileId;
            requestProfileId = request.RequestProfileId ?? defaults.RequestProfileId;
            var missing = new (Guid? Id, string Name)[] { (signingProfileId, "signing profile"), (certProfileId, "certificate profile"), (requestProfileId, "request profile") }
                .Where(p => p.Id == null).Select(p => p.Name).ToList();
            if (missing.Count > 0)
                return Refusal(400, $"No {string.Join(" or ", missing)} was given, and the protocol settings of CA '{caName}' name none to take in its place: name it in the request.",
                    ErrorCodes.EnrollmentTokenProfileNotSet);
            if (!await EnrollmentTokenRules.SigningProfileUsableAsync(db, at, signingProfileId!.Value))
                return Refusal(400, $"The signing profile does not issue from the current certificate of CA '{caName}'. Choose one of the CA's own signing profiles.",
                    ErrorCodes.EnrollmentTokenProfileNotUsable);
            if (!await EnrollmentTokenRules.CertProfileUsableAsync(db, at, certProfileId!.Value))
                return Refusal(400, $"Certificate profile not found among those CA '{caName}' can issue under. Choose a certificate profile for end-entity certificates of this CA's scope.",
                    ErrorCodes.EnrollmentTokenProfileNotUsable);
            if (!await EnrollmentTokenRules.RequestProfileUsableAsync(db, at, requestProfileId!.Value))
                return Refusal(400, $"Request profile not found among those CA '{caName}' can use. Choose an unbound request profile, or one bound to this CA.",
                    ErrorCodes.ProtocolRequestProfileNotUsable);
            if (await EnrollmentTokenRules.CertProfileRefusalAsync(db, requestProfileId.Value, certProfileId.Value, at) is string notAllowed)
                return Refusal(400, notAllowed, ErrorCodes.RequestProfileRefused);
        }

        var expiresIn = TimeSpan.FromHours(request.ExpiresInHours ?? 24);
        var maxUses = request.MaxUses ?? 1;
        var row = new EnrollmentTokenEntity
        {
            CreatedByUserId = userId,
            ExpiresAt = DateTime.UtcNow.Add(expiresIn),
            MaxUses = maxUses,
            UsesRemaining = maxUses,
            SubjectRestriction = request.SubjectRestriction,
            SANRestriction = request.SANRestriction,
            Protocol = protocol,
            RequestProfileId = requestProfileId,
            CertProfileId = certProfileId,
            SigningProfileId = signingProfileId,
            CertificateAuthorityId = targetCaId,
            SpaceId = targetSpaceId,
            Name = name,
            NamedTarget = true,
        };
        var token = await tokenService.IssueTokenAsync(row);

        await audit.LogAsync(AuditActionType.EnrollmentTokenGenerated, currentUser.User.Id, currentUser.User.Username,
            "EnrollmentToken", row.Id.ToString(),
            new
            {
                Protocol = protocol, Name = name, request.MaxUses, ExpiresInHours = expiresIn.TotalHours, request.Scope, TargetCaId = targetCaId, TargetSpaceId = targetSpaceId,
                SigningProfileId = signingProfileId, CertProfileId = certProfileId, RequestProfileId = requestProfileId,
            },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: targetCaId, spaceId: targetSpaceId);

        var https = HttpsBase();
        return Ok(new
        {
            id = row.Id,
            token,
            expiresIn = expiresIn.TotalHours,
            expiresAt = row.ExpiresAt,
            name,
            protocol,
            certificateAuthorityId = targetCaId,
            spaceId = targetSpaceId,
            signingProfileId,
            certProfileId,
            requestProfileId,
            enrollmentUrl = https != null && !scepOnly ? EnrollmentPageAddress(https, token) : null,
            clientAddress = https != null && scepOnly && ca != null ? ProtocolClientAddress.For("SCEP", ca.Label, https, null, false, null) : null,
        });
    }

    /// <summary>
    /// Revokes an enrollment token or CMP shared secret, so that every later use of it is refused.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The time of revocation is recorded and listed as <c>revokedAt</c>, and an
    /// <c>EnrollmentTokenRevoked</c> audit entry is written. An expired or used-up credential may
    /// be revoked too. 404 for a credential that does not exist and for one the caller may not
    /// manage (the rule of the list), with the same answer. Refused with 503 in DR mode. The
    /// answer is a <c>message</c>.
    /// </para>
    /// </remarks>
    /// <param name="id">The credential's id.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpDelete("{id:guid}")]
    [Authorize(Policy = "CaOperator")]
    public async Task<IActionResult> RevokeToken(Guid id)
    {
        // Resolve the token's space and enforce access before revoking.
        var existing = await tokenService.GetByIdAsync(id);
        if (existing == null)
            return NotFound(new { error = "Token not found" });

        if (await ManageScopeAsync() is not { } scope || !scope.Admits(existing))
            return NotFound(new { error = "Token not found" });

        if (await tokenService.RevokeTokenAsync(id))
        {
            await currentUser.EnsureLoadedAsync();
            await audit.LogAsync(AuditActionType.EnrollmentTokenRevoked, currentUser.User?.Id, currentUser.User?.Username,
                "EnrollmentToken", id.ToString(),
                new { existing.CertificateAuthorityId, existing.SpaceId },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: existing.CertificateAuthorityId, spaceId: existing.SpaceId);
            return Ok(new { message = "Token revoked" });
        }
        return NotFound(new { error = "Token not found" });
    }
}

/// <summary>
/// A new CMP shared-secret credential.
/// </summary>
public class GenerateCmpSharedSecretRequest
{
    /// <summary>The reference value the CMP client presents as its <c>senderKID</c>. Required.</summary>
    public string ReferenceValue { get; set; } = string.Empty;
    /// <summary>Lifetime of the secret in hours, above zero and at most ten years (87672); 30 days when left out.</summary>
    public double? ExpiresInHours { get; set; }
    /// <summary>How many enrollments the secret allows; null or zero means unlimited.</summary>
    public int? MaxUses { get; set; }
    /// <summary>
    /// Signing profile that names the CA the credential is accepted at: its issuer. CMP issues
    /// under that CA's CMP configuration whatever signing profile named it.
    /// </summary>
    public Guid? SigningProfileId { get; set; }
    /// <summary>An optional name, at most 100 characters, to tell the credential apart in the list.</summary>
    public string? Name { get; set; }
}

/// <summary>A new enrollment token.</summary>
public class GenerateEnrollmentTokenRequest
{
    /// <summary>Lifetime of the token in hours, above zero and at most ten years (87672); 24 when left out.</summary>
    public double? ExpiresInHours { get; set; }
    /// <summary>How many enrollments the token allows; one when left out, zero or less for no limit.</summary>
    public int? MaxUses { get; set; }
    /// <summary>
    /// Patterns the CSR subject must match, at most 255 characters: a DN component such as
    /// <c>O=Example Corp</c>, or a DNS name that the CN must equal or fall under. Left out, the
    /// subject is unrestricted.
    /// </summary>
    public string? SubjectRestriction { get; set; }
    /// <summary>
    /// DNS-name patterns every SAN in the CSR must equal or fall under, at most 500 characters. Left
    /// out, the SANs are unrestricted.
    /// </summary>
    public string? SANRestriction { get; set; }
    /// <summary>
    /// The only enrollment protocol the token is accepted on: <c>QR</c> (the public enrollment
    /// page and its link) or <c>SCEP</c> (the challenge password), compared without case. Left
    /// out or empty, the token is accepted on both. Any other name is refused: nothing else reads
    /// an enrollment token.
    /// </summary>
    public string? Protocol { get; set; }
    /// <summary>
    /// The request profile the public enrollment page holds requests to (name rules and approval);
    /// left out, the CA's default is taken. Must be bound to no CA or to the token's. Refused for a
    /// SCEP token.
    /// </summary>
    public Guid? RequestProfileId { get; set; }
    /// <summary>
    /// The certificate profile the public enrollment page issues under; left out, the CA's
    /// default is taken. Refused for a SCEP token.
    /// </summary>
    public Guid? CertProfileId { get; set; }
    /// <summary>
    /// The signing profile the public enrollment page issues with; left out, the CA's default is
    /// taken. It must issue from the token's CA, and without a scope it names that CA. For a SCEP
    /// token it only names the CA.
    /// </summary>
    public Guid? SigningProfileId { get; set; }
    /// <summary>An optional name, at most 100 characters, to tell the token apart in the list.</summary>
    public string? Name { get; set; }
    /// <summary>
    /// Where the token is accepted: <c>Ca</c> (one CA) for any token; <c>Space</c> (every CA of
    /// one space) and <c>Instance</c> (the CAs in no space) for a SCEP token only. Left out, the
    /// selected profiles name the CA.
    /// </summary>
    public EnrollmentTokenScope? Scope { get; set; }
    /// <summary>The CA id for scope <c>Ca</c>, the space id for scope <c>Space</c>; left out for <c>Instance</c>.</summary>
    public Guid? ScopeId { get; set; }
}
