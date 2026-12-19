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
/// Admin endpoints for managing enrollment credentials: the tokens the public enrollment page and
/// SCEP accept, and CMP shared secrets.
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
    /// it across, inside their <see cref="SpaceFence"/>. Holding it on one CA of a space opens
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
    /// One page of the enrollment tokens and CMP credentials the caller may manage
    /// (<see cref="ManageScopeAsync"/>), newest first, as
    /// <c>{ items, totalCount, page, pageSize, totalPages }</c>, filtered and counted in the
    /// database: the usable ones, or with <paramref name="includeInactive"/> the expired, used-up
    /// and revoked ones too.
    /// <para>
    /// The <c>token</c> field is always null: only the hash is stored, so a token is visible
    /// exactly once, in the response to the call that created it.
    /// </para>
    /// <para>
    /// Each item carries <c>status</c> (Active, UsedUp, Expired or Revoked), <c>name</c>,
    /// <c>createdBy</c> (the creator's username, given only to the creator and to a holder of
    /// cert.revoke at system scope, null otherwise), <c>namedTarget</c> (false for a token made
    /// before 0.4.7, which keeps the earlier profile resolution on the public enrollment page),
    /// the names of its CA and profiles, and <c>issued</c>, the number of requests made with it
    /// since 0.4.7 (<see cref="ListRequests"/>).
    /// </para>
    /// <para>
    /// The console's scope narrows what the caller may manage, and never widens it: a
    /// <paramref name="caId"/> view keeps the credentials bound to that CA, and a
    /// <paramref name="spaceId"/> view keeps those bound to the space or to a CA inside it (by
    /// the CA's current space).
    /// </para>
    /// </summary>
    /// <param name="caId">Optional CA view: only the credentials bound to this CA.</param>
    /// <param name="spaceId">Optional space view: the credentials of this space and of its CAs. The pre-0.4.0 <c>tenantId</c> is refused (400).</param>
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
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, 100);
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
        var tokens = await query.OrderByDescending(t => t.CreatedAt).ThenBy(t => t.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync();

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
        return Ok(new { items, totalCount, page, pageSize, totalPages = (int)Math.Ceiling(totalCount / (double)pageSize) });
    }

    /// <summary>
    /// The certificate requests made with one enrollment token or CMP credential since 0.4.7,
    /// newest first, at most 200: each request's id, subject, status, when it was submitted, and
    /// the serial and expiry of the certificate issued for it, when one was. A credential the
    /// caller may not manage (<see cref="ManageScopeAsync"/>) answers 404 like a missing one.
    /// Requests made before 0.4.7 did not record their token and are not listed.
    /// </summary>
    /// <param name="id">The token's id.</param>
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
    /// What a new enrollment credential at the CA <paramref name="caId"/> starts with, and what it
    /// may name, under the rules <c>POST</c> holds it to (<see cref="EnrollmentTokenRules"/>):
    /// <c>page</c>, the signing, certificate and request profiles a token for the public
    /// enrollment page is given when the request leaves them out, with <c>fromProtocol</c>, the
    /// protocol configuration they were read from (null when none gave them); the signing,
    /// certificate and request profiles it may name; <c>enrollmentPageBase</c>, the address the
    /// enrollment link is built on; <c>scep</c>, why a SCEP challenge password could never be
    /// used there (<c>unavailable</c>, null when nothing lasting stops it), whether SCEP is on
    /// for the CA, and its address; and <c>cmp</c>, the signing profile a CMP credential starts
    /// on, the profiles the CA's CMP configuration issues under, whether CMP is on for the CA and
    /// instance-wide, and its address. 404 for a CA that does not exist, an SSH CA, or one outside
    /// the caller's cert.revoke fence.
    /// </summary>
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
    /// Provision a CMP PBMAC shared-secret credential bound to a
    /// specific <c>senderKID</c> (referenceValue). The plaintext secret is returned
    /// exactly once in the response body — never stored in the clear and never
    /// retrievable via list/GET. Subsequent admin views only show last-4 digits of
    /// the token. Replaces the per-CA <c>CmpSharedSecret</c> single-secret-for-everyone
    /// model.
    /// <para>
    /// The credential is accepted at one CA, the issuer of <c>signingProfileId</c>; CMP issues
    /// under that CA's CMP configuration. A signing profile that issues from no CA is 400
    /// (<c>MCA-CFG-050</c>) for a system administrator and 404 for anyone else. A reference value
    /// a usable credential already has is 409 (<c>MCA-RES-025</c>); an expired, used-up or
    /// revoked credential does not stand in the way. A signing profile of the System Signing CA is
    /// 400 (<c>MCA-CFG-054</c>): that CA issues nothing to a client. An optional <c>name</c> of at most 100
    /// characters is stored for the list. The answer carries <c>clientAddress</c>, the CA's CMP
    /// address (<see cref="ProtocolClientAddress"/>), or null when there is none to give.
    /// </para>
    /// </summary>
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
    /// Generates an enrollment token: for the public enrollment page and its QR code
    /// (<c>protocol</c> QR, or none, which both readers accept) or for use as a SCEP challenge
    /// password (<c>protocol</c> SCEP). The caller needs cert.revoke where the token is accepted.
    /// <para>
    /// Where: <see cref="GenerateEnrollmentTokenRequest.Scope"/> Ca with the CA's id, or without a
    /// scope a signing, certificate or request profile that names the CA. With a scope, a CA,
    /// space or signing profile the caller holds no cert.revoke on answers 404, as a missing one. A token the public
    /// enrollment page accepts is for one CA only (400, <c>MCA-CFG-050</c>), since the profiles
    /// it issues under belong to one; only a SCEP token may be accepted across a space or the
    /// instance's CAs, as before. A token for the System Signing CA is 400 (<c>MCA-CFG-054</c>):
    /// that CA issues nothing to a client.
    /// </para>
    /// <para>
    /// What it issues under: a token the public enrollment page accepts names a signing, a
    /// certificate and a request profile, and the page issues under exactly those. Each one the
    /// request leaves out is taken from the CA's protocol settings
    /// (<see cref="EnrollmentTokenRules.PageDefaultsAsync"/>); a request that names a request
    /// profile and leaves the certificate profile out gets the one that request profile leads to.
    /// One the settings do not give is 400 (<c>MCA-CFG-052</c>). A signing profile that does not issue from the CA's current
    /// certificate, and a certificate profile outside the CA's scope, a CA profile or one kept for
    /// the system's own certificates, are 400 (<c>MCA-CFG-051</c>); a request profile that does
    /// not exist or is bound to another CA is 400 (<c>MCA-CFG-039</c>), and one that designates
    /// certificate profiles but not the token's is 400 (<c>MCA-CFG-022</c>, the console's rule,
    /// <see cref="EnrollmentTokenRules.CertProfileRefusalAsync"/>). A SCEP token issues under
    /// the CA's SCEP configuration and names no profile: a certificate or request profile in the
    /// request is 400 (<c>MCA-CFG-051</c>), and a signing profile only names the CA. A SCEP token
    /// where SCEP could never run is 400 (<c>MCA-CFG-053</c>, see
    /// <see cref="EnrollmentTokenRules.ScepUnavailableAsync"/>).
    /// </para>
    /// <para>
    /// A subject or SAN restriction <see cref="ModularCA.Shared.Utils.EnrollmentNameRestriction.RestrictionError"/>
    /// refuses is a 400, and so is a <see cref="GenerateEnrollmentTokenRequest.Protocol"/> nothing
    /// presents a token under (<see cref="EnrollmentTokenService.TryNormalizeProtocol"/>); an
    /// accepted protocol is stored in the spelling of <see cref="EnrollmentTokenService.ConsumedProtocols"/>.
    /// A lifetime that is not above zero and at most ten years, or a name over 100 characters, is
    /// 400 (<c>MCA-REQ-000</c>). Tokens stored before these checks are still listed as recorded
    /// and can be revoked.
    /// </para>
    /// <para>
    /// The answer carries the token, once, with the profiles it names, <c>enrollmentUrl</c> (the
    /// public enrollment page's address on the public HTTPS name, for a token the page accepts)
    /// and <c>clientAddress</c> (the CA's SCEP address, for a SCEP token of one CA); each is null
    /// when there is none to give.
    /// </para>
    /// </summary>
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
    /// Revokes an enrollment token or CMP shared secret so it is no longer accepted, and records
    /// when. An expired or used-up row may be revoked too. Requires the <c>CaOperator</c> policy;
    /// a credential the caller may not manage (<see cref="ManageScopeAsync"/>) answers 404 like a
    /// missing one.
    /// </summary>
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
/// Request body for provisioning a CMP PBMAC shared secret.
/// </summary>
public class GenerateCmpSharedSecretRequest
{
    /// <summary>The CMP <c>senderKID</c> / referenceValue the client will present.</summary>
    public string ReferenceValue { get; set; } = string.Empty;
    /// <summary>Lifetime of the secret in hours; null means 30 days.</summary>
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

/// <summary>Request body for generating an enrollment token.</summary>
public class GenerateEnrollmentTokenRequest
{
    /// <summary>Lifetime of the token in hours; null means 24.</summary>
    public double? ExpiresInHours { get; set; }
    /// <summary>How many enrollments the token allows; null means one, zero or less means unlimited.</summary>
    public int? MaxUses { get; set; }
    /// <summary>
    /// Patterns the CSR subject must match, at most 255 characters: a DN component such as
    /// <c>O=Acme Corp</c>, or a DNS name that the CN must equal or fall under. Null leaves the subject
    /// unrestricted. See <see cref="ModularCA.Shared.Utils.EnrollmentNameRestriction"/>.
    /// </summary>
    public string? SubjectRestriction { get; set; }
    /// <summary>
    /// DNS-name patterns every SAN in the CSR must equal or fall under, at most 500 characters. Null
    /// leaves the SANs unrestricted. See <see cref="ModularCA.Shared.Utils.EnrollmentNameRestriction"/>.
    /// </summary>
    public string? SANRestriction { get; set; }
    /// <summary>
    /// The only enrollment protocol the token is accepted on: <c>QR</c> (the public enrollment
    /// page and its link) or <c>SCEP</c> (the challenge password), compared without case. Null
    /// or empty leaves the token unrestricted, accepted on both. Any other name is refused:
    /// nothing else reads an enrollment token.
    /// </summary>
    public string? Protocol { get; set; }
    /// <summary>
    /// The request profile the public enrollment page holds requests to; null takes the CA's
    /// default (<see cref="EnrollmentTokenRules.PageDefaultsAsync"/>). Must be bound to no CA or
    /// to the token's. Refused for a SCEP token.
    /// </summary>
    public Guid? RequestProfileId { get; set; }
    /// <summary>
    /// The certificate profile the public enrollment page issues under; null takes the CA's
    /// default. Refused for a SCEP token.
    /// </summary>
    public Guid? CertProfileId { get; set; }
    /// <summary>
    /// The signing profile the public enrollment page issues with; null takes the CA's default.
    /// It must issue from the token's CA, and without a scope it names that CA. For a SCEP token
    /// it only names the CA.
    /// </summary>
    public Guid? SigningProfileId { get; set; }
    /// <summary>An optional name, at most 100 characters, to tell the token apart in the list.</summary>
    public string? Name { get; set; }
    /// <summary>
    /// Where the token is accepted: <see cref="EnrollmentTokenScope.Ca"/> for any token;
    /// <see cref="EnrollmentTokenScope.Space"/> and <see cref="EnrollmentTokenScope.Instance"/>
    /// for a SCEP token only. Null leaves it to the selected profiles.
    /// </summary>
    public EnrollmentTokenScope? Scope { get; set; }
    /// <summary>The space id for <see cref="EnrollmentTokenScope.Space"/>, the CA id for <see cref="EnrollmentTokenScope.Ca"/>.</summary>
    public Guid? ScopeId { get; set; }
}
