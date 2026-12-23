using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for viewing and managing certificate quota limits per CA.
/// Quotas are configured on the CA's admin group and enforce a maximum number of
/// active certificates that can be issued through that CA.
/// </summary>
[ApiController]
[Route("api/v1/admin/quotas")]
[Authorize(Policy = "SystemOperator")]
[NodeRole(ProcessRole.Control)]
public class AdminQuotaController(
    ModularCADbContext db,
    IQuotaService quotaService,
    IAuditService audit,
    ICurrentUserService currentUser) : ControllerBase
{
    /// <summary>
    /// Returns quota usage summaries for all enabled CAs, including issued counts,
    /// remaining capacity, and warning/exceeded status.
    /// The caller sees the CAs inside their space fence; an instance-wide caller sees all.
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(QuotaUsageSummary), 200)]
    public async Task<IActionResult> GetAllQuotas()
    {
        var summary = await quotaService.GetUsageSummaryAsync();
        var fence = SpaceFence.From(HttpContext, Capabilities.CaManage);
        if (!fence.InstanceWide)
        {
            var accessibleCaIds = await db.CertificateAuthorities
                .Where(fence.Predicate<Shared.Entities.CertificateAuthorityEntity>(ca => ca.SpaceId))
                .Select(ca => ca.Id)
                .ToListAsync();
            var accessibleCaIdSet = new HashSet<Guid>(accessibleCaIds);
            summary.CaQuotas = summary.CaQuotas.Where(q => accessibleCaIdSet.Contains(q.CaId)).ToList();
            summary.TotalIssuedCertificates = summary.CaQuotas.Sum(q => q.IssuedCount);
            summary.ExceededCount = summary.CaQuotas.Count(q => q.IsExceeded);
            summary.WarningCount = summary.CaQuotas.Count(q => !q.IsExceeded && q.MaxCertificates > 0 && q.UsagePercent >= 80);
        }
        return Ok(summary);
    }

    /// <summary>
    /// Returns all spaces with their certificate authorities and each CA's certificate-issuance
    /// quota nested underneath, for the Spaces Policy page, with per-CA issued and
    /// pending usage. Space quotas were removed in 0.4.0; quotas are per CA, on its admin group.
    /// Gated to SystemAdmin (space configuration is admin-only).
    /// <c>instance</c> carries the instance's own CA policy and its CAs (those with no space: the system signing CA, SSH CAs).
    /// Each CA carries <c>notIssuing</c>: null while it issues, otherwise why it does not ("Not issuing:
    /// Example Root is disabled."), whether it is disabled itself, its space is, or a CA above it,
    /// possibly in another space, is disabled or in a disabled space.
    /// </summary>
    [HttpGet("by-space")]
    [Authorize(Policy = "SystemAdmin")]
    [ProducesResponseType(typeof(QuotaBySpace), 200)]
    public async Task<IActionResult> GetQuotasBySpace()
    {
        // Per-CA quota usage (issued/pending computed live), keyed by CaId. Only enabled CAs appear
        // in the summary, so disabled CAs nest with a null quota below.
        var summary = await quotaService.GetUsageSummaryAsync();
        var quotaByCa = summary.CaQuotas.ToDictionary(q => q.CaId);

        var spaces = await db.Spaces
            .AsNoTracking()
            .OrderBy(t => t.Name)
            .ToListAsync();
        var spaceIds = spaces.Select(t => t.Id).ToList();

        // CAs per space and the instance's (exclude soft-deleted), grouped for nesting.
        var cas = await db.CertificateAuthorities
            .AsNoTracking()
            .Where(ca => (ca.SpaceId == null || spaceIds.Contains(ca.SpaceId.Value)) && !ca.IsDeleted)
            .Select(ca => new { ca.Id, ca.SpaceId, ca.Name, ca.Label, ca.Type, ca.IsEnabled, ca.IsSshCa })
            .ToListAsync();
        var service = await CaServiceMap.LoadAsync(db);
        var casBySpace = cas.Where(c => c.SpaceId != null).GroupBy(c => c.SpaceId!.Value).ToDictionary(g => g.Key, g => g.ToList());
        var instanceCas = cas.Where(c => c.SpaceId == null).ToList();

        // Distinct user counts per space (via group memberships) — same source as the space list.
        var userCounts = await db.CaGroupMembers
            .Where(gm => gm.Group.SpaceId != null && spaceIds.Contains(gm.Group.SpaceId.Value))
            .GroupBy(gm => gm.Group.SpaceId!.Value)
            .Select(g => new { SpaceId = g.Key, Count = g.Select(gm => gm.UserId).Distinct().Count() })
            .ToDictionaryAsync(x => x.SpaceId, x => x.Count);
        var instanceUserCount = await db.CaGroupMembers
            .Where(gm => gm.Group.SpaceId == null)
            .Select(gm => gm.UserId).Distinct().CountAsync();

        object CaDto(Guid id, string name, string? label, string? type, bool isEnabled, bool isSshCa)
        {
            var q = quotaByCa.GetValueOrDefault(id);
            return new
            {
                Id = id,
                Name = name,
                Label = label,
                Type = type,
                IsEnabled = isEnabled,
                NotIssuing = isSshCa ? (isEnabled ? null : "Not issuing: this CA is disabled.") : service.StatusOf(id).Sentence(),
                IsSshCa = isSshCa,
                Quota = q == null ? null : new
                {
                    groupId = q.GroupId,
                    maxCertificates = q.MaxCertificates,
                    maxPendingRequests = q.MaxPendingRequests,
                    issuedCount = q.IssuedCount,
                    pendingCount = q.PendingCount,
                    remainingCount = q.RemainingCount,
                    usagePercent = q.UsagePercent,
                    isExceeded = q.IsExceeded
                }
            };
        }

        var instancePolicy = await new EffectivePolicyResolver(db).ResolveAsync(null);
        var instance = new
        {
            instancePolicy.RequireKeyCeremony,
            instancePolicy.CeremonyRequiredApprovals,
            instancePolicy.MaxValidityDays,
            instancePolicy.ValidityCeilingBehavior,
            CaCount = instanceCas.Count,
            UserCount = instanceUserCount,
            IssuedCertificates = instanceCas.Sum(ca => quotaByCa.GetValueOrDefault(ca.Id)?.IssuedCount ?? 0),
            CertificateAuthorities = instanceCas.Select(ca => CaDto(ca.Id, ca.Name, ca.Label, ca.Type, ca.IsEnabled, ca.IsSshCa)).ToList(),
        };

        var spaceDtos = spaces.Select(t =>
        {
            var spaceCas = casBySpace.GetValueOrDefault(t.Id, new());
            var caDtos = spaceCas.Select(ca => CaDto(ca.Id, ca.Name, ca.Label, ca.Type, ca.IsEnabled, ca.IsSshCa)).ToList();

            // Active certificates across the space's CAs.
            var spaceIssued = spaceCas.Sum(ca => quotaByCa.GetValueOrDefault(ca.Id)?.IssuedCount ?? 0);

            return new
            {
                t.Id,
                t.Name,
                t.Slug,
                t.Description,
                t.IsEnabled,
                t.CreatedAt,
                t.MaxValidityDays,
                t.ValidityCeilingBehavior,
                t.RequireKeyCeremony,
                t.CeremonyRequiredApprovals,
                CaCount = spaceCas.Count,
                UserCount = userCounts.GetValueOrDefault(t.Id, 0),
                IssuedCertificates = spaceIssued,
                CertificateAuthorities = caDtos
            };
        }).ToList();

        return Ok(new
        {
            spaces = spaceDtos,
            instance,
            totals = new
            {
                totalSpaces = spaceDtos.Count,
                totalCAs = summary.CaQuotas.Count,
                casAtLimit = summary.ExceededCount,
                casNearLimit = summary.WarningCount
            },
        });
    }

    /// <summary>
    /// Returns detailed quota status for a single CA identified by its ID.
    /// </summary>
    /// <param name="caId">The certificate authority ID.</param>
    [HttpGet("{caId:guid}")]
    [ProducesResponseType(typeof(QuotaStatus), 200)]
    public async Task<IActionResult> GetQuota(Guid caId)
    {
        try
        {
            var status = await quotaService.CheckQuotaAsync(caId);
            return Ok(status);
        }
        catch (InvalidOperationException ex)
        {
            return NotFound(new { error = ex.Message });
        }
    }

    /// <summary>
    /// Sets a CA's issuance quota on its Administrator group.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>maxCertificates</c> caps the CA's active certificates. <c>maxPendingRequests</c> is a soft
    /// cap on its pending certificate requests: a guide value that ModularCA records but does not
    /// enforce. 0 is unlimited, and a negative value is 400. Only a CA's
    /// Administrator group takes a quota (400 for any other group); a group that does not exist is
    /// 404.
    /// </para>
    /// <para>
    /// Saving also clears any limits an older release left on the CA's Operator group, which
    /// otherwise still apply while the Administrator group sets none. Audited as
    /// <c>QuotaUpdated</c> with the old and new values. The answer is the group's <c>id</c>,
    /// <c>name</c>, <c>maxCertificates</c> and <c>maxPendingRequests</c>.
    /// </para>
    /// </remarks>
    /// <param name="groupId">The CA's Administrator group.</param>
    /// <param name="request">The new quota limits.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{groupId:guid}")]
    [ProducesResponseType(typeof(QuotaGroupLimits), 200)]
    public async Task<IActionResult> UpdateQuota(Guid groupId, [FromBody] UpdateQuotaRequest request)
    {
        var group = await db.CaGroups.Include(g => g.Grants).FirstOrDefaultAsync(g => g.Id == groupId);
        if (group == null)
            return NotFound(new { error = "Group not found." });

        if (group.TemplateName != "Administrator")
            return BadRequest(new { error = "Quotas can only be configured on a CA's administrator group." });

        if (request.MaxCertificates < 0)
            return BadRequest(new { error = "MaxCertificates must be 0 (unlimited) or a positive integer." });

        if (request.MaxPendingRequests < 0)
            return BadRequest(new { error = "MaxPendingRequests must be 0 (unlimited) or a positive integer." });

        var oldMaxCerts = group.MaxCertificates;
        var oldMaxPending = group.MaxPendingRequests;

        group.MaxCertificates = request.MaxCertificates;
        group.MaxPendingRequests = request.MaxPendingRequests;
        await ModularCA.Core.Services.QuotaLimits.ClearLegacyAsync(db, group.CertificateAuthorityId);
        await db.SaveChangesAsync();

        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(
            AuditActionType.QuotaUpdated,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "CaGroup",
            groupId.ToString(),
            new
            {
                GroupName = group.Name,
                OldMaxCertificates = oldMaxCerts,
                NewMaxCertificates = request.MaxCertificates,
                OldMaxPendingRequests = oldMaxPending,
                NewMaxPendingRequests = request.MaxPendingRequests
            },
            HttpContext.Connection.RemoteIpAddress?.ToString(), spaceId: group.IsSystemGroup ? null : group.SpaceId);

        return Ok(new
        {
            group.Id,
            group.Name,
            group.MaxCertificates,
            group.MaxPendingRequests
        });
    }
}

/// <summary>
/// Request body for updating certificate quota limits on a CA group.
/// </summary>
public class UpdateQuotaRequest
{
    /// <summary>Maximum certificates that can be issued. 0 = unlimited.</summary>
    public int MaxCertificates { get; set; }

    /// <summary>A soft cap on pending certificate requests: a guide value that ModularCA records but does not enforce. 0 = none.</summary>
    public int MaxPendingRequests { get; set; }
}

/// <summary>Every space with its CAs and each CA's issuance quota, the instance's own CAs, and totals, from <c>GET /api/v1/admin/quotas/by-space</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Spaces"/>
/// <param name="Instance">The instance's own CA policy and its CAs (those with no space).</param>
/// <param name="Totals"/>
public sealed record QuotaBySpace(
    IReadOnlyList<QuotaSpaceItem> Spaces,
    QuotaInstanceItem Instance,
    QuotaTotals Totals);

/// <summary>One space with its CAs and their quotas.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="Slug"/>
/// <param name="Description"/>
/// <param name="IsEnabled"/>
/// <param name="CreatedAt"/>
/// <param name="MaxValidityDays">The validity ceiling in days; 0 for none.</param>
/// <param name="ValidityCeilingBehavior"/>
/// <param name="RequireKeyCeremony"/>
/// <param name="CeremonyRequiredApprovals"/>
/// <param name="CaCount"/>
/// <param name="UserCount">The distinct members of the space's groups.</param>
/// <param name="IssuedCertificates">Active certificates across the space's CAs.</param>
/// <param name="CertificateAuthorities"/>
public sealed record QuotaSpaceItem(
    Guid Id,
    string Name,
    string Slug,
    string? Description,
    bool IsEnabled,
    DateTime CreatedAt,
    int MaxValidityDays,
    ValidityCeilingBehavior ValidityCeilingBehavior,
    bool RequireKeyCeremony,
    int CeremonyRequiredApprovals,
    int CaCount,
    int UserCount,
    int IssuedCertificates,
    IReadOnlyList<QuotaCaItem> CertificateAuthorities);

/// <summary>The instance's own CA policy and its CAs, those with no space.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="RequireKeyCeremony"/>
/// <param name="CeremonyRequiredApprovals"/>
/// <param name="MaxValidityDays">The validity ceiling in days; 0 for none.</param>
/// <param name="ValidityCeilingBehavior"/>
/// <param name="CaCount"/>
/// <param name="UserCount">The distinct members of the instance's groups.</param>
/// <param name="IssuedCertificates">Active certificates across the instance's CAs.</param>
/// <param name="CertificateAuthorities"/>
public sealed record QuotaInstanceItem(
    bool RequireKeyCeremony,
    int CeremonyRequiredApprovals,
    int MaxValidityDays,
    ValidityCeilingBehavior ValidityCeilingBehavior,
    int CaCount,
    int UserCount,
    int IssuedCertificates,
    IReadOnlyList<QuotaCaItem> CertificateAuthorities);

/// <summary>One CA with its issuance quota.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="Label"/>
/// <param name="Type"/>
/// <param name="IsEnabled"/>
/// <param name="NotIssuing">Why the CA does not issue, in a sentence; null while it issues.</param>
/// <param name="IsSshCa"/>
/// <param name="Quota">Its quota and usage; null for a CA the usage summary leaves out, such as a disabled one.</param>
public sealed record QuotaCaItem(
    Guid Id,
    string Name,
    string? Label,
    string? Type,
    bool IsEnabled,
    string? NotIssuing,
    bool IsSshCa,
    QuotaCaUsage? Quota);

/// <summary>A CA's issuance quota and usage.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="GroupId">The CA's Administrator group, which holds the quota.</param>
/// <param name="MaxCertificates">The cap on active certificates; 0 for unlimited.</param>
/// <param name="MaxPendingRequests">The soft cap on pending requests; 0 for none.</param>
/// <param name="IssuedCount"/>
/// <param name="PendingCount"/>
/// <param name="RemainingCount"/>
/// <param name="UsagePercent"/>
/// <param name="IsExceeded"/>
public sealed record QuotaCaUsage(
    Guid? GroupId,
    int MaxCertificates,
    int MaxPendingRequests,
    int IssuedCount,
    int PendingCount,
    int RemainingCount,
    double UsagePercent,
    bool IsExceeded);

/// <summary>Totals over the quotas of every space.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="TotalSpaces"/>
/// <param name="TotalCAs">The enabled CAs in the usage summary.</param>
/// <param name="CasAtLimit">CAs that reached their quota.</param>
/// <param name="CasNearLimit">CAs at 80 percent of their quota or more.</param>
public sealed record QuotaTotals(
    int TotalSpaces,
    int TotalCAs,
    int CasAtLimit,
    int CasNearLimit);

/// <summary>The quota limits saved on a CA's Administrator group.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="MaxCertificates">The cap on active certificates; 0 for unlimited.</param>
/// <param name="MaxPendingRequests">The soft cap on pending requests; 0 for none.</param>
public sealed record QuotaGroupLimits(
    Guid Id,
    string Name,
    int MaxCertificates,
    int MaxPendingRequests);
