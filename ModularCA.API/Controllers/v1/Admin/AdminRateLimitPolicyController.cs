using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing per-protocol rate-limit policy. Rows are keyed by
/// protocol name (EST, SCEP, CMP, ACME, OCSP, TSA, CRL, CA, Integration, HEALTH, ...).
/// Missing rows cause the middleware to fall back to its built-in defaults.
/// </summary>
[ApiController]
[Route("api/v1/admin/rate-limit-policy")]
[Authorize(Policy = "SystemOperator")]
[NodeRole(ProcessRole.Control)]
public class AdminRateLimitPolicyController(
    ModularCADbContext db,
    IProtocolRateLimitService policyService,
    IAuditService audit,
    ICurrentUserService currentUser) : ControllerBase
{
    /// <summary>
    /// Returns the rate-limit rows that are in effect: one per protocol the middleware has a
    /// bucket for, named in the middleware's spelling, ordered by name. A stored row under a name
    /// nothing enforces, or one that repeats a protocol in another case and is not the one in
    /// effect (<see cref="ModularCA.Core.Services.ProtocolRateLimitService.Resolve"/>), is left
    /// out: PUT refuses such a name, and the console sends back every row it was given, so
    /// returning one made every save fail. Those rows stay stored, limit nothing, are named in a
    /// warning when the policy is first read, and are removed with DELETE by their stored name.
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> List()
    {
        var rows = await db.ProtocolRateLimits
            .AsNoTracking()
            .ToListAsync();
        var effective = ModularCA.Core.Services.ProtocolRateLimitService
            .Resolve(rows, ModularCA.API.Middleware.ProtocolRateLimitMiddleware.CanonicalProtocolOrNull)
            .Effective
            .Select(e => new ProtocolRateLimitEntity
            {
                Id = e.Row.Id,
                Protocol = e.Protocol,
                MaxRequests = e.Row.MaxRequests,
                WindowMinutes = e.Row.WindowMinutes,
                UpdatedAt = e.Row.UpdatedAt,
            })
            .OrderBy(r => r.Protocol, StringComparer.Ordinal)
            .ToList();
        return Ok(effective);
    }

    /// <summary>
    /// Bulk upsert — each entry in the body is created or updated by protocol name.
    /// Protocols not present in the body are left alone (use DELETE for removal). A name the
    /// rate-limit middleware has no bucket for
    /// (<see cref="ModularCA.API.Middleware.ProtocolRateLimitMiddleware.KnownProtocols"/>) is a
    /// 400 and nothing is stored: such a row limits nothing, so a misspelled name used to be
    /// accepted and audited while the protocol stayed on its old limit. Names are matched without
    /// case, as the middleware matches them, and stored in the middleware's spelling; a name given
    /// twice in different case is a 400. The whole body is checked before any row is touched.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> Update([FromBody] Dictionary<string, RateLimitUpdateRequest> request)
    {
        if (request == null || request.Count == 0)
            return BadRequest(new { error = "Body must contain at least one protocol entry." });

        var updates = new Dictionary<string, RateLimitUpdateRequest>(StringComparer.OrdinalIgnoreCase);
        foreach (var (protocol, values) in request)
        {
            if (string.IsNullOrWhiteSpace(protocol))
                return BadRequest(new { error = "Protocol name must not be empty." });
            if (!ModularCA.API.Middleware.ProtocolRateLimitMiddleware.TryGetKnownProtocol(protocol, out var canonical))
                return BadRequest(new
                {
                    error = $"Unknown protocol '{protocol}'. Known protocols: "
                        + string.Join(", ", ModularCA.API.Middleware.ProtocolRateLimitMiddleware.KnownProtocols) + "."
                });
            if (values == null)
                return BadRequest(new { error = $"The entry for '{protocol}' must not be null." });
            if (values.MaxRequests is int mr && mr < 1)
                return BadRequest(new { error = $"MaxRequests for '{protocol}' must be >= 1." });
            if (values.WindowMinutes is int wm && wm < 1)
                return BadRequest(new { error = $"WindowMinutes for '{protocol}' must be >= 1." });
            if (!updates.TryAdd(canonical, values))
                return BadRequest(new { error = $"Protocol '{canonical}' is given more than once." });
        }

        foreach (var (protocol, values) in updates)
        {
            // Without case, so a row stored in another case is updated and not doubled. Where old
            // data holds two rows for one protocol, the one updated is the one in effect (the
            // newest, then the lowest id, as ProtocolRateLimitService.Resolve picks it), and its
            // new UpdatedAt keeps it in effect.
            var lowered = protocol.ToLowerInvariant();
            var existing = await db.ProtocolRateLimits
                .Where(r => r.Protocol.ToLower() == lowered)
                .OrderByDescending(r => r.UpdatedAt)
                .ThenBy(r => r.Id)
                .FirstOrDefaultAsync();
            if (existing == null)
            {
                existing = new ProtocolRateLimitEntity { Protocol = protocol };
                db.ProtocolRateLimits.Add(existing);
            }

            if (values.MaxRequests is int mrv) existing.MaxRequests = mrv;
            if (values.WindowMinutes is int wmv) existing.WindowMinutes = wmv;
            existing.UpdatedAt = DateTime.UtcNow;
        }

        await db.SaveChangesAsync();
        policyService.InvalidateCache();

        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(
            AuditActionType.RateLimitPolicyUpdated,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "ProtocolRateLimit", null,
            new { Protocols = updates.Keys.ToArray() },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "Rate-limit policy updated", protocols = updates.Keys.ToArray() });
    }

    /// <summary>
    /// Removes the stored row with exactly this name (case matters), reverting the protocol to
    /// the middleware's built-in default. The name is not checked against the known protocols,
    /// so this also removes a row GET does not list: one under a name nothing enforces, or one
    /// that repeats a protocol in another case.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{protocol}")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> Delete(string protocol)
    {
        var row = await db.ProtocolRateLimits
            .FirstOrDefaultAsync(r => r.Protocol == protocol);
        if (row == null)
            return NotFound(new { error = $"No custom limit configured for '{protocol}'." });

        db.ProtocolRateLimits.Remove(row);
        await db.SaveChangesAsync();
        policyService.InvalidateCache();

        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(
            AuditActionType.RateLimitPolicyUpdated,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "ProtocolRateLimit", row.Id.ToString(),
            new { Removed = protocol },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = $"Custom limit for '{protocol}' removed — middleware default applies." });
    }
}

/// <summary>Partial-update DTO for a single protocol's rate limits.</summary>
public class RateLimitUpdateRequest
{
    /// <summary>Most requests one source IP may make to the protocol per window; at least 1. Null keeps the stored value.</summary>
    public int? MaxRequests { get; set; }
    /// <summary>Length of the sliding window in minutes; at least 1. Null keeps the stored value.</summary>
    public int? WindowMinutes { get; set; }
}
