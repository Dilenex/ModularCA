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
/// A short address with no row of its own (EST_SHORT, EST_WELLKNOWN, OCSP_SHORT, ...) follows its
/// long form's row, keeping its own count; a name with neither runs on its built-in default.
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
    /// Lists the per-protocol rate limits in effect, ordered by protocol name.
    /// </summary>
    /// <remarks>
    /// <para>
    /// One entry for each protocol with a stored limit: <c>id</c>, <c>protocol</c> (in the
    /// spelling the limiter uses, such as <c>EST</c>, <c>ACME_SHORT</c> or <c>Integration</c>),
    /// <c>maxRequests</c> and <c>windowMinutes</c> (per source address), and <c>updatedAt</c>. A
    /// short address with no entry of its own (such as <c>OCSP_SHORT</c>, or <c>EST_WELLKNOWN</c>)
    /// follows its long form's entry (<c>OCSP</c>, <c>EST</c>) with a count of its own; a protocol
    /// with neither runs on its built-in default.
    /// </para>
    /// <para>
    /// A stored limit under a name no protocol uses, or a second one for a protocol in other
    /// letter case that is not the one in effect, is left out, so the list can be sent back to
    /// <c>PUT</c> as it is. Such limits restrict nothing, are named in a server log warning when
    /// the limits are first read, and are removed with <c>DELETE</c> by their stored name.
    /// </para>
    /// </remarks>
    /// <returns>The limits in effect.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(List<ProtocolRateLimitEntity>), 200)]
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
    /// Creates or updates the rate limits of one or more protocols.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body is an object keyed by protocol name, each value
    /// <c>{ maxRequests, windowMinutes }</c>, either left out or null to keep the stored value:
    /// <c>{ "ACME": { "maxRequests": 300, "windowMinutes": 1 } }</c>. A protocol not in the body
    /// is left alone; remove a limit with <c>DELETE</c>. Names are matched without regard to case
    /// and stored in the limiter's spelling. The protocols are <c>EST</c>, <c>SCEP</c>,
    /// <c>CMP</c>, <c>MSAE</c>, <c>ACME</c>, <c>OCSP</c>, <c>TSA</c>, <c>CRL</c>, <c>CA</c>, each
    /// also with a <c>_SHORT</c> form for its short route, <c>EST_WELLKNOWN</c>,
    /// <c>PUBLIC_ENROLL</c>, <c>Integration</c> and <c>HEALTH</c>. A change applies at once.
    /// </para>
    /// <para>
    /// The whole body is checked before anything is stored: 400 for an empty body, an unknown
    /// protocol (the answer lists the known ones), a null entry, a value below 1, and a protocol
    /// named twice in different case. Needs a step-up token for <c>update-config</c>; 503 unless
    /// the instance is in full mode. Writes a <c>RateLimitPolicyUpdated</c> audit record. Answers
    /// <c>{ message, protocols }</c>.
    /// </para>
    /// </remarks>
    /// <param name="request">The limits to set, by protocol name.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(RateLimitPolicyUpdateResult), 200)]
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
    /// Removes the stored row with exactly this name (case matters). The protocol then follows
    /// what it follows with no row: a short address its long form's row when there is one, anything
    /// else its built-in default. The name is not checked against the known protocols,
    /// so this also removes a row GET does not list: one under a name nothing enforces, or one
    /// that repeats a protocol in another case.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{protocol}")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(RateLimitPolicyRemoved), 200)]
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

        return Ok(new { message = $"Custom limit for '{protocol}' removed. A short address now follows its long form's limit when that has one; anything else uses its built-in default." });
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

/// <summary>The answer to setting per-protocol rate limits.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened.</param>
/// <param name="Protocols">The protocols whose limits were set, in the limiter's spelling.</param>
public sealed record RateLimitPolicyUpdateResult(string Message, IReadOnlyList<string> Protocols);

/// <summary>The answer to removing a protocol's stored rate limit.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What the protocol follows now.</param>
public sealed record RateLimitPolicyRemoved(string Message);
