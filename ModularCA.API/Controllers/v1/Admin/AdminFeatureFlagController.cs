using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing feature flags that control optional system behaviors.
/// </summary>
[ApiController]
[Route("api/v1/admin/features")]
[Authorize(Policy = "SystemOperator")]
[NodeRole(ProcessRole.Control)]
public class AdminFeatureFlagController(
    ModularCADbContext db,
    IAuditService audit,
    ICurrentUserService currentUser,
    IFeatureFlagService featureFlagService) : ControllerBase
{
    /// <summary>
    /// Returns all feature flags with their current state and metadata.
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(List<FeatureFlagItem>), 200)]
    public async Task<IActionResult> GetAll()
    {
        var flags = await db.FeatureFlags
            .AsNoTracking()
            .OrderBy(f => f.Name)
            .Select(f => new { f.Name, f.Enabled, f.Value, f.Description, f.RequiresRestart })
            .ToListAsync();
        return Ok(flags);
    }

    /// <summary>
    /// Returns a single feature flag by name.
    /// </summary>
    [HttpGet("{name}")]
    [ProducesResponseType(typeof(FeatureFlagItem), 200)]
    public async Task<IActionResult> GetByName(string name)
    {
        var flag = await db.FeatureFlags.AsNoTracking().FirstOrDefaultAsync(f => f.Name == name);
        if (flag == null)
            return NotFound(new { error = $"Feature flag '{name}' not found" });
        return Ok(new { flag.Name, flag.Enabled, flag.Value, flag.Description, flag.RequiresRestart });
    }

    /// <summary>
    /// Turns a feature flag on or off and sets its optional value.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>name</c> is the flag's name as the list gives it, such as <c>ACME.Enabled</c>,
    /// <c>OCSP.Enabled</c>, <c>Syslog.Enabled</c> (syslog forwarding), <c>EventLog.Enabled</c>
    /// (the Windows Event Log) or <c>Metrics.Enabled</c> (the Prometheus metrics endpoint), and is
    /// matched exactly. The body is <c>{ enabled, value }</c>; <c>enabled</c> is always written,
    /// and <c>value</c> left out or null keeps the stored value. A flag takes effect at once,
    /// except one the list marks <c>requiresRestart</c>, which takes effect when the service next
    /// starts.
    /// </para>
    /// <para>
    /// 404 for an unknown flag. A flag can turn off log forwarding or metrics, so a change needs a
    /// step-up token for <c>update-feature-flag</c>, issued for this flag; 503 unless the instance
    /// is in full mode. Writes a <c>FeatureFlagUpdated</c> audit record with the state before and
    /// after. Answers <c>{ name, enabled, value, requiresRestart }</c>.
    /// </para>
    /// </remarks>
    /// <param name="name">The flag's name.</param>
    /// <param name="request">The new state and value.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{name}")]
    [RequireStepUp(StepUpOps.UpdateFeatureFlag, "name")]
    [ProducesResponseType(typeof(FeatureFlagUpdateResult), 200)]
    public async Task<IActionResult> Update(string name, [FromBody] FeatureFlagUpdateRequest request)
    {
        var flag = await db.FeatureFlags.FirstOrDefaultAsync(f => f.Name == name);
        if (flag == null)
            return NotFound(new { error = $"Feature flag '{name}' not found" });

        var oldEnabled = flag.Enabled;
        flag.Enabled = request.Enabled;
        if (request.Value != null)
            flag.Value = request.Value;
        await db.SaveChangesAsync();

        // Invalidate the in-memory cache so the middleware and other consumers pick up the change immediately.
        featureFlagService.InvalidateCache();

        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(AuditActionType.FeatureFlagUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "FeatureFlag", name, new { name, flag.Enabled, OldEnabled = oldEnabled, flag.Value },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { flag.Name, flag.Enabled, flag.Value, flag.RequiresRestart });
    }
}

/// <summary>Request body for updating a feature flag.</summary>
public class FeatureFlagUpdateRequest
{
    /// <summary>The flag's new state.</summary>
    public bool Enabled { get; set; }
    /// <summary>The flag's optional setting, as text (a port, an address, an interval and so on); null keeps the current value.</summary>
    public string? Value { get; set; }
}

/// <summary>A feature flag: its name, state, optional value, description and whether a change waits for a restart.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Name">The flag's name, such as <c>ACME.Enabled</c>.</param>
/// <param name="Enabled">Whether the flag is on.</param>
/// <param name="Value">The flag's optional setting, as text; null when it has none.</param>
/// <param name="Description">What the flag controls; null when none is stored.</param>
/// <param name="RequiresRestart">Whether a change takes effect only when the service next starts.</param>
public sealed record FeatureFlagItem(string Name, bool Enabled, string? Value, string? Description, bool RequiresRestart);

/// <summary>A feature flag as it stands after a change.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Name">The flag's name.</param>
/// <param name="Enabled">Whether the flag is now on.</param>
/// <param name="Value">The flag's optional setting, as text; null when it has none.</param>
/// <param name="RequiresRestart">Whether the change takes effect only when the service next starts.</param>
public sealed record FeatureFlagUpdateResult(string Name, bool Enabled, string? Value, bool RequiresRestart);
