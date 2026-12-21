using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.API.Filters;
using ModularCA.API.Startup;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services.Settings;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Utils;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// What the console needs to say, beside each setting, where it is kept and when a change to it
/// takes effect, and the one secret the console replaces without being told a value: the JWT
/// secret. It describes settings and never returns a value: the values are the settings
/// endpoints' (<c>/api/v1/admin/config</c>), which redact what they must.
/// </summary>
[ApiController]
[Route("api/v1/admin/settings")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminSettingsController(
    SettingsPersistence persistence,
    EnvVarConfigOverlay environment,
    ISettingsStore store,
    ICurrentUserService currentUser) : ControllerBase
{
    /// <summary>
    /// Every setting: its key, whether it is kept in the database or in this host's file, whether
    /// a change takes effect at once or at the next start, and where the value in force comes
    /// from (the database, the built-in default, the environment or the file). Also the keys of
    /// secrets stored since this node started, which it takes up at its next start.
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(SettingsOverview), 200)]
    public IActionResult Describe()
    {
        var snapshot = persistence.Snapshot;
        return Ok(new
        {
            storeInUse = persistence.StoreInUse,
            revision = snapshot?.Revision ?? 0,
            movedAt = snapshot?.ImportedAt,
            waitingForRestart = persistence.WaitingForRestart,
            settings = SettingsDescriptions.Describe(snapshot, environment.EnvSourcedPaths),
        });
    }

    /// <summary>
    /// Replaces the JWT secret with a new random one, stored wrapped by the signer. No value is
    /// taken and none is returned. This node keeps signing and accepting sessions with the
    /// secret it started with; each node uses the new one from its next start, when access
    /// tokens signed with the old one are refused. Requires step-up MFA
    /// (<c>rotate-jwt-secret</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("jwt-secret/rotate")]
    [RequireStepUp(StepUpOps.RotateJwtSecret)]
    [ProducesResponseType(typeof(SettingsJwtSecretRotated), 200)]
    [ProducesResponseType(409)]
    [ProducesResponseType(503)]
    public async Task<IActionResult> RotateJwtSecret()
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var actor = new SettingsActor(currentUser.User.Id, currentUser.User.Username, HttpContext.Connection.RemoteIpAddress?.ToString());
        try
        {
            var version = await persistence.RotateJwtSecretAsync(store, actor, HttpContext.RequestAborted);
            return Ok(new
            {
                message = "A new JWT secret is stored. It is used from each node's next start.",
                version,
                waitingForRestart = true,
            });
        }
        catch (SettingsRefusedException ex)
        {
            // The signer being locked or out of reach passes; the other refusals are how this node is set up.
            return StatusCode(ex.Reason is SettingsRefusal.SignerRefused or SettingsRefusal.Busy ? 503 : 409, new { error = ex.Message });
        }
    }
}

/// <summary>
/// Every setting with where it is kept, when a change takes effect and where the value in force
/// comes from, as <c>GET /api/v1/admin/settings</c> answers. No value is returned.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="StoreInUse">Whether the settings are kept in the database (they were moved there).</param>
/// <param name="Revision">The settings store's revision; 0 when nothing is stored.</param>
/// <param name="MovedAt">When the settings were moved into the database; null when they have not been.</param>
/// <param name="WaitingForRestart">The keys of secrets stored since this node started, which it takes up at its next start.</param>
/// <param name="Settings">Each setting's key, place, reload behavior and source.</param>
public sealed record SettingsOverview(
    bool StoreInUse,
    long Revision,
    DateTime? MovedAt,
    IReadOnlyList<string> WaitingForRestart,
    IReadOnlyList<SettingDescription> Settings);

/// <summary>The answer to replacing the JWT secret.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened and when the new secret is used.</param>
/// <param name="Version">The stored secret's new version.</param>
/// <param name="WaitingForRestart">Always true: each node uses the new secret from its next start.</param>
public sealed record SettingsJwtSecretRotated(string Message, int Version, bool WaitingForRestart);
