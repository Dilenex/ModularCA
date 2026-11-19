using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for LDAP group synchronization and user provisioning.
/// </summary>
[ApiController]
[Route("api/v1/admin/ldap")]
[Authorize(Policy = "SystemOperator")]
[NodeRole(ProcessRole.Control)]
public class AdminLdapController(
    ILdapGroupSyncService syncService,
    SystemConfig config,
    IAuditService audit,
    ICurrentUserService currentUser,
    EnvVarConfigOverlay envOverlay) : ControllerBase
{
    /// <summary>
    /// Triggers a full LDAP group sync for all active users.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("sync")]
    public async Task<IActionResult> SyncAll()
    {
        await currentUser.EnsureLoadedAsync();
        await syncService.SyncAllUsersAsync();

        await audit.LogAsync(
            AuditActionType.LdapSyncTriggered,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "LdapSync", "all",
            new { Scope = "AllUsers" },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "LDAP group sync completed for all active users" });
    }

    /// <summary>
    /// Triggers an LDAP group sync for a single user by ID. Returns 502 without touching memberships
    /// when the directory lookup fails or does not find the user.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("sync/{userId:guid}")]
    public async Task<IActionResult> SyncUser(Guid userId, [FromServices] ILdapGroupProvider groupProvider)
    {
        await currentUser.EnsureLoadedAsync();
        var db = HttpContext.RequestServices.GetRequiredService<ModularCA.Database.ModularCADbContext>();
        var user = await db.Users.FindAsync(userId);
        if (user == null) return NotFound(new { error = "User not found" });

        var groups = await groupProvider.GetUserGroupsAsync(user.Username);
        if (groups == null)
            return StatusCode(502, new { error = $"LDAP group lookup for {user.Username} failed or the user was not found in the directory; no memberships were changed." });
        await syncService.SyncUserGroupsAsync(userId, groups);

        await audit.LogAsync(
            AuditActionType.LdapSyncTriggered,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "User", userId.ToString(),
            new { Scope = "SingleUser", TargetUsername = user.Username, GroupCount = groups.Count },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = $"Synced {groups.Count} groups for user {user.Username}" });
    }

    /// <summary>
    /// The LDAP group-sync settings: whether sync and auto-provisioning are on, the group search base
    /// DN, filter and member attribute, and the group-to-CA-group mapping JSON. Requires the
    /// <c>SystemOperator</c> policy. <c>AutoProvisionUsers</c> and <c>GroupMemberAttribute</c> have
    /// no effect on anything and are returned because they are stored.
    /// </summary>
    [HttpGet("group-mappings")]
    public IActionResult GetGroupMappings()
    {
        return Ok(new
        {
            config.LdapAuth.GroupSyncEnabled,
            config.LdapAuth.AutoProvisionUsers,
            config.LdapAuth.GroupSearchBaseDn,
            config.LdapAuth.GroupSearchFilter,
            config.LdapAuth.GroupMemberAttribute,
            config.LdapAuth.GroupToRoleMappings
        });
    }

    /// <summary>
    /// Updates LDAP group-to-role mapping configuration. Requires step-up MFA (the same
    /// <see cref="StepUpOps.UpdateConfig"/> token as the LDAP config save). Mappings that target a
    /// system or privilege-controlled group are rejected with 400 unless already stored unchanged.
    /// Changing the group search base, filter or mappings is super-only (403 otherwise), as on the
    /// LDAP config save; others may toggle GroupSyncEnabled and AutoProvisionUsers. A save by a super
    /// rewrites mapping targets still naming a space group by its pre-0.4.0 <c>org-</c> name.
    /// A field left null keeps its value. <c>AutoProvisionUsers</c> is stored and has no effect.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("group-mappings")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateGroupMappings([FromBody] UpdateGroupMappingsRequest request,
        [FromServices] IControlledUserCeremonyService controlledUsers)
    {
        await currentUser.EnsureLoadedAsync();
        var identityChanged =
            (request.GroupSearchBaseDn != null && request.GroupSearchBaseDn.Trim() != config.LdapAuth.GroupSearchBaseDn)
            || (request.GroupSearchFilter != null && request.GroupSearchFilter != config.LdapAuth.GroupSearchFilter)
            || (request.GroupToRoleMappings != null && request.GroupToRoleMappings != config.LdapAuth.GroupToRoleMappings);
        if (identityChanged && (currentUser.User == null || !await controlledUsers.IsSuperAsync(currentUser.User.Id)))
            return StatusCode(403, new { error = AdminConfigController.LdapIdentitySuperOnly });
        if (request.GroupToRoleMappings != null
            && await syncService.ValidateMappingsAsync(request.GroupToRoleMappings, config.LdapAuth.GroupToRoleMappings) is { } mappingError)
            return BadRequest(new { error = mappingError });
        if (request.GroupSyncEnabled.HasValue)
            config.LdapAuth.GroupSyncEnabled = request.GroupSyncEnabled.Value;
        if (request.AutoProvisionUsers.HasValue)
            config.LdapAuth.AutoProvisionUsers = request.AutoProvisionUsers.Value;
        if (request.GroupSearchBaseDn != null)
        {
            var dn = request.GroupSearchBaseDn.Trim();
            if (string.IsNullOrWhiteSpace(dn) || !dn.Contains('='))
                return BadRequest(new { error = "GroupSearchBaseDn must be a valid DN (non-empty and contain at least one '=' sign, e.g. 'ou=Groups,dc=example,dc=com')." });
            config.LdapAuth.GroupSearchBaseDn = dn;
        }
        if (request.GroupSearchFilter != null)
        {
            var filter = request.GroupSearchFilter;
            if (!filter.Contains("{0}"))
                return BadRequest(new { error = "GroupSearchFilter must contain a {0} placeholder, which is replaced with the user's DN." });
            if (filter.Count(c => c == '{') != filter.Count(c => c == '}'))
                return BadRequest(new { error = "GroupSearchFilter has unbalanced braces." });
            if (filter.Count(c => c == '(') != filter.Count(c => c == ')'))
                return BadRequest(new { error = "GroupSearchFilter has unbalanced parentheses." });
            config.LdapAuth.GroupSearchFilter = filter;
        }
        if (request.GroupToRoleMappings != null)
        {
            try { JsonSerializer.Deserialize<Dictionary<string, string>>(request.GroupToRoleMappings); }
            catch (JsonException) { return BadRequest(new { error = "GroupToRoleMappings must be valid JSON (Dictionary<string, string>)." }); }
            config.LdapAuth.GroupToRoleMappings = request.GroupToRoleMappings;
        }
        if (currentUser.User != null && await controlledUsers.IsSuperAsync(currentUser.User.Id))
            config.LdapAuth.GroupToRoleMappings = await syncService.RewriteRenamedSpaceGroupsAsync(config.LdapAuth.GroupToRoleMappings);

        await PersistConfigAsync();

        await audit.LogAsync(
            AuditActionType.LdapMappingUpdated,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "LdapGroupMappings", null,
            new
            {
                GroupSyncEnabled = request.GroupSyncEnabled,
                AutoProvisionUsers = request.AutoProvisionUsers,
                GroupSearchBaseDn = request.GroupSearchBaseDn,
                GroupSearchFilterUpdated = request.GroupSearchFilter != null,
                GroupToRoleMappingsUpdated = request.GroupToRoleMappings != null
            },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "Group mappings updated" });
    }

    /// <summary>
    /// Serializes the current in-memory configuration to config.yaml on disk through
    /// <see cref="ModularCA.Shared.Utils.ConfigYamlWriter"/> (no <c>DB</c> section, written in place
    /// so the file keeps its owner, group and mode). Silently ignores write failures (e.g.
    /// read-only filesystem in containers). A request without the settings services
    /// (<see cref="SettingsServicesMissingException"/>) is not such a failure and is not ignored:
    /// it fails the request.
    /// </summary>
    private async Task PersistConfigAsync()
    {
        try
        {
            await ConfigSave.SaveAsync(HttpContext, config, envOverlay, currentUser);
        }
        catch (Exception ex) when (ex is not SettingsServicesMissingException)
        {
            // The file may be read-only (container deployments); the change still applies in memory.
            Serilog.Log.Warning(ex, "The LDAP settings were changed in memory and could not be saved.");
        }
    }
}

/// <summary>Request body for updating the LDAP group-sync settings. Each field left null keeps its current value.</summary>
public class UpdateGroupMappingsRequest
{
    /// <summary>Whether CA group memberships are synced from LDAP group membership.</summary>
    public bool? GroupSyncEnabled { get; set; }
    /// <summary>
    /// Stored, and has no effect: an LDAP sign-in never creates an account
    /// (<see cref="LdapAuthConfig.AutoProvisionUsers"/>).
    /// </summary>
    public bool? AutoProvisionUsers { get; set; }

    /// <summary>DN under which groups are searched, e.g. <c>ou=Groups,dc=example,dc=com</c>. Changing it is super-only.</summary>
    [StringLength(1024)]
    public string? GroupSearchBaseDn { get; set; }

    /// <summary>LDAP filter for the user's groups; must contain <c>{0}</c>, which stands for the user's DN, and balanced braces and parentheses. Changing it is super-only.</summary>
    [StringLength(1024)]
    public string? GroupSearchFilter { get; set; }

    /// <summary>
    /// JSON object mapping LDAP group DNs to CA group names, e.g.
    /// <c>{"CN=CA-Admins,DC=example,DC=com": "my-ca-admin"}</c>. Targets that are system or
    /// privilege-controlled groups are refused unless already stored. Changing it is super-only.
    /// </summary>
    public string? GroupToRoleMappings { get; set; }
}
