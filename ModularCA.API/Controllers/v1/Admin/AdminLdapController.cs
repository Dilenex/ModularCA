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
    ICurrentUserService currentUser) : ControllerBase
{
    /// <summary>
    /// Triggers a full LDAP group sync for all active users.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("sync")]
    [ProducesResponseType(typeof(LdapSyncResult), 200)]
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
    [ProducesResponseType(typeof(LdapSyncResult), 200)]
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
    [ProducesResponseType(typeof(LdapGroupMappingSettings), 200)]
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
    /// Changes the LDAP group-sync settings: whether it runs, where groups are found, and which
    /// LDAP group maps to which group.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A field left null keeps its value. Changing <c>groupSearchBaseDn</c>,
    /// <c>groupSearchFilter</c> or <c>groupToRoleMappings</c> is for a system super-administrator
    /// only (403 otherwise), as on the LDAP settings save, since whoever controls the directory
    /// could sign in as any account; anyone with access may switch <c>groupSyncEnabled</c> and
    /// <c>autoProvisionUsers</c>. <c>autoProvisionUsers</c> is stored and has no effect: an LDAP
    /// sign-in never creates an account.
    /// </para>
    /// <para>
    /// <c>groupToRoleMappings</c> must be a JSON object of strings (400 otherwise), and a new or
    /// changed entry may not target a system group or a privileged group (400); an entry stored
    /// before, unchanged, passes, and sync skips such targets. <c>groupSearchBaseDn</c> must be a DN
    /// with at least one <c>=</c>, and <c>groupSearchFilter</c> must contain <c>{0}</c> (the user's
    /// DN) and balanced braces and parentheses (400 otherwise). A save by a system
    /// super-administrator also rewrites any mapping target that names a space group by its
    /// <c>org-</c> name to its <c>space-</c> name, when that group exists.
    /// </para>
    /// <para>
    /// A refused request leaves the running settings as they were. The change applies at once and
    /// is saved with the other settings. A value the settings store refuses answers 400, a save
    /// that kept meeting other changes 409, and a save that fails 500 with a
    /// <c>correlationId</c>; each of these puts back what the request changed. A change the store
    /// took stands even when config.yaml cannot be written or the store cannot be read back
    /// afterwards. 409 when another settings save kept this node's settings for 15 seconds.
    /// Audited as <c>LdapMappingUpdated</c>.
    /// The answer is <c>message</c>.
    /// </para>
    /// </remarks>
    /// <param name="request">The settings to change.</param>
    /// <param name="controlledUsers">Supplied by the server.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("group-mappings")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(LdapGroupMappingsSaved), 200)]
    public async Task<IActionResult> UpdateGroupMappings([FromBody] UpdateGroupMappingsRequest request,
        [FromServices] IControlledUserCeremonyService controlledUsers)
    {
        await currentUser.EnsureLoadedAsync();
        await using var settingsChange = await ConfigSave.BeginAsync(HttpContext, config, currentUser, audit);
        if (settingsChange.Busy is { } busy)
            return busy;
        var identityChanged =
            (request.GroupSearchBaseDn != null && request.GroupSearchBaseDn.Trim() != config.LdapAuth.GroupSearchBaseDn)
            || (request.GroupSearchFilter != null && request.GroupSearchFilter != config.LdapAuth.GroupSearchFilter)
            || (request.GroupToRoleMappings != null && request.GroupToRoleMappings != config.LdapAuth.GroupToRoleMappings);
        if (identityChanged && (currentUser.User == null || !await controlledUsers.IsSuperAsync(currentUser.User.Id)))
            return StatusCode(403, new { error = AdminConfigController.LdapIdentitySuperOnly });
        if (GroupMappingsRequestError(request) is string requestError)
            return BadRequest(new { error = requestError });
        if (request.GroupToRoleMappings != null
            && await syncService.ValidateMappingsAsync(request.GroupToRoleMappings, config.LdapAuth.GroupToRoleMappings) is { } mappingError)
            return BadRequest(new { error = mappingError });

        var mappings = request.GroupToRoleMappings ?? config.LdapAuth.GroupToRoleMappings;
        if (currentUser.User != null && await controlledUsers.IsSuperAsync(currentUser.User.Id))
            mappings = await syncService.RewriteRenamedSpaceGroupsAsync(mappings);

        if (request.GroupSyncEnabled.HasValue)
            config.LdapAuth.GroupSyncEnabled = request.GroupSyncEnabled.Value;
        if (request.AutoProvisionUsers.HasValue)
            config.LdapAuth.AutoProvisionUsers = request.AutoProvisionUsers.Value;
        if (request.GroupSearchBaseDn != null)
            config.LdapAuth.GroupSearchBaseDn = request.GroupSearchBaseDn.Trim();
        if (request.GroupSearchFilter != null)
            config.LdapAuth.GroupSearchFilter = request.GroupSearchFilter;
        config.LdapAuth.GroupToRoleMappings = mappings;
        if (await settingsChange.SaveAsync() is { } refused)
            return refused;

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
    /// Why the group-sync settings in <paramref name="request"/> cannot be stored, or null when
    /// they can: a group search base that is not a DN, a group filter without <c>{0}</c> or with
    /// unbalanced braces or parentheses, or mappings that are not a JSON object of strings.
    /// </summary>
    private static string? GroupMappingsRequestError(UpdateGroupMappingsRequest request)
    {
        if (request.GroupSearchBaseDn != null)
        {
            var dn = request.GroupSearchBaseDn.Trim();
            if (string.IsNullOrWhiteSpace(dn) || !dn.Contains('='))
                return "GroupSearchBaseDn must be a valid DN (non-empty and contain at least one '=' sign, e.g. 'ou=Groups,dc=example,dc=com').";
        }
        if (request.GroupSearchFilter is string filter)
        {
            if (!filter.Contains("{0}"))
                return "GroupSearchFilter must contain a {0} placeholder, which is replaced with the user's DN.";
            if (filter.Count(c => c == '{') != filter.Count(c => c == '}'))
                return "GroupSearchFilter has unbalanced braces.";
            if (filter.Count(c => c == '(') != filter.Count(c => c == ')'))
                return "GroupSearchFilter has unbalanced parentheses.";
        }
        if (request.GroupToRoleMappings != null)
        {
            try { JsonSerializer.Deserialize<Dictionary<string, string>>(request.GroupToRoleMappings); }
            catch (JsonException) { return "GroupToRoleMappings must be valid JSON (Dictionary<string, string>)."; }
        }
        return null;
    }
}

/// <summary>Request body for updating the LDAP group-sync settings. Each field left null keeps its current value.</summary>
public class UpdateGroupMappingsRequest
{
    /// <summary>Whether CA group memberships are synced from LDAP group membership.</summary>
    public bool? GroupSyncEnabled { get; set; }
    /// <summary>
    /// Stored, and has no effect: an LDAP sign-in never creates an account.
    /// </summary>
    public bool? AutoProvisionUsers { get; set; }

    /// <summary>DN under which groups are searched, e.g. <c>ou=Groups,dc=example,dc=com</c>. Changing it is for a system super-administrator only.</summary>
    [StringLength(1024)]
    public string? GroupSearchBaseDn { get; set; }

    /// <summary>LDAP filter for the user's groups; must contain <c>{0}</c>, which stands for the user's DN, and balanced braces and parentheses. Changing it is for a system super-administrator only.</summary>
    [StringLength(1024)]
    public string? GroupSearchFilter { get; set; }

    /// <summary>
    /// JSON object mapping LDAP group DNs to CA group names, e.g.
    /// <c>{"CN=CA-Admins,DC=example,DC=com": "my-ca-admin"}</c>. Targets that are system or
    /// privileged groups are refused unless already stored. Changing it is for a system
    /// super-administrator only.
    /// </summary>
    public string? GroupToRoleMappings { get; set; }
}

/// <summary>The answer to an LDAP group sync.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What was synced.</param>
public sealed record LdapSyncResult(string Message);

/// <summary>The LDAP group-sync settings.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="GroupSyncEnabled">Whether group memberships are synced from LDAP.</param>
/// <param name="AutoProvisionUsers">Stored, and has no effect: an LDAP sign-in never creates an account.</param>
/// <param name="GroupSearchBaseDn">The DN under which groups are searched.</param>
/// <param name="GroupSearchFilter">The LDAP filter for a user's groups; <c>{0}</c> stands for the user's DN.</param>
/// <param name="GroupMemberAttribute">Stored, and has no effect.</param>
/// <param name="GroupToRoleMappings">The JSON object mapping LDAP group DNs to group names; null when none is stored.</param>
public sealed record LdapGroupMappingSettings(
    bool GroupSyncEnabled,
    bool AutoProvisionUsers,
    string GroupSearchBaseDn,
    string GroupSearchFilter,
    string GroupMemberAttribute,
    string? GroupToRoleMappings);

/// <summary>The answer to changing the LDAP group-sync settings.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened.</param>
public sealed record LdapGroupMappingsSaved(string Message);
