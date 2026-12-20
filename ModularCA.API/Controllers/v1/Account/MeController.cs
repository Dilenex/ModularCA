using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using System.Text.Json;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Account
{
    /// <summary>
    /// Lightweight whoami endpoint. Returns the authenticated
    /// user's id, username, email, group memberships (with role levels and CA scope), MFA
    /// enrollment status, and space id. The frontends use this to populate an AuthContext
    /// instead of decoding the JWT body client-side. The endpoint is read-only and does
    /// not require any new schema.
    /// </summary>
    [ApiController]
    [Route("api/v1/me")]
    [Authorize]
    [NodeRole(ProcessRole.Control)]
    public class MeController(
        ICurrentUserService currentUser,
        ModularCADbContext db,
        ICaGroupAuthorizationService groupAuth,
        IAccessBadgeContext badgeContext,
        AccessBadgeService badges) : ControllerBase
    {
        private readonly ICurrentUserService _currentUser = currentUser;
        private readonly ModularCADbContext _db = db;
        private readonly ICaGroupAuthorizationService _groupAuth = groupAuth;
        private readonly IAccessBadgeContext _badgeContext = badgeContext;
        private readonly AccessBadgeService _badges = badges;

        /// <summary>
        /// Returns who the caller is and what they may do: identity, groups, capabilities, badges and second factors.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The answer carries the account (<c>id</c>, <c>username</c>, <c>email</c>,
        /// <c>displayName</c>, <c>firstName</c>, <c>lastName</c>, <c>isActive</c>), whether it is
        /// a system super-administrator (<c>isSuper</c>), its <c>groups</c> and <c>scopes</c>,
        /// its effective <c>capabilities</c> (at system scope, per CA and per space), the badge
        /// it is wearing (<c>badge</c>, null when none) and every badge it could put on
        /// (<c>badges</c>), which second factors it has set up (<c>mfa</c>: <c>configured</c>,
        /// <c>totp</c>, <c>webauthn</c>, <c>mtls</c>), and its primary space (<c>spaceId</c>,
        /// null when it belongs only to instance-wide groups).
        /// </para>
        /// <para>
        /// While a badge is worn, <c>groups</c> lists only the memberships the badge keeps. Use
        /// <c>capabilities</c> to decide what the caller may do: the console builds its navigation
        /// and CA scope switcher from it, and the group list is for display.
        /// </para>
        /// </remarks>
        [HttpGet]
        public async Task<IActionResult> GetMe()
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var user = _currentUser.User;

            // A worn badge keeps only some group memberships; list the groups the way the
            // resolver counts them, so the payload never claims a group the badge set aside.
            var worn = await _badgeContext.GetWornAsync(user.Id);
            var wornGroupIds = worn?.GroupIds.ToList();

            var groups = await _db.CaGroupMembers
                .Where(gm => gm.UserId == user.Id && (wornGroupIds == null || wornGroupIds.Contains(gm.GroupId)))
                .Include(gm => gm.Group)
                .ThenInclude(g => g!.CertificateAuthority)
                .Select(gm => new
                {
                    id = gm.Group!.Id,
                    name = gm.Group.Name,
                    displayName = gm.Group.DisplayName,
                    templateName = gm.Group.TemplateName ?? "Custom",
                    isSystemGroup = gm.Group.IsSystemGroup,
                    isSystemTierSuper = gm.Group.IsSystemTierSuper,
                    certificateAuthorityId = gm.Group.CertificateAuthorityId,
                    caLabel = gm.Group.CertificateAuthority != null ? gm.Group.CertificateAuthority.Label : null,
                    spaceId = gm.Group.SpaceId,
                })
                .ToListAsync();

            // Whether the caller is a system super-administrator (member of an IsSystemTierSuper group).
            // The SPA uses this to gate super-only controls (e.g. the System approval-quorum card).
            var isSuper = groups.Any(g => g.isSystemTierSuper);

            // Effective scopes — flat list of strings the SPA can use for ProtectedRoute
            // checks. Format: "system:Admin", "system:Operator", "ca:<caId>:Admin", etc.
            var scopes = groups
                .Select(g => g.isSystemGroup
                    ? $"system:{g.templateName}"
                    : $"ca:{g.certificateAuthorityId}:{g.templateName}")
                .Distinct()
                .ToList();

            var hasTotp = await _db.TotpSecrets
                .AnyAsync(t => t.UserId == user.Id && t.IsVerified);
            var hasWebAuthn = await _db.Fido2Credentials
                .AnyAsync(c => c.UserId == user.Id);
            var hasMtls = await _db.MtlsCredentials
                .Where(await ModularCA.Core.Helpers.MtlsCredentialStatus.UsableAsync(_db, DateTime.UtcNow))
                .AnyAsync(c => c.UserId == user.Id);

            var mfaConfigured = hasTotp || hasWebAuthn || hasMtls;

            var effective = await _groupAuth.GetEffectiveCapabilitiesAsync(user.Id);

            // The worn badge (null when badgeless) and every badge the user could put on.
            var badge = worn == null ? null : new { id = worn.BadgeId, name = worn.Name };
            var badges = (await _badges.ListAsync(user.Id))
                .Select(b => new { id = b.Id, name = b.Name, description = b.Description, isDefault = b.IsDefault })
                .ToList();
            var capabilities = new
            {
                system = effective.System,
                cas = effective.Cas.Select(c => new
                {
                    id = c.Id,
                    label = c.Label,
                    name = c.Name,
                    isSshCa = c.IsSshCa,
                    spaceId = c.SpaceId,
                    spaceName = c.SpaceName,
                    spaceSlug = c.SpaceSlug,
                    capabilities = c.Capabilities,
                }),
                spaces = effective.Spaces.Select(s => new
                {
                    id = s.Id,
                    name = s.Name,
                    slug = s.Slug,
                    capabilities = s.Capabilities,
                }),
            };

            // Pick a primary space from the user's group memberships. Instance groups (the
            // system groups and instance CAs' groups) have no space; null when only those.
            var primarySpaceId = groups
                .Where(g => !g.isSystemGroup)
                .Select(g => (Guid?)g.spaceId)
                .FirstOrDefault(t => t != null)
                ?? groups.Select(g => (Guid?)g.spaceId).FirstOrDefault(t => t != null);

            return Ok(new
            {
                id = user.Id,
                username = user.Username,
                email = user.Email,
                displayName = user.DisplayName,
                firstName = user.FirstName,
                lastName = user.LastName,
                isActive = user.IsActive,
                isSuper,
                groups,
                scopes,
                capabilities,
                badge,
                badges,
                mfa = new
                {
                    configured = mfaConfigured,
                    totp = hasTotp,
                    webauthn = hasWebAuthn,
                    mtls = hasMtls,
                },
                spaceId = primarySpaceId,
            });
        }

        /// <summary>
        /// Returns the calling user's effective permissions aggregated from all sources:
        /// direct capability grants, direct role assignments, group memberships with their
        /// capability grants, and group role assignments.
        /// </summary>
        [HttpGet("effective-permissions")]
        public async Task<IActionResult> GetEffectivePermissions()
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var userId = _currentUser.User.Id;

            // 1. Direct user grants
            var directGrants = await _db.UserCapabilityGrants
                .AsNoTracking()
                .Where(g => g.UserId == userId)
                .Select(g => new
                {
                    g.Capability,
                    g.SpaceId,
                    g.CertificateAuthorityId,
                    g.ResourceType,
                    g.ResourceId
                })
                .ToListAsync();

            // 2. Direct role assignments on the user
            var userRoleAssignments = await _db.RoleAssignments
                .AsNoTracking()
                .Include(ra => ra.Role)
                    .ThenInclude(r => r.Capabilities)
                .Where(ra => ra.UserId == userId && ra.GroupId == null)
                .ToListAsync();

            var roleAssignments = userRoleAssignments.Select(ra => new
            {
                RoleName = ra.Role.Name,
                Scope = new
                {
                    ra.SpaceId,
                    ra.CertificateAuthorityId
                },
                Capabilities = ra.Role.Capabilities.Select(c => c.Capability).ToList()
            }).ToList();

            // 3. Group memberships -> group direct grants + group role assignments
            var groupMembershipIds = await _db.CaGroupMembers
                .AsNoTracking()
                .Where(m => m.UserId == userId)
                .Select(m => m.GroupId)
                .ToListAsync();

            var groups = await _db.CaGroups
                .AsNoTracking()
                .Where(g => groupMembershipIds.Contains(g.Id))
                .ToListAsync();

            var groupDirectGrants = await _db.CapabilityGrants
                .AsNoTracking()
                .Where(cg => groupMembershipIds.Contains(cg.GroupId))
                .ToListAsync();

            var groupRoleAssignments = await _db.RoleAssignments
                .AsNoTracking()
                .Include(ra => ra.Role)
                    .ThenInclude(r => r.Capabilities)
                .Where(ra => ra.GroupId != null && groupMembershipIds.Contains(ra.GroupId.Value))
                .ToListAsync();

            var groupMemberships = groups.Select(g => new
            {
                GroupName = g.DisplayName ?? g.Name,
                GroupId = g.Id,
                DirectCapabilities = groupDirectGrants
                    .Where(cg => cg.GroupId == g.Id)
                    .Select(cg => cg.Capability)
                    .ToList(),
                RoleAssignments = groupRoleAssignments
                    .Where(ra => ra.GroupId == g.Id)
                    .Select(ra => new
                    {
                        RoleName = ra.Role.Name,
                        Capabilities = ra.Role.Capabilities.Select(c => c.Capability).ToList()
                    })
                    .ToList()
            }).ToList();

            return Ok(new
            {
                UserId = userId,
                DirectGrants = directGrants,
                RoleAssignments = roleAssignments,
                GroupMemberships = groupMemberships
            });
        }

        /// <summary>
        /// Returns all of the calling user's stored UI preferences as a map of key → JSON value.
        /// Client features (e.g. the table component) read this once on load to hydrate their
        /// cross-device state; the localStorage copy is the fast path used before this resolves.
        /// </summary>
        [HttpGet("preferences")]
        public async Task<IActionResult> GetPreferences()
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var rows = await _db.UserPreferences
                .AsNoTracking()
                .Where(p => p.UserId == _currentUser.User.Id)
                .ToListAsync();

            // Project each stored ValueJson back into live JSON so the response is a nested object,
            // not a map of escaped strings. Skip rows whose value somehow isn't valid JSON.
            var result = new Dictionary<string, JsonElement>();
            foreach (var row in rows)
            {
                try { result[row.Key] = JsonSerializer.Deserialize<JsonElement>(row.ValueJson); }
                catch (JsonException) { /* ignore corrupt row */ }
            }
            return Ok(result);
        }

        /// <summary>The longest preference key accepted, in characters (the column's length).</summary>
        public const int MaxPreferenceKeyLength = 200;

        /// <summary>
        /// The largest preference value accepted, in UTF-8 bytes of its JSON text. A table layout
        /// or a tour record is well under 1 KB; a table's saved views are the largest value the
        /// consoles write.
        /// </summary>
        public const int MaxPreferenceValueBytes = 8 * 1024;

        /// <summary>
        /// The most preference keys one account may hold. The consoles write about two per table
        /// (layout and saved views) plus one per tour, which is well under this.
        /// </summary>
        public const int MaxPreferencesPerUser = 500;

        /// <summary>
        /// Stores one console preference of the caller, such as a table's layout, under a key.
        /// </summary>
        /// <remarks>
        /// The body is any JSON value; it is stored as sent and returned as it is by
        /// <c>GET /api/v1/me/preferences</c>, so the consoles keep table layouts, saved views and
        /// walkthrough records across browsers and devices. An existing value under the key is
        /// replaced. The answer is 204. 400 <c>MCA-REQ-000</c> for an empty key or one longer than
        /// 200 characters, a value over 8 KB of JSON text, or a new key when the account already
        /// holds 500; a refused write leaves the stored value as it was, and replacing the value of
        /// a key already held is never refused for the count.
        /// </remarks>
        /// <param name="key">The preference key the console chose, such as <c>table:certificates</c>; at most 200 characters.</param>
        /// <param name="value">The JSON value to store for this key.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPut("preferences/{key}")]
        public async Task<IActionResult> PutPreference(string key, [FromBody] JsonElement value)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            if (string.IsNullOrWhiteSpace(key) || key.Length > MaxPreferenceKeyLength)
                return BadRequest(new
                {
                    error = $"Preference key is required and must be {MaxPreferenceKeyLength} characters or fewer.",
                    code = ModularCA.Shared.Errors.ErrorCodes.RequestInvalid,
                });

            var userId = _currentUser.User.Id;
            var json = value.GetRawText();
            if (System.Text.Encoding.UTF8.GetByteCount(json) > MaxPreferenceValueBytes)
                return BadRequest(new
                {
                    error = $"A preference value must be {MaxPreferenceValueBytes / 1024} KB or smaller.",
                    code = ModularCA.Shared.Errors.ErrorCodes.RequestInvalid,
                });

            var existing = await _db.UserPreferences.FirstOrDefaultAsync(p => p.UserId == userId && p.Key == key);
            if (existing == null
                && await _db.UserPreferences.CountAsync(p => p.UserId == userId) >= MaxPreferencesPerUser)
                return BadRequest(new
                {
                    error = $"An account can store at most {MaxPreferencesPerUser} preferences.",
                    code = ModularCA.Shared.Errors.ErrorCodes.RequestInvalid,
                });
            if (existing == null)
            {
                _db.UserPreferences.Add(new UserPreferenceEntity
                {
                    UserId = userId,
                    Key = key,
                    ValueJson = json,
                    UpdatedAt = DateTime.UtcNow
                });
            }
            else
            {
                existing.ValueJson = json;
                existing.UpdatedAt = DateTime.UtcNow;
            }
            await _db.SaveChangesAsync();
            return NoContent();
        }

        /// <summary>
        /// Issues the caller a documentation ticket in a cookie, so the browser can load the documentation pages meant for them.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The caller signs in the usual way, with an access token; the ticket exists because the
        /// files a browser loads by itself carry no <c>Authorization</c> header. The cookie,
        /// <c>__Secure-ModularCA-Docs</c>, is HttpOnly, Secure, SameSite=Strict, host-only and sent
        /// only on <c>/docs</c>. It lives 7 minutes, as an access token does, and the documentation
        /// app asks again before it runs out.
        /// </para>
        /// <para>
        /// The ticket carries the account, its documentation audiences and the expiry, sealed with
        /// the instance's own keys. The audiences are <c>requester</c> for every account, and
        /// <c>administrator</c>, <c>operator</c> and <c>auditor</c> by the capabilities the account
        /// holds anywhere (a system administrator has all four); they decide which pages it sees.
        /// The answer is <c>audiences</c> and <c>expiresAt</c>; the ticket itself is only in the
        /// cookie. The ticket authorizes nothing but reading documentation files: no API route
        /// accepts it, this one included. Works in every instance mode, DR mode included.
        /// </para>
        /// </remarks>
        /// <param name="tickets">Issues the ticket.</param>
        /// <returns>The audiences the ticket carries and when it expires; the ticket itself is only in the cookie.</returns>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("docs-session")]
        public async Task<IActionResult> PostDocsSession(
            [FromServices] ModularCA.Auth.Docs.DocsTicketProtector tickets)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var userId = _currentUser.User.Id;
            var audiences = ModularCA.Auth.Docs.DocsAudiences.Derive(
                await _groupAuth.GetEffectiveCapabilitiesAsync(userId),
                await _groupAuth.IsSystemAdminAsync(userId));

            var lifetime = TimeSpan.FromMinutes(ModularCA.Shared.Utils.SessionLifetime.AccessTokenMinutes);
            var (ticket, value) = tickets.Issue(userId, audiences, lifetime);
            Response.Cookies.Append(ModularCA.Auth.Docs.DocsTicketProtector.CookieName, value,
                ModularCA.Auth.Docs.DocsTicketProtector.CookieOptions(ticket.ExpiresUtc));
            Response.Headers.CacheControl = "no-store";

            return Ok(new { audiences = ticket.Audiences, expiresAt = ticket.ExpiresUtc });
        }

        /// <summary>
        /// Clears the caller's documentation ticket cookie without ending the session.
        /// </summary>
        /// <remarks>
        /// Answers 204 and deletes the <c>__Secure-ModularCA-Docs</c> cookie that
        /// <c>POST /api/v1/me/docs-session</c> set. Signing out (<c>POST /api/v1/auth/logout</c>)
        /// clears it as well. Works in every instance mode.
        /// </remarks>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpDelete("docs-session")]
        public IActionResult DeleteDocsSession()
        {
            Response.Cookies.Delete(ModularCA.Auth.Docs.DocsTicketProtector.CookieName,
                ModularCA.Auth.Docs.DocsTicketProtector.CookieOptions());
            return NoContent();
        }
    }
}
