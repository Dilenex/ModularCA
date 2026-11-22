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
        /// Returns identity, group memberships, effective capabilities (system-scoped, per CA and
        /// space-wide), MFA enrollment, and primary space for the caller. The console derives its
        /// navigation, page gates and CA scope switcher from <c>capabilities</c>; the group
        /// list is informational.
        /// </summary>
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
        /// Upserts a single UI preference for the calling user. The body is an opaque JSON value
        /// owned by the client feature (stored verbatim). Used to sync table column layouts across
        /// browsers/devices. Refused with 400 (<see cref="ModularCA.Shared.Errors.ErrorCodes.RequestInvalid"/>)
        /// for an empty key or one longer than <see cref="MaxPreferenceKeyLength"/> characters, a
        /// value over <see cref="MaxPreferenceValueBytes"/> bytes, or a new key when the account
        /// already holds <see cref="MaxPreferencesPerUser"/>; a refused write leaves the stored
        /// value as it was. Replacing the value of a key already held is never refused for the count.
        /// </summary>
        /// <param name="key">App-defined preference key, e.g. "table:certificates" (max 200 chars).</param>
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
        /// Issues the caller a documentation ticket and sets it as a cookie. The caller is
        /// authenticated the normal way, by Bearer token; the ticket exists because a browser's
        /// own script loads carry no <c>Authorization</c> header, so the gated documentation files
        /// need something the browser sends by itself.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The cookie is HttpOnly, Secure, SameSite=Strict, host-only and sent on <c>/docs</c>
        /// alone. It lives as long as an access token does (<c>JWT.ExpirationMinutes</c>, held
        /// between 1 and 60 minutes), and the documentation app asks again before it runs out.
        /// It carries the account id, the account's documentation audiences
        /// (<see cref="ModularCA.Auth.Docs.DocsAudiences.Derive"/>) and the expiry, protected with
        /// the instance's Data Protection key ring.
        /// </para>
        /// <para>
        /// <b>The ticket authorizes nothing but GETs of documentation files.</b> Only
        /// <see cref="ModularCA.API.Middleware.DocsContentGateMiddleware"/> reads it; no API
        /// endpoint accepts it, this one included.
        /// </para>
        /// <para>
        /// <see cref="ModularCA.Shared.Modes.ModeOperation.Manage"/>: it uses a mutating verb but
        /// changes nothing on the instance, and reading the documentation must work in every
        /// mode, DR mode above all.
        /// </para>
        /// </remarks>
        /// <param name="tickets">Issues the ticket.</param>
        /// <param name="config">The instance configuration, for the access-token lifetime.</param>
        /// <returns>The audiences the ticket carries and when it expires; the ticket itself is only in the cookie.</returns>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("docs-session")]
        public async Task<IActionResult> PostDocsSession(
            [FromServices] ModularCA.Auth.Docs.DocsTicketProtector tickets,
            [FromServices] ModularCA.Shared.Models.Config.SystemConfig config)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var userId = _currentUser.User.Id;
            var audiences = ModularCA.Auth.Docs.DocsAudiences.Derive(
                await _groupAuth.GetEffectiveCapabilitiesAsync(userId),
                await _groupAuth.IsSystemAdminAsync(userId));

            var lifetime = TimeSpan.FromMinutes(Math.Clamp(config.JWT.ExpirationMinutes, 1, 60));
            var (ticket, value) = tickets.Issue(userId, audiences, lifetime);
            Response.Cookies.Append(ModularCA.Auth.Docs.DocsTicketProtector.CookieName, value,
                ModularCA.Auth.Docs.DocsTicketProtector.CookieOptions(ticket.ExpiresUtc));
            Response.Headers.CacheControl = "no-store";

            return Ok(new { audiences = ticket.Audiences, expiresAt = ticket.ExpiresUtc });
        }

        /// <summary>
        /// Clears the caller's documentation ticket cookie. Signing out
        /// (<c>POST /api/v1/auth/logout</c>) clears it as well; this is for a client that wants
        /// the documentation closed without ending the session.
        /// <see cref="ModularCA.Shared.Modes.ModeOperation.Manage"/>: it changes nothing on the instance.
        /// </summary>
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
