using ModularCA.Auth.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Management;
using ModularCA.Core.Helpers;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin.Management
{
    /// <summary>
    /// Admin endpoints for managing certificate access permissions (view/manage grants per user).
    /// </summary>
    [ApiController]
    [Route("api/v1/admin/manage/cert-permissions")]
    [Authorize]
    [NodeRole(ProcessRole.Control)]
    public class AdminCertPermissionManagerController(ICertificateStore certStore, ICurrentUserService currentUser, ICertificateAccessAssignment accessAssignment, IAuditService audit, ModularCADbContext db) : ControllerBase
    {
        private readonly ICertificateStore _certStore = certStore;
        private readonly ICurrentUserService _currentUser = currentUser;
        private readonly ICertificateAccessAssignment _accessAssignment = accessAssignment;
        private readonly IAuditService _audit = audit;
        private readonly ModularCADbContext _db = db;

        /// <summary>
        /// Lists the explicit per-certificate ACL entries for a certificate (resolved by serial — the
        /// detail page is serial-based). Each entry is a user with View or Manage access. The original
        /// requestor (who always has implicit view) is surfaced separately for context. Note: users who
        /// can already see/manage the cert via CA-scoped RBAC capabilities are NOT listed here — this is
        /// only the supplementary ACL. A certificate whose CA is outside the caller's space fence, or of
        /// no CA for a caller who is not instance-wide, is not found.
        /// </summary>
        [HttpGet("serial/{serial}")]
        [Authorize(Policy = "CaOperator")]
        [ProducesResponseType(typeof(CertPermissionList), 200)]
        public async Task<IActionResult> GetBySerial(string serial)
        {
            var cert = await _db.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial);
            if (cert == null) return NotFound(new { error = "Certificate not found." });

            // The cert→CA navigation is a shadow FK that isn't populated, so resolve the CA via real
            // columns: the cert's own CertificateId (CA certs) then IssuerCertificateId (leaf certs).
            // Otherwise the scope is null and the hint over-matches every space.
            var ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(a => a.CertificateId == cert.CertificateId)
                ?? (cert.IssuerCertificateId != null ? await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(a => a.CertificateId == cert.IssuerCertificateId) : null);
            // A CA whose certificate was renewed: the certificate, or its issuer, may be an earlier one of that CA.
            if (ca == null && ModularCA.Core.Helpers.IssuerChainResolver.OwnerOf(_db, cert.IssuerCertificateId ?? cert.CertificateId) is { } owner)
                ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(a => a.Id == owner.CaId);

            // A certificate of no CA is shown only to an instance-wide caller.
            var fence = SpaceFence.From(HttpContext, Capabilities.CertRevoke);
            if (ca == null ? !fence.InstanceWide : !fence.Allows(ca.SpaceId))
                return NotFound(new { error = "Certificate not found." });

            var entries = await _db.CertificateAccessLists.AsNoTracking()
                .Where(a => a.CertificateId == cert.CertificateId)
                .Join(_db.Users, a => a.UserId, u => u.Id, (a, u) => new
                {
                    userId = a.UserId,
                    username = u.Username,
                    email = u.Email,
                    accessLevel = a.AccessLevel,
                })
                .OrderBy(x => x.username)
                .ToListAsync();

            var requestorUserId = await _db.CertificateRequests.AsNoTracking()
                .Where(r => r.IssuedCertificateId == cert.CertificateId)
                .Select(r => r.RequestorUserId)
                .FirstOrDefaultAsync();

            // Read-only RBAC hint: groups that confer view/manage on this cert via CA-scoped capabilities
            // (the supplementary ACL above is separate). Covers group capability grants + roles assigned
            // to groups; direct per-user grants are not enumerated.
            var rbac = await BuildRbacHintAsync(ca?.Id, ca?.SpaceId, ca?.Label);

            return Ok(new { serialNumber = serial, certificateId = cert.CertificateId, requestorUserId, entries, rbac });
        }

        /// <summary>
        /// Builds the read-only RBAC hint for the cert's CA scope: which groups grant View/Manage and
        /// how many members each has. Mirrors the group sources of <c>CertificateAccessEvaluator</c>
        /// (cert.view → View; cert.revoke / system.manage → Manage), scoped to system / this space /
        /// this CA. Direct per-user grants/roles aren't included (rare; would need 4-source enumeration).
        /// </summary>
        private async Task<object> BuildRbacHintAsync(Guid? caId, Guid? spaceId, string? caLabel)
        {
            var relevant = new[] { Capabilities.CertView, Capabilities.CertRevoke, Capabilities.SystemManage };

            // Source 1 — direct capability grants on in-scope groups.
            var s1 = await _db.CapabilityGrants.AsNoTracking()
                .Where(g => g.ResourceType == null && relevant.Contains(g.Capability)
                    && (g.Group.IsSystemGroup
                        || (caId != null && g.Group.CertificateAuthorityId == caId)
                        || (spaceId != null && g.Group.CertificateAuthorityId == null && !g.Group.IsSystemGroup && g.Group.SpaceId == spaceId)))
                .Select(g => new { g.GroupId, g.Group.Name, g.Group.DisplayName, g.Capability })
                .ToListAsync();

            // Source 2 — roles assigned to in-scope groups that grant a relevant capability.
            var s2 = await _db.RoleAssignments.AsNoTracking()
                .Where(ra => ra.GroupId != null
                    && ra.Role.Capabilities.Any(rc => rc.ResourceType == null && relevant.Contains(rc.Capability))
                    && (ra.Group!.IsSystemGroup
                        || (caId != null && ra.Group.CertificateAuthorityId == caId)
                        || (spaceId != null && ra.Group.CertificateAuthorityId == null && !ra.Group.IsSystemGroup && ra.Group.SpaceId == spaceId)))
                .Select(ra => new
                {
                    GroupId = ra.GroupId!.Value,
                    ra.Group!.Name,
                    ra.Group.DisplayName,
                    Manage = ra.Role.Capabilities.Any(rc => rc.ResourceType == null && (rc.Capability == Capabilities.CertRevoke || rc.Capability == Capabilities.SystemManage)),
                    View = ra.Role.Capabilities.Any(rc => rc.ResourceType == null && rc.Capability == Capabilities.CertView),
                })
                .ToListAsync();

            // Merge to one entry per group; Manage wins over View.
            var merged = new Dictionary<Guid, (string Name, string Display, bool Manage)>();
            void Add(Guid gid, string name, string? display, bool manage)
            {
                if (merged.TryGetValue(gid, out var cur)) merged[gid] = (cur.Name, cur.Display, cur.Manage || manage);
                else merged[gid] = (name, display ?? name, manage);
            }
            foreach (var g in s1) Add(g.GroupId, g.Name, g.DisplayName, g.Capability == Capabilities.CertRevoke || g.Capability == Capabilities.SystemManage);
            foreach (var g in s2) { if (g.Manage || g.View) Add(g.GroupId, g.Name, g.DisplayName, g.Manage); }

            var groupIds = merged.Keys.ToList();
            var counts = await _db.CaGroupMembers.AsNoTracking()
                .Where(m => groupIds.Contains(m.GroupId))
                .GroupBy(m => m.GroupId)
                .Select(x => new { GroupId = x.Key, Count = x.Select(m => m.UserId).Distinct().Count() })
                .ToDictionaryAsync(x => x.GroupId, x => x.Count);

            var groups = merged
                .Select(kv => new
                {
                    groupId = kv.Key,
                    name = kv.Value.Name,
                    displayName = kv.Value.Display,
                    level = kv.Value.Manage ? "Manage" : "View",
                    memberCount = counts.GetValueOrDefault(kv.Key, 0),
                })
                .OrderByDescending(x => x.level == "Manage")
                .ThenBy(x => x.name)
                .ToList();

            return new { caLabel, groups };
        }

        /// <summary>
        /// Sets (grants or changes) a user's ACL access level on a certificate (by serial). Level
        /// "Manage" grants revoke/reissue rights; "View" (default) grants read-only. Granting View when
        /// the user currently has Manage is a downgrade; granting Manage is an upgrade. The audit
        /// record names the serial in its stored form, however it was typed.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("serial/{serial}/set")]
        [Authorize(Policy = "CaOperator")]
        [RequireStepUp(StepUpOps.UpdateCertAcl, "serial")]
        [ProducesResponseType(typeof(CertPermissionSetResult), 200)]
        public async Task<IActionResult> SetBySerial(string serial, [FromBody] SetCertPermissionRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null) return Unauthorized();
            if (!Guid.TryParse(request.UserId, out var targetUserId))
                return BadRequest(new { error = "A valid userId is required." });

            var cert = await _db.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial);
            if (cert == null) return NotFound(new { error = "Certificate not found." });

            var manage = string.Equals(request.AccessLevel, "Manage", StringComparison.OrdinalIgnoreCase);
            var ok = manage
                ? await _accessAssignment.AssignCertificateManageAccessAsync(targetUserId, cert.CertificateId)
                : await _accessAssignment.AssignCertificateViewAccessAsync(targetUserId, cert.CertificateId);
            if (!ok) return BadRequest(new { error = "Failed to set permission — the user may not exist." });

            await _audit.LogAsync(manage ? AuditActionType.CertPermissionManageGranted : AuditActionType.CertPermissionViewGranted,
                _currentUser.User?.Id, _currentUser.User?.Username,
                "Certificate", cert.CertificateId.ToString(),
                new { TargetUserId = targetUserId, SerialNumber = ModularCA.Shared.Utils.CertificateUtil.SerialForAudit(serial), PermissionLevel = manage ? "Manage" : "View" },
                HttpContext.Connection.RemoteIpAddress?.ToString());

            return Ok(new { message = $"Set {(manage ? "manage" : "view")} access for user {targetUserId}.", userId = targetUserId, accessLevel = manage ? "Manage" : "View" });
        }

        /// <summary>Removes a user's ACL entry on a certificate (by serial). Implicit access via RBAC or
        /// being the original requestor is unaffected. The audit record names the serial in its
        /// stored form, however it was typed.</summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("serial/{serial}/revoke-user")]
        [Authorize(Policy = "CaOperator")]
        [RequireStepUp(StepUpOps.UpdateCertAcl, "serial")]
        [ProducesResponseType(typeof(CertPermissionRevokeResult), 200)]
        public async Task<IActionResult> RevokeBySerial(string serial, [FromBody] SetCertPermissionRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null) return Unauthorized();
            if (!Guid.TryParse(request.UserId, out var targetUserId))
                return BadRequest(new { error = "A valid userId is required." });

            var cert = await _db.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial);
            if (cert == null) return NotFound(new { error = "Certificate not found." });

            var ok = await _accessAssignment.RevokeCertificateAccessAsync(targetUserId, cert.CertificateId);
            if (!ok) return NotFound(new { error = "No ACL entry to revoke for this user." });

            await _audit.LogAsync(AuditActionType.CertPermissionRevoked, _currentUser.User?.Id, _currentUser.User?.Username,
                "Certificate", cert.CertificateId.ToString(),
                new { TargetUserId = targetUserId, SerialNumber = ModularCA.Shared.Utils.CertificateUtil.SerialForAudit(serial) },
                HttpContext.Connection.RemoteIpAddress?.ToString());

            return Ok(new { message = $"Revoked ACL access for user {targetUserId}.", userId = targetUserId });
        }

        // Grant read or manage access
        /// <summary>
        /// Gives a user View access to a certificate (by certificate id) through its ACL, lowering an
        /// existing Manage entry to View. Needs cert.revoke on the certificate's CA and step-up MFA. A
        /// certId or userId that is not a GUID is 400, as is an unknown user.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("allow/view")]
        [Authorize]
        [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Certificate, "request.CertId")]
        [RequireStepUp(StepUpOps.UpdateCertAcl, "request.CertId")]
        [ProducesResponseType(typeof(CertPermissionMessage), 200)]
        public async Task<IActionResult> GrantViewPermission([FromBody] PermissionChangeRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();
            // Parse BOTH ids. This used to be `new Guid(request.CertId)` — an unguarded
            // constructor, so {"certId":"x"} threw FormatException and surfaced as HTTP 500 —
            // and then ignored request.UserId entirely, writing the ACL row for the CALLER while
            // the response text and the audit payload both named the target user. So "grant Bob
            // manage" silently granted the operator instead, and "revoke Bob" stripped the
            // operator's own row while logging Bob's id: the audit trail asserted something that
            // had not happened. The serial-based siblings above always parsed and used the
            // target correctly; these four did not.
            if (!Guid.TryParse(request.CertId, out var certId))
                return BadRequest(new { error = "certId must be a GUID." });
            if (!Guid.TryParse(request.UserId, out var targetUserId))
                return BadRequest(new { error = "userId must be a GUID." });
            /*
            var cert = await _certStore.GetCertificateByIdAsync(certId);
            
            if (cert == null)
                return NotFound();
            */

            var result = await _accessAssignment.AssignCertificateViewAccessAsync(targetUserId, certId);
            if (result)
            {
                await _audit.LogAsync(AuditActionType.CertPermissionViewGranted, _currentUser.User?.Id, _currentUser.User?.Username,
                    "Certificate", certId.ToString(),
                    new { TargetUserId = request.UserId, CertificateId = request.CertId, PermissionLevel = "View" },
                    HttpContext.Connection.RemoteIpAddress?.ToString());
                return Ok(new { message = $"Granted view access to user {request.UserId} for cert {request.CertId}" });
            }
            return BadRequest();
        }

        /// <summary>
        /// Gives a user Manage access to a certificate (by certificate id) through its ACL, raising an
        /// existing View entry. Needs cert.revoke on the certificate's CA and step-up MFA. A certId or
        /// userId that is not a GUID is 400, as is an unknown user.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("allow/manage")]
        [Authorize]
        [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Certificate, "request.CertId")]
        [RequireStepUp(StepUpOps.UpdateCertAcl, "request.CertId")]
        [ProducesResponseType(typeof(CertPermissionMessage), 200)]
        public async Task<IActionResult> GrantManagePermission([FromBody] PermissionChangeRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();
            // Parse BOTH ids. This used to be `new Guid(request.CertId)` — an unguarded
            // constructor, so {"certId":"x"} threw FormatException and surfaced as HTTP 500 —
            // and then ignored request.UserId entirely, writing the ACL row for the CALLER while
            // the response text and the audit payload both named the target user. So "grant Bob
            // manage" silently granted the operator instead, and "revoke Bob" stripped the
            // operator's own row while logging Bob's id: the audit trail asserted something that
            // had not happened. The serial-based siblings above always parsed and used the
            // target correctly; these four did not.
            if (!Guid.TryParse(request.CertId, out var certId))
                return BadRequest(new { error = "certId must be a GUID." });
            if (!Guid.TryParse(request.UserId, out var targetUserId))
                return BadRequest(new { error = "userId must be a GUID." });


            var result = await _accessAssignment.AssignCertificateManageAccessAsync(targetUserId, certId);
            if (result)
            {
                await _audit.LogAsync(AuditActionType.CertPermissionManageGranted, _currentUser.User?.Id, _currentUser.User?.Username,
                    "Certificate", certId.ToString(),
                    new { TargetUserId = request.UserId, CertificateId = request.CertId, PermissionLevel = "Manage" },
                    HttpContext.Connection.RemoteIpAddress?.ToString());
                return Ok(new { message = $"Granted manage access to user {request.UserId} for cert {request.CertId}" });
            }
            return BadRequest();
        }

        // Downgrade manage to read
        /// <summary>
        /// Lowers a user's ACL entry on a certificate from Manage to View; an entry already at View is left
        /// as it is. Needs cert.revoke on the certificate's CA and step-up MFA. 400 when either id is not a
        /// GUID or the user has no entry.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("downgrade")]
        [Authorize]
        [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Certificate, "request.CertId")]
        [RequireStepUp(StepUpOps.UpdateCertAcl, "request.CertId")]
        [ProducesResponseType(typeof(CertPermissionMessage), 200)]
        public async Task<IActionResult> DowngradePermission([FromBody] PermissionChangeRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();
            // Parse BOTH ids. This used to be `new Guid(request.CertId)` — an unguarded
            // constructor, so {"certId":"x"} threw FormatException and surfaced as HTTP 500 —
            // and then ignored request.UserId entirely, writing the ACL row for the CALLER while
            // the response text and the audit payload both named the target user. So "grant Bob
            // manage" silently granted the operator instead, and "revoke Bob" stripped the
            // operator's own row while logging Bob's id: the audit trail asserted something that
            // had not happened. The serial-based siblings above always parsed and used the
            // target correctly; these four did not.
            if (!Guid.TryParse(request.CertId, out var certId))
                return BadRequest(new { error = "certId must be a GUID." });
            if (!Guid.TryParse(request.UserId, out var targetUserId))
                return BadRequest(new { error = "userId must be a GUID." });


            var result = await _accessAssignment.DowngradeCertificateManageAccessAsync(targetUserId, certId);
            if (result)
            {
                await _audit.LogAsync(AuditActionType.CertPermissionDowngraded, _currentUser.User?.Id, _currentUser.User?.Username,
                    "Certificate", certId.ToString(),
                    new { TargetUserId = request.UserId, CertificateId = request.CertId, FromLevel = "Manage", ToLevel = "View" },
                    HttpContext.Connection.RemoteIpAddress?.ToString());
                return Ok(new { message = $"Downgraded access to view only for user {request.UserId} for cert {request.CertId}" });
            }
            return BadRequest();
        }

        // Revoke access
        /// <summary>
        /// Removes a user's ACL entry on a certificate (by certificate id). Access the user has through
        /// CA-scoped capabilities, or as the requester, is unaffected. Needs cert.revoke on the
        /// certificate's CA and step-up MFA. 400 when either id is not a GUID or the user has no entry.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("revoke")]
        [Authorize]
        [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Certificate, "request.CertId")]
        [RequireStepUp(StepUpOps.UpdateCertAcl, "request.CertId")]
        [ProducesResponseType(typeof(CertPermissionMessage), 200)]
        public async Task<IActionResult> RevokePermission([FromBody] PermissionChangeRequest request)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();
            // Parse BOTH ids. This used to be `new Guid(request.CertId)` — an unguarded
            // constructor, so {"certId":"x"} threw FormatException and surfaced as HTTP 500 —
            // and then ignored request.UserId entirely, writing the ACL row for the CALLER while
            // the response text and the audit payload both named the target user. So "grant Bob
            // manage" silently granted the operator instead, and "revoke Bob" stripped the
            // operator's own row while logging Bob's id: the audit trail asserted something that
            // had not happened. The serial-based siblings above always parsed and used the
            // target correctly; these four did not.
            if (!Guid.TryParse(request.CertId, out var certId))
                return BadRequest(new { error = "certId must be a GUID." });
            if (!Guid.TryParse(request.UserId, out var targetUserId))
                return BadRequest(new { error = "userId must be a GUID." });


            var result = await _accessAssignment.RevokeCertificateAccessAsync(targetUserId, certId);
            if (result)
            {
                await _audit.LogAsync(AuditActionType.CertPermissionRevoked, _currentUser.User?.Id, _currentUser.User?.Username,
                    "Certificate", certId.ToString(),
                    new { TargetUserId = request.UserId, CertificateId = request.CertId },
                    HttpContext.Connection.RemoteIpAddress?.ToString());
                return Ok(new { message = $"Revoked ACL access for user {request.UserId} for cert {request.CertId}" });
            }
            return BadRequest();
        }
    }

    /// <summary>A certificate's explicit access list, its requester, and the groups that reach it through CA-scoped capabilities.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="SerialNumber">The serial as it was given in the path.</param>
    /// <param name="CertificateId"/>
    /// <param name="RequestorUserId">The user who requested the certificate, who always has implicit view; null when unknown.</param>
    /// <param name="Entries">The explicit per-certificate entries, by username.</param>
    /// <param name="Rbac">A read-only hint: the groups that confer view or manage on the certificate through CA-scoped capabilities.</param>
    public sealed record CertPermissionList(
        string SerialNumber,
        Guid CertificateId,
        Guid? RequestorUserId,
        IReadOnlyList<CertPermissionEntry> Entries,
        CertPermissionRbacHint Rbac);

    /// <summary>One user's explicit access to a certificate.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    public sealed record CertPermissionEntry(
        Guid UserId,
        string Username,
        string Email,
        CertificateAccessLevel AccessLevel);

    /// <summary>The groups that confer view or manage on a certificate through its CA's scope.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CaLabel">The label of the certificate's CA; null when it has none or the certificate has no CA.</param>
    /// <param name="Groups">Manage groups first, then by name.</param>
    public sealed record CertPermissionRbacHint(
        string? CaLabel,
        IReadOnlyList<CertPermissionRbacGroup> Groups);

    /// <summary>One group that confers access to a certificate.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="GroupId"/>
    /// <param name="Name"/>
    /// <param name="DisplayName"/>
    /// <param name="Level"><c>Manage</c> or <c>View</c>.</param>
    /// <param name="MemberCount">How many distinct users are in the group.</param>
    public sealed record CertPermissionRbacGroup(
        Guid GroupId,
        string Name,
        string DisplayName,
        string Level,
        int MemberCount);

    /// <summary>The access level now set for a user on a certificate.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message"/>
    /// <param name="UserId"/>
    /// <param name="AccessLevel"><c>Manage</c> or <c>View</c>.</param>
    public sealed record CertPermissionSetResult(string Message, Guid UserId, string AccessLevel);

    /// <summary>A user's access-list entry on a certificate was removed.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    public sealed record CertPermissionRevokeResult(string Message, Guid UserId);

    /// <summary>A confirmation message.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    public sealed record CertPermissionMessage(string Message);
}
