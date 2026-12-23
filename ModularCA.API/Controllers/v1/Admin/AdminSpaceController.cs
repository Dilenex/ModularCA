using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Bootstrap;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using Serilog;
using System.Text.RegularExpressions;
using ModularCA.API.Startup;
using Microsoft.Extensions.DependencyInjection;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing spaces. A space groups certificate authorities and their groups
/// so their administration can be delegated within the instance.
/// All endpoints require the SystemAdmin policy.
/// </summary>
[ApiController]
[Route("api/v1/admin/spaces")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public partial class AdminSpaceController(
    ModularCADbContext db,
    ICurrentUserService currentUser,
    IAuditService audit,
    IDistributedCache cache,
    ICaGroupAuthorizationService groupAuth,
    ISpacePolicyChangeService spacePolicyChangeService,
    IControlledUserCeremonyService controlledUserSvc) : ControllerBase
{
    private readonly ModularCADbContext _db = db;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IAuditService _audit = audit;
    private readonly IDistributedCache _cache = cache;
    private readonly ICaGroupAuthorizationService _groupAuth = groupAuth;
    private readonly ISpacePolicyChangeService _spacePolicyChangeService = spacePolicyChangeService;
    private readonly IControlledUserCeremonyService _controlledUserSvc = controlledUserSvc;

    /// <summary>
    /// Lists all spaces with summary counts for CAs, users, and certificates, and each space's PQC
    /// Only state: <c>pqcOnlySince</c>, the start of its mode with the instance's merged in (null
    /// while it is off), and <c>pqcOnlySource</c> (<c>instance</c>, <c>space</c> or <c>both</c>).
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(List<SpaceListItem>), 200)]
    public async Task<IActionResult> GetAll()
    {
        var spaces = await _db.Spaces
            .AsNoTracking()
            .OrderBy(t => t.Name)
            .ToListAsync();

        var spaceIds = spaces.Select(t => t.Id).ToList();
        var instancePqcOnlySince = await _db.SecurityPolicies.AsNoTracking().Select(p => p.PqcOnlySince).FirstOrDefaultAsync();

        // CA counts per space
        var caCounts = await _db.CertificateAuthorities
            .Where(ca => ca.SpaceId != null && spaceIds.Contains(ca.SpaceId.Value))
            .GroupBy(ca => ca.SpaceId!.Value)
            .Select(g => new { SpaceId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.SpaceId, x => x.Count);

        // Distinct user counts per space (via group memberships)
        var userCounts = await _db.CaGroupMembers
            .Where(gm => gm.Group.SpaceId != null && spaceIds.Contains(gm.Group.SpaceId.Value))
            .GroupBy(gm => gm.Group.SpaceId!.Value)
            .Select(g => new { SpaceId = g.Key, Count = g.Select(gm => gm.UserId).Distinct().Count() })
            .ToDictionaryAsync(x => x.SpaceId, x => x.Count);

        return Ok(spaces.Select(t => new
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
            CaCount = caCounts.GetValueOrDefault(t.Id, 0),
            UserCount = userCounts.GetValueOrDefault(t.Id, 0),
            PqcOnlySince = EffectivePolicy.ForSpace(t, instancePqcOnlySince).PqcOnlySince,
            PqcOnlySource = EffectivePolicy.ForSpace(t, instancePqcOnlySince).PqcOnlySource,
        }));
    }

    /// <summary>
    /// Returns one space with its settings and counts.
    /// </summary>
    /// <remarks>
    /// The answer has <c>id</c>, <c>name</c>, <c>slug</c>, <c>description</c>, <c>isEnabled</c>,
    /// <c>createdAt</c>, <c>maxValidityDays</c> (0 for no ceiling), <c>validityCeilingBehavior</c>,
    /// <c>requireKeyCeremony</c>, <c>ceremonyRequiredApprovals</c>, <c>caCount</c>,
    /// <c>userCount</c> (the distinct members of the space's groups), <c>certificateCount</c> (the
    /// CA certificates of its CAs, the current ones and those a renewal superseded), and its PQC
    /// Only state as the list gives it: <c>pqcOnlySince</c>, the start of the mode with the
    /// instance's taken into account (null while it is off), and <c>pqcOnlySource</c>
    /// (<c>instance</c>, <c>space</c> or <c>both</c>). A space that does not exist is 404.
    /// </remarks>
    /// <param name="id">The space's id.</param>
    [HttpGet("{id:guid}")]
    [ProducesResponseType(typeof(SpaceDetail), 200)]
    public async Task<IActionResult> GetById(Guid id)
    {
        var space = await _db.Spaces
            .AsNoTracking()
            .FirstOrDefaultAsync(t => t.Id == id);

        if (space == null)
            return NotFound(new { error = $"Space with ID {id} not found" });

        var caCount = await _db.CertificateAuthorities
            .CountAsync(ca => ca.SpaceId == id);

        var userCount = await _db.CaGroupMembers
            .Where(gm => gm.Group.SpaceId == id)
            .Select(gm => gm.UserId)
            .Distinct()
            .CountAsync();

        // The CA certificates of the space: each CA's current one, and the earlier ones a renewal superseded.
        var certCount = await _db.Certificates
            .Where(c => c.CertificateAuthority != null && c.CertificateAuthority.SpaceId == id)
            .CountAsync();
        certCount += await (from history in _db.CaCertificates
                            join ca in _db.CertificateAuthorities on history.CertificateAuthorityId equals ca.Id
                            where ca.SpaceId == id && ca.CertificateId != history.CertificateId
                            select history.Id).CountAsync();

        var pqcOnly = EffectivePolicy.ForSpace(space,
            await _db.SecurityPolicies.AsNoTracking().Select(p => p.PqcOnlySince).FirstOrDefaultAsync());
        return Ok(new
        {
            space.Id,
            space.Name,
            space.Slug,
            space.Description,
            space.IsEnabled,
            space.CreatedAt,
            space.MaxValidityDays,
            space.ValidityCeilingBehavior,
            space.RequireKeyCeremony,
            space.CeremonyRequiredApprovals,
            CaCount = caCount,
            UserCount = userCount,
            CertificateCount = certCount,
            pqcOnly.PqcOnlySince,
            pqcOnly.PqcOnlySource,
        });
    }

    /// <summary>
    /// Creates a space, with its four built-in groups.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>name</c> is required; a name or slug another space has is 409. The slug is made from
    /// <c>slug</c>, or from the name when none is sent: lowercase, with every character other than
    /// letters, digits and dashes turned into a dash. The slug <c>system</c> is reserved for the
    /// groups of instance CAs (400). Spaces are not counted, limited or licensed: an instance may
    /// have any number.
    /// </para>
    /// <para>
    /// The space gets its built-in Administrator, Operator, Auditor and User groups
    /// (<c>space-{slug}-admin</c>, <c>-operator</c>, <c>-auditor</c>, <c>-user</c>), each with the
    /// built-in role of the same kind as its base role. <c>maxValidityDays</c> defaults to 0 (no
    /// ceiling) and <c>validityCeilingBehavior</c> to <c>Shorten</c>. With <c>pqcOnly</c> true the
    /// space is in PQC Only mode from its creation; no impact preview is asked, since the space is
    /// empty, and <c>PqcOnlyTurnedOn</c> is audited besides <c>SpaceCreated</c>. The answer is 201
    /// with the new space.
    /// </para>
    /// </remarks>
    /// <param name="request">The new space.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [RequireStepUp(StepUpOps.CreateSpace)]
    [ProducesResponseType(typeof(SpaceCreateResult), 201)]
    public async Task<IActionResult> Create([FromBody] CreateSpaceRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        if (string.IsNullOrWhiteSpace(request.Name))
            return BadRequest(new { error = "Space name is required" });

        var slug = string.IsNullOrWhiteSpace(request.Slug)
            ? GenerateSlug(request.Name)
            : GenerateSlug(request.Slug);

        if (slug == ReservedInstanceSlug)
            return BadRequest(new { error = $"The slug '{ReservedInstanceSlug}' is reserved: instance CAs' groups are named with it." });

        var nameExists = await _db.Spaces.AnyAsync(t => t.Name == request.Name.Trim());
        if (nameExists)
            return Conflict(new { error = $"A space with name '{request.Name.Trim()}' already exists" });

        var slugExists = await _db.Spaces.AnyAsync(t => t.Slug == slug);
        if (slugExists)
            return Conflict(new { error = $"A space with slug '{slug}' already exists" });

        var space = new SpaceEntity
        {
            Name = request.Name.Trim(),
            Slug = slug,
            Description = request.Description,
            IsEnabled = true,
            MaxValidityDays = request.MaxValidityDays ?? 0,
            // Shorten unless the caller asks otherwise: a new space behaves exactly as every
            // space did before this setting existed.
            ValidityCeilingBehavior = request.ValidityCeilingBehavior ?? ValidityCeilingBehavior.Shorten,
            PqcOnlySince = request.PqcOnly ? DateTime.UtcNow : null,
        };

        _db.Spaces.Add(space);
        await _db.SaveChangesAsync();

        // === Auto-generate space-level permission groups ===
        var spaceRoles = new[]
        {
            ("Administrator", "admin", "Admin", Capabilities.AdministratorTemplate),
            ("Operator", "operator", "Operator", Capabilities.OperatorTemplate),
            ("Auditor", "auditor", "Auditor", Capabilities.AuditorTemplate),
            ("Requester", "user", "User", Capabilities.RequesterTemplate)
        };

        foreach (var (templateName, suffix, displaySuffix, _) in spaceRoles)
        {
            var groupName = $"space-{space.Slug}-{suffix}";
            if (!await _db.CaGroups.AnyAsync(g => g.Name == groupName))
            {
                var newGroup = new CaGroupEntity
                {
                    Name = groupName,
                    DisplayName = $"Space {space.Name} {displaySuffix}",
                    CertificateAuthorityId = null, // Space-wide, not CA-specific
                    TemplateName = templateName,
                    IsSystemGroup = false,
                    IsAutoGenerated = true,
                    SpaceId = space.Id,
                    RequiredQuorum = 1,
                };
                _db.CaGroups.Add(newGroup);
                await _db.SaveChangesAsync();

                BootstrapProfileSeeder.AssignBuiltInRoleToGroup(_db, newGroup, templateName);
            }
        }

        await _audit.LogAsync(AuditActionType.SpaceCreated, _currentUser.User?.Id, _currentUser.User?.Username,
            "Space", space.Id.ToString(),
            request.PqcOnly ? new { space.Name, space.Slug, PqcOnly = true } : new { space.Name, space.Slug },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        if (space.PqcOnlySince is DateTime since)
            await _audit.LogAsync(AuditActionType.PqcOnlyTurnedOn, _currentUser.User?.Id, _currentUser.User?.Username,
                "Space", space.Id.ToString(),
                new { Scope = $"space '{space.Name}'", SpaceId = space.Id, Since = since, AtCreation = true },
                HttpContext.Connection.RemoteIpAddress?.ToString(), spaceId: space.Id);

        return CreatedAtAction(nameof(GetById), new { id = space.Id }, new
        {
            space.Id,
            space.Name,
            space.Slug,
            space.Description,
            space.IsEnabled,
            space.CreatedAt,
            space.MaxValidityDays,
            space.ValidityCeilingBehavior,
            space.RequireKeyCeremony,
            space.CeremonyRequiredApprovals,
            space.PqcOnlySince,
        });
    }

    /// <summary>
    /// Changes a space's name, slug, description, validity ceiling, enabled state or key-ceremony
    /// policy.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Only the fields sent change. A name or slug another space has is 409, a name empty or only
    /// spaces is 400 (the name is stored trimmed), the slug <c>system</c> is 400, and a negative <c>maxValidityDays</c> is 400. Changing
    /// <c>isEnabled</c> needs a step-up for <c>enable-space</c> or <c>disable-space</c> in the
    /// <c>X-MFA-Token</c> header: 403 with <c>requiresStepUp</c> otherwise. A space that does not
    /// exist is 404. While a space is disabled its CAs follow the rule for a disabled CA: "A disabled CA stops issuing, but continues responding and revoking through the protocols it has enabled."
    /// They issue nothing, and neither does a CA of another space, or an instance CA, issued
    /// beneath one of them; their certificates are still served to anonymous callers. A disable
    /// that would leave no CA in service to vouch for a client certificate while
    /// <c>Mtls.RequiredPaths</c> requires one is refused with 409 unless <c>acknowledgeMtlsSignInStops</c>
    /// is true, as for <c>DELETE</c>. A disable also signs out the holders of the client certificates
    /// it stops, as for <c>DELETE</c>: the answer adds <c>mtlsUsersSignedOut</c>,
    /// <c>mtlsSessionsEnded</c> and <c>callerSignedOut</c> (each 0 or false otherwise), and the
    /// audit entry records both counts.
    /// </para>
    /// <para>
    /// A change to <c>requireKeyCeremony</c> or <c>ceremonyRequiredApprovals</c> (stored as at
    /// least 1) applies at once only for a system super-administrator, and turning
    /// <c>requireKeyCeremony</c> off then needs a step-up for <c>disable-ceremony-requirement</c>
    /// (403 otherwise). Anyone else's change opens a policy-change ceremony for the space: the
    /// other fields are saved, and the answer is 202 with <c>ceremonyId</c>, <c>message</c> and
    /// <c>space</c>, which still shows the current ceremony policy. Such a change is refused with
    /// 409 before anything is saved when nobody else could approve the ceremony, and 409 when one is
    /// already pending for the space.
    /// </para>
    /// <para>
    /// Audited as <c>SpaceUpdated</c>. The answer is the space's fields as the list gives them,
    /// without the counts and PQC Only state, and the three sign-out fields.
    /// </para>
    /// </remarks>
    /// <param name="id">The space's id.</param>
    /// <param name="request">The fields to change.</param>
    /// <param name="mfaToken">The step-up token, when the change needs one.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}")]
    [ProducesResponseType(typeof(SpaceSummary), 200)]
    [ProducesResponseType(typeof(SpacePolicyChangePending), 202)]
    public async Task<IActionResult> Update(
        Guid id,
        [FromBody] UpdateSpaceRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();

        var space = await _db.Spaces.FindAsync(id);
        if (space == null)
            return NotFound(new { error = $"Space with ID {id} not found" });

        // A disable here is held to the same mTLS acknowledgement as DELETE, asked before the step-up.
        var disabling = request.IsEnabled == false && space.IsEnabled;
        if (disabling
            && MtlsAcknowledgementRefusal(await MtlsDisableImpact.OfDisablingAsync(_db, null, space.Id, HttpContext.RequestAborted), request.AcknowledgeMtlsSignInStops == true) is { } mtlsRefusal)
            return mtlsRefusal;

        // Toggling a space's enabled state (e.g. re-enabling a disabled space) is a
        // high-impact action — require step-up MFA. Other edits (no IsEnabled in the
        // request) are unaffected.
        if (request.IsEnabled.HasValue && request.IsEnabled.Value != space.IsEnabled)
        {
            var op = request.IsEnabled.Value ? StepUpOps.EnableSpace : StepUpOps.DisableSpace;
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, op))
                return StatusCode(403, new
                {
                    error = "MFA re-verification required to change a space's enabled state. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                    requiresStepUp = true
                });
        }

        // Compute proposed security-policy values: null if the request is not carrying a
        // change (missing or equal to current). The policy-change service treats null as
        // "not changing" on both the IsDowngrade check and the ceremony snapshot.
        bool? proposedRequireKeyCeremony =
            request.RequireKeyCeremony.HasValue && request.RequireKeyCeremony.Value != space.RequireKeyCeremony
                ? request.RequireKeyCeremony
                : null;
        int? proposedCeremonyRequiredApprovals = null;
        if (request.CeremonyRequiredApprovals.HasValue)
        {
            var normalized = Math.Max(1, request.CeremonyRequiredApprovals.Value);
            if (normalized != space.CeremonyRequiredApprovals)
                proposedCeremonyRequiredApprovals = normalized;
        }

        // ANY change to the key-ceremony policy fields is routed through a SpacePolicyChange ceremony
        // unless the caller is a system-SUPER (who may apply it directly). Unchanged values fall
        // through to the direct-write path. (Mirrors the combined settings endpoint.)
        var keyCeremonyChanged = proposedRequireKeyCeremony.HasValue || proposedCeremonyRequiredApprovals.HasValue;
        bool callerIsSuper = _currentUser.User != null && await _controlledUserSvc.IsSuperAsync(_currentUser.User.Id);
        var gateThroughCeremony = keyCeremonyChanged && !callerIsSuper;

        // Before anything is saved: a ceremony nobody else could approve is refused (409).
        if (gateThroughCeremony && _currentUser.User != null)
            await _spacePolicyChangeService.EnsureChangeApprovableAsync(space.Id, _currentUser.User.Id);

        // KC-07: Disabling ceremony requirement requires step-up MFA. Only enforced on
        // the direct-write path (system-super); the ceremony path has its
        // own multi-party quorum check and does not require step-up MFA at initiation.
        if (!gateThroughCeremony
            && request.RequireKeyCeremony.HasValue
            && space.RequireKeyCeremony
            && !request.RequireKeyCeremony.Value)
        {
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(
                    _cache, HttpContext, mfaToken, StepUpOps.DisableCeremonyRequirement))
                return StatusCode(403, new
                {
                    error = "MFA re-verification required to disable key ceremony requirement. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                    requiresStepUp = true
                });
        }

        if (RequestText.BlankError(request.Name, "name") is string blankName)
            return BadRequest(new { error = blankName });
        if (request.Name != null)
        {
            var nameExists = await _db.Spaces.AnyAsync(t => t.Name == request.Name.Trim() && t.Id != id);
            if (nameExists)
                return Conflict(new { error = $"A space with name '{request.Name.Trim()}' already exists" });
            space.Name = request.Name.Trim();
        }

        if (request.Slug != null)
        {
            var slug = GenerateSlug(request.Slug);
            if (slug == ReservedInstanceSlug)
                return BadRequest(new { error = $"The slug '{ReservedInstanceSlug}' is reserved: instance CAs' groups are named with it." });
            var slugExists = await _db.Spaces.AnyAsync(t => t.Slug == slug && t.Id != id);
            if (slugExists)
                return Conflict(new { error = $"A space with slug '{slug}' already exists" });
            space.Slug = slug;
        }

        if (request.Description != null)
            space.Description = request.Description;
        if (request.MaxValidityDays.HasValue)
        {
            // Negative is rejected rather than coerced: 0 already means unlimited, so there is no
            // reading of -1 that the caller could have meant and every reading is a bug worth
            // hearing about at the boundary instead of at issuance.
            if (request.MaxValidityDays.Value < 0)
                return BadRequest(new { error = "MaxValidityDays must be 0 (unlimited) or a positive number of days." });
            space.MaxValidityDays = request.MaxValidityDays.Value;
        }
        if (request.ValidityCeilingBehavior.HasValue)
            space.ValidityCeilingBehavior = request.ValidityCeilingBehavior.Value;
        bool? enabledChangedTo = request.IsEnabled is bool enabled && enabled != space.IsEnabled ? enabled : null;
        if (request.IsEnabled.HasValue)
            space.IsEnabled = request.IsEnabled.Value;

        var ceremonyWasRequired = space.RequireKeyCeremony;

        // Security-policy fields: applied inline only on the direct-write path (super, or no change).
        // When gating, they stay unchanged here and are applied when the ceremony executes.
        if (!gateThroughCeremony)
        {
            if (request.RequireKeyCeremony.HasValue)
                space.RequireKeyCeremony = request.RequireKeyCeremony.Value;
            if (request.CeremonyRequiredApprovals.HasValue)
                space.CeremonyRequiredApprovals = Math.Max(1, request.CeremonyRequiredApprovals.Value);
        }

        // Holders of client certificates the disable stops are signed out, committed with it.
        var signedOut = disabling
            ? await MtlsIssuerSignOut.EndAsync(_db, null, space.Id, DateTime.UtcNow, HttpContext.RequestAborted)
            : null;

        // A sign-in by a holder at the same moment does not fail the disable.
        await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(_db, DateTime.UtcNow);

        if (signedOut != null)
            await signedOut.RecordAsync(_cache, _audit, _currentUser.User?.Id, _currentUser.User?.Username);
        var sessionsEnded = signedOut?.SessionsEnded ?? 0;
        var usersSignedOut = signedOut?.UsersSignedOut ?? 0;
        var callerSignedOut = signedOut?.Includes(_currentUser.User?.Id) == true;

        // Audit specifically when ceremony requirement is disabled inline
        if (ceremonyWasRequired && !space.RequireKeyCeremony)
        {
            await _audit.LogAsync(AuditActionType.SpaceUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
                "Space", space.Id.ToString(),
                new { space.Name, space.Slug, CeremonyRequirementDisabled = true, DisabledBy = _currentUser.User?.Username, EnabledChangedTo = enabledChangedTo, MtlsSessionsEnded = sessionsEnded, MtlsUsersSignedOut = usersSignedOut },
                HttpContext.Connection.RemoteIpAddress?.ToString());
        }
        else
        {
            await _audit.LogAsync(AuditActionType.SpaceUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
                "Space", space.Id.ToString(),
                new
                {
                    space.Name, space.Slug, CeremonyRequirementEnabled = !ceremonyWasRequired && space.RequireKeyCeremony,
                    EnabledChangedTo = enabledChangedTo, MtlsSessionsEnded = sessionsEnded, MtlsUsersSignedOut = usersSignedOut,
                },
                HttpContext.Connection.RemoteIpAddress?.ToString());
        }

        // If we gated a key-ceremony change behind a ceremony, open it now and return 202
        // alongside the (already-persisted) non-gated field updates.
        if (gateThroughCeremony)
        {
            if (_currentUser.User == null)
                return Unauthorized();

            Guid ceremonyId;
            try
            {
                ceremonyId = await _spacePolicyChangeService.InitiateChangeAsync(
                    space.Id,
                    proposedRequireKeyCeremony,
                    proposedCeremonyRequiredApprovals,
                    _currentUser.User.Id,
                    _currentUser.User.Username);
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("already pending", StringComparison.OrdinalIgnoreCase))
            {
                return Conflict(new
                {
                    error = "A space policy-change ceremony is already pending for this space. Resolve or cancel it before opening a new one."
                });
            }

            Log.Warning(
                "Space policy downgrade requires ceremony: space={SpaceId} initiator={Initiator} ceremonyId={CeremonyId}",
                space.Id,
                _currentUser.User.Username,
                ceremonyId);

            return Accepted(new
            {
                ceremonyId,
                message = "Policy change requires ceremony approval. Approve via /api/v1/admin/ceremonies/{id}/approve.",
                space = new
                {
                    space.Id,
                    space.Name,
                    space.Slug,
                    space.Description,
                    space.IsEnabled,
                    space.CreatedAt,
                    space.MaxValidityDays,
                    space.ValidityCeilingBehavior,
                    space.RequireKeyCeremony,
                    space.CeremonyRequiredApprovals
                },
                mtlsSessionsEnded = sessionsEnded,
                mtlsUsersSignedOut = usersSignedOut,
                callerSignedOut,
            });
        }

        return Ok(new
        {
            space.Id,
            space.Name,
            space.Slug,
            space.Description,
            space.IsEnabled,
            space.CreatedAt,
            space.MaxValidityDays,
            space.ValidityCeilingBehavior,
            space.RequireKeyCeremony,
            space.CeremonyRequiredApprovals,
            mtlsSessionsEnded = sessionsEnded,
            mtlsUsersSignedOut = usersSignedOut,
            callerSignedOut,
        });
    }

    /// <summary>
    /// Saves a space's settings page in one request, with one step-up.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Covers the description, the validity ceiling (<c>maxValidityDays</c>, 0 for none, and
    /// <c>validityCeilingBehavior</c>), the key-ceremony policy (<c>requireKeyCeremony</c>,
    /// <c>ceremonyRequiredApprovals</c>), the issuance quotas of the space's CAs, and the user
    /// quorums of the space and its CAs. One <c>update-space-settings</c> step-up covers it all.
    /// Fields left out or null are not changed. The user quorums are written only when
    /// <c>applyUserQuorums</c> is true, and then <c>userQuorum</c> null clears the space's value.
    /// </para>
    /// <para>
    /// A quorum below 1, or a CA quorum above the space's new effective value, is 400; entries of
    /// <c>caQuorums</c> for CAs outside the space are ignored. So is a new user quorum above its
    /// scope's <c>limit</c> (<c>GET /api/v1/admin/user-quorum</c>), the number of accounts that could
    /// approve a change to one of its administrators today; a stored value above it is kept, and
    /// sending it again is accepted. Each <c>caQuotas</c> entry names a
    /// CA's Administrator group (404 when it does not exist, 400 for another kind of group), and its
    /// limits must be 0 (unlimited) or more (400). A negative <c>maxValidityDays</c> is 400. A space
    /// that does not exist is 404.
    /// </para>
    /// <para>
    /// A change to the key-ceremony policy or to a user quorum applies at once only for a system
    /// super-administrator. Anyone else's opens one policy-change ceremony for the space with all of
    /// those changes: the other settings are saved, and the answer is 202 with <c>ceremonyId</c>,
    /// <c>message</c> and <c>settings</c>. Such a save is refused with 409 before anything is saved
    /// when nobody else could approve the ceremony, and 409 when one is already pending for the
    /// space.
    /// </para>
    /// <para>
    /// Audited as <c>SpaceUpdated</c>. The answer is <c>id</c>, <c>name</c>, <c>description</c>,
    /// <c>requireKeyCeremony</c>, <c>ceremonyRequiredApprovals</c> and <c>userQuorum</c>.
    /// </para>
    /// </remarks>
    /// <param name="id">The space's id.</param>
    /// <param name="request">The settings.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}/settings")]
    [RequireStepUp(StepUpOps.UpdateSpaceSettings, "id")]
    [ProducesResponseType(typeof(SpaceSettings), 200)]
    [ProducesResponseType(typeof(SpaceSettingsPending), 202)]
    public async Task<IActionResult> UpdateSettings(Guid id, [FromBody] UpdateSpaceSettingsRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        var space = await _db.Spaces.FindAsync(id);
        if (space == null)
            return NotFound(new { error = $"Space with ID {id} not found" });

        // ── key-ceremony (security-policy) downgrade gating — mirrors Update ──
        bool? proposedRequireKeyCeremony =
            request.RequireKeyCeremony.HasValue && request.RequireKeyCeremony.Value != space.RequireKeyCeremony
                ? request.RequireKeyCeremony
                : null;
        int? proposedCeremonyRequiredApprovals = null;
        if (request.CeremonyRequiredApprovals.HasValue)
        {
            var normalized = Math.Max(1, request.CeremonyRequiredApprovals.Value);
            if (normalized != space.CeremonyRequiredApprovals)
                proposedCeremonyRequiredApprovals = normalized;
        }

        var keyCeremonyChanged = proposedRequireKeyCeremony.HasValue || proposedCeremonyRequiredApprovals.HasValue;

        // Only a system-SUPER may change ceremony/quorum thresholds directly. A regular system/CA admin
        // routes ANY such change (up or down) through a SpacePolicyChange ceremony. The single
        // UpdateSpaceSettings step-up token (validated by the filter) covers the direct-write path.
        bool callerIsSuper = _currentUser.User != null && await _controlledUserSvc.IsSuperAsync(_currentUser.User.Id);

        // ── validate user-approval quorums up-front (space is the ceiling for its CAs) ──
        if (request.ApplyUserQuorums)
        {
            if (request.UserQuorum is int tq && tq < 1)
                return BadRequest(new { error = "Space quorum must be at least 1, or null to inherit." });

            var spaceQuorumEffective = Math.Max(1, request.UserQuorum ?? 1);
            foreach (var cq in request.CaQuorums)
            {
                if (cq.Quorum is int q)
                {
                    if (q < 1)
                        return BadRequest(new { error = "A CA quorum must be at least 1, or null to inherit." });
                    if (q > spaceQuorumEffective)
                        return BadRequest(new { error = $"A CA's quorum can't exceed its space's ({spaceQuorumEffective}). Use {spaceQuorumEffective} or lower, or clear it to inherit." });
                }
            }
        }

        // ── load + validate the CA quota groups we'll touch ──
        var groupIds = request.CaQuotas.Select(c => c.GroupId).ToList();
        var groups = await _db.CaGroups.Include(g => g.Grants)
            .Where(g => groupIds.Contains(g.Id)).ToListAsync();
        foreach (var qd in request.CaQuotas)
        {
            var group = groups.FirstOrDefault(g => g.Id == qd.GroupId);
            if (group == null)
                return NotFound(new { error = $"Group {qd.GroupId} not found." });
            if (group.TemplateName != "Administrator")
                return BadRequest(new { error = "Quotas can only be configured on a CA's administrator group." });
            if (qd.MaxCertificates < 0 || qd.MaxPendingRequests < 0)
                return BadRequest(new { error = "Quota values must be 0 (unlimited) or a positive integer." });
        }

        // ── per-CA user-quorum targets, scoped to this space ──
        var caIds = request.CaQuorums.Select(c => c.CaId).ToList();
        var cas = request.ApplyUserQuorums
            ? await _db.CertificateAuthorities.Where(c => c.SpaceId == id && caIds.Contains(c.Id)).ToListAsync()
            : new List<CertificateAuthorityEntity>();

        // ── a user quorum no ceremony could meet is refused before anything is saved ──
        if (request.ApplyUserQuorums)
        {
            var guard = HttpContext.RequestServices?.GetService<ICeremonyQuorumGuard>() ?? new CeremonyQuorumGuard(_db);
            if (await QuorumBound.UserQuorumRefusalAsync(_db, guard, UserQuorumScope.Space, space.Id, request.UserQuorum, space.UserCeremonyRequiredApprovals) is string spaceTooHigh)
                return BadRequest(new { error = spaceTooHigh });
            foreach (var ca in cas)
            {
                var proposedQ = request.CaQuorums.First(c => c.CaId == ca.Id).Quorum;
                if (await QuorumBound.UserQuorumRefusalAsync(_db, guard, UserQuorumScope.Ca, ca.Id, proposedQ, ca.UserCeremonyRequiredApprovals) is string caTooHigh)
                    return BadRequest(new { error = $"{ca.Label ?? ca.Name}: {caTooHigh}" });
            }
        }

        // ── compute which ceremony/quorum thresholds actually change (these are ceremony-gated) ──
        bool userQuorumChanged = request.ApplyUserQuorums && request.UserQuorum != space.UserCeremonyRequiredApprovals;
        var caQuorumChanges = new List<ModularCA.Shared.Models.CaUserQuorumChange>();
        if (request.ApplyUserQuorums)
        {
            foreach (var ca in cas)
            {
                var proposedQ = request.CaQuorums.First(c => c.CaId == ca.Id).Quorum;
                if (proposedQ != ca.UserCeremonyRequiredApprovals)
                    caQuorumChanges.Add(new ModularCA.Shared.Models.CaUserQuorumChange { CaId = ca.Id, ProposedQuorum = proposedQ });
            }
        }
        var gateThroughCeremony = (keyCeremonyChanged || userQuorumChanged || caQuorumChanges.Count > 0) && !callerIsSuper;

        // Before anything is saved: a ceremony nobody else could approve is refused (409).
        if (gateThroughCeremony && _currentUser.User != null)
            await _spacePolicyChangeService.EnsureChangeApprovableAsync(space.Id, _currentUser.User.Id);

        // ── apply: non-gated space fields (always — not security thresholds) ──
        if (request.Description != null) space.Description = request.Description;
        // MaxValidityDays was missing here from the day the space ceiling landed, so the space
        // detail page — whose one Save posts to this sub-resource, not to the space PUT — sent
        // the field and had it silently dropped. The only way to set a space ceiling was the raw
        // API. Same negative guard as Update: 0 already means unlimited, so a negative value has no
        // reading the caller could have intended.
        if (request.MaxValidityDays.HasValue)
        {
            if (request.MaxValidityDays.Value < 0)
                return BadRequest(new { error = "MaxValidityDays must be 0 (unlimited) or a positive number of days." });
            space.MaxValidityDays = request.MaxValidityDays.Value;
        }
        // Not ceremony-gated. Refuse is the *stricter* of the two behaviours — it issues fewer
        // certificates, not more — and it cannot reach the enrollment protocols or the renewal
        // jobs, so turning it on cannot take a fleet offline. Gating it would put a quorum in front
        // of tightening a policy, which is the wrong way round.
        if (request.ValidityCeilingBehavior.HasValue)
            space.ValidityCeilingBehavior = request.ValidityCeilingBehavior.Value;

        var ceremonyWasRequired = space.RequireKeyCeremony;

        // ── apply: ceremony/quorum thresholds INLINE only when NOT gating (super, or nothing changed).
        // When gating, these stay unchanged here and are applied later when the ceremony executes. ──
        if (!gateThroughCeremony)
        {
            if (request.RequireKeyCeremony.HasValue) space.RequireKeyCeremony = request.RequireKeyCeremony.Value;
            if (request.CeremonyRequiredApprovals.HasValue) space.CeremonyRequiredApprovals = Math.Max(1, request.CeremonyRequiredApprovals.Value);
            if (request.ApplyUserQuorums)
            {
                space.UserCeremonyRequiredApprovals = request.UserQuorum;
                foreach (var ca in cas)
                    ca.UserCeremonyRequiredApprovals = request.CaQuorums.First(c => c.CaId == ca.Id).Quorum;
            }
        }

        // ── apply: per-CA issuance quotas (not a security threshold — always applied) ──
        foreach (var group in groups)
        {
            var qd = request.CaQuotas.First(c => c.GroupId == group.Id);
            group.MaxCertificates = qd.MaxCertificates;
            group.MaxPendingRequests = qd.MaxPendingRequests;
            await ModularCA.Core.Services.QuotaLimits.ClearLegacyAsync(_db, group.CertificateAuthorityId);
        }

        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.SpaceUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "Space", space.Id.ToString(),
            new
            {
                space.Name,
                SettingsBatch = true,
                GatedThroughCeremony = gateThroughCeremony,
                CeremonyRequirementDisabled = !gateThroughCeremony && ceremonyWasRequired && !space.RequireKeyCeremony,
                CeremonyRequirementEnabled = !gateThroughCeremony && !ceremonyWasRequired && space.RequireKeyCeremony,
                QuotasUpdated = request.CaQuotas.Count,
            },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        // ── ceremony-gated path: open ONE bundled ceremony for all the threshold changes, return 202
        // alongside the (already-persisted) non-gated changes. ──
        if (gateThroughCeremony)
        {
            if (_currentUser.User == null)
                return Unauthorized();

            Guid ceremonyId;
            try
            {
                ceremonyId = await _spacePolicyChangeService.InitiateChangeAsync(
                    space.Id,
                    proposedRequireKeyCeremony,
                    proposedCeremonyRequiredApprovals,
                    _currentUser.User.Id,
                    _currentUser.User.Username,
                    userQuorumIncluded: userQuorumChanged,
                    proposedUserQuorum: userQuorumChanged ? request.UserQuorum : null,
                    caUserQuorums: caQuorumChanges);
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("already pending", StringComparison.OrdinalIgnoreCase))
            {
                return Conflict(new
                {
                    error = "A space policy-change ceremony is already pending for this space. Resolve or cancel it before opening a new one."
                });
            }

            Log.Warning(
                "Space settings save gated ceremony/quorum changes behind a ceremony: space={SpaceId} initiator={Initiator} ceremonyId={CeremonyId}",
                space.Id, _currentUser.User.Username, ceremonyId);

            return Accepted(new
            {
                ceremonyId,
                message = "Changing ceremony or quorum thresholds requires ceremony approval. Approve via /api/v1/admin/ceremonies/{id}/approve.",
                settings = SpaceSettingsRepresentation(space),
            });
        }

        return Ok(SpaceSettingsRepresentation(space));
    }

    /// <summary>The canonical settings representation returned by the settings sub-resource.</summary>
    private static object SpaceSettingsRepresentation(SpaceEntity t) => new
    {
        t.Id,
        t.Name,
        t.Description,
        t.RequireKeyCeremony,
        t.CeremonyRequiredApprovals,
        UserQuorum = t.UserCeremonyRequiredApprovals,
    };

    /// <summary>
    /// Disables a space, keeping it, its CAs and their data.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Its CAs follow the rule for a disabled CA: "A disabled CA stops issuing, but continues responding and revoking through the protocols it has enabled."
    /// Disabling cascades to the CAs they issued. While the space is disabled its CAs issue
    /// nothing, and neither does a CA of another space, or an instance CA, issued beneath one of
    /// them. They still serve their certificates and chains to anonymous callers, take revocation
    /// requests and answer about what exists through the protocols switched on for them; their
    /// CRLs are still signed and served, and they answer OCSP while their OCSP is on. To stop OCSP
    /// answers, switch OCSP off for the CA or revoke its certificate. All of it issues again once
    /// the space is enabled (<c>PUT</c> with <c>isEnabled: true</c>). Needs a step-up for
    /// <c>disable-space</c> in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp</c>
    /// otherwise); 404 for an unknown space, 400 for one already disabled. The answer gives a
    /// <c>message</c> and <c>casElsewhereStopIssuing</c>, how many CAs outside the space, beneath
    /// one of its CAs, issued until then and stop now. Audited as <c>SpaceDisabled</c>, with that count.
    /// </para>
    /// <para>
    /// Client certificates signed by a CA that is not issuing do not sign in. The answer also gives
    /// <c>mtlsSigningCasStopping</c> (the CAs groups name for mTLS, or that signed enrolled client
    /// certificates, that stop now), <c>mtlsGroupsAffected</c> (the groups that name one of them)
    /// and <c>mtlsCredentialsAffected</c> (the unrevoked, unexpired client certificates they
    /// signed), all recorded in the audit entry. When mTLS is on, <c>Mtls.RequiredPaths</c> lists a
    /// path, and the disable would leave no such CA in service, every client certificate would be
    /// refused on those paths, the request that enables the space again included: the disable is
    /// refused with 409, with <c>requiresAcknowledgement: "acknowledgeMtlsSignInStops"</c> and the
    /// three counts, before the step-up is asked for and with nothing changed, unless the query
    /// carries <c>acknowledgeMtlsSignInStops=true</c>.
    /// </para>
    /// <para>
    /// The disable also ends every session of each account whose client certificate signed in
    /// until now and stops with it, as revoking the certificate would; sessions do not record
    /// which factor opened them. <c>mtlsUsersSignedOut</c> counts the accounts,
    /// <c>mtlsSessionsEnded</c> their sessions, both recorded in the audit entry, and each account
    /// gets a <c>UserSessionsEnded</c> entry. <c>callerSignedOut</c> is true when the administrator
    /// making the change is one of them: this answer still arrives, and the next request needs a
    /// new sign-in. Enabling the space again lets the certificates sign in again and restores no
    /// session.
    /// </para>
    /// </remarks>
    /// <param name="id">The space's id.</param>
    /// <param name="mfaToken">The step-up token for <c>disable-space</c>.</param>
    /// <param name="acknowledgeMtlsSignInStops">True to disable the space even though no CA that signs client certificates for sign-in would stay in service while <c>Mtls.RequiredPaths</c> requires a client certificate.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpDelete("{id:guid}")]
    [ProducesResponseType(typeof(SpaceDisableResult), 200)]
    public async Task<IActionResult> Disable(
        Guid id,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null,
        [FromQuery] bool acknowledgeMtlsSignInStops = false)
    {
        await _currentUser.EnsureLoadedAsync();

        var space = await _db.Spaces.FindAsync(id);
        if (space == null)
            return NotFound(new { error = $"Space with ID {id} not found" });

        if (!space.IsEnabled)
            return BadRequest(new { error = "Space is already disabled" });

        // Asked before the step-up, so the step-up is not spent on a disable that is then refused.
        var mtls = await MtlsDisableImpact.OfDisablingAsync(_db, null, space.Id, HttpContext.RequestAborted);
        if (MtlsAcknowledgementRefusal(mtls, acknowledgeMtlsSignInStops) is { } refusal)
            return refusal;

        // Disabling a space is a high-impact action — require step-up MFA re-verification.
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(
                _cache, HttpContext, mfaToken, StepUpOps.DisableSpace))
            return StatusCode(403, new
            {
                error = "MFA re-verification required to disable a space. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                requiresStepUp = true
            });

        // Disabling cascades: the CAs elsewhere beneath this space's CAs that issue now stop.
        var elsewhere = (await ModularCA.Core.Services.CaServiceMap.LoadAsync(_db, HttpContext.RequestAborted)).InServiceElsewhereBeneath(space.Id);
        // Holders of client certificates the disable stops are signed out, committed with it.
        var signedOut = await MtlsIssuerSignOut.EndAsync(_db, null, space.Id, DateTime.UtcNow, HttpContext.RequestAborted);
        space.IsEnabled = false;
        await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(_db, DateTime.UtcNow);
        await signedOut.RecordAsync(_cache, _audit, _currentUser.User?.Id, _currentUser.User?.Username);

        await _audit.LogAsync(AuditActionType.SpaceDisabled, _currentUser.User?.Id, _currentUser.User?.Username,
            "Space", space.Id.ToString(),
            new
            {
                space.Name, space.Slug, CasElsewhereStopIssuing = elsewhere,
                MtlsSigningCasStopping = mtls.SigningCasStopping, MtlsGroupsAffected = mtls.GroupsAffected, MtlsCredentialsAffected = mtls.CredentialsAffected,
                MtlsSignInStopsAcknowledged = acknowledgeMtlsSignInStops && mtls.LeavesNoMtlsSigningCa,
                MtlsSessionsEnded = signedOut.SessionsEnded, MtlsUsersSignedOut = signedOut.UsersSignedOut,
            },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new
        {
            message = $"Space '{space.Name}' has been disabled",
            casElsewhereStopIssuing = elsewhere,
            mtlsSigningCasStopping = mtls.SigningCasStopping,
            mtlsGroupsAffected = mtls.GroupsAffected,
            mtlsCredentialsAffected = mtls.CredentialsAffected,
            mtlsSessionsEnded = signedOut.SessionsEnded,
            mtlsUsersSignedOut = signedOut.UsersSignedOut,
            callerSignedOut = signedOut.Includes(_currentUser.User?.Id),
        });
    }

    /// <summary>
    /// The 409 for a disable that would leave no CA in service to vouch for a client certificate
    /// where <c>Mtls.RequiredPaths</c> requires one (<see cref="MtlsDisableImpact.NeedsAcknowledgement"/>),
    /// unless <paramref name="acknowledged"/>; null when the disable may go ahead.
    /// </summary>
    private ConflictObjectResult? MtlsAcknowledgementRefusal(MtlsDisableImpact mtls, bool acknowledged)
    {
        var config = HttpContext.RequestServices.GetRequiredService<SystemConfig>();
        if (acknowledged || !mtls.NeedsAcknowledgement(config.Mtls.Enabled, config.Mtls.RequiredPaths))
            return null;
        return Conflict(new
        {
            error = MtlsDisableImpact.AcknowledgementRefusal.Replace("disable it anyway", "disable the space anyway"),
            requiresAcknowledgement = "acknowledgeMtlsSignInStops",
            mtlsSigningCasStopping = mtls.SigningCasStopping,
            mtlsGroupsAffected = mtls.GroupsAffected,
            mtlsCredentialsAffected = mtls.CredentialsAffected,
        });
    }

    /// <summary>
    /// The slug instance CAs' groups carry (<c>system_&lt;label&gt;_&lt;role&gt;</c>), which no
    /// space may take, or its CA groups would collide with theirs.
    /// </summary>
    private const string ReservedInstanceSlug = "system";

    /// <summary>
    /// Generates a URL-safe slug from the given input string by lowercasing,
    /// replacing spaces and non-alphanumeric characters with hyphens, and trimming.
    /// </summary>
    private static string GenerateSlug(string input)
    {
        var slug = input.Trim().ToLowerInvariant();
        slug = SlugCleanupRegex().Replace(slug, "-");
        slug = SlugCollapseRegex().Replace(slug, "-");
        return slug.Trim('-');
    }

    [GeneratedRegex(@"[^a-z0-9\-]")]
    private static partial Regex SlugCleanupRegex();

    [GeneratedRegex(@"-{2,}")]
    private static partial Regex SlugCollapseRegex();
}

/// <summary>
/// Request body for creating a new space.
/// </summary>
public class CreateSpaceRequest
{
    /// <summary>Human-readable space name. Must be unique.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional URL-safe slug. Auto-generated from name if not provided.</summary>
    public string? Slug { get; set; }

    /// <summary>Optional description of the space.</summary>
    public string? Description { get; set; }

    /// <summary>
    /// Longest validity, in days, a leaf certificate issued by this space's CAs may carry.
    /// 0 = unlimited. What happens to a request above it is <c>validityCeilingBehavior</c>.
    /// </summary>
    public int? MaxValidityDays { get; set; }

    /// <summary>
    /// What to do when a request exceeds <c>maxValidityDays</c>: <c>Shorten</c> (the default:
    /// the certificate is issued shorter, with warning <c>MCA-ISS-004</c>) or <c>Refuse</c>.
    /// Refuse governs interactive and administrator issuance only: ACME, EST, SCEP, CMP and the
    /// renewal jobs always shorten, because the enrolling client can neither see the space ceiling
    /// nor change its own request.
    /// </summary>
    public ValidityCeilingBehavior? ValidityCeilingBehavior { get; set; }

    /// <summary>
    /// Create the space already in PQC Only mode: its CAs must be post-quantum and sit under
    /// post-quantum CAs, and it issues only post-quantum certificates. No impact preview is asked,
    /// since a new space has nothing to stop. Turning it off later needs a ceremony.
    /// </summary>
    public bool PqcOnly { get; set; }
}

/// <summary>
/// Request body for updating a space. All fields are optional; only provided fields are updated.
/// </summary>
public class UpdateSpaceRequest
{
    /// <summary>New space name.</summary>
    public string? Name { get; set; }

    /// <summary>New URL-safe slug.</summary>
    public string? Slug { get; set; }

    /// <summary>New description.</summary>
    public string? Description { get; set; }

    /// <summary>
    /// Longest validity, in days, a leaf certificate issued by this space's CAs may carry.
    /// 0 = unlimited. What happens to a request above it is <c>validityCeilingBehavior</c>.
    /// </summary>
    public int? MaxValidityDays { get; set; }

    /// <summary>
    /// What to do when a request exceeds <c>maxValidityDays</c>: <c>Shorten</c> (the default:
    /// the certificate is issued shorter, with warning <c>MCA-ISS-004</c>) or <c>Refuse</c>.
    /// Refuse governs interactive and administrator issuance only: ACME, EST, SCEP, CMP and the
    /// renewal jobs always shorten, because the enrolling client can neither see the space ceiling
    /// nor change its own request.
    /// </summary>
    public ValidityCeilingBehavior? ValidityCeilingBehavior { get; set; }

    /// <summary>Enable or disable the space. Used to re-enable a previously disabled space.</summary>
    public bool? IsEnabled { get; set; }

    /// <summary>
    /// True to disable the space even though no CA that signs client certificates for sign-in
    /// would stay in service while <c>Mtls.RequiredPaths</c> requires a client certificate;
    /// without it that disable is refused with 409, as <c>DELETE</c> refuses it. Ignored otherwise.
    /// </summary>
    public bool? AcknowledgeMtlsSignInStops { get; set; }

    /// <summary>Whether creating a CA in this space requires a key ceremony.</summary>
    public bool? RequireKeyCeremony { get; set; }

    /// <summary>
    /// Number of approvals required for key ceremonies in this space, stored as at least 1. The
    /// initiator is never counted toward this total, so a value of 1 still requires one approver
    /// other than the person who started the ceremony.
    /// </summary>
    public int? CeremonyRequiredApprovals { get; set; }
}

/// <summary>
/// Request body for saving a space's settings page (<c>PUT /api/v1/admin/spaces/{id}/settings</c>):
/// the validity ceiling, the key-ceremony policy, the issuance quotas of its CAs, and the user
/// quorums of the space and its CAs.
/// </summary>
public class UpdateSpaceSettingsRequest
{
    /// <summary>New description.</summary>
    public string? Description { get; set; }

    /// <summary>
    /// Longest validity, in days, a leaf certificate issued by this space's CAs may carry.
    /// 0 = unlimited. What happens to a request above it is <c>validityCeilingBehavior</c>.
    /// </summary>
    public int? MaxValidityDays { get; set; }

    /// <summary>
    /// What to do when a request exceeds <c>maxValidityDays</c>: <c>Shorten</c> (the default:
    /// the certificate is issued shorter, with warning <c>MCA-ISS-004</c>) or <c>Refuse</c>.
    /// Refuse governs interactive and administrator issuance only: ACME, EST, SCEP, CMP and the
    /// renewal jobs always shorten, because the enrolling client can neither see the space ceiling
    /// nor change its own request.
    /// </summary>
    public ValidityCeilingBehavior? ValidityCeilingBehavior { get; set; }

    /// <summary>Whether CA creation in this space requires a key ceremony.</summary>
    public bool? RequireKeyCeremony { get; set; }

    /// <summary>Number of approvals required for key ceremonies (clamped to a minimum of 1).</summary>
    public int? CeremonyRequiredApprovals { get; set; }

    /// <summary>
    /// When true, the user quorums of the space and its CAs are written (clearing the space's
    /// value when <c>userQuorum</c> is null). When false they are left untouched, so a client that
    /// could not load the quorums never clears them by accident.
    /// </summary>
    public bool ApplyUserQuorums { get; set; }

    /// <summary>The space's user quorum; null clears it, so that the effective value is 1.</summary>
    public int? UserQuorum { get; set; }

    /// <summary>The user quorums of this space's CAs.</summary>
    public List<CaQuorumItem> CaQuorums { get; set; } = new();

    /// <summary>Issuance quotas of this space's CAs, each set on a CA's Administrator group.</summary>
    public List<CaQuotaItem> CaQuotas { get; set; } = new();
}

/// <summary>One CA's user quorum; a null <c>quorum</c> takes the space's.</summary>
public class CaQuorumItem
{
    /// <summary>The certificate authority id.</summary>
    public Guid CaId { get; set; }

    /// <summary>The override, or null to inherit the space quorum.</summary>
    public int? Quorum { get; set; }
}

/// <summary>One CA's issuance quota, addressed by the CA's Administrator group.</summary>
public class CaQuotaItem
{
    /// <summary>The id of the CA's Administrator group, which holds the quota.</summary>
    public Guid GroupId { get; set; }

    /// <summary>Maximum active certificates. 0 = unlimited.</summary>
    public int MaxCertificates { get; set; }

    /// <summary>A soft cap on pending certificate requests: a guide value that ModularCA records but does not enforce. 0 = none.</summary>
    public int MaxPendingRequests { get; set; }
}

/// <summary>One space in the list of <c>GET /api/v1/admin/spaces</c>, with its counts and PQC Only state.</summary>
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
/// <param name="PqcOnlySince">When PQC Only mode started for the space, the instance's taken into account; null while it is off.</param>
/// <param name="PqcOnlySource">Where the mode comes from: <c>instance</c>, <c>space</c> or <c>both</c>; null while it is off.</param>
public sealed record SpaceListItem(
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
    DateTime? PqcOnlySince,
    string? PqcOnlySource);

/// <summary>One space with its settings and counts, from <c>GET /api/v1/admin/spaces/{id}</c>.</summary>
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
/// <param name="CertificateCount">The CA certificates of its CAs, the current ones and those a renewal superseded.</param>
/// <param name="PqcOnlySince">When PQC Only mode started for the space, the instance's taken into account; null while it is off.</param>
/// <param name="PqcOnlySource">Where the mode comes from: <c>instance</c>, <c>space</c> or <c>both</c>; null while it is off.</param>
public sealed record SpaceDetail(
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
    int CertificateCount,
    DateTime? PqcOnlySince,
    string? PqcOnlySource);

/// <summary>The space <c>POST /api/v1/admin/spaces</c> created.</summary>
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
/// <param name="PqcOnlySince">When the space's own PQC Only mode started; null while it is off.</param>
public sealed record SpaceCreateResult(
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
    DateTime? PqcOnlySince);

/// <summary>A space's fields, without its counts and PQC Only state.</summary>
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
public sealed record SpaceSummary(
    Guid Id,
    string Name,
    string Slug,
    string? Description,
    bool IsEnabled,
    DateTime CreatedAt,
    int MaxValidityDays,
    ValidityCeilingBehavior ValidityCeilingBehavior,
    bool RequireKeyCeremony,
    int CeremonyRequiredApprovals);

/// <summary>The 202 answer when a change to a space's key-ceremony policy opened a policy-change ceremony.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CeremonyId">The policy-change ceremony that was opened.</param>
/// <param name="Message"/>
/// <param name="Space">The space as saved, still showing the current ceremony policy.</param>
public sealed record SpacePolicyChangePending(Guid CeremonyId, string Message, SpaceSummary Space);

/// <summary>A space's settings, as the settings sub-resource returns them.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="Description"/>
/// <param name="RequireKeyCeremony"/>
/// <param name="CeremonyRequiredApprovals"/>
/// <param name="UserQuorum">The space's user-approval quorum; null to inherit.</param>
public sealed record SpaceSettings(
    Guid Id,
    string Name,
    string? Description,
    bool RequireKeyCeremony,
    int CeremonyRequiredApprovals,
    int? UserQuorum);

/// <summary>The 202 answer when a settings save opened a policy-change ceremony for its threshold changes.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CeremonyId">The policy-change ceremony that was opened.</param>
/// <param name="Message"/>
/// <param name="Settings">The settings as saved, still showing the current thresholds.</param>
public sealed record SpaceSettingsPending(Guid CeremonyId, string Message, SpaceSettings Settings);

/// <summary>The answer to disabling a space.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="CasElsewhereStopIssuing">How many CAs outside the space, beneath one of its CAs, issued until then and stop now.</param>
/// <param name="MtlsSigningCasStopping">The CAs groups name for mTLS, or that signed enrolled client certificates, that stop now.</param>
/// <param name="MtlsGroupsAffected">The groups that name one of them.</param>
/// <param name="MtlsCredentialsAffected">The unrevoked, unexpired client certificates they signed.</param>
public sealed record SpaceDisableResult(
    string Message,
    int CasElsewhereStopIssuing,
    int MtlsSigningCasStopping,
    int MtlsGroupsAffected,
    int MtlsCredentialsAffected);
