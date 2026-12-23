using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using Microsoft.EntityFrameworkCore;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Models;
using Serilog;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using System.ComponentModel.DataAnnotations;
using ModularCA.Shared.Models.Revocation;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing key ceremony workflows. Key ceremonies enforce multi-party
/// approval (quorum) for catastrophic CA operations such as root CA creation and CA revocation.
/// Self-approval is forbidden and the ceremony audit trail is permanent.
/// Scoped to space: holders of <c>ca.approve</c> see the ceremonies of their space(s) and approve,
/// reject and execute them, and a holder of <c>ca.approve</c> on one CA of a space those of that
/// space acting on that CA (<see cref="CeremonySubjectCas"/>); starting one needs <c>ca.manage</c>;
/// system admins see all.
/// </summary>
[ApiController]
[Route("api/v1/admin/ceremonies")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminKeyCeremonyController : ControllerBase
{
    private readonly IKeyCeremonyService _ceremonySvc;
    private readonly ICurrentUserService _currentUser;
    private readonly IAuditService _audit;
    private readonly IDistributedCache _cache;
    private readonly ISecurityAlertService _alertService;
    private readonly CaCreationService _caCreation;
    private readonly ModularCA.Database.ModularCADbContext _db;
    private readonly ICaGroupAuthorizationService _groupAuth;
    private readonly ISshCaService _sshCaService;
    private readonly ICertificateRevocationService _revocationSvc;
    private readonly ISpacePolicyChangeService _spacePolicyChangeSvc;
    private readonly ModularCA.Auth.Authorization.IControlledUserCeremonyService _controlledUserSvc;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminKeyCeremonyController"/>.
    /// </summary>
    public AdminKeyCeremonyController(
        IKeyCeremonyService ceremonySvc,
        ICurrentUserService currentUser,
        IAuditService audit,
        IDistributedCache cache,
        ISecurityAlertService alertService,
        CaCreationService caCreation,
        ModularCA.Database.ModularCADbContext db,
        ICaGroupAuthorizationService groupAuth,
        ISshCaService sshCaService,
        ICertificateRevocationService revocationSvc,
        ISpacePolicyChangeService spacePolicyChangeSvc,
        ModularCA.Auth.Authorization.IControlledUserCeremonyService controlledUserSvc)
    {
        _ceremonySvc = ceremonySvc;
        _currentUser = currentUser;
        _audit = audit;
        _cache = cache;
        _alertService = alertService;
        _caCreation = caCreation;
        _db = db;
        _groupAuth = groupAuth;
        _sshCaService = sshCaService;
        _revocationSvc = revocationSvc;
        _spacePolicyChangeSvc = spacePolicyChangeSvc;
        _controlledUserSvc = controlledUserSvc;
    }

    /// <summary>
    /// Opens a key ceremony to create a root or intermediate CA.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>operationType</c> is <c>CreateRootCA</c> or <c>CreateIntermediateCA</c>; any other type is
    /// refused with 400, because other ceremonies (a CA revocation, an SSH CA, a policy change, a
    /// change to a privileged account) are opened from their own pages. <c>parameters</c> is
    /// required and is locked once the ceremony is open: approvers review exactly what will be
    /// made. It carries the subject (<c>subjectCN</c>, <c>subjectO</c>, <c>subjectOU</c>,
    /// <c>subjectL</c>, <c>subjectST</c>, <c>subjectC</c>), <c>keyAlgorithm</c> and
    /// <c>keySize</c>, <c>validityYears</c>, <c>label</c>, <c>publicBaseUrl</c>, the name
    /// constraints (<c>nameConstraintsPermitted</c>, <c>nameConstraintsExcluded</c>), and for an
    /// intermediate <c>parentCaId</c> and optionally <c>certProfileId</c>, the CA certificate
    /// profile. It names the CA's scope: a <c>spaceId</c>, or <c>scope: "instance"</c>, exactly one
    /// of the two (400 otherwise). With no key algorithm named the key is ECDSA P-384, or ML-DSA-65
    /// when the instance's default key family is post-quantum.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>initiate-ceremony</c> in the <c>X-MFA-Token</c> header (403
    /// with <c>requiresStepUp: true</c> without one), and the right to create that CA directly
    /// (403 otherwise): a root CA needs a system administrator; an intermediate needs
    /// <c>ca.manage</c> across the CA's scope (space-wide, or at system scope for an instance CA),
    /// an existing <c>parentCaId</c>, and <c>ca.manage</c> on the parent when it belongs to another
    /// space.
    /// </para>
    /// <para>
    /// The parameters are checked now with the rules execution applies, so a ceremony that could
    /// never execute is not put to the approvers: 400 for a control character in the description,
    /// target id or a text field, a public base URL that is not an absolute http or https URL with
    /// a host (<c>MCA-REQ-008</c>), an RSA key under 3072 bits or another key a new CA may not have,
    /// a name constraint that is not valid, an invalid or reserved label, a key the certificate
    /// policy or the parent's profiles do not allow (with <c>remediation</c> when a profile's list
    /// is the cause), or, where PQC Only is on, a key or a parent chain that is not post-quantum
    /// (<c>MCA-POL-002</c>, <c>MCA-POL-003</c>); 409 for a label or name another CA has; 404 for a
    /// CA certificate profile outside the new CA's scope.
    /// </para>
    /// <para>
    /// The ceremony opens as <c>Pending</c> with the quorum of its scope (at least one approval;
    /// the initiator never counts) and must be approved within 24 hours. When fewer accounts other
    /// than the caller could approve it than the quorum needs, nothing is opened and the answer is
    /// 409 with <c>MCA-CFG-021</c>, <c>requiredApprovals</c>, <c>eligibleApprovers</c>,
    /// <c>requirementScope</c> and <c>canDisableRequirement</c>. The answer is the new ceremony:
    /// <c>id</c>, <c>operationType</c>, <c>description</c>, <c>targetEntityId</c>,
    /// <c>requiredApprovals</c>, <c>currentApprovals</c>, <c>status</c>, <c>createdAt</c>,
    /// <c>expiresAt</c> and a <c>message</c>. Writes a <c>KeyCeremonyInitiated</c> audit entry and
    /// raises an alert. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="request">The operation type, an optional description and target id, and the CA's parameters.</param>
    /// <param name="mfaToken">The step-up token for <c>initiate-ceremony</c>, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [Authorize]
    [AccessRule("Depends on the CA", "The right to create the CA directly: a root needs a system administrator; an intermediate, a system administrator or a holder of ca.manage across the CA's scope who also holds ca.manage on the parent when it belongs to another space. 403 otherwise.")]
    [ProducesResponseType(typeof(KeyCeremonyInitiated), 200)]
    public async Task<IActionResult> Initiate(
        [FromBody] InitiateCeremonyRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(
                _cache, HttpContext, mfaToken, StepUpOps.InitiateCeremony))
            return StatusCode(403, new
            {
                error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                requiresStepUp = true
            });

        if (string.IsNullOrWhiteSpace(request.OperationType))
            return BadRequest(new { error = "OperationType is required." });
        if (!GenericOperationTypes.Contains(request.OperationType))
            return BadRequest(new { error = $"Operation type '{request.OperationType}' cannot be initiated here; use its dedicated endpoint." });
        if (request.Parameters == null)
            return BadRequest(new { error = "Parameters are required for a CA-creation ceremony." });
        request.Parameters.UseDefaultKeyWhenNoneNamed(
            await ModularCA.API.Services.InstanceKeyDefault.ForScopeAsync(HttpContext, request.Parameters.SpaceId, HttpContext.RequestAborted));
        if (KeyCeremonyParameters.ScopeError(request.Parameters.SpaceId, request.Parameters.Scope) is string scopeError)
            return BadRequest(new { error = scopeError });
        if (ModularCA.Shared.Utils.DnComponentSanitizer.HasControlCharacter(request.Description)
            || ModularCA.Shared.Utils.DnComponentSanitizer.HasControlCharacter(request.TargetEntityId))
            return BadRequest(new { error = "Description and TargetEntityId must not contain control characters." });

        // The space and parent are in the body, so the route policy cannot scope this action;
        // the same rules as direct CA creation apply (see CaCreationAccess). Other operation
        // types need ca.manage space-wide for the ceremony's space.
        if (!await MayInitiateAsync(request.OperationType, request.Parameters, _currentUser.User.Id))
        {
            Log.Warning("Authorization denied for user {UserId} ({Username}) initiating ceremony {OperationType} in space {SpaceId}",
                _currentUser.User.Id, _currentUser.User.Username, request.OperationType, request.Parameters?.SpaceId);
            return StatusCode(403, new { error = "You need ca.manage for the ceremony's space, and for the parent CA when it belongs to another space." });
        }

        if (await RefuseCaCreationParametersAsync(_caCreation, request.Parameters) is { } refused)
            return refused;

        try
        {
            var parametersJson = request.Parameters != null
                ? JsonSerializer.Serialize(request.Parameters)
                : "{}";

            var ceremony = await _ceremonySvc.InitiateAsync(
                request.OperationType,
                request.Description ?? string.Empty,
                request.TargetEntityId ?? string.Empty,
                _currentUser.User.Id,
                _currentUser.User.Username ?? string.Empty,
                parametersJson);

            _ = _alertService.RaiseAlertAsync(
                "KeyCeremonyInitiated",
                AlertSeverity.Warning,
                $"Key ceremony '{request.OperationType}' initiated by {_currentUser.User.Username}",
                new { CeremonyId = ceremony.Id, request.OperationType, request.TargetEntityId });

            return Ok(new
            {
                ceremony.Id,
                ceremony.OperationType,
                ceremony.Description,
                ceremony.TargetEntityId,
                ceremony.RequiredApprovals,
                ceremony.CurrentApprovals,
                ceremony.Status,
                ceremony.CreatedAt,
                ceremony.ExpiresAt,
                message = ceremony.Status == "Approved"
                    ? "Ceremony auto-approved (quorum = 1). Ready for execution."
                    : $"Ceremony created. {ceremony.RequiredApprovals} approval(s) required."
            });
        }
        catch (ModularCA.Shared.Errors.CeremonyQuorumUnreachableException ex)
        {
            return Conflict(await ModularCA.API.Services.CeremonyRefusalResponse.BuildAsync(HttpContext, ex));
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Failed to create key ceremony");
            return StatusCode(500, new { error = "An unexpected error occurred while creating the key ceremony. Please try again." });
        }
    }

    /// <summary>
    /// Null when CA-creation parameters would pass the checks execution applies, else the response
    /// to send now, before anyone approves: 400 for a control character in a text field, an
    /// RSA key under 3072 bits (<see cref="ModularCA.Shared.Utils.CaKeyPolicy"/>), a key algorithm
    /// and size the key policy does not know (<see cref="ModularCA.Shared.Utils.KeyAlgorithmPolicy.IsAllowed(string, int)"/>), an
    /// invalid or reserved label, a name constraint <see cref="ModularCA.Shared.Utils.NameConstraintRules"/> refuses,
    /// or an intermediate's key that the parent's signing profile or the CA certificate profile does not list
    /// (<see cref="CaCreationService.EnsureProfilesAdmitCaKeyAsync"/>, with the list to change as <c>remediation</c>),
    /// or a key the certificate policy forbids or has sunset for CA certificates
    /// (<see cref="CaCreationService.EnsureCertPolicyAdmitsCaKey"/>), or, in a PQC Only scope, a key
    /// that is not post-quantum (<c>MCA-POL-002</c>) or a parent whose chain is not (<c>MCA-POL-003</c>,
    /// <see cref="CaCreationService.EnsurePqcOnlyAdmitsNewCaAsync"/>),
    /// a public base URL that is not an absolute http or https URL with a host and nothing after its
    /// path (<c>MCA-REQ-008</c>),
    /// 409 for a label or name another CA has, 404 for a CA certificate profile outside the new
    /// CA's scope.
    /// </summary>
    internal static async Task<IActionResult?> RefuseCaCreationParametersAsync(CaCreationService caCreation, KeyCeremonyParameters parameters)
    {
        if (parameters.ControlCharacterError() is string controlError)
            return new BadRequestObjectResult(new { error = controlError });
        if (ModularCA.Shared.Utils.PublicBaseUrlRules.Error(parameters.PublicBaseUrl) is string urlError)
            return new BadRequestObjectResult(new { error = urlError, code = ModularCA.Shared.Errors.ErrorCodes.PublicBaseUrlInvalid });
        if (ModularCA.Shared.Utils.CaKeyPolicy.RefusalForNewCa(parameters.KeyAlgorithm, parameters.KeySize) is { } keyRefusal)
            return new BadRequestObjectResult(new { error = keyRefusal });
        if (!ModularCA.Shared.Utils.KeyAlgorithmPolicy.IsAllowed(parameters.KeyAlgorithm, parameters.KeySize))
            return new BadRequestObjectResult(new
            {
                error = $"Key algorithm '{parameters.KeyAlgorithm}' with size/curve '{parameters.KeySize}' is not permitted. Allowed: {ModularCA.Shared.Utils.KeyAlgorithmPolicy.AllowedCaKeysText}.",
            });
        if ((ModularCA.Shared.Utils.NameConstraintRules.ListError(parameters.NameConstraintsPermitted, nameof(parameters.NameConstraintsPermitted))
            ?? ModularCA.Shared.Utils.NameConstraintRules.ListError(parameters.NameConstraintsExcluded, nameof(parameters.NameConstraintsExcluded))) is string ncError)
            return new BadRequestObjectResult(new { error = ncError });
        try
        {
            caCreation.EnsureCertPolicyAdmitsCaKey(parameters.KeyAlgorithm, parameters.KeySize);
            await caCreation.EnsurePqcOnlyAdmitsNewCaAsync(parameters.SpaceId, parameters.KeyAlgorithm, parameters.ParentCaId);
            await caCreation.EnsureNamingAsync(parameters.SubjectCN, parameters.Label);
            if (parameters.ParentCaId is Guid parentCaId)
            {
                await caCreation.EnsureCaCertProfileAdmittedAsync(parameters.CertProfileId, parentCaId, parameters.SpaceId);
                await caCreation.EnsureProfilesAdmitCaKeyAsync(parentCaId, parameters.CertProfileId, parameters.KeyAlgorithm, parameters.KeySize);
            }
            return null;
        }
        catch (ArgumentException ex)
        {
            return new BadRequestObjectResult(new { error = ex.Message });
        }
        catch (ModularCA.Shared.Errors.ProfileValidationException ex)
        {
            return new BadRequestObjectResult(new { error = ex.Message, code = ex.Code, remediation = ex.Remediation });
        }
        catch (ModularCA.Shared.Errors.CertificatePolicyViolationException ex)
        {
            return new BadRequestObjectResult(new { error = ex.Message, code = ex.Code });
        }
        catch (ModularCA.Shared.Errors.ResourceConflictException ex)
        {
            return new ConflictObjectResult(new { error = ex.Message, code = ex.Code });
        }
        catch (ModularCA.Shared.Errors.ResourceNotFoundException ex)
        {
            return new NotFoundObjectResult(new { error = ex.Message, code = ex.Code });
        }
    }

    /// <summary>The operation types the generic <see cref="Initiate"/> accepts.</summary>
    private static readonly HashSet<string> GenericOperationTypes = new(StringComparer.Ordinal) { "CreateRootCA", "CreateIntermediateCA" };

    /// <summary>The ceremony families the list filters on, as the console names them.</summary>
    internal const string FamilyCa = "CaCreation", FamilyPolicy = "PolicyChange", FamilyControlledUser = "ControlledUserChange";

    /// <summary>
    /// Lists one page of the key ceremonies the caller may see, newest first.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Who sees what, under the badge the caller wears: a ceremony that changes a privileged
    /// account is never shown to that account, and is seen by a system administrator, its
    /// initiator and whoever holds a tier that could approve it. Any other ceremony is seen by a
    /// system administrator, by a holder of <c>ca.approve</c> across its scope
    /// (space-wide in its space, or at system scope for an instance ceremony), by a holder of
    /// <c>ca.approve</c> on the existing CA of that space it acts on, and by its initiator while
    /// they hold <c>ca.manage</c> there. The filters, the paging and every count apply to those
    /// ceremonies only, so neither a row nor a count tells of one the caller may not see. Pending
    /// and approved ceremonies past their deadline are marked <c>Expired</c> before the list is
    /// read.
    /// </para>
    /// <para>
    /// The answer is <c>{ items, totalCount, page, pageSize, totalPages, counts, viewer }</c>.
    /// <c>counts</c> gives <c>needsMyAction</c> (pending ones the caller may approve and approved
    /// ones they may execute), <c>pending</c> and <c>all</c>, whatever the filters. Each item
    /// carries <c>id</c>, <c>operationType</c>, <c>ceremonyType</c>, <c>description</c>,
    /// <c>targetEntityId</c>, the initiator (<c>initiatedByUserId</c>,
    /// <c>initiatedByUsername</c>), <c>requiredApprovals</c>, <c>currentApprovals</c>,
    /// <c>status</c>, <c>createdAt</c>, <c>expiresAt</c>, <c>executedAt</c>, the approval records
    /// (<c>approvalsJson</c>), <c>canApprove</c> and <c>canExecute</c> for the caller, the reason
    /// the caller may not approve it (<c>approvalRefusal</c>, when there is one), and for a pending
    /// ceremony whether it can still reach its quorum (<c>quorumReachable</c>), how many approvals
    /// it still needs (<c>approvalsStillNeeded</c>) and how many accounts could still give one
    /// (<c>eligibleApprovers</c>); those three are null for a ceremony that is not pending.
    /// </para>
    /// <para>
    /// <c>viewer</c> describes the caller from their own grants, naming no ceremony: the families
    /// they could ever see (<c>families</c>) and approve (<c>approves</c>), the names of the CAs
    /// whose ceremonies they approve only through a grant on that CA (<c>cas</c>), and how far
    /// their approvals of privileged-account changes reach (<c>reach</c>: <c>admin</c>,
    /// <c>manager</c>, <c>mixed</c>, or null).
    /// </para>
    /// </remarks>
    /// <param name="status">Optional: only ceremonies in this status (<c>Pending</c>, <c>Approved</c>, <c>Rejected</c>, <c>Executed</c>, <c>Cancelled</c>, <c>Expired</c>).</param>
    /// <param name="view"><c>mine</c>: those that need the caller's action; <c>pending</c>: pending ones; anything else: all.</param>
    /// <param name="family">Optional: <c>CaCreation</c> (CA and SSH CA operations), <c>PolicyChange</c> (security settings of the instance or a space) or <c>ControlledUserChange</c> (privileged accounts).</param>
    /// <param name="page">1-based page. Defaults to 1.</param>
    /// <param name="pageSize">Ceremonies per page. Defaults to 25, clamped to 1-100.</param>
    [HttpGet]
    [AccessRule("Signed in, filtered", "Any signed-in account; the answer holds only the ceremonies the caller may see, by the rule the remarks give, and every count is over those alone.")]
    [ProducesResponseType(typeof(KeyCeremonyPage), 200)]
    public async Task<IActionResult> List([FromQuery] string? status = null, [FromQuery] string? view = null,
        [FromQuery] string? family = null, [FromQuery] int page = 1, [FromQuery] int pageSize = 25)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        var window = ModularCA.Core.ListPage.Of(page, pageSize);
        page = window.Page;
        pageSize = window.PageSize;

        // Expire stale ceremonies before listing
        await _ceremonySvc.ExpireStaleCeremoniesAsync();

        var ceremonies = await VisibleCeremoniesAsync();
        var viewerId = _currentUser.User.Id;
        var approvalMap = new Dictionary<Guid, (bool CanApprove, string? Refusal)>();
        var executeMap = new Dictionary<Guid, bool>();
        foreach (var c in ceremonies)
        {
            approvalMap[c.Id] = await ComputeCanApproveAsync(c, viewerId);
            executeMap[c.Id] = await MayExecuteAsync(c, viewerId);
        }
        bool NeedsAction(KeyCeremonyEntity c) => approvalMap[c.Id].CanApprove || executeMap[c.Id];

        var filtered = ceremonies.Where(c =>
            (string.IsNullOrWhiteSpace(status) || c.Status == status)
            && (string.IsNullOrWhiteSpace(family) || FamilyOf(c) == family)
            && view switch
            {
                "mine" => NeedsAction(c),
                "pending" => c.Status == "Pending",
                _ => true,
            }).ToList();
        var pageRows = window.Apply(filtered.AsEnumerable()).ToList();

        var guard = new CeremonyQuorumGuard(_db);
        var reachMap = new Dictionary<Guid, CeremonyReach?>();
        foreach (var c in pageRows)
            reachMap[c.Id] = c.Status == "Pending" ? await guard.AssessPendingAsync(c) : null;

        var items = pageRows.Select(c => new
        {
            c.Id,
            c.OperationType,
            CeremonyType = (c.CeremonyType ?? ModularCA.Shared.Enums.CeremonyType.CaCreation).ToString(),
            c.Description,
            c.TargetEntityId,
            c.InitiatedByUserId,
            c.InitiatedByUsername,
            c.RequiredApprovals,
            c.CurrentApprovals,
            c.Status,
            c.CreatedAt,
            c.ExpiresAt,
            c.ExecutedAt,
            c.ApprovalsJson,
            CanApprove = approvalMap[c.Id].CanApprove,
            ApprovalRefusal = approvalMap[c.Id].Refusal,
            CanExecute = executeMap[c.Id],
            QuorumReachable = reachMap[c.Id]?.Reachable,
            ApprovalsStillNeeded = reachMap[c.Id]?.RequiredApprovals,
            EligibleApprovers = reachMap[c.Id]?.EligibleApprovers,
        });

        var viewer = await ViewerAsync(viewerId);
        return Ok(new
        {
            items,
            totalCount = filtered.Count,
            page,
            pageSize,
            totalPages = window.TotalPages(filtered.Count),
            counts = new
            {
                needsMyAction = ceremonies.Count(NeedsAction),
                pending = ceremonies.Count(c => c.Status == "Pending"),
                all = ceremonies.Count,
            },
            viewer,
        });
    }

    /// <summary>
    /// What the ceremony families <paramref name="userId"/> could ever see and ever approve, from
    /// their own grants under the worn badge, as <see cref="CanAccessCeremonyAsync"/> and
    /// <see cref="ComputeCanApproveAsync"/> decide them per ceremony, naming no ceremony:
    /// <list type="bullet">
    /// <item><c>families</c>, <c>approves</c>: each in the order CA, policy, privileged. A system
    /// administrator has all three of each. A CA ceremony is approved with <c>ca.approve</c> at
    /// system scope, space-wide, or on a CA of a space (that CA's ceremonies,
    /// <see cref="CeremonySubjectCas"/>), and also seen by its initiator holding <c>ca.manage</c>
    /// there. A policy change is seen with <c>ca.approve</c> across its scope or by its initiator,
    /// and approved with <c>system.manage</c> together with <c>ca.approve</c> across its space. A
    /// privileged-account change is seen and approved by a holder of an administrator or manager
    /// tier (<see cref="ControlledTier.Dominates"/>; an operator tier dominates none).</item>
    /// <item><c>cas</c>: the display names of the CAs whose ceremonies the caller approves only
    /// through a grant on that CA, not across its space or the instance.</item>
    /// <item><c>reach</c>: what the privileged-account changes the caller approves cover:
    /// <c>admin</c> (every tier of their scope, up to their own), <c>manager</c> (manager and
    /// operator tiers of exactly their scope), <c>mixed</c> (both kinds of tier), or null.</item>
    /// </list>
    /// </summary>
    private async Task<object> ViewerAsync(Guid userId)
    {
        if (await _groupAuth.IsSystemAdminAsync(userId))
            return new
            {
                families = new[] { FamilyCa, FamilyPolicy, FamilyControlledUser },
                approves = new[] { FamilyCa, FamilyPolicy, FamilyControlledUser },
                cas = Array.Empty<string>(),
                reach = "admin",
            };

        var systemApprove = await _groupAuth.HasSystemCapabilityAsync(userId, Capabilities.CaApprove);
        var approveSpaces = (await _groupAuth.GetSpaceIdsWithCapabilityAsync(userId, Capabilities.CaApprove)).ToHashSet();
        var caScoped = new List<string>();
        if (!systemApprove)
        {
            var caIds = await _groupAuth.GetAccessibleCaIdsAsync(userId, Capabilities.CaApprove);
            caScoped = await _db.CertificateAuthorities.AsNoTracking()
                .Where(c => caIds.Contains(c.Id) && c.SpaceId != null && !c.IsSshCa && !c.IsDeleted && !approveSpaces.Contains(c.SpaceId.Value))
                .OrderBy(c => c.Name)
                .Select(c => c.Name)
                .ToListAsync();
        }
        var approvesCaWide = systemApprove || approveSpaces.Count > 0;
        var approvesCa = approvesCaWide || caScoped.Count > 0;
        var startsCa = await _groupAuth.HasSystemCapabilityAsync(userId, Capabilities.CaManage)
            || (await _groupAuth.GetSpaceIdsWithCapabilityAsync(userId, Capabilities.CaManage)).Count > 0;
        var approvesPolicy = false;
        foreach (var space in await _groupAuth.GetSpaceIdsWithCapabilityAsync(userId, Capabilities.SystemManage))
            if (await _groupAuth.HasScopeCapabilityAsync(userId, space, Capabilities.CaApprove)) { approvesPolicy = true; break; }
        var dominating = (await _controlledUserSvc.GetActorTiersAsync(userId))
            .Where(t => t.Level is not (ControlledTierLevel.SystemOperator or ControlledTierLevel.SpaceOperator or ControlledTierLevel.CaOperator))
            .ToList();
        var isAdmin = (ControlledTier t) => t.Level is ControlledTierLevel.SystemSuper or ControlledTierLevel.SystemAdmin or ControlledTierLevel.SpaceAdmin or ControlledTierLevel.CaAdmin;
        // A tier another of the caller's tiers dominates adds no reach (a CA administrator's manager tier).
        var widest = dominating.Where(t => !dominating.Any(o => o.Dominates(t) && !t.Covers(o))).ToList();
        string? reach = widest.Count == 0 ? null : widest.All(isAdmin) ? "admin" : widest.Any(isAdmin) ? "mixed" : "manager";

        var families = new List<string>();
        var approves = new List<string>();
        if (approvesCa || startsCa) families.Add(FamilyCa);
        if (approvesCa) approves.Add(FamilyCa);
        if (approvesCaWide || startsCa || approvesPolicy) families.Add(FamilyPolicy);
        if (approvesPolicy) approves.Add(FamilyPolicy);
        if (dominating.Count > 0) { families.Add(FamilyControlledUser); approves.Add(FamilyControlledUser); }
        return new { families, approves, cas = caScoped, reach };
    }

    /// <summary>
    /// Every ceremony the caller may see, newest first: all of them for a system admin or a
    /// system-wide <c>ca.approve</c> holder (a controlled-user ceremony only through
    /// <c>CanAccessCeremonyAsync</c>), otherwise those of the spaces where the caller holds
    /// <c>ca.approve</c> space-wide, those their tiers could approve, those acting on a CA they hold
    /// <c>ca.approve</c> on in that CA's space, and those they started where they hold <c>ca.manage</c>.
    /// </summary>
    private async Task<List<KeyCeremonyEntity>> VisibleCeremoniesAsync()
    {
        var userId = _currentUser.User!.Id;
        var ceremonies = new List<KeyCeremonyEntity>();
        var systemApprover = await _groupAuth.IsSystemAdminAsync(userId) || await _groupAuth.HasSystemCapabilityAsync(userId, Capabilities.CaApprove);
        if (systemApprover || await _groupAuth.HasSystemCapabilityAsync(userId, Capabilities.CaManage))
        {
            foreach (var c in await _ceremonySvc.ListAsync())
                if ((systemApprover && !IsControlledUserChange(c)) || await CanAccessCeremonyAsync(c))
                    ceremonies.Add(c);
            return ceremonies;
        }

        var spaceIds = await GetUserCeremonySpaceIdsAsync(userId);
        var initiatorSpaceIds = await _groupAuth.GetSpaceIdsWithCapabilityAsync(userId, Capabilities.CaManage);
        var tiers = await _controlledUserSvc.GetActorTiersAsync(userId);
        var tierSpaceIds = tiers.Where(t => t.SpaceId != null).Select(t => t.SpaceId!.Value);
        // The spaces of the CAs the caller approves for through a grant on that CA, whose
        // ceremonies of that same space it may approve (CeremonySubjectCas).
        var approvedCaIds = await _groupAuth.GetAccessibleCaIdsAsync(userId, Capabilities.CaApprove);
        var caSpaceIds = await _db.CertificateAuthorities.AsNoTracking()
            .Where(c => approvedCaIds.Contains(c.Id) && c.SpaceId != null && !c.IsSshCa && !c.IsDeleted)
            .Select(c => c.SpaceId!.Value)
            .Distinct()
            .ToListAsync();
        var candidateSpaces = spaceIds.Union(initiatorSpaceIds).Union(tierSpaceIds).Union(caSpaceIds).ToList();
        // Instance ceremonies (no space) are candidates for a caller with instance scope or a
        // tier on an instance CA; CanAccessCeremonyAsync decides each one.
        var includeInstance = (ModularCA.Auth.Authorization.SpaceFence.From(HttpContext)?.Allows(null) ?? false) || tiers.Any(t => t.SpaceId == null);
        if (candidateSpaces.Count == 0 && !includeInstance)
            return ceremonies;

        var fullSpaces = spaceIds.ToHashSet();
        foreach (var c in await _ceremonySvc.ListBySpacesAsync(candidateSpaces, null, includeInstance))
            if ((!IsControlledUserChange(c) && c.SpaceId is Guid ct && fullSpaces.Contains(ct)) || await CanAccessCeremonyAsync(c))
                ceremonies.Add(c);
        return ceremonies;
    }

    /// <summary>
    /// The family a ceremony is listed under: <see cref="FamilyPolicy"/> for a change to the
    /// instance's or a space's policy, <see cref="FamilyControlledUser"/> for a controlled-user
    /// change, <see cref="FamilyCa"/> for everything else (CA and SSH CA operations).
    /// </summary>
    internal static string FamilyOf(KeyCeremonyEntity ceremony)
    {
        if (ceremony.CeremonyType is CeremonyType.SpacePolicyChange or CeremonyType.InstancePolicyChange
            || ceremony.OperationType is nameof(CeremonyType.SpacePolicyChange) or nameof(CeremonyType.InstancePolicyChange))
            return FamilyPolicy;
        if (ceremony.CeremonyType == CeremonyType.ControlledUserChange || IsControlledUserChange(ceremony))
            return FamilyControlledUser;
        return FamilyCa;
    }

    /// <summary>
    /// Whether <paramref name="viewerId"/> may execute <paramref name="ceremony"/> now, as
    /// <see cref="Execute"/> decides it: approved, and the caller is its initiator or recorded an
    /// approval, and for a controlled-user change still holds a tier that covers it
    /// (<see cref="MayExecuteControlledUserChangeAsync"/>). Unreadable approval records count as none.
    /// </summary>
    private async Task<bool> MayExecuteAsync(KeyCeremonyEntity ceremony, Guid viewerId)
    {
        if (ceremony.Status != "Approved")
            return false;
        var recorded = false;
        if (ceremony.InitiatedByUserId != viewerId && !string.IsNullOrEmpty(ceremony.ApprovalsJson))
        {
            try
            {
                recorded = (JsonSerializer.Deserialize<List<ApprovalRecord>>(ceremony.ApprovalsJson,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? []).Any(a => a.UserId == viewerId);
            }
            catch (JsonException)
            {
                recorded = false;
            }
        }
        if (ceremony.InitiatedByUserId != viewerId && !recorded)
            return false;
        return !IsControlledUserChange(ceremony) || await MayExecuteControlledUserChangeAsync(ceremony);
    }

    /// <summary>
    /// Returns one key ceremony in full, with what the caller may do with it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The caller must be able to see the ceremony under the rule of the list (403 otherwise); 404
    /// for an unknown id.
    /// </para>
    /// <para>
    /// The answer carries the fields of a list item, with the same meaning, and also
    /// <c>parametersJson</c>, the parameters locked when the ceremony was opened, and
    /// <c>tierScope</c>, for a change to a privileged account the scope of the tier it affects
    /// (null for any other ceremony). <c>approvalRefusal</c> says why the caller may not approve a
    /// privileged-account or policy change, when that is so; <c>quorumReachable</c>,
    /// <c>approvalsStillNeeded</c> and <c>eligibleApprovers</c> are given for a pending ceremony
    /// only.
    /// </para>
    /// </remarks>
    /// <param name="id">The ceremony's id.</param>
    [HttpGet("{id:guid}")]
    [AccessRule("Can see the ceremony", "A caller who can see the ceremony under the rule of the list. 403 otherwise.")]
    [ProducesResponseType(typeof(KeyCeremonyDetail), 200)]
    public async Task<IActionResult> GetById(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var ceremony = await _ceremonySvc.GetByIdAsync(id);
        if (ceremony == null)
            return NotFound(new { error = "Ceremony not found." });

        if (!await CanAccessCeremonyAsync(ceremony))
            return StatusCode(403, new { error = "You do not have access to this ceremony." });

        var approval = await ComputeCanApproveAsync(ceremony, _currentUser.User.Id);
        var reach = ceremony.Status == "Pending" ? await new CeremonyQuorumGuard(_db).AssessPendingAsync(ceremony) : null;
        return Ok(new
        {
            ceremony.Id,
            ceremony.OperationType,
            CeremonyType = (ceremony.CeremonyType ?? ModularCA.Shared.Enums.CeremonyType.CaCreation).ToString(),
            ceremony.Description,
            ceremony.TargetEntityId,
            ceremony.InitiatedByUserId,
            ceremony.InitiatedByUsername,
            ceremony.RequiredApprovals,
            ceremony.CurrentApprovals,
            ceremony.Status,
            ceremony.CreatedAt,
            ceremony.ExpiresAt,
            ceremony.ExecutedAt,
            ceremony.ParametersJson,
            ceremony.ApprovalsJson,
            CanApprove = approval.CanApprove,
            ApprovalRefusal = approval.Refusal,
            CanExecute = await MayExecuteAsync(ceremony, _currentUser.User.Id),
            QuorumReachable = reach?.Reachable,
            ApprovalsStillNeeded = reach?.RequiredApprovals,
            EligibleApprovers = reach?.EligibleApprovers,
            TierScope = IsControlledUserChange(ceremony) && _controlledUserSvc.DescribeCeremony(ceremony).Minted is { } minted
                ? await _controlledUserSvc.DescribeScopeAsync(minted)
                : null,
        });
    }

    /// <summary>
    /// Reports whether a CA key ceremony the caller opened in a scope could reach its quorum.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The scope is the space in the route, or the instance without one. The answer gives
    /// <c>scope</c> (<c>instance</c> or <c>space</c>), <c>spaceId</c>, the scope's requirement
    /// (<c>requireKeyCeremony</c>) and quorum (<c>requiredApprovals</c>, at least 1),
    /// <c>eligibleApprovers</c>, the number of accounts other than the caller that could approve a
    /// CA ceremony there, and <c>reachable</c>, whether that number meets the quorum. An eligible
    /// approver can sign in (active, not locked, not a service identity) and holds
    /// <c>system.manage</c> or <c>ca.approve</c> at system scope, or <c>ca.approve</c> space-wide in
    /// the space. The console reads it to warn before the requirement is turned on where nobody
    /// else could approve, and to say beside the setting how many can approve.
    /// </para>
    /// <para>
    /// Needs a system administrator, the only account that may change the requirement of either
    /// scope (403 otherwise); 404 for an unknown space.
    /// </para>
    /// </remarks>
    /// <param name="spaceId">The space; left out for the instance.</param>
    [HttpGet("approvers")]
    [HttpGet("approvers/{spaceId:guid}")]
    [AccessRule("System administrator", "A system administrator, the only account that may change the requirement of either scope. 403 otherwise.")]
    [ProducesResponseType(typeof(KeyCeremonyApprovers), 200)]
    public async Task<IActionResult> Approvers([FromRoute] Guid? spaceId = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        var userId = _currentUser.User.Id;
        if (!await _groupAuth.IsSystemAdminAsync(userId))
            return StatusCode(403, new { error = "Only a system administrator may read who can approve key ceremonies." });

        var policy = await new ModularCA.Database.EffectivePolicyResolver(_db).ResolveAsync(spaceId);
        if (!policy.Found)
            return NotFound(new { error = $"Space '{spaceId}' not found." });

        // Any CA operation: they share one approval rule.
        var eligible = await new CeremonyQuorumGuard(_db).EligibleApproversAsync("CreateIntermediateCA", spaceId, null, userId);
        var required = Math.Max(1, policy.CeremonyRequiredApprovals);
        return Ok(new
        {
            scope = spaceId == null ? "instance" : "space",
            spaceId,
            requireKeyCeremony = policy.RequireKeyCeremony,
            requiredApprovals = required,
            eligibleApprovers = eligible.Count,
            reachable = eligible.Count >= required,
        });
    }

    /// <summary>
    /// Reports whether key ceremonies are required in a scope, and with what quorum.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The scope is the space in the route, or the instance without one. The Ceremonies page
    /// reads it to say when ceremonies are off. Open to a system administrator; to a holder of
    /// <c>ca.manage</c> or <c>ca.approve</c> across the scope (space-wide for a space, at system
    /// scope for the instance); and, for a space, to a holder of <c>ca.approve</c> on one of its
    /// X.509 CAs. Anyone else gets 403 before the space is looked up, so a space out of reach is
    /// not confirmed to exist; 404 for an unknown space.
    /// </para>
    /// <para>
    /// The answer gives <c>scope</c> (<c>instance</c> or <c>space</c>), <c>spaceId</c>,
    /// <c>spaceName</c>, <c>requireKeyCeremony</c>, <c>requiredApprovals</c> (at least 1) and
    /// <c>canChange</c>, true for a system administrator, the only account that may change the
    /// requirement. A system administrator is also told how many accounts other than the caller
    /// could approve a CA ceremony there (<c>eligibleApprovers</c>) and whether that meets the
    /// quorum (<c>reachable</c>), counted as the approvers call counts them; both are null for
    /// anyone else.
    /// </para>
    /// <para>
    /// A system administrator is also told about their own changes to privileged accounts, which
    /// the requirement switch does not govern: <c>callerIsSuper</c>, true when they are
    /// system-super under the badge they wear, whose changes apply at once and open no ceremony;
    /// <c>privilegedApprovers</c>, the number of other accounts that could approve a change to an
    /// instance-wide privileged account, an upper bound for any one change rather than a decision
    /// about it; and <c>privilegedRequiredApprovals</c>, the instance's quorum for changes to
    /// privileged accounts. A change by anyone else opens a ceremony or is refused with 409,
    /// depending on whom it is about. All three are null for anyone but a system administrator.
    /// Nothing here changes who may approve.
    /// </para>
    /// </remarks>
    /// <param name="spaceId">The space; left out for the instance.</param>
    [HttpGet("requirement")]
    [HttpGet("requirement/{spaceId:guid}")]
    [AccessRule("ca.manage or ca.approve", "A system administrator; a holder of ca.manage or ca.approve across the scope (space-wide for a space, at system scope for the instance); or, for a space, a holder of ca.approve on one of its X.509 CAs. 403 otherwise.")]
    [ProducesResponseType(typeof(KeyCeremonyRequirement), 200)]
    public async Task<IActionResult> Requirement([FromRoute] Guid? spaceId = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        var userId = _currentUser.User.Id;
        var systemAdmin = await _groupAuth.IsSystemAdminAsync(userId);
        if (!systemAdmin && !await _groupAuth.HasScopeCapabilityAsync(userId, spaceId, Capabilities.CaApprove)
            && !await _groupAuth.HasScopeCapabilityAsync(userId, spaceId, Capabilities.CaManage)
            && !(spaceId is Guid space && await ApprovesOnACaOfAsync(userId, space)))
            return StatusCode(403, new { error = "You neither manage CAs nor approve their ceremonies across this scope." });

        var policy = await new ModularCA.Database.EffectivePolicyResolver(_db).ResolveAsync(spaceId);
        if (!policy.Found)
            return NotFound(new { error = $"Space '{spaceId}' not found." });

        var required = Math.Max(1, policy.CeremonyRequiredApprovals);
        var guard = new CeremonyQuorumGuard(_db);
        int? eligible = systemAdmin
            ? (await guard.EligibleApproversAsync("CreateIntermediateCA", spaceId, null, userId)).Count
            : null;

        bool? callerIsSuper = null;
        int? privilegedApprovers = null;
        int? privilegedRequired = null;
        if (systemAdmin)
        {
            callerIsSuper = await _controlledUserSvc.IsSuperAsync(userId);
            privilegedApprovers = (await guard.SystemTierChangeApproversAsync(userId)).Count;
            privilegedRequired = Math.Max(1, (await _db.SecurityPolicies.AsNoTracking().FirstOrDefaultAsync())?.UserQuorum ?? 1);
        }

        return Ok(new
        {
            scope = spaceId == null ? "instance" : "space",
            spaceId,
            spaceName = spaceId == null ? null : policy.Scope,
            requireKeyCeremony = policy.RequireKeyCeremony,
            requiredApprovals = required,
            eligibleApprovers = eligible,
            reachable = eligible is int count ? count >= required : (bool?)null,
            canChange = systemAdmin,
            callerIsSuper,
            privilegedApprovers,
            privilegedRequiredApprovals = privilegedRequired,
        });
    }

    /// <summary>
    /// Whether <paramref name="viewerId"/> may approve <paramref name="ceremony"/> right now:
    /// pending, not the initiator, has ceremony access, and no refusal reason, which is returned
    /// as <c>Refusal</c>: for ControlledUserChange, <see cref="IControlledUserCeremonyService.ApprovalRefusalAsync"/>
    /// (an approving tier, and not a resetter of a promoted account's credentials); for a policy
    /// change, <see cref="PolicyApprovalRefusalAsync"/> (admin rank at its scope).
    /// Single source of approver eligibility for the UI.
    /// </summary>
    private async Task<(bool CanApprove, string? Refusal)> ComputeCanApproveAsync(ModularCA.Shared.Entities.KeyCeremonyEntity ceremony, Guid viewerId)
    {
        if (ceremony.Status != "Pending") return (false, null);
        if (ceremony.InitiatedByUserId == viewerId) return (false, null);
        if (!await CanAccessCeremonyAsync(ceremony)) return (false, null);
        if (ceremony.OperationType == "ControlledUserChange"
            && await _controlledUserSvc.ApprovalRefusalAsync(viewerId, ceremony) is { } refusal)
            return (false, refusal);
        if (await PolicyApprovalRefusalAsync(ceremony, viewerId) is { } policyRefusal)
            return (false, policyRefusal);
        return (true, null);
    }

    /// <summary>
    /// Why <paramref name="userId"/> may not approve a policy-change ceremony, or null when they
    /// may or the ceremony is of another type. A SpacePolicyChange needs a space administrator
    /// (<c>system.manage</c> space-wide in its space) and an InstancePolicyChange a system
    /// administrator: the change sets the ceremony requirement and quorums every operator is held
    /// to, so an operator of that scope may see it but not approve or reject it. The initiator never
    /// counts, which <see cref="IKeyCeremonyService.ApproveAsync"/> enforces for every ceremony.
    /// <paramref name="verb"/> names the decision in the refusal ("approve" or "reject").
    /// </summary>
    private async Task<string?> PolicyApprovalRefusalAsync(KeyCeremonyEntity ceremony, Guid userId, string verb = "approve")
    {
        if (ceremony.OperationType is not (nameof(CeremonyType.SpacePolicyChange) or nameof(CeremonyType.InstancePolicyChange)))
            return null;
        if (await _groupAuth.HasScopeCapabilityAsync(userId, ceremony.SpaceId, Capabilities.SystemManage))
            return null;
        return ceremony.SpaceId == null
            ? $"Only a system administrator can {verb} a change to the instance's policy."
            : $"Only an administrator of this space can {verb} a change to its policy.";
    }

    /// <summary>
    /// Records the caller's approval of a pending key ceremony.
    /// </summary>
    /// <remarks>
    /// <para>
    /// 404 for an unknown ceremony; 403 when the caller cannot see it (the rule of the list), and
    /// 403 with the reason when they may not approve it: a change to a privileged account needs a
    /// tier that covers the tier it affects, and on a promotion the caller must not have recently
    /// reset the credentials of the account it promotes; a policy change needs an administrator of
    /// its scope (<c>system.manage</c> space-wide in its space, or at system scope for the
    /// instance), so an operator of that scope may see it but not approve it. Then needs a step-up
    /// token for <c>approve-ceremony</c>, issued for this ceremony's id, in the
    /// <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c> without one).
    /// </para>
    /// <para>
    /// 400 when the ceremony is not pending, has passed its 24-hour approval deadline (it is then
    /// marked <c>Expired</c>), was started by the caller (the initiator never approves their own
    /// ceremony), or already has the caller's approval. When the approvals reach the quorum, the
    /// ceremony becomes <c>Approved</c> and must be executed within 7 days. The answer gives
    /// <c>id</c>, <c>currentApprovals</c>, <c>requiredApprovals</c>, <c>status</c> and a
    /// <c>message</c>. Writes a <c>KeyCeremonyApproved</c> audit entry. Refused with 503 unless
    /// the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="id">The ceremony's id.</param>
    /// <param name="mfaToken">The step-up token for <c>approve-ceremony</c>, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("{id:guid}/approve")]
    [AccessRule("May approve the ceremony", "A caller who can see the ceremony and may approve it: a change to a privileged account needs a tier that covers the tier it affects, a policy change an administrator of its scope. The initiator never approves (400).")]
    [ProducesResponseType(typeof(KeyCeremonyApproval), 200)]
    public async Task<IActionResult> Approve(
        Guid id,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var approveCeremony = await _ceremonySvc.GetByIdAsync(id);
        if (approveCeremony == null) return NotFound(new { error = "Ceremony not found." });
        if (!await CanAccessCeremonyAsync(approveCeremony))
            return StatusCode(403, new { error = "You do not have access to this ceremony." });

        // Initiator self-approval is blocked separately by the ceremony service.
        if (approveCeremony.OperationType == "ControlledUserChange"
            && await _controlledUserSvc.ApprovalRefusalAsync(_currentUser.User.Id, approveCeremony) is { } refusal)
            return StatusCode(403, new { error = refusal });
        if (await PolicyApprovalRefusalAsync(approveCeremony, _currentUser.User.Id) is { } policyRefusal)
            return StatusCode(403, new { error = policyRefusal });

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(
                _cache, HttpContext, mfaToken, StepUpOps.ApproveCeremony, id.ToString()))
            return StatusCode(403, new
            {
                error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                requiresStepUp = true
            });

        try
        {
            var ceremony = await _ceremonySvc.ApproveAsync(
                id,
                _currentUser.User.Id,
                _currentUser.User.Username ?? string.Empty);

            return Ok(new
            {
                ceremony.Id,
                ceremony.CurrentApprovals,
                ceremony.RequiredApprovals,
                ceremony.Status,
                message = ceremony.Status == "Approved"
                    ? "Quorum reached. Ceremony is approved and ready for execution."
                    : $"Approval recorded. {ceremony.RequiredApprovals - ceremony.CurrentApprovals} more approval(s) needed."
            });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>
    /// Rejects a pending key ceremony, which ends it at once.
    /// </summary>
    /// <remarks>
    /// <para>
    /// One rejection is enough: the ceremony becomes <c>Rejected</c> whatever approvals it has.
    /// 404 for an unknown ceremony; 403 when the caller cannot see it (the rule of the list).
    /// Anyone who can see a CA ceremony may reject it, its initiator included. A
    /// policy change is rejected only by an administrator of its scope, as for approval, or by its
    /// initiator, who may withdraw it (403 otherwise). A change to a privileged account is
    /// rejected only by a system administrator or by a holder of a tier that could approve it,
    /// even one barred from approving it after a credential reset, and never by the account it
    /// changes (403). Then needs a step-up token for <c>reject-ceremony</c>, issued for this
    /// ceremony's id, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c>
    /// without one).
    /// </para>
    /// <para>
    /// 400 when the ceremony is not pending. The answer gives <c>id</c>, <c>status</c> and a
    /// <c>message</c>. Writes a <c>KeyCeremonyRejected</c> audit entry. Refused with 503 unless the
    /// instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="id">The ceremony's id.</param>
    /// <param name="mfaToken">The step-up token for <c>reject-ceremony</c>, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("{id:guid}/reject")]
    [AccessRule("Can see the ceremony", "A caller who can see the ceremony. A policy change also needs an administrator of its scope or its initiator; a change to a privileged account, a system administrator or a holder of a tier that could approve it, and never the account it changes. 403 otherwise.")]
    [ProducesResponseType(typeof(KeyCeremonyStatusChange), 200)]
    public async Task<IActionResult> Reject(Guid id, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var rejectCeremony = await _ceremonySvc.GetByIdAsync(id);
        if (rejectCeremony == null) return NotFound(new { error = "Ceremony not found." });
        if (!await CanAccessCeremonyAsync(rejectCeremony))
            return StatusCode(403, new { error = "You do not have access to this ceremony." });
        if (rejectCeremony.InitiatedByUserId != _currentUser.User.Id
            && await PolicyApprovalRefusalAsync(rejectCeremony, _currentUser.User.Id, "reject") is { } policyRefusal)
            return StatusCode(403, new { error = policyRefusal });
        if (IsControlledUserChange(rejectCeremony))
        {
            var userId = _currentUser.User.Id;
            if (_controlledUserSvc.DescribeCeremony(rejectCeremony).TargetUserId == userId)
                return StatusCode(403, new { error = "You cannot reject a change to your own privileges." });
            if (!await _groupAuth.IsSystemAdminAsync(userId) && !await _controlledUserSvc.HoldsApprovingTierAsync(userId, rejectCeremony))
                return StatusCode(403, new { error = "You are not eligible to reject this controlled-user change: your role doesn't cover the affected privilege tier." });
        }

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(
                _cache, HttpContext, mfaToken, StepUpOps.RejectCeremony, id.ToString()))
            return StatusCode(403, new
            {
                error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                requiresStepUp = true
            });

        try
        {
            var ceremony = await _ceremonySvc.RejectAsync(
                id,
                _currentUser.User.Id,
                _currentUser.User.Username ?? string.Empty);

            return Ok(new
            {
                ceremony.Id,
                ceremony.Status,
                message = "Ceremony rejected."
            });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>
    /// Cancels a pending key ceremony. Only the original initiator may cancel.
    /// Step-up gated to block session-hijack cancellations of
    /// in-progress ceremonies.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}")]
    [AccessRule("Initiator", "The ceremony's initiator, while they can still see it under the rule of the list. 403 otherwise.")]
    [ProducesResponseType(typeof(KeyCeremonyStatusChange), 200)]
    public async Task<IActionResult> Cancel(Guid id, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var cancelCeremony = await _ceremonySvc.GetByIdAsync(id);
        if (cancelCeremony == null) return NotFound(new { error = "Ceremony not found." });
        if (!await CanAccessCeremonyAsync(cancelCeremony))
            return StatusCode(403, new { error = "You do not have access to this ceremony." });

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(
                _cache, HttpContext, mfaToken, StepUpOps.CancelCeremony, id.ToString()))
            return StatusCode(403, new
            {
                error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                requiresStepUp = true
            });

        try
        {
            var ceremony = await _ceremonySvc.CancelAsync(id, _currentUser.User.Id);

            return Ok(new
            {
                ceremony.Id,
                ceremony.Status,
                message = "Ceremony cancelled."
            });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
        catch (UnauthorizedAccessException ex)
        {
            return StatusCode(403, new { error = ex.Message });
        }
    }

    /// <summary>
    /// Executes an approved key ceremony: performs the operation it was approved for.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The operation runs with the parameters locked when the ceremony was opened. Only its
    /// initiator or one of its approvers may execute it, while they can still see it (403
    /// otherwise); a change to a privileged account also needs the caller to still hold a tier
    /// that covers it (403). 404 for an unknown ceremony. Needs a step-up token for
    /// <c>execute-ceremony</c>, issued for this ceremony's id, in the <c>X-MFA-Token</c> header
    /// (403 with <c>requiresStepUp: true</c> without one). Refused with 503 unless the instance is
    /// in full mode.
    /// </para>
    /// <para>
    /// 409 when the ceremony is not <c>Approved</c>, while another request is executing it, and
    /// when it was approved but not executed within 7 days: it is then marked <c>Expired</c>, the
    /// expiry is audited, and the answer carries <c>ceremonyExpired: true</c>; a new ceremony must
    /// be opened. 500 when its approval records cannot be read, which is audited and needs an
    /// operator to look.
    /// </para>
    /// <para>
    /// What runs, by <c>operationType</c>: <c>CreateRootCA</c> and <c>CreateIntermediateCA</c>
    /// create the CA (answer <c>newCa</c> with its <c>id</c>, <c>name</c>, <c>label</c> and
    /// <c>type</c>); <c>CreateSshCa</c> creates the SSH CA (<c>newSshCaKey</c>);
    /// <c>DeleteSshCa</c> disables the SSH CA and revokes its certificates;
    /// <c>RenewCaCertificate</c> renews or re-certifies a CA's certificate over its key, leaving
    /// the earlier certificate valid (<c>caId</c>, <c>certificateId</c>, <c>serialNumber</c>,
    /// <c>previousSerialNumber</c>, <c>notAfter</c>); <c>RekeyCa</c> stages the CA's new key, and
    /// activates it when the ceremony asked for that (<c>generation</c>, <c>state</c>, the new
    /// certificate, <c>incomplete</c>, and <c>activationError</c> when the activation was refused
    /// and the key stays staged); <c>RetireCaKey</c> retires a key generation and signs its last
    /// CRL (<c>revoked</c>, <c>finalCrlNumber</c>, <c>finalCrlNextUpdate</c>, <c>validBelow</c>);
    /// <c>CrossCertifyCa</c> issues the planned cross-certificates, executed only by a system
    /// administrator (403 otherwise; answer <c>crossCertificates</c>); <c>RevokeCa</c> revokes the
    /// CA certificate (<c>certificateId</c>, <c>serialNumber</c>, <c>newStatus</c>,
    /// <c>reason</c>, <c>crlNumber</c>, <c>alsoSerialNumbers</c>); <c>SpacePolicyChange</c> and
    /// <c>InstancePolicyChange</c> apply the policy change (<c>result</c>, with the values before
    /// and after); <c>ControlledUserChange</c> applies the change to the privileged account
    /// (<c>result</c>). Every answer has <c>id</c>, <c>status: "Executed"</c> and a
    /// <c>message</c>. An unknown operation type is 400.
    /// </para>
    /// <para>
    /// A password reset of a privileged account returns the temporary password it generates
    /// (<c>temporaryPassword</c>) in this response only, with <c>Cache-Control: no-store</c>; it
    /// is not stored, audited or shown again.
    /// </para>
    /// <para>
    /// When the operation is refused, the ceremony stays <c>Approved</c>, to be executed again
    /// once the cause is fixed; a re-key, key retirement or cross-certification that stopped part
    /// way is completed by the next execution. A label or name another CA took meanwhile is 409,
    /// an invalid or reserved label 400, a CA certificate profile outside the new CA's scope 404,
    /// a key or signature algorithm the profile of the new CA's timestamp signer or OCSP responder
    /// certificate does not allow 400 with <c>MCA-PRF-000</c> and the profile to change as
    /// <c>remediation</c>, and a key or chain that PQC Only refuses, turned on after the approval, 400 with its
    /// <c>MCA-POL</c> code. A change to a privileged account refused at execution is 409 and
    /// audited, with <c>ceremonyExpired</c> saying whether the ceremony expired meanwhile. 503 when
    /// the signer is locked or cannot hold the key. A <c>RevokeCa</c>
    /// ceremony whose revocation the signer's journal does not record changes nothing: 503 with
    /// <c>MCA-SGN-001</c>, <c>remediation</c> and <c>mayReappear</c>, a <c>Retry-After</c> of 30
    /// seconds, and an audit entry marked as failed.
    /// </para>
    /// <para>
    /// A successful execution marks the ceremony <c>Executed</c> and writes a
    /// <c>KeyCeremonyExecuted</c> audit entry, with the operation's own entry where it has one.
    /// </para>
    /// </remarks>
    /// <param name="id">The ceremony's id.</param>
    /// <param name="mfaToken">The step-up token for <c>execute-ceremony</c>, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("{id:guid}/execute")]
    [AccessRule("Initiator or approver", "The ceremony's initiator or one of its approvers, while they can still see it; a change to a privileged account also needs a tier that still covers it, and a cross-certification a system administrator. 403 otherwise.")]
    public async Task<IActionResult> Execute(Guid id, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var ceremony = await _ceremonySvc.GetByIdAsync(id);
        if (ceremony == null)
            return NotFound(new { error = "Ceremony not found." });
        if (!await CanAccessCeremonyAsync(ceremony))
            return StatusCode(403, new { error = "You do not have access to this ceremony." });
        if (IsControlledUserChange(ceremony) && !await MayExecuteControlledUserChangeAsync(ceremony))
            return StatusCode(403, new { error = "You no longer hold a role that covers the affected privilege tier." });

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(
                _cache, HttpContext, mfaToken, StepUpOps.ExecuteCeremony, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required.", requiresStepUp = true });

        if (ceremony.Status != "Approved")
            return Conflict(new { error = $"Ceremony is '{ceremony.Status}', not 'Approved'. Only approved ceremonies can be executed." });

        // One execution at a time per ceremony, then re-read the status under the lock: a second
        // execute that raced the first finds it Executed and gets 409 instead of running it twice.
        await using var executionLock = await _ceremonySvc.TryAcquireExecutionLockAsync(id);
        if (executionLock == null)
            return Conflict(new { error = "This ceremony is being executed by another request." });
        ceremony = await _ceremonySvc.GetByIdAsync(id);
        if (ceremony == null)
            return NotFound(new { error = "Ceremony not found." });
        if (ceremony.Status != "Approved")
            return Conflict(new { error = $"Ceremony is '{ceremony.Status}', not 'Approved'. Only approved ceremonies can be executed." });
        if (await _ceremonySvc.ExpireIfPastDeadlineAsync(id, _currentUser.User.Id, _currentUser.User.Username))
            return Conflict(new
            {
                error = $"This ceremony was approved but not executed by its deadline ({ceremony.ExpiresAt:yyyy-MM-dd HH:mm} UTC), so it has expired. Open a new ceremony to perform the operation.",
                ceremonyExpired = true,
            });

        // Verify the caller is the initiator or an approver
        var userId = _currentUser.User.Id;
        var isInitiator = ceremony.InitiatedByUserId == userId;
        var approvalRecords = new List<ApprovalRecord>();
        if (!string.IsNullOrEmpty(ceremony.ApprovalsJson))
        {
            try
            {
                approvalRecords = JsonSerializer.Deserialize<List<ApprovalRecord>>(
                    ceremony.ApprovalsJson,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? new();
            }
            catch (JsonException ex)
            {
                // Corrupt ApprovalsJson is a ceremony data-integrity
                // incident — fail loud and audit. Silently treating the ceremony as having zero
                // approvers would (a) produce an unhelpful 403 for the caller, (b) leave the
                // ceremony stuck with no diagnostic, and (c) mask possible tampering of a
                // high-value quorum-protected row. Operators must intervene.
                Log.Error(ex,
                    "KeyCeremony {CeremonyId}: ApprovalsJson is corrupt and cannot be deserialized; failing execute with 500 so an operator can inspect.",
                    id);
                await _audit.LogAsync(
                    AuditActionType.KeyCeremonyRejected,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "KeyCeremony", id.ToString(),
                    new { CeremonyId = id, Reason = "ApprovalsJson corrupt — cannot deserialize", Error = ex.Message });
                return StatusCode(500, new
                {
                    error = "Ceremony approvals record is corrupt and cannot be parsed. Operator intervention required.",
                    ceremonyId = id
                });
            }
        }
        var isApprover = approvalRecords.Any(a => a.UserId == userId);
        if (!isInitiator && !isApprover)
            return StatusCode(403, new { error = "Only the initiator or an approver can execute this ceremony." });

        // Deserialize locked parameters. ONLY the X.509 CA-creation operations
        // (CreateRootCA / CreateIntermediateCA) use the generic KeyCeremonyParameters shape and
        // fall through to the common "CA created" tail below. SSH, revoke, space-policy, and
        // controlled-user ceremonies carry their own parameter shapes and deserialize them inside
        // their own branch. We must NOT force the generic deserialize for those: e.g. an ed25519
        // SSH CA serializes KeySize as null, which cannot bind to KeyCeremonyParameters.KeySize
        // (a non-nullable int) and would throw here — returning a misleading "Failed to deserialize
        // ceremony parameters" 400 before the SSH branch ever runs.
        ModularCA.Shared.Models.KeyCeremonyParameters? parameters = null;
        var usesGenericCaParameters =
            ceremony.OperationType is "CreateRootCA" or "CreateIntermediateCA";
        if (usesGenericCaParameters)
        {
            if (string.IsNullOrEmpty(ceremony.ParametersJson))
                return BadRequest(new { error = "Ceremony has no parameters to execute." });
            try
            {
                parameters = CeremonyParametersJson.Read<ModularCA.Shared.Models.KeyCeremonyParameters>(ceremony.ParametersJson);
            }
            catch
            {
                return BadRequest(new { error = "Failed to deserialize ceremony parameters." });
            }
            if (parameters == null)
                return BadRequest(new { error = "Ceremony has no parameters to execute." });
        }

        try
        {
            ModularCA.Shared.Entities.CertificateAuthorityEntity newCa;

            if (ceremony.OperationType == "CreateRootCA")
            {
                if (parameters == null)
                    return BadRequest(new { error = "Ceremony has no parameters to execute." });
                newCa = await _caCreation.CreateRootAsync(
                    parameters.SubjectCN, parameters.SubjectO, parameters.SubjectOU,
                    parameters.SubjectL, parameters.SubjectST, parameters.SubjectC,
                    parameters.KeyAlgorithm, parameters.KeySize, parameters.ValidityYears,
                    parameters.Label, parameters.SpaceId,
                    publicBaseUrl: parameters.PublicBaseUrl,
                    nameConstraintsPermittedJson: parameters.NameConstraintsPermitted is { Count: > 0 }
                        ? JsonSerializer.Serialize(parameters.NameConstraintsPermitted) : null,
                    nameConstraintsExcludedJson: parameters.NameConstraintsExcluded is { Count: > 0 }
                        ? JsonSerializer.Serialize(parameters.NameConstraintsExcluded) : null,
                    ceremonyId: ceremony.Id);
            }
            else if (ceremony.OperationType == "CreateIntermediateCA")
            {
                if (parameters == null)
                    return BadRequest(new { error = "Ceremony has no parameters to execute." });
                if (parameters.ParentCaId == null)
                    return BadRequest(new { error = "Parent CA ID is required for intermediate CA creation." });

                var parentCa = await _db.CertificateAuthorities
                    .Include(ca => ca.Certificate)
                    .FirstOrDefaultAsync(ca => ca.Id == parameters.ParentCaId.Value && ca.IsEnabled);
                if (parentCa?.Certificate == null)
                    return BadRequest(new { error = "Parent CA not found or disabled." });
                if (await ModularCA.Core.Services.CaServiceRule.SentenceAsync(_db, parentCa, SpaceFence.From(HttpContext, Capabilities.CertView).Allows, HttpContext.RequestAborted) is string parentState)
                    return BadRequest(new { error = $"The parent CA cannot sign a new CA. {parentState}" });

                newCa = await _caCreation.CreateIntermediateAsync(
                    parentCa, parentCa.Certificate,
                    parameters.SubjectCN, parameters.SubjectO, parameters.SubjectOU,
                    parameters.SubjectL, parameters.SubjectST, parameters.SubjectC,
                    parameters.KeyAlgorithm, parameters.KeySize, parameters.ValidityYears,
                    parameters.Label, parameters.SpaceId,
                    publicBaseUrl: parameters.PublicBaseUrl,
                    certProfileId: parameters.CertProfileId,
                    nameConstraintsPermittedJson: parameters.NameConstraintsPermitted is { Count: > 0 }
                        ? JsonSerializer.Serialize(parameters.NameConstraintsPermitted) : null,
                    nameConstraintsExcludedJson: parameters.NameConstraintsExcluded is { Count: > 0 }
                        ? JsonSerializer.Serialize(parameters.NameConstraintsExcluded) : null,
                    ceremonyId: ceremony.Id);
            }
            else if (ceremony.OperationType == "CreateSshCa")
            {
                var sshParams = CeremonyParametersJson.Read<SshKeyCeremonyParameters>(ceremony.ParametersJson);
                if (sshParams == null)
                    return BadRequest(new { error = "Failed to deserialize SSH CA ceremony parameters." });

                // The ceremony's id goes to the signer, which verifies the approval itself before
                // it generates or commits the key. The service writes the SSH CA's audit entry.
                var newKey = await _sshCaService.GenerateKeyPairAsync(
                    sshParams.Name, sshParams.KeyType,
                    sshParams.IsUserCa, sshParams.IsHostCa,
                    sshParams.MaxValidityHours, sshParams.KeySize,
                    ceremonyId: ceremony.Id, actor: SshActor());

                await _ceremonySvc.MarkExecutedAsync(id);

                await _audit.LogAsync(
                    AuditActionType.KeyCeremonyExecuted,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "KeyCeremony", id.ToString(),
                    new { CeremonyId = id, ceremony.OperationType, NewSshCaKeyId = newKey.Id, NewSshCaKeyName = newKey.Name });

                return Ok(new { ceremony.Id, Status = "Executed",
                    NewSshCaKey = new { newKey.Id, newKey.Name, newKey.KeyType },
                    message = $"SSH CA '{newKey.Name}' created successfully." });
            }
            else if (ceremony.OperationType == "DeleteSshCa")
            {
                var sshParams = CeremonyParametersJson.Read<SshKeyCeremonyParameters>(ceremony.ParametersJson);
                if (sshParams?.SshCaKeyId == null)
                    return BadRequest(new { error = "SSH CA key ID missing from ceremony parameters." });

                await _sshCaService.DisableAsync(sshParams.SshCaKeyId.Value, SshActor(), ceremony.Id);

                await _ceremonySvc.MarkExecutedAsync(id);

                await _audit.LogAsync(
                    AuditActionType.KeyCeremonyExecuted,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "KeyCeremony", id.ToString(),
                    new { CeremonyId = id, ceremony.OperationType, DisabledSshCaKeyId = sshParams.SshCaKeyId, sshParams.Name });

                return Ok(new { ceremony.Id, Status = "Executed",
                    message = $"SSH CA '{sshParams.Name}' disabled. All certificates revoked." });
            }
            else if (ceremony.OperationType == ModularCA.Shared.Models.RenewCaCertificateCeremonyParameters.OperationType)
            {
                // The approved renewal of a CA's certificate over its key. The ceremony's id goes
                // to the signer, which checks the approval, the CA and the expiry it agreed to
                // itself before it signs.
                var renewParams = CeremonyParametersJson.Read<ModularCA.Shared.Models.RenewCaCertificateCeremonyParameters>(ceremony.ParametersJson);
                if (renewParams == null || renewParams.CaId == Guid.Empty)
                    return BadRequest(new { error = "CA ID missing from RenewCaCertificate ceremony parameters." });

                var renewal = HttpContext.RequestServices.GetRequiredService<ModularCA.Core.Services.CaCertificateRenewalService>();
                // A refusal names the parent CA only to an executor whose fence admits the parent's space.
                var renewed = renewParams.Recertification
                    ? await renewal.RecertifyAsync(renewParams.CaId, renewParams.NotAfter, ceremony.Id, _currentUser.User.Username, HttpContext.RequestAborted,
                        SpaceFence.From(HttpContext, Capabilities.CertView).Allows)
                    : await renewal.RenewAsync(renewParams.CaId, renewParams.NotAfter, ceremony.Id, _currentUser.User.Username, HttpContext.RequestAborted,
                        SpaceFence.From(HttpContext, Capabilities.CertView).Allows);

                await _ceremonySvc.MarkExecutedAsync(id);

                await _audit.LogAsync(
                    AuditActionType.CaCertificateRenewed,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "CertificateAuthority", renewed.Ca.Id.ToString(),
                    new
                    {
                        CeremonyId = id, renewed.Ca.Name, renewed.Ca.Label,
                        PreviousSerial = renewed.Previous.SerialNumber, NewSerial = renewed.Renewed.SerialNumber,
                        renewed.Renewed.NotBefore, renewed.Renewed.NotAfter, SameKey = true, renewParams.Recertification,
                    },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: renewed.Ca.Id, spaceId: renewed.Ca.SpaceId);
                await _audit.LogAsync(
                    AuditActionType.KeyCeremonyExecuted,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "KeyCeremony", id.ToString(),
                    new { CeremonyId = id, ceremony.OperationType, CaId = renewed.Ca.Id, NewSerial = renewed.Renewed.SerialNumber });

                return Ok(new
                {
                    ceremony.Id,
                    Status = "Executed",
                    message = $"The certificate of CA '{renewed.Ca.Name}' was renewed. The earlier certificate (serial {renewed.Previous.SerialNumber}) stays valid until it expires and was not revoked.",
                    caId = renewed.Ca.Id,
                    certificateId = renewed.Renewed.CertificateId,
                    serialNumber = renewed.Renewed.SerialNumber,
                    previousSerialNumber = renewed.Previous.SerialNumber,
                    notAfter = renewed.Renewed.NotAfter,
                });
            }
            else if (ceremony.OperationType == ModularCA.Shared.Models.RekeyCaCeremonyParameters.OperationType)
            {
                return await ExecuteRekeyAsync(ceremony);
            }
            else if (ceremony.OperationType == ModularCA.Shared.Models.RetireCaKeyCeremonyParameters.OperationType)
            {
                return await ExecuteRetireKeyAsync(ceremony);
            }
            else if (ceremony.OperationType == ModularCA.Shared.Models.CrossCertifyCeremonyParameters.OperationType)
            {
                return await ExecuteCrossCertifyAsync(ceremony);
            }
            else if (ceremony.OperationType == "RevokeCa")
            {
                // KC-06: execute the ceremony-gated CA certificate revocation.
                var revokeParams = CeremonyParametersJson.Read<RevokeCaCeremonyParameters>(ceremony.ParametersJson);
                if (revokeParams == null || revokeParams.CertificateId == Guid.Empty)
                    return BadRequest(new { error = "Certificate ID missing from RevokeCa ceremony parameters." });

                if (!Enum.TryParse<RevocationReason>(revokeParams.Reason, true, out var reason))
                    reason = RevocationReason.Unspecified;

                var revokeResult = await _revocationSvc.RevokeCertificateAsync(
                    revokeParams.CertificateId, null, reason, null,
                    new ModularCA.Shared.Interfaces.RevocationActor(_currentUser.User.Id, _currentUser.User.Username,
                        HttpContext.Connection.RemoteIpAddress?.ToString(), ceremony.Id));

                await _ceremonySvc.MarkExecutedAsync(id);

                await _audit.LogAsync(
                    AuditActionType.KeyCeremonyExecuted,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "KeyCeremony", id.ToString(),
                    new { CeremonyId = id, ceremony.OperationType, revokeParams.CertificateId, revokeParams.SerialNumber, Reason = reason.ToString() });

                return Ok(new
                {
                    ceremony.Id,
                    Status = "Executed",
                    message = $"CA certificate {revokeParams.SerialNumber} revoked via ceremony.",
                    certificateId = revokeResult.CertificateId,
                    serialNumber = revokeResult.SerialNumber,
                    newStatus = revokeResult.NewStatus,
                    reason = revokeResult.Reason?.ToString(),
                    crlNumber = revokeResult.CrlNumber,
                    alsoSerialNumbers = revokeResult.AlsoSerialNumbers,
                });
            }
            else if (ceremony.OperationType is nameof(CeremonyType.SpacePolicyChange) or nameof(CeremonyType.InstancePolicyChange))
            {
                // Apply the ceremony-gated scope policy change via the dedicated service (the
                // instance's goes to the security policy row), then mark executed + emit a distinct
                // audit entry carrying the before/after diff so operators can easily filter policy
                // changes out of the broader ceremony stream.
                var result = await _spacePolicyChangeSvc.ApplyApprovedChangeAsync(ceremony.Id);

                await _ceremonySvc.MarkExecutedAsync(id);
                var isInstance = result.SpaceId == null;
                if (isInstance)
                    HttpContext.RequestServices.GetService<ISecurityPolicyService>()?.InvalidateCache();

                await _audit.LogAsync(
                    isInstance ? AuditActionType.InstancePolicyChangeApplied : AuditActionType.SpacePolicyChangeApplied,
                    _currentUser.User.Id,
                    _currentUser.User.Username,
                    isInstance ? "SecurityPolicy" : "Space",
                    result.SpaceId?.ToString() ?? "instance",
                    new
                    {
                        CeremonyId = ceremony.Id,
                        SpaceId = result.SpaceId,
                        Before = new
                        {
                            RequireKeyCeremony = result.BeforeRequireKeyCeremony,
                            CeremonyRequiredApprovals = result.BeforeCeremonyRequiredApprovals,
                        },
                        After = new
                        {
                            RequireKeyCeremony = result.AfterRequireKeyCeremony,
                            CeremonyRequiredApprovals = result.AfterCeremonyRequiredApprovals,
                        },
                        result.PqcOnlyEndedSince,
                    });
                if (result.PqcOnlyEndedSince is DateTime endedSince)
                    await _audit.LogAsync(AuditActionType.PqcOnlyTurnedOff, _currentUser.User.Id, _currentUser.User.Username,
                        isInstance ? "SecurityPolicy" : "Space", result.SpaceId?.ToString() ?? "instance",
                        new { SpaceId = result.SpaceId, EndedSince = endedSince, CeremonyId = ceremony.Id, Direct = false },
                        spaceId: result.SpaceId);

                return Ok(new
                {
                    ceremony.Id,
                    Status = "Executed",
                    message = result.PqcOnlyEndedSince != null
                        ? (isInstance ? "PQC Only is off for the instance." : "PQC Only is off for the space.")
                        : isInstance ? "Instance policy change applied." : "Space policy change applied.",
                    result,
                });
            }
            else if (ceremony.OperationType == "ControlledUserChange")
            {
                // The service marks the ceremony Executed in the same transaction as the change.
                var result = await _controlledUserSvc.ApplyApprovedAsync(ceremony.Id);

                await _audit.LogAsync(
                    AuditActionType.KeyCeremonyExecuted,
                    _currentUser.User.Id, _currentUser.User.Username,
                    "KeyCeremony", id.ToString(),
                    new { CeremonyId = id, ceremony.OperationType, result.TargetUserId });

                await _audit.LogAsync(
                    AuditActionType.ControlledUserChangeApplied,
                    _currentUser.User.Id,
                    _currentUser.User.Username,
                    "User",
                    result.TargetUserId.ToString(),
                    new
                    {
                        CeremonyId = ceremony.Id,
                        result.ChangeType,
                        result.TargetUserId,
                        result.Capability,
                        result.SpaceId,
                        result.CertificateAuthorityId,
                    });

                await ModularCA.API.Middleware.TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, result.TargetUserId);
                await AuditAccountChangeAsync(result, ceremony.Id);

                if (result.TemporaryPassword != null)
                    Response.Headers.CacheControl = "no-store";
                return Ok(new
                {
                    ceremony.Id,
                    Status = "Executed",
                    message = result.TemporaryPassword != null
                        ? "Password reset. The temporary password is shown only in this response."
                        : "Controlled-user change applied.",
                    result,
                    temporaryPassword = result.TemporaryPassword,
                });
            }
            else
            {
                return BadRequest(new { error = $"Unsupported operation type: {ceremony.OperationType}" });
            }

            // Mark ceremony as executed
            await _ceremonySvc.MarkExecutedAsync(id);

            await _audit.LogAsync(
                AuditActionType.KeyCeremonyExecuted,
                _currentUser.User.Id,
                _currentUser.User.Username,
                "KeyCeremony",
                id.ToString(),
                new { CeremonyId = id, ceremony.OperationType, NewCaId = newCa.Id, NewCaName = newCa.Name });

            return Ok(new
            {
                ceremony.Id,
                Status = "Executed",
                NewCa = new { newCa.Id, newCa.Name, newCa.Label, newCa.Type },
                message = $"{ceremony.OperationType} executed successfully. CA '{newCa.Name}' created."
            });
        }
        catch (CeremonyNotExecutableException ex)
        {
            return Conflict(new { error = ex.Message, status = ex.Status });
        }
        catch (ControlledUserChangeRefusedException ex)
        {
            // A last-dominator refusal leaves the ceremony Approved, so it is not a rejection.
            await _audit.LogAsync(
                ex.CeremonyExpired ? AuditActionType.KeyCeremonyExpired : AuditActionType.ControlledUserChangeRefused,
                _currentUser.User.Id, _currentUser.User.Username,
                "KeyCeremony", id.ToString(),
                new { CeremonyId = id, ceremony.OperationType, Reason = ex.Message, RefusedAtExecute = true });
            return Conflict(new { error = ex.Message, ceremonyExpired = ex.CeremonyExpired });
        }
        catch (ModularCA.Shared.Errors.ResourceConflictException ex)
        {
            return Conflict(new { error = ex.Message, code = ex.Code });
        }
        catch (ModularCA.Shared.Errors.ResourceNotFoundException ex)
        {
            return NotFound(new { error = ex.Message, code = ex.Code });
        }
        catch (ModularCA.Shared.Errors.SshCaKeyUnavailableException ex)
        {
            // The ceremony stays Approved: the same execution succeeds once the signer can hold the key.
            return ModularCA.API.Filters.RequireUnlockedSignerAttribute.Unavailable(HttpContext, ex.Message, ex.RetryMayHelp);
        }
        catch (ModularCA.Shared.Errors.RevocationNotJournaledException ex)
        {
            // A RevokeCa ceremony whose revocation the signer's journal did not record: nothing
            // changed, and the ceremony stays Approved, to be executed again once it records.
            try
            {
                await _audit.LogAsync(AuditActionType.KeyCeremonyExecuted, _currentUser.User.Id, _currentUser.User.Username,
                    "KeyCeremony", id.ToString(), new { CeremonyId = id, ceremony.OperationType, ex.Code, ex.MayReappear },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message);
            }
            catch (Exception auditEx) when (auditEx is not OutOfMemoryException)
            {
                Log.Warning(auditEx, "Could not audit the refused execution of ceremony {CeremonyId}", id);
            }
            HttpContext.Response.Headers.RetryAfter = "30";
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { error = ex.Message, code = ex.Code, remediation = ex.Remediation, mayReappear = ex.MayReappear });
        }
        catch (ModularCA.Shared.Errors.CertificatePolicyViolationException ex)
            when (ModularCA.Core.Services.PqcOnly.PqcOnlyGuard.IsPqcOnlyRefusal(ex))
        {
            // PQC Only was turned on after the ceremony was approved; it stays Approved and creates nothing.
            return BadRequest(new { error = ex.Message, code = ex.Code });
        }
        catch (ModularCA.Shared.Errors.ProfileValidationException ex)
        {
            // A profile the new CA or its service certificates are issued under refuses the key.
            Log.Warning(ex, "Key ceremony {CeremonyId} was refused by a profile", id);
            return BadRequest(new { error = ex.Message, code = ex.Code, remediation = ex.Remediation });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Failed to execute key ceremony");
            return StatusCode(500, new { error = "An unexpected error occurred while executing the key ceremony. Please try again." });
        }
    }

    /// <summary>
    /// Executes an approved <c>RekeyCa</c> ceremony: the CA's new key is staged as the ceremony's
    /// parameters say, the signer checking the ceremony itself at each step, and the ceremony is
    /// marked executed; with <c>ActivateOnExecute</c> the key is then activated. A refusal (the
    /// signer's, or a plan that no longer holds) leaves the ceremony approved, so it can be
    /// executed again once the cause is fixed: a re-key that stopped part way is completed by the
    /// next execution. An activation that fails after the key is staged is reported with the
    /// staging; the key stays staged and is activated from the CA's page.
    /// </summary>
    private async Task<IActionResult> ExecuteRekeyAsync(ModularCA.Shared.Entities.KeyCeremonyEntity ceremony)
    {
        var parameters = CeremonyParametersJson.Read<ModularCA.Shared.Models.RekeyCaCeremonyParameters>(ceremony.ParametersJson);
        if (parameters == null || parameters.CaId == Guid.Empty)
            return BadRequest(new { error = "CA ID missing from RekeyCa ceremony parameters." });
        var user = _currentUser.User!;
        var rekey = HttpContext.RequestServices.GetRequiredService<ModularCA.Core.Services.CaRekeyService>();
        ModularCA.Core.Services.CaRekeyStageResult staged;
        try
        {
            // A refusal names the parent CA only to an executor whose fence admits the parent's space.
            staged = await rekey.StageAsync(parameters.CaId, parameters, ceremony.Id, user.Username, HttpContext.RequestAborted,
                SpaceFence.From(HttpContext, Capabilities.CertView).Allows);
        }
        catch (Exception ex) when (ex is ModularCA.Shared.Signing.SigningRefusedException or ModularCA.Shared.Errors.ConfigurationValidationException
                                       or ModularCA.Shared.Errors.ProfileValidationException or ModularCA.Shared.Errors.CertificatePolicyViolationException)
        {
            await _audit.LogAsync(AuditActionType.CaRekeyStaged, user.Id, user.Username, "CertificateAuthority", parameters.CaId.ToString(),
                new { CeremonyId = ceremony.Id, parameters.CaName, parameters.KeyAlgorithm, parameters.KeySize },
                HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                certificateAuthorityId: parameters.CaId, spaceId: parameters.SpaceId);
            return ex is ModularCA.Shared.Signing.SigningRefusedException { Reason: ModularCA.Shared.Signing.SigningRefusalReason.SignerLocked or ModularCA.Shared.Signing.SigningRefusalReason.SignerUnavailable }
                ? StatusCode(503, new { error = ex.Message })
                : BadRequest(new { error = $"The re-key was not staged; the ceremony stays approved: {ex.Message}" });
        }

        await _ceremonySvc.MarkExecutedAsync(ceremony.Id);
        await _audit.LogAsync(AuditActionType.CaRekeyStaged, user.Id, user.Username, "CertificateAuthority", staged.Ca.Id.ToString(),
            new { CeremonyId = ceremony.Id, staged.Ca.Name, staged.Ca.Label, staged.Generation.Generation, staged.Generation.KeyAlgorithm, staged.Generation.KeyId, NewSerial = staged.Head.SerialNumber, staged.Resumed },
            HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: staged.Ca.Id, spaceId: staged.Ca.SpaceId);
        await _audit.LogAsync(AuditActionType.KeyCeremonyExecuted, user.Id, user.Username, "KeyCeremony", ceremony.Id.ToString(),
            new { CeremonyId = ceremony.Id, ceremony.OperationType, CaId = staged.Ca.Id, staged.Generation.Generation, NewSerial = staged.Head.SerialNumber });

        ModularCA.Core.Services.CaRekeyActivationResult? activated = null;
        string? activationError = null;
        if (parameters.ActivateOnExecute)
        {
            try
            {
                activated = await rekey.ActivateAsync(parameters.CaId, user.Username, HttpContext.RequestAborted, SpaceFence.From(HttpContext, Capabilities.CertView).Allows);
                await _audit.LogAsync(AuditActionType.CaRekeyActivated, user.Id, user.Username, "CertificateAuthority", staged.Ca.Id.ToString(),
                    new { CeremonyId = ceremony.Id, staged.Ca.Name, Active = activated.Active.Generation, Replaced = activated.Replaced.Generation, activated.Incomplete },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: staged.Ca.Id, spaceId: staged.Ca.SpaceId);
            }
            catch (Exception ex) when (ex is ModularCA.Shared.Signing.SigningRefusedException or ModularCA.Shared.Errors.RequestValidationException)
            {
                activationError = ex.Message;
                await _audit.LogAsync(AuditActionType.CaRekeyActivated, user.Id, user.Username, "CertificateAuthority", staged.Ca.Id.ToString(),
                    new { CeremonyId = ceremony.Id, staged.Ca.Name }, HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                    certificateAuthorityId: staged.Ca.Id, spaceId: staged.Ca.SpaceId);
            }
        }

        return Ok(new
        {
            ceremony.Id,
            Status = "Executed",
            caId = staged.Ca.Id,
            generation = staged.Generation.Generation,
            state = activated?.Active.State ?? staged.Generation.State,
            certificateId = staged.Head.CertificateId,
            serialNumber = staged.Head.SerialNumber,
            notAfter = staged.Head.NotAfter,
            incomplete = activated?.Incomplete ?? [],
            activationError,
            message = activated != null
                ? $"The new key of CA '{staged.Ca.Name}' is active (key generation {activated.Active.Generation}). The earlier key signs revocation for what it issued and nothing new."
                : activationError != null
                    ? $"The new key of CA '{staged.Ca.Name}' is staged, and its activation was refused: {activationError} Activate it from the CA's page once the cause is fixed."
                    : $"The new key of CA '{staged.Ca.Name}' is staged (key generation {staged.Generation.Generation}). The CA still issues with its earlier key until the new one is activated.",
        });
    }

    /// <summary>
    /// Executes an approved <c>CrossCertifyCa</c> ceremony: the cross-certificates its parameters
    /// plan are issued (<see cref="ModularCA.Core.Services.CaCrossCertificationService.IssueAsync"/>),
    /// the signer checking itself that the ceremony is for exactly these two roots, their current
    /// certificates, the direction, the path length and the end of validity, and the ceremony is
    /// marked executed. Only a system administrator executes it, as only one may ask for it. A
    /// refusal leaves the ceremony approved, so an issue that stopped part way is completed by the
    /// next execution, which signs no direction twice.
    /// </summary>
    private async Task<IActionResult> ExecuteCrossCertifyAsync(ModularCA.Shared.Entities.KeyCeremonyEntity ceremony)
    {
        var parameters = CeremonyParametersJson.Read<ModularCA.Shared.Models.CrossCertifyCeremonyParameters>(ceremony.ParametersJson);
        if (parameters == null || parameters.SubjectCaId == Guid.Empty || parameters.IssuerCaId == Guid.Empty)
            return BadRequest(new { error = "CA IDs missing from CrossCertifyCa ceremony parameters." });
        var user = _currentUser.User!;
        if (!await _groupAuth.IsSystemAdminAsync(user.Id))
            return StatusCode(403, new { error = "Executing a cross-certification needs a system administrator." });
        var cross = HttpContext.RequestServices.GetRequiredService<ModularCA.Core.Services.CaCrossCertificationService>();
        IReadOnlyList<ModularCA.Core.Services.CaCrossCertificate> issued;
        try
        {
            issued = await cross.IssueAsync(parameters, ceremony.Id, user.Username, HttpContext.RequestAborted);
        }
        catch (Exception ex) when (ex is ModularCA.Shared.Signing.SigningRefusedException or ModularCA.Shared.Errors.RequestValidationException)
        {
            await _audit.LogAsync(AuditActionType.CaCrossCertificateIssued, user.Id, user.Username, "CertificateAuthority", parameters.SubjectCaId.ToString(),
                new { CeremonyId = ceremony.Id, parameters.SubjectCaName, parameters.IssuerCaId, parameters.IssuerCaName, parameters.Reverse },
                HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                certificateAuthorityId: parameters.SubjectCaId, spaceId: parameters.SubjectSpaceId);
            if (ex is ModularCA.Shared.Signing.SigningRefusedException { Reason: ModularCA.Shared.Signing.SigningRefusalReason.SignerLocked or ModularCA.Shared.Signing.SigningRefusalReason.SignerUnavailable })
                return StatusCode(503, new { error = ex.Message });
            if (ex is ModularCA.Shared.Errors.ResourceConflictException)
                return Conflict(new { error = $"Nothing more was cross-certified; the ceremony stays approved: {ex.Message}" });
            return BadRequest(new { error = $"Nothing more was cross-certified; the ceremony stays approved: {ex.Message}" });
        }

        await _ceremonySvc.MarkExecutedAsync(ceremony.Id);
        foreach (var certificate in issued)
            await _audit.LogAsync(AuditActionType.CaCrossCertificateIssued, user.Id, user.Username, "CertificateAuthority", certificate.History.CertificateAuthorityId.ToString(),
                new { CeremonyId = ceremony.Id, IssuerCaId = certificate.History.IssuerCertificateAuthorityId, certificate.Row.SerialNumber, certificate.Row.CertificateId, certificate.Row.NotAfter, certificate.Resumed },
                HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: certificate.History.CertificateAuthorityId,
                spaceId: certificate.History.CertificateAuthorityId == parameters.SubjectCaId ? parameters.SubjectSpaceId : parameters.IssuerSpaceId);
        await _audit.LogAsync(AuditActionType.KeyCeremonyExecuted, user.Id, user.Username, "KeyCeremony", ceremony.Id.ToString(),
            new { CeremonyId = ceremony.Id, ceremony.OperationType, parameters.SubjectCaId, parameters.IssuerCaId, Serials = issued.Select(c => c.Row.SerialNumber) });
        return Ok(new
        {
            ceremony.Id,
            Status = "Executed",
            caId = parameters.SubjectCaId,
            crossCertificates = issued.Select(c => new { c.Row.CertificateId, c.Row.SerialNumber, subjectCaId = c.History.CertificateAuthorityId, issuerCaId = c.History.IssuerCertificateAuthorityId, c.Row.NotAfter }),
            message = parameters.Reverse
                ? $"Root CAs '{parameters.SubjectCaName}' and '{parameters.IssuerCaName}' now certify each other. Turn a cross-certificate on for chains on its root's Keys section."
                : $"Root CA '{parameters.SubjectCaName}' is now certified by '{parameters.IssuerCaName}'. Turn it on for chains on its Keys section.",
        });
    }

    /// <summary>
    /// Executes an approved <c>RetireCaKey</c> ceremony: the CA key generation its parameters name
    /// is retired (<see cref="ModularCA.Core.Services.CaRekeyService.RetireKeyAsync"/>), the signer
    /// checking itself that the ceremony is for exactly that generation, key and head certificate,
    /// and the ceremony is marked executed. The acknowledgment of old chains and the count the
    /// ceremony carries go with it; the count is taken again, and the acknowledgment covers it. A
    /// refusal leaves the ceremony approved, so a retirement that stopped part way is completed by
    /// the next execution.
    /// </summary>
    private async Task<IActionResult> ExecuteRetireKeyAsync(ModularCA.Shared.Entities.KeyCeremonyEntity ceremony)
    {
        var parameters = CeremonyParametersJson.Read<ModularCA.Shared.Models.RetireCaKeyCeremonyParameters>(ceremony.ParametersJson);
        if (parameters == null || parameters.CaId == Guid.Empty || parameters.Generation <= 0)
            return BadRequest(new { error = "CA ID or key generation missing from RetireCaKey ceremony parameters." });
        var user = _currentUser.User!;
        var rekey = HttpContext.RequestServices.GetRequiredService<ModularCA.Core.Services.CaRekeyService>();
        ModularCA.Core.Services.CaKeyRetirementResult result;
        try
        {
            var generation = await _db.CaKeyGenerations.AsNoTracking()
                .FirstOrDefaultAsync(g => g.CertificateAuthorityId == parameters.CaId && g.Generation == parameters.Generation, HttpContext.RequestAborted);
            if (generation == null || !string.Equals(generation.KeyId, parameters.KeyId, StringComparison.OrdinalIgnoreCase) || generation.HeadCertificateId != parameters.HeadCertificateId)
                throw new ModularCA.Shared.Errors.ConfigurationValidationException(
                    $"Key generation {parameters.Generation} of CA '{parameters.CaName}' is no longer the key this ceremony was approved to retire.");
            result = await rekey.RetireKeyAsync(parameters.CaId, parameters.Generation, ceremony.Id, user.Username, HttpContext.RequestAborted,
                parameters.AcknowledgeOldChains, parameters.ValidBelow);
        }
        catch (Exception ex) when (ex is ModularCA.Shared.Signing.SigningRefusedException or ModularCA.Shared.Errors.RequestValidationException)
        {
            await _audit.LogAsync(AuditActionType.CaKeyRetired, user.Id, user.Username, "CertificateAuthority", parameters.CaId.ToString(),
                new { CeremonyId = ceremony.Id, parameters.CaName, parameters.Generation, parameters.KeyId, parameters.ValidBelow, parameters.AcknowledgeOldChains },
                HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                certificateAuthorityId: parameters.CaId, spaceId: parameters.SpaceId);
            if (ex is ModularCA.Shared.Signing.SigningRefusedException { Reason: ModularCA.Shared.Signing.SigningRefusalReason.SignerLocked or ModularCA.Shared.Signing.SigningRefusalReason.SignerUnavailable })
                return StatusCode(503, new { error = ex.Message });
            if (ex is ModularCA.Shared.Errors.ResourceConflictException)
                return Conflict(new { error = $"The key was not retired; the ceremony stays approved: {ex.Message}" });
            return BadRequest(new { error = $"The key was not retired; the ceremony stays approved: {ex.Message}" });
        }

        await _ceremonySvc.MarkExecutedAsync(ceremony.Id);
        await _audit.LogAsync(AuditActionType.CaKeyRetired, user.Id, user.Username, "CertificateAuthority", parameters.CaId.ToString(),
            new { CeremonyId = ceremony.Id, parameters.CaName, parameters.Generation, parameters.KeyId, result.Revoked, result.FinalCrlNumber, result.FinalCrlNextUpdate, result.Resumed, result.Incomplete,
                ApprovedValidBelow = parameters.ValidBelow, result.ValidBelow, parameters.AcknowledgeOldChains },
            HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: parameters.CaId, spaceId: parameters.SpaceId);
        await _audit.LogAsync(AuditActionType.KeyCeremonyExecuted, user.Id, user.Username, "KeyCeremony", ceremony.Id.ToString(),
            new { CeremonyId = ceremony.Id, ceremony.OperationType, parameters.CaId, parameters.Generation, result.FinalCrlNumber });
        return Ok(new
        {
            ceremony.Id,
            Status = "Executed",
            caId = parameters.CaId,
            generation = result.Generation.Generation,
            state = result.Generation.State,
            revoked = result.Revoked,
            finalCrlNumber = result.FinalCrlNumber,
            finalCrlNextUpdate = result.FinalCrlNextUpdate,
            incomplete = result.Incomplete,
            validBelow = result.ValidBelow,
            message = $"Key generation {result.Generation.Generation} of CA '{parameters.CaName}' is retired: it signs nothing ever again. Its last CRL (number {result.FinalCrlNumber}) stays served until {result.FinalCrlNextUpdate:yyyy-MM-dd}.",
        });
    }

    /// <summary>Who executes an SSH CA ceremony, as the SSH service records it in the audit.</summary>
    private SshCaActor SshActor()
        => new(_currentUser.User?.Id, _currentUser.User?.Username, HttpContext.Connection.RemoteIpAddress?.ToString());

    /// <summary>
    /// The spaces whose ceremonies the caller may see in full: those where they hold
    /// <c>ca.approve</c> space-wide, from any grant source. A system-scoped holder is handled by the caller.
    /// </summary>
    private Task<List<Guid>> GetUserCeremonySpaceIdsAsync(Guid userId)
        => _groupAuth.GetSpaceIdsWithCapabilityAsync(userId, Capabilities.CaApprove);

    /// <summary>
    /// Checks if the current user can access the given ceremony, all under the worn badge. A
    /// controlled-user ceremony is open to a system admin, its initiator, and anyone whose tier could
    /// approve it (which excludes its target), barred from approving or not, so a CA admin reaches the changes on their CA and
    /// an operator, whose tier dominates none, sees none it did not start. Its target gets no
    /// access as such: a pending demotion or deletion must not tip off the account it removes. Any
    /// other ceremony is open to a system admin or a holder of <c>ca.approve</c> space-wide in its
    /// space, or at system scope for an instance ceremony (no space); a ceremony of a space acting
    /// on an existing CA of that space (<see cref="CeremonySubjectCas"/>) also to a holder of
    /// <c>ca.approve</c> on that CA, a CA-scoped grant included; and to its initiator while they hold
    /// <c>ca.manage</c> there, so they can follow, cancel and execute what they started.
    /// </summary>
    private async Task<bool> CanAccessCeremonyAsync(KeyCeremonyEntity ceremony)
    {
        var userId = _currentUser.User!.Id;
        if (IsControlledUserChange(ceremony)
            && _controlledUserSvc.DescribeCeremony(ceremony).TargetUserId == userId)
            return false;

        if (await _groupAuth.IsSystemAdminAsync(userId))
            return true;

        if (IsControlledUserChange(ceremony))
            return ceremony.InitiatedByUserId == userId || await _controlledUserSvc.HoldsApprovingTierAsync(userId, ceremony);

        // An instance ceremony (no space) is open at system scope, as the System space's were.
        if (await _groupAuth.HasScopeCapabilityAsync(userId, ceremony.SpaceId, Capabilities.CaApprove))
            return true;
        if (await ApprovesSubjectCasAsync(ceremony, userId))
            return true;
        return ceremony.InitiatedByUserId == userId
            && await _groupAuth.HasScopeCapabilityAsync(userId, ceremony.SpaceId, Capabilities.CaManage);
    }

    /// <summary>
    /// Whether <paramref name="userId"/> holds <c>ca.approve</c> on an X.509 CA of
    /// <paramref name="spaceId"/>, which lets them approve that CA's ceremonies; an SSH CA's grant
    /// approves none.
    /// </summary>
    private async Task<bool> ApprovesOnACaOfAsync(Guid userId, Guid spaceId)
    {
        var held = await _groupAuth.GetAccessibleCaIdsAsync(userId, Capabilities.CaApprove, spaceId);
        return held.Count > 0 && await _db.CertificateAuthorities.AsNoTracking()
            .AnyAsync(c => held.Contains(c.Id) && c.SpaceId == spaceId && !c.IsSshCa && !c.IsDeleted);
    }

    /// <summary>
    /// Whether <paramref name="userId"/> holds <c>ca.approve</c> on the existing CA a CA ceremony of
    /// a space acts on, that CA being of the ceremony's own space (<see cref="CeremonySubjectCas"/>,
    /// resolved exactly as the quorum guard resolves it), a grant scoped to that CA included; false
    /// for a ceremony with no such CA (an instance ceremony, a new root, a cross-certification, an SSH
    /// CA, a policy or privileged-account change, a subordinate for another space).
    /// </summary>
    private async Task<bool> ApprovesSubjectCasAsync(KeyCeremonyEntity ceremony, Guid userId)
    {
        if (IsControlledUserChange(ceremony) || !CeremonyQuorumGuard.IsGovernedByRequirement(ceremony.OperationType))
            return false;
        var subjects = await CeremonySubjectCas.ResolveAsync(_db, ceremony.OperationType, ceremony.SpaceId, ceremony.ParametersJson, ceremony.TargetEntityId);
        if (subjects == null)
            return false;
        foreach (var subject in subjects)
            if (!await _groupAuth.HasCaCapabilityAsync(userId, subject.CaId, Capabilities.CaApprove))
                return false;
        return true;
    }

    /// <summary>
    /// Writes the audit rows and raises the alerts the direct account endpoints do, for an account
    /// change (password reset, MFA reset, identity update) applied by a controlled-user ceremony,
    /// including <c>UserPasswordSourceChanged</c> with the old and new value
    /// when an identity update changed the password source. Nothing written carries the temporary
    /// password.
    /// </summary>
    private async Task AuditAccountChangeAsync(ControlledUserChangeResult result, Guid ceremonyId)
    {
        var user = _currentUser.User!;
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var target = result.TargetUserId;
        switch (result.ChangeType)
        {
            case "ResetPassword":
                await _audit.LogAsync(AuditActionType.UserPasswordReset, user.Id, user.Username, "User", target.ToString(),
                    new { CeremonyId = ceremonyId }, ip);
                _ = _alertService.RaiseAlertAsync("AdminPasswordReset", AlertSeverity.Warning,
                    $"Password reset for user {target} by {user.Username} (ceremony {ceremonyId})", new { TargetUserId = target, CeremonyId = ceremonyId });
                break;
            case "ResetMfa":
                await _audit.LogAsync(AuditActionType.UserUpdated, user.Id, user.Username, "User", target.ToString(),
                    new { Action = "MfaReset", CeremonyId = ceremonyId }, ip);
                _ = _alertService.RaiseAlertAsync("UserMfaReset", AlertSeverity.Critical,
                    $"MFA reset for user {target} by {user.Username} (ceremony {ceremonyId})", new { TargetUserId = target, CeremonyId = ceremonyId });
                break;
            case "UpdateIdentity":
                await _audit.LogAsync(AuditActionType.UserUpdated, user.Id, user.Username, "User", target.ToString(),
                    new { Action = "UpdateIdentity", CeremonyId = ceremonyId }, ip);
                if (result is { PasswordSourceBefore: { } before, PasswordSourceAfter: { } after } && before != after)
                    await _audit.LogAsync(AuditActionType.UserPasswordSourceChanged, user.Id, user.Username, "User", target.ToString(),
                        new { Old = before.ToString(), New = after.ToString(), CeremonyId = ceremonyId }, ip);
                break;
        }
    }

    /// <summary>True for a ceremony that gates a controlled user's privileges.</summary>
    private static bool IsControlledUserChange(KeyCeremonyEntity ceremony)
        => ceremony.OperationType == "ControlledUserChange";

    /// <summary>
    /// Whether the current user may execute a controlled-user ceremony with the rights they wear now:
    /// a system admin, someone eligible to approve it, or its initiator while still holding a tier
    /// that dominates the change. Being the initiator alone is not enough under a narrowing badge.
    /// </summary>
    private async Task<bool> MayExecuteControlledUserChangeAsync(KeyCeremonyEntity ceremony)
    {
        var userId = _currentUser.User!.Id;
        if (await _groupAuth.IsSystemAdminAsync(userId) || await _controlledUserSvc.CanApproveAsync(userId, ceremony))
            return true;
        return ceremony.InitiatedByUserId == userId
            && _controlledUserSvc.DescribeCeremony(ceremony).Minted is { } minted
            && await _controlledUserSvc.CanInitiateAsync(userId, minted);
    }

    /// <summary>
    /// Whether the caller may start a ceremony of this type with these parameters. CA creation
    /// follows <see cref="CaCreationAccess"/>; anything else needs <c>ca.manage</c> across the
    /// scope named in the parameters: space-wide for a space, at system scope for the instance
    /// (no space).
    /// </summary>
    private async Task<bool> MayInitiateAsync(string operationType, KeyCeremonyParameters? parameters, Guid userId)
    {
        if (await _groupAuth.IsSystemAdminAsync(userId))
            return true;
        if (parameters == null)
            return false;

        if (string.Equals(operationType, "CreateRootCA", StringComparison.OrdinalIgnoreCase))
            return await CaCreationAccess.MayCreateRootAsync(_groupAuth, userId, parameters.SpaceId);
        if (string.Equals(operationType, "CreateIntermediateCA", StringComparison.OrdinalIgnoreCase))
            return parameters.ParentCaId is Guid parent
                && await CaCreationAccess.MayCreateIntermediateAsync(_groupAuth, _db, userId, parameters.SpaceId, parent);

        return await _groupAuth.HasScopeCapabilityAsync(userId, parameters.SpaceId, Capabilities.CaManage);
    }
}

/// <summary>
/// Request body for initiating a new key ceremony.
/// </summary>
public class InitiateCeremonyRequest
{
    /// <summary>The operation: <c>CreateRootCA</c> or <c>CreateIntermediateCA</c>.</summary>
    [Required, MaxLength(100)]
    public string OperationType { get; set; } = string.Empty;

    /// <summary>Human-readable description of the ceremony's purpose.</summary>
    [MaxLength(1000)]
    public string? Description { get; set; }

    /// <summary>Optional: the id of what the ceremony acts on; usually left empty when a CA is created.</summary>
    [MaxLength(500)]
    public string? TargetEntityId { get; set; }

    /// <summary>
    /// The new CA's parameters, locked when the ceremony is opened: approvers review them, and
    /// they cannot be changed afterwards. Required.
    /// </summary>
    public ModularCA.Shared.Models.KeyCeremonyParameters? Parameters { get; set; }
}

/// <summary>The ceremony <c>POST /api/v1/admin/ceremonies</c> opened.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="OperationType"/>
/// <param name="Description"/>
/// <param name="TargetEntityId"/>
/// <param name="RequiredApprovals">The quorum: approvals needed, the initiator never counting.</param>
/// <param name="CurrentApprovals"/>
/// <param name="Status"><c>Pending</c>, or <c>Approved</c> when no approval is needed.</param>
/// <param name="CreatedAt"/>
/// <param name="ExpiresAt">The deadline for approval.</param>
/// <param name="Message"/>
public sealed record KeyCeremonyInitiated(
    Guid Id,
    string OperationType,
    string Description,
    string TargetEntityId,
    int RequiredApprovals,
    int CurrentApprovals,
    string Status,
    DateTime CreatedAt,
    DateTime ExpiresAt,
    string Message);

/// <summary>One page of the key ceremonies the caller may see, from <c>GET /api/v1/admin/ceremonies</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Items"/>
/// <param name="TotalCount">How many ceremonies match the filters, over those the caller may see.</param>
/// <param name="Page"/>
/// <param name="PageSize"/>
/// <param name="TotalPages"/>
/// <param name="Counts">Counts over every ceremony the caller may see, whatever the filters.</param>
/// <param name="Viewer">What the caller could ever see and approve, from their own grants.</param>
public sealed record KeyCeremonyPage(
    IReadOnlyList<KeyCeremonyListItem> Items,
    int TotalCount,
    int Page,
    int PageSize,
    int TotalPages,
    KeyCeremonyCounts Counts,
    KeyCeremonyViewer Viewer);

/// <summary>One key ceremony in the list, with what the caller may do with it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="OperationType"/>
/// <param name="CeremonyType"/>
/// <param name="Description"/>
/// <param name="TargetEntityId"/>
/// <param name="InitiatedByUserId"/>
/// <param name="InitiatedByUsername"/>
/// <param name="RequiredApprovals"/>
/// <param name="CurrentApprovals"/>
/// <param name="Status"><c>Pending</c>, <c>Approved</c>, <c>Rejected</c>, <c>Executed</c>, <c>Cancelled</c> or <c>Expired</c>.</param>
/// <param name="CreatedAt"/>
/// <param name="ExpiresAt"/>
/// <param name="ExecutedAt"/>
/// <param name="ApprovalsJson">The approval records, as a JSON array in a string.</param>
/// <param name="CanApprove"/>
/// <param name="ApprovalRefusal">Why the caller may not approve it, when there is a reason to give.</param>
/// <param name="CanExecute"/>
/// <param name="QuorumReachable">For a pending ceremony, whether it can still reach its quorum; null otherwise.</param>
/// <param name="ApprovalsStillNeeded">For a pending ceremony, the approvals it still needs; null otherwise.</param>
/// <param name="EligibleApprovers">For a pending ceremony, how many accounts could still approve it; null otherwise.</param>
public sealed record KeyCeremonyListItem(
    Guid Id,
    string OperationType,
    string CeremonyType,
    string Description,
    string TargetEntityId,
    Guid InitiatedByUserId,
    string InitiatedByUsername,
    int RequiredApprovals,
    int CurrentApprovals,
    string Status,
    DateTime CreatedAt,
    DateTime ExpiresAt,
    DateTime? ExecutedAt,
    string ApprovalsJson,
    bool CanApprove,
    string? ApprovalRefusal,
    bool CanExecute,
    bool? QuorumReachable,
    int? ApprovalsStillNeeded,
    int? EligibleApprovers);

/// <summary>Counts over every key ceremony the caller may see.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="NeedsMyAction">Pending ceremonies the caller may approve and approved ones they may execute.</param>
/// <param name="Pending"/>
/// <param name="All"/>
public sealed record KeyCeremonyCounts(int NeedsMyAction, int Pending, int All);

/// <summary>What the caller could ever see and approve among key ceremonies, naming no ceremony.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Families">The families they could see: <c>CaCreation</c>, <c>PolicyChange</c>, <c>ControlledUserChange</c>.</param>
/// <param name="Approves">The families they could approve.</param>
/// <param name="Cas">The names of the CAs whose ceremonies they approve only through a grant on that CA.</param>
/// <param name="Reach">How far their approvals of privileged-account changes reach: <c>admin</c>, <c>manager</c>, <c>mixed</c>, or null.</param>
public sealed record KeyCeremonyViewer(
    IReadOnlyList<string> Families,
    IReadOnlyList<string> Approves,
    IReadOnlyList<string> Cas,
    string? Reach);

/// <summary>One key ceremony in full, with what the caller may do with it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="OperationType"/>
/// <param name="CeremonyType"/>
/// <param name="Description"/>
/// <param name="TargetEntityId"/>
/// <param name="InitiatedByUserId"/>
/// <param name="InitiatedByUsername"/>
/// <param name="RequiredApprovals"/>
/// <param name="CurrentApprovals"/>
/// <param name="Status"/>
/// <param name="CreatedAt"/>
/// <param name="ExpiresAt"/>
/// <param name="ExecutedAt"/>
/// <param name="ParametersJson">The parameters locked when the ceremony was opened, as JSON in a string.</param>
/// <param name="ApprovalsJson">The approval records, as a JSON array in a string.</param>
/// <param name="CanApprove"/>
/// <param name="ApprovalRefusal">Why the caller may not approve it, when there is a reason to give.</param>
/// <param name="CanExecute"/>
/// <param name="QuorumReachable">For a pending ceremony, whether it can still reach its quorum; null otherwise.</param>
/// <param name="ApprovalsStillNeeded">For a pending ceremony, the approvals it still needs; null otherwise.</param>
/// <param name="EligibleApprovers">For a pending ceremony, how many accounts could still approve it; null otherwise.</param>
/// <param name="TierScope">For a change to a privileged account, the scope of the tier it affects; null otherwise.</param>
public sealed record KeyCeremonyDetail(
    Guid Id,
    string OperationType,
    string CeremonyType,
    string Description,
    string TargetEntityId,
    Guid InitiatedByUserId,
    string InitiatedByUsername,
    int RequiredApprovals,
    int CurrentApprovals,
    string Status,
    DateTime CreatedAt,
    DateTime ExpiresAt,
    DateTime? ExecutedAt,
    string ParametersJson,
    string ApprovalsJson,
    bool CanApprove,
    string? ApprovalRefusal,
    bool CanExecute,
    bool? QuorumReachable,
    int? ApprovalsStillNeeded,
    int? EligibleApprovers,
    string? TierScope);

/// <summary>Whether a CA key ceremony opened in a scope could reach its quorum.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Scope"><c>instance</c> or <c>space</c>.</param>
/// <param name="SpaceId"/>
/// <param name="RequireKeyCeremony"/>
/// <param name="RequiredApprovals">The scope's quorum, at least 1.</param>
/// <param name="EligibleApprovers">Accounts other than the caller that could approve a CA ceremony there.</param>
/// <param name="Reachable">Whether that number meets the quorum.</param>
public sealed record KeyCeremonyApprovers(
    string Scope,
    Guid? SpaceId,
    bool RequireKeyCeremony,
    int RequiredApprovals,
    int EligibleApprovers,
    bool Reachable);

/// <summary>Whether key ceremonies are required in a scope, and with what quorum.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Scope"><c>instance</c> or <c>space</c>.</param>
/// <param name="SpaceId"/>
/// <param name="SpaceName"/>
/// <param name="RequireKeyCeremony"/>
/// <param name="RequiredApprovals">The scope's quorum, at least 1.</param>
/// <param name="EligibleApprovers">For a system administrator, accounts other than the caller that could approve a CA ceremony there; null for anyone else.</param>
/// <param name="Reachable">For a system administrator, whether that number meets the quorum; null for anyone else.</param>
/// <param name="CanChange">True for a system administrator, the only account that may change the requirement.</param>
/// <param name="CallerIsSuper">For a system administrator, whether they are system-super under the badge they wear; null for anyone else.</param>
/// <param name="PrivilegedApprovers">For a system administrator, how many other accounts could approve a change to an instance-wide privileged account; null for anyone else.</param>
/// <param name="PrivilegedRequiredApprovals">For a system administrator, the instance's quorum for changes to privileged accounts; null for anyone else.</param>
public sealed record KeyCeremonyRequirement(
    string Scope,
    Guid? SpaceId,
    string? SpaceName,
    bool RequireKeyCeremony,
    int RequiredApprovals,
    int? EligibleApprovers,
    bool? Reachable,
    bool CanChange,
    bool? CallerIsSuper,
    int? PrivilegedApprovers,
    int? PrivilegedRequiredApprovals);

/// <summary>The answer to approving a key ceremony.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="CurrentApprovals"/>
/// <param name="RequiredApprovals"/>
/// <param name="Status"><c>Approved</c> once the quorum is reached, otherwise <c>Pending</c>.</param>
/// <param name="Message"/>
public sealed record KeyCeremonyApproval(
    Guid Id,
    int CurrentApprovals,
    int RequiredApprovals,
    string Status,
    string Message);

/// <summary>The answer to rejecting or canceling a key ceremony.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record KeyCeremonyStatusChange(Guid Id, string Status, string Message);
