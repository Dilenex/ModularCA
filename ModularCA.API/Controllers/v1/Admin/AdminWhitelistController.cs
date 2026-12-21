using ModularCA.Shared.Authorization;
using ModularCA.Auth.Authorization;
using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;
using ModularCA.API.Middleware;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using System.Net;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing IP whitelist rules stored in the <c>Whitelists</c>
/// table. Whitelists are the source of truth for per-scope IP allow-lists evaluated
/// by <c>IpWhitelistMiddleware</c>. Mutating operations (create / update / delete)
/// require a step-up MFA token via the <c>X-MFA-Token</c> header. System-default
/// rules (seeded by bootstrap) cannot be deleted — only their CIDR contents or
/// enabled flag can be edited — so the service always retains a baseline policy.
/// The console calls these rules IP access lists. A write that would refuse the caller's own
/// address on the admin console or sign-in is refused with 409 and
/// <see cref="WhitelistLockout.ProblemCode"/> unless it carries <c>acknowledgeLockout</c>;
/// <c>caller</c>, <c>evaluate</c> and <c>lockout-check</c> are read-only aids for the page.
/// Reads need <c>cert.revoke</c>; every change needs <c>ca.manage</c> on the rule's CA, or at
/// system scope for a global rule.
/// </summary>
[ApiController]
[Route("api/v1/admin/whitelists")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminWhitelistController(
    IWhitelistService whitelistService,
    IDistributedCache cache,
    ICurrentUserService currentUser,
    IAuditService audit,
    ModularCADbContext db,
    ILogger<AdminWhitelistController> logger,
    SystemConfig config) : ControllerBase
{
    private readonly IWhitelistService _whitelistService = whitelistService;
    private readonly IDistributedCache _cache = cache;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IAuditService _audit = audit;
    private readonly ModularCADbContext _db = db;
    private readonly ILogger<AdminWhitelistController> _logger = logger;
    private readonly SystemConfig _config = config;

    /// <summary>
    /// Lists the whitelist rows inside the caller's space fence, ordered for admin
    /// UI display: a CA's rules follow its CA's scope, and the global rules (no CA) are instance
    /// configuration, which needs instance scope. No step-up MFA is required for read
    /// operations — callers still need the <c>CaOperator</c> policy to reach the endpoint.
    /// </summary>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>200 OK with the visible <see cref="WhitelistResponse"/> rows.</returns>
    [HttpGet]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(List<WhitelistResponse>), 200)]
    public async Task<IActionResult> GetAll(CancellationToken ct)
    {
        var all = await _whitelistService.GetAllAsync(ct);
        var visible = new List<WhitelistEntity>();
        foreach (var w in all)
            if (await InFenceAsync(w.CertificateAuthorityId, ct))
                visible.Add(w);
        return Ok(visible.Select(ToResponse).ToList());
    }

    /// <summary>
    /// Whether a rule of CA <paramref name="caId"/> (null for a global rule, read as the
    /// instance) is inside the caller's cert.revoke space fence. A rule whose CA is gone is not.
    /// </summary>
    private async Task<bool> InFenceAsync(Guid? caId, CancellationToken ct)
    {
        var fence = SpaceFence.From(HttpContext, Capabilities.CertRevoke);
        if (fence.InstanceWide)
            return true;
        if (caId is not Guid id)
            return fence.Allows(null);
        var ca = await _db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == id).Select(c => new { c.SpaceId }).FirstOrDefaultAsync(ct);
        return ca != null && fence.Allows(ca.SpaceId);
    }

    /// <summary>
    /// Fetches a single whitelist rule by its primary key. Returns 404 if no row
    /// with the supplied identifier exists inside the caller's space fence.
    /// </summary>
    /// <param name="id">The whitelist rule identifier.</param>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>200 OK with the <see cref="WhitelistResponse"/>, or 404 Not Found.</returns>
    [HttpGet("{id:guid}")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(WhitelistResponse), 200)]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        var entity = await _whitelistService.GetByIdAsync(id, ct);
        if (entity == null || !await InFenceAsync(entity.CertificateAuthorityId, ct))
            return NotFound(new { error = "Whitelist not found" });
        return Ok(ToResponse(entity));
    }

    /// <summary>
    /// Returns the caller's own address as IP access lists see it, and how the live rules treat
    /// it on the console and at sign-in.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>address</c> is the address enforcement uses, after forwarded headers from a trusted
    /// proxy are applied. <c>enforcing</c> says whether the master switch is on, and
    /// <c>snapshotLoaded</c> whether the rules are loaded. <c>surfaces</c> holds one entry for
    /// each path probed (the console <c>/admin/</c>, the admin API, sign-in and token refresh),
    /// with its <c>surface</c> (<c>admin</c> or <c>auth</c>), <c>path</c>, <c>decision</c>,
    /// whether an exempt path covers it, whether the caller is <c>denied</c> there now, and
    /// <c>ruleName</c>, the deciding rule, null when that rule belongs to a space outside the
    /// caller's reach.
    /// </para>
    /// <para>
    /// Changes nothing and is not audited. Needs the same access as the rule list.
    /// </para>
    /// </remarks>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>The caller's address and how it is treated.</returns>
    [HttpGet("caller")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(WhitelistCallerResponse), 200)]
    public async Task<IActionResult> Caller(CancellationToken ct)
    {
        var address = IpWhitelistMiddleware.ClientAddress(HttpContext);
        var enforcing = _config.IpWhitelist.Enabled;
        var surfaces = new List<WhitelistSurfaceResponse>();
        foreach (var (surface, path) in WhitelistLockout.Probes)
        {
            var exempt = WhitelistLockout.IsExempt(_config.IpWhitelist.ExemptPaths, path);
            var evaluation = _whitelistService.Explain(path, address);
            var visible = evaluation.Rule != null && await InFenceAsync(evaluation.Rule.CertificateAuthorityId, ct);
            surfaces.Add(new WhitelistSurfaceResponse
            {
                Surface = surface,
                Path = path,
                Decision = evaluation.Decision.ToString(),
                Exempt = exempt,
                Denied = enforcing && !exempt && evaluation.Decision == WhitelistDecision.Deny,
                RuleName = visible ? evaluation.Rule!.RuleName : null,
            });
        }
        return Ok(new WhitelistCallerResponse
        {
            Address = address?.ToString(),
            Enforcing = enforcing,
            SnapshotLoaded = _whitelistService.HasSnapshot,
            Surfaces = surfaces,
        });
    }

    /// <summary>
    /// Tests an address against a path with the live IP access list rules.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Answers whether the address is let in (<c>allowed</c>), the matcher's <c>decision</c>, the
    /// deciding <c>rule</c> (none lets it in) and every step probed (<c>steps</c>). It also says whether the master switch is on (<c>enforcing</c>) and
    /// whether an exempt path covers the path (<c>exempt</c>): either lets every address in. A
    /// rule belonging to a space outside the caller's reach is not named; <c>ruleHidden</c> says
    /// when the deciding rule is one.
    /// </para>
    /// <para>
    /// 400 for an address that is not one IPv4 address with four decimal parts or one IPv6
    /// address (no prefix length, scope id or spaces), and for a path that does not start with
    /// <c>/</c>, holds spaces, a query string or a fragment, or is longer than 2048 characters.
    /// Changes nothing and is not audited. Needs the same access as the rule list.
    /// </para>
    /// </remarks>
    /// <param name="address">The IPv4 or IPv6 address to test, such as <c>192.0.2.10</c>.</param>
    /// <param name="path">A request path starting with <c>/</c>, without a query string.</param>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>The decision and how it was reached.</returns>
    [HttpGet("evaluate")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(WhitelistEvaluationResponse), 200)]
    public async Task<IActionResult> EvaluateAddress([FromQuery] string? address, [FromQuery] string? path, CancellationToken ct)
    {
        if (!WhitelistLockout.TryParseAddress(address, out var ip))
            return BadRequest(new { error = "Enter one IPv4 address (four numbers, such as 192.0.2.10) or one IPv6 address, without a prefix length." });
        var pathError = ValidateTestPath(path);
        if (pathError != null)
            return BadRequest(new { error = pathError });

        var evaluation = _whitelistService.Explain(path!, ip);
        var exempt = WhitelistLockout.IsExempt(_config.IpWhitelist.ExemptPaths, path!);
        var enforcing = _config.IpWhitelist.Enabled;

        var steps = new List<WhitelistStepResponse>();
        foreach (var step in evaluation.Steps)
        {
            var visible = step.RuleId == null || await InFenceAsync(step.CertificateAuthorityId, ct);
            steps.Add(new WhitelistStepResponse
            {
                Scope = step.Scope,
                CertificateAuthorityId = step.CertificateAuthorityId,
                Protocol = step.Protocol,
                Matched = step.RuleId != null,
                RuleId = visible ? step.RuleId : null,
                RuleName = visible ? step.RuleName : null,
            });
        }
        var decidingStep = evaluation.Rule == null ? null : steps[^1];

        return Ok(new WhitelistEvaluationResponse
        {
            Address = ip.ToString(),
            Path = path!,
            Enforcing = enforcing,
            Exempt = exempt,
            SnapshotLoaded = _whitelistService.HasSnapshot,
            Decision = evaluation.Decision.ToString(),
            Allowed = !enforcing || exempt || evaluation.Decision != WhitelistDecision.Deny,
            PathScope = evaluation.PathScope,
            PathCertificateAuthorityId = evaluation.PathCertificateAuthorityId,
            PathProtocol = evaluation.PathProtocol,
            Rule = decidingStep,
            RuleHidden = decidingStep != null && decidingStep.RuleId == null,
            Steps = steps,
        });
    }

    /// <summary>
    /// Previews a change for self-lock-out without making it: whether the proposed rules, master
    /// switch or exempt paths would refuse the caller's own address on the admin console or
    /// sign-in where it is let in today. The console calls this while a change is edited, to warn,
    /// and before saving, to ask for the acknowledgment the write endpoints require. Changes
    /// nothing and needs no step-up.
    /// </summary>
    /// <param name="request">The proposed change.</param>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>200 OK with a <see cref="WhitelistLockoutResponse"/>.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("lockout-check")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(WhitelistLockoutResponse), 200)]
    public async Task<IActionResult> LockoutCheck([FromBody] WhitelistLockoutCheckRequest request, CancellationToken ct)
    {
        if (request == null)
            return BadRequest(new { error = "Request body is required." });

        var change = new WhitelistChange
        {
            Create = request.Create == null ? null : new WhitelistEntity
            {
                Name = request.Create.Name ?? string.Empty,
                Scope = request.Create.Scope,
                CertificateAuthorityId = request.Create.CertificateAuthorityId,
                Protocol = request.Create.Protocol,
                IsEnabled = request.Create.IsEnabled,
                CidrList = request.Create.Cidrs ?? new List<string>(),
            },
            UpdateId = request.UpdateId,
            Name = request.Update?.Name,
            Description = request.Update?.Description,
            Cidrs = request.Update?.Cidrs,
            IsEnabled = request.Update?.IsEnabled,
            DeleteIds = request.DeleteIds,
            SetEnabledIds = request.SetEnabledIds,
            SetEnabled = request.SetEnabled,
            Enforce = request.Enforce,
            ExemptPaths = request.ExemptPaths,
        };
        return Ok(ToLockoutResponse(await CheckLockoutAsync(change, ct), showRules: await InFenceAsync(null, ct)));
    }

    /// <summary>
    /// Runs the lock-out check for <paramref name="change"/> against the stored rows and the
    /// configuration, for the address the middleware sees for this request.
    /// </summary>
    private async Task<WhitelistLockoutResult> CheckLockoutAsync(WhitelistChange change, CancellationToken ct)
    {
        var current = await _whitelistService.GetAllAsync(ct);
        return WhitelistLockout.Check(_whitelistService, current, _config.IpWhitelist, change, IpWhitelistMiddleware.ClientAddress(HttpContext));
    }

    /// <summary>
    /// The 409 for a change that would lock the caller out, or null when it would not or the
    /// request carries the acknowledgment. Checked before step-up, so the token is not spent on
    /// a refusal the console then repeats with the acknowledgment.
    /// </summary>
    private async Task<IActionResult?> RefuseLockoutAsync(WhitelistChange change, bool acknowledged, CancellationToken ct)
    {
        if (acknowledged)
            return null;
        var result = await CheckLockoutAsync(change, ct);
        return result.LocksOut ? Conflict(LockoutRefusal(result, showRules: await InFenceAsync(null, ct))) : null;
    }

    /// <summary>
    /// The body of a 409 refusing a change that would lock the caller out:
    /// <c>code</c> = <see cref="WhitelistLockout.ProblemCode"/>, <c>requiresAcknowledgement</c>,
    /// and the check itself. Also answered by <c>PUT /api/v1/admin/config/ip-whitelist</c>.
    /// </summary>
    /// <param name="result">The lock-out check that refused the change.</param>
    /// <param name="showRules">Whether to name the deciding rules: the admin and sign-in rules are
    /// global, so only for a caller with instance scope.</param>
    public static object LockoutRefusal(WhitelistLockoutResult result, bool showRules) => new
    {
        error = $"This change would refuse your own address, {result.Address?.ToString() ?? "unknown"}, on the admin console or sign-in. Send acknowledgeLockout to make it anyway.",
        code = WhitelistLockout.ProblemCode,
        requiresAcknowledgement = true,
        lockout = ToLockoutResponse(result, showRules),
    };

    /// <summary>Maps a lock-out check onto its response shape.</summary>
    /// <param name="result">The check.</param>
    /// <param name="showRules">Whether to name the deciding rules.</param>
    public static WhitelistLockoutResponse ToLockoutResponse(WhitelistLockoutResult result, bool showRules) => new()
    {
        LocksOut = result.LocksOut,
        Address = result.Address?.ToString(),
        EnforcingAfter = result.EnforcingAfter,
        Surfaces = result.Surfaces.Select(s => new WhitelistLockoutSurfaceResponse
        {
            Surface = s.Surface,
            Path = s.Path,
            DeniedBefore = s.DeniedBefore,
            DeniedAfter = s.DeniedAfter,
            RuleName = showRules ? s.RuleName : null,
        }).ToList(),
    };

    /// <summary>
    /// Validates the path of the test endpoint: starts with <c>/</c>, at most 2048 characters, no
    /// white space, control characters, query string or fragment. Returns an error or null.
    /// </summary>
    private static string? ValidateTestPath(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return "Enter a path, such as /api/v1/admin/ or /acme/my-ca/directory.";
        if (path.Length > 2048)
            return "The path is longer than 2048 characters.";
        if (path[0] != '/')
            return "The path starts with /.";
        if (path.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return "The path cannot contain spaces or control characters.";
        if (path.Contains('?') || path.Contains('#'))
            return "Enter the path without a query string or fragment.";
        return null;
    }

    /// <summary>
    /// Creates a new whitelist rule. Requires a step-up MFA token for the
    /// <c>create-whitelist</c> operation. The request is validated for scope-shape
    /// consistency (e.g. <c>Protocol</c> scope requires both <c>CertificateAuthorityId</c>
    /// and <c>Protocol</c>) and every CIDR must parse. A rule for a scope, CA and protocol
    /// that already has one is answered 409 with a fixed message; the database's own error
    /// is logged, never returned.
    /// </summary>
    /// <param name="request">The create request body.</param>
    /// <param name="mfaToken">Step-up MFA token from the <c>X-MFA-Token</c> header.</param>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>201 Created with the new row, 400 on validation failure, 403 when
    /// step-up is required, 409 on uniqueness conflict, or 409 (code
    /// <see cref="WhitelistLockout.ProblemCode"/>) when the rule would refuse the caller's own
    /// address on the admin console or sign-in and <c>acknowledgeLockout</c> is not set. That check
    /// runs before step-up so a refused attempt does not spend the token.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "request.CertificateAuthorityId")]
    [ProducesResponseType(typeof(WhitelistResponse), 201)]
    public async Task<IActionResult> Create(
        [FromBody] CreateWhitelistRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null,
        CancellationToken ct = default)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var inputError = ValidateCreate(request);
        if (inputError == null)
        {
            var candidate = new WhitelistEntity
            {
                Name = request.Name.Trim(),
                Scope = request.Scope,
                CertificateAuthorityId = request.CertificateAuthorityId,
                Protocol = request.Protocol,
                IsEnabled = request.IsEnabled,
                CidrList = request.Cidrs,
            };
            if (await RefuseLockoutAsync(new WhitelistChange { Create = candidate }, request.AcknowledgeLockout, ct) is { } refusal)
                return refusal;
        }

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.CreateWhitelist, null))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        if (inputError != null)
            return BadRequest(new { error = inputError });

        var now = DateTime.UtcNow;
        var entity = new WhitelistEntity
        {
            Id = Guid.NewGuid(),
            Name = request.Name.Trim(),
            Description = request.Description,
            Scope = request.Scope,
            CertificateAuthorityId = request.CertificateAuthorityId,
            Protocol = request.Protocol,
            IsEnabled = request.IsEnabled,
            IsSystemDefault = false,
            CreatedAt = now,
            UpdatedAt = now,
            CidrList = request.Cidrs,
        };

        try
        {
            entity = await _whitelistService.CreateAsync(entity, ct);
        }
        catch (DbUpdateException ex)
        {
            // Audit Item #24: do NOT echo the EF/MySQL inner exception to the admin
            // browser. Inner messages frequently leak FK / constraint / index names and
            // occasionally connection metadata that ends up in admin browser history.
            // Operators get the original detail via the structured log entry below.
            _logger.LogWarning(
                ex,
                "AdminWhitelistController.Create: DbUpdateException creating whitelist '{Name}' (Scope={Scope}, CaId={CaId}, Protocol={Protocol})",
                entity.Name, entity.Scope, entity.CertificateAuthorityId, entity.Protocol);
            return Conflict(new
            {
                error = "Constraint violation. Check that the whitelist name is unique and the IP CIDRs are valid.",
            });
        }

        await _audit.LogAsync(
            AuditActionType.WhitelistCreated,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Whitelist",
            targetEntityId: entity.Id.ToString(),
            details: new { entity.Scope, entity.Name, CidrCount = entity.CidrList.Count, AcknowledgedLockout = request.AcknowledgeLockout },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Created($"/api/v1/admin/whitelists/{entity.Id}", ToResponse(entity));
    }

    /// <summary>
    /// Updates mutable fields on an existing whitelist rule. Requires a step-up
    /// MFA token for the <c>update-whitelist</c> operation, scoped to the target
    /// rule identifier. Only fields present on the request body are modified — all
    /// others retain their current value. System-default rules can be edited via
    /// this endpoint (but not deleted).
    /// </summary>
    /// <param name="id">The whitelist rule identifier.</param>
    /// <param name="request">The update request body.</param>
    /// <param name="mfaToken">Step-up MFA token from the <c>X-MFA-Token</c> header.</param>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>200 OK with the updated row, 400 on validation failure, 403 when
    /// step-up is required, 404 if the rule does not exist, 409 (code
    /// <see cref="WhitelistLockout.ProblemCode"/>) when the change would refuse the caller's own
    /// address on the admin console or sign-in and <c>acknowledgeLockout</c> is not set. That check
    /// runs before step-up so a refused attempt does not spend the token.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [ProducesResponseType(typeof(WhitelistResponse), 200)]
    public async Task<IActionResult> Update(
        Guid id,
        [FromBody] UpdateWhitelistRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null,
        CancellationToken ct = default)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (request != null
            && (request.Name == null || !string.IsNullOrWhiteSpace(request.Name))
            && (request.Cidrs == null || (request.Cidrs.Count > 0 && ValidateCidrs(request.Cidrs) == null)))
        {
            var change = new WhitelistChange { UpdateId = id, Name = request.Name, Description = request.Description, Cidrs = request.Cidrs, IsEnabled = request.IsEnabled };
            if (await RefuseLockoutAsync(change, request.AcknowledgeLockout, ct) is { } refusal)
                return refusal;
        }

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UpdateWhitelist, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        if (request == null)
            return BadRequest(new { error = "Request body is required." });

        var existing = await _whitelistService.GetByIdAsync(id, ct);
        if (existing == null)
            return NotFound(new { error = "Whitelist not found" });

        if (request.Name != null)
        {
            if (string.IsNullOrWhiteSpace(request.Name))
                return BadRequest(new { error = "Name cannot be empty." });
            existing.Name = request.Name.Trim();
        }

        if (request.Description != null)
            existing.Description = request.Description;

        if (request.Cidrs != null)
        {
            if (request.Cidrs.Count == 0)
                return BadRequest(new { error = "At least one CIDR entry is required." });

            var cidrError = ValidateCidrs(request.Cidrs);
            if (cidrError != null)
                return BadRequest(new { error = cidrError });

            existing.CidrList = request.Cidrs;
        }

        if (request.IsEnabled.HasValue)
            existing.IsEnabled = request.IsEnabled.Value;

        existing.UpdatedAt = DateTime.UtcNow;

        var updated = await _whitelistService.UpdateAsync(id, existing, ct);
        if (updated == null)
            return NotFound(new { error = "Whitelist not found" });

        await _audit.LogAsync(
            AuditActionType.WhitelistUpdated,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Whitelist",
            targetEntityId: updated.Id.ToString(),
            details: new { updated.Scope, updated.Name, CidrCount = updated.CidrList.Count, updated.IsEnabled, AcknowledgedLockout = request.AcknowledgeLockout },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(ToResponse(updated));
    }

    /// <summary>
    /// Deletes a whitelist rule. Requires a step-up MFA token for the
    /// <c>delete-whitelist</c> operation, scoped to the target rule identifier.
    /// System-default rules cannot be deleted — the endpoint returns 409 and
    /// instructs the operator to disable or edit instead.
    /// </summary>
    /// <param name="id">The whitelist rule identifier.</param>
    /// <param name="mfaToken">Step-up MFA token from the <c>X-MFA-Token</c> header.</param>
    /// <param name="acknowledgeLockout">Make the change even though it would lock the caller out.</param>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>204 No Content on success, 403 when step-up is required, 404 if
    /// the rule does not exist, 409 if the rule is a system default or, without
    /// <paramref name="acknowledgeLockout"/>, if deleting it would refuse the caller's own address
    /// on the admin console or sign-in (code <see cref="WhitelistLockout.ProblemCode"/>).</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> Delete(
        Guid id,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null,
        [FromQuery] bool acknowledgeLockout = false,
        CancellationToken ct = default)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (await RefuseLockoutAsync(new WhitelistChange { DeleteIds = [id] }, acknowledgeLockout, ct) is { } refusal)
            return refusal;

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.DeleteWhitelist, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        // Peek at the row first so we can distinguish "system default" from "not found"
        // after the service refuses to delete. GetByIdAsync reads directly from the DB.
        var existing = await _whitelistService.GetByIdAsync(id, ct);

        var deleted = await _whitelistService.DeleteAsync(id, ct);
        if (!deleted)
        {
            if (existing == null)
                return NotFound(new { error = "Whitelist not found" });

            if (existing.IsSystemDefault)
                return Conflict(new { error = "Built-in rules cannot be deleted. Disable or edit them instead." });

            // The service refused for some other reason — surface a generic 409.
            return Conflict(new { error = "Whitelist could not be deleted." });
        }

        await _audit.LogAsync(
            AuditActionType.WhitelistDeleted,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Whitelist",
            targetEntityId: id.ToString(),
            details: existing == null
                ? null
                : new { existing.Scope, existing.Name, CidrCount = existing.CidrList.Count },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return NoContent();
    }

    /// <summary>
    /// Bulk-deletes whitelist rules under a <b>single</b> step-up MFA authorization. The token is
    /// validated once for the <c>delete-whitelist</c> operation with no specific target, so the
    /// admin UI prompts for MFA only once for the whole batch (per-row deletes would each require
    /// their own target-scoped token). System-default rules in the list are skipped, not deleted.
    /// </summary>
    /// <param name="request">The list of whitelist ids to delete.</param>
    /// <param name="mfaToken">Step-up MFA token from the <c>X-MFA-Token</c> header.</param>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>200 OK with a per-outcome summary, 400 on empty list, 403 when step-up is required,
    /// 409 (code <see cref="WhitelistLockout.ProblemCode"/>) when the deletions would refuse the
    /// caller's own address on the admin console or sign-in and <c>acknowledgeLockout</c> is not set.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("bulk-delete")]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Whitelists, "request.Ids")]
    [ProducesResponseType(typeof(WhitelistBulkDeleteResult), 200)]
    public async Task<IActionResult> BulkDelete(
        [FromBody] BulkDeleteWhitelistRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null,
        CancellationToken ct = default)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (request?.Ids is { Count: > 0 }
            && await RefuseLockoutAsync(new WhitelistChange { DeleteIds = request.Ids }, request.AcknowledgeLockout, ct) is { } refusal)
            return refusal;

        // One token covers the batch — validated for the operation with a null target.
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.DeleteWhitelist, null))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        if (request?.Ids == null || request.Ids.Count == 0)
            return BadRequest(new { error = "At least one id is required." });

        int deleted = 0, skipped = 0, notFound = 0;
        foreach (var id in request.Ids.Distinct())
        {
            var existing = await _whitelistService.GetByIdAsync(id, ct);
            if (existing == null) { notFound++; continue; }
            if (existing.IsSystemDefault) { skipped++; continue; } // system defaults can't be deleted

            if (!await _whitelistService.DeleteAsync(id, ct)) { skipped++; continue; }
            deleted++;

            await _audit.LogAsync(
                AuditActionType.WhitelistDeleted,
                _currentUser.User?.Id,
                _currentUser.User?.Username,
                targetEntityType: "Whitelist",
                targetEntityId: id.ToString(),
                details: new { existing.Scope, existing.Name, CidrCount = existing.CidrList.Count },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        }

        return Ok(new { deleted, skipped, notFound });
    }

    /// <summary>
    /// Bulk enable/disable of whitelist rules under a <b>single</b> step-up MFA authorization. The
    /// token is validated once for the <c>update-whitelist</c> operation with no specific target, so
    /// the admin UI prompts only once for the whole batch. Rules already in the requested state are
    /// left untouched (counted as no-ops, not re-written).
    /// </summary>
    /// <param name="request">The ids to update and the target enabled flag.</param>
    /// <param name="mfaToken">Step-up MFA token from the <c>X-MFA-Token</c> header.</param>
    /// <param name="ct">Cancellation token propagated from the HTTP request.</param>
    /// <returns>200 OK with a per-outcome summary, 400 on empty list, 403 when step-up is required,
    /// 409 (code <see cref="WhitelistLockout.ProblemCode"/>) when the change would refuse the
    /// caller's own address on the admin console or sign-in and <c>acknowledgeLockout</c> is not set.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("bulk-set-enabled")]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Whitelists, "request.Ids")]
    [ProducesResponseType(typeof(WhitelistBulkSetEnabledResult), 200)]
    public async Task<IActionResult> BulkSetEnabled(
        [FromBody] BulkSetEnabledWhitelistRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null,
        CancellationToken ct = default)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (request?.Ids is { Count: > 0 }
            && await RefuseLockoutAsync(new WhitelistChange { SetEnabledIds = request.Ids, SetEnabled = request.Enabled }, request.AcknowledgeLockout, ct) is { } refusal)
            return refusal;

        // One token covers the batch — validated for the operation with a null target.
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UpdateWhitelist, null))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        if (request?.Ids == null || request.Ids.Count == 0)
            return BadRequest(new { error = "At least one id is required." });

        int updated = 0, unchanged = 0, notFound = 0;
        foreach (var id in request.Ids.Distinct())
        {
            var existing = await _whitelistService.GetByIdAsync(id, ct);
            if (existing == null) { notFound++; continue; }
            if (existing.IsEnabled == request.Enabled) { unchanged++; continue; }

            existing.IsEnabled = request.Enabled;
            existing.UpdatedAt = DateTime.UtcNow;
            if (await _whitelistService.UpdateAsync(id, existing, ct) == null) { notFound++; continue; }
            updated++;

            await _audit.LogAsync(
                AuditActionType.WhitelistUpdated,
                _currentUser.User?.Id,
                _currentUser.User?.Username,
                targetEntityType: "Whitelist",
                targetEntityId: id.ToString(),
                details: new { existing.Scope, existing.Name, existing.IsEnabled },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        }

        return Ok(new { updated, unchanged, notFound });
    }

    /// <summary>
    /// Maps a persistent <see cref="WhitelistEntity"/> onto the flat
    /// <see cref="WhitelistResponse"/> DTO returned to the admin UI. The JSON
    /// <c>Cidrs</c> column is decoded via <see cref="WhitelistEntity.CidrList"/>
    /// so API consumers never see the raw serialized form.
    /// </summary>
    private static WhitelistResponse ToResponse(WhitelistEntity e) => new()
    {
        Id = e.Id,
        Name = e.Name,
        Description = e.Description,
        Scope = e.Scope,
        CertificateAuthorityId = e.CertificateAuthorityId,
        Protocol = e.Protocol,
        Cidrs = e.CidrList,
        IsEnabled = e.IsEnabled,
        IsSystemDefault = e.IsSystemDefault,
        CreatedAt = e.CreatedAt,
        UpdatedAt = e.UpdatedAt,
    };

    /// <summary>
    /// Validates a create request: a body, a name, at least one CIDR, a consistent scope shape
    /// and CIDRs that all parse. Returns an error or null.
    /// </summary>
    private static string? ValidateCreate(CreateWhitelistRequest? request)
    {
        if (request == null)
            return "Request body is required.";
        if (string.IsNullOrWhiteSpace(request.Name))
            return "Name is required.";
        if (request.Cidrs == null || request.Cidrs.Count == 0)
            return "At least one CIDR entry is required.";
        return ValidateScopeShape(request.Scope, request.CertificateAuthorityId, request.Protocol)
            ?? ValidateCidrs(request.Cidrs);
    }

    /// <summary>
    /// Validates the shape of a scope / CA / protocol triple.
    /// <list type="bullet">
    /// <item><description><c>Protocol</c> requires a protocol string. <c>CertificateAuthorityId</c>
    /// is optional — when null, the rule applies globally to that protocol regardless of CA.</description></item>
    /// <item><description><c>Ca</c> requires a CA and must not include a protocol.</description></item>
    /// <item><description><c>System</c>, <c>Setup</c>, <c>Auth</c>, <c>Api</c>, <c>ShortUrl</c>,
    /// and <c>Admin</c> must have both fields null.</description></item>
    /// </list>
    /// Returns a human-readable error string on failure or null when the shape is valid.
    /// </summary>
    private static string? ValidateScopeShape(WhitelistScope scope, Guid? caId, string? protocol)
    {
        switch (scope)
        {
            case WhitelistScope.Protocol:
                // CaId is optional — null means "global per-protocol rule across all CAs".
                if (string.IsNullOrWhiteSpace(protocol))
                    return "Scope=Protocol requires Protocol.";
                return null;

            case WhitelistScope.Ca:
                if (!caId.HasValue)
                    return "Scope=Ca requires CertificateAuthorityId.";
                if (!string.IsNullOrWhiteSpace(protocol))
                    return "Scope=Ca must not include Protocol.";
                return null;

            case WhitelistScope.System:
            case WhitelistScope.Setup:
            case WhitelistScope.Auth:
            case WhitelistScope.Api:
            case WhitelistScope.ShortUrl:
            case WhitelistScope.Admin:
                if (caId.HasValue)
                    return $"Scope={scope} must not include CertificateAuthorityId.";
                if (!string.IsNullOrWhiteSpace(protocol))
                    return $"Scope={scope} must not include Protocol.";
                return null;

            default:
                return $"Unknown scope: {scope}.";
        }
    }

    /// <summary>
    /// Validates a list of operator-supplied CIDR strings by feeding them through
    /// <see cref="CidrMatcher.ParseNetworks(IEnumerable{string})"/>. The parser
    /// silently skips malformed entries, so a count mismatch between the input
    /// list and the parsed networks identifies the invalid offenders. Returns a
    /// human-readable error string on failure or null when every CIDR parses.
    /// </summary>
    private static string? ValidateCidrs(List<string> cidrs)
    {
        var trimmed = cidrs.Select(c => c?.Trim() ?? string.Empty).ToList();
        if (trimmed.Any(string.IsNullOrWhiteSpace))
            return "CIDR entries must not be empty or whitespace.";

        var parsed = CidrMatcher.ParseNetworks(trimmed);
        if (parsed.Count != trimmed.Count)
        {
            // Find the specific offenders by re-parsing one-at-a-time so the
            // operator sees exactly which entry is bad, not just a count.
            var invalid = trimmed
                .Where(c => CidrMatcher.ParseNetworks(new[] { c }).Count == 0)
                .ToList();
            return $"Invalid CIDR entries: {string.Join(", ", invalid)}";
        }
        return null;
    }
}

/// <summary>
/// Flat DTO returned by <see cref="AdminWhitelistController"/> read endpoints. Maps
/// directly to <see cref="WhitelistEntity"/> with the JSON CIDR column decoded into
/// a plain list.
/// </summary>
public class WhitelistResponse
{
    /// <summary>Primary key of the whitelist rule.</summary>
    public Guid Id { get; set; }

    /// <summary>Operator-facing label shown in the admin UI.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional free-text description of the rule's intent.</summary>
    public string? Description { get; set; }

    /// <summary>Which bucket of gated paths this rule applies to. Serialized as the enum
    /// name (e.g., "System", "Setup", "Protocol") via the global <c>JsonStringEnumConverter</c>
    /// registered in <c>StartModularCA.cs</c> so the admin UI can bind a string-valued
    /// select element to it directly, instead of receiving an opaque integer.</summary>
    public WhitelistScope Scope { get; set; }

    /// <summary>Target CA identifier for <c>Ca</c> / <c>Protocol</c> scoped rules, else null.</summary>
    public Guid? CertificateAuthorityId { get; set; }

    /// <summary>Protocol identifier for <c>Protocol</c> scoped rules, else null.</summary>
    public string? Protocol { get; set; }

    /// <summary>Parsed list of CIDR ranges. Empty list denotes an explicit block-all.</summary>
    public List<string> Cidrs { get; set; } = new();

    /// <summary>Master toggle — false means the rule is ignored entirely.</summary>
    public bool IsEnabled { get; set; }

    /// <summary>True for rows inserted by the bootstrap seeder. These cannot be deleted.</summary>
    public bool IsSystemDefault { get; set; }

    /// <summary>UTC timestamp of the row's initial insert.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>UTC timestamp of the row's last mutation.</summary>
    public DateTime UpdatedAt { get; set; }
}

/// <summary>
/// Request body for <c>POST /api/v1/admin/whitelists</c>. Every new row is inserted
/// with <c>IsSystemDefault = false</c>; only the bootstrap seeder creates
/// system-default rows.
/// </summary>
public class CreateWhitelistRequest
{
    /// <summary>Operator-facing label for the new rule. Required, non-empty.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional free-text description.</summary>
    public string? Description { get; set; }

    /// <summary>The scope bucket this rule applies to. Accepted as the enum name
    /// (e.g., "System", "Setup", "Protocol") via the global <c>JsonStringEnumConverter</c>
    /// registered in <c>StartModularCA.cs</c> — the admin UI sends a string from its select
    /// element.</summary>
    public WhitelistScope Scope { get; set; }

    /// <summary>Target CA for <c>Ca</c> / <c>Protocol</c> scoped rules.</summary>
    public Guid? CertificateAuthorityId { get; set; }

    /// <summary>Protocol identifier for <c>Protocol</c> scoped rules.</summary>
    public string? Protocol { get; set; }

    /// <summary>List of CIDR ranges; required and must contain at least one entry.</summary>
    public List<string> Cidrs { get; set; } = new();

    /// <summary>Whether the new rule is active on insert. Defaults to true.</summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>Create the rule even though it would refuse the caller's own address on the admin console or sign-in.</summary>
    public bool AcknowledgeLockout { get; set; }
}

/// <summary>
/// Request body for <c>PUT /api/v1/admin/whitelists/{id}</c>. Every field is
/// optional — only fields present on the request are mutated, which gives the
/// admin UI an ergonomic patch-style interface without a separate PATCH verb.
/// <c>Scope</c>, <c>CertificateAuthorityId</c>, and <c>Protocol</c> are intentionally
/// immutable via this endpoint: changing them would violate the unique composite
/// index, so operators must delete and recreate instead.
/// </summary>
public class UpdateWhitelistRequest
{
    /// <summary>New operator-facing label, or null to leave unchanged.</summary>
    public string? Name { get; set; }

    /// <summary>New description, or null to leave unchanged.</summary>
    public string? Description { get; set; }

    /// <summary>New CIDR list, or null to leave unchanged. An empty list is rejected.</summary>
    public List<string>? Cidrs { get; set; }

    /// <summary>New enabled flag, or null to leave unchanged.</summary>
    public bool? IsEnabled { get; set; }

    /// <summary>Save the change even though it would refuse the caller's own address on the admin console or sign-in.</summary>
    public bool AcknowledgeLockout { get; set; }
}

/// <summary>
/// Request body for <c>POST /api/v1/admin/whitelists/bulk-delete</c>. Carries the ids to delete
/// under one step-up authorization. System-default ids are skipped server-side.
/// </summary>
public class BulkDeleteWhitelistRequest
{
    /// <summary>The whitelist rule ids to delete.</summary>
    public List<Guid> Ids { get; set; } = new();

    /// <summary>Delete even though it would refuse the caller's own address on the admin console or sign-in.</summary>
    public bool AcknowledgeLockout { get; set; }
}

/// <summary>
/// Request body for <c>POST /api/v1/admin/whitelists/bulk-set-enabled</c>. Carries the ids to
/// toggle and the target enabled state, applied under one step-up authorization.
/// </summary>
public class BulkSetEnabledWhitelistRequest
{
    /// <summary>The whitelist rule ids to update.</summary>
    public List<Guid> Ids { get; set; } = new();

    /// <summary>Target enabled state to apply to every listed rule.</summary>
    public bool Enabled { get; set; }

    /// <summary>Apply even though it would refuse the caller's own address on the admin console or sign-in.</summary>
    public bool AcknowledgeLockout { get; set; }
}

/// <summary>
/// Request body for <c>POST /api/v1/admin/whitelists/lockout-check</c>: a change to preview. Each
/// member left out changes nothing; the fields mirror the write endpoints' bodies.
/// </summary>
public class WhitelistLockoutCheckRequest
{
    /// <summary>A rule that would be created.</summary>
    public CreateWhitelistRequest? Create { get; set; }

    /// <summary>The rule <see cref="Update"/> applies to.</summary>
    public Guid? UpdateId { get; set; }

    /// <summary>An update to the rule <see cref="UpdateId"/>.</summary>
    public UpdateWhitelistRequest? Update { get; set; }

    /// <summary>Rules that would be deleted; system defaults are skipped as on delete.</summary>
    public List<Guid>? DeleteIds { get; set; }

    /// <summary>Rules whose enabled flag would become <see cref="SetEnabled"/>.</summary>
    public List<Guid>? SetEnabledIds { get; set; }

    /// <summary>The enabled flag for <see cref="SetEnabledIds"/>.</summary>
    public bool SetEnabled { get; set; }

    /// <summary>The master switch after the change, as sent to <c>PUT /api/v1/admin/config/ip-whitelist</c>.</summary>
    public bool? Enforce { get; set; }

    /// <summary>The exempt paths after the change, as sent to <c>PUT /api/v1/admin/config/ip-whitelist</c>.</summary>
    public List<string>? ExemptPaths { get; set; }
}

/// <summary>How one admin or sign-in path treats the caller after a proposed change.</summary>
public class WhitelistLockoutSurfaceResponse
{
    /// <summary><c>admin</c> or <c>auth</c>.</summary>
    public string Surface { get; set; } = string.Empty;

    /// <summary>The path probed.</summary>
    public string Path { get; set; } = string.Empty;

    /// <summary>Whether the caller is refused there now.</summary>
    public bool DeniedBefore { get; set; }

    /// <summary>Whether the caller would be refused there after the change.</summary>
    public bool DeniedAfter { get; set; }

    /// <summary>The rule that decides after the change, or null.</summary>
    public string? RuleName { get; set; }
}

/// <summary>The answer of the lock-out check, and the <c>lockout</c> member of its 409 refusal.</summary>
public class WhitelistLockoutResponse
{
    /// <summary>True when the change would refuse the caller where they are let in now.</summary>
    public bool LocksOut { get; set; }

    /// <summary>The caller's address as the enforcement middleware sees it.</summary>
    public string? Address { get; set; }

    /// <summary>Whether the master switch is on after the change.</summary>
    public bool EnforcingAfter { get; set; }

    /// <summary>Each path probed.</summary>
    public List<WhitelistLockoutSurfaceResponse> Surfaces { get; set; } = new();
}

/// <summary>How the live rules treat the caller on one admin or sign-in path.</summary>
public class WhitelistSurfaceResponse
{
    /// <summary><c>admin</c> or <c>auth</c>.</summary>
    public string Surface { get; set; } = string.Empty;

    /// <summary>The path probed.</summary>
    public string Path { get; set; } = string.Empty;

    /// <summary>The matcher's verdict: Allow, Deny or NotCovered.</summary>
    public string Decision { get; set; } = string.Empty;

    /// <summary>Whether an exempt path covers the path.</summary>
    public bool Exempt { get; set; }

    /// <summary>Whether the caller is refused there now: enforcing, not exempt, and denied.</summary>
    public bool Denied { get; set; }

    /// <summary>The deciding rule, when it is inside the caller's scope.</summary>
    public string? RuleName { get; set; }
}

/// <summary>Response of <c>GET /api/v1/admin/whitelists/caller</c>.</summary>
public class WhitelistCallerResponse
{
    /// <summary>The caller's address as the enforcement middleware sees it, or null when the connection has none.</summary>
    public string? Address { get; set; }

    /// <summary>Whether the master switch is on.</summary>
    public bool Enforcing { get; set; }

    /// <summary>Whether the rules have been loaded; while not, an internal-only fallback applies.</summary>
    public bool SnapshotLoaded { get; set; }

    /// <summary>The admin and sign-in paths, each with how the caller is treated.</summary>
    public List<WhitelistSurfaceResponse> Surfaces { get; set; } = new();
}

/// <summary>One step of the lookup the matcher walked.</summary>
public class WhitelistStepResponse
{
    /// <summary>The scope probed.</summary>
    public WhitelistScope Scope { get; set; }

    /// <summary>The CA probed, for a CA or per-CA protocol step.</summary>
    public Guid? CertificateAuthorityId { get; set; }

    /// <summary>The protocol probed, for a protocol step.</summary>
    public string? Protocol { get; set; }

    /// <summary>Whether an enabled rule was found at this step; the first one found decides.</summary>
    public bool Matched { get; set; }

    /// <summary>The rule found, when it is inside the caller's scope.</summary>
    public Guid? RuleId { get; set; }

    /// <summary>That rule's name, when it is inside the caller's scope.</summary>
    public string? RuleName { get; set; }
}

/// <summary>Response of <c>GET /api/v1/admin/whitelists/evaluate</c>.</summary>
public class WhitelistEvaluationResponse
{
    /// <summary>The address tested, normalized.</summary>
    public string Address { get; set; } = string.Empty;

    /// <summary>The path tested.</summary>
    public string Path { get; set; } = string.Empty;

    /// <summary>Whether the master switch is on. While off every address is let in.</summary>
    public bool Enforcing { get; set; }

    /// <summary>Whether an exempt path covers the path, which lets every address in.</summary>
    public bool Exempt { get; set; }

    /// <summary>Whether the rules have been loaded; while not, an internal-only fallback applies.</summary>
    public bool SnapshotLoaded { get; set; }

    /// <summary>The rules' verdict: Allow, Deny, or NotCovered when no enabled rule matched.</summary>
    public string Decision { get; set; } = string.Empty;

    /// <summary>Whether a request from the address to the path would be let in now.</summary>
    public bool Allowed { get; set; }

    /// <summary>The scope the path falls in.</summary>
    public WhitelistScope? PathScope { get; set; }

    /// <summary>The CA the path names, when its label is known.</summary>
    public Guid? PathCertificateAuthorityId { get; set; }

    /// <summary>The protocol the path names, if any.</summary>
    public string? PathProtocol { get; set; }

    /// <summary>The step whose rule decided, or null when no enabled rule matched.</summary>
    public WhitelistStepResponse? Rule { get; set; }

    /// <summary>True when the deciding rule is outside the caller's scope and is not named.</summary>
    public bool RuleHidden { get; set; }

    /// <summary>Every step probed, most specific first; the walk stops at the deciding one.</summary>
    public List<WhitelistStepResponse> Steps { get; set; } = new();
}

/// <summary>The outcome of deleting several IP access list rules.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Deleted">Rules deleted.</param>
/// <param name="Skipped">Built-in rules, which are never deleted, and rules the service refused to delete.</param>
/// <param name="NotFound">Ids that named no rule.</param>
public sealed record WhitelistBulkDeleteResult(int Deleted, int Skipped, int NotFound);

/// <summary>The outcome of enabling or disabling several IP access list rules.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Updated">Rules changed.</param>
/// <param name="Unchanged">Rules already in the requested state.</param>
/// <param name="NotFound">Ids that named no rule.</param>
public sealed record WhitelistBulkSetEnabledResult(int Updated, int Unchanged, int NotFound);
