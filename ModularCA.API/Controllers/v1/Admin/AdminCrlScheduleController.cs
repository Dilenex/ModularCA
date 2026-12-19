using ModularCA.Shared.Authorization;
using ModularCA.Auth.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Crl;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin
{
    /// <summary>
    /// Admin endpoints for managing CRL generation schedules and configurations.
    /// Mutations require step-up MFA via <c>X-MFA-Token</c> and enforce the standard
    /// space fence: the schedule's owning CA must be inside the caller's
    /// <see cref="SpaceFence"/>. Audit events are emitted on both success and failure
    /// paths so cross-space probes are recorded.
    /// </summary>
    [ApiController]
    [Route("api/v1/admin/crl-schedules")]
    [Authorize]
    [NodeRole(ProcessRole.Control)]
    public class AdminCrlScheduleController(
        ICrlConfigurationService crlConfigService,
        IAuditService audit,
        ICurrentUserService currentUser,
        IDistributedCache cache,
        ModularCADbContext db,
        ICaGroupAuthorizationService authService) : ControllerBase
    {
        private readonly ICrlConfigurationService _crlConfigService = crlConfigService;
        private readonly IAuditService _audit = audit;
        private readonly ICurrentUserService _currentUser = currentUser;
        private readonly IDistributedCache _cache = cache;
        private readonly ModularCADbContext _db = db;
        private readonly ICaGroupAuthorizationService _authService = authService;

        /// <summary>
        /// Resolves a CRL schedule's owning CA + space from its <paramref name="taskId"/>
        /// and verifies the caller's <see cref="SpaceFence"/> for <paramref name="capability"/>
        /// admits that space. Returns the (CaId, SpaceId) tuple on success, or null when the
        /// schedule is missing, the CA is unresolvable or deleted, or the request is outside the fence.
        /// </summary>
        private async Task<(Guid CaId, Guid? SpaceId)?> ResolveAndFenceScheduleAsync(Guid taskId, string capability = Capabilities.CaManage)
        {
            var config = await _db.CrlConfigurations.AsNoTracking()
                .FirstOrDefaultAsync(c => c.TaskId == taskId);
            if (config == null)
                return null;
            return await ResolveAndFenceByCaCertificateAsync(config.CaCertificateId, capability);
        }

        /// <summary>
        /// Resolves the CA + space for a Create request, where the CA is supplied by
        /// <paramref name="caCertificateId"/> rather than an existing schedule row, under the
        /// same fence.
        /// </summary>
        private async Task<(Guid CaId, Guid? SpaceId)?> ResolveAndFenceByCaCertificateAsync(Guid caCertificateId, string capability = Capabilities.CaManage)
        {
            var ca = await _db.CertificateAuthorities
                .AsNoTracking()
                .FirstOrDefaultAsync(c => c.CertificateId == caCertificateId);
            if (ca == null || !SpaceFence.From(HttpContext, capability).Allows(ca.SpaceId))
                return null;
            return (ca.Id, ca.SpaceId);
        }

        /// <summary>
        /// Lists every CRL scheduled job whose owning CA is inside the caller's
        /// <see cref="SpaceFence"/> (a space they belong to, or the instance when they have
        /// instance scope; everything when instance-wide).
        /// </summary>
        [HttpGet]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetAll()
        {
            var jobs = (await _crlConfigService.GetAllAsync()).ToList();

            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (!fence.InstanceWide)
            {
                if (fence.IsEmpty)
                    return Ok(Array.Empty<CrlConfigurationDto>());

                var caCertIds = jobs.Select(j => j.CaCertificateId).Distinct().ToList();
                var allowedCaCertIds = await _db.CertificateAuthorities
                    .AsNoTracking()
                    .Where(fence.Predicate<Shared.Entities.CertificateAuthorityEntity>(ca => ca.SpaceId))
                    .Where(ca => ca.CertificateId != null && caCertIds.Contains(ca.CertificateId.Value))
                    .Select(ca => ca.CertificateId!.Value)
                    .ToListAsync();
                var allowedSet = new HashSet<Guid>(allowedCaCertIds);
                jobs = jobs.Where(j => allowedSet.Contains(j.CaCertificateId)).ToList();
            }

            return Ok(jobs);
        }

        /// <summary>
        /// The current full CRL of every X.509 CA the caller may see, one row per CA (and one per
        /// earlier key still publishing after a re-key): its number, entry count, thisUpdate and
        /// nextUpdate as stored, the full schedule that signs it and its last run, the current delta
        /// CRL's number and nextUpdate, and the distribution point address. Nothing is signed by
        /// this read. Fenced like <see cref="GetAll"/>. The last run's error text, a server
        /// message, is given only for the CAs the caller holds <c>ca.manage</c> on; on the others
        /// the result alone says the run failed.
        /// </summary>
        [HttpGet("current")]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetCurrent()
        {
            var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
            if (fence.IsEmpty && !fence.InstanceWide)
                return Ok(Array.Empty<CaCrlStatusDto>());
            var managed = await ManagedCaIdsAsync();
            if (fence.InstanceWide)
                return Ok(await _crlConfigService.GetCurrentAsync(null, managed.Contains));
            var visible = await _db.CertificateAuthorities
                .AsNoTracking()
                .Where(fence.Predicate<Shared.Entities.CertificateAuthorityEntity>(ca => ca.SpaceId))
                .Select(ca => ca.Id)
                .ToListAsync();
            return Ok(await _crlConfigService.GetCurrentAsync(visible, managed.Contains));
        }

        /// <summary>The CAs the caller holds <c>ca.manage</c> on, from every grant source; empty for no signed-in user.</summary>
        private async Task<HashSet<Guid>> ManagedCaIdsAsync()
        {
            await _currentUser.EnsureLoadedAsync();
            return _currentUser.User?.Id is Guid userId
                ? (await _authService.GetAccessibleCaIdsAsync(userId, Capabilities.CaManage)).ToHashSet()
                : [];
        }

        /// <summary>
        /// Creates a new CRL scheduled job. Requires <c>CaAdmin</c> (<c>ca.manage</c>) + step-up MFA
        /// (<see cref="StepUpOps.CreateCrlSchedule"/>) and verifies the caller can
        /// access the target CA's space. A second full schedule for the CA certificate, or a
        /// second delta one, is refused with 409 (<see cref="ErrorCodes.CrlScheduleDuplicate"/>).
        /// Audit fires on success and on the refusal paths.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost]
        [Authorize]
        [RequireCaCapability(Capabilities.CaManage, CaTarget.CaCertificate, "request.CaCertificateId")]
        [RequireStepUp(StepUpOps.CreateCrlSchedule)]
        public async Task<IActionResult> Create([FromBody] CreateCrlConfigurationRequest request)
        {
            await _currentUser.EnsureLoadedAsync();

            // UpdateInterval is a cron expression, and CrlConfigurationService parses it with
            // NCrontab before any validation runs. A typo therefore surfaced as an unhandled
            // CrontabException — a 500 with no indication of which field was wrong.
            if (!IsValidCronExpression(request.UpdateInterval))
                return BadRequest(new { error = "UpdateInterval must be a valid cron expression, e.g. '0 */6 * * *'." });

            var fence = await ResolveAndFenceByCaCertificateAsync(request.CaCertificateId);
            if (fence == null)
            {
                await _audit.LogAsync(AuditActionType.CrlScheduleCreated, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CrlSchedule", null,
                    new { request.Name, request.CaCertificateId, request.IsDelta, Reason = "ca-not-found-or-cross-space" },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: "Certificate authority not found or outside accessible spaces.");
                return NotFound(new { error = "Certificate authority not found." });
            }

            CrlConfigurationDto job;
            try
            {
                job = await _crlConfigService.CreateAsync(request);
            }
            catch (ResourceConflictException ex)
            {
                await _audit.LogAsync(AuditActionType.CrlScheduleCreated, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CrlSchedule", null,
                    new { request.Name, request.CaCertificateId, request.IsDelta, Reason = "duplicate-schedule" },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: ex.Message,
                    certificateAuthorityId: fence.Value.CaId,
                    spaceId: fence.Value.SpaceId);
                return Conflict(new { error = ex.Message, code = ex.Code });
            }

            await _audit.LogAsync(AuditActionType.CrlScheduleCreated, _currentUser.User?.Id, _currentUser.User?.Username,
                "CrlSchedule", job.Id.ToString(),
                new { job.Id, request.Name, request.CaCertificateId, request.IsDelta },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: fence.Value.CaId,
                spaceId: fence.Value.SpaceId);

            return CreatedAtAction(nameof(GetById), new { id = job.Id }, job);
        }

        /// <summary>
        /// Returns a CRL scheduled job by ID. Enforces the space fence so cross-space
        /// callers receive a 404 even if the row exists.
        /// </summary>
        [HttpGet("{id:guid}")]
        [Authorize(Policy = "CaAuditor")]
        public async Task<IActionResult> GetById(Guid id)
        {
            if (await ResolveAndFenceScheduleAsync(id, Capabilities.CertView) == null)
                return NotFound();

            var job = await _crlConfigService.GetByIdAsync(id);
            if (job == null)
                return NotFound();
            return Ok(job);
        }

        /// <summary>
        /// Updates a CRL scheduled job. Requires <c>CaAdmin</c> (<c>ca.manage</c>) + step-up MFA
        /// (<see cref="StepUpOps.UpdateCrlSchedule"/>) and enforces the space fence.
        /// Captures before/after snapshots in the audit payload so changes to schedule
        /// cadence/overlap/delta config are reviewable. Failure paths (cross-space or
        /// missing schedule) emit a failure audit row. Turning a schedule from full to delta or
        /// back is refused with 409 when the CA certificate already has one of the other kind.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPut("{id:guid}")]
        [Authorize(Policy = "CaAdmin")]
        [RequireStepUp(StepUpOps.UpdateCrlSchedule, "id")]
        public async Task<IActionResult> Update(Guid id, [FromBody] UpdateCrlConfigurationRequest request)
        {
            await _currentUser.EnsureLoadedAsync();

            if (!IsValidCronExpression(request.UpdateInterval))
                return BadRequest(new { error = "UpdateInterval must be a valid cron expression, e.g. '0 */6 * * *'." });

            var fence = await ResolveAndFenceScheduleAsync(id);
            if (fence == null)
            {
                await _audit.LogAsync(AuditActionType.CrlScheduleUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CrlSchedule", id.ToString(),
                    new { ScheduleId = id, Reason = "schedule-not-found-or-cross-space" },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: "CRL schedule not found or outside accessible spaces.");
                return NotFound(new { error = "CRL schedule not found." });
            }

            // Capture before-snapshot for the audit trail; the service layer mutates and saves
            // the entity in-place so we read it via a no-tracking query first.
            var before = await _db.CrlConfigurations.AsNoTracking()
                .Where(c => c.TaskId == id)
                .Select(c => new { c.Description, c.UpdateInterval, c.OverlapPeriod, c.IsDelta, c.DeltaInterval })
                .FirstOrDefaultAsync();

            request.TaskId = id;
            await _crlConfigService.UpdateAsync(request);

            var after = new { request.Description, request.UpdateInterval, request.OverlapPeriod, request.IsDelta, request.DeltaInterval };

            await _audit.LogAsync(AuditActionType.CrlScheduleUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
                "CrlSchedule", id.ToString(),
                new { ScheduleId = id, Before = before, After = after },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: fence.Value.CaId,
                spaceId: fence.Value.SpaceId);

            return NoContent();
        }

        /// <summary>
        /// Toggles the enabled flag on a CRL scheduled job. Requires <c>CaAdmin</c> (<c>ca.manage</c>) +
        /// step-up MFA (<see cref="StepUpOps.ToggleCrlSchedule"/>) and enforces the
        /// space fence. Toggling is treated as a sensitive operation because disabling
        /// CRL generation silently degrades revocation freshness for an entire CA.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPut("{id:guid}/status")]
        [Authorize(Policy = "CaAdmin")]
        [RequireStepUp(StepUpOps.ToggleCrlSchedule, "id")]
        public async Task<IActionResult> SetStatus(Guid id, [FromBody] CrlScheduleStatusRequest request)
        {
            await _currentUser.EnsureLoadedAsync();

            var fence = await ResolveAndFenceScheduleAsync(id);
            if (fence == null)
            {
                await _audit.LogAsync(AuditActionType.CrlScheduleStatusChanged, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CrlSchedule", id.ToString(),
                    new { ScheduleId = id, request.Enabled, Reason = "schedule-not-found-or-cross-space" },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: "CRL schedule not found or outside accessible spaces.");
                return NotFound(new { error = "CRL schedule not found." });
            }

            await _crlConfigService.SetEnabledAsync(id, request.Enabled);

            await _audit.LogAsync(AuditActionType.CrlScheduleStatusChanged, _currentUser.User?.Id, _currentUser.User?.Username,
                "CrlSchedule", id.ToString(),
                new { ScheduleId = id, Enabled = request.Enabled },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: fence.Value.CaId,
                spaceId: fence.Value.SpaceId);

            return NoContent();
        }

        /// <summary>
        /// Deletes a CRL scheduled job under which no CRL was ever published, such as a duplicate
        /// made by mistake. Requires <c>CaAdmin</c> (<c>ca.manage</c>) + step-up MFA
        /// (<see cref="StepUpOps.DeleteCrlSchedule"/>) and enforces the space fence. A schedule
        /// with CRLs is refused with 409 (<see cref="ErrorCodes.CrlScheduleHasCrls"/>); disable
        /// it instead. Captures the deleted resource's identifying fields in the audit payload so
        /// deletes are reviewable after the row is gone. Failure paths emit a failure audit row.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpDelete("{id:guid}")]
        [Authorize(Policy = "CaAdmin")]
        [RequireStepUp(StepUpOps.DeleteCrlSchedule, "id")]
        public async Task<IActionResult> Delete(Guid id)
        {
            await _currentUser.EnsureLoadedAsync();

            var fence = await ResolveAndFenceScheduleAsync(id);
            if (fence == null)
            {
                await _audit.LogAsync(AuditActionType.CrlScheduleDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CrlSchedule", id.ToString(),
                    new { ScheduleId = id, Reason = "schedule-not-found-or-cross-space" },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: "CRL schedule not found or outside accessible spaces.");
                return NotFound(new { error = "CRL schedule not found." });
            }

            var deletedSnapshot = await _db.CrlConfigurations.AsNoTracking()
                .Where(c => c.TaskId == id)
                .Select(c => new { c.TaskId, c.Name, c.CaCertificateId, c.UpdateInterval, c.IsDelta, c.Enabled })
                .FirstOrDefaultAsync();

            try
            {
                await _crlConfigService.DeleteAsync(id);
            }
            catch (ResourceConflictException ex)
            {
                await _audit.LogAsync(AuditActionType.CrlScheduleDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
                    "CrlSchedule", id.ToString(),
                    new { ScheduleId = id, Reason = "schedule-has-crls", Schedule = deletedSnapshot },
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: ex.Message,
                    certificateAuthorityId: fence.Value.CaId,
                    spaceId: fence.Value.SpaceId);
                return Conflict(new { error = ex.Message, code = ex.Code });
            }

            await _audit.LogAsync(AuditActionType.CrlScheduleDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
                "CrlSchedule", id.ToString(),
                new { ScheduleId = id, Deleted = deletedSnapshot },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                certificateAuthorityId: fence.Value.CaId,
                spaceId: fence.Value.SpaceId);

            return NoContent();
        }

        /// <summary>
        /// True when <paramref name="expression"/> is a cron expression NCrontab can parse.
        /// Used to reject a bad schedule at the API boundary rather than letting it throw out
        /// of the service layer as an unhandled 500.
        /// </summary>
        private static bool IsValidCronExpression(string? expression) =>
            !string.IsNullOrWhiteSpace(expression)
            && NCrontab.CrontabSchedule.TryParse(expression) != null;

        /// <summary>
        /// Applies a batch of enable/disable/delete actions across several CRL schedules behind a
        /// SINGLE step-up token (<see cref="StepUpOps.BulkCrlSchedule"/>, batch-scoped / no target),
        /// so a multi-row selection on the Distribution page prompts for MFA exactly once instead of
        /// once per row. Each action is fenced independently (missing / cross-space rows are skipped,
        /// not failed) and the batch never aborts on a single error; a per-id summary is returned.
        /// A delete of a schedule with published CRLs is refused for that row (status
        /// <c>refused</c>, with the reason and code), as the single delete is. Any other failed row
        /// carries a generic message and the correlation id under which its exception is logged,
        /// not the exception's message. Requires <c>CaAdmin</c> (<c>ca.manage</c>).
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("bulk")]
        [Authorize]
        [RequireCaCapability(Capabilities.CaManage, CaTarget.CrlConfigurations, "request.Actions")]
        public async Task<IActionResult> BulkUpdate([FromBody] BulkCrlScheduleRequest request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();

            if (request?.Actions == null || request.Actions.Count == 0)
                return BadRequest(new { error = "At least one action is required." });

            // ONE BulkCrlSchedule token (no target) authorizes the whole batch — a selection can
            // span CAs, so the token cannot be bound to a single schedule/CA id.
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.BulkCrlSchedule))
                return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

            var results = new List<object>();
            int ok = 0, skipped = 0, failed = 0;

            foreach (var action in request.Actions)
            {
                var id = action.Id;
                var verb = (action.Action ?? string.Empty).Trim().ToLowerInvariant();

                if (verb != "enable" && verb != "disable" && verb != "delete")
                {
                    results.Add(new { id, status = "invalid_action" });
                    skipped++;
                    continue;
                }

                var fence = await ResolveAndFenceScheduleAsync(id);
                if (fence == null)
                {
                    results.Add(new { id, status = "denied" });
                    skipped++;
                    continue;
                }

                try
                {
                    if (verb == "delete")
                    {
                        var deletedSnapshot = await _db.CrlConfigurations.AsNoTracking()
                            .Where(c => c.TaskId == id)
                            .Select(c => new { c.TaskId, c.Name, c.CaCertificateId, c.UpdateInterval, c.IsDelta, c.Enabled })
                            .FirstOrDefaultAsync();

                        await _crlConfigService.DeleteAsync(id);

                        await _audit.LogAsync(AuditActionType.CrlScheduleDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
                            "CrlSchedule", id.ToString(),
                            new { ScheduleId = id, Bulk = true, Deleted = deletedSnapshot },
                            HttpContext.Connection.RemoteIpAddress?.ToString(),
                            certificateAuthorityId: fence.Value.CaId,
                            spaceId: fence.Value.SpaceId);
                    }
                    else
                    {
                        var enabled = verb == "enable";
                        await _crlConfigService.SetEnabledAsync(id, enabled);

                        await _audit.LogAsync(AuditActionType.CrlScheduleStatusChanged, _currentUser.User?.Id, _currentUser.User?.Username,
                            "CrlSchedule", id.ToString(),
                            new { ScheduleId = id, Enabled = enabled, Bulk = true },
                            HttpContext.Connection.RemoteIpAddress?.ToString(),
                            certificateAuthorityId: fence.Value.CaId,
                            spaceId: fence.Value.SpaceId);
                    }

                    results.Add(new { id, status = "ok" });
                    ok++;
                }
                catch (ResourceConflictException ex)
                {
                    await _audit.LogAsync(AuditActionType.CrlScheduleDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
                        "CrlSchedule", id.ToString(),
                        new { ScheduleId = id, Bulk = true, Reason = "schedule-has-crls" },
                        HttpContext.Connection.RemoteIpAddress?.ToString(),
                        success: false,
                        errorMessage: ex.Message,
                        certificateAuthorityId: fence.Value.CaId,
                        spaceId: fence.Value.SpaceId);
                    results.Add(new { id, status = "refused", error = ex.Message, code = ex.Code });
                    failed++;
                }
                catch (Exception ex)
                {
                    var correlationId = ModularCA.API.Middleware.CorrelationIdMiddleware.Of(HttpContext);
                    Serilog.Log.Error(ex, "Bulk {Verb} of CRL schedule {ScheduleId} failed (correlationId={CorrelationId})", verb, id, correlationId);
                    results.Add(new { id, status = "failed", error = $"The change failed. The server log has the cause under correlation id {correlationId}.", correlationId });
                    failed++;
                }
            }

            return Ok(new { ok, skipped, failed, results });
        }
    }

    /// <summary>Request body for the CRL schedule enable/disable toggle endpoint.</summary>
    public class CrlScheduleStatusRequest
    {
        /// <summary>Target enabled flag for the schedule.</summary>
        public bool Enabled { get; set; }
    }

    /// <summary>Request body for the bulk CRL schedule action endpoint.</summary>
    public class BulkCrlScheduleRequest
    {
        /// <summary>The set of per-schedule actions to apply in this batch.</summary>
        public List<BulkCrlScheduleAction> Actions { get; set; } = new();
    }

    /// <summary>A single schedule action within a bulk CRL request.</summary>
    public class BulkCrlScheduleAction
    {
        /// <summary>The schedule's task id.</summary>
        public Guid Id { get; set; }

        /// <summary>One of <c>enable</c>, <c>disable</c>, or <c>delete</c> (case-insensitive).</summary>
        public string Action { get; set; } = string.Empty;
    }
}
