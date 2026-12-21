using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services.BulkReissue;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.BulkReissue;
using ModularCA.Shared.Modes;
using Serilog;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// The bulk reissue of a CA's certificates (roadmap Q1.5): a plan, which is a dry run kept row
/// by row, and the run of that plan in the background. Every endpoint is the CA
/// administrator's: <c>ca.manage</c> on the CA in the route, whose certificates are reissued.
/// A plan that names another CA as its target also needs <c>ca.manage</c> on that one, and
/// whoever asks for a plan or starts a run needs <c>profile.use</c> on the profiles it issues
/// under. Starting a run needs step-up MFA bound to the plan.
/// </summary>
[ApiController]
[Route("api/v1/admin/authorities/{caId:guid}/reissue-plans")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminBulkReissueController(
    BulkReissueService bulk,
    BulkReissueSignal signal,
    ModularCADbContext db,
    ICurrentUserService currentUser,
    ICaGroupAuthorizationService auth,
    IDistributedCache cache) : ControllerBase
{
    /// <summary>
    /// The bulk reissues of this CA, newest first: each plan with its options, its state, its
    /// counts and, once run, the run's progress. Without the totals by reason and profile.
    /// </summary>
    /// <param name="caId">The CA whose certificates are reissued.</param>
    /// <param name="take">How many to return, at most 200.</param>
    [HttpGet("")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(BulkReissueListAnswer), 200)]
    public async Task<IActionResult> List(Guid caId, [FromQuery] int take = 50)
        => Ok(new { items = await bulk.ListAsync(caId, take, HttpContext.RequestAborted) });

    /// <summary>
    /// Asks for a bulk reissue plan: which of this CA's live certificates would be reissued, under
    /// which CA, and which would not and why.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Nothing is issued: the plan is a dry run, computed in the background and kept certificate
    /// by certificate. The answer is 202 with the plan in state <c>Planning</c>; reading the plan
    /// says when it is <c>Planned</c>, and starting its run reissues what it lists.
    /// </para>
    /// <para>
    /// The body gives <c>targetCaId</c>, the CA that signs the replacements (left out: this CA,
    /// each certificate under its own signing profile; another CA must be of the same space, and
    /// the caller needs <c>ca.manage</c> on it too, 403 otherwise), <c>targetSigningProfileId</c>
    /// (needed only when that other CA has more than one signing profile), <c>filters</c>
    /// (<c>certProfileIds</c>, <c>expiresBefore</c>, <c>expiresAfter</c>, <c>keyFamily</c>:
    /// <c>classical</c>, <c>postQuantum</c> or <c>composite</c>, and <c>keyAlgorithm</c>),
    /// <c>revokeSuperseded</c> (revoke each replaced certificate as superseded once its
    /// replacement is issued), <c>notifyHolders</c> (a notification for each certificate
    /// reissued, and an e-mail to its holder), and <c>certificatesPerMinute</c>, the run's pace
    /// (1 to 6000, default 600). Certificates under a profile the caller does not hold
    /// <c>profile.use</c> on are refused in the plan.
    /// </para>
    /// <para>
    /// 400 for a pace out of range, an <c>expiresAfter</c> not earlier than
    /// <c>expiresBefore</c>, a target that cannot be used (<c>MCA-CFG-026</c>) or is in another
    /// space (<c>MCA-CFG-027</c>); 409 while another plan of this CA is being computed
    /// (<c>MCA-RES-012</c>). Needs <c>ca.manage</c> on this CA. Refused with 503 unless the
    /// instance is in full or restricted mode.
    /// </para>
    /// </remarks>
    /// <param name="caId">The CA whose certificates are reissued.</param>
    /// <param name="request">The target, the filters and the options.</param>
    [ModeGate(ModeOperation.Issue)]
    [HttpPost("")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(BulkReissueView), 202)]
    public async Task<IActionResult> CreatePlan(Guid caId, [FromBody] BulkReissuePlanRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var userId = currentUser.User.Id;

        if (request.TargetCaId is Guid targetCaId && targetCaId != caId && await DenyTargetAsync(userId, targetCaId) is { } denied)
            return denied;

        var (certProfiles, signingProfiles) = await bulk.ProfilesOfPlanAsync(caId, request, HttpContext.RequestAborted);
        var plan = await bulk.CreatePlanAsync(caId, request, Actor(),
            await DeniedAsync(userId, "CertProfile", certProfiles), await DeniedAsync(userId, "SigningProfile", signingProfiles),
            HttpContext.RequestAborted);
        signal.Raise();
        return Accepted(await bulk.ViewAsync(caId, plan.Id, HttpContext.RequestAborted));
    }

    /// <summary>
    /// One bulk reissue of this CA: the plan with its totals by reason and by certificate
    /// profile, and, once run, the run's progress (reissued, refused, skipped, failed,
    /// remaining) and, once ended, its report totals. 404 for a plan of another CA.
    /// </summary>
    /// <param name="caId">The CA whose certificates are reissued.</param>
    /// <param name="planId">The plan.</param>
    [HttpGet("{planId:guid}")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(BulkReissueView), 200)]
    public async Task<IActionResult> Get(Guid caId, Guid planId)
        => await bulk.ViewAsync(caId, planId, HttpContext.RequestAborted) is { } view ? Ok(view) : NotFound(new { error = "The bulk reissue plan was not found." });

    /// <summary>
    /// A page of a plan's certificates, in a fixed order: serial, subject, what the plan decided
    /// and why, what the run did and why, and the new serial. <c>after</c> is the
    /// <c>certificateId</c> of the last row of the page before. Narrowed by <c>plan</c>
    /// (<c>WouldReissue</c>, <c>Refused</c>, <c>LeftToClient</c>), <c>outcome</c>
    /// (<c>Reissued</c>, <c>Refused</c>, <c>Skipped</c>, <c>Failed</c>, <c>NotReached</c>),
    /// <c>reason</c> and <c>certProfileId</c>.
    /// </summary>
    /// <param name="caId">The CA whose certificates are reissued.</param>
    /// <param name="planId">The plan.</param>
    /// <param name="after">The last certificate of the page before.</param>
    /// <param name="take">The page size, at most 1000.</param>
    /// <param name="plan">Only rows the plan decided this for.</param>
    /// <param name="outcome">Only rows the run did this with.</param>
    /// <param name="reason">Only rows with this reason, in the plan or in the run.</param>
    /// <param name="certProfileId">Only rows of this certificate profile.</param>
    [HttpGet("{planId:guid}/certificates")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(BulkReissueRowPage), 200)]
    public async Task<IActionResult> Certificates(Guid caId, Guid planId, [FromQuery] Guid? after = null, [FromQuery] int take = 100,
        [FromQuery] string? plan = null, [FromQuery] string? outcome = null, [FromQuery] string? reason = null, [FromQuery] Guid? certProfileId = null)
    {
        if (!await OwnsAsync(caId, planId))
            return NotFound(new { error = "The bulk reissue plan was not found." });
        take = Math.Clamp(take, 1, 1000);
        var rows = await bulk.RowsAsync(planId, after, take, plan, outcome, reason, certProfileId, HttpContext.RequestAborted);
        return Ok(new
        {
            items = rows.Select(r => new BulkReissueRowView
            {
                CertificateId = r.CertificateId,
                SerialNumber = r.SerialNumber,
                SubjectDN = r.SubjectDN,
                CertProfileId = r.CertProfileId,
                Plan = r.Plan,
                PlanReason = r.PlanReason,
                Outcome = r.Outcome,
                Reason = r.Reason,
                Detail = r.Detail,
                NewSerialNumber = r.NewSerialNumber,
                ProcessedAt = r.ProcessedAt,
            }),
            next = rows.Count == take ? rows[^1].CertificateId : (Guid?)null,
        });
    }

    /// <summary>
    /// The report of a bulk reissue as a CSV file, every certificate of the plan: serial,
    /// subject, what the plan decided and why, what the run did and why, a detail, the new
    /// serial and when. Available for a plan as well as for a run, at any time.
    /// </summary>
    /// <param name="caId">The CA whose certificates are reissued.</param>
    /// <param name="planId">The plan.</param>
    [HttpGet("{planId:guid}/report.csv")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(string), 200, "text/csv; charset=utf-8")]
    public async Task<IActionResult> Report(Guid caId, Guid planId)
    {
        if (!await OwnsAsync(caId, planId))
            return NotFound(new { error = "The bulk reissue plan was not found." });
        Response.ContentType = "text/csv; charset=utf-8";
        Response.Headers.ContentDisposition = $"attachment; filename=\"bulk-reissue-{planId:N}.csv\"";
        await bulk.WriteCsvAsync(planId, Response.Body, HttpContext.RequestAborted);
        return new EmptyResult();
    }

    /// <summary>
    /// Starts the run of a complete plan: what the plan would reissue is what runs, in the
    /// background, at the plan's pace. Needs step-up MFA for <c>bulk-reissue</c> bound to the
    /// plan, <c>ca.manage</c> on the target CA as well, and <c>profile.use</c> on every profile
    /// the plan issues under. 409 for a plan that is not complete, was already run or canceled,
    /// would reissue nothing or is older than seven days (<c>MCA-RES-012</c>), and while another
    /// run of this CA is under way (<c>MCA-RES-011</c>). Refused in maintenance and DR mode.
    /// </summary>
    /// <param name="caId">The CA whose certificates are reissued.</param>
    /// <param name="planId">The plan to run.</param>
    /// <param name="mfaToken">The step-up token.</param>
    [ModeGate(ModeOperation.Issue)]
    [HttpPost("{planId:guid}/run")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(BulkReissueView), 202)]
    public async Task<IActionResult> Run(Guid caId, Guid planId, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var userId = currentUser.User.Id;

        var plan = await db.BulkReissueRuns.AsNoTracking().FirstOrDefaultAsync(r => r.Id == planId && r.SourceCaId == caId);
        if (plan == null)
            return NotFound(new { error = "The bulk reissue plan was not found." });
        if (plan.TargetCaId != caId && await DenyTargetAsync(userId, plan.TargetCaId) is { } denied)
            return denied;

        var (certProfiles, signingProfiles) = await bulk.ProfilesOfRunAsync(planId, HttpContext.RequestAborted);
        if ((await DeniedAsync(userId, "CertProfile", certProfiles)).Count > 0 || (await DeniedAsync(userId, "SigningProfile", signingProfiles)).Count > 0)
        {
            Log.Warning("Authorization denied for user {UserId} starting bulk reissue {PlanId}: no profile.use on a profile the plan issues under", userId, planId);
            return StatusCode(403, new { error = "You do not have profile.use on every profile this plan issues under. Ask for a plan of your own: it leaves out what you may not use." });
        }

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.BulkReissue, planId.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true, operation = StepUpOps.BulkReissue });

        await bulk.StartRunAsync(planId, Actor(), HttpContext.RequestAborted);
        signal.Raise();
        return Accepted(await bulk.ViewAsync(caId, planId, HttpContext.RequestAborted));
    }

    /// <summary>
    /// Cancels a bulk reissue. A plan being computed, or never run, is canceled at once. A run
    /// ends after the certificate it is on and writes its report; what it already reissued stays
    /// reissued, and nothing is undone. 409 once it has ended (<c>MCA-RES-012</c>).
    /// </summary>
    /// <param name="caId">The CA whose certificates are reissued.</param>
    /// <param name="planId">The plan or run.</param>
    [ModeGate(ModeOperation.Restriction)]
    [HttpPost("{planId:guid}/cancel")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(BulkReissueView), 200)]
    public async Task<IActionResult> Cancel(Guid caId, Guid planId)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        if (!await OwnsAsync(caId, planId))
            return NotFound(new { error = "The bulk reissue plan was not found." });

        await bulk.CancelAsync(planId, Actor(), HttpContext.RequestAborted);
        signal.Raise();
        return Ok(await bulk.ViewAsync(caId, planId, HttpContext.RequestAborted));
    }

    private BulkReissueActor Actor()
        => new(currentUser.User!.Id, currentUser.User.Username ?? string.Empty, HttpContext.Connection.RemoteIpAddress?.ToString());

    private Task<bool> OwnsAsync(Guid caId, Guid planId)
        => db.BulkReissueRuns.AsNoTracking().AnyAsync(r => r.Id == planId && r.SourceCaId == caId);

    /// <summary>
    /// The refusal for a target CA the caller does not administer, or null when they do. A
    /// target that does not exist is refused the same way, so the answer does not say which.
    /// </summary>
    private async Task<IActionResult?> DenyTargetAsync(Guid userId, Guid targetCaId)
    {
        if (await BodyTargetAuthorization.IsAllowedAsync(auth, new CaTargetResolver(db), userId, Capabilities.CaManage, CaTarget.Ca, targetCaId))
            return null;
        Log.Warning("Authorization denied for user {UserId} on {Method} {Path}: required capability {Capability} on target CA {TargetCaId}",
            userId, Request.Method, Request.Path.Value, Capabilities.CaManage, targetCaId);
        return StatusCode(403, new { error = $"You need {Capabilities.CaManage} on the target certificate authority as well." });
    }

    /// <summary>The profiles among <paramref name="profileIds"/> the caller does not hold <c>profile.use</c> on.</summary>
    private async Task<List<Guid>> DeniedAsync(Guid userId, string resourceType, IEnumerable<Guid> profileIds)
    {
        var denied = new List<Guid>();
        foreach (var id in profileIds)
            if (!await auth.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, resourceType, id))
                denied.Add(id);
        return denied;
    }
}

/// <summary>The bulk reissues of a CA, newest first.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Items">Each plan with its options, state, counts and, once run, the run's progress.</param>
public sealed record BulkReissueListAnswer(IReadOnlyList<BulkReissueView> Items);

/// <summary>A page of a bulk reissue plan's certificates.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Items">The rows of the page.</param>
/// <param name="Next">The <c>certificateId</c> to pass as <c>after</c> for the next page; null on the last page.</param>
public sealed record BulkReissueRowPage(IReadOnlyList<BulkReissueRowView> Items, Guid? Next);
