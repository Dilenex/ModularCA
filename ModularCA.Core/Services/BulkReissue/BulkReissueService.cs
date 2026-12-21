using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.BulkReissue;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.BulkReissue;

/// <summary>Who asked for a plan, a run or a cancel, as the audit names them.</summary>
/// <param name="UserId">The account.</param>
/// <param name="Username">Its name.</param>
/// <param name="SourceIp">The address the request came from.</param>
public sealed record BulkReissueActor(Guid? UserId, string Username, string? SourceIp = null);

/// <summary>What a plan was asked with beyond its row's own columns; stored as <see cref="BulkReissueRunEntity.ParametersJson"/>.</summary>
public sealed class BulkReissueParameters
{
    /// <summary>The selection filters as they were posted.</summary>
    public BulkReissueFilters Filters { get; set; } = new();

    /// <summary>Certificate profiles the administrator who asked does not hold <c>profile.use</c> on.</summary>
    public List<Guid> DeniedCertProfileIds { get; set; } = [];

    /// <summary>Signing profiles the administrator who asked does not hold <c>profile.use</c> on.</summary>
    public List<Guid> DeniedSigningProfileIds { get; set; } = [];
}

/// <summary>What one step of the worker did for a bulk reissue.</summary>
public enum BulkReissueStep
{
    /// <summary>Nothing is left to do for it: it is planned, ended, or not there.</summary>
    Done,

    /// <summary>A batch was done and more remain.</summary>
    More,

    /// <summary>It cannot go on for now (the signer is locked, or the instance's mode holds issuance back); it is tried again later.</summary>
    Waiting,
}

/// <summary>
/// The bulk reissue of a CA's certificates (roadmap Q1.5): a plan, which is a dry run stored
/// row by row, and the run of exactly that plan. Both go through
/// <see cref="ICertificateReissueService"/>, the issuance service's own reissue, so a
/// certificate is refused in a plan by the checks that would refuse it in a run, and a run
/// signs, stores, links and journals as a single reissue does. Rules that belong to the bulk
/// reissue alone (what is left to a client, what needs approval, what is out of scope) are
/// applied before issuance is asked, the same way in both.
/// <para>
/// The work is done in steps (<see cref="StepAsync"/>) a background worker calls, each over a
/// bounded batch and each leaving the rows consistent, so a restart continues where the last
/// step ended and a plan or a run of any size never holds more than a batch in memory.
/// </para>
/// </summary>
public sealed class BulkReissueService
{
    /// <summary>Certificates examined in one step of a plan.</summary>
    public const int PlanBatchSize = 200;

    /// <summary>Certificates reissued in one step of a run.</summary>
    public const int RunBatchSize = 25;

    /// <summary>How long after it was computed a plan can still be run. An older one is planned again.</summary>
    public static readonly TimeSpan PlanMaxAge = TimeSpan.FromDays(7);

    /// <summary>How often, at most, a run that revokes superseded certificates regenerates the CRL while it runs.</summary>
    public static readonly TimeSpan CrlInterval = TimeSpan.FromMinutes(5);

    /// <summary>The first integer of the advisory lock a worker holds while it steps a bulk reissue: the ASCII bytes of "MCAB".</summary>
    public const int LockClass = 0x4D434142;

    /// <summary>The audit name of the run when no account is recorded for it.</summary>
    public const string SystemActor = "system/bulk-reissue";

    private readonly ModularCADbContext _db;
    private readonly ICertificateReissueService _reissue;
    private readonly ICertificateRevocationService _revocation;
    private readonly IQuotaService _quota;
    private readonly IProfileResolutionService _profiles;
    private readonly ISigningService _signer;
    private readonly IAuditService _audit;
    private readonly INotificationService _notifications;
    private readonly ILogger<BulkReissueService> _logger;
    private readonly AuditDbContext? _auditDb;
    private readonly IInstanceModeGate? _modeGate;
    private readonly TimeProvider _clock;

    /// <summary>Waits between two certificates of a run; a test replaces it to run without waiting.</summary>
    internal Func<TimeSpan, CancellationToken, Task> Delay { get; set; } = Task.Delay;

    /// <summary>Creates the service over one database context: the caller gives each step a context of its own.</summary>
    /// <param name="db">The application database.</param>
    /// <param name="reissue">The issuance service's reissue.</param>
    /// <param name="revocation">Regenerates the CRL after superseded certificates were revoked.</param>
    /// <param name="quota">Reads the target CA's certificate quota for a plan.</param>
    /// <param name="profiles">Resolves request profiles for the approval rule.</param>
    /// <param name="signer">Asked whether it is unlocked before a run step issues.</param>
    /// <param name="audit">The audit log.</param>
    /// <param name="notifications">Sends a holder's notification and the run's summary.</param>
    /// <param name="logger">The log.</param>
    /// <param name="auditDb">The audit database, where a protocol's enrollment of a certificate is on record; null when it is not available.</param>
    /// <param name="modeGate">The instance's mode; a run does not issue while the mode holds issuance back.</param>
    /// <param name="clock">The clock.</param>
    public BulkReissueService(
        ModularCADbContext db,
        ICertificateReissueService reissue,
        ICertificateRevocationService revocation,
        IQuotaService quota,
        IProfileResolutionService profiles,
        ISigningService signer,
        IAuditService audit,
        INotificationService notifications,
        ILogger<BulkReissueService> logger,
        AuditDbContext? auditDb = null,
        IInstanceModeGate? modeGate = null,
        TimeProvider? clock = null)
    {
        _db = db;
        _reissue = reissue;
        _revocation = revocation;
        _quota = quota;
        _profiles = profiles;
        _signer = signer;
        _audit = audit;
        _notifications = notifications;
        _logger = logger;
        _auditDb = auditDb;
        _modeGate = modeGate;
        _clock = clock ?? TimeProvider.System;
    }

    private DateTime Now => _clock.GetUtcNow().UtcDateTime;

    /// <summary>The second integer of the worker's advisory lock for a source CA.</summary>
    public static int LockKey(Guid sourceCaId)
    {
        var bytes = sourceCaId.ToByteArray();
        return BitConverter.ToInt32(bytes, 0) ^ BitConverter.ToInt32(bytes, 4) ^ BitConverter.ToInt32(bytes, 8) ^ BitConverter.ToInt32(bytes, 12);
    }

    // ---- Asking for a plan, a run, a cancel -------------------------------------------------

    /// <summary>
    /// The certificate profiles and signing profiles a plan with <paramref name="request"/> would
    /// issue under: those of the source CA's live certificates the filters select, and the target
    /// signing profile when the target is another CA. The caller checks <c>profile.use</c> on
    /// each before it asks for the plan. Refuses a source or a target that cannot be used, as
    /// <see cref="CreatePlanAsync"/> does.
    /// </summary>
    /// <param name="sourceCaId">The CA whose certificates would be reissued.</param>
    /// <param name="request">The plan request.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<(List<Guid> CertProfileIds, List<Guid> SigningProfileIds)> ProfilesOfPlanAsync(
        Guid sourceCaId, BulkReissuePlanRequest request, CancellationToken cancellationToken = default)
    {
        var resolved = await ResolveAsync(sourceCaId, request, cancellationToken);
        var live = Selection(await IssuerChainResolver.CaCertificateIdsAsync(_db, sourceCaId, cancellationToken), resolved.Filters, Now);
        var certProfiles = await live.Where(c => c.CertProfileId != null).Select(c => c.CertProfileId!.Value).Distinct().ToListAsync(cancellationToken);
        var signingProfiles = resolved.TargetSigningProfileId is Guid target
            ? [target]
            : await live.Where(c => c.SigningProfileId != null).Select(c => c.SigningProfileId!.Value).Distinct().ToListAsync(cancellationToken);
        return (certProfiles, signingProfiles);
    }

    /// <summary>
    /// Stores a plan to be computed: the source CA, the target (the same CA unless another of the
    /// same space is named), the filters and the options. Nothing is examined here; the worker
    /// computes the plan in the background (<see cref="StepAsync"/>) and the row says when it is
    /// complete. Refused with <see cref="ErrorCodes.ReissueTargetUnusable"/> for a source or
    /// target that is not an X.509 CA of this instance, is the system signing CA, or names a
    /// signing profile that is not the target's (or none, where the target has several); with
    /// <see cref="ErrorCodes.ReissueTargetOutsideSpace"/> for a target in another space; and with
    /// <see cref="ErrorCodes.BulkReissuePlanState"/> while another plan of the same CA is still
    /// being computed.
    /// </summary>
    /// <param name="sourceCaId">The CA whose certificates are reissued.</param>
    /// <param name="request">The target, the filters and the options.</param>
    /// <param name="actor">Who asks.</param>
    /// <param name="deniedCertProfileIds">Certificate profiles the actor may not use; their certificates are refused in the plan.</param>
    /// <param name="deniedSigningProfileIds">Signing profiles the actor may not use.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<BulkReissueRunEntity> CreatePlanAsync(
        Guid sourceCaId, BulkReissuePlanRequest request, BulkReissueActor actor,
        IEnumerable<Guid>? deniedCertProfileIds = null, IEnumerable<Guid>? deniedSigningProfileIds = null,
        CancellationToken cancellationToken = default)
    {
        var resolved = await ResolveAsync(sourceCaId, request, cancellationToken);

        if (await _db.BulkReissueRuns.AnyAsync(r => r.SourceCaId == sourceCaId && r.State == BulkReissueStates.Planning, cancellationToken))
            throw new ResourceConflictException(
                "A plan for this CA is still being computed. Wait for it, or cancel it, before asking for another.", ErrorCodes.BulkReissuePlanState);

        var run = new BulkReissueRunEntity
        {
            SourceCaId = sourceCaId,
            TargetCaId = resolved.Target.Id,
            TargetSigningProfileId = resolved.TargetSigningProfileId,
            SpaceId = resolved.Source.SpaceId,
            ParametersJson = JsonSerializer.Serialize(new BulkReissueParameters
            {
                Filters = resolved.Filters,
                DeniedCertProfileIds = deniedCertProfileIds?.Distinct().ToList() ?? [],
                DeniedSigningProfileIds = deniedSigningProfileIds?.Distinct().ToList() ?? [],
            }, SafeJsonOptions.Stored),
            RevokeSuperseded = request.RevokeSuperseded,
            NotifyHolders = request.NotifyHolders,
            CertificatesPerMinute = request.CertificatesPerMinute ?? BulkReissuePlanRequest.DefaultCertificatesPerMinute,
            State = BulkReissueStates.Planning,
            CreatedAt = Now,
            CreatedByUserId = actor.UserId,
            CreatedBy = actor.Username,
        };
        _db.BulkReissueRuns.Add(run);
        await _db.SaveChangesAsync(cancellationToken);

        await _audit.LogAsync(AuditActionType.BulkReissuePlanned, actor.UserId, actor.Username, "BulkReissue", run.Id.ToString(),
            new
            {
                PlanId = run.Id,
                SourceCa = resolved.Source.Name,
                run.SourceCaId,
                TargetCa = resolved.Target.Name,
                run.TargetCaId,
                run.TargetSigningProfileId,
                resolved.Filters,
                run.RevokeSuperseded,
                run.NotifyHolders,
                run.CertificatesPerMinute,
            },
            actor.SourceIp, certificateAuthorityId: sourceCaId, spaceId: run.SpaceId);
        return run;
    }

    /// <summary>
    /// The certificate profiles and signing profiles the certificates a plan would reissue are
    /// issued under, from the plan's stored totals: what whoever starts the run must hold
    /// <c>profile.use</c> on.
    /// </summary>
    /// <param name="runId">The plan.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<(List<Guid> CertProfileIds, List<Guid> SigningProfileIds)> ProfilesOfRunAsync(Guid runId, CancellationToken cancellationToken = default)
    {
        var json = await _db.BulkReissueRuns.AsNoTracking().Where(r => r.Id == runId).Select(r => r.PlanTotalsJson).FirstOrDefaultAsync(cancellationToken);
        var totals = ReadTotals(json);
        return (totals.ByProfile.Where(p => p.WouldReissue > 0 && p.CertProfileId != null).Select(p => p.CertProfileId!.Value).ToList(),
            totals.SigningProfileIds);
    }

    /// <summary>
    /// Starts the run of a complete plan: what the plan would reissue is what runs. Refused with
    /// <see cref="ErrorCodes.BulkReissuePlanState"/> for a plan that is not complete, was already
    /// run or canceled, would reissue nothing, or was computed more than
    /// <see cref="PlanMaxAge"/> ago; and with <see cref="ErrorCodes.BulkReissueRunActive"/> while
    /// another run of the same source CA is under way, which the database also enforces.
    /// The worker then does the reissuing (<see cref="StepAsync"/>).
    /// </summary>
    /// <param name="runId">The plan to run.</param>
    /// <param name="actor">Who starts it.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<BulkReissueRunEntity> StartRunAsync(Guid runId, BulkReissueActor actor, CancellationToken cancellationToken = default)
    {
        var run = await _db.BulkReissueRuns.FirstOrDefaultAsync(r => r.Id == runId, cancellationToken)
            ?? throw new ResourceNotFoundException("Bulk reissue plan", "The bulk reissue plan was not found.");
        if (run.State != BulkReissueStates.Planned)
            throw new ResourceConflictException(run.State == BulkReissueStates.Planning
                ? "The plan is still being computed. It can be run once it is complete."
                : $"The plan is {Describe(run.State)}; it cannot be run. Ask for a new plan.", ErrorCodes.BulkReissuePlanState);
        if (run.WouldReissue == 0)
            throw new ResourceConflictException("The plan would reissue no certificate, so there is nothing to run.", ErrorCodes.BulkReissuePlanState);
        if (run.PlannedAt is not DateTime plannedAt || Now - plannedAt > PlanMaxAge)
            throw new ResourceConflictException(
                $"The plan was computed more than {PlanMaxAge.Days} days ago. Ask for a new plan and run that one.", ErrorCodes.BulkReissuePlanState);
        if (await _db.BulkReissueRuns.AnyAsync(r => r.SourceCaId == run.SourceCaId && r.Id != run.Id && BulkReissueStates.Active.Contains(r.State), cancellationToken))
            throw RunActive();

        run.State = BulkReissueStates.Running;
        run.StartedAt = Now;
        run.StartedByUserId = actor.UserId;
        run.StartedBy = actor.Username;
        run.HeartbeatAt = run.StartedAt;
        try
        {
            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException) when (_db.Database.IsNpgsql())
        {
            // The unique index over the active runs of a source CA decided a race between two starts.
            _db.ChangeTracker.Clear();
            throw RunActive();
        }

        await _audit.LogAsync(AuditActionType.BulkReissueStarted, actor.UserId, actor.Username, "BulkReissue", run.Id.ToString(),
            new
            {
                PlanId = run.Id,
                run.SourceCaId,
                run.TargetCaId,
                run.TargetSigningProfileId,
                run.RevokeSuperseded,
                run.NotifyHolders,
                run.CertificatesPerMinute,
                run.Selected,
                run.WouldReissue,
                Refused = run.PlanRefused,
                run.LeftToClient,
                PlannedBy = run.CreatedBy,
                run.PlannedAt,
            },
            actor.SourceIp, certificateAuthorityId: run.SourceCaId, spaceId: run.SpaceId);
        return run;
    }

    /// <summary>
    /// Cancels a bulk reissue. A plan being computed or never run is canceled at once; a run is
    /// marked for the worker, which ends it after the certificate it is on and writes its report.
    /// What was already reissued stays reissued. Refused with
    /// <see cref="ErrorCodes.BulkReissuePlanState"/> once it has ended.
    /// </summary>
    /// <param name="runId">The plan or run.</param>
    /// <param name="actor">Who cancels.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<BulkReissueRunEntity> CancelAsync(Guid runId, BulkReissueActor actor, CancellationToken cancellationToken = default)
    {
        var run = await _db.BulkReissueRuns.FirstOrDefaultAsync(r => r.Id == runId, cancellationToken)
            ?? throw new ResourceNotFoundException("Bulk reissue plan", "The bulk reissue plan was not found.");
        var was = run.State;
        switch (run.State)
        {
            case BulkReissueStates.Planning:
            case BulkReissueStates.Planned:
                run.State = BulkReissueStates.Canceled;
                run.FinishedAt = Now;
                break;
            case BulkReissueStates.Running:
                run.State = BulkReissueStates.Canceling;
                break;
            case BulkReissueStates.Canceling:
                return run;
            default:
                throw new ResourceConflictException($"The bulk reissue is {Describe(run.State)}; there is nothing to cancel.", ErrorCodes.BulkReissuePlanState);
        }
        run.CancelRequestedAt = Now;
        run.CancelRequestedBy = actor.Username;
        await _db.SaveChangesAsync(cancellationToken);

        await _audit.LogAsync(AuditActionType.BulkReissueCancelRequested, actor.UserId, actor.Username, "BulkReissue", run.Id.ToString(),
            new { PlanId = run.Id, run.SourceCaId, StateBefore = was, StateAfter = run.State },
            actor.SourceIp, certificateAuthorityId: run.SourceCaId, spaceId: run.SpaceId);
        return run;
    }

    private static ResourceConflictException RunActive()
        => new("A bulk reissue is already running for this CA. Wait for it to end, or cancel it, before starting another.", ErrorCodes.BulkReissueRunActive);

    private static string Describe(string state) => state switch
    {
        BulkReissueStates.Running => "running",
        BulkReissueStates.Canceling => "being canceled",
        BulkReissueStates.Completed => "completed",
        BulkReissueStates.Canceled => "canceled",
        BulkReissueStates.Failed => "failed",
        _ => state.ToLowerInvariant(),
    };

    private sealed record Resolved(CertificateAuthorityEntity Source, CertificateAuthorityEntity Target, Guid? TargetSigningProfileId, BulkReissueFilters Filters);

    /// <summary>Reads and judges the source, the target and the filters of a plan request.</summary>
    private async Task<Resolved> ResolveAsync(Guid sourceCaId, BulkReissuePlanRequest request, CancellationToken cancellationToken)
    {
        var source = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == sourceCaId, cancellationToken);
        if (source == null || source.IsSshCa || source.CertificateId == null)
            throw new ResourceNotFoundException("Certificate authority", "Certificate authority not found.");
        if (IsSystemSigningCa(source))
            throw new ConfigurationValidationException("The system signing CA issues no certificates, so it has none to reissue.", ErrorCodes.ReissueTargetUnusable);

        var target = source;
        if (request.TargetCaId is Guid targetId && targetId != sourceCaId)
        {
            target = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == targetId, cancellationToken)
                ?? throw new ConfigurationValidationException("The target CA was not found.", ErrorCodes.ReissueTargetUnusable);
            if (target.IsSshCa || target.CertificateId == null || IsSystemSigningCa(target))
                throw new ConfigurationValidationException("The target CA cannot issue X.509 certificates for others.", ErrorCodes.ReissueTargetUnusable);
            if (target.SpaceId != source.SpaceId)
                throw new ConfigurationValidationException(
                    "The target CA belongs to another space than the CA whose certificates would be reissued. A certificate does not leave its space.",
                    ErrorCodes.ReissueTargetOutsideSpace);
        }

        Guid? signingProfileId = null;
        if (target.Id != source.Id || request.TargetSigningProfileId != null)
        {
            var candidates = await _db.SigningProfiles.AsNoTracking()
                .Where(p => p.IssuerId == target.CertificateId)
                .Select(p => p.Id)
                .ToListAsync(cancellationToken);
            if (request.TargetSigningProfileId is Guid named)
            {
                if (!candidates.Contains(named))
                    throw new ConfigurationValidationException("The signing profile named is not one of the target CA's.", ErrorCodes.ReissueTargetUnusable);
                signingProfileId = named;
            }
            else if (candidates.Count == 1)
            {
                signingProfileId = candidates[0];
            }
            else
            {
                throw new ConfigurationValidationException(candidates.Count == 0
                    ? "The target CA has no signing profile to issue under."
                    : "The target CA has more than one signing profile. Name the one to issue under.", ErrorCodes.ReissueTargetUnusable);
            }
        }

        var filters = request.Filters ?? new BulkReissueFilters();
        if (!string.IsNullOrWhiteSpace(filters.KeyFamily)
            && filters.KeyFamily is not (AlgorithmFamily.Classical or AlgorithmFamily.PostQuantum or AlgorithmFamily.Composite))
            throw new InvalidRequestException(
                $"The key family must be {AlgorithmFamily.Classical}, {AlgorithmFamily.PostQuantum} or {AlgorithmFamily.Composite}.");
        if (filters.ExpiresAfter is DateTime after && filters.ExpiresBefore is DateTime before && after >= before)
            throw new InvalidRequestException("The filter 'expires after' has to be earlier than 'expires before'.");
        if (request.CertificatesPerMinute is int pace
            && pace is < BulkReissuePlanRequest.MinCertificatesPerMinute or > BulkReissuePlanRequest.MaxCertificatesPerMinute)
            throw new InvalidRequestException(
                $"The pace must be from {BulkReissuePlanRequest.MinCertificatesPerMinute} to {BulkReissuePlanRequest.MaxCertificatesPerMinute} certificates a minute.");

        return new Resolved(source, target, signingProfileId, new BulkReissueFilters
        {
            CertProfileIds = filters.CertProfileIds is { Count: > 0 } ids ? ids.Distinct().ToList() : null,
            ExpiresBefore = CertificateValidityUtil.AsUtc(filters.ExpiresBefore),
            ExpiresAfter = CertificateValidityUtil.AsUtc(filters.ExpiresAfter),
            KeyFamily = string.IsNullOrWhiteSpace(filters.KeyFamily) ? null : filters.KeyFamily,
            KeyAlgorithm = string.IsNullOrWhiteSpace(filters.KeyAlgorithm) ? null : filters.KeyAlgorithm.Trim(),
        });
    }

    private static bool IsSystemSigningCa(CertificateAuthorityEntity ca)
        => string.Equals(ca.Label, "system-signing-ca", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The live certificates of a CA a plan selects, before the key filters, which are read from
    /// the request rows batch by batch: issued under one of the CA's certificates, not revoked,
    /// not expired, and not already replaced by a reissue. A certificate whose row names no
    /// issuer certificate is not attributed to the CA and is not selected.
    /// </summary>
    private IQueryable<CertificateEntity> Selection(List<Guid> caCertificateIds, BulkReissueFilters filters, DateTime now)
    {
        var live = _db.Certificates.AsNoTracking()
            .Where(c => c.IssuerCertificateId != null && caCertificateIds.Contains(c.IssuerCertificateId.Value)
                        && !c.Revoked && !c.IsReissued && c.NotAfter > now);
        if (filters.CertProfileIds is { Count: > 0 } profiles)
            live = live.Where(c => c.CertProfileId != null && profiles.Contains(c.CertProfileId.Value));
        if (filters.ExpiresBefore is DateTime before)
            live = live.Where(c => c.NotAfter < before);
        if (filters.ExpiresAfter is DateTime after)
            live = live.Where(c => c.NotAfter >= after);
        return live;
    }

    // ---- The worker's steps -----------------------------------------------------------------

    /// <summary>
    /// Does one bounded piece of work for a bulk reissue and says whether more remains: a batch
    /// of a plan being computed, a batch of a run, or the end of a run that was canceled. The
    /// caller holds the advisory lock of the source CA (<see cref="LockClass"/>,
    /// <see cref="LockKey"/>) and gives each call a context of its own.
    /// </summary>
    /// <param name="runId">The plan or run.</param>
    /// <param name="cancellationToken">Stops between two certificates; what was done stays done.</param>
    public async Task<BulkReissueStep> StepAsync(Guid runId, CancellationToken cancellationToken = default)
    {
        _db.ChangeTracker.Clear();
        var state = await _db.BulkReissueRuns.AsNoTracking().Where(r => r.Id == runId).Select(r => r.State).FirstOrDefaultAsync(cancellationToken);
        switch (state)
        {
            case BulkReissueStates.Planning:
                try
                {
                    return await PlanBatchAsync(runId, cancellationToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "Bulk reissue {RunId}: the plan could not be computed.", runId);
                    _db.ChangeTracker.Clear();
                    var failed = await _db.BulkReissueRuns.FirstOrDefaultAsync(r => r.Id == runId && r.State == BulkReissueStates.Planning, CancellationToken.None);
                    if (failed != null)
                    {
                        failed.State = BulkReissueStates.Failed;
                        failed.FinishedAt = Now;
                        failed.Error = Cut($"{ex.GetType().Name}: {ex.Message}", 1000);
                        await _db.SaveChangesAsync(CancellationToken.None);
                    }
                    return BulkReissueStep.Done;
                }
            case BulkReissueStates.Running:
                return await RunBatchAsync(runId, cancellationToken);
            case BulkReissueStates.Canceling:
                await FinishRunAsync(runId, BulkReissueStates.Canceled);
                return BulkReissueStep.Done;
            default:
                return BulkReissueStep.Done;
        }
    }

    /// <summary>What the examination of one certificate needs from its row.</summary>
    private sealed record Candidate(Guid CertificateId, string SerialNumber, string SubjectDN, Guid? CertProfileId, Guid? SigningProfileId,
        bool IsCA, bool Revoked, bool IsReissued, DateTime NotAfter);

    /// <summary>
    /// What the examination needs from the request row a certificate was issued from. How the row
    /// holds its key (<see cref="CertificateRequestKey.KindOf"/>) is read from three columns
    /// without loading the request itself.
    /// </summary>
    private sealed record RequestFacts(Guid Id, Guid IssuedCertificateId, Guid? RequestProfileId, Guid? RequestorUserId, Guid? CertProfileId,
        Guid? SigningProfileId, string KeyAlgorithm, CertificateRequestKeyKind Key, DateTime SubmittedAt)
    {
        /// <summary>A key the CA can certify again by itself: a PKCS#10, or an ML-KEM request's public key.</summary>
        public bool HasCsr => Key is CertificateRequestKeyKind.Pkcs10 or CertificateRequestKeyKind.PublicKey;

        /// <summary>A CMP request's key, left to the CMP client.</summary>
        public bool IsCmpKey => Key == CertificateRequestKeyKind.LegacyCmp;
    }

    /// <summary>What a batch of certificates has in common to be read once: their requests and how each was enrolled.</summary>
    private sealed class BatchFacts
    {
        public Dictionary<Guid, RequestFacts> Requests { get; init; } = [];
        public InfrastructureCertificates Infrastructure { get; init; } = InfrastructureCertificates.None;
        public HashSet<Guid> CaHelpers { get; init; } = [];
        public HashSet<Guid> SignInCredentials { get; init; } = [];
        public Dictionary<Guid, string> Channels { get; init; } = [];
        public Dictionary<(Guid?, Guid), bool> Approval { get; } = [];
    }

    private const string CmpKeyMarker = CertificateRequestKey.CmpMarker;

    private async Task<BatchFacts> LoadFactsAsync(IReadOnlyList<Candidate> candidates, CancellationToken cancellationToken)
    {
        var ids = candidates.Select(c => c.CertificateId).ToList();
        var requests = await _db.CertificateRequests.AsNoTracking()
            .Where(r => r.IssuedCertificateId != null && ids.Contains(r.IssuedCertificateId.Value))
            .Select(r => new
            {
                r.Id, IssuedCertificateId = r.IssuedCertificateId!.Value, r.RequestProfileId, r.RequestorUserId, r.CertProfileId,
                r.SigningProfileId, r.KeyAlgorithm, CsrHasText = r.CSR != "", CsrIsCmpMarker = r.CSR.StartsWith(CmpKeyMarker),
                HasSubjectPublicKeyInfo = r.SubjectPublicKeyInfo != null, r.SubmittedAt,
            })
            .ToListAsync(cancellationToken);
        var helpers = await _db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(ca => (ca.OcspResponderCertificateId != null && ids.Contains(ca.OcspResponderCertificateId.Value))
                         || (ca.TsaCertificateId != null && ids.Contains(ca.TsaCertificateId.Value))
                         || (ca.CmpSigningCertificateId != null && ids.Contains(ca.CmpSigningCertificateId.Value)))
            .Select(ca => new { ca.OcspResponderCertificateId, ca.TsaCertificateId, ca.CmpSigningCertificateId })
            .ToListAsync(cancellationToken);
        var signIn = await _db.MtlsCredentials.AsNoTracking()
            .Where(m => m.CertificateId != null && ids.Contains(m.CertificateId.Value))
            .Select(m => m.CertificateId!.Value)
            .ToListAsync(cancellationToken);
        return new BatchFacts
        {
            // The request a reissue reads first (CertificateRequestLineage.ThatIssued): one made under a request profile, then the oldest.
            Requests = requests
                .Select(r => new RequestFacts(r.Id, r.IssuedCertificateId, r.RequestProfileId, r.RequestorUserId, r.CertProfileId, r.SigningProfileId,
                    r.KeyAlgorithm, CertificateRequestKey.KindOf(r.CsrHasText, r.CsrIsCmpMarker, r.HasSubjectPublicKeyInfo), r.SubmittedAt))
                .GroupBy(r => r.IssuedCertificateId)
                .ToDictionary(g => g.Key, g => g.OrderBy(r => r.RequestProfileId == null).ThenBy(r => r.SubmittedAt).ThenBy(r => r.Id).First()),
            Infrastructure = await InfrastructureCertificates.LoadAsync(_db, ids, cancellationToken),
            CaHelpers = helpers.SelectMany(h => new[] { h.OcspResponderCertificateId, h.TsaCertificateId, h.CmpSigningCertificateId })
                .Where(id => id != null).Select(id => id!.Value).ToHashSet(),
            SignInCredentials = signIn.ToHashSet(),
            Channels = await CertificateLifecycle.ResolveIssuanceChannelsAsync(_db, _auditDb,
                candidates.Select(c => (c.CertificateId, c.SerialNumber)).ToList(), cancellationToken),
        };
    }

    /// <summary>A decision that keeps a certificate from being reissued, with the outcome it is recorded under.</summary>
    private sealed record Stop(string Outcome, string Reason, string? Detail = null);

    /// <summary>
    /// The rules of the bulk reissue itself, applied before issuance is asked, the same way in a
    /// plan and in a run: a CA or infrastructure certificate is out of scope; a sign-in
    /// certificate, one a protocol enrolled and one no account holds are left to the client; one
    /// with no stored request cannot be reissued; one whose profiles the planning administrator
    /// may not use is refused; and one whose profile requires approval is never issued here.
    /// Null lets issuance decide.
    /// </summary>
    private async Task<Stop?> ExamineAsync(Candidate certificate, BatchFacts facts, BulkReissueRunEntity run, BulkReissueParameters parameters, CancellationToken cancellationToken)
    {
        facts.Requests.TryGetValue(certificate.CertificateId, out var request);
        if (certificate.IsCA || facts.Infrastructure.Contains(Row(certificate)) || facts.CaHelpers.Contains(certificate.CertificateId))
            return new Stop(BulkReissuePlanOutcomes.Refused, BulkReissueReasons.CaOrInfrastructure);
        if (facts.SignInCredentials.Contains(certificate.CertificateId))
            return new Stop(BulkReissuePlanOutcomes.LeftToClient, BulkReissueReasons.SignInCredential);

        facts.Channels.TryGetValue(certificate.CertificateId, out var channel);
        if (channel is not (null or CertificateLifecycle.Channels.Manual))
            return new Stop(BulkReissuePlanOutcomes.LeftToClient, BulkReissueReasons.EnrolledByProtocol, channel);
        if (request is { IsCmpKey: true })
            return new Stop(BulkReissuePlanOutcomes.LeftToClient, BulkReissueReasons.EnrolledByProtocol, CertificateLifecycle.Channels.Cmp);
        if (request is not { HasCsr: true })
            return new Stop(BulkReissuePlanOutcomes.Refused, BulkReissueReasons.NoStoredRequest);
        if (channel == null)
            return new Stop(BulkReissuePlanOutcomes.LeftToClient, BulkReissueReasons.NoHolderAccount);

        var certProfileId = request.CertProfileId ?? certificate.CertProfileId;
        var signingProfileId = run.TargetSigningProfileId ?? request.SigningProfileId ?? certificate.SigningProfileId;
        if ((certProfileId is Guid usedProfile && parameters.DeniedCertProfileIds.Contains(usedProfile))
            || (signingProfileId is Guid usedSigning && parameters.DeniedSigningProfileIds.Contains(usedSigning)))
            return new Stop(BulkReissuePlanOutcomes.Refused, BulkReissueReasons.ProfileUseDenied);

        if (certProfileId is Guid approvalProfile)
        {
            var key = (request.RequestProfileId, approvalProfile);
            if (!facts.Approval.TryGetValue(key, out var needsApproval))
                facts.Approval[key] = needsApproval = await new RequestProfileEnforcement(_db, _profiles)
                    .UnattendedIssuanceNeedsApprovalAsync(request.RequestProfileId, approvalProfile, cancellationToken);
            if (needsApproval)
                return new Stop(BulkReissuePlanOutcomes.Refused, BulkReissueReasons.RequiresApproval);
        }
        return null;
    }

    private static CertificateEntity Row(Candidate certificate)
        => new() { CertificateId = certificate.CertificateId, CertProfileId = certificate.CertProfileId };

    private ReissueOptions OptionsOf(BulkReissueRunEntity run, bool dryRun) => new()
    {
        TargetSigningProfileId = run.TargetSigningProfileId,
        RevokePredecessor = run.RevokeSuperseded,
        DryRun = dryRun,
        Actor = new RevocationActor(run.StartedByUserId, run.StartedBy ?? SystemActor),
        QuietRevocation = true,
    };

    /// <summary>
    /// The reason a refusal of issuance is recorded under. Every reason is decided by the type
    /// and the error code of what issuance threw, never by its wording.
    /// </summary>
    private async Task<string> ReasonOfAsync(Exception refusal, Guid? certProfileId, Guid? targetSpaceId)
    {
        switch (refusal)
        {
            case ProfileValidationException:
                return BulkReissueReasons.KeyNotAllowed;
            case CertificatePolicyViolationException policy:
                return policy.Code switch
                {
                    ErrorCodes.NameConstraintViolation => BulkReissueReasons.NameConstraints,
                    ErrorCodes.PqcOnlyKeyNotPostQuantum or ErrorCodes.PqcOnlyChainNotPostQuantum => BulkReissueReasons.PqcOnly,
                    _ => BulkReissueReasons.AlgorithmPolicy,
                };
            case RequestValidationException refused:
                switch (refused.Code)
                {
                    case ErrorCodes.QuotaExceeded:
                        return BulkReissueReasons.Quota;
                    case ErrorCodes.KeyRevokedForCompromise:
                    case ErrorCodes.KeyReuseAfterCompromise:
                        return BulkReissueReasons.KeyCompromised;
                    case ErrorCodes.RequestProfileRefused:
                        return BulkReissueReasons.RequestProfile;
                    case ErrorCodes.CertificateRetired:
                        return BulkReissueReasons.Retired;
                    case ErrorCodes.AlreadyReissued:
                        return BulkReissueReasons.AlreadyReissued;
                    case ErrorCodes.CaProfileOnLeafIssuance:
                    case ErrorCodes.InfrastructureProfileAsDefault:
                        return BulkReissueReasons.CaOrInfrastructure;
                    case ErrorCodes.CertProfileOutOfScope:
                        var profileSpace = certProfileId == null ? null : await _db.CertProfiles.AsNoTracking()
                            .Where(p => p.Id == certProfileId).Select(p => p.SpaceId).FirstOrDefaultAsync();
                        return profileSpace != targetSpaceId ? BulkReissueReasons.DifferentSpace : BulkReissueReasons.ProfileNotAtTarget;
                    case ErrorCodes.IssuingCaRevoked:
                    case ErrorCodes.IssuingCaOutsideValidity:
                    case ErrorCodes.IssuingCaDisabled:
                    case ErrorCodes.IssuingCaUnregistered:
                    case ErrorCodes.IssuingCaExpiresTooSoon:
                    case ErrorCodes.IssuingCaKeyUnavailable:
                    case ErrorCodes.SpaceDisabled:
                    case ErrorCodes.SystemSigningCaReserved:
                    case ErrorCodes.ReissueTargetUnusable:
                        return BulkReissueReasons.TargetCaUnusable;
                }
                break;
        }
        return BulkReissueReasons.Other;
    }

    private static string Cut(string? text, int length)
    {
        text = (text ?? string.Empty).ReplaceLineEndings(" ").Trim();
        return text.Length <= length ? text : text[..length];
    }

    private static BulkReissueParameters ParametersOf(BulkReissueRunEntity run)
    {
        try
        {
            return JsonSerializer.Deserialize<BulkReissueParameters>(run.ParametersJson, SafeJsonOptions.Stored) ?? new BulkReissueParameters();
        }
        catch (JsonException)
        {
            return new BulkReissueParameters();
        }
    }

    /// <summary>
    /// Examines the next <see cref="PlanBatchSize"/> live certificates of the source CA after the
    /// plan's cursor and stores a row for each one the key filters select: what the bulk
    /// reissue's own rules say, or else what a dry run of the reissue says. The rows, the counts
    /// and the cursor are saved together, so an interrupted plan repeats at most the batch it
    /// was on. When no certificate is left the plan's totals are counted from its rows and it
    /// becomes <see cref="BulkReissueStates.Planned"/>.
    /// </summary>
    private async Task<BulkReissueStep> PlanBatchAsync(Guid runId, CancellationToken cancellationToken)
    {
        var plan = await _db.BulkReissueRuns.AsNoTracking().FirstAsync(r => r.Id == runId, cancellationToken);
        var parameters = ParametersOf(plan);
        var caCertificateIds = await IssuerChainResolver.CaCertificateIdsAsync(_db, plan.SourceCaId, cancellationToken);
        var selection = Selection(caCertificateIds, parameters.Filters, Now);
        if (plan.PlanCursor is Guid cursor)
            selection = selection.Where(c => c.CertificateId.CompareTo(cursor) > 0);
        var candidates = await selection.OrderBy(c => c.CertificateId).Take(PlanBatchSize)
            .Select(c => new Candidate(c.CertificateId, c.SerialNumber, c.SubjectDN, c.CertProfileId, c.SigningProfileId, c.IsCA, c.Revoked, c.IsReissued, c.NotAfter))
            .ToListAsync(cancellationToken);

        var items = new List<BulkReissueItemEntity>();
        if (candidates.Count > 0)
        {
            var facts = await LoadFactsAsync(candidates, cancellationToken);
            var options = OptionsOf(plan, dryRun: true);

            // What the target CA's quota still admits, counted down as the plan passes certificates:
            // a reissue that keeps its predecessor, or moves to another CA, adds one live certificate there.
            var quota = await _quota.CheckQuotaAsync(plan.TargetCaId);
            var addsOne = plan.TargetCaId != plan.SourceCaId || !plan.RevokeSuperseded;
            var headroom = quota.MaxCertificates == 0 || !addsOne ? int.MaxValue : Math.Max(0, quota.MaxCertificates - quota.IssuedCount - plan.WouldReissue);

            foreach (var certificate in candidates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                facts.Requests.TryGetValue(certificate.CertificateId, out var request);
                if (!KeyFilterAdmits(parameters.Filters, request?.KeyAlgorithm))
                    continue;

                var item = new BulkReissueItemEntity
                {
                    RunId = runId,
                    CertificateId = certificate.CertificateId,
                    CertProfileId = request?.CertProfileId ?? certificate.CertProfileId,
                    Plan = BulkReissuePlanOutcomes.WouldReissue,
                };
                items.Add(item);

                var stop = await ExamineAsync(certificate, facts, plan, parameters, cancellationToken);
                if (stop == null)
                {
                    try
                    {
                        await _reissue.ReissueAsync(certificate.CertificateId, options, cancellationToken);
                        if (headroom <= 0)
                            stop = new Stop(BulkReissuePlanOutcomes.Refused, BulkReissueReasons.Quota,
                                "The target CA's certificate quota would be used up by the certificates before this one.");
                        else if (headroom != int.MaxValue)
                            headroom--;
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (Exception refusal)
                    {
                        stop = new Stop(BulkReissuePlanOutcomes.Refused,
                            await ReasonOfAsync(refusal, item.CertProfileId, plan.SpaceId), refusal.Message);
                    }
                }
                if (stop != null)
                {
                    item.Plan = stop.Outcome;
                    item.PlanReason = stop.Reason;
                    item.Detail = stop.Detail == null ? null : Cut(stop.Detail, BulkReissueItemEntity.DetailMaxLength);
                }
            }
        }

        // A dry run tracks what it read and changes none of it; nothing of it is saved with the rows.
        _db.ChangeTracker.Clear();
        var run = await _db.BulkReissueRuns.FirstOrDefaultAsync(r => r.Id == runId && r.State == BulkReissueStates.Planning, cancellationToken);
        if (run == null)
            return BulkReissueStep.Done;

        _db.BulkReissueItems.AddRange(items);
        run.Selected += items.Count;
        run.WouldReissue += items.Count(i => i.Plan == BulkReissuePlanOutcomes.WouldReissue);
        run.PlanRefused += items.Count(i => i.Plan == BulkReissuePlanOutcomes.Refused);
        run.LeftToClient += items.Count(i => i.Plan == BulkReissuePlanOutcomes.LeftToClient);
        run.HeartbeatAt = Now;
        if (candidates.Count > 0)
            run.PlanCursor = candidates[^1].CertificateId;
        if (candidates.Count < PlanBatchSize)
        {
            await _db.SaveChangesAsync(cancellationToken);
            var totals = await CountTotalsAsync(runId, cancellationToken);
            run.PlanTotalsJson = JsonSerializer.Serialize(totals, SafeJsonOptions.Stored);
            run.State = BulkReissueStates.Planned;
            run.PlannedAt = Now;
            await _db.SaveChangesAsync(cancellationToken);
            return BulkReissueStep.Done;
        }
        await _db.SaveChangesAsync(cancellationToken);
        return BulkReissueStep.More;
    }

    private static bool KeyFilterAdmits(BulkReissueFilters filters, string? recordedKeyAlgorithm)
    {
        if (filters.KeyFamily is string family && AlgorithmFamily.OfName(recordedKeyAlgorithm) != family)
            return false;
        return filters.KeyAlgorithm is not string algorithm
            || string.Equals(recordedKeyAlgorithm?.Trim(), algorithm, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Reissues the next <see cref="RunBatchSize"/> certificates the plan would reissue and the
    /// run has not reached, at the run's pace. Each certificate is looked at again as the plan
    /// looked at it, since it may have changed; one that was revoked, has expired or was
    /// reissued meanwhile is skipped. Its row and the run's counts are saved together after each
    /// certificate. Stops, to be continued, when the signer is locked or the instance's mode
    /// holds issuance back; ends the run when a cancel was asked for or nothing is left.
    /// </summary>
    private async Task<BulkReissueStep> RunBatchAsync(Guid runId, CancellationToken cancellationToken)
    {
        if (InstanceModeGate.Require(_modeGate, ModeOperation.Issue, "A bulk reissue") != null)
            return BulkReissueStep.Waiting;
        if (!(await _signer.HealthAsync(cancellationToken)).Unlocked)
            return BulkReissueStep.Waiting;

        var plan = await _db.BulkReissueRuns.AsNoTracking().FirstAsync(r => r.Id == runId, cancellationToken);
        var parameters = ParametersOf(plan);
        var pending = await _db.BulkReissueItems.AsNoTracking()
            .Where(i => i.RunId == runId && i.Plan == BulkReissuePlanOutcomes.WouldReissue && i.Outcome == null)
            .OrderBy(i => i.CertificateId)
            .Take(RunBatchSize)
            .Select(i => i.CertificateId)
            .ToListAsync(cancellationToken);
        if (pending.Count == 0)
        {
            await FinishRunAsync(runId, BulkReissueStates.Completed);
            return BulkReissueStep.Done;
        }

        var candidates = await _db.Certificates.AsNoTracking()
            .Where(c => pending.Contains(c.CertificateId))
            .Select(c => new Candidate(c.CertificateId, c.SerialNumber, c.SubjectDN, c.CertProfileId, c.SigningProfileId, c.IsCA, c.Revoked, c.IsReissued, c.NotAfter))
            .ToDictionaryAsync(c => c.CertificateId, cancellationToken);
        var facts = await LoadFactsAsync(candidates.Values.ToList(), cancellationToken);
        var options = OptionsOf(plan, dryRun: false);
        var interval = TimeSpan.FromMinutes(1.0 / Math.Max(1, plan.CertificatesPerMinute));
        var targetCaName = await _db.CertificateAuthorities.AsNoTracking().Where(c => c.Id == plan.TargetCaId).Select(c => c.Name).FirstOrDefaultAsync(cancellationToken) ?? string.Empty;

        foreach (var certificateId in pending)
        {
            if (cancellationToken.IsCancellationRequested)
                return BulkReissueStep.More;
            var state = await _db.BulkReissueRuns.AsNoTracking().Where(r => r.Id == runId).Select(r => r.State).FirstOrDefaultAsync(cancellationToken);
            if (state == BulkReissueStates.Canceling)
            {
                await FinishRunAsync(runId, BulkReissueStates.Canceled);
                return BulkReissueStep.Done;
            }
            if (state != BulkReissueStates.Running)
                return BulkReissueStep.Done;

            var began = _clock.GetTimestamp();
            var result = new ItemResult(BulkReissueRunOutcomes.Failed, BulkReissueReasons.Error, "The certificate's row is gone.");
            if (candidates.TryGetValue(certificateId, out var certificate))
            {
                var attempt = await ReissueOneAsync(certificate, facts, plan, parameters, options, targetCaName, cancellationToken);
                if (attempt == null)
                    return BulkReissueStep.Waiting;
                result = attempt;
            }

            // Whatever issuance left tracked is dropped: only the row and the counts are saved here.
            _db.ChangeTracker.Clear();
            var run = await _db.BulkReissueRuns.FirstAsync(r => r.Id == runId, CancellationToken.None);
            var item = await _db.BulkReissueItems.FirstAsync(i => i.RunId == runId && i.CertificateId == certificateId, CancellationToken.None);
            item.Outcome = result.Outcome;
            item.Reason = result.Reason;
            item.Detail = result.Detail == null ? null : Cut(result.Detail, BulkReissueItemEntity.DetailMaxLength);
            item.NewCertificateId = result.NewCertificateId;
            item.ProcessedAt = Now;
            switch (result.Outcome)
            {
                case BulkReissueRunOutcomes.Reissued: run.Reissued++; break;
                case BulkReissueRunOutcomes.Refused: run.RunRefused++; break;
                case BulkReissueRunOutcomes.Skipped: run.Skipped++; break;
                default: run.Failed++; break;
            }
            run.HeartbeatAt = item.ProcessedAt;
            if (result.RevokedPredecessor && run.CrlPendingSince == null)
                run.CrlPendingSince = item.ProcessedAt;
            await _db.SaveChangesAsync(CancellationToken.None);

            if (result.Outcome == BulkReissueRunOutcomes.Reissued)
            {
                var wait = interval - _clock.GetElapsedTime(began);
                if (wait > TimeSpan.Zero)
                    await Delay(wait, CancellationToken.None);
            }
        }

        await RegenerateCrlIfDueAsync(runId, force: false);
        return BulkReissueStep.More;
    }

    /// <summary>What a run did with one certificate.</summary>
    private sealed record ItemResult(string Outcome, string? Reason, string? Detail = null, Guid? NewCertificateId = null, bool RevokedPredecessor = false);

    /// <summary>
    /// Reissues one certificate of a run, or says why not. Null means the signer could not be
    /// asked and the certificate is left for the next step.
    /// </summary>
    private async Task<ItemResult?> ReissueOneAsync(Candidate certificate, BatchFacts facts, BulkReissueRunEntity run, BulkReissueParameters parameters,
        ReissueOptions options, string targetCaName, CancellationToken cancellationToken)
    {
        if (certificate.IsReissued)
            return await AlreadyReplacedAsync(certificate, run, targetCaName);
        if (certificate.Revoked)
            return new ItemResult(BulkReissueRunOutcomes.Skipped, BulkReissueReasons.Revoked);
        if (certificate.NotAfter <= Now)
            return new ItemResult(BulkReissueRunOutcomes.Skipped, BulkReissueReasons.Expired);

        var stop = await ExamineAsync(certificate, facts, run, parameters, cancellationToken);
        if (stop != null)
            return new ItemResult(BulkReissueRunOutcomes.Refused, stop.Reason, stop.Detail);

        facts.Requests.TryGetValue(certificate.CertificateId, out var request);
        ReissueOutcome outcome;
        try
        {
            outcome = await _reissue.ReissueAsync(certificate.CertificateId, options, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (Exception refusal) when (refusal is RequestValidationException or SigningRefusedException)
        {
            if (SignerCouldNotBeAsked(refusal) && !(await _signer.HealthAsync(CancellationToken.None)).Unlocked)
                return null;
            var reason = await ReasonOfAsync(refusal, request?.CertProfileId ?? certificate.CertProfileId, run.SpaceId);
            // Reissued by someone else between the batch's read and this certificate's turn.
            return reason == BulkReissueReasons.AlreadyReissued
                ? await AlreadyReplacedAsync(certificate, run, targetCaName)
                : new ItemResult(BulkReissueRunOutcomes.Refused, reason, refusal.Message);
        }
        catch (Exception error)
        {
            _logger.LogError(error, "Bulk reissue {RunId}: certificate {Serial} could not be reissued.", run.Id, certificate.SerialNumber);
            return new ItemResult(BulkReissueRunOutcomes.Failed, BulkReissueReasons.Error, $"{error.GetType().Name}: {error.Message}");
        }

        await RecordReissuedAsync(certificate, run, outcome.NewCertificateId, outcome.NewSerialNumber, outcome.PredecessorRevoked, request?.RequestorUserId, targetCaName, recovered: false);
        return outcome.PredecessorRevocationFailure is { } failure
            ? new ItemResult(BulkReissueRunOutcomes.Reissued, BulkReissueReasons.PredecessorNotRevoked, failure.Message, outcome.NewCertificateId)
            : new ItemResult(BulkReissueRunOutcomes.Reissued, null, null, outcome.NewCertificateId, outcome.PredecessorRevoked);
    }

    private static bool SignerCouldNotBeAsked(Exception refusal) => refusal switch
    {
        SigningRefusedException signing => signing.Reason == SigningRefusalReason.SignerLocked,
        RequestValidationException validation => validation.Code == ErrorCodes.IssuingCaKeyUnavailable,
        _ => false,
    };

    /// <summary>
    /// A certificate the run finds already replaced. When its replacement was issued after the
    /// run started, the run itself issued it and was interrupted before it recorded the row:
    /// the row is completed now, with the revocation of the predecessor if that was asked for
    /// and had not happened. Otherwise someone else reissued it after the plan, and it is skipped.
    /// </summary>
    private async Task<ItemResult> AlreadyReplacedAsync(Candidate certificate, BulkReissueRunEntity run, string targetCaName)
    {
        var replacement = await _db.CertificateRequests.AsNoTracking()
            .Where(r => r.RenewalOfCertificateId == certificate.CertificateId && r.IssuedCertificateId != null && r.SubmittedAt >= run.StartedAt)
            .OrderByDescending(r => r.SubmittedAt)
            .Select(r => new { r.IssuedCertificateId, r.RequestorUserId, Serial = r.IssuedCertificate!.SerialNumber })
            .FirstOrDefaultAsync();
        if (replacement == null)
            return new ItemResult(BulkReissueRunOutcomes.Skipped, BulkReissueReasons.AlreadyReissued);

        var revoked = false;
        string? revocationFailure = null;
        var current = await _db.Certificates.AsNoTracking().Where(c => c.CertificateId == certificate.CertificateId)
            .Select(c => new { c.Revoked, c.NotAfter }).FirstAsync();
        if (run.RevokeSuperseded && !current.Revoked && current.NotAfter > Now)
        {
            try
            {
                await _revocation.RevokeQuietlyAsync(certificate.CertificateId, RevocationReason.Superseded,
                    new RevocationActor(run.StartedByUserId, run.StartedBy ?? SystemActor), RevocationJournaling.Queued);
                revoked = true;
            }
            catch (Exception ex)
            {
                revocationFailure = ex.Message;
            }
        }
        await RecordReissuedAsync(certificate, run, replacement.IssuedCertificateId, replacement.Serial, revoked, replacement.RequestorUserId, targetCaName, recovered: true);
        return revocationFailure != null
            ? new ItemResult(BulkReissueRunOutcomes.Reissued, BulkReissueReasons.PredecessorNotRevoked, revocationFailure, replacement.IssuedCertificateId)
            : new ItemResult(BulkReissueRunOutcomes.Reissued, null, "Found already replaced when the run continued after an interruption.",
                replacement.IssuedCertificateId, revoked);
    }

    /// <summary>
    /// What the single reissue action records beside the issuance itself, written for a
    /// certificate of a run: the <see cref="AuditActionType.CertificateReissued"/> record naming
    /// who started the run, a <see cref="AuditActionType.CertificateRevoked"/> record when the
    /// predecessor was revoked, and the holder's notification when the run sends them.
    /// </summary>
    private async Task RecordReissuedAsync(Candidate certificate, BulkReissueRunEntity run, Guid? newCertificateId, string? newSerial,
        bool predecessorRevoked, Guid? holderUserId, string targetCaName, bool recovered)
    {
        try
        {
            await _audit.LogAsync(AuditActionType.CertificateReissued, run.StartedByUserId, run.StartedBy ?? SystemActor, "Certificate", newSerial,
                new
                {
                    OriginalCertId = certificate.CertificateId,
                    OriginalSerial = certificate.SerialNumber,
                    certificate.SubjectDN,
                    NewCertificateId = newCertificateId,
                    BulkReissueId = run.Id,
                    run.SourceCaId,
                    run.TargetCaId,
                    PredecessorRevoked = predecessorRevoked,
                    Recovered = recovered,
                },
                certificateAuthorityId: run.TargetCaId, spaceId: run.SpaceId);
            if (predecessorRevoked)
                await _audit.LogAsync(AuditActionType.CertificateRevoked, run.StartedByUserId, run.StartedBy ?? SystemActor, "Certificate", certificate.SerialNumber,
                    new { Reason = nameof(RevocationReason.Superseded), ReplacedBySerial = newSerial, BulkReissueId = run.Id, Bulk = true },
                    certificateAuthorityId: run.SourceCaId, spaceId: run.SpaceId);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Bulk reissue {RunId}: the audit record of reissued certificate {Serial} could not be written.", run.Id, newSerial);
        }

        if (!run.NotifyHolders || holderUserId == null || newSerial == null)
            return;
        try
        {
            var email = await _db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.Id == holderUserId).Select(u => u.Email).FirstOrDefaultAsync();
            if (!string.IsNullOrWhiteSpace(email))
                await _notifications.NotifyHolderCertReissuedAsync(email, certificate.SubjectDN, certificate.SerialNumber, newSerial, targetCaName, predecessorRevoked);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Bulk reissue {RunId}: the holder of certificate {Serial} could not be notified.", run.Id, newSerial);
        }
    }

    /// <summary>
    /// Regenerates the source CA's CRL when the run has revoked superseded certificates no CRL
    /// of its own carries yet, and <see cref="CrlInterval"/> has passed since the first of them
    /// (or <paramref name="force"/>, at the end of the run).
    /// </summary>
    private async Task RegenerateCrlIfDueAsync(Guid runId, bool force)
    {
        _db.ChangeTracker.Clear();
        var run = await _db.BulkReissueRuns.FirstOrDefaultAsync(r => r.Id == runId);
        if (run?.CrlPendingSince is not DateTime since || (!force && Now - since < CrlInterval))
            return;
        try
        {
            await _revocation.RegenerateCrlsOfCaAsync(run.SourceCaId);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Bulk reissue {RunId}: the CRL could not be regenerated; the scheduled CRL run carries the revocations.", runId);
        }
        _db.ChangeTracker.Clear();
        run = await _db.BulkReissueRuns.FirstAsync(r => r.Id == runId);
        run.CrlPendingSince = null;
        await _db.SaveChangesAsync();
    }

    /// <summary>
    /// Ends a run: the CRL is regenerated if revocations wait for one, the totals are counted
    /// from the rows and stored as the report, the run is audited with them, and one summary
    /// goes to the administrators' notification.
    /// </summary>
    private async Task FinishRunAsync(Guid runId, string finalState)
    {
        await RegenerateCrlIfDueAsync(runId, force: true);
        var totals = await CountTotalsAsync(runId, CancellationToken.None);
        _db.ChangeTracker.Clear();
        var run = await _db.BulkReissueRuns.FirstAsync(r => r.Id == runId);
        if (run.State is not (BulkReissueStates.Running or BulkReissueStates.Canceling))
            return;
        run.Reissued = totals.ByOutcome.GetValueOrDefault(BulkReissueRunOutcomes.Reissued);
        run.RunRefused = totals.ByOutcome.GetValueOrDefault(BulkReissueRunOutcomes.Refused);
        run.Skipped = totals.ByOutcome.GetValueOrDefault(BulkReissueRunOutcomes.Skipped);
        run.Failed = totals.ByOutcome.GetValueOrDefault(BulkReissueRunOutcomes.Failed);
        run.RunTotalsJson = JsonSerializer.Serialize(totals, SafeJsonOptions.Stored);
        run.State = finalState;
        run.FinishedAt = Now;
        run.HeartbeatAt = run.FinishedAt;
        await _db.SaveChangesAsync();

        var notReached = totals.ByOutcome.GetValueOrDefault(NotReached);
        await _audit.LogAsync(AuditActionType.BulkReissueFinished, run.StartedByUserId, run.StartedBy ?? SystemActor, "BulkReissue", run.Id.ToString(),
            new
            {
                PlanId = run.Id,
                run.SourceCaId,
                run.TargetCaId,
                run.State,
                StartedBy = run.StartedBy,
                run.CancelRequestedBy,
                run.WouldReissue,
                run.Reissued,
                Refused = run.RunRefused,
                run.Skipped,
                run.Failed,
                NotReached = notReached,
                totals.ByReason,
            },
            certificateAuthorityId: run.SourceCaId, spaceId: run.SpaceId);
        try
        {
            var caName = await _db.CertificateAuthorities.AsNoTracking().Where(c => c.Id == run.SourceCaId).Select(c => c.Name).FirstOrDefaultAsync();
            await _notifications.NotifyAsync("BulkReissueFinished",
                $"The bulk reissue of CA '{caName}' started by {run.StartedBy} {(finalState == BulkReissueStates.Canceled ? "was canceled" : "has ended")}: "
                + $"{run.Reissued} reissued, {run.RunRefused} refused, {run.Skipped} skipped, {run.Failed} failed, {notReached} not reached. The report is on the CA's page.");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Bulk reissue {RunId}: the summary notification could not be sent.", runId);
        }
    }

    /// <summary>The outcome the totals count a certificate under that the plan would reissue and a canceled run did not reach.</summary>
    public const string NotReached = "NotReached";

    /// <summary>
    /// The totals of a bulk reissue, counted from its rows in one grouped query: by the plan's
    /// outcome or, for a row the run reached, the run's; by reason; and by certificate profile.
    /// </summary>
    private async Task<BulkReissueTotals> CountTotalsAsync(Guid runId, CancellationToken cancellationToken)
    {
        var groups = await _db.BulkReissueItems.AsNoTracking()
            .Where(i => i.RunId == runId)
            .GroupBy(i => new { i.CertProfileId, i.Plan, i.PlanReason, i.Outcome, i.Reason })
            .Select(g => new { g.Key.CertProfileId, g.Key.Plan, g.Key.PlanReason, g.Key.Outcome, g.Key.Reason, Count = g.Count() })
            .ToListAsync(cancellationToken);
        var started = await _db.BulkReissueRuns.AsNoTracking().Where(r => r.Id == runId).Select(r => r.StartedAt).FirstOrDefaultAsync(cancellationToken) != null;

        var totals = new BulkReissueTotals();
        var byProfile = new Dictionary<Guid, BulkReissueProfileTotals>();
        BulkReissueProfileTotals? unprofiled = null;
        void Add(Dictionary<string, int> counts, string? key, int count)
        {
            if (key != null)
                counts[key] = counts.GetValueOrDefault(key) + count;
        }
        foreach (var group in groups)
        {
            BulkReissueProfileTotals profile;
            if (group.CertProfileId is Guid id)
            {
                if (!byProfile.TryGetValue(id, out profile!))
                    byProfile[id] = profile = new BulkReissueProfileTotals { CertProfileId = id };
            }
            else
            {
                profile = unprofiled ??= new BulkReissueProfileTotals();
            }
            profile.Selected += group.Count;
            switch (group.Plan)
            {
                case BulkReissuePlanOutcomes.WouldReissue: profile.WouldReissue += group.Count; break;
                case BulkReissuePlanOutcomes.Refused: profile.Refused += group.Count; break;
                default: profile.LeftToClient += group.Count; break;
            }

            if (!started)
            {
                Add(totals.ByOutcome, group.Plan, group.Count);
                Add(totals.ByReason, group.PlanReason, group.Count);
                continue;
            }
            if (group.Plan != BulkReissuePlanOutcomes.WouldReissue)
                continue;
            Add(totals.ByOutcome, group.Outcome ?? NotReached, group.Count);
            Add(totals.ByReason, group.Reason, group.Count);
            if (group.Outcome == BulkReissueRunOutcomes.Reissued)
                profile.Reissued += group.Count;
            else
                profile.NotReissued += group.Count;
        }

        var names = await _db.CertProfiles.IgnoreQueryFilters().AsNoTracking()
            .Where(p => byProfile.Keys.Contains(p.Id))
            .Select(p => new { p.Id, p.Name })
            .ToDictionaryAsync(p => p.Id, p => p.Name, cancellationToken);
        foreach (var profile in byProfile.Values)
            profile.Name = names.GetValueOrDefault(profile.CertProfileId!.Value);
        totals.ByProfile = byProfile.Values.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
        if (unprofiled != null)
            totals.ByProfile.Add(unprofiled);

        var targetSigningProfile = await _db.BulkReissueRuns.AsNoTracking().Where(r => r.Id == runId).Select(r => r.TargetSigningProfileId).FirstOrDefaultAsync(cancellationToken);
        totals.SigningProfileIds = targetSigningProfile is Guid target
            ? [target]
            : await (from item in _db.BulkReissueItems.AsNoTracking()
                     where item.RunId == runId && item.Plan == BulkReissuePlanOutcomes.WouldReissue
                     join certificate in _db.Certificates.AsNoTracking() on item.CertificateId equals certificate.CertificateId
                     where certificate.SigningProfileId != null
                     select certificate.SigningProfileId!.Value).Distinct().ToListAsync(cancellationToken);
        return totals;
    }

    /// <summary>Reads stored totals; empty when there are none yet.</summary>
    public static BulkReissueTotals ReadTotals(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return new BulkReissueTotals();
        try
        {
            return JsonSerializer.Deserialize<BulkReissueTotals>(json, SafeJsonOptions.Stored) ?? new BulkReissueTotals();
        }
        catch (JsonException)
        {
            return new BulkReissueTotals();
        }
    }

    // ---- Reading a plan, a run and its report -----------------------------------------------

    /// <summary>A bulk reissue of <paramref name="sourceCaId"/> as the API answers it, with its totals; null when there is none with that id.</summary>
    public async Task<BulkReissueView?> ViewAsync(Guid sourceCaId, Guid runId, CancellationToken cancellationToken = default)
    {
        var run = await _db.BulkReissueRuns.AsNoTracking().FirstOrDefaultAsync(r => r.Id == runId && r.SourceCaId == sourceCaId, cancellationToken);
        return run == null ? null : (await ViewsAsync([run], withTotals: true, cancellationToken))[0];
    }

    /// <summary>The bulk reissues of a CA, newest first, without their totals by reason and profile.</summary>
    public async Task<List<BulkReissueView>> ListAsync(Guid sourceCaId, int take = 50, CancellationToken cancellationToken = default)
    {
        var runs = await _db.BulkReissueRuns.AsNoTracking()
            .Where(r => r.SourceCaId == sourceCaId)
            .OrderByDescending(r => r.CreatedAt)
            .Take(Math.Clamp(take, 1, 200))
            .ToListAsync(cancellationToken);
        return await ViewsAsync(runs, withTotals: false, cancellationToken);
    }

    private async Task<List<BulkReissueView>> ViewsAsync(IReadOnlyList<BulkReissueRunEntity> runs, bool withTotals, CancellationToken cancellationToken)
    {
        var caIds = runs.SelectMany(r => new[] { r.SourceCaId, r.TargetCaId }).Distinct().ToList();
        var caNames = await _db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(c => caIds.Contains(c.Id)).Select(c => new { c.Id, c.Name }).ToDictionaryAsync(c => c.Id, c => c.Name, cancellationToken);
        var signingIds = runs.Where(r => r.TargetSigningProfileId != null).Select(r => r.TargetSigningProfileId!.Value).Distinct().ToList();
        var signingNames = await _db.SigningProfiles.AsNoTracking()
            .Where(p => signingIds.Contains(p.Id)).Select(p => new { p.Id, p.Name }).ToDictionaryAsync(p => p.Id, p => p.Name, cancellationToken);
        return runs.Select(run => new BulkReissueView
        {
            Id = run.Id,
            SourceCaId = run.SourceCaId,
            SourceCaName = caNames.GetValueOrDefault(run.SourceCaId),
            TargetCaId = run.TargetCaId,
            TargetCaName = caNames.GetValueOrDefault(run.TargetCaId),
            TargetSigningProfileId = run.TargetSigningProfileId,
            TargetSigningProfileName = run.TargetSigningProfileId is Guid signing ? signingNames.GetValueOrDefault(signing) : null,
            Filters = ParametersOf(run).Filters,
            RevokeSuperseded = run.RevokeSuperseded,
            NotifyHolders = run.NotifyHolders,
            CertificatesPerMinute = run.CertificatesPerMinute,
            State = run.State,
            Selected = run.Selected,
            WouldReissue = run.WouldReissue,
            Refused = run.PlanRefused,
            LeftToClient = run.LeftToClient,
            Reissued = run.Reissued,
            RunRefused = run.RunRefused,
            Skipped = run.Skipped,
            Failed = run.Failed,
            Remaining = run.StartedAt == null ? 0 : Math.Max(0, run.WouldReissue - run.Reissued - run.RunRefused - run.Skipped - run.Failed),
            PlanTotals = withTotals && run.PlanTotalsJson != null ? ReadTotals(run.PlanTotalsJson) : null,
            RunTotals = withTotals && run.RunTotalsJson != null ? ReadTotals(run.RunTotalsJson) : null,
            CreatedAt = run.CreatedAt,
            CreatedBy = run.CreatedBy,
            PlannedAt = run.PlannedAt,
            RunnableUntil = run.State == BulkReissueStates.Planned ? run.PlannedAt + PlanMaxAge : null,
            StartedAt = run.StartedAt,
            StartedBy = run.StartedBy,
            CancelRequestedBy = run.CancelRequestedBy,
            HeartbeatAt = run.HeartbeatAt,
            FinishedAt = run.FinishedAt,
            Error = run.Error,
        }).ToList();
    }

    /// <summary>One certificate of a bulk reissue as the report lists it.</summary>
    public sealed record ReportRow(Guid CertificateId, string? SerialNumber, string? SubjectDN, Guid? CertProfileId, string Plan, string? PlanReason,
        string? Outcome, string? Reason, string? Detail, Guid? NewCertificateId, string? NewSerialNumber, DateTime? ProcessedAt);

    /// <summary>
    /// A page of a bulk reissue's rows, in certificate order, each with its certificate's serial
    /// and subject and its replacement's serial. <paramref name="after"/> is the last certificate
    /// of the page before; the filters narrow by what the plan decided, what the run did, the
    /// reason of either, and the certificate profile.
    /// </summary>
    public async Task<List<ReportRow>> RowsAsync(Guid runId, Guid? after, int take, string? plan = null, string? outcome = null,
        string? reason = null, Guid? certProfileId = null, CancellationToken cancellationToken = default)
    {
        var items = _db.BulkReissueItems.AsNoTracking().Where(i => i.RunId == runId);
        if (after is Guid last)
            items = items.Where(i => i.CertificateId.CompareTo(last) > 0);
        if (!string.IsNullOrWhiteSpace(plan))
            items = items.Where(i => i.Plan == plan);
        if (!string.IsNullOrWhiteSpace(outcome))
            items = outcome == NotReached
                ? items.Where(i => i.Plan == BulkReissuePlanOutcomes.WouldReissue && i.Outcome == null)
                : items.Where(i => i.Outcome == outcome);
        if (!string.IsNullOrWhiteSpace(reason))
            items = items.Where(i => i.PlanReason == reason || i.Reason == reason);
        if (certProfileId is Guid profile)
            items = items.Where(i => i.CertProfileId == profile);

        var page = await items.OrderBy(i => i.CertificateId).Take(Math.Clamp(take, 1, 1000)).ToListAsync(cancellationToken);
        var ids = page.Select(i => i.CertificateId).Concat(page.Where(i => i.NewCertificateId != null).Select(i => i.NewCertificateId!.Value)).ToList();
        var certificates = await _db.Certificates.AsNoTracking()
            .Where(c => ids.Contains(c.CertificateId))
            .Select(c => new { c.CertificateId, c.SerialNumber, c.SubjectDN })
            .ToDictionaryAsync(c => c.CertificateId, cancellationToken);
        return page.Select(i =>
        {
            certificates.TryGetValue(i.CertificateId, out var certificate);
            var replacement = i.NewCertificateId is Guid newId && certificates.TryGetValue(newId, out var found) ? found : null;
            return new ReportRow(i.CertificateId, certificate?.SerialNumber, certificate?.SubjectDN, i.CertProfileId, i.Plan, i.PlanReason,
                i.Outcome, i.Reason, i.Detail, i.NewCertificateId, replacement?.SerialNumber, i.ProcessedAt);
        }).ToList();
    }

    /// <summary>The header of the report's CSV.</summary>
    public const string CsvHeader = "serial,subject,planned,planReason,outcome,reason,detail,newSerial,processedAt";

    /// <summary>
    /// Writes the report of a bulk reissue as CSV, every row of the plan, page by page: serial,
    /// subject, what the plan decided and why, what the run did and why, and the new serial. A
    /// certificate the plan would reissue that a canceled run did not reach says
    /// <see cref="NotReached"/>. Values are escaped against spreadsheet formulas.
    /// </summary>
    public async Task WriteCsvAsync(Guid runId, Stream output, CancellationToken cancellationToken = default)
    {
        var started = await _db.BulkReissueRuns.AsNoTracking().Where(r => r.Id == runId).Select(r => r.StartedAt).FirstOrDefaultAsync(cancellationToken) != null;
        await using var writer = new StreamWriter(output, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), leaveOpen: true);
        await writer.WriteLineAsync(CsvHeader);
        Guid? after = null;
        while (true)
        {
            var rows = await RowsAsync(runId, after, 1000, cancellationToken: cancellationToken);
            foreach (var row in rows)
            {
                var outcome = row.Outcome ?? (started && row.Plan == BulkReissuePlanOutcomes.WouldReissue ? NotReached : string.Empty);
                await writer.WriteLineAsync(string.Join(',', new[]
                {
                    row.SerialNumber ?? row.CertificateId.ToString(), row.SubjectDN ?? string.Empty, row.Plan, row.PlanReason ?? string.Empty,
                    outcome, row.Reason ?? string.Empty, row.Detail ?? string.Empty, row.NewSerialNumber ?? string.Empty,
                    row.ProcessedAt?.ToString("yyyy-MM-ddTHH:mm:ssZ") ?? string.Empty,
                }.Select(ComplianceReportService.CsvEscape)));
            }
            if (rows.Count < 1000)
                break;
            after = rows[^1].CertificateId;
        }
        await writer.FlushAsync(cancellationToken);
    }
}
