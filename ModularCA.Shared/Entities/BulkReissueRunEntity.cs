using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// One bulk reissue of a CA's certificates: the plan (which certificates, to which CA, with
/// which options, and what each would do) and, once it is run, the run of exactly that plan.
/// A plan that is never run stays a row in <see cref="BulkReissueStates.Planned"/> or
/// <see cref="BulkReissueStates.Canceled"/>. The per-certificate rows are
/// <see cref="BulkReissueItemEntity"/>; the totals here are counted from them.
/// </summary>
[Table("BulkReissueRuns")]
public class BulkReissueRunEntity
{
    /// <summary>The row id (UUID version 7): the plan id and the run id are the same.</summary>
    [Key]
    public Guid Id { get; set; } = Guid.CreateVersion7();

    /// <summary>The CA whose certificates are reissued.</summary>
    public Guid SourceCaId { get; set; }

    /// <summary>The CA that signs the replacements: the source CA itself, or another CA of the same space.</summary>
    public Guid TargetCaId { get; set; }

    /// <summary>
    /// The signing profile of the target CA every replacement is issued under, when the target
    /// is another CA. Null when the target is the source CA: each certificate keeps its own.
    /// </summary>
    public Guid? TargetSigningProfileId { get; set; }

    /// <summary>The space of both CAs; null for instance CAs.</summary>
    public Guid? SpaceId { get; set; }

    /// <summary>
    /// What the plan was asked with beyond the columns here (<c>BulkReissueParameters</c>, JSON):
    /// the selection filters as they were posted, and the certificate and signing profiles the
    /// administrator who asked may not use.
    /// </summary>
    public string ParametersJson { get; set; } = "{}";

    /// <summary>Whether each replaced certificate is revoked as superseded once its replacement is issued.</summary>
    public bool RevokeSuperseded { get; set; }

    /// <summary>Whether a notification is sent for each certificate reissued, and to the account that holds it.</summary>
    public bool NotifyHolders { get; set; }

    /// <summary>The pace of the run: at most this many certificates in a minute.</summary>
    public int CertificatesPerMinute { get; set; }

    /// <summary>One of <see cref="BulkReissueStates"/>.</summary>
    [Required]
    [MaxLength(20)]
    public string State { get; set; } = BulkReissueStates.Planning;

    /// <summary>Live certificates the selection matched; counted while the plan is computed.</summary>
    public int Selected { get; set; }

    /// <summary>Of those, how many the plan would reissue.</summary>
    public int WouldReissue { get; set; }

    /// <summary>Of those, how many the plan refuses.</summary>
    public int PlanRefused { get; set; }

    /// <summary>Of those, how many are left to their holder's client.</summary>
    public int LeftToClient { get; set; }

    /// <summary>Certificates the run reissued.</summary>
    public int Reissued { get; set; }

    /// <summary>Certificates the plan would reissue that issuance refused when the run reached them.</summary>
    public int RunRefused { get; set; }

    /// <summary>Certificates the run skipped because they changed after the plan: revoked, expired, retired or already reissued.</summary>
    public int Skipped { get; set; }

    /// <summary>Certificates the run could not reissue for a reason that is not a refusal: an error.</summary>
    public int Failed { get; set; }

    /// <summary>The plan's totals by reason and by certificate profile (<c>BulkReissueTotals</c>, JSON); null while it is computed.</summary>
    public string? PlanTotalsJson { get; set; }

    /// <summary>The run's totals by outcome, reason and certificate profile (<c>BulkReissueTotals</c>, JSON); null until the run ends.</summary>
    public string? RunTotalsJson { get; set; }

    /// <summary>The last certificate the plan examined, so that a plan interrupted by a restart continues after it.</summary>
    public Guid? PlanCursor { get; set; }

    /// <summary>When the plan was asked for.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>The account that asked for the plan.</summary>
    public Guid? CreatedByUserId { get; set; }

    /// <summary>Its name, as the audit names it.</summary>
    [MaxLength(255)]
    public string? CreatedBy { get; set; }

    /// <summary>When the plan was complete.</summary>
    public DateTime? PlannedAt { get; set; }

    /// <summary>When the run was started.</summary>
    public DateTime? StartedAt { get; set; }

    /// <summary>The account that started the run.</summary>
    public Guid? StartedByUserId { get; set; }

    /// <summary>Its name.</summary>
    [MaxLength(255)]
    public string? StartedBy { get; set; }

    /// <summary>When a cancel was asked for.</summary>
    public DateTime? CancelRequestedAt { get; set; }

    /// <summary>Who asked.</summary>
    [MaxLength(255)]
    public string? CancelRequestedBy { get; set; }

    /// <summary>When the worker last wrote progress; a run whose worker is gone stops moving this.</summary>
    public DateTime? HeartbeatAt { get; set; }

    /// <summary>
    /// Since when the run has revoked superseded certificates that no CRL of its own carries
    /// yet. The run regenerates the CRL once for many revocations and clears this; null when
    /// nothing waits.
    /// </summary>
    public DateTime? CrlPendingSince { get; set; }

    /// <summary>When the run, or a plan that was never run, reached its final state.</summary>
    public DateTime? FinishedAt { get; set; }

    /// <summary>Why the plan or the run failed, when it did.</summary>
    [MaxLength(1000)]
    public string? Error { get; set; }

    /// <summary>The per-certificate rows.</summary>
    public virtual ICollection<BulkReissueItemEntity> Items { get; set; } = new List<BulkReissueItemEntity>();
}

/// <summary>The states of a <see cref="BulkReissueRunEntity"/>.</summary>
public static class BulkReissueStates
{
    /// <summary>The plan is being computed in the background.</summary>
    public const string Planning = "Planning";

    /// <summary>The plan is complete and can be run or discarded.</summary>
    public const string Planned = "Planned";

    /// <summary>The run is under way, or waits for a worker to continue it.</summary>
    public const string Running = "Running";

    /// <summary>A cancel was asked for; the worker ends the run after the certificate it is on.</summary>
    public const string Canceling = "Canceling";

    /// <summary>The run reached every certificate of the plan.</summary>
    public const string Completed = "Completed";

    /// <summary>The plan was discarded, or the run was canceled before it reached every certificate.</summary>
    public const string Canceled = "Canceled";

    /// <summary>The plan could not be computed.</summary>
    public const string Failed = "Failed";

    /// <summary>The states in which a run holds its source CA: no second run starts while one is in either.</summary>
    public static readonly IReadOnlyList<string> Active = [Running, Canceling];
}
