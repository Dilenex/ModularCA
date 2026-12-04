using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// One certificate of a bulk reissue (<see cref="BulkReissueRunEntity"/>): what the plan said
/// about it and, once the run reached it, what happened. The row holds identifiers and short
/// codes only; the serial and the subject are read from the certificate's own row, which is
/// never deleted, so a run over a million certificates is a million short rows.
/// </summary>
[Table("BulkReissueItems")]
public class BulkReissueItemEntity
{
    /// <summary>The plan and run the row belongs to.</summary>
    public Guid RunId { get; set; }

    /// <summary>The certificate. With <see cref="RunId"/> it is the key, and the order rows are read in.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>The run of <see cref="RunId"/>.</summary>
    [ForeignKey(nameof(RunId))]
    public BulkReissueRunEntity? Run { get; set; }

    /// <summary>The certificate profile the certificate was issued under, for the totals by profile.</summary>
    public Guid? CertProfileId { get; set; }

    /// <summary>What the plan decided: one of <see cref="BulkReissuePlanOutcomes"/>.</summary>
    [Required]
    [MaxLength(16)]
    public string Plan { get; set; } = BulkReissuePlanOutcomes.WouldReissue;

    /// <summary>Why the plan refused it or left it to its client: one of <c>BulkReissueReasons</c>; null when it would be reissued.</summary>
    [MaxLength(32)]
    public string? PlanReason { get; set; }

    /// <summary>What the run did: one of <see cref="BulkReissueRunOutcomes"/>; null while the run has not reached it, and for a row the plan did not select for reissue.</summary>
    [MaxLength(16)]
    public string? Outcome { get; set; }

    /// <summary>Why the run refused, skipped or failed it: one of <c>BulkReissueReasons</c>.</summary>
    [MaxLength(32)]
    public string? Reason { get; set; }

    /// <summary>The refusal or the error in words, cut to fit, for a row that was refused or failed.</summary>
    [MaxLength(DetailMaxLength)]
    public string? Detail { get; set; }

    /// <summary>The certificate that replaced it.</summary>
    public Guid? NewCertificateId { get; set; }

    /// <summary>When the run reached it.</summary>
    public DateTime? ProcessedAt { get; set; }

    /// <summary>The longest <see cref="Detail"/> kept.</summary>
    public const int DetailMaxLength = 400;
}

/// <summary>What a bulk reissue plan decides for one certificate.</summary>
public static class BulkReissuePlanOutcomes
{
    /// <summary>Every check issuance makes passed: the run reissues it.</summary>
    public const string WouldReissue = "WouldReissue";

    /// <summary>A check refused it; the reason says which.</summary>
    public const string Refused = "Refused";

    /// <summary>Its holder's client renews it, and a certificate issued here would not reach it.</summary>
    public const string LeftToClient = "LeftToClient";
}

/// <summary>What a bulk reissue run did with one certificate the plan would reissue.</summary>
public static class BulkReissueRunOutcomes
{
    /// <summary>A replacement was issued.</summary>
    public const string Reissued = "Reissued";

    /// <summary>Issuance refused it when the run reached it, though the plan had passed it.</summary>
    public const string Refused = "Refused";

    /// <summary>It changed after the plan (revoked, expired, retired, already reissued) and was left alone.</summary>
    public const string Skipped = "Skipped";

    /// <summary>An error that is not a refusal stopped it.</summary>
    public const string Failed = "Failed";
}
