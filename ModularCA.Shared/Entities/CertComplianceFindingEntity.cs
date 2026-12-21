using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// Records a compliance finding detected during automated certificate scanning.
/// Each row ties a specific finding type (weak key, deprecated algorithm, etc.) to a
/// certificate and tracks its state: open, accepted (a person accepted the risk, the row stays
/// unresolved and the scan raises no alert for it) or closed (<see cref="IsResolved"/>, set by the
/// scan when the problem is gone, or by the resolve endpoint before 0.4.7).
/// </summary>
[Table("CertComplianceFindings")]
public class CertComplianceFindingEntity
{
    /// <summary>Unique identifier for this compliance finding.</summary>
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>Foreign key to the certificate this finding relates to.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>Severity level: Critical, Warning, or Info.</summary>
    [MaxLength(50)]
    public string Severity { get; set; } = "Warning";

    /// <summary>
    /// Finding type identifier such as WeakKey, DeprecatedAlgorithm,
    /// OverLongValidity, MissingSANs, ExpiringWithoutRenewal, or WildcardCert, which the scan
    /// raises, or RenewedFromRevoked and SharesCompromisedKey, which a revocation raises on the
    /// certificates renewed from the one revoked and on those of its key (<c>RenewalFlags</c>).
    /// </summary>
    [MaxLength(255)]
    public string Type { get; set; } = string.Empty;

    /// <summary>
    /// The certificate whose revocation raised the finding, for a finding a revocation raises
    /// (<c>RenewedFromRevoked</c>, <c>SharesCompromisedKey</c>); null for a finding the scan raises.
    /// Shown only to a reader who may see that certificate; the description never names it.
    /// </summary>
    public Guid? SourceCertificateId { get; set; }

    /// <summary>Human-readable description of the finding.</summary>
    [MaxLength(500)]
    public string Description { get; set; } = string.Empty;

    /// <summary>UTC timestamp when the finding was first detected.</summary>
    public DateTime DetectedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Whether this finding is closed. From 0.4.7 only the compliance scan closes a finding, when
    /// its problem is gone or its certificate is no longer active; rows a person resolved before
    /// then stay closed as history.
    /// </summary>
    public bool IsResolved { get; set; } = false;

    /// <summary>UTC timestamp when the finding was closed.</summary>
    public DateTime? ResolvedAt { get; set; }

    /// <summary>
    /// When a person accepted the finding, or null. An accepted finding stays unresolved: the scan
    /// still judges it, does not raise it again and sends no alert for it until
    /// <see cref="AcceptedUntil"/> passes.
    /// </summary>
    public DateTime? AcceptedAt { get; set; }

    /// <summary>The user who accepted the finding.</summary>
    public Guid? AcceptedByUserId { get; set; }

    /// <summary>The username of <see cref="AcceptedByUserId"/> when they accepted it, kept as it was then.</summary>
    [MaxLength(255)]
    public string? AcceptedByUsername { get; set; }

    /// <summary>Why the finding was accepted; required when accepting, at most 500 characters.</summary>
    [MaxLength(500)]
    public string? AcceptReason { get; set; }

    /// <summary>
    /// When the acceptance ends, or null for no end. Once it passes the finding counts as open
    /// again, and the next scan clears the acceptance and alerts again for a critical one.
    /// </summary>
    public DateTime? AcceptedUntil { get; set; }

    /// <summary>
    /// True when the finding is unresolved and accepted at <paramref name="now"/>: accepted with no
    /// end date or one still ahead. Written as an expression so list queries can translate it.
    /// </summary>
    public static System.Linq.Expressions.Expression<Func<CertComplianceFindingEntity, bool>> IsAcceptedAt(DateTime now)
        => f => !f.IsResolved && f.AcceptedAt != null && (f.AcceptedUntil == null || f.AcceptedUntil > now);

    /// <summary>True when the finding is unresolved and not accepted at <paramref name="now"/>; see <see cref="IsAcceptedAt"/>.</summary>
    public static System.Linq.Expressions.Expression<Func<CertComplianceFindingEntity, bool>> IsOpenAt(DateTime now)
        => f => !f.IsResolved && (f.AcceptedAt == null || (f.AcceptedUntil != null && f.AcceptedUntil <= now));
}
