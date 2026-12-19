namespace ModularCA.Shared.Models.Crl;

/// <summary>
/// One CA key's CRL as the Distribution page and System Health show it: the CA, its full CRL
/// schedule, and the full CRL it last published, read from the stored row. A CA in a re-key
/// overlap has a second row for the earlier key, which still publishes CRLs; a retired key has
/// none, because its last CRL is final.
/// </summary>
public class CaCrlStatusDto
{
    /// <summary>The CA's id.</summary>
    public Guid CaId { get; set; }

    /// <summary>The CA's name.</summary>
    public string CaName { get; set; } = string.Empty;

    /// <summary>False when the CA is disabled. Its CRL still counts: what it issued is still relied on.</summary>
    public bool CaEnabled { get; set; }

    /// <summary>
    /// False when the CA's CRL protocol is switched off in its protocol configuration, so no CRL
    /// is served for it whatever its schedule does.
    /// </summary>
    public bool CrlServed { get; set; } = true;

    /// <summary>The CA certificate the CRL is kept under: the CA's current one, or the head of the earlier key.</summary>
    public Guid CaCertificateId { get; set; }

    /// <summary>That certificate's serial number, which the CRL download addresses.</summary>
    public string? CaCertificateSerial { get; set; }

    /// <summary>When that certificate expires.</summary>
    public DateTime? CaCertificateNotAfter { get; set; }

    /// <summary>Null for the CA's active key; the generation number of an earlier key that still answers revocation.</summary>
    public int? KeyGeneration { get; set; }

    /// <summary>The full CRL schedule that signs this CRL, or null when there is none.</summary>
    public Guid? ScheduleId { get; set; }

    /// <summary>That schedule's name.</summary>
    public string? ScheduleName { get; set; }

    /// <summary>Whether that schedule is on; null with no schedule.</summary>
    public bool? ScheduleEnabled { get; set; }

    /// <summary>That schedule's cron expression.</summary>
    public string? UpdateInterval { get; set; }

    /// <summary>When that schedule runs next, if it is on.</summary>
    public DateTime? NextRunUtc { get; set; }

    /// <summary>How many full schedules the CA certificate has; more than one was accepted before 0.4.7.</summary>
    public int FullScheduleCount { get; set; }

    /// <summary>Whether a delta CRL is configured: a delta schedule, or a full one with a delta interval.</summary>
    public bool HasDelta { get; set; }

    /// <summary>The number of the current full CRL, or null when none was published.</summary>
    public long? CrlNumber { get; set; }

    /// <summary>How many revoked serials the current full CRL lists.</summary>
    public int? EntryCount { get; set; }

    /// <summary>The current full CRL's thisUpdate: when it was published.</summary>
    public DateTime? ThisUpdate { get; set; }

    /// <summary>The current full CRL's nextUpdate: until when relying parties accept it.</summary>
    public DateTime? NextUpdate { get; set; }

    /// <summary>The number of the current delta CRL, or null when no delta CRL was published.</summary>
    public long? DeltaCrlNumber { get; set; }

    /// <summary>The current delta CRL's nextUpdate, or null when no delta CRL was published.</summary>
    public DateTime? DeltaNextUpdate { get; set; }

    /// <summary>When the schedule's last run started, or null when it has not run (or has no schedule).</summary>
    public DateTime? LastRunUtc { get; set; }

    /// <summary>How the schedule's last run ended: <c>success</c>, <c>failed</c>, <c>cancelled</c> or <c>skipped</c>; null when it has not run.</summary>
    public string? LastRunResult { get; set; }

    /// <summary>
    /// The last run's error, truncated, when it failed, and only for a caller who manages the CA
    /// (<c>ca.manage</c> on it); null otherwise, <see cref="LastRunResult"/> still saying it failed.
    /// </summary>
    public string? LastRunError { get; set; }

    /// <summary>
    /// The CRL distribution point the CA writes into the certificates it issues,
    /// <c>{public base URL}/crl/{label}</c>; null when the CA has no public base URL.
    /// </summary>
    public string? DistributionPointUrl { get; set; }
}
