using System.Text.Json.Serialization;

namespace ModularCA.Core.Services;

/// <summary>
/// Generates compliance reports summarizing certificate inventory, algorithm usage,
/// vulnerability findings, expiry forecasts, and CA hierarchy status.
/// </summary>
public interface IComplianceReportService
{
    /// <summary>
    /// Generates a compliance report for the specified time period and optional CA or space scope.
    /// The inventory counts, algorithm distribution and expiry forecast cover end-entity
    /// certificates; CA certificates are counted in <see cref="ComplianceReport.CaCertificates"/>
    /// and are included in the findings, the history and the certificate rows.
    /// </summary>
    /// <param name="request">Report parameters including date range and optional CA filter.</param>
    /// <returns>A populated <see cref="ComplianceReport"/> containing all report sections.</returns>
    Task<ComplianceReport> GenerateReportAsync(ComplianceReportRequest request);

    /// <summary>
    /// Exports a compliance report as a CSV file with one row per certificate in scope, CA
    /// certificates included. Columns: serial, subject, issuer, algorithm, key size, validity dates,
    /// status, health score (empty when not graded), findings count, and type ("CA" or "End entity").
    /// </summary>
    /// <param name="report">The compliance report to export.</param>
    /// <returns>UTF-8 encoded CSV bytes including a header row.</returns>
    Task<byte[]> ExportCsvAsync(ComplianceReport report);
}

/// <summary>
/// Parameters for generating a compliance report. An unknown member is refused, so a scope key
/// from before 0.4.0 cannot read as no scope and widen the report to the whole instance.
/// </summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public class ComplianceReportRequest
{
    /// <summary>Start of the reporting period (UTC). Applies to issuance and revocation history.</summary>
    public DateTime FromDate { get; set; }

    /// <summary>End of the reporting period (UTC). Applies to issuance and revocation history.</summary>
    public DateTime ToDate { get; set; }

    /// <summary>Optional CA identifier to restrict the report to a single certificate authority.</summary>
    public Guid? CaId { get; set; }

    /// <summary>Optional space identifier to restrict the report to the certificates its CAs issued.</summary>
    public Guid? SpaceId { get; set; }
}

/// <summary>
/// Full compliance report containing all report sections.
/// </summary>
public class ComplianceReport
{
    /// <summary>UTC timestamp when the report was generated.</summary>
    public DateTime GeneratedAt { get; set; } = DateTime.UtcNow;

    /// <summary>Start of the reporting period.</summary>
    public DateTime FromDate { get; set; }

    /// <summary>End of the reporting period.</summary>
    public DateTime ToDate { get; set; }

    /// <summary>CA identifier if the report was scoped to a single CA, otherwise null.</summary>
    public Guid? CaId { get; set; }

    /// <summary>End-entity certificate counts (total, active, expired, revoked); CA certificates are not in them.</summary>
    public CertificateInventory Inventory { get; set; } = new();

    /// <summary>CA certificate counts, kept apart from <see cref="Inventory"/>.</summary>
    public CertificateInventory CaCertificates { get; set; } = new();

    /// <summary>Distribution of end-entity certificates by algorithm and key size.</summary>
    public List<AlgorithmDistributionEntry> AlgorithmDistribution { get; set; } = new();

    /// <summary>Vulnerability counts grouped by severity and type.</summary>
    public VulnerabilitySummary VulnerabilitySummary { get; set; } = new();

    /// <summary>Active policy violations detected across certificates, CA certificates included.</summary>
    public List<PolicyViolationEntry> PolicyViolations { get; set; } = new();

    /// <summary>Counts of active end-entity certificates expiring within various forecast windows.</summary>
    public ExpiryForecast ExpiryForecast { get; set; } = new();

    /// <summary>Certificates revoked during the reporting period, CA certificates included.</summary>
    public List<RevocationHistoryEntry> RevocationHistory { get; set; } = new();

    /// <summary>Certificates issued during the reporting period, CA certificates included.</summary>
    public List<IssuanceHistoryEntry> IssuanceHistory { get; set; } = new();

    /// <summary>Certificate authorities and their current status.</summary>
    public List<CaHierarchyEntry> CaHierarchy { get; set; } = new();

    /// <summary>Flat list of all certificates in scope, CA certificates included, used for CSV export.</summary>
    public List<CertificateReportRow> CertificateRows { get; set; } = new();
}

/// <summary>
/// Certificate counts by state. Each certificate is in exactly one of Active, Expired and Revoked,
/// so they add up to Total.
/// </summary>
public class CertificateInventory
{
    /// <summary>Number of certificates counted.</summary>
    public int Total { get; set; }

    /// <summary>Certificates that are not revoked and have not expired.</summary>
    public int Active { get; set; }

    /// <summary>Certificates that are not revoked and whose NotAfter date has passed.</summary>
    public int Expired { get; set; }

    /// <summary>Certificates that have been revoked.</summary>
    public int Revoked { get; set; }
}

/// <summary>
/// A single entry in the algorithm distribution breakdown.
/// </summary>
public class AlgorithmDistributionEntry
{
    /// <summary>Algorithm name (e.g. RSA, ECDSA, Ed25519).</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>Key size or curve name (e.g. 2048, 4096, P-256); empty for an algorithm named by its parameter set, such as ML-DSA-65 or Ed25519.</summary>
    public string KeySize { get; set; } = string.Empty;

    /// <summary>Number of certificates using this combination.</summary>
    public int Count { get; set; }
}

/// <summary>
/// Aggregated vulnerability counts.
/// </summary>
public class VulnerabilitySummary
{
    /// <summary>Counts by severity level (e.g. Critical, Warning, Info).</summary>
    public Dictionary<string, int> BySeverity { get; set; } = new();

    /// <summary>Counts by vulnerability type (e.g. WeakKey, DeprecatedAlgorithm).</summary>
    public Dictionary<string, int> ByType { get; set; } = new();

    /// <summary>Total number of unresolved vulnerabilities.</summary>
    public int TotalUnresolved { get; set; }
}

/// <summary>
/// An active policy violation found on a certificate.
/// </summary>
public class PolicyViolationEntry
{
    /// <summary>Serial number of the affected certificate.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Subject DN of the affected certificate.</summary>
    public string SubjectDN { get; set; } = string.Empty;

    /// <summary>Type of the violation (mirrors the vulnerability type).</summary>
    public string ViolationType { get; set; } = string.Empty;

    /// <summary>Severity of the violation.</summary>
    public string Severity { get; set; } = string.Empty;

    /// <summary>Human-readable description of the violation.</summary>
    public string Description { get; set; } = string.Empty;
}

/// <summary>
/// Counts of certificates expiring within various time windows from now.
/// </summary>
public class ExpiryForecast
{
    /// <summary>Certificates expiring within 30 days.</summary>
    public int Within30Days { get; set; }

    /// <summary>Certificates expiring within 60 days.</summary>
    public int Within60Days { get; set; }

    /// <summary>Certificates expiring within 90 days.</summary>
    public int Within90Days { get; set; }

    /// <summary>Certificates expiring within 180 days.</summary>
    public int Within180Days { get; set; }

    /// <summary>Certificates expiring within 365 days.</summary>
    public int Within365Days { get; set; }
}

/// <summary>
/// A certificate that was revoked during the reporting period.
/// </summary>
public class RevocationHistoryEntry
{
    /// <summary>Serial number of the revoked certificate.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Subject DN of the revoked certificate.</summary>
    public string SubjectDN { get; set; } = string.Empty;

    /// <summary>Issuer of the revoked certificate.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Date the certificate was revoked.</summary>
    public DateTime? RevocationDate { get; set; }

    /// <summary>Reason for revocation.</summary>
    public string RevocationReason { get; set; } = string.Empty;

    /// <summary>Whether the certificate is a CA certificate.</summary>
    public bool IsCA { get; set; }
}

/// <summary>
/// A certificate issued during the reporting period.
/// </summary>
public class IssuanceHistoryEntry
{
    /// <summary>Serial number of the issued certificate.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Subject DN of the issued certificate.</summary>
    public string SubjectDN { get; set; } = string.Empty;

    /// <summary>Issuer of the certificate.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Date the certificate became valid (X.509 notBefore).</summary>
    public DateTime NotBefore { get; set; }

    /// <summary>Date the certificate expires.</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>Whether the certificate is a CA certificate.</summary>
    public bool IsCA { get; set; }
}

/// <summary>
/// A certificate authority entry in the CA hierarchy section.
/// </summary>
public class CaHierarchyEntry
{
    /// <summary>Unique identifier of the CA.</summary>
    public Guid CaId { get; set; }

    /// <summary>Display name of the CA.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>CA type: Root, Intermediate, or Issuing.</summary>
    public string Type { get; set; } = string.Empty;

    /// <summary>Whether the CA is currently enabled.</summary>
    public bool IsEnabled { get; set; }

    /// <summary>Parent CA identifier, null for root CAs.</summary>
    public Guid? ParentCaId { get; set; }

    /// <summary>Subject DN of the CA certificate.</summary>
    public string SubjectDN { get; set; } = string.Empty;
}

/// <summary>
/// Flat row representing a single certificate for CSV export.
/// </summary>
public class CertificateReportRow
{
    /// <summary>Certificate serial number.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Subject distinguished name.</summary>
    public string SubjectDN { get; set; } = string.Empty;

    /// <summary>Issuer distinguished name.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Key algorithm (e.g. RSA, ECDSA).</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>Key size or curve name; empty for an algorithm named by its parameter set.</summary>
    public string KeySize { get; set; } = string.Empty;

    /// <summary>Certificate validity start date.</summary>
    public DateTime NotBefore { get; set; }

    /// <summary>Certificate expiry date.</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>Current status: Active, Expired, or Revoked.</summary>
    public string Status { get; set; } = string.Empty;

    /// <summary>Health score from 0 to 100; null when the certificate is not graded (revoked) or its score could not be computed.</summary>
    public int? HealthScore { get; set; }

    /// <summary>Number of unresolved vulnerabilities.</summary>
    public int VulnerabilityCount { get; set; }

    /// <summary>Whether the certificate is a CA certificate.</summary>
    public bool IsCA { get; set; }
}
