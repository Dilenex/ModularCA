using ModularCA.Core.Helpers;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using System.Text.Json;

namespace ModularCA.Core.Services.SchedulerJobs;

/// <summary>
/// Scheduled job that scans all active (non-revoked, non-expired) certificates for
/// security vulnerabilities and compliance issues. Findings include weak RSA keys,
/// deprecated signature algorithms, over-long validity periods, missing SANs on TLS
/// server certificates, certificates expiring without a renewal request, wildcard
/// certificates, and, when the certificate policy is enforced and has sunset rules, certificates
/// that stay valid after the sunset of their algorithm. Where a scope is in PQC Only mode, it
/// also raises a critical <see cref="PqcOnlyBreachScan.FindingType"/> finding for each live
/// certificate that breaks the mode's guarantee (<see cref="PqcOnlyBreachScan"/>), with an alert.
/// The scan is idempotent: duplicate
/// findings are not created, and findings for certificates that are no longer active are
/// automatically resolved.
///
/// Inherits <see cref="SingletonCronJob"/> so the base class owns past-due math against
/// <c>ComplianceScan.Schedule</c>, missed-run policy, timeout enforcement,
/// metrics, and <c>SchedulerJobStates</c> persistence — the body below is purely the
/// per-tick scan work. The <c>RunAsync(ct)</c> entry point is retained as the
/// operator-facing manual-run path: <c>SchedulerJobRegistry.RunNowAsync</c> calls it
/// directly when an operator clicks "Run Now" in the admin Schedules page — bypassing
/// the cron past-due gate that <see cref="SingletonCronJob.TickAsync"/> evaluates so the
/// work fires immediately regardless of schedule.
/// </summary>
public class ComplianceScanJob : SingletonCronJob
{
    private readonly ModularCADbContext _db;
    private readonly ISecurityAlertService _alerts;
    private readonly SystemConfig _config;
    private readonly ILogger<ComplianceScanJob> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="ComplianceScanJob"/> class.
    /// </summary>
    /// <param name="serviceProvider">Root service provider used by the base class to scope per-tick dependencies.</param>
    /// <param name="db">Database context for querying certificates and storing findings.</param>
    /// <param name="alerts">Security alert service for raising critical-level alerts.</param>
    /// <param name="config">System configuration containing compliance scan settings.</param>
    /// <param name="logger">Logger instance.</param>
    /// <param name="runner">Shared <see cref="SchedulerJobRunner"/> coordinator for singleton execution and metrics.</param>
    public ComplianceScanJob(
        IServiceProvider serviceProvider,
        ModularCADbContext db,
        ISecurityAlertService alerts,
        SystemConfig config,
        ILogger<ComplianceScanJob> logger,
        SchedulerJobRunner runner)
        : base(serviceProvider, logger, config, runner)
    {
        _db = db;
        _alerts = alerts;
        _config = config;
        _logger = logger;
    }

    /// <inheritdoc />
    public override string Name => "Compliance";

    /// <summary>
    /// Cron expression for the certificate compliance scan. Returns
    /// <see cref="string.Empty"/> when the scan is disabled, which the base
    /// <see cref="SingletonCronJob.TickAsync"/> treats as "skip without state write".
    /// </summary>
    protected override string CronExpression =>
        _config.ComplianceScan.Enabled
            ? _config.ComplianceScan.Schedule
            : string.Empty;

    /// <summary>
    /// Manual-run shim. <c>SchedulerJobRegistry.RunNowAsync</c> calls this when an
    /// operator clicks "Run Now" for this job — bypassing the cron past-due gate that
    /// <see cref="SingletonCronJob.TickAsync"/> evaluates so the work fires immediately
    /// regardless of schedule. The protected <see cref="ExecuteAsync"/> body is invoked
    /// directly.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken) => ExecuteAsync(cancellationToken);

    /// <summary>
    /// Executes the certificate compliance scan. Loads all active certificates,
    /// parses each one via BouncyCastle, checks for known vulnerability patterns,
    /// and persists findings. Old findings for inactive certificates are auto-resolved.
    /// Critical findings trigger security alerts via <see cref="ISecurityAlertService"/>.
    /// </summary>
    /// <param name="cancellationToken">Token to signal cancellation of the operation.</param>
    protected override async Task ExecuteAsync(CancellationToken cancellationToken)
    {
        // CronExpression already short-circuits when the scan is disabled. The check
        // here is defense-in-depth for the manual-run RunAsync path which bypasses
        // the cron evaluation in the base class.
        var scanConfig = _config.ComplianceScan;
        if (!scanConfig.Enabled)
            return;

        // Compliance scans sweep every active cert; on large installs
        // the initial materialisation can exceed the 30s default command timeout.
        if (_db.Database.IsRelational())
            _db.Database.SetCommandTimeout(TimeSpan.FromMinutes(5));

        _logger.LogInformation("Starting certificate compliance scan");

        var now = TimeProvider.GetUtcNow().UtcDateTime;

        // Load all active (non-revoked, non-expired) certificates
        var activeCerts = await _db.Certificates
            .AsNoTracking()
            .Where(c => !c.Revoked && c.NotAfter > now)
            .ToListAsync(cancellationToken);

        // Load existing unresolved findings to avoid duplicates
        var existingFindings = await _db.CertComplianceFindings
            .Where(v => !v.IsResolved)
            .ToListAsync(cancellationToken);

        var activeCertIds = activeCerts.Select(c => c.CertificateId).ToHashSet();

        // Auto-resolve findings for certificates that are no longer active
        await AutoResolveStaleFindings(existingFindings, activeCertIds, now, cancellationToken);

        // Build lookup of existing unresolved findings by (CertificateId, Type)
        var existingLookup = existingFindings
            .Where(f => !f.IsResolved)
            .GroupBy(f => (f.CertificateId, f.Type))
            .ToDictionary(g => g.Key, g => g.First());

        // Load renewal request certificate IDs for expiring-without-renewal check
        var renewalCertIds = await _db.CertificateRequests
            .AsNoTracking()
            .Where(r => r.RenewalOfCertificateId != null && r.Status != "Rejected")
            .Select(r => r.RenewalOfCertificateId!.Value)
            .Distinct()
            .ToListAsync(cancellationToken);
        var renewalSet = renewalCertIds.ToHashSet();

        // The certificates a CA issues to itself (OCSP responder, timestamp signer, CMP signer).
        var infrastructure = await InfrastructureCertificates.LoadAsync(_db, null, cancellationToken);

        // Findings an earlier scan raised against a CA or infrastructure certificate, under a rule
        // that no longer applies to it, are closed here so nobody has to resolve them by hand.
        await AutoResolveExemptFindings(existingFindings, activeCerts, infrastructure, now, cancellationToken);

        // Sunset rules count only while the policy that holds them is enforced at issuance.
        IReadOnlyList<AlgorithmSunsetRule> sunsetRules = _config.CertPolicy.Enabled
            ? AlgorithmSunsetRule.ParseAll(_config.CertPolicy.AlgorithmSunsetRules)
            : [];
        var analyzed = new HashSet<Guid>();
        var outlivingSunset = new HashSet<Guid>();

        int newFindings = 0;
        int changedFindings = 0;

        foreach (var cert in activeCerts)
        {
            // Per-cert isolation: a single malformed cert shouldn't poison the rest of the
            // scan. The per-tick failure path (DB outage, etc.) still propagates.
            try
            {
                var findings = AnalyzeCertificate(cert, scanConfig, now, renewalSet, infrastructure.Contains(cert), sunsetRules);
                analyzed.Add(cert.CertificateId);
                foreach (var finding in findings)
                {
                    var key = (cert.CertificateId, finding.Type);
                    if (finding.Type == OutlivesSunsetType)
                        outlivingSunset.Add(cert.CertificateId);
                    if (existingLookup.TryGetValue(key, out var reported))
                    {
                        // Already reported and unresolved. A sunset finding names the rule's date, which may have moved.
                        if (finding.Type == OutlivesSunsetType && reported.Description != finding.Description)
                        {
                            reported.Description = finding.Description;
                            changedFindings++;
                        }
                        continue;
                    }

                    _db.CertComplianceFindings.Add(finding);
                    newFindings++;

                    // Raise security alerts for critical findings
                    if (finding.Severity == AlertSeverity.Critical)
                    {
                        await RaiseCriticalAlert(cert, finding);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex,
                    "Failed to analyze certificate {CertId} ({Subject})",
                    cert.CertificateId, cert.SubjectDN);
            }
        }

        changedFindings += ResolveSunsetFindingsNoRuleCovers(existingFindings, analyzed, outlivingSunset, now);

        var breaches = await new PqcOnlyBreachScan(_db).JudgeAsync(activeCerts, cancellationToken);
        var (newBreaches, changedBreaches) = await RecordPqcOnlyBreachesAsync(breaches, activeCerts, existingFindings, existingLookup, now);
        newFindings += newBreaches;
        changedFindings += changedBreaches;

        if (newFindings > 0 || changedFindings > 0)
            await _db.SaveChangesAsync(cancellationToken);

        if (newFindings > 0)
        {
            _logger.LogInformation(
                "Certificate compliance scan complete: {NewFindings} new finding(s) across {Total} active certificate(s)",
                newFindings, activeCerts.Count);
        }
        else
        {
            _logger.LogInformation(
                "Certificate compliance scan complete: no new findings across {Total} active certificate(s)",
                activeCerts.Count);
        }

        // Update vulnerability gauge metrics by severity
        var unresolvedFindings = await _db.CertComplianceFindings
            .Where(v => !v.IsResolved)
            .ToListAsync(cancellationToken);
        MetricsService.VulnerabilitiesActive.WithLabels("Critical").Set(
            unresolvedFindings.Count(f => f.Severity == AlertSeverity.Critical));
        MetricsService.VulnerabilitiesActive.WithLabels("Warning").Set(
            unresolvedFindings.Count(f => f.Severity == AlertSeverity.Warning));
        MetricsService.VulnerabilitiesActive.WithLabels("Info").Set(
            unresolvedFindings.Count(f => f.Severity == AlertSeverity.Info));
    }

    /// <summary>
    /// True when a BouncyCastle signature algorithm name (<c>SHA-1withRSA</c>, <c>MD5withRSA</c>)
    /// contains any configured deprecated entry, ignoring case and hyphens. BouncyCastle writes
    /// SHA-1 with a hyphen, so without folding hyphens the default entry <c>SHA1WithRSA</c>, and
    /// the console's suggestion <c>SHA1</c>, never matched a SHA-1 certificate. Blank entries are
    /// skipped, since an empty fragment would match every certificate.
    /// </summary>
    /// <param name="sigAlgName">The certificate's signature algorithm name.</param>
    /// <param name="deprecated">The configured deprecated entries.</param>
    internal static bool MatchesDeprecatedAlgorithm(string? sigAlgName, IEnumerable<string>? deprecated)
    {
        if (string.IsNullOrEmpty(sigAlgName) || deprecated == null) return false;
        static string Fold(string s) => s.Replace("-", string.Empty).ToUpperInvariant();
        var name = Fold(sigAlgName);
        return deprecated
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Any(d => name.Contains(Fold(d.Trim()), StringComparison.Ordinal));
    }

    /// <summary>
    /// Analyzes a single certificate for known vulnerability patterns and returns
    /// a list of findings. Parses the raw certificate bytes via BouncyCastle to
    /// inspect key size, signature algorithm, extensions, and validity period.
    /// </summary>
    /// <param name="cert">The certificate entity to analyze.</param>
    /// <param name="scanConfig">Compliance scan configuration thresholds.</param>
    /// <param name="now">Current UTC timestamp for validity calculations.</param>
    /// <param name="renewalSet">Set of certificate IDs that have pending renewal requests.</param>
    /// <param name="infrastructure">
    /// True for a certificate a CA issued to itself (OCSP responder, timestamp signer, CMP signer;
    /// <see cref="InfrastructureCertificates"/>). Its validity period and its names come from the
    /// infrastructure profile, so the over-long validity and missing SAN checks are not made.
    /// </param>
    /// <param name="sunsetRules">
    /// The sunset rules of an enforced certificate policy, or none. With rules, a certificate
    /// that stays valid after the sunset date of its algorithm gets an
    /// <see cref="OutlivesSunsetType"/> finding; with none, the check is not made.
    /// </param>
    /// <returns>List of vulnerability findings for this certificate.</returns>
    internal List<CertComplianceFindingEntity> AnalyzeCertificate(
        CertificateEntity cert,
        ComplianceScanConfig scanConfig,
        DateTime now,
        HashSet<Guid> renewalSet,
        bool infrastructure = false,
        IReadOnlyList<AlgorithmSunsetRule>? sunsetRules = null)
    {
        var findings = new List<CertComplianceFindingEntity>();

        X509Certificate? bcCert = null;
        if (cert.RawCertificate != null && cert.RawCertificate.Length > 0)
        {
            try
            {
                bcCert = new X509Certificate(cert.RawCertificate);
            }
            catch
            {
                // If we can't parse the raw cert, skip BouncyCastle checks
            }
        }

        // 1. Weak RSA key check
        if (bcCert != null)
        {
            var pubKey = KeyCodec.PublicKeyOf(bcCert);
            if (pubKey is RsaKeyParameters rsaKey)
            {
                var keySize = rsaKey.Modulus.BitLength;
                if (keySize < scanConfig.MinRsaKeySize)
                {
                    findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Critical, "WeakKey",
                        $"RSA key size {keySize} bits is below the minimum threshold of {scanConfig.MinRsaKeySize} bits"));
                }
            }
        }

        // 2. Deprecated signature algorithm check
        if (bcCert != null && MatchesDeprecatedAlgorithm(bcCert.SigAlgName, scanConfig.DeprecatedAlgorithms))
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Critical, "DeprecatedAlgorithm",
                $"Certificate uses deprecated signature algorithm: {bcCert.SigAlgName}"));
        }

        // 3. Over-long validity check — warning-only threshold, does not block issuance. The
        // threshold is for end-entity certificates: a CA certificate is long-lived by design and has
        // the CA lifetime notices, and an infrastructure certificate's lifetime is its profile's.
        var validityDays = (cert.NotAfter - cert.NotBefore).TotalDays;
        if (!ExemptFromValidityCheck(cert, infrastructure) && validityDays > scanConfig.WarnOverValidityDays)
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Warning, "OverLongValidity",
                $"Certificate validity period of {(int)validityDays} days exceeds the warning threshold of {scanConfig.WarnOverValidityDays} days"));
        }

        // 4. Missing SANs on TLS server certificates. An OCSP responder may list the TLS server
        // usage and serves no host name of its own, so infrastructure certificates are not checked.
        if (!ExemptFromSanCheck(cert, infrastructure) && IsTlsServerCert(cert))
        {
            var hasSans = !string.IsNullOrWhiteSpace(cert.SubjectAlternativeNamesJson)
                          && cert.SubjectAlternativeNamesJson != "[]";
            if (!hasSans)
            {
                findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Warning, "MissingSANs",
                    "TLS server certificate has no Subject Alternative Names — modern browsers require SANs"));
            }
        }

        // 5. Expiring without renewal: in its expiry warning, which its profile set when it was
        // issued (ComplianceScan.ExpiringWithinDays was retired in 0.4.3).
        if (CertificateExpiry.IsInWarning(cert.Revoked, cert.NotAfter, cert.ExpiryWarningAt, now)
            && !renewalSet.Contains(cert.CertificateId))
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Warning, "ExpiringWithoutRenewal",
                $"Certificate expires in {CertExpiryStage.TimeLeft(cert.NotAfter - now)}, is in its expiry warning, and no renewal request exists"));
        }

        // 6. Wildcard certificate (informational)
        if (IsWildcardCert(cert))
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Info, "WildcardCert",
                "Certificate includes a wildcard domain — not a vulnerability but worth tracking"));
        }

        // 7. Valid after the sunset of its algorithm: issuance will refuse a replacement from that date.
        if (bcCert != null && sunsetRules is { Count: > 0 } && OutlivedSunset(bcCert, cert.NotAfter, sunsetRules) is { } sunset)
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Warning, OutlivesSunsetType,
                $"Certificate is valid until {cert.NotAfter:yyyy-MM-dd}, after the sunset of {sunset.Algorithm} on {sunset.Date:yyyy-MM-dd} set by the certificate policy"));
        }

        return findings;
    }

    /// <summary>The finding type for a certificate that stays valid after the sunset of its algorithm.</summary>
    internal const string OutlivesSunsetType = "OutlivesAlgorithmSunset";

    /// <summary>
    /// The earliest sunset rule that names a certificate and whose date the certificate outlives,
    /// or null. A rule names the certificate by its key algorithm (<c>RSA</c>), its key algorithm
    /// and size (<c>RSA-2048</c>, <c>ECDSA-P-256</c>), or the algorithm it is signed with, the
    /// last ignoring case and hyphens as <see cref="MatchesDeprecatedAlgorithm"/> does. A rule
    /// scoped to CA certificates names only a certificate whose basic constraints say CA, and
    /// one scoped to end-entity certificates only a certificate that is not a CA's.
    /// </summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="notAfter">When it expires.</param>
    /// <param name="rules">The sunset rules.</param>
    internal static AlgorithmSunsetRule? OutlivedSunset(X509Certificate certificate, DateTime notAfter, IReadOnlyList<AlgorithmSunsetRule> rules)
    {
        static string Fold(string s) => s.Replace("-", string.Empty).ToUpperInvariant();
        var key = KeyCodec.PublicKeyOf(certificate);
        var keyAlgorithm = KeyAlgorithmPolicy.DetectKeyAlgorithm(key);
        var keySize = key switch
        {
            RsaKeyParameters rsa => rsa.Modulus.BitLength.ToString(),
            ECPublicKeyParameters ec => $"P-{ec.Parameters.Curve.FieldSize}",
            _ => string.Empty,
        };
        var signature = Fold(CertificateUtil.SignatureAlgorithmNameOf(certificate));
        var isCaCertificate = certificate.GetBasicConstraints() >= 0;

        return rules
            .Where(rule => notAfter > rule.Date && rule.Scope.Covers(isCaCertificate)
                && (rule.Names(keyAlgorithm, keySize, null) || Fold(rule.Algorithm) == signature))
            .OrderBy(rule => rule.Date)
            .FirstOrDefault();
    }

    /// <summary>
    /// Marks as resolved the unresolved sunset findings of certificates this scan read and found
    /// no sunset rule for: the rule was removed, its date moved past the certificate's expiry, or
    /// the policy is no longer enforced. Returns how many it resolved; the caller saves.
    /// </summary>
    private static int ResolveSunsetFindingsNoRuleCovers(List<CertComplianceFindingEntity> existingFindings,
        HashSet<Guid> analyzed, HashSet<Guid> outlivingSunset, DateTime now)
    {
        var resolved = 0;
        foreach (var finding in existingFindings)
        {
            if (finding.IsResolved || finding.Type != OutlivesSunsetType
                || !analyzed.Contains(finding.CertificateId) || outlivingSunset.Contains(finding.CertificateId))
                continue;
            finding.IsResolved = true;
            finding.ResolvedAt = now;
            resolved++;
        }
        return resolved;
    }

    /// <summary>The longest description a finding row holds.</summary>
    private const int DescriptionMaxLength = 500;

    /// <summary>
    /// Writes a critical <see cref="PqcOnlyBreachScan.FindingType"/> finding for each breach not
    /// already reported, with its alert, and brings an unresolved one's description up to date.
    /// An unresolved breach finding of a live certificate the scan no longer finds (the mode was
    /// turned off, or the certificate is no longer in a scope in the mode) is resolved. Returns
    /// the new and the changed counts; the caller saves.
    /// </summary>
    private async Task<(int New, int Changed)> RecordPqcOnlyBreachesAsync(IReadOnlyList<PqcOnlyBreach> breaches,
        List<CertificateEntity> activeCerts, List<CertComplianceFindingEntity> existingFindings,
        Dictionary<(Guid CertificateId, string Type), CertComplianceFindingEntity> existingLookup, DateTime now)
    {
        var byId = activeCerts.ToDictionary(c => c.CertificateId);
        var created = 0;
        var changed = 0;
        foreach (var breach in breaches)
        {
            var description = breach.Detail.Length > DescriptionMaxLength ? breach.Detail[..(DescriptionMaxLength - 3)] + "..." : breach.Detail;
            if (existingLookup.TryGetValue((breach.CertificateId, PqcOnlyBreachScan.FindingType), out var reported))
            {
                if (reported.Description != description)
                {
                    reported.Description = description;
                    changed++;
                }
                continue;
            }
            var finding = CreateFinding(breach.CertificateId, AlertSeverity.Critical, PqcOnlyBreachScan.FindingType, description);
            _db.CertComplianceFindings.Add(finding);
            existingLookup[(breach.CertificateId, PqcOnlyBreachScan.FindingType)] = finding;
            created++;
            if (byId.TryGetValue(breach.CertificateId, out var cert))
                await RaiseCriticalAlert(cert, finding);
        }

        var breached = breaches.Select(b => b.CertificateId).ToHashSet();
        foreach (var finding in existingFindings)
        {
            if (finding.IsResolved || finding.Type != PqcOnlyBreachScan.FindingType
                || !byId.ContainsKey(finding.CertificateId) || breached.Contains(finding.CertificateId))
                continue;
            finding.IsResolved = true;
            finding.ResolvedAt = now;
            changed++;
        }
        return (created, changed);
    }

    /// <summary>
    /// Determines whether a certificate is a TLS server certificate by inspecting
    /// its extended key usages for the TLS Web Server Authentication OID.
    /// </summary>
    private static bool IsTlsServerCert(CertificateEntity cert)
    {
        if (string.IsNullOrWhiteSpace(cert.ExtendedKeyUsagesJson))
            return false;

        try
        {
            var ekus = JsonSerializer.Deserialize<List<string>>(cert.ExtendedKeyUsagesJson);
            if (ekus == null)
                return false;

            // TLS Web Server Authentication OID or common name variants
            return ekus.Any(e =>
                e.Contains("1.3.6.1.5.5.7.3.1", StringComparison.OrdinalIgnoreCase) ||
                e.Contains("serverAuth", StringComparison.OrdinalIgnoreCase) ||
                e.Contains("TLS Web Server", StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Determines whether a certificate contains wildcard domains in its subject CN
    /// or Subject Alternative Names.
    /// </summary>
    private static bool IsWildcardCert(CertificateEntity cert)
    {
        if (cert.SubjectDN?.Contains("*.", StringComparison.Ordinal) == true)
            return true;

        if (!string.IsNullOrWhiteSpace(cert.SubjectAlternativeNamesJson))
        {
            try
            {
                var sans = JsonSerializer.Deserialize<List<string>>(cert.SubjectAlternativeNamesJson);
                if (sans != null && sans.Any(s => s.Contains("*.", StringComparison.Ordinal)))
                    return true;
            }
            catch
            {
                // Ignore parse errors
            }
        }

        return false;
    }

    /// <summary>The finding type for a validity period over the warning threshold.</summary>
    internal const string OverLongValidityType = "OverLongValidity";

    /// <summary>The finding type for a TLS server certificate without subject alternative names.</summary>
    internal const string MissingSansType = "MissingSANs";

    /// <summary>True when the over-long validity check is not made for the certificate: a CA certificate, or an infrastructure one.</summary>
    internal static bool ExemptFromValidityCheck(CertificateEntity cert, bool infrastructure) => cert.IsCA || infrastructure;

    /// <summary>True when the missing SAN check is not made for the certificate: a CA certificate, or an infrastructure one.</summary>
    internal static bool ExemptFromSanCheck(CertificateEntity cert, bool infrastructure) => cert.IsCA || infrastructure;

    /// <summary>
    /// Marks as resolved the unresolved over-long validity and missing SAN findings that stand
    /// against a certificate the check is no longer made for (a CA certificate or an
    /// infrastructure certificate). Scans before 0.4.5 raised them against every certificate.
    /// </summary>
    internal async Task AutoResolveExemptFindings(
        List<CertComplianceFindingEntity> existingFindings,
        List<CertificateEntity> activeCerts,
        InfrastructureCertificates infrastructure,
        DateTime now,
        CancellationToken cancellationToken)
    {
        var byId = activeCerts.ToDictionary(c => c.CertificateId);
        var exempt = existingFindings
            .Where(f => !f.IsResolved && byId.TryGetValue(f.CertificateId, out var cert)
                && ((f.Type == OverLongValidityType && ExemptFromValidityCheck(cert, infrastructure.Contains(cert)))
                    || (f.Type == MissingSansType && ExemptFromSanCheck(cert, infrastructure.Contains(cert)))))
            .ToList();

        if (exempt.Count == 0)
            return;

        foreach (var finding in exempt)
        {
            finding.IsResolved = true;
            finding.ResolvedAt = now;
            _db.CertComplianceFindings.Update(finding);
        }

        await _db.SaveChangesAsync(cancellationToken);

        _logger.LogInformation(
            "Auto-resolved {Count} finding(s) raised against CA and infrastructure certificates, which these checks no longer cover",
            exempt.Count);
    }

    /// <summary>
    /// Marks existing unresolved findings as resolved when the associated certificate
    /// is no longer in the active set (revoked or expired).
    /// </summary>
    private async Task AutoResolveStaleFindings(
        List<CertComplianceFindingEntity> existingFindings,
        HashSet<Guid> activeCertIds,
        DateTime now,
        CancellationToken cancellationToken)
    {
        var staleFindings = existingFindings
            .Where(f => !f.IsResolved && !activeCertIds.Contains(f.CertificateId))
            .ToList();

        if (staleFindings.Count == 0)
            return;

        foreach (var finding in staleFindings)
        {
            finding.IsResolved = true;
            finding.ResolvedAt = now;
            _db.CertComplianceFindings.Update(finding);
        }

        await _db.SaveChangesAsync(cancellationToken);

        _logger.LogInformation(
            "Auto-resolved {Count} stale vulnerability finding(s) for inactive certificates",
            staleFindings.Count);
    }

    /// <summary>
    /// Raises a critical security alert for a vulnerability finding via <see cref="ISecurityAlertService"/>.
    /// </summary>
    private async Task RaiseCriticalAlert(CertificateEntity cert, CertComplianceFindingEntity finding)
    {
        var alertMessage = $"Critical certificate vulnerability: {finding.Type} — " +
                           $"Subject={cert.SubjectDN}, Serial={cert.SerialNumber}. " +
                           finding.Description;

        await _alerts.RaiseAlertAsync(
            $"CertVulnerability_{finding.Type}",
            AlertSeverity.Critical,
            alertMessage,
            new
            {
                cert.SubjectDN,
                cert.SerialNumber,
                VulnerabilityType = finding.Type,
                finding.Description,
                finding.DetectedAt
            });
    }

    /// <summary>
    /// Creates a new <see cref="CertComplianceFindingEntity"/> with the specified parameters.
    /// </summary>
    private CertComplianceFindingEntity CreateFinding(
        Guid certificateId, string severity, string type, string description)
    {
        return new CertComplianceFindingEntity
        {
            CertificateId = certificateId,
            Severity = severity,
            Type = type,
            Description = description,
            DetectedAt = TimeProvider.GetUtcNow().UtcDateTime
        };
    }
}
