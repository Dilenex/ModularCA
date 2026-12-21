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
/// The scan is idempotent: duplicate findings are not created, and an accepted finding is neither
/// raised again nor alerted for until its acceptance ends. It closes what is fixed: the findings
/// of certificates that are no longer active, and each finding of a type it judged for a
/// certificate and did not find again.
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
    /// Executes the certificate compliance scan. Loads all active certificates and their
    /// unresolved findings, parses each certificate via BouncyCastle, checks for known
    /// vulnerability patterns, and persists findings. Then:
    /// <list type="bullet">
    /// <item>Review flags recent revocations should have raised and did not are raised
    /// (<see cref="RenewalFlags.ReconcileAsync"/>).</item>
    /// <item>The findings of certificates that are no longer active are closed, except the review
    /// flags of a certificate on hold.</item>
    /// <item>An accepted finding whose end date has passed is open again: its acceptance is
    /// cleared, and if the scan finds its problem again and it is critical, the alert is raised
    /// again.</item>
    /// <item>A finding found again stays as it is, accepted or not, with no second alert.</item>
    /// <item>Each unresolved finding of a type the scan judged for its certificate and did not find
    /// again is closed, accepted or not (<see cref="CloseFindingsNoLongerFound"/>). A certificate
    /// whose analysis threw closes nothing.</item>
    /// </list>
    /// Critical findings raised for the first time trigger security alerts via
    /// <see cref="ISecurityAlertService"/>.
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

        // Flags recent revocations should have raised and did not (a flagging that failed after
        // its revocation committed, a renewal flag not carried, a key not yet fingerprinted).
        try
        {
            var reconciled = await RenewalFlags.ReconcileAsync(_db, now, cancellationToken);
            if (reconciled > 0)
                _logger.LogWarning("Raised {Count} review flag(s) that recent revocations had not raised.", reconciled);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            foreach (var entry in _db.ChangeTracker.Entries<CertComplianceFindingEntity>().Where(e => e.State == EntityState.Added).ToList())
                entry.State = EntityState.Detached;
            _logger.LogWarning(ex, "The review flags of recent revocations could not be reconciled; the next scan tries again.");
        }

        // Unresolved findings, accepted ones included, so nothing already reported is raised twice.
        var existingFindings = await _db.CertComplianceFindings
            .Where(v => !v.IsResolved)
            .ToListAsync(cancellationToken);

        var activeCertIds = activeCerts.Select(c => c.CertificateId).ToHashSet();

        var onHold = await OnHoldWithFlagsAsync(existingFindings, activeCertIds, now, cancellationToken);
        var changedFindings = CloseFindingsOfInactiveCertificates(existingFindings, activeCertIds, now, onHold);

        var lapsed = ReopenLapsedAcceptances(existingFindings, now);
        changedFindings += lapsed.Count;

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

        // Sunset rules count only while the policy that holds them is enforced at issuance.
        IReadOnlyList<AlgorithmSunsetRule> sunsetRules = _config.CertPolicy.Enabled
            ? AlgorithmSunsetRule.ParseAll(_config.CertPolicy.AlgorithmSunsetRules)
            : [];

        // What the scan judged for each certificate, what it found, and the certificates whose analysis threw.
        var judged = new Dictionary<Guid, HashSet<string>>();
        var found = new HashSet<(Guid CertificateId, string Type)>();
        var failed = new HashSet<Guid>();

        int newFindings = 0;

        foreach (var cert in activeCerts)
        {
            // Per-cert isolation: a single malformed cert shouldn't poison the rest of the
            // scan. The per-tick failure path (DB outage, etc.) still propagates.
            try
            {
                var (findings, judgedTypes) = Analyze(cert, scanConfig, now, renewalSet, infrastructure.Contains(cert), sunsetRules);
                judged[cert.CertificateId] = judgedTypes;
                foreach (var finding in findings)
                {
                    var key = (cert.CertificateId, finding.Type);
                    found.Add(key);
                    if (existingLookup.TryGetValue(key, out var reported))
                    {
                        // Already reported and unresolved. A sunset finding names the rule's date, which may have moved.
                        if (finding.Type == OutlivesSunsetType && reported.Description != finding.Description)
                        {
                            reported.Description = finding.Description;
                            changedFindings++;
                        }
                        if (lapsed.Contains(reported.Id) && reported.Severity == AlertSeverity.Critical)
                            await RaiseCriticalAlert(cert, reported);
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
                failed.Add(cert.CertificateId);
                _logger.LogWarning(ex,
                    "Failed to analyze certificate {CertId} ({Subject})",
                    cert.CertificateId, cert.SubjectDN);
            }
        }

        var breaches = await new PqcOnlyBreachScan(_db).JudgeAsync(activeCerts, cancellationToken);
        var (newBreaches, changedBreaches) = await RecordPqcOnlyBreachesAsync(breaches, activeCerts, existingLookup, lapsed, judged, found);
        newFindings += newBreaches;
        changedFindings += changedBreaches;

        var closed = CloseFindingsNoLongerFound(existingFindings, judged, found, failed, now);
        changedFindings += closed;

        if (newFindings > 0 || changedFindings > 0)
            await _db.SaveChangesAsync(cancellationToken);

        _logger.LogInformation(
            "Certificate compliance scan complete across {Total} active certificate(s): {NewFindings} new finding(s), {Closed} closed, {Lapsed} acceptance(s) ended, {Failed} certificate(s) not analyzed",
            activeCerts.Count, newFindings, closed, lapsed.Count, failed.Count);

        // The gauge counts open findings by severity; an accepted finding raises no alert, so it is left out.
        var openSeverities = await _db.CertComplianceFindings
            .Where(CertComplianceFindingEntity.IsOpenAt(now))
            .Select(v => v.Severity)
            .ToListAsync(cancellationToken);
        MetricsService.VulnerabilitiesActive.WithLabels("Critical").Set(
            openSeverities.Count(s => s == AlertSeverity.Critical));
        MetricsService.VulnerabilitiesActive.WithLabels("Warning").Set(
            openSeverities.Count(s => s == AlertSeverity.Warning));
        MetricsService.VulnerabilitiesActive.WithLabels("Info").Set(
            openSeverities.Count(s => s == AlertSeverity.Info));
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
        => Analyze(cert, scanConfig, now, renewalSet, infrastructure, sunsetRules).Findings;

    /// <summary>
    /// The checks of <see cref="AnalyzeCertificate"/>, with the finding types they judged. A check
    /// that reads the parsed certificate (the weak key, the deprecated algorithm and the sunset
    /// checks) judges nothing when the stored bytes do not parse, so its earlier findings stay as
    /// they are. Every other check judges every certificate: one that is switched off, or does
    /// not apply to the certificate, judged that the problem is not there.
    /// </summary>
    /// <param name="cert">The certificate entity to analyze.</param>
    /// <param name="scanConfig">Compliance scan configuration thresholds.</param>
    /// <param name="now">Current UTC timestamp for validity calculations.</param>
    /// <param name="renewalSet">Set of certificate IDs that have pending renewal requests.</param>
    /// <param name="infrastructure">True for a certificate a CA issued to itself; see <see cref="AnalyzeCertificate"/>.</param>
    /// <param name="sunsetRules">The sunset rules of an enforced certificate policy, or none.</param>
    /// <returns>The findings, and the finding types judged for this certificate.</returns>
    internal (List<CertComplianceFindingEntity> Findings, HashSet<string> Judged) Analyze(
        CertificateEntity cert,
        ComplianceScanConfig scanConfig,
        DateTime now,
        HashSet<Guid> renewalSet,
        bool infrastructure = false,
        IReadOnlyList<AlgorithmSunsetRule>? sunsetRules = null)
    {
        var findings = new List<CertComplianceFindingEntity>();
        var judged = new HashSet<string>(StringComparer.Ordinal)
            { OverLongValidityType, MissingSansType, ExpiringWithoutRenewalType, WildcardType };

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

        if (bcCert != null)
            judged.UnionWith([WeakKeyType, DeprecatedAlgorithmType, OutlivesSunsetType]);

        // 1. Weak RSA key check
        if (bcCert != null)
        {
            var pubKey = KeyCodec.PublicKeyOf(bcCert);
            if (pubKey is RsaKeyParameters rsaKey)
            {
                var keySize = rsaKey.Modulus.BitLength;
                if (keySize < scanConfig.MinRsaKeySize)
                {
                    findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Critical, WeakKeyType,
                        $"RSA key size {keySize} bits is below the minimum threshold of {scanConfig.MinRsaKeySize} bits"));
                }
            }
        }

        // 2. Deprecated signature algorithm check
        if (bcCert != null && MatchesDeprecatedAlgorithm(bcCert.SigAlgName, scanConfig.DeprecatedAlgorithms))
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Critical, DeprecatedAlgorithmType,
                $"Certificate uses deprecated signature algorithm: {bcCert.SigAlgName}"));
        }

        // 3. Over-long validity check — warning-only threshold, does not block issuance. The
        // threshold is for end-entity certificates: a CA certificate is long-lived by design and has
        // the CA lifetime notices, and an infrastructure certificate's lifetime is its profile's.
        var validityDays = (cert.NotAfter - cert.NotBefore).TotalDays;
        if (!ExemptFromValidityCheck(cert, infrastructure) && validityDays > scanConfig.WarnOverValidityDays)
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Warning, OverLongValidityType,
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
                findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Warning, MissingSansType,
                    "TLS server certificate has no Subject Alternative Names — modern browsers require SANs"));
            }
        }

        // 5. Expiring without renewal: in its expiry warning, which its profile set when it was
        // issued (ComplianceScan.ExpiringWithinDays was retired in 0.4.3).
        if (CertificateExpiry.IsInWarning(cert.Revoked, cert.NotAfter, cert.ExpiryWarningAt, now)
            && !renewalSet.Contains(cert.CertificateId))
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Warning, ExpiringWithoutRenewalType,
                $"Certificate expires in {CertExpiryStage.TimeLeft(cert.NotAfter - now)}, is in its expiry warning, and no renewal request exists"));
        }

        // 6. Wildcard certificate (informational)
        if (IsWildcardCert(cert))
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Info, WildcardType,
                "Certificate includes a wildcard domain — not a vulnerability but worth tracking"));
        }

        // 7. Valid after the sunset of its algorithm: issuance will refuse a replacement from that date.
        if (bcCert != null && sunsetRules is { Count: > 0 } && OutlivedSunset(bcCert, cert.NotAfter, sunsetRules) is { } sunset)
        {
            findings.Add(CreateFinding(cert.CertificateId, AlertSeverity.Warning, OutlivesSunsetType,
                $"Certificate is valid until {cert.NotAfter:yyyy-MM-dd}, after the sunset of {sunset.Algorithm} on {sunset.Date:yyyy-MM-dd} set by the certificate policy"));
        }

        return (findings, judged);
    }

    /// <summary>The finding type for a certificate that stays valid after the sunset of its algorithm.</summary>
    internal const string OutlivesSunsetType = "OutlivesAlgorithmSunset";

    /// <summary>The finding type for an RSA key under the minimum size.</summary>
    internal const string WeakKeyType = "WeakKey";

    /// <summary>The finding type for a deprecated signature algorithm.</summary>
    internal const string DeprecatedAlgorithmType = "DeprecatedAlgorithm";

    /// <summary>The finding type for a certificate in its expiry warning with no renewal request.</summary>
    internal const string ExpiringWithoutRenewalType = "ExpiringWithoutRenewal";

    /// <summary>The finding type for a wildcard name.</summary>
    internal const string WildcardType = "WildcardCert";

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
    /// Closes each unresolved finding, accepted or not, of a type that a certificate's analysis
    /// judged and did not find again: the problem is gone, or the check is switched off or no
    /// longer applies to the certificate. A certificate whose analysis threw closes nothing, and a
    /// finding of a type nothing judged (one an earlier version raised, say) stays as it is.
    /// Returns how many it closed; the caller saves.
    /// </summary>
    /// <param name="existingFindings">The unresolved findings the scan loaded.</param>
    /// <param name="judged">The finding types judged for each certificate.</param>
    /// <param name="found">The findings this scan found, by certificate and type.</param>
    /// <param name="failed">The certificates whose analysis threw.</param>
    /// <param name="now">When the scan ran.</param>
    internal static int CloseFindingsNoLongerFound(List<CertComplianceFindingEntity> existingFindings,
        Dictionary<Guid, HashSet<string>> judged, HashSet<(Guid CertificateId, string Type)> found, HashSet<Guid> failed, DateTime now)
    {
        var closed = 0;
        foreach (var finding in existingFindings)
        {
            if (finding.IsResolved || failed.Contains(finding.CertificateId)
                || !judged.TryGetValue(finding.CertificateId, out var types) || !types.Contains(finding.Type)
                || found.Contains((finding.CertificateId, finding.Type)))
                continue;
            finding.IsResolved = true;
            finding.ResolvedAt = now;
            closed++;
        }
        return closed;
    }

    /// <summary>
    /// Opens again each unresolved finding whose acceptance has ended: its end date is at or before
    /// <paramref name="now"/>. The acceptance is cleared (the audit record of it stays). Returns the
    /// ids of those findings, so the scan can alert again for a critical one it finds again; the
    /// caller saves.
    /// </summary>
    /// <param name="existingFindings">The unresolved findings the scan loaded.</param>
    /// <param name="now">When the scan ran.</param>
    internal HashSet<Guid> ReopenLapsedAcceptances(List<CertComplianceFindingEntity> existingFindings, DateTime now)
    {
        var lapsed = new HashSet<Guid>();
        foreach (var finding in existingFindings)
        {
            if (finding.IsResolved || finding.AcceptedAt == null || finding.AcceptedUntil == null || finding.AcceptedUntil > now)
                continue;
            finding.AcceptedAt = null;
            finding.AcceptedByUserId = null;
            finding.AcceptedByUsername = null;
            finding.AcceptReason = null;
            finding.AcceptedUntil = null;
            lapsed.Add(finding.Id);
        }
        if (lapsed.Count > 0)
            _logger.LogInformation("The acceptance of {Count} compliance finding(s) ended; they are open again", lapsed.Count);
        return lapsed;
    }

    /// <summary>The longest description a finding row holds.</summary>
    private const int DescriptionMaxLength = 500;

    /// <summary>
    /// Writes a critical <see cref="PqcOnlyBreachScan.FindingType"/> finding for each breach not
    /// already reported, with its alert, and brings an unresolved one's description up to date.
    /// A reported breach whose acceptance just ended alerts again. The breach type counts as judged
    /// for every live certificate, so <see cref="CloseFindingsNoLongerFound"/> closes the breach
    /// finding of one the scan no longer finds (the mode was turned off, or the certificate is no
    /// longer in a scope in the mode). Returns the new and the changed counts; the caller saves.
    /// </summary>
    private async Task<(int New, int Changed)> RecordPqcOnlyBreachesAsync(IReadOnlyList<PqcOnlyBreach> breaches,
        List<CertificateEntity> activeCerts, Dictionary<(Guid CertificateId, string Type), CertComplianceFindingEntity> existingLookup,
        HashSet<Guid> lapsed, Dictionary<Guid, HashSet<string>> judged, HashSet<(Guid CertificateId, string Type)> found)
    {
        var byId = activeCerts.ToDictionary(c => c.CertificateId);
        foreach (var cert in activeCerts)
        {
            if (judged.TryGetValue(cert.CertificateId, out var types))
                types.Add(PqcOnlyBreachScan.FindingType);
        }

        var created = 0;
        var changed = 0;
        foreach (var breach in breaches)
        {
            found.Add((breach.CertificateId, PqcOnlyBreachScan.FindingType));
            var description = breach.Detail.Length > DescriptionMaxLength ? breach.Detail[..(DescriptionMaxLength - 3)] + "..." : breach.Detail;
            if (existingLookup.TryGetValue((breach.CertificateId, PqcOnlyBreachScan.FindingType), out var reported))
            {
                if (reported.Description != description)
                {
                    reported.Description = description;
                    changed++;
                }
                if (lapsed.Contains(reported.Id) && byId.TryGetValue(breach.CertificateId, out var lapsedCert))
                    await RaiseCriticalAlert(lapsedCert, reported);
                continue;
            }
            var finding = CreateFinding(breach.CertificateId, AlertSeverity.Critical, PqcOnlyBreachScan.FindingType, description);
            _db.CertComplianceFindings.Add(finding);
            existingLookup[(breach.CertificateId, PqcOnlyBreachScan.FindingType)] = finding;
            created++;
            if (byId.TryGetValue(breach.CertificateId, out var cert))
                await RaiseCriticalAlert(cert, finding);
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
    /// The certificates outside the active set that are on hold and unexpired and have an
    /// unresolved review flag (<see cref="RenewalFlags.Types"/>): a hold is released as often as
    /// not, and a released certificate must still be flagged.
    /// </summary>
    private async Task<HashSet<Guid>> OnHoldWithFlagsAsync(List<CertComplianceFindingEntity> existingFindings, HashSet<Guid> activeCertIds,
        DateTime now, CancellationToken cancellationToken)
    {
        var flagged = existingFindings
            .Where(f => !f.IsResolved && RenewalFlags.IsFlagType(f.Type) && !activeCertIds.Contains(f.CertificateId))
            .Select(f => f.CertificateId)
            .Distinct()
            .ToList();
        var onHold = new HashSet<Guid>();
        foreach (var chunk in flagged.Chunk(500))
        {
            var rows = await _db.Certificates.AsNoTracking()
                .Where(c => chunk.Contains(c.CertificateId) && c.Revoked && c.NotAfter > now)
                .Select(c => new { c.CertificateId, c.Revoked, c.RevocationReason })
                .ToListAsync(cancellationToken);
            onHold.UnionWith(rows.Where(r => RevocationStatus.IsOnHold(r.Revoked, r.RevocationReason)).Select(r => r.CertificateId));
        }
        return onHold;
    }

    /// <summary>
    /// Closes the unresolved findings, accepted or not, of certificates that are no longer in the
    /// active set (revoked or expired), but not the review flags (<see cref="RenewalFlags.Types"/>)
    /// of a certificate on hold (<paramref name="onHoldWithFlags"/>), which stay with it through a
    /// release. Returns how many it closed; the caller saves.
    /// </summary>
    internal int CloseFindingsOfInactiveCertificates(
        List<CertComplianceFindingEntity> existingFindings,
        HashSet<Guid> activeCertIds,
        DateTime now,
        HashSet<Guid>? onHoldWithFlags = null)
    {
        var closed = 0;
        foreach (var finding in existingFindings)
        {
            if (finding.IsResolved || activeCertIds.Contains(finding.CertificateId))
                continue;
            if (onHoldWithFlags != null && onHoldWithFlags.Contains(finding.CertificateId) && RenewalFlags.IsFlagType(finding.Type))
                continue;
            finding.IsResolved = true;
            finding.ResolvedAt = now;
            closed++;
        }

        if (closed > 0)
            _logger.LogInformation("Closed {Count} compliance finding(s) of certificates no longer active", closed);
        return closed;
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
            },
            cert.IssuerCertificateId);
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
