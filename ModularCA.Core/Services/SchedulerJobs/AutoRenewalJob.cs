using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.SchedulerJobs;

/// <summary>
/// Scheduled job that finds non-revoked, non-retired, non-CA certificates approaching expiration
/// and automatically creates renewal CSR requests. A certificate whose expiry warning was only
/// dismissed is still renewed. When auto-approve is enabled and
/// the certificate's profile does not require manual approval, the renewed certificate
/// is issued immediately. Duplicate renewal requests are suppressed and failures are
/// reported via the security alert service.
///
/// A certificate a CA names as its OCSP responder, TSA or CMP signer is not renewed as a leaf:
/// a renewal would be a certificate the CA never points at. It is replaced through the CA
/// instead (<see cref="ProcessServiceCertificateAsync"/>), and one no CA names any longer
/// (<see cref="CaServiceCertificates.IssuedAsServiceCertificatesAsync"/>) is not renewed.
///
/// Inherits <see cref="SingletonCronJob"/> so the base class owns past-due math against
/// <c>AutoRenewal.Schedule</c>, missed-run policy, timeout enforcement, metrics, and
/// <c>SchedulerJobStates</c> persistence — the body below is purely the per-tick renewal
/// work. The <c>RunAsync(ct)</c> entry point is retained as the operator-facing manual-run
/// path: <c>SchedulerJobRegistry.RunNowAsync</c> calls it directly when an operator clicks
/// "Run Now" in the admin Schedules page — bypassing the cron past-due gate that
/// <see cref="SingletonCronJob.TickAsync"/> evaluates so the work fires immediately
/// regardless of schedule.
/// </summary>
public class AutoRenewalJob : SingletonCronJob, ISignerDependentJob
{
    private readonly ModularCADbContext _db;
    private readonly ICertificateIssuanceService _issuance;
    private readonly ICsrService _csrService;
    private readonly IAuditService _audit;
    private readonly ISecurityAlertService _alerts;
    private readonly INotificationService _notifications;
    private readonly SystemConfig _config;
    private readonly ILogger<AutoRenewalJob> _logger;
    private readonly IServiceProvider _serviceProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="AutoRenewalJob"/> class.
    /// </summary>
    /// <param name="db">Database context for querying certificates and creating renewal requests.</param>
    /// <param name="issuance">Certificate issuance service for auto-issuing renewed certificates.</param>
    /// <param name="csrService">CSR service for generating fresh key pairs during key-rotation renewals.</param>
    /// <param name="audit">Audit service for logging each renewal attempt.</param>
    /// <param name="alerts">Security alert service for reporting failures.</param>
    /// <param name="notifications">Notification service for alerting admins of pending renewals.</param>
    /// <param name="config">System configuration containing auto-renewal settings.</param>
    /// <param name="logger">Logger instance.</param>
    /// <param name="serviceProvider">DI service provider for scoped operations and the <see cref="SingletonCronJob"/> base.</param>
    /// <param name="runner">Shared job runner that owns timeout enforcement, metrics, and state persistence for the base class.</param>
    public AutoRenewalJob(
        ModularCADbContext db,
        ICertificateIssuanceService issuance,
        ICsrService csrService,
        IAuditService audit,
        ISecurityAlertService alerts,
        INotificationService notifications,
        SystemConfig config,
        ILogger<AutoRenewalJob> logger,
        IServiceProvider serviceProvider,
        SchedulerJobRunner runner)
        : base(serviceProvider, logger, config, runner)
    {
        _db = db;
        _issuance = issuance;
        _csrService = csrService;
        _audit = audit;
        _alerts = alerts;
        _notifications = notifications;
        _config = config;
        _logger = logger;
        _serviceProvider = serviceProvider;
    }

    /// <inheritdoc />
    public override string Name => "AutoRenewal";

    /// <summary>The audit action of a certificate the job did not renew because its ML-KEM key would have had to change.</summary>
    public const string KemRotationSkippedAction = "AutoRenewal.SkippedKeyEstablishmentKey";

    /// <summary>Why: the reason the audit record gives.</summary>
    public const string KemRotationSkippedReason =
        "Renewal with a new key is not done for an ML-KEM certificate: the CA would generate a key it has no way to deliver. "
        + "Renew it with the same key (turn off RequireKeyRotation, or renew it under My Certificates), or request a new certificate.";

    /// <summary>
    /// Cron expression for the auto-renewal sweep. Returns <see cref="string.Empty"/> when
    /// auto-renewal is disabled, which the base <see cref="SingletonCronJob.TickAsync"/>
    /// treats as "skip without state write".
    /// </summary>
    protected override string CronExpression =>
        _config.AutoRenewal.Enabled
            ? _config.AutoRenewal.Schedule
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
    /// Executes the automatic certificate renewal check. Finds all active, non-revoked,
    /// non-CA certificates expiring within the configured window. A CA's service certificate is
    /// replaced through its CA (<see cref="ProcessServiceCertificateAsync"/>) and one no CA names
    /// any longer is skipped; for the others it creates renewal CSR requests for those without
    /// existing renewals, and optionally auto-issues them. A failure for one certificate does not
    /// stop the others.
    /// </summary>
    /// <param name="cancellationToken">Token to signal cancellation of the operation.</param>
    protected override async Task ExecuteAsync(CancellationToken cancellationToken)
    {
        // CronExpression already short-circuits when auto-renewal is disabled. The check
        // here is defense-in-depth for the manual-run RunAsync path which bypasses
        // the cron evaluation in the base class.
        if (!_config.AutoRenewal.Enabled)
            return;

        var now = TimeProvider.GetUtcNow().UtcDateTime;
        var renewalCutoff = now.AddDays(_config.AutoRenewal.RenewDaysBeforeExpiry);

        // Find all non-revoked, non-retired, non-CA certificates expiring within the renewal window
        var expiringCerts = await _db.Certificates
            .AsNoTracking()
            .Where(c => !c.Revoked
                         && c.RetiredAt == null
                         && !c.IsCA
                         && c.NotAfter <= renewalCutoff
                         && c.NotAfter > now)
            .ToListAsync(cancellationToken);

        if (expiringCerts.Count == 0)
            return;

        // A CA's service certificate is replaced through the CA, whatever renewal rows an earlier
        // version of this job left for it. One the CA no longer names is not renewed at all.
        var expiringCertIds = expiringCerts.Select(c => c.CertificateId).ToList();
        var serviceUses = await CaServiceCertificates.UsesOfAsync(_db, expiringCertIds, cancellationToken);
        var superseded = await CaServiceCertificates.IssuedAsServiceCertificatesAsync(
            _db, expiringCerts.Where(c => !serviceUses.ContainsKey(c.CertificateId)).ToList(), cancellationToken);
        foreach (var cert in expiringCerts.Where(c => serviceUses.ContainsKey(c.CertificateId)))
        {
            cancellationToken.ThrowIfCancellationRequested();
            await ProcessServiceCertificateAsync(cert, serviceUses[cert.CertificateId], cancellationToken);
        }
        if (superseded.Count > 0)
            _logger.LogInformation(
                "AutoRenewalJob: {Count} service certificate(s) no CA names any longer are not renewed", superseded.Count);
        expiringCerts = expiringCerts
            .Where(c => !serviceUses.ContainsKey(c.CertificateId) && !superseded.Contains(c.CertificateId))
            .ToList();
        if (expiringCerts.Count == 0)
            return;
        expiringCertIds = expiringCerts.Select(c => c.CertificateId).ToList();

        // Collect certificate IDs that already have a pending or completed (non-rejected) renewal request
        var existingRenewalCertIds = await _db.CertificateRequests
            .Where(r => r.RenewalOfCertificateId != null
                         && expiringCertIds.Contains(r.RenewalOfCertificateId.Value)
                         && r.Status != "Rejected")
            .Select(r => r.RenewalOfCertificateId!.Value)
            .Distinct()
            .ToListAsync(cancellationToken);

        var existingRenewalSet = new HashSet<Guid>(existingRenewalCertIds);

        var certsToRenew = expiringCerts
            .Where(c => !existingRenewalSet.Contains(c.CertificateId))
            .ToList();

        if (certsToRenew.Count == 0)
            return;

        _logger.LogInformation(
            "AutoRenewalJob: processing {Count} certificate(s) for renewal (RequireKeyRotation={Rotate})",
            certsToRenew.Count, _config.AutoRenewal.RequireKeyRotation);

        foreach (var cert in certsToRenew)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await ProcessRenewalAsync(cert, cancellationToken);
        }
    }

    /// <summary>
    /// Processes the renewal of a single certificate. Looks up the original CSR request
    /// to copy subject DN, SANs, cert profile, and signing profile. Creates a new CSR
    /// entity with <see cref="CertRequestEntity.RenewalOfCertificateId"/> set. If auto-approve
    /// is enabled and the profile does not require approval, issues the certificate immediately.
    /// A renewal with the same key carries the original's key, PKCS#10 or ML-KEM public key
    /// (<see cref="CertificateRequestKey.CarryTo"/>); one with a new key skips an ML-KEM
    /// certificate and audits <see cref="KemRotationSkippedAction"/> with the reason. A certificate
    /// under a profile the system keeps for its own certificates that the system did not issue is
    /// not renewed and no row is written (<see cref="RefuseServiceProfileOnceAsync"/>).
    /// </summary>
    /// <param name="cert">The certificate entity approaching expiration.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    private async Task ProcessRenewalAsync(CertificateEntity cert, CancellationToken cancellationToken)
    {
        try
        {
            // Find the original CSR that produced this certificate
            var originalRequest = await _db.CertificateRequests
                .AsNoTracking()
                .ThatIssued(cert.CertificateId)
                .FirstOrDefaultAsync(cancellationToken);

            // Determine profile IDs from the certificate entity; fall back to the original request
            var certProfileId = cert.CertProfileId ?? originalRequest?.CertProfileId;
            var signingProfileId = cert.SigningProfileId ?? originalRequest?.SigningProfileId;

            if (certProfileId == null || signingProfileId == null)
            {
                _logger.LogWarning(
                    "AutoRenewalJob: skipping cert {Serial} — cannot determine cert or signing profile",
                    cert.SerialNumber);
                return;
            }

            // A certificate under a profile the system keeps for its own certificates, which the
            // system did not issue, is not renewed: issuance would refuse it. Said once per expiry,
            // and no request row is written, so the next run does not try again.
            if (originalRequest?.IsInfrastructureCert != true
                && await InfrastructureCertProfiles.RequestRefusalAsync(_db, certProfileId, cancellationToken) is string serviceProfile)
            {
                await RefuseServiceProfileOnceAsync(cert, serviceProfile, cancellationToken);
                return;
            }

            // Use subject and SANs from the certificate itself (includes any overrides applied at original issuance)
            var subjectDn = cert.SubjectDN;
            var sanJson = cert.SubjectAlternativeNamesJson;

            // Carry forward key parameters from the original request when available
            var keyAlgorithm = originalRequest?.KeyAlgorithm ?? string.Empty;
            var keySize = originalRequest?.KeySize ?? string.Empty;
            var signatureAlgorithm = originalRequest?.SignatureAlgorithm ?? string.Empty;

            // CLM-001: key-rotation policy. When RequireKeyRotation is true (default),
            // generate a fresh CSR with a new key pair via the CSR service instead of
            // setting CSR to empty string (which the issuance pipeline rejects). When
            // false, the original CSR is re-submitted so the device keeps its key. A key
            // the CA stored for the original certificate is not carried to the renewal:
            // re-download ended, and a stored key expires with the certificate it was
            // stored for.
            var rekey = _config.AutoRenewal.RequireKeyRotation;

            // A new key for an ML-KEM certificate would be one the CA generated and then lost:
            // nothing here hands a key over. Skipped, with the reason on the record.
            if (rekey && originalRequest != null && CertificateRequestKey.Read(originalRequest).IsKeyEstablishmentOnly)
            {
                _logger.LogInformation(
                    "AutoRenewalJob: skipping cert {Serial}: an {Algorithm} key is not renewed with a new key", cert.SerialNumber, keyAlgorithm);
                await _audit.LogAsync(
                    KemRotationSkippedAction,
                    actorUserId: null,
                    actorUsername: "system/auto-renewal",
                    targetEntityType: "Certificate",
                    targetEntityId: cert.SerialNumber,
                    details: new { OriginalSerial = cert.SerialNumber, cert.SubjectDN, KeyAlgorithm = keyAlgorithm, Reason = KemRotationSkippedReason });
                return;
            }

            CertRequestEntity renewalRequest;
            if (rekey)
            {
                // CLM-001: generate a fresh CSR with new key pair using the same subject
                // DN, SANs, and profiles from the original certificate.
                var keySizeInt = ParseKeySizeToInt(keyAlgorithm, keySize);
                var sans = ParseSansFromJson(sanJson);

                // Renewing a subscriber certificate is NOT an infrastructure issuance: it must
                // stay subject to quota and validity policy, and stay owned by whoever requested
                // the original so they keep self-service on the replacement.
                var (csrId, _) = await _csrService.GenerateInfrastructureCsrAsync(
                    subjectDn, keyAlgorithm, keySizeInt,
                    certProfileId.Value, signingProfileId.Value,
                    sans,
                    isInfrastructure: originalRequest?.IsInfrastructureCert ?? false,
                    requestorUserId: originalRequest?.RequestorUserId);

                // Retrieve the generated CSR entity and stamp it as a renewal
                renewalRequest = await _db.CertificateRequests.FirstAsync(r => r.Id == csrId, cancellationToken);
                renewalRequest.RenewalOfCertificateId = cert.CertificateId;
                CertificateRequestLineage.CarryForward(originalRequest, renewalRequest, reusesCsr: false);
                await _db.SaveChangesAsync(cancellationToken);
            }
            else
            {
                renewalRequest = new CertRequestEntity
                {
                    Subject = subjectDn,
                    SubjectAlternativeNames = sanJson,
                    KeyAlgorithm = keyAlgorithm,
                    KeySize = keySize,
                    SignatureAlgorithm = signatureAlgorithm,
                    SubmittedAt = TimeProvider.GetUtcNow().UtcDateTime,
                    Status = "Pending",
                    CertProfileId = certProfileId.Value,
                    SigningProfileId = signingProfileId.Value,
                    RenewalOfCertificateId = cert.CertificateId,
                    // As the new-key branch does: a certificate the system issued for itself is
                    // renewed as the system's, and one it did not is renewed as a subscriber's.
                    IsInfrastructureCert = originalRequest?.IsInfrastructureCert ?? false,
                };
                // The same key again: the CSR, or the public key of an ML-KEM request.
                CertificateRequestKey.CarryTo(originalRequest, renewalRequest);
                CertificateRequestLineage.CarryForward(originalRequest, renewalRequest, reusesCsr: true);

                _db.CertificateRequests.Add(renewalRequest);
                await _db.SaveChangesAsync(cancellationToken);
            }

            var daysRemaining = (int)Math.Ceiling((cert.NotAfter - TimeProvider.GetUtcNow().UtcDateTime).TotalDays);

            await _audit.LogAsync(
                rekey ? "AutoRenewal.RenewedRekeyed" : "AutoRenewal.RenewedSameKey",
                actorUserId: null,
                actorUsername: "system/auto-renewal",
                targetEntityType: "Certificate",
                targetEntityId: cert.SerialNumber,
                details: new
                {
                    RenewalRequestId = renewalRequest.Id,
                    OriginalSerial = cert.SerialNumber,
                    cert.SubjectDN,
                    DaysRemaining = daysRemaining,
                    CertProfileId = certProfileId,
                    SigningProfileId = signingProfileId,
                    KeyRotated = rekey
                });

            // Determine whether to auto-issue or leave as pending for admin approval. A renewal
            // made under a request profile waits for approval exactly when that profile requires it.
            bool requiresApproval;
            if (renewalRequest.RequestProfileId != null)
            {
                renewalRequest.Status = await new RequestProfileEnforcement(_db,
                    new ProfileResolutionService(_db, NullLogger<ProfileResolutionService>.Instance)).InitialStatusAsync(renewalRequest.RequestProfileId);
                await _db.SaveChangesAsync(cancellationToken);
                requiresApproval = renewalRequest.Status != "Pending";
            }
            else
            {
                requiresApproval = await CheckProfileRequiresApprovalAsync(certProfileId.Value, cancellationToken);
            }

            if (_config.AutoRenewal.AutoApprove && !requiresApproval)
            {
                await AutoIssueRenewalAsync(renewalRequest, cert, cancellationToken);
            }
            else
            {
                _logger.LogInformation(
                    "AutoRenewalJob: renewal request {RequestId} created for cert {Serial} — pending admin approval",
                    renewalRequest.Id, cert.SerialNumber);

                await _notifications.NotifyCertExpiringAsync(cert, daysRemaining);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "AutoRenewalJob: failed to process renewal for cert {Serial}",
                cert.SerialNumber);

            await _alerts.RaiseAlertAsync(
                "AutoRenewalFailure",
                AlertSeverity.Warning,
                $"Automatic renewal failed for certificate: Subject={cert.SubjectDN}, Serial={cert.SerialNumber}",
                new
                {
                    cert.SubjectDN,
                    cert.SerialNumber,
                    ExpiryDate = cert.NotAfter,
                    Error = ex.Message
                },
                cert.IssuerCertificateId);

            await _audit.LogAsync(
                "AutoRenewal.Failed",
                actorUserId: null,
                actorUsername: "system/auto-renewal",
                targetEntityType: "Certificate",
                targetEntityId: cert.SerialNumber,
                success: false,
                errorMessage: ex.Message);
        }
    }

    /// <summary>The audit action of a certificate not renewed because its profile is one the system keeps for its own certificates.</summary>
    public const string ServiceProfileRefusedAction = "AutoRenewal.RefusedServiceProfile";

    /// <summary>The notification log event that records <see cref="ServiceProfileRefusedAction"/> once per certificate and expiry day.</summary>
    public const string ServiceProfileRefusedEvent = "AutoRenewalServiceProfileRefused";

    /// <summary>
    /// Records once, keyed by the certificate and its expiry day as <see cref="NoticeOnceAsync"/>
    /// is, that <paramref name="cert"/> is not renewed because its profile is one the system keeps
    /// for its own certificates: a warning in the log, a failed <see cref="ServiceProfileRefusedAction"/>
    /// audit row with <paramref name="reason"/>, and an expiry notice. Later runs say nothing more.
    /// </summary>
    private async Task RefuseServiceProfileOnceAsync(CertificateEntity cert, string reason, CancellationToken cancellationToken)
    {
        var target = cert.CertificateId.ToString();
        var day = DateTime.SpecifyKind(cert.NotAfter.Date, DateTimeKind.Utc);
        if (await _db.NotificationLogs.AsNoTracking().AnyAsync(
                n => n.EventType == ServiceProfileRefusedEvent && n.TargetEntityId == target && n.NotificationDate == day, cancellationToken))
            return;
        var row = new NotificationLogEntity
        {
            EventType = ServiceProfileRefusedEvent,
            TargetEntityId = target,
            NotificationDate = day,
            CreatedAtUtc = TimeProvider.GetUtcNow().UtcDateTime,
        };
        _db.NotificationLogs.Add(row);
        try
        {
            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex)
        {
            _db.Entry(row).State = EntityState.Detached;
            if (!PostgresErrorUtil.IsUniqueViolation(ex))
                _logger.LogWarning(ex, "AutoRenewalJob: the refusal of certificate {Serial} could not be recorded; it is said again next run", cert.SerialNumber);
            return;
        }

        _logger.LogWarning("AutoRenewalJob: certificate {Serial} is not renewed: {Reason}", cert.SerialNumber, reason);
        await _audit.LogAsync(
            ServiceProfileRefusedAction,
            actorUserId: null,
            actorUsername: "system/auto-renewal",
            targetEntityType: "Certificate",
            targetEntityId: cert.SerialNumber,
            details: new { OriginalSerial = cert.SerialNumber, cert.SubjectDN, cert.CertProfileId, Reason = reason },
            success: false,
            errorMessage: reason);
        try
        {
            await _notifications.NotifyAsync("CertExpiring",
                $"The certificate {cert.SubjectDN} (serial {cert.SerialNumber}) expires on {cert.NotAfter:yyyy-MM-dd} UTC and is not renewed automatically. {reason}");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "AutoRenewalJob: the notice about certificate {Serial} could not be sent", cert.SerialNumber);
        }
    }

    /// <summary>The audit action of a CA service certificate the job replaced through its CA.</summary>
    public const string ServiceCertificateReplacedAction = "AutoRenewal.ServiceCertificateReplaced";

    /// <summary>The audit action of a CA service certificate the job left for an administrator.</summary>
    public const string ServiceCertificateNotReplacedAction = "AutoRenewal.ServiceCertificateNotReplaced";

    /// <summary>
    /// The notification log event that records the notice about a service certificate the job
    /// does not replace, keyed by the certificate and its expiry day, so the notice is sent once.
    /// </summary>
    public const string ServiceCertificateNoticeEvent = "AutoRenewalServiceCertificate";

    /// <summary>
    /// Replaces a certificate a CA names as its OCSP responder, TSA or CMP signer the way the CA's
    /// page does (<see cref="CaCreationService.ReissueInfrastructureCertsAsync"/> for that role
    /// alone): the CA is pointed at the new certificate, and the old one is not revoked, since it
    /// is about to expire and answers it signed may be cached. No renewal request row is made.
    /// The certificate is not replaced, and administrators are told once (<see cref="NoticeOnceAsync"/>),
    /// when automatic approval is off, when only an older key of the CA names it, which cannot
    /// have it replaced on its own, or when it is a timestamp or CMP signer certificate of a CA
    /// that is not issuing, or the OCSP responder of one with OCSP switched off for the instance or
    /// for it. The OCSP responder of a CA that is not issuing is replaced while OCSP is on for both
    /// (<see cref="CaServiceRule.OwnOcspResponderExceptionAsync"/>), and the audit entry says so. A
    /// notice names no CA or space above the CA; the audit entry does. A failure raises the job's alert and is audited; the next
    /// run tries again. <see cref="CaCreationService"/> is taken from the job's scope when it is
    /// needed, so building the job does not build the CA services.
    /// </summary>
    /// <param name="cert">The expiring service certificate.</param>
    /// <param name="use">What it is to the CA (<see cref="CaServiceCertificates.UsesOfAsync"/>).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    private async Task ProcessServiceCertificateAsync(CertificateEntity cert, ModularCA.Shared.Models.CaServiceCertificateUse use, CancellationToken cancellationToken)
    {
        var role = CaServiceCertificates.RoleWords(use.Role);
        if (!use.CurrentKey)
        {
            await NoticeOnceAsync(cert, use,
                $"The {role} certificate of key generation {use.Generation} of the CA '{use.CaName}' (serial {cert.SerialNumber}) expires on "
                + $"{cert.NotAfter:yyyy-MM-dd} UTC. That key no longer issues, so the certificate is not replaced on its own: it ends with that key. "
                + $"See Keys & Renewal on the page of {use.CaName}.",
                "An older key of the CA names it", cancellationToken);
            return;
        }
        // A CA that is not issuing renews only its OCSP responder, while OCSP is on for the
        // instance and for it (CaServiceRule.OwnOcspResponderExceptionAsync). The notice goes to
        // instance-wide recipients and webhooks, so it names no CA or space above; the audit does.
        if (await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == use.CaId, cancellationToken) is { } owner
            && await CaServiceRule.StatusAsync(_db, owner, cancellationToken) is { OutOfService: true } service
            && (use.Role != InfrastructureCertProfiles.OcspResponder.Key
                || !await CaServiceRule.InstanceOcspEnabledAsync(_db, cancellationToken)
                || await CaServiceRule.OcspSwitchedOffAsync(_db, owner.Id, cancellationToken)))
        {
            await NoticeOnceAsync(cert, use,
                $"The {role} certificate of the CA '{use.CaName}' (serial {cert.SerialNumber}) expires on {cert.NotAfter:yyyy-MM-dd} UTC "
                + $"and is not replaced while the CA is not issuing. {service.Sentence(causeVisible: false)}",
                $"The CA is not issuing. {service.Sentence()}", cancellationToken);
            return;
        }
        if (!_config.AutoRenewal.AutoApprove)
        {
            await NoticeOnceAsync(cert, use,
                $"The {role} certificate of the CA '{use.CaName}' (serial {cert.SerialNumber}) expires on {cert.NotAfter:yyyy-MM-dd} UTC. "
                + "Automatic renewal does not replace it while automatic approval is off. "
                + $"Reissue it on the CA's page: Authorities, {use.CaName}, Services tab, Reissue on the {role} row.",
                "Automatic approval is off", cancellationToken);
            return;
        }

        try
        {
            var creation = _serviceProvider.GetRequiredService<CaCreationService>();
            var result = await creation.ReissueInfrastructureCertsAsync(
                use.CaId,
                reissueOcsp: use.Role == InfrastructureCertProfiles.OcspResponder.Key,
                reissueTsa: use.Role == InfrastructureCertProfiles.Tsa.Key,
                revokeSuperseded: false,
                reissueCmpSigner: use.Role == InfrastructureCertProfiles.CmpSigner.Key);
            var newSerial = result.NewOcspResponderSerial ?? result.NewTsaSerial ?? result.NewCmpSignerSerial ?? string.Empty;

            _logger.LogInformation(
                "AutoRenewalJob: replaced the {Role} certificate {Serial} of CA {Ca} with {NewSerial}",
                role, cert.SerialNumber, use.CaName, newSerial);
            await _audit.LogAsync(
                ServiceCertificateReplacedAction,
                actorUserId: null,
                actorUsername: "system/auto-renewal",
                targetEntityType: "Certificate",
                targetEntityId: cert.SerialNumber,
                details: new
                {
                    OriginalSerial = cert.SerialNumber,
                    NewSerial = newSerial,
                    cert.SubjectDN,
                    use.CaId,
                    use.CaName,
                    use.Role,
                    DaysRemaining = (int)Math.Ceiling((cert.NotAfter - TimeProvider.GetUtcNow().UtcDateTime).TotalDays),
                    SupersededRevoked = false,
                    result.OutOfServiceException,
                });
            await _notifications.NotifyCertIssuedAsync(cert.SubjectDN, newSerial, "auto-renewal");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "AutoRenewalJob: failed to replace the {Role} certificate {Serial} of CA {Ca}", role, cert.SerialNumber, use.CaName);
            await _alerts.RaiseAlertAsync(
                "AutoRenewalFailure",
                AlertSeverity.Warning,
                $"Automatic renewal could not replace the {role} certificate of CA '{use.CaName}': Serial={cert.SerialNumber}, expires {cert.NotAfter:yyyy-MM-dd} UTC. Reissue it on the CA's page.",
                new
                {
                    cert.SubjectDN,
                    cert.SerialNumber,
                    ExpiryDate = cert.NotAfter,
                    use.CaId,
                    use.CaName,
                    use.Role,
                    Error = ex.Message
                },
                cert.IssuerCertificateId);
            await _audit.LogAsync(
                "AutoRenewal.Failed",
                actorUserId: null,
                actorUsername: "system/auto-renewal",
                targetEntityType: "Certificate",
                targetEntityId: cert.SerialNumber,
                success: false,
                errorMessage: ex.Message);
        }
    }

    /// <summary>
    /// Tells administrators once that a service certificate is not replaced by the job: a warning
    /// in the log, an audit record (<see cref="ServiceCertificateNotReplacedAction"/>) and the
    /// <c>CertExpiring</c> notice with <paramref name="message"/>. Once means one
    /// <c>NotificationLog</c> row (<see cref="ServiceCertificateNoticeEvent"/>) for the certificate
    /// and its expiry day, whose unique index also stops a second instance; a later run finds it
    /// and says nothing. A notice that could not be sent is not retried.
    /// </summary>
    private async Task NoticeOnceAsync(CertificateEntity cert, ModularCA.Shared.Models.CaServiceCertificateUse use, string message, string reason, CancellationToken cancellationToken)
    {
        var target = cert.CertificateId.ToString();
        var day = DateTime.SpecifyKind(cert.NotAfter.Date, DateTimeKind.Utc);
        if (await _db.NotificationLogs.AsNoTracking().AnyAsync(
                n => n.EventType == ServiceCertificateNoticeEvent && n.TargetEntityId == target && n.NotificationDate == day, cancellationToken))
            return;
        var row = new NotificationLogEntity
        {
            EventType = ServiceCertificateNoticeEvent,
            TargetEntityId = target,
            NotificationDate = day,
            CreatedAtUtc = TimeProvider.GetUtcNow().UtcDateTime,
        };
        _db.NotificationLogs.Add(row);
        try
        {
            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex)
        {
            _db.Entry(row).State = EntityState.Detached;
            if (!PostgresErrorUtil.IsUniqueViolation(ex))
                _logger.LogWarning(ex, "AutoRenewalJob: the notice about service certificate {Serial} could not be recorded; it is tried again next run", cert.SerialNumber);
            return;
        }

        _logger.LogWarning("AutoRenewalJob: {Message}", message);
        await _audit.LogAsync(
            ServiceCertificateNotReplacedAction,
            actorUserId: null,
            actorUsername: "system/auto-renewal",
            targetEntityType: "Certificate",
            targetEntityId: cert.SerialNumber,
            details: new { OriginalSerial = cert.SerialNumber, cert.SubjectDN, use.CaId, use.CaName, use.Role, use.Generation, Reason = reason });
        try
        {
            await _notifications.NotifyAsync("CertExpiring", message);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "AutoRenewalJob: the notice about service certificate {Serial} could not be sent", cert.SerialNumber);
        }
    }

    /// <summary>
    /// Checks whether the request profile associated with the given cert profile requires
    /// manual admin approval. Returns true if any linked request profile has RequireApproval set.
    /// If no request profile references the cert profile, returns false (no approval needed).
    /// The rule is <see cref="RequestProfileEnforcement.UnattendedIssuanceNeedsApprovalAsync"/>,
    /// which the bulk reissue asks too.
    /// </summary>
    /// <param name="certProfileId">The certificate profile ID to check.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>True if the profile requires admin approval; false otherwise.</returns>
    private Task<bool> CheckProfileRequiresApprovalAsync(Guid certProfileId, CancellationToken cancellationToken)
        => new RequestProfileEnforcement(_db, new ProfileResolutionService(_db, NullLogger<ProfileResolutionService>.Instance))
            .UnattendedIssuanceNeedsApprovalAsync(null, certProfileId, cancellationToken);

    /// <summary>
    /// Attempts to auto-issue a renewal certificate by invoking the issuance pipeline.
    /// If issuance succeeds, logs an audit event and sends a notification. If it fails,
    /// raises a security alert and logs the failure.
    /// </summary>
    /// <param name="renewalRequest">The newly created renewal CSR request entity.</param>
    /// <param name="originalCert">The original certificate being renewed.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    private async Task AutoIssueRenewalAsync(CertRequestEntity renewalRequest, CertificateEntity originalCert, CancellationToken cancellationToken)
    {
        try
        {
            // Named argument: the space validity-ceiling enforcement mode now sits ahead of the
            // token. The default — always shorten — is mandatory on this path. A renewal derives
            // its window from the certificate profile with no knowledge of the space, so honouring
            // a Refuse setting here would fail every renewal whose profile out-reaches its space,
            // silently, at 3am, for certificates that were issued perfectly happily before someone
            // changed a space setting.
            var issuanceResult = await _issuance.IssueCertificateAsync(renewalRequest.Id, null, null, cancellationToken: cancellationToken);
            var pem = issuanceResult.Pem;

            _logger.LogInformation(
                "AutoRenewalJob: auto-issued renewal for cert {Serial} — new request {RequestId}",
                originalCert.SerialNumber, renewalRequest.Id);

            await _audit.LogAsync(
                "AutoRenewal.Issued",
                actorUserId: null,
                actorUsername: "system/auto-renewal",
                targetEntityType: "Certificate",
                targetEntityId: originalCert.SerialNumber,
                details: new
                {
                    RenewalRequestId = renewalRequest.Id,
                    OriginalSerial = originalCert.SerialNumber,
                    originalCert.SubjectDN
                });

            await _notifications.NotifyCertIssuedAsync(
                originalCert.SubjectDN,
                originalCert.SerialNumber,
                "auto-renewal");
        }
        catch (Exception ex)
        {
            // Use a fresh DI scope + new DbContext for the failure status write. The job
            // cancellation token may already be firing — calling _db.SaveChangesAsync()
            // with no token would block on the connection until it timed out and could
            // leave the row stuck as "Pending".
            try
            {
                await using var failScope = _serviceProvider.CreateAsyncScope();
                var failDb = failScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
                var row = await failDb.CertificateRequests.FirstOrDefaultAsync(r => r.Id == renewalRequest.Id, CancellationToken.None);
                if (row != null)
                {
                    row.Status = "Failed";
                    row.RejectionReason = $"Auto-issuance failed: {ex.Message}";
                    await failDb.SaveChangesAsync(CancellationToken.None);
                }
            }
            catch (Exception failEx)
            {
                _logger.LogWarning(failEx,
                    "AutoRenewalJob: failed to mark renewal request {RequestId} as Failed after issuance error",
                    renewalRequest.Id);
            }

            _logger.LogError(ex,
                "AutoRenewalJob: auto-issue failed for renewal request {RequestId} (cert {Serial})",
                renewalRequest.Id, originalCert.SerialNumber);

            await _alerts.RaiseAlertAsync(
                "AutoRenewalIssuanceFailure",
                AlertSeverity.Warning,
                $"Auto-renewal issuance failed for certificate: Subject={originalCert.SubjectDN}, Serial={originalCert.SerialNumber}",
                new
                {
                    originalCert.SubjectDN,
                    originalCert.SerialNumber,
                    RenewalRequestId = renewalRequest.Id,
                    Error = ex.Message
                },
                originalCert.IssuerCertificateId);

            await _audit.LogAsync(
                "AutoRenewal.IssuanceFailed",
                actorUserId: null,
                actorUsername: "system/auto-renewal",
                targetEntityType: "CertificateRequest",
                targetEntityId: renewalRequest.Id.ToString(),
                success: false,
                errorMessage: ex.Message);
        }
    }

    /// <summary>
    /// CLM-001: parses a key size string (e.g. "P-256", "2048") back to an integer
    /// suitable for <see cref="ICsrService.GenerateInfrastructureCsrAsync"/>.
    /// ECDSA curves are mapped: P-256→256, P-384→384, P-521→521. RSA and others
    /// are parsed as integers directly. Falls back to sensible defaults when parsing fails.
    /// </summary>
    internal static int ParseKeySizeToInt(string keyAlgorithm, string keySize)
    {
        if (string.IsNullOrWhiteSpace(keySize))
            return keyAlgorithm.Equals("ECDSA", StringComparison.OrdinalIgnoreCase) ? 256 : 2048;

        if (keyAlgorithm.Equals("ECDSA", StringComparison.OrdinalIgnoreCase))
        {
            return keySize.ToUpperInvariant() switch
            {
                "P-256" => 256,
                "P-384" => 384,
                "P-521" => 521,
                _ => int.TryParse(keySize, out var n) ? n : 256
            };
        }

        return int.TryParse(keySize, out var size) ? size : 2048;
    }

    /// <summary>
    /// CLM-001: parses the JSON-encoded SAN list from a certificate entity into
    /// the "TYPE:value" format expected by <see cref="ICsrService.GenerateInfrastructureCsrAsync"/>,
    /// repairing legacy otherName renderings into <c>UPN:</c> entries
    /// (<see cref="UpnSanEncoding.DeserializeStoredSans"/>) so a UPN is carried to the renewal.
    /// Returns null when the JSON is empty or unparseable.
    /// </summary>
    internal static List<string>? ParseSansFromJson(string? sanJson)
    {
        var sans = UpnSanEncoding.DeserializeStoredSans(sanJson);
        return sans.Count > 0 ? sans : null;
    }
}
