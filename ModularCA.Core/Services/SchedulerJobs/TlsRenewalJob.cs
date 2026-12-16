using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Keystore.Adapters;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ModularCA.Core.Helpers;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services.SchedulerJobs;

/// <summary>
/// Scheduled job that automatically renews the management UI / API server's Web TLS
/// certificate before expiration.
///
/// Inherits <see cref="SingletonCronJob"/> so the base class owns past-due math,
/// missed-run policy, timeout enforcement, metrics, and <c>SchedulerJobStates</c>
/// persistence. The cron expression comes from
/// <c>_config.Https.RenewalCheckSchedule</c> (defaults to <c>"0 5 * * *"</c>) and
/// always fires — there is no master Enabled flag. The window-gate inside
/// <see cref="ExecuteAsync"/> (cert within renewal window?) is what decides whether
/// an actual renewal happens on any given tick. The <c>RunAsync(ct)</c> entry point
/// is retained as the operator-facing manual-run path:
/// <c>SchedulerJobRegistry.RunNowAsync</c> calls it directly when an operator clicks
/// "Run Now" in the admin Schedules page — bypassing the cron past-due gate that
/// <see cref="SingletonCronJob.TickAsync"/> evaluates so the work fires immediately
/// regardless of schedule.
/// </summary>
public class TlsRenewalJob : SingletonCronJob, ISignerDependentJob
{
    /// <summary>
    /// The directory whose <c>config</c> folder holds <c>api-tls.pfx</c>: the application
    /// directory in the product. A test points it at a directory of its own.
    /// </summary>
    internal string BaseDirectory { get; set; } = AppContext.BaseDirectory;

    private readonly ILogger<TlsRenewalJob> _logger;
    private readonly ModularCADbContext _db;
    private readonly IKeystoreCertificates _keystore;
    private readonly ApiCertificateProvider _certProvider;
    private readonly SystemConfig _config;
    private readonly IAuditService _audit;
    private readonly INotificationService _notifications;
    private readonly ICsrService _csrService;
    private readonly ICertificateIssuanceService _issuanceService;

    /// <summary>
    /// Initializes a new instance of <see cref="TlsRenewalJob"/>. The
    /// <paramref name="serviceProvider"/> and <paramref name="runner"/> parameters
    /// are forwarded to the <see cref="SingletonCronJob"/> base so the shared
    /// scheduling/locking machinery wires up correctly.
    /// </summary>
    public TlsRenewalJob(
        IServiceProvider serviceProvider,
        ILogger<TlsRenewalJob> logger,
        ModularCADbContext db,
        IKeystoreCertificates keystore,
        ApiCertificateProvider certProvider,
        SystemConfig config,
        IAuditService audit,
        INotificationService notifications,
        ICsrService csrService,
        ICertificateIssuanceService issuanceService,
        SchedulerJobRunner runner)
        : base(serviceProvider, logger, config, runner)
    {
        _logger = logger;
        _db = db;
        _keystore = keystore;
        _certProvider = certProvider;
        _notifications = notifications;
        _config = config;
        _audit = audit;
        _csrService = csrService;
        _issuanceService = issuanceService;
    }

    /// <inheritdoc />
    public override string Name => "TlsRenewal";

    /// <summary>
    /// Cron expression for the TLS renewal check sweep. Always-on — there is no
    /// master Enabled flag for this job. The window-gate inside
    /// <see cref="ExecuteAsync"/> still controls whether an actual renewal fires
    /// on any given tick (only when the current cert is inside its renewal window).
    /// </summary>
    protected override string CronExpression => _config.Https.RenewalCheckSchedule;

    /// <summary>
    /// Manual-run shim. <c>SchedulerJobRegistry.RunNowAsync</c> calls this when an
    /// operator clicks "Run Now" for this job — bypassing the cron past-due gate that
    /// <see cref="SingletonCronJob.TickAsync"/> evaluates so the work fires immediately
    /// regardless of schedule. The protected <see cref="ExecuteAsync"/> body is invoked
    /// directly.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken) => ExecuteAsync(cancellationToken);

    /// <summary>
    /// Renews the Web TLS certificate when it is inside its renewal window. Failures are logged
    /// and a notification is sent to administrators via <see cref="INotificationService"/>.
    /// </summary>
    protected override Task ExecuteAsync(CancellationToken cancellationToken)
        => RenewWebTlsIfDueAsync(cancellationToken);

    /// <summary>
    /// Checks whether the current Web TLS certificate is within its renewal window and,
    /// if so, triggers an automatic renewal. Only a self-issued console certificate is renewed.
    /// </summary>
    private async Task RenewWebTlsIfDueAsync(CancellationToken cancellationToken)
    {
        // Only auto-renew self-issued certs
        if (!string.Equals(_config.Https.Mode, "SelfIssued", StringComparison.OrdinalIgnoreCase))
            return;

        var currentCert = _certProvider.GetCertificate();
        if (currentCert == null)
            return;

        // Check if within renewal window
        var renewalWindow = Iso8601ParserUtil.ParseIso8601(_config.Https.RenewalWindow);
        var timeUntilExpiry = currentCert.NotAfter.ToUniversalTime() - TimeProvider.GetUtcNow().UtcDateTime;

        if (timeUntilExpiry > renewalWindow)
            return; // Not yet time to renew

        _logger.LogInformation("Web TLS certificate expires in {TimeUntilExpiry}. Renewal window is {RenewalWindow}. Starting renewal...",
            timeUntilExpiry, _config.Https.RenewalWindow);

        try
        {
            await RenewCertificateAsync(currentCert, cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to renew Web TLS certificate");
            try
            {
                await _notifications.NotifyAsync("TlsRenewalFailed",
                    $"TLS certificate renewal failed: {ex.Message}");
            }
            catch (Exception notifyEx) { Serilog.Log.Warning(notifyEx, "Failed to send TLS renewal failure notification"); } // Don't let notification failure mask the real error
        }
    }

    /// <summary>
    /// Whether, and when, this job renews a Web TLS certificate that ends at
    /// <paramref name="notAfterUtc"/>, for the console's status page. It follows the job's own
    /// checks in their order, without changing them: an empty <see cref="HttpsConfig.RenewalCheckSchedule"/>
    /// turns the job off and one that does not parse never runs (<see cref="SingletonCronJob.TickAsync"/>);
    /// a <see cref="HttpsConfig.Mode"/> other than <c>SelfIssued</c> is never renewed
    /// (<see cref="RenewWebTlsIfDueAsync"/>); a <see cref="HttpsConfig.RenewalWindow"/> that does not
    /// parse fails every run; and a certificate with no database row, or a row with no signing
    /// profile, is skipped when due (<see cref="RenewCertificateAsync"/>). Otherwise the certificate
    /// is renewed by the first check at or after <c>notAfter - RenewalWindow</c>.
    /// </summary>
    /// <param name="https">The HTTPS settings the job reads.</param>
    /// <param name="notAfterUtc">The end of the certificate in service, UTC.</param>
    /// <param name="record">The certificate's database row, or null when it has none.</param>
    /// <param name="nowUtc">The present, UTC.</param>
    public static WebTlsRenewalOutlook Outlook(HttpsConfig https, DateTime notAfterUtc, CertificateEntity? record, DateTime nowUtc)
    {
        var cron = https.RenewalCheckSchedule;
        if (string.IsNullOrWhiteSpace(cron))
            return new(WebTlsRenewalState.ScheduleOff, null, null);
        NCrontab.CrontabSchedule? schedule;
        try { schedule = NCrontab.CrontabSchedule.TryParse(cron); }
        catch (Exception) { schedule = null; }
        if (schedule == null)
            return new(WebTlsRenewalState.ScheduleInvalid, null, null);
        if (!string.Equals(https.Mode, "SelfIssued", StringComparison.OrdinalIgnoreCase))
            return new(WebTlsRenewalState.NotSelfIssued, null, null);

        TimeSpan window;
        try { window = Iso8601ParserUtil.ParseIso8601(https.RenewalWindow); }
        catch (FormatException) { return new(WebTlsRenewalState.WindowInvalid, null, null); }

        if (record?.SigningProfileId == null)
            return new(WebTlsRenewalState.NoRecord, null, null);

        var dueAt = notAfterUtc - window;
        var from = dueAt > nowUtc ? dueAt : nowUtc;
        // NCrontab returns the first occurrence strictly after its argument, at minute granularity.
        var nextCheck = schedule.GetNextOccurrence(from.AddTicks(-1));
        return new(nowUtc >= dueAt ? WebTlsRenewalState.Due : WebTlsRenewalState.Scheduled, dueAt, nextCheck);
    }

    /// <summary>
    /// The DNS and IP names in <paramref name="cert"/>'s SAN extension, as <c>TYPE:value</c>
    /// entries, for a row whose stored SAN list is empty.
    /// </summary>
    private static List<string> SansOf(X509Certificate2 cert)
    {
        var sans = new List<string>();
        foreach (var ext in cert.Extensions)
        {
            if (ext is X509SubjectAlternativeNameExtension sanExt)
            {
                sans.AddRange(sanExt.EnumerateDnsNames().Select(d => $"DNS:{d}"));
                sans.AddRange(sanExt.EnumerateIPAddresses().Select(ip => $"IP:{ip}"));
                break;
            }
        }
        return sans;
    }

    /// <summary>Where <see cref="ResolveRenewalKey"/> took the renewal key's algorithm and size from.</summary>
    internal enum RenewalKeySource
    {
        /// <summary>The request row of the certificate being renewed.</summary>
        StoredRequest,

        /// <summary>The public key of the certificate being renewed.</summary>
        Certificate,

        /// <summary>Neither could be read, or neither is a key the Web TLS certificate may have: <see cref="DefaultKeyAlgorithm"/> and <see cref="DefaultKeySize"/>.</summary>
        Default,
    }

    /// <summary>The key algorithm a renewal uses when the current certificate's cannot be read or may not be kept.</summary>
    internal const string DefaultKeyAlgorithm = "ECDSA";

    /// <summary>The key size (the P-256 curve) a renewal uses when the current certificate's cannot be read or may not be kept.</summary>
    internal const int DefaultKeySize = 256;

    /// <summary>
    /// The key algorithm and size a scheduled renewal generates, so the renewed certificate keeps
    /// the key type of the one it replaces. In order: the algorithm and size recorded on the
    /// current certificate's request row (<paramref name="storedAlgorithm"/>,
    /// <paramref name="storedKeySize"/>: what setup or the administrator chose, with an ECDSA size
    /// stored as a curve name such as <c>P-384</c>); the public key of
    /// <paramref name="currentCert"/> (RSA modulus length, NIST curve, EdDSA type, or ML-DSA or
    /// SLH-DSA parameter set); and only when neither gives a pair that
    /// <see cref="KeyAlgorithmPolicy.IsAllowed(string, int)"/> accepts and the certificate may
    /// keep, <see cref="DefaultKeyAlgorithm"/> with <see cref="DefaultKeySize"/>. It may keep a
    /// classical key (<see cref="WebTlsKeyPolicy.IsClassical"/>: RSA or ECDSA) and, when
    /// <paramref name="keepMlDsa"/> is true, an ML-DSA key, returned as its parameter set
    /// (<see cref="WebTlsKeyPolicy.MlDsaParameterSet"/>, <c>ML-DSA-65</c>) with the size as read.
    /// A post-quantum key is never chosen when neither the row nor the certificate has one: the
    /// default is classical. An SLH-DSA, Composite ML-DSA or EdDSA key is replaced by the default.
    /// Nothing is guessed from a size that does not parse.
    /// </summary>
    /// <param name="storedAlgorithm">The key algorithm on the current certificate's request row.</param>
    /// <param name="storedKeySize">The key size on that row.</param>
    /// <param name="currentCert">The current certificate.</param>
    /// <param name="keepMlDsa">Whether an ML-DSA key is kept: true for the scheduled renewal, false for the replacement at start after a restore.</param>
    internal static (string Algorithm, int Size, RenewalKeySource Source) ResolveRenewalKey(
        string? storedAlgorithm, string? storedKeySize, X509Certificate2? currentCert, bool keepMlDsa = true)
    {
        if (!string.IsNullOrWhiteSpace(storedAlgorithm))
        {
            var algorithm = storedAlgorithm.Trim();
            var isEcdsa = algorithm.Equals("ECDSA", StringComparison.OrdinalIgnoreCase);
            var isRsa = algorithm.Equals("RSA", StringComparison.OrdinalIgnoreCase);
            var sizeText = storedKeySize?.Trim() ?? string.Empty;
            if (isEcdsa)
            {
                sizeText = sizeText.ToUpperInvariant() switch
                {
                    "P-256" or "SECP256R1" => "256",
                    "P-384" or "SECP384R1" => "384",
                    "P-521" or "SECP521R1" => "521",
                    _ => sizeText,
                };
            }

            var size = 0;
            // EdDSA, ML-DSA and SLH-DSA have no size, and their rows may hold none.
            var sizeRead = (sizeText.Length == 0 && !isEcdsa && !isRsa)
                || int.TryParse(sizeText, System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out size);
            if (sizeRead && KeyAlgorithmPolicy.IsAllowed(algorithm, size) && Kept(algorithm, size, keepMlDsa) is { } kept)
                return (kept.Algorithm, kept.Size, RenewalKeySource.StoredRequest);
        }

        if (currentCert != null)
        {
            try
            {
                var publicKey = KeyCodec.PublicKeyOf(new X509CertificateParser().ReadCertificate(currentCert.RawData));
                (string Algorithm, int Size)? fromCert = publicKey switch
                {
                    RsaKeyParameters rsa => ("RSA", rsa.Modulus.BitLength),
                    ECPublicKeyParameters ec => ("ECDSA", ec.Parameters.Curve.FieldSize),
                    Ed25519PublicKeyParameters => ("Ed25519", 0),
                    Ed448PublicKeyParameters => ("Ed448", 0),
                    MLDsaPublicKeyParameters mlDsa => (mlDsa.Parameters.Name, 0),
                    SlhDsaPublicKeyParameters slhDsa => (slhDsa.Parameters.Name, 0),
                    _ => null,
                };
                // IsAllowedPublicKey also refuses an EC key on a curve that merely has an allowed length.
                if (fromCert is var (certAlgorithm, certSize)
                    && KeyAlgorithmPolicy.IsAllowedPublicKey(publicKey, out _)
                    && KeyAlgorithmPolicy.IsAllowed(certAlgorithm, certSize)
                    && Kept(certAlgorithm, certSize, keepMlDsa) is { } kept)
                    return (kept.Algorithm, kept.Size, RenewalKeySource.Certificate);
            }
            catch (Exception ex) when (ex is Org.BouncyCastle.Security.Certificates.CertificateException
                or IOException or ArgumentException or InvalidOperationException)
            {
                // An unreadable certificate leaves the default below.
            }
        }

        return (DefaultKeyAlgorithm, DefaultKeySize, RenewalKeySource.Default);
    }

    /// <summary>
    /// The key <see cref="ResolveRenewalKey"/> keeps for <paramref name="algorithm"/> with
    /// <paramref name="size"/>: the pair itself for a classical key; the parameter set and the
    /// size for an ML-DSA key when <paramref name="keepMlDsa"/> is true; null for any other.
    /// </summary>
    private static (string Algorithm, int Size)? Kept(string algorithm, int size, bool keepMlDsa)
    {
        if (WebTlsKeyPolicy.IsClassical(algorithm, size))
            return (algorithm, size);
        if (keepMlDsa && WebTlsKeyPolicy.MlDsaParameterSet(algorithm, size) is { } parameterSet)
            return (parameterSet, size);
        return null;
    }

    /// <summary>
    /// Renews the Web TLS certificate through the standard CSR → profile validation →
    /// CertificateIssuanceService pipeline. Reuses the subject DN and SANs from the current
    /// certificate's row (DNS and IP only, as every Web TLS path requires; another type refuses
    /// the renewal rather than being dropped) and the key algorithm and size
    /// <see cref="ResolveRenewalKey"/> reads from the current certificate, not a fixed ECDSA
    /// P-256. A key type the profiles no longer allow fails the renewal, which is notified, rather
    /// than being replaced by another; an ML-DSA key is kept, and an SLH-DSA, Composite ML-DSA or
    /// EdDSA key is replaced by the default, with a warning. A renewed certificate this server
    /// cannot present in a test handshake (<see cref="WebTlsCertificateFile.ServerContextFor"/>)
    /// is not put in service, and the failure is notified.
    /// After issuance the certificate is checked and written through
    /// <see cref="WebTlsCertificateFile"/>, and put in service.
    /// </summary>
    private async Task RenewCertificateAsync(X509Certificate2 currentCert, CancellationToken cancellationToken)
    {
        var currentSerial = currentCert.SerialNumber;
        var dbCert = await _db.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(currentSerial, cancellationToken);

        if (dbCert == null)
        {
            _logger.LogWarning("Current Web TLS cert (SN={Serial}) not found in database.", currentSerial);
            return;
        }

        // Resolve signing profile for the issuance pipeline
        if (dbCert.SigningProfileId == null)
        {
            _logger.LogWarning("No signing profile on current TLS cert for renewal");
            return;
        }

        // Look up the Web TLS cert profile (or fall back to the cert's existing profile)
        var certProfile = await _db.CertProfiles
            .FirstOrDefaultAsync(cp => cp.Name == ModularCA.Shared.Utils.SystemCertProfiles.WebTls, cancellationToken);
        var certProfileId = certProfile?.Id ?? dbCert.CertProfileId
            ?? throw new InvalidOperationException("No cert profile available for TLS renewal");

        // Generate CSR through the infrastructure pipeline
        var subjectDn = dbCert.SubjectDN;
        // The SANs were never passed here, so a renewed Web TLS certificate carried none and
        // clients matching the host name against SANs refused it.
        var sans = UpnSanEncoding.DeserializeStoredSans(dbCert.SubjectAlternativeNamesJson);
        if (sans.Count == 0)
            sans = SansOf(currentCert);
        WebTlsProvisioningService.EnsureDnsOrIpSans(sans);
        // The key the administrator chose at the last issue, as its request row records it; else
        // the key the certificate itself carries. This was a fixed ECDSA P-256, so the first
        // scheduled renewal quietly replaced an RSA or P-384 key with a P-256 one.
        var currentRequest = await _db.CertificateRequests
            .AsNoTracking()
            .Where(r => r.IssuedCertificateId == dbCert.CertificateId)
            .OrderByDescending(r => r.SubmittedAt)
            .Select(r => new { r.KeyAlgorithm, r.KeySize })
            .FirstOrDefaultAsync(cancellationToken);
        var renewalKey = ResolveRenewalKey(currentRequest?.KeyAlgorithm, currentRequest?.KeySize, currentCert);
        if (renewalKey.Source == RenewalKeySource.Default)
            _logger.LogWarning(
                "TLS renewal: the key type of the current certificate (SN={Serial}) could not be read, or is not one a Web TLS certificate may keep (RSA, ECDSA or ML-DSA); using {Algorithm} {Size}",
                currentSerial, renewalKey.Algorithm, renewalKey.Size);
        var (csrId, keyPair) = await _csrService.GenerateInfrastructureCsrAsync(
            subjectDn, renewalKey.Algorithm, renewalKey.Size, certProfileId, dbCert.SigningProfileId.Value, sans);

        // Issue through the standard pipeline — CA is in the keystore at renewal time. The Web TLS
        // issuance always shortens to the space ceiling, as a scheduled renewal must (a refusal would
        // let a space setting quietly stop the CA renewing its own TLS certificate), and carries the
        // one named PQC Only exemption (decision D4).
        var result = await _issuanceService.IssueWebTlsCertificateAsync(csrId, null, null, cancellationToken);

        if (result.Warnings.Count > 0)
            foreach (var w in result.Warnings)
                _logger.LogWarning("TLS renewal warning: {Warning}", w);

        // Parse the issued cert
        var tlsCert = CertificateUtil.ParseFromPem(result.Pem);
        var newSerial = CertificateUtil.FormatSerialNumber(tlsCert.SerialNumber);

        // The issuing CA and those above it, for the file's chain and the check of it.
        var signingProfile = await _db.SigningProfiles.AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == dbCert.SigningProfileId, cancellationToken);
        var issuers = await WebTlsCertificateFile.IssuerChainAsync(_db, signingProfile?.IssuerId, cancellationToken);

        // Built and loaded in memory and checked (its private key, its chain) before any file is
        // touched, then written to a temporary file and renamed over api-tls.pfx, with the file
        // replaced kept as .bak (and the two before it), so an operator can go back several
        // renewals. The routine is the one the reissue endpoint and the provisioning at start
        // use, and it serializes them: a manual "Run Now" cannot race a cron tick on the
        // temporary file. The file keeps the configured password, so config.yaml is not written.
        // A certificate that fails the check throws, which is logged and notified by the caller;
        // a chain that did not validate used to be logged only.
        var replacement = WebTlsCertificateFile.Prepare(tlsCert, keyPair.Private, issuers, _config.Https.CertificatePassword);
        await WebTlsCertificateFile.ReplaceAsync(BaseDirectory, replacement, _config.Https,
            alsoSet: null, writeConfigFile: null, configMustBeSaved: false, configFilePath: null,
            _certProvider, _logger, cancellationToken);

        _logger.LogInformation("Web TLS certificate renewed via standard pipeline. New SN={Serial}, Expires={NotAfter}",
            newSerial, tlsCert.NotAfter);

        await _audit.LogAsync(AuditActionType.TlsCertificateRenewed, null, SchedulerService.AuditActor,
            "Certificate", newSerial,
            new { OldSerial = currentSerial, NewSerial = newSerial, tlsCert.NotAfter });

        await _notifications.NotifyTlsCertRenewedAsync(newSerial, tlsCert.NotAfter);
    }
}

/// <summary>Whether <see cref="TlsRenewalJob"/> renews the Web TLS certificate in service (<see cref="TlsRenewalJob.Outlook"/>).</summary>
[System.Text.Json.Serialization.JsonConverter(typeof(System.Text.Json.Serialization.JsonStringEnumConverter<WebTlsRenewalState>))]
public enum WebTlsRenewalState
{
    /// <summary>Renewed by the first check at or after its renewal date, which is still ahead.</summary>
    Scheduled,

    /// <summary>Inside its renewal window: renewed by the next check, unless that renewal fails.</summary>
    Due,

    /// <summary>The HTTPS mode is not <c>SelfIssued</c>; the job renews only a certificate this CA issued.</summary>
    NotSelfIssued,

    /// <summary>No database row, or a row with no signing profile: the job skips it with a warning.</summary>
    NoRecord,

    /// <summary>The renewal check schedule is empty, which turns the job off.</summary>
    ScheduleOff,

    /// <summary>The renewal check schedule is not a cron expression, so the job never runs.</summary>
    ScheduleInvalid,

    /// <summary>The renewal window is not an ISO 8601 duration, so every run fails.</summary>
    WindowInvalid,
}

/// <summary>What <see cref="TlsRenewalJob.Outlook"/> found.</summary>
/// <param name="State">Whether the certificate is renewed, or why not.</param>
/// <param name="DueAtUtc">For <see cref="WebTlsRenewalState.Scheduled"/> and <see cref="WebTlsRenewalState.Due"/>: <c>notAfter - RenewalWindow</c>, from when a check renews it.</param>
/// <param name="NextCheckUtc">For those two: the first scheduled check at or after that date, or after now when it has passed.</param>
public sealed record WebTlsRenewalOutlook(WebTlsRenewalState State, DateTime? DueAtUtc, DateTime? NextCheckUtc);
