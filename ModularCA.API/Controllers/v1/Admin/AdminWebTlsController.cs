using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ModularCA.Core.Helpers;
using ModularCA.Shared.Errors;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for inspecting and reissuing the running Web TLS certificate that fronts
/// the management API. A reissue is checked against the certificate profile of the certificate
/// in service (the seeded Web TLS Certificate Profile) and the signing profile it is issued
/// under; no request profile is applied (see <see cref="ReissueWebTls"/>). Hot-reload is
/// performed via <see cref="ApiCertificateProvider"/>, and the
/// reissue endpoint is gated behind the same <c>reissue-cert</c> step-up MFA operation that
/// the generic certificate reissue endpoints use. Read operations are open to any caller that
/// satisfies the <c>SystemAdmin</c> policy.
/// </summary>
[ApiController]
[Route("api/v1/admin/webtls")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminWebTlsController(
    ModularCADbContext db,
    ICertificateIssuanceService issuance,
    ICsrService csrService,
    ICertificateRevocationService revocation,
    ApiCertificateProvider certProvider,
    IDistributedCache cache,
    ICurrentUserService currentUser,
    IAuditService audit,
    SystemConfig config,
    EnvVarConfigOverlay envOverlay) : ControllerBase
{
    private readonly ModularCADbContext _db = db;
    private readonly ICertificateIssuanceService _issuance = issuance;
    private readonly ICsrService _csrService = csrService;
    private readonly ICertificateRevocationService _revocation = revocation;
    private readonly ApiCertificateProvider _certProvider = certProvider;
    private readonly IDistributedCache _cache = cache;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IAuditService _audit = audit;
    private readonly SystemConfig _config = config;

    /// <summary>
    /// The directory whose <c>config</c> folder holds <c>api-tls.pfx</c>: the application
    /// directory in the product. A test points it at a directory of its own, so that it never
    /// writes into the one every test shares.
    /// </summary>
    internal string BaseDirectory { get; set; } = AppContext.BaseDirectory;

    /// <summary>
    /// Returns the Web TLS certificate in service, the console's own HTTPS certificate, with what
    /// a reissue form needs.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Read from the certificate this node serves. The answer has <c>serialNumber</c> (upper-case
    /// hex, no separators), the subject fields <c>commonName</c>, <c>organization</c>,
    /// <c>organizationalUnit</c>, <c>locality</c>, <c>state</c> and <c>country</c>, <c>sans</c>
    /// (as <c>DNS:name</c> or <c>IP:address</c>, from the certificate's record when it has one),
    /// <c>notBefore</c>, <c>notAfter</c>, <c>daysUntilExpiry</c> (whole days, negative once
    /// expired), <c>isExpired</c>, <c>sha256Fingerprint</c>, <c>httpsPort</c>, and the
    /// <c>signingProfileId</c>, <c>signingProfileName</c>, <c>keyAlgorithm</c> and <c>keySize</c>
    /// it was requested with.
    /// </para>
    /// <para>
    /// <c>issuerName</c> is the issuer's common name (its whole DN when it has none);
    /// <c>issuerCaId</c> and <c>issuerIsRoot</c> name the CA of this instance that issued it, null
    /// when none did or the certificate has no record. <c>certificateId</c> is null when the
    /// certificate has no record, and then it cannot be reissued or renewed here.
    /// </para>
    /// <para>
    /// The renewal fields: <c>httpsMode</c> (<c>SelfIssued</c>, <c>Custom</c> or
    /// <c>Pending</c>), <c>renewalWindow</c> (an ISO 8601 duration), <c>renewalCheckSchedule</c>
    /// (cron), and <c>renewalState</c>: <c>Scheduled</c> (renewed by the first check on or after
    /// its renewal date), <c>Due</c> (renewed by the next check), <c>NotSelfIssued</c>,
    /// <c>NoRecord</c>, <c>ScheduleOff</c>, <c>ScheduleInvalid</c> or <c>WindowInvalid</c>. For
    /// <c>Scheduled</c> and <c>Due</c>, <c>renewalDueAt</c> is <c>notAfter</c> minus the window
    /// and <c>renewalNextCheckAt</c> the check that renews it.
    /// </para>
    /// <para>
    /// 404 when no Web TLS certificate is loaded (setup not finished). Reading changes nothing
    /// and needs no step-up.
    /// </para>
    /// </remarks>
    /// <returns>The certificate in service and its renewal outlook.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(WebTlsCertStatusResponse), 200)]
    public async Task<IActionResult> GetStatus()
    {
        var current = _certProvider.GetCertificate();
        if (current == null)
            return NotFound(new { error = "Web TLS certificate not loaded." });

        var normalizedSerial = NormalizeSerial(current.SerialNumber);

        // Attempt to find the matching DB row — optional, the response stays usable without it.
        var dbCert = await _db.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(normalizedSerial);

        // Read from the certificate's encoded subject, not from .NET's text of it, which quotes
        // and orders values in its own way.
        var dnComponents = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (field, value) in SubjectDnText.FieldsOf(
            Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(current.SubjectName.RawData))))
            dnComponents[field] = value;

        // Prefer the persisted SAN list (canonical issuance record) when available; otherwise
        // fall back to parsing the X509 SAN extension off the in-memory certificate.
        var sans = ExtractSans(current, dbCert);

        var nowUtc = DateTime.UtcNow;
        var notAfterUtc = current.NotAfter.ToUniversalTime();
        var daysUntilExpiry = (int)Math.Floor((notAfterUtc - nowUtc).TotalDays);
        var https = _config.Https ?? new HttpsConfig();
        var renewal = ModularCA.Core.Services.SchedulerJobs.TlsRenewalJob.Outlook(https, notAfterUtc, dbCert, nowUtc);

        // Resolve signing profile + key params from the CSR record
        Guid? signingProfileId = null;
        string? signingProfileName = null;
        string? keyAlgorithm = null;
        string? keySize = null;
        if (dbCert != null)
        {
            var csr = await _db.CertificateRequests
                .AsNoTracking()
                .Include(c => c.SigningProfile)
                .FirstOrDefaultAsync(c => c.IssuedCertificateId == dbCert.CertificateId);
            signingProfileId = csr?.SigningProfileId;
            signingProfileName = csr?.SigningProfile?.Name;
            keyAlgorithm = csr?.KeyAlgorithm;
            keySize = csr?.KeySize;
        }
        var issuer = await IssuerOfAsync(current, dbCert);

        var response = new WebTlsCertStatusResponse
        {
            SerialNumber = normalizedSerial,
            CommonName = dnComponents.GetValueOrDefault("CN"),
            Organization = dnComponents.GetValueOrDefault("O"),
            OrganizationalUnit = dnComponents.GetValueOrDefault("OU"),
            Locality = dnComponents.GetValueOrDefault("L"),
            State = dnComponents.GetValueOrDefault("ST"),
            Country = dnComponents.GetValueOrDefault("C"),
            Sans = sans,
            NotBefore = current.NotBefore.ToUniversalTime(),
            NotAfter = notAfterUtc,
            DaysUntilExpiry = daysUntilExpiry,
            IsExpired = notAfterUtc < nowUtc,
            HttpsPort = https.Port,
            SigningProfileId = signingProfileId,
            SigningProfileName = signingProfileName,
            KeyAlgorithm = keyAlgorithm,
            KeySize = keySize,
            IssuerName = issuer.Name,
            IssuerCaId = issuer.CaId,
            IssuerIsRoot = issuer.IsRoot,
            CertificateId = dbCert?.CertificateId,
            Sha256Fingerprint = current.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256),
            HttpsMode = https.Mode,
            RenewalWindow = https.RenewalWindow,
            RenewalCheckSchedule = https.RenewalCheckSchedule,
            RenewalState = renewal.State,
            RenewalDueAt = renewal.DueAtUtc,
            RenewalNextCheckAt = renewal.NextCheckUtc,
        };

        return Ok(response);
    }

    /// <summary>
    /// The issuer of the certificate in service: the common name of its issuer DN (the whole DN
    /// when it has none), and the CA of this instance that issued it, resolved from its record as
    /// the certificate lists resolve it (<see cref="CertificateLifecycle.IssuingCaMap"/>: the issuer
    /// certificate, then the signing profile), with whether that CA is a root. A certificate with
    /// no record, or one whose issuer is no CA of this instance, has no CA.
    /// </summary>
    private async Task<(string? Name, Guid? CaId, bool? IsRoot)> IssuerOfAsync(X509Certificate2 current, CertificateEntity? dbCert)
    {
        string? name = null;
        foreach (var (field, value) in SubjectDnText.FieldsOf(
            Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(current.IssuerName.RawData))))
        {
            if (string.Equals(field, "CN", StringComparison.OrdinalIgnoreCase))
            {
                name = value;
                break;
            }
        }
        name ??= string.IsNullOrWhiteSpace(current.Issuer) ? null : current.Issuer;

        if (dbCert == null)
            return (name, null, null);
        var caMap = await CertificateLifecycle.IssuingCaMap.LoadAsync(_db, await IssuerChainResolver.ResolveCaCertificateOwnersAsync(_db));
        if (caMap.CaOf(dbCert.IssuerCertificateId, dbCert.SigningProfileId) is not Guid caId)
            return (name, null, null);
        var ca = await _db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId && !c.IsDeleted)
            .Select(c => new { c.Id, c.Type })
            .FirstOrDefaultAsync();
        return ca == null ? (name, null, null) : (name, ca.Id, ca.Type == "Root");
    }

    /// <summary>
    /// Issues a new Web TLS certificate with a new key and puts it in service at once, with no
    /// restart. It saves through <see cref="WebTlsCertificateFile.ReplaceAsync"/> rather than
    /// <see cref="ConfigSave.BeginAsync"/> on purpose: a failed save must put back the certificate
    /// file and the certificate in service together with the HTTPS settings, which that does.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body: the subject fields <c>commonName</c>, <c>organization</c>,
    /// <c>organizationalUnit</c>, <c>locality</c>, <c>state</c> and <c>country</c>, each written
    /// into the new subject as typed (commas and other special characters included) and left out
    /// when blank, and with none given the subject in service is kept; <c>sans</c>, as
    /// <c>DNS:name</c> or <c>IP:address</c>; <c>validityDays</c> (397 by default, capped by the
    /// certificate profile); <c>signingProfileId</c>, to issue from another signing profile and so
    /// another CA (by default the one in service); and <c>keyAlgorithm</c> and <c>keySize</c>
    /// (ECDSA with a 256-bit key by default).
    /// </para>
    /// <para>
    /// The key must be ECDSA (256, 384 or 521), RSA (2048, 3072, 4096, 7680 or 8192) or an ML-DSA
    /// parameter set (<c>ML-DSA-44</c>, <c>ML-DSA-65</c>, <c>ML-DSA-87</c>): SLH-DSA and Composite
    /// ML-DSA have not been tested in any browser and EdDSA is refused by browsers and the server,
    /// so a certificate with one could lock every administrator out of the console. Only some
    /// browsers can open the console over an ML-DSA certificate; the console warns before it sends
    /// such a request.
    /// </para>
    /// <para>
    /// The request is checked against the certificate profile of the certificate in service and
    /// the chosen signing profile: the system key policy, the allowed key algorithms, sizes and
    /// signature algorithms, the profile's maximum validity and usages, the allowed extended key
    /// usages, the issuing CA's state and name constraints, and the certificate policy. No request
    /// profile applies, and the quota, the profile's minimum validity and the space's validity
    /// ceiling do not either. Under PQC Only it is the one certificate that may keep an RSA or
    /// ECDSA key; with an ML-DSA key it is judged like any other.
    /// </para>
    /// <para>
    /// Before anything is written, the new certificate and its key are built into a PKCS#12 file
    /// and checked: it loads, has its key, the key signs, it chains to its issuing CA, and a
    /// post-quantum certificate can be presented by this server, tested in a handshake for an
    /// ML-DSA key. Only then is the file replaced in one step and the certificate put in service
    /// for every new TLS connection; the earlier file is kept as <c>api-tls.pfx.bak</c>. The
    /// certificate it replaces is then revoked as <c>Superseded</c>; a failure to revoke it does
    /// not undo the reissue.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>reissue-cert</c>, issued for the target <c>webtls</c>, in the
    /// <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c> without one). 400 for a
    /// subject value the certificate cannot carry (a common name over 64 characters, for one), a
    /// SAN of another type, a refused key, an unknown signing profile, a certificate in service
    /// whose original request is missing, and a request the checks refuse. 404 when no Web TLS
    /// certificate is loaded. 500 when the certificate in service has no record, and when the new
    /// certificate fails its checks or cannot be saved: then the file, the configuration and the
    /// certificate in service are as they were. 409, with nothing issued, when another settings
    /// save kept this node's settings for 15 seconds. 503 in maintenance and DR mode. Every attempt
    /// writes a <c>CertificateReissued</c> audit record, successful or not.
    /// </para>
    /// </remarks>
    /// <param name="request">The new certificate's subject, names, validity, signing profile and key.</param>
    /// <param name="mfaToken">The step-up token for <c>reissue-cert</c>, sent as the <c>X-MFA-Token</c> header.</param>
    /// <returns><c>{ message, previousSerialNumber, newSerialNumber, validTo, restartRequired }</c>; <c>restartRequired</c> is always false.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("reissue")]
    [ProducesResponseType(typeof(WebTlsReissueResult), 200)]
    public async Task<IActionResult> ReissueWebTls(
        [FromBody] ReissueWebTlsRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null)
            return Unauthorized();

        var userId = _currentUser.User.Id;
        var username = _currentUser.User.Username;

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ReissueCert, "webtls"))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var current = _certProvider.GetCertificate();
        if (current == null)
            return NotFound(new { error = "Web TLS certificate not loaded." });

        var normalizedSerial = NormalizeSerial(current.SerialNumber);
        var currentCertEntity = await _db.Certificates
            .ResolveBySerialOrNullAsync(normalizedSerial);

        if (currentCertEntity == null)
        {
            Serilog.Log.Warning("Web TLS reissue: cert serial lookup failed. Raw={RawSerial}, Normalized={NormalizedSerial}",
                current.SerialNumber, normalizedSerial);
            return StatusCode(500, new
            {
                error = "Current Web TLS cert has no database record — cannot reissue via the generic service. Bootstrap or re-run setup."
            });
        }

        // Build subject DN from the request fields, each value escaped so the CSR's subject
        // parser gives it back as typed; one it cannot carry is refused, naming the field.
        var parts = new List<(string Field, string Type, string Value)>();
        void AddPart(string field, string type, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value)) parts.Add((field, type, value.Trim()));
        }
        AddPart("commonName", "CN", request.CommonName);
        AddPart("organizationalUnit", "OU", request.OrganizationalUnit);
        AddPart("organization", "O", request.Organization);
        AddPart("locality", "L", request.Locality);
        AddPart("state", "ST", request.State);
        AddPart("country", "C", request.Country);
        foreach (var (field, type, value) in parts)
        {
            if (SubjectDnText.WhyNotCarried(type, value) is { } why)
                return BadRequest(new { error = $"The certificate's subject cannot carry {field} '{value}': {why}. Change the value or leave it out." });
        }
        var newSubjectDn = parts.Count > 0
            ? SubjectDnText.Write([.. parts.Select(p => (p.Type, p.Value))])
            : Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(current.SubjectName.RawData)).ToString();

        // Resolve the Web TLS cert profile and signing profile from the current cert's CSR
        var currentCsr = await _db.CertificateRequests
            .Include(c => c.CertProfile)
            .Include(c => c.SigningProfile)
            .FirstOrDefaultAsync(c => c.IssuedCertificateId == currentCertEntity.CertificateId);

        if (currentCsr?.CertProfileId == null || currentCsr?.SigningProfileId == null)
            return BadRequest(new { error = "Cannot determine cert/signing profile for reissue. The original CSR record is missing." });

        // Use requested signing profile or fall back to the current cert's profile
        var signingProfileId = request.SigningProfileId ?? currentCsr.SigningProfileId.Value;
        var signingProfile = await _db.SigningProfiles
            .AsNoTracking()
            .FirstOrDefaultAsync(sp => sp.Id == signingProfileId);
        if (signingProfile == null)
            return BadRequest(new { error = $"Signing profile {signingProfileId} not found." });

        var sans = request.Sans ?? new List<string>();
        // The Web TLS certificate carries DNS and IP names only; anything else, or an unprefixed
        // line, is refused here rather than issued.
        foreach (var san in sans)
        {
            var colon = san?.IndexOf(':') ?? -1;
            var type = colon > 0 ? san![..colon].Trim() : string.Empty;
            if (!type.Equals("DNS", StringComparison.OrdinalIgnoreCase) && !type.Equals("IP", StringComparison.OrdinalIgnoreCase))
                return BadRequest(new { error = $"SAN '{san}' is not supported on the Web TLS certificate; use DNS:name or IP:address." });
        }
        var validityDays = request.ValidityDays ?? 397;
        var keyAlgorithm = request.KeyAlgorithm ?? "ECDSA";
        // ML-DSA has no size; 256 is the ECDSA default only.
        var keySize = request.KeySize > 0 ? request.KeySize : WebTlsKeyPolicy.MlDsaParameterSet(keyAlgorithm, 0) != null ? 0 : 256;
        if (WebTlsKeyPolicy.Refusal(keyAlgorithm, keySize) is { } keyRefusal)
            return BadRequest(new { error = keyRefusal });
        // The signing profile lists ML-DSA by parameter set, not by family name.
        if (WebTlsKeyPolicy.MlDsaParameterSet(keyAlgorithm, keySize) is { } parameterSet)
            keyAlgorithm = parameterSet;

        // The new certificate's settings are written under the settings gate, taken before anything
        // is issued so that a busy gate (409) leaves nothing issued.
        var (settingsHold, settingsBusy) = await ConfigSave.HoldAsync(HttpContext);
        if (settingsBusy != null)
            return settingsBusy;
        await using var heldGate = settingsHold;
        try
        {
            // Generate a fresh CSR + key pair through the infrastructure pipeline
            var (csrId, keyPair) = await _csrService.GenerateInfrastructureCsrAsync(
                newSubjectDn, keyAlgorithm, keySize,
                currentCsr.CertProfileId.Value, signingProfileId,
                sans);

            // Issue the cert through the standard pipeline
            var notBefore = DateTime.UtcNow;
            var notAfter = notBefore.AddDays(validityDays);
            var result = await _issuance.IssueWebTlsCertificateAsync(csrId, notBefore, notAfter);

            // Parse the issued cert for PFX export
            var issuedCert = ModularCA.Shared.Utils.CertificateUtil.ParseFromPem(result.Pem);
            var newSerial = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(issuedCert.SerialNumber);
            var newValidTo = issuedCert.NotAfter;

            // The new certificate is built into its file and loaded from it in memory, and checked,
            // before anything is written; then the file is replaced in one step. This used to
            // delete api-tls.pfx, write the new one and save its password before the file had
            // been loaded once, so a certificate that did not load stayed on disk, with the old
            // one in memory, for the next start to fail on.
            var issuers = await WebTlsCertificateFile.IssuerChainAsync(_db, signingProfile.IssuerId);
            var replacement = WebTlsCertificateFile.Prepare(issuedCert, keyPair.Private, issuers,
                WebTlsCertificateFile.PasswordFor(_config.Https, BaseDirectory));
            await WebTlsCertificateFile.ReplaceAsync(BaseDirectory, replacement, _config.Https,
                alsoSet: null,
                writeConfigFile: () => ConfigSave.WriteFile(HttpContext, _config, envOverlay),
                configMustBeSaved: true,
                configFilePath: HttpContext.RequestServices?.GetService<ModularCA.Core.Services.Settings.SettingsPersistence>()?.ConfigPath,
                _certProvider,
                HttpContext.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger(typeof(AdminWebTlsController))
                    ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);

            Serilog.Log.Information(
                "Web TLS certificate reissued and hot-swapped. SN={Serial}, ValidTo={ValidTo:O}",
                newSerial, newValidTo);

            // Revoke the previous cert as Superseded now that the replacement is live.
            // Unlike the generic ReissueCertificateAsync flow (which auto-revokes), the Web TLS
            // path issues a fresh CSR + keypair via GenerateInfrastructureCsrAsync + IssueWebTlsCertificateAsync
            // because the algorithm/size can change and the in-memory keypair is needed to build the
            // PFX. That bypasses the auto-revoke, so we trigger it explicitly here. Wrapped in
            // try/catch because a CRL-regen failure shouldn't roll back a successful hot-swap —
            // the new cert is already live; the old one will be picked up on the next CRL pass.
            bool oldRevoked = false;
            try
            {
                if (!currentCertEntity.Revoked)
                {
                    // The product's own consequence of the reissue: its fact takes the queue.
                    await _revocation.RevokeCertificateAsync(
                        currentCertEntity.CertificateId, null, RevocationReason.Superseded, null,
                        new RevocationActor(null, "system"), RevocationJournaling.Queued);
                    oldRevoked = true;
                }
            }
            catch (Exception revokeEx)
            {
                Serilog.Log.Warning(revokeEx,
                    "Web TLS reissue: failed to revoke superseded cert SN={Serial}. Replacement is live.",
                    normalizedSerial);
            }

            await _audit.LogAsync(
                AuditActionType.CertificateReissued,
                userId, username,
                targetEntityType: "WebTls",
                targetEntityId: currentCertEntity.CertificateId.ToString(),
                details: new
                {
                    PreviousSerial = normalizedSerial,
                    NewSerial = newSerial,
                    NewSubjectDn = newSubjectDn,
                    NewSans = sans,
                    NewValidTo = newValidTo,
                    HotReloaded = true,
                    PreviousRevoked = oldRevoked
                },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

            return Ok(new
            {
                message = "Web TLS certificate reissued and loaded. New TLS connections will use the updated certificate. You may need to close and reopen your browser to see the change.",
                previousSerialNumber = normalizedSerial,
                newSerialNumber = newSerial,
                validTo = newValidTo,
                restartRequired = false
            });
        }
        catch (WebTlsCertificateFileException ex)
        {
            // The certificate was issued and could not be checked or saved. No file changed and
            // the certificate in service is the earlier one; that is the server's fault, not the request's.
            Serilog.Log.Error(ex, "Web TLS reissue: the new certificate was not put in service");
            await AuditFailureAsync(ex.Message);
            return StatusCode(500, new { error = ex.Message });
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            await AuditFailureAsync(ex.Message);
            return BadRequest(new { error = ex.Message });
        }

        // A Web TLS reissue failure is a security-relevant event because the running TLS chain
        // remains the previous (potentially expiring) cert. Emit the same CertificateReissued
        // action type with success=false so SIEM can correlate failures against the success
        // path. Audit emission is wrapped so it cannot mask the original response.
        async Task AuditFailureAsync(string errorMessage)
        {
            try
            {
                await _audit.LogAsync(
                    AuditActionType.CertificateReissued,
                    userId, username,
                    targetEntityType: "WebTls",
                    targetEntityId: currentCertEntity.CertificateId.ToString(),
                    details: new
                    {
                        PreviousSerial = normalizedSerial,
                        AttemptedNewSubjectDn = newSubjectDn,
                        AttemptedSans = sans,
                        HotReloaded = false,
                    },
                    sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: errorMessage);
            }
            catch (Exception auditEx)
            {
                Serilog.Log.Warning(auditEx, "Audit emission for failed Web TLS reissue failed");
            }
        }
    }

    /// <summary>
    /// Normalizes a certificate serial number to uppercase hex with no delimiters so equality
    /// comparisons between the in-memory <see cref="X509Certificate2.SerialNumber"/> and the
    /// stored <see cref="CertificateEntity.SerialNumber"/> are consistent across both sources.
    /// </summary>
    /// <summary>
    /// Normalizes a certificate serial number to the stored form
    /// (<see cref="ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber"/>): upper-case hex
    /// in whole octets, no delimiters, no zero octet in front.
    /// <para>
    /// Delegates to <see cref="ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup"/>.
    /// This logic was private here while EST re-enrollment compared serials without it, so a
    /// revoked client certificate whose serial had a leading zero nibble was never matched.
    /// One copy now.
    /// </para>
    /// </summary>
    private static string NormalizeSerial(string? serial)
        => ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup(serial);

    /// <summary>
    /// Extracts the SAN list for the response payload. When a database record exists and has a
    /// non-empty <c>SubjectAlternativeNamesJson</c> column we use that (canonical issuance record).
    /// Otherwise we fall back to parsing the X509 SAN extension off the in-memory certificate so
    /// callers always get something usable. Entries are normalized to <c>DNS:</c> / <c>IP:</c>
    /// prefix casing.
    /// </summary>
    private static List<string> ExtractSans(X509Certificate2 cert, CertificateEntity? dbCert)
    {
        // Prefer the persisted JSON list when present.
        if (dbCert != null && !string.IsNullOrWhiteSpace(dbCert.SubjectAlternativeNamesJson))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<List<string>>(dbCert.SubjectAlternativeNamesJson);
                if (parsed != null && parsed.Count > 0)
                    return parsed.Select(NormalizeSanPrefix).ToList();
            }
            catch (JsonException ex)
            {
                Serilog.Log.Warning(ex, "Web TLS status: failed to deserialize SubjectAlternativeNamesJson — falling back to X509 extension");
            }
        }

        // Fall back to the X509 SAN extension on the in-memory cert.
        var sans = new List<string>();
        foreach (var ext in cert.Extensions)
        {
            if (ext is X509SubjectAlternativeNameExtension sanExt)
            {
                foreach (var dns in sanExt.EnumerateDnsNames())
                    sans.Add($"DNS:{dns}");
                foreach (var ip in sanExt.EnumerateIPAddresses())
                    sans.Add($"IP:{ip}");
                break;
            }
        }
        return sans;
    }

    /// <summary>
    /// Normalizes the SAN prefix to canonical uppercase form (<c>DNS:</c>, <c>IP:</c>, etc.) so
    /// the response is consistent regardless of how the entries were persisted.
    /// </summary>
    private static string NormalizeSanPrefix(string entry)
    {
        var colonIdx = entry.IndexOf(':');
        if (colonIdx <= 0)
            return entry;
        var prefix = entry[..colonIdx].Trim().ToUpperInvariant();
        var value = entry[(colonIdx + 1)..].Trim();

        // Convert ASN.1 hex-encoded IP addresses (e.g., "#0a646918") to human-readable form
        if (prefix == "IP" && value.StartsWith('#') && (value.Length == 9 || value.Length == 33))
        {
            try
            {
                var hexBytes = Convert.FromHexString(value[1..]);
                var ip = new System.Net.IPAddress(hexBytes);
                value = ip.ToString();
            }
            catch { /* leave as-is if parsing fails */ }
        }

        return $"{prefix}:{value}";
    }
}

/// <summary>
/// Read-only response describing the currently-running Web TLS certificate. Used by the admin
/// UI to pre-populate the reissue form so operators can edit individual fields without having
/// to re-enter the full subject DN and SAN list.
/// </summary>
public class WebTlsCertStatusResponse
{
    /// <summary>Normalized uppercase-hex serial number with no delimiters.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Common Name (CN) parsed from the subject DN, if present.</summary>
    public string? CommonName { get; set; }

    /// <summary>Organization (O) parsed from the subject DN, if present.</summary>
    public string? Organization { get; set; }

    /// <summary>Organizational Unit (OU) parsed from the subject DN, if present.</summary>
    public string? OrganizationalUnit { get; set; }

    /// <summary>Locality (L) parsed from the subject DN, if present.</summary>
    public string? Locality { get; set; }

    /// <summary>State or Province (ST) parsed from the subject DN, if present.</summary>
    public string? State { get; set; }

    /// <summary>Country (C) parsed from the subject DN, if present.</summary>
    public string? Country { get; set; }

    /// <summary>The list of SANs as <c>DNS:host</c> or <c>IP:address</c> entries.</summary>
    public List<string> Sans { get; set; } = new();

    /// <summary>Certificate validity start (UTC).</summary>
    public DateTime NotBefore { get; set; }

    /// <summary>Certificate validity end (UTC).</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>Whole days remaining until expiry, rounded down: 0 in the last day, negative once expired.</summary>
    public int DaysUntilExpiry { get; set; }

    /// <summary>True when the certificate's <c>NotAfter</c> is in the past.</summary>
    public bool IsExpired { get; set; }

    /// <summary>The HTTPS port the console and the API are served on.</summary>
    public int HttpsPort { get; set; }

    /// <summary>The signing profile ID currently used for this cert.</summary>
    public Guid? SigningProfileId { get; set; }

    /// <summary>The signing profile name currently used for this cert.</summary>
    public string? SigningProfileName { get; set; }

    /// <summary>The key algorithm used for the current cert (e.g., ECDSA, RSA).</summary>
    public string? KeyAlgorithm { get; set; }

    /// <summary>The key size or curve label (e.g., "2048", "P-384") used for the current cert.</summary>
    public string? KeySize { get; set; }

    /// <summary>The common name of the certificate's issuer, or its whole issuer DN when that has no common name.</summary>
    public string? IssuerName { get; set; }

    /// <summary>The CA of this instance that issued the certificate, or null when none did or the certificate has no record.</summary>
    public Guid? IssuerCaId { get; set; }

    /// <summary>Whether the CA named by <c>issuerCaId</c> is a root CA; null when there is no such CA.</summary>
    public bool? IssuerIsRoot { get; set; }

    /// <summary>The certificate's database id, or null when it has no record (then it cannot be downloaded by serial, reissued or renewed).</summary>
    public Guid? CertificateId { get; set; }

    /// <summary>SHA-256 of the certificate's DER encoding, upper-case hex with no separators.</summary>
    public string Sha256Fingerprint { get; set; } = string.Empty;

    /// <summary>The configured HTTPS mode: <c>SelfIssued</c>, <c>Custom</c> or <c>Pending</c>.</summary>
    public string HttpsMode { get; set; } = string.Empty;

    /// <summary>The renewal window, an ISO 8601 duration.</summary>
    public string RenewalWindow { get; set; } = string.Empty;

    /// <summary>The cron expression of the renewal check.</summary>
    public string RenewalCheckSchedule { get; set; } = string.Empty;

    /// <summary>Whether the scheduled renewal renews this certificate, or why not.</summary>
    public ModularCA.Core.Services.SchedulerJobs.WebTlsRenewalState RenewalState { get; set; }

    /// <summary>For <c>Scheduled</c> and <c>Due</c>: <c>notAfter</c> minus the renewal window, from when a check renews it (UTC).</summary>
    public DateTime? RenewalDueAt { get; set; }

    /// <summary>For <c>Scheduled</c> and <c>Due</c>: the first scheduled check at or after <c>renewalDueAt</c>, or after now once that has passed (UTC).</summary>
    public DateTime? RenewalNextCheckAt { get; set; }
}

/// <summary>
/// Request body for the Web TLS reissue endpoint. All subject-DN component fields are optional.
/// The new subject is made of the fields that are given, and a field left null or blank is left
/// out of it; with none given, the subject of the certificate in service is kept.
/// </summary>
public class ReissueWebTlsRequest
{
    /// <summary>New Common Name (CN) for the reissued certificate.</summary>
    public string? CommonName { get; set; }

    /// <summary>New Organization (O) for the reissued certificate.</summary>
    public string? Organization { get; set; }

    /// <summary>New Organizational Unit (OU) for the reissued certificate.</summary>
    public string? OrganizationalUnit { get; set; }

    /// <summary>New Locality (L) for the reissued certificate.</summary>
    public string? Locality { get; set; }

    /// <summary>New State or Province (ST) for the reissued certificate.</summary>
    public string? State { get; set; }

    /// <summary>New Country (C) for the reissued certificate.</summary>
    public string? Country { get; set; }

    /// <summary>
    /// New SAN list as <c>DNS:host</c> or <c>IP:address</c> entries; any other type is refused
    /// with a 400. Issuance checks the names against the issuing CA's name constraints. No request
    /// profile's SAN rules apply.
    /// </summary>
    public List<string>? Sans { get; set; }

    /// <summary>
    /// Optional validity period in days; 397 when null. The certificate profile's maximum
    /// validity is the ceiling.
    /// </summary>
    public int? ValidityDays { get; set; }

    /// <summary>
    /// Signing profile ID to use for the reissued cert. When null, the current cert's
    /// signing profile is reused. Allows switching the issuing CA.
    /// </summary>
    public Guid? SigningProfileId { get; set; }

    /// <summary>
    /// Key algorithm for the new key pair: <c>ECDSA</c>, <c>RSA</c>, or an ML-DSA parameter set
    /// (<c>ML-DSA-44</c>, <c>ML-DSA-65</c>, <c>ML-DSA-87</c>). Default: ECDSA. Any other, SLH-DSA,
    /// Composite ML-DSA and EdDSA included, is refused with a 400.
    /// </summary>
    public string KeyAlgorithm { get; set; } = "ECDSA";

    /// <summary>Key size in bits: 256, 384 or 521 for ECDSA; 2048, 3072, 4096, 7680 or 8192 for RSA; ignored for an ML-DSA parameter set. Default: 256.</summary>
    public int KeySize { get; set; } = 256;
}

/// <summary>The answer to reissuing the Web TLS certificate.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened.</param>
/// <param name="PreviousSerialNumber">The serial number of the certificate replaced, upper-case hex.</param>
/// <param name="NewSerialNumber">The serial number of the new certificate, upper-case hex.</param>
/// <param name="ValidTo">When the new certificate expires (UTC).</param>
/// <param name="RestartRequired">Always false: the new certificate is in service at once.</param>
public sealed record WebTlsReissueResult(string Message, string PreviousSerialNumber, string NewSerialNumber, DateTime ValidTo, bool RestartRequired);
