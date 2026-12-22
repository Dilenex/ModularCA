using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Hosting;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for viewing and modifying runtime configuration.
/// Changes are applied to the in-memory config and persisted to config.yaml.
/// Some changes (log storage, listener ports, HTTPS) require a restart to take full effect.
/// Every endpoint needs a system administrator, and every write a step-up token
/// (<c>update-config</c>): the sections govern authentication, token binding,
/// network trust, audit, alerting and integration keys, which a system operator must not be able
/// to weaken or read. The notification page's operational summary is served by
/// <c>GET /api/v1/admin/notifications/delivery</c> instead.
/// </summary>
[ApiController]
[Route("api/v1/admin/config")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminConfigController(
    SystemConfig config,
    IHostApplicationLifetime appLifetime,
    IAuditService audit,
    ICurrentUserService currentUser,
    IDistributedCache cache,
    ISecurityAlertService alertService,
    Serilog.Core.LoggingLevelSwitch loggingLevelSwitch,
    EnvVarConfigOverlay envOverlay,
    ISecurityPolicyService securityPolicyService,
    ILdapPublisherPolicyService ldapPublisherPolicyService,
    ModularCA.Shared.Signing.ISigningService signer) : ControllerBase
{
    private readonly ModularCA.Shared.Signing.ISigningService _signer = signer;
    private readonly SystemConfig _config = config;
    private readonly IHostApplicationLifetime _appLifetime = appLifetime;
    private readonly IAuditService _audit = audit;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IDistributedCache _cache = cache;
    private readonly ISecurityAlertService _alertService = alertService;
    private readonly EnvVarConfigOverlay _envOverlay = envOverlay;
    private readonly Serilog.Core.LoggingLevelSwitch _loggingLevelSwitch = loggingLevelSwitch;
    private readonly ISecurityPolicyService _securityPolicyService = securityPolicyService;
    private readonly ILdapPublisherPolicyService _ldapPublisherPolicyService = ldapPublisherPolicyService;

    /// <summary>
    /// Returns the instance's whole configuration, with every secret masked, as the console's
    /// Settings page reads it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// One object with a member per section: <c>logging</c>, <c>http</c>, <c>https</c>,
    /// <c>scheduler</c>, <c>tokens</c>, <c>security</c> (token binding, per-username sign-in
    /// limits, reverse proxy), <c>metrics</c>, <c>ldapAuth</c>, <c>email</c>, <c>jwt</c>,
    /// <c>ipWhitelist</c>, <c>networkAudit</c>, <c>backup</c>, <c>certPolicy</c>,
    /// <c>caLifecycle</c>, <c>mtls</c>, <c>autoRenewal</c>, <c>complianceScan</c>,
    /// <c>certExpiryNotification</c>, <c>acme</c>, <c>tsa</c>, <c>alert</c>, <c>webhook</c>,
    /// <c>policySync</c>, <c>certManager</c> and <c>integrationApi</c>. It also carries
    /// <c>securityPolicy</c>, the session, MFA and OCSP policy that
    /// <c>GET /api/v1/admin/security-policy</c> returns, and <c>ldapPublisherPolicy</c>.
    /// </para>
    /// <para>
    /// A secret that is set reads <c>***</c>, or <c>(env)</c> when an environment variable on
    /// this node supplies it; one that is not set reads as an empty string, except the HTTPS
    /// certificate password and the JWT secret, which always read masked. A write that sends
    /// either placeholder back keeps the stored secret. A webhook endpoint's signing secret reads
    /// <c>***</c> when set and empty when not. The LDAP bind DN is not a secret and is returned
    /// as stored.
    /// </para>
    /// <para>
    /// <c>hsm</c> is read-only and never carries the PIN or a key id: <c>heldBy</c> is
    /// <c>node</c> when the signer runs in this process, and then <c>enabled</c>,
    /// <c>modulePath</c>, <c>slotId</c> (decimal text) and <c>keyMappings</c> (each CA label with
    /// its HSM key label) are what is in force here. With a remote signer <c>heldBy</c> is
    /// <c>signer</c>, <c>signerEndpoint</c> names it, and the other fields are what the signer
    /// reported in its health answer; they are null when it did not answer within three seconds
    /// or reported nothing.
    /// </para>
    /// <para>
    /// <c>logSinks</c> says what this node does since it started: <c>syslogFlagEnabled</c>,
    /// <c>syslogSending</c> and <c>syslogTarget</c> (<c>host:port (UDP)</c> or <c>(TCP)</c>),
    /// <c>eventLogFlagEnabled</c>, <c>eventLogSupported</c> and <c>eventLogWriting</c> for the
    /// Windows Event Log, and <c>metricsServing</c>. They are decided once at startup, so a
    /// change shows here after the next start. Null on a node that has not decided them.
    /// </para>
    /// </remarks>
    /// <returns>The configuration, secrets masked.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(ConfigSettingsView), 200)]
    public async Task<IActionResult> GetConfig()
    {
        var securityPolicy = await _securityPolicyService.GetAsync();
        var ldapPublisherPolicy = await _ldapPublisherPolicyService.GetAsync();
        var signerHsm = await RemoteSignerHsmAsync();
        return Ok(new
        {
            SecurityPolicy = securityPolicy,
            LdapPublisherPolicy = ldapPublisherPolicy,
            Logging = _config.Logging,
            Http = _config.Http,
            Scheduler = _config.Scheduler,
            Tokens = _config.Tokens,
            Security = _config.Security,
            Metrics = _config.Metrics,
            LdapAuth = new
            {
                _config.LdapAuth.Enabled,
                _config.LdapAuth.Host,
                _config.LdapAuth.Port,
                _config.LdapAuth.UseSsl,
                _config.LdapAuth.SearchBaseDn,
                _config.LdapAuth.SearchFilter,
                // The bind DN is a directory identity, not a secret — return it as-is so the UI
                // can display and edit it. It previously received the BindPassword redaction, which
                // is how saving the LDAP card overwrote the real DN with the string "***".
                _config.LdapAuth.BindDn,
                BindPassword = string.IsNullOrEmpty(_config.LdapAuth.BindPassword)
                    ? string.Empty
                    : RedactSecret("LdapAuth.BindPassword"),
                _config.LdapAuth.GroupSyncEnabled,
                _config.LdapAuth.AutoProvisionUsers,
                _config.LdapAuth.GroupSearchBaseDn,
                _config.LdapAuth.GroupSearchFilter,
                _config.LdapAuth.GroupMemberAttribute,
                _config.LdapAuth.GroupToRoleMappings,
            },
            Email = new
            {
                _config.Email.Enabled,
                _config.Email.SmtpHost,
                _config.Email.SmtpPort,
                _config.Email.UseTls,
                _config.Email.AuthMethod,
                _config.Email.Username,
                Password = !string.IsNullOrEmpty(_config.Email.Password) ? RedactSecret("Email.Password") : "",
                OAuth2AccessToken = !string.IsNullOrEmpty(_config.Email.OAuth2AccessToken) ? RedactSecret("Email.OAuth2AccessToken") : "",
                _config.Email.OAuth2ClientId,
                OAuth2ClientSecret = !string.IsNullOrEmpty(_config.Email.OAuth2ClientSecret) ? RedactSecret("Email.OAuth2ClientSecret") : "",
                _config.Email.OAuth2TokenUrl,
                _config.Email.OAuth2Scopes,
                _config.Email.FromAddress,
                _config.Email.FromName,
                _config.Email.AdminRecipients,
            },
            Https = HttpsView(),
            JWT = new
            {
                _config.JWT.Issuer,
                _config.JWT.Audience,
                Secret = RedactSecret("JWT.Secret")
            },
            IpWhitelist = _config.IpWhitelist,
            NetworkAudit = _config.NetworkAudit,
            Backup = _config.Backup,
            CertPolicy = _config.CertPolicy,
            CaLifecycle = new { _config.CaLifecycle.RootExpiryNoticeDays, _config.CaLifecycle.IntermediateExpiryNoticeDays, _config.CaLifecycle.KeyUsagePeriodDays },
            Mtls = _config.Mtls,
            AutoRenewal = _config.AutoRenewal,
            ComplianceScan = _config.ComplianceScan,
            CertExpiryNotification = _config.CertExpiryNotification,
            Acme = _config.Acme,
            Tsa = _config.Tsa,
            Alert = _config.Alert,
            Webhook = WebhookView(),
            PolicySync = _config.PolicySync,
            CertManager = new { _config.CertManager.Enabled, ApiKey = !string.IsNullOrEmpty(_config.CertManager.ApiKey) ? RedactSecret("CertManager.ApiKey") : "", _config.CertManager.DefaultCertProfileId, _config.CertManager.DefaultSigningProfileId },
            IntegrationApi = new { _config.IntegrationApi.Enabled, ApiKey = !string.IsNullOrEmpty(_config.IntegrationApi.ApiKey) ? RedactSecret("IntegrationApi.ApiKey") : "" },
            // The Settings page's HSM card read config.hsm, which this response never carried, so
            // it always said Disabled. Signer-local: a remote signer's settings are not in this
            // node's file, and what is shown for one is what the signer itself reported.
            Hsm = HsmSettingsSummary.From(_config, signerHsm),
            LogSinks = HttpContext?.RequestServices?.GetService(typeof(LogSinkState)) as LogSinkState,
        });
    }

    /// <summary>How long the Settings page waits for the signer's health answer before it shows the card without it.</summary>
    private static readonly TimeSpan SignerHsmTimeout = TimeSpan.FromSeconds(3);

    /// <summary>
    /// What a remote signer says of its HSM settings, from its health answer; null with the
    /// signer in process, and when the signer does not answer within
    /// <see cref="SignerHsmTimeout"/> or says nothing of its HSM. Never throws: the page is
    /// served either way.
    /// </summary>
    private async Task<ModularCA.Shared.Signing.SignerHsmStatus?> RemoteSignerHsmAsync()
    {
        if (!_config.Signer.IsRemote)
            return null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(HttpContext?.RequestAborted ?? CancellationToken.None);
        timeout.CancelAfter(SignerHsmTimeout);
        try
        {
            return (await _signer.HealthAsync(timeout.Token)).Hsm;
        }
        catch (Exception ex) when (ex is OperationCanceledException or Grpc.Core.RpcException or ModularCA.Shared.Signing.SigningRefusedException)
        {
            return null;
        }
    }

    /// <summary>
    /// Updates the application log settings: level, console format, log file, retention and size.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Only the fields the body carries are written; one left out keeps its stored value.
    /// <c>minLevel</c> (<c>Debug</c>, <c>Information</c>, <c>Warning</c> or <c>Error</c>; any other
    /// value runs as <c>Information</c>) applies at once; <c>consoleFormat</c> (<c>Auto</c>, <c>Systemd</c>, <c>Json</c> or <c>Text</c>),
    /// <c>filePath</c>, <c>retentionDays</c>, <c>maxFileSizeMb</c> and <c>verboseErrors</c> (full
    /// stack traces for framework errors) apply at the next start, and the answer's
    /// <c>message</c> says so when one of them was sent.
    /// </para>
    /// <para>
    /// 400 for <c>retentionDays</c> or <c>maxFileSizeMb</c> below 1, and for an unknown console
    /// format. Answers <c>{ message, config }</c> with the log settings now stored.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("logging")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<LoggingConfig>), 200)]
    public async Task<IActionResult> UpdateLogging([FromBody] LoggingUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        // ICF-09: bounds validation. Only for values that were actually sent — null means the
        // caller did not touch this setting, and rejecting the whole request over a field the
        // client never mentioned would make the log-level control unusable.
        if (update.RetentionDays is < 1)
            return BadRequest(new { error = "RetentionDays must be >= 1." });
        if (update.MaxFileSizeMb is < 1)
            return BadRequest(new { error = "MaxFileSizeMb must be >= 1." });

        // Reject an unrecognised console format at the API boundary. The runtime resolver
        // falls back to Auto for a hand-edited config.yaml so a typo can never stop the CA
        // booting — but a value arriving through the admin UI should be told it is wrong
        // rather than quietly ignored.
        if (update.ConsoleFormat != null &&
            !Enum.TryParse<ModularCA.Core.Logging.ConsoleLogFormat>(update.ConsoleFormat, ignoreCase: true, out _) &&
            !string.Equals(update.ConsoleFormat, "Auto", StringComparison.OrdinalIgnoreCase))
        {
            return BadRequest(new { error = "ConsoleFormat must be one of Auto, Systemd, Json, Text." });
        }

        // Apply only what was sent. See LoggingUpdateRequest for why this endpoint must not
        // bind LoggingConfig directly: an omitted field there arrives as a constructor default,
        // not null, so saving the log level alone used to reset the file path, retention, and
        // size to values the operator never chose.
        if (update.MinLevel != null) _config.Logging.MinLevel = update.MinLevel;
        if (update.ConsoleFormat != null) _config.Logging.ConsoleFormat = update.ConsoleFormat;
        if (update.FilePath != null) _config.Logging.FilePath = update.FilePath;
        if (update.RetentionDays is { } retentionDays) _config.Logging.RetentionDays = retentionDays;
        if (update.MaxFileSizeMb is { } maxFileSizeMb) _config.Logging.MaxFileSizeMb = maxFileSizeMb;
        if (update.VerboseErrors is { } verboseErrors) _config.Logging.VerboseErrors = verboseErrors;

        var saveAnswer = await settingsChange.SaveAsync();

        // The log level applies at once, once it is saved: it is instance-wide, so it can stand
        // even when a host-local field of the same request could not be written.
        if (!string.IsNullOrEmpty(update.MinLevel) && _config.Logging.MinLevel == update.MinLevel)
        {
            _loggingLevelSwitch.MinimumLevel = update.MinLevel.ToLowerInvariant() switch
            {
                "debug" => Serilog.Events.LogEventLevel.Debug,
                "warning" => Serilog.Events.LogEventLevel.Warning,
                "error" => Serilog.Events.LogEventLevel.Error,
                _ => Serilog.Events.LogEventLevel.Information
            };
        }
        if (saveAnswer != null) return saveAnswer;
        await AuditConfigChange("Logging", update);
        var restartNote = update.FilePath != null || update.RetentionDays != null
                       || update.MaxFileSizeMb != null || update.ConsoleFormat != null
                       || update.VerboseErrors != null
            ? " File/retention/size/console-format changes require restart." : "";
        return Ok(new { message = $"Logging config updated. Min level applied immediately.{restartNote}", config = _config.Logging });
    }

    /// <summary>
    /// Updates the HTTP settings: the plain-HTTP port, the public port, CORS, Swagger and the
    /// trusted reverse proxies.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body's fields are <c>port</c> (the plain-HTTP listen port), <c>publicPort</c> (the
    /// port clients use in CRL, OCSP and AIA addresses), <c>corsOrigins</c> (comma-separated),
    /// <c>enableCors</c>, <c>swaggerEnabled</c> and <c>trustedProxyCidrs</c> (comma-separated).
    /// Only the fields the body carries are written; one left out keeps its stored value, so the
    /// console's HTTP card and its Reverse Proxy card each save their own fields. CORS and the
    /// public port apply at once; the port, Swagger and the trusted proxies at the next start.
    /// </para>
    /// <para>
    /// 400 for a port outside 1 to 65535. Each CORS origin must be an absolute URL, https except
    /// for <c>localhost</c>, <c>127.0.0.1</c> and <c>::1</c>, with scheme, host and optional port
    /// only (no path, trailing slash, query or user name), and never <c>*</c>; 400 otherwise,
    /// since an origin the server cannot start with must not be saved. <c>trustedProxyCidrs</c>
    /// is written as sent, so an empty value clears it; 400 for an entry that is not an address
    /// and prefix with no bits set after the prefix (<c>10.0.1.5/32</c>), and for an empty list
    /// while Behind Reverse Proxy is on, as startup refuses the same.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("http")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<HttpConfig>), 200)]
    public async Task<IActionResult> UpdateHttp([FromBody] HttpUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        // ICF-09: bounds validation — port numbers
        if (update.Port is < 1 or > 65535)
            return BadRequest(new { error = "Port must be between 1 and 65535." });
        if (update.PublicPort is < 1 or > 65535)
            return BadRequest(new { error = "PublicPort must be between 1 and 65535." });
        if (update.CorsOrigins != null
            && ConfigInputRules.CorsOriginsError(update.CorsOrigins, requireBareOrigin: true) is { } corsError)
            return BadRequest(new { error = corsError });
        var trustedProxyCidrs = update.TrustedProxyCidrs?.Trim();
        if (trustedProxyCidrs != null
            && ConfigInputRules.ReverseProxyError(_config.Security.BehindReverseProxy, trustedProxyCidrs) is { } proxyError)
            return BadRequest(new { error = proxyError });

        if (update.CorsOrigins != null) _config.Http.CorsOrigins = update.CorsOrigins;
        if (update.SwaggerEnabled is { } swaggerEnabled) _config.Http.SwaggerEnabled = swaggerEnabled;
        if (update.Port is { } port) _config.Http.Port = port;
        if (update.PublicPort is { } publicPort) _config.Http.PublicPort = publicPort;
        if (update.EnableCors is { } enableCors) _config.Http.EnableCors = enableCors;
        if (trustedProxyCidrs != null) _config.Http.TrustedProxyCidrs = trustedProxyCidrs;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Http", new { update.Port, update.PublicPort, update.CorsOrigins, update.SwaggerEnabled, update.EnableCors, update.TrustedProxyCidrs });
        return Ok(new { message = "HTTP config updated. CORS applies now; port, Swagger and trusted proxy changes require restart.", config = _config.Http });
    }

    // PUT /config/rate-limiting removed — rate-limit policy now lives in the DB-backed
    // ProtocolRateLimits table, managed via PUT /api/v1/admin/rate-limit-policy.

    /// <summary>
    /// Updates the scheduler's tuning: the leader lease, missed runs, the default job timeout and
    /// the failure alert threshold.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The scheduler always runs and polls every 30 seconds; where several nodes run, a lease in
    /// the database lets one of them run the jobs. The body's fields, each kept when left out or
    /// out of range: <c>leaseTtlSeconds</c>, the lease's lifetime (15 or more);
    /// <c>missedRunPolicy</c>, what a job does about runs it missed while the service was down
    /// (<c>RunOnce</c>, <c>SkipMissed</c> or <c>RunAll</c>; non-empty);
    /// <c>defaultJobTimeoutSeconds</c>, for a job with no timeout of its own (more than 0); and
    /// <c>consecutiveFailureAlertThreshold</c>, the failures in a row after which a job's failure
    /// alert turns from Warning to Critical (more than 0). Per-job timeouts are not set here: see
    /// <c>PUT /api/v1/admin/scheduler/jobs/{name}</c>. All apply at once.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("scheduler")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<SchedulerConfig>), 200)]
    public async Task<IActionResult> UpdateScheduler([FromBody] SchedulerConfig update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (update.LeaseTtlSeconds >= 15) _config.Scheduler.LeaseTtlSeconds = update.LeaseTtlSeconds;
        if (!string.IsNullOrWhiteSpace(update.MissedRunPolicy)) _config.Scheduler.MissedRunPolicy = update.MissedRunPolicy;
        if (update.DefaultJobTimeoutSeconds > 0) _config.Scheduler.DefaultJobTimeoutSeconds = update.DefaultJobTimeoutSeconds;
        if (update.ConsecutiveFailureAlertThreshold > 0) _config.Scheduler.ConsecutiveFailureAlertThreshold = update.ConsecutiveFailureAlertThreshold;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        // Explicit safe projection for audit details.
        await AuditConfigChange("Scheduler", new
        {
            update.LeaseTtlSeconds,
            update.MissedRunPolicy,
            update.DefaultJobTimeoutSeconds,
            update.ConsecutiveFailureAlertThreshold
        });
        return Ok(new { message = "Scheduler config updated", config = _config.Scheduler });
    }

    /// <summary>
    /// Sets how many days a refresh token lasts.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>refreshTokenDays</c>, from 1 to 30 (400 otherwise), counted from the refresh that issued
    /// the token. The security policy's maximum session lifetime still caps it: a token never
    /// outlives the sign-in time plus that maximum. Applies to the next token issued.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("tokens")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<TokenConfig>), 200)]
    public async Task<IActionResult> UpdateTokens([FromBody] TokenConfig update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        // ICF-09: bounds validation
        if (update.RefreshTokenDays < 1 || update.RefreshTokenDays > TokenConfig.MaxRefreshTokenDays)
            return BadRequest(new { error = $"RefreshTokenDays must be between 1 and {TokenConfig.MaxRefreshTokenDays}." });

        if (update.RefreshTokenDays > 0) _config.Tokens.RefreshTokenDays = update.RefreshTokenDays;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        // Explicit safe projection.
        await AuditConfigChange("Tokens", new { update.RefreshTokenDays });
        return Ok(new { message = "Token config updated", config = _config.Tokens });
    }

    /// <summary>
    /// Updates token binding, the per-username sign-in failure limit and whether the instance sits
    /// behind a reverse proxy.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body's fields, each kept when left out: <c>bindJwtToIp</c> (<c>Off</c>,
    /// <c>Subnet</c> or <c>Exact</c>: how strictly an access token is tied to the address it was
    /// issued to); <c>bindRefreshTokenToIp</c> (a refresh from another address is written to the
    /// audit log, never refused); <c>bindRefreshTokenToFingerprint</c>;
    /// <c>allowRefreshTokenMismatch</c> (a fingerprint mismatch is logged and allowed instead of
    /// refused); <c>maxPerUsernameLoginFailures</c> and
    /// <c>perUsernameLoginFailureWindowMinutes</c> (failed sign-ins per username in the window
    /// before further attempts for it answer 429; no account is locked); and
    /// <c>behindReverseProxy</c>.
    /// </para>
    /// <para>
    /// Turning <c>behindReverseProxy</c> on while the trusted proxy CIDRs (saved with
    /// <c>PUT /api/v1/admin/config/http</c>) name no proxy, or name one that does not parse, is
    /// refused with 400, as startup would refuse it. Lockout, MFA lifetimes, OCSP and the sign-in
    /// banner are set with <c>PUT /api/v1/admin/security-policy</c>.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record and raises a <c>SecurityConfigChanged</c> security
    /// alert. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("security")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<SecurityConfig>), 200)]
    public async Task<IActionResult> UpdateSecurity([FromBody] SecurityUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null)
            return Unauthorized();
        if (update.BehindReverseProxy == true
            && ConfigInputRules.ReverseProxyError(true, _config.Http.TrustedProxyCidrs) is { } proxyError)
            return BadRequest(new { error = proxyError + " Save the trusted proxy CIDRs first." });

        // Apply only what was sent. Binding SecurityConfig directly meant an omitted field
        // arrived as its constructor default and was written over the stored value — so a
        // partial PUT of {"behindReverseProxy":true} silently set BindJwtToIp to Off and reset
        // the login-failure thresholds. See SecurityUpdateRequest.
        if (update.BindJwtToIp is { } bindJwtToIp) _config.Security.BindJwtToIp = bindJwtToIp;
        if (update.BindRefreshTokenToIp is { } bindRefreshIp) _config.Security.BindRefreshTokenToIp = bindRefreshIp;
        if (update.BindRefreshTokenToFingerprint is { } bindFingerprint) _config.Security.BindRefreshTokenToFingerprint = bindFingerprint;
        if (update.AllowRefreshTokenMismatch is { } allowMismatch) _config.Security.AllowRefreshTokenMismatch = allowMismatch;
        if (update.MaxPerUsernameLoginFailures is { } maxFailures) _config.Security.MaxPerUsernameLoginFailures = maxFailures;
        if (update.PerUsernameLoginFailureWindowMinutes is { } failureWindow) _config.Security.PerUsernameLoginFailureWindowMinutes = failureWindow;
        if (update.BehindReverseProxy is { } behindProxy) _config.Security.BehindReverseProxy = behindProxy;

        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;

        await AuditConfigChange("Security", new
        {
            update.BindJwtToIp,
            update.BindRefreshTokenToIp,
            update.BindRefreshTokenToFingerprint,
            update.AllowRefreshTokenMismatch,
            update.MaxPerUsernameLoginFailures,
            update.PerUsernameLoginFailureWindowMinutes,
            update.BehindReverseProxy,
        });
        _ = _alertService.RaiseAlertAsync("SecurityConfigChanged", AlertSeverity.Warning, $"Security configuration updated by {_currentUser.User?.Username}", new { update.BindJwtToIp, update.BehindReverseProxy });
        return Ok(new { message = "Security config updated", config = _config.Security });
    }

    /// <summary>
    /// Updates LDAP sign-in and LDAP group sync.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body takes <c>enabled</c>, <c>host</c>, <c>port</c>, <c>useSsl</c>,
    /// <c>searchBaseDn</c>, <c>searchFilter</c>, <c>bindDn</c>, <c>bindPassword</c>,
    /// <c>groupSyncEnabled</c>, <c>groupSearchBaseDn</c>, <c>groupSearchFilter</c> and
    /// <c>groupToRoleMappings</c> (a JSON object from LDAP group DN to group name). A field left
    /// out keeps its stored value, so a body may name only what changes; the console sends back
    /// the whole section as <c>GET /api/v1/admin/config</c> returned it. <c>host</c>, the DNs and
    /// the filters also keep their value when empty; an empty <c>bindDn</c> searches anonymously.
    /// <c>bindPassword</c> left out, or sent as the placeholder <c>GET</c> returned for it
    /// (<c>***</c>, or <c>(env)</c> when the environment supplies it), keeps the stored password,
    /// and an empty one removes it; it is never returned. Any other placeholder is 400: it cannot
    /// be used as a password. A <c>port</c> outside 1 to
    /// 65535 is 400. The body also takes <c>autoProvisionUsers</c> and
    /// <c>groupMemberAttribute</c>, which have no effect and which the console does not show.
    /// </para>
    /// <para>
    /// A directory bind signs in as the local account of the same name, so whoever controls the
    /// directory can sign in as any account. Changing the server, TLS, bind identity, search
    /// settings, group search settings or mappings, or turning LDAP sign-in on, therefore needs a
    /// system super (403 otherwise); anyone else may turn LDAP sign-in off and switch group sync.
    /// Sending any bind password other than the placeholder counts as changing it, whether or not
    /// it matches the stored one. Changing the host, port or <c>useSsl</c> while a bind password is stored needs the
    /// password re-entered (400), so the stored password never goes to a server just chosen (a host
    /// that differs only in case or surrounding spaces is the same server, saved trimmed); while
    /// the bind password comes from an environment variable none of the three can be changed here
    /// (400): change them with it on the host and restart. A
    /// new or changed mapping to a system group or to a group that confers privileged access is
    /// refused with 400, as is a mapping document that is not a JSON object of strings. A save by
    /// a system super rewrites a mapping target that names a space group by its old
    /// <c>org-</c> name to the group's <c>space-</c> name. Changes apply at once.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>; each of these, like every
    /// refusal above, leaves the running settings as they were. A change the store took stands
    /// even when config.yaml cannot be written or the store cannot be read back; 409 when another
    /// settings save kept this node's settings for 15 seconds. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, enabled }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("ldap-auth")]
    // Step-up parity with every other security-relevant section. Omitting it here was
    // account takeover, not merely an inconsistency: LdapAuthService re-reads this config per
    // call so the change is live without a restart, and AuthController.Login treats a
    // successful LDAP bind as proof of the local password. Pointing Host at an attacker-
    // controlled directory therefore yields any user's JWT.
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigEnabledSaved), 200)]
    public async Task<IActionResult> UpdateLdapAuth([FromBody] LdapAuthConfigUpdateRequest update, [FromServices] ILdapGroupSyncService ldapSync,
        [FromServices] IControlledUserCeremonyService controlledUsers)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        var cur = _config.LdapAuth;
        if (update.Port is < 1 or > 65535)
            return BadRequest(new { error = "port must be a whole number from 1 to 65535." });
        // The placeholder GET shows for the stored password means "unchanged"; any other placeholder
        // would be taken for a new password the save cannot set.
        var placeholder = string.IsNullOrEmpty(cur.BindPassword) ? string.Empty : RedactSecret("LdapAuth.BindPassword");
        if (IsRedactionSentinel(update.BindPassword) && update.BindPassword != placeholder)
            return BadRequest(new { error = $"\"{update.BindPassword}\" cannot be used as a bind password: it stands for the stored password. Choose another password." });
        var newBindPassword = update.BindPassword != null && !IsRedactionSentinel(update.BindPassword)
                              && !(update.BindPassword.Length == 0 && string.IsNullOrEmpty(cur.BindPassword));
        var endpointChanged = (!string.IsNullOrWhiteSpace(update.Host) && !string.Equals(HostKey(update.Host), HostKey(cur.Host), StringComparison.Ordinal))
                              || (update.Port is int port && port != cur.Port)
                              || (update.UseSsl is bool useSsl && useSsl != cur.UseSsl);
        var identityChanged = endpointChanged
                              || (update.Enabled == true && !cur.Enabled)
                              || Sets(update.SearchBaseDn, cur.SearchBaseDn)
                              || Sets(update.SearchFilter, cur.SearchFilter)
                              || (update.BindDn != null && update.BindDn != cur.BindDn)
                              || newBindPassword
                              || Sets(update.GroupSearchBaseDn, cur.GroupSearchBaseDn)
                              || Sets(update.GroupSearchFilter, cur.GroupSearchFilter)
                              || Sets(update.GroupMemberAttribute, cur.GroupMemberAttribute)
                              || (update.GroupToRoleMappings != null && update.GroupToRoleMappings != cur.GroupToRoleMappings);
        if (identityChanged && await RequireSuperAsync(controlledUsers, LdapIdentitySuperOnly) is { } denied)
            return denied;
        if (endpointChanged && _envOverlay?.EnvSourcedPaths.Contains("LdapAuth.BindPassword") == true)
            return BadRequest(new { error = PinnedByEnvironment("bind password", "directory server's address and security") });
        if (endpointChanged && !newBindPassword && !string.IsNullOrEmpty(cur.BindPassword))
            return BadRequest(new { error = "Re-enter the bind password when changing the server." });

        if (update.GroupToRoleMappings != null
            && await ldapSync.ValidateMappingsAsync(update.GroupToRoleMappings, cur.GroupToRoleMappings) is { } mappingError)
            return BadRequest(new { error = mappingError });

        var mappings = update.GroupToRoleMappings ?? cur.GroupToRoleMappings;
        if (await RequireSuperAsync(controlledUsers, LdapIdentitySuperOnly) is null)
            mappings = await ldapSync.RewriteRenamedSpaceGroupsAsync(mappings);

        if (update.Enabled is bool enabled) _config.LdapAuth.Enabled = enabled;
        if (!string.IsNullOrWhiteSpace(update.Host)) _config.LdapAuth.Host = update.Host.Trim();
        if (update.Port is int newPort) _config.LdapAuth.Port = newPort;
        if (update.UseSsl is bool newUseSsl) _config.LdapAuth.UseSsl = newUseSsl;
        if (!string.IsNullOrEmpty(update.SearchBaseDn)) _config.LdapAuth.SearchBaseDn = update.SearchBaseDn;
        if (!string.IsNullOrEmpty(update.SearchFilter)) _config.LdapAuth.SearchFilter = update.SearchFilter;
        if (update.BindDn != null) _config.LdapAuth.BindDn = update.BindDn;
        if (update.BindPassword != null && !IsRedactionSentinel(update.BindPassword))
            _config.LdapAuth.BindPassword = update.BindPassword;
        if (update.GroupSyncEnabled is bool groupSync) _config.LdapAuth.GroupSyncEnabled = groupSync;
        if (update.AutoProvisionUsers is bool autoProvision) _config.LdapAuth.AutoProvisionUsers = autoProvision;
        if (!string.IsNullOrEmpty(update.GroupSearchBaseDn)) _config.LdapAuth.GroupSearchBaseDn = update.GroupSearchBaseDn;
        if (!string.IsNullOrEmpty(update.GroupSearchFilter)) _config.LdapAuth.GroupSearchFilter = update.GroupSearchFilter;
        if (!string.IsNullOrEmpty(update.GroupMemberAttribute)) _config.LdapAuth.GroupMemberAttribute = update.GroupMemberAttribute;
        _config.LdapAuth.GroupToRoleMappings = mappings;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("LdapAuth", new { update.Enabled, update.Host, update.Port });
        return Ok(new { message = "LDAP auth config updated", enabled = _config.LdapAuth.Enabled });
    }

    /// <summary>
    /// Updates the outbound email configuration. Changing the SMTP host or port, or turning TLS off,
    /// needs every secret stored for the SMTP server re-entered (400): the password, the OAuth2
    /// access token, and the OAuth2 client secret, whose token goes to the SMTP server too. Changing
    /// the OAuth2 token URL while a client secret is stored needs the client secret re-entered (400).
    /// While any of those secrets comes from an environment variable, none of these four can be
    /// changed here at all (400): a value entered here would be replaced by the environment's at the
    /// next start, which would then go to the new server. Change both where the secret is set and
    /// restart. A stored secret is so never delivered to a server the caller just chose or sent in
    /// the clear; an empty value removes it instead. A host that differs only in case or surrounding
    /// spaces is the same server. Admin Recipients must each parse as a mail address (400). A field
    /// left out of the body keeps its current value. Requires step-up MFA (<c>update-config</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("email")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigEnabledSaved), 200)]
    public async Task<IActionResult> UpdateEmail([FromBody] EmailConfigUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        var smtpChanged = (!string.IsNullOrWhiteSpace(update.SmtpHost) && !string.Equals(HostKey(update.SmtpHost), HostKey(_config.Email.SmtpHost), StringComparison.Ordinal))
                          || (update.SmtpPort > 0 && update.SmtpPort != _config.Email.SmtpPort);
        var tlsTurnedOff = _config.Email.UseTls && update.UseTls == false;
        var tokenUrlChanged = update.OAuth2TokenUrl != null && update.OAuth2TokenUrl != _config.Email.OAuth2TokenUrl;
        if ((smtpChanged || tlsTurnedOff || tokenUrlChanged) && SmtpSecretsFromEnvironment() is { } fromEnvironment)
            return BadRequest(new { error = PinnedByEnvironment(fromEnvironment, "SMTP server's address, its security and the OAuth2 token URL") });
        var smtpSecretsKept = SmtpSecretsNotReentered(_config.Email, update);
        if (smtpChanged && smtpSecretsKept != null)
            return BadRequest(new { error = $"Re-enter the {smtpSecretsKept} when changing the server." });
        if (tlsTurnedOff && smtpSecretsKept != null)
            return BadRequest(new { error = $"Re-enter the {smtpSecretsKept} when changing the server's security." });
        if (tokenUrlChanged && !string.IsNullOrEmpty(_config.Email.OAuth2ClientSecret)
            && (update.OAuth2ClientSecret == null || IsRedactionSentinel(update.OAuth2ClientSecret)))
            return BadRequest(new { error = "Re-enter the OAuth2 client secret when changing the token URL." });
        if (ConfigInputRules.EmailListError(update.AdminRecipients, "AdminRecipients") is { } recipientsError)
            return BadRequest(new { error = recipientsError });

        if (update.Enabled is { } enabled) _config.Email.Enabled = enabled;
        if (!string.IsNullOrWhiteSpace(update.SmtpHost)) _config.Email.SmtpHost = update.SmtpHost.Trim();
        if (update.SmtpPort > 0) _config.Email.SmtpPort = update.SmtpPort;
        if (update.UseTls is { } useTls) _config.Email.UseTls = useTls;
        if (!string.IsNullOrEmpty(update.AuthMethod)) _config.Email.AuthMethod = update.AuthMethod;
        if (update.Username != null) _config.Email.Username = update.Username;
        if (update.Password != null && !IsRedactionSentinel(update.Password)) _config.Email.Password = update.Password;
        if (update.OAuth2AccessToken != null && !IsRedactionSentinel(update.OAuth2AccessToken)) _config.Email.OAuth2AccessToken = update.OAuth2AccessToken;
        if (update.OAuth2ClientId != null) _config.Email.OAuth2ClientId = update.OAuth2ClientId;
        if (update.OAuth2ClientSecret != null && !IsRedactionSentinel(update.OAuth2ClientSecret)) _config.Email.OAuth2ClientSecret = update.OAuth2ClientSecret;
        if (update.OAuth2TokenUrl != null) _config.Email.OAuth2TokenUrl = update.OAuth2TokenUrl;
        if (update.OAuth2Scopes != null) _config.Email.OAuth2Scopes = update.OAuth2Scopes;
        if (!string.IsNullOrEmpty(update.FromAddress)) _config.Email.FromAddress = update.FromAddress;
        if (update.FromName != null) _config.Email.FromName = update.FromName;
        if (update.AdminRecipients != null) _config.Email.AdminRecipients = update.AdminRecipients;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Email", new { _config.Email.Enabled, update.SmtpHost, update.SmtpPort, update.AuthMethod });
        return Ok(new { message = "Email config updated", enabled = _config.Email.Enabled });
    }

    /// <summary>A host name as compared for a change: trimmed and in lower case.</summary>
    /// <param name="host">The host name, or null.</param>
    internal static string HostKey(string? host) => (host ?? string.Empty).Trim().ToLowerInvariant();

    /// <summary>
    /// The SMTP secrets (password, OAuth2 access token, OAuth2 client secret) set from an
    /// environment variable on this host, in words ("password and OAuth2 client secret"), or null
    /// when none is.
    /// </summary>
    private string? SmtpSecretsFromEnvironment()
    {
        var paths = _envOverlay?.EnvSourcedPaths;
        if (paths == null)
            return null;
        var named = new List<string>();
        if (paths.Contains("Email.Password")) named.Add("password");
        if (paths.Contains("Email.OAuth2AccessToken")) named.Add("OAuth2 access token");
        if (paths.Contains("Email.OAuth2ClientSecret")) named.Add("OAuth2 client secret");
        return Words(named);
    }

    /// <summary>
    /// The refusal of a change to where a secret set from an environment variable is sent: the
    /// environment's value replaces anything entered here at the next start, and would then go to
    /// the server just chosen.
    /// </summary>
    /// <param name="secret">The secret, in words.</param>
    /// <param name="what">What is pinned, in words.</param>
    private static string PinnedByEnvironment(string secret, string what)
        => $"The {what} cannot be changed here while the {secret} comes from an environment variable: at the next start the environment's value would be sent to the new server. "
           + "Change both in the environment or the configuration file on the host, and restart.";

    /// <summary>Names joined for a sentence ("a", "a and b", "a, b and c"), or null for none.</summary>
    /// <param name="names">The names.</param>
    private static string? Words(List<string> names) => names.Count switch
    {
        0 => null,
        1 => names[0],
        _ => string.Join(", ", names.Take(names.Count - 1)) + " and " + names[^1],
    };

    /// <summary>
    /// The secrets stored for the SMTP server that <paramref name="update"/> does not re-enter (left
    /// out, or sent as a placeholder), in words for a refusal ("password and OAuth2 client secret"),
    /// or null when it re-enters every stored one. The password and the OAuth2 access token go to
    /// the SMTP server, and so does the token the OAuth2 client secret obtains.
    /// </summary>
    /// <param name="current">The stored email settings.</param>
    /// <param name="update">The request body.</param>
    internal static string? SmtpSecretsNotReentered(ModularCA.Shared.Models.Config.EmailConfig current, EmailConfigUpdateRequest update)
    {
        static bool Kept(string stored, string? sent) => !string.IsNullOrEmpty(stored) && (sent == null || IsRedactionSentinel(sent));
        var kept = new List<string>();
        if (Kept(current.Password, update.Password)) kept.Add("password");
        if (Kept(current.OAuth2AccessToken, update.OAuth2AccessToken)) kept.Add("OAuth2 access token");
        if (Kept(current.OAuth2ClientSecret, update.OAuth2ClientSecret)) kept.Add("OAuth2 client secret");
        return Words(kept);
    }

    /// <summary>
    /// Sets the path the Prometheus metrics endpoint is served at.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>path</c>, <c>/metrics</c> by default; left out or empty keeps the stored one. It applies
    /// at the next start. Whether the endpoint serves at all is the Prometheus metrics feature
    /// flag, set with <c>PUT /api/v1/admin/features/Metrics.Enabled</c>, which this call does not
    /// change; while the flag is off the endpoint answers 503.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("metrics")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<MetricsConfig>), 200)]
    public async Task<IActionResult> UpdateMetrics([FromBody] MetricsConfig update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (!string.IsNullOrEmpty(update.Path)) _config.Metrics.Path = update.Path;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        // Explicit safe projection.
        await AuditConfigChange("Metrics", new { update.Path });
        return Ok(new { message = "Metrics config updated", config = _config.Metrics });
    }

    /// <summary>
    /// Sets where syslog forwarding sends the log: host, port, transport, app name and facility.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body's fields are <c>host</c>, <c>port</c>, <c>protocol</c> (<c>UDP</c> or
    /// <c>TCP</c>), <c>appName</c> and <c>facility</c> (<c>User</c>, <c>Daemons</c>,
    /// <c>Auth</c>, <c>LogAudit</c>, <c>Local0</c> to <c>Local7</c> and the other standard
    /// facility names, without regard to case). Only the fields the body carries are written; an
    /// empty host clears it, and then nothing is sent. Whether anything is sent is also the syslog
    /// forwarding feature flag (<c>Syslog.Enabled</c>); both are read when the node starts.
    /// </para>
    /// <para>
    /// 400 for a host with a space, a slash, a scheme, a port or more than 253 characters, a port
    /// outside 1 to 65535, another transport, an app name that is not 1 to 48 printable ASCII
    /// characters without spaces, and an unknown facility.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("syslog")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<SyslogConfig>), 200)]
    public async Task<IActionResult> UpdateSyslog([FromBody] SyslogUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (SyslogUpdateError(update) is { } error)
            return BadRequest(new { error });

        var syslog = _config.Logging.Syslog;
        if (update.Host != null) syslog.Host = update.Host.Trim();
        if (update.Port is { } port) syslog.Port = port;
        if (update.Protocol != null) syslog.Protocol = update.Protocol.Trim().ToUpperInvariant();
        if (update.AppName != null) syslog.AppName = update.AppName.Trim();
        if (update.Facility != null)
            syslog.Facility = SyslogUpdateRequest.SyslogFacilities.First(f => string.Equals(f, update.Facility.Trim(), StringComparison.OrdinalIgnoreCase));
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Syslog", new { update.Host, update.Port, update.Protocol, update.AppName, update.Facility });
        return Ok(new { message = "Syslog settings updated. They take effect when the node next starts.", config = syslog });
    }

    /// <summary>Why a syslog update is refused, or null when every field it carries is acceptable.</summary>
    /// <param name="update">The request body.</param>
    internal static string? SyslogUpdateError(SyslogUpdateRequest update)
    {
        if (update.Host is { } host)
        {
            var h = host.Trim();
            if (h.Length > 253 || h.Any(c => char.IsWhiteSpace(c) || c is '/' or '\\' or '@' or '?' or '#') || h.Contains("://", StringComparison.Ordinal)
                || h.Count(c => c == ':') == 1)
                return "Host must be a host name or an IP address, with no scheme, path or port.";
        }
        if (update.Port is < 1 or > 65535)
            return "Port must be between 1 and 65535.";
        if (update.Protocol is { } protocol
            && !string.Equals(protocol.Trim(), "UDP", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(protocol.Trim(), "TCP", StringComparison.OrdinalIgnoreCase))
            return "Protocol must be UDP or TCP.";
        if (update.AppName is { } appName)
        {
            var a = appName.Trim();
            if (a.Length is < 1 or > 48 || a.Any(c => c is < '!' or > '~'))
                return "AppName must be 1 to 48 printable ASCII characters, without spaces.";
        }
        if (update.Facility is { } facility
            && !SyslogUpdateRequest.SyslogFacilities.Contains(facility.Trim(), StringComparer.OrdinalIgnoreCase))
            return $"Facility must be one of {string.Join(", ", SyslogUpdateRequest.SyslogFacilities)}.";
        return null;
    }

    /// <summary>
    /// Why <paramref name="publicDomain"/>, trimmed, cannot be the public domain, or null when it
    /// can: a bare host name (ASCII letters, digits, hyphens and dots, labels of 1 to 63
    /// characters, at most 253 in all; an international name in its punycode form) or an IPv4
    /// address, with no scheme, port, path, user name, spaces or control characters. Empty clears it.
    /// </summary>
    internal static string? PublicDomainError(string publicDomain)
    {
        var d = publicDomain.Trim();
        if (d.Length == 0) return null;
        const string Shape = "PublicDomain must be a bare host name such as ca.example.com, with no scheme, port, path or spaces.";
        if (d.Length > 253 || d.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '.')))
            return d.Any(c => c > '~') && !d.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '/' or ':' or '@')
                ? "PublicDomain must be ASCII: write an international name in its punycode form (xn--...)."
                : Shape;
        if (d.Split('.').Any(label => label.Length is 0 or > 63 || label.StartsWith('-') || label.EndsWith('-')))
            return Shape;
        return Uri.CheckHostName(d) is UriHostNameType.Dns or UriHostNameType.IPv4 ? null : Shape;
    }

    /// <summary>
    /// Updates the HTTPS configuration including the public domain used for management-UI redirects
    /// and ACME URL binding. Only the fields the body carries are written (<see cref="HttpsUpdateRequest"/>):
    /// one left out keeps its stored value, and an empty public domain clears it. A port outside
    /// 1 to 65535 is refused with 400, and so is a public domain that is not a bare host name
    /// (ASCII letters, digits, hyphens and dots, an international name in punycode) or an IPv4
    /// address: no scheme, port, path, user name, spaces or control characters. Requires step-up
    /// MFA verification via the X-MFA-Token header. Answers the section as <c>GET /config</c>
    /// shows it, the certificate password masked.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("https")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<ConfigHttpsView>), 200)]
    public async Task<IActionResult> UpdateHttps([FromBody] HttpsUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        // ICF-09: bounds validation — port numbers
        if (update.Port is < 1 or > 65535)
            return BadRequest(new { error = "Port must be between 1 and 65535." });
        if (update.PublicPort is < 1 or > 65535)
            return BadRequest(new { error = "PublicPort must be between 1 and 65535." });
        if (update.PublicDomain is { } publicDomain && PublicDomainError(publicDomain) is { } domainError)
            return BadRequest(new { error = domainError });

        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null)
            return Unauthorized();

        if (update.PublicDomain != null) _config.Https.PublicDomain = update.PublicDomain.Trim();
        if (update.PublicPort is { } publicPort) _config.Https.PublicPort = publicPort;
        if (!string.IsNullOrEmpty(update.Mode)) _config.Https.Mode = update.Mode;
        if (update.Port is { } port) _config.Https.Port = port;
        if (!string.IsNullOrEmpty(update.RenewalWindow)) _config.Https.RenewalWindow = update.RenewalWindow;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Https", new { update.PublicDomain, update.PublicPort, update.Port });
        return Ok(new { message = "HTTPS config updated", config = HttpsView() });
    }

    /// <summary>
    /// The HTTPS section as the console reads it, from <c>GET /config</c> and from this section's
    /// save: the certificate password always masked (<see cref="RedactSecret"/>).
    /// </summary>
    private object HttpsView() => new
    {
        _config.Https.Mode,
        _config.Https.ListenAddress,
        _config.Https.Port,
        _config.Https.PublicDomain,
        _config.Https.PublicPort,
        _config.Https.RenewalWindow,
        CertificatePassword = RedactSecret("Https.CertificatePassword")
    };

    /// <summary>
    /// Turns IP access list enforcement on or off and sets the paths exempt from it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>enabled</c> is the master switch and <c>exemptPaths</c> the path prefixes no rule
    /// applies to. A field left out keeps its stored value, so a partial body cannot turn
    /// enforcement off; an explicit <c>false</c> does. The rules themselves are managed under
    /// <c>/api/v1/admin/whitelists</c>.
    /// </para>
    /// <para>
    /// A change that would refuse the caller's own address on the console or at sign-in (turning
    /// enforcement on, or removing an exempt path) answers 409 with <c>code</c> set to
    /// <c>IP_ACCESS_SELF_LOCKOUT</c>, <c>requiresAcknowledgement: true</c> and the check in
    /// <c>lockout</c>, unless <c>acknowledgeLockout</c> is <c>true</c>. Ask
    /// <c>POST /api/v1/admin/whitelists/lockout-check</c> first, as the console does, so a step-up
    /// token is not spent on that refusal.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record, noting an acknowledged lockout, and raises an
    /// <c>IpWhitelistChanged</c> security alert. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("ip-whitelist")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<IpWhitelistConfig>), 200)]
    public async Task<IActionResult> UpdateIpWhitelist([FromBody] IpWhitelistUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null)
            return Unauthorized();

        if (update.AcknowledgeLockout != true
            && HttpContext?.RequestServices?.GetService(typeof(IWhitelistService)) is IWhitelistService whitelist)
        {
            var lockout = WhitelistLockout.Check(
                whitelist,
                await whitelist.GetAllAsync(HttpContext.RequestAborted),
                _config.IpWhitelist,
                new WhitelistChange { Enforce = update.Enabled, ExemptPaths = update.ExemptPaths },
                ModularCA.API.Middleware.IpWhitelistMiddleware.ClientAddress(HttpContext));
            if (lockout.LocksOut)
                return Conflict(AdminWhitelistController.LockoutRefusal(lockout, showRules: true));
        }

        if (update.Enabled is { } enabled) _config.IpWhitelist.Enabled = enabled;
        // CIDR ranges live in the centralized Whitelists DB table; this endpoint only
        // toggles the on/off switch and the exempt-paths list.
        if (update.ExemptPaths != null) _config.IpWhitelist.ExemptPaths = update.ExemptPaths;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("IpWhitelist", new { _config.IpWhitelist.Enabled, AcknowledgedLockout = update.AcknowledgeLockout == true });
        _ = _alertService.RaiseAlertAsync("IpWhitelistChanged", AlertSeverity.Warning, $"IP whitelist configuration updated by {_currentUser.User?.Username}", new { _config.IpWhitelist.Enabled });
        return Ok(new { message = "IP whitelist config updated", config = _config.IpWhitelist });
    }

    /// <summary>
    /// Restarts the application. Requires the SystemAdmin authorization policy.
    /// Requires step-up MFA verification via the X-MFA-Token header.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("restart")]
    [RequireStepUp(StepUpOps.Restart)]
    [ProducesResponseType(typeof(ConfigRestarting), 200)]
    public async Task<IActionResult> Restart()
    {
        // Every settings change is saved when it is made, so there is nothing to save here.
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null)
            return Unauthorized();

        await _audit.LogAsync(AuditActionType.ApplicationRestarted, _currentUser.User?.Id, _currentUser.User?.Username,
            "Application", null, sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        _ = Task.Run(async () =>
        {
            await Task.Delay(500);
            _appLifetime.StopApplication();
        });
        return Ok(new { message = "Application is restarting. Reconnect in a few seconds." });
    }

    /// <summary>
    /// Updates the backup configuration (schedule, retention, verification).
    /// Requires step-up MFA verification. Only the fields the body carries are written: one left
    /// out, or an empty string or a number of 0 or less, keeps its stored value.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("backup")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<BackupConfig>), 200)]
    public async Task<IActionResult> UpdateBackup([FromBody] BackupUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (!string.IsNullOrEmpty(update.Schedule)) _config.Backup.Schedule = update.Schedule;
        if (!string.IsNullOrEmpty(update.OutputPath)) _config.Backup.OutputPath = update.OutputPath;
        if (update.RetentionCount > 0) _config.Backup.RetentionCount = update.RetentionCount.Value;
        if (update.MaxBackupAgeDays > 0) _config.Backup.MaxBackupAgeDays = update.MaxBackupAgeDays.Value;
        if (update.VerifyOnSchedule is { } verify) _config.Backup.VerifyOnSchedule = verify;
        if (update.VerifyCount > 0) _config.Backup.VerifyCount = update.VerifyCount.Value;
        if (update.MinimumRetentionDays > 0) _config.Backup.MinimumRetentionDays = update.MinimumRetentionDays.Value;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Backup", new { update.Schedule, update.OutputPath, update.RetentionCount, update.MaxBackupAgeDays });
        return Ok(new { message = "Backup config updated", config = _config.Backup });
    }

    /// <summary>
    /// Updates the certificate policy: the minimum RSA key size, required SANs, forbidden
    /// algorithms and algorithm sunset dates.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body's fields: <c>enabled</c> and <c>requireSans</c> (always written, so one left out
    /// turns off), <c>minRsaKeySize</c> (2048 or more), and the lists
    /// <c>forbiddenAlgorithms</c> and <c>algorithmSunsetRules</c> (left out keeps the stored
    /// list). An entry of either list names a signature algorithm (<c>SHA1withRSA</c>), a key
    /// algorithm (<c>RSA</c>, <c>ML-DSA-65</c>) or a key algorithm and size
    /// (<c>RSA-2048</c>, <c>ECDSA-P-256</c>), compared without regard to case, and may start with
    /// a scope, <c>CA:</c> or <c>EndEntity:</c>, to apply to CA or end-entity certificates only.
    /// A sunset rule adds the date after which the algorithm is forbidden:
    /// <c>RSA-2048:2030-01-01</c>. <c>defaultKeyFamily</c> is not read here; set it with
    /// <c>PUT /api/v1/admin/config/default-key-family</c>. Changes apply at once.
    /// </para>
    /// <para>
    /// 400 for <c>minRsaKeySize</c> under 2048, a sunset rule that is not an algorithm, a colon and
    /// a real date written YYYY-MM-DD, and a forbidden-algorithm entry whose colon does not follow
    /// a scope.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("certificate-policy")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<CertPolicyConfig>), 200)]
    public async Task<IActionResult> UpdateCertPolicy([FromBody] CertPolicyConfig update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        // ICF-09: bounds validation
        if (update.MinRsaKeySize < 2048)
            return BadRequest(new { error = "MinRsaKeySize must be >= 2048." });
        if (ConfigInputRules.AlgorithmSunsetRulesError(update.AlgorithmSunsetRules) is { } sunsetError)
            return BadRequest(new { error = sunsetError });
        if (ConfigInputRules.ForbiddenAlgorithmsError(update.ForbiddenAlgorithms) is { } forbiddenError)
            return BadRequest(new { error = forbiddenError });

        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        _config.CertPolicy.Enabled = update.Enabled;
        if (update.MinRsaKeySize >= 2048) _config.CertPolicy.MinRsaKeySize = update.MinRsaKeySize;
        _config.CertPolicy.RequireSans = update.RequireSans;
        if (update.ForbiddenAlgorithms != null) _config.CertPolicy.ForbiddenAlgorithms = update.ForbiddenAlgorithms;
        if (update.AlgorithmSunsetRules != null) _config.CertPolicy.AlgorithmSunsetRules = update.AlgorithmSunsetRules;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CertPolicy", new { update.Enabled, update.MinRsaKeySize, update.RequireSans });
        return Ok(new { message = "Certificate policy updated", config = _config.CertPolicy });
    }

    /// <summary>
    /// Sets the default key family: the key a form pre-selects and a request gets when it names
    /// none.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>defaultKeyFamily</c> is <c>Classical</c> or <c>PostQuantum</c>, written exactly so (400
    /// otherwise). <c>PostQuantum</c> means ML-DSA-65 for a new CA and for a key the server
    /// generates, wherever the profile allows it. It is a default, not a rule: it refuses
    /// nothing and changes no profile, CA or certificate, and the console's Web TLS certificate
    /// and the SSH CAs stay classical. Applies at once.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record with the value before and after. Answers
    /// <c>{ message, defaultKeyFamily }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("default-key-family")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigDefaultKeyFamilySaved), 200)]
    public async Task<IActionResult> UpdateDefaultKeyFamily([FromBody] DefaultKeyFamilyUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (request.DefaultKeyFamily == null || !Enum.GetNames<DefaultKeyFamily>().Contains(request.DefaultKeyFamily, StringComparer.Ordinal))
            return BadRequest(new { error = $"DefaultKeyFamily must be {nameof(DefaultKeyFamily.Classical)} or {nameof(DefaultKeyFamily.PostQuantum)}." });
        var family = Enum.Parse<DefaultKeyFamily>(request.DefaultKeyFamily);

        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var previous = _config.CertPolicy.DefaultKeyFamily;
        _config.CertPolicy.DefaultKeyFamily = family;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CertPolicy", new { DefaultKeyFamily = family.ToString(), Previous = previous.ToString() });
        return Ok(new { message = "Default key family updated", defaultKeyFamily = family.ToString() });
    }

    /// <summary>
    /// Lists the post-quantum presets of the algorithm policy, for the certificate policy editor.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Answers <c>{ classicalAlgorithms, presets }</c>. <c>classicalAlgorithms</c> is every
    /// classical algorithm name a rule can be compared with: the key algorithms (<c>RSA</c>,
    /// <c>ECDSA</c>, <c>Ed25519</c>, <c>Ed448</c>), each RSA size and ECDSA curve, and the
    /// classical signature algorithms. Each preset has an <c>id</c>
    /// (<c>post-quantum-only</c>: every classical algorithm forbidden for every certificate;
    /// <c>post-quantum-cas</c>: forbidden for CA certificates and sunset for end-entity
    /// certificates on a date the operator enters), the <c>forbiddenAlgorithms</c> entries it
    /// adds, and the <c>sunsetAlgorithms</c> it adds, each without its date.
    /// </para>
    /// <para>
    /// Reading the presets changes nothing: the editor fills its fields and the operator saves
    /// them with <c>PUT /api/v1/admin/config/certificate-policy</c>.
    /// </para>
    /// </remarks>
    /// <returns>The classical algorithm names and the presets.</returns>
    [HttpGet("certificate-policy/presets")]
    [ProducesResponseType(typeof(ConfigAlgorithmPresets), 200)]
    public IActionResult GetCertPolicyPresets() => Ok(new
    {
        classicalAlgorithms = AlgorithmPolicyPresets.ClassicalAlgorithms,
        presets = AlgorithmPolicyPresets.All.Select(p => new { id = p.Id, forbiddenAlgorithms = p.ForbiddenAlgorithms, sunsetAlgorithms = p.SunsetAlgorithms }),
    });

    /// <summary>
    /// Updates client-certificate (mTLS) sign-in: the switch, the auth subdomain, the paths that
    /// require a client certificate and the trusted CA certificates.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body's fields are <c>enabled</c>, <c>authSubdomain</c>, <c>requiredPaths</c> (path
    /// prefixes that require a client certificate) and <c>trustedCaCertPaths</c> (files of the CA
    /// certificates client certificates must chain to, a relative path resolving from the
    /// application directory). A field left out or null keeps its stored value; an empty list
    /// clears a list.
    /// </para>
    /// <para>
    /// Each trusted CA certificate path sent must name a readable certificate file: otherwise 400
    /// with <c>details</c> listing each bad path, since the server refuses to start with an
    /// unusable trust list. An empty list is accepted: the server then trusts the CAs set as mTLS
    /// signing CAs, the usual setup for an instance that issues its own client certificates.
    /// Clearing <c>requiredPaths</c> takes effect from the next request: sign-in on the auth
    /// subdomain still works, but no API path requires a client certificate any more.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record with both lists before and after; clearing either list
    /// raises an <c>MtlsConfigCleared</c> security alert. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("mtls")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<MtlsConfig>), 200)]
    public async Task<IActionResult> UpdateMtls([FromBody] MtlsUpdateRequest update)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (update.TrustedCaCertPaths is { Count: > 0 })
        {
            var anchorErrors = new List<string>();
            foreach (var path in update.TrustedCaCertPaths)
            {
                if (string.IsNullOrWhiteSpace(path)) continue;

                // Mirror the startup resolution rule: relative paths resolve against the
                // application base directory, not the process working directory.
                var resolved = Path.IsPathRooted(path)
                    ? path
                    : Path.Combine(AppContext.BaseDirectory, path);
                try
                {
                    if (!System.IO.File.Exists(resolved))
                    {
                        anchorErrors.Add($"{path}: file not found (resolved to {resolved})");
                        continue;
                    }
                    using var probe = System.Security.Cryptography.X509Certificates.X509CertificateLoader
                        .LoadCertificateFromFile(resolved);
                }
                catch (Exception ex)
                {
                    anchorErrors.Add($"{path}: not a readable certificate ({ex.GetType().Name})");
                }
            }

            if (anchorErrors.Count > 0)
                return BadRequest(new
                {
                    error = "One or more trusted CA certificate paths could not be loaded. "
                          + "Fix or remove them — the server will refuse to start with an unusable anchor list.",
                    details = anchorErrors
                });
        }

        var previousRequired = _config.Mtls.RequiredPaths.ToList();
        var previousTrusted = _config.Mtls.TrustedCaCertPaths.ToList();
        if (update.Enabled is { } enabled) _config.Mtls.Enabled = enabled;
        if (!string.IsNullOrEmpty(update.AuthSubdomain)) _config.Mtls.AuthSubdomain = update.AuthSubdomain;
        // The body's lists are nullable, so an omitted key (null) is told apart from an explicit
        // empty list: omission must never clear the trust anchors, but removing the last entry must.
        if (update.RequiredPaths != null) _config.Mtls.RequiredPaths = update.RequiredPaths;
        if (update.TrustedCaCertPaths != null) _config.Mtls.TrustedCaCertPaths = update.TrustedCaCertPaths;
        var requiredCleared = previousRequired.Count > 0 && _config.Mtls.RequiredPaths.Count == 0;
        var trustedCleared = previousTrusted.Count > 0 && _config.Mtls.TrustedCaCertPaths.Count == 0;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Mtls", new
        {
            _config.Mtls.Enabled,
            update.AuthSubdomain,
            RequiredPaths = new { Before = previousRequired, After = _config.Mtls.RequiredPaths },
            TrustedCaCertPaths = new { Before = previousTrusted, After = _config.Mtls.TrustedCaCertPaths },
            RequiredPathsCleared = requiredCleared,
            TrustedCaCertPathsCleared = trustedCleared,
        });
        if (requiredCleared || trustedCleared)
            _ = _alertService.RaiseAlertAsync("MtlsConfigCleared", AlertSeverity.Warning,
                requiredCleared
                    ? $"mTLS Required Paths cleared by {_currentUser.User.Username}: no path requires a client certificate any more."
                    : $"mTLS Trusted CA Cert Paths cleared by {_currentUser.User.Username}: anchors now come only from enrolled mTLS signing CAs.",
                new { RequiredPathsCleared = requiredCleared, TrustedCaCertPathsCleared = trustedCleared, PreviousRequiredPaths = previousRequired, PreviousTrustedCaCertPaths = previousTrusted });
        return Ok(new { message = "mTLS config updated", config = _config.Mtls });
    }

    /// <summary>
    /// Sets when the console's notices about a CA certificate's expiry and a CA key's age appear.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>rootExpiryNoticeDays</c> and <c>intermediateExpiryNoticeDays</c>: how many days before
    /// a root or intermediate CA certificate expires its notice starts. <c>keyUsagePeriodDays</c>:
    /// how long a CA key may have been signing before a notice says so. Each is in days, from 0
    /// (off) to 36500; a value outside that is refused with 400 and nothing is saved. All three
    /// are written, so one left out becomes 0. They change when a notice appears and nothing
    /// else, and apply at once.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("ca-lifecycle")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<ConfigCaLifecycleView>), 200)]
    public async Task<IActionResult> UpdateCaLifecycle([FromBody] CaLifecycleUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        var settings = new ModularCA.Shared.Utils.CaCryptoperiodSettings(request.RootExpiryNoticeDays, request.IntermediateExpiryNoticeDays, request.KeyUsagePeriodDays);
        if (ModularCA.Shared.Utils.CaCryptoperiod.Problem(settings) is { } problem)
            return BadRequest(new { error = problem });

        _config.CaLifecycle.RootExpiryNoticeDays = request.RootExpiryNoticeDays;
        _config.CaLifecycle.IntermediateExpiryNoticeDays = request.IntermediateExpiryNoticeDays;
        _config.CaLifecycle.KeyUsagePeriodDays = request.KeyUsagePeriodDays;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CaLifecycle", new { request.RootExpiryNoticeDays, request.IntermediateExpiryNoticeDays, request.KeyUsagePeriodDays });
        return Ok(new { message = "CA lifecycle notices updated", config = new { _config.CaLifecycle.RootExpiryNoticeDays, _config.CaLifecycle.IntermediateExpiryNoticeDays, _config.CaLifecycle.KeyUsagePeriodDays } });
    }

    /// <summary>
    /// Updates the automatic certificate renewal configuration. A field left out of the body keeps
    /// its current value. Requires step-up MFA (<c>update-config</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("auto-renewal")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<AutoRenewalConfig>), 200)]
    public async Task<IActionResult> UpdateAutoRenewal([FromBody] AutoRenewalUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (request.Enabled is { } enabled) _config.AutoRenewal.Enabled = enabled;
        if (request.RenewDaysBeforeExpiry > 0) _config.AutoRenewal.RenewDaysBeforeExpiry = request.RenewDaysBeforeExpiry;
        if (request.AutoApprove is { } autoApprove) _config.AutoRenewal.AutoApprove = autoApprove;
        if (!string.IsNullOrEmpty(request.Schedule)) _config.AutoRenewal.Schedule = request.Schedule;
        if (request.RequireKeyRotation is { } requireKeyRotation) _config.AutoRenewal.RequireKeyRotation = requireKeyRotation;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("AutoRenewal", new { _config.AutoRenewal.Enabled, request.RenewDaysBeforeExpiry, _config.AutoRenewal.AutoApprove, request.Schedule, _config.AutoRenewal.RequireKeyRotation });
        return Ok(new { message = "Auto-renewal config updated", config = _config.AutoRenewal });
    }

    /// <summary>
    /// Updates the certificate compliance scan: its switch, thresholds, schedule and deprecated
    /// algorithms.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A field left out keeps its stored value, and so does <c>minRsaKeySize</c> under 2048 and
    /// <c>warnOverValidityDays</c> of 0 or less. <c>scorePublicTlsValidity</c> decides whether the
    /// health score marks a TLS server certificate down for a validity over the 398-day public
    /// TLS limit. <c>schedule</c> is a cron expression in UTC. The scan only reports: it never
    /// blocks issuance.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("compliance-scan")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<ComplianceScanConfig>), 200)]
    public async Task<IActionResult> UpdateComplianceScan([FromBody] ComplianceScanUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (request.Enabled is { } enabled) _config.ComplianceScan.Enabled = enabled;
        if (request.MinRsaKeySize >= 2048) _config.ComplianceScan.MinRsaKeySize = request.MinRsaKeySize;
        if (request.WarnOverValidityDays > 0) _config.ComplianceScan.WarnOverValidityDays = request.WarnOverValidityDays;
        if (!string.IsNullOrEmpty(request.Schedule)) _config.ComplianceScan.Schedule = request.Schedule;
        if (request.DeprecatedAlgorithms != null) _config.ComplianceScan.DeprecatedAlgorithms = request.DeprecatedAlgorithms;
        if (request.ScorePublicTlsValidity is bool scorePublicTls) _config.ComplianceScan.ScorePublicTlsValidity = scorePublicTls;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("ComplianceScan", new { _config.ComplianceScan.Enabled, request.MinRsaKeySize, request.WarnOverValidityDays, request.Schedule, _config.ComplianceScan.ScorePublicTlsValidity });
        return Ok(new { message = "Compliance scan config updated", config = _config.ComplianceScan });
    }

    /// <summary>
    /// Updates the certificate expiry warning emails: whether they are sent, how many days ahead,
    /// and when the check runs.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The days arrive as <c>warningDays</c> and are stored and returned as
    /// <c>warningDaysBeforeExpiry</c>; each must be from 1 to 3650 (400 otherwise).
    /// <c>schedule</c> is a cron expression in UTC. A field left out keeps its stored value.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("cert-expiry-notifications")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<CertExpiryNotificationConfig>), 200)]
    public async Task<IActionResult> UpdateCertExpiryNotifications([FromBody] CertExpiryNotificationUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (ConfigInputRules.WarningDaysError(request.WarningDays) is { } daysError)
            return BadRequest(new { error = daysError });
        if (request.Enabled is { } enabled) _config.CertExpiryNotification.Enabled = enabled;
        if (request.WarningDays != null) _config.CertExpiryNotification.WarningDaysBeforeExpiry = request.WarningDays;
        if (!string.IsNullOrEmpty(request.Schedule)) _config.CertExpiryNotification.Schedule = request.Schedule;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CertExpiryNotification", new { _config.CertExpiryNotification.Enabled, request.WarningDays, request.Schedule });
        return Ok(new { message = "Cert expiry notification config updated", config = _config.CertExpiryNotification });
    }

    /// <summary>
    /// Updates the ACME protocol policy configuration: the external account binding and CAA
    /// requirements and the terms of service. A field left out of the body keeps its stored value,
    /// so a partial body cannot drop the EAB or CAA requirement; an explicit <c>false</c> does.
    /// Requires step-up MFA (<c>update-config</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("acme-policies")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<AcmeConfig>), 200)]
    public async Task<IActionResult> UpdateAcmePolicies([FromBody] AcmePoliciesUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        // A malformed terms-of-service URL is worse than none: it gets advertised in the ACME
        // directory, clients surface it to the operator, and new-account starts demanding
        // agreement to something unreachable. Validate before it can be published.
        var termsUrl = request.TermsOfServiceUrl?.Trim();
        if (!string.IsNullOrEmpty(termsUrl) &&
            !(Uri.TryCreate(termsUrl, UriKind.Absolute, out var termsUri) &&
              (termsUri.Scheme == Uri.UriSchemeHttps || termsUri.Scheme == Uri.UriSchemeHttp)))
        {
            return BadRequest(new { error = "TermsOfServiceUrl must be an absolute http(s) URL, or empty to publish no terms." });
        }

        if (request.ExternalAccountRequired is { } eabRequired) _config.Acme.ExternalAccountRequired = eabRequired;
        if (request.EnforceCaa is { } enforceCaa) _config.Acme.EnforceCaa = enforceCaa;
        if (termsUrl != null) _config.Acme.TermsOfServiceUrl = termsUrl;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Acme", new { _config.Acme.ExternalAccountRequired, _config.Acme.EnforceCaa, _config.Acme.TermsOfServiceUrl });
        return Ok(new { message = "ACME policies updated", config = _config.Acme });
    }

    /// <summary>
    /// Sets the time-stamp authority's policy OID, which applies from the next timestamp request.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>policyOid</c> is an object identifier written with dots; left out or empty restores the
    /// default, <c>1.3.6.1.4.1.66874.1.5.1</c>. 400 for a value that is not decimal arcs separated
    /// by dots, with no leading zeros, a first arc of 0, 1 or 2, and a second arc from 0 to 39
    /// under 0 or 1.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record with the value before and after. Answers
    /// <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("tsa")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<TsaConfig>), 200)]
    public async Task<IActionResult> UpdateTsa([FromBody] TsaUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        var policyOid = string.IsNullOrWhiteSpace(request.PolicyOid) ? TsaConfig.DefaultPolicyOid : request.PolicyOid.Trim();
        if (ConfigInputRules.ObjectIdentifierError(policyOid, "PolicyOid") is { } oidError)
            return BadRequest(new { error = oidError });

        var previous = _config.Tsa.PolicyOid;
        _config.Tsa.PolicyOid = policyOid;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Tsa", new { PolicyOid = new { Before = previous, After = policyOid } });
        return Ok(new { message = "TSA policy updated", config = _config.Tsa });
    }

    /// <summary>
    /// Updates the security alert configuration. A field left out of the body keeps its current
    /// value. Requires step-up MFA (<c>update-config</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("alert")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<AlertConfig>), 200)]
    public async Task<IActionResult> UpdateAlert([FromBody] AlertUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (request.Enabled is { } enabled) _config.Alert.Enabled = enabled;
        if (!string.IsNullOrEmpty(request.MinimumSeverity)) _config.Alert.MinimumSeverity = request.MinimumSeverity;
        if (request.CooldownMinutes > 0) _config.Alert.CooldownMinutes = request.CooldownMinutes;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Alert", new { _config.Alert.Enabled, request.MinimumSeverity, request.CooldownMinutes });
        return Ok(new { message = "Alert config updated", config = _config.Alert });
    }

    /// <summary>
    /// Updates webhook notifications: the switch, the retries and the endpoint list.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>enabled</c>, <c>maxRetries</c> and <c>retryDelaySeconds</c> (the base delay, grown
    /// exponentially) keep their stored values when left out, or for the numbers, when 0 or
    /// less. <c>endpoints</c>, when sent, is the whole new list in order, replacing the stored
    /// one; an empty list removes every endpoint. The list is kept encrypted, with the signing
    /// secrets in it, and a secret is never returned.
    /// </para>
    /// <para>
    /// Each entry has <c>url</c>, <c>events</c> (event names such as
    /// <c>CertExpiring</c>; empty for every event), and for its signing secret <c>secret</c>
    /// (a new HMAC-SHA256 secret, at most 1024 characters), or <c>clearSecret: true</c> to send
    /// unsigned. <c>index</c> is the entry's position in the list as it was read, for an
    /// endpoint kept or edited; null for a new one. An endpoint that keeps its position and URL
    /// keeps its stored secret when <c>secret</c> is left out, empty or <c>***</c>; without an
    /// <c>index</c>, an entry whose <c>secret</c> is <c>***</c> names the stored endpoint with the
    /// same URL, so the list sent back as it was read keeps every secret.
    /// </para>
    /// <para>
    /// 400, changing nothing, for more than 25 endpoints; a URL that is not an absolute https URL
    /// of at most 2048 characters, carries a user name or password, names <c>localhost</c> or a
    /// private, loopback or link-local address, or appears twice;
    /// an event name with spaces or commas; a position that no longer exists or is named twice;
    /// a secret that is too long or only spaces; and an endpoint whose URL changed while it had a
    /// secret, unless a new secret is given or the old one cleared: a stored secret is never sent
    /// to a destination just chosen.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record naming each endpoint by its host, never its path, query
    /// or secret. Answers <c>{ message, config }</c>, secrets shown as <c>***</c> when set.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("webhook")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<ConfigWebhookView>), 200)]
    public async Task<IActionResult> UpdateWebhook([FromBody] WebhookUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        WebhookEndpointEdits.Result? edited = null;
        if (request.Endpoints != null)
        {
            edited = WebhookEndpointEdits.Apply(_config.Webhook.Endpoints, request.Endpoints);
            if (edited.Error != null)
                return BadRequest(new { error = edited.Error });
        }

        var countBefore = _config.Webhook.Endpoints.Count;
        if (request.Enabled is { } enabled) _config.Webhook.Enabled = enabled;
        if (request.MaxRetries > 0) _config.Webhook.MaxRetries = request.MaxRetries;
        if (request.RetryDelaySeconds > 0) _config.Webhook.RetryDelaySeconds = request.RetryDelaySeconds;
        if (edited?.Endpoints != null) _config.Webhook.Endpoints = edited.Endpoints;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Webhook", new
        {
            _config.Webhook.Enabled,
            request.MaxRetries,
            request.RetryDelaySeconds,
            Endpoints = edited?.Audit,
            EndpointsRemoved = edited == null ? (int?)null : Math.Max(0, countBefore - request.Endpoints!.Count(e => e?.Index != null)),
        });
        return Ok(new { message = "Webhook config updated", config = WebhookView() });
    }

    /// <summary>
    /// The webhook section as the console reads it: the switch, the retries, and the endpoints
    /// with each signing secret shown only as set (<c>***</c>) or not set (empty).
    /// </summary>
    private object WebhookView() => new
    {
        _config.Webhook.Enabled,
        _config.Webhook.MaxRetries,
        _config.Webhook.RetryDelaySeconds,
        Endpoints = WebhookEndpointEdits.View(_config.Webhook.Endpoints),
    };

    /// <summary>
    /// Updates the network audit (request logging) configuration. A field left out of the body
    /// keeps its current value. Requires step-up MFA (<c>update-config</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("network-audit")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<NetworkAuditConfig>), 200)]
    public async Task<IActionResult> UpdateNetworkAudit([FromBody] NetworkAuditUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (request.Enabled is { } enabled) _config.NetworkAudit.Enabled = enabled;
        if (request.LogAllRequests is { } logAll) _config.NetworkAudit.LogAllRequests = logAll;
        if (request.ExcludePaths != null) _config.NetworkAudit.ExcludePaths = request.ExcludePaths;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("NetworkAudit", new { _config.NetworkAudit.Enabled, _config.NetworkAudit.LogAllRequests, request.ExcludePaths });
        return Ok(new { message = "Network audit config updated", config = _config.NetworkAudit });
    }

    /// <summary>
    /// Updates policy sync, which imports profile definitions from YAML files into the database.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>enabled</c>, <c>policyDirectory</c> (the folder of YAML policy files, a relative path
    /// resolving from the application directory; empty keeps the stored one) and
    /// <c>syncOnStartup</c> (sync from the folder each time the application starts). A field left
    /// out keeps its stored value. These settings belong to this host and apply at its next
    /// start.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>update-config</c>; 503 unless the instance is in full mode.
    /// A value the settings store refuses answers 400, a save that kept meeting other changes
    /// 409, and a save that fails 500 with a <c>correlationId</c>. Writes a
    /// <c>ConfigUpdated</c> audit record. Answers <c>{ message, config }</c>.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("policy-sync")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<PolicySyncConfig>), 200)]
    public async Task<IActionResult> UpdatePolicySync([FromBody] PolicySyncUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (request.Enabled is { } enabled) _config.PolicySync.Enabled = enabled;
        if (!string.IsNullOrEmpty(request.PolicyDirectory)) _config.PolicySync.PolicyDirectory = request.PolicyDirectory;
        if (request.SyncOnStartup is { } syncOnStartup) _config.PolicySync.SyncOnStartup = syncOnStartup;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("PolicySync", new { _config.PolicySync.Enabled, request.PolicyDirectory, _config.PolicySync.SyncOnStartup });
        return Ok(new { message = "Policy sync config updated", config = _config.PolicySync });
    }

    /// <summary>
    /// Updates the Kubernetes cert-manager integration configuration. A field left out of the body
    /// keeps its current value. Requires a restart to take full effect.
    /// Requires step-up MFA (<c>update-config</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("cert-manager")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<ConfigCertManagerView>), 200)]
    public async Task<IActionResult> UpdateCertManager([FromBody] CertManagerUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (request.Enabled is { } enabled) _config.CertManager.Enabled = enabled;
        if (request.ApiKey != null && !IsRedactionSentinel(request.ApiKey))
            _config.CertManager.ApiKey = request.ApiKey;
        if (request.DefaultCertProfileId.HasValue) _config.CertManager.DefaultCertProfileId = request.DefaultCertProfileId;
        if (request.DefaultSigningProfileId.HasValue) _config.CertManager.DefaultSigningProfileId = request.DefaultSigningProfileId;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CertManager", new { _config.CertManager.Enabled, request.DefaultCertProfileId, request.DefaultSigningProfileId });
        return Ok(new { message = "Cert-manager config updated (restart required)", config = new { _config.CertManager.Enabled, ApiKey = !string.IsNullOrEmpty(_config.CertManager.ApiKey) ? RedactSecret("CertManager.ApiKey") : "", _config.CertManager.DefaultCertProfileId, _config.CertManager.DefaultSigningProfileId } });
    }

    /// <summary>
    /// Updates the infrastructure integration API configuration. A field left out of the body keeps
    /// its current value. Requires a restart to take full effect.
    /// Requires step-up MFA (<c>update-config</c>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("integration-api")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    [ProducesResponseType(typeof(ConfigSaved<ConfigIntegrationApiView>), 200)]
    public async Task<IActionResult> UpdateIntegrationApi([FromBody] IntegrationApiUpdateRequest request)
    {
        await using var settingsChange = await BeginSettingsChangeAsync();
        if (settingsChange.Busy is { } busy) return busy;
        if (request.Enabled is { } enabled) _config.IntegrationApi.Enabled = enabled;
        if (request.ApiKey != null && !IsRedactionSentinel(request.ApiKey))
            _config.IntegrationApi.ApiKey = request.ApiKey;
        if (await settingsChange.SaveAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("IntegrationApi", new { _config.IntegrationApi.Enabled });
        return Ok(new { message = "Integration API config updated (restart required)", config = new { _config.IntegrationApi.Enabled, ApiKey = !string.IsNullOrEmpty(_config.IntegrationApi.ApiKey) ? RedactSecret("IntegrationApi.ApiKey") : "" } });
    }

    private async Task AuditConfigChange(string section, object? details = null)
    {
        await _currentUser.EnsureLoadedAsync();
        await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "Config", section, details, HttpContext.Connection.RemoteIpAddress?.ToString());
    }

    /// <summary>
    /// Starts a change to the running configuration through <see cref="ConfigSave.BeginAsync"/>:
    /// every action that changes settings begins one before anything changes, and ends it with
    /// <c>if (await settingsChange.SaveAsync() is { } err) return err;</c>, answering
    /// <c>settingsChange.Busy</c> (409) first when another settings save kept the gate for 15
    /// seconds. A refusal returned part way, or a save refused or failed, puts back what the
    /// action changed. When config.yaml on this host cannot be written, the instance-wide settings
    /// the store took stand and the settings this host keeps in the file are put back (500).
    /// </summary>
    private Task<ConfigSave.SettingsChange> BeginSettingsChangeAsync() => ConfigSave.BeginAsync(HttpContext, _config, _currentUser, _audit);

    /// <summary>Returns "(env)" for env-sourced secrets, "***" otherwise.</summary>
    private string RedactSecret(string path) =>
        _envOverlay?.EnvSourcedPaths.Contains(path) == true ? "(env)" : "***";

    /// <summary>
    /// True when a submitted value is one of the placeholders <see cref="RedactSecret"/> hands to
    /// the browser, meaning "unchanged" rather than a real new value.
    /// <para>
    /// Every write of a redacted field must go through this. The UI loads a section, renders the
    /// placeholder in the input, and PUTs the whole section back when the operator changes some
    /// unrelated toggle — so an unguarded assignment overwrites the real secret with the literal
    /// string "***". Guards existed but were inconsistent: two call sites checked both
    /// placeholders, three checked only "***" (so an env-sourced secret could be destroyed by
    /// writing back "(env)"), and the LDAP bind DN had no guard at all.
    /// </para>
    /// </summary>
    private static bool IsRedactionSentinel(string? value) => value is "***" or "(env)";

    /// <summary>
    /// True when a partial-update field that is applied only when non-empty would change the stored value.
    /// </summary>
    private static bool Sets(string? incoming, string? current) =>
        !string.IsNullOrEmpty(incoming) && !string.Equals(incoming, current, StringComparison.Ordinal);

    /// <summary>The 403 message for a non-super change to the LDAP settings that decide who authenticates as whom.</summary>
    internal const string LdapIdentitySuperOnly =
        "Only a system-super can change the LDAP server, TLS, bind identity, search settings or group mappings, or turn LDAP sign-in on: "
        + "a directory bind signs in as the local account of the same name, so whoever controls the directory can sign in as any account.";

    /// <summary>
    /// 403 with <paramref name="error"/> unless the caller is system-super under the badge they wear;
    /// null when they are.
    /// </summary>
    private async Task<IActionResult?> RequireSuperAsync(IControlledUserCeremonyService controlledUsers, string error)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User != null && await controlledUsers.IsSuperAsync(_currentUser.User.Id))
            return null;
        return StatusCode(403, new { error });
    }
}

/// <summary>
/// Request body for PUT /config/ip-whitelist. Every field left out (null) keeps its current value.
/// The CIDR rules themselves are managed under <c>/api/v1/admin/whitelists</c>.
/// </summary>
public class IpWhitelistUpdateRequest
{
    /// <summary>
    /// Whether IP whitelisting is enforced on protocol endpoints (the master switch). Null or left
    /// out keeps the current value; an explicit <c>false</c> turns the allow-list off.
    /// </summary>
    public bool? Enabled { get; set; }

    /// <summary>Path prefixes exempt from IP whitelisting; null keeps the current list, empty clears it.</summary>
    public List<string>? ExemptPaths { get; set; }

    /// <summary>
    /// <c>true</c> saves even though the change would refuse the caller's own address on the admin
    /// console or sign-in. Not a setting: left out or null, the lock-out check applies.
    /// </summary>
    public bool? AcknowledgeLockout { get; set; }
}

/// <summary>
/// Request body for PUT /config/mtls. Every field left out (null) keeps its current value; an
/// empty <c>requiredPaths</c> or <c>trustedCaCertPaths</c> clears that list.
/// </summary>
public class MtlsUpdateRequest
{
    /// <summary>Whether mTLS client-certificate login is offered. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }

    /// <summary>The auth subdomain; null or empty keeps the current one.</summary>
    public string? AuthSubdomain { get; set; }

    /// <summary>Path prefixes that require a client certificate; null keeps, empty clears.</summary>
    public List<string>? RequiredPaths { get; set; }

    /// <summary>Trust-anchor certificate file paths; null keeps, empty clears.</summary>
    public List<string>? TrustedCaCertPaths { get; set; }
}

/// <summary>Request body for PUT /config/default-key-family.</summary>
public class DefaultKeyFamilyUpdateRequest
{
    /// <summary><c>Classical</c> or <c>PostQuantum</c>, spelled so.</summary>
    public string? DefaultKeyFamily { get; set; }
}

/// <summary>Request body for PUT /config/ca-lifecycle. Every value is in days, from 0 (off) to 36500.</summary>
public class CaLifecycleUpdateRequest
{
    /// <summary>How many days before a root CA certificate expires its notice starts; 0 for no early notice.</summary>
    public int RootExpiryNoticeDays { get; set; }
    /// <summary>How many days before an intermediate CA certificate expires its notice starts; 0 for no early notice.</summary>
    public int IntermediateExpiryNoticeDays { get; set; }
    /// <summary>How many days a CA key may have been signing before a notice says so; 0 for never.</summary>
    public int KeyUsagePeriodDays { get; set; }
}

/// <summary>Request body for PUT /config/auto-renewal. Every field left out keeps its current value.</summary>
public class AutoRenewalUpdateRequest
{
    /// <summary>Whether the automatic renewal job runs. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Days before a certificate's expiry at which it is renewed; zero or less keeps the current value.</summary>
    public int RenewDaysBeforeExpiry { get; set; }
    /// <summary>Whether renewal requests are issued without admin approval, unless their request profile requires approval. Null or left out keeps the current value.</summary>
    public bool? AutoApprove { get; set; }
    /// <summary>Cron expression for the renewal job, in UTC; null or empty keeps the current schedule.</summary>
    public string? Schedule { get; set; }
    /// <summary>Whether a renewal generates a fresh key pair instead of reusing the original request's key. Null or left out keeps the current value.</summary>
    public bool? RequireKeyRotation { get; set; }
}

/// <summary>Request body for PUT /config/compliance-scan. Every field left out keeps its current value.</summary>
public class ComplianceScanUpdateRequest
{
    /// <summary>Whether the compliance scan job runs. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>RSA key length in bits below which a key is flagged as weak; values under 2048 keep the current setting.</summary>
    public int MinRsaKeySize { get; set; }
    /// <summary>
    /// Validity in days above which the scan reports a certificate as over-long. It reports
    /// only and blocks no issuance; zero or less keeps the current value.
    /// </summary>
    public int WarnOverValidityDays { get; set; }
    /// <summary>Cron expression for the scan, in UTC; null or empty keeps the current schedule.</summary>
    public string? Schedule { get; set; }
    /// <summary>Signature algorithm names (e.g. <c>SHA1WithRSA</c>) whose certificates are flagged; null keeps the current list.</summary>
    public List<string>? DeprecatedAlgorithms { get; set; }
    /// <summary>
    /// Whether the health score marks a TLS server certificate down for a validity period over
    /// the 398-day public TLS limit. Null or left out keeps the current setting.
    /// </summary>
    public bool? ScorePublicTlsValidity { get; set; }
}

/// <summary>Request body for PUT /config/cert-expiry-notifications. Every field left out keeps its current value.</summary>
public class CertExpiryNotificationUpdateRequest
{
    /// <summary>Whether expiry warning emails are sent. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Days before expiry at which a warning is sent, each from 1 to 3650; null keeps the current list.</summary>
    public List<int>? WarningDays { get; set; }
    /// <summary>Cron expression for the expiry check, in UTC; null or empty keeps the current schedule.</summary>
    public string? Schedule { get; set; }
}

/// <summary>Request body for PUT /config/acme-policies. Every field left out keeps its current value.</summary>
public class AcmePoliciesUpdateRequest
{
    /// <summary>
    /// Whether new ACME accounts must carry an external account binding (RFC 8555 §7.3.4). Null or
    /// left out keeps the current requirement; an explicit <c>false</c> drops it.
    /// </summary>
    public bool? ExternalAccountRequired { get; set; }
    /// <summary>
    /// Whether CAA DNS records are checked before an ACME certificate is issued. Null or left out
    /// keeps the current setting; an explicit <c>false</c> turns the check off.
    /// </summary>
    public bool? EnforceCaa { get; set; }

    /// <summary>
    /// Absolute http(s) URL of the terms of service, or empty to publish none; null or left out
    /// keeps the current one. Setting this both advertises <c>meta.termsOfService</c> in the ACME
    /// directory and makes <c>new-account</c> require <c>termsOfServiceAgreed</c> (RFC 8555 §7.3.3).
    /// </summary>
    public string? TermsOfServiceUrl { get; set; }
}

/// <summary>Request body for PUT /config/tsa.</summary>
public class TsaUpdateRequest
{
    /// <summary>The TSA policy as a dotted object identifier; null or empty restores the default.</summary>
    public string? PolicyOid { get; set; }
}

/// <summary>Request body for PUT /config/alert. Every field left out keeps its current value.</summary>
public class AlertUpdateRequest
{
    /// <summary>Whether security alerts are raised. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Lowest severity that raises an alert: <c>Critical</c>, <c>Warning</c> or <c>Info</c>; null or empty keeps the current value.</summary>
    public string? MinimumSeverity { get; set; }
    /// <summary>Minutes to suppress repeat alerts of the same event type; zero or less keeps the current value.</summary>
    public int CooldownMinutes { get; set; }
}

/// <summary>Request body for PUT /config/webhook. Every field left out keeps its current value.</summary>
public class WebhookUpdateRequest
{
    /// <summary>Whether webhook events are delivered. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Retry attempts for a failed delivery; zero or less keeps the current value.</summary>
    public int MaxRetries { get; set; }
    /// <summary>Base delay in seconds between retries, grown by exponential backoff; zero or less keeps the current value.</summary>
    public int RetryDelaySeconds { get; set; }
    /// <summary>
    /// The whole endpoint list, replacing the stored one; null or left out keeps it, and an empty
    /// list removes every endpoint. See <see cref="WebhookEndpointUpdate"/>.
    /// </summary>
    public List<WebhookEndpointUpdate>? Endpoints { get; set; }
}

/// <summary>Request body for PUT /config/network-audit. Every field left out keeps its current value.</summary>
public class NetworkAuditUpdateRequest
{
    /// <summary>Whether HTTP requests are written to the network audit log. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>True logs every request; false logs only protocol and admin endpoints. Null or left out keeps the current value.</summary>
    public bool? LogAllRequests { get; set; }
    /// <summary>Request paths never logged (e.g. <c>/health</c>); null keeps the current list.</summary>
    public List<string>? ExcludePaths { get; set; }
}

/// <summary>Request body for PUT /config/policy-sync. Every field left out keeps its current value.</summary>
public class PolicySyncUpdateRequest
{
    /// <summary>Whether policy sync from YAML files is enabled. Takes effect after a restart. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Directory holding the YAML policy files, relative paths resolving from the application base directory; null or empty keeps the current one.</summary>
    public string? PolicyDirectory { get; set; }
    /// <summary>Whether policies are synced from the directory when the application starts. Null or left out keeps the current value.</summary>
    public bool? SyncOnStartup { get; set; }
}

/// <summary>Request body for PUT /config/cert-manager. Every field left out keeps its current value.</summary>
public class CertManagerUpdateRequest
{
    /// <summary>Whether the cert-manager integration endpoints are enabled. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Shared key cert-manager presents in the <c>X-API-Key</c> header. Null or the redaction placeholder (<c>***</c> or <c>(env)</c>) keeps the stored key.</summary>
    public string? ApiKey { get; set; }
    /// <summary>Certificate profile used when a signing request names none; null keeps the current one.</summary>
    public Guid? DefaultCertProfileId { get; set; }
    /// <summary>Signing profile, and so the signing CA, used when a request names none; null keeps the current one.</summary>
    public Guid? DefaultSigningProfileId { get; set; }
}

/// <summary>Request body for PUT /config/integration-api. Every field left out keeps its current value.</summary>
public class IntegrationApiUpdateRequest
{
    /// <summary>Whether the infrastructure integration API endpoints are enabled. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Shared key clients present in the <c>X-API-Key</c> header. Null or the redaction placeholder (<c>***</c> or <c>(env)</c>) keeps the stored key.</summary>
    public string? ApiKey { get; set; }
}

/// <summary>
/// Request body for PUT /config/ldap-auth. Every field left out keeps its stored value, and the bind
/// password sent back as the redaction placeholder (<c>***</c> or <c>(env)</c>) keeps the stored one.
/// </summary>
public class LdapAuthConfigUpdateRequest
{
    /// <summary>Whether users may sign in with their directory password. Left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>The directory server's host name; left out or empty keeps the current one.</summary>
    [System.ComponentModel.DataAnnotations.StringLength(255)]
    public string? Host { get; set; }
    /// <summary>The directory server's port, 1 to 65535; left out keeps the current one.</summary>
    public int? Port { get; set; }
    /// <summary>Whether to connect over LDAPS. Left out keeps the current value.</summary>
    public bool? UseSsl { get; set; }
    /// <summary>The subtree searched for the user's entry; left out or empty keeps the current one.</summary>
    [System.ComponentModel.DataAnnotations.StringLength(1024)]
    public string? SearchBaseDn { get; set; }
    /// <summary>The filter that finds the user, with <c>{0}</c> for the login name; left out or empty keeps the current one.</summary>
    [System.ComponentModel.DataAnnotations.StringLength(1024)]
    public string? SearchFilter { get; set; }
    /// <summary>The service account that searches for users; left out keeps the current one, empty searches anonymously.</summary>
    [System.ComponentModel.DataAnnotations.StringLength(1024)]
    public string? BindDn { get; set; }
    /// <summary>
    /// The service account's password. Left out, or the placeholder <c>***</c> or <c>(env)</c>,
    /// keeps the stored one; empty removes it. Never returned.
    /// </summary>
    [System.ComponentModel.DataAnnotations.StringLength(1024)]
    public string? BindPassword { get; set; }
    /// <summary>Whether group memberships are synced from the directory. Left out keeps the current value.</summary>
    public bool? GroupSyncEnabled { get; set; }
    /// <summary>Stored, and has no effect: an LDAP sign-in never creates an account. Left out keeps the current value.</summary>
    public bool? AutoProvisionUsers { get; set; }
    /// <summary>The subtree searched for groups; left out or empty keeps the current one.</summary>
    [System.ComponentModel.DataAnnotations.StringLength(1024)]
    public string? GroupSearchBaseDn { get; set; }
    /// <summary>The filter that finds a user's groups, with <c>{0}</c> for the user's DN; left out or empty keeps the current one.</summary>
    [System.ComponentModel.DataAnnotations.StringLength(1024)]
    public string? GroupSearchFilter { get; set; }
    /// <summary>Stored, and has no effect. Left out or empty keeps the current value.</summary>
    [System.ComponentModel.DataAnnotations.StringLength(255)]
    public string? GroupMemberAttribute { get; set; }
    /// <summary>A JSON object from LDAP group DN to group name; left out keeps the current mappings.</summary>
    public string? GroupToRoleMappings { get; set; }
}

/// <summary>
/// Request body for PUT /config/email. Every field left out keeps its current value, and secret
/// fields sent back as the redaction placeholder (<c>***</c> or <c>(env)</c>) keep theirs too.
/// </summary>
public class EmailConfigUpdateRequest
{
    /// <summary>Whether outbound email is sent. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>SMTP server host name; null or empty keeps the current one.</summary>
    public string? SmtpHost { get; set; }
    /// <summary>SMTP server port; zero or less keeps the current one.</summary>
    public int SmtpPort { get; set; }
    /// <summary>True requires STARTTLS on the connection; false lets the client negotiate whatever the server offers. Null or left out keeps the current value.</summary>
    public bool? UseTls { get; set; }
    /// <summary><c>Password</c>, <c>OAuth2Token</c> or <c>OAuth2ClientCredentials</c>; null or empty keeps the current method.</summary>
    public string? AuthMethod { get; set; }
    /// <summary>SMTP login name; null keeps the current one.</summary>
    public string? Username { get; set; }
    /// <summary>SMTP password for the <c>Password</c> method. Must be re-entered when the host or port changes or TLS is turned off.</summary>
    public string? Password { get; set; }
    /// <summary>Pre-obtained OAuth2 access token for the <c>OAuth2Token</c> method. Must be re-entered when the host or port changes or TLS is turned off.</summary>
    public string? OAuth2AccessToken { get; set; }
    /// <summary>OAuth2 client id for the <c>OAuth2ClientCredentials</c> method; null keeps the current one.</summary>
    public string? OAuth2ClientId { get; set; }
    /// <summary>OAuth2 client secret for the <c>OAuth2ClientCredentials</c> method. Must be re-entered when the token URL or the SMTP host or port changes, or TLS is turned off.</summary>
    public string? OAuth2ClientSecret { get; set; }
    /// <summary>OAuth2 token endpoint URL; null keeps the current one.</summary>
    public string? OAuth2TokenUrl { get; set; }
    /// <summary>Space-separated OAuth2 scopes; empty uses the Microsoft 365 SMTP scope. Null keeps the current value.</summary>
    public string? OAuth2Scopes { get; set; }
    /// <summary>Sender address on outgoing mail; null or empty keeps the current one.</summary>
    public string? FromAddress { get; set; }
    /// <summary>Sender display name on outgoing mail; null keeps the current one.</summary>
    public string? FromName { get; set; }
    /// <summary>Comma-separated addresses that receive admin notifications, each a valid mail address (400 otherwise); null keeps the current list.</summary>
    public string? AdminRecipients { get; set; }
}

/// <summary>
/// A settings section as it stands after a change, with what the change did. The type of
/// <c>config</c> depends on the section.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <typeparam name="T">The section's settings.</typeparam>
/// <param name="Message">What was updated, and what applies only at the next start.</param>
/// <param name="Config">The section's settings now stored.</param>
public sealed record ConfigSaved<T>(string Message, T Config);

/// <summary>The answer to a settings change that reports only whether the section is now on.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What was updated.</param>
/// <param name="Enabled">Whether the section is now on.</param>
public sealed record ConfigEnabledSaved(string Message, bool Enabled);

/// <summary>The answer to a restart request.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">When to reconnect.</param>
public sealed record ConfigRestarting(string Message);

/// <summary>The answer to setting the default key family.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What was updated.</param>
/// <param name="DefaultKeyFamily">The default key family now in force: <c>Classical</c> or <c>PostQuantum</c>.</param>
public sealed record ConfigDefaultKeyFamilySaved(string Message, string DefaultKeyFamily);

/// <summary>The post-quantum presets of the algorithm policy, for the certificate policy editor.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="ClassicalAlgorithms">Every classical algorithm name a rule can be compared with.</param>
/// <param name="Presets">Each preset: its id, the forbidden-algorithm entries it adds, and the sunset algorithms it adds, each without its date.</param>
public sealed record ConfigAlgorithmPresets(IReadOnlyList<string> ClassicalAlgorithms, IReadOnlyList<AlgorithmPolicyPreset> Presets);

/// <summary>
/// The instance's whole configuration, with every secret masked, as the console's Settings page
/// reads it: one member per section.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="SecurityPolicy">The session, MFA and OCSP policy, as <c>GET /api/v1/admin/security-policy</c> returns it.</param>
/// <param name="LdapPublisherPolicy">The LDAP publisher policy.</param>
/// <param name="Logging">The application log settings.</param>
/// <param name="Http">The HTTP settings.</param>
/// <param name="Scheduler">The scheduler's tuning.</param>
/// <param name="Tokens">The refresh-token lifetime.</param>
/// <param name="Security">Token binding, per-username sign-in limits and the reverse proxy switch.</param>
/// <param name="Metrics">The metrics endpoint's path.</param>
/// <param name="LdapAuth">LDAP sign-in and group sync, the bind password masked.</param>
/// <param name="Email">Outbound email, the secrets masked.</param>
/// <param name="Https">The HTTPS settings, the certificate password masked.</param>
/// <param name="JWT">The JWT issuer and audience, the secret masked.</param>
/// <param name="IpWhitelist">The IP access list switch and exempt paths.</param>
/// <param name="NetworkAudit">The network audit (request logging) settings.</param>
/// <param name="Backup">The backup settings.</param>
/// <param name="CertPolicy">The certificate policy.</param>
/// <param name="CaLifecycle">When the CA expiry and key age notices appear.</param>
/// <param name="Mtls">Client-certificate (mTLS) sign-in.</param>
/// <param name="AutoRenewal">Automatic certificate renewal.</param>
/// <param name="ComplianceScan">The certificate compliance scan.</param>
/// <param name="CertExpiryNotification">The certificate expiry warning emails.</param>
/// <param name="Acme">The ACME protocol settings.</param>
/// <param name="Tsa">The time-stamp authority's policy.</param>
/// <param name="Alert">Security alerts.</param>
/// <param name="Webhook">Webhook notifications, each signing secret masked.</param>
/// <param name="PolicySync">Policy sync from YAML files.</param>
/// <param name="CertManager">The Kubernetes cert-manager integration, the API key masked.</param>
/// <param name="IntegrationApi">The infrastructure integration API, the API key masked.</param>
/// <param name="Hsm">The HSM settings in force, read-only, never with the PIN or a key id.</param>
/// <param name="LogSinks">What this node's log sinks do since it started; null on a node that has not decided them.</param>
public sealed record ConfigSettingsView(
    ModularCA.Shared.Entities.SecurityPolicyEntity SecurityPolicy,
    ModularCA.Shared.Entities.LdapPublisherPolicyEntity LdapPublisherPolicy,
    LoggingConfig Logging,
    HttpConfig Http,
    SchedulerConfig Scheduler,
    TokenConfig Tokens,
    SecurityConfig Security,
    MetricsConfig Metrics,
    ConfigLdapAuthView LdapAuth,
    ConfigEmailView Email,
    ConfigHttpsView Https,
    ConfigJwtView JWT,
    IpWhitelistConfig IpWhitelist,
    NetworkAuditConfig NetworkAudit,
    BackupConfig Backup,
    CertPolicyConfig CertPolicy,
    ConfigCaLifecycleView CaLifecycle,
    MtlsConfig Mtls,
    AutoRenewalConfig AutoRenewal,
    ComplianceScanConfig ComplianceScan,
    CertExpiryNotificationConfig CertExpiryNotification,
    AcmeConfig Acme,
    TsaConfig Tsa,
    AlertConfig Alert,
    ConfigWebhookView Webhook,
    PolicySyncConfig PolicySync,
    ConfigCertManagerView CertManager,
    ConfigIntegrationApiView IntegrationApi,
    HsmSettingsSummary Hsm,
    LogSinkState? LogSinks);

/// <summary>
/// LDAP sign-in and group sync as the Settings page reads them. The bind password reads
/// <c>***</c> when set, <c>(env)</c> when the environment supplies it, and empty when not set.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigLdapAuthView(
    bool Enabled,
    string Host,
    int Port,
    bool UseSsl,
    string SearchBaseDn,
    string SearchFilter,
    string? BindDn,
    string BindPassword,
    bool GroupSyncEnabled,
    bool AutoProvisionUsers,
    string GroupSearchBaseDn,
    string GroupSearchFilter,
    string GroupMemberAttribute,
    string? GroupToRoleMappings);

/// <summary>
/// Outbound email as the Settings page reads it. <c>password</c>, <c>oAuth2AccessToken</c> and
/// <c>oAuth2ClientSecret</c> read <c>***</c> when set, <c>(env)</c> when the environment supplies
/// them, and empty when not set.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigEmailView(
    bool Enabled,
    string SmtpHost,
    int SmtpPort,
    bool UseTls,
    string AuthMethod,
    string Username,
    string Password,
    string OAuth2AccessToken,
    string OAuth2ClientId,
    string OAuth2ClientSecret,
    string OAuth2TokenUrl,
    string OAuth2Scopes,
    string FromAddress,
    string FromName,
    string AdminRecipients);

/// <summary>
/// The HTTPS settings as the Settings page reads them. <c>certificatePassword</c> always reads
/// masked: <c>***</c>, or <c>(env)</c> when the environment supplies it.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigHttpsView(
    string Mode,
    string ListenAddress,
    int Port,
    string PublicDomain,
    int? PublicPort,
    string RenewalWindow,
    string CertificatePassword);

/// <summary>
/// The JWT settings as the Settings page reads them. <c>secret</c> always reads masked:
/// <c>***</c>, or <c>(env)</c> when the environment supplies it.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigJwtView(string Issuer, string Audience, string Secret);

/// <summary>When the console's CA expiry and key age notices appear, each in days (0 is off).</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigCaLifecycleView(int RootExpiryNoticeDays, int IntermediateExpiryNoticeDays, int KeyUsagePeriodDays);

/// <summary>Webhook notifications as the Settings page reads them, each signing secret masked.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigWebhookView(bool Enabled, int MaxRetries, int RetryDelaySeconds, IReadOnlyList<ConfigWebhookEndpointView> Endpoints);

/// <summary>One webhook endpoint: its URL, its events, and <c>secret</c> as <c>***</c> when one is stored and empty when none is.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigWebhookEndpointView(string Url, IReadOnlyList<string> Events, string Secret);

/// <summary>
/// The Kubernetes cert-manager integration as the Settings page reads it. <c>apiKey</c> reads
/// <c>***</c> when set, <c>(env)</c> when the environment supplies it, and empty when not set.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigCertManagerView(bool Enabled, string ApiKey, Guid? DefaultCertProfileId, Guid? DefaultSigningProfileId);

/// <summary>
/// The infrastructure integration API as the Settings page reads it. <c>apiKey</c> reads
/// <c>***</c> when set, <c>(env)</c> when the environment supplies it, and empty when not set.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record ConfigIntegrationApiView(bool Enabled, string ApiKey);
