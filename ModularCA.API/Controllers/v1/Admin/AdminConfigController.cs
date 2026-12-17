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
/// (<see cref="StepUpOps.UpdateConfig"/>): the sections govern authentication, token binding,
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
    /// Get the full current configuration (secrets redacted). Response includes
    /// both yaml-backed <c>Security</c> (middleware knobs) and DB-backed
    /// <c>SecurityPolicy</c> (session/MFA/OCSP policy) + <c>LdapPublisherPolicy</c>
    /// so clients see the complete picture in one call. Needs a system administrator, like
    /// <c>GET /api/v1/admin/security-policy</c>, whose row it carries. <c>Hsm</c> is a read-only
    /// <see cref="HsmSettingsSummary"/>: what is in force when the signer runs in process; with a
    /// remote signer, what the signer reports in its health answer (whether its HSM is on, the
    /// module path, the slot, the key labels), or only that the signer holds the settings when it
    /// did not answer or predates that report. Never the PIN or a key id. <c>LogSinks</c> is a
    /// <see cref="LogSinkState"/>: whether this node forwards to syslog, writes to the Windows Event
    /// Log and serves metrics since it started; null where the node has not registered one.
    /// </summary>
    [HttpGet]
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
            Https = new
            {
                _config.Https.Mode,
                _config.Https.ListenAddress,
                _config.Https.Port,
                _config.Https.PublicDomain,
                _config.Https.PublicPort,
                _config.Https.RenewalWindow,
                CertificatePassword = RedactSecret("Https.CertificatePassword")
            },
            JWT = new
            {
                _config.JWT.ExpirationMinutes,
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
    /// Updates the logging configuration. Min level changes take effect immediately via
    /// the Serilog LoggingLevelSwitch. File path, retention, and size changes require a restart.
    /// Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("logging")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateLogging([FromBody] LoggingUpdateRequest update)
    {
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

        // Apply log level change immediately at runtime
        if (!string.IsNullOrEmpty(update.MinLevel))
        {
            _loggingLevelSwitch.MinimumLevel = update.MinLevel.ToLowerInvariant() switch
            {
                "debug" => Serilog.Events.LogEventLevel.Debug,
                "warning" => Serilog.Events.LogEventLevel.Warning,
                "error" => Serilog.Events.LogEventLevel.Error,
                _ => Serilog.Events.LogEventLevel.Information
            };
        }

        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Logging", update);
        var restartNote = update.FilePath != null || update.RetentionDays != null
                       || update.MaxFileSizeMb != null || update.ConsoleFormat != null
                       || update.VerboseErrors != null
            ? " File/retention/size/console-format changes require restart." : "";
        return Ok(new { message = $"Logging config updated. Min level applied immediately.{restartNote}", config = _config.Logging });
    }

    /// <summary>
    /// Updates the HTTP configuration (port, CORS, Swagger, trusted proxies). Only the fields the
    /// body carries are written (<see cref="HttpUpdateRequest"/>): one left out keeps its stored
    /// value, so the console's HTTP card and its Reverse Proxy card each save their own fields.
    /// CORS and the public port apply at once; the port, Swagger and the trusted proxies at the
    /// next start. A port outside 1 to 65535 is refused with 400. CORS origins are checked here
    /// with the startup rules plus a bare-origin check (<see cref="ConfigInputRules.CorsOriginsError"/>),
    /// because an origin startup rejects would otherwise be saved and stop the next start. The
    /// trusted proxy CIDRs are written as sent, so an empty value clears them; an entry that does
    /// not parse, or none while <c>Security.BehindReverseProxy</c> is on, is refused with 400
    /// (<see cref="ConfigInputRules.ReverseProxyError"/>), since startup refuses the same.
    /// Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("http")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateHttp([FromBody] HttpUpdateRequest update)
    {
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
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Http", new { update.Port, update.PublicPort, update.CorsOrigins, update.SwaggerEnabled, update.EnableCors, update.TrustedProxyCidrs });
        return Ok(new { message = "HTTP config updated. CORS applies now; port, Swagger and trusted proxy changes require restart.", config = _config.Http });
    }

    // PUT /config/rate-limiting removed — rate-limit policy now lives in the DB-backed
    // ProtocolRateLimits table, managed via PUT /api/v1/admin/rate-limit-policy.

    /// <summary>
    /// Updates the runtime-tunable scheduler knobs. Note that <c>Enabled</c> and
    /// <c>PollIntervalSeconds</c> are no longer accepted — the scheduler is always
    /// on and polls every 30 seconds; multi-replica safety is handled by the
    /// leader-election lease.
    /// Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("scheduler")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateScheduler([FromBody] SchedulerConfig update)
    {
        if (update.LeaseTtlSeconds >= 15) _config.Scheduler.LeaseTtlSeconds = update.LeaseTtlSeconds;
        if (!string.IsNullOrWhiteSpace(update.MissedRunPolicy)) _config.Scheduler.MissedRunPolicy = update.MissedRunPolicy;
        if (update.DefaultJobTimeoutSeconds > 0) _config.Scheduler.DefaultJobTimeoutSeconds = update.DefaultJobTimeoutSeconds;
        if (update.ConsecutiveFailureAlertThreshold > 0) _config.Scheduler.ConsecutiveFailureAlertThreshold = update.ConsecutiveFailureAlertThreshold;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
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
    /// Updates the token configuration (refresh token lifetime). <c>RefreshTokenDays</c> must be
    /// between 1 and <see cref="TokenConfig.MaxRefreshTokenDays"/> (400 otherwise).
    /// Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("tokens")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateTokens([FromBody] TokenConfig update)
    {
        // ICF-09: bounds validation
        if (update.RefreshTokenDays < 1 || update.RefreshTokenDays > TokenConfig.MaxRefreshTokenDays)
            return BadRequest(new { error = $"RefreshTokenDays must be between 1 and {TokenConfig.MaxRefreshTokenDays}." });

        if (update.RefreshTokenDays > 0) _config.Tokens.RefreshTokenDays = update.RefreshTokenDays;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        // Explicit safe projection.
        await AuditConfigChange("Tokens", new { update.RefreshTokenDays });
        return Ok(new { message = "Token config updated", config = _config.Tokens });
    }

    /// <summary>
    /// Updates the middleware-wired security configuration — JWT / refresh-token binding,
    /// per-username rate limits, and reverse-proxy trust. Requires step-up MFA. Turning
    /// <c>BehindReverseProxy</c> on while <c>Http.TrustedProxyCidrs</c> names no proxy is refused
    /// with 400, as startup would refuse it.
    /// Runtime-tunable policy (lockout, MFA TTLs, OCSP posture, login banner) is
    /// managed via <c>PUT /api/v1/admin/security-policy</c> and lives in the
    /// <c>SecurityPolicy</c> table.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("security")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateSecurity([FromBody] SecurityUpdateRequest update)
    {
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

        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;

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
    /// Updates the LDAP authentication and group-sync configuration. Step-up gated. A sign-in accepts
    /// a directory bind for any local username, so whoever controls the directory can sign in as any
    /// account, super included. Changing what decides who authenticates as whom (host, port, TLS,
    /// bind DN and password, search base and filter, group search base, filter and member attribute,
    /// group mappings), or turning LDAP sign-in on, is therefore super-only (403 otherwise). Others
    /// may turn LDAP sign-in off and toggle GroupSyncEnabled and AutoProvisionUsers. Changing the
    /// Host, Port or UseSsl while a bind password is stored needs the password re-entered (400), so
    /// the stored secret is never sent to a new server. New or changed group mappings that target a
    /// system or privilege-controlled group are rejected with 400. A save by a super rewrites
    /// mapping targets still naming a space group by its pre-0.4.0 <c>org-</c> name.
    /// <para>
    /// <see cref="LdapAuthConfig.AutoProvisionUsers"/> and
    /// <see cref="LdapAuthConfig.GroupMemberAttribute"/> have no effect on anything, and the
    /// console shows neither. They are still applied here as before: the body is the whole
    /// section, so one without <c>AutoProvisionUsers</c> stores false and one without
    /// <c>GroupMemberAttribute</c> stores the model's default, <c>memberOf</c>. A client that
    /// means to leave them alone sends back what <c>GET /api/v1/admin/config</c> returned, as
    /// the console does.
    /// </para>
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("ldap-auth")]
    // Step-up parity with every other security-relevant section. Omitting it here was
    // account takeover, not merely an inconsistency: LdapAuthService re-reads this config per
    // call so the change is live without a restart, and AuthController.Login treats a
    // successful LDAP bind as proof of the local password. Pointing Host at an attacker-
    // controlled directory therefore yields any user's JWT.
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateLdapAuth([FromBody] LdapAuthConfig update, [FromServices] ILdapGroupSyncService ldapSync,
        [FromServices] IControlledUserCeremonyService controlledUsers)
    {
        var cur = _config.LdapAuth;
        var newBindPassword = update.BindPassword != null && !IsRedactionSentinel(update.BindPassword);
        var endpointChanged = (!string.IsNullOrEmpty(update.Host) && !string.Equals(update.Host, cur.Host, StringComparison.OrdinalIgnoreCase))
                              || (update.Port > 0 && update.Port != cur.Port)
                              || update.UseSsl != cur.UseSsl;
        var identityChanged = endpointChanged
                              || (update.Enabled && !cur.Enabled)
                              || Sets(update.SearchBaseDn, cur.SearchBaseDn)
                              || Sets(update.SearchFilter, cur.SearchFilter)
                              || (update.BindDn != null && update.BindDn != cur.BindDn)
                              || (newBindPassword && update.BindPassword != cur.BindPassword)
                              || Sets(update.GroupSearchBaseDn, cur.GroupSearchBaseDn)
                              || Sets(update.GroupSearchFilter, cur.GroupSearchFilter)
                              || Sets(update.GroupMemberAttribute, cur.GroupMemberAttribute)
                              || (update.GroupToRoleMappings != null && update.GroupToRoleMappings != cur.GroupToRoleMappings);
        if (identityChanged && await RequireSuperAsync(controlledUsers, LdapIdentitySuperOnly) is { } denied)
            return denied;
        if (endpointChanged && !newBindPassword && !string.IsNullOrEmpty(cur.BindPassword))
            return BadRequest(new { error = "Re-enter the bind password when changing the server." });

        if (update.GroupToRoleMappings != null
            && await ldapSync.ValidateMappingsAsync(update.GroupToRoleMappings, cur.GroupToRoleMappings) is { } mappingError)
            return BadRequest(new { error = mappingError });

        _config.LdapAuth.Enabled = update.Enabled;
        if (!string.IsNullOrEmpty(update.Host)) _config.LdapAuth.Host = update.Host;
        if (update.Port > 0) _config.LdapAuth.Port = update.Port;
        _config.LdapAuth.UseSsl = update.UseSsl;
        if (!string.IsNullOrEmpty(update.SearchBaseDn)) _config.LdapAuth.SearchBaseDn = update.SearchBaseDn;
        if (!string.IsNullOrEmpty(update.SearchFilter)) _config.LdapAuth.SearchFilter = update.SearchFilter;
        if (update.BindDn != null) _config.LdapAuth.BindDn = update.BindDn;
        if (update.BindPassword != null && !IsRedactionSentinel(update.BindPassword))
            _config.LdapAuth.BindPassword = update.BindPassword;
        _config.LdapAuth.GroupSyncEnabled = update.GroupSyncEnabled;
        _config.LdapAuth.AutoProvisionUsers = update.AutoProvisionUsers;
        if (!string.IsNullOrEmpty(update.GroupSearchBaseDn)) _config.LdapAuth.GroupSearchBaseDn = update.GroupSearchBaseDn;
        if (!string.IsNullOrEmpty(update.GroupSearchFilter)) _config.LdapAuth.GroupSearchFilter = update.GroupSearchFilter;
        if (!string.IsNullOrEmpty(update.GroupMemberAttribute)) _config.LdapAuth.GroupMemberAttribute = update.GroupMemberAttribute;
        if (update.GroupToRoleMappings != null) _config.LdapAuth.GroupToRoleMappings = update.GroupToRoleMappings;
        if (await RequireSuperAsync(controlledUsers, LdapIdentitySuperOnly) is null)
            _config.LdapAuth.GroupToRoleMappings = await ldapSync.RewriteRenamedSpaceGroupsAsync(_config.LdapAuth.GroupToRoleMappings);
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("LdapAuth", new { update.Enabled, update.Host, update.Port });
        return Ok(new { message = "LDAP auth config updated", enabled = _config.LdapAuth.Enabled });
    }

    /// <summary>
    /// Updates the outbound email configuration. Changing the SMTP host or port, or turning TLS off,
    /// while a password is stored, or the OAuth2 token URL while a client secret is stored, needs that
    /// secret re-entered (400), so a stored secret is never delivered to a server the caller just
    /// chose or sent in the clear. Admin Recipients must each parse as a mail address (400). A field
    /// left out of the body keeps its current value. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("email")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateEmail([FromBody] EmailConfigUpdateRequest update)
    {
        var smtpChanged = (!string.IsNullOrEmpty(update.SmtpHost) && !string.Equals(update.SmtpHost, _config.Email.SmtpHost, StringComparison.OrdinalIgnoreCase))
                          || (update.SmtpPort > 0 && update.SmtpPort != _config.Email.SmtpPort);
        var passwordMissing = !string.IsNullOrEmpty(_config.Email.Password)
                              && (update.Password == null || IsRedactionSentinel(update.Password));
        if (smtpChanged && passwordMissing)
            return BadRequest(new { error = "Re-enter the password when changing the server." });
        if (_config.Email.UseTls && update.UseTls == false && passwordMissing)
            return BadRequest(new { error = "Re-enter the password when changing the server's security." });
        var tokenUrlChanged = update.OAuth2TokenUrl != null && update.OAuth2TokenUrl != _config.Email.OAuth2TokenUrl;
        if (tokenUrlChanged && !string.IsNullOrEmpty(_config.Email.OAuth2ClientSecret)
            && (update.OAuth2ClientSecret == null || IsRedactionSentinel(update.OAuth2ClientSecret)))
            return BadRequest(new { error = "Re-enter the OAuth2 client secret when changing the token URL." });
        if (ConfigInputRules.EmailListError(update.AdminRecipients, "AdminRecipients") is { } recipientsError)
            return BadRequest(new { error = recipientsError });

        if (update.Enabled is { } enabled) _config.Email.Enabled = enabled;
        if (!string.IsNullOrEmpty(update.SmtpHost)) _config.Email.SmtpHost = update.SmtpHost;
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
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Email", new { _config.Email.Enabled, update.SmtpHost, update.SmtpPort, update.AuthMethod });
        return Ok(new { message = "Email config updated", enabled = _config.Email.Enabled });
    }

    /// <summary>
    /// Updates the metrics scrape path; an empty path keeps the stored one. Whether the endpoint
    /// serves is the <c>Metrics.Enabled</c> feature flag (<c>PUT /api/v1/admin/features/Metrics.Enabled</c>),
    /// which this endpoint does not write. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("metrics")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateMetrics([FromBody] MetricsConfig update)
    {
        if (!string.IsNullOrEmpty(update.Path)) _config.Metrics.Path = update.Path;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        // Explicit safe projection.
        await AuditConfigChange("Metrics", new { update.Path });
        return Ok(new { message = "Metrics config updated", config = _config.Metrics });
    }

    /// <summary>
    /// Updates where syslog forwarding sends the log (<see cref="SyslogUpdateRequest"/>): host,
    /// port, transport, app name and facility. Only the fields the body carries are written; an
    /// empty host clears it, and then nothing is sent. A host with a space, a slash or a scheme,
    /// a port outside 1 to 65535, a transport other than UDP or TCP, an app name that is not 1 to
    /// 48 printable ASCII characters without spaces, or an unknown facility is refused with 400.
    /// Whether anything is sent is also the <c>Syslog.Enabled</c> feature flag; both are read when
    /// the node starts. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("syslog")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateSyslog([FromBody] SyslogUpdateRequest update)
    {
        if (SyslogUpdateError(update) is { } error)
            return BadRequest(new { error });

        var syslog = _config.Logging.Syslog;
        if (update.Host != null) syslog.Host = update.Host.Trim();
        if (update.Port is { } port) syslog.Port = port;
        if (update.Protocol != null) syslog.Protocol = update.Protocol.Trim().ToUpperInvariant();
        if (update.AppName != null) syslog.AppName = update.AppName.Trim();
        if (update.Facility != null)
            syslog.Facility = SyslogUpdateRequest.SyslogFacilities.First(f => string.Equals(f, update.Facility.Trim(), StringComparison.OrdinalIgnoreCase));
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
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
    /// Updates the HTTPS configuration including the public domain used for management-UI redirects
    /// and ACME URL binding. Only the fields the body carries are written (<see cref="HttpsUpdateRequest"/>):
    /// one left out keeps its stored value, and an empty public domain clears it. A port outside
    /// 1 to 65535 is refused with 400. Requires step-up MFA verification via the X-MFA-Token header.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("https")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateHttps([FromBody] HttpsUpdateRequest update)
    {
        // ICF-09: bounds validation — port numbers
        if (update.Port is < 1 or > 65535)
            return BadRequest(new { error = "Port must be between 1 and 65535." });
        if (update.PublicPort is < 1 or > 65535)
            return BadRequest(new { error = "PublicPort must be between 1 and 65535." });

        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null)
            return Unauthorized();

        if (update.PublicDomain != null) _config.Https.PublicDomain = update.PublicDomain.Trim();
        if (update.PublicPort is { } publicPort) _config.Https.PublicPort = publicPort;
        if (!string.IsNullOrEmpty(update.Mode)) _config.Https.Mode = update.Mode;
        if (update.Port is { } port) _config.Https.Port = port;
        if (!string.IsNullOrEmpty(update.RenewalWindow)) _config.Https.RenewalWindow = update.RenewalWindow;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Https", new { update.PublicDomain, update.PublicPort, update.Port });
        return Ok(new { message = "HTTPS config updated", config = _config.Https });
    }

    /// <summary>
    /// Updates the IP whitelist configuration for protocol endpoint access control: the master
    /// switch and the exempt paths (<see cref="IpWhitelistUpdateRequest"/>). A field left out of
    /// the body keeps its stored value, so a partial body cannot turn the allow-list off; an
    /// explicit <c>false</c> does. Requires step-up MFA verification via the X-MFA-Token header.
    /// A change that would refuse the caller's own address on the admin console or sign-in
    /// (turning the switch on, or removing an exempt path) answers 409 with
    /// <see cref="WhitelistLockout.ProblemCode"/> unless <c>acknowledgeLockout</c> is set; the
    /// console asks <c>POST /api/v1/admin/whitelists/lockout-check</c> first, so the step-up token
    /// is not spent on that refusal. Skipped when no <see cref="IWhitelistService"/> is registered.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("ip-whitelist")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateIpWhitelist([FromBody] IpWhitelistUpdateRequest update)
    {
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
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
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
    public async Task<IActionResult> Restart()
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null)
            return Unauthorized();

        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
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
    /// Requires step-up MFA verification.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("backup")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateBackup([FromBody] BackupConfig update)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (!string.IsNullOrEmpty(update.Schedule)) _config.Backup.Schedule = update.Schedule;
        if (!string.IsNullOrEmpty(update.OutputPath)) _config.Backup.OutputPath = update.OutputPath;
        if (update.RetentionCount > 0) _config.Backup.RetentionCount = update.RetentionCount;
        if (update.MaxBackupAgeDays > 0) _config.Backup.MaxBackupAgeDays = update.MaxBackupAgeDays;
        _config.Backup.VerifyOnSchedule = update.VerifyOnSchedule;
        if (update.VerifyCount > 0) _config.Backup.VerifyCount = update.VerifyCount;
        if (update.MinimumRetentionDays > 0) _config.Backup.MinimumRetentionDays = update.MinimumRetentionDays;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Backup", new { update.Schedule, update.OutputPath, update.RetentionCount, update.MaxBackupAgeDays });
        return Ok(new { message = "Backup config updated", config = _config.Backup });
    }

    /// <summary>
    /// Updates the certificate policy configuration (validity limits, key size requirements, SAN enforcement).
    /// An algorithm sunset rule that is not <c>ALG:YYYY-MM-DD</c>
    /// (<see cref="ConfigInputRules.AlgorithmSunsetRuleError"/>) is refused with 400, rather than
    /// saved and then skipped at issuance with a log line, and so is a forbidden algorithm whose
    /// colon does not follow a scope (<see cref="ConfigInputRules.ForbiddenAlgorithmsError"/>).
    /// <c>DefaultKeyFamily</c> in the body is not read: it has its own endpoint
    /// (<see cref="UpdateDefaultKeyFamily"/>). Requires step-up MFA verification.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("certificate-policy")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateCertPolicy([FromBody] CertPolicyConfig update)
    {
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
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CertPolicy", new { update.Enabled, update.MinRsaKeySize, update.RequireSans });
        return Ok(new { message = "Certificate policy updated", config = _config.CertPolicy });
    }

    /// <summary>
    /// Sets <c>CertPolicy.DefaultKeyFamily</c>: which key a form pre-selects and a request gets
    /// when it names none, <c>Classical</c> or <c>PostQuantum</c> (ML-DSA-65). It changes a
    /// default and nothing else, and applies at once. A value that is neither is refused with
    /// 400. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("default-key-family")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateDefaultKeyFamily([FromBody] DefaultKeyFamilyUpdateRequest request)
    {
        if (request.DefaultKeyFamily == null || !Enum.GetNames<DefaultKeyFamily>().Contains(request.DefaultKeyFamily, StringComparer.Ordinal))
            return BadRequest(new { error = $"DefaultKeyFamily must be {nameof(DefaultKeyFamily.Classical)} or {nameof(DefaultKeyFamily.PostQuantum)}." });
        var family = Enum.Parse<DefaultKeyFamily>(request.DefaultKeyFamily);

        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var previous = _config.CertPolicy.DefaultKeyFamily;
        _config.CertPolicy.DefaultKeyFamily = family;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CertPolicy", new { DefaultKeyFamily = family.ToString(), Previous = previous.ToString() });
        return Ok(new { message = "Default key family updated", defaultKeyFamily = family.ToString() });
    }

    /// <summary>
    /// The post-quantum presets of the algorithm policy, for the console's policy editor
    /// (<see cref="AlgorithmPolicyPresets"/>): the classical algorithm names a rule can be
    /// compared with, taken from the lists the profiles are seeded with, and for each preset the
    /// entries it adds to the forbidden-algorithm list and the sunset rules it adds, each
    /// without its date. Reading it changes nothing: the editor fills its fields and the
    /// operator saves them with <c>PUT certificate-policy</c>.
    /// </summary>
    [HttpGet("certificate-policy/presets")]
    public IActionResult GetCertPolicyPresets() => Ok(new
    {
        classicalAlgorithms = AlgorithmPolicyPresets.ClassicalAlgorithms,
        presets = AlgorithmPolicyPresets.All.Select(p => new { id = p.Id, forbiddenAlgorithms = p.ForbiddenAlgorithms, sunsetAlgorithms = p.SunsetAlgorithms }),
    });

    /// <summary>
    /// Updates the mTLS configuration (enable/disable, auth subdomain, required paths, trusted CAs).
    /// Requires step-up MFA verification.
    /// <para>
    /// Explicitly-listed <c>TrustedCaCertPaths</c> are verified to resolve and parse before the
    /// config is persisted. The startup path treats an empty effective anchor set as fatal, so a
    /// typo'd or unreadable anchor path written here would not surface until the next restart —
    /// as a server that refuses to boot. Rejecting at write time turns that into an error message
    /// in the admin UI while the operator still has the field in front of them.
    /// </para>
    /// <para>
    /// An empty list is NOT an error: startup falls back to the enrolled mTLS signing CAs recorded
    /// in <c>CaGroups.MtlsSigningCaId</c>, which is the normal configuration for an instance that
    /// issues its own client certificates. Only paths the operator actually named are checked.
    /// </para>
    /// <para>
    /// <c>Enabled</c>, <c>RequiredPaths</c> and <c>TrustedCaCertPaths</c> left out of the body (or
    /// null) keep their current value; an empty list clears a list. <c>MtlsMiddleware</c> reads <c>RequiredPaths</c>
    /// on every request, so clearing it means no path demands a client certificate from the next
    /// request on: mTLS login on the auth subdomain is unaffected, but no API path is gated on a
    /// client certificate any more. The audit record carries both lists before and after, and a
    /// cleared list raises a security alert.
    /// </para>
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("mtls")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateMtls([FromBody] MtlsUpdateRequest update)
    {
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
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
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
    /// Updates when the notices about a CA's certificate and key over time are shown
    /// (<see cref="ModularCA.Shared.Utils.CaCryptoperiod"/>): the notice window of a root CA
    /// certificate and of an intermediate one, and the usage period of a CA key, each in days
    /// from 0 (off) to 36500. A value outside that is refused with 400 and nothing is saved. The
    /// settings change when a notice appears and nothing else. They apply at once.
    /// Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("ca-lifecycle")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateCaLifecycle([FromBody] CaLifecycleUpdateRequest request)
    {
        var settings = new ModularCA.Shared.Utils.CaCryptoperiodSettings(request.RootExpiryNoticeDays, request.IntermediateExpiryNoticeDays, request.KeyUsagePeriodDays);
        if (ModularCA.Shared.Utils.CaCryptoperiod.Problem(settings) is { } problem)
            return BadRequest(new { error = problem });

        _config.CaLifecycle.RootExpiryNoticeDays = request.RootExpiryNoticeDays;
        _config.CaLifecycle.IntermediateExpiryNoticeDays = request.IntermediateExpiryNoticeDays;
        _config.CaLifecycle.KeyUsagePeriodDays = request.KeyUsagePeriodDays;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CaLifecycle", new { request.RootExpiryNoticeDays, request.IntermediateExpiryNoticeDays, request.KeyUsagePeriodDays });
        return Ok(new { message = "CA lifecycle notices updated", config = new { _config.CaLifecycle.RootExpiryNoticeDays, _config.CaLifecycle.IntermediateExpiryNoticeDays, _config.CaLifecycle.KeyUsagePeriodDays } });
    }

    /// <summary>
    /// Updates the automatic certificate renewal configuration. A field left out of the body keeps
    /// its current value. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("auto-renewal")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateAutoRenewal([FromBody] AutoRenewalUpdateRequest request)
    {
        if (request.Enabled is { } enabled) _config.AutoRenewal.Enabled = enabled;
        if (request.RenewDaysBeforeExpiry > 0) _config.AutoRenewal.RenewDaysBeforeExpiry = request.RenewDaysBeforeExpiry;
        if (request.AutoApprove is { } autoApprove) _config.AutoRenewal.AutoApprove = autoApprove;
        if (!string.IsNullOrEmpty(request.Schedule)) _config.AutoRenewal.Schedule = request.Schedule;
        if (request.RequireKeyRotation is { } requireKeyRotation) _config.AutoRenewal.RequireKeyRotation = requireKeyRotation;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("AutoRenewal", new { _config.AutoRenewal.Enabled, request.RenewDaysBeforeExpiry, _config.AutoRenewal.AutoApprove, request.Schedule, _config.AutoRenewal.RequireKeyRotation });
        return Ok(new { message = "Auto-renewal config updated", config = _config.AutoRenewal });
    }

    /// <summary>
    /// Updates the certificate compliance scan configuration, including whether the health score
    /// judges TLS server certificates by the public TLS validity limit
    /// (<see cref="ComplianceScanUpdateRequest.ScorePublicTlsValidity"/>). A field left out of the
    /// body keeps its current value. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("compliance-scan")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateComplianceScan([FromBody] ComplianceScanUpdateRequest request)
    {
        if (request.Enabled is { } enabled) _config.ComplianceScan.Enabled = enabled;
        if (request.MinRsaKeySize >= 2048) _config.ComplianceScan.MinRsaKeySize = request.MinRsaKeySize;
        if (request.WarnOverValidityDays > 0) _config.ComplianceScan.WarnOverValidityDays = request.WarnOverValidityDays;
        if (!string.IsNullOrEmpty(request.Schedule)) _config.ComplianceScan.Schedule = request.Schedule;
        if (request.DeprecatedAlgorithms != null) _config.ComplianceScan.DeprecatedAlgorithms = request.DeprecatedAlgorithms;
        if (request.ScorePublicTlsValidity is bool scorePublicTls) _config.ComplianceScan.ScorePublicTlsValidity = scorePublicTls;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("ComplianceScan", new { _config.ComplianceScan.Enabled, request.MinRsaKeySize, request.WarnOverValidityDays, request.Schedule, _config.ComplianceScan.ScorePublicTlsValidity });
        return Ok(new { message = "Compliance scan config updated", config = _config.ComplianceScan });
    }

    /// <summary>
    /// Updates the certificate expiry notification configuration. The marks arrive as
    /// <c>WarningDays</c> and are stored as <c>WarningDaysBeforeExpiry</c>, the name GET returns;
    /// each must be from 1 to <see cref="ConfigInputRules.MaxWarningDays"/> (400 otherwise). A field
    /// left out of the body keeps its current value. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("cert-expiry-notifications")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateCertExpiryNotifications([FromBody] CertExpiryNotificationUpdateRequest request)
    {
        if (ConfigInputRules.WarningDaysError(request.WarningDays) is { } daysError)
            return BadRequest(new { error = daysError });
        if (request.Enabled is { } enabled) _config.CertExpiryNotification.Enabled = enabled;
        if (request.WarningDays != null) _config.CertExpiryNotification.WarningDaysBeforeExpiry = request.WarningDays;
        if (!string.IsNullOrEmpty(request.Schedule)) _config.CertExpiryNotification.Schedule = request.Schedule;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CertExpiryNotification", new { _config.CertExpiryNotification.Enabled, request.WarningDays, request.Schedule });
        return Ok(new { message = "Cert expiry notification config updated", config = _config.CertExpiryNotification });
    }

    /// <summary>
    /// Updates the ACME protocol policy configuration: the external account binding and CAA
    /// requirements and the terms of service. A field left out of the body keeps its stored value,
    /// so a partial body cannot drop the EAB or CAA requirement; an explicit <c>false</c> does.
    /// Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("acme-policies")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateAcmePolicies([FromBody] AcmePoliciesUpdateRequest request)
    {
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
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Acme", new { _config.Acme.ExternalAccountRequired, _config.Acme.EnforceCaa, _config.Acme.TermsOfServiceUrl });
        return Ok(new { message = "ACME policies updated", config = _config.Acme });
    }

    /// <summary>
    /// Updates the time-stamp authority's policy OID, which applies to the next timestamp request.
    /// An empty value restores <see cref="TsaConfig.DefaultPolicyOid"/>. A value that is not a
    /// dotted object identifier (<see cref="ConfigInputRules.ObjectIdentifierError"/>) is refused
    /// with 400. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("tsa")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateTsa([FromBody] TsaUpdateRequest request)
    {
        var policyOid = string.IsNullOrWhiteSpace(request.PolicyOid) ? TsaConfig.DefaultPolicyOid : request.PolicyOid.Trim();
        if (ConfigInputRules.ObjectIdentifierError(policyOid, "PolicyOid") is { } oidError)
            return BadRequest(new { error = oidError });

        var previous = _config.Tsa.PolicyOid;
        _config.Tsa.PolicyOid = policyOid;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Tsa", new { PolicyOid = new { Before = previous, After = policyOid } });
        return Ok(new { message = "TSA policy updated", config = _config.Tsa });
    }

    /// <summary>
    /// Updates the security alert configuration. A field left out of the body keeps its current
    /// value. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("alert")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateAlert([FromBody] AlertUpdateRequest request)
    {
        if (request.Enabled is { } enabled) _config.Alert.Enabled = enabled;
        if (!string.IsNullOrEmpty(request.MinimumSeverity)) _config.Alert.MinimumSeverity = request.MinimumSeverity;
        if (request.CooldownMinutes > 0) _config.Alert.CooldownMinutes = request.CooldownMinutes;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("Alert", new { _config.Alert.Enabled, request.MinimumSeverity, request.CooldownMinutes });
        return Ok(new { message = "Alert config updated", config = _config.Alert });
    }

    /// <summary>
    /// Updates the webhook notification configuration: the switch, the retries and, when
    /// <see cref="WebhookUpdateRequest.Endpoints"/> is sent, the whole endpoint list, which is
    /// kept in the settings store wrapped by the signer with the signing secrets in it
    /// (<see cref="WebhookEndpointEdits.Apply"/> says how a list is checked and how a secret the
    /// browser never saw is kept). A list that is refused answers 400 and changes nothing. A field
    /// left out of the body keeps its current value. The audit record names each endpoint by its
    /// host, never its path, query or secret. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("webhook")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateWebhook([FromBody] WebhookUpdateRequest request)
    {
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
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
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
    /// keeps its current value. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("network-audit")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateNetworkAudit([FromBody] NetworkAuditUpdateRequest request)
    {
        if (request.Enabled is { } enabled) _config.NetworkAudit.Enabled = enabled;
        if (request.LogAllRequests is { } logAll) _config.NetworkAudit.LogAllRequests = logAll;
        if (request.ExcludePaths != null) _config.NetworkAudit.ExcludePaths = request.ExcludePaths;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("NetworkAudit", new { _config.NetworkAudit.Enabled, _config.NetworkAudit.LogAllRequests, request.ExcludePaths });
        return Ok(new { message = "Network audit config updated", config = _config.NetworkAudit });
    }

    /// <summary>
    /// Updates the GitOps-style policy synchronization configuration. A field left out of the body
    /// keeps its current value. Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("policy-sync")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdatePolicySync([FromBody] PolicySyncUpdateRequest request)
    {
        if (request.Enabled is { } enabled) _config.PolicySync.Enabled = enabled;
        if (!string.IsNullOrEmpty(request.PolicyDirectory)) _config.PolicySync.PolicyDirectory = request.PolicyDirectory;
        if (request.SyncOnStartup is { } syncOnStartup) _config.PolicySync.SyncOnStartup = syncOnStartup;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("PolicySync", new { _config.PolicySync.Enabled, request.PolicyDirectory, _config.PolicySync.SyncOnStartup });
        return Ok(new { message = "Policy sync config updated", config = _config.PolicySync });
    }

    /// <summary>
    /// Updates the Kubernetes cert-manager integration configuration. A field left out of the body
    /// keeps its current value. Requires a restart to take full effect.
    /// Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("cert-manager")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateCertManager([FromBody] CertManagerUpdateRequest request)
    {
        if (request.Enabled is { } enabled) _config.CertManager.Enabled = enabled;
        if (request.ApiKey != null && !IsRedactionSentinel(request.ApiKey))
            _config.CertManager.ApiKey = request.ApiKey;
        if (request.DefaultCertProfileId.HasValue) _config.CertManager.DefaultCertProfileId = request.DefaultCertProfileId;
        if (request.DefaultSigningProfileId.HasValue) _config.CertManager.DefaultSigningProfileId = request.DefaultSigningProfileId;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
        await AuditConfigChange("CertManager", new { _config.CertManager.Enabled, request.DefaultCertProfileId, request.DefaultSigningProfileId });
        return Ok(new { message = "Cert-manager config updated (restart required)", config = new { _config.CertManager.Enabled, ApiKey = !string.IsNullOrEmpty(_config.CertManager.ApiKey) ? RedactSecret("CertManager.ApiKey") : "", _config.CertManager.DefaultCertProfileId, _config.CertManager.DefaultSigningProfileId } });
    }

    /// <summary>
    /// Updates the infrastructure integration API configuration. A field left out of the body keeps
    /// its current value. Requires a restart to take full effect.
    /// Requires step-up MFA (<see cref="StepUpOps.UpdateConfig"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("integration-api")]
    [RequireStepUp(StepUpOps.UpdateConfig)]
    public async Task<IActionResult> UpdateIntegrationApi([FromBody] IntegrationApiUpdateRequest request)
    {
        if (request.Enabled is { } enabled) _config.IntegrationApi.Enabled = enabled;
        if (request.ApiKey != null && !IsRedactionSentinel(request.ApiKey))
            _config.IntegrationApi.ApiKey = request.ApiKey;
        if (await TryPersistOrErrorAsync() is { } __persistErr) return __persistErr;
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
    /// Saves the in-memory configuration through <see cref="ConfigSave"/>: instance-wide settings
    /// to the settings store once they have been moved there, and <c>config.yaml</c> for what
    /// belongs to the host. Env-sourced secrets are never written to disk. Throws on failure so callers can surface
    /// the failure as 500 to the operator instead of silently returning 200 — a swallowed
    /// warning produced misleading "saved" UX in earlier revisions where the on-disk YAML
    /// silently diverged from in-memory state. The in-memory mutation is left in place
    /// either way; the operator can retry once the underlying file-permission / disk issue
    /// is resolved.
    /// </summary>
    private Task PersistConfigAsync() => ConfigSave.SaveAsync(HttpContext, _config, _envOverlay, _currentUser);

    /// <summary>
    /// Calls <see cref="PersistConfigAsync"/>; on failure returns an <see cref="IActionResult"/>
    /// the caller can return directly: 400 for a value the settings store refuses, 409 when other
    /// changes kept getting in first, 500 otherwise, with a generic message and the correlation
    /// id under which the exception is logged (its message can name paths and hosts). Use as <c>if (await TryPersistOrErrorAsync() is { } err) return err;</c>
    /// — keeps the 26-ish PUT handlers terse while still surfacing persist failures as 500
    /// to the operator instead of silently returning 200 with a divergent on-disk YAML.
    /// </summary>
    private async Task<IActionResult?> TryPersistOrErrorAsync()
    {
        try
        {
            await PersistConfigAsync();
            return null;
        }
        catch (ModularCA.Shared.Settings.SettingsRefusedException ex)
        {
            return StatusCode(ex.Reason == ModularCA.Shared.Settings.SettingsRefusal.Busy ? 409 : 400, new { error = ex.Message });
        }
        catch (Exception ex)
        {
            var correlationId = ModularCA.API.Middleware.CorrelationIdMiddleware.Of(HttpContext);
            Serilog.Log.Error(ex, "Saving the configuration failed (correlationId={CorrelationId})", correlationId);
            return StatusCode(500, new
            {
                error = $"Failed to save the configuration. The server log has the cause under correlation id {correlationId}.",
                correlationId,
            });
        }
    }

    /// <summary>Returns "(env)" for env-sourced secrets, "***" otherwise.</summary>
    private string RedactSecret(string path) =>
        _envOverlay.EnvSourcedPaths.Contains(path) ? "(env)" : "***";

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
/// empty <see cref="RequiredPaths"/> or <see cref="TrustedCaCertPaths"/> clears that list.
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
    /// Validity threshold in days above which the scanner emits an "OverLongValidity"
    /// finding. Warning threshold only — does not block issuance.
    /// </summary>
    public int WarnOverValidityDays { get; set; }
    /// <summary>Cron expression for the scan, in UTC; null or empty keeps the current schedule.</summary>
    public string? Schedule { get; set; }
    /// <summary>Signature algorithm names (e.g. <c>SHA1WithRSA</c>) whose certificates are flagged; null keeps the current list.</summary>
    public List<string>? DeprecatedAlgorithms { get; set; }
    /// <summary>
    /// Whether the health score marks a TLS server certificate down for a validity period over
    /// the 398-day public TLS limit. Null or left out keeps the current setting, so a client
    /// written before the setting existed does not change it.
    /// </summary>
    public bool? ScorePublicTlsValidity { get; set; }
}

/// <summary>Request body for PUT /config/cert-expiry-notifications. Every field left out keeps its current value.</summary>
public class CertExpiryNotificationUpdateRequest
{
    /// <summary>Whether expiry warning emails are sent. Null or left out keeps the current value.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Days before expiry at which a warning is sent, each from 1 to <see cref="ConfigInputRules.MaxWarningDays"/>; null keeps the current list.</summary>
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
    /// <summary>Pre-obtained OAuth2 access token for the <c>OAuth2Token</c> method.</summary>
    public string? OAuth2AccessToken { get; set; }
    /// <summary>OAuth2 client id for the <c>OAuth2ClientCredentials</c> method; null keeps the current one.</summary>
    public string? OAuth2ClientId { get; set; }
    /// <summary>OAuth2 client secret for the <c>OAuth2ClientCredentials</c> method. Must be re-entered when the token URL changes.</summary>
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
