using System.Collections.Concurrent;
using System.Text.Json.Serialization;
using YamlDotNet.Core;
using YamlDotNet.Serialization;
using ModularCA.Shared.Settings;

namespace ModularCA.Shared.Models.Config
{

    public class SystemConfig
    {
        public DbConfig DB { get; set; } = new();
        public JwtConfig JWT { get; set; } = new();
        public SecurityConfig Security { get; set; } = new();
        public LdapAuthConfig LdapAuth { get; set; } = new();
        public LoggingConfig Logging { get; set; } = new();
        public HttpConfig Http { get; set; } = new();
        public SchedulerConfig Scheduler { get; set; } = new();
        public TokenConfig Tokens { get; set; } = new();
        public MetricsConfig Metrics { get; set; } = new();
        public EmailConfig Email { get; set; } = new();
        public HttpsConfig Https { get; set; } = new();
        public HsmConfig Hsm { get; set; } = new();

        /// <summary>
        /// Where the node finds its signer and how the signer role listens; in process by default.
        /// </summary>
        public SignerConfig Signer { get; set; } = new();

        /// <summary>
        /// The ingress role: the routes by hostname to the nodes that serve them, the upstream
        /// health probe and the upstream TLS trust. Empty routes mean this process serves every
        /// name itself, which is the default.
        /// </summary>
        public IngressConfig Ingress { get; set; } = new();

        /// <summary>
        /// The roles this process runs when the command line names none: a comma-separated list
        /// of <c>signer</c>, <c>enrollment</c>, <c>validation</c>, <c>control</c>, <c>ingress</c>,
        /// <c>node</c> or <c>all</c>. Empty means every role. <c>--role</c> on the command line
        /// wins outright.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string Roles { get; set; } = string.Empty;
        public IpWhitelistConfig IpWhitelist { get; set; } = new();
        public NetworkAuditConfig NetworkAudit { get; set; } = new();
        public WebhookConfig Webhook { get; set; } = new();
        public MtlsConfig Mtls { get; set; } = new();
        public AcmeConfig Acme { get; set; } = new();
        public EstConfig Est { get; set; } = new();

        /// <summary>The time-stamp authority (RFC 3161): the policy its tokens name.</summary>
        public TsaConfig Tsa { get; set; } = new();
        public ProtocolCleanupConfig ProtocolCleanup { get; set; } = new();
        public SshLoginNameSweepConfig SshLoginNameSweep { get; set; } = new();
        public BackupConfig Backup { get; set; } = new();
        public WebAuthnConfig WebAuthn { get; set; } = new();
        public AlertConfig Alert { get; set; } = new();
        public CertExpiryNotificationConfig CertExpiryNotification { get; set; } = new();
        public ComplianceScanConfig ComplianceScan { get; set; } = new();
        public CertPolicyConfig CertPolicy { get; set; } = new();
        /// <summary>When the notices about a CA's certificate and key over time are shown.</summary>
        public CaLifecycleConfig CaLifecycle { get; set; } = new();
        public AutoRenewalConfig AutoRenewal { get; set; } = new();

        public IntegrationApiConfig IntegrationApi { get; set; } = new();
        public PolicySyncConfig PolicySync { get; set; } = new();
        public CertManagerConfig CertManager { get; set; } = new();

        /// <summary>
        /// Where this deployment's source can be obtained, for the AGPL section 13 offer.
        /// </summary>
        public SourceCodeConfig SourceCode { get; set; } = new();

        /// <summary>
        /// ICF-07 / ICF-08: optional Redis backend for distributed cache and Data Protection
        /// keyring. When enabled, MFA step-up tokens, WebAuthn challenges, and Data Protection
        /// keys are stored in Redis instead of node-local memory/filesystem, enabling multi-node
        /// deployments without sticky sessions.
        /// </summary>
        public RedisConfig Redis { get; set; } = new();

        /// <summary>
        /// Audit logging policy (retention, rotation,
        /// fail-mode). Bucketed into its own section because audit is a cross-cutting
        /// compliance surface and the retention story needs to live apart from the
        /// other control knobs.
        /// </summary>
        public AuditConfig Audit { get; set; } = new();

        /// <summary>
        /// How long the startup schema check waits and how long the control role's migrations may
        /// run. Read before the host starts.
        /// </summary>
        public SchemaConfig Schema { get; set; } = new();

        /// <summary>
        /// The loopback-only health listener, for this host's own health command
        /// (<c>--check-ready</c>); off by default.
        /// </summary>
        public HealthConfig Health { get; set; } = new();

        /// <summary>What the instance holds about its ModularCA Hub. See <see cref="HubConfig"/>.</summary>
        public HubConfig Hub { get; set; } = new();
    }

    /// <summary>
    /// The loopback-only health listener: a plain-HTTP port on <c>127.0.0.1</c> that serves
    /// <c>/health</c>, <c>/health/live</c> and <c>/health/ready</c> and nothing else, and never
    /// takes the PROXY protocol, so the node's own health command can reach it when both main
    /// listeners take the protocol from a proxy elsewhere.
    /// </summary>
    public class HealthConfig
    {
        /// <summary>
        /// The port of the loopback-only health listener; 0, the default, opens none. When set it
        /// must be a port (1 to 65535) other than <c>Https.Port</c>, <c>Http.Port</c> and the
        /// signer's (<c>Signer.Listen</c>, and <c>Signer.Endpoint</c> when that is loopback), or
        /// the start is refused. The environment variable <c>MODULARCA__HEALTH__LOOPBACKPORT</c>
        /// overrides it without being written to <c>config.yaml</c>, which is how the pod sets it.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public int LoopbackPort { get; set; } = 0;
    }

    /// <summary>
    /// What the instance holds about the ModularCA Hub that made it. The hub's socket itself is
    /// not here: it is per host, named by the environment variable <c>MODULARCA__HUB__SOCKET</c>.
    /// </summary>
    public class HubConfig
    {
        /// <summary>
        /// The SHA-256 of the hub's affiliation token, as 64 hex digits; empty when the instance
        /// has been given none. The hub makes the token and keeps it; the instance holds only
        /// this hash, with its data, so it follows the instance to every hub in its placement and
        /// into its backups. Every request on the hub's local connection must carry the token
        /// this is the hash of. While it is empty that check is off and reaching the socket is
        /// the only proof. It comes from <c>Hub.AffiliationTokenSha256</c> in bootstrap.yaml, the
        /// host command <c>--set-hub-token-hash</c>, or the hub replacing it over the connection.
        /// It is a hash of a random token, not a secret: reading it lets nobody act as the hub.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string AffiliationTokenSha256 { get; set; } = "";
    }

    /// <summary>
    /// Time budgets for the startup schema check and the control role's migrations.
    /// </summary>
    public class SchemaConfig
    {
        /// <summary>
        /// How long a process waits, in seconds, for a database that cannot be reached, for a
        /// migration another process is applying, or (a non-control role) for the control role to
        /// apply this build's migrations, before it exits with status 75 so its supervisor retries.
        /// </summary>
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public int WaitSeconds { get; set; } = 900;

        /// <summary>
        /// The longest one migration statement may run, in seconds. 0 means no limit. A statement
        /// that exceeds it stops the start with status 3.
        /// </summary>
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public int MigrationCommandTimeoutSeconds { get; set; } = 3600;

        /// <summary>
        /// How long a migration statement waits for a table lock, in seconds, before it gives up.
        /// The migration is then retried in process until <see cref="WaitSeconds"/> runs out, and
        /// only then does the process exit with status 75. 0 means wait indefinitely, which
        /// blocks every reader of that table while it waits.
        /// </summary>
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public int MigrationLockTimeoutSeconds { get; set; } = 30;

        /// <summary>
        /// How long a starting process waits, in seconds, for a restore that holds the
        /// application database to finish, before it exits with status 75 so its supervisor
        /// starts it again. A restore that ends within the wait lets the start go on; 0 means do
        /// not wait at all. The process never starts beside a running restore, whatever the value.
        /// </summary>
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public int RestoreWaitSeconds { get; set; } = 60;
    }

    /// <summary>
    /// Centralized audit logging policy. Holds the retention/rotation schedule,
    /// archive policy, and the new fail-mode knob that controls what happens when the
    /// audit database is unreachable.
    /// </summary>
    public class AuditConfig
    {
        /// <summary>
        /// Retention policy. Controls the scheduled
        /// <c>AuditRetentionJob</c> which batches deletes past-due rows from the
        /// AuditLogs/AuditEst/AuditScep/AuditCmp/AuditAcme/AuditMsae/AuditNetwork tables.
        /// </summary>
        public AuditRetentionConfig Retention { get; set; } = new();

        /// <summary>
        /// Fail-mode for audit write failures. Controls what happens
        /// when <see cref="ModularCA.Core.Services.AuditService.LogAsync"/> cannot
        /// persist a row. Default is <see cref="AuditFailMode.LogAndAlert"/> — logs,
        /// raises a <c>Critical</c> <c>ISecurityAlertService</c> alert on the first
        /// failure per rolling window, and lets the business op continue. High-assurance
        /// deployments can flip to <see cref="AuditFailMode.FailClosed"/> to refuse the
        /// business operation when the audit row cannot be written.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public AuditFailMode FailMode { get; set; } = AuditFailMode.LogAndAlert;

        /// <summary>
        /// Minimum seconds between successive audit-failure alerts
        /// raised to <see cref="ModularCA.Core.Services.ISecurityAlertService"/>. Prevents
        /// alert storms when the audit DB is down. Default 600 s (10 min).
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int FailureAlertCooldownSeconds { get; set; } = 600;

    }

    /// <summary>
    /// Audit retention policy. Default cadence is daily at 03:00 UTC.
    /// Separate windows for the "general" tables (AuditLogs, AuditEst, AuditScep,
    /// AuditCmp, AuditAcme, AuditMsae) and the much noisier AuditNetwork table.
    /// </summary>
    public class AuditRetentionConfig
    {
        /// <summary>
        /// Master enable flag. When false, the retention job runs no deletes and
        /// the archive step is also skipped — audit tables grow unbounded. Only
        /// flip this to false in short-lived forensic investigations.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = true;

        /// <summary>
        /// Retention window in days for the "general" audit tables (AuditLogs,
        /// AuditEst, AuditScep, AuditCmp, AuditAcme, AuditMsae). Default 365 days keeps a
        /// full year of forensics online while still bounding disk. Set to 0 to
        /// disable retention for these tables without touching the job itself.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int GeneralRetentionDays { get; set; } = 365;

        /// <summary>
        /// Retention window in days for <c>AuditNetwork</c>, which the
        /// <c>RequestAuditMiddleware</c> writes on every monitored HTTP request.
        /// Default 90 days — busy CAs (ACME / OCSP fan-out) can easily produce
        /// millions of rows per week so the shorter window is load-bearing.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int NetworkRetentionDays { get; set; } = 90;

        /// <summary>
        /// When true, matching rows are streamed to
        /// <c>{ArchivePath}/audit-{table}-{yyyyMMdd}.jsonl.gz</c> before they are
        /// deleted, giving operators an off-path record for compliance export.
        /// Default false — no archive is produced and rows are deleted directly.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool ArchiveBeforeDelete { get; set; } = false;

        /// <summary>
        /// Absolute directory where the archive job writes gzip-jsonl files.
        /// Required when <see cref="ArchiveBeforeDelete"/> is true. Relative paths
        /// are resolved against <c>AppContext.BaseDirectory</c>.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Live)]
        public string ArchivePath { get; set; } = "backups/audit-archive";

        /// <summary>
        /// Cron expression controlling when <c>AuditRetentionJob</c> fires.
        /// Default <c>0 3 * * *</c> — daily at 03:00 UTC. Keep this off-peak so
        /// the chunked delete doesn't overlap with CRL / OCSP traffic bursts.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Schedule { get; set; } = "0 3 * * *";

        /// <summary>
        /// Maximum rows deleted per <c>DELETE ... LIMIT</c> chunk per table. Keeps
        /// any single statement short so row-level locks don't starve concurrent
        /// writers. Default 10 000. The job loops until no rows remain or the
        /// per-cycle cancellation deadline fires.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int DeleteBatchSize { get; set; } = 10_000;
    }

    /// <summary>
    /// Behaviour when <see cref="ModularCA.Core.Services.AuditService.LogAsync"/>
    /// cannot persist a row (audit DB unreachable, EF error, connection pool exhausted).
    /// </summary>
    public enum AuditFailMode
    {
        /// <summary>
        /// Log the failure via <see cref="Microsoft.Extensions.Logging.ILogger"/>, increment
        /// the <c>modularca_audit_writes_failed_total</c> counter, and let the business
        /// operation continue. Historical default; kept for operators who cannot tolerate
        /// a fail-closed surface.
        /// </summary>
        LogAndContinue = 0,

        /// <summary>
        /// <see cref="LogAndContinue"/> plus a critical <c>ISecurityAlertService</c> alert
        /// on the first failure per rolling cooldown window. The business operation still
        /// completes. This is the new default.
        /// </summary>
        LogAndAlert = 1,

        /// <summary>
        /// Throw <c>AuditWriteFailedException</c> so the calling controller can return
        /// 503. High-assurance deployments use this to guarantee that no sensitive
        /// operation completes without a corresponding audit row. Be aware that a
        /// localized audit DB outage will translate into a broader platform outage.
        /// </summary>
        FailClosed = 2,
    }

    /// <summary>
    /// System-wide IP whitelist configuration master kill switch and path exemptions.
    /// CIDR allow-lists themselves live in the centralized <c>Whitelists</c> DB table
    /// and are managed via the admin API; only the enable flag and exempt path list
    /// remain in YAML.
    /// </summary>
    public class IpWhitelistConfig
    {
        /// <summary>Whether IP whitelisting is enforced. Enabled by default — only private IPs can access protocol endpoints.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = true;

        /// <summary>
        /// Paths exempt from IP whitelisting entirely. Empty by default.
        /// </summary>
        /// <remarks>
        /// This used to default to <c>/api/v1/auth</c> and <c>/api/v1/public/ca</c>, and the
        /// exemption is checked before any rule. The seeded "Auth Endpoints" and "CA cert
        /// download" whitelist rules already cover both paths (open to all addresses by
        /// default), so the exemption added nothing on a fresh install and took something away
        /// from anyone who later tightened those rules: restricting auth to the VPN in the admin
        /// UI bound the short-URL form only, while <c>/api/v1/auth/login</c>, the path the SPA
        /// actually uses, stayed reachable from anywhere. Reachability now comes from the rules,
        /// where it can be seen and changed.
        /// </remarks>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public List<string> ExemptPaths { get; set; } = new();
    }

    /// <summary>
    /// Configuration for the request audit middleware that logs all protocol/admin requests.
    /// </summary>
    public class NetworkAuditConfig
    {
        /// <summary>Whether request audit logging is enabled.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = true;

        /// <summary>When false, only log protocol/admin endpoints. When true, log everything.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool LogAllRequests { get; set; } = false;

        /// <summary>Paths to exclude from logging (e.g., health checks, metrics).</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public List<string> ExcludePaths { get; set; } = new() { "/health", "/metrics" };
    }

    public class LoggingConfig
    {
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string MinLevel { get; set; } = "Information";
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string FilePath { get; set; } = "logs/modularca-.log";
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public int RetentionDays { get; set; } = 30;

        /// <summary>Maximum log file size in megabytes before rolling to a new file. Default 100 MB.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public int MaxFileSizeMb { get; set; } = 100;

        /// <summary>
        /// When true, EF Core and ASP.NET log full stack traces on errors (useful for
        /// development and staging). When false (default), framework error logging is
        /// clamped so only warnings and above appear — your application code logs a clean
        /// one-liner instead of a multi-page stack trace. Can also be set via the
        /// <c>MODULARCA_VERBOSE_ERRORS</c> environment variable.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public bool VerboseErrors { get; set; } = false;

        /// <summary>
        /// How events are rendered to stdout: <c>"Auto"</c> (default), <c>"Systemd"</c>,
        /// <c>"Json"</c>, or <c>"Text"</c>.
        /// </summary>
        /// <remarks>
        /// Auto picks by what is consuming stdout — journald gets one priority-prefixed line
        /// per event so <c>journalctl -p err</c> works, a container gets CLEF JSON for its log
        /// shipper, and an interactive terminal gets the readable template. Override only when
        /// something other than the obvious consumer is reading stdout — e.g. a systemd unit
        /// whose journal is scraped into Loki, which wants <c>"Json"</c>. The file sink is
        /// always CLEF JSON regardless of this setting.
        /// </remarks>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string? ConsoleFormat { get; set; } = "Auto";

        public SyslogConfig Syslog { get; set; } = new();
        public EventLogConfig EventLog { get; set; } = new();
        public NetworkLogConfig Network { get; set; } = new();
    }

    /// <summary>
    /// RFC 5424 syslog forwarding configuration. Activation is controlled by the
    /// <c>Syslog.Enabled</c> feature flag (admin UI toggle / <c>FeatureFlags</c>
    /// table); this class carries only the sink-specific parameters. An empty
    /// <see cref="Host"/> still short-circuits the sink even when the flag is on,
    /// so a flag-enabled-but-unconfigured deployment is a no-op rather than a
    /// startup crash.
    /// </summary>
    public class SyslogConfig
    {
        /// <summary>Target syslog relay host (IP or DNS name).</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string Host { get; set; } = string.Empty;
        /// <summary>Target syslog port. Default 514 (RFC 5424 UDP).</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public int Port { get; set; } = 514;
        /// <summary>Transport: <c>"UDP"</c> (default) or <c>"TCP"</c>.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string Protocol { get; set; } = "UDP";
        /// <summary>App-name field embedded in each RFC 5424 record. Default <c>"ModularCA"</c>.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string AppName { get; set; } = "ModularCA";
        /// <summary>
        /// RFC 5424 syslog facility label. Parsed against
        /// <c>Serilog.Sinks.Syslog.Facility</c> (case-insensitive). Accepted
        /// values include <c>Kernel</c>, <c>User</c>, <c>Mail</c>, <c>Daemons</c>,
        /// <c>Auth</c>, <c>Syslog</c>, <c>LPR</c>, <c>News</c>, <c>UUCP</c>,
        /// <c>Cron</c>, <c>Auth2</c>, <c>FTP</c>, <c>NTP</c>, <c>LogAudit</c>,
        /// <c>LogAlert</c>, <c>Cron2</c>, and <c>Local0</c>..<c>Local7</c>.
        /// Malformed or unknown values fall back to <c>Local0</c>.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string Facility { get; set; } = "Local0";
    }

    /// <summary>
    /// Windows Event Log sink configuration. Activation is controlled by the
    /// <c>EventLog.Enabled</c> feature flag (admin UI toggle / <c>FeatureFlags</c>
    /// table); this class carries only the sink-specific parameters and is a no-op
    /// on non-Windows hosts regardless of the flag state.
    /// </summary>
    public class EventLogConfig
    {
        /// <summary>Event source name registered in the Windows Event Log.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string Source { get; set; } = "ModularCA";
        /// <summary>Log name to write records into. Default <c>"Application"</c>.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string LogName { get; set; } = "Application";
    }

    /// <summary>
    /// Network log forwarding configuration for the CEF/SIEM formatter
    /// (<see cref="ModularCA.Core.Services.SiemLogFormatter"/>). Unlike the Syslog /
    /// EventLog sinks, this forwarder is not dual-gated against a
    /// <c>FeatureFlags</c> row — it is consumed directly by
    /// <see cref="ModularCA.Core.Services.SiemLogFormatter"/> and activation is
    /// controlled entirely by <see cref="Enabled"/> plus a non-empty
    /// <see cref="Host"/>.
    /// </summary>
    public class NetworkLogConfig
    {
        /// <summary>
        /// Whether CEF/SIEM forwarding is enabled. Read by
        /// <see cref="ModularCA.Core.Services.SiemLogFormatter.FormatAndSendAsync"/>
        /// — this is the sole gate for the forwarder, there is no corresponding
        /// row in the <c>FeatureFlags</c> table.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = false;
        /// <summary>Target SIEM host (IP or DNS name).</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Host { get; set; } = string.Empty;
        /// <summary>Target SIEM port. Default 5514.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int Port { get; set; } = 5514;
        /// <summary>Transport: <c>"TCP"</c> (default) or <c>"UDP"</c>.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Protocol { get; set; } = "TCP";
    }

    public class HttpConfig
    {
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public int Port { get; set; } = 8080;

        /// <summary>
        /// Public-facing HTTP port that external clients connect to for CRL/OCSP/AIA.
        /// May differ from <see cref="Port"/> when behind a reverse proxy (e.g., proxy
        /// on 80, Kestrel on 8080). When null, falls back to <see cref="Port"/>.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int? PublicPort { get; set; }

        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string CorsOrigins { get; set; } = "";
        /// <summary>
        /// ICF-02: Swagger UI enable flag. Default <c>false</c> — Swagger is not
        /// exposed in production unless the operator explicitly opts in.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public bool SwaggerEnabled { get; set; } = false;

        /// <summary>
        /// Explicit enable-flag for the restricted CORS policy.
        /// Default is <c>false</c> — misset <c>ASPNETCORE_ENVIRONMENT=Development</c>
        /// is NOT sufficient to enable CORS in production. An operator must
        /// explicitly set <c>Http.EnableCors=true</c> AND populate
        /// <c>Http.CorsOrigins</c> with an allow-list of HTTPS origins. When
        /// enabled, methods are restricted to <c>GET, POST, PUT, DELETE, PATCH,
        /// OPTIONS</c> and headers to
        /// <c>Authorization, Content-Type, X-Requested-With, X-MFA-Token,
        /// X-CSRF-Token, X-Correlation-Id</c>. <c>AllowCredentials</c> is NEVER
        /// attached to this policy.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool EnableCors { get; set; } = false;

        /// <summary>
        /// CIDRs of trusted reverse proxies, comma-separated, each <c>address/prefix</c> with no
        /// bits set after the prefix. Consumed by the forwarded-headers pipeline with
        /// <see cref="SecurityConfig.BehindReverseProxy"/>. Example: "10.0.1.0/24,10.0.2.0/24".
        /// Loopback is always trusted. Leaving this empty with
        /// <see cref="SecurityConfig.BehindReverseProxy"/>=true stops the start (status 1), a proxy
        /// on the same host included: name it as "127.0.0.1/32,::1/128". An entry that does not
        /// parse stops the start too.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string TrustedProxyCidrs { get; set; } = string.Empty;

        /// <summary>
        /// How many reverse-proxy hops to walk back through when reading
        /// <c>X-Forwarded-For</c>. Default 1.
        /// </summary>
        /// <remarks>
        /// <para>
        /// This was hardcoded to 1, which quietly assumes exactly one proxy. A CDN in front of a
        /// reverse proxy is two, and the difference is not a rounding error: with a chain of
        /// <c>client → Cloudflare → nginx → Kestrel</c>, nginx appends the address it sees — the
        /// CDN edge — so the header arrives as <c>&lt;client&gt;, &lt;edge&gt;</c>. Walking back one
        /// hop yields the CDN's address and calls it the client. The IP whitelist, the audit trail
        /// and per-IP rate limiting then all operate on a value that identifies a datacentre in
        /// another country.
        /// </para>
        /// <para>
        /// Every hop counted here must also appear in <see cref="TrustedProxyCidrs"/>, or ASP.NET
        /// stops walking at the first untrusted address. Raising this without extending that list
        /// changes nothing, which is the failure that looks like the setting being ignored.
        /// </para>
        /// <para>
        /// Prefer collapsing the chain to one hop where you can: a CDN-aware proxy can write the
        /// real client into <c>X-Forwarded-For</c> itself (nginx:
        /// <c>proxy_set_header X-Forwarded-For $http_cf_connecting_ip;</c>), leaving one trusted hop
        /// and no CDN address ranges to track here. That is only safe when the proxy refuses
        /// connections that did not come from the CDN — otherwise anyone reaching it directly can
        /// forge the header and choose their own source address.
        /// </para>
        /// </remarks>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public int ForwardedHeaderHopLimit { get; set; } = 1;

        /// <summary>
        /// Whether the plain-HTTP listener (<see cref="Port"/>) takes the PROXY protocol: every
        /// connection must come from <see cref="ProxyProtocolTrustedCidrs"/> and start with a PROXY
        /// header (v2, or v1 for nginx), whose client address becomes the connection's remote
        /// address. A connection from anywhere else, or without a valid header, is closed. Default
        /// <c>false</c>. For a proxy that passes connections through without reading them, such as
        /// HAProxy in TCP mode in front of a hub's instances; see <see cref="HttpsConfig.ProxyProtocol"/>.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public bool ProxyProtocol { get; set; } = false;

        /// <summary>
        /// The proxies allowed to send the PROXY protocol header to a listener that takes it
        /// (<see cref="HttpsConfig.ProxyProtocol"/>, <see cref="ProxyProtocol"/>): comma-separated
        /// <c>address/prefix</c> entries with no bits after the prefix, e.g. <c>10.100.105.22/32</c>.
        /// </summary>
        /// <remarks>
        /// Separate from <see cref="TrustedProxyCidrs"/> on purpose, and neither implies the other.
        /// <see cref="TrustedProxyCidrs"/> trusts the <c>X-Forwarded-For</c> header, which only a
        /// proxy that ends TLS can write; a passthrough proxy must never be listed there, because
        /// the header the node reads then arrives inside the client's own TLS and the client
        /// chooses it. This list trusts the PROXY header, which the proxy writes from the TCP
        /// connection before the client's first byte. A listener taking the PROXY protocol with
        /// this list empty, an entry that does not parse, or an entry that trusts every address
        /// (<c>/0</c>), stops the start.
        /// </remarks>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string ProxyProtocolTrustedCidrs { get; set; } = string.Empty;

        /// <summary>
        /// HSTS header tuning for the HTTPS listener. The
        /// <see cref="SecurityHeadersMiddleware"/> emits HSTS only on HTTPS
        /// responses using the values below. Defaults follow the 1-year /
        /// includeSubDomains / no-preload baseline.
        /// </summary>
        public HstsConfig Hsts { get; set; } = new();
    }

    /// <summary>
    /// Operator-tunable HSTS knobs. These values feed
    /// <see cref="ModularCA.API.Middleware.SecurityHeadersMiddleware"/> and
    /// <see cref="ModularCA.API.Middleware.HstsHeaderMiddleware"/>, which read them on every
    /// HTTPS request.
    /// </summary>
    public class HstsConfig
    {
        /// <summary>
        /// <c>max-age</c> in seconds. Default <c>31536000</c> (1 year). Lower to
        /// e.g. <c>86400</c> during certificate rollovers. 0 disables HSTS entirely.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int MaxAgeSeconds { get; set; } = 31536000;

        /// <summary>Emit <c>includeSubDomains</c>. Default <c>true</c>.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool IncludeSubDomains { get; set; } = true;

        /// <summary>
        /// Emit the <c>preload</c> directive. Default <c>false</c>. Set to
        /// <c>true</c> only after the operator has verified they want the
        /// public hostname submitted to the HSTS preload list.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Preload { get; set; } = false;

        /// <summary>
        /// The <c>Strict-Transport-Security</c> header value these settings give, in the form
        /// ASP.NET Core's HSTS middleware writes: <c>max-age</c> (never below 0), then
        /// <c>includeSubDomains</c> and <c>preload</c> when set.
        /// </summary>
        public string HeaderValue()
        {
            var value = $"max-age={Math.Max(0, MaxAgeSeconds)}";
            if (IncludeSubDomains) value += "; includeSubDomains";
            if (Preload) value += "; preload";
            return value;
        }
    }

    /// <summary>
    /// Scheduler runtime tuning. <c>Enabled</c> and <c>PollIntervalSeconds</c> are no
    /// longer configurable — the scheduler always runs on every replica with a fixed
    /// 30-second poll, and the database-backed leader-election lease (see
    /// <see cref="LeaseTtlSeconds"/>) ensures only one replica actually executes jobs.
    /// </summary>
    public class SchedulerConfig
    {
        /// <summary>
        /// Database lease TTL in seconds. The scheduler takes or
        /// refreshes the lease on every poll cycle. A non-leader process checks the lease
        /// and skips the cycle. Default 60s — long enough to survive one missed poll.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int LeaseTtlSeconds { get; set; } = 60;

        /// <summary>
        /// What a job with one cron schedule does about occurrences that passed while it did
        /// not tick (the service down, or the job held by the instance mode). <c>RunOnce</c>
        /// (default) runs once, then follows its schedule. <c>SkipMissed</c> runs none of them and
        /// waits for the next occurrence; one that fell due within the lease TTL plus 15 minutes
        /// counts as seen late and runs. <c>RunAll</c> replays each one, one per poll. Read on
        /// every tick. Per-row jobs (CRL export, LDAP publish) always run once.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string MissedRunPolicy { get; set; } = "RunOnce";

        /// <summary>
        /// Per-job timeouts in seconds. Keys are job names
        /// (<c>LdapGroupSync</c>, <c>Compliance</c>, <c>AutoRenewal</c>, etc.).
        /// Any job missing from the dictionary falls back to <see cref="DefaultJobTimeoutSeconds"/>.
        /// <para>
        /// Backed by <see cref="ConcurrentDictionary{TKey,TValue}"/> so concurrent reads from
        /// the scheduler hot path (<c>SchedulerJobRunner</c>, <c>SchedulerJobRegistry</c>) cannot
        /// race on a writer in <c>AdminSchedulerController.UpdateJob</c>. Both
        /// <see cref="ConcurrentDictionary{TKey,TValue}.TryGetValue"/> and indexer assignment
        /// are thread-safe so existing call-sites compile unchanged.
        /// </para>
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public ConcurrentDictionary<string, int> JobTimeouts { get; set; } = new(new Dictionary<string, int>
        {
            ["LdapGroupSync"] = 120,
            ["Compliance"] = 600,
            ["AutoRenewal"] = 300,
            ["BackupVerification"] = 120,
            ["AuditRetention"] = 600,
            ["CrlExport"] = 300,
            ["CertExpire"] = 120,
            ["AcmeCleanup"] = 120,
            ["ProtocolCleanup"] = 120,
            ["SshLoginNameSweep"] = 120,
            ["CertExpiryNotification"] = 120,
            ["TlsRenewal"] = 300,
        });

        /// <summary>Fallback timeout in seconds for any job not present in <see cref="JobTimeouts"/>.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int DefaultJobTimeoutSeconds { get; set; } = 120;

        /// <summary>
        /// Number of consecutive failures before the scheduler escalates
        /// the <c>SchedulerJobFailed</c> alert from Warning to Critical. Default 3.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int ConsecutiveFailureAlertThreshold { get; set; } = 3;
    }

    public class TokenConfig
    {
        /// <summary>
        /// The longest refresh-token lifetime the admin API accepts, in days. A refresh token is a
        /// bearer credential for the console; the security policy's session caps bound a session
        /// further.
        /// </summary>
        public const int MaxRefreshTokenDays = 30;

        /// <summary>
        /// Days a refresh token lasts from the refresh that issued it. The security policy's
        /// maximum session lifetime wins over it: a token never expires later than the sign-in
        /// time plus that maximum (<see cref="ModularCA.Shared.Utils.SessionLifetime.RefreshTokenExpiry"/>),
        /// so with the default 12-hour maximum this setting only matters once it is shorter than
        /// the maximum, or the maximum is turned off.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int RefreshTokenDays { get; set; } = 7;
    }

    public class LdapAuthConfig
    {
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = false;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Host { get; set; } = string.Empty;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int Port { get; set; } = 389;
        /// <summary>
        /// Whether to connect over LDAPS. Defaults to true: the bind is a simple bind, which sends
        /// the service-account password and every user's login password to the directory, and
        /// there is no StartTLS path. A deployment that must use plaintext sets this explicitly
        /// and gets the startup warning.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool UseSsl { get; set; } = true;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string SearchBaseDn { get; set; } = string.Empty;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string SearchFilter { get; set; } = "(&(objectClass=user)(sAMAccountName={0}))";
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string? BindDn { get; set; }
        [Setting(SettingClass.Secret, SettingReload.Live, Secret = SettingSecretKind.Wrapped)]
        public string? BindPassword { get; set; }

        /// <summary>
        /// Cron expression for the periodic LDAP group-membership sync sweep when
        /// <see cref="GroupSyncEnabled"/> is true. Default <c>*/10 * * * *</c> — every 10
        /// minutes. The job is internally rate-limited and idempotent, so a tighter cadence
        /// is safe; default is loose because LDAP membership rarely changes more than once
        /// per business hour in practice.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string GroupSyncSchedule { get; set; } = "*/10 * * * *";

        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool GroupSyncEnabled { get; set; } = false;
        /// <summary>
        /// Has no effect. An LDAP sign-in never creates an account: every account is created by an
        /// administrator, and a directory bind signs in only as the existing account of the same
        /// name. The one reader, <c>LdapGroupSyncService.AutoProvisionUserAsync</c>, is called by
        /// nothing. The setting is still stored, returned and accepted by the settings endpoints,
        /// so a stored value and a client that sends one keep working; the console no longer shows it.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool AutoProvisionUsers { get; set; } = false;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string GroupSearchBaseDn { get; set; } = string.Empty;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string GroupSearchFilter { get; set; } = "(&(objectClass=group)(member={0}))";
        /// <summary>
        /// Has no effect. Nothing reads it: a user's groups are found by searching for group entries
        /// with <see cref="GroupSearchFilter"/>, not by reading an attribute of the user's entry.
        /// The setting is still stored, returned and accepted by the settings endpoints, where
        /// changing it stays super-only; the console no longer shows it.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string GroupMemberAttribute { get; set; } = "memberOf";
        /// <summary>
        /// JSON dict mapping LDAP group DNs to CaGroup names.
        /// Example: {"CN=CA-Admins,DC=example,DC=com": "my-ca-admin", "CN=Auditors,DC=example,DC=com": "system-auditor"}
        /// A pre-0.4.0 <c>org-&lt;slug&gt;-*</c> target resolves, with a warning, to its renamed <c>space-&lt;slug&gt;-*</c> group.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string? GroupToRoleMappings { get; set; }

        /// <summary>
        /// AUTH-019: when true, rejects LDAP connections that don't use TLS.
        /// Defaults to true, matching <see cref="UseSsl"/>; a configuration that enables LDAP
        /// with UseSsl off must also set this false, deliberately.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool RequireTls { get; set; } = true;
    }

    /// <summary>
    /// Middleware-wired security knobs that must be read before the DB is available
    /// (JWT / refresh-token binding, per-username rate limits, reverse-proxy trust).
    /// Runtime-tunable policy knobs — session lockout, MFA TTLs, OCSP posture,
    /// login banner, approval policy — live in the DB-backed <c>SecurityPolicy</c>
    /// table via <see cref="ModularCA.Shared.Entities.SecurityPolicyEntity"/>.
    /// </summary>
    public class SecurityConfig
    {
        /// <summary>
        /// Consolidated JWT IP binding mode. <c>Off</c> disables
        /// embedding and enforcement entirely. <c>Exact</c> requires the issue-time
        /// IP to match exactly on every request. <c>Subnet24</c> allows clients to
        /// move within a /24 (IPv4) or /64 (IPv6) — friendly for mobile NAT reroutes.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public JwtIpBindingMode BindJwtToIp { get; set; } = JwtIpBindingMode.Off;

        /// <summary>
        /// Whether a refresh from another client address than the one its refresh token was issued
        /// to is written to the audit log (<c>SessionRefreshNotice</c>). Audit only, by design: the
        /// refresh is never refused and the token is never revoked for it, since address pinning
        /// breaks dual-stack and roaming clients. Theft of a refresh token is defended by
        /// <see cref="EnforceRefreshTokenPoP"/>, rotation and reuse detection. Despite the name,
        /// nothing is bound.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool BindRefreshTokenToIp { get; set; } = true;

        /// <summary>Whether to reject refresh token usage from a different User-Agent than where it was issued.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool BindRefreshTokenToFingerprint { get; set; } = true;

        /// <summary>
        /// When true, a User-Agent fingerprint mismatch (<see cref="BindRefreshTokenToFingerprint"/>)
        /// is logged but the refresh is allowed (forensic mode). It has no bearing on
        /// <see cref="BindRefreshTokenToIp"/>, which never refuses a refresh.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool AllowRefreshTokenMismatch { get; set; } = false;

        /// <summary>
        /// Hard-enforce DPoP proof-of-possession on refresh: when a session was bound to a client key
        /// (<c>RefreshTokenEntity.CnfJkt</c>), reject the refresh (401 <c>REFRESH_POP_INVALID</c>) unless
        /// it carries a matching proof. Default <b>true</b>: every sign-in path binds the session to the
        /// browser's key when the client sends a proof (password, certificate, TOTP, WebAuthn, and the
        /// mTLS code exchange). <b>false</b> = observe mode: audit-log mismatches but allow the refresh,
        /// rebinding to the presented key. A session that was never bound (a client that sends no proof)
        /// is not checked in either mode.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool EnforceRefreshTokenPoP { get; set; } = true;

        /// <summary>
        /// Per-username rate limit: the maximum number of failed sign-in and pre-sign-in
        /// password-change attempts (<c>/auth/login</c>, <c>/auth/change-password</c>) allowed from
        /// any source for a single normalized username within the configured window; once it is
        /// reached, further requests for the username are answered 429, a correct password included.
        /// A request counts unless it is answered with success (a 2xx: a session, a password accepted
        /// with the second factor pending, or a changed password), so a sign-in refused with 401, 403
        /// or 400 counts, an unknown username counts, and successful sign-ins do not.
        /// <c>LoginRateLimitMiddleware</c> reserves the attempt before the request runs and gives it
        /// back on success. A success does not clear earlier failures; they leave as the window
        /// slides. It locks no account: that is the security policy's account lockout. Complements
        /// per-IP limiting so botnet stuffing with many IPs against one account gets caught. 0 turns
        /// it off. Default 20.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int MaxPerUsernameLoginFailures { get; set; } = 20;

        /// <summary>
        /// Sliding window in minutes over which the per-username failed attempts
        /// (<see cref="MaxPerUsernameLoginFailures"/>) are counted. Default 30.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int PerUsernameLoginFailureWindowMinutes { get; set; } = 30;

        /// <summary>
        /// When true, the runtime trusts X-Forwarded-For / X-Forwarded-Proto
        /// headers from the configured proxy hops. When false (default), forwarded headers
        /// middleware is still wired for loopback compatibility but the per-IP rate-limit
        /// middleware ignores forwarded values — it uses the raw connection remote IP.
        /// Set this to true in reverse-proxy topologies after you've narrowed
        /// <see cref="HttpConfig.TrustedProxyCidrs"/> to the actual proxy subnet.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public bool BehindReverseProxy { get; set; } = false;
    }

    /// <summary>
    /// Tri-state for JWT-to-IP binding. <c>Off</c> disables all IP
    /// binding, <c>Exact</c> requires exact match, <c>Subnet24</c> tolerates /24 or /64 drift.
    /// </summary>
    public enum JwtIpBindingMode
    {
        /// <summary>No IP claim is embedded and no enforcement happens.</summary>
        Off = 0,

        /// <summary>The issue-time IP is embedded and must match exactly.</summary>
        Exact = 1,

        /// <summary>
        /// The issue-time IP is embedded and matches are evaluated at /24 (IPv4) or
        /// /64 (IPv6) subnet granularity — tolerant of mobile NAT reroutes.
        /// </summary>
        Subnet24 = 2
    }

    public class HttpsConfig
    {
        /// <summary>
        /// TLS certificate mode:
        /// <list type="bullet">
        /// <item><c>SelfIssued</c> — certificate is issued by this CA and stored in <c>api-tls.pfx</c> (default)</item>
        /// <item><c>Custom</c> — operator provides their own PFX at <see cref="CertificatePath"/></item>
        /// <item><c>Pending</c> — bootstrap completed but the web TLS cert has not been issued yet;
        /// the app starts on a temporary self-signed cert and issues the real cert on first runtime start
        /// via the standard CSR pipeline, then transitions to <c>SelfIssued</c></item>
        /// </list>
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string Mode { get; set; } = "SelfIssued";
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string ListenAddress { get; set; } = "0.0.0.0";
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string CertificatePath { get; set; } = string.Empty;
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string CertificatePassword { get; set; } = string.Empty;
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public int Port { get; set; } = 8443;

        /// <summary>
        /// Whether the HTTPS listener (<see cref="Port"/> on every <see cref="ListenAddress"/>,
        /// and the setup wizard's listener) takes the PROXY protocol: every connection must come
        /// from <see cref="HttpConfig.ProxyProtocolTrustedCidrs"/> and start with a PROXY header,
        /// read before TLS, whose client address becomes the connection's remote address for the
        /// audit, the IP allow-list, the rate limits and JWT IP binding. A connection from
        /// anywhere else, or without a valid header, is closed. Default <c>false</c>. Turn it on
        /// only when every client reaches the listener through a proxy that sends the header,
        /// such as HAProxy passing TLS through with <c>send-proxy-v2</c>.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public bool ProxyProtocol { get; set; } = false;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string RenewalWindow { get; set; } = "P30D";

        /// <summary>
        /// Cron expression for the periodic Web TLS certificate renewal-window check.
        /// Default <c>0 5 * * *</c> — daily at 05:00 UTC. The actual renewal only fires
        /// when the cert is within <see cref="RenewalWindow"/> of expiry, so the cron is
        /// just a wake-up cadence; setting it tighter doesn't shorten the renewal window.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string RenewalCheckSchedule { get; set; } = "0 5 * * *";

        /// <summary>Subject DN for the pending web TLS cert. Set during bootstrap, consumed by Stage 2.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string? PendingSubjectDn { get; set; }

        /// <summary>SAN list for the pending web TLS cert (e.g. "DNS:example.com", "IP:10.0.0.1"). Set during bootstrap.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public List<string>? PendingSans { get; set; }

        /// <summary>Validity in days for the pending web TLS cert. Defaults to 365.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public int? PendingValidityDays { get; set; }

        /// <summary>Key algorithm for the pending web TLS cert (e.g., ECDSA, RSA). Defaults to ECDSA.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string? PendingKeyAlgorithm { get; set; }

        /// <summary>Key size for the pending web TLS cert (e.g., 256, 2048). Defaults to 256.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public int? PendingKeySize { get; set; }

        /// <summary>
        /// Public-facing hostname (or IP) used to build HTTPS URLs for management-UI redirects,
        /// ACME directory endpoints, and JWS URL binding. Must be a bare hostname or IP — no
        /// scheme, no port, no trailing slash. Example: <c>ca.example.com</c>.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string PublicDomain { get; set; } = string.Empty;

        /// <summary>
        /// Public HTTPS port: the port clients reach, which differs from <see cref="Port"/> behind
        /// a port-mapping proxy or load balancer. When null, <see cref="Port"/> is used. The port
        /// is omitted from built URLs when it is 443. See <see cref="GetPublicHttpsPort"/>.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public int? PublicPort { get; set; }

        /// <summary>
        /// The HTTPS port clients reach: <see cref="PublicPort"/> when set, otherwise the listener
        /// <see cref="Port"/>, and 443 when that is not a usable port. The one rule for every HTTPS
        /// URL this instance hands out: AIA/CDP bases, the ACME directory, portal and redirect
        /// links, and the HTTP to HTTPS redirect.
        /// </summary>
        public int GetPublicHttpsPort()
        {
            // PublicPort is the operator-facing port (may differ from Kestrel's bind port
            // when behind a port-mapping LB). When unset, fall back to the Kestrel HTTPS
            // port so non-443 deployments work without explicit PublicPort configuration.
            var port = PublicPort ?? Port;
            return port > 0 ? port : 443;
        }

        /// <summary>
        /// The HTTPS authority for <paramref name="host"/>: the host alone when
        /// <see cref="GetPublicHttpsPort"/> is 443, otherwise <c>host:port</c>.
        /// </summary>
        /// <param name="host">A bare host name or address, without scheme or port.</param>
        public string GetHttpsAuthorityFor(string host)
        {
            var port = GetPublicHttpsPort();
            return port == 443 ? host : $"{host}:{port}";
        }

        /// <summary>
        /// Builds the canonical public HTTPS base URL (no trailing slash):
        /// <c>https://PublicDomain</c>, with <c>:port</c> when <see cref="GetPublicHttpsPort"/> is
        /// not 443.
        /// </summary>
        public string GetPublicHttpsBaseUrl() => GetHttpsBaseUrlFor(PublicDomain);

        /// <summary>
        /// Builds the HTTPS base URL (no trailing slash) for <paramref name="host"/>, a name this
        /// process serves on the same listener as <see cref="PublicDomain"/>. The port rule is
        /// the public one (<see cref="GetPublicHttpsPort"/>), since every name shares the listener.
        /// </summary>
        /// <param name="host">A bare host name or address, without scheme or port.</param>
        public string GetHttpsBaseUrlFor(string host) => $"https://{GetHttpsAuthorityFor(host)}";

        /// <summary>
        /// Builds a public HTTP base URL using the <see cref="HttpConfig.Port"/> from a
        /// supplied <paramref name="httpPort"/>. Returns <c>http://PublicDomain</c> when
        /// the port is 80, otherwise <c>http://PublicDomain:port</c>.
        /// </summary>
        public string GetPublicHttpBaseUrl(int httpBindPort, int? httpPublicPort = null)
        {
            var port = httpPublicPort ?? httpBindPort;
            if (port <= 0) port = 80;
            return port == 80
                ? $"http://{PublicDomain}"
                : $"http://{PublicDomain}:{port}";
        }
    }

    public class EmailConfig
    {
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = false;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string SmtpHost { get; set; } = string.Empty;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int SmtpPort { get; set; } = 587;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool UseTls { get; set; } = true;

        /// <summary>
        /// Authentication method: "Password" (default), "OAuth2Token", or "OAuth2ClientCredentials".
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string AuthMethod { get; set; } = "Password";

        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Username { get; set; } = string.Empty;
        [Setting(SettingClass.Secret, SettingReload.Live, Secret = SettingSecretKind.Wrapped)]
        public string Password { get; set; } = string.Empty;

        /// <summary>
        /// Pre-obtained OAuth2 access token. Used when AuthMethod = "OAuth2Token".
        /// </summary>
        [Setting(SettingClass.Secret, SettingReload.Live, Secret = SettingSecretKind.Wrapped)]
        public string OAuth2AccessToken { get; set; } = string.Empty;

        /// <summary>
        /// OAuth2 client credentials for automatic token acquisition.
        /// Used when AuthMethod = "OAuth2ClientCredentials".
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string OAuth2ClientId { get; set; } = string.Empty;
        [Setting(SettingClass.Secret, SettingReload.Live, Secret = SettingSecretKind.Wrapped)]
        public string OAuth2ClientSecret { get; set; } = string.Empty;

        /// <summary>
        /// OAuth2 token endpoint URL. For Microsoft 365: https://login.microsoftonline.com/{space}/oauth2/v2.0/token
        /// For Google: https://oauth2.googleapis.com/token
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string OAuth2TokenUrl { get; set; } = string.Empty;

        /// <summary>
        /// OAuth2 scopes (space-separated). Defaults to Microsoft 365 SMTP scope if empty.
        /// Microsoft 365: "https://outlook.office365.com/.default"
        /// Google: "https://mail.google.com/"
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string OAuth2Scopes { get; set; } = string.Empty;

        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string FromAddress { get; set; } = string.Empty;
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string FromName { get; set; } = "ModularCA";
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string AdminRecipients { get; set; } = string.Empty;
    }

    public class DbConfig
    {
        public DbInstance App { get; set; } = new();
        public DbInstance Audit { get; set; } = new();
    }

    public class DbInstance
    {
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public string Host { get; set; } = "localhost";

        /// <summary>
        /// Server port. Defaults to PostgreSQL's 5432. A configuration still naming 3306 is
        /// taken as evidence that it was written for MariaDB and is refused at startup by
        /// <see cref="ModularCA.Shared.Utils.LegacyDatabaseGuard"/>.
        /// </summary>
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public int Port { get; set; } = 5432;
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public string Username { get; set; } = string.Empty;
        /// <summary>
        /// The account password. Always written double-quoted: a generated password is
        /// arbitrary text, and an unquoted YAML scalar that happens to start with a character
        /// the parser treats specially, or that reads as a number or a boolean, becomes
        /// something other than the string it was — which surfaces later as a connection
        /// refused with no indication that the file is the reason.
        /// </summary>
        [YamlMember(ScalarStyle = ScalarStyle.DoubleQuoted)]
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public string Password { get; set; } = string.Empty;
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public string Database { get; set; } = string.Empty;

        /// <summary>
        /// TLS mode for the PostgreSQL connection. Translated to <c>Npgsql.SslMode</c> by
        /// <see cref="ModularCA.Shared.Utils.PostgresConnection.ParseSslMode"/>.
        /// <para>
        /// Both vocabularies are accepted so existing configuration keeps working: the MySQL
        /// spellings <c>"None"</c>, <c>"Preferred"</c>, <c>"Required"</c> and the Npgsql
        /// spellings <c>"Disable"</c>, <c>"Allow"</c>, <c>"Prefer"</c>, <c>"Require"</c>, plus
        /// <c>"VerifyCA"</c> and <c>"VerifyFull"</c>, which mean the same thing in both.
        /// </para>
        /// <para>
        /// Default is <c>"Require"</c> to protect the confidentiality and integrity of data in
        /// transit between ModularCA and the backing server. Downgrading to <c>"Prefer"</c> or
        /// <c>"Disable"</c> allows silent fallback to unencrypted transport; use
        /// <c>"VerifyCA"</c> or <c>"VerifyFull"</c> to additionally validate the server
        /// certificate chain. On parse failure the runtime clamps back to
        /// <c>SslMode.Require</c> rather than to anything weaker.
        /// </para>
        /// </summary>
        [Setting(SettingClass.Bootstrap, SettingReload.Restart)]
        public string SslMode { get; set; } = "Require";
    }

    public class JwtConfig
    {
        [Setting(SettingClass.Secret, SettingReload.Restart, Secret = SettingSecretKind.Wrapped)]
        public string Secret { get; set; } = string.Empty;

        // ExpirationMinutes was the access-token lifetime. It is fixed now
        // (SessionLifetime.AccessTokenMinutes); a leftover key in config.yaml is ignored
        // (IgnoreUnmatchedProperties) and a stored row is cleared at start (RetiredSettingKeys).

        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string Issuer { get; set; } = "ModularCA";
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string Audience { get; set; } = "ModularCA-API";
    }

    /// <summary>
    /// Prometheus metrics endpoint configuration. Activation is controlled by the
    /// <c>Metrics.Enabled</c> feature flag (admin UI toggle / <c>FeatureFlags</c>
    /// table); this class carries only the sink-specific parameters. The endpoint
    /// is always route-registered so scrape jobs see a deterministic 503 when the
    /// feature flag is off rather than a hard 404.
    /// </summary>
    public class MetricsConfig
    {
        /// <summary>HTTP route the metrics endpoint is mapped to. Default <c>/metrics</c>.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string Path { get; set; } = "/metrics";
    }

    /// <summary>
    /// Configuration for outbound webhook notifications triggered by certificate lifecycle events.
    /// </summary>
    public class WebhookConfig
    {
        /// <summary>Whether webhook notifications are enabled.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = false;

        /// <summary>List of webhook endpoints to deliver events to.</summary>
        [Setting(SettingClass.Secret, SettingReload.Live, Secret = SettingSecretKind.Wrapped)]
        public List<WebhookEndpoint> Endpoints { get; set; } = new();

        /// <summary>Maximum number of retry attempts for failed webhook deliveries.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int MaxRetries { get; set; } = 3;

        /// <summary>Base delay in seconds between retries. Actual delay uses exponential backoff.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int RetryDelaySeconds { get; set; } = 5;
    }

    /// <summary>
    /// Represents a single webhook endpoint that receives event notifications.
    /// </summary>
    public class WebhookEndpoint
    {
        /// <summary>The URL to POST webhook payloads to.</summary>
        public string Url { get; set; } = string.Empty;

        /// <summary>Optional HMAC-SHA256 secret used to sign payloads. The signature is sent in the X-Webhook-Signature header.</summary>
        public string? Secret { get; set; }

        /// <summary>List of event types this endpoint subscribes to. An empty list means all events.</summary>
        public List<string> Events { get; set; } = new();
    }

    /// <summary>
    /// Optional mutual TLS (mTLS) configuration. <see cref="Enabled"/> controls whether the
    /// browser-based mTLS login flow is offered on the SNI-gated <see cref="AuthSubdomain"/>;
    /// it does NOT gate ordinary admin API calls. <see cref="RequiredPaths"/> is a separate
    /// advanced knob for transport-level enforcement (e.g., behind a reverse proxy that
    /// forwards the client cert in a header) and defaults to empty — turning it on without
    /// a matching Kestrel/proxy configuration will 403 every JWT-authenticated admin
    /// request because no cert is requested on the main hostname under SNI gating.
    /// </summary>
    public class MtlsConfig
    {
        /// <summary>
        /// Whether mTLS client-certificate login is offered. When true, the SNI callback
        /// requests a client cert on <see cref="AuthSubdomain"/> and the /auth/mtls/* login
        /// endpoints are active. Ordinary admin API calls under /api/v1/admin are unaffected
        /// — those are gated by JWT + group-role as usual.
        /// <para>
        /// Enabling this together with a non-empty <see cref="AuthSubdomain"/> requires at
        /// least one loadable anchor in <see cref="TrustedCaCertPaths"/>: outside setup mode
        /// the API refuses to start otherwise, because the handshake would request a client
        /// certificate it has no way to validate.
        /// </para>
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public bool Enabled { get; set; } = false;

        /// <summary>
        /// Paths that require transport-level client-certificate enforcement via
        /// <c>MtlsMiddleware</c>. Defaults to empty because the SNI-gated design never
        /// requests a cert on the main hostname, so non-empty values here would 403 every
        /// JWT-authenticated request. Only useful behind a reverse proxy that requires a
        /// client cert on the frontend and forwards the verified cert to this app.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public List<string> RequiredPaths { get; set; } = new();

        /// <summary>
        /// PEM/DER file paths of the CA certificates that anchor client-certificate
        /// validation, both at the TLS handshake (Kestrel's SNI-gated client-cert callback)
        /// and in <c>MtlsMiddleware</c>, which share one set loaded at start. Relative paths
        /// resolve against the application base directory. When no path loads and mTLS is on,
        /// both use the certificates of the CAs that groups name as their mTLS signing CA.
        /// <para>
        /// The handshake fails closed on an empty anchor set — a client certificate cannot
        /// be validated against zero anchors, so every certificate is rejected rather than
        /// waved through. Because the default is empty, <see cref="Enabled"/> must not be
        /// turned on without populating this list; the API fail-fasts at startup on that
        /// combination (see the mTLS block in <c>StartModularCA.cs</c>) instead of serving
        /// a client-cert prompt that can never succeed. Paths that fail to load are reported
        /// and count as absent, so a list of three unreadable paths trips the same fail-fast
        /// as an empty list.
        /// </para>
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public List<string> TrustedCaCertPaths { get; set; } = new();

        /// <summary>
        /// Auth subdomain for browser-based mTLS login (e.g., "mtls.ca.example.com",
        /// or the short form "mtls" which is prepended to <see cref="HttpsConfig.PublicDomain"/>).
        /// The main HTTPS listener uses SNI from the TLS ClientHello to decide whether
        /// to request a client certificate — connections to this subdomain get
        /// <c>ClientCertificateRequired=true</c>; every other SNI gets a plain
        /// server-auth handshake with no cert prompt. Requires DNS pointing the
        /// subdomain to this server and the Web TLS cert SAN covering both hostnames.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string AuthSubdomain { get; set; } = string.Empty;
    }

    /// <summary>
    /// ACME protocol configuration including External Account Binding (EAB) settings.
    /// </summary>
    /// <summary>
    /// Host-level EST (RFC 7030) settings. Per-CA enablement and authentication policy live in
    /// <c>CaProtocolConfigEntity</c>; this covers only what belongs to the listener.
    /// </summary>
    public class EstConfig
    {
        /// <summary>
        /// SNI hostname on which EST enrollment requests are offered a client certificate, either a
        /// short prefix ("est", completed from <see cref="HttpsConfig.PublicDomain"/>) or a
        /// complete FQDN ("est.ca.example.com"). Empty disables the gate.
        /// </summary>
        /// <remarks>
        /// <para>
        /// EST client-certificate authentication cannot work without this. Kestrel emits a TLS
        /// CertificateRequest only for SNI names the handshake callback gates, and the main
        /// hostname is deliberately not one of them — the public portal must not prompt every
        /// browser visitor for a certificate. A CA with <c>EstRequireClientCert</c> set but no EST
        /// subdomain configured therefore refuses every enrollment with "EST enrollment requires a
        /// client certificate (mTLS)" while the client never had the chance to send one. Confirmed
        /// against a live deployment before this setting existed.
        /// </para>
        /// <para>
        /// <b>Distinct from <see cref="MtlsConfig.AuthSubdomain"/>, and deliberately so.</b> That
        /// hostname *requires* a client certificate and validates it against the CAs that issue
        /// human login credentials. This one *requests* a certificate without requiring it, because
        /// RFC 7030 section 4.1 makes <c>/cacerts</c> the bootstrap step and a device has no
        /// certificate until after it enrolls — a required handshake would break the clients the
        /// subdomain exists for. It validates against the EST-enabled CAs' own certificates,
        /// because re-enrollment (section 4.2.2) authenticates with the certificate this CA
        /// previously issued to the device. Pointing both settings at one hostname would let a
        /// human login certificate enroll as a device, and stop a device from re-enrolling at all.
        /// </para>
        /// <para>
        /// The HTTPS server certificate must carry this name in its SANs, or clients get a
        /// hostname-mismatch failure before any of the above applies. Startup checks and reports
        /// this rather than leaving it to be discovered by a client.
        /// </para>
        /// </remarks>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string AuthSubdomain { get; set; } = string.Empty;

        /// <summary>
        /// How long the EST client-certificate trust anchors are cached before being re-read from
        /// the database. Defaults to 60 seconds; values below 5 seconds are treated as 5.
        /// </summary>
        /// <remarks>
        /// The anchor set is "the certificates of the CAs that currently have EST enabled", which an
        /// administrator changes at runtime from the admin UI. A startup-only snapshot would mean
        /// enabling EST on a CA appears to work while every device under it fails the handshake
        /// until someone restarts the service — with nothing in the logs connecting the two. The
        /// refresh runs off the handshake path, so a stale-but-present set answers the connection
        /// and the next one sees the new anchors.
        /// </remarks>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int TrustAnchorRefreshSeconds { get; set; } = 60;
    }

    /// <summary>Instance-wide settings of the time-stamp authority (RFC 3161).</summary>
    public class TsaConfig
    {
        /// <summary>The policy ModularCA's TSA names by default, under Dilenex's enterprise arc (<c>docs/oid-allocation.md</c>).</summary>
        public const string DefaultPolicyOid = "1.3.6.1.4.1.66874.1.5.1";

        /// <summary>
        /// The TSA policy, as a dotted object identifier: every timestamp token names it in
        /// TSTInfo.policy, and a request whose reqPolicy names another is refused with
        /// failInfo unacceptedPolicy (RFC 3161 section 2.4.2). Set it to assert a policy of
        /// your own. Default <see cref="DefaultPolicyOid"/>.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string PolicyOid { get; set; } = DefaultPolicyOid;
    }

    /// <summary>
    /// Settings for the protocol cleanup job, which removes what a failed protocol enrollment
    /// leaves behind: request rows written for issuance that were never issued, and expired SCEP
    /// and CMP transaction rows. Applies to every enrollment protocol.
    /// </summary>
    public class ProtocolCleanupConfig
    {
        /// <summary>Cron expression for the sweep. Default every 15 minutes.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Schedule { get; set; } = "*/15 * * * *";

        /// <summary>
        /// A request row is only removed once it is older than this. Issuance normally completes
        /// in seconds; the window exists so a request still being issued is never touched.
        /// Default 60 minutes.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int OrphanRequestGraceMinutes { get; set; } = 60;
    }

    /// <summary>
    /// Settings for the SSH login name sweep, which revokes the live SSH certificates whose user
    /// is not active, was deleted or renamed, or may no longer request from the SSH CA, and
    /// those that carry a login name their subject no longer holds. It is the backstop for the
    /// revocation that normally follows such a change at once.
    /// </summary>
    public class SshLoginNameSweepConfig
    {
        /// <summary>Cron expression for the sweep. Default every 15 minutes.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Schedule { get; set; } = "*/15 * * * *";
    }

    public class AcmeConfig
    {
        /// <summary>
        /// Cron expression for the periodic ACME cleanup sweep (stale orders, expired nonces,
        /// stuck challenges). Default <c>*/5 * * * *</c> — every
        /// 5 minutes. The job is internally idempotent and only emits work when there's
        /// something stale to clean, so a tighter cadence is safe; default is loose because
        /// the scheduler poll loop already wakes every 30s.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string CleanupSchedule { get; set; } = "*/5 * * * *";

        /// <summary>
        /// When true, new ACME account registrations must include a valid externalAccountBinding
        /// field signed with a pre-shared HMAC key (RFC 8555 section 7.3.4).
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool ExternalAccountRequired { get; set; } = false;

        /// <summary>
        /// Absolute URL of the terms of service ACME clients must accept before registering.
        /// Empty (the default) means this CA publishes no terms and account registration does
        /// not require agreement.
        /// </summary>
        /// <remarks>
        /// This knob drives BOTH halves of RFC 8555 §7.3.3, which are only correct together:
        /// the URL is advertised as <c>meta.termsOfService</c> in the directory, and
        /// <c>new-account</c> rejects registrations whose <c>termsOfServiceAgreed</c> is not
        /// <c>true</c>. Requiring agreement without publishing a URL — which is what this
        /// server used to do — deadlocks every conforming client: they only set the flag when
        /// they see terms to agree to, so registration failed with "Must agree to terms of
        /// service." and no way to comply.
        /// </remarks>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string TermsOfServiceUrl { get; set; } = string.Empty;

        /// <summary>
        /// The trimmed terms-of-service URL, or <c>null</c> when this CA publishes no terms.
        /// Both the directory's <c>meta.termsOfService</c> and the <c>new-account</c> agreement
        /// check read this one property, so the advertisement and the requirement cannot drift
        /// apart — which is the failure RFC 8555 §7.3.3 exists to prevent.
        /// </summary>
        [JsonIgnore]
        public string? PublishedTermsOfServiceUrl =>
            string.IsNullOrWhiteSpace(TermsOfServiceUrl) ? null : TermsOfServiceUrl.Trim();

        /// <summary>Whether to enforce CAA DNS record checking before ACME certificate issuance.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool EnforceCaa { get; set; } = false;

        /// <summary>
        /// Nonce TTL in seconds. Default is 300 (5 minutes) per
        /// RFC 8555 operational guidance. Clamped to [60, 900] at runtime; values
        /// outside that range fall back to 300.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int NonceLifetimeSeconds { get; set; } = 300;

        /// <summary>
        /// Per-operation config for the http-01 validator.
        /// </summary>
        public AcmeHttp01Config Http01 { get; set; } = new();

        /// <summary>
        /// Max time in minutes a challenge is allowed to stay in
        /// <c>Processing</c> before the cleanup job reclaims it. Default 10.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int ChallengeProcessingTimeoutMinutes { get; set; } = 10;

        /// <summary>
        /// Max automatic retry attempts for a stuck challenge
        /// before it is transitioned to <c>Invalid</c>. Default 3.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int ChallengeMaxAttempts { get; set; } = 3;
    }

    /// <summary>
    /// Configuration for the ACME http-01 challenge
    /// validator — iteration caps only. The private-address policy moved to a
    /// per-CA toggle on <c>CaProtocolConfigEntity.AcmeAllowPrivateAddressValidation</c>
    /// so operators can opt individual CAs into internal-network validation
    /// without flipping a global switch.
    /// </summary>
    public class AcmeHttp01Config
    {
        /// <summary>Maximum number of resolved A/AAAA addresses the validator contacts per challenge (default 4).</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int MaxAddresses { get; set; } = 4;

        /// <summary>Per-request timeout in seconds for the http-01 fetch. Default 10.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int TimeoutSeconds { get; set; } = 10;
    }

    /// <summary>
    /// Configuration for automated and on-demand database backup operations.
    /// </summary>
    public class BackupConfig
    {
        /// <summary>
        /// Audit Item #11: master gate for all scheduled backup activity. When
        /// <c>false</c>, both <see cref="SchedulerJobs.BackupCreationJob"/> and
        /// <see cref="SchedulerJobs.BackupVerificationJob"/> short-circuit at the
        /// top of <c>RunAsync</c> and the scheduler's <c>isEnabled</c> predicates
        /// for <c>BackupCreation</c> / <c>BackupVerification</c> AND with this flag,
        /// so the cron lines never produce any archives or alerts. Mirrors the
        /// "Enable scheduled backups" checkbox in the setup wizard
        /// (<c>SetupSecurity.BackupEnabled</c>) — operators who uncheck it now
        /// actually get no backups, instead of the previous behaviour where
        /// backups continued because gating only happened on the per-cadence
        /// <see cref="CreateOnSchedule"/> / <see cref="VerifyOnSchedule"/> flags
        /// (both default <c>true</c>). Defaults to <c>true</c> so existing
        /// deployments that predate this field keep running daily backups.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = true;

        /// <summary>Directory where backup archives are stored. Relative paths resolve from the application base directory.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Live)]
        public string OutputPath { get; set; } = "backups";

        /// <summary>Maximum number of backup archives to retain. Older backups are deleted when this limit is exceeded.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int RetentionCount { get; set; } = 10;

        /// <summary>Cron expression for the automatic backup schedule. Default is daily at 2 AM UTC.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Schedule { get; set; } = "0 2 * * *";

        /// <summary>Maximum age in days before a missing-backup alert is raised. Default is 7 days.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int MaxBackupAgeDays { get; set; } = 7;

        /// <summary>Whether to run automatic backup verification on the scheduler cycle.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool VerifyOnSchedule { get; set; } = true;

        /// <summary>
        /// Whether the scheduler should actually CREATE a backup archive when
        /// <see cref="Schedule"/> fires. Default <c>true</c> so the cron expression
        /// operators configure in the setup wizard produces real archives rather than
        /// just verification passes. Flip to <c>false</c> to keep verification-only
        /// behaviour (e.g. when an external backup tool owns archive creation).
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool CreateOnSchedule { get; set; } = true;

        /// <summary>
        /// Number of most-recent backups validated per verification run.
        /// Defaults to 3 so the scheduler catches corruption in the prior archive even if
        /// the latest one is intact. Set to 1 to preserve legacy "latest only" behaviour.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int VerifyCount { get; set; } = 3;

        /// <summary>Path to the backup encryption key file. Generated during bootstrap.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Live)]
        public string EncryptionKeyPath { get; set; } = "config/backup.key";

        /// <summary>
        /// Backup encryption mode. <c>RandomKey</c> (default): uses a random 32-byte key at <see cref="EncryptionKeyPath"/>.
        /// <c>StoredPassword</c>: uses a scrypt-derived KEK at <see cref="PasswordFilePath"/>, enabling password-only disaster recovery.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Live)]
        public string EncryptionMode { get; set; } = "RandomKey";

        /// <summary>
        /// Path to the password-derived KEK file used in StoredPassword mode. Generated when an admin sets a backup
        /// password via the admin API/UI. Contains scrypt params + derived KEK, not the password itself.
        /// </summary>
        [Setting(SettingClass.HostLocal, SettingReload.Live)]
        public string PasswordFilePath { get; set; } = "config/backup-password.key";

        /// <summary>
        /// Minimum retention floor in days. Backup retention enforcement refuses to
        /// delete any archive whose creation timestamp is younger than this many days, regardless
        /// of <see cref="RetentionCount"/>. Defends against a script-driven flood of CreateBackup
        /// calls that would otherwise purge weeks of legitimate backups in seconds. Default is
        /// 3 days; set to 0 to disable the floor.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int MinimumRetentionDays { get; set; } = 3;

        /// <summary>
        /// How long one <c>pg_dump</c> or <c>pg_restore</c> run may take before a backup or a
        /// restore gives up on it, in minutes. Default 60; values below 1 are read as 1.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int DatabaseTimeoutMinutes { get; set; } = 60;
    }

    /// <summary>
    /// Configuration for FIDO2/WebAuthn second-factor authentication.
    /// When enabled, users with registered security keys must complete a WebAuthn
    /// assertion during login before receiving a JWT token.
    /// <para>
    /// The WebAuthn relying-party identifier (rpId) and origin are NOT separately
    /// configurable. Both values are derived at startup from
    /// <see cref="HttpsConfig.PublicDomain"/> (rpId) and
    /// <see cref="HttpsConfig.GetPublicHttpsBaseUrl"/> (origin, which honors
    /// <see cref="HttpsConfig.PublicPort"/>). This is intentional: the rpId and
    /// origin presented by the server MUST match the TLS certificate the browser
    /// validates against or the user agent will reject the WebAuthn assertion.
    /// Binding them to the same operator-facing public URL used for HTTPS keeps
    /// the three values in lock-step and eliminates an entire class of
    /// silent-misconfiguration login failures.
    /// </para>
    /// </summary>
    public class WebAuthnConfig
    {
        /// <summary>Whether WebAuthn 2FA is enabled globally.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public bool Enabled { get; set; } = true;

        /// <summary>Human-readable relying party name shown to users during registration.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Restart)]
        public string RelyingPartyName { get; set; } = "ModularCA";

        /// <summary>
        /// Groups or capability templates that must use WebAuthn 2FA. Values are matched against
        /// <see cref="ModularCA.Shared.Entities.CaGroupEntity.TemplateName"/> values (e.g., "Administrator", "Operator")
        /// or specific <see cref="ModularCA.Shared.Entities.CaGroupEntity.Name"/> values
        /// (e.g., "system-admin", "my-ca-operator"). An empty list means WebAuthn is optional for all users.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public List<string> EnforceForGroups { get; set; } = new();
    }

    /// <summary>
    /// Configuration for real-time security alerts dispatched via email and webhooks.
    /// </summary>
    public class AlertConfig
    {
        /// <summary>Whether security alerting is enabled.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = true;

        /// <summary>Minimum severity to trigger alerts: Critical, Warning, or Info.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string MinimumSeverity { get; set; } = "Warning";

        /// <summary>Cooldown in minutes between alerts of the same event type, counted for each CA apart when the alert is about one, to prevent alert fatigue.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int CooldownMinutes { get; set; } = 5;
    }

    /// <summary>
    /// Configuration for certificate expiry notification alerts.
    /// </summary>
    public class CertExpiryNotificationConfig
    {
        /// <summary>Whether expiry notifications are enabled.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = true;

        /// <summary>Days before expiry to send warnings. Checked in order — first match triggers.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public List<int> WarningDaysBeforeExpiry { get; set; } = new() { 90, 60, 30, 14, 7, 3, 1 };

        /// <summary>Cron expression for how often to check. Default: daily at 6 AM UTC.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Schedule { get; set; } = "0 6 * * *";
    }

    /// <summary>
    /// Configuration for the automated certificate compliance scanner that flags
    /// weak keys, deprecated algorithms, over-long validity, missing SANs, and more.
    /// </summary>
    public class ComplianceScanConfig
    {
        /// <summary>Whether the compliance scanner is enabled.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = true;

        /// <summary>Cron expression for the scan schedule. Default: daily at 3 AM UTC.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Schedule { get; set; } = "0 3 * * *";

        /// <summary>Minimum acceptable RSA key size in bits. Keys smaller than this are flagged as weak.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int MinRsaKeySize { get; set; } = 2048;

        /// <summary>Signature algorithms considered deprecated. Certificates using these are flagged.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public List<string> DeprecatedAlgorithms { get; set; } = new() { "SHA1WithRSA", "MD5WithRSA" };

        /// <summary>
        /// Validity threshold in days used by the compliance scanner to flag
        /// over-long certificates in its report. This is a <b>warning threshold only</b> —
        /// the scanner emits a finding when a certificate's total validity exceeds this
        /// value, but the certificate remains valid and in use. The enforced ceiling lives on
        /// <see cref="ModularCA.Shared.Entities.SpaceEntity.MaxValidityDays"/>; this knob
        /// intentionally does not block anything, and the two are independent on purpose — a
        /// space may legitimately issue past a compliance baseline it is not claiming to meet.
        /// Default tracks the CA/Browser Forum baseline at 825 days.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int WarnOverValidityDays { get; set; } = 825;

        /// <summary>
        /// Whether a certificate's health score is marked down when a TLS server certificate is
        /// valid for longer than the 398 days the CA/Browser Forum allows a publicly trusted one
        /// (the <c>OverLongValidityPublicTls</c> factor). Off by default, for a new install and
        /// an upgraded one alike: a private CA is not bound by that rule, and its longer-lived
        /// certificates are deliberate. An instance that holds itself to public TLS practice
        /// switches it on. <see cref="WarnOverValidityDays"/> is judged either way.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool ScorePublicTlsValidity { get; set; } = false;

        // ExpiringWithinDays was retired in 0.4.3: the scan's ExpiringWithoutRenewal finding uses
        // each certificate's expiry warning, which its certificate profile sets.
    }

    /// <summary>
    /// When the notices about a CA's certificate and key over time are shown
    /// (<see cref="ModularCA.Shared.Utils.CaCryptoperiod"/>): on the CA's page, on System Health
    /// and, once pressing, on the dashboard. These settings decide when a notice appears and
    /// nothing else: no CA stops issuing and no node becomes not ready because of one. A new
    /// install and an upgraded one start with the same values.
    /// </summary>
    public class CaLifecycleConfig
    {
        /// <summary>
        /// How many days before a root CA certificate expires its notice starts. Default 730
        /// (two years): the new root certificate has to reach everyone who trusts the old one.
        /// 0 gives no early notice; the certificate's own expiry warning (30 days, alert at 7,
        /// unless its profile says otherwise) is shown in every case.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int RootExpiryNoticeDays { get; set; } = ModularCA.Shared.Utils.CaCryptoperiodSettings.DefaultRootExpiryNoticeDays;

        /// <summary>
        /// How many days before an intermediate CA certificate expires its notice starts.
        /// Default 365. 0 gives no early notice.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int IntermediateExpiryNoticeDays { get; set; } = ModularCA.Shared.Utils.CaCryptoperiodSettings.DefaultIntermediateExpiryNoticeDays;

        /// <summary>
        /// How many days a CA key may have been signing before a notice says so. Default 0: no
        /// notice. NIST SP 800-57 Part 1 suggests an originator-usage period for a private
        /// signature key and leaves the number to the organization's policy; this setting is
        /// where that policy is written down. It refuses nothing.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int KeyUsagePeriodDays { get; set; } = 0;

        /// <summary>The three values as the rule reads them.</summary>
        public ModularCA.Shared.Utils.CaCryptoperiodSettings ToSettings() => new(RootExpiryNoticeDays, IntermediateExpiryNoticeDays, KeyUsagePeriodDays);
    }

    /// <summary>
    /// System-wide certificate policy configuration enforced at issuance time.
    /// Unlike per-request certificate profiles, these rules apply globally to all
    /// certificate issuance regardless of the profile used.
    /// </summary>
    public class CertPolicyConfig
    {
        /// <summary>
        /// Whether the certificate policy is enforced at issuance: the minimum RSA key size,
        /// required SANs, forbidden algorithms and sunset rules. The scheduler's expired-certificate
        /// count has its own switch, <see cref="ExpireCheckEnabled"/>.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = true;

        /// <summary>Minimum acceptable RSA key size in bits. Keys smaller than this block issuance.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int MinRsaKeySize { get; set; } = 2048;

        // MaxValidityDays used to live here, defaulting to 825 and blocking every leaf in the
        // installation that exceeded it. It moved to SpaceEntity.MaxValidityDays, where the
        // remarks explain why; see also ComplianceConfig.WarnOverValidityDays for the reporting
        // half, which never blocked and did not move. Removing the property outright is safe for
        // existing config files because YamlAppConfigLoader is built with
        // IgnoreUnmatchedProperties, so a leftover `MaxValidityDays:` key is ignored rather than
        // failing the load — but it is also no longer honoured, which is the point.

        /// <summary>
        /// Algorithms that are forbidden: a certificate whose request is signed with one, or
        /// whose key is one, is refused at issuance. An entry names a signature algorithm
        /// (<c>SHA1withRSA</c>), a key algorithm (<c>RSA</c>) or a key algorithm and size
        /// (<c>RSA-2048</c>, <c>ECDSA-P-256</c>), compared without case. With <c>CA:</c> or
        /// <c>EndEntity:</c> before it, it applies to CA certificates or to end-entity
        /// certificates only (<see cref="ModularCA.Shared.Utils.ForbiddenAlgorithmRule"/>).
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public List<string> ForbiddenAlgorithms { get; set; } = new() { "SHA1WithRSA", "MD5WithRSA" };

        /// <summary>Whether Subject Alternative Names are required on all issued certificates.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool RequireSans { get; set; } = true;

        /// <summary>
        /// RSA signature padding mode: "v15" for PKCS#1 v1.5 (legacy), "PSS" for RSA-PSS
        /// (NIST SP 800-131A Rev 2 recommended). Default "PSS" for new deployments. Affects
        /// all RSA certificate, CRL, OCSP, and CMP signatures. ECDSA, EdDSA, and PQC
        /// algorithms are unaffected. When "PSS", BouncyCastle uses SHA-{n}withRSAandMGF1
        /// signers (RSASSA-PSS with MGF1 and matching hash).
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string RsaSignaturePadding { get; set; } = "PSS";

        /// <summary>
        /// Algorithm sunset rules in the format "AlgorithmSpec:YYYY-MM-DD".
        /// After the specified date the algorithm is forbidden. For example,
        /// "RSA-2048:2030-01-01" means RSA-2048 keys are forbidden after 1 Jan 2030. With
        /// <c>CA:</c> or <c>EndEntity:</c> before the algorithm, the rule applies to CA
        /// certificates or to end-entity certificates only
        /// (<see cref="ModularCA.Shared.Utils.AlgorithmSunsetRule"/>).
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public List<string> AlgorithmSunsetRules { get; set; } = new();

        /// <summary>
        /// Which key a form pre-selects and a request gets when it names none: <c>Classical</c>
        /// (the default, and what every version before 0.4.7 did) or <c>PostQuantum</c>, which is
        /// ML-DSA-65 for a new CA and for a server-generated key wherever the profile allows it.
        /// It is a default and not a rule: it applies whether or not <see cref="Enabled"/> is on,
        /// refuses nothing, and changes no profile, no existing CA and no certificate. The
        /// console's Web TLS certificate and the SSH CAs stay classical.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public DefaultKeyFamily DefaultKeyFamily { get; set; } = DefaultKeyFamily.Classical;

        /// <summary>
        /// Whether the scheduler's expired-certificate count (<c>CertExpireJob</c>) runs: it counts
        /// the certificates past their <c>NotAfter</c> that are not revoked and writes one audit
        /// entry with the count. It is the job's own switch and nothing else: turning it off stops
        /// only that count, and the certificate policy (<see cref="Enabled"/>) is enforced at
        /// issuance either way. Default true.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool ExpireCheckEnabled { get; set; } = true;

        /// <summary>
        /// Cron expression controlling when <c>CertExpireJob</c> counts the certificates that have
        /// passed their <c>NotAfter</c>; it revokes nothing. Default <c>0 1 * * *</c>, daily at
        /// 01:00 UTC.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string ExpireCheckSchedule { get; set; } = "0 1 * * *";
    }

    /// <summary>
    /// Configuration for the automatic certificate renewal engine.
    /// When enabled, certificates approaching expiration are automatically renewed
    /// by creating new CSR requests and optionally issuing them without admin approval.
    /// </summary>
    public class AutoRenewalConfig
    {
        /// <summary>Whether the automatic renewal engine is enabled.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = false;

        /// <summary>Cron expression for the renewal schedule. Default: daily at 4 AM UTC.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string Schedule { get; set; } = "0 4 * * *";

        /// <summary>Number of days before expiry to trigger automatic renewal.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public int RenewDaysBeforeExpiry { get; set; } = 30;

        /// <summary>
        /// When true, renewal requests are auto-issued without admin approval
        /// (unless the associated request profile explicitly requires approval).
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool AutoApprove { get; set; } = true;

        /// <summary>
        /// When <c>true</c> (the default) auto-renewal generates a
        /// fresh key pair for the renewed certificate instead of carrying forward the
        /// encrypted private-key blob from the original CSR request. Required by most
        /// cryptoperiod-rotation policies (NIST SP 800-57). Set to <c>false</c> to
        /// preserve the legacy "same key, new cert" behaviour for compatibility with
        /// devices that cannot rotate keys.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool RequireKeyRotation { get; set; } = true;
    }

    /// <summary>
    /// Configuration for the infrastructure integration API used by Terraform, Ansible,
    /// and other IaC tools. Authenticated via a static API key in the X-API-Key header.
    /// </summary>
    public class IntegrationApiConfig
    {
        /// <summary>Whether the integration API endpoints are enabled.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = false;

        /// <summary>
        /// Shared secret API key that clients must present in the X-API-Key header.
        /// Must be a strong, randomly generated value in production.
        /// </summary>
        [Setting(SettingClass.Secret, SettingReload.Live, Secret = SettingSecretKind.Hashed)]
        public string ApiKey { get; set; } = string.Empty;

        /// <summary>
        /// AUTH-06: optional space scope for the API key: a space id restricts the integration
        /// API to that space's CAs, <c>instance</c> to the instance's CAs (those in no space), and
        /// unset (the default) grants every CA. Requests targeting a CA outside the scope are
        /// rejected with 403. Any other value matches no CA. Read through <see cref="SpaceScope"/>.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string? SpaceId { get; set; }

        /// <summary>The parsed <see cref="SpaceId"/>.</summary>
        public Utils.IntegrationSpaceScope SpaceScope() => Utils.IntegrationSpaceScope.Parse(SpaceId);
    }

    /// <summary>
    /// Configuration for GitOps-style policy synchronization that imports
    /// profile definitions from YAML files into the database.
    /// </summary>
    public class PolicySyncConfig
    {
        /// <summary>Whether policy sync is enabled.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public bool Enabled { get; set; } = false;

        /// <summary>Directory path containing YAML policy files. Relative paths resolve from the application base directory.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string PolicyDirectory { get; set; } = "config/policies";

        /// <summary>Whether to automatically sync policies from the directory on application startup.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public bool SyncOnStartup { get; set; } = false;
    }

    /// <summary>
    /// Configuration for the Kubernetes cert-manager external issuer integration.
    /// When enabled, cert-manager can submit CSRs via the <c>/api/v1/integration/cert-manager/sign</c>
    /// endpoint, authenticated by a static API key in the <c>X-API-Key</c> header.
    /// </summary>
    public class CertManagerConfig
    {
        /// <summary>Whether the cert-manager integration endpoints are enabled.</summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public bool Enabled { get; set; } = false;

        /// <summary>
        /// Shared secret API key that cert-manager must present in the <c>X-API-Key</c> header.
        /// Must be a strong, randomly generated value in production.
        /// </summary>
        [Setting(SettingClass.Secret, SettingReload.Live, Secret = SettingSecretKind.Hashed)]
        public string ApiKey { get; set; } = string.Empty;

        /// <summary>
        /// Default certificate profile ID used when the signing request does not specify one.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public Guid? DefaultCertProfileId { get; set; }

        /// <summary>
        /// Default signing profile ID that determines which CA signs the certificates.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public Guid? DefaultSigningProfileId { get; set; }

        /// <summary>
        /// AUTH-06: optional space scope for the cert-manager API key: a space id restricts
        /// signing to that space's CAs, <c>instance</c> to the instance's CAs (those in no space),
        /// and unset (the default) allows every CA. Requests whose signing profile resolves to a
        /// CA outside the scope, or to no CA, are rejected with 403. Any other value matches no
        /// CA. Read through <see cref="SpaceScope"/>.
        /// </summary>
        [Setting(SettingClass.InstanceWide, SettingReload.Live)]
        public string? SpaceId { get; set; }

        /// <summary>The parsed <see cref="SpaceId"/>.</summary>
        public Utils.IntegrationSpaceScope SpaceScope() => Utils.IntegrationSpaceScope.Parse(SpaceId);
    }

    /// <summary>
    /// ICF-07 / ICF-08: optional Redis configuration for distributed cache and Data Protection
    /// keyring persistence. When <see cref="Enabled"/> is true, the runtime registers
    /// <c>AddStackExchangeRedisCache</c> and <c>PersistKeysToStackExchangeRedis</c> instead of
    /// the node-local in-process memory cache and filesystem keyring.
    /// </summary>
    public class RedisConfig
    {
        /// <summary>Whether Redis is used as the distributed cache and Data Protection backend.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public bool Enabled { get; set; } = false;

        /// <summary>StackExchange.Redis connection string (e.g. "redis:6379,password=secret").</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string ConnectionString { get; set; } = "localhost:6379";

        /// <summary>Key prefix for all cache entries. Prevents collisions in shared Redis instances.</summary>
        [Setting(SettingClass.HostLocal, SettingReload.Restart)]
        public string? InstanceName { get; set; } = "ModularCA:";
    }
}
