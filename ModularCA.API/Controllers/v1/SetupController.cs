using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Middleware;
using ModularCA.Bootstrap;
using ModularCA.Database;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;
using Serilog;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1;

/// <summary>
/// Unauthenticated setup wizard endpoints for initial system configuration.
/// All endpoints return 404 once the system has been configured (at least one CA exists).
/// Explicit <see cref="AllowAnonymousAttribute"/> so the global
/// <c>FallbackPolicy</c> does not block the wizard before the first user exists.
/// </summary>
[ApiController]
[Route("api/v1/setup")]
[AllowAnonymous]
[NodeRole(ProcessRole.Control)]
public class SetupController(ModularCADbContext db, IHostApplicationLifetime appLifetime, IServiceProvider serviceProvider) : ControllerBase
{
    /// <summary>
    /// Key for the cluster-wide advisory lock that serializes bootstrap across nodes.
    /// <para>
    /// PostgreSQL advisory locks are keyed by a 64-bit integer, not by a name, so this is a
    /// fixed arbitrary constant standing in for the string <c>modularca_bootstrap</c> the MySQL
    /// GET_LOCK call used. It only has to be stable and unlikely to collide with a key chosen by
    /// anything else sharing the cluster; it is written out literally rather than computed from
    /// a hash so that an operator reading <c>pg_locks</c> can match it against this line.
    /// </para>
    /// </summary>
    private const long BootstrapAdvisoryLockKey = 0x4D43_4142_4F4F_5401L;

    /// <summary>
    /// Process-wide serialization gate for <see cref="Initialize"/>.
    /// A second concurrent caller returns HTTP 409 Conflict immediately so two parallel
    /// POST bodies cannot both execute <c>BootstrapService.RunFromSetupRequest</c> and
    /// race each other's <c>EnsureDeleted</c> / <c>Migrate</c> / keystore writes. The
    /// MySQL advisory lock below layers defense-in-depth for multi-instance deployments.
    /// </summary>
    private static readonly System.Threading.SemaphoreSlim _initializeLock = new(1, 1);
    /// <summary>
    /// KC-11: Defense-in-depth network check. Even if the setup-mode middleware is
    /// misconfigured or bypassed, each endpoint rejects callers from outside the permitted
    /// networks directly. Loopback and private networks are permitted by default;
    /// <c>--setup-loopback-only</c> narrows that to loopback. Returns a 403 result when the
    /// caller is outside the permitted set, or null when access is allowed.
    /// <para>
    /// The network check is not the control that matters. Every caller, loopback included, must
    /// also present the one-time setup token below, which exists only on the server console.
    /// </para>
    /// Also validates the one-time setup token from the <c>X-Setup-Token</c> header, and refuses
    /// every caller when no token was minted at startup.
    /// </summary>
    private IActionResult? RejectNonLocalRequest()
    {
        var remoteIp = HttpContext.Connection.RemoteIpAddress;
        if (remoteIp == null) return null;

        // Always allow loopback
        if (IPAddress.IsLoopback(remoteIp) || remoteIp.Equals(IPAddress.IPv6Loopback))
        {
            // Still validate setup token even for loopback callers
            var tokenReject = RejectInvalidSetupToken();
            if (tokenReject != null) return tokenReject;
            return null;
        }

        // When --setup-local is set, also allow RFC 1918 private networks
        if (Startup.SetupNetworkMode.IsPrivateNetworkAllowed && IsRfc1918(remoteIp))
        {
            var tokenReject = RejectInvalidSetupToken();
            if (tokenReject != null) return tokenReject;
            return null;
        }

        var message = Startup.SetupNetworkMode.IsPrivateNetworkAllowed
            ? "Setup wizard is reachable from this machine and from private networks only. "
              + "Your address is neither."
            : "Setup wizard is restricted to this machine (--setup-loopback-only). "
              + "Restart without that flag to allow access from private networks.";
        return StatusCode(403, new { error = message });
    }

    /// <summary>
    /// Network-only check (no token required). Used by read-only informational endpoints
    /// like <c>/status</c> and <c>/fingerprint</c> that the setup UI needs to call before
    /// the operator has entered the setup token.
    /// </summary>
    private IActionResult? RejectNonLocalRequestNoToken()
    {
        var remoteIp = HttpContext.Connection.RemoteIpAddress;
        if (remoteIp == null) return null;
        if (IPAddress.IsLoopback(remoteIp) || remoteIp.Equals(IPAddress.IPv6Loopback))
            return null;
        if (Startup.SetupNetworkMode.IsPrivateNetworkAllowed && IsRfc1918(remoteIp))
            return null;

        var message = Startup.SetupNetworkMode.IsPrivateNetworkAllowed
            ? "Setup wizard is reachable from this machine and from private networks only. "
              + "Your address is neither."
            : "Setup wizard is restricted to this machine (--setup-loopback-only). "
              + "Restart without that flag to allow access from private networks.";
        return StatusCode(403, new { error = message });
    }

    /// <summary>The refusal on an instance that minted no setup token at startup.</summary>
    private const string NoSetupTokenError =
        "Setup is not available on this instance. To re-run setup, restart the service and use the setup token printed on its console.";

    /// <summary>
    /// KC-11: Validates the one-time setup token from the <c>X-Setup-Token</c> header.
    /// Returns a 403 result when the token is missing or invalid, 403 with an
    /// "expired" message once the TTL has elapsed, or null when valid. An instance that minted
    /// no token at startup refuses with 403 too.
    /// <para>
    /// Delegates to <see cref="Startup.SetupTokenHolder.ValidateToken"/> so the
    /// compare runs in constant time over UTF-8 bytes and the 30-minute TTL is
    /// enforced uniformly. Failed validations are logged at <c>Warning</c> level
    /// with the caller's IP so operators see the probe trail; the token value
    /// itself is never logged.
    /// </para>
    /// </summary>
    private IActionResult? RejectInvalidSetupToken()
    {
        var providedToken = HttpContext.Request.Headers["X-Setup-Token"].FirstOrDefault();
        var result = Startup.SetupTokenHolder.ValidateToken(providedToken);

        switch (result)
        {
            case Startup.SetupTokenHolder.ValidationResult.Valid:
                return null;

            case Startup.SetupTokenHolder.ValidationResult.NotInSetupMode:
                // No token was minted, so this process did not start in setup mode and did not
                // detect a needs-setup state at boot. This used to map to "allowed", on the
                // theory that a configured instance would never reach a setup endpoint. It could:
                // IsConfigured() answers false when the CertificateAuthorities table is empty or
                // missing, so an empty database restore or every CA soft-deleted re-opened
                // /initialize to any RFC 1918 address with no credential at all, and /initialize
                // deletes the keystores and re-points the database at caller-supplied
                // credentials. Recovery is still possible; it requires the token that startup
                // prints when it detects the state, which means console access.
                Log.Warning(
                    "Setup wizard: {Path} called from {CallerIp} on an instance that has no setup token; refusing.",
                    HttpContext.Request.Path, HttpContext.Connection.RemoteIpAddress);
                return StatusCode(403, new { error = NoSetupTokenError });

            case Startup.SetupTokenHolder.ValidationResult.Missing:
                Log.Warning(
                    "Setup wizard: missing X-Setup-Token from {CallerIp} on {Path}",
                    HttpContext.Connection.RemoteIpAddress, HttpContext.Request.Path);
                return StatusCode(403, new { error = "Setup token is required. Copy the token from the server console output." });

            case Startup.SetupTokenHolder.ValidationResult.Expired:
                Log.Warning(
                    "Setup wizard: expired setup token presented from {CallerIp} on {Path}",
                    HttpContext.Connection.RemoteIpAddress, HttpContext.Request.Path);
                return StatusCode(403, new { error = "Setup token has expired. Restart the server to generate a new token." });

            case Startup.SetupTokenHolder.ValidationResult.Invalid:
            default:
                Log.Warning(
                    "Setup wizard: invalid setup token presented from {CallerIp} on {Path}",
                    HttpContext.Connection.RemoteIpAddress, HttpContext.Request.Path);
                return StatusCode(403, new { error = "Invalid setup token." });
        }
    }

    /// <summary>
    /// True when the caller is on a network that cannot be routed from the internet.
    /// </summary>
    /// <remarks>
    /// Delegates to <see cref="PrivateNetwork.IsPrivate"/> rather than keeping a private copy:
    /// the startup banner classifies the setup bind with the same predicate, and a banner that
    /// says "reachable from RFC1918 networks" while this method disagrees is how the wizard
    /// came to advertise access it then refused.
    /// </remarks>
    private static bool IsRfc1918(IPAddress ip) => PrivateNetwork.IsPrivate(ip);

    /// <summary>
    /// The SHA-256 fingerprint of the setup listener's self-signed certificate, the value the server
    /// printed at boot, so the operator can compare the two before entering any credentials. Needs no
    /// setup token, only a caller on localhost (or a private network when allowed). 404 once the system
    /// is configured or when no fingerprint is held.
    /// </summary>
    [HttpGet("fingerprint")]
    [ProducesResponseType(typeof(SetupFingerprintResult), 200)]
    public IActionResult GetSetupFingerprint()
    {
        var rejected = RejectNonLocalRequestNoToken();
        if (rejected != null) return rejected;

        if (IsConfigured())
            return NotFound();

        var fingerprint = ModularCA.API.Startup.SetupCertFingerprintHolder.GetFingerprint();
        if (string.IsNullOrWhiteSpace(fingerprint))
            return NotFound();

        return Ok(new { fingerprint, algorithm = "SHA-256" });
    }

    /// <summary>
    /// Checks the setup token the operator entered in the first-run wizard.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The wizard's first step. The server prints a one-time setup token on its console when it
    /// starts in setup mode; the operator copies it into the wizard, which sends it in the
    /// <c>X-Setup-Token</c> header here and on every later setup call. The token is good for 30
    /// minutes from startup; restarting the server makes a new one.
    /// </para>
    /// <para>
    /// Answers 200 with <c>valid</c> true for the right token, and 403 with <c>valid</c> false and
    /// <c>error</c> when it is missing, wrong or expired. An instance that minted no token at
    /// startup (one that found nothing to set up then) answers 403 with <c>valid</c> false whatever
    /// is sent, as every other setup call refuses there; restarting the service mints one when
    /// setup is needed. Each check is written to the server log with the caller's address, never the
    /// token. At most 10 attempts per address in 5 minutes, then 429.
    /// </para>
    /// <para>
    /// Reachable only from the server itself or a private network (only from the server itself when
    /// it was started with <c>--setup-loopback-only</c>): 403 from anywhere else. 404 once setup has
    /// finished and the instance is configured.
    /// </para>
    /// </remarks>
    [HttpGet("validate-token")]
    [ProducesResponseType(typeof(SetupTokenCheckResult), 200)]
    public IActionResult ValidateToken()
    {
        // Network check without token validation — we validate the token explicitly below
        var remoteIp = HttpContext.Connection.RemoteIpAddress;
        if (remoteIp != null
            && !IPAddress.IsLoopback(remoteIp)
            && !remoteIp.Equals(IPAddress.IPv6Loopback)
            && !(Startup.SetupNetworkMode.IsPrivateNetworkAllowed && IsRfc1918(remoteIp)))
        {
            var message = Startup.SetupNetworkMode.IsPrivateNetworkAllowed
                ? "Setup wizard is only accessible from localhost or private networks."
                : "Setup wizard is only accessible from localhost. Use --setup-local to allow private network access.";
            return StatusCode(403, new { error = message });
        }

        if (IsConfigured())
            return NotFound();

        var providedToken = HttpContext.Request.Headers["X-Setup-Token"].FirstOrDefault();
        var result = Startup.SetupTokenHolder.ValidateToken(providedToken);

        switch (result)
        {
            case Startup.SetupTokenHolder.ValidationResult.NotInSetupMode:
                // No token was minted at startup, so every other setup call refuses; so does this one.
                Log.Warning(
                    "Setup wizard: validate-token called from {CallerIp} on an instance that has no setup token; refusing.",
                    remoteIp);
                return StatusCode(403, new { valid = false, error = NoSetupTokenError });

            case Startup.SetupTokenHolder.ValidationResult.Valid:
                Log.Information(
                    "Setup wizard: validate-token SUCCEEDED from {CallerIp}",
                    remoteIp);
                return Ok(new { valid = true });

            case Startup.SetupTokenHolder.ValidationResult.Expired:
                Log.Warning(
                    "Setup wizard: validate-token FAILED (expired) from {CallerIp}",
                    remoteIp);
                return StatusCode(403, new { valid = false, error = "Setup token has expired. Restart the server to generate a new token." });

            case Startup.SetupTokenHolder.ValidationResult.Missing:
                Log.Warning(
                    "Setup wizard: validate-token FAILED (missing) from {CallerIp}",
                    remoteIp);
                return StatusCode(403, new { valid = false, error = "Setup token is required." });

            case Startup.SetupTokenHolder.ValidationResult.Invalid:
            default:
                Log.Warning(
                    "Setup wizard: validate-token FAILED (invalid) from {CallerIp}",
                    remoteIp);
                return StatusCode(403, new { valid = false, error = "Invalid setup token." });
        }
    }

    /// <summary>
    /// Returns which step of the first-run wizard the instance is at.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The wizard calls this when it opens, before the operator has entered the setup token, so it
    /// needs none. The answer has <c>configured</c> (always false here), <c>step</c>, and the
    /// fields <c>databaseConnected</c>, <c>needsDbConfig</c> and <c>staleDb</c> that
    /// <c>step</c> is made from. <c>step</c> is <c>database</c> until the database administrator
    /// credentials are saved (<c>databaseConnected</c> true means they are saved, not that a
    /// connection was made; <c>needsDbConfig</c> is its opposite), then
    /// <c>stale-db-recovery</c> when the application database still holds CAs of an earlier
    /// installation while this one has no configuration file (<c>staleDb</c> true; the
    /// recovery is <c>POST /api/v1/setup/database/drop</c>), and otherwise <c>bootstrap</c>, the
    /// step that creates the CAs and the administrator.
    /// </para>
    /// <para>
    /// Reachable only from the server itself or a private network (only from the server itself when
    /// it was started with <c>--setup-loopback-only</c>): 403 from anywhere else. 404 once setup has
    /// finished and the instance is configured.
    /// </para>
    /// </remarks>
    [HttpGet("status")]
    [ProducesResponseType(typeof(SetupStatusResult), 200)]
    public IActionResult GetStatus()
    {
        // Status is a read-only informational endpoint — no token required.
        // The setup UI calls this on mount before the operator enters the token.
        var rejected = RejectNonLocalRequestNoToken();
        if (rejected != null) return rejected;

        if (IsConfigured())
            return NotFound();

        var setupDbPath = Path.Combine(AppContext.BaseDirectory, "config", "setup-database.yaml");
        var hasSetupDbConfig = System.IO.File.Exists(setupDbPath);

        bool hasRootCreds = false;
        if (hasSetupDbConfig)
        {
            try
            {
                var setupDb = YamlSetupDatabaseLoader.Load(setupDbPath);
                hasRootCreds = setupDb != null && !string.IsNullOrWhiteSpace(setupDb.SqlRoot.Password);
            }
            catch (Exception ex)
            {
                Log.Warning(ex, "Setup wizard GetStatus: setup-database.yaml failed to load");
            }
        }

        var staleDb = HasStaleDatabaseState();

        // Log the full probe detail to Serilog so the underlying state is
        // auditable server-side. The HTTP response keeps the backwards-compatible fields the
        // setup SPA reads, but the setup listener is loopback-only by default (Critical #2),
        // so the detail is only visible to a caller who is already on the host — a far
        // smaller asset-enumeration surface than the original 0.0.0.0 bind exposed.
        Log.Debug(
            "Setup status probe: hasRootCreds={HasRootCreds} staleDb={StaleDb} hasSetupDbConfig={HasSetupDbConfig}",
            hasRootCreds, staleDb, hasSetupDbConfig);

        string step = !hasRootCreds ? "database" : (staleDb ? "stale-db-recovery" : "bootstrap");
        return Ok(new
        {
            configured = false,
            databaseConnected = hasRootCreds,
            needsDbConfig = !hasRootCreds,
            staleDb,
            step,
        });
    }

    /// <summary>
    /// Drops the application database, and on request the audit database, so the first-run wizard
    /// can start over after an earlier installation.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The wizard's recovery step, offered when the status read answers
    /// <c>stale-db-recovery</c>: the application database still holds CAs of an earlier
    /// installation, and this one has no configuration yet. Drops the databases named in the
    /// settings saved by <c>POST /api/v1/setup/database/save</c>, with the database administrator
    /// credentials saved there. The optional body
    /// <c>{ "wipeAudit": true }</c> drops the audit database too, erasing the earlier
    /// installation's audit history; without it, or without a body, the audit database is kept,
    /// as a command-line reset keeps it without <c>--wipe-audit</c>. Sessions still attached to
    /// a database are ended so the drop can go through.
    /// </para>
    /// <para>
    /// Needs the setup token in the <c>X-Setup-Token</c> header (403 when missing, wrong or
    /// expired, and on an instance that did not start in setup mode), from the server itself or a
    /// private network (403 otherwise). 404 once the instance is configured. 400 when no database
    /// administrator credentials are saved. 500 when the drop fails; the cause goes to the server
    /// log. Answers 200 with <c>dropped</c> (the databases dropped), <c>auditKept</c> and
    /// <c>message</c>.
    /// </para>
    /// </remarks>
    /// <param name="request">Whether to drop the audit database as well; optional.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("database/drop")]
    [ProducesResponseType(typeof(SetupDropDatabasesResult), 200)]
    public IActionResult DropDatabases(
        [FromBody(EmptyBodyBehavior = Microsoft.AspNetCore.Mvc.ModelBinding.EmptyBodyBehavior.Allow)] SetupDropDatabasesRequest? request = null)
    {
        var rejected = RejectNonLocalRequest();
        if (rejected != null) return rejected;

        if (IsConfigured())
            return NotFound();

        var setupDbPath = Path.Combine(AppContext.BaseDirectory, "config", "setup-database.yaml");
        if (!System.IO.File.Exists(setupDbPath))
            return BadRequest(new { error = "Root database credentials are not available. Provide them via /api/v1/setup/database/save first." });

        var setupDb = YamlSetupDatabaseLoader.Load(setupDbPath);
        if (setupDb == null || string.IsNullOrWhiteSpace(setupDb.SqlRoot.Password))
            return BadRequest(new { error = "Root database password is missing from setup-database.yaml." });

        try
        {
            // Connects to the maintenance database: PostgreSQL will not drop a database from a
            // session attached to it, and a connection has to name some database.
            var rootConnStr = PostgresConnection.BuildMaintenance(
                setupDb.SqlRoot.Host, setupDb.SqlRoot.Port, setupDb.SqlRoot.Username,
                setupDb.SqlRoot.Password, setupDb.SqlRoot.SslMode);
            using var conn = new Npgsql.NpgsqlConnection(rootConnStr);
            conn.Open();

            var wipeAudit = request?.WipeAudit == true;
            var dropped = new List<string>();
            foreach (var schema in DatabasesToDrop(setupDb.SqlApp.Database, setupDb.SqlAudit.Database, wipeAudit))
            {
                using var cmd = conn.CreateCommand();
                // WITH (FORCE) terminates sessions still attached to the database. Without it a
                // single leftover connection from the failed install this recovery flow exists
                // to clean up turns the drop into an error the operator cannot act on.
                cmd.CommandText = $"DROP DATABASE IF EXISTS {PostgresConnection.QuoteIdentifier(schema)} WITH (FORCE)";
                cmd.ExecuteNonQuery();
                dropped.Add(schema);
            }

            // Force the SetupRedirectMiddleware cache to refresh on the next request so the
            // wizard transitions out of the stale-state banner without needing a restart.
            ModularCA.API.Middleware.SetupRedirectMiddleware.InvalidateCache();

            Log.Warning(
                "Setup wizard: database DROP executed from {CallerIp} — dropped schemas: {Schemas}; audit database {AuditOutcome}",
                HttpContext.Connection.RemoteIpAddress, dropped, wipeAudit ? "erased" : "kept");
            var kept = wipeAudit || string.IsNullOrWhiteSpace(setupDb.SqlAudit.Database)
                ? string.Empty
                : $" The audit database '{setupDb.SqlAudit.Database}' was kept, with its history.";
            return Ok(new { dropped, auditKept = !wipeAudit, message = $"Dropped {dropped.Count} database(s).{kept} You can now continue with setup." });
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Setup wizard recovery: failed to drop databases");
            return StatusCode(500, new { error = "Failed to drop databases. See server logs for details." });
        }
    }

    /// <summary>
    /// The databases the stale-state recovery drops: the application database, and the audit
    /// database only when <paramref name="wipeAudit"/> is set and it is a different database.
    /// Blank names are skipped.
    /// </summary>
    /// <param name="appDatabase">The application database name.</param>
    /// <param name="auditDatabase">The audit database name.</param>
    /// <param name="wipeAudit">Whether audit history is to be erased.</param>
    public static IReadOnlyList<string> DatabasesToDrop(string? appDatabase, string? auditDatabase, bool wipeAudit)
    {
        var names = new List<string>();
        if (!string.IsNullOrWhiteSpace(appDatabase))
            names.Add(appDatabase);
        if (wipeAudit && !string.IsNullOrWhiteSpace(auditDatabase) && !names.Contains(auditDatabase))
            names.Add(auditDatabase);
        return names;
    }

    /// <summary>
    /// Detects "stale DB" condition: the previous install left CertificateAuthorities rows behind
    /// but config.yaml is missing (fresh install on disk). Used by the wizard to surface the
    /// recovery flow without forcing the operator to drop to a CLI. Uses a raw NpgsqlConnection
    /// to avoid EF Core logging stack traces on connection failure.
    /// </summary>
    private bool HasStaleDatabaseState()
    {
        var configPath = Path.Combine(AppContext.BaseDirectory, "config", "config.yaml");
        if (System.IO.File.Exists(configPath))
            return false;

        var connStr = db.Database.GetConnectionString() ?? "";
        if (connStr.Contains("setup-placeholder", StringComparison.OrdinalIgnoreCase))
            return false;

        try
        {
            using var conn = new Npgsql.NpgsqlConnection(connStr);
            conn.Open();

            // to_regclass returns null when the table is absent — the PostgreSQL equivalent of
            // the information_schema count this replaces, and it needs no database name because
            // a session only ever sees one database. The identifier is quoted because EF created
            // the table with that casing and PostgreSQL lower-cases unquoted names.
            using var tableCheck = conn.CreateCommand();
            tableCheck.CommandText = """SELECT to_regclass('public."CertificateAuthorities"')""";
            if (tableCheck.ExecuteScalar() is null or DBNull)
                return false;

            // IsDeleted is a real boolean here rather than MySQL's tinyint(1), so the test is
            // against FALSE rather than against 0.
            using var caCheck = conn.CreateCommand();
            caCheck.CommandText = """SELECT EXISTS(SELECT 1 FROM public."CertificateAuthorities" WHERE "IsDeleted" = FALSE)""";
            return caCheck.ExecuteScalar() is bool found && found;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Tests the PostgreSQL administrator credentials the operator entered in the first-run
    /// wizard, and whether the application database already exists.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The wizard's database step, before the credentials are saved. The body has the server's
    /// <c>rootHost</c> and <c>rootPort</c>, the administrator's <c>rootUsername</c> and
    /// <c>rootPassword</c>, <c>sslMode</c> (TLS to the server; a value that cannot be read is
    /// taken as <c>Require</c>) and <c>appDatabase</c>, the name the application database will
    /// have; the other fields of the save call are ignored here. The connection attempt waits at
    /// most 5 seconds.
    /// </para>
    /// <para>
    /// Answers 200 with <c>connected</c> true and <c>databaseExists</c>, or 200 with
    /// <c>connected</c> false and a fixed <c>error</c> when the connection fails: the cause goes to
    /// the server log only. 400 with the same fixed answer for a host that is not a DNS name or an
    /// IP address, a port outside 1 to 65535, or a user name other than 1 to 64 letters, digits,
    /// dots, hyphens and underscores.
    /// </para>
    /// <para>
    /// Needs the setup token in the <c>X-Setup-Token</c> header (403 when missing, wrong or
    /// expired, and on an instance that did not start in setup mode), from the server itself or a
    /// private network (403 otherwise). 404 once the instance is configured, so nobody can probe
    /// database servers through a configured instance. At most 5 attempts per address in 5
    /// minutes, then 429.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("database/test")]
    public IActionResult TestDatabaseConnection([FromBody] SetupDatabase dbConfig)
    {
        var rejected = RejectNonLocalRequest();
        if (rejected != null) return rejected;

        if (IsConfigured())
            return NotFound();

        // Validate all operator-controlled fields before they touch
        // the connection string builder. The builder does its own escaping, but validating
        // shape here also blocks SSRF shenanigans via exotic hosts and keeps errors uniform.
        if (dbConfig == null)
            return BadRequest(new { connected = false, error = "connection failed" });

        if (!SetupInputValidation.IsValidHost(dbConfig.RootHost))
            return BadRequest(new { connected = false, error = "connection failed" });

        if (dbConfig.RootPort < 1 || dbConfig.RootPort > 65535)
            return BadRequest(new { connected = false, error = "connection failed" });

        if (!SetupInputValidation.IsValidUsername(dbConfig.RootUsername))
            return BadRequest(new { connected = false, error = "connection failed" });

        try
        {
            // Honor the operator-selected TLS mode when probing the server.
            // Unparseable values clamp back to Require so a typo can't silently disable TLS.
            var builder = new Npgsql.NpgsqlConnectionStringBuilder(
                PostgresConnection.BuildMaintenance(
                    dbConfig.RootHost, dbConfig.RootPort, dbConfig.RootUsername,
                    dbConfig.RootPassword ?? string.Empty, dbConfig.SslMode))
            {
                Timeout = 5,
            };

            using var conn = new Npgsql.NpgsqlConnection(builder.ConnectionString);
            conn.Open();

            // Check if the app database already exists
            using var cmd = new Npgsql.NpgsqlCommand("SELECT 1 FROM pg_database WHERE datname = @dbName", conn);
            cmd.Parameters.AddWithValue("dbName", dbConfig.AppDatabase);
            var exists = cmd.ExecuteScalar() != null;

            Log.Warning(
                "Setup wizard: database connection test succeeded from {CallerIp} — host={Host} port={Port} user={User} appDb={AppDatabase} dbExists={DbExists}",
                HttpContext.Connection.RemoteIpAddress, dbConfig.RootHost, dbConfig.RootPort, dbConfig.RootUsername, dbConfig.AppDatabase, exists);

            return Ok(new { connected = true, databaseExists = exists });
        }
        catch (Exception ex)
        {
            // Never leak ex.Message to the unauthenticated caller — it may contain the
            // resolved host, the port, or driver internals. Log the full detail server-side.
            Log.Warning(ex,
                "Setup wizard: database connection test FAILED from {CallerIp} — host={Host} port={Port} user={User}",
                HttpContext.Connection.RemoteIpAddress, dbConfig.RootHost, dbConfig.RootPort, dbConfig.RootUsername);
            return Ok(new { connected = false, error = "connection failed" });
        }
    }

    /// <summary>
    /// Returns the choices and starting values the first-run wizard offers.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer has <c>algorithms</c>, <c>keySizes</c> and <c>signatureAlgorithms</c> (the lists
    /// the profiles setup creates start with); <c>defaultRootCa</c> (RSA 4096, 10 years);
    /// <c>defaultFeatures</c> (CRL and OCSP on, the enrollment protocols off);
    /// <c>defaultWebTlsCertificate</c>, the console's own TLS certificate; and
    /// <c>unverifiableChainAlgorithms</c>, which of Ed25519 and Ed448, as a root key, would give
    /// chains this host cannot check.
    /// </para>
    /// <para>
    /// The TLS certificate's SANs start with <c>localhost</c> and <c>127.0.0.1</c>, and add the
    /// server's own host name and the address the operator opened the wizard at (as
    /// <c>IP:</c> for an address, <c>DNS:</c> for a name), so the certificate matches it; its
    /// common name becomes the first of those DNS names other than <c>localhost</c>. The operator
    /// may remove any of them: setup uses the list it is sent.
    /// </para>
    /// <para>
    /// Needs the setup token in the <c>X-Setup-Token</c> header (403 when missing, wrong or
    /// expired, and on an instance that did not start in setup mode), from the server itself or a
    /// private network (403 otherwise). 404 once the instance is configured.
    /// </para>
    /// </remarks>
    [HttpGet("defaults")]
    [ProducesResponseType(typeof(SetupDefaultsResponse), 200)]
    public IActionResult GetDefaults()
    {
        var rejected = RejectNonLocalRequest();
        if (rejected != null) return rejected;

        if (IsConfigured())
            return NotFound();

        var webTlsDefaults = new SetupWebTlsCertificate();
        try
        {
            // Seed SAN defaults from the operator's actual hostnames.
            var sans = new List<string>(webTlsDefaults.Sans);

            var hostName = System.Net.Dns.GetHostName();
            if (!string.IsNullOrWhiteSpace(hostName))
            {
                var candidate = $"DNS:{hostName}";
                if (!sans.Contains(candidate, StringComparer.OrdinalIgnoreCase))
                    sans.Add(candidate);
            }

            var requestHost = Request?.Host.Host;
            if (!string.IsNullOrWhiteSpace(requestHost))
            {
                // Distinguish IP literals from DNS names — wizard hostnames commonly arrive
                // as IP addresses when the operator navigated by IP. Put the IP under IP:,
                // the DNS name under DNS:.
                var prefix = System.Net.IPAddress.TryParse(requestHost, out _) ? "IP:" : "DNS:";
                var candidate = $"{prefix}{requestHost}";
                if (!sans.Contains(candidate, StringComparer.OrdinalIgnoreCase))
                    sans.Add(candidate);
            }

            webTlsDefaults.Sans = sans;

            // Also pre-fill the CommonName from the primary DNS SAN if the default placeholder
            // is still "modularca.local" — matches what the operator is likely to pick anyway.
            if (string.Equals(webTlsDefaults.CommonName, "modularca.local", StringComparison.OrdinalIgnoreCase))
            {
                var firstDns = sans
                    .Where(s => s.StartsWith("DNS:", StringComparison.OrdinalIgnoreCase))
                    .Select(s => s.Substring(4))
                    .FirstOrDefault(s => !string.Equals(s, "localhost", StringComparison.OrdinalIgnoreCase));
                if (!string.IsNullOrWhiteSpace(firstDns))
                    webTlsDefaults.CommonName = firstDns;
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Setup wizard GetDefaults: failed to populate SAN defaults from host");
        }

        var defaults = new SetupDefaultsResponse
        {
            // The lists the profiles are seeded with, so the three never drift apart.
            Algorithms = [.. KeyAlgorithmPolicy.SeededKeyAlgorithms],
            KeySizes = [.. KeyAlgorithmPolicy.SeededKeySizes],
            SignatureAlgorithms = [.. KeyAlgorithmPolicy.SeededSignatureAlgorithms],
            DefaultRootCa = new SetupRootCa
            {
                Algorithm = "RSA",
                KeySize = "4096",
                ValidityYears = 10
            },
            DefaultFeatures = new SetupFeatures(),
            DefaultWebTlsCertificate = webTlsDefaults,
            UnverifiableChainAlgorithms = [.. new[] { "Ed25519", "Ed448" }.Where(name => !PlatformChainBuild.Verifies(name))]
        };

        return Ok(defaults);
    }

    /// <summary>
    /// Saves the database settings the operator entered in the first-run wizard, and restarts the
    /// server so it uses them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The wizard's database step, after the test call. The body has <c>rootHost</c>,
    /// <c>rootPort</c>, <c>rootUsername</c> and <c>rootPassword</c> (a PostgreSQL administrator
    /// that setup uses to create the databases and their accounts), <c>sslMode</c> (a value that
    /// cannot be read is saved as <c>Require</c>), <c>appDatabase</c> and <c>appUsername</c>,
    /// and <c>auditDatabase</c> and <c>auditUsername</c>. The settings are written to the server's
    /// setup settings file, readable by the server's own account only where the platform allows
    /// it (on Windows the server log asks the operator to restrict it).
    /// </para>
    /// <para>
    /// Answers 200 with <c>restarting</c> true and a message, then stops the server once the answer
    /// is sent, for its service manager to start it again; the wizard waits for it to come back and
    /// goes on with <c>POST /api/v1/setup/initialize</c>. 400 when <c>rootPassword</c> is empty.
    /// </para>
    /// <para>
    /// Needs the setup token in the <c>X-Setup-Token</c> header (403 when missing, wrong or
    /// expired, and on an instance that did not start in setup mode), from the server itself or a
    /// private network (403 otherwise). 404 once the instance is configured, and also as soon as
    /// the database holds a CA, so the settings cannot be rewritten while a finished setup shuts
    /// down. At most 3 attempts per address in 10 minutes, then 429.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("database/save")]
    [ProducesResponseType(typeof(SetupDatabaseSavedResult), 200)]
    public IActionResult SaveDatabaseCredentials([FromBody] SetupDatabase dbConfig)
    {
        var rejected = RejectNonLocalRequest();
        if (rejected != null) return rejected;

        if (IsConfigured())
            return NotFound();

        // Defense-in-depth — also refuse if any CA row is present, since
        // IsConfigured() also checks the on-disk config.yaml which may still be missing during
        // a late-stage race after a successful Initialize. The DB is the authoritative state.
        try
        {
            if (db.Database.CanConnect() && db.CertificateAuthorities.Any())
                return NotFound();
        }
        catch
        {
            // DB unreachable — the normal setup-mode state, allow the save to proceed.
        }

        if (string.IsNullOrWhiteSpace(dbConfig.RootPassword))
            return BadRequest(new { error = "Root password is required." });

        var setupDbPath = Path.Combine(AppContext.BaseDirectory, "config", "setup-database.yaml");

        // Normalize the selected TLS mode before persisting so downstream consumers never have
        // to re-validate. Unparseable values clamp back to Require so a typo can't silently
        // disable TLS.
        var selectedSslMode = PostgresConnection.ParseSslMode(dbConfig.SslMode).ToString();

        var config = new YamlSetupDatabaseLoader.SetupDatabaseConfig
        {
            SqlRoot = new YamlSetupDatabaseLoader.SqlConnectionConfig
            {
                Host = dbConfig.RootHost,
                Port = dbConfig.RootPort,
                Username = dbConfig.RootUsername,
                Password = dbConfig.RootPassword,
                Database = dbConfig.AppDatabase,
                SslMode = selectedSslMode
            },
            SqlApp = new YamlSetupDatabaseLoader.SqlConnectionConfig
            {
                Host = dbConfig.RootHost,
                Port = dbConfig.RootPort,
                Username = dbConfig.AppUsername,
                Database = dbConfig.AppDatabase,
                SslMode = selectedSslMode
            },
            SqlAudit = new YamlSetupDatabaseLoader.SqlConnectionConfig
            {
                Host = dbConfig.RootHost,
                Port = dbConfig.RootPort,
                Username = dbConfig.AuditUsername,
                Database = dbConfig.AuditDatabase,
                SslMode = selectedSslMode
            }
        };

        YamlSetupDatabaseLoader.Write(setupDbPath, config);

        // ICF-10: Attempt to tighten file permissions on the credentials file.
        // On Linux/macOS (.NET 7+), restrict to owner-only read/write. On Windows
        // the API is unavailable, so we catch and log a reminder instead.
        try
        {
#pragma warning disable CA1416 // Platform compatibility — guarded by PlatformNotSupportedException catch
            System.IO.File.SetUnixFileMode(setupDbPath,
                System.IO.UnixFileMode.UserRead | System.IO.UnixFileMode.UserWrite);
#pragma warning restore CA1416
        }
        catch (PlatformNotSupportedException)
        {
            Log.Warning(
                "ICF-10: setup-database.yaml contains database credentials. " +
                "On Windows, automatic file ACL tightening is not supported. " +
                "Please manually restrict access to: {Path}", setupDbPath);
        }
        catch (Exception permEx)
        {
            Log.Warning(permEx,
                "ICF-10: Failed to set restrictive file permissions on {Path}. " +
                "This file contains database credentials — ensure it is not world-readable.", setupDbPath);
        }

        Log.Warning(
            "Setup wizard: database credentials saved from {CallerIp} — host={Host} port={Port} rootUser={RootUser} appUser={AppUser} appDb={AppDatabase} auditUser={AuditUser} auditDb={AuditDatabase}. Application will restart.",
            HttpContext.Connection.RemoteIpAddress, dbConfig.RootHost, dbConfig.RootPort,
            dbConfig.RootUsername, dbConfig.AppUsername, dbConfig.AppDatabase,
            dbConfig.AuditUsername, dbConfig.AuditDatabase);

        // Stop Kestrel AFTER the response has flushed so the client
        // receives the JSON body, then the listener closes without the previous 500 ms
        // window where new unauthenticated setup requests could slip through.
        HttpContext.Response.OnCompleted(() =>
        {
            appLifetime.StopApplication();
            return Task.CompletedTask;
        });

        return Ok(new { message = "Database credentials saved. Application is restarting — retry setup after a few seconds.", restarting = true });
    }

    /// <summary>
    /// Runs the first-run setup: creates the databases, the root CA, the Issuing CA and the first
    /// administrator, then restarts the server into normal operation.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The wizard's last step. The body has the sections <c>organization</c> (<c>name</c>, the
    /// first space, required), <c>rootCa</c> (<c>commonName</c> required, the subject, key
    /// algorithm and size, validity in years), <c>issuingCa</c> (whether to make one under the
    /// root, its name, key and validity; left out, it is made with its defaults), <c>admin</c>
    /// (<c>username</c>, <c>password</c>, <c>email</c>, and <c>multipleAdministrators</c>,
    /// required), <c>features</c> (CRL, OCSP and the enrollment protocols to switch on),
    /// <c>webTlsCertificate</c> (the console's own TLS certificate), <c>database</c>,
    /// <c>security</c>, <c>network</c>, and <c>pqcOnly</c>. With no database administrator
    /// password in <c>database</c>, the settings saved by
    /// <c>POST /api/v1/setup/database/save</c> are used, all of them.
    /// </para>
    /// <para>
    /// <c>admin.multipleAdministrators</c> false starts key ceremonies off for the instance and the
    /// first space and lets an administrator approve their own requests; true starts ceremonies on
    /// and self-approval off. <c>pqcOnly</c> true starts the instance in PQC Only mode: an explicit
    /// classical default key family, a root key that is not post-quantum, a TLS key that is neither
    /// post-quantum nor RSA or ECDSA, and SCEP or MSAE switched on are refused, and a root key left
    /// out is ML-DSA-65.
    /// </para>
    /// <para>
    /// Refused with 400 before anything is created: a missing organization name, root CA common
    /// name or <c>admin.multipleAdministrators</c>; a root CA name or label the system signing CA
    /// already has; a root CA name with a comma; a section sent as null; an RSA root key under 3072
    /// bits; an Issuing CA setup could not make; what PQC Only refuses (with its <c>MCA-POL</c>
    /// code); an administrator password the default password policy refuses; a TLS SAN other than
    /// <c>DNS:</c> or <c>IP:</c>, an unusable TLS subject, or a SAN list none of whose entries
    /// matches the address the operator opened the wizard at; and no database administrator
    /// password, given or saved.
    /// </para>
    /// <para>
    /// Answers 200 with <c>success</c>, <c>message</c>, <c>adminUsername</c>,
    /// <c>rootCaName</c>, <c>rootCaLabel</c>, <c>rootCaSha256Fingerprint</c>,
    /// <c>issuingCaName</c> and <c>warnings</c>; <c>adminPassword</c> is always null. The setup
    /// endpoints close at once, and the server stops once the answer is sent, for its service
    /// manager to start it again configured. 500 with <c>success</c> false and a message carrying a
    /// correlation id when setup fails; the details go to the server log. 409 while another setup
    /// runs, on this server or on another one sharing the database server.
    /// </para>
    /// <para>
    /// Needs the setup token in the <c>X-Setup-Token</c> header (403 when missing, wrong or
    /// expired, and on an instance that did not start in setup mode), from the server itself or a
    /// private network (403 otherwise). 404 once the instance is configured. At most 3 attempts
    /// per address in 10 minutes, then 429.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("initialize")]
    [ProducesResponseType(typeof(SetupResponse), 200)]
    public IActionResult Initialize([FromBody] SetupRequest request)
    {
        var rejected = RejectNonLocalRequest();
        if (rejected != null) return rejected;

        // Fast path rejection: cache-level check so we don't block on the semaphore
        // once setup has completed. Re-check inside the critical section.
        if (IsConfigured())
            return NotFound();

        // Process-wide gate. 0 ms wait — the second caller must
        // return 409 immediately so impatient double-clicks on the wizard never both run.
        if (!_initializeLock.Wait(0))
            return Conflict(new { error = "Setup initialization is already in progress. Refresh the page in a few seconds." });

        try
        {
            // Re-check under the lock — a concurrent caller may have completed first.
            if (IsConfigured())
                return NotFound();

            // Validate required fields
            if (string.IsNullOrWhiteSpace(request.Organization.Name))
                return BadRequest(new { error = "Organization name is required." });
            if (string.IsNullOrWhiteSpace(request.RootCa.CommonName))
                return BadRequest(new { error = "Root CA Common Name is required." });
            if (request.Admin?.MultipleAdministrators == null)
                return BadRequest(new { error = "Say whether more than one person will administer this CA (admin.multipleAdministrators: true or false). It decides whether key ceremonies start on." });
            if (CaNameClashesWithSystemCa(request.RootCa.CommonName))
                return BadRequest(new { error = "The Root CA Common Name is taken by the system signing CA, whose name and label are reserved. CA names and labels are unique across the instance; choose another." });
            try
            {
                ModularCA.Bootstrap.BootstrapCertCreator.EnsureRootLabelUsable(request.RootCa.CommonName);
                // An empty section (an "issuingCa": null among them) is refused before it is read.
                if (request.PqcOnly || request.IssuingCa is null)
                    ModularCA.Bootstrap.BootstrapInputSections.EnsureSetupSectionsPresent(request);
                // PQC Only: its refusals, then its defaults (a root key left out is ML-DSA-65).
                ModularCA.Bootstrap.PqcOnlySetup.PrepareSetupRequest(request);
                // A new CA's RSA key is at least 3072 bits; refused before anything is built.
                ModularCA.Bootstrap.BootstrapCertCreator.EnsureRootKeyAcceptable(
                    request.RootCa.Algorithm,
                    ModularCA.Shared.Models.Setup.SetupKeySizeParser.ParseToInt(request.RootCa.Algorithm, request.RootCa.KeySize));
                // A root name with a comma, and an Issuing CA setup could not make.
                ModularCA.Bootstrap.BootstrapCertCreator.EnsureCommonNameUsable("root CA", request.RootCa.CommonName, "rootCa.commonName");
                var issuingPlan = ModularCA.Bootstrap.BootstrapIssuingCa.PlanFrom(request);
                ModularCA.Bootstrap.BootstrapIssuingCa.EnsureUsable(issuingPlan, request.RootCa.CommonName, request.PqcOnly, "issuingCa.",
                    request.RootCa.ValidityYears);
                Log.Information("Setup wizard: Issuing CA {IssuingCaName} requested under root {RootCaCN}",
                    issuingPlan?.CommonName ?? "(none)", request.RootCa.CommonName);
            }
            catch (ModularCA.Shared.Errors.RequestValidationException ex)
            {
                return BadRequest(new { error = string.IsNullOrEmpty(ex.Remediation) ? ex.Message : $"{ex.Message} {ex.Remediation}", code = ex.Code });
            }

            // Check the administrator password against the policy BEFORE any destructive setup
            // work begins. BootstrapService validates it too, authoritatively, against the policy
            // row it has just seeded — but by then the databases and keystores exist, and the
            // failure surfaces to the wizard as an opaque correlation id. Rejecting here gives
            // the operator a message they can act on and leaves nothing half-built.
            //
            // setupui validates the same rule in the browser. That is a convenience, not a
            // control: this endpoint is reachable directly with the setup token.
            if (!string.IsNullOrWhiteSpace(request.Admin?.Password))
            {
                // Validated against the defaults, because SeedPasswordPolicy has not run yet —
                // these ARE the values it is about to write. Same validator the runtime uses on
                // every password change, so the wizard cannot accept something the system would
                // later refuse.
                var errors = ModularCA.Auth.Services.PasswordPolicyService.Validate(
                    request.Admin.Password, new ModularCA.Shared.Entities.PasswordPolicyEntity());
                if (errors.Count > 0)
                    return BadRequest(new { error = "Administrator password: " + string.Join("; ", errors) });
            }

            try
            {
                ModularCA.Bootstrap.BootstrapCertCreator.EnsureWebTlsSansSupported(request.WebTlsCertificate?.Sans);
                if (request.WebTlsCertificate != null)
                    ModularCA.Bootstrap.BootstrapInputSections.EnsureWebTlsSubjectUsable(request.WebTlsCertificate);
            }
            catch (ModularCA.Shared.Errors.RequestValidationException ex)
            {
                return BadRequest(new { error = string.IsNullOrEmpty(ex.Remediation) ? ex.Message : $"{ex.Message} {ex.Remediation}" });
            }

            // Refuse to issue a Web TLS cert that won't validate against the
            // address the operator is currently using to reach the wizard. Requires at least
            // one SAN matching the current Request.Host (case-insensitive).
            var requestHost = Request?.Host.Host;
            if (!string.IsNullOrWhiteSpace(requestHost) && request.WebTlsCertificate?.Sans is { Count: > 0 } sans)
            {
                bool matches = sans.Any(s =>
                {
                    var colon = s.IndexOf(':');
                    var value = colon >= 0 ? s[(colon + 1)..] : s;
                    return string.Equals(value, requestHost, StringComparison.OrdinalIgnoreCase);
                });
                if (!matches)
                {
                    return BadRequest(new { error = $"At least one SAN must match the current request host '{requestHost}'. Add 'DNS:{requestHost}' or 'IP:{requestHost}' and re-submit." });
                }
            }

            // If the wizard didn't collect DB creds (skipped because setup-database.yaml exists),
            // load ALL database config from the file. The frontend sends default names like
            // "modularca-app" even when the Database step was skipped, so we unconditionally
            // prefer the setup-database.yaml values — those are what the operator configured
            // and what the /database/test endpoint validated.
            if (string.IsNullOrWhiteSpace(request.Database.RootPassword))
            {
                var setupDbPath = Path.Combine(AppContext.BaseDirectory, "config", "setup-database.yaml");
                var setupDb = YamlSetupDatabaseLoader.Load(setupDbPath);
                if (setupDb != null)
                {
                    request.Database.RootHost = setupDb.SqlRoot.Host;
                    request.Database.RootPort = setupDb.SqlRoot.Port;
                    request.Database.RootUsername = setupDb.SqlRoot.Username;
                    request.Database.RootPassword = setupDb.SqlRoot.Password;
                    request.Database.AppDatabase = setupDb.SqlApp.Database;
                    request.Database.AppUsername = setupDb.SqlApp.Username;
                    request.Database.AuditDatabase = setupDb.SqlAudit.Database;
                    request.Database.AuditUsername = setupDb.SqlAudit.Username;
                }
                else
                {
                    return BadRequest(new { error = "Database root password is required. Provide it in the setup form or create config/setup-database.yaml." });
                }
            }

            // Defense-in-depth: take a PostgreSQL session advisory lock so that two API
            // instances behind a load balancer with a shared database cannot both run the
            // bootstrap concurrently. pg_try_advisory_lock returns true on acquire and false
            // when someone else holds it; it never blocks, which is what the MySQL
            // GET_LOCK(..., 0) timeout of zero was emulating.
            //
            // PostgreSQL advisory locks are keyed by a number rather than a name, so the old
            // 'modularca_bootstrap' string is hashed into one. The lock is cluster-wide and
            // session-scoped: it is released when the connection closes, which is what makes
            // the best-effort release in the finally block a tidiness measure rather than a
            // correctness requirement.
            //
            // Taken on the maintenance database, because on a first run the application
            // database does not exist yet — under MySQL this path simply failed and fell
            // through to the in-process gate.
            Npgsql.NpgsqlConnection? advisoryConn = null;
            try
            {
                try
                {
                    var advisoryBuilder = new Npgsql.NpgsqlConnectionStringBuilder(
                        PostgresConnection.BuildMaintenance(
                            request.Database.RootHost, request.Database.RootPort,
                            request.Database.RootUsername, request.Database.RootPassword ?? string.Empty,
                            request.Database.SslMode))
                    {
                        Timeout = 5,
                    };
                    advisoryConn = new Npgsql.NpgsqlConnection(advisoryBuilder.ConnectionString);
                    advisoryConn.Open();
                    using var lockCmd = new Npgsql.NpgsqlCommand(
                        $"SELECT pg_try_advisory_lock({BootstrapAdvisoryLockKey})", advisoryConn);
                    var lockAcquired = lockCmd.ExecuteScalar() is bool acquired && acquired;
                    if (!lockAcquired)
                    {
                        return Conflict(new { error = "Another ModularCA instance is currently running bootstrap. Retry in a few seconds." });
                    }
                }
                catch (Exception lockEx)
                {
                    // Advisory lock unavailable (server unreachable pre-setup or insufficient
                    // privileges). The in-process semaphore still blocks multi-caller races on
                    // this node.
                    Log.Warning(lockEx, "Setup initialize: PostgreSQL advisory lock could not be acquired — falling back to in-process gate only");
                }

                var result = BootstrapService.RunFromSetupRequest(request, serviceProvider);

                if (!result.Success)
                {
                    // result.Message is already generic (correlation id only)
                    // — do not interpolate it into Log.Error, which would double-log. Log the
                    // bare message; full exception detail was already captured by BootstrapService.
                    Log.Error(
                        "Setup wizard: initialization FAILED from {CallerIp} — org={Organization} rootCaCN={RootCaCN} message={Message}",
                        HttpContext.Connection.RemoteIpAddress, request.Organization?.Name, request.RootCa?.CommonName, result.Message);
                    return StatusCode(500, new SetupResponse
                    {
                        Success = false,
                        // Never let internal message text escape to the unauthenticated SPA.
                        Message = result.Message,
                    });
                }

                Log.Warning(
                    "Setup wizard: initialization SUCCEEDED from {CallerIp} — org={Organization} rootCaCN={RootCaCN}. Application will restart into production mode.",
                    HttpContext.Connection.RemoteIpAddress, request.Organization?.Name, request.RootCa?.CommonName);

                // Flip the middleware cache on success so the unauthenticated
                // setup endpoints close immediately — do NOT wait for the StopApplication to
                // actually tear down the Kestrel listener (which can take several seconds).
                ModularCA.API.Middleware.SetupRedirectMiddleware.InvalidateCache();

                // Fire-and-forget shutdown after the response has flushed.
                // The previous code slept 1 second before StopApplication, keeping the setup
                // endpoints reachable during that window. Flush-and-stop closes the gap.
                HttpContext.Response.OnCompleted(() =>
                {
                    appLifetime.StopApplication();
                    return Task.CompletedTask;
                });

                // Don't return the admin password — the UI already has it
                result.AdminPassword = null;
                return Ok(result);
            }
            finally
            {
                if (advisoryConn != null)
                {
                    try
                    {
                        using var releaseCmd = new Npgsql.NpgsqlCommand(
                            $"SELECT pg_advisory_unlock({BootstrapAdvisoryLockKey})", advisoryConn);
                        releaseCmd.ExecuteScalar();
                    }
                    catch { /* best-effort — the session-scoped lock drops on close anyway */ }
                    advisoryConn.Dispose();
                }
            }
        }
        finally
        {
            _initializeLock.Release();
        }
    }

    /// <summary>
    /// Whether a root CA named <paramref name="commonName"/> would take the system signing CA's
    /// name or label (<see cref="CaNameClashesWithSystemCa"/>).
    /// </summary>
    public static bool RootCaNameClashesWithSystemCa(string commonName) => CaNameClashesWithSystemCa(commonName);

    /// <summary>
    /// Whether a CA setup makes (the root, or the Issuing CA, which
    /// <see cref="ModularCA.Bootstrap.BootstrapIssuingCa.EnsureUsable"/> also refuses) named
    /// <paramref name="commonName"/> would take the system signing CA's name or label, which
    /// bootstrap creates too. CA names and labels are unique across the instance, so bootstrap
    /// would refuse it after the databases were already built.
    /// </summary>
    public static bool CaNameClashesWithSystemCa(string commonName)
        => string.Equals(commonName.Trim(), ModularCA.Bootstrap.BootstrapCertCreator.SystemSigningCaName, StringComparison.Ordinal)
           || string.Equals(ModularCA.Bootstrap.BootstrapCertCreator.LabelFor(commonName.Trim()),
               ModularCA.Bootstrap.BootstrapCertCreator.SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Checks whether the system has been fully configured: config.yaml exists and the
    /// application database holds at least one CA. Returns false when config.yaml is missing,
    /// when the database does not exist (SQLSTATE 3D000), when the CertificateAuthorities table
    /// does not exist, or when it holds no live CA; a missing database is treated like an empty
    /// one so the recovery wizard can be reached. Any other failure (unreachable server, refused
    /// login) returns true so the setup endpoints stay closed. Uses a raw NpgsqlConnection so EF
    /// Core does not log failed commands on every setup-status poll.
    /// </summary>
    private bool IsConfigured()
    {
        var configPath = Path.Combine(AppContext.BaseDirectory, "config", "config.yaml");
        if (!System.IO.File.Exists(configPath))
            return false;

        var connStr = db.Database.GetConnectionString() ?? "";
        if (connStr.Contains("setup-placeholder", StringComparison.OrdinalIgnoreCase))
            return false;

        try
        {
            using var conn = new Npgsql.NpgsqlConnection(connStr);
            conn.Open();

            // to_regclass returns null when the table is absent — the PostgreSQL equivalent of
            // the information_schema count this replaces, and it needs no database name because
            // a session only ever sees one database. The identifier is quoted because EF created
            // the table with that casing and PostgreSQL lower-cases unquoted names.
            using var tableCheck = conn.CreateCommand();
            tableCheck.CommandText = """SELECT to_regclass('public."CertificateAuthorities"')""";
            if (tableCheck.ExecuteScalar() is null or DBNull)
                return false;

            // IsDeleted is a real boolean here rather than MySQL's tinyint(1), so the test is
            // against FALSE rather than against 0.
            using var caCheck = conn.CreateCommand();
            caCheck.CommandText = """SELECT EXISTS(SELECT 1 FROM public."CertificateAuthorities" WHERE "IsDeleted" = FALSE)""";
            return caCheck.ExecuteScalar() is bool found && found;
        }
        catch (Npgsql.PostgresException ex) when (ex.SqlState == Npgsql.PostgresErrorCodes.InvalidCatalogName)
        {
            Log.Warning("Setup wizard: the application database does not exist; treating the system as not configured.");
            return false;
        }
        catch (Exception ex)
        {
            // "Cannot tell" is not the same as "not configured".
            //
            // Every caller uses this to decide whether the unauthenticated setup wizard is still
            // reachable, and returning false re-opens endpoints including
            // POST /setup/database/drop and /setup/initialize. A database outage on a configured
            // system therefore used to hand a loopback caller — or any RFC1918 caller when the
            // server was started with --setup-local — the ability to drop the CA database, since
            // in non-setup mode no setup token is required either.
            //
            // config.yaml existing is by itself sufficient evidence that bootstrap has already
            // run; we only got here because that check passed. So an unreachable database means
            // deny, not open.
            Log.Warning(ex,
                "Setup wizard: could not verify configured state (config.yaml exists but the database "
                + "is unreachable). Treating the system as CONFIGURED so setup endpoints stay closed.");
            return true;
        }
    }
}

/// <summary>Body of <c>POST /api/v1/setup/database/drop</c>.</summary>
public sealed class SetupDropDatabasesRequest
{
    /// <summary>
    /// Drop the audit database too, erasing the previous install's audit history. False by
    /// default: the history is kept, as a command-line reset keeps it without <c>--wipe-audit</c>.
    /// </summary>
    public bool WipeAudit { get; set; }
}

/// <summary>The setup listener's certificate fingerprint, to compare with the one the server printed at boot.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Fingerprint">The fingerprint of the setup listener's self-signed certificate.</param>
/// <param name="Algorithm">Always <c>SHA-256</c>.</param>
public sealed record SetupFingerprintResult(string Fingerprint, string Algorithm);

/// <summary>The answer to a setup token check that succeeded.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Valid">Always true on a 200; a refused token is answered 403.</param>
public sealed record SetupTokenCheckResult(bool Valid);

/// <summary>Which step of the first-run wizard the instance is at.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Configured">Always false; a configured instance answers 404.</param>
/// <param name="DatabaseConnected">Whether database administrator credentials are saved (not that a connection was made).</param>
/// <param name="NeedsDbConfig">The opposite of <c>databaseConnected</c>.</param>
/// <param name="StaleDb">Whether the application database holds CAs of an earlier installation while this one has no configuration file.</param>
/// <param name="Step"><c>database</c>, <c>stale-db-recovery</c> or <c>bootstrap</c>.</param>
public sealed record SetupStatusResult(bool Configured, bool DatabaseConnected, bool NeedsDbConfig, bool StaleDb, string Step);

/// <summary>The outcome of the wizard's stale-database recovery.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Dropped">The databases dropped.</param>
/// <param name="AuditKept">Whether the audit database was kept.</param>
/// <param name="Message"/>
public sealed record SetupDropDatabasesResult(IReadOnlyList<string> Dropped, bool AuditKept, string Message);

/// <summary>The answer once the wizard's database settings are saved; the server then restarts.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="Restarting">Always true: the server stops once the answer is sent, for its service manager to start it again.</param>
public sealed record SetupDatabaseSavedResult(string Message, bool Restarting);

/// <summary>
/// Shape-validation helpers for the unauthenticated setup wizard.
/// These are deliberately restrictive: hosts must be valid DNS names or IP addresses,
/// usernames are constrained to <c>[A-Za-z0-9._-]{1,64}</c>, and all inputs are rejected
/// if they contain control characters. The typed <c>NpgsqlConnectionStringBuilder</c>
/// escapes reserved characters, but validating shape up-front blocks SSRF tricks and
/// produces uniform error responses that do not leak driver internals.
/// </summary>
internal static partial class SetupInputValidation
{
    // Hostname label per RFC 1123: up to 63 chars, starts/ends alphanumeric, internal hyphens allowed.
    // Whole-hostname cap is 253 chars.
    [GeneratedRegex(@"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$",
        RegexOptions.CultureInvariant)]
    private static partial Regex HostnameRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex UsernameRegex();

    /// <summary>
    /// Returns true when the supplied host is a valid DNS hostname or a parseable IP literal.
    /// Control characters and empty strings are rejected.
    /// </summary>
    public static bool IsValidHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        if (host.Length > 255) return false;
        foreach (var c in host)
        {
            if (char.IsControl(c)) return false;
        }
        // Accept IPv4, IPv6, or a DNS hostname.
        if (System.Net.IPAddress.TryParse(host, out _)) return true;
        return HostnameRegex().IsMatch(host);
    }

    /// <summary>
    /// Returns true when the supplied username matches <c>^[A-Za-z0-9._-]{1,64}$</c>.
    /// </summary>
    public static bool IsValidUsername(string? username)
    {
        if (string.IsNullOrEmpty(username)) return false;
        return UsernameRegex().IsMatch(username);
    }
}
