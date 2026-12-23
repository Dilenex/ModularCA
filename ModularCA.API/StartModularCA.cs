using FluentValidation;
using Fido2NetLib;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using ModularCA.API.Startup;
using ModularCA.Auth.Implementations;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Services;
using ModularCA.Bootstrap;
using ModularCA.Shared.Models.Config;
using ModularCA.Core.Implementations;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Cmp;
using ModularCA.Core.Services.Est;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Core.Services.Scep;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Keystore.Config;
using ModularCA.Keystore.Hsm;
using ModularCA.Keystore.Utils;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using Microsoft.Extensions.Hosting.Systemd;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.StackExchangeRedis;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Serilog;
using Serilog.Events;
using Serilog.Formatting.Compact;
using ModularCA.Core.Logging;
using System.Text;
using ModularCA.Shared.Errors;

// ── Serilog bootstrap logger ─────────────────────────
// Initialized before CLI flag handling so that operator-triggered destructive
// operations (--reset, --bootstrap, --backup, --restore) leave evidence in the
// log sinks (console + file). Replaced by the full host-wired logger later on.
// Console rendering is chosen the same way here as for the host logger below, so the startup
// window is not a blind spot: under systemd these lines carry the <N> priority prefix and
// `journalctl -p err` surfaces a failed --restore or a refused boot. config.yaml is not loaded
// yet, so this resolves from the environment alone.
var bootstrapConsoleFormat = ConsoleLogFormatResolver.Resolve(
    configured: null,
    underSystemd: SystemdHelpers.IsSystemdService(),
    inContainer: string.Equals(Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase));

// Where a signer process reads its files: the shared layout under config/, or the directory
// --signer-dir names (SignerPaths). Resolved first, because the signer's logs go there too. The
// flag is the signer role's alone; a directory it names that does not exist yet is the shared
// layout, warned about below, so a split install upgraded before it migrated keeps running.
SignerPaths signerPaths;
string? absentSignerDirectory = null;
try
{
    var signerCommand = ModularCA.API.Startup.SignerIdentityCommands.IsIdentityCommand(args)
        || ModularCA.API.Startup.SignerDirectoryMigration.IsNamedIn(args);
    if (signerCommand)
        signerPaths = SignerPaths.FromArgs(args, AppContext.BaseDirectory);
    else
        signerPaths = SignerPaths.ForRun(args, AppContext.BaseDirectory, out absentSignerDirectory);
    if (SignerPaths.IsNamedIn(args) && ModularCA.API.Startup.ProcessRoles.Parse(args) != ModularCA.API.Startup.ProcessRole.Signer)
        throw new ArgumentException($"{SignerPaths.Flag} is read by the signer role only: add --role signer.");
    if (signerCommand && signerPaths.SignerDirectory is { } namedDirectory && !Directory.Exists(namedDirectory))
        throw new ArgumentException($"{namedDirectory} does not exist. Create it owned by the signer's account, mode 0700, first.");
}
catch (ArgumentException ex)
{
    Console.Error.WriteLine($"[FATAL] {ex.Message}");
    Environment.Exit(1);
    throw;
}

// --verify-release and --sign-release: the signature over a release's SHA256SUMS. They read the
// named files and nothing of an installation, so they run before any configuration is loaded.
if (ModularCA.API.Startup.ReleaseSignatureCommand.IsNamedIn(args))
    Environment.Exit(ModularCA.API.Startup.ReleaseSignatureCommand.Run(args, Console.Out, Console.Error));

// --verify-package and --sign-package: the trailer of a signed release package, the same way.
if (ModularCA.API.Startup.PackageSignatureCommand.IsNamedIn(args))
    Environment.Exit(ModularCA.API.Startup.PackageSignatureCommand.Run(args, Console.Out, Console.Error));

// --check-ready: the health command of a container (Quadlet HealthCmd=, an exec probe). It runs
// before the startup logger exists because it is run every few seconds, and writes nothing. With
// --role signer it checks the local signer (SignerReadinessCheck: a TLS handshake with the
// signer's own server certificate); with any other role set, or none, the local node's health
// endpoint over loopback, /health/live, or /health with --live (NodeReadinessCheck).
if (ModularCA.API.Startup.SignerReadinessCheck.IsNamedIn(args))
{
    bool checksSigner;
    try { checksSigner = ModularCA.API.Startup.ProcessRoles.Parse(args) == ModularCA.API.Startup.ProcessRole.Signer; }
    catch (ArgumentException ex)
    {
        Console.Error.WriteLine($"[FATAL] {ex.Message}");
        Environment.Exit(1);
        throw;
    }
    if (checksSigner)
    {
        if (ModularCA.API.Startup.NodeReadinessCheck.IsLiveNamedIn(args))
        {
            Console.Error.WriteLine($"[FATAL] {ModularCA.API.Startup.NodeReadinessCheck.LiveFlag} is the node's: the signer's {ModularCA.API.Startup.SignerReadinessCheck.Flag} serves as its liveness check too.");
            Environment.Exit(1);
        }
        Environment.Exit(await ModularCA.API.Startup.SignerReadinessCheck.RunAsync(signerPaths, Console.Out, Console.Error));
    }
    Environment.Exit(await ModularCA.API.Startup.NodeReadinessCheck.RunAsync(args, AppContext.BaseDirectory, Console.Out, Console.Error));
}

// --backup-manifest: says what a backup archive is, as one line of JSON, and exits. It runs before
// the startup logger exists so that the line is all standard output carries, and because it must
// write nothing: it reads the archive and its key file, no database and no keystore.
if (ModularCA.Bootstrap.BackupManifestCommand.IsNamedIn(args))
{
    Environment.Exit(ModularCA.Bootstrap.BackupManifestCommand.Run(args, AppContext.BaseDirectory, Console.Out, Console.Error));
}

// --role signer --journal-head and --journal-verify: read the signer's issuance journal from its
// files and exit. Before the startup logger for the same reasons: one line on standard output,
// and nothing written anywhere. They open segment files for reading only and touch no database,
// keystore or lock, so they run beside a signer that is appending and on a copy of the directory.
if (ModularCA.API.Startup.JournalCommands.IsNamedIn(args))
{
    Environment.Exit(ModularCA.API.Startup.JournalCommands.Run(args, signerPaths, Console.Out, Console.Error));
}

var bootstrapConfig = new LoggerConfiguration().MinimumLevel.Information();
switch (bootstrapConsoleFormat)
{
    case ConsoleLogFormat.Systemd:
        bootstrapConfig.WriteTo.Console(new SystemdTextFormatter());
        break;
    case ConsoleLogFormat.Json:
        bootstrapConfig.WriteTo.Console(new CompactJsonFormatter());
        break;
    default:
        bootstrapConfig.WriteTo.Console(outputTemplate: "[{Timestamp:yyyy-MM-dd HH:mm:ss} {Level:u3}] {Message:lj}{NewLine}{Exception}");
        break;
}

Log.Logger = bootstrapConfig
    .WriteTo.File(new CompactJsonFormatter(),
        Path.Combine(signerPaths.LogsDirectory, "modularca-bootstrap-.log"),
        rollingInterval: RollingInterval.Day,
        retainedFileCountLimit: 14)
    .CreateBootstrapLogger();

if (absentSignerDirectory != null)
    Log.Warning("{Flag} names {Directory}, which does not exist: the signer reads the shared layout under config/ as before. "
        + "Create the directory and migrate as README-DEPLOY.md, \"Two units\", describes.", SignerPaths.Flag, absentSignerDirectory);

// === Handle CLI flags ===
if (args.Contains("--reset", StringComparer.OrdinalIgnoreCase))
{
    if (!args.Contains("--force", StringComparer.OrdinalIgnoreCase))
    {
        Console.WriteLine("ERROR: --reset requires --force to confirm destructive operation.");
        Console.WriteLine("Usage: ModularCA.API --reset --force --confirm-db-name <database-name>");
        Console.WriteLine("       ModularCA.API --reset --force --ci-no-confirm");
        Console.WriteLine("       (on an installed instance, with the service stopped:");
        Console.WriteLine("        sudo -u modularca /opt/modularca/ModularCA.API --reset --force --confirm-db-name <database-name>)");
        Console.WriteLine("WARNING: This will destroy ALL data (application database tables, keystores, config).");
        Console.WriteLine("         After reset, run normally to access the web setup wizard.");
        Console.WriteLine();
        Console.WriteLine("NOTE: The audit database is NOT dropped — by --reset or by the bootstrap that");
        Console.WriteLine("      follows it. Historical audit rows remain visible after the next install.");
        Console.WriteLine("      To discard them deliberately, add --wipe-audit to the bootstrap run.");
        Environment.Exit(1);
    }

    // Require the operator to explicitly type the target
    // database name when running --force. --expected-db is retained as a backwards-compat
    // alias for --confirm-db-name. The --ci-no-confirm flag waives this requirement for
    // non-interactive CI pipelines that genuinely need unattended resets.
    string? confirmDbName = args
        .SkipWhile(a => !a.Equals("--confirm-db-name", StringComparison.OrdinalIgnoreCase))
        .Skip(1)
        .FirstOrDefault();
    if (string.IsNullOrWhiteSpace(confirmDbName))
    {
        confirmDbName = args
            .SkipWhile(a => !a.Equals("--expected-db", StringComparison.OrdinalIgnoreCase))
            .Skip(1)
            .FirstOrDefault();
    }
    bool ciNoConfirm = args.Contains("--ci-no-confirm", StringComparer.OrdinalIgnoreCase);

    if (string.IsNullOrWhiteSpace(confirmDbName) && !ciNoConfirm)
    {
        Console.WriteLine("ERROR: --reset --force also requires --confirm-db-name <database-name>");
        Console.WriteLine("       so the caller proves they know which DB is about to be destroyed.");
        Console.WriteLine("       For non-interactive CI, add --ci-no-confirm to waive the gate.");
        Environment.Exit(1);
    }

    // Print the retention-by-design warning in the reset banner so
    // operators are not surprised when audit rows from the previous space reappear.
    Console.WriteLine("================================================================");
    Console.WriteLine("FACTORY RESET — Destroying all data...");
    Console.WriteLine();
    Console.WriteLine("  (i) Audit database is NOT dropped, by this reset or by the bootstrap that");
    Console.WriteLine("      follows. Historical audit rows persist into the next install.");
    Console.WriteLine("      Discard them deliberately with: --bootstrap --wipe-audit");
    Console.WriteLine("  (i) config/backup.key will be renamed to backup.key.pre-reset-<ts>");
    Console.WriteLine("      so backups taken before this reset remain decryptable.");
    Console.WriteLine("================================================================");
    Console.WriteLine();

    // Destructive operation — emit a structured Serilog event so
    // the reset leaves evidence on every configured sink before the data is gone.
    Log.Warning("Operator triggered factory reset (--reset --force) confirmDbName={ConfirmDbName} ciNoConfirm={CiNoConfirm}",
        confirmDbName ?? "(none supplied)", ciNoConfirm);
    // The signer's own directory holds keystore.yaml and the signer's db.yaml when --role signer
    // --signer-dir names one; the reset deletes both there, and names what it could not reach
    // when the signer is apart.
    var resetWithoutSigner = false;
    try { resetWithoutSigner = !ModularCA.API.Startup.ProcessRoles.Parse(args).HasFlag(ModularCA.API.Startup.ProcessRole.Signer); }
    catch (ArgumentException) { /* an unreadable --role says nothing about where the signer is */ }
    var exitCode = BootstrapModularCA.FactoryReset(confirmDbName, signerPaths, absentSignerDirectory, resetWithoutSigner);
    if (exitCode == 0)
    {
        Console.WriteLine("\nFactory reset complete. Start the instance normally to access the setup wizard:");
        Console.WriteLine("   sudo systemctl start modularca      (or run ModularCA.API where it is not a service)");
    }
    Environment.Exit(exitCode);
}
// Private networks are the default. --setup-loopback-only restores the stricter posture for a
// CA on a network the operator does not trust; the one-time setup token is required either way.
if (args.Contains("--setup-loopback-only", StringComparer.OrdinalIgnoreCase))
{
    Log.Information("Setup wizard restricted to loopback callers (--setup-loopback-only)");
    ModularCA.API.Startup.SetupNetworkMode.RestrictToLoopback();
}
else if (args.Contains("--setup-local", StringComparer.OrdinalIgnoreCase))
{
    // Kept because it appears in existing runbooks and scripts. It asked for what is now the
    // default, so it does nothing; saying so is better than silently accepting it forever.
    Log.Information("--setup-local is no longer needed: private-network access is the default. "
                  + "Pass --setup-loopback-only to restrict the wizard to this machine.");
}

if (args.Contains("--bootstrap", StringComparer.OrdinalIgnoreCase))
{
    Log.Information("Operator triggered CA bootstrap procedure (--bootstrap)");
    Console.WriteLine("Running CA bootstrap procedure...\n");

    // Audit history is preserved across a reinstall unless the operator asks otherwise.
    // The drop used to happen here unconditionally, which made the --reset banner's promise
    // that "historical audit rows will persist into the next install" false.
    var wipeAudit = args.Contains("--wipe-audit", StringComparer.OrdinalIgnoreCase);
    if (wipeAudit)
    {
        Log.Warning("Operator passed --wipe-audit; the audit database will be dropped and recreated");
        Console.WriteLine("⚠  --wipe-audit: existing audit history will be DESTROYED, not preserved.\n");
    }

    int exitCode;
    try
    {
        exitCode = BootstrapModularCA.Run(wipeAudit);
    }
    catch (RequestValidationException ex)
    {
        Log.Error("Bootstrap refused [{Code}]: {Message}", ex.Code, ex.Message);
        Console.WriteLine($"❌ Bootstrap refused [{ex.Code}]: {ex.Message}");
        if (!string.IsNullOrWhiteSpace(ex.Remediation))
            Console.WriteLine($"   {ex.Remediation}");
        exitCode = 1;
    }
    await Log.CloseAndFlushAsync();
    Environment.Exit(exitCode);
}
// The command-line backup and restore run before the node's container exists, so the keystore
// files go through a maintenance signer: locked, holding no key, auditing to the application
// database the operation names. The node's own paths use its signer instead. keystore.yaml is
// the signer's (signerPaths): config/keystore.yaml, or the one in --signer-dir. A restore given
// --allow-unauthenticated-keystore-pin lets that signer verify restored files without the pin MAC.
ModularCA.Shared.Signing.ISigningService MaintenanceSignerFor(string appConnectionString)
    => ModularCA.Keystore.Signing.MaintenanceSigner.Create(
        signerPaths.KeystoresDirectory,
        signerPaths.KeystoreYamlPath,
        appConnectionString,
        allowUnauthenticatedPinOnRestore: args.Contains(ModularCA.API.Startup.RestoreCommand.AllowUnauthenticatedKeystorePinFlag, StringComparer.OrdinalIgnoreCase));

// The command-line backup also wraps the Data Protection key ring and the SSH CA keys, which
// needs the keystore unlocked; where it cannot be (a node whose signer is remote) the backup
// gets the locked maintenance signer and refuses rather than write the ring in the clear.
ModularCA.Shared.Signing.ISigningService BackupSignerFor(string appConnectionString)
{
    try
    {
        return ModularCA.Keystore.Signing.MaintenanceSigner.CreateUnlocked(
            signerPaths.KeystoresDirectory,
            signerPaths.KeystoreYamlPath,
            appConnectionString);
    }
    catch (Exception ex)
    {
        Console.WriteLine($"  (i) The keystore could not be unlocked for this backup ({ex.GetType().Name}: {ex.Message}).");
        return MaintenanceSignerFor(appConnectionString);
    }
}

if (args.Contains("--backup", StringComparer.OrdinalIgnoreCase))
{
    var outputPath = args.SkipWhile(a => !a.Equals("--backup", StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault();
    Log.Information("Operator triggered backup (--backup) outputPath={OutputPath}", outputPath ?? "(default)");
    // Run as the signer from its own directory, the backup leaves its record, and the keystore
    // events it raises, in the signer's audit journal, where the node reads them (SignerToolJournal).
    var backupJournal = ModularCA.Keystore.Services.SignerToolJournal.Open(signerPaths, message => Log.Warning("{Message}", message));
    var exitCode = await ModularCA.Keystore.Services.SignerToolJournal.BackupAsync(
        backupJournal, outputPath, () => BackupRestore.Backup(outputPath, BackupSignerFor));
    Environment.Exit(exitCode);
}
// The restore asks for nothing with --unattended, reads every secret from a file, and ends with one
// line that says whether anything was changed: see RestoreCommand for the statuses (0, 3, 4, 75).
if (ModularCA.API.Startup.RestoreCommand.IsNamedIn(args))
{
    Environment.Exit(await ModularCA.API.Startup.RestoreCommand.RunAsync(args, signerPaths, MaintenanceSignerFor));
}
// After a restore that could not queue its restore marker (status 6): queues it, with the node
// stopped. 0 queued, 3 refused, 75 try again. See QueueRestoreMarkerCommand.
if (ModularCA.API.Startup.QueueRestoreMarkerCommand.IsNamedIn(args))
{
    Environment.Exit(await ModularCA.API.Startup.QueueRestoreMarkerCommand.RunAsync(args, Path.Combine(AppContext.BaseDirectory, "config")));
}
if (args.Contains("--backfill-keystore-pins", StringComparer.OrdinalIgnoreCase))
{
    // Store the pin and its MAC for Keystores rows that lack either. The loaders refuse such a
    // row and name this command. For a row with no pin, the CA that signed the file is found
    // among every CA in the database (the only place that search runs); the row must then open
    // the file and every entry must verify. Needs the secondary passphrases: a row whose
    // secondary cannot be resolved gets nothing. Read-only by default — pass --write to persist.
    var writeMode = args.Contains("--write", StringComparer.OrdinalIgnoreCase);
    Log.Warning("Operator triggered keystore pin backfill writeMode={WriteMode}", writeMode);

    // The signer's files: config/ by default, its own directory with --role signer --signer-dir.
    var cfgPath = signerPaths.ConfigPath;
    if (!File.Exists(cfgPath))
    {
        Console.Error.WriteLine($"❌ {cfgPath} not found — bootstrap must complete before backfill can run.");
        Environment.Exit(1);
    }
    var cfg = YamlConfigLoader.Load(cfgPath);
    var dbYamlPath2 = signerPaths.DbYamlPath;
    var dbYaml2 = YamlDbConfigLoader.Load(dbYamlPath2);
    if (dbYaml2 != null)
    {
        cfg.DB.App.Host = dbYaml2.App.Host;
        cfg.DB.App.Port = dbYaml2.App.Port;
        cfg.DB.App.Database = dbYaml2.App.Database;
        cfg.DB.App.Username = dbYaml2.App.Username;
        cfg.DB.App.Password = dbYaml2.App.Password;
        cfg.DB.App.SslMode = dbYaml2.App.SslMode;
    }

    // Honor the operator-selected TLS mode; clamp typos to Require.
    ModularCA.Shared.Utils.LegacyDatabaseGuard.EnsureNotMySql(cfg.DB);
    var backfillConnStr = ModularCA.Shared.Utils.PostgresConnection.Build(cfg.DB.App);
    var dbOptions = new DbContextOptionsBuilder<ModularCADbContext>()
        .UseNpgsql(backfillConnStr)
        .Options;
    using var backfillDb = new ModularCADbContext(dbOptions);
    var keystoresDir = signerPaths.KeystoresDirectory;
    // Supply the secondary passphrase so the backfill can authenticate the pin it writes; a row
    // whose secondary cannot be resolved is reported as failed and nothing is written for it.
    var keystoreYamlPath = signerPaths.KeystoreYamlPath;
    var report = ModularCA.Keystore.Services.KeystoreService.BackfillPinnedSpki(
        backfillDb, keystoresDir, persist: writeMode,
        secondaryPassphraseResolver: name =>
        {
            try { return ModularCA.Keystore.Config.KeystoreYamlLoader.LoadSecondaryPassphrase(keystoreYamlPath, name); }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"  The secondary passphrase for '{name}' could not be resolved ({ex.GetType().Name}: {ex.Message}).");
                return null;
            }
        });

    Console.WriteLine($"Backfill report ({(writeMode ? "persisted" : "dry-run — re-run with --write")}):");
    Console.WriteLine($"  Pinned  ({report.Backfilled.Count}):");
    foreach (var s in report.Backfilled) Console.WriteLine($"    + {s}");
    Console.WriteLine($"  Skipped ({report.Skipped.Count}):");
    foreach (var s in report.Skipped) Console.WriteLine($"    - {s}");
    Console.WriteLine($"  Failed  ({report.Failed.Count}):");
    foreach (var s in report.Failed) Console.WriteLine($"    ! {s}");

    // In dry-run mode BackfillPinnedSpki already walked the rows and populated them in-memory
    // via the EF change tracker. If the operator did not pass --write, we deliberately do NOT
    // call SaveChanges, but the helper may have called it internally — ensure dry-run is
    // idempotent by discarding the DbContext without SaveChanges.
    Environment.Exit(report.Failed.Count == 0 ? 0 : 1);
}
// Read-only: probes schema ownership as the db.yaml roles and prints the report and the repair.
// Runs as the service user; it needs no administrative credential and changes nothing.
if (args.Contains("--db-ownership", StringComparer.OrdinalIgnoreCase))
{
    var ownershipVerb = args.SkipWhile(a => !a.Equals("--db-ownership", StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault();
    if (!string.Equals(ownershipVerb, "check", StringComparison.OrdinalIgnoreCase))
    {
        Console.Error.WriteLine("Usage: --db-ownership check   (read-only; run as the service user, never as root)");
        Environment.Exit(1);
    }
    var ownershipDbYaml = YamlDbConfigLoader.Load(Path.Combine(AppContext.BaseDirectory, "config", "db.yaml"));
    if (ownershipDbYaml == null)
    {
        Console.Error.WriteLine("db.yaml not found: bootstrap must complete before ownership can be checked.");
        Environment.Exit(1);
    }
    var ownershipConfig = new SystemConfig();
    foreach (var (target, source) in new[] { (ownershipConfig.DB.App, ownershipDbYaml.App), (ownershipConfig.DB.Audit, ownershipDbYaml.Audit) })
    {
        target.Host = source.Host;
        target.Port = source.Port;
        target.Database = source.Database;
        target.Username = source.Username;
        target.Password = source.Password;
        target.SslMode = source.SslMode;
    }
    new ModularCA.Shared.Utils.EnvVarConfigOverlay().Apply(ownershipConfig);
    var ownershipTargets = new List<ModularCA.API.Startup.SchemaTarget>
    {
        new("application", DatabaseKind.Application, ownershipConfig.DB.App),
    };
    if (!string.IsNullOrWhiteSpace(ownershipConfig.DB.Audit.Database))
        ownershipTargets.Add(new("audit", DatabaseKind.Audit, ownershipConfig.DB.Audit));
    Environment.Exit(await ModularCA.API.Startup.SchemaStartup.CheckOwnershipAsync(ownershipTargets));
}
// Read-only apart from a dry run it rolls back: would this build's control role upgrade the
// databases cleanly? Runs as the service user with the db.yaml roles; --config-dir names the
// installed config, so a new build can be checked from where it was unpacked. 0 clean, 3 refused,
// 75 unreachable, 1 usage. With --read-only there is no dry run and no migration lock, for a check
// beside a node that is still serving: 5 then says migrations are pending and were not rehearsed.
if (args.Contains("--upgrade-check", StringComparer.OrdinalIgnoreCase))
{
    var checkConfigDir = args.SkipWhile(a => !a.Equals("--config-dir", StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault();
    if (args.Contains("--config-dir", StringComparer.OrdinalIgnoreCase) && (string.IsNullOrWhiteSpace(checkConfigDir) || checkConfigDir.StartsWith("--", StringComparison.Ordinal)))
    {
        Console.Error.WriteLine("Usage: --upgrade-check [--read-only] [--config-dir <installed config directory>]   (run as the service user, never as root)");
        Console.Error.WriteLine("  --read-only   Read only, beside a node that is still serving: no dry run and no migration lock.");
        Console.Error.WriteLine("                Exits 5 when migrations are pending; the check must then be run without it, with the node stopped.");
        Environment.Exit(1);
    }
    checkConfigDir = Path.GetFullPath(checkConfigDir ?? Path.Combine(AppContext.BaseDirectory, "config"));
    Environment.Exit(await ModularCA.API.Startup.UpgradeCheckCommand.RunAsync(
        checkConfigDir, readOnly: args.Contains("--read-only", StringComparer.OrdinalIgnoreCase)));
}
// The maintenance that follows a migration (PostMigrationSteps), run by the operator with every
// node process stopped: a start runs each step once and leaves it here when that run fails. Runs
// as the service user with the installed db.yaml. 0 done, 3 refused or failed, 75 try again.
if (ModularCA.API.Startup.MaintenanceCommand.IsNamedIn(args))
{
    Log.Warning("Operator triggered {Flag}", ModularCA.API.Startup.MaintenanceCommand.Flag);
    int maintenanceExit;
    using (var maintenanceStop = ModularCA.API.Startup.StopSignal.Listen())
        maintenanceExit = await ModularCA.API.Startup.MaintenanceCommand.RunAsync(
            Path.Combine(AppContext.BaseDirectory, "config"), Console.Out, maintenanceStop.Token);
    await Log.CloseAndFlushAsync();
    Environment.Exit(maintenanceExit);
}
// Host-local recovery: unlocks an account with the db.yaml application credentials and audits it
// with the db.yaml audit credentials. See UnlockUserCommand.
if (args.Contains(ModularCA.API.Startup.UnlockUserCommand.Flag, StringComparer.OrdinalIgnoreCase))
{
    var unlockName = args.SkipWhile(a => !a.Equals(ModularCA.API.Startup.UnlockUserCommand.Flag, StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault();
    var unlockDbYaml = YamlDbConfigLoader.Load(Path.Combine(AppContext.BaseDirectory, "config", "db.yaml"));
    if (string.IsNullOrWhiteSpace(unlockName) || unlockName.StartsWith("--", StringComparison.Ordinal) || unlockDbYaml == null)
    {
        Console.Error.WriteLine("Usage: --unlock-user <username>   (run as the service user after bootstrap)");
        Environment.Exit(1);
    }
    var unlockConfig = new SystemConfig();
    unlockConfig.DB.App.Host = unlockDbYaml.App.Host;
    unlockConfig.DB.App.Port = unlockDbYaml.App.Port;
    unlockConfig.DB.App.Database = unlockDbYaml.App.Database;
    unlockConfig.DB.App.Username = unlockDbYaml.App.Username;
    unlockConfig.DB.App.Password = unlockDbYaml.App.Password;
    unlockConfig.DB.App.SslMode = unlockDbYaml.App.SslMode;
    unlockConfig.DB.Audit.Host = unlockDbYaml.Audit.Host;
    unlockConfig.DB.Audit.Port = unlockDbYaml.Audit.Port;
    unlockConfig.DB.Audit.Database = unlockDbYaml.Audit.Database;
    unlockConfig.DB.Audit.Username = unlockDbYaml.Audit.Username;
    unlockConfig.DB.Audit.Password = unlockDbYaml.Audit.Password;
    unlockConfig.DB.Audit.SslMode = unlockDbYaml.Audit.SslMode;
    new ModularCA.Shared.Utils.EnvVarConfigOverlay().Apply(unlockConfig);
    using var unlockDb = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
        .UseNpgsql(ModularCA.Shared.Utils.PostgresConnection.Build(unlockConfig.DB.App)).Options);
    using var unlockAuditDb = string.IsNullOrWhiteSpace(unlockConfig.DB.Audit.Database) ? null
        : new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>()
            .UseNpgsql(ModularCA.Shared.Utils.PostgresConnection.Build(unlockConfig.DB.Audit)).Options);
    Log.Warning("Operator triggered --unlock-user for {Username}", unlockName);
    Environment.Exit(await ModularCA.API.Startup.UnlockUserCommand.RunAsync(unlockDb, unlockAuditDb, unlockName, Console.Out));
}
// Host-local recovery: sets an account's password source with the db.yaml credentials, for the
// one change the console cannot make, an administrator's own. See SetPasswordSourceCommand.
if (args.Contains(ModularCA.API.Startup.SetPasswordSourceCommand.Flag, StringComparer.OrdinalIgnoreCase))
{
    var sourceArgs = args.SkipWhile(a => !a.Equals(ModularCA.API.Startup.SetPasswordSourceCommand.Flag, StringComparison.OrdinalIgnoreCase)).Skip(1).Take(2).ToArray();
    var sourceDbYaml = YamlDbConfigLoader.Load(Path.Combine(AppContext.BaseDirectory, "config", "db.yaml"));
    if (sourceArgs.Length < 2 || sourceArgs.Any(a => string.IsNullOrWhiteSpace(a) || a.StartsWith("--", StringComparison.Ordinal)) || sourceDbYaml == null)
    {
        Console.Error.WriteLine(ModularCA.API.Startup.SetPasswordSourceCommand.Usage);
        Environment.Exit(1);
    }
    var sourceConfig = new SystemConfig();
    sourceConfig.DB.App.Host = sourceDbYaml.App.Host;
    sourceConfig.DB.App.Port = sourceDbYaml.App.Port;
    sourceConfig.DB.App.Database = sourceDbYaml.App.Database;
    sourceConfig.DB.App.Username = sourceDbYaml.App.Username;
    sourceConfig.DB.App.Password = sourceDbYaml.App.Password;
    sourceConfig.DB.App.SslMode = sourceDbYaml.App.SslMode;
    sourceConfig.DB.Audit.Host = sourceDbYaml.Audit.Host;
    sourceConfig.DB.Audit.Port = sourceDbYaml.Audit.Port;
    sourceConfig.DB.Audit.Database = sourceDbYaml.Audit.Database;
    sourceConfig.DB.Audit.Username = sourceDbYaml.Audit.Username;
    sourceConfig.DB.Audit.Password = sourceDbYaml.Audit.Password;
    sourceConfig.DB.Audit.SslMode = sourceDbYaml.Audit.SslMode;
    new ModularCA.Shared.Utils.EnvVarConfigOverlay().Apply(sourceConfig);
    using var sourceDb = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
        .UseNpgsql(ModularCA.Shared.Utils.PostgresConnection.Build(sourceConfig.DB.App)).Options);
    using var sourceAuditDb = string.IsNullOrWhiteSpace(sourceConfig.DB.Audit.Database) ? null
        : new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>()
            .UseNpgsql(ModularCA.Shared.Utils.PostgresConnection.Build(sourceConfig.DB.Audit)).Options);
    Log.Warning("Operator triggered --set-password-source for {Username} to {Source}", sourceArgs[0], sourceArgs[1]);
    Environment.Exit(await ModularCA.API.Startup.SetPasswordSourceCommand.RunAsync(sourceDb, sourceAuditDb, sourceArgs[0], sourceArgs[1], Console.Out));
}
// One-time account claims. --new-claim-token prints a token and the bootstrap.yaml line holding its
// hash, and needs nothing installed. --issue-claim-token gives an existing account a claim with the
// db.yaml credentials and prints its token once. Neither token is logged. See ClaimTokenCommand.
if (args.Contains(ModularCA.API.Startup.ClaimTokenCommand.NewFlag, StringComparer.OrdinalIgnoreCase))
{
    Environment.Exit(ModularCA.API.Startup.ClaimTokenCommand.RunNew(Console.Out));
}
if (args.Contains(ModularCA.API.Startup.ClaimTokenCommand.IssueFlag, StringComparer.OrdinalIgnoreCase))
{
    var claimName = args.SkipWhile(a => !a.Equals(ModularCA.API.Startup.ClaimTokenCommand.IssueFlag, StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault();
    var claimLifetime = args.Contains(ModularCA.API.Startup.ClaimTokenCommand.LifetimeFlag, StringComparer.OrdinalIgnoreCase)
        ? args.SkipWhile(a => !a.Equals(ModularCA.API.Startup.ClaimTokenCommand.LifetimeFlag, StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault() ?? ""
        : null;
    var claimDbYaml = YamlDbConfigLoader.Load(Path.Combine(AppContext.BaseDirectory, "config", "db.yaml"));
    if (string.IsNullOrWhiteSpace(claimName) || claimName.StartsWith("--", StringComparison.Ordinal) || claimDbYaml == null)
    {
        Console.Error.WriteLine(ModularCA.API.Startup.ClaimTokenCommand.Usage);
        Environment.Exit(1);
    }
    var claimConfig = new SystemConfig();
    claimConfig.DB.App.Host = claimDbYaml.App.Host;
    claimConfig.DB.App.Port = claimDbYaml.App.Port;
    claimConfig.DB.App.Database = claimDbYaml.App.Database;
    claimConfig.DB.App.Username = claimDbYaml.App.Username;
    claimConfig.DB.App.Password = claimDbYaml.App.Password;
    claimConfig.DB.App.SslMode = claimDbYaml.App.SslMode;
    claimConfig.DB.Audit.Host = claimDbYaml.Audit.Host;
    claimConfig.DB.Audit.Port = claimDbYaml.Audit.Port;
    claimConfig.DB.Audit.Database = claimDbYaml.Audit.Database;
    claimConfig.DB.Audit.Username = claimDbYaml.Audit.Username;
    claimConfig.DB.Audit.Password = claimDbYaml.Audit.Password;
    claimConfig.DB.Audit.SslMode = claimDbYaml.Audit.SslMode;
    new ModularCA.Shared.Utils.EnvVarConfigOverlay().Apply(claimConfig);
    using var claimDb = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
        .UseNpgsql(ModularCA.Shared.Utils.PostgresConnection.Build(claimConfig.DB.App)).Options);
    using var claimAuditDb = string.IsNullOrWhiteSpace(claimConfig.DB.Audit.Database) ? null
        : new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>()
            .UseNpgsql(ModularCA.Shared.Utils.PostgresConnection.Build(claimConfig.DB.Audit)).Options);
    Log.Warning("Operator triggered --issue-claim-token for {Username}", claimName);
    Environment.Exit(await ModularCA.API.Startup.ClaimTokenCommand.RunIssueAsync(claimDb, claimAuditDb, claimName, claimLifetime, Console.Out));
}

// Host-local access to the stored settings, with the db.yaml credentials: the way to read and
// change an instance-wide setting without the console, above all one that has locked the
// administrators out of it. See SettingsCommand.
// --new-hub-token prints an affiliation token with its hash and touches nothing.
// --set-hub-token-hash sets the hash an existing instance holds, through the same store as
// --settings below. See HubTokenCommand.
if (args.Contains(ModularCA.API.Startup.HubTokenCommand.NewFlag, StringComparer.OrdinalIgnoreCase))
{
    Environment.Exit(ModularCA.API.Startup.HubTokenCommand.RunNew(Console.Out));
}
var hubTokenHashCommand = args.Contains(ModularCA.API.Startup.HubTokenCommand.SetFlag, StringComparer.OrdinalIgnoreCase);
if (hubTokenHashCommand || args.Contains(ModularCA.Core.Services.Settings.SettingsCommand.Flag, StringComparer.OrdinalIgnoreCase))
{
    var settingsArgs = args.SkipWhile(a => !a.Equals(ModularCA.Core.Services.Settings.SettingsCommand.Flag, StringComparison.OrdinalIgnoreCase)).Skip(1).ToList();
    var settingsDbYaml = YamlDbConfigLoader.Load(Path.Combine(AppContext.BaseDirectory, "config", "db.yaml"));
    if (settingsDbYaml == null)
    {
        Console.Error.WriteLine("config/db.yaml was not found: --settings and --set-hub-token-hash run on an installed node, as the service user.");
        Console.Error.WriteLine(hubTokenHashCommand ? ModularCA.API.Startup.HubTokenCommand.Usage : ModularCA.Core.Services.Settings.SettingsCommand.Usage);
        Environment.Exit(1);
    }
    var settingsDbConfig = new SystemConfig();
    settingsDbConfig.DB.App.Host = settingsDbYaml.App.Host;
    settingsDbConfig.DB.App.Port = settingsDbYaml.App.Port;
    settingsDbConfig.DB.App.Database = settingsDbYaml.App.Database;
    settingsDbConfig.DB.App.Username = settingsDbYaml.App.Username;
    settingsDbConfig.DB.App.Password = settingsDbYaml.App.Password;
    settingsDbConfig.DB.App.SslMode = settingsDbYaml.App.SslMode;
    settingsDbConfig.DB.Audit.Host = settingsDbYaml.Audit.Host;
    settingsDbConfig.DB.Audit.Port = settingsDbYaml.Audit.Port;
    settingsDbConfig.DB.Audit.Database = settingsDbYaml.Audit.Database;
    settingsDbConfig.DB.Audit.Username = settingsDbYaml.Audit.Username;
    settingsDbConfig.DB.Audit.Password = settingsDbYaml.Audit.Password;
    settingsDbConfig.DB.Audit.SslMode = settingsDbYaml.Audit.SslMode;
    new ModularCA.Shared.Utils.EnvVarConfigOverlay().Apply(settingsDbConfig);
    var settingsExit = 3;
    try
    {
        using var settingsDb = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseNpgsql(ModularCA.Shared.Utils.PostgresConnection.Build(settingsDbConfig.DB.App)).Options);
        using var settingsAuditDb = string.IsNullOrWhiteSpace(settingsDbConfig.DB.Audit.Database) ? null
            : new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>()
                .UseNpgsql(ModularCA.Shared.Utils.PostgresConnection.Build(settingsDbConfig.DB.Audit)).Options);
        // Ordinary settings only: secrets are not in the store on this build, so no signer is asked.
        var settingsStore = new ModularCA.Core.Services.Settings.SettingsStore(
            settingsDb,
            new ModularCA.Core.Services.Settings.HostAuditService(settingsAuditDb),
            new ModularCA.Core.Services.Settings.NoSecretsSigner(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Core.Services.Settings.SettingsStore>.Instance);
        if (hubTokenHashCommand)
        {
            Log.Warning("Operator triggered --set-hub-token-hash");
            settingsExit = await ModularCA.API.Startup.HubTokenCommand.RunSetAsync(
                settingsStore,
                new ModularCA.Core.Services.Settings.HostAuditService(settingsAuditDb),
                args.SkipWhile(a => !a.Equals(ModularCA.API.Startup.HubTokenCommand.SetFlag, StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault(),
                Console.Out, Console.Error);
        }
        else
        {
            // The verb and the key are logged; a value is not.
            Log.Warning("Operator triggered --settings {Verb} {Key}", settingsArgs.ElementAtOrDefault(0) ?? "", settingsArgs.ElementAtOrDefault(1) ?? "");
            settingsExit = await ModularCA.Core.Services.Settings.SettingsCommand.RunAsync(settingsStore, settingsArgs, Console.Out, Console.Error);
        }
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"The settings could not be reached: {ex.GetType().Name}: {ex.Message}");
        Console.Error.WriteLine("If this node has not yet started on a build that keeps settings in the database, start it once first.");
    }
    await Log.CloseAndFlushAsync();
    Environment.Exit(settingsExit);
}

// Moves a split install's signer onto its own directory; see SignerDirectoryMigration.
if (ModularCA.API.Startup.SignerDirectoryMigration.IsNamedIn(args))
{
    Log.Information("Operator triggered {Flag} into {Directory}", ModularCA.API.Startup.SignerDirectoryMigration.Flag, signerPaths.SignerDirectory ?? "(none)");
    var migrateExit = signerPaths.IsDedicated
        ? ModularCA.API.Startup.SignerDirectoryMigration.Run(SignerPaths.Shared(AppContext.BaseDirectory), signerPaths, Console.Out, Console.Error)
        : 1;
    if (!signerPaths.IsDedicated)
        Console.Error.WriteLine($"Usage: --role signer {SignerPaths.Flag} <dir> {ModularCA.API.Startup.SignerDirectoryMigration.Flag}   (run as the signer's account)");
    await Log.CloseAndFlushAsync();
    Environment.Exit(migrateExit);
}

var builder = WebApplication.CreateBuilder(args);
builder.Host.UseSystemd();

// Load DB credentials from db.yaml (runtime app DB creds). A signer run with --signer-dir reads
// its own db.yaml and signer.yaml instead (signerPaths); every other process, and a signer
// without the flag, reads config/db.yaml and config/config.yaml.
var dbYamlPath = signerPaths.DbYamlPath;
var dbYaml = YamlDbConfigLoader.Load(dbYamlPath);

// Load config.yaml for everything else (JWT, HTTPS, logging, scheduler, etc.)
var configPath = signerPaths.ConfigPath;
SystemConfig config;
bool isSetupMode = false;

if (File.Exists(configPath))
{
    try
    {
        config = YamlConfigLoader.Load(configPath);
    }
    catch (ConfigKeyConflictException ex)
    {
        Console.Error.WriteLine($"[FATAL] {ex.Message}");
        Environment.Exit(ModularCA.API.Startup.SchemaStartup.ExitCode);
        throw;
    }
}
else
{
    isSetupMode = true;
    config = new SystemConfig();
}

// Populate DB creds on the config object from db.yaml, falling back to setup-database.yaml.
// SslMode is propagated from whichever file is authoritative so that
// connection builders downstream (see config.DB.App.SslMode / config.DB.Audit.SslMode reads)
// honor the operator's wizard choice both pre- and post-bootstrap.
if (dbYaml != null)
{
    config.DB.App.Host = dbYaml.App.Host;
    config.DB.App.Port = dbYaml.App.Port;
    config.DB.App.Database = dbYaml.App.Database;
    config.DB.App.Username = dbYaml.App.Username;
    config.DB.App.Password = dbYaml.App.Password;
    config.DB.App.SslMode = dbYaml.App.SslMode;
    config.DB.Audit.Host = dbYaml.Audit.Host;
    config.DB.Audit.Port = dbYaml.Audit.Port;
    config.DB.Audit.Database = dbYaml.Audit.Database;
    config.DB.Audit.Username = dbYaml.Audit.Username;
    config.DB.Audit.Password = dbYaml.Audit.Password;
    config.DB.Audit.SslMode = dbYaml.Audit.SslMode;
}
else if (signerPaths.IsDedicated)
{
    // The signer's own directory has no setup mode, and nothing under config/ stands in for it.
    isSetupMode = true;
}
else
{
    // No db.yaml — try setup-database.yaml for root creds (setup mode). This is the
    // window between SaveDatabaseCredentials and full bootstrap, during which
    // setup-database.yaml is the only source of truth for the operator's TLS choice.
    isSetupMode = true;
    var setupDbPath = Path.Combine(AppContext.BaseDirectory, "config", "setup-database.yaml");
    YamlSetupDatabaseLoader.SetupDatabaseConfig? setupDb;
    try
    {
        setupDb = YamlSetupDatabaseLoader.Load(setupDbPath);
    }
    catch (Exception ex) when (ex is InvalidOperationException or YamlDotNet.Core.YamlException or IOException or UnauthorizedAccessException)
    {
        // Only an operator can fix the file, so the unit must not restart on it (status 3).
        Console.Error.WriteLine($"[FATAL] {setupDbPath} cannot be used: {ex.Message}");
        Console.Error.WriteLine("        Correct the file, then start the service again.");
        Environment.Exit(3);
        return;
    }
    if (setupDb != null)
    {
        var rootCfg = !string.IsNullOrWhiteSpace(setupDb.SqlRoot.Password) ? setupDb.SqlRoot : setupDb.SqlApp;
        config.DB.App.Host = rootCfg.Host;
        config.DB.App.Port = rootCfg.Port;
        config.DB.App.Database = setupDb.SqlApp.Database;
        config.DB.App.Username = rootCfg.Username;
        config.DB.App.Password = rootCfg.Password;
        // Prefer SqlApp.SslMode (matches runtime app connection); fall back to SqlRoot
        // if SqlApp wasn't populated. Empty/unset falls through to the SystemConfig default.
        var setupSslMode = !string.IsNullOrWhiteSpace(setupDb.SqlApp.SslMode)
            ? setupDb.SqlApp.SslMode
            : setupDb.SqlRoot.SslMode;
        if (!string.IsNullOrWhiteSpace(setupSslMode))
        {
            config.DB.App.SslMode = setupSslMode;
            // Audit connection uses the same mode during setup since db.yaml doesn't
            // exist yet and setup-database.yaml carries one choice per install.
            config.DB.Audit.SslMode = !string.IsNullOrWhiteSpace(setupDb.SqlAudit.SslMode)
                ? setupDb.SqlAudit.SslMode
                : setupSslMode;
        }
    }
}

// ICF-03/04/05: overlay environment variables for secret fields
var envOverlay = new ModularCA.Shared.Utils.EnvVarConfigOverlay();
envOverlay.Apply(config);

// Where a change to the configuration is saved: config.yaml alone until the instance-wide
// settings have been moved to the database, the settings store and the file after that.
var settingsPersistence = new ModularCA.Core.Services.Settings.SettingsPersistence(config, envOverlay, configPath);
// Whether the secrets the signer wraps still wait to be read because the remote signer did not
// answer at start; the node's health reports it until SignerSecretsRetryService reads them.
var signerSecretsState = new ModularCA.Core.Services.Settings.SignerSecretsState();

// CRYPTO-001: the central KeyAlgorithmPolicy takes the RSA signature padding mode from
// CertPolicy config each time it signs. This must happen before any certificate or CRL
// signing code runs. Default is PSS for new deployments; operators can revert
// to PKCS#1 v1.5 by setting CertPolicy.RsaSignaturePadding = "v15".
KeyAlgorithmPolicy.FollowRsaPadding(() => config.CertPolicy?.RsaSignaturePadding);

// AUTH-019: warn at startup when LDAP is enabled without TLS
if (config.LdapAuth.Enabled && !config.LdapAuth.UseSsl)
{
    Log.Warning("LDAP authentication is enabled without TLS (UseSsl=false). " +
        "Bind credentials will be transmitted in cleartext. " +
        "Set LdapAuth.UseSsl=true or use LDAPS (port 636) for production deployments.");
}

if (isSetupMode && !signerPaths.IsDedicated)
{
    Console.WriteLine("[WARNING] Running in setup mode.");
    Console.WriteLine("         Navigate to the web interface to complete initial setup.");

    // KC-11: generate a one-time setup token that the wizard must present on every request.
    // This prevents network-adjacent attackers from accessing the wizard even if they can
    // reach the port — the token is only visible on the server console.
    var setupToken = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    SetupTokenHolder.SetToken(setupToken);
    // Token is printed AFTER the Kestrel banner so it's the last thing on screen
    // and doesn't get buried by DB-query warnings.
}

// Validate every configured cron expression at startup. A typo in
// config.yaml previously silently disabled the associated job — now we fail fast with
// a clear error so operators see the problem before the scheduler starts skipping work.
if (!isSetupMode)
{
    var cronMap = new Dictionary<string, string?>(StringComparer.Ordinal)
    {
        ["Backup.Schedule"] = config.Backup.Schedule,
        ["CertExpiryNotification.Schedule"] = config.CertExpiryNotification.Schedule,
        ["ComplianceScan.Schedule"] = config.ComplianceScan.Schedule,
        ["AutoRenewal.Schedule"] = config.AutoRenewal.Schedule,
        ["Audit.Retention.Schedule"] = config.Audit.Retention.Schedule,
    };
    var cronErrors = ModularCA.Core.Services.SchedulerJobs.CronExpressionValidator.ValidateAll(cronMap);
    if (cronErrors.Count > 0)
    {
        Console.WriteLine("[FATAL] Invalid cron expression(s) in config.yaml:");
        foreach (var err in cronErrors)
            Console.WriteLine($"        {err}");
        Console.WriteLine("        Fix config.yaml and restart.");
        Environment.Exit(1);
    }
}

// === Serilog structured logging ===
// Quick feature flag lookup for logging sinks (before DI is available), filled in once the
// schema check below has passed. The UseSerilog callback reads it when the host is built.
// emit a warning when the lookup fails so operators running on cached defaults can see it;
// emit a warning when the metrics flag is explicitly disabled so silent monitoring loss is
// visible in SIEM.
var sinkFlags = new Dictionary<string, bool>();
var sinkFlagsQueryFailed = false;
Exception? sinkFlagsQueryError = null;
// What the sinks below and the metrics endpoint do, decided with them when the host is built
// and shown on the Settings page (GET /api/v1/admin/config, logSinks).
var logSinkState = new ModularCA.Shared.Models.Config.LogSinkState();
builder.Services.AddSingleton(logSinkState);

var serilogMinLevel = config.Logging.MinLevel?.ToLowerInvariant() switch
{
    "debug" => LogEventLevel.Debug,
    "warning" => LogEventLevel.Warning,
    "error" => LogEventLevel.Error,
    _ => LogEventLevel.Information
};
// Use a LoggingLevelSwitch so the min level can be changed at runtime via the config API.
var loggingLevelSwitch = new Serilog.Core.LoggingLevelSwitch(serilogMinLevel);
builder.Services.AddSingleton(loggingLevelSwitch);

// Enforce per-sink minimum level caps. Setting MinLevel=Debug
// globally must not pump Debug into persistent/remote sinks; only the console sink
// inherits the switch level. File/syslog/eventlog stay at Information minimum so a
// single local-debug session cannot blow up SIEM storage or log credentialed material.
var persistentSinkMinLevel = serilogMinLevel < LogEventLevel.Information
    ? LogEventLevel.Information
    : serilogMinLevel;

// Wire Serilog SelfLog to stderr + a Prometheus counter so sink
// failures (disk full, permission error, queue overflow) are visible. Registered
// once — subsequent calls are no-ops.
Serilog.Debugging.SelfLog.Enable(msg =>
{
    try
    {
        MetricsService.LogSinkDropped.Inc();
    }
    catch { /* registry not ready yet — ignore */ }
    try { Console.Error.WriteLine("[Serilog SelfLog] " + msg); } catch { }
});

// Running under a container or systemd, switch the console to the
// CompactJsonFormatter so Loki/Datadog/Fluent Bit get structured events from stdout.
// Interactive `dotnet run` keeps the human-readable template.
var runningInContainer = string.Equals(
    Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase);
var runningUnderSystemd = SystemdHelpers.IsSystemdService();
var consoleLogFormat = ConsoleLogFormatResolver.Resolve(
    config.Logging.ConsoleFormat, runningUnderSystemd, runningInContainer);

// Resolve VerboseErrors: env var overrides config.yaml.
// When false (production default), EF Core and ASP.NET framework errors are clamped to
// Critical so only clean application-level messages appear. When true (dev/staging),
// full stack traces flow through for debugging.
var verboseErrors = config.Logging.VerboseErrors;
var verboseEnv = Environment.GetEnvironmentVariable("MODULARCA_VERBOSE_ERRORS");
if (!string.IsNullOrEmpty(verboseEnv))
    verboseErrors = string.Equals(verboseEnv, "true", StringComparison.OrdinalIgnoreCase)
                 || verboseEnv == "1";

// In setup mode, force verbose off — the placeholder DB generates useless errors.
if (isSetupMode)
    verboseErrors = false;

var efCoreLevel = verboseErrors ? LogEventLevel.Warning : LogEventLevel.Fatal;
var aspNetLevel = verboseErrors ? LogEventLevel.Warning : LogEventLevel.Warning; // always Warning minimum

builder.Host.UseSerilog((context, services, configuration) =>
{
    configuration.MinimumLevel.ControlledBy(loggingLevelSwitch);
    ModularCA.Core.Logging.LogLevelOverrides.Apply(configuration, aspNetLevel, efCoreLevel)
        .Enrich.FromLogContext()
        .Enrich.WithProperty("Application", "ModularCA")
        // Enrollment tokens travel in the path; no sink may keep them (AuditPathRedaction).
        .Enrich.With(new ModularCA.Core.Logging.RequestPathRedactionEnricher());

    // Console sink — one line per event with a syslog priority prefix under systemd, CLEF
    // JSON for a container's log shipper, readable template for a terminal. See
    // ConsoleLogFormatResolver for why systemd and container are no longer the same case.
    switch (consoleLogFormat)
    {
        case ConsoleLogFormat.Systemd:
            configuration.WriteTo.Console(new SystemdTextFormatter());
            break;
        case ConsoleLogFormat.Json:
            configuration.WriteTo.Console(new CompactJsonFormatter());
            break;
        default:
            configuration.WriteTo.Console(outputTemplate:
                "[{Timestamp:yyyy-MM-dd HH:mm:ss} {Level:u3}] {SourceContext}{NewLine}  {Message:lj}{NewLine}{Exception}");
            break;
    }

    // File sink (always JSON) — capped at persistentSinkMinLevel so Debug does not
    // reach rolled files when toggled globally.
    // Resolve a relative path against the binary, not the process CWD. Serilog's file sink
    // resolves relative paths against Environment.CurrentDirectory, which under systemd is
    // whatever WorkingDirectory= says and under `dotnet run` is the project directory. The
    // bootstrap sink above already uses AppContext.BaseDirectory, so the two logs landed in
    // different places and an operator tailing the app directory saw only the bootstrap file
    // while every controller warning went somewhere else.
    // An empty FilePath would make Path.Combine return the base directory itself, so the sink
    // would target a directory instead of failing loudly. AdminConfigController accepts any
    // non-null value, empty string included, so fall back to the documented default.
    var configuredLogPath = string.IsNullOrWhiteSpace(config.Logging.FilePath)
        ? "logs/modularca-.log"
        : config.Logging.FilePath;
    var resolvedLogPath = Path.IsPathRooted(configuredLogPath)
        ? configuredLogPath
        : Path.Combine(AppContext.BaseDirectory, configuredLogPath);

    // Not shared: one process writes this file (the signer role logs under its own directory).
    // Shared mode makes the sink create a named system mutex before it opens the file, which
    // .NET cannot do when the account's home is not writable. That is so under the hardened
    // systemd unit: the step failed for every file name the sink tried, the sink dropped every
    // event, and the node ran with no log file at all (LogFileSinkGuardTests).
    configuration.WriteTo.File(new CompactJsonFormatter(), resolvedLogPath,
        restrictedToMinimumLevel: persistentSinkMinLevel,
        rollingInterval: RollingInterval.Day,
        retainedFileCountLimit: config.Logging.RetentionDays,
        fileSizeLimitBytes: (long)config.Logging.MaxFileSizeMb * 1024 * 1024,
        rollOnFileSizeLimit: true,
        flushToDiskInterval: TimeSpan.FromSeconds(2));

    // Syslog sink (RFC 5424 — SecurityOnion, Splunk, rsyslog) — gated solely by the
    // Syslog.Enabled feature flag (admin UI toggle). YAML controls sink-specific
    // config (host, port, protocol, app name, facility) only; a valid Host is still
    // required before the sink is wired so an enabled-but-unconfigured flag is a
    // no-op. The Facility string is parsed against Serilog.Sinks.Syslog.Facility;
    // malformed/unknown values fall back to Local0 rather than crashing startup.
    logSinkState.Set(ModularCA.Shared.Models.Config.LogSinkState.Decide(sinkFlags, config.Logging.Syslog, OperatingSystem.IsWindows()));
    if (logSinkState.SyslogSending)
    {
        var syslogFacility = Enum.TryParse<Serilog.Sinks.Syslog.Facility>(
            config.Logging.Syslog.Facility, ignoreCase: true, out var parsedFacility)
            ? parsedFacility
            : Serilog.Sinks.Syslog.Facility.Local0;
        if (config.Logging.Syslog.Protocol?.ToUpperInvariant() == "TCP")
            configuration.WriteTo.TcpSyslog(config.Logging.Syslog.Host, config.Logging.Syslog.Port,
                appName: config.Logging.Syslog.AppName,
                facility: syslogFacility);
        else
            configuration.WriteTo.UdpSyslog(config.Logging.Syslog.Host, config.Logging.Syslog.Port,
                appName: config.Logging.Syslog.AppName,
                facility: syslogFacility);
    }

    // Windows Event Log sink — gated solely by the EventLog.Enabled feature flag
    // (admin UI toggle). YAML controls Source/LogName only.
    if (logSinkState.EventLogWriting && OperatingSystem.IsWindows())
    {
        configuration.WriteTo.EventLog(
            config.Logging.EventLog.Source,
            logName: config.Logging.EventLog.LogName,
            restrictedToMinimumLevel: persistentSinkMinLevel);
    }

    // Network sink (TCP — SecurityOnion, Splunk HEC, custom collectors)
    // Uses syslog TCP for network forwarding. For dedicated TCP/UDP sinks,
    // configure Syslog with TCP protocol and the target SIEM endpoint.
    // Direct TCP sink support can be added when Serilog.Sinks.Network API stabilizes.
});

// Add services to the container.
//
// Refuse a MySQL/MariaDB configuration before anything opens a connection. This build speaks
// PostgreSQL only, and the failure mode without this check is either an unreadable protocol
// error from deep inside Npgsql or — far worse — a migration applied over a live MariaDB
// schema. The guard names docs/architecture/postgresql-migration.md and the three-step upgrade
// path, so the operator learns they ran the upgrade out of order rather than filing a bug.
//
// Skipped in setup mode, where the database is not configured yet and the port is whatever
// default the wizard has not yet overwritten.
if (!isSetupMode)
{
    try
    {
        ModularCA.Shared.Utils.LegacyDatabaseGuard.EnsureNotMySql(config.DB);
    }
    catch (InvalidOperationException ex)
    {
        Console.Error.WriteLine($"[FATAL] {ex.Message}");
        Environment.Exit(1);
    }
}

// Enforce TLS on PostgreSQL connections. Default is "Required"; operators can tighten to
// VerifyCA/VerifyFull or (non-compliant) downgrade via db.yaml / env var. Unparseable values
// clamp back to SslMode.Require so a typo cannot silently drop TLS.
var appConnStr = ModularCA.Shared.Utils.PostgresConnection.Build(config.DB.App);

// === Process roles ===
// Every role by default: one process, the signer in it, as every install before stage 2.
// --role signer runs the keystore and the signing service alone and returns here when it
// stops; the node roles (enrollment, validation, control) each host their own controllers,
// middleware and background work, in any combination, and reach a signer as Signer.Mode says.
// The command line wins; Roles in config.yaml is the fallback; neither means every role.
ModularCA.API.Startup.ProcessRole processRoles;
try
{
    processRoles = ModularCA.API.Startup.ProcessRoles.Parse(args, config.Roles);
}
catch (ArgumentException ex)
{
    Console.Error.WriteLine($"[FATAL] {ex.Message}");
    Environment.Exit(1);
    throw;
}
var activeRoles = new ModularCA.API.Startup.ActiveRoles(processRoles);
builder.Services.AddSingleton(activeRoles);
// The control role gates the most: the console and wizard surface, every startup write, and
// the scheduled jobs that mutate. Named once so the gates below read the same.
var controlActive = activeRoles.Has(ModularCA.API.Startup.ProcessRole.Control);
// The instance's mode: what it may do right now. Kept in a small file on this host, beside the
// hub's socket when MODULARCA__HUB__SOCKET names one and in config/ otherwise, never in the
// database. With no hub socket and no file it is full, as an install with no hub always was.
// The setup wizard runs before there is an instance, so it is always full.
var hubSocketPath = Environment.GetEnvironmentVariable(ModularCA.Shared.Modes.InstanceModeStore.HubSocketVariable);
if (string.IsNullOrWhiteSpace(hubSocketPath)) hubSocketPath = null;
ModularCA.Shared.Modes.InstanceModeStore? instanceModeStore = null;
if (!isSetupMode)
{
    try
    {
        instanceModeStore = ModularCA.Shared.Modes.InstanceModeStore.Open(
            hubSocketPath,
            Environment.GetEnvironmentVariable(ModularCA.Shared.Modes.InstanceModeStore.HubStartModeVariable),
            Path.Combine(AppContext.BaseDirectory, "config"));
    }
    catch (ArgumentException ex)
    {
        Console.Error.WriteLine($"[FATAL] {ex.Message}");
        Environment.Exit(1);
        throw;
    }
    builder.Services.AddSingleton(instanceModeStore);
    var modeAtStart = instanceModeStore.Current;
    if (modeAtStart.Mode != ModularCA.Shared.Modes.InstanceMode.Full)
        Log.Warning("This instance starts in {Mode} (set by {Source}{SetBy}); record at {Path}",
            ModularCA.Shared.Modes.InstanceModeGate.DisplayName(modeAtStart.Mode),
            ModularCA.Shared.Modes.InstanceModeStore.SourceName(modeAtStart.Source),
            modeAtStart.SetBy == null ? "" : " " + modeAtStart.SetBy,
            instanceModeStore.FilePath);
}
builder.Services.AddSingleton<ModularCA.Shared.Modes.IInstanceModeGate>(
    instanceModeStore ?? (ModularCA.Shared.Modes.IInstanceModeGate)ModularCA.Shared.Modes.FullInstanceModeGate.Instance);
// A process with the ingress role and nothing else terminates TLS and forwards; it holds no
// key, hosts no controller, no scheduler and no console, and needs no signer at all.
var ingressOnly = !activeRoles.HasAnyNodeRole && !activeRoles.Has(ModularCA.API.Startup.ProcessRole.Signer);
if (ModularCA.API.Startup.SignerIdentityCommands.IsIdentityCommand(args))
{
    // The identity of the signer channel is the signer role's to create; the node receives
    // its half from the operator. These need the Signer section and nothing else.
    if (processRoles != ModularCA.API.Startup.ProcessRole.Signer)
    {
        Console.Error.WriteLine("[FATAL] --init-identity, --issue-node-identity and --rekey-identity run on the signer role: add --role signer.");
        Environment.Exit(1);
    }
    Log.Information("Operator triggered a signer identity command ({Args})", string.Join(' ', args));
    Environment.Exit(ModularCA.API.Startup.SignerIdentityCommands.Run(args, config.Signer, signerPaths));
}
if (processRoles == ModularCA.API.Startup.ProcessRole.Signer)
{
    Log.Information("Starting in the signer role");
    Environment.Exit(await ModularCA.API.Startup.SignerRole.RunAsync(config, appConnStr, isSetupMode, signerPaths));
}

// The setup wizard is the control role's. A process without it has nothing to serve on an
// unconfigured install and no way to become configured, so it says so instead of listening.
if (isSetupMode && !activeRoles.Has(ModularCA.API.Startup.ProcessRole.Control))
{
    Console.Error.WriteLine("[FATAL] This install is not configured, and the setup wizard is served by the control role.");
    Console.Error.WriteLine("        Complete the setup wizard as a single process (or with --role control) first, then split the roles.");
    Environment.Exit(1);
}
Console.WriteLine($"[ROLES] This process runs: {string.Join(", ", activeRoles.Names)}"
    + (activeRoles.Has(ModularCA.API.Startup.ProcessRole.Signer) ? " (signer in process)"
        : ingressOnly ? " (no signer: the ingress holds no key)"
        : " (signer as Signer.Mode says)"));
Log.Information("Process roles: {Roles}", string.Join(",", activeRoles.Names));

// Schema check for the application and audit databases (SchemaStartup.EnforceAllAsync), before
// this process reads either: the sink flags just below, the keystore unlock and the HSM signers,
// the mTLS and EST anchors and the CMP check in the listener setup all read the application
// database. Both are read, and ownership checked,
// before either is written. The control role applies pending migrations; every other role waits
// for it. An unreachable database, a migration in progress or a migration that failed on a
// transient error is waited for or retried up to Schema.WaitSeconds, extending the systemd start
// timeout, then the process exits 75 to be retried; anything the operator must fix exits 3. A
// missing or empty database is left to setup recovery below. Setup mode skips the check:
// bootstrap creates the schema. An ingress-only process reads the application database (the
// listener's trust anchors) and never the audit database, and applies no migration.
// What the continuity step below found, for /health/ready.
// The keystores of this process when the settings step below unlocked them for the whole start,
// or why it could not. See there; the signer further down runs on the same unlock.
ModularCA.Keystore.Signing.SignerBootstrap? unlockedForStart = null;
Exception? unlockForStartFailure = null;

var continuityState = new ModularCA.API.Startup.ContinuityStartState();
// The lock this node holds on the application database for as long as it runs, on a connection
// of its own: a restore that finds it held is refused, and this start waits for, or gives way
// to, a restore that holds the database (ModularCA.Database.RestoreLock). Never taken in setup mode.
var servingLock = new ModularCA.Database.ServingDatabaseLock(appConnStr, ModularCA.Database.RestoreLock.NodeKey,
    new Serilog.Extensions.Logging.SerilogLoggerFactory(Log.Logger).CreateLogger("ModularCA.RestoreLock"));
builder.Services.AddSingleton(servingLock);
// What keeps this node's own requests and jobs away from a restore started from its console, and
// ends the node, as a restore found beside it does, once that restore has changed the instance.
var restoreGate = new ModularCA.Core.Services.NodeRestoreGate(
    new Serilog.Extensions.Logging.SerilogLoggerFactory(Log.Logger).CreateLogger("ModularCA.RestoreGate"),
    ModularCA.API.Startup.SchemaStartup.ExitProcess);
builder.Services.AddSingleton(restoreGate);
if (!isSetupMode)
{
    var schemaTargets = new List<ModularCA.API.Startup.SchemaTarget>
    {
        new("application", DatabaseKind.Application, config.DB.App),
    };
    if (!ingressOnly && !string.IsNullOrWhiteSpace(config.DB.Audit.Database))
        schemaTargets.Add(new("audit", DatabaseKind.Audit, config.DB.Audit));
    // The web host, which handles SIGTERM and Ctrl+C later, does not exist yet: until the schema
    // step ends, a stop cancels it, so a migration or maintenance statement still running is
    // cancelled on the server rather than left running there, and the process exits 0.
    using (var schemaStop = ModularCA.API.Startup.StopSignal.Listen())
    {
        try
        {
            // First the restore lock, so no migration and no start-up write below can meet a restore:
            // a restore in progress is waited for (Schema.RestoreWaitSeconds), then the process exits 75.
            var lockExit = await ModularCA.API.Startup.SchemaStartup.TakeServingLockAsync(
                servingLock, config.DB.App, config.Schema, new SystemdNotifier(), schemaStop.Token);
            if (lockExit is int lockCode)
            {
                await Log.CloseAndFlushAsync();
                Environment.Exit(lockCode);
            }
            // From here on: a restore found beside this running node ends the node with status 75.
            ModularCA.API.Startup.SchemaStartup.ExitWhenRestoreFoundBeside(servingLock, "node");
            var schemaExit = await ModularCA.API.Startup.SchemaStartup.EnforceAllAsync(
                schemaTargets, controlActive, config.Schema, new SystemdNotifier(), schemaStop.Token);
            if (schemaExit is int code)
            {
                await Log.CloseAndFlushAsync();
                Environment.Exit(code);
            }
        }
        catch (Exception) when (schemaStop.Token.IsCancellationRequested)
        {
            Log.Warning("Stopped during the schema step, as asked. A statement that was running was cancelled on the server: "
                + "a migration it belonged to was rolled back, and maintenance it belonged to is recorded as not completed. "
                + "Starting this release again continues from there.");
            await Log.CloseAndFlushAsync();
            Environment.Exit(0);
        }
    }

    // The instance-wide settings come from the database from here on. The control role moves
    // them there out of config.yaml the first time; every role then takes the stored values,
    // before anything below is configured from one. A process that is the signer and nothing
    // else reads no settings.
    if (activeRoles.HasAnyNodeRole || ingressOnly)
    {
        try
        {
            // The secrets come back through a signer: the remote one this node is configured
            // for, or this process's own keystore. An ingress holds no key and uses no secret.
            var settingsSignerIsRemote = !processRoles.HasFlag(ModularCA.API.Startup.ProcessRole.Signer) && config.Signer.IsRemote;

            // One unlock for the whole start. The settings step needs a signer to unwrap the
            // secrets, and the node needs one to run on; each used to unlock the keystores for
            // itself, and deriving the keys is slow on purpose, so a start spent twice as long
            // on it as it had to. When this process will hold the signer over the same files,
            // they are unlocked here once and both use the result. A failure here decides
            // nothing: the settings step is told, and the place below that has always decided
            // between refusing to start and starting locked makes its own attempt and decides.
            if (!isSetupMode && !ingressOnly && !settingsSignerIsRemote
                && SameFile(signerPaths.KeystoreYamlPath, Path.Combine(AppContext.BaseDirectory, "config", "keystore.yaml"))
                && SameFile(signerPaths.KeystoresDirectory, Path.Combine(AppContext.BaseDirectory, "keystores")))
            {
                try
                {
                    unlockedForStart = ModularCA.Keystore.Signing.SignerBootstrap.Unlock(
                        yamlPath: Path.Combine(AppContext.BaseDirectory, "config", "keystore.yaml"),
                        keystorePath: Path.Combine(AppContext.BaseDirectory, "keystores"),
                        dbConnectionString: appConnStr,
                        completeSystemKeyMove: true);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    unlockForStartFailure = ex;
                }
            }

            var settingsOutcome = await ModularCA.API.Startup.SettingsStartup.RunAsync(config, envOverlay, settingsPersistence, controlActive,
                ingressOnly ? null : new ModularCA.API.Startup.SettingsStartup.SignerAccess(
                    settingsSignerIsRemote, signerPaths.KeystoresDirectory, signerPaths.KeystoreYamlPath,
                    unlockedForStart, unlockForStartFailure));
            // A node started before its signer listens (a pod or two units started together)
            // reads the wrapped secrets in the background once the signer answers, and its
            // health says not ready until then: SignerSecretsRetryService.
            if (settingsOutcome.SignerUnreachable && settingsOutcome.Report.Snapshot.ImportedAt != null)
                signerSecretsState.MarkPending("The secrets the signer wraps have not been read: the signer has not answered since this process started.");
        }
        catch (Exception ex)
        {
            Log.Fatal(ex, "The settings could not be read from the database.");
            Console.Error.WriteLine($"[FATAL] The settings could not be read from the database: {ex.GetType().Name}: {ex.Message}");
            await Log.CloseAndFlushAsync();
            Environment.Exit(ModularCA.API.Startup.SchemaStartup.ExitCode);
        }

        // What was read from the configuration above this point, read again from the settings
        // that are now in force.
        loggingLevelSwitch.MinimumLevel = config.Logging.MinLevel?.ToLowerInvariant() switch
        {
            "debug" => LogEventLevel.Debug,
            "warning" => LogEventLevel.Warning,
            "error" => LogEventLevel.Error,
            _ => LogEventLevel.Information
        };
        var storedCronErrors = ModularCA.Core.Services.SchedulerJobs.CronExpressionValidator.ValidateAll(
            new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["Backup.Schedule"] = config.Backup.Schedule,
                ["CertExpiryNotification.Schedule"] = config.CertExpiryNotification.Schedule,
                ["ComplianceScan.Schedule"] = config.ComplianceScan.Schedule,
                ["AutoRenewal.Schedule"] = config.AutoRenewal.Schedule,
                ["Audit.Retention.Schedule"] = config.Audit.Retention.Schedule,
            });
        if (storedCronErrors.Count > 0)
        {
            Console.WriteLine("[FATAL] Invalid cron expression(s) in the stored settings:");
            foreach (var err in storedCronErrors)
                Console.WriteLine($"        {err}");
            await Log.CloseAndFlushAsync();
            Environment.Exit(1);
        }
    }

    // Rollback continuity: the control role compares the machine's incarnation with the one the
    // database last saw, here, before the web host, the scheduler or any CRL generation exists
    // in this process. A change raises the CRL numbers, is recorded and stands as a notice; it
    // never stops the start. Only the control role compares, so the processes of a split
    // install do not each store their own view; it is also the role that generates CRLs on a
    // schedule. Two control processes starting together take a database lock in turn.
    if (controlActive)
        await ModularCA.API.Startup.ContinuityStartup.RunAsync(config, continuityState);

    // The instance's identifier: the control role stores it once, at the first start of a build
    // that keeps it, from the fingerprint of the system signing CA as it is then. Every later
    // start finds it stored and writes nothing. Here, so it is stored before the hub's socket
    // opens and hello is asked for it. It never stops the start.
    if (controlActive)
        await ModularCA.API.Startup.InstanceIdStartup.RunAsync(config);

    try
    {
        using var flagConn = new Npgsql.NpgsqlConnection(appConnStr);
        flagConn.Open();
        // Quoted identifiers: EF created these as "FeatureFlags"."Name", and PostgreSQL folds
        // unquoted identifiers to lower case, so an unquoted copy of this query would look for
        // a table called featureflags and fail.
        using var flagCmd = new Npgsql.NpgsqlCommand(
            """SELECT "Name", "Enabled" FROM "FeatureFlags" WHERE "Name" IN ('Syslog.Enabled','EventLog.Enabled','Metrics.Enabled')""",
            flagConn);
        using var reader = flagCmd.ExecuteReader();
        while (reader.Read())
            sinkFlags[reader.GetString(0)] = reader.GetBoolean(1);
    }
    catch (Exception ex)
    {
        // DB may not exist yet (first run before bootstrap). Remember so we can log a
        // warning after the host logger is wired up.
        sinkFlagsQueryFailed = true;
        sinkFlagsQueryError = ex;
    }
}

// EF Core command interceptor measuring db query duration.
// Shared singleton instance — interceptor itself is stateless and thread-safe.
var dbDurationInterceptor = new ModularCA.Core.Services.DbCommandDurationInterceptor();

// Default CommandTimeout (30s) applied at registration. Heavy paths
// (CRL generation, compliance reports, compliance scan, cert list) may override to a
// higher value via `db.Database.SetCommandTimeout(...)` before executing long queries.
const int defaultCommandTimeoutSeconds = 30;

// In setup mode with no DB credentials, the prior code wired a dummy
// connection to the database default port as root with empty password — a footgun on
// developer machines running a local server. Instead register a sentinel DbContextOptions
// that fails loudly on first query, forcing callers in setup mode to route through the setup
// wizard.
if (isSetupMode && string.IsNullOrWhiteSpace(config.DB.App.Username))
{
    builder.Services.AddDbContext<ModularCADbContext>(options =>
        options.UseNpgsql(
            // Syntactically-valid but unusable connection string: the hostname is an RFC
            // 2606 reserved name that will never resolve, and the credentials are empty.
            // Npgsql needs no server version, so unlike the MySQL provider this never
            // attempts a connection just to build the model.
            "Host=setup-placeholder.invalid;Database=modularca-setup;Username=disabled;Password=disabled",
            npgsql => npgsql.CommandTimeout(defaultCommandTimeoutSeconds))
        .AddInterceptors(dbDurationInterceptor)
        .ConfigureWarnings(w => w.Ignore(
            Microsoft.EntityFrameworkCore.Diagnostics.CoreEventId
                .PossibleIncorrectRequiredNavigationWithQueryFilterInteractionWarning)));
}
else
{
    builder.Services.AddDbContext<ModularCADbContext>(options =>
        options.UseNpgsql(
            appConnStr,
            npgsql => npgsql.CommandTimeout(defaultCommandTimeoutSeconds)
        ).AddInterceptors(dbDurationInterceptor)
        .ConfigureWarnings(w => w.Ignore(
            Microsoft.EntityFrameworkCore.Diagnostics.CoreEventId
                .PossibleIncorrectRequiredNavigationWithQueryFilterInteractionWarning)));
}

builder.Services.AddSingleton(config);
builder.Services.AddSingleton(envOverlay);
builder.Services.AddSingleton(settingsPersistence);
builder.Services.AddSingleton(signerSecretsState);
// What the readiness check last learned of the signer, with its time; the hub's inventory reads it.
builder.Services.AddSingleton<ModularCA.Core.Services.SignerContactState>();
// The first TLS handshake of each kind of connection, for the log, the health data and the readiness report.
builder.Services.AddSingleton<ModularCA.Shared.Net.TlsObservations>();
// What the readiness check last learned of the signer's issuance journal, for the hub's inventory.
builder.Services.AddSingleton<ModularCA.Core.Services.Journal.SignerJournalState>();
builder.Services.AddSingleton<ModularCA.Core.Services.AuditHashChainService>();

// Entitlements are resolved once from a signed licence file and never change while the process
// runs, so this is a singleton: installing a licence is a file drop and a restart. A missing,
// malformed or unsigned licence degrades to the free edition and logs why — it is never a
// startup failure, because refusing to boot a certificate authority over a licence file would
// take issuance, CRL and OCSP down for a paperwork problem.
//
// Note this is deliberately NOT IFeatureFlagService. Flags live in a database table an
// administrator can edit; an entitlement stored where the operator can flip it is not an
// entitlement. The two compose: available = entitled && enabled.
builder.Services.AddSingleton<ModularCA.Shared.Interfaces.IEntitlementService>(sp =>
{
    var licensePath = Path.Combine(AppContext.BaseDirectory, "config", "license.lic");
    string? document = null;
    try
    {
        if (File.Exists(licensePath))
            document = File.ReadAllText(licensePath);
    }
    catch (Exception ex)
    {
        // An unreadable file is the free edition, same as an absent one. Logged via the service
        // below rather than here so there is a single place that reports licence state.
        Serilog.Log.Warning(ex, "License file at {Path} could not be read", licensePath);
    }

    return new ModularCA.Core.Services.EntitlementService(
        document,
        sp.GetService<Microsoft.Extensions.Logging.ILogger<ModularCA.Core.Services.EntitlementService>>());
});

// === Audit database (optional — only registered if configured) ===
if (!string.IsNullOrWhiteSpace(config.DB.Audit.Database))
{
    // Audit DB gets the same TLS-Required default as the app DB.
    var auditConnStr = ModularCA.Shared.Utils.PostgresConnection.Build(config.DB.Audit);
    builder.Services.AddDbContext<AuditDbContext>(options =>
        options.UseNpgsql(
            auditConnStr,
            npgsql => npgsql.CommandTimeout(defaultCommandTimeoutSeconds)
        ).AddInterceptors(dbDurationInterceptor));
}

builder.Services.AddScoped<ISigningProfileService, SigningProfileService>();

builder.Services.AddScoped<IssuanceValidationService>();
builder.Services.AddScoped<CertificateBuilderService>();
builder.Services.AddSingleton<IPqcKeyGenerationService, PqcKeyGenerationService>();
builder.Services.AddScoped<ICertPolicyService, CertPolicyService>();
builder.Services.AddScoped<IQuotaService, QuotaService>();
builder.Services.AddScoped<ISpacePolicyChangeService, SpacePolicyChangeService>();
builder.Services.AddScoped<IEffectivePolicyResolver, EffectivePolicyResolver>();
builder.Services.AddScoped(sp => new ModularCA.Core.Services.PqcOnly.PqcOnlyImpactService(
    sp.GetRequiredService<ModularCADbContext>(), sp.GetRequiredService<IEffectivePolicyResolver>(), sp.GetService<SystemConfig>()));
builder.Services.AddScoped<ModularCA.Auth.Authorization.IControlledUserCeremonyService, ModularCA.Auth.Authorization.ControlledUserCeremonyService>();
builder.Services.AddScoped<ICertificateIssuanceService, CertificateIssuanceService>();
builder.Services.AddScoped<ICertificateAccessService, CertificateAccessService>();
builder.Services.AddScoped<ICertificateAccessEvaluator, CertificateAccessEvaluator>();
builder.Services.AddScoped<ICertificateAccessAssignment, CertificateAccessAssignment>();
builder.Services.AddScoped<IUserManagementService, UserManagementService>();

builder.Services.AddScoped<ICsrService, CsrService>();
builder.Services.AddScoped<ICrlService, CrlService>();
builder.Services.AddScoped<ICaServiceUrlService, CaServiceUrlService>();

builder.Services.AddScoped<ICrlConfigurationService, CrlConfigurationService>();
builder.Services.AddSchedulerJob<LdapPublisherJob>(activeRoles);
builder.Services.AddSchedulerJob<CrlExportJob>(activeRoles);
// Singleton registry of system (singleton) scheduler jobs — backs the unified
// /api/v1/admin/scheduler endpoints (cron writeback, manual-run dispatch). Holds
// no per-request state so a single instance is safe; each manual run creates its
// own DI scope.
builder.Services.AddSingleton<ModularCA.Shared.Interfaces.ISchedulerJobRegistry, ModularCA.Core.Services.SchedulerJobRegistry>();

// SchedulerJobRunner — shared per-execution wrapper for timeout, metrics, audit, and
// SchedulerJobStates persistence. Required by SingletonCronJob and PerRowScheduledJob
// inheritors. The instanceId is sourced from SchedulerService.InstanceId so failure
// alerts attribute the right replica even when multiple instances race for the lease.
builder.Services.AddSingleton(sp => new ModularCA.Core.Services.SchedulerJobRunner(
    sp,
    sp.GetRequiredService<ILogger<ModularCA.Core.Services.SchedulerJobRunner>>(),
    sp.GetRequiredService<SystemConfig>(),
    ModularCA.Core.Services.SchedulerService.InstanceId));
// The published-CRL check of a start, registered before the scheduler: hosted services start in
// order and each is awaited, so a CRL read back with a higher number than the database knows has
// raised the counters before the scheduler ticks. The control role runs it, as it runs the
// incarnation comparison above.
builder.Services.AddSingleton(continuityState);
builder.Services.AddScoped<ModularCA.Core.Services.Continuity.IPublishedCrlReader, ModularCA.Core.Services.Continuity.LdapPublishedCrlReader>();
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.API.Services.PublishedCrlCheckService>();

// The merge of revocations from the signer's journal: after a database has gone back in time the
// node makes again the revocations the journal holds and the database lacks. The CRL service
// runs it for a CA before that CA's first CRL of this process; the control role also runs it for
// every CA in the background after start, so the node is ready without waiting for it.
builder.Services.AddSingleton<ModularCA.Core.Services.Journal.JournalMergeState>();
// Its certificate half runs first in each pass: a certificate the database lost is written back
// from the journal's record, so a revocation of it finds its row.
builder.Services.AddSingleton<ModularCA.Core.Services.Journal.IJournalCertificateMerge, ModularCA.Core.Services.Journal.JournalCertificateMerge>();
builder.Services.AddSingleton<ModularCA.Core.Services.Journal.IJournalRevocationMerge, ModularCA.Core.Services.Journal.JournalRevocationMerge>();
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.Core.Services.Journal.JournalMergeService>();
// A CA made before the certificate history existed (or by bootstrap) gets its first entry, in
// the background after the start and never while the instance is in DR mode.
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.Core.Services.CaCertificateHistoryService>();
// A CA re-key that stopped between the signer's activation and the database's is completed in the
// background after the start, never while the instance is in DR mode.
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.Core.Services.CaRekeyReconcileService>();
// Certificates saved before their key fingerprint was recorded get it in the background after the
// start, a batch at a time; until a row has it, the compromised-key check parses that row.
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.Core.Services.KeyFingerprintBackfillService>();

// The console's software update: stages a signed package in updates/ and asks the root host
// helper to install it. Only the release key built into this binary verifies a package.
builder.Services.AddSingleton(_ => new ModularCA.Core.Services.Updates.SoftwareUpdateService(
    new ModularCA.Core.Services.Updates.SoftwareUpdateLayout(AppContext.BaseDirectory),
    ModularCA.API.Startup.ReleaseSignatureCommand.BuiltInPublicKey(),
    ModularCA.Core.Services.Updates.SoftwareUpdateService.AssemblyVersion(),
    ModularCA.Core.Services.Updates.SoftwareUpdateHost.Production(SystemdHelpers.IsSystemdService())));
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.API.Services.SoftwareUpdateResultService>();

// The scheduler runs where a role that owns jobs runs: the control plane, or an enrollment
// process for its protocol sweeps. A validation-only process hosts none. The lease is the
// control plane's usual one, or the enrollment set's own when control is elsewhere.
if (!isSetupMode && ModularCA.API.Startup.SchedulerJobRoles.RunsScheduler(activeRoles))
{
    var schedulerLeaseName = ModularCA.API.Startup.SchedulerJobRoles.LeaseNameFor(activeRoles);
    builder.Services.AddHostedService(sp => new SchedulerService(
        sp,
        sp.GetRequiredService<ILogger<SchedulerService>>(),
        sp.GetRequiredService<SystemConfig>(),
        sp.GetService<TimeProvider>(),
        schedulerLeaseName,
        sp.GetRequiredService<ModularCA.Shared.Modes.IInstanceModeGate>(),
        ModularCA.API.Startup.SchedulerJobRoles.ModeOperationOf,
        () => servingLock.HoldReason ?? restoreGate.HoldReason,
        restoreGate.TryEnterWork));
}
else if (!isSetupMode)
{
    Console.WriteLine("[SCHEDULER] Not hosted: no role active in this process owns a scheduled job.");
}

// Bounded-channel drain for network audit rows. Replaces the
// per-request Task.Run/CreateScope pattern in RequestAuditMiddleware; batches
// AuditNetworkEntity inserts (100 rows or 1 s) so hot-path requests never pay
// a DB round-trip. Runs in both setup and runtime mode so the setup UI's
// self-traffic is still auditable.
builder.Services.AddHostedService<AuditNetworkDrainService>();

// Stage 2 TLS provisioning: if Mode=Pending, or the self-issued PFX is gone (a restore onto a
// new host), register the hosted service that issues the web TLS cert via the standard
// pipeline at startup. It issues a certificate and rewrites config.yaml, so it is the control
// plane's.
if (!isSetupMode && activeRoles.Has(ModularCA.API.Startup.ProcessRole.Control)
    && ModularCA.Core.Services.WebTlsProvisioningService.NeedsProvisioning(config.Https, AppContext.BaseDirectory))
    builder.Services.AddHostedService<ModularCA.Core.Services.WebTlsProvisioningService>();

builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<ICurrentUserService, CurrentUserService>();

builder.Services.AddScoped<ICertificateRevocationService, CertificateRevocationService>();
// Revocation of what the database does not hold: tombstones and adoption of a supplied certificate.
builder.Services.AddScoped<ModularCA.Core.Services.RevokedSerialService>();

// ACME Protocol Services
builder.Services.AddScoped<IAcmeNonceService, AcmeNonceService>();
builder.Services.AddScoped<IAcmeAccountService, AcmeAccountService>();
builder.Services.AddScoped<IAcmeJwsService, AcmeJwsService>();
builder.Services.AddScoped<IAcmeAuthorizationService, AcmeAuthorizationService>();
builder.Services.AddScoped<IAcmeChallengeService, AcmeChallengeService>();
builder.Services.AddScoped<IAcmeOrderService, AcmeOrderService>();
builder.Services.AddScoped<ICaaCheckService, CaaCheckService>();
// Per-account ACME rate limiter (new-order / finalize /
// failed-validation). Runs alongside the per-IP buckets in ProtocolRateLimitMiddleware.
builder.Services.AddSingleton<IAcmeAccountRateLimiter, AcmeAccountRateLimiter>();
builder.Services.AddSchedulerJob<AcmeCleanupJob>(activeRoles);
// Orphaned enrollment requests from every protocol, plus SCEP/CMP transaction sweeps.
builder.Services.AddSchedulerJob<ProtocolCleanupJob>(activeRoles);
// The ACME http-01 validator must NOT auto-follow
// redirects to arbitrary hosts. We disable the default auto-redirect behavior
// here; AcmeChallengeService performs a single-hop, allow-listed redirect
// handoff manually per RFC 8555 §8.3.
builder.Services.AddHttpClient("AcmeChallenge")
    .ConfigurePrimaryHttpMessageHandler(() => new System.Net.Http.SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        MaxConnectionsPerServer = 4,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        PooledConnectionLifetime = TimeSpan.FromSeconds(30)
    })
    .ConfigureHttpClient(c =>
    {
        // Per-challenge timeout: matches the redirect-prevention remediation. The
        // per-request deadline is enforced by a CancellationTokenSource inside
        // the validator so individual address attempts are capped.
        c.Timeout = TimeSpan.FromSeconds(10);
    });
builder.Services.AddHttpClient("CtLog")
    .ConfigurePrimaryHttpMessageHandler(sp => ModularCA.Shared.Net.TlsObservingHttp.CreateHandler(
        sp.GetRequiredService<ModularCA.Shared.Net.TlsObservations>(), ModularCA.Shared.Net.TlsConnectionKind.OutboundHttp));

// OCSP Protocol Service
builder.Services.AddScoped<IOcspService, OcspResponderService>();
builder.Services.AddScoped<ModularCA.Core.Services.Ocsp.IOcspResponderReadiness, ModularCA.Core.Services.Ocsp.OcspResponderReadiness>();
builder.Services.AddScoped<ModularCA.Shared.Settings.ISettingsStore, ModularCA.Core.Services.Settings.SettingsStore>();

// The shared middle every enrollment protocol runs between parsing and responding.
builder.Services.AddScoped<ModularCA.Core.Services.Enrollment.IEnrollmentPipeline,
    ModularCA.Core.Services.Enrollment.EnrollmentPipeline>();

// EST Protocol Service
builder.Services.AddScoped<IEstService, EstService>();

// SCEP Protocol Service
builder.Services.AddScoped<IScepService, ScepService>();

// CMP Protocol Service
builder.Services.AddScoped<ICmpService, CmpService>();

// MSAE (Windows autoenrollment, MS-WSTEP) enrollment pipeline
builder.Services.AddScoped<ModularCA.Core.Services.Msae.IMsaeEnrollmentService,
                           ModularCA.Core.Services.Msae.MsaeEnrollmentService>();
builder.Services.AddScoped<ModularCA.Core.Services.Msae.IXcepPolicyService,
                           ModularCA.Core.Services.Msae.XcepPolicyService>();

// The protocols that declare themselves, so the protocol configuration page reports what each one
// can do from the implementation rather than from a table beside it that drifts. Resolved from the
// services already registered above; registering the class a second time would give a protocol two
// instances per request.
builder.Services.AddScoped<ModularCA.Shared.Enrollment.IEnrollmentProtocol>(
    sp => (ModularCA.Shared.Enrollment.IEnrollmentProtocol)sp.GetRequiredService<IEstService>());
builder.Services.AddScoped<ModularCA.Shared.Enrollment.IEnrollmentProtocol>(
    sp => (ModularCA.Shared.Enrollment.IEnrollmentProtocol)sp.GetRequiredService<ModularCA.Core.Services.Msae.IMsaeEnrollmentService>());
builder.Services.AddScoped<ModularCA.Shared.Enrollment.IEnrollmentProtocol>(
    sp => (ModularCA.Shared.Enrollment.IEnrollmentProtocol)sp.GetRequiredService<IAcmeOrderService>());
// Kerberos for MSAE: realm bindings and keys, a replay cache claimed through IReplayGuard, and the
// managed acceptor (Kerberos.NET) that validates tickets without the OS Kerberos stack.
builder.Services.AddScoped<ModularCA.Core.Services.Msae.Kerberos.KerberosRealmService>();
builder.Services.AddScoped<ModularCA.Core.Services.Msae.Kerberos.IKerberosRealmKeyProvider>(sp =>
    sp.GetRequiredService<ModularCA.Core.Services.Msae.Kerberos.KerberosRealmService>());
builder.Services.AddSingleton<Kerberos.NET.ITicketReplayValidator, ModularCA.API.Services.DistributedTicketReplayCache>();
builder.Services.AddScoped<ModularCA.Core.Services.Msae.Kerberos.KerberosAcceptor>();

// Centralized CA Resolver Service
builder.Services.AddScoped<ICaResolverService, CaResolverService>();

// cert-manager integration API key filter
builder.Services.AddScoped<ModularCA.API.Filters.CertManagerApiKeyFilter>();
builder.Services.AddScoped<ModularCA.Core.Services.IApiKeyService, ModularCA.Core.Services.ApiKeyService>();

// CA creation at runtime (root + intermediate)
builder.Services.AddScoped<CaCreationService>();
builder.Services.AddScoped<CaLifecycleService>();
builder.Services.AddScoped<CaCertificateRenewalService>();
builder.Services.AddScoped<CaRekeyService>();
builder.Services.AddScoped<CaCrossCertificationService>();

// Use the already-loaded config instance instead of building a temporary provider
var loadedConfig = config;

// In setup mode, generate a temporary JWT secret so auth middleware doesn't crash
// (no real auth is needed — setup endpoints are unauthenticated)
if (isSetupMode && string.IsNullOrWhiteSpace(loadedConfig.JWT.Secret))
{
    loadedConfig.JWT.Secret = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(64));
}

// The JWT secret is kept in the settings store, wrapped by the signer. A process that could
// not read it back (its signer is locked or out of reach, or it is an ingress, which holds no
// key) has none. It runs on one made up for this start rather than refuse every sign-in: the
// console stays reachable to put things right. Sessions signed with it are not accepted by
// another node, and end when the process does, or, for a signer that did not answer at start,
// when the stored secret is read in the background (SignerSecretsRetryService).
if (!isSetupMode && string.IsNullOrWhiteSpace(loadedConfig.JWT.Secret) && settingsPersistence.StoreInUse)
{
    loadedConfig.JWT.Secret = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(64));
    // Nobody set this one, so a later save of the settings does not store it, nor write it to
    // config.yaml.
    settingsPersistence.KeepSecretsAsHeld();
    settingsPersistence.LeaveOutOfFile(ModularCA.Core.Services.Settings.SettingsPersistence.JwtSecretKey);
    signerSecretsState.MarkMadeUp(ModularCA.Core.Services.Settings.SettingsPersistence.JwtSecretKey);
    if (!ingressOnly && signerSecretsState.Pending)
    {
        Log.Warning("The signer has not answered yet, so this process signs sessions with a temporary JWT secret until it does. "
            + "The stored secret replaces it as soon as the signer answers, without a restart; sessions signed with the temporary one end then.");
        Console.WriteLine("[WARNING] The signer has not answered yet; using a temporary JWT secret until it does.");
    }
    else if (!ingressOnly)
    {
        Log.Error("The JWT secret could not be read from the settings store, so this process signs sessions with a temporary one. "
            + "Everyone is signed out at its next restart, and another node will not accept its sessions. See the Settings warnings above for why. "
            + "If the stored secret is lost for good, rotate it in the console (Settings, Security, JWT) and restart.");
        Console.WriteLine("[WARNING] The stored JWT secret could not be read; using a temporary one for this start.");
    }
}

// Validate JWT secret length (skip in setup mode where it's auto-generated)
if (!isSetupMode && Encoding.UTF8.GetByteCount(loadedConfig.JWT.Secret) < 64)
{
    Console.WriteLine("[FATAL] JWT secret is too short (minimum 64 bytes required).");
    Console.WriteLine("        Regenerate config.yaml or set a longer JWT.Secret value.");
    Environment.Exit(1);
}

// Read at each check, not fixed here: see JwtSigningKey.
var jwtSigningKey = new ModularCA.API.Startup.JwtSigningKey(loadedConfig);
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = loadedConfig.JWT.Issuer,
            ValidateAudience = true,
            ValidAudience = loadedConfig.JWT.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeyResolver = (_, _, _, _) => jwtSigningKey.Keys(),
            ValidateLifetime = true,
            ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },
            ClockSkew = ModularCA.Shared.Utils.SessionLifetime.AccessTokenClockSkew,
            // JwtTokenService emits the username under the custom claim name "username", not
            // "name" or "unique_name". Without this, ClaimsIdentity.Name is always null, and any
            // code reading User.Identity.Name silently sees an unauthenticated-looking caller —
            // which disabled the EST caller-to-CSR binding entirely and defeated the fallback in
            // JwtIpBindingMiddleware.
            NameClaimType = "username"
        };

    })
    // HTTP Basic for EST, per RFC 7030 section 3.2.3. Added as a NAMED scheme and never as the
    // default or a fallback: only EstController asks for it by name, so a Basic header presented
    // to any other endpoint still authenticates nothing. Making it a default would give every
    // authenticated route in the product a password-only, MFA-free entry path.
    .AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions,
               ModularCA.API.Auth.EstBasicAuthenticationHandler>(
        ModularCA.API.Auth.EstBasicAuthenticationHandler.SchemeName, _ => { });

// Shared credential verification for protocols that carry no session. Extracted from
// AuthController.Login so EST's Basic path gets the same lockout counters, account-state gating
// and audit records rather than a weaker parallel implementation.
builder.Services.AddScoped<ModularCA.Auth.Services.IProtocolCredentialService,
                           ModularCA.Auth.Services.ProtocolCredentialService>();

builder.Services.AddScoped<ModularCA.Auth.Authorization.ICaGroupAuthorizationService, ModularCA.Auth.Authorization.CaGroupAuthorizationService>();
// Access badges: the worn badge for this request (from the token), read by the resolver and
// stamped on audit rows; and the badge CRUD used by the account and admin endpoints.
builder.Services.AddScoped<ModularCA.Auth.Authorization.AccessBadgeContext>();
builder.Services.AddScoped<ModularCA.Auth.Authorization.IAccessBadgeContext>(sp => sp.GetRequiredService<ModularCA.Auth.Authorization.AccessBadgeContext>());
builder.Services.AddScoped<ModularCA.Shared.Interfaces.IWornBadgeProvider>(sp => sp.GetRequiredService<ModularCA.Auth.Authorization.AccessBadgeContext>());
builder.Services.AddScoped<ModularCA.Auth.Authorization.AccessBadgeService>();
builder.Services.AddScoped<ModularCA.Auth.Authorization.ServiceIdentityService>();
builder.Services.AddScoped<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, ModularCA.Auth.Authorization.CaGroupAuthorizationHandler>();
// The gate of the user-administration routes: holds the capability at some scope. Its own handler,
// so the CA-scoped handler above keeps refusing every write whose route names no CA.
builder.Services.AddScoped<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, ModularCA.Auth.Authorization.AnyScopeCapabilityAuthorizationHandler>();

builder.Services.AddAuthorization(options =>
{
    // System-level (system scope only) and CA-scoped (system, space, or CA) capability policies.
    ModularCA.Auth.Authorization.PolicyDefinitions.AddTo(options);

    // Fail closed. Any controller/action without an
    // explicit [Authorize] attribute now requires authentication by default. Genuinely
    // public endpoints (setup wizard, public CA cert, CRL, OCSP, ACME, EST, SCEP, CMP, TSA)
    // are explicitly marked [AllowAnonymous] and remain exempt.
    options.FallbackPolicy = new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
});

// FIDO2/WebAuthn second-factor authentication.
//
// rpId and origin are canonicalized on Https.PublicDomain / Https.PublicPort —
// there is no separate WebAuthn.RelyingPartyId or WebAuthn.Origin. The three
// values (TLS server-cert SAN, rpId, and origin) MUST agree or the browser
// rejects the assertion, so they share a single source of truth. When
// PublicDomain is unset (e.g., very first boot before setup completes) we
// fall back to "localhost" / "https://localhost:{port}" so Fido2 can still
// initialize; setup will overwrite PublicDomain before WebAuthn is actually
// used in anger.
if (config.WebAuthn.Enabled)
{
    var rpId = !string.IsNullOrWhiteSpace(config.Https.PublicDomain)
        ? config.Https.PublicDomain
        : "localhost";
    var origin = !string.IsNullOrWhiteSpace(config.Https.PublicDomain)
        ? config.Https.GetPublicHttpsBaseUrl()
        : $"https://localhost:{config.Https.Port}";

    builder.Services.AddFido2(options =>
    {
        options.ServerDomain = rpId;
        options.ServerName = config.WebAuthn.RelyingPartyName;
        options.Origins = new HashSet<string> { origin };
    });
}

// ICF-07: Distributed cache — Redis when configured, in-process memory otherwise.
// MFA step-up tokens, WebAuthn challenges, and token revocation all flow through IDistributedCache.
if (config.Redis.Enabled && !string.IsNullOrWhiteSpace(config.Redis.ConnectionString))
{
    builder.Services.AddStackExchangeRedisCache(options =>
    {
        options.Configuration = config.Redis.ConnectionString;
        options.InstanceName = config.Redis.InstanceName ?? "ModularCA:";
    });
    // The connection string carries the password ("host:6379,password=..."), and this line
    // lands in journald and whatever ships logs onward. That Redis holds the Data Protection
    // keyring, which decrypts every TOTP secret. Print the endpoints only.
    string redisDescription;
    try
    {
        redisDescription = StackExchange.Redis.ConfigurationOptions.Parse(config.Redis.ConnectionString)
            .ToString(includePassword: false);
    }
    catch
    {
        redisDescription = "(configured; not shown)";
    }
    Console.WriteLine("[Cache] Using Redis distributed cache at {0}", redisDescription);
}
else
{
    builder.Services.AddDistributedMemoryCache();
    var cacheRunsInContainer = string.Equals(Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase);
    var cacheIsProduction = builder.Environment.IsProduction();
    if (cacheRunsInContainer || cacheIsProduction)
    {
        Console.WriteLine("[Cache] WARNING: using in-process DistributedMemoryCache for MFA step-up, WebAuthn, and token revocation.");
        Console.WriteLine("[Cache] Multi-node deployments MUST use sticky sessions or these flows will silently drop state.");
        Console.WriteLine("[Cache] Set Redis.Enabled=true and Redis.ConnectionString for horizontal scaling.");
    }
}

// Data Protection API: the key ring that protects TOTP secrets, LDAP publisher passwords and the
// other DP-protected columns at rest (BackupWrappedSecrets lists them).
//
// Where the ring lives. With Redis.Enabled it is kept in Redis, below, and every node shares it.
// Otherwise it is on this host at config/dp-keys, created here at start and rotated by the
// runtime, and a second node would have a ring of its own and could not unprotect what the first
// protected (a TOTP enrolled through node A fails on node B): a deployment of more than one node
// uses Redis, or routes each user to one node.
//
// Backups carry config/dp-keys only wrapped by the signer (BackupWrappedSecrets.DataProtectionDirectory),
// so an archive does not open the ring without the keystore, and a restore brings the ring back,
// unwrapped at the next start. On the host the ring is in the clear, and with the database it
// opens every protected column, so its files are made owner-only below. A copy of the config
// directory taken outside the backup (a volume copied to a standby, say) carries the ring in
// the clear and needs the same protection as the host.
var dpKeysDir = Path.Combine(AppContext.BaseDirectory, "config", "dp-keys");
Directory.CreateDirectory(dpKeysDir);
// Tighten ACLs on every keyring file inside dp-keys so disk
// read of a backup or a forgotten copy doesn't trivially recover the file key
// that decrypts every TOTP secret. FileSecurityUtil.SetOwnerOnly is a no-op
// on directories on Windows, so iterate the existing key xml files. New keys
// landed by AddDataProtection at runtime will inherit the tightened parent
// directory ACL on POSIX; on Windows the data-protection runtime writes new
// files atomically and we'd need a FileSystemWatcher hook to harden them on
// each rotation — accepted limitation for the single-node case (see comment
// block above).
try
{
    foreach (var dpFile in Directory.EnumerateFiles(dpKeysDir, "key-*.xml"))
    {
        ModularCA.Shared.Utils.FileSecurityUtil.SetOwnerOnly(dpFile);
    }
}
catch (Exception dpAclEx)
{
    Console.WriteLine($"[DataProtection] WARNING: failed to tighten ACL on {dpKeysDir}: {dpAclEx.Message}");
}
// ICF-08: Data Protection keyring — Redis when available, filesystem otherwise.
var dpBuilder = builder.Services.AddDataProtection()
    .SetApplicationName("ModularCA");

if (config.Redis.Enabled && !string.IsNullOrWhiteSpace(config.Redis.ConnectionString))
{
    // When Redis is available, persist Data Protection keys there for multi-node support
    var redis = StackExchange.Redis.ConnectionMultiplexer.Connect(config.Redis.ConnectionString);
    dpBuilder.PersistKeysToStackExchangeRedis(redis, "ModularCA:DataProtection-Keys");
    Console.WriteLine("[DataProtection] Keyring persisted to Redis");
    // Single-use claims (DPoP jti, MSAE Kerberos authenticators, pending-MFA tokens, TOTP time
    // steps, WebAuthn challenges) need an
    // atomic add-if-absent, which IDistributedCache lacks.
    // SET NX on the same connection keeps the guarantee across nodes.
    builder.Services.AddSingleton<ModularCA.Auth.Services.IReplayGuard>(
        new ModularCA.API.Services.RedisReplayGuard(redis, (config.Redis.InstanceName ?? "ModularCA:") + "replay:"));
}
else
{
    dpBuilder.PersistKeysToFileSystem(new DirectoryInfo(dpKeysDir));
    // Process-local, like the memory cache this branch runs with.
    builder.Services.AddSingleton<ModularCA.Auth.Services.IReplayGuard>(new ModularCA.Auth.Services.InProcessReplayGuard());
}

builder.Services.AddScoped<IJwtTokenService, JwtTokenService>();
// The documentation ticket: protected with the key ring above under its own purpose. It is read
// only by DocsContentGateMiddleware and authorizes nothing but GETs of documentation files.
builder.Services.AddSingleton(sp => new ModularCA.Auth.Docs.DocsTicketProtector(
    sp.GetRequiredService<IDataProtectionProvider>()));
// The refresh second chance: a lost answer to a rotation, kept 30 seconds under its own purpose.
builder.Services.AddSingleton(sp => new ModularCA.Auth.Services.RefreshGrace(
    sp.GetRequiredService<Microsoft.Extensions.Caching.Distributed.IDistributedCache>(), sp.GetRequiredService<IDataProtectionProvider>()));
// DPoP proof-of-possession validation for refresh-token binding (theft defense without IP pinning).
builder.Services.AddScoped<ModularCA.Auth.Services.IDpopProofService, ModularCA.Auth.Services.DpopProofService>();
builder.Services.AddScoped<IPasswordPolicyService, PasswordPolicyService>();

// The startup unlock, behind the signer. The node never receives a key: SignerBootstrap
// decrypts the keystores and keeps the handles where only the signer reads them. Setup mode
// and a failed load leave it locked; the signer's health reports that, the readiness endpoint
// and the MSAE checklist show it, and enrollment answers 503 until it changes.
ModularCA.Keystore.Signing.SignerBootstrap signerBootstrap;

// A node whose signer is another process holds no keystore and needs none of its passwords:
// the keys, the unlock and the audit are the signer role's, reached over mutual TLS. A
// process that holds the signer role itself keeps the signer in process whatever Signer.Mode
// says, since the keystore is here and the channel would lead back to this process.
// An ingress-only process signs nothing and opens no channel to a signer: it holds a locked,
// empty in-process signer, as setup mode does, so no keystore, password or client certificate
// is needed on the ingress host.
var signerIsRemote = !processRoles.HasFlag(ModularCA.API.Startup.ProcessRole.Signer) && config.Signer.IsRemote && !ingressOnly;
restoreGate.SignerIsRemote = signerIsRemote;
if (processRoles.HasFlag(ModularCA.API.Startup.ProcessRole.Signer) && config.Signer.IsRemote)
    Log.Warning("Signer.Mode is Remote but this process holds the signer role; the signer stays in process. Run --role node for a node that reaches a separate signer.");

if (isSetupMode || signerIsRemote || ingressOnly)
{
    signerBootstrap = ModularCA.Keystore.Signing.SignerBootstrap.Locked();
}
else if (unlockedForStart != null)
{
    // Unlocked once already, for the settings step: the same files, the same database.
    signerBootstrap = unlockedForStart;
}
else
{
    try
    {
        signerBootstrap = ModularCA.Keystore.Signing.SignerBootstrap.Unlock(
            yamlPath: Path.Combine(AppContext.BaseDirectory, "config", "keystore.yaml"),
            keystorePath: Path.Combine(AppContext.BaseDirectory, "keystores"),
            dbConnectionString: appConnStr,
            completeSystemKeyMove: true);
    }
    catch (Exception ex) when (IsKeystoreIntegrityFailure(ex))
    {
        // Fail closed. A keystore that is present but does not verify means the CA private key
        // material cannot be trusted, and continuing would serve a CA whose integrity checks were
        // performed, failed, and then ignored.
        //
        // This whole block used to be a single `catch (Exception ex)` that swallowed the
        // SecurityException from a failed file signature, the SPKI pin-MAC mismatch, and per-entry
        // signature failures, along with the AES-GCM tag mismatch — then booted with an empty CA
        // registry while printing "This is expected during initial setup" on a path where
        // isSetupMode was already handled above, so it never is setup. Flipping one byte of
        // ca-certs.keystore fired the entire integrity apparatus correctly and discarded it.
        Console.Error.WriteLine();
        Console.Error.WriteLine("[FATAL] Keystore integrity verification failed. Refusing to start.");
        Console.Error.WriteLine($"        {ex.GetType().Name}: {ex.Message}");
        Console.Error.WriteLine();
        Console.Error.WriteLine("        The keystore did not verify. This means the file, its signature, or the");
        Console.Error.WriteLine("        pinned signing identity has been altered. Restore from a known-good");
        Console.Error.WriteLine("        backup; do not delete the keystore to get past this message.");
        Console.Error.WriteLine();
        Environment.Exit(1);
        throw; // Unreachable. Present so the compiler sees this path terminate.
    }
    catch (Exception ex)
    {
        // Everything else — the keystore files not written yet, the database not reachable to
        // read the pinned signer, a malformed keystore.yaml. These are recoverable states that
        // the setup and migration paths below already tolerate, so starting with an empty CA
        // registry is preserved deliberately rather than made fatal here.
        //
        // The old wording claimed this was "expected during initial setup", which was never true
        // on this branch. Say what actually happened instead.
        Console.WriteLine($"[WARNING] Could not load keystores: {ex.GetType().Name}: {ex.Message}");
        Console.WriteLine("          Starting with an empty CA registry. No certificate can be issued");
        Console.WriteLine("          until this is resolved.");
        signerBootstrap = ModularCA.Keystore.Signing.SignerBootstrap.Locked();
    }
}

// Whether two paths name the same file or directory, however each was spelled.
static bool SameFile(string a, string b)
    => string.Equals(Path.GetFullPath(a).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
        Path.GetFullPath(b).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

// Distinguishes "this keystore failed its integrity checks" from "this keystore could not be
// read at all". Only the former is fatal — see the catch blocks above. SecurityException covers
// the file and per-entry signatures and the SPKI pin MAC; CryptographicException covers the
// AES-GCM authentication tag; InvalidDataException covers a malformed or truncated file. The
// inner-exception walk matters because the loader wraps failures as it unwinds.
static bool IsKeystoreIntegrityFailure(Exception? ex)
{
    for (; ex != null; ex = ex.InnerException)
    {
        if (ex is System.Security.SecurityException
            or System.Security.Cryptography.CryptographicException
            or InvalidDataException)
            return true;
    }
    return false;
}

// Load HSM-backed CA signers if PKCS#11 is configured and enabled
Pkcs11SessionManager? hsmSession = null;
if (!signerIsRemote && !ingressOnly && config.Hsm?.Enabled == true)
{
    try
    {
        if (string.IsNullOrEmpty(config.Hsm.ModulePath))
            throw new InvalidOperationException("Hsm.ModulePath is empty.");
        hsmSession = new Pkcs11SessionManager(config.Hsm.ModulePath, config.Hsm.SlotId, config.Hsm.Pin);
        foreach (var cert in signerBootstrap.AddHsmSigners(hsmSession, appConnStr))
            Console.WriteLine($"[HSM] CA loaded: {cert.SubjectDN}");

        // Register the session manager as a singleton so runtime services can access the HSM
        builder.Services.AddSingleton(hsmSession);
    }
    catch (Exception ex)
    {
        // Falling back to the software keystore used to start a CA whose keys are on the HSM
        // without them, or sign with a software key the operator meant to retire.
        Console.Error.WriteLine($"[FATAL] Hsm.Enabled is true but the HSM could not be initialised: {ex.Message}");
        Console.Error.WriteLine("        Refusing to start rather than continue with the software keystore. Check Hsm.ModulePath,");
        Console.Error.WriteLine("        Hsm.SlotId and the PIN (Hsm.Pin or MODULARCA__HSM__PIN) and that the token is present,");
        Console.Error.WriteLine("        or set Hsm.Enabled: false in config.yaml to run without the HSM.");
        Log.Fatal(ex, "[HSM] Initialization failed; refusing to start.");
        // Not 1: a restart would try the PIN again, and a token locks after a few wrong ones.
        Log.CloseAndFlush();
        Environment.Exit(ModularCA.API.Startup.SchemaStartup.ExitCode);
    }
    finally
    {
        // The session manager keeps its own zeroable copy; the configuration drops its string.
        envOverlay.Release(config, "Hsm.Pin", () => YamlConfigLoader.Load(configPath, _ => { }).Hsm.Pin);
    }
}

if (signerIsRemote)
{
    // The certificates the keystore used to supply come from the database: every CA row's
    // certificate as a signer, every CA certificate and enabled trust anchor as trusted.
    builder.Services.AddSingleton<IKeystoreCertificates>(sp =>
        new ModularCA.Core.Services.DatabaseKeystoreCertificates(
            sp.GetRequiredService<IServiceScopeFactory>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<ModularCA.Core.Services.DatabaseKeystoreCertificates>>()));
}
else
{
    builder.Services.AddSingleton<IKeystoreCertificates>(signerBootstrap.Certificates);
}

// The signer: the one door to a stored private key. In process by default, over the keys the
// bootstrap unlocked, judging every request against its policy and writing its own audit row.
// A key it commits is appended to the keystore files under the passphrases the keystore
// configuration already holds, re-signed by the pinned system signer. With Signer.Mode Remote
// the same contract is a channel to the signer role: the node presents the client certificate
// the signer's identity CA issued it and accepts only the server key it was given the pin of.
if (signerIsRemote)
{
    ModularCA.Signer.Client.RemoteSignerOptions remoteSigner;
    try
    {
        remoteSigner = new ModularCA.Signer.Client.RemoteSignerOptions(
            new Uri(config.Signer.Endpoint, UriKind.Absolute),
            ModularCA.Signer.Identity.Pkcs12Files.Load(
                ModularCA.Shared.Models.Config.SignerConfig.ResolvePath(config.Signer.ClientCertificate, AppContext.BaseDirectory),
                config.Signer.ClientCertificatePassword),
            config.Signer.PinnedServerSpki);
        if (ModularCA.Signer.Identity.SpkiPin.NormalizeSet(remoteSigner.PinnedServerSpki) == null)
            throw new ArgumentException("Signer.PinnedServerSpki is not a SHA-256 SPKI pin, or a set of them separated by commas; copy it from the signer-pin.txt that --issue-node-identity wrote.");
    }
    catch (Exception ex) when (ex is ArgumentException or UriFormatException or FileNotFoundException or System.Security.Cryptography.CryptographicException)
    {
        Console.Error.WriteLine($"[FATAL] Signer.Mode is Remote but the node cannot reach a signer: {ex.Message}");
        Console.Error.WriteLine("        Set Signer.Endpoint, Signer.ClientCertificate (from --issue-node-identity on the signer) and Signer.PinnedServerSpki.");
        Environment.Exit(1);
        throw;
    }
    Console.WriteLine($"[SIGNER] Remote signer at {remoteSigner.Endpoint}; the keystore and its passwords are not held by this process.");
    builder.Services.AddSingleton<ModularCA.Shared.Signing.ISigningService>(sp =>
        new ModularCA.Signer.Client.RemoteSigningService(
            remoteSigner,
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<ModularCA.Signer.Client.RemoteSigningService>>(),
            sp.GetRequiredService<ModularCA.Shared.Net.TlsObservations>()));
}
else
{
    builder.Services.AddSingleton<ModularCA.Keystore.Signing.ISignerAuditSink>(sp =>
        new ModularCA.Keystore.Signing.DatabaseSignerAuditSink(sp.GetRequiredService<IServiceScopeFactory>()));
    builder.Services.AddSingleton<ModularCA.Shared.Signing.ISigningService>(sp =>
        signerBootstrap.CreateSigner(
            Path.Combine(AppContext.BaseDirectory, "keystores"),
            Path.Combine(AppContext.BaseDirectory, "config", "keystore.yaml"),
            sp.GetRequiredService<IServiceScopeFactory>(),
            sp.GetRequiredService<ModularCA.Keystore.Signing.ISignerAuditSink>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<ModularCA.Keystore.Signing.InProcessSigningService>>(),
            sp.GetRequiredService<IKeyWrappingPassphraseProvider>(),
            // The issuance journal, beside the keystore files unless Signer.Journal.Directory says
            // otherwise. In one process it survives a database restore, and it does not protect
            // against the process itself: the same process holds the keys and the files.
            journal: ModularCA.API.Startup.SignerRole.JournalSettings(signerPaths, config)));
}

// Key wrapping passphrase provider for the HKDF-based wrap of stored private keys and for the
// seal of the node's secrets. A node with a remote signer holds no keystore password, so it
// gets the provider that refuses. An install that keeps the passphrase in the environment
// variable only has no keystore.yaml and still has the passphrase.
var kwYamlPath = Path.Combine(AppContext.BaseDirectory, "config", "keystore.yaml");
IKeyWrappingPassphraseProvider? keyWrappingPassphrase = isSetupMode || signerIsRemote || ingressOnly ? null
    : File.Exists(kwYamlPath) ? new KeystoreKeyWrappingPassphraseProvider(kwYamlPath)
    : KeystoreKeyWrappingPassphraseProvider.TryCreate(kwYamlPath);
// Setup mode, or no passphrase to be had yet (post-reset): the provider that refuses.
builder.Services.AddSingleton<IKeyWrappingPassphraseProvider>(keyWrappingPassphrase ?? new SetupModeKeyWrappingPassphraseProvider());


var Config = builder.Configuration.GetSection("CA");

builder.Services.AddScoped<ICsrService, CsrService>();

// Global JsonStringEnumConverter so request-body enums bind from their string names
// (e.g. "Superseded") instead of requiring integer codes. Without this, ASP.NET's
// default System.Text.Json options reject string enum values at model binding with
// "The JSON value could not be converted to <Enum>". Adding it once here removes the
// need for per-property [JsonConverter] attributes on every request DTO.
// The role convention removes every controller whose [NodeRole] this process does not run,
// before routing exists: an inactive role's paths are not there, so they answer 404 with no
// authentication challenge. A controller without a role stops startup.
builder.Services.AddControllers(options =>
{
    options.Conventions.Add(new ModularCA.API.Startup.NodeRoleConvention(processRoles));
    // The instance's mode, asked once for every endpoint that declares a class: see ModeGateFilter.
    options.Filters.Add(new ModularCA.Auth.Authorization.ModeGateFilter());
    // Search and filter text longer than a list takes is refused before the list is read.
    options.Filters.Add(new ModularCA.API.Filters.ListSearchBoundFilter());
}).AddJsonOptions(opts => ModularCA.API.Json.ApiJsonOptions.Apply(opts.JsonSerializerOptions));
// Learn more about configuring Swagger/OpenAPI at https://aka.ms/aspnetcore/swashbuckle
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(ModularCA.API.Startup.ApiSwagger.Configure);

builder.Services.AddScoped<ICertProfileService, CertProfileService>();
builder.Services.AddScoped<IProfileResolutionService, ProfileResolutionService>();
// Pre-flight for the validity ceiling: same three limits issuance applies, answered before the
// operator submits so the clamp never fires for someone who could have avoided it.
builder.Services.AddScoped<IValidityCeilingService, ValidityCeilingService>();
builder.Services.AddScoped<IServerKeyOptionsService, ServerKeyOptionsService>();

builder.Services.AddScoped<ICertificateStore, CertificateStore>();

builder.Services.AddSingleton<ITrustStoreProvider, InMemoryTrustStore>();
builder.Services.AddSingleton<ModularCA.Shared.Interfaces.IWhitelistService, ModularCA.Core.Services.WhitelistService>();

builder.Services.AddScoped<IFeatureFlagService, FeatureFlagService>();
builder.Services.AddScoped<ISecurityPolicyService, SecurityPolicyService>();
builder.Services.AddScoped<ILdapPublisherPolicyService, LdapPublisherPolicyService>();
// Encrypts LDAP publisher bind passwords at rest on the same Data Protection keyring that
// protects TOTP secrets. Registered here rather than in Core so Core keeps no dependency on
// ASP.NET Core Data Protection.
builder.Services.AddScoped<ModularCA.Shared.Interfaces.ILdapSecretProtector,
    ModularCA.API.Services.DataProtectionLdapSecretProtector>();
// The names the rate-limit middleware has a bucket for, so the reader can tell a stored row that
// limits nothing and warn about it once, at the first load.
builder.Services.AddSingleton(new ModularCA.Core.Services.ProtocolRateLimitNames(
    ModularCA.API.Middleware.ProtocolRateLimitMiddleware.CanonicalProtocolOrNull));
builder.Services.AddScoped<IProtocolRateLimitService, ProtocolRateLimitService>();
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<IProtocolAuditService, ProtocolAuditService>();
// Drains logs/bootstrap-audit-*.jsonl on first successful startup.
builder.Services.AddScoped<ModularCA.Core.Services.BootstrapAuditReplayService>();
// A remote signer cannot reach the audit database: it keeps its keystore events (loaded, a key
// appended, a verification failure) in a journal on its own disk. The control role reads that
// journal over the signer channel, at start and every minute, and writes the events into the
// audit trail. How far it has read is this node's own note, in config/; the signer is never
// written to. With the signer in process the events are in logs/; see below.
if (!isSetupMode && controlActive && signerIsRemote && !string.IsNullOrWhiteSpace(config.DB.Audit.Database))
{
    builder.Services.AddSingleton<ModularCA.Shared.Signing.ISignerEventJournal>(sp =>
        (ModularCA.Signer.Client.RemoteSigningService)sp.GetRequiredService<ModularCA.Shared.Signing.ISigningService>());
    builder.Services.AddSingleton(new ModularCA.Core.Services.SignerJournalCursorFile(
        Path.Combine(AppContext.BaseDirectory, "config", ModularCA.Core.Services.SignerJournalCursorFile.FileName)));
    builder.Services.AddScoped<ModularCA.Core.Services.SignerKeystoreEventDelivery>();
    builder.Services.AddHostedService<ModularCA.API.Services.SignerKeystoreEventDeliveryService>();
}
// With the signer in process the keystore service writes its events to logs/bootstrap-audit-*.jsonl
// in this process. The control role records each in the audit trail when it is written, with the
// id the replay at the next start gives the same line, so that replay adds no second row. Without
// an audit database a line cannot be told from one already recorded, and the replay at the next
// start is all there is, as before.
if (!isSetupMode && controlActive && !signerIsRemote && !string.IsNullOrWhiteSpace(config.DB.Audit.Database))
{
    builder.Services.AddSingleton(sp => new ModularCA.Core.Services.LocalKeystoreEventRecorder(
        sp.GetRequiredService<IServiceScopeFactory>(),
        sp.GetRequiredService<ILogger<ModularCA.Core.Services.LocalKeystoreEventRecorder>>()));
    builder.Services.AddHostedService<ModularCA.API.Services.LocalKeystoreEventRecorderService>();
}
builder.Services.AddSingleton<SiemLogFormatter>();
builder.Services.AddScoped<IEnrollmentTokenService, EnrollmentTokenService>();
builder.Services.AddScoped<IEnrollmentAuthorizationService, EnrollmentAuthorizationService>();
builder.Services.AddHostedService<ModularCA.API.Services.WhitelistRewarmService>();
// The facts the node asserts in the signer's issuance journal (a revocation, a released hold,
// something disabled, a restore) wait in a table, written in the same save as the change each
// describes. Every process that has a signer offers them to it and removes what it took.
if (!isSetupMode && !ingressOnly)
    builder.Services.AddHostedService<ModularCA.Core.Services.Journal.SignerFactDrain>();
builder.Services.AddScoped<ModularCA.Shared.Interfaces.IEnrollmentPrincipalAuthorizer, ModularCA.Auth.Authorization.EnrollmentPrincipalAuthorizer>();
builder.Services.AddScoped<ModularCA.Auth.Services.ILdapAuthService, ModularCA.Auth.Services.LdapAuthService>();
builder.Services.AddScoped<ICtSubmissionService, CtSubmissionService>();
builder.Services.AddScoped<ICertificateExportService, CertificateExportService>();
builder.Services.AddScoped<IHeldKeyService, HeldKeyService>();
builder.Services.AddSingleton<KemPossessionChallenge>(sp => new KemPossessionChallenge(
    sp.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(),
    sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<KemPossessionChallenge>>()));
builder.Services.AddScoped<ITimestampService, TimestampService>();
builder.Services.AddScoped<ISshRequestRights, ModularCA.Auth.Authorization.SshRequestRights>();
builder.Services.AddScoped<ISshLoginNameService, SshLoginNameService>();
// The backstop for the SSH login name revocation hooks, for a node that stops before one runs.
builder.Services.AddSchedulerJob<SshLoginNameSweepJob>(activeRoles);
builder.Services.AddScoped<ISshCaService, SshCaService>();
// SSH CA keys that are still plaintext files on the node are imported into the signer by the
// control role: once at start, after the restore's wrapped secrets are unwrapped, and again in
// the background for as long as a key is left, so a signer unlocked later needs no restart.
builder.Services.AddSingleton<ModularCA.Core.Services.SshKeyImportState>();
builder.Services.AddScoped<ModularCA.Core.Services.SshKeyFileImport>();
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.API.Services.SshKeyImportRetryService>();
// Private keys an early version stored on certificate and request rows, wrapped with RSA-OAEP
// under an RSA CA, are moved to the passphrase-derived wrap by the signer. The control role
// asks at every start, in the background: a restore of an older backup brings such rows back.
builder.Services.AddScoped<ModularCA.Core.Services.StoredKeyRewrap>(sp => new ModularCA.Core.Services.StoredKeyRewrap(
    sp.GetRequiredService<ModularCADbContext>(),
    sp.GetRequiredService<ModularCA.Shared.Signing.ISigningService>(),
    sp.GetRequiredService<IAuditService>(),
    sp.GetRequiredService<ILogger<ModularCA.Core.Services.StoredKeyRewrap>>()));
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.API.Services.StoredKeyRewrapService>();
// The secret settings and the CMP shared secrets a build up to 0.4.6 sealed under the system
// key alone are sealed again by the signer, under the keystore's secondary passphrase as well.
// The control role asks at every start, in the background, after the secrets have been read:
// a restore of an older backup brings such envelopes back.
builder.Services.AddScoped<ModularCA.Core.Services.SealedSecretReseal>(sp => new ModularCA.Core.Services.SealedSecretReseal(
    sp.GetRequiredService<ModularCADbContext>(),
    sp.GetRequiredService<ModularCA.Shared.Signing.ISigningService>(),
    sp.GetRequiredService<IAuditService>(),
    sp.GetRequiredService<ILogger<ModularCA.Core.Services.SealedSecretReseal>>()));
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.API.Services.SealedSecretResealService>();
// The bulk reissue of a CA's certificates: plans and runs are rows, and the control role works
// through them in the background, under an advisory lock for each source CA, from wherever a
// restart left them.
builder.Services.AddScoped<ICertificateReissueService>(sp => (CertificateIssuanceService)sp.GetRequiredService<ICertificateIssuanceService>());
builder.Services.AddScoped<ModularCA.Core.Services.BulkReissue.BulkReissueService>();
builder.Services.AddSingleton<ModularCA.Core.Services.BulkReissue.BulkReissueSignal>();
builder.Services.AddSingleton<ModularCA.Core.Services.BulkReissue.BulkReissueWorker>();
if (!isSetupMode && controlActive)
    builder.Services.AddHostedService<ModularCA.API.Services.BulkReissueWorkerService>();
builder.Services.AddScoped<ILdapGroupProvider>(sp => sp.GetRequiredService<ModularCA.Auth.Services.ILdapAuthService>() as ILdapGroupProvider
    ?? throw new InvalidOperationException("LdapAuthService must implement ILdapGroupProvider"));
builder.Services.AddScoped<ILdapGroupSyncService, LdapGroupSyncService>();
builder.Services.AddSchedulerJob<LdapGroupSyncJob>(activeRoles);
builder.Services.AddScoped<IEmailService, EmailService>();
builder.Services.AddSingleton<IWebhookService, WebhookService>();
builder.Services.AddHttpClient("Webhook")
    .ConfigurePrimaryHttpMessageHandler(sp =>
    {
        var handler = ModularCA.Shared.Net.TlsObservingHttp.CreateHandler(
            sp.GetRequiredService<ModularCA.Shared.Net.TlsObservations>(), ModularCA.Shared.Net.TlsConnectionKind.OutboundHttp);
        // A redirect would carry a delivery past the address check made on the endpoint's own URL.
        handler.AllowAutoRedirect = false;
        return handler;
    })
    .ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddScoped<INotificationService, NotificationService>();
builder.Services.AddScoped<ISecurityAlertService, SecurityAlertService>();
builder.Services.AddScoped<ICeremonyQuorumGuard, CeremonyQuorumGuard>();
builder.Services.AddScoped<IKeyCeremonyService, KeyCeremonyService>();
builder.Services.AddSchedulerJob<CertExpiryNotificationJob>(activeRoles);
builder.Services.AddSchedulerJob<ComplianceScanJob>(activeRoles);
builder.Services.AddSchedulerJob<AutoRenewalJob>(activeRoles);
builder.Services.AddSchedulerJob<CertExpireJob>(activeRoles);
// Behind the restore gate: no scheduled or manually run backup starts while a restore runs here.
builder.Services.AddSingleton<ModularCA.Shared.Interfaces.IBackupArchiver>(sp => new ModularCA.Core.Services.RestoreGatedBackupArchiver(
    new ModularCA.Bootstrap.BackupArchiver(sp.GetRequiredService<ModularCA.Shared.Signing.ISigningService>()), restoreGate));
builder.Services.AddSchedulerJob<BackupCreationJob>(activeRoles);
builder.Services.AddSchedulerJob<BackupVerificationJob>(activeRoles);
// Scheduled audit-retention job (chunked DELETE + optional gzip
// archive) across AuditLogs/AuditEst/AuditScep/AuditCmp/AuditAcme/AuditMsae/AuditNetwork.
builder.Services.AddSchedulerJob<AuditRetentionJob>(activeRoles);
builder.Services.AddScoped<ICertHealthScoreService, CertHealthScoreService>();
builder.Services.AddScoped<IComplianceReportService, ComplianceReportService>();
builder.Services.AddSingleton<PostQuantumReadinessCache>();
builder.Services.AddScoped<ISealedSecretReadiness, SealedSecretReadiness>();
builder.Services.AddScoped<PostQuantumReadinessService>();
if (!isSetupMode)
    builder.Services.AddHostedService(sp => new ModularCA.API.Services.TlsStartupObservationService(
        sp.GetRequiredService<IServiceScopeFactory>(),
        sp.GetRequiredService<ModularCA.Shared.Net.TlsObservations>(),
        signerChannel: signerIsRemote,
        emailEnabled: config.Email.Enabled));

var healthChecks = builder.Services.AddHealthChecks()
    .AddCheck<ModularCA.API.HealthChecks.ModularCAHealthCheck>("modularca")
    // The active roles and, per role, whether what it needs is there (validation: the signer
    // reachable; enrollment: the signer unlocked; control: the database).
    .AddCheck<ModularCA.API.HealthChecks.NodeRoleHealthCheck>("roles")
    .AddCheck<ModularCA.API.HealthChecks.InstanceModeHealthCheck>("instance-mode")
    // Whether the secrets the signer wraps have been read: not while a node that started before
    // its signer answered waits for it.
    .AddCheck<ModularCA.API.HealthChecks.SignerSecretsHealthCheck>("signer-secrets")
    // The standing notice that this instance runs from an earlier or copied state. Always
    // healthy: it is information for an orchestrator and an administrator, not a reason to
    // stop serving.
    .AddCheck<ModularCA.API.HealthChecks.ContinuityHealthCheck>("continuity")
    // The lock that keeps a restore and this node apart: unhealthy while a restore runs beside
    // this process, and after one has run until the process is restarted.
    .AddCheck<ModularCA.API.HealthChecks.RestoreLockHealthCheck>("restore-lock")
    // The signer's issuance journal: its head, its size, the room on its volume and the age of
    // its last checkpoint. Degraded when it cannot be written or its volume is nearly full,
    // since issuance stops with it; never unhealthy.
    .AddCheck<ModularCA.API.HealthChecks.JournalHealthCheck>("journal")
    // The notices about each CA's key and certificate over time (expiry, key usage period).
    // Always healthy: a CA certificate nearing its end is acted on in months, not by a probe.
    .AddCheck<ModularCA.API.HealthChecks.CaLifecycleHealthCheck>("ca-lifecycle")
    // Whether the certificate policy is enforced at issuance. Always healthy: a setting, said on
    // System Health, not a reason to stop serving.
    .AddCheck<ModularCA.API.HealthChecks.CertificatePolicyHealthCheck>("certificate-policy")
    // Whether certificate sign-in is on without a public domain, which refuses it. Always
    // healthy: a setting to finish, said on System Health.
    .AddCheck<ModularCA.API.HealthChecks.CertificateSignInHealthCheck>("certificate-sign-in")
    // The profiles whose stored values make issuance refuse. Always healthy: an administrator
    // corrects the profile; the node serves everything else.
    .AddCheck<ModularCA.API.HealthChecks.ProfileValuesHealthCheck>("profile-values");
// A node whose remote signer did not answer at start reads the wrapped secrets in the background
// once it does, without a restart, and reports itself not ready until then.
if (signerSecretsState.Pending)
    builder.Services.AddHostedService(sp => new ModularCA.API.Services.SignerSecretsRetryService(
        sp.GetRequiredService<IServiceScopeFactory>(),
        sp.GetRequiredService<ModularCA.Shared.Signing.ISigningService>(),
        signerSecretsState, config, settingsPersistence, envOverlay, controlActive,
        sp.GetRequiredService<ILogger<ModularCA.API.Services.SignerSecretsRetryService>>()));
// The ingress: whether the route table is built, and what the probe of each upstream found.
if (activeRoles.Has(ModularCA.API.Startup.ProcessRole.Ingress))
    healthChecks.AddCheck<ModularCA.API.HealthChecks.IngressHealthCheck>("ingress");

// The user and sign-in validators. Nothing runs them automatically: AuthController and
// AdminUserManagerController inject IValidator<T> and call it themselves.
builder.Services.AddValidatorsFromAssemblyContaining<ModularCA.API.Validation.Users.CreateUserRequestValidator>();

builder.Services.AddScoped<ICsrParserService, CsrParserService>();

builder.Services.AddScoped<RequestProfileService>();
builder.Services.AddScoped<RequestProfileValidationService>();
builder.Services.AddScoped<IPolicySyncService, PolicySyncService>();

builder.Services.AddScoped<CertificateTemplateService>();
builder.Services.AddScoped<ModularCA.Core.Services.Msae.MsaeReadinessService>();
builder.Services.AddScoped<ModularCA.Core.Services.Msae.MsaeSetupKitService>();
builder.Services.AddSingleton<ModularCA.Core.Services.Msae.IHostNameProbe, ModularCA.Core.Services.Msae.DnsHostNameProbe>();
// The name this service is known by: the public domain.
builder.Services.AddScoped<ModularCA.Core.Services.Hostnames.IPublicNameResolver, ModularCA.Core.Services.Hostnames.PublicNameResolver>();
builder.Services.Configure<ModularCA.Core.Services.Msae.MsaeOptions>(builder.Configuration.GetSection(ModularCA.Core.Services.Msae.MsaeOptions.Section));


// Validate CORS origins at
// startup. Reject wildcard, reject non-HTTPS origins that aren't explicit
// localhost, and fail startup loudly if anything slips through — credentials
// + wildcard CORS is a classic own-goal. The policy also adds method and
// header restrictions and is in force only while
// Http.EnableCors is on, so a misset ASPNETCORE_ENVIRONMENT=Development cannot
// enable broad cross-origin access in production.
// Same rules PUT /admin/config/http applies at save, minus the bare-origin check, so a config
// saved before that check existed still starts.
if (ModularCA.Shared.Utils.ConfigInputRules.CorsOriginsError(config.Http.CorsOrigins, requireBareOrigin: false) is { } corsError)
    throw new InvalidOperationException($"[CORS] {corsError}");

// A trusted proxy entry that does not parse used to be skipped, and BehindReverseProxy with no
// proxy named only warned: forwarded headers were then honoured from loopback alone, every request
// appeared to come from the proxy, and an RFC1918 proxy address passed every internal-only IP
// whitelist rule. Both are host-local settings in config.yaml, so that is where the fix goes.
if (ModularCA.Shared.Utils.ConfigInputRules.ReverseProxyError(config.Security.BehindReverseProxy, config.Http.TrustedProxyCidrs) is { } proxyError)
{
    Console.Error.WriteLine($"[FATAL] {proxyError}");
    Console.Error.WriteLine("        Both settings are per host: fix Http.TrustedProxyCidrs or Security.BehindReverseProxy in this host's config/config.yaml, then start again.");
    Environment.Exit(1);
}

// The PROXY protocol, for a proxy that passes connections through without reading them (the
// hub's HAProxy). Such a proxy cannot write X-Forwarded-For, and listing it in
// Http.TrustedProxyCidrs would let every client choose its own address, so it gets a list of its
// own and a per-listener switch. A listener taking the protocol with no proxy named would close
// every connection, so that stops the start, as does a list that trusts every address.
if (ModularCA.Shared.Utils.ConfigInputRules.ProxyProtocolError(config.Https.ProxyProtocol, config.Http.ProxyProtocol, config.Http.ProxyProtocolTrustedCidrs) is { } proxyProtocolError)
{
    Console.Error.WriteLine($"[FATAL] {proxyProtocolError}");
    Console.Error.WriteLine("        These settings are per host: fix Https.ProxyProtocol, Http.ProxyProtocol or Http.ProxyProtocolTrustedCidrs in this host's config/config.yaml, then start again.");
    Environment.Exit(1);
}
var proxyProtocolNetworks = ModularCA.Shared.Utils.ConfigInputRules.TrustedProxyNetworks(config.Http.ProxyProtocolTrustedCidrs, "Http.ProxyProtocolTrustedCidrs");
if (config.Https.ProxyProtocol || config.Http.ProxyProtocol)
{
    Console.WriteLine($"[PROXY] PROXY protocol required on {(config.Https.ProxyProtocol && config.Http.ProxyProtocol ? "the HTTPS and plain-HTTP listeners" : config.Https.ProxyProtocol ? "the HTTPS listener" : "the plain-HTTP listener")}, "
        + $"from {string.Join(", ", proxyProtocolNetworks)} only; X-Forwarded-* is ignored on those connections.");
}

// Health.LoopbackPort: the loopback-only health listener for this host's own health command
// (HealthListener). A port that is not one, or that another listener of this host or its signer
// uses, stops the start rather than failing at the bind or answering for the wrong process.
if (ModularCA.Shared.Utils.ConfigInputRules.HealthLoopbackPortError(config) is { } healthPortError)
{
    Console.Error.WriteLine($"[FATAL] {healthPortError}");
    Console.Error.WriteLine($"        This setting is per host: fix Health.LoopbackPort in this host's config/config.yaml, or {ModularCA.Shared.Utils.EnvVarConfigOverlay.HealthLoopbackPortVariable} where it is set, then start again.");
    Environment.Exit(1);
}
var healthLoopbackPort = config.Health.LoopbackPort;

// The policy follows Http.EnableCors and Http.CorsOrigins as they are saved.
var corsPolicies = new ModularCA.API.Middleware.SettingsCorsPolicyProvider(config);
builder.Services.AddSingleton<Microsoft.AspNetCore.Cors.Infrastructure.ICorsPolicyProvider>(corsPolicies);
builder.Services.AddCors();


// === Kestrel HTTPS configuration with hot-reload support (Web TLS certificate) ===
// The ApiCertificateProvider service class name is retained for binary compatibility,
// but it now holds the Web TLS certificate used by the management UI / API listener.
var apiCertProvider = new ApiCertificateProvider();
builder.Services.AddSingleton(apiCertProvider);

builder.Services.AddSchedulerJob<TlsRenewalJob>(activeRoles);

// The ingress route table: Ingress.Routes, built once. A name with no upstream is served here,
// so a single process with no route configured routes nothing. The section is validated
// first: a route the ingress could not honour safely (the dangerous flag on a node that is
// not loopback) stops startup.
ModularCA.Core.Services.Ingress.IngressRouteTableService? ingressRoutes = null;
if (activeRoles.Has(ModularCA.API.Startup.ProcessRole.Ingress))
{
    var ingressProblems = config.Ingress.Validate(AppContext.BaseDirectory);
    if (ingressProblems.Count > 0)
    {
        Console.Error.WriteLine("[FATAL] The Ingress section of config.yaml is not usable:");
        foreach (var problem in ingressProblems)
            Console.Error.WriteLine($"        {problem}");
        Environment.Exit(1);
    }
    ModularCA.API.Ingress.UpstreamTrustPolicy ingressTrust;
    try
    {
        ingressTrust = ModularCA.API.Ingress.UpstreamTrustPolicy.Load(config.Ingress, AppContext.BaseDirectory);
    }
    catch (Exception ex) when (ex is FileNotFoundException or System.Security.Cryptography.CryptographicException or IOException)
    {
        Console.Error.WriteLine($"[FATAL] Ingress.UpstreamCaCertificatePath cannot be used: {ex.Message}");
        Environment.Exit(1);
        throw;
    }
    ingressRoutes = new ModularCA.Core.Services.Ingress.IngressRouteTableService(
        config.Ingress,
        message => Log.Warning("[INGRESS] {Message}", message));
    ModularCA.API.Ingress.IngressHosting.AddIngress(builder.Services, config.Ingress, ingressRoutes, ingressTrust);
}

// The mTLS trust anchors, loaded once for both the handshake below and MtlsMiddleware; a set
// seeded from the database is read again when a re-key or re-certification changes the CA
// certificates (ICaCertificateChangeListener).
var mtlsAnchors = MtlsTrustAnchors.Load(config, appConnStr, isSetupMode);
builder.Services.AddSingleton(mtlsAnchors);
builder.Services.AddSingleton<ModularCA.Shared.Interfaces.ICaCertificateChangeListener>(mtlsAnchors);

// Set when a configured Web TLS certificate is missing and a temporary one is served instead;
// written to the audit trail once the services are up.
(string Path, string Mode, string Fingerprint)? temporaryWebTls = null;

if (isSetupMode)
{
    // In setup mode, generate a temporary self-signed Web TLS cert so the setup wizard is encrypted.
    // Browsers will show a certificate warning, but the connection is secure against passive MITM
    // only if the operator verifies the fingerprint out-of-band.
    var setupCert = GenerateSetupTlsCert();
    apiCertProvider.SetCertificate(setupCert);

    // The setup wizard is defense-in-depth'd by
    // (1) cert fingerprint verification printed to console, (2) a process-wide semaphore
    // + a PostgreSQL advisory lock preventing racing callers, (3) NpgsqlConnectionStringBuilder
    // + strict input validation on /api/v1/setup/database/test, and (4) the
    // IpWhitelistMiddleware RFC1918+loopback fallback gate. ModularCA is a headless server
    // product, so the Kestrel listener defaults to IPAddress.Any — operators reach the
    // wizard from the local network without SSH port-forwarding. The middleware still
    // rejects non-RFC1918 sources before they reach the SetupController. Operators can
    // override with --setup-bind <address>. A loud warning is only emitted when the bind
    // ends up on a non-RFC1918 interface IP, since RFC1918 is the expected enterprise case.
    string? setupBindArg = args
        .SkipWhile(a => !a.Equals("--setup-bind", StringComparison.OrdinalIgnoreCase))
        .Skip(1)
        .FirstOrDefault();

    System.Net.IPAddress setupBindAddress = System.Net.IPAddress.Any;
    if (!string.IsNullOrWhiteSpace(setupBindArg))
    {
        if (System.Net.IPAddress.TryParse(setupBindArg, out var parsed))
        {
            setupBindAddress = parsed;
        }
        else
        {
            Console.WriteLine($"[SETUP MODE] Invalid --setup-bind value '{setupBindArg}' — falling back to 0.0.0.0");
        }
    }

    // Classify the resolved bind for banner output. Any-bind (0.0.0.0/::) is treated as
    // "normal" because the middleware whitelist still restricts reachable requests to
    // RFC1918+loopback. A specific non-RFC1918 interface IP warrants the loud warning.
    bool setupBindIsLoopback = System.Net.IPAddress.IsLoopback(setupBindAddress);
    bool setupBindIsWildcard =
        setupBindAddress.Equals(System.Net.IPAddress.Any) ||
        setupBindAddress.Equals(System.Net.IPAddress.IPv6Any);
    // Shared with SetupController so the banner and the access check can never disagree about
    // what "private" means.
    bool setupBindIsRfc1918 =
        !setupBindIsLoopback && !setupBindIsWildcard &&
        ModularCA.Shared.Utils.PrivateNetwork.IsPrivate(setupBindAddress);
    bool setupBindIsPublicInterface =
        !setupBindIsLoopback && !setupBindIsWildcard && !setupBindIsRfc1918;

    // Print the setup-cert SHA-256 fingerprint to the console so the
    // operator has a value they can compare to what the SPA displays. Stash it in a static
    // slot the /api/v1/setup/fingerprint endpoint reads at request time.
    var setupCertFingerprint = ComputeSetupCertFingerprint(setupCert);
    SetupCertFingerprintHolder.SetFingerprint(setupCertFingerprint);

    builder.WebHost.ConfigureKestrel(options =>
    {
        options.Limits.MaxRequestBodySize = 10 * 1024 * 1024;
        // Anti-slowloris: bound idle connections and slow request/response
        // streams so a single client cannot pin a thread-pool slot or socket indefinitely.
        options.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(2);
        options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(30);
        options.Limits.MinRequestBodyDataRate = new MinDataRate(bytesPerSecond: 240, gracePeriod: TimeSpan.FromSeconds(5));
        options.Limits.MinResponseDataRate = new MinDataRate(bytesPerSecond: 240, gracePeriod: TimeSpan.FromSeconds(5));
        var desiredPort = config.Https.Port > 0 ? config.Https.Port : 8443;
        // Setup mode keeps the rolling-port behaviour so the
        // wizard can always come up even if the operator's preferred port is in
        // use. Non-setup listeners use fail-fast mode instead.
        var port = FindAvailablePort(desiredPort, failFast: false);
        if (port != desiredPort)
            Console.WriteLine($"[SETUP MODE] Port {desiredPort} in use — using {port} instead");

        options.Listen(setupBindAddress, port, listenOptions =>
        {
            // Before UseHttps, so the PROXY header is read ahead of the TLS handshake.
            if (config.Https.ProxyProtocol)
                ModularCA.API.ProxyProtocol.ProxyProtocolHosting.UseProxyProtocol(listenOptions, proxyProtocolNetworks, $"setup HTTPS :{port}");
            listenOptions.UseHttps(httpsOptions =>
            {
                httpsOptions.ServerCertificateSelector = (context, name) => apiCertProvider.GetCertificate();
            });
        });

        Console.WriteLine();
        Console.WriteLine("================================================================");
        Console.WriteLine($"[SETUP MODE] Listening on https://{setupBindAddress}:{port}");
        Console.WriteLine("             (temporary self-signed Web TLS cert)");
        Console.WriteLine($"             VERIFY FINGERPRINT BEFORE TRUSTING:");
        Console.WriteLine($"             SHA-256 = {setupCertFingerprint}");
        Console.WriteLine("             Compare this to the value shown in the browser wizard.");
        if (setupBindIsPublicInterface)
        {
            Console.WriteLine();
            Console.WriteLine("  !! WARNING: --setup-bind points at a non-RFC1918 interface.");
            Console.WriteLine("     The wizard is reachable from the public internet.");
            Console.WriteLine();
            Console.WriteLine("     IpWhitelistMiddleware rejects non-RFC1918 sources ONLY when it can");
            Console.WriteLine("     see the real client address. Behind a reverse proxy it sees the");
            Console.WriteLine("     proxy's address instead — usually RFC1918, which satisfies every");
            Console.WriteLine("     internal-only rule — unless Http.TrustedProxyCidrs names that proxy.");
            Console.WriteLine("     Do not treat the whitelist as the control keeping this private.");
            Console.WriteLine();
            Console.WriteLine("     Narrow the bind to a specific LAN interface, or use SSH");
            Console.WriteLine("     port-forwarding instead. Verify the fingerprint out-of-band");
            Console.WriteLine("     before entering any credentials.");
        }
        else if (setupBindIsLoopback)
        {
            Console.WriteLine();
            Console.WriteLine("  (i) Setup listener is bound to loopback only. For remote access");
            Console.WriteLine($"      use an SSH port-forward: ssh -L {port}:127.0.0.1:{port} <host>");
            Console.WriteLine("      Or re-launch with: --setup-bind <address>");
        }
        else if (!ModularCA.API.Startup.SetupNetworkMode.IsPrivateNetworkAllowed)
        {
            // The listener is open but the access check is not: say so plainly, because the
            // symptom otherwise is a 403 from an address the banner appeared to bless.
            Console.WriteLine();
            Console.WriteLine("  (i) Setup listener is bound broadly, but access is restricted to");
            Console.WriteLine("      this machine (--setup-loopback-only). Callers from the LAN");
            Console.WriteLine($"      will receive 403. For remote access use an SSH port-forward:");
            Console.WriteLine($"      ssh -L {port}:127.0.0.1:{port} <host>");
            Console.WriteLine("      Or restart without --setup-loopback-only.");
        }
        else
        {
            Console.WriteLine();
            Console.WriteLine("  (i) Setup wizard accepts this machine and private networks");
            Console.WriteLine("      (RFC 1918, link-local, IPv6 unique-local). Every caller must");
            Console.WriteLine("      still present the one-time token printed below, so reaching");
            Console.WriteLine("      the port is not enough to use the wizard.");
            Console.WriteLine("      Restrict to this machine with: --setup-loopback-only");
            Console.WriteLine("      Verify the fingerprint above matches the browser cert warning");
            Console.WriteLine("      before entering any credentials.");
        }
        Console.WriteLine("================================================================");
        Console.WriteLine();
        Console.WriteLine($"[SETUP] One-time setup token: {SetupTokenHolder.GetToken()}");
        Console.WriteLine("[SETUP] The setup wizard will require this token to proceed.");
        Console.WriteLine();
    });
}
else
{
    var httpsMode = config.Https.Mode?.Trim();
    // On-disk filename "api-tls.pfx" is kept unchanged for backwards compatibility,
    // though the cert it stores is the Web TLS certificate for the management UI / API listener.
    var selfIssuedPath = Path.Combine(AppContext.BaseDirectory, "config", "api-tls.pfx");

    bool pendingTlsProvisioning = false;
    string? pfxPath = null;
    if (string.Equals(httpsMode, "Pending", StringComparison.OrdinalIgnoreCase))
    {
        // Stage 2: bootstrap completed but the web TLS cert hasn't been issued yet.
        // Start on a temporary self-signed cert; WebTlsProvisioningService will issue
        // the real cert via the standard pipeline once the DI container is ready.
        Console.WriteLine("[STARTUP] TLS mode is Pending — starting on temporary certificate.");
        Console.WriteLine("         The Web TLS certificate will be issued automatically via the standard pipeline.");
        apiCertProvider.SetCertificate(GenerateSetupTlsCert());
        pendingTlsProvisioning = true;
    }
    else if (string.Equals(httpsMode, "SelfIssued", StringComparison.OrdinalIgnoreCase))
    {
        pfxPath = selfIssuedPath;
    }
    else if (string.Equals(httpsMode, "Custom", StringComparison.OrdinalIgnoreCase)
             && !string.IsNullOrWhiteSpace(config.Https.CertificatePath))
    {
        pfxPath = Path.IsPathRooted(config.Https.CertificatePath)
            ? config.Https.CertificatePath
            : Path.Combine(AppContext.BaseDirectory, config.Https.CertificatePath);
    }

    // A self-issued PFX that is gone or does not open with the configured password: a restore,
    // since no backup carries the PFX.
    var replaceWebTls = !pendingTlsProvisioning
        && ModularCA.Core.Services.WebTlsProvisioningService.NeedsProvisioning(config.Https, AppContext.BaseDirectory);

    if (replaceWebTls)
    {
        Console.WriteLine("[STARTUP] Web TLS certificate file not found or not readable — starting on a temporary certificate.");
        Console.WriteLine("         A replacement is issued automatically by this instance's CA.");
        apiCertProvider.SetCertificate(GenerateSetupTlsCert());
    }
    else if (pfxPath != null && File.Exists(pfxPath))
    {
        // Load initial cert into the provider
        var webTlsCertificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(
            pfxPath, config.Https.CertificatePassword,
            System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.MachineKeySet);
        var webTlsContext = ModularCA.Core.Services.WebTlsCertificateFile.ServerContextForFile(
            webTlsCertificate, pfxPath, config.Https.CertificatePassword, out var webTlsContextFailure);
        if (webTlsContextFailure != null)
        {
            Console.WriteLine($"[WARNING] {webTlsContextFailure} HTTPS connections to this instance will fail until the Web TLS certificate is replaced.");
            Log.Error("[SECURITY] {Reason} HTTPS connections to this instance will fail until the Web TLS certificate is replaced.", webTlsContextFailure);
        }
        apiCertProvider.SetCertificate(webTlsCertificate, webTlsContext);
    }
    else if (!pendingTlsProvisioning)
    {
        // A custom Web TLS certificate is missing — generate temp self-signed cert so the
        // login page is still served over HTTPS
        Console.WriteLine("[WARNING] Web TLS certificate not found — using temporary self-signed certificate.");
        Console.WriteLine("         Put the certificate back at Https.CertificatePath, or reissue the Web TLS certificate from the console.");
        var temporaryCert = GenerateSetupTlsCert();
        apiCertProvider.SetCertificate(temporaryCert);
        temporaryWebTls = (pfxPath ?? "(Https.CertificatePath is empty)", httpsMode ?? "", temporaryCert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256));
        // Nothing replaces it on its own in this mode, so it is said where it stays visible.
        Log.Warning("[SECURITY] Web TLS certificate {Path} (Https.Mode {Mode}) is missing; serving a temporary self-signed certificate, SHA-256 {Fingerprint}, until it is put back or reissued.",
            temporaryWebTls.Value.Path, temporaryWebTls.Value.Mode, temporaryWebTls.Value.Fingerprint);
    }

    {

        builder.WebHost.ConfigureKestrel(options =>
        {
            // Enforce a 10 MB maximum request body size to protect against oversized payloads.
            // Kestrel automatically returns HTTP 413 (Payload Too Large) when exceeded.
            options.Limits.MaxRequestBodySize = 10 * 1024 * 1024; // 10MB default

            // Anti-slowloris: bound idle connections and slow request/response
            // streams so a single client cannot pin a thread-pool slot or socket indefinitely.
            // Applies to both the HTTPS (SNI-gated mTLS) listener and the plain-HTTP
            // CRL/OCSP/AIA listener configured on this server instance below.
            options.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(2);
            options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(30);
            options.Limits.MinRequestBodyDataRate = new MinDataRate(bytesPerSecond: 240, gracePeriod: TimeSpan.FromSeconds(5));
            options.Limits.MinResponseDataRate = new MinDataRate(bytesPerSecond: 240, gracePeriod: TimeSpan.FromSeconds(5));

            // HTTPS endpoint with SNI-based client-cert gating.
            //
            // A single listener on the configured HTTPS port handles both the
            // public/admin surface (no cert prompt) and the mTLS login
            // subdomain (cert picker). Per-connection, Kestrel calls the
            // TlsHandshakeCallbackOptions.OnConnection callback with the raw
            // TLS ClientHello — including the SNI hostname — BEFORE deciding
            // whether to emit a CertificateRequest. When SNI matches
            // Mtls.AuthSubdomain, the connection is configured to require a
            // client cert; every other SNI (the main hostname) gets a plain
            // server-auth handshake with no cert prompt.
            //
            // The trust anchors were loaded before the branch (MtlsTrustAnchors): the configured
            // paths, or the enrolled mTLS signing CAs when none loads. The same set is what
            // MtlsMiddleware validates against. Load failures are reported there and folded into
            // the fail-fast check below.
            var mtlsTrustedCas = mtlsAnchors.Certificates;
            var mtlsAnchorLoadFailures = mtlsAnchors.Failures;

            // Enforce TLS 1.2 floor + TLS 1.3.
            var sslProtocols =
                System.Security.Authentication.SslProtocols.Tls12 |
                System.Security.Authentication.SslProtocols.Tls13;

            // Pre-compute the effective mTLS auth subdomain FQDN so the
            // per-connection callback does a case-insensitive string compare
            // with zero allocations per request.
            var authSubdomainFqdn = ModularCA.Shared.Utils.SubdomainUtil.ResolveFqdn(
                config.Mtls.AuthSubdomain, config.Https.PublicDomain);

            // EST enrollment gets its own SNI hostname, on the same listener and port. It is not the
            // mTLS login subdomain and must not be pointed at the same name: that hostname REQUIRES
            // a client certificate and validates against the CAs that issue human login
            // credentials, while EST must only REQUEST one (RFC 7030 section 4.1 makes /cacerts the
            // unauthenticated bootstrap step, and a device holds no certificate until after it
            // enrolls) and must validate against the CAs that issued the devices.
            var estSubdomainFqdn = ModularCA.Shared.Utils.SubdomainUtil.ResolveFqdn(
                config.Est.AuthSubdomain, config.Https.PublicDomain);

            // EST client-certificate trust anchors. Deliberately a separate, refreshable set rather
            // than a reuse of mtlsTrustedCas: those are the CAs that sign human login certificates
            // (CaGroups.MtlsSigningCaId), whereas an EST client authenticates with the certificate
            // this CA previously issued to the device (RFC 7030 section 4.2.2). Sharing one set
            // would let a login certificate enroll as a device and stop devices re-enrolling at all.
            ModularCA.Core.Services.Est.EstTrustAnchorCache? estTrustAnchors = null;
            if (!isSetupMode && !string.IsNullOrEmpty(estSubdomainFqdn))
            {
                var estDbOptions = new DbContextOptionsBuilder<ModularCADbContext>()
                    .UseNpgsql(appConnStr)
                    .Options;

                estTrustAnchors = new ModularCA.Core.Services.Est.EstTrustAnchorCache(
                    () => new ModularCADbContext(estDbOptions),
                    () => TimeSpan.FromSeconds(config.Est.TrustAnchorRefreshSeconds),
                    message => Log.Warning("[EST] Trust-anchor load problem: {Message}", message));

                var estAnchorCount = estTrustAnchors.LoadNow();
                if (estAnchorCount == 0)
                {
                    // Not fatal, unlike the mTLS equivalent. EST can be authenticated by HTTP Basic
                    // instead, /cacerts must answer regardless, and a CA may have EST enabled only
                    // moments from now — the cache will pick it up. But say so, because the
                    // alternative is a client-certificate handshake that rejects everything with no
                    // explanation anywhere.
                    Console.WriteLine($"[EST] Subdomain '{estSubdomainFqdn}' is gated, but no CA currently has EST enabled —");
                    Console.WriteLine("      client certificates presented there will be rejected until one does.");
                    Console.WriteLine($"      Anchors re-read every {config.Est.TrustAnchorRefreshSeconds}s; no restart needed.");
                }
                else
                {
                    Console.WriteLine($"[EST] Client-cert requested (not required) on SNI '{estSubdomainFqdn}'; {estAnchorCount} EST-enabled CA anchor(s) loaded.");
                }
            }

            // Two SNI gates on one listener must not name one hostname. The mTLS branch is
            // evaluated first and REQUIRES a client certificate, so a shared name silently turns
            // EST's unauthenticated /cacerts bootstrap into a handshake failure — and the operator
            // sees devices that cannot fetch the CA chain, with both settings looking correct.
            if (!isSetupMode
                && !string.IsNullOrEmpty(estSubdomainFqdn)
                && !string.IsNullOrEmpty(authSubdomainFqdn)
                && string.Equals(estSubdomainFqdn, authSubdomainFqdn, StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine($"[FATAL] Est.AuthSubdomain and Mtls.AuthSubdomain both resolve to '{estSubdomainFqdn}'.");
                Console.Error.WriteLine("        These hostnames have incompatible handshake policies: the mTLS login name");
                Console.Error.WriteLine("        requires a client certificate and validates it against the login-signing CAs,");
                Console.Error.WriteLine("        while EST requests one without requiring it and validates against the");
                Console.Error.WriteLine("        EST-enabled CAs. Sharing a name breaks EST's unauthenticated /cacerts step.");
                Console.Error.WriteLine("        Give them separate names (for example 'mtls' and 'est').");
                Log.Warning("[SECURITY] Startup aborted: Est.AuthSubdomain and Mtls.AuthSubdomain collide on {Fqdn}.", estSubdomainFqdn);
                Environment.Exit(1);
            }

            // The listener serves one certificate for every SNI name. A gated hostname missing from
            // its SANs fails in the browser or client as a name mismatch, before any of the
            // client-certificate logic above is reached — so the operator debugging "mTLS login
            // doesn't work" or "EST can't connect" is looking at the wrong layer entirely. Warn
            // rather than refuse: the certificate is replaceable at runtime, and a CA that cannot
            // start cannot issue the certificate that would fix this.
            if (!isSetupMode)
            {
                var serverCert = apiCertProvider.GetCertificate();
                foreach (var (setting, fqdn) in new[]
                         {
                             ("Mtls.AuthSubdomain", authSubdomainFqdn),
                             ("Est.AuthSubdomain", estSubdomainFqdn),
                         })
                {
                    if (string.IsNullOrEmpty(fqdn) || serverCert == null)
                        continue;

                    if (ModularCA.Shared.Utils.CertificateSanUtil.CoversHostname(serverCert, fqdn))
                        continue;

                    Console.WriteLine($"[TLS WARNING] {setting} is '{fqdn}', but the HTTPS server certificate does not");
                    Console.WriteLine($"              list that name (subject: {serverCert.Subject}). Clients will fail with a");
                    Console.WriteLine("              hostname mismatch before any client-certificate exchange happens.");
                    Console.WriteLine("              Reissue the web TLS certificate with that name in its SANs.");
                    Log.Warning("[TLS] {Setting} hostname {Fqdn} is not covered by the HTTPS server certificate SANs.", setting, fqdn);
                }
            }

            // CMP without a dedicated signer answers PBMAC clients fine and signature-protected
            // clients not at all: responses are signed with the CA certificate, which carries no
            // digitalSignature key usage, and OpenSSL refuses it as a message signer. The gap is
            // invisible from the server side, so say so at boot for every CA it applies to.
            if (!isSetupMode)
            {
                try
                {
                    var cmpDbOptions = new DbContextOptionsBuilder<ModularCADbContext>()
                        .UseNpgsql(appConnStr)
                        .Options;
                    using var cmpDb = new ModularCADbContext(cmpDbOptions);
                    var unsignedCmpCas = (from cfg in cmpDb.CaProtocolConfigs.AsNoTracking()
                                          join ca in cmpDb.CertificateAuthorities.AsNoTracking() on cfg.CaId equals ca.Id
                                          where cfg.Protocol == "CMP" && cfg.IsEnabled && ca.IsEnabled && !ca.IsDeleted
                                                && ca.CmpSigningCertificateId == null
                                          select ca.Label ?? ca.Name).ToList();
                    foreach (var label in unsignedCmpCas)
                    {
                        Console.WriteLine($"[CMP WARNING] CA '{label}' has CMP enabled but no CMP signing certificate.");
                        Console.WriteLine("              Signature-protected responses will be signed with the CA certificate, which");
                        Console.WriteLine("              OpenSSL-based clients reject. Issue one from the CA's detail page (Infrastructure");
                        Console.WriteLine("              Certificates -> CMP signer). PBMAC clients are unaffected.");
                        Log.Warning("[CMP] CA {CaLabel} has CMP enabled with no CMP signing certificate.", label);
                    }
                }
                catch (Exception ex)
                {
                    Log.Warning(ex, "[CMP] Could not check CAs for a CMP signing certificate at startup.");
                }
            }

            // Fail-fast: mTLS gating without trust anchors is not a working configuration.
            //
            // The handshake callback below rejects every client certificate when the
            // anchor set is empty (nothing can be validated against zero anchors), so an
            // instance that reaches this point with no anchors from EITHER source —
            // Mtls.TrustedCaCertPaths or the enrolled-signing-CA fallback seeded above —
            // would prompt for a certificate on the auth subdomain and then refuse every
            // one of them, with no explanation anywhere except a TLS alert in the browser.
            // Refuse to start instead, and name every remedy.
            //
            // Scope of the check, deliberately narrow:
            //   * Setup mode is exempt. A fresh install has no config.yaml at all, so
            //     Mtls.Enabled is the SystemConfig default (false) and this can't fire —
            //     but the second setup-mode trigger (config.yaml present, db.yaml not yet
            //     written) CAN see an operator-authored Mtls block. The wizard must be
            //     able to boot so the operator can finish bootstrap and fix the config
            //     from the UI, so the check follows the same !isSetupMode convention as
            //     the JWT-secret and cron-expression fail-fasts above.
            //   * An empty AuthSubdomain is exempt. Without a gated SNI hostname the
            //     listener never sets ClientCertificateRequired, so no client cert is
            //     ever requested and there is no fail-open to close. That case is already
            //     covered by the [mTLS WARNING] block further down, which explains why
            //     mTLS login won't work.
            if (!isSetupMode && config.Mtls.Enabled && !string.IsNullOrEmpty(authSubdomainFqdn) && mtlsTrustedCas.Count == 0)
            {
                Console.Error.WriteLine("[FATAL] Mtls.Enabled=true but no usable client-certificate trust anchors are available.");
                Console.Error.WriteLine($"        Mtls.TrustedCaCertPaths yielded 0 loadable certificates ({config.Mtls.TrustedCaCertPaths?.Count ?? 0} path(s) configured, {mtlsAnchorLoadFailures.Count} failure(s) recorded).");
                Console.Error.WriteLine("        The database fallback also produced none: no CA group has an mTLS signing CA");
                Console.Error.WriteLine("        assigned (CaGroups.MtlsSigningCaId), or the database could not be read.");
                if (mtlsAnchorLoadFailures.Count > 0)
                {
                    Console.Error.WriteLine("        Recorded failures:");
                    foreach (var failure in mtlsAnchorLoadFailures)
                        Console.Error.WriteLine($"          - {failure}");
                }
                Console.Error.WriteLine("        The TLS handshake on the mTLS auth subdomain would request a client");
                Console.Error.WriteLine("        certificate and have nothing to validate it against. Refusing to start");
                Console.Error.WriteLine("        rather than run with an unvalidated client-certificate transport gate.");
                Console.Error.WriteLine("        Fix by any of:");
                Console.Error.WriteLine("          - assigning an mTLS signing CA to at least one group in the admin UI");
                Console.Error.WriteLine("            (Groups -> group -> mTLS signing CA), which seeds anchors automatically, or");
                Console.Error.WriteLine("          - setting Mtls.TrustedCaCertPaths in config.yaml to the PEM/DER file(s) of");
                Console.Error.WriteLine("            the CA(s) that issue mTLS client certificates, or");
                Console.Error.WriteLine("          - setting Mtls.Enabled: false to turn the mTLS login flow off.");
                Log.Warning("[SECURITY] Startup aborted: Mtls.Enabled=true with an empty effective trust-anchor set (subdomain {Subdomain}).", authSubdomainFqdn);
                Environment.Exit(1);
            }

            Action<Microsoft.AspNetCore.Server.Kestrel.Core.ListenOptions> configureHttps = listenOptions =>
            {
                // Https.ProxyProtocol: the PROXY header is read from the raw connection BEFORE
                // UseHttps, so the TLS handshake, the SNI-gated client certificates and ALPN below
                // run unchanged on the bytes that follow it.
                if (config.Https.ProxyProtocol)
                    ModularCA.API.ProxyProtocol.ProxyProtocolHosting.UseProxyProtocol(listenOptions, proxyProtocolNetworks, $"HTTPS {listenOptions.EndPoint}");
                // The two steps around UseHttps record the listener's first handshake, once.
                ModularCA.Signer.Server.TlsObservationListener.UseTlsHelloTap(listenOptions, ModularCA.Shared.Net.TlsConnectionKind.Console);
                listenOptions.UseHttps(new Microsoft.AspNetCore.Server.Kestrel.Https.TlsHandshakeCallbackOptions
                {
                    OnConnection = ctx =>
                    {
                        var sni = ctx.ClientHelloInfo.ServerName;
                        var isMtlsSubdomain = ModularCA.Shared.Utils.SubdomainUtil.MatchesSni(sni, authSubdomainFqdn);

                        // EST is gated separately and never falls back to the mTLS branch: if both
                        // settings somehow name the same hostname, mTLS wins and EST's /cacerts
                        // bootstrap would break, so the startup check below refuses that pairing.
                        var isEstSubdomain = !isMtlsSubdomain
                            && estTrustAnchors != null
                            && ModularCA.Shared.Utils.SubdomainUtil.MatchesSni(sni, estSubdomainFqdn);

                        var options = new System.Net.Security.SslServerAuthenticationOptions
                        {
                            // Every name, and a client that sends no SNI, gets the instance's web
                            // TLS certificate, whichever mode supplied it.
                            ServerCertificate = ModularCA.Core.Services.Hostnames.TlsServerCertificateSelector.Select(sni, apiCertProvider),
                            // Not null for a certificate issued under an intermediate CA or of a
                            // post-quantum chain, and then what is presented, with the
                            // intermediates: SslStream would otherwise ask the platform's chain
                            // engine about the certificate on every connection.
                            ServerCertificateContext = ModularCA.Core.Services.Hostnames.TlsServerCertificateSelector.SelectContext(sni, apiCertProvider),
                            EnabledSslProtocols = sslProtocols,

                            // True on the EST subdomain as well, but it means something different
                            // there: this flag is what puts a CertificateRequest on the wire, and
                            // the EST validation callback below accepts a client that answers it
                            // with nothing. Without the flag no certificate is ever offered and
                            // EstRequireClientCert can never be satisfied — the defect this
                            // subdomain exists to fix.
                            ClientCertificateRequired = isMtlsSubdomain || isEstSubdomain,
                        };

                        if (isEstSubdomain)
                        {
                            options.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
                            {
                                // Anonymous is allowed here, and must be. RFC 7030 section 4.1 makes
                                // /cacerts the unauthenticated bootstrap step: a device fetches the
                                // CA chain before it has any certificate of its own, so failing the
                                // handshake on an empty client Certificate would break enrollment
                                // at its first step. Whether anonymity is acceptable for the
                                // request that follows is EnrollmentAuthorizationService's call,
                                // per CA, where EstRequireClientCert and EstHttpAuthEnabled live.
                                if (cert == null)
                                    return true;

                                // A certificate that IS presented must be real. EstService reads
                                // this certificate's CN and SANs and binds the CSR to them, but
                                // never checks who issued it — it trusts this callback to have
                                // done so. Waving an unvalidated certificate through here means a
                                // self-signed CN=root-admin enrolls as CN=root-admin, with every
                                // downstream binding check confirming the forgery against itself.
                                var anchors = estTrustAnchors!.Current;
                                var accepted = ModularCA.Core.Services.Est.EstClientCertValidator.IsIssuedByEstCa(
                                    cert as System.Security.Cryptography.X509Certificates.X509Certificate2,
                                    anchors.EstCaCerts,
                                    anchors.ChainCerts,
                                    out var engineFailure);

                                // The chain engine could not build the chain at all: on Windows,
                                // every certificate of an Ed25519 or Ed448 CA. Said once here,
                                // with the cause, beside the line every refusal gets. A refusal
                                // of a post-quantum chain comes with its reason the same way.
                                if (engineFailure != null)
                                    Log.Warning("[EST] {Reason}", engineFailure);

                                if (!accepted)
                                {
                                    // Logged because the client sees only a TLS alert. Without this
                                    // line the operator has a device that "cannot connect" and no
                                    // way to tell a wrong-CA certificate from a network fault.
                                    Log.Warning(
                                        "[EST] Client certificate rejected at handshake on {Sni}: subject {Subject}, issuer {Issuer}. "
                                        + "{AnchorCount} EST-enabled CA anchor(s) in effect.",
                                        sni,
                                        (cert as System.Security.Cryptography.X509Certificates.X509Certificate2)?.Subject ?? "?",
                                        (cert as System.Security.Cryptography.X509Certificates.X509Certificate2)?.Issuer ?? "?",
                                        anchors.EstCaCerts.Count);
                                }

                                return accepted;
                            };
                        }

                        if (isMtlsSubdomain)
                        {
                            // Only gate cert validation when a cert was actually requested —
                            // otherwise the callback never fires.
                            options.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
                            {
                                if (cert is not System.Security.Cryptography.X509Certificates.X509Certificate2 x509)
                                    return false;

                                // The decision is MtlsHandshakeValidator's: fail closed on an
                                // empty trust store, client authentication only, cached CRLs
                                // only, and a post-quantum chain decided in managed code. A
                                // refusal that comes with a reason is logged with it, since the
                                // client sees only a TLS alert.
                                var trusted = ModularCA.Core.Services.MtlsHandshakeValidator.IsTrusted(
                                    x509, mtlsAnchors.Current, chain?.ChainPolicy.ExtraStore, out var refusal);
                                if (refusal != null)
                                    Log.Warning(
                                        "[mTLS] Client certificate rejected at handshake on {Sni}: subject {Subject}, issuer {Issuer}. {Reason}",
                                        sni, x509.Subject, x509.Issuer, refusal);
                                return trusted;
                            };
                        }

                        return new ValueTask<System.Net.Security.SslServerAuthenticationOptions>(options);
                    },
                    HandshakeTimeout = TimeSpan.FromSeconds(10),
                });
                ModularCA.Signer.Server.TlsObservationListener.UseTlsObservation(listenOptions, ModularCA.Shared.Net.TlsConnectionKind.Console,
                    ModularCA.Signer.Server.TlsObservationListener.FirstClientOnly);
            };

            var addresses = (config.Https.ListenAddress ?? "0.0.0.0")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            // Non-setup runs fail-fast on port-bind conflict
            // instead of silently rolling. An operator who configured Https.Port
            // and finds the app listening on port+1 has no idea that something
            // else stole the port. FindAvailablePort still rolls in setup mode
            // so the wizard can always come up.
            var httpsPort = FindAvailablePort(config.Https.Port, failFast: true);
            if (httpsPort != config.Https.Port)
                Console.WriteLine($"[HTTPS] Port {config.Https.Port} in use — using {httpsPort} instead");

            foreach (var addr in addresses)
            {
                if (addr is "0.0.0.0" or "[::]" or "*")
                    options.ListenAnyIP(httpsPort, configureHttps);
                else
                    options.Listen(System.Net.IPAddress.Parse(addr), httpsPort, configureHttps);
            }

            // mTLS login is served from the same HTTPS listener on the same
            // port, SNI-gated. Connections with ClientHello.ServerName ==
            // Mtls.AuthSubdomain get a ClientCertificateRequired handshake;
            // everything else (the public hostname) gets a plain server-auth
            // handshake with no cert prompt. No dedicated port is used.
            if (config.Mtls.Enabled)
            {
                if (string.IsNullOrEmpty(authSubdomainFqdn))
                {
                    Console.WriteLine("[mTLS WARNING] Mtls.Enabled=true but Mtls.AuthSubdomain is empty —");
                    Console.WriteLine("               mTLS login flow has no gated SNI. The main HTTPS listener");
                    Console.WriteLine("               does NOT request client certificates at TLS handshake");
                    Console.WriteLine("               (by design, so the public portal doesn't prompt for a");
                    Console.WriteLine("               cert on every visit). Set Mtls.AuthSubdomain (e.g.");
                    Console.WriteLine("               'mtls.ca.example.com' or the short 'mtls' which is");
                    Console.WriteLine("               prepended to Https.PublicDomain) for mTLS login to work.");
                }
                else
                {
                    Console.WriteLine($"[mTLS] Client-cert picker gated to SNI '{authSubdomainFqdn}'. Main HTTPS listener issues no CertificateRequest for any other hostname.");
                    if (string.IsNullOrWhiteSpace(config.Https.PublicDomain))
                        Log.Warning("[mTLS WARNING] Https.PublicDomain is not set: certificate sign-in is not offered, because the certificate host has no address to send the browser back to. Set the public domain under Settings to offer it");
                }
            }

            // Plain HTTP listener for CRL, OCSP, and AIA endpoints.
            // RFC 5280 requires these to be reachable without TLS (clients validating a cert
            // cannot use HTTPS to fetch the CRL/OCSP that validates that same cert). Those are
            // the validation role's endpoints, so the listener is the validation role's: a
            // process without it serves nothing that belongs on plain HTTP.
            // The ingress opens it as well, routing by Host, so a space's revocation URLs reach
            // that space's node on plain HTTP without a redirect.
            if (config.Http.Port > 0
                && !activeRoles.Has(ModularCA.API.Startup.ProcessRole.Validation)
                && !activeRoles.Has(ModularCA.API.Startup.ProcessRole.Ingress))
            {
                Console.WriteLine($"[HTTP] Plain HTTP port {config.Http.Port} not opened: neither the validation nor the ingress role is active in this process.");
            }
            else if (config.Http.Port > 0)
            {
                var httpPort = FindAvailablePort(config.Http.Port, failFast: true);
                if (httpPort != config.Http.Port)
                    Console.WriteLine($"[HTTP] Port {config.Http.Port} in use — using {httpPort} instead");

                // Tight per-listener body cap is enforced by
                // PlainHttpBodyLimitMiddleware (below) — we can't set a
                // per-listener limit at Kestrel bind time without dropping into
                // ConnectionDelegate plumbing, so the middleware compares
                // Connection.LocalPort == config.Http.Port and resizes the
                // IHttpMaxRequestBodySizeFeature at request-entry time.
                // Http.ProxyProtocol: the same connection middleware as the HTTPS listener, ahead
                // of the HTTP parser. Without it the listener is configured exactly as before.
                Action<Microsoft.AspNetCore.Server.Kestrel.Core.ListenOptions> configureHttp = listenOptions =>
                {
                    if (config.Http.ProxyProtocol)
                        ModularCA.API.ProxyProtocol.ProxyProtocolHosting.UseProxyProtocol(listenOptions, proxyProtocolNetworks, $"HTTP {listenOptions.EndPoint}");
                };
                foreach (var addr in addresses)
                {
                    if (addr is "0.0.0.0" or "[::]" or "*")
                        options.ListenAnyIP(httpPort, configureHttp);
                    else
                        options.Listen(System.Net.IPAddress.Parse(addr), httpPort, configureHttp);
                }
                Console.WriteLine($"[HTTP] Listening on port {httpPort} (plain HTTP for CRL/OCSP/AIA, 256 KB body cap)");
            }

            // Health.LoopbackPort: 127.0.0.1 only, plain HTTP, never the PROXY protocol, and only
            // the health paths (the gate at the head of the pipeline). For this host's own health
            // command, which a main listener taking the PROXY protocol would close.
            if (healthLoopbackPort > 0)
            {
                ModularCA.API.Startup.HealthListener.Listen(options, FindAvailablePort(healthLoopbackPort, failFast: true));
                Console.WriteLine($"[HEALTH] Listening on 127.0.0.1:{healthLoopbackPort} for /health, /health/live and /health/ready only (loopback, plain HTTP, no PROXY protocol)");
            }
        });
    }
} // end else (non-setup HTTPS config)

// In non-setup mode, Https.PublicDomain MUST be set and
// MUST be a valid hostname or IP — the HTTPS enforcement middleware builds
// redirect targets from this value (not the attacker-controllable Host
// header), and ACME JWS URL binding relies on it. Setup mode is exempt
// because the config file doesn't exist yet and the wizard writes it.
if (!isSetupMode)
{
    var domain = config.Https.PublicDomain?.Trim() ?? string.Empty;
    if (string.IsNullOrWhiteSpace(domain))
    {
        Console.Error.WriteLine("[FATAL] Https.PublicDomain is not set in config.yaml.");
        Console.Error.WriteLine("        The management UI uses this value for redirects and ACME URL binding.");
        Console.Error.WriteLine("        Set it to your public hostname, e.g. ca.example.com");
        Environment.Exit(1);
    }
    if (domain.Contains("://") || domain.Contains('/'))
    {
        Console.Error.WriteLine($"[FATAL] Https.PublicDomain ('{domain}') must be a bare hostname or IP — no scheme, no path.");
        Console.Error.WriteLine("        Example: ca.example.com");
        Environment.Exit(1);
    }
    var hostNameType = Uri.CheckHostName(domain);
    if (hostNameType != UriHostNameType.Dns && hostNameType != UriHostNameType.IPv4 && hostNameType != UriHostNameType.IPv6)
    {
        Console.Error.WriteLine($"[FATAL] Https.PublicDomain ('{domain}') is not a valid hostname or IP address.");
        Environment.Exit(1);
    }
}
else if (string.IsNullOrWhiteSpace(config.Https.PublicDomain))
{
    Console.WriteLine("[WARNING] Https.PublicDomain is not set — setup mode will populate it.");
}

var app = builder.Build();

// SECURITY (MFA bypass fix): fail-closed sanity check — IDistributedCache MUST resolve
// from DI. The login flow in AuthController routes users with enrolled TOTP/WebAuthn
// through an MFA step-up branch that persists a short-lived token in this cache. If
// IDistributedCache is unregistered the MFA branch historically fell through to full
// JWT issuance, silently bypassing MFA. AddDistributedMemoryCache() is now registered
// unconditionally as a fallback above (see ICF-07), and this check refuses to boot if
// the service still can't be resolved — never fail-open.
try
{
    using var scope = app.Services.CreateScope();
    var resolvedCache = scope.ServiceProvider.GetService<Microsoft.Extensions.Caching.Distributed.IDistributedCache>();
    if (resolvedCache == null)
    {
        throw new InvalidOperationException(
            "IDistributedCache is not registered. This is a fatal security configuration error: " +
            "the MFA step-up flow requires a distributed cache to issue short-lived MFA tokens. " +
            "Without it, users with enrolled TOTP/WebAuthn would silently bypass MFA. " +
            "Ensure AddDistributedMemoryCache() or AddStackExchangeRedisCache() is registered in StartModularCA.cs.");
    }
    Console.WriteLine("[Cache] Startup sanity check passed — IDistributedCache resolved ({0}).", resolvedCache.GetType().FullName);
}
catch (InvalidOperationException)
{
    throw;
}
catch (Exception ex)
{
    throw new InvalidOperationException(
        "IDistributedCache sanity check failed during startup. Refusing to boot — fail-closed on MFA-critical dependency.",
        ex);
}

// Refuse to start in Development environment unless the
// operator has explicitly opted in via --allow-dev-mode or the
// MODULARCA_ALLOW_DEV_MODE=1 env var. The ASP.NET Core developer exception
// page in Development mode leaks stack traces, source paths, and SQL — a
// disaster for a CA service if the box is accidentally shipped with
// ASPNETCORE_ENVIRONMENT=Development.
if (app.Environment.IsDevelopment())
{
    var devAllowed =
        args.Contains("--allow-dev-mode", StringComparer.OrdinalIgnoreCase) ||
        string.Equals(
            Environment.GetEnvironmentVariable("MODULARCA_ALLOW_DEV_MODE"),
            "1",
            StringComparison.Ordinal);
    if (!devAllowed)
    {
        Console.Error.WriteLine("[FATAL] ASPNETCORE_ENVIRONMENT=Development is set but Development mode is not allowed.");
        Console.Error.WriteLine("        The developer exception page leaks stack traces, file paths, and SQL — unacceptable for a CA service.");
        Console.Error.WriteLine("        To explicitly opt in, relaunch with --allow-dev-mode or set MODULARCA_ALLOW_DEV_MODE=1.");
        Console.Error.WriteLine("        Otherwise, unset ASPNETCORE_ENVIRONMENT (or set it to Staging / Production).");
        Environment.Exit(1);
    }
    Console.WriteLine("[WARNING] Development environment is active (--allow-dev-mode opt-in). Stack traces and SQL may leak on error.");
}

// Ensure the HSM PKCS#11 session is cleanly closed when the application shuts down
if (hsmSession != null)
{
    app.Lifetime.ApplicationStopping.Register(() => hsmSession.Dispose());
}

if (temporaryWebTls is { } missingWebTls && !isSetupMode)
{
    try
    {
        using var auditScope = app.Services.CreateScope();
        await auditScope.ServiceProvider.GetRequiredService<IAuditService>().LogAsync(
            ModularCA.Shared.Enums.AuditActionType.WebTlsTemporaryCertificateServed,
            actorUserId: null, actorUsername: "system",
            targetEntityType: "WebTlsCertificate", targetEntityId: missingWebTls.Path,
            details: new { missingWebTls.Path, missingWebTls.Mode, Sha256Fingerprint = missingWebTls.Fingerprint, Host = Environment.MachineName },
            success: false,
            errorMessage: "The configured Web TLS certificate is missing; a temporary self-signed certificate is served until it is put back or reissued.");
    }
    catch (Exception ex)
    {
        Log.Warning(ex, "[SECURITY] Could not write the audit entry for the temporary Web TLS certificate.");
    }
}

// A restore leaves the Data Protection key ring and the SSH CA keys wrapped under
// config/restore-pending/; the signer now holds the restored keystore, so unwrap them before
// anything reads the key ring. A blob that does not unwrap stays for the next start.
if (!isSetupMode && activeRoles.HasAnyNodeRole)
{
    var pendingResult = await BackupWrappedSecrets.ApplyPendingAsync(
        app.Services.GetRequiredService<ModularCA.Shared.Signing.ISigningService>(),
        Path.Combine(AppContext.BaseDirectory, "config"));
    foreach (var target in pendingResult.Applied)
        Log.Warning("Restore: wrapped configuration secret {Target} unwrapped by the signer and written back", target);
    foreach (var (file, reason) in pendingResult.Failed)
        Log.Error("Restore: wrapped configuration secret {File} could not be unwrapped and stays pending: {Reason}. "
                  + "TOTP, held keys, Kerberos and LDAP publishing that depend on the restored key ring will fail until it is.", file, reason);
}

//var trustStore = app.Services.GetRequiredService<ITrustStoreProvider>();
//trustStore.LoadFromFile("ca-trust.keystore"); // adjust path if needed


// The schema check ran before the first database read, after the process roles were resolved.
// The startup repairs below write: the template OID repair, the feature-flag backfill, the
// policy sync and the audit replay at the end. Those are the control plane's; an enrollment or
// validation process changes nothing at startup.
if (!isSetupMode && !controlActive)
{
    Console.WriteLine("[STARTUP] Migrations and startup repairs are the control role's; this process applies none.");
}

// SSH CA keys made before the signer held them are plaintext files on this host. Import them
// into the signer and remove the files. It comes after the unwrap above, which is what puts the
// key files of a restored older archive back. A key that cannot be imported stays as it is,
// with its reason on the readiness page; it stops neither the other keys nor the start.
if (!isSetupMode && controlActive)
{
    try
    {
        using var sshImportScope = app.Services.CreateScope();
        var sshImport = await sshImportScope.ServiceProvider.GetRequiredService<ModularCA.Core.Services.SshKeyFileImport>().RunAsync();
        if (sshImport.Imported.Count > 0)
        {
            Console.WriteLine($"[STARTUP] {sshImport.Imported.Count} SSH CA key(s) imported into the signer; their key files were overwritten and deleted.");
            Console.WriteLine("[STARTUP] NOTICE: " + ModularCA.Core.Services.SshPlaintextNotices.Text);
        }
        if (sshImport.Awaiting.Count > 0)
        {
            Console.WriteLine($"[STARTUP] WARNING: {sshImport.Awaiting.Count} SSH CA key(s) are still key files on this node and sign nothing until imported:");
            foreach (var awaitingKey in sshImport.Awaiting)
                Console.WriteLine($"[STARTUP]   '{awaitingKey.Name}' ({awaitingKey.KeyId}): {awaitingKey.Detail}");
        }
        if (sshImport.FilesPending > 0)
            Console.WriteLine($"[STARTUP] WARNING: {sshImport.FilesPending} imported SSH CA key file(s) could not be removed yet; see the log.");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] SSH key import skipped; it runs again in the background. {ex.GetType().Name}: {ex.Message}");
    }
}

if (!isSetupMode && controlActive && !string.IsNullOrWhiteSpace(config.LdapAuth.GroupToRoleMappings))
{
    try
    {
        using var ldapScope = app.Services.CreateScope();
        var renamedWarning = await ldapScope.ServiceProvider.GetRequiredService<ILdapGroupSyncService>().RenamedMappingTargetsWarningAsync();
        if (renamedWarning is not null)
        {
            Log.Warning("{RenamedLdapMappings}", renamedWarning);
            Console.WriteLine($"[STARTUP] WARNING: {renamedWarning}");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] LDAP mapping check skipped: {ex.Message}");
    }
}

if (!isSetupMode && controlActive)
{
    // New templates are minted under this product's own arc with nothing configured. Identifiers
    // generated by an older build move to it only when Msae:MoveGeneratedTemplateOids says so,
    // in one pass, so a template's identifier changes exactly once: a Windows client recognises a
    // certificate it holds by that identifier, so a move makes every client enroll again. The
    // repair only touches identifiers that equal a generated derivation of their own template id,
    // never one an operator typed.
    try
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var options = scope.ServiceProvider.GetRequiredService<Microsoft.Extensions.Options.IOptions<ModularCA.Core.Services.Msae.MsaeOptions>>();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
        await ModularCA.Core.Services.Msae.MsaeTemplateOidRepair.RunAsync(db, options.Value.TemplateOidArc, options.Value.MoveGeneratedTemplateOids, logger);
    }
    catch (Exception ex)
    {
        app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Startup")
            .LogWarning(ex, "Template OID repair skipped; it runs again at the next start.");
    }
}

// Warm the IWhitelistService snapshot after migrations are applied so the
// singleton has a populated in-memory view before any request hits the pipeline.
// Skipped entirely in setup mode: the DbContext is wired with placeholder credentials
// (root@localhost with no real password) until db.yaml/config.yaml are written by
// the wizard, so any DB read from the service would log EF command/connection errors.
// The middleware's pre-bootstrap fallback handles /setup/* via WhitelistDefaults
// while the service stays cold. The post-bootstrap reload in BootstrapService flips
// IsWarm = true once real credentials exist.
// Flags introduced after this instance was bootstrapped have no row, so the settings page cannot
// show them and the path gate treats them as off with no way to turn them on. Add them, disabled.
if (!isSetupMode && controlActive)
{
    try
    {
        using var flagScope = app.Services.CreateScope();
        var flagDb = flagScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var added = await ModularCA.Core.Services.FeatureFlagBackfill.EnsureAsync(flagDb);
        if (added.Count > 0)
        {
            flagScope.ServiceProvider.GetRequiredService<IFeatureFlagService>().InvalidateCache();
            Console.WriteLine($"[STARTUP] Added feature flag(s) introduced by this version, disabled: {string.Join(", ", added)}");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] Feature flag backfill skipped: {ex.Message}");
    }
}

// CA-scoped access and the console's lists scope certificates by IssuerCertificateId. Rows written
// before it was recorded have none and are invisible to CA-scoped users; link the ones whose issuer
// can be proved (key identifier or DN, plus signature), and leave ambiguous ones alone.
if (!isSetupMode && controlActive)
{
    try
    {
        using var issuerScope = app.Services.CreateScope();
        var issuerDb = issuerScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var result = await ModularCA.Core.Services.IssuerCertificateBackfill.RunAsync(issuerDb,
            app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("IssuerBackfill"));
        if (result.Scanned > 0)
            Console.WriteLine($"[STARTUP] Issuer backfill: linked {result.Linked} of {result.Scanned} certificate(s); "
                + $"{result.Ambiguous} ambiguous and {result.Unmatched} unmatched left unlinked.");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] Issuer backfill skipped; it runs again at the next start. {ex.Message}");
    }
}

// Records written before the audit hash canonical form was versioned cannot be recomputed, and
// a report that lists them as unverifiable forever is a report nobody reads. Draw the line once,
// as the node, with a marker that says why: every chain that still has such records and has not
// been restarted since gets a fresh epoch, after which the verify report has one clean answer.
if (!isSetupMode && controlActive)
{
    try
    {
        using var chainScope = app.Services.CreateScope();
        var chainAuditDb = chainScope.ServiceProvider.GetService<AuditDbContext>();
        var chainService = chainScope.ServiceProvider.GetService<ModularCA.Core.Services.AuditHashChainService>();
        if (chainAuditDb is not null && chainService is not null)
        {
            var restarted = await chainService.RestartLegacyChainsAsync(chainAuditDb);
            if (restarted.Count > 0)
                Console.WriteLine($"[STARTUP] Audit chain restarted for {restarted.Count} chain(s): records before "
                    + "this start were hashed under the previous canonical form and stay link-checked only.");

            // 0.4.0 S3: new records go to the instance chain; each per-space chain is sealed once,
            // and its final hash anchored in the instance chain. The migration cannot reach the
            // audit database, so the control role does it here.
            var sealedChains = await chainService.SealRetiredChainsAsync(chainAuditDb);
            if (sealedChains.Count > 0)
                Console.WriteLine($"[STARTUP] Sealed {sealedChains.Count} retired per-space audit chain(s); their final hashes are anchored in the instance chain.");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] Audit chain epoch check skipped; it runs again at the next start. {ex.Message}");
    }
}

// An instance key-ceremony quorum no approver pool can meet locks the instance's CAs out of
// every ceremony. Warn at each start; the operator lowers it or adds approvers.
if (!isSetupMode && controlActive)
{
    try
    {
        using var quorumScope = app.Services.CreateScope();
        var quorumDb = quorumScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var quorumWarning = await ModularCA.Core.Services.InstanceQuorumCheck.WarningAsync(quorumDb);
        if (quorumWarning is not null)
        {
            Log.Warning("{InstanceQuorumWarning}", quorumWarning);
            Console.WriteLine($"[STARTUP] WARNING: {quorumWarning}");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] Instance ceremony quorum check skipped: {ex.Message}");
    }
}

// 0.4.7: the Operator role no longer holds ca.manage. Name the scopes whose CAs it leaves without a manager.
if (!isSetupMode && controlActive)
{
    try
    {
        using var managerScope = app.Services.CreateScope();
        var managerDb = managerScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var managerWarning = await ModularCA.Core.Services.CaManagerPresenceCheck.WarningAsync(managerDb);
        if (managerWarning is not null)
        {
            Log.Warning("{CaManagerWarning}", managerWarning);
            Console.WriteLine($"[STARTUP] WARNING: {managerWarning}");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] CA manager check skipped: {ex.Message}");
    }
}

// Several CAs can be marked default after the 0.4.0 fold into one instance. Name them at each start.
if (!isSetupMode && controlActive)
{
    try
    {
        using var defaultScope = app.Services.CreateScope();
        var defaultDb = defaultScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var defaultWarning = await ModularCA.Core.Services.DefaultCaCheck.WarningAsync(defaultDb);
        if (defaultWarning is not null)
        {
            Log.Warning("{DefaultCaWarning}", defaultWarning);
            Console.WriteLine($"[STARTUP] WARNING: {defaultWarning}");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] Default CA check skipped: {ex.Message}");
    }
}

// The certificate policy off is said at each start: an instance that switched the expired-certificate
// count off before 0.4.7, or a backup of one, comes up with it off. The setting is left as it is.
if (!isSetupMode && ModularCA.Core.Services.CertificatePolicySwitchCheck.Warning(config.CertPolicy) is { } certPolicyWarning)
{
    Log.Warning("{CertificatePolicyWarning}", certPolicyWarning);
    Console.WriteLine($"[STARTUP] WARNING: {certPolicyWarning}");
}

// 0.4.0 S5: ca.manage at instance scope became a controlled tier. Name the accounts that hold it
// outside the system-operator group, so the change is visible after an upgrade. Likewise the
// Kerberos realms whose enrollment identity is not a service identity of the realm's scope.
if (!isSetupMode && controlActive)
{
    try
    {
        using var operatorScope = app.Services.CreateScope();
        var operatorDb = operatorScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var operatorWarning = await ModularCA.Core.Services.InstanceOperatorHolderCheck.WarningAsync(operatorDb);
        if (operatorWarning is not null)
        {
            Log.Warning("{InstanceOperatorWarning}", operatorWarning);
            Console.WriteLine($"[STARTUP] WARNING: {operatorWarning}");
        }
        var realmWarning = await ModularCA.Core.Services.Msae.Kerberos.KerberosRealmService.UnconfinedRealmsWarningAsync(operatorDb);
        if (realmWarning is not null)
        {
            Log.Warning("{KerberosRealmWarning}", realmWarning);
            Console.WriteLine($"[STARTUP] WARNING: {realmWarning}");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] Instance operator holder check skipped: {ex.Message}");
    }
}

// An integration key fenced to a space that no longer exists reaches no CA and fails every request
// without saying why. Name it where the integration runs.
if (!isSetupMode && activeRoles.Has(ModularCA.API.Startup.ProcessRole.Enrollment))
{
    try
    {
        using var scopeCheckScope = app.Services.CreateScope();
        var scopeCheckDb = scopeCheckScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        foreach (var scopeWarning in await ModularCA.Core.Services.IntegrationScopeCheck.WarningsAsync(scopeCheckDb, config))
        {
            Log.Warning("{IntegrationScopeWarning}", scopeWarning);
            Console.WriteLine($"[STARTUP] WARNING: {scopeWarning}");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] Integration key scope check skipped: {ex.Message}");
    }
}

if (!isSetupMode)
{
    try
    {
        using var warmupScope = app.Services.CreateScope();
        var whitelistService = warmupScope.ServiceProvider.GetRequiredService<ModularCA.Shared.Interfaces.IWhitelistService>();
        await whitelistService.ReloadAsync();
        if (whitelistService.IsWarm)
            Console.WriteLine("[STARTUP] IWhitelistService snapshot loaded.");
        else
            Console.WriteLine("[STARTUP] IWhitelistService warmup completed but snapshot is cold (IsWarm=false) — middleware will use the hardcoded fallback for /setup paths until the next successful reload.");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[STARTUP] IWhitelistService warmup failed: {ex.Message} — middleware will use the hardcoded fallback for /setup paths until the next successful reload.");
    }
}
else
{
    Console.WriteLine("[STARTUP] IWhitelistService warmup skipped (setup mode) — middleware will use the hardcoded fallback for /setup paths.");
}

// Determine if the system needs setup (no CAs exist)
bool needsSetup = isSetupMode;
if (!isSetupMode)
{
    try
    {
        using var checkScope = app.Services.CreateScope();
        var checkDb = checkScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        needsSetup = !checkDb.Database.CanConnect() || !checkDb.CertificateAuthorities.Any();
    }
    catch { needsSetup = true; }
}

// A configured instance that has no CAs is a recovery situation (an empty restore, a wrong
// schema in db.yaml, every CA soft-deleted). The setup endpoints are the recovery tool, and
// they must not be reachable on a credential-free basis just because the state is odd: mint a
// token exactly as setup mode does, so recovery needs the console. Without a token the setup
// controller refuses.
if (!isSetupMode && needsSetup && activeRoles.Has(ModularCA.API.Startup.ProcessRole.Control))
{
    var recoveryToken = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    SetupTokenHolder.SetToken(recoveryToken);
    Console.WriteLine("[SETUP] This instance is configured but has no certificate authorities.");
    Console.WriteLine("[SETUP] The setup wizard is available for recovery. It requires this one-time token,");
    Console.WriteLine($"[SETUP] valid for {SetupTokenHolder.DefaultTokenTtl.TotalMinutes:0} minutes: {recoveryToken}");
}
else if (!isSetupMode && needsSetup)
{
    Console.WriteLine("[SETUP] This instance is configured but has no certificate authorities.");
    Console.WriteLine("[SETUP] The setup wizard for recovery is served by the control role, which this process does not run.");
}

// Startup state logging
if (isSetupMode)
    Console.WriteLine("[STARTUP] Mode: SETUP — no config.yaml, serving setup wizard");
else if (needsSetup)
    Console.WriteLine("[STARTUP] Mode: NEEDS SETUP — config.yaml exists but no CAs found, redirecting to setup wizard");
else
{
    try
    {
        using var stateScope = app.Services.CreateScope();
        var stateDb = stateScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var caCount = stateDb.CertificateAuthorities.Count();
        var certCount = stateDb.Certificates.Count();
        Console.WriteLine($"[STARTUP] Mode: RUNTIME — {caCount} CA(s), {certCount} certificate(s) in database");
    }
    catch { Console.WriteLine("[STARTUP] Mode: RUNTIME"); }
}

// System-group tier consistency check. The bootstrap seeds CaGroups with
// IsSystemTierSuper=true on the system-super row only; runtime authz reads that
// flag (NOT the literal name) to distinguish super tier from system-admin tier.
// Detect a partial rename or out-of-band UPDATE that desyncs name from flag and
// fail fast — silent drift would produce a tier-bypass exploit.
if (!needsSetup)
{
    try
    {
        using var tierScope = app.Services.CreateScope();
        var tierDb = tierScope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var inconsistentSuper = tierDb.CaGroups.Any(g => g.Name == "system-super" && !g.IsSystemTierSuper);
        var rogueSuper = tierDb.CaGroups.Any(g => g.Name != "system-super" && g.IsSystemTierSuper);
        if (inconsistentSuper || rogueSuper)
        {
            Console.Error.WriteLine("[FATAL] System-group tier consistency check failed:");
            if (inconsistentSuper)
                Console.Error.WriteLine("        A row named 'system-super' exists but IsSystemTierSuper=false.");
            if (rogueSuper)
                Console.Error.WriteLine("        A row with IsSystemTierSuper=true is named something other than 'system-super'.");
            Console.Error.WriteLine("        Either condition desyncs runtime authz from bootstrap intent;");
            Console.Error.WriteLine("        repair the CaGroups row before restarting (refer to the");
            Console.Error.WriteLine("        AddIsSystemTierSuperToCaGroup migration's data step for the canonical state).");
            Environment.Exit(1);
        }
    }
    catch (Exception ex) when (ex is not InvalidOperationException)
    {
        Console.WriteLine($"[STARTUP] System-group consistency check skipped: {ex.Message}");
    }
}

// Imported trust anchors are no longer loaded into the runtime registry: nothing accepted a
// certificate because of one, and the list is sent out. The rows are kept; one warning says so.
if (!needsSetup)
{
    using var scope = app.Services.CreateScope();
    try
    {
        var trustDb = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var unloadedAnchors = trustDb.TrustAnchors.Count(t => t.IsEnabled);
        if (unloadedAnchors > 0)
            Log.Warning("{Count} imported trust anchor(s) are enabled but no longer loaded: the Trust Anchors page was taken out in 0.5.0 and nothing used them. "
                + "The rows are kept in the TrustAnchors table.", unloadedAnchors);

        // A CA whose certificate was renewed has a current certificate the keystore files do
        // not carry: they hold the certificate each key was committed with. The registry is
        // told of the current one here, so it is the certificate the CA is known by.
        var renewedCount = ModularCA.Core.Helpers.CaCertificateHistory.RegisterRenewedAsync(trustDb, signerBootstrap.Certificates).GetAwaiter().GetResult();
        if (renewedCount > 0)
            Console.WriteLine($"[TrustAnchors] Registered the current certificate of {renewedCount} renewed CA(s).");

        // The first entry of each older CA's certificate history is written in the background
        // (CaCertificateHistoryService), and not while the instance is in DR mode.
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[TrustAnchors] Failed to read the CA certificates for the runtime registry: {ex.Message}");
    }
}

// Configure the HTTP request pipeline.

// The health port's gate, first of all: on Health.LoopbackPort only a GET or HEAD of /health,
// /health/live or /health/ready goes on; anything else is answered 404 before any other step,
// so the port serves no console, API, protocol or ingress route. The health paths then take the
// same pipeline as a loopback health request on a main listener.
if (healthLoopbackPort > 0 && !isSetupMode)
    ModularCA.API.Startup.HealthListener.UseHealthPortGate(app, healthLoopbackPort);

// Global exception handler — writes a sanitized
// application/problem+json response with the correlation ID populated by
// CorrelationIdMiddleware. No stack traces or SQL ever leak to
// clients, even when the environment is Development. Runs first in the
// pipeline so it sees every exception thrown by downstream middleware.
app.UseExceptionHandler(errorApp =>
{
    errorApp.Run(async context =>
    {
        var featureEx = context.Features.Get<Microsoft.AspNetCore.Diagnostics.IExceptionHandlerFeature>();
        var correlationId = context.Items.TryGetValue("CorrelationId", out var cid) && cid is string s && !string.IsNullOrEmpty(s)
            ? s
            : (System.Diagnostics.Activity.Current?.TraceId.ToString() ?? Guid.NewGuid().ToString("N"));

        try
        {
            Serilog.Log.Error(featureEx?.Error, "Unhandled exception in request pipeline correlationId={CorrelationId} path={Path}",
                correlationId, context.Request.Path.Value ?? string.Empty);
        }
        catch { /* logger must not rethrow */ }

        if (context.Response.HasStarted) return;
        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        context.Response.ContentType = "application/problem+json";
        context.Response.Headers["X-Correlation-Id"] = correlationId;
        var body = System.Text.Json.JsonSerializer.Serialize(new
        {
            type = "about:blank",
            title = "Internal Server Error",
            status = 500,
            detail = "An unexpected error occurred. Contact your administrator with the correlation id below.",
            correlationId
        });
        await context.Response.WriteAsync(body);
    });
});

// The hostnames whose handshake differs, resolved from the same settings as at the listener above.
var misdirectedGatedHosts = new[]
{
    ModularCA.Shared.Utils.SubdomainUtil.ResolveFqdn(config.Mtls.AuthSubdomain, config.Https.PublicDomain),
    isSetupMode ? null : ModularCA.Shared.Utils.SubdomainUtil.ResolveFqdn(config.Est.AuthSubdomain, config.Https.PublicDomain),
}.OfType<string>().ToArray();
if (misdirectedGatedHosts.Length > 0)
    app.UseMiddleware<ModularCA.API.Middleware.MisdirectedRequestMiddleware>((IReadOnlyList<string>)misdirectedGatedHosts);

// HSTS where ASP.NET Core's UseHsts set it, so the host-level hardening applies
// when TLS is active, from Http.Hsts as it is saved rather than as it was at start. The
// custom SecurityHeadersMiddleware still enforces HSTS for the admin UI
// headers, but this one also covers non-direct-reply paths.
app.UseMiddleware<ModularCA.API.Middleware.HstsHeaderMiddleware>();

if (app.Environment.IsDevelopment() || config.Http.SwaggerEnabled)
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

// HTTPS redirection is intentionally NOT applied. The app binds two listeners:
//   • 8443 — HTTPS: management UI, protocols, and the mTLS and EST names, which are
//            SNI-gated on the same port rather than given one of their own
//   • 8080 — plain HTTP for CRL / OCSP / AIA (RFC 5280 §4.2.1.13 recommends HTTP
//            for CDP to avoid chicken-and-egg trust during certificate validation;
//            most crypto clients also don't follow redirects on CRL fetches).
// HttpsRedirectionMiddleware would redirect the
// plain-HTTP PKI endpoints to HTTPS, breaking revocation consumers. HSTS set by
// SecurityHeadersMiddleware already handles the "prefer HTTPS" signal for browsers
// hitting the management UI.

var forwardedOptions = new Microsoft.AspNetCore.Builder.ForwardedHeadersOptions
{
    ForwardedHeaders = Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedFor |
                       Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedProto |
                       Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedHost,
    // Configurable because a CDN in front of a reverse proxy is two hops, and walking back only
    // one yields the CDN's edge address and treats it as the client. See
    // HttpConfig.ForwardedHeaderHopLimit. Clamped to at least 1: zero disables the walk entirely
    // while still looking like a configured value.
    ForwardLimit = Math.Max(1, config.Http.ForwardedHeaderHopLimit)
};
// Default trusted-proxy set is loopback only. Operators who
// deploy ModularCA behind a reverse proxy (nginx, Traefik, HAProxy, ALB, etc.)
// MUST enumerate their proxy subnets in Http.TrustedProxyCidrs. The previous
// default trusted every RFC1918 range, which was an IP-whitelist-bypass risk in
// shared-tenancy / flat-network environments because a malicious neighbour on
// 10.0.0.0/8 could forge X-Forwarded-For to land inside the whitelist.
forwardedOptions.KnownIPNetworks.Add(new System.Net.IPNetwork(System.Net.IPAddress.Loopback, 32));
forwardedOptions.KnownIPNetworks.Add(new System.Net.IPNetwork(System.Net.IPAddress.IPv6Loopback, 128));

// Checked with the CORS origins, before anything is served.
foreach (var trustedProxy in ModularCA.Shared.Utils.ConfigInputRules.TrustedProxyNetworks(config.Http.TrustedProxyCidrs))
    forwardedOptions.KnownIPNetworks.Add(trustedProxy);

// Not on a connection whose address came from a PROXY header (Https.ProxyProtocol,
// Http.ProxyProtocol). There the trusted proxy wrote the address from the TCP connection, while
// any X-Forwarded-For was written by the client inside its own TLS. Without this a client whose
// real address is loopback or inside Http.TrustedProxyCidrs (loopback is always added above)
// could replace its PROXY-given address with one of its choosing. Every other connection gets
// the step exactly as before.
ModularCA.API.ProxyProtocol.ProxyProtocolHosting.UseForwardedHeadersUnlessProxyProtocol(app, forwardedOptions);

// The ingress branch. A request whose host the route table sends elsewhere is proxied here,
// after the forwarded headers from any proxy in front of this one are honoured and before
// any local middleware: no scheme redirect, security header, rate limit or authentication of
// this process touches it, since the node it reaches applies its own. Plain-HTTP arrivals go
// to the node's plain-HTTP listener when the route names one, so the routed name's CRL and
// OCSP URLs are answered there. A host with no upstream, the public domain included, continues
// down the local pipeline exactly as before the role existed.
if (ingressRoutes != null)
{
    var ingressRouteCount = ingressRoutes.Routes.Count;
    Console.WriteLine(ingressRouteCount == 0
        ? "[INGRESS] No route has an upstream; every name is served by this process."
        : $"[INGRESS] {ingressRouteCount} route(s): " + string.Join(", ", ingressRoutes.Routes.Select(r => $"{r.Host} -> {r.Upstream}" + (r.PlainHttpUpstream != null ? $" (plain {r.PlainHttpUpstream})" : string.Empty))));
    // Never from the health port: its health paths are this process's own, whatever Host says.
    if (healthLoopbackPort > 0 && !isSetupMode)
        app.UseWhen(context => !ModularCA.API.Startup.HealthListener.ArrivedOnHealthPort(context, healthLoopbackPort),
            branch => ModularCA.API.Ingress.IngressHosting.UseIngress(branch, ingressRoutes, config.Http.Port));
    else
        ModularCA.API.Ingress.IngressHosting.UseIngress(app, ingressRoutes, config.Http.Port);
}

// Standard error response format: { "error": "message" }
// ACME endpoints use RFC 8555 format: { "type": "urn:...", "detail": "message", "status": 400 }
// Step-up MFA errors add: { "requiresStepUp": true }

app.UseMiddleware<ModularCA.API.Middleware.SecurityHeadersMiddleware>();
// A restore started from this node's console: 503 for all but the health paths and the console's
// files, before anything reads the database for a request; and a restore waits for the requests
// already running. See NodeRestoreGate.
app.UseMiddleware<ModularCA.API.Middleware.RestoreGateMiddleware>();
app.UseMiddleware<ModularCA.API.Middleware.PlainHttpBodyLimitMiddleware>(); // 256 KB body cap on plain-HTTP listener
app.UseMiddleware<ModularCA.API.Middleware.AuditFailClosedMiddleware>(); // Translate AuditWriteFailedException → 503
app.UseMiddleware<ModularCA.API.Middleware.ConcurrencyConflictMiddleware>(); // Translate DbUpdateConcurrencyException → 409
app.UseMiddleware<ModularCA.API.Middleware.RequestValidationMiddleware>();   // Translate RequestValidationException → 400
app.UseMiddleware<ModularCA.API.Middleware.HttpSchemeEnforcementMiddleware>(); // HTTP→HTTPS for non-PKI paths on the plain-HTTP listener
// Honour inbound traceparent / X-Correlation-Id headers and echo
// them back on the response so multi-hop requests can be followed end-to-end.
// Must run before RequestAuditMiddleware and UseSerilogRequestLogging so both see the id.
app.UseMiddleware<ModularCA.API.Middleware.CorrelationIdMiddleware>();
app.UseMiddleware<ModularCA.API.Middleware.RequestAuditMiddleware>();    // first — logs all requests
app.UseMiddleware<ModularCA.API.Middleware.MtlsMiddleware>();            // mTLS — require client certs on admin paths
app.UseMiddleware<ModularCA.API.Middleware.IpWhitelistMiddleware>();     // blocks unauthorized IPs
app.UseMiddleware<ModularCA.API.Middleware.LoginRateLimitMiddleware>();
app.UseMiddleware<ModularCA.API.Middleware.ProtocolRateLimitMiddleware>();
app.UseSerilogRequestLogging(opts =>
{
    // Stamp the resolved CorrelationId (set by CorrelationIdMiddleware)
    // onto the request-completed log event so it appears in every sink including syslog.
    opts.EnrichDiagnosticContext = (diag, ctx) =>
    {
        if (ctx.Items.TryGetValue("CorrelationId", out var cid) && cid is string s && !string.IsNullOrEmpty(s))
        {
            diag.Set("CorrelationId", s);
        }
    };
});
// Again inside the request log and the network audit: they record a refusal that reaches them as
// an exception as 500, whatever the client was answered.
app.UseMiddleware<ModularCA.API.Middleware.RequestValidationMiddleware>();

// CORS is gated on an explicit Http.EnableCors
// flag, not on ASPNETCORE_ENVIRONMENT. A misset env var no longer flips on
// cross-origin access in production. The flag and the origins are read per request: while
// CORS is off the request skips the CORS middleware, as when it was not registered.
app.UseWhen(_ => corsPolicies.Active, cors => cors.UseCors());
if (corsPolicies.Active)
    Console.WriteLine($"[CORS] Restricted CORS policy active for origins: {string.Join(", ", ModularCA.Shared.Utils.ConfigInputRules.CorsOriginsAllowed(config.Http.CorsOrigins))}");

// The console, the setup wizard, the docs and the public portal are the control role's: the
// SPAs and their static files, the setup redirect, the CSRF cookie the sign-in and wizard
// forms use, and the docs gate exist only where the control role runs (controlActive, above).
// Everything under that flag is unchanged for a process that runs it, which the default does.

// Serve static files from wwwroot relative to ContentRoot
var webRoot = Path.Combine(app.Environment.ContentRootPath, "wwwroot");
if (controlActive && Directory.Exists(webRoot))
{
    app.Environment.WebRootPath = webRoot;
}

// Refuse to start if the configured backup output directory resolves under wwwroot.
// Backups contain encrypted CA private key material — if they are reachable via static-files
// they become anonymously downloadable by a date-range guess. Hard-fail at boot is the only
// safe behaviour here.
if (controlActive && Directory.Exists(webRoot) && config.Backup != null && !string.IsNullOrEmpty(config.Backup.OutputPath))
{
    var resolvedBackupPath = Path.IsPathRooted(config.Backup.OutputPath)
        ? Path.GetFullPath(config.Backup.OutputPath)
        : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, config.Backup.OutputPath));
    var fullWebRoot = Path.GetFullPath(webRoot);
    var withSep = fullWebRoot.EndsWith(Path.DirectorySeparatorChar) ? fullWebRoot : fullWebRoot + Path.DirectorySeparatorChar;
    if (resolvedBackupPath.Equals(fullWebRoot, StringComparison.Ordinal) ||
        resolvedBackupPath.StartsWith(withSep, StringComparison.Ordinal))
    {
        Console.Error.WriteLine(
            $"❌ STARTUP REFUSED: Backup.OutputPath ('{resolvedBackupPath}') resolves under the static-files wwwroot ('{fullWebRoot}'). " +
            "Backups contain CA private key material and must NOT be served as static files. Move backups outside wwwroot before restarting.");
        Environment.Exit(1);
    }
}

if (controlActive)
    app.UseMiddleware<ModularCA.API.Middleware.CsrfProtectionMiddleware>();

// Cache the fingerprinted bundles forever; never cache the documents that point at them.
//
// Vite emits every chunk under assets/ with a content hash in its filename, so those files are
// immutable by construction and can be cached indefinitely. index.html is the opposite: it is
// the only mutable file, it names which hashed bundles to load, and a stale copy pins a browser
// to a build that is no longer deployed. With no directives at all the browser applies heuristic
// caching to both, which is the wrong answer for each.
//
// This was not theoretical. A staging deployment served a superseded bundle to a browser holding
// a cached index.html, and hours went into debugging source that was not the source running.
// Pairs with install.sh, which now clears wwwroot on upgrade so a superseded chunk is not left
// on disk to be served even if something does ask for it.
if (controlActive)
{
    // The documentation's content files (wwwroot/docs/content) are static files too, and are not
    // for everyone: the gate answers for them before the static files can. It needs no
    // authentication middleware, because it reads the documentation ticket itself.
    app.UseMiddleware<ModularCA.API.Middleware.DocsContentGateMiddleware>(
        Path.Combine(webRoot, "docs", "content", ModularCA.Auth.Docs.DocsContentManifest.FileName));
}

// The setup wizard's own files (/setup, its assets included) are refused on a configured instance
// before the static files can serve them: they name the version the wizard was built from.
if (controlActive)
    app.UseMiddleware<ModularCA.API.Middleware.SetupRedirectMiddleware>(true);

if (controlActive)
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = ctx =>
    {
        var headers = ctx.Context.Response.Headers;

        if (ctx.File.Name.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
        {
            headers.CacheControl = "no-cache, must-revalidate";
        }
        else if (ModularCA.Auth.Docs.DocsContentGate.IsContentPath(ctx.Context.Request.Path.Value))
        {
            // A gated documentation file: the reader's browser may keep it but must ask again
            // each time, so the gate sees every use, and no shared cache may keep it at all.
            headers.CacheControl = "private, no-cache";
            headers.Vary = "Cookie";
        }
        else if (ctx.Context.Request.Path.Value?.Contains("/assets/", StringComparison.OrdinalIgnoreCase) == true)
        {
            headers.CacheControl = "public, max-age=31536000, immutable";
        }
        else
        {
            // Favicons, vite.svg, root-level assets: mutable but rarely changed. Revalidate
            // cheaply rather than pinning them or forcing a re-download every navigation.
            headers.CacheControl = "no-cache";
        }
    }
});

if (controlActive)
    app.UseMiddleware<ModularCA.API.Middleware.SetupRedirectMiddleware>();

app.UseRouting();
app.UseAuthentication();
app.UseMiddleware<ModularCA.API.Middleware.TokenRevocationMiddleware>();
app.UseMiddleware<ModularCA.API.Middleware.SpaceFenceMiddleware>();
app.UseAuthorization();
app.UseMiddleware<ModularCA.API.Middleware.ReservedCaLabelGuardMiddleware>(); // Reject reserved system CA labels on any /{caLabel}/ protocol route
app.UseMiddleware<ModularCA.API.Middleware.ProtocolFeatureGateMiddleware>(); // Gate protocol endpoints by feature flag
app.UseMiddleware<ModularCA.API.Middleware.JwtIpBindingMiddleware>();
app.UseMiddleware<ModularCA.API.Middleware.MfaEnrollmentMiddleware>();

// Root path: permanently redirect to the public landing UI, where the control role serves it.
if (controlActive)
    app.MapGet("/", () => Microsoft.AspNetCore.Http.Results.Redirect("/public/", permanent: true)).AllowAnonymous();

app.MapControllers();

// Split /health into a minimal anonymous liveness probe
// and an authenticated readiness probe. The old combined endpoint leaked MySQL
// hostnames, raw exception messages, CA subject DNs, expiring-cert metadata, and
// host disk capacity to any anonymous caller on the Internet.
//
// /health/live  — anonymous, returns { "status": "..." } only. Safe for LB probes.
// /health/ready — requires SystemAuditor, returns the full structured payload.
//                 HTTP 503 on Degraded/Unhealthy so LBs and SIEMs see the failure.
app.MapHealthChecks("/health/live", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions
{
    AllowCachingResponses = false,
    // While a restore started here runs, only the restore lock's check: the others read tables it drops.
    Predicate = ModularCA.API.HealthChecks.RestoreLockHealthCheck.ChecksToRun(restoreGate),
    ResponseWriter = async (context, report) =>
    {
        context.Response.ContentType = "application/json";
        var statusStr = report.Status switch
        {
            Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Healthy => "healthy",
            Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Degraded => "degraded",
            _ => "unhealthy"
        };
        // Deliberately minimal — no checks, no exception messages, no hostnames.
        await context.Response.WriteAsJsonAsync(new { status = statusStr });
    }
}).AllowAnonymous();

// Capture process start for the uptime field. Process.StartTime is the true OS
// process start regardless of when it's read; fall back to now if the platform
// denies the lookup so the readiness endpoint never throws over a stat.
DateTime appStartUtc;
try { appStartUtc = System.Diagnostics.Process.GetCurrentProcess().StartTime.ToUniversalTime(); }
catch { appStartUtc = DateTime.UtcNow; }

app.MapHealthChecks("/health/ready", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions
{
    AllowCachingResponses = false,
    Predicate = ModularCA.API.HealthChecks.RestoreLockHealthCheck.ChecksToRun(restoreGate),
    // Degraded maps to 503 so load balancers do not keep sending
    // traffic to a node whose audit DB is down or whose TLS cert has expired.
    ResultStatusCodes = new Dictionary<Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus, int>
    {
        [Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Healthy] = StatusCodes.Status200OK,
        [Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Degraded] = StatusCodes.Status503ServiceUnavailable,
        [Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Unhealthy] = StatusCodes.Status503ServiceUnavailable
    },
    ResponseWriter = async (context, report) =>
    {
        context.Response.ContentType = "application/json";
        var statusStr = report.Status switch
        {
            Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Healthy => "healthy",
            Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Degraded => "degraded",
            _ => "unhealthy"
        };
        var checks = new Dictionary<string, object>();
        foreach (var entry in report.Entries)
        {
            foreach (var kv in entry.Value.Data)
            {
                checks[kv.Key] = kv.Value;
            }
        }
        var result = new
        {
            status = statusStr,
            checks,
            totalDurationMs = report.TotalDuration.TotalMilliseconds,
            uptimeSeconds = (DateTime.UtcNow - appStartUtc).TotalSeconds,
            timestamp = DateTime.UtcNow.ToString("o")
        };
        await context.Response.WriteAsJsonAsync(result);
    }
}).RequireAuthorization("SystemAuditor");

// Legacy /health compatibility shim — redirects callers to the split endpoints.
// Anonymous GET returns the minimal liveness payload so existing probes do not break.
// It also names the roles this process runs, so a probe can tell which process it reached.
// `--check-ready --live` (NodeReadinessCheck), the pod's liveness probe, asks this endpoint
// because it runs no health check: keep it that way, or a node waiting for its signer or its
// database would be restarted by its own liveness probe. It answers while a restore started
// from this node's console runs, with "restore": "running", which the console follows; after
// that restore changed the instance the restore gate answers it 503 until the process ends.
app.MapGet("/health", async context =>
{
    context.Response.ContentType = "application/json";
    var restoring = restoreGate.State == ModularCA.Core.Services.NodeRestoreState.Restoring;
    await context.Response.WriteAsJsonAsync(restoring
        ? new { status = "healthy", roles = activeRoles.Names, detail = "Use /health/live (anonymous, minimal) or /health/ready (authorized, full).", restore = "running" }
        : (object)new { status = "healthy", roles = activeRoles.Names, detail = "Use /health/live (anonymous, minimal) or /health/ready (authorized, full)." });
}).AllowAnonymous();

// Prometheus metrics endpoint. Always registered so
// Prometheus scrape jobs see a deterministic 503 (not a hard 404) when the
// feature flag is toggled off. Startup emits a Log.Warning so SIEM sees the
// silent-monitoring-loss condition the moment it happens. Gated solely by the
// Metrics.Enabled feature flag (admin UI toggle); YAML controls sink-specific
// config (Path) only.
var metricsFlagEnabled = sinkFlags.GetValueOrDefault("Metrics.Enabled", true);
var metricsEndpointActive = metricsFlagEnabled;
if (!metricsEndpointActive)
{
    Log.Warning("Prometheus metrics endpoint disabled by feature flag (Metrics.Enabled={FeatureFlag}). Scrapers will receive 503.",
        metricsFlagEnabled);
}
app.MapGet(config.Metrics.Path, async context =>
{
    if (!metricsEndpointActive)
    {
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        context.Response.Headers.RetryAfter = "60";
        context.Response.ContentType = "text/plain; charset=utf-8";
        await context.Response.WriteAsync("# ModularCA metrics endpoint is disabled by configuration.\n");
        return;
    }
    context.Response.ContentType = "text/plain; version=0.0.4; charset=utf-8";
    await Prometheus.Metrics.DefaultRegistry.CollectAndExportAsTextAsync(context.Response.Body);
}).RequireAuthorization("SystemAuditor");

// Surface feature-flag lookup failures. Running on default
// sink/metrics flags when the DB is unreachable is operationally valid (first-run
// bootstrap) but operators need to know. Skip in setup mode — tables don't exist yet.
if (sinkFlagsQueryFailed && !isSetupMode)
{
    Log.Warning(sinkFlagsQueryError,
        "FeatureFlags lookup failed at startup — running on defaults (Syslog/EventLog/Metrics enabled). Once the DB is reachable, restart to pick up operator overrides.");
}

// SPA fallback routes — serve index.html for client-side routing.
// AllowAnonymous is required because FallbackPolicy=RequireAuthenticatedUser
// would otherwise 401 the SPA HTML shell before the browser can even load the login page.
// Auth for admin/user pages happens client-side (AuthContext redirects to login) and
// server-side (API endpoints enforce their own [Authorize] policies).
// The console's sign-in pages sit at the site root, shared by /admin and /user.
static bool IsConsoleAuthPath(string path)
{
    foreach (var p in new[] { "/login", "/banner", "/claim", "/mfa-setup", "/mfa-verify", "/mfa-callback" })
    {
        if (path.Equals(p, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(p + "/", StringComparison.OrdinalIgnoreCase))
            return true;
    }
    return false;
}

// Without the control role there is no SPA to fall back to, and an unmatched path is a 404
// from routing itself.
if (controlActive)
app.MapFallback(context =>
{
    var path = context.Request.Path.Value ?? "";

    // Root redirect: / -> /public/
    if (path == "/" || path == "")
    {
        context.Response.Redirect("/public/");
        return Task.CompletedTask;
    }

    if (path.StartsWith("/api/") || path.StartsWith("/metrics")
        || path.StartsWith("/ca/") || path.StartsWith("/crl/")
        || path.StartsWith("/ocsp") || path.StartsWith("/tsa")
        || path.StartsWith("/est/") || path.StartsWith("/scep/")
        || path.StartsWith("/cmp/") || path.StartsWith("/acme/"))
    {
        context.Response.StatusCode = 404;
        return Task.CompletedTask;
    }

    string indexPath;
    // /admin, /user and the site-root sign-in pages are one console bundle: the SPA reads the
    // prefix it was loaded under and becomes the management console, the self-service portal,
    // or the shared sign-in flow. Its assets live under /admin/assets regardless of the prefix.
    if (path.StartsWith("/admin") || path.StartsWith("/user") || IsConsoleAuthPath(path))
        indexPath = Path.Combine(webRoot, "admin", "index.html");
    else if (path.StartsWith("/public"))
        indexPath = Path.Combine(webRoot, "public", "index.html");
    // No /setup branch: the setup wizard's page is served by SetupRedirectMiddleware, and only
    // while the instance is not set up; a fallback would hand it out for /setup.x/y and the like.
    else if (path.StartsWith("/docs"))
    {
        // The documentation shell: it holds no documentation text and is served to anyone. It
        // checks the session, asks for the documentation ticket and loads the gated content
        // files, which DocsContentGateMiddleware answers for. A content or asset path that
        // reaches here named a file that does not exist; it is a 404, never the shell.
        if (ModularCA.Auth.Docs.DocsContentGate.IsContentPath(path)
            || path.StartsWith("/docs/assets/", StringComparison.OrdinalIgnoreCase))
        {
            context.Response.StatusCode = 404;
            return Task.CompletedTask;
        }
        indexPath = Path.Combine(webRoot, "docs", "index.html");
    }
    else
        indexPath = ""; // No fallback for other paths

    if (!string.IsNullOrEmpty(indexPath) && File.Exists(indexPath))
    {
        context.Response.ContentType = "text/html";
        return context.Response.SendFileAsync(indexPath);
    }
    context.Response.StatusCode = 404;
    return Task.CompletedTask;
}).AllowAnonymous();

// Scan every enabled CA that exposes OCSP and loudly
// warn (per-CA) if no delegated responder is provisioned. The responder
// service itself refuses to sign such requests when the DB-backed
// SecurityPolicy.AllowCaDirectSigning=false; the startup warning surfaces
// the configuration gap before the first client request does.
// Skip in setup mode — tables don't exist yet. OCSP is the validation role's, so only a
// process that answers OCSP warns about it.
if (!isSetupMode && activeRoles.Has(ModularCA.API.Startup.ProcessRole.Validation))
try
{
    using var ocspStartupScope = app.Services.CreateScope();
    var ocspStartupDb = ocspStartupScope.ServiceProvider.GetRequiredService<ModularCA.Database.ModularCADbContext>();
    var ocspStartupLogger = ocspStartupScope.ServiceProvider.GetRequiredService<ILogger<Program>>();
    var secPolicyRow = ocspStartupDb.SecurityPolicies.AsNoTracking().FirstOrDefault();
    var allowCaDirect = secPolicyRow?.AllowCaDirectSigning ?? false;
    var missingResponder = ocspStartupDb.CertificateAuthorities
        .Where(ca => ca.IsEnabled && !ca.IsDeleted && !ca.IsSshCa && ca.OcspResponderCertificateId == null)
        .Select(ca => new { ca.Label, ca.Name })
        .ToList();
    foreach (var ca in missingResponder)
    {
        if (allowCaDirect)
        {
            ocspStartupLogger.LogWarning(
                "OCSP: CA '{Label}' has no delegated responder configured. SecurityPolicy.AllowCaDirectSigning=true — the CA private key will sign every OCSP response. Provision a delegated responder ASAP.",
                ca.Label ?? ca.Name);
        }
        else
        {
            ocspStartupLogger.LogWarning(
                "OCSP: CA '{Label}' has no delegated responder configured and SecurityPolicy.AllowCaDirectSigning=false. OCSP requests for this CA will return Unauthorized until a responder is provisioned.",
                ca.Label ?? ca.Name);
        }
    }
}
catch (Exception ex)
{
    // Best-effort — a broken scan must not block startup.
    var fallbackLogger = app.Services.GetRequiredService<ILogger<Program>>();
    fallbackLogger.LogWarning(ex, "OCSP: failed to scan for CAs missing a delegated responder at startup");
}

// GitOps policy sync on startup (if enabled). It writes policy rows: the control role's.
if (controlActive && config.PolicySync.Enabled && config.PolicySync.SyncOnStartup)
{
    using var startupScope = app.Services.CreateScope();
    var policySyncService = startupScope.ServiceProvider.GetRequiredService<IPolicySyncService>();
    var policySyncLogger = startupScope.ServiceProvider.GetRequiredService<ILogger<PolicySyncService>>();
    var policyDir = config.PolicySync.PolicyDirectory;
    if (!Path.IsPathRooted(policyDir))
        policyDir = Path.Combine(AppContext.BaseDirectory, policyDir);
    try
    {
        var syncResult = policySyncService.SyncFromDirectoryAsync(policyDir).GetAwaiter().GetResult();
        policySyncLogger.LogInformation("Policy sync on startup: Created={Created}, Updated={Updated}, Unchanged={Unchanged}, Errors={Errors}",
            syncResult.Created, syncResult.Updated, syncResult.Unchanged, syncResult.Errors.Count);
        // The count alone hides what was skipped: a profile left out of the sync is named.
        foreach (var syncError in syncResult.Errors)
            policySyncLogger.LogWarning("Policy sync on startup: {Error}", syncError);
    }
    catch (Exception ex)
    {
        policySyncLogger.LogError(ex, "Policy sync on startup failed");
    }
}

// Replay the bootstrap-audit-*.jsonl files that wait for the audit database: those the bootstrap
// could not write itself and kept in config/audit-pending (config/ is kept on every install
// type; the pod's bootstrap container has no logs/ that outlives it), then those in logs/ (an
// older bootstrap's, and the keystore events of this node's previous run). Wrapped in try/catch
// so a replay failure never blocks startup. Bootstrap ran where the control plane runs.
if (!isSetupMode && controlActive)
{
    try
    {
        using var replayScope = app.Services.CreateScope();
        var replayService = replayScope.ServiceProvider
            .GetRequiredService<ModularCA.Core.Services.BootstrapAuditReplayService>();
        await replayService.ReplayPendingAsync();
    }
    catch (Exception ex)
    {
        var replayLogger = app.Services.GetRequiredService<ILogger<Program>>();
        replayLogger.LogWarning(ex, "Bootstrap audit replay failed at startup; will retry on next boot");
    }
}

// The hub's local connection: a listener of its own, on the Unix socket MODULARCA__HUB__SOCKET
// names, for health, mode, backup and token replacement only. With the variable unset nothing is
// opened. See HubLocalConnection.
if (ModularCA.API.Startup.HubLocalConnection.Hosts(hubSocketPath, activeRoles, isSetupMode))
{
    try
    {
        await ModularCA.API.Startup.HubLocalConnection.StartAsync(app, hubSocketPath!, instanceModeStore!, config, settingsPersistence, restoreGate);
    }
    catch (Exception ex)
    {
        Log.Fatal(ex, "The hub's local connection could not be opened on {Socket}", hubSocketPath);
        Console.Error.WriteLine($"[FATAL] The hub's local connection could not be opened on {hubSocketPath}: {ex.Message}");
        await Log.CloseAndFlushAsync();
        Environment.Exit(1);
    }
}

app.Run();

// Compute the SHA-256 fingerprint of the setup-mode self-signed cert.
// Format is colon-separated uppercase hex pairs so it visually matches the fingerprint a
// browser shows ("A1:B2:C3:...") — operators can compare the console banner to the wizard's
// first-page display and to the browser's cert-details dialog without mental conversion.
static string ComputeSetupCertFingerprint(System.Security.Cryptography.X509Certificates.X509Certificate2 cert)
{
    var rawBytes = cert.RawData;
    var hash = System.Security.Cryptography.SHA256.HashData(rawBytes);
    var sb = new System.Text.StringBuilder(hash.Length * 3);
    for (int i = 0; i < hash.Length; i++)
    {
        if (i > 0) sb.Append(':');
        sb.Append(hash[i].ToString("X2"));
    }
    return sb.ToString();
}

// Generates a temporary self-signed TLS certificate for the setup wizard.
// Valid for 7 days with SANs for localhost and common local addresses.
// Subject follows CA/Browser Forum BR §7.1.4.2 for DV-grade issuance: no O / OU
// (organization fields require OV/EV-level validation that a self-signed bootstrap
// cert can't satisfy). L / ST / C are BR-permitted if validated but omitted here
// because there's no validated location info for a temporary self-signed bootstrap
// cert. Validation happens via the SAN extension + operator fingerprint verification
// banner at startup.
static System.Security.Cryptography.X509Certificates.X509Certificate2 GenerateSetupTlsCert()
{
    using var ecdsa = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);

    var req = new System.Security.Cryptography.X509Certificates.CertificateRequest(
        "CN=modularca-setup",
        ecdsa,
        System.Security.Cryptography.HashAlgorithmName.SHA256);

    // Add SANs for common local access
    var sanBuilder = new System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder();
    sanBuilder.AddDnsName("localhost");
    sanBuilder.AddDnsName(Environment.MachineName);
    sanBuilder.AddIpAddress(System.Net.IPAddress.Loopback);
    sanBuilder.AddIpAddress(System.Net.IPAddress.IPv6Loopback);
    req.CertificateExtensions.Add(sanBuilder.Build());

    // Server authentication EKU
    req.CertificateExtensions.Add(
        new System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension(
            new System.Security.Cryptography.OidCollection
            {
                new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1") // TLS Web Server Authentication
            }, false));

    var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(7));

    // Export and re-import so the private key is available to Kestrel
    var pfxBytes = cert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx, "");
    return System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(pfxBytes, "");
}

// Probes whether the given TCP port is bindable on the loopback interface.
// When failFast is true (the default for the production HTTP/HTTPS/mTLS
// listeners), the process exits with a clear error message if the configured
// port is already in use — an operator who wrote Https.Port: 443 must not
// silently end up on 444 because something else holds 443.
// When failFast is false, the historical rolling behaviour is preserved so
// the setup wizard can always come up.
static int FindAvailablePort(int startPort, bool failFast = true)
{
    // First try the configured port.
    if (TryBind(startPort))
        return startPort;

    if (failFast)
    {
        Console.Error.WriteLine($"[FATAL] Port {startPort} is already in use. Refusing to silently roll to a different port.");
        Console.Error.WriteLine($"        A production CA service must listen on the port the operator configured.");
        Console.Error.WriteLine($"        If another process holds the port, identify and stop it, or change the config and restart.");
        Log.Warning("Port {Port} is in use — FindAvailablePort fail-fast triggered (non-setup mode).", startPort);
        Environment.Exit(1);
    }

    // Rolling-port behaviour (setup wizard only).
    for (int port = startPort + 1; port < startPort + 100; port++)
    {
        if (TryBind(port))
        {
            Log.Warning("[SECURITY] Configured port {Configured} in use — rolled to {Actual}. Verify no conflicting process is spoofing the configured port.", startPort, port);
            return port;
        }
    }
    Console.WriteLine($"[WARNING] Could not find an available port starting from {startPort}");
    return startPort;

    static bool TryBind(int port)
    {
        try
        {
            using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (System.Net.Sockets.SocketException)
        {
            return false;
        }
    }
}
