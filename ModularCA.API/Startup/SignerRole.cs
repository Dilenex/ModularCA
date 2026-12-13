using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using Microsoft.Extensions.Hosting.Systemd;
using ModularCA.Core.Logging;
using ModularCA.Keystore.Config;
using ModularCA.Keystore.Hsm;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Signer.Identity;
using ModularCA.Signer.Server;
using Serilog;
using Serilog.Events;
using Serilog.Formatting.Compact;

namespace ModularCA.API.Startup;

/// <summary>
/// The process that holds the keys and nothing else. <c>--role signer</c> unlocks the keystore
/// exactly as the node did in stage 1, serves <see cref="ISigningService"/> over gRPC behind
/// mutual TLS on <c>Signer.Listen</c>, admits the clients whose SPKI pins
/// <c>Signer.PinnedClientSpki</c> lists (one, or two while the identity is rotated), records a
/// change of its channel identity in its journal at start, and writes every decision to the signer audit before it
/// answers: a decision it cannot record is refused. No controller, console, scheduler or
/// protocol endpoint is hosted; the database is opened for classification, ceremony
/// verification and the audit, and for nothing else. With <c>--signer-dir</c> every file it
/// reads comes from that directory (<see cref="SignerPaths"/>) and its logs go there too.
/// </summary>
public static class SignerRole
{
    /// <summary>
    /// Runs the signer role to completion and returns the process exit code. Setup mode has
    /// no keystore to serve and is refused. The signer applies no migrations: before it listens
    /// it checks the application database, which its audit sink writes to, through
    /// <see cref="SchemaStartup.EnforceAllAsync"/>. It waits, extending the systemd start
    /// timeout, while the control role migrates or the database is unreachable, and refuses a
    /// schema this build does not match. Before that check it takes the signer's key of the
    /// restore lock (<see cref="SchemaStartup.TakeServingLockAsync"/>) and holds it while it
    /// runs. In the shared layout it warns that the node can rewrite
    /// what it reads; in its own directory it writes its file logs and keystore audit there and
    /// warns about a directory or file others can write.
    /// </summary>
    /// <param name="config">The loaded configuration, database credentials already applied.</param>
    /// <param name="appConnStr">The application database connection string.</param>
    /// <param name="isSetupMode">Whether the configuration file or <c>db.yaml</c> is absent.</param>
    /// <param name="paths">Where the signer's files are: the shared layout or its own directory.</param>
    public static async Task<int> RunAsync(SystemConfig config, string appConnStr, bool isSetupMode, SignerPaths paths)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(paths);
        if (isSetupMode)
        {
            if (paths.IsDedicated)
            {
                Console.Error.WriteLine($"[FATAL] The signer role reads {paths.ConfigPath} and {paths.DbYamlPath}, and one is missing or unreadable.");
                Console.Error.WriteLine($"        Fill {paths.SignerDirectory} as README-DEPLOY.md, \"Two units\", describes; nothing under config/ is read in its place.");
                return 1;
            }
            Console.Error.WriteLine("[FATAL] The signer role needs a configured install: config.yaml, db.yaml and the keystores.");
            Console.Error.WriteLine("        Complete the setup wizard as a single process first, then split the roles.");
            return 1;
        }

        ModularCA.Keystore.Services.KeystoreAuditJournal? journal = null;
        if (paths.IsDedicated)
        {
            await UseOwnLogsAsync(config.Logging, paths);
            // The keystore events of this run, and those an earlier build left in logs/, go to the journal
            // in the signer's own directory, where they wait for the node to read them over the channel.
            journal = ModularCA.Keystore.Services.KeystoreAuditJournal.Open(
                paths.AuditJournalDirectory!, paths.LogsDirectory, message => Log.Warning("{Message}", message));
            WarnIfOthersCanWrite(paths, config.Signer);
            Log.Information("Signer configuration from {Directory}; logs in {Logs}; keystore audit journal in {Journal}",
                paths.SignerDirectory, paths.LogsDirectory, journal.Directory);
        }
        else
        {
            Log.Warning("The signer reads {Config}, {Db} and {KeystoreYaml} from the node's configuration directory. "
                + "On one host the node owns that directory: it can change what the signer loads at its next start "
                + "(Hsm.ModulePath, Signer.PinnedClientSpki, Signer.Listen) and replace these files. Give the signer "
                + "its own directory with {Flag}; README-DEPLOY.md, \"Two units\", says how.",
                paths.ConfigPath, paths.DbYamlPath, paths.KeystoreYamlPath, SignerPaths.Flag);
        }

        // The signer writes its audit to the application database and reads its pins from it all
        // the time it runs, so it holds its own key of the restore lock (RestoreLock.SignerKey),
        // on a connection of its own, from before its first read: a command-line restore, which
        // replaces the keystore files under a running signer, is refused while it runs, and a
        // signer started during such a restore waits, then exits 75. A restore from the node's
        // console goes through this running signer and does not ask for this key.
        var signerLock = new ServingDatabaseLock(appConnStr, RestoreLock.SignerKey,
            new Serilog.Extensions.Logging.SerilogLoggerFactory(Log.Logger).CreateLogger("ModularCA.RestoreLock"), holder: "signer");
        var lockExit = await SchemaStartup.TakeServingLockAsync(
            signerLock, config.DB.App, config.Schema, new Microsoft.Extensions.Hosting.Systemd.SystemdNotifier());
        if (lockExit is int lockCode)
            return lockCode;
        // From here on: a restore found beside this running signer ends the signer with status 75.
        SchemaStartup.ExitWhenRestoreFoundBeside(signerLock, "signer");

        var schemaExit = await SchemaStartup.EnforceAllAsync(
            [new SchemaTarget("application", DatabaseKind.Application, config.DB.App)],
            appliesMigrations: false,
            config.Schema,
            new Microsoft.Extensions.Hosting.Systemd.SystemdNotifier());
        if (schemaExit is int code)
            return code;

        var signerConfig = config.Signer;
        SignerServerOptions options;
        try
        {
            var (address, port) = SignerServerOptions.ParseListen(signerConfig.Listen);
            var serverCertificate = Pkcs12Files.Load(
                paths.ResolveFile(signerConfig.ServerCertificate),
                signerConfig.ServerCertificatePassword);
            options = new SignerServerOptions(address, port, serverCertificate, signerConfig.PinnedClientSpki);
        }
        catch (Exception ex) when (ex is ArgumentException or FileNotFoundException or System.Security.Cryptography.CryptographicException)
        {
            Console.Error.WriteLine($"[FATAL] The signer role cannot listen: {ex.Message}");
            var role = paths.IsDedicated ? $"--role signer {SignerPaths.Flag} {paths.SignerDirectory}" : "--role signer";
            Console.Error.WriteLine($"        Run {role} --init-identity to create the identity CA and the server certificate,");
            Console.Error.WriteLine($"        then {role} --issue-node-identity <dir> and set Signer.PinnedClientSpki in {paths.ConfigPath} from its output.");
            return 1;
        }

        var keystoresDirectory = paths.KeystoresDirectory;
        var keystoreYamlPath = paths.KeystoreYamlPath;

        // The startup unlock, as the node performs it: a keystore that does not verify is
        // fatal, a keystore that cannot be read leaves the signer locked and saying so.
        SignerBootstrap bootstrap;
        try
        {
            bootstrap = SignerBootstrap.Unlock(keystoreYamlPath, keystoresDirectory, appConnStr, completeSystemKeyMove: true);
        }
        catch (Exception ex) when (IsKeystoreIntegrityFailure(ex))
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine("[FATAL] Keystore integrity verification failed. The signer refuses to start.");
            Console.Error.WriteLine($"        {ex.GetType().Name}: {ex.Message}");
            Console.Error.WriteLine("        The keystore did not verify. Restore from a known-good backup; do not delete the keystore to get past this message.");
            return 1;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WARNING] Could not load keystores: {ex.GetType().Name}: {ex.Message}");
            Console.WriteLine("          The signer starts locked. Nothing can be signed until this is resolved.");
            bootstrap = SignerBootstrap.Locked();
        }

        Pkcs11SessionManager? hsm = null;
        if (config.Hsm?.Enabled == true)
        {
            try
            {
                if (string.IsNullOrEmpty(config.Hsm.ModulePath))
                    throw new InvalidOperationException("Hsm.ModulePath is empty.");
                hsm = new Pkcs11SessionManager(config.Hsm.ModulePath, config.Hsm.SlotId, config.Hsm.Pin);
                foreach (var cert in bootstrap.AddHsmSigners(hsm, appConnStr))
                    Console.WriteLine($"[HSM] CA loaded: {cert.SubjectDN}");
            }
            catch (Exception ex)
            {
                // The software keystore is not a stand-in for keys that live on the HSM.
                hsm?.Dispose();
                Console.Error.WriteLine($"[FATAL] Hsm.Enabled is true but the HSM could not be initialised: {ex.Message}");
                Console.Error.WriteLine("        The signer refuses to start rather than continue with the software keystore. Check");
                Console.Error.WriteLine($"        Hsm.ModulePath, Hsm.SlotId and the PIN (Hsm.Pin or MODULARCA__HSM__PIN) in {paths.ConfigPath}");
                Console.Error.WriteLine("        and that the token is present, or set Hsm.Enabled: false there to run without the HSM.");
                // Not 1: a restart would try the PIN again, and a token locks after a few wrong ones.
                return SchemaStartup.ExitCode;
            }
            finally
            {
                // The session manager keeps its own zeroable copy; the signer never writes its settings.
                config.Hsm.Pin = string.Empty;
            }
        }

        WebApplication app;
        try
        {
            app = SignerServerHost.Build(options, builder =>
            {
                builder.Host.UseSystemd();
                builder.Host.UseSerilog();

                builder.Services.AddDbContext<ModularCADbContext>(o => o
                    .UseNpgsql(appConnStr, npgsql => npgsql.CommandTimeout(30))
                    .ConfigureWarnings(w => w.Ignore(
                        Microsoft.EntityFrameworkCore.Diagnostics.CoreEventId
                            .PossibleIncorrectRequiredNavigationWithQueryFilterInteractionWarning)));
                builder.Services.AddSingleton(config);
                builder.Services.AddSingleton(signerLock);
                if (hsm != null)
                    builder.Services.AddSingleton(hsm);

                // The signer role holds the keystore passwords; the node no longer needs them.
                // Without a keystore.yaml the passphrase may still be in the environment variable.
                builder.Services.AddSingleton<IKeyWrappingPassphraseProvider>(
                    File.Exists(keystoreYamlPath)
                        ? new KeystoreKeyWrappingPassphraseProvider(keystoreYamlPath)
                        : KeystoreKeyWrappingPassphraseProvider.TryCreate(keystoreYamlPath) as IKeyWrappingPassphraseProvider
                          ?? new SetupModeKeyWrappingPassphraseProvider());
                // The journal of keystore events, for the node to read; none in the shared layout.
                if (journal != null)
                    builder.Services.AddSingleton<ISignerEventJournal>(journal);
                // What the health answer says of the HSM, for the node's console: on or off, the
                // module path, the slot and the key labels. The type has no PIN and no key id.
                builder.Services.AddSingleton(SignerHsmStatus.From(config.Hsm));
                builder.Services.AddSingleton<ISignerAuditSink>(sp =>
                    new DatabaseSignerAuditSink(sp.GetRequiredService<IServiceScopeFactory>()));
                builder.Services.AddSingleton<ISigningService>(sp => bootstrap.CreateSigner(
                    keystoresDirectory,
                    keystoreYamlPath,
                    sp.GetRequiredService<IServiceScopeFactory>(),
                    sp.GetRequiredService<ISignerAuditSink>(),
                    sp.GetRequiredService<ILogger<InProcessSigningService>>(),
                    sp.GetRequiredService<IKeyWrappingPassphraseProvider>(),
                    failClosedOnAuditFailure: true,
                    journal: JournalSettings(paths, config)));
                // Made at start, not at the first request: the checkpoint key is loaded or made
                // then, a new journal gets its Genesis, the wait for a restore marker is counted
                // from the start, and a journal that cannot be opened (another instance's that
                // cannot be set aside, a chain that does not hold) is said in the log before
                // anything asks for a signature. Over an existing journal the start writes
                // nothing to the directory: its segment begins with the first record.
                builder.Services.AddHostedService<SignerAtStart>();
                builder.Services.AddSingleton(options);
                builder.Services.AddHostedService<ChannelIdentityAtStart>();
            });
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"[FATAL] The signer role cannot listen: {ex.Message}");
            return 1;
        }

        Console.WriteLine($"[SIGNER] Listening on {options.ListenAddress}:{options.ListenPort} (gRPC over mutual TLS, HTTP/2 only)");
        Console.WriteLine($"[SIGNER] Server SPKI pin: {SpkiPin.Compute(options.ServerCertificate)}");
        Console.WriteLine($"[SIGNER] Admitting the client with SPKI pin: {SpkiPin.FormatSet(SpkiPin.NormalizeSet(options.PinnedClientSpki) ?? [])}");
        Console.WriteLine(bootstrap.Unlocked
            ? "[SIGNER] Keystore unlocked; decisions are refused when the audit cannot record them."
            : "[SIGNER] Keystore LOCKED; every signature is refused until it is.");

        try
        {
            await app.RunAsync();
            return 0;
        }
        finally
        {
            hsm?.Dispose();
        }
    }

    /// <summary>
    /// Where the signer's issuance journal is and how its checks behave, from the signer's
    /// settings: <c>Signer.Journal.Directory</c> (overridden by
    /// <c>MODULARCA__SIGNER__JOURNAL__DIRECTORY</c>, which the environment overlay has applied
    /// to <paramref name="config"/>) resolved against the installation directory,
    /// <c>Signer.Journal.Checks</c>, the two free-space warning levels
    /// (<c>Signer.Journal.LowSpaceMiB</c>, <c>Signer.Journal.CriticalSpaceMiB</c>), the product
    /// version, and the hash of the incarnation value this process was started with.
    /// </summary>
    public static SignerJournalSettings JournalSettings(SignerPaths paths, SystemConfig config)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(config);
        return new SignerJournalSettings(
            paths.JournalDirectory(config.Signer),
            config.Signer.Journal.Enforces,
            ModularCA.Bootstrap.BackupManifestCommand.ProductVersion(),
            InstanceIncarnationHash.FromEnvironment(),
            LowSpaceBytes: Math.Max(0, (long)config.Signer.Journal.LowSpaceMiB) << 20,
            CriticalSpaceBytes: Math.Max(0, (long)config.Signer.Journal.CriticalSpaceMiB) << 20);
    }

    /// <summary>Resolves the signer when the host starts, so that it and its journal exist before the first call.</summary>
    private sealed class SignerAtStart(ISigningService signer) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken) => signer.HealthAsync(cancellationToken);

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    /// <summary>
    /// Writes the channel identity this start listens with (the server certificate's key and the
    /// admitted client keys) to the signer's journal when it differs from the newest record there
    /// (<see cref="InProcessSigningService.RecordChannelIdentityAsync"/>). It runs beside the
    /// start, not before it: the journal is read for the newest record, and a failure is logged
    /// and stops nothing.
    /// </summary>
    private sealed class ChannelIdentityAtStart(ISigningService signer, SignerServerOptions options, ILogger<ChannelIdentityAtStart> logger) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            if (signer is not InProcessSigningService inProcess)
                return Task.CompletedTask;
            var serverKey = Convert.FromHexString(SpkiPin.Compute(options.ServerCertificate));
            var admitted = (SpkiPin.NormalizeSet(options.PinnedClientSpki) ?? []).Select(Convert.FromHexString).ToList();
            _ = Task.Run(async () =>
            {
                try
                {
                    if (await inProcess.RecordChannelIdentityAsync(serverKey, admitted))
                        logger.LogInformation("Signer journal: the channel identity changed and was recorded (server key {Server}, {Count} client key(s) admitted).",
                            Convert.ToHexStringLower(serverKey), admitted.Count);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    logger.LogWarning("Signer journal: the channel identity could not be recorded: {Kind}: {Message}", ex.GetType().Name, ex.Message);
                }
            }, CancellationToken.None);
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    /// <summary>
    /// Replaces the startup logger with the signer's own: the console as the node renders it,
    /// and the file sink at <c>Logging.FilePath</c> resolved against the signer's directory
    /// (<c>logs/modularca-.log</c> there by default), capped at Information like the node's.
    /// The startup logger is closed first so the two never hold the same file. The file is not
    /// opened in shared mode: only the signer writes it, and shared mode depends on a named system
    /// mutex whose creation failed on a Linux install and left the node without a log file.
    /// </summary>
    private static async Task UseOwnLogsAsync(LoggingConfig logging, SignerPaths paths)
    {
        var level = logging.MinLevel?.ToLowerInvariant() switch
        {
            "debug" => LogEventLevel.Debug,
            "warning" => LogEventLevel.Warning,
            "error" => LogEventLevel.Error,
            _ => LogEventLevel.Information,
        };
        var persistentLevel = level < LogEventLevel.Information ? LogEventLevel.Information : level;
        var filePath = paths.ResolveFile(string.IsNullOrWhiteSpace(logging.FilePath) ? "logs/modularca-.log" : logging.FilePath);
        var format = ConsoleLogFormatResolver.Resolve(
            logging.ConsoleFormat,
            SystemdHelpers.IsSystemdService(),
            string.Equals(Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase));

        var configuration = new LoggerConfiguration()
            .MinimumLevel.Is(level)
            .MinimumLevel.Override("Microsoft.AspNetCore", LogEventLevel.Warning)
            .MinimumLevel.Override("Microsoft.EntityFrameworkCore", LogEventLevel.Warning)
            .Enrich.FromLogContext()
            .Enrich.WithProperty("Application", "ModularCA.Signer");
        switch (format)
        {
            case ConsoleLogFormat.Systemd:
                configuration.WriteTo.Console(new SystemdTextFormatter());
                break;
            case ConsoleLogFormat.Json:
                configuration.WriteTo.Console(new CompactJsonFormatter());
                break;
            default:
                configuration.WriteTo.Console(outputTemplate: "[{Timestamp:yyyy-MM-dd HH:mm:ss} {Level:u3}] {Message:lj}{NewLine}{Exception}");
                break;
        }
        configuration.WriteTo.File(new CompactJsonFormatter(), filePath,
            restrictedToMinimumLevel: persistentLevel,
            rollingInterval: RollingInterval.Day,
            retainedFileCountLimit: logging.RetentionDays,
            fileSizeLimitBytes: (long)logging.MaxFileSizeMb * 1024 * 1024,
            rollOnFileSizeLimit: true,
            flushToDiskInterval: TimeSpan.FromSeconds(2));

        await Log.CloseAndFlushAsync();
        Log.Logger = configuration.CreateLogger();
    }

    /// <summary>
    /// Warns about the signer's directory, or a settings file in it, that its group or others can
    /// write: the point of the directory is that only the signer's account can. Unix only; the
    /// owner itself is the installer's to check.
    /// </summary>
    private static void WarnIfOthersCanWrite(SignerPaths paths, SignerConfig signer)
    {
        if (OperatingSystem.IsWindows() || paths.SignerDirectory is not { } dir)
            return;
        foreach (var path in paths.SettingsFiles(signer).Where(File.Exists).Prepend(dir))
        {
            try
            {
                var mode = File.GetUnixFileMode(path);
                if ((mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                    Log.Warning("{Path} can be written by accounts other than its owner; the signer's directory and its files should be owner-only", path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Log.Warning("Could not read the mode of {Path}: {Message}", path, ex.Message);
            }
        }
    }

    /// <summary>
    /// Distinguishes a keystore that failed its integrity checks from one that could not be
    /// read, walking the inner exceptions as the loader wraps failures on the way up.
    /// </summary>
    private static bool IsKeystoreIntegrityFailure(Exception? ex)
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
}
