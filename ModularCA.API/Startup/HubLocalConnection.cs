using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using ModularCA.Bootstrap;
using ModularCA.Core.Services.Hub;
using ModularCA.Core.Services.Settings;
using ModularCA.HubConnection.Contract;
using ModularCA.HubConnection.Server;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;
using Serilog;

namespace ModularCA.API.Startup;

/// <summary>
/// Opens the hub's local connection on a node whose control role is active, when
/// <c>MODULARCA__HUB__SOCKET</c> names a socket. With the variable unset nothing is opened: no
/// listener and no socket file. The listener is its own Kestrel host
/// (<see cref="HubLocalHost"/>), apart from the HTTPS, HTTP and health listeners.
/// </summary>
public static class HubLocalConnection
{
    /// <summary>
    /// Whether this process hosts the hub's local connection: a socket is named, the control
    /// role is active, and the instance is past its setup wizard.
    /// </summary>
    /// <param name="socketPath">The value of <c>MODULARCA__HUB__SOCKET</c>, or null when unset.</param>
    /// <param name="roles">The roles this process runs.</param>
    /// <param name="isSetupMode">Whether the setup wizard is running.</param>
    public static bool Hosts(string? socketPath, ActiveRoles roles, bool isSetupMode)
        => !string.IsNullOrWhiteSpace(socketPath) && !isSetupMode && roles.Has(ProcessRole.Control);

    /// <summary>
    /// Starts the listener and returns its host. It stops, and its socket file is removed, when
    /// <paramref name="node"/> stops. Throws when the socket cannot be bound or its mode cannot
    /// be read, which stops the start: a node told to listen for its hub that cannot is misconfigured.
    /// </summary>
    /// <param name="node">The node's host, built.</param>
    /// <param name="socketPath">The socket's path.</param>
    /// <param name="modes">The mode's state file.</param>
    /// <param name="config">The configuration in memory.</param>
    /// <param name="persistence">Saves the configuration in memory to the settings store.</param>
    /// <param name="restoreGate">
    /// The node's restore gate: while a restore started from the console runs, or after it changed
    /// the instance, every operation but <c>health.read</c> and <c>mode.read</c> is refused, and a
    /// restore that begins waits for the operations already running.
    /// </param>
    public static async Task<WebApplication> StartAsync(
        WebApplication node, string socketPath, InstanceModeStore modes, SystemConfig config, SettingsPersistence persistence,
        ModularCA.Core.Services.NodeRestoreGate restoreGate)
    {
        var options = new HubLocalHostOptions(
            Path.GetFullPath(socketPath.Trim()),
            HubLocalHostOptions.ParseSocketMode(Environment.GetEnvironmentVariable(HubLocalHostOptions.SocketModeVariable)),
            Path.Combine(Path.GetDirectoryName(Path.GetFullPath(socketPath.Trim())) ?? AppContext.BaseDirectory, HubRequestLedger.FileName));

        var nodeOperations = new NodeHubOperations(
            modes, config, node.Services.GetRequiredService<IServiceScopeFactory>(),
            cancellationToken => ReadHealthAsync(node.Services, restoreGate, cancellationToken),
            cancellationToken => CreateBackupAsync(node.Services, config),
            (store, actor, reason, cancellationToken) => persistence.SaveAsync(store, actor, reason, cancellationToken),
            InstanceVersion())
        {
            HoldSettings = cancellationToken => persistence.HoldAsync(SettingsPersistence.HoldWait, cancellationToken),
            Inventory = cancellationToken => ReadInventoryAsync(node.Services, config, cancellationToken),
            // The identifier the start stored, read where a backup's manifest reads it.
            InstanceId = cancellationToken => InstanceIdentity.ReadAsync(ModularCA.Shared.Utils.PostgresConnection.Build(config.DB.App), cancellationToken),
            // The system key's hash, as the keystore pin holds it: the anchor of the signer's journal.
            SystemKey = cancellationToken => ReadSystemKeyAsync(node.Services, cancellationToken),
        };
        var operations = new RestoreGatedOperations(nodeOperations, restoreGate);

        var host = HubLocalHost.Build(options, operations, builder => builder.Host.UseSerilog());
        await HubLocalHost.StartAsync(host, options);

        Log.Information("[HUB] Listening for the hub on the Unix socket {Socket} (mode {Mode}); health, mode, inventory, backup, pruning of backups and token replacement only",
            options.SocketPath, Convert.ToString((int)options.SocketMode, 8).PadLeft(4, '0'));
        if (operations.AffiliationTokenHash == null)
            Log.Warning("[HUB] This instance holds no affiliation token hash: the token check on the hub's local connection is OFF, "
                + "and reaching the socket {Socket} is the only proof a request comes from the hub. "
                + "Give it one with Hub.AffiliationTokenSha256 in bootstrap.yaml, --set-hub-token-hash, or over the connection",
                options.SocketPath);

        node.Lifetime.ApplicationStopping.Register(() =>
        {
            try
            {
                host.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
                if (File.Exists(options.SocketPath))
                    File.Delete(options.SocketPath);
            }
            catch (Exception ex)
            {
                Log.Warning(ex, "[HUB] The hub's local connection did not stop cleanly");
            }
        });
        return host;
    }

    /// <summary>
    /// The node's readiness as <c>/health/ready</c> reports it: the status and every check's data,
    /// the restore lock's alone while a restore started here runs or has changed the instance.
    /// </summary>
    private static async Task<HubHealthReport> ReadHealthAsync(IServiceProvider services, ModularCA.Core.Services.NodeRestoreGate restoreGate, CancellationToken cancellationToken)
    {
        var report = await services.GetRequiredService<HealthCheckService>().CheckHealthAsync(
            ModularCA.API.HealthChecks.RestoreLockHealthCheck.ChecksToRun(restoreGate), cancellationToken);
        var checks = new Dictionary<string, object>(StringComparer.Ordinal);
        foreach (var entry in report.Entries)
            foreach (var (key, value) in entry.Value.Data)
                checks[key] = value;
        var status = report.Status switch
        {
            HealthStatus.Healthy => "healthy",
            HealthStatus.Degraded => "degraded",
            _ => "unhealthy",
        };
        return new HubHealthReport(status, JsonSerializer.SerializeToElement(checks, HubLocalContract.Json));
    }

    /// <summary>
    /// The pin of the keystore the CA keys are in: SHA-256 of the system signing CA's public key,
    /// hex, as the signer reads it to choose the key that signs its journal's checkpoint key.
    /// </summary>
    private static async Task<string?> ReadSystemKeyAsync(IServiceProvider services, CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCA.Database.ModularCADbContext>();
        return await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstOrDefaultAsync(
            db.Keystores.Where(k => k.Name == ModularCA.Shared.Signing.KeyRef.DefaultKeystore).Select(k => k.SigningCaSpkiSha256), cancellationToken);
    }

    /// <summary>
    /// Reads the inventory in a scope of its own: rows, the state other checks keep in memory,
    /// and the backup directory's listing. Nothing is started for it. See <see cref="NodeInventoryReader"/>.
    /// </summary>
    private static async Task<HubInventory> ReadInventoryAsync(IServiceProvider services, SystemConfig config, CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();
        var reader = new NodeInventoryReader(
            scope.ServiceProvider.GetRequiredService<ModularCA.Database.ModularCADbContext>(),
            scope.ServiceProvider.GetService<ModularCA.Database.AuditDbContext>(),
            scope.ServiceProvider.GetRequiredService<ModularCA.Core.Services.SignerContactState>(),
            scope.ServiceProvider.GetRequiredService<ModularCA.Core.Services.ApiCertificateProvider>(),
            BackupRestore.ResolveBackupDirectory(AppContext.BaseDirectory, config.Backup?.OutputPath),
            InstanceVersion(),
            scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("ModularCA.HubConnection.Inventory"),
            journal: scope.ServiceProvider.GetService<ModularCA.Core.Services.Journal.SignerJournalState>());
        return await reader.ReadAsync(cancellationToken);
    }

    /// <summary>
    /// Writes a backup archive the way the console's "Create backup" does, into the configured
    /// backup directory. Older archives are pruned by the next scheduled or console backup, or by
    /// the hub's <c>backup.prune</c>, not here.
    /// </summary>
    private static async Task<HubBackupResult> CreateBackupAsync(IServiceProvider services, SystemConfig config)
    {
        var directory = BackupRestore.ResolveBackupDirectory(AppContext.BaseDirectory, config.Backup?.OutputPath);
        Directory.CreateDirectory(directory);
        var name = $"modularca-backup-{DateTime.UtcNow:yyyyMMdd-HHmmss}-{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}";
        var path = Path.Combine(directory, name + ".zip");

        var signer = services.GetRequiredService<ISigningService>();
        var exitCode = await BackupRestore.Backup(path, _ => signer);
        if (exitCode != 0)
            throw new InvalidOperationException($"The backup failed with exit code {exitCode}.");

        // An encrypted archive is written under the same name with another extension.
        var written = new FileInfo(path);
        if (!written.Exists)
            written = new DirectoryInfo(directory).GetFiles(name + ".*").OrderByDescending(f => f.Length).FirstOrDefault()
                ?? throw new InvalidOperationException("The backup reported success and left no archive.");
        return new HubBackupResult(written.Name, written.Length, DateTime.UtcNow);
    }

    /// <summary>The product version, without the commit the build stamps after a plus sign.</summary>
    private static string InstanceVersion()
    {
        var informational = typeof(HubLocalConnection).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
        var plus = informational.IndexOf('+');
        return plus < 0 ? informational : informational[..plus];
    }

    /// <summary>
    /// The node's operations for the hub behind its restore gate. <c>health.read</c> and
    /// <c>mode.read</c> pass; every other operation, and the audit record of each request, holds a
    /// ticket of the gate while it runs, so a restore that begins waits for it, and is refused
    /// with an error while a restore started from the console runs or has changed the instance.
    /// The hub sees the refusal as the operation's failure (500) and reads why in
    /// <c>health.read</c>: <c>checks.restoreLock.status</c> is <c>restoring</c> or <c>restart_needed</c>.
    /// </summary>
    private sealed class RestoreGatedOperations(IHubLocalOperations inner, ModularCA.Core.Services.NodeRestoreGate gate) : IHubLocalOperations
    {
        /// <inheritdoc />
        public byte[]? AffiliationTokenHash => inner.AffiliationTokenHash;

        /// <inheritdoc />
        public string InstanceVersion => inner.InstanceVersion;

        /// <inheritdoc />
        public Task<string?> ReadInstanceIdAsync(CancellationToken cancellationToken) => GatedAsync(() => inner.ReadInstanceIdAsync(cancellationToken));

        /// <inheritdoc />
        public Task<string?> ReadSystemKeyAsync(CancellationToken cancellationToken) => GatedAsync(() => inner.ReadSystemKeyAsync(cancellationToken));

        /// <inheritdoc />
        public Task<HubHealthReport> ReadHealthAsync(CancellationToken cancellationToken) => inner.ReadHealthAsync(cancellationToken);

        /// <inheritdoc />
        public Task<HubMode> ReadModeAsync(CancellationToken cancellationToken) => inner.ReadModeAsync(cancellationToken);

        /// <inheritdoc />
        public Task<HubMode> SetModeAsync(string mode, string? reason, string? operatorName, CancellationToken cancellationToken)
            => GatedAsync(() => inner.SetModeAsync(mode, reason, operatorName, cancellationToken));

        /// <inheritdoc />
        public Task<HubBackupResult> CreateBackupAsync(string? operatorName, CancellationToken cancellationToken)
            => GatedAsync(() => inner.CreateBackupAsync(operatorName, cancellationToken));

        /// <inheritdoc />
        public Task ReplaceAffiliationTokenAsync(byte[] newTokenSha256, string? operatorName, CancellationToken cancellationToken)
            => GatedAsync(async () => { await inner.ReplaceAffiliationTokenAsync(newTokenSha256, operatorName, cancellationToken); return true; });

        /// <inheritdoc />
        public Task<HubInventory> ReadInventoryAsync(CancellationToken cancellationToken) => GatedAsync(() => inner.ReadInventoryAsync(cancellationToken));

        /// <inheritdoc />
        public Task<HubPruneBackupsResult> PruneBackupsAsync(int? keep, int? maxAgeDays, string? operatorName, CancellationToken cancellationToken)
            => GatedAsync(() => inner.PruneBackupsAsync(keep, maxAgeDays, operatorName, cancellationToken));

        /// <inheritdoc />
        /// <remarks>
        /// Not written while the gate is closed: the record goes to a database the restore holds,
        /// and the answer would wait for the restore. The host logs the record it could not write.
        /// </remarks>
        public Task AuditAsync(HubRequestRecord record, CancellationToken cancellationToken)
            => GatedAsync(async () => { await inner.AuditAsync(record, cancellationToken); return true; });

        /// <summary>Runs <paramref name="operation"/> holding a ticket of the gate; throws when the gate is closed.</summary>
        private async Task<T> GatedAsync<T>(Func<Task<T>> operation)
        {
            using var ticket = gate.TryEnterWork() ?? throw new InvalidOperationException(
                "A restore started from this node's console is running, or has changed this instance and the node is restarting. Try again once the node answers.");
            return await operation();
        }
    }
}
