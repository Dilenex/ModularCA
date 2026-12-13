using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.X509;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// A signer for the command-line backup and restore paths, which run before the node's own
/// container exists. It holds no key and never unlocks: the two operations a backup and a
/// restore need, exporting and importing whole keystore files, are the ones a locked signer
/// performs, and every decision it takes is written to the signer audit in the database it is
/// pointed at, like the node's signer would.
/// </summary>
public static class MaintenanceSigner
{
    /// <summary>
    /// Creates a locked in-process signer over the keystore directory and configuration file,
    /// auditing to the application database <paramref name="appConnectionString"/> names.
    /// </summary>
    /// <param name="keystoresDirectory">The directory holding the keystore files.</param>
    /// <param name="yamlPath">The keystore configuration file the secondary passphrases are read from.</param>
    /// <param name="appConnectionString">The application database, for the pinned signer and the audit.</param>
    /// <param name="allowUnauthenticatedPinOnRestore">
    /// Whether a restored keystore file may be verified against a pin whose MAC cannot be checked
    /// because the secondary passphrase cannot be resolved; the restore's
    /// <c>--allow-unauthenticated-keystore-pin</c>. False refuses such a restore.
    /// </param>
    public static ISigningService Create(string keystoresDirectory, string yamlPath, string appConnectionString,
        bool allowUnauthenticatedPinOnRestore = false)
    {
        ArgumentNullException.ThrowIfNull(keystoresDirectory);
        ArgumentNullException.ThrowIfNull(yamlPath);
        ArgumentNullException.ThrowIfNull(appConnectionString);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(appConnectionString));
        var provider = services.BuildServiceProvider();
        var scopes = provider.GetRequiredService<IServiceScopeFactory>();
        var registry = new LockedRegistry();
        return new InProcessSigningService(
            registry,
            scopes,
            new DatabaseSignerAuditSink(scopes),
            new FileKeystorePersistence(keystoresDirectory, yamlPath, scopes, registry, allowUnauthenticatedPinOnRestore),
            provider.GetRequiredService<ILogger<InProcessSigningService>>(),
            unlocked: false);
    }

    /// <summary>
    /// Creates an unlocked in-process signer for the command-line backup, which has to wrap the
    /// configuration secrets it carries: the keystores are unlocked as the node unlocks them at
    /// startup, with the passphrases <paramref name="yamlPath"/> and the database supply. A
    /// designated system key move is not completed: this runs beside a signer that may be
    /// live, and only that signer's start rewrites the files. Throws what
    /// <see cref="SignerBootstrap.Unlock(string, string, string, bool)"/> throws when they cannot be.
    /// </summary>
    /// <param name="keystoresDirectory">The directory holding the keystore files.</param>
    /// <param name="yamlPath">The keystore configuration file the secondary passphrases are read from.</param>
    /// <param name="appConnectionString">The application database, for the pinned signer, the main passphrase and the audit.</param>
    public static ISigningService CreateUnlocked(string keystoresDirectory, string yamlPath, string appConnectionString)
    {
        ArgumentNullException.ThrowIfNull(keystoresDirectory);
        ArgumentNullException.ThrowIfNull(yamlPath);
        ArgumentNullException.ThrowIfNull(appConnectionString);

        return CreateOver(SignerBootstrap.Unlock(yamlPath, keystoresDirectory, appConnectionString, completeSystemKeyMove: false),
            keystoresDirectory, yamlPath, appConnectionString);
    }

    /// <summary>
    /// Creates an in-process signer over keystores that are unlocked already: the settings step of
    /// a start, which unwraps the secret settings before the web host exists, uses the unlock the
    /// node will run on instead of making one of its own. Unlocking derives a key from each
    /// keystore's passphrase, which is slow on purpose, so a second unlock doubles the time a start
    /// spends on it. The signer shares the registry of <paramref name="bootstrap"/> and does not
    /// own it: disposing the signer releases nothing the node's signer needs.
    /// </summary>
    /// <param name="bootstrap">The unlocked keystores.</param>
    /// <param name="keystoresDirectory">The directory holding the keystore files.</param>
    /// <param name="yamlPath">The keystore configuration file the secondary passphrases are read from.</param>
    /// <param name="appConnectionString">The application database, for the audit.</param>
    public static ISigningService CreateOver(SignerBootstrap bootstrap, string keystoresDirectory, string yamlPath, string appConnectionString)
    {
        ArgumentNullException.ThrowIfNull(bootstrap);
        ArgumentNullException.ThrowIfNull(keystoresDirectory);
        ArgumentNullException.ThrowIfNull(yamlPath);
        ArgumentNullException.ThrowIfNull(appConnectionString);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(appConnectionString));
        var provider = services.BuildServiceProvider();
        var scopes = provider.GetRequiredService<IServiceScopeFactory>();
        return bootstrap.CreateSigner(
            keystoresDirectory,
            yamlPath,
            scopes,
            new DatabaseSignerAuditSink(scopes),
            provider.GetRequiredService<ILogger<InProcessSigningService>>(),
            keyWrapping: null);
    }

    /// <summary>A registry that holds nothing: the maintenance signer has no keys and signs nothing.</summary>
    private sealed class LockedRegistry : ISignerKeyRegistry
    {
        public List<X509Certificate> GetTrustedAuthorities() => new();

        public List<CertificateAuthorityIdentity> GetSigners() => new();

        public IPrivateKeyHandle? GetPrivateKeyFor(X509Certificate cert) => null;

        public void RegisterSigner(X509Certificate certificate, IPrivateKeyHandle handle)
            => throw new InvalidOperationException("The maintenance signer holds no keys.");

        public void RegisterTrustedCert(X509Certificate cert)
            => throw new InvalidOperationException("The maintenance signer holds no certificates.");

        public SshKeyBinding? GetSshKey(Guid sshCaKeyId) => null;

        public IReadOnlyList<SshKeyBinding> GetSshKeys() => Array.Empty<SshKeyBinding>();

        public void RegisterSshKey(SshKeyBinding binding)
            => throw new InvalidOperationException("The maintenance signer holds no keys.");
    }
}
