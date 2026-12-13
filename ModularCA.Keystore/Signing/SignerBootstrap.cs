using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Keystore.Adapters;
using ModularCA.Keystore.Hsm;
using ModularCA.Keystore.Utils;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.X509;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The startup unlock, behind the signer. <see cref="Unlock"/> decrypts the keystore files
/// with the main and secondary passphrases the keystore configuration holds, pairs the keys
/// with their certificates, binds the SSH CA keys to their rows and keeps the handles in a registry that only this object and the
/// signer it creates can reach; <see cref="Locked"/> is the state of setup mode and of a load
/// that failed. The node holds the bootstrap, registers <see cref="Certificates"/> for the
/// services that need CA certificates, and asks <see cref="CreateSigner"/> for the one door to
/// the keys. It never receives a key, a handle or the registry.
/// </summary>
public sealed class SignerBootstrap
{
    private readonly MultiCARegistry _registry;
    private readonly List<HsmKeyRefusal> _hsmRefusals = new();
    private string _backend = SignerHealth.SoftwareBackend;

    private SignerBootstrap(MultiCARegistry registry, bool unlocked)
    {
        _registry = registry;
        Unlocked = unlocked;
    }

    /// <summary>Whether the keystores were decrypted; the signer reports this as its health.</summary>
    public bool Unlocked { get; }

    /// <summary>The certificates the node loaded, with no key on them, for the services that need them.</summary>
    public IKeystoreCertificates Certificates => _registry;

    /// <summary>
    /// Unlocks the keystores under <paramref name="keystorePath"/>. Throws what the keystore
    /// loader throws: a <see cref="System.Security.SecurityException"/>,
    /// <see cref="System.Security.Cryptography.CryptographicException"/> or
    /// <see cref="InvalidDataException"/> for a file that does not verify, which the node treats
    /// as fatal; anything else for a file or database that could not be read.
    /// </summary>
    /// <param name="yamlPath">The keystore configuration file.</param>
    /// <param name="keystorePath">The directory holding <c>ca-certs.keystore</c> and <c>ca-trust.keystore</c>, and <c>ssh-ca.keystore</c> once an SSH CA key exists.</param>
    /// <param name="dbConnectionString">The application database, for the pinned signer.</param>
    /// <param name="completeSystemKeyMove">
    /// True only for the start of the process that will be the signer over these files: a
    /// designated system key move is then completed (<see cref="SystemKeyMoveAtStart"/>). Any
    /// other unlock (a backup, the settings step over a signer's files) passes false and leaves
    /// the move for that start, so that it never rewrites keystore files under a live signer.
    /// </param>
    public static SignerBootstrap Unlock(string yamlPath, string keystorePath, string dbConnectionString, bool completeSystemKeyMove)
        => Unlock(yamlPath, keystorePath, new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(dbConnectionString).Options, completeSystemKeyMove);

    /// <summary>
    /// Unlocks the keystores under <paramref name="keystorePath"/> against the application
    /// database <paramref name="database"/> describes. The three files unlock together or not
    /// at all: <c>ssh-ca.keystore</c>, when the install has one, is verified and decrypted
    /// beside the other two, and a failure in it fails the unlock as theirs would. Each SSH CA
    /// key is bound to the <c>SshCaKeys</c> row that carries its public key; a key no row
    /// carries is left out. When a system key move is designated and
    /// <paramref name="completeSystemKeyMove"/> is true, the files are then signed by the new key
    /// and the pin promoted before anything is returned (<see cref="SystemKeyMoveAtStart"/>).
    /// Otherwise the move is left as it is: the files load while it is pending, each verified
    /// under the current pin or the authenticated next one, whichever signed it.
    /// </summary>
    /// <param name="yamlPath">The keystore configuration file.</param>
    /// <param name="keystorePath">The directory holding the keystore files.</param>
    /// <param name="database">The application database, for the pinned signers, the main passphrases and the SSH CA key rows.</param>
    /// <param name="completeSystemKeyMove">True only for the start of the process that will be the signer over these files.</param>
    public static SignerBootstrap Unlock(string yamlPath, string keystorePath, DbContextOptions<ModularCADbContext> database, bool completeSystemKeyMove)
    {
        ArgumentNullException.ThrowIfNull(database);
        using var db = new ModularCADbContext(database);
        var loaded = StartupKeystoreLoader.LoadAll(keystorePath, yamlPath, db);
        var sshKeys = StartupKeystoreLoader.LoadSshKeys(keystorePath, yamlPath, db);
        if (completeSystemKeyMove)
            SystemKeyMoveAtStart.Complete(yamlPath, keystorePath, db, loaded.FullCAs, Console.WriteLine);
        else if (SystemKeyMoveAtStart.IsPending(yamlPath, db))
            Console.WriteLine("  (i) A system key move is pending; this unlock leaves it for the signer's next start.");
        var signers = loaded.FullCAs
            .Select(x => (x.Cert, (IPrivateKeyHandle)new SoftwarePrivateKeyHandle(x.PrivateKey)))
            .ToList();
        return new SignerBootstrap(new MultiCARegistry(signers, loaded.TrustedCAs, sshKeys), unlocked: true);
    }

    /// <summary>A bootstrap that holds nothing and reports locked: setup mode, or a keystore that could not be read.</summary>
    public static SignerBootstrap Locked() => new(MultiCARegistry.Empty(), unlocked: false);

    /// <summary>
    /// Adds the PKCS#11-backed CAs to the registry: every enabled CA whose key storage is
    /// <c>Pkcs11</c> and whose key is found on the token under its label and bound to the CA
    /// certificate by public key (<see cref="Pkcs11KeyBinder"/>). A CA whose key was found but
    /// refused is not registered; the refusal is kept and handed to the signer
    /// <see cref="CreateSigner"/> makes, which refuses and audits every request for that CA with
    /// the reason. The signer then reports the PKCS#11 backend. Returns the certificates that
    /// were added, for the node to report.
    /// </summary>
    public IReadOnlyList<X509Certificate> AddHsmSigners(Pkcs11SessionManager hsm, string dbConnectionString)
    {
        var added = new List<X509Certificate>();
        var (signers, refused) = StartupKeystoreLoader.LoadHsmSigners(hsm, dbConnectionString);
        foreach (var (cert, handle) in signers)
        {
            _registry.RegisterSigner(cert, handle);
            added.Add(cert);
        }
        _hsmRefusals.AddRange(refused);
        _backend = SignerHealth.Pkcs11Backend;
        return added;
    }

    /// <summary>
    /// Creates the in-process signer over the registry: the one door to the keys, judging every
    /// request against its policy and writing its own audit row. A key it commits is appended
    /// to the keystore files through <see cref="FileKeystorePersistence"/>, under the passphrases
    /// the keystore configuration holds and re-signed by the pinned system signer. The PKCS#11
    /// keys <see cref="AddHsmSigners"/> refused go with it, so a request for one of those CAs is
    /// refused with the reason rather than as an unknown key.
    /// </summary>
    /// <param name="keystoresDirectory">The directory holding the keystore files.</param>
    /// <param name="yamlPath">The keystore configuration file.</param>
    /// <param name="scopes">Opens database scopes of the signer's own.</param>
    /// <param name="audit">Where the signer records its decisions.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="keyWrapping">
    /// The keystore's secondary passphrase, from which the wrap of a stored end-entity key and,
    /// with the keystore key, the key of a sealed secret are derived. Null takes it from where
    /// the unlock took it, <paramref name="yamlPath"/> and the environment variable, when the
    /// keystores are unlocked: a signer that unlocked a keystore has its passphrase.
    /// </param>
    /// <param name="failClosedOnAuditFailure">Whether a decision the audit cannot record is refused; the signer role's setting, false in process.</param>
    /// <param name="journal">
    /// Where the signer's issuance journal is and how its checks behave, or null for a signer
    /// that keeps none. A signer that is not unlocked keeps none either way: it has no system
    /// key to sign a checkpoint key with, and it signs nothing to record. The journal is opened
    /// here: a directory with no journal gets one, and one that holds a journal is read and
    /// left as it is until the first record begins this start's segment.
    /// </param>
    public ISigningService CreateSigner(
        string keystoresDirectory,
        string yamlPath,
        IServiceScopeFactory scopes,
        ISignerAuditSink audit,
        ILogger<InProcessSigningService> logger,
        IKeyWrappingPassphraseProvider? keyWrapping,
        bool failClosedOnAuditFailure = false,
        SignerJournalSettings? journal = null)
    {
        SignerJournal? signerJournal = null;
        if (journal != null && Unlocked)
        {
            signerJournal = new SignerJournal(() =>
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
                return SignerJournalKeys.Options(journal, _registry, keystoresDirectory, yamlPath, db,
                    message => logger.LogWarning("Signer journal: {Message}", message));
            }, journal, logger);
        }
        return new InProcessSigningService(
            _registry,
            scopes,
            audit,
            new FileKeystorePersistence(keystoresDirectory, yamlPath, scopes, _registry),
            logger,
            unlocked: Unlocked,
            backend: _backend,
            keyWrapping: keyWrapping ?? (Unlocked ? Config.KeystoreKeyWrappingPassphraseProvider.TryCreate(yamlPath) : null),
            failClosedOnAuditFailure: failClosedOnAuditFailure,
            hsmKeyRefusals: _hsmRefusals,
            journal: signerJournal);
    }
}
