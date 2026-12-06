using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Database;
using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.KeystoreFormat;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// Appends committed keys to the keystore files the node loads at startup: the private key to
/// <c>ca-certs.keystore</c>, the certificate to <c>ca-trust.keystore</c>, through
/// <see cref="KeystoreService.AppendEntries"/>, which decrypts the file with the main and
/// secondary passphrases the keystore configuration already holds, re-encrypts it with the new
/// entry, and re-signs it with the system signer whose SPKI is pinned for the file. The system
/// signer is resolved from the registry here, inside the keystore project, so no caller of the
/// signer has to hold it. An SSH CA key goes to <c>ssh-ca.keystore</c> alone, which the first
/// such key creates.
/// </summary>
public sealed class FileKeystorePersistence : ISignerKeyPersistence
{
    private const string CertsKeystore = "ca-certs.keystore";
    private const string TrustKeystore = "ca-trust.keystore";
    private const string SshKeystore = ModularCA.Shared.Signing.KeyRef.SshKeystore;

    private readonly string _keystoresDirectory;
    private readonly string _yamlPath;
    private readonly IServiceScopeFactory _scopes;
    private readonly ISignerKeyRegistry _registry;
    private readonly bool _allowUnauthenticatedPinOnRestore;

    /// <summary>
    /// Creates the persistence over the keystore directory and configuration file.
    /// </summary>
    /// <param name="keystoresDirectory">The directory holding <c>ca-certs.keystore</c> and <c>ca-trust.keystore</c>.</param>
    /// <param name="yamlPath">The keystore configuration file the secondary passphrases fall back to.</param>
    /// <param name="scopes">Opens a database scope of its own for the pinned signer and the pin MAC refresh.</param>
    /// <param name="registry">The runtime registry the system signer is resolved from.</param>
    /// <param name="allowUnauthenticatedPinOnRestore">
    /// Whether a restored keystore file may be verified against a pin whose MAC cannot be
    /// checked, because the secondary passphrase cannot be resolved. False unless the operator
    /// passed <c>--allow-unauthenticated-keystore-pin</c> to the restore.
    /// </param>
    public FileKeystorePersistence(string keystoresDirectory, string yamlPath, IServiceScopeFactory scopes, ISignerKeyRegistry registry,
        bool allowUnauthenticatedPinOnRestore = false)
    {
        _keystoresDirectory = keystoresDirectory ?? throw new ArgumentNullException(nameof(keystoresDirectory));
        _yamlPath = yamlPath ?? throw new ArgumentNullException(nameof(yamlPath));
        _scopes = scopes ?? throw new ArgumentNullException(nameof(scopes));
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _allowUnauthenticatedPinOnRestore = allowUnauthenticatedPinOnRestore;
    }

    /// <inheritdoc />
    public void Append(byte[] privateKeyPkcs8Der, byte[] certificateDer)
    {
        ArgumentNullException.ThrowIfNull(privateKeyPkcs8Der);
        ArgumentNullException.ThrowIfNull(certificateDer);

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var (systemSigner, systemSignerDer) = ResolveSystemSigner(db);
        try
        {
            KeystoreService.AppendEntries(
                Path.Combine(_keystoresDirectory, CertsKeystore), _yamlPath, CertsKeystore,
                new[] { privateKeyPkcs8Der }, systemSigner, db);
            KeystoreService.AppendEntries(
                Path.Combine(_keystoresDirectory, TrustKeystore), _yamlPath, TrustKeystore,
                new[] { certificateDer }, systemSigner, db);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(systemSignerDer);
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// The key goes to <c>ssh-ca.keystore</c> through <see cref="KeystoreService.AppendOrCreateEntries"/>:
    /// the same format, the same secondary passphrase as <c>ca-certs.keystore</c>, and a
    /// <c>Keystores</c> row of its own. An existing file is re-signed by the signer its own row
    /// pins. A file that does not exist yet is created, signed by and pinned to the system
    /// signer pinned for <c>ca-certs.keystore</c>, whose pin is authenticated first; without
    /// that pin, or without its key, no SSH keystore is started.
    /// </remarks>
    public void AppendSshKey(byte[] privateKeyPkcs8Der)
    {
        ArgumentNullException.ThrowIfNull(privateKeyPkcs8Der);

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var pinned = KeystoreService.GetPinnedSignerSpki(db, SshKeystore);
        if (string.IsNullOrEmpty(pinned))
        {
            // Refuses a ca-certs row without an authenticated pin, naming the backfill.
            var secondary = Config.KeystoreYamlLoader.LoadSecondaryPassphrase(_yamlPath, CertsKeystore);
            pinned = KeystoreService.LoadVerifiedPinnedSpki(db, CertsKeystore, secondary);
        }

        var (systemSigner, systemSignerDer, signerSpki) = ResolveSigner(pinned);
        try
        {
            KeystoreService.AppendOrCreateEntries(
                Path.Combine(_keystoresDirectory, SshKeystore), _yamlPath, SshKeystore,
                new[] { privateKeyPkcs8Der }, systemSigner, signerSpki, db);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(systemSignerDer);
        }
    }

    /// <inheritdoc />
    public NextSignerDesignation DesignateNextSystemKey(string currentSpkiSha256Hex, string nextSpkiSha256Hex)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        return KeystoreService.DesignateNextSigner(db, _yamlPath, _keystoresDirectory, currentSpkiSha256Hex, nextSpkiSha256Hex);
    }

    /// <inheritdoc />
    public IReadOnlyList<string> ListKeystoreFiles()
    {
        if (!Directory.Exists(_keystoresDirectory))
            return Array.Empty<string>();
        return Directory.GetFiles(_keystoresDirectory, "*.keystore", SearchOption.TopDirectoryOnly)
            .Select(Path.GetFileName)
            .Where(n => n != null)
            .Select(n => n!)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToList();
    }

    /// <inheritdoc />
    public byte[] ReadKeystoreFile(string name)
    {
        return File.ReadAllBytes(PathFor(name));
    }

    /// <inheritdoc />
    /// <remarks>
    /// The whole restore runs under the file's lock (<see cref="KeystoreService.GetFileLock"/>),
    /// the one every keystore append takes, so it waits for a write in progress and no write
    /// starts until it is done. The bytes are written beside the live file first, as
    /// <c>name.restoring</c>, flushed to disk, and verified there: the pin for
    /// <paramref name="name"/> is authenticated with the secondary passphrase, the file must hold
    /// at least the entries the row records, and its signature is checked against the pin
    /// (<see cref="VerifyStaged"/>). Only then does the verified file
    /// take the live file's name, in one step (<see cref="File.Replace(string, string, string?, bool)"/>),
    /// with the previous file kept beside it as <c>name.bak.&lt;timestamp&gt;</c>; there is no
    /// moment without a file under the name. A verification failure deletes the staged file and
    /// leaves the live one untouched. A database with no pinned signer for the keystore, or no
    /// pin MAC, is refused with a <see cref="System.Security.SecurityException"/> and nothing is
    /// replaced. So is a secondary passphrase that cannot be resolved, unless the persistence was
    /// made with <c>allowUnauthenticatedPinOnRestore</c>: then the pin is used without its MAC
    /// and the gap is said aloud (<see cref="VerifyStaged"/>).
    /// </remarks>
    public void ImportKeystoreFile(string name, byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        var livePath = PathFor(name);
        Directory.CreateDirectory(_keystoresDirectory);
        var stagedPath = livePath + ".restoring";
        var fileLock = KeystoreService.GetFileLock(livePath);
        fileLock.Wait();
        try
        {
            WriteDurably(stagedPath, bytes);

            using (var scope = _scopes.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
                VerifyStaged(db, name, KeystoreFileParser.Parse(stagedPath));
            }

            if (File.Exists(livePath))
                File.Replace(stagedPath, livePath, BackupPathFor(livePath), ignoreMetadataErrors: true);
            else
                File.Move(stagedPath, livePath);
            ModularCA.Shared.Utils.FileSecurityUtil.SetOwnerOnly(livePath);
        }
        finally
        {
            try { if (File.Exists(stagedPath)) File.Delete(stagedPath); } catch { /* the staged file is not the live one */ }
            fileLock.Release();
        }
    }

    /// <summary>
    /// Writes <paramref name="bytes"/> to a new file at <paramref name="path"/> that only its
    /// owner can read from the moment it is created, deleting any file there first, and flushes
    /// them to disk before returning, so a file that takes a keystore's name afterwards is whole
    /// even if the host stops right after, and carries an owner-only mode with it.
    /// </summary>
    private static void WriteDurably(string path, byte[] bytes)
        => ModularCA.Shared.Utils.FileSecurityUtil.CreateOwnerOnly(path, stream =>
        {
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }, replaceExisting: true);

    /// <inheritdoc />
    /// <remarks>
    /// Runs under the file's lock (<see cref="KeystoreService.GetFileLock"/>), so a keystore
    /// append in progress finishes first and cannot write the file back after it has been moved.
    /// </remarks>
    public string? MoveKeystoreFileAside(string name)
    {
        var livePath = PathFor(name);
        var fileLock = KeystoreService.GetFileLock(livePath);
        fileLock.Wait();
        try
        {
            if (!File.Exists(livePath))
                return null;
            var aside = BackupPathFor(livePath);
            File.Move(livePath, aside);
            return Path.GetFileName(aside);
        }
        finally
        {
            fileLock.Release();
        }
    }

    /// <summary>The name a keystore file is kept under once another has taken its place, or none has.</summary>
    private static string BackupPathFor(string livePath) => $"{livePath}.bak.{DateTime.UtcNow:yyyyMMdd-HHmmss-fff}";

    /// <summary>
    /// Verifies a staged restore file against the restored database: the pin MAC, authenticated
    /// with the secondary passphrase for the keystore, which is the normal case on the host the
    /// keystore belongs to, then the entry count and the file signature
    /// (<see cref="KeystoreService.VerifyKeystoreRowAndFile"/>). The database and files of one
    /// archive agree, so a restore of one archive passes; a file older than its row is refused.
    /// A row with no pin or no MAC is refused. When the secondary passphrase cannot be resolved
    /// the restore is refused with a <see cref="System.Security.SecurityException"/>, unless the
    /// operator allowed an unauthenticated pin: then only the file signature is checked, against
    /// the pin read without its MAC, with a warning, and the pin must still exist.
    /// </summary>
    private void VerifyStaged(ModularCADbContext db, string name, KeystoreFile staged)
    {
        string? secondary = null;
        string? whyNot = null;
        try
        {
            secondary = Config.KeystoreYamlLoader.LoadSecondaryPassphrase(_yamlPath, name);
        }
        catch (Exception ex)
        {
            whyNot = ex.Message;
        }

        if (secondary != null)
        {
            KeystoreService.VerifyKeystoreRowAndFile(db, name, secondary, staged);
            return;
        }

        if (!_allowUnauthenticatedPinOnRestore)
            throw new System.Security.SecurityException(
                $"The secondary passphrase for '{name}' could not be resolved ({whyNot}), so the restored database's SPKI pin MAC cannot be checked. "
                + "Put keystore.yaml in place on the signer, or set MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE, and restore again; "
                + "--allow-unauthenticated-keystore-pin accepts the pin as it is. Nothing was replaced.");

        var pinned = KeystoreService.GetPinnedSignerSpki(db, name);
        if (string.IsNullOrEmpty(pinned))
            throw new System.Security.SecurityException(
                $"The database has no Keystores row with a pinned signer for '{name}'. Restore the application database the file belongs to first. Nothing was replaced.");
        Console.WriteLine(
            $"  [WARNING] Could not resolve the secondary passphrase for '{name}' ({whyNot}), " +
            "so its SPKI pin could not be authenticated. --allow-unauthenticated-keystore-pin was given: signature " +
            "verification proceeds against an UNVERIFIED pin. The keystore cannot be unlocked until " +
            "keystore.yaml or MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE is in place.");
        KeystoreService.VerifyKeystoreFileSignature(staged, db, pinned);
    }

    /// <summary>
    /// The path of a keystore file by name. The name is a file name and nothing else: a
    /// separator or a parent reference in it is refused, so a name from an archive cannot
    /// reach outside the keystore directory.
    /// </summary>
    private string PathFor(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name != Path.GetFileName(name) || name.Contains("..", StringComparison.Ordinal))
            throw new ArgumentException($"'{name}' is not a keystore file name.", nameof(name));
        return Path.Combine(_keystoresDirectory, name);
    }

    /// <summary>
    /// Resolves the exportable system signer that re-signs the keystore files after a write,
    /// matching the SPKI pinned for <c>ca-certs.keystore</c>. The pinned signer is not
    /// necessarily the first registered one, which is whatever came first out of the keystore
    /// file, usually the Root CA, and signing with the wrong one produces a keystore whose
    /// signature no longer matches the pin. A missing pin, or one no registered signer matches,
    /// is an <see cref="InvalidOperationException"/> before anything is written; the append
    /// authenticates the pin itself.
    /// </summary>
    private (AsymmetricKeyParameter Signer, byte[] Der) ResolveSystemSigner(ModularCADbContext db)
    {
        var (signer, der, _) = ResolveSigner(KeystoreService.GetPinnedSignerSpki(db, CertsKeystore));
        return (signer, der);
    }

    /// <summary>
    /// The registered signer whose SPKI is <paramref name="pinnedSpki"/>, with its exported key
    /// and the SPKI SHA-256 of its certificate. A pin that is missing or matches no registered
    /// signer is an <see cref="InvalidOperationException"/>: it no longer falls back to the first
    /// registered signer, which only an older keystore with no pin needed and which re-signed a
    /// file that then no longer verified.
    /// </summary>
    private (AsymmetricKeyParameter Signer, byte[] Der, string SpkiSha256Hex) ResolveSigner(string? pinnedSpki)
    {
        var signers = _registry.GetSigners();
        if (signers.Count < 1)
            throw new InvalidOperationException("Need at least 1 signer in registry for keystore operations");

        CertificateAuthorityIdentity? matched = null;
        if (pinnedSpki != null)
        {
            foreach (var s in signers)
            {
                if (string.Equals(KeystoreService.ComputeSpkiSha256Hex(s.PublicCertificate), pinnedSpki, StringComparison.OrdinalIgnoreCase))
                {
                    matched = s;
                    break;
                }
            }
        }
        if (matched == null)
            throw new InvalidOperationException(pinnedSpki == null
                ? "The keystore has no pinned signer, so there is no system signer to re-sign it with. Nothing was written."
                : "The signer pinned for the keystore is not among the keys the signer holds.");

        var handle = _registry.GetPrivateKeyFor(matched.PublicCertificate)
            ?? throw new InvalidOperationException("System signer private key handle is null");
        if (!handle.CanExport)
            throw new NotSupportedException(
                "The system CA signer is backed by a non-exportable key handle (e.g. HSM). " +
                "Runtime keystore writes currently require an exportable signer.");

        var der = handle.ExportPrivateKeyDer()
            ?? throw new InvalidOperationException("System signer private key DER export returned null");
        try
        {
            return (KeyCodec.PrivateKey(der), der, KeystoreService.ComputeSpkiSha256Hex(matched.PublicCertificate));
        }
        catch
        {
            CryptographicOperations.ZeroMemory(der);
            throw;
        }
    }
}
