using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Keystore.Config;
using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.KeystoreFormat;
using ModularCA.Keystore.Utils;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using System.Collections.Concurrent;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace ModularCA.Keystore.Services;

/// <summary>
/// Manages encrypted keystore files including creation, saving, re-encryption, loading, and signature verification.
/// Uses a single system CA signer for all keystore signatures, and while the system key moves to
/// a new key, the move itself (<c>KeystoreService.SystemKeyMove.cs</c>).
/// </summary>
public partial class KeystoreService : IDisposable
{
    private readonly List<AddKeystoreEntry> _entries = new();
    private readonly string _keystorePath;
    // Main passphrase is held as raw UTF-8 bytes so it can be zeroed
    // deterministically on Dispose. The secondary remains a string (it comes from
    // yaml / env var as a managed string at the source).
    private readonly byte[] _mainPasswordBytes;
    private readonly string _secondaryPassword;
    private readonly AsymmetricKeyParameter _signer; // system CA
    private bool _disposed;

    /// <summary>
    /// Byte-array main passphrase constructor — preferred entry point. Callers
    /// responsible for providing a fresh copy of the main passphrase bytes; the
    /// service takes ownership and zeros them on <see cref="Dispose"/>.
    /// </summary>
    public KeystoreService(string keystorePath, byte[] mainPasswordBytes, string secondaryPassword, AsymmetricKeyParameter signer)
    {
        _keystorePath = keystorePath;
        _mainPasswordBytes = mainPasswordBytes ?? throw new ArgumentNullException(nameof(mainPasswordBytes));
        _secondaryPassword = secondaryPassword;
        _signer = signer;
    }

    /// <summary>
    /// Legacy string-based constructor. Converts the passphrase to a fresh
    /// <c>byte[]</c> on entry; the caller's original string is unchanged and still
    /// subject to managed-heap pinning. Prefer the <c>byte[]</c> overload.
    /// </summary>
    public KeystoreService(string keystorePath, string mainPassword, string secondaryPassword, AsymmetricKeyParameter signer)
        : this(keystorePath, System.Text.Encoding.UTF8.GetBytes(mainPassword ?? string.Empty), secondaryPassword, signer)
    {
    }

    /// <summary>
    /// Zeros the in-memory main passphrase. Idempotent.
    /// </summary>
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_mainPasswordBytes);
        GC.SuppressFinalize(this);
    }

    // Process-wide keystore-path locks so two concurrent AppendEntry calls
    // can't race on the same file. The lock map is keyed by the absolute, case-insensitive
    // path (Windows filesystems are case-insensitive; Linux treats the distinction as the
    // operator's problem to avoid). This is PROCESS-LOCAL: multi-instance HA deployments
    // must coordinate keystore writes out-of-band. Each path gets its own SemaphoreSlim with a capacity of 1.
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> _keystoreFileLocks =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The process-wide lock for one keystore file, keyed by its absolute path, case-insensitively.
    /// Every write to the file takes it: <see cref="AppendEntries"/>,
    /// <see cref="AppendOrCreateEntries"/>, and a restore or move-aside through
    /// <see cref="ModularCA.Keystore.Signing.FileKeystorePersistence"/>.
    /// </summary>
    internal static SemaphoreSlim GetFileLock(string keystorePath)
    {
        var absolute = Path.GetFullPath(keystorePath);
        return _keystoreFileLocks.GetOrAdd(absolute, _ => new SemaphoreSlim(1, 1));
    }

    /// <summary>
    /// Adds an encrypted entry to the keystore with a per-entry secondary password.
    /// </summary>
    public void AddEntry(byte[] payload, string secondaryPassword)
    {
        _entries.Add(new AddKeystoreEntry(_keystorePath, payload, secondaryPassword));
    }

    // Default scrypt cost used when no explicit params are supplied. Callers
    // that want to track the operator's SecurityPolicy.KeystoreScryptN/R/P values should
    // read the policy and pass the clamped triple via <see cref="SetTargetScryptParams"/>
    // before calling Save(). Defaults kept at the prior pinned constants so legacy behavior
    // is byte-identical when no override is supplied.
    public const int DefaultScryptN = 1 << 16; // 65536
    public const int DefaultScryptR = 8;
    public const int DefaultScryptP = 1;
    private const int ScryptSaltLength = 16;

    private int _targetScryptN = DefaultScryptN;
    private int _targetScryptR = DefaultScryptR;
    private int _targetScryptP = DefaultScryptP;

    /// <summary>
    /// Overrides the default scrypt cost parameters used by <see cref="Save"/>. An N that is not
    /// a power of two is refused with <see cref="ArgumentOutOfRangeException"/>, since scrypt
    /// cannot use it and every save would fail. The values are otherwise clamped: N to
    /// [2^14, 2^20], r to [1, 32], p to [1, 16]. These are the bounds a stored setting from
    /// before the 1 GiB ceiling may have, so they are wider than what may be set now
    /// (<see cref="ModularCA.Shared.Utils.KeystoreScryptPolicy.CheckNewSetting"/>).
    /// </summary>
    public void SetTargetScryptParams(int n, int r, int p)
    {
        if (!ModularCA.Shared.Utils.KeystoreScryptPolicy.IsPowerOfTwo(n))
            throw new ArgumentOutOfRangeException(nameof(n), n, "The keystore scrypt N must be a power of two greater than 1.");
        _targetScryptN = Math.Clamp(n, 1 << 14, 1 << 20);
        _targetScryptR = Math.Clamp(r, 1, 32);
        _targetScryptP = Math.Clamp(p, 1, 16);
    }

    /// <summary>The cost the next <see cref="Save"/> writes the file with.</summary>
    internal (int N, int R, int P) TargetScryptParams => (_targetScryptN, _targetScryptR, _targetScryptP);

    /// <summary>
    /// Encrypts all entries, signs each with the system CA signer, and writes the complete keystore file to disk.
    /// </summary>
    public KeystoreSaveResult Save()
    {
        if (!_entries.Any())
            throw new InvalidOperationException("Keystore is empty. No entries to write.");

        // Generate a fresh random salt each Save() call.
        var salt = CryptoUtils.GenerateSalt(ScryptSaltLength);
        var scrypt = new KeystoreFileWriter.ScryptParams(_targetScryptN, _targetScryptR, _targetScryptP);
        var encryptedEntries = new List<KeystoreFileWriter.EncryptedEntry>();

        // v4 derives a single file master key and HKDFs per-entry keys from it,
        // and signs (index, nonce, ciphertext, tag) so entry reordering invalidates the sigs.
        // The master key is zeroed in the finally below.
        var fileSeed = new KeystoreFile
        {
            ScryptSalt = Convert.ToBase64String(salt),
            ScryptN = scrypt.N,
            ScryptR = scrypt.R,
            ScryptP = scrypt.P,
            FormatVersion = KeystoreFileWriter.CurrentFormatVersion,
        };
        byte[]? masterKey = null;
        try
        {
            masterKey = ScryptKeyDeriver.DeriveFileKey(_mainPasswordBytes, _secondaryPassword, fileSeed);

            for (int i = 0; i < _entries.Count; i++)
            {
                var entry = _entries[i];
                byte[]? entryKey = null;
                try
                {
                    entryKey = DeriveEntryKey(masterKey, i);
                    var (nonce, ciphertext, tag) = AesGcmEncryptor.Encrypt(entry.Payload, entryKey);
                    var dataToSign = SerializeEntryForSig(i, nonce, ciphertext, tag);
                    var sig = SignData(dataToSign, _signer);
                    encryptedEntries.Add(new KeystoreFileWriter.EncryptedEntry(nonce, ciphertext, tag, sig));
                }
                finally
                {
                    if (entryKey != null) CryptographicOperations.ZeroMemory(entryKey);
                }
            }

            var fileBytesToSign = SerializeKeystoreData(salt, scrypt, encryptedEntries, KeystoreFileWriter.CurrentFormatVersion);
            var fileSig = SignData(fileBytesToSign, _signer);

            KeystoreFileWriter.WriteEntireKeystore(_keystorePath, salt, scrypt, encryptedEntries, fileSig);
            ModularCA.Shared.Utils.FileSecurityUtil.SetOwnerOnly(_keystorePath);

            Console.WriteLine($"Keystore written to {_keystorePath} with {_entries.Count} entries (v{KeystoreFileWriter.CurrentFormatVersion}).");

            return new KeystoreSaveResult(salt, scrypt) { EntryCount = _entries.Count };
        }
        finally
        {
            if (masterKey != null) CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    /// <summary>
    /// HKDF-Expand(masterKey, info = "ModularCA:Keystore:entry" || u32be(index)) → 32 bytes.
    /// Gives every entry its own AES-256-GCM key while binding that key to the entry's
    /// position in the file. Reordering invalidates decryption because the wrong entry
    /// index produces the wrong key.
    /// </summary>
    private const string EntryKeyDomainTag = "ModularCA:Keystore:entry";
    private static byte[] DeriveEntryKey(byte[] masterKey, int index)
    {
        var tag = Encoding.ASCII.GetBytes(EntryKeyDomainTag);
        var info = new byte[tag.Length + 4];
        Buffer.BlockCopy(tag, 0, info, 0, tag.Length);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(info.AsSpan(tag.Length, 4), (uint)index);
        return HKDF.Expand(HashAlgorithmName.SHA256, masterKey, 32, info);
    }

    /// <summary>
    /// Serializes entry data WITH the entry index as the first field, for v4 entry
    /// signature input. Prepending the u32be index means two entries with identical
    /// ciphertext bodies at different positions produce different signing inputs, so an
    /// attacker with file-write access cannot swap entries without breaking the sigs.
    /// </summary>
    private static byte[] SerializeEntryForSig(int index, byte[] nonce, byte[] ciphertext, byte[] tag)
    {
        using var ms = new MemoryStream();
        using var writer = new BinaryWriter(ms);
        writer.Write(index);
        writer.Write(nonce.Length);
        writer.Write(nonce);
        writer.Write(ciphertext.Length);
        writer.Write(ciphertext);
        writer.Write(tag.Length);
        writer.Write(tag);
        return ms.ToArray();
    }

    /// <summary>
    /// Loads and verifies private keys from the CA certificates keystore, returning decrypted key objects.
    /// File-level and per-entry signature verification is pinned to the
    /// System Signing CA via <see cref="KeystoreEntryEntity.SigningCaSpkiSha256"/>, and the pin
    /// must be authenticated by its MAC (<see cref="LoadVerifiedPinnedSpki"/>); a row without
    /// either is refused.
    /// Every decrypted PKCS#8 DER buffer is zeroed immediately after it is
    /// handed to <see cref="KeyCodec.PrivateKey(byte[])"/>, and the derived file key is
    /// zeroed in the outer finally so the raw key material does not linger on the managed
    /// heap past this call. A file or pin that does not verify is recorded as a keystore audit
    /// event, and so is an unlock that fails to decrypt (<see cref="EmitKeystoreUnlockFailed"/>);
    /// the exception is rethrown either way.
    /// </summary>
    internal static List<CertKey> LoadCertKeys(string keystorePath, string yamlPath, ModularCADbContext db)
    {
        const string keystoreName = "ca-certs.keystore";
        try
        {
            return LoadCertKeysInner(keystorePath, yamlPath, db, keystoreName);
        }
        catch (SecurityException ex)
        {
            // Distinguish pin-MAC failure from file/entry signature failure in the audit trail.
            var action = ex.Message.Contains("SPKI pin MAC", StringComparison.OrdinalIgnoreCase)
                ? AuditActionType.KeystorePinMacFailed
                : AuditActionType.KeystoreSignatureFailed;
            EmitKeystoreAudit(action, keystoreName, success: false, detail: ex.Message);
            throw;
        }
        catch (Exception ex) when (IsUnlockDecryptFailure(ex))
        {
            EmitKeystoreUnlockFailed(keystoreName, ex);
            throw;
        }
    }

    /// <summary>
    /// Loads and verifies the SSH CA private keys from <c>ssh-ca.keystore</c>, through the same
    /// verify-and-decrypt path as <see cref="LoadCertKeys"/> and under the secondary passphrase
    /// of <c>ca-certs.keystore</c>. An install with no SSH CA has neither the file nor its
    /// <c>Keystores</c> row, and that returns nothing. One without the other cannot be read and
    /// throws: <see cref="FileNotFoundException"/> for a row with no file,
    /// <see cref="InvalidOperationException"/> for a file with no row. As for every keystore, a
    /// row with no pin, or a pin with no MAC, is a <see cref="SecurityException"/>. A creation that stopped between writing its row and
    /// putting its file in place is finished first (<see cref="CompleteInterruptedCreation"/>).
    /// An unlock that fails to decrypt is recorded as a keystore audit event
    /// (<see cref="EmitKeystoreUnlockFailed"/>) and rethrown.
    /// </summary>
    internal static List<CertKey> LoadSshKeys(string keystorePath, string yamlPath, ModularCADbContext db)
    {
        const string keystoreName = ModularCA.Shared.Signing.KeyRef.SshKeystore;
        var hasRow = db.Keystores.AsNoTracking().Any(k => k.Name == keystoreName);
        CompleteInterruptedCreation(keystorePath, hasRow);
        var hasFile = File.Exists(keystorePath);
        if (!hasFile && !hasRow)
            return new List<CertKey>();
        if (!hasFile)
            throw new FileNotFoundException(
                $"The database records the keystore '{keystoreName}', but its file is missing, so the SSH CA keys in it cannot be loaded and the "
                + "signer stays locked. Put the file back in the signer's keystore directory, from the newest backup archive (keystores/"
                + $"{keystoreName}) or from a '{keystoreName}.bak.<timestamp>' beside it. If the file is lost for good, disable the SSH CAs "
                + $"whose keys it held and delete the Keystores row named '{keystoreName}'; the signer then starts without an SSH keystore.", keystorePath);
        if (!hasRow)
            throw new InvalidOperationException(
                $"'{keystorePath}' exists, but the database has no Keystores row for '{keystoreName}', so it cannot be decrypted or verified and "
                + "the signer stays locked while it is there. This is what a database from before the first SSH CA key leaves when it is "
                + "restored without the product's restore, which moves the file aside itself. If the database is the one you mean to run, "
                + $"move the file aside (for example to '{keystoreName}.bak.<date>') and start again: SSH CA keys that are still files on the "
                + "node are imported again, and an SSH CA whose key was only in that file signs nothing. Otherwise restore the database the file belongs to.");

        try
        {
            return LoadCertKeysInner(keystorePath, yamlPath, db, keystoreName);
        }
        catch (SecurityException ex)
        {
            var action = ex.Message.Contains("SPKI pin MAC", StringComparison.OrdinalIgnoreCase)
                ? AuditActionType.KeystorePinMacFailed
                : AuditActionType.KeystoreSignatureFailed;
            EmitKeystoreAudit(action, keystoreName, success: false, detail: ex.Message);
            throw;
        }
        catch (Exception ex) when (IsUnlockDecryptFailure(ex))
        {
            EmitKeystoreUnlockFailed(keystoreName, ex);
            throw;
        }
    }

    /// <summary>
    /// Loads the keys of <c>journal.keystore</c>, oldest first: the last is the journal's
    /// checkpoint key in use. It is read through the same verify-and-decrypt path as the other
    /// keystores, under the secondary passphrase of <c>ca-certs.keystore</c>, and its pin and
    /// pin MAC must both be there. An install that has not made the key yet has neither the
    /// file nor its <c>Keystores</c> row, and that returns nothing. Unlike a CA key, the
    /// checkpoint key can be replaced, so one without the other does not stop the signer:
    /// <list type="bullet">
    /// <item>
    /// a file with no row, which is what a database from before the key leaves after a restore,
    /// cannot be decrypted; it is moved aside as <c>journal.keystore.bak.&lt;timestamp&gt;</c>
    /// and nothing is returned, so the caller makes a new key;
    /// </item>
    /// <item>
    /// a row with no file is removed, for the same outcome;
    /// </item>
    /// <item>
    /// a file that does not verify against the row's pin, or does not decrypt, is another
    /// database's file: what a host is left with when an archive is restored onto a host that
    /// had made a checkpoint key of its own. The failure is recorded as a keystore audit event,
    /// as for any keystore; then the file is moved aside, the row is removed, and the caller
    /// makes a new key. A file somebody put there is thereby never loaded.
    /// </item>
    /// </list>
    /// Each is reported through <paramref name="log"/>.
    /// </summary>
    internal static List<CertKey> LoadJournalKeys(string keystorePath, string yamlPath, ModularCADbContext db, Action<string> log)
    {
        const string keystoreName = ModularCA.Shared.Signing.KeyRef.JournalKeystore;
        var fileLock = GetFileLock(keystorePath);
        fileLock.Wait();
        try
        {
            var row = db.Keystores.FirstOrDefault(k => k.Name == keystoreName);
            CompleteInterruptedCreation(keystorePath, row != null);
            var hasFile = File.Exists(keystorePath);
            if (!hasFile && row == null)
                return new List<CertKey>();
            if (hasFile && row == null)
            {
                var aside = $"{keystorePath}.bak.{DateTime.UtcNow:yyyyMMdd-HHmmss-fff}";
                File.Move(keystorePath, aside);
                log($"'{keystoreName}' exists and the database has no Keystores row for it, so it cannot be opened: the database is from before "
                    + $"the journal's checkpoint key was made. The file was moved aside as '{Path.GetFileName(aside)}' and a new checkpoint key is made.");
                return new List<CertKey>();
            }
            if (!hasFile)
            {
                db.Keystores.Remove(row!);
                db.SaveChanges();
                log($"The database records the keystore '{keystoreName}' and its file is missing. The row was removed and a new checkpoint key is made.");
                return new List<CertKey>();
            }

            Exception failure;
            try
            {
                return LoadCertKeysInner(keystorePath, yamlPath, db, keystoreName);
            }
            catch (SecurityException ex)
            {
                var action = ex.Message.Contains("SPKI pin MAC", StringComparison.OrdinalIgnoreCase)
                    ? AuditActionType.KeystorePinMacFailed
                    : AuditActionType.KeystoreSignatureFailed;
                EmitKeystoreAudit(action, keystoreName, success: false, detail: ex.Message);
                failure = ex;
            }
            catch (Exception ex) when (IsUnlockDecryptFailure(ex) || ex is InvalidDataException or CryptographicException)
            {
                EmitKeystoreUnlockFailed(keystoreName, ex);
                failure = ex;
            }

            // Not this database's file. The checkpoint key is replaceable and the system key
            // signs for the next one, so the file is kept aside, never loaded, and a new key made.
            var setAside = $"{keystorePath}.bak.{DateTime.UtcNow:yyyyMMdd-HHmmss-fff}";
            File.Move(keystorePath, setAside);
            db.Keystores.Remove(row!);
            db.SaveChanges();
            log($"'{keystoreName}' does not verify or open against this database ({failure.GetType().Name}: {failure.Message}): it was made by another instance or before a restore. "
                + $"The file was moved aside as '{Path.GetFileName(setAside)}' and a new checkpoint key is made.");
            return new List<CertKey>();
        }
        finally
        {
            fileLock.Release();
        }
    }

    /// <summary>The command that stores a missing pin and its MAC, named in every refusal of one.</summary>
    public const string BackfillCommand = "--backfill-keystore-pins --write";

    /// <summary>
    /// Refuses a keystore whose pin cannot be authenticated: no <c>Keystores</c> row, no pinned
    /// signer, or a pin with no MAC. Every bootstrap from 0.1.0 on writes the pin and its MAC, and
    /// the signer writes both for the keystores it creates, so none of these is a legitimate
    /// state; the message names <see cref="BackfillCommand"/> for a row that predates them. The
    /// message contains "SPKI pin MAC", which the audit records as <see cref="AuditActionType.KeystorePinMacFailed"/>.
    /// </summary>
    private static void RequireAuthenticatedPin(bool hasRow, string? pinnedSpki, byte[]? pinMac, string keystoreName)
    {
        if (!hasRow)
            throw new SecurityException(
                $"Keystore '{keystoreName}' has no Keystores row, so its signer pin and SPKI pin MAC cannot be read. Refusing to use it. "
                + "Restore the application database the keystore belongs to.");
        if (string.IsNullOrEmpty(pinnedSpki) || pinMac == null || pinMac.Length == 0)
            throw new SecurityException(
                $"Keystore '{keystoreName}': the signer pin or its SPKI pin MAC is missing from its Keystores row. Refusing to use it. "
                + $"A row from before pins were stored is repaired with 'ModularCA.API {BackfillCommand}', run as the service user with the "
                + "secondary passphrases in place; any other row without them was altered.");
    }

    private static List<CertKey> LoadCertKeysInner(string keystorePath, string yamlPath, ModularCADbContext db, string keystoreName)
        => LoadEntriesInner(keystorePath, yamlPath, db, keystoreName, decrypted => new CertKey(KeyCodec.PrivateKey(decrypted)));

    /// <summary>
    /// The one verify-and-decrypt path of every keystore load: resolves the secondary
    /// passphrase, verifies the row's pin MAC (<see cref="VerifyKeystoreRow"/>), the file
    /// signature against the pin and every entry signature, decrypts each entry and hands it to
    /// <paramref name="convert"/>, whose input is zeroed as soon as it returns. A file with fewer
    /// entries than the row records is refused before anything is decrypted
    /// (<see cref="RequireNoRollback"/>). Once every entry has loaded, a row that still carries a
    /// version 1 pin MAC, or no entry count, or a count below the file's, is sealed again with
    /// version 2 and the file's count (<see cref="SealRow"/>). Records <see cref="AuditActionType.KeystoreLoaded"/>.
    /// </summary>
    private static List<T> LoadEntriesInner<T>(string keystorePath, string yamlPath, ModularCADbContext db, string keystoreName, Func<byte[], T> convert)
    {
        var secondary = KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, keystoreName);
        var row = VerifyKeystoreRow(db, keystoreName, secondary);
        var keystore = KeystoreFileParser.Parse(keystorePath);
        RequireNoRollback(row, keystore, keystoreName);
        var filePin = VerifyFileSignatureUnderRow(keystore, db, row);
        var mainBytes = LoadMainPassphraseBytes(db, keystoreName, secondary);
        byte[]? key = null;
        try
        {
            key = ScryptKeyDeriver.DeriveFileKey(mainBytes, secondary, keystore);

            var verified = new List<T>();
            for (int i = 0; i < keystore.Entries.Count; i++)
            {
                var entry = keystore.Entries[i];
                DecryptAndVerifyEntry(keystore.FormatVersion, i, entry, key, db, filePin, decrypted =>
                {
                    verified.Add(convert(decrypted));
                });
            }
            if (row.MacVersion < 2 || row.EntryCount != keystore.Entries.Count)
                SealRow(db, keystoreName, secondary, keystore.Entries.Count);
            EmitKeystoreAudit(AuditActionType.KeystoreLoaded, keystoreName, success: true,
                detail: $"entries={verified.Count} format=v{keystore.FormatVersion} pinMac=v{row.MacVersion}");
            return verified;
        }
        finally
        {
            if (key != null) CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(mainBytes);
        }
    }

    /// <summary>
    /// Loads and verifies trusted CA certificates from the trust keystore.
    /// Signatures are pinned to the System Signing CA identity recorded in
    /// <see cref="KeystoreEntryEntity.SigningCaSpkiSha256"/>, whose MAC must verify; a row
    /// without the pin or its MAC is refused. A verification failure and an
    /// unlock that fails to decrypt (<see cref="EmitKeystoreUnlockFailed"/>) are each recorded
    /// as a keystore audit event and rethrown.
    /// </summary>
    public static List<X509Certificate> LoadTrustedCerts(string keystorePath, string yamlPath, ModularCADbContext db)
    {
        const string keystoreName = "ca-trust.keystore";
        try
        {
            return LoadTrustedCertsInner(keystorePath, yamlPath, db, keystoreName);
        }
        catch (SecurityException ex)
        {
            var action = ex.Message.Contains("SPKI pin MAC", StringComparison.OrdinalIgnoreCase)
                ? AuditActionType.KeystorePinMacFailed
                : AuditActionType.KeystoreSignatureFailed;
            EmitKeystoreAudit(action, keystoreName, success: false, detail: ex.Message);
            throw;
        }
        catch (Exception ex) when (IsUnlockDecryptFailure(ex))
        {
            EmitKeystoreUnlockFailed(keystoreName, ex);
            throw;
        }
    }

    private static List<X509Certificate> LoadTrustedCertsInner(string keystorePath, string yamlPath, ModularCADbContext db, string keystoreName)
        => LoadEntriesInner(keystorePath, yamlPath, db, keystoreName, decrypted => new X509Certificate(decrypted));

    /// <summary>
    /// Shared entry-verify-and-decrypt helper. v4 uses HKDF per-entry keys and index-prefixed
    /// signatures; v3 and earlier use the flat file key + unprefixed sig. <paramref name="consume"/>
    /// is invoked once with the decrypted plaintext and gets a guarantee of zeroing afterwards.
    /// <para>
    /// This is the ONLY place that decides how a keystore entry is decrypted. The Unlocker used
    /// to carry its own loop that passed the file master key straight to AES-GCM; that silently
    /// stopped working at v4, when entries moved to per-entry HKDF keys, so the break-glass tool
    /// could not read any keystore the product writes. Both paths now come through here.
    /// </para>
    /// </summary>
    /// <param name="verifySignature">
    /// When false, the per-entry signature check is skipped and <paramref name="db"/> may be null.
    /// Reserved for offline disaster recovery, where the app database is unavailable and the
    /// operator has explicitly accepted that entries are decrypted unverified.
    /// </param>
    private static void DecryptAndVerifyEntry(
        int formatVersion,
        int index,
        KeystoreFile.KeystoreEntry entry,
        byte[] fileKey,
        ModularCADbContext? db,
        string? pinnedSpki,
        Action<byte[]> consume,
        bool verifySignature = true)
    {
        // Verify the entry signature first so we never decrypt unverified data.
        if (verifySignature)
        {
            if (db == null)
                throw new ArgumentNullException(nameof(db), "Signature verification requires a database context.");
            if (entry.Signature == null)
                throw new SecurityException($"Entry {index} carries no signature.");

            var sigInput = formatVersion >= 4
                ? SerializeEntryForSig(index, entry.Nonce, entry.Ciphertext, entry.Tag)
                : SerializeEntryWithoutSignatures(entry.Nonce, entry.Ciphertext, entry.Tag);
            if (FindValidSigner(sigInput, entry.Signature, db, pinnedSpki) == null)
                throw new SecurityException($"Entry signature failed for entry {index}");
        }

        byte[]? entryKey = null;
        byte[]? decrypted = null;
        try
        {
            entryKey = formatVersion >= 4
                ? DeriveEntryKey(fileKey, index)
                : fileKey; // legacy: entries share the flat file key
            decrypted = AesGcmDecryptor.Decrypt(entry.Nonce, entry.Ciphertext, entry.Tag, entryKey);
            consume(decrypted);
        }
        finally
        {
            if (decrypted != null) CryptographicOperations.ZeroMemory(decrypted);
            // Only zero the key we allocated; the caller owns fileKey.
            if (entryKey != null && formatVersion >= 4) CryptographicOperations.ZeroMemory(entryKey);
        }
    }


    /// <summary>
    /// Decrypts every entry of an already-parsed keystore, honouring the file's format version.
    /// <para>
    /// Exists so the Unlocker can reuse the runtime's decrypt path instead of reimplementing it.
    /// The reimplementation is what broke: it applied the file master key directly to AES-GCM,
    /// which is correct only up to v3. From v4 each entry is encrypted under
    /// <c>HKDF-Expand(masterKey, "ModularCA:Keystore:entry" || u32be(index))</c>, so every
    /// decryption failed the authentication tag and the tool was unusable against any keystore
    /// the product had written.
    /// </para>
    /// </summary>
    /// <param name="keystore">Parsed keystore, supplying both entries and format version.</param>
    /// <param name="fileMasterKey">
    /// scrypt output from <see cref="ScryptKeyDeriver.DeriveFileKey(byte[], string, KeystoreFile)"/>.
    /// The caller retains ownership and is responsible for zeroing it.
    /// </param>
    /// <param name="db">App database used to resolve entry signers. May be null only when
    /// <paramref name="verifyEntrySignatures"/> is false.</param>
    /// <param name="pinnedSpki">Pinned signer SPKI, ideally from
    /// <see cref="LoadVerifiedPinnedSpki"/> so the pin's own MAC has been checked.</param>
    /// <param name="verifyEntrySignatures">
    /// False only for explicitly-acknowledged offline recovery. Entry plaintext is then
    /// unauthenticated beyond the AES-GCM tag, which proves the passphrases but says nothing
    /// about who wrote the file.
    /// </param>
    /// <param name="consume">
    /// Receives (entry index, plaintext) for each entry. The buffer is zeroed as soon as this
    /// returns, so a consumer that needs the bytes afterwards must copy them.
    /// </param>
    public static void DecryptEntries(
        KeystoreFile keystore,
        byte[] fileMasterKey,
        ModularCADbContext? db,
        string? pinnedSpki,
        bool verifyEntrySignatures,
        Action<int, byte[]> consume)
    {
        ArgumentNullException.ThrowIfNull(keystore);
        ArgumentNullException.ThrowIfNull(fileMasterKey);
        ArgumentNullException.ThrowIfNull(consume);

        for (int i = 0; i < keystore.Entries.Count; i++)
        {
            var index = i;
            DecryptAndVerifyEntry(
                keystore.FormatVersion,
                index,
                keystore.Entries[index],
                fileMasterKey,
                db,
                pinnedSpki,
                decrypted => consume(index, decrypted),
                verifyEntrySignatures);
        }
    }

    /// <summary>
    /// Returns the pinned signer SPKI for a keystore only after verifying the MAC that protects
    /// it, matching what <c>LoadCertKeysInner</c> does before trusting a pin.
    /// <para>
    /// <see cref="GetPinnedSignerSpki"/> skips that check. The Unlocker used it, so a
    /// DB-write-only compromise could swap the pin and the tool would happily verify a keystore
    /// against an attacker's CA. A row with no pin or no MAC is refused with a
    /// <see cref="SecurityException"/> that names <see cref="BackfillCommand"/>
    /// (<see cref="RequireAuthenticatedPin"/>), and so is a MAC that does not match. A database
    /// that cannot be read throws its own error; it is never taken for a missing pin. Both MAC
    /// versions are accepted (<see cref="PinMacVersion"/>); this method rewrites nothing.
    /// </para>
    /// </summary>
    public static string LoadVerifiedPinnedSpki(ModularCADbContext db, string keystoreName, string secondaryPassphrase)
        => VerifyKeystoreRow(db, keystoreName, secondaryPassphrase).Pin;

    /// <summary>
    /// A keystore row whose pin MAC has verified: the pin, which MAC version it carried, the
    /// entry count it records and the next pin while the system key moves. The count is
    /// authenticated only from version 2, so it is null for a version 1 row; the next pin only
    /// under version 3, so it is null otherwise.
    /// </summary>
    private sealed record VerifiedKeystoreRow(string Pin, int MacVersion, int? EntryCount, string? NextPin = null);

    /// <summary>
    /// Reads the keystore's <c>Keystores</c> row and verifies its pin MAC under
    /// <paramref name="secondary"/>: no row, no pin or no MAC is refused
    /// (<see cref="RequireAuthenticatedPin"/>), and a MAC that does not match is classified by
    /// <see cref="ThrowPinMacMismatch"/>. A database error propagates as itself.
    /// </summary>
    private static VerifiedKeystoreRow VerifyKeystoreRow(ModularCADbContext db, string keystoreName, string secondary)
    {
        var row = db.Keystores.AsNoTracking().FirstOrDefault(k => k.Name == keystoreName);
        RequireAuthenticatedPin(row != null, row?.SigningCaSpkiSha256, row?.SigningCaSpkiSha256Mac, keystoreName);
        var version = PinMacVersion(row!, secondary);
        if (version == 0)
            ThrowPinMacMismatch(db, keystoreName, secondary);
        return new VerifiedKeystoreRow(row!.SigningCaSpkiSha256!, version, version >= 2 ? row.EntryCount : null,
            version == 3 ? row.NextSigningCaSpkiSha256!.ToLowerInvariant() : null);
    }

    /// <summary>
    /// Verifies a file's signature against its verified row and returns the pin it verified
    /// under, for the entry signatures: the current pin, or, while the system key moves, the next
    /// one (<see cref="VerifiedKeystoreRow.NextPin"/>). A file signed by neither is refused.
    /// </summary>
    private static string VerifyFileSignatureUnderRow(KeystoreFile keystore, ModularCADbContext db, VerifiedKeystoreRow row)
    {
        if (row.NextPin != null && FindValidSigner(FileSignatureInput(keystore), keystore.FileSignature!, db, row.NextPin) != null)
            return row.NextPin;
        VerifyFileSignature(keystore, db, row.Pin);
        return row.Pin;
    }

    /// <summary>
    /// Refuses a keystore file with fewer entries than its row records. A keystore only grows and
    /// its main passphrase never changes, so an older copy of the file (a <c>.bak</c>, a snapshot
    /// or an earlier backup) still decrypts and verifies; loading it would silently drop the keys
    /// added since. A row with no authenticated count is not checked. More entries than recorded
    /// is a newer file, which happens when a write stopped between the file and its row.
    /// </summary>
    private static void RequireNoRollback(VerifiedKeystoreRow row, KeystoreFile keystore, string keystoreName)
    {
        if (row.EntryCount is int recorded && keystore.Entries.Count < recorded)
            throw new SecurityException(
                $"Keystore '{keystoreName}' holds {keystore.Entries.Count} entries, and its Keystores row records {recorded}. "
                + "The file is an older copy (a '.bak', a snapshot or an earlier backup), and loading it would drop the keys added since. "
                + "Put the newest file back, or restore the database and the keystore files of one archive together. Refusing to use it.");
    }

    /// <summary>
    /// Verifies a parsed keystore file against its row, as every load does before anything is
    /// decrypted: the pin MAC under <paramref name="secondaryPassphrase"/>, the entry count
    /// (<see cref="RequireNoRollback"/>) and the file signature against the pin, or, while the
    /// system key moves, against the authenticated next pin. Returns the pin the file verified
    /// under, for the entry signatures. Rewrites nothing, so the break-glass Unlocker and a restore
    /// can use it on a database they must not change. Throws <see cref="SecurityException"/> for
    /// a row or file that does not verify, and <see cref="CryptographicException"/> for a
    /// secondary passphrase that does not open the row.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="keystoreName">The keystore's name, as its row carries it.</param>
    /// <param name="secondaryPassphrase">The keystore's secondary passphrase.</param>
    /// <param name="keystore">The parsed file; verified as it is, never read again.</param>
    public static string VerifyKeystoreRowAndFile(ModularCADbContext db, string keystoreName, string secondaryPassphrase, KeystoreFile keystore)
    {
        ArgumentNullException.ThrowIfNull(keystore);
        var row = VerifyKeystoreRow(db, keystoreName, secondaryPassphrase);
        RequireNoRollback(row, keystore, keystoreName);
        return VerifyFileSignatureUnderRow(keystore, db, row);
    }

    /// <summary>
    /// Returns the main passphrase as its raw UTF-8 bytes so the caller
    /// can <see cref="CryptographicOperations.ZeroMemory"/> it in a finally block.
    /// Prevents the secret from being pinned in the GC as a managed <c>string</c>. Read through
    /// the caller's database with the secondary passphrase the caller already loaded, so the
    /// unlock reads no configuration file of its own.
    /// </summary>
    private static byte[] LoadMainPassphraseBytes(ModularCADbContext db, string keystore, string secondary)
    {
        var bytes = KeystoreDbPassphraseLoader.RetrieveFromDatabase(db, keystore, secondary);
        if (bytes == null || bytes.Length == 0)
            throw new InvalidOperationException("Main passphrase is not set in the keystore configuration.");
        return bytes;
    }

    /// <summary>
    /// Finds the CA certificate whose public key verifies the given signature, among the CA rows
    /// whose SPKI SHA-256 is <paramref name="expectedSpkiSha256Hex"/>: only the pinned signer is
    /// accepted, so creating a new CA in the database cannot make a re-signed keystore verify.
    /// The pin is required. The search over every CA in the database that rows without a pin
    /// used to get is <see cref="FindAnyCaSigner"/>, which only <see cref="BackfillPinnedSpki"/> uses.
    /// </summary>
    private static X509Certificate? FindValidSigner(byte[] data, byte[] signature, ModularCADbContext db, string? expectedSpkiSha256Hex)
    {
        if (string.IsNullOrEmpty(expectedSpkiSha256Hex))
            throw new SecurityException("No pinned keystore-signing CA was given, so the signature cannot be verified. Refusing to use the keystore.");

        // Pull every CA and filter in memory by SPKI hash so we pick the one cert the pin refers
        // to. The CA set is small and the cost is negligible.
        var candidates = db.Certificates.Where(c => c.IsCA == true).AsEnumerable()
            .Where(c =>
            {
                try
                {
                    var cert = new X509Certificate(c.RawCertificate);
                    var spkiHex = ComputeSpkiSha256Hex(cert);
                    return string.Equals(spkiHex, expectedSpkiSha256Hex, StringComparison.OrdinalIgnoreCase);
                }
                catch { return false; }
            });
        return FirstVerifyingCa(data, signature, candidates);
    }

    /// <summary>
    /// Finds any CA certificate in the database whose public key verifies the given signature.
    /// This is how <see cref="BackfillPinnedSpki"/> discovers which CA signed a keystore whose row
    /// has no pin, and it is used nowhere else: a freshly inserted CA can verify a file this way.
    /// </summary>
    private static X509Certificate? FindAnyCaSigner(byte[] data, byte[] signature, ModularCADbContext db)
        => FirstVerifyingCa(data, signature, db.Certificates.Where(c => c.IsCA == true).AsEnumerable());

    /// <summary>The first of <paramref name="candidates"/> whose public key verifies <paramref name="signature"/> over <paramref name="data"/>, or null.</summary>
    private static X509Certificate? FirstVerifyingCa(byte[] data, byte[] signature, IEnumerable<ModularCA.Shared.Entities.CertificateEntity> candidates)
    {
        foreach (var cert in candidates)
        {
            var ca = new X509Certificate(cert.RawCertificate);
            try
            {
                var publicKey = KeyCodec.PublicKeyOf(ca);

                // Skip RSA CAs whose key size doesn't match the signature length
                if (publicKey is RsaKeyParameters rsaKey)
                {
                    int keySizeBytes = (rsaKey.Modulus.BitLength + 7) / 8;
                    if (signature.Length != keySizeBytes)
                        continue;
                }

                var verifier = CreateSignerForKey(publicKey);
                verifier.Init(false, publicKey);
                verifier.BlockUpdate(data, 0, data.Length);

                if (verifier.VerifySignature(signature))
                    return ca;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Failed to verify with {ca.SubjectDN}: {ex.Message}");
            }
        }
        return null;
    }

    /// <summary>
    /// SHA-256 hex of the DER-encoded SubjectPublicKeyInfo. Lowercase for stable
    /// comparison against the value in <c>KeystoreEntryEntity.SigningCaSpkiSha256</c>.
    /// Called from bootstrap and anywhere else that needs to pin a CA cert to its SPKI.
    /// </summary>
    public static string ComputeSpkiSha256Hex(X509Certificate cert)
    {
        var spki = KeyCodec
            .SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(cert))
            .GetDerEncoded();
        var hash = System.Security.Cryptography.SHA256.HashData(spki);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>
    /// Load the pinned keystore-signing CA fingerprint from the <c>Keystores</c> table for a
    /// given keystore name, unauthenticated. Returns null if no row exists or if the pin was
    /// never populated. A database error propagates: it is not "no pin".
    /// </summary>
    private static string? LoadPinnedSignerSpki(ModularCADbContext db, string keystoreName)
        => db.Keystores
            .Where(k => k.Name == keystoreName)
            .Select(k => k.SigningCaSpkiSha256)
            .FirstOrDefault();

    /// <summary>
    /// Domain-separated MAC key derivation for the version 1 SPKI pin MAC (<see cref="ComputeLegacySpkiPinMac"/>).
    /// HKDF-SHA256 over the secondary passphrase bytes, info=domain tag.
    /// The salt is intentionally empty: the secondary passphrase is already high-entropy
    /// (generated at bootstrap) and scrypt-protected where it's at rest; HKDF is used
    /// here purely for domain separation from the scrypt wrapping KEK.
    /// </summary>
    private const string SpkiPinMacDomainTag = "ModularCA:SpkiPinMac";
    private static byte[] DeriveSpkiPinMacKey(byte[] secondaryUtf8Bytes)
    {
        return HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            ikm: secondaryUtf8Bytes,
            outputLength: 32,
            salt: Array.Empty<byte>(),
            info: Encoding.UTF8.GetBytes(SpkiPinMacDomainTag));
    }

    /// <summary>
    /// HMAC-SHA256 over the lowercase hex pin, keyed by the HKDF-derived MAC key.
    /// Produces a deterministic 32-byte tag comparable to whatever was stored during
    /// the last rewrite.
    /// </summary>
    // Keystore operations run before DI is ready (startup) and inside
    // static service paths (append), so we can't inject IAuditService. Write events to the
    // same bootstrap-audit-{date}.jsonl file that BootstrapAuditReplayService drains into
    // the audit DB on first successful DB connection. This gives us a structured trail
    // that survives restarts and keystore-load failures.
    private static readonly object _auditLogLock = new();
    private static readonly string _auditInstanceId = Guid.NewGuid().ToString("N");

    /// <summary>
    /// The directory the keystore audit <c>bootstrap-audit-{date}.jsonl</c> is written to; null
    /// for <c>logs/</c> under the application directory. The signer role sets its own log
    /// directory when it runs from <c>--signer-dir</c>, since on one host <c>logs/</c> is the node's.
    /// </summary>
    public static string? AuditLogDirectory { get; set; }

    /// <summary>
    /// What the keystore audit file's name starts with: <c>bootstrap-audit</c>, the file the node
    /// replays from its own <c>logs/</c>, unless a signer that runs apart from the node has
    /// pointed the events at its journal (<see cref="KeystoreAuditJournal.Open"/>).
    /// </summary>
    public static string AuditLogFilePrefix { get; set; } = KeystoreAuditJournal.SharedFilePrefix;

    /// <summary>
    /// Appends one keystore event to the day's audit <c>.jsonl</c> in <see cref="AuditLogDirectory"/>,
    /// named after <see cref="AuditLogFilePrefix"/>. The event holds names, counts, the message
    /// of a verification failure or the kind of an unlock failure, never a passphrase, a PIN or
    /// key material.
    /// Never throws: an audit write failure must not fail the keystore operation.
    /// </summary>
    private static void EmitKeystoreAudit(string action, string keystoreName, bool success, string? detail = null)
        => AppendAuditLine(
            AuditLogDirectory ?? Path.Combine(AppContext.BaseDirectory, "logs"), AuditLogFilePrefix,
            action, keystoreName, success, detail);

    /// <summary>
    /// Appends one event line to the day's <c>{filePrefix}-yyyyMMdd.jsonl</c> in
    /// <paramref name="directory"/>, owner-only: the one writer of keystore audit lines, for the
    /// keystore service's own events and for those a signer's command-line tool adds to its
    /// journal (<see cref="KeystoreAuditJournal.Append"/>). The signer and a tool run beside it
    /// are two processes appending to one file, so a write the other process holds the file
    /// against is tried again a few times. Never throws; false when the line could not be written.
    /// </summary>
    /// <param name="directory">The directory the file is in; created if it is missing.</param>
    /// <param name="filePrefix">What the file's name starts with.</param>
    /// <param name="action">The audit action.</param>
    /// <param name="keystoreName">The keystore the event is about, or null for one about none.</param>
    /// <param name="success">Whether what the event records succeeded.</param>
    /// <param name="detail">Names and counts; the caller passes no secret.</param>
    internal static bool AppendAuditLine(string directory, string filePrefix, string action, string? keystoreName, bool success, string? detail)
    {
        try
        {
            Directory.CreateDirectory(directory);
            var filePath = Path.Combine(directory, $"{filePrefix}-{DateTime.UtcNow:yyyyMMdd}.jsonl");
            var line = System.Text.Json.JsonSerializer.Serialize(new
            {
                timestamp = DateTime.UtcNow.ToString("o"),
                action,
                keystoreName,
                success,
                detail,
                instanceId = _auditInstanceId,
            });
            lock (_auditLogLock)
            {
                const int attempts = 5;
                for (var attempt = 1; ; attempt++)
                {
                    try
                    {
                        File.AppendAllText(filePath, line + Environment.NewLine);
                        break;
                    }
                    catch (IOException) when (attempt < attempts)
                    {
                        Thread.Sleep(20 * attempt);
                    }
                }
                try { ModularCA.Shared.Utils.FileSecurityUtil.SetOwnerOnly(filePath); } catch { /* best-effort */ }
            }
        }
        catch
        {
            // Audit write failure must never fail the keystore operation itself.
            return false;
        }

        try
        {
            AuditEventWritten?.Invoke();
        }
        catch
        {
            // A listener that fails must not fail the keystore operation either; the line is in the file.
        }
        return true;
    }

    /// <summary>
    /// Raised in this process after a keystore audit line has been appended to its file. A node
    /// that holds the signer in process listens, and records the new line in the audit trail
    /// straight away instead of at its next start. A handler only signals: it runs on the thread
    /// of the keystore operation, which may hold the keystore file's lock, so it must return at
    /// once and do its work elsewhere. The event carries nothing; the line is in the file.
    /// </summary>
    public static event Action? AuditEventWritten;

    /// <summary>
    /// Whether an exception from a keystore unlock is a failure to decrypt: the secondary
    /// passphrase did not unwrap the main one, the main one did not open an entry
    /// (<see cref="CryptographicException"/>, which an AES-GCM tag mismatch is), or the file, its
    /// row or the passphrase file is not in a form that can be read
    /// (<see cref="InvalidDataException"/>). A file that is missing or a database that cannot be
    /// reached is not one: nothing was tried against the keystore. A verification failure is a
    /// <see cref="SecurityException"/> and has its own events.
    /// </summary>
    private static bool IsUnlockDecryptFailure(Exception ex)
        => ex is CryptographicException or InvalidDataException;

    /// <summary>
    /// Records a keystore unlock that failed to decrypt as <see cref="AuditActionType.KeystoreUnlockFailed"/>.
    /// The detail is fixed text and the type name of the exception. The exception's message is
    /// deliberately left out, and no passphrase, nothing derived from one and no key material is
    /// in scope here to record: the event says which keystore and what kind of failure, never
    /// what was tried.
    /// </summary>
    private static void EmitKeystoreUnlockFailed(string keystoreName, Exception ex)
        => EmitKeystoreAudit(AuditActionType.KeystoreUnlockFailed, keystoreName, success: false,
            detail: $"The keystore could not be decrypted ({ex.GetType().Name}): a passphrase is wrong, or the file, its wrapped passphrase or the passphrase file is damaged.");

    /// <summary>
    /// The version 1 pin MAC: HMAC-SHA256 over the lowercase hex pin, keyed by a key derived from
    /// the secondary passphrase. It covers the pin alone, so the three keystores that share a
    /// secondary (<c>ca-certs</c>, <c>ssh-ca</c> and <c>journal</c>) and share a pin carry the same
    /// value. Builds up to 0.4.5 wrote it; it is still verified, and rewritten as version 2 at the
    /// next load (<see cref="ComputeKeystoreRowMac"/>). Nothing writes it any more.
    /// </summary>
    public static byte[] ComputeLegacySpkiPinMac(string spkiHex, string secondary)
    {
        var secBytes = Encoding.UTF8.GetBytes(secondary ?? string.Empty);
        try
        {
            var key = DeriveSpkiPinMacKey(secBytes);
            try
            {
                return HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(spkiHex.ToLowerInvariant()));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secBytes);
        }
    }

    /// <summary>The first byte of a version 2 pin MAC. A version 1 MAC is the 32-byte HMAC alone, with no prefix.</summary>
    public const byte PinMacV2Prefix = 0x02;

    /// <summary>Domain tag of the version 2 MAC: the HKDF info of its key, and the first field of what it covers.</summary>
    private const string KeystoreRowMacV2DomainTag = "ModularCA:KeystoreRowMac:v2";

    /// <summary>The first byte of a version 3 pin MAC, the one a row carries while it has a next pin.</summary>
    public const byte PinMacV3Prefix = 0x03;

    /// <summary>Domain tag of the version 3 MAC, as <see cref="KeystoreRowMacV2DomainTag"/> is of version 2.</summary>
    private const string KeystoreRowMacV3DomainTag = "ModularCA:KeystoreRowMac:v3";

    /// <summary>
    /// The version 2 pin MAC that every writer stores in <c>SigningCaSpkiSha256Mac</c>:
    /// <c>0x02 || HMAC-SHA256(k, m)</c>, 33 bytes, where <c>k</c> is HKDF-SHA256 over the secondary
    /// passphrase with the info <c>"ModularCA:KeystoreRowMac:v2"</c> (a key no version 1 MAC uses)
    /// and <c>m</c> is that tag followed by, each length-prefixed or fixed-width big-endian:
    /// <list type="bullet">
    /// <item>the keystore name, so a row, or a file with its row fields, moved to another keystore no longer verifies;</item>
    /// <item>the lowercase hex pin;</item>
    /// <item>the entry count (<c>EntryCount</c>), so an older file is refused and the count cannot be lowered;</item>
    /// <item>the wrap salt and scrypt N, r and p, and the SHA-256 of the wrapped main passphrase, so the fields that open the file cannot be swapped in from another row.</item>
    /// </list>
    /// A row that changes any of these must be sealed again. The length and the prefix tell the
    /// versions apart (<see cref="PinMacVersion"/>); no column says which one a row carries.
    /// A row with a next pin (<c>NextSigningCaSpkiSha256</c>, while the system key moves) gets
    /// version 3 instead: <c>0x03 || HMAC</c> under a key and tag of its own
    /// (<c>"ModularCA:KeystoreRowMac:v3"</c>), covering the same fields and then the lowercase hex
    /// next pin. A row without one gets exactly the version 2 MAC.
    /// </summary>
    /// <param name="row">The row as it is to be stored; its pin and entry count must be set.</param>
    /// <param name="secondary">The keystore's secondary passphrase.</param>
    public static byte[] ComputeKeystoreRowMac(ModularCA.Shared.Entities.KeystoreEntryEntity row, string secondary)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (string.IsNullOrEmpty(row.SigningCaSpkiSha256))
            throw new ArgumentException("A keystore row is sealed only with its pin set.", nameof(row));
        if (row.EntryCount is not int entryCount)
            throw new ArgumentException("A keystore row is sealed only with its entry count set.", nameof(row));
        var next = string.IsNullOrEmpty(row.NextSigningCaSpkiSha256) ? null : row.NextSigningCaSpkiSha256.ToLowerInvariant();
        var tag = next == null ? KeystoreRowMacV2DomainTag : KeystoreRowMacV3DomainTag;

        using var ms = new MemoryStream();
        void Field(byte[] bytes)
        {
            Span<byte> length = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            ms.Write(length);
            ms.Write(bytes);
        }
        void Int(int value)
        {
            Span<byte> buffer = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(buffer, value);
            ms.Write(buffer);
        }
        Field(Encoding.ASCII.GetBytes(tag));
        Field(Encoding.UTF8.GetBytes(row.Name ?? string.Empty));
        Field(Encoding.ASCII.GetBytes(row.SigningCaSpkiSha256.ToLowerInvariant()));
        Int(entryCount);
        Field(Encoding.UTF8.GetBytes(row.Salt ?? string.Empty));
        Int(row.ScryptN);
        Int(row.ScryptR);
        Int(row.ScryptP);
        Field(SHA256.HashData(row.Passblob ?? Array.Empty<byte>()));
        if (next != null)
            Field(Encoding.ASCII.GetBytes(next));

        var secBytes = Encoding.UTF8.GetBytes(secondary ?? string.Empty);
        byte[]? key = null;
        try
        {
            key = HKDF.DeriveKey(HashAlgorithmName.SHA256, secBytes, 32, Array.Empty<byte>(), Encoding.ASCII.GetBytes(tag));
            var mac = new byte[1 + 32];
            mac[0] = next == null ? PinMacV2Prefix : PinMacV3Prefix;
            HMACSHA256.HashData(key, ms.ToArray()).CopyTo(mac, 1);
            return mac;
        }
        finally
        {
            if (key != null) CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(secBytes);
        }
    }

    /// <summary>
    /// Which pin MAC version <paramref name="row"/> carries and verifies under
    /// <paramref name="secondary"/>: 1, 2 or 3, or 0 when it does not match. 32 bytes is a version 1
    /// MAC (<see cref="ComputeLegacySpkiPinMac"/>), 33 bytes starting with
    /// <see cref="PinMacV2Prefix"/> a version 2 one and with <see cref="PinMacV3Prefix"/> a
    /// version 3 one (<see cref="ComputeKeystoreRowMac"/>); any other form is a
    /// <see cref="SecurityException"/>. A next pin counts only under version 3: a row that
    /// carries one under an earlier MAC does not match, and neither does a version 3 MAC on a row
    /// without one. The row's pin and MAC must be set.
    /// </summary>
    private static int PinMacVersion(ModularCA.Shared.Entities.KeystoreEntryEntity row, string secondary)
    {
        var stored = row.SigningCaSpkiSha256Mac!;
        var hasNext = !string.IsNullOrEmpty(row.NextSigningCaSpkiSha256);
        byte[] expected;
        int version;
        if (stored.Length == 32)
        {
            if (hasNext)
                return 0;
            expected = ComputeLegacySpkiPinMac(row.SigningCaSpkiSha256!, secondary);
            version = 1;
        }
        else if (stored.Length == 33 && (stored[0] == PinMacV2Prefix || stored[0] == PinMacV3Prefix))
        {
            version = stored[0] == PinMacV2Prefix ? 2 : 3;
            if (row.EntryCount == null || hasNext != (version == 3))
                return 0; // the MAC covers the count, and version 3 exactly the next pin; a row that differs was altered
            expected = ComputeKeystoreRowMac(row, secondary);
        }
        else
        {
            throw new SecurityException(
                $"Keystore '{row.Name}': the SPKI pin MAC has a form no build writes ({stored.Length} bytes). Refusing to load the keystore.");
        }

        try
        {
            return CryptographicOperations.FixedTimeEquals(expected, stored) ? version : 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    /// <summary>
    /// Throws for a pin MAC that does not match. The two causes are told apart before anything
    /// is recorded: when the secondary passphrase does not open the row's wrapped main passphrase
    /// either, the secondary is the wrong one (or the row is damaged) and a
    /// <see cref="CryptographicException"/> says so, which the audit records as an unlock failure;
    /// when it does open it, the row was altered and a <see cref="SecurityException"/>
    /// "SPKI pin MAC mismatch" is thrown, recorded as tampering. The probe costs one scrypt
    /// derivation and runs only on a mismatch; a row whose scrypt cost is above the 1 GiB ceiling
    /// is not probed (its cost is not authenticated) and the loader's
    /// <see cref="InvalidDataException"/> is thrown instead.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void ThrowPinMacMismatch(ModularCADbContext db, string keystoreName, string secondary)
    {
        if (!SecondaryOpensRow(db, keystoreName, secondary))
            throw new CryptographicException(
                $"Keystore '{keystoreName}': the secondary passphrase does not open its Keystores row, so it is not the one this keystore "
                + "was made with, or the row is damaged. Check MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE or keystore.yaml. Refusing to load the keystore.");
        throw new SecurityException(
            $"Keystore '{keystoreName}': SPKI pin MAC mismatch. The secondary passphrase opens the keystore's row, so the stored pin, "
            + "its MAC or another field it covers has been altered, or the row belongs to another keystore. Refusing to load the keystore.");
    }

    /// <summary>
    /// Whether <paramref name="secondary"/> unwraps the main passphrase in the keystore's
    /// <c>Keystores</c> row. The unwrapped bytes are zeroed at once. A row whose scrypt
    /// parameters or wrapped passphrase are malformed throws <see cref="InvalidDataException"/>.
    /// </summary>
    private static bool SecondaryOpensRow(ModularCADbContext db, string keystoreName, string secondary)
    {
        try
        {
            var main = KeystoreDbPassphraseLoader.RetrieveFromDatabase(db, keystoreName, secondary);
            CryptographicOperations.ZeroMemory(main);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>
    /// Records <paramref name="entryCount"/> on the keystore's row and seals it with the version 2
    /// MAC, after a file with that many entries has verified and loaded, or has been written and
    /// verified. That covers every append, a version 1 row's first load (the signer holds the
    /// secondary, so the upgrade needs no operator), a row from before the count, and a row whose
    /// count is behind its file because a write stopped between the two. The tracked row is
    /// verified again first, so only a MAC that still verifies is replaced. A database that
    /// refuses the write leaves the row as it was, with a warning; the next load tries again, and
    /// the keystore that loaded is still used. An authenticated count (version 2 or later) is never
    /// lowered unless <paramref name="rewrite"/> says the caller means it: a load or an append that
    /// ran beside a later append would otherwise undo the rollback protection that append recorded.
    /// The row is then left as it is, with a warning.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="keystoreName">The keystore's name, as its row carries it.</param>
    /// <param name="secondary">The keystore's secondary passphrase.</param>
    /// <param name="entryCount">The entries of the file that verified.</param>
    /// <param name="rewrite">Whether the file was deliberately rewritten with fewer entries, so the count may go down.</param>
    internal static void SealRow(ModularCADbContext db, string keystoreName, string secondary, int entryCount, bool rewrite = false)
    {
        var row = db.Keystores.First(k => k.Name == keystoreName);
        var version = PinMacVersion(row, secondary);
        if (version == 0)
            ThrowPinMacMismatch(db, keystoreName, secondary);
        if (!rewrite && version >= 2 && row.EntryCount is int recorded && entryCount < recorded)
        {
            Console.Error.WriteLine($"[WARNING] '{keystoreName}': its row records {recorded} entries and a file of {entryCount} was offered to seal it; "
                + "the count is not lowered.");
            return;
        }
        var (previousMac, previousCount) = (row.SigningCaSpkiSha256Mac, row.EntryCount);
        row.EntryCount = entryCount;
        row.SigningCaSpkiSha256Mac = ComputeKeystoreRowMac(row, secondary);
        try
        {
            db.SaveChanges();
            if (version < 2)
                Console.WriteLine($"[KEYSTORE] '{keystoreName}': its pin MAC was rewritten as version 2, bound to the keystore's name and its count of {entryCount} entries.");
        }
        catch (DbUpdateException ex)
        {
            row.SigningCaSpkiSha256Mac = previousMac;
            row.EntryCount = previousCount;
            db.Entry(row).State = EntityState.Unchanged;
            Console.Error.WriteLine($"[WARNING] '{keystoreName}': its entry count and pin MAC could not be stored ({ex.GetBaseException().Message}); the next load tries again.");
        }
    }


    /// <summary>
    /// Matches private keys with their corresponding public certificates by comparing public key
    /// material (<see cref="ModularCA.Shared.Utils.PublicKeyEquality.Same"/>). A certificate
    /// whose key is not among <paramref name="privateKeys"/> gets no pair.
    /// </summary>
    /// <remarks>
    /// The comparison used to be BouncyCastle's <c>Equals</c>, which for an Ed25519, Ed448,
    /// ML-DSA or SLH-DSA key is true against any other public key. Such a certificate was paired
    /// with the first private key in the keystore, whatever its type, so after a restart a CA
    /// with one of those keys either could not sign or signed with another CA's key.
    /// </remarks>
    internal static List<CertWithKey> MatchCertsWithKeys(List<CertKey> privateKeys, List<X509Certificate> publicCerts)
    {
        var matches = new List<CertWithKey>();

        foreach (var cert in publicCerts)
        {
            var certPublicKey = KeyCodec.PublicKeyOf(cert);

            foreach (var key in privateKeys)
            {
                try
                {
                    var derivedPublic = GetPublicFromPrivate(key.PrivateKey);

                    if (ModularCA.Shared.Utils.PublicKeyEquality.Same(certPublicKey, derivedPublic))
                    {
                        matches.Add(new CertWithKey(cert, key.PrivateKey));
                        break;
                    }
                }
                catch { /* key type mismatch – skip */ }
            }
        }

        return matches;
    }

    /// <summary>
    /// Derives the public key from a private key for supported algorithm types. Internal so the
    /// signer can pair imported key material with its certificate the same way the loader pairs
    /// keystore entries.
    /// </summary>
    internal static AsymmetricKeyParameter GetPublicFromPrivate(AsymmetricKeyParameter privateKey)
    {
        if (!privateKey.IsPrivate)
            throw new ArgumentException("Key is not a private key");

        return privateKey switch
        {
            RsaPrivateCrtKeyParameters rsa => new RsaKeyParameters(false, rsa.Modulus, rsa.PublicExponent),
            ECPrivateKeyParameters ec => new ECPublicKeyParameters(ec.AlgorithmName, ec.Parameters.G.Multiply(ec.D), ec.Parameters),
            Ed25519PrivateKeyParameters ed25519 => ed25519.GeneratePublicKey(),
            Ed448PrivateKeyParameters ed448 => ed448.GeneratePublicKey(),
            MLDsaPrivateKeyParameters mlDsa => mlDsa.GetPublicKey(),
            SlhDsaPrivateKeyParameters slhDsa => slhDsa.GetPublicKey(),
            CompositeMlDsaPrivateKey composite => composite.PublicKey,
            _ => throw new NotSupportedException($"Unsupported key type: {privateKey.GetType().Name}")
        };
    }

    /// <summary>
    /// Exports an X.509 certificate to PEM format.
    /// </summary>
    public static string ExportCertificateToPem(X509Certificate cert)
    {
        using var sw = new StringWriter();
        var pemWriter = new Org.BouncyCastle.OpenSsl.PemWriter(sw);
        pemWriter.WriteObject(cert);
        pemWriter.Writer.Flush();
        return sw.ToString();
    }

    /// <summary>
    /// Exports a private key to PEM format.
    /// </summary>
    public static string ExportPrivateKeyToPem(AsymmetricKeyParameter privateKey)
    {
        using var sw = new StringWriter();
        var pemWriter = new Org.BouncyCastle.OpenSsl.PemWriter(sw);
        pemWriter.WriteObject(privateKey);
        pemWriter.Writer.Flush();
        return sw.ToString();
    }

    /// <summary>
    /// Verifies the single file-level signature against the pinned signer SPKI: only that exact
    /// CA is accepted, so new CAs in the database cannot silently become valid keystore signers.
    /// The pin is required; there is no search over every CA in the database any more.
    /// </summary>
    private static void VerifyFileSignature(KeystoreFile keystore, ModularCADbContext db, string expectedSpkiSha256Hex)
    {
        if (FindValidSigner(FileSignatureInput(keystore), keystore.FileSignature!, db, expectedSpkiSha256Hex) == null)
            throw new SecurityException("File signature is invalid for the pinned keystore-signing CA");

        Console.WriteLine("Keystore file-level signature verified.");
    }

    /// <summary>The bytes a keystore's file-level signature covers, rebuilt from the parsed file.</summary>
    private static byte[] FileSignatureInput(KeystoreFile keystore)
        => SerializeKeystoreData(
            Convert.FromBase64String(keystore.ScryptSalt),
            new KeystoreFileWriter.ScryptParams(keystore.ScryptN, keystore.ScryptR, keystore.ScryptP),
            keystore.Entries.Select(e =>
                new KeystoreFileWriter.EncryptedEntry(e.Nonce, e.Ciphertext, e.Tag, e.Signature)
            ).ToList(),
            keystore.FormatVersion
        );

    /// <summary>
    /// Public entry point for callers that need to parse+verify a keystore file against the
    /// pinned signing CA. Used by the Unlocker CLI and the backup-restore flow to reject
    /// substituted or unsigned files before any plaintext key material is exposed. Only the
    /// exact SPKI <paramref name="expectedSpkiSha256Hex"/> is accepted as a valid signer.
    /// </summary>
    /// <param name="keystorePath">Absolute path to the keystore file.</param>
    /// <param name="db">Database context used to look up candidate CA certificates.</param>
    /// <param name="expectedSpkiSha256Hex">The pinned SPKI hex, ideally from <see cref="LoadVerifiedPinnedSpki"/>; null or empty is a <see cref="SecurityException"/>.</param>
    /// <exception cref="SecurityException">Thrown if no pin is given or no valid signer is found.</exception>
    public static void VerifyKeystoreFileSignature(
        string keystorePath,
        ModularCADbContext db,
        string expectedSpkiSha256Hex)
    {
        var keystore = KeystoreFileParser.Parse(keystorePath);
        VerifyFileSignature(keystore, db, expectedSpkiSha256Hex);
    }

    /// <summary>
    /// Verifies the file-level signature of a keystore that has ALREADY been parsed, against the
    /// pinned SPKI <paramref name="expectedSpkiSha256Hex"/>, which is required.
    /// </summary>
    /// <remarks>
    /// Prefer this over the path-based overload whenever the caller is going on to use the
    /// parsed object. Verifying by path re-reads the file, so the bytes that were checked are
    /// not the bytes that get used — a time-of-check/time-of-use gap an attacker who can write
    /// to the keystore path can drive by swapping the file between the two reads. That is
    /// precisely the threat the break-glass Unlocker's signature check exists to counter.
    /// </remarks>
    public static void VerifyKeystoreFileSignature(
        KeystoreFile keystore,
        ModularCADbContext db,
        string expectedSpkiSha256Hex)
    {
        VerifyFileSignature(keystore, db, expectedSpkiSha256Hex);
    }

    /// <summary>
    /// Public wrapper around <see cref="LoadPinnedSignerSpki"/> for callers that only need to
    /// choose among signers they already hold, such as which system signer re-signs a file.
    /// The pin is NOT authenticated; anything that verifies a keystore with it must use
    /// <see cref="LoadVerifiedPinnedSpki"/> instead. Returns null when the row is missing or the
    /// column was never populated, and throws when the database cannot be read.
    /// </summary>
    public static string? GetPinnedSignerSpki(ModularCADbContext db, string keystoreName)
    {
        return LoadPinnedSignerSpki(db, keystoreName);
    }

    /// <summary>
    /// Stores the pin and its MAC for <c>Keystores</c> rows that lack either: a row with no pin
    /// (<c>SigningCaSpkiSha256</c>) or a pin with no MAC. Every bootstrap from 0.1.0 on writes
    /// both, so this repairs a row from before them or one put back by hand; the loaders refuse
    /// such a row and name this command (<see cref="BackfillCommand"/>).
    /// <para>
    /// For each such row the matching file in <paramref name="keystoresDir"/> is parsed and the
    /// CA that signed it is found: against the stored pin when the row has one, otherwise by the
    /// search over every CA in the database (<see cref="FindAnyCaSigner"/>), which runs here and
    /// nowhere else. A CA other than the one the authenticated rows are pinned to is refused.
    /// The row's wrapped main passphrase must then open the file and every entry signature must
    /// verify, so only a row and file that belong together are sealed. Nothing is written for a
    /// row whose secondary passphrase cannot be resolved: a pin without its MAC is the state
    /// this repairs, not one it may leave behind.
    /// </para>
    /// </summary>
    /// <param name="db">Database context for reading/updating <c>Keystores</c>.</param>
    /// <param name="keystoresDir">Directory containing the keystore files by name.</param>
    /// <param name="persist">Whether to save the rows; false reports what would be stored.</param>
    /// <param name="secondaryPassphraseResolver">
    /// Resolves the secondary passphrase for a keystore name, or returns null when it cannot.
    /// Required: without it no MAC can be computed and the backfill refuses to run.
    /// </param>
    /// <returns>A report describing which rows were backfilled, skipped, or failed.</returns>
    public static KeystoreBackfillReport BackfillPinnedSpki(ModularCADbContext db, string keystoresDir, bool persist,
        Func<string, string?> secondaryPassphraseResolver)
    {
        ArgumentNullException.ThrowIfNull(secondaryPassphraseResolver);
        var report = new KeystoreBackfillReport();
        var allRows = db.Keystores.ToList();

        // The pins that already authenticate. Every product keystore is pinned to the one
        // system signer, so a backfilled pin must be that signer too.
        var authenticatedPins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in allRows.Where(r => !string.IsNullOrEmpty(r.SigningCaSpkiSha256) && r.SigningCaSpkiSha256Mac is { Length: > 0 }))
        {
            var secondary = secondaryPassphraseResolver(row.Name);
            if (!string.IsNullOrEmpty(secondary) && PinMacMatches(row, secondary))
                authenticatedPins.Add(row.SigningCaSpkiSha256!.ToLowerInvariant());
        }

        foreach (var row in allRows.Where(r => string.IsNullOrEmpty(r.SigningCaSpkiSha256) || r.SigningCaSpkiSha256Mac is not { Length: > 0 }))
        {
            try
            {
                var path = Path.Combine(keystoresDir, row.Name);
                if (!File.Exists(path))
                {
                    report.Skipped.Add($"{row.Name} (file not found at {path})");
                    continue;
                }
                var secondary = secondaryPassphraseResolver(row.Name);
                if (string.IsNullOrEmpty(secondary))
                {
                    report.Failed.Add($"{row.Name} (its secondary passphrase could not be resolved, so no MAC can be written; nothing was written)");
                    continue;
                }

                var keystore = KeystoreFileParser.Parse(path);
                var data = FileSignatureInput(keystore);
                var storedPin = row.SigningCaSpkiSha256;
                var signer = string.IsNullOrEmpty(storedPin)
                    ? FindAnyCaSigner(data, keystore.FileSignature!, db)
                    : FindValidSigner(data, keystore.FileSignature!, db, storedPin);
                if (signer == null)
                {
                    report.Failed.Add(string.IsNullOrEmpty(storedPin)
                        ? $"{row.Name} (no CA in the database verifies the file signature)"
                        : $"{row.Name} (the file signature does not verify against the stored pin {storedPin})");
                    continue;
                }
                var spkiHex = ComputeSpkiSha256Hex(signer);
                if (authenticatedPins.Count > 0 && !authenticatedPins.Contains(spkiHex))
                {
                    report.Failed.Add($"{row.Name} (signed by {signer.SubjectDN} [{spkiHex}], but the other keystores are pinned to "
                        + $"{string.Join(", ", authenticatedPins)}; nothing was written)");
                    continue;
                }

                // The row's wrapped passphrase must open this file, and every entry must verify.
                var mainBytes = KeystoreDbPassphraseLoader.RetrieveFromDatabase(db, row.Name, secondary);
                byte[]? fileKey = null;
                try
                {
                    fileKey = ScryptKeyDeriver.DeriveFileKey(mainBytes, secondary, keystore);
                    DecryptEntries(keystore, fileKey, db, spkiHex, verifyEntrySignatures: true, (_, _) => { });
                }
                finally
                {
                    if (fileKey != null) CryptographicOperations.ZeroMemory(fileKey);
                    CryptographicOperations.ZeroMemory(mainBytes);
                }

                row.SigningCaSpkiSha256 = spkiHex;
                row.EntryCount = keystore.Entries.Count;
                row.NextSigningCaSpkiSha256 = null;
                row.SigningCaSpkiSha256Mac = ComputeKeystoreRowMac(row, secondary);
                report.Backfilled.Add($"{row.Name} -> {spkiHex} (signed by {signer.SubjectDN}; {keystore.Entries.Count} entries verified; MAC written)");
            }
            catch (Exception ex)
            {
                report.Failed.Add($"{row.Name} ({ex.GetType().Name}: {ex.Message})");
            }
        }

        if (report.Backfilled.Count > 0 && persist)
            db.SaveChanges();
        return report;
    }

    /// <summary>
    /// Whether the row's scrypt cost (N, r, p) is authenticated: its pin MAC is version 2 or
    /// later, which covers them, and verifies under <paramref name="secondary"/>. False for a
    /// version 1 MAC, which covers the pin alone, for a row with no pin or MAC, and for a MAC of
    /// a form no build writes.
    /// </summary>
    /// <param name="row">The keystore's row.</param>
    /// <param name="secondary">The keystore's secondary passphrase.</param>
    internal static bool RowCostIsAuthenticated(ModularCA.Shared.Entities.KeystoreEntryEntity row, string secondary)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (string.IsNullOrEmpty(row.SigningCaSpkiSha256) || row.SigningCaSpkiSha256Mac is not { Length: > 0 })
            return false;
        try
        {
            return PinMacVersion(row, secondary) >= 2;
        }
        catch (SecurityException)
        {
            return false;
        }
    }

    /// <summary>Whether the pin MAC stored on <paramref name="row"/>, of either version, verifies under <paramref name="secondary"/>.</summary>
    private static bool PinMacMatches(ModularCA.Shared.Entities.KeystoreEntryEntity row, string secondary)
    {
        try
        {
            return PinMacVersion(row, secondary) != 0;
        }
        catch (SecurityException)
        {
            return false; // a MAC of no known form authenticates nothing
        }
    }

    /// <summary>
    /// Result of a <see cref="BackfillPinnedSpki"/> run. Exposed to the caller so
    /// admin tooling and startup diagnostics can print a human-readable summary.
    /// </summary>
    public sealed class KeystoreBackfillReport
    {
        public List<string> Backfilled { get; } = new();
        public List<string> Skipped { get; } = new();
        public List<string> Failed { get; } = new();
    }

    /// <summary>
    /// Serializes the keystore header, scrypt parameters, and all encrypted entries (including per-entry signatures)
    /// into a byte array suitable for computing the file-level signature.
    /// The format-version byte in the serialized magic must match the version
    /// on disk so signature verification lines up across v2 and v3 keystores.
    /// </summary>
    private static byte[] SerializeKeystoreData(byte[] salt, KeystoreFileWriter.ScryptParams scrypt, List<KeystoreFileWriter.EncryptedEntry> entries, int formatVersion = KeystoreFileWriter.CurrentFormatVersion)
    {
        using var ms = new MemoryStream();
        using var writer = new BinaryWriter(ms);

        var magic = formatVersion switch
        {
            2 => "MCAKSTR\x02",
            3 => "MCAKSTR\x03",
            4 => "MCAKSTR\x04",
            _ => throw new InvalidOperationException($"Unsupported keystore format version {formatVersion}")
        };
        writer.Write(Encoding.ASCII.GetBytes(magic));
        writer.Write((ushort)salt.Length);
        writer.Write(salt);
        writer.Write(scrypt.N);
        writer.Write(scrypt.R);
        writer.Write(scrypt.P);
        writer.Write(entries.Count);

        foreach (var entry in entries)
        {
            writer.Write(entry.Nonce.Length);
            writer.Write(entry.Nonce);
            writer.Write(entry.Ciphertext.Length);
            writer.Write(entry.Ciphertext);
            writer.Write(entry.Tag.Length);
            writer.Write(entry.Tag);
            KeystoreSignatureBlock.Write(writer, entry.Signature);
        }

        return ms.ToArray();
    }

    /// <summary>
    /// Signs the given data using the specified private key, selecting the appropriate signature algorithm.
    /// </summary>
    private static byte[] SignData(byte[] data, AsymmetricKeyParameter privateKey)
    {
        var signer = CreateSignerForKey(privateKey);
        signer.Init(true, privateKey);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    /// <summary>
    /// Creates the appropriate ISigner instance for the given key type (RSA-PSS, ECDSA, Ed25519, Ed448, ML-DSA, SLH-DSA).
    /// </summary>
    private static ISigner CreateSignerForKey(AsymmetricKeyParameter key)
    {
        return key switch
        {
            RsaPrivateCrtKeyParameters or RsaKeyParameters =>
                new PssSigner(new RsaEngine(), new Sha256Digest(), 20),
            ECPrivateKeyParameters or ECPublicKeyParameters =>
                new DsaDigestSigner(new ECDsaSigner(), new Sha256Digest()),
            Ed25519PrivateKeyParameters or Ed25519PublicKeyParameters =>
                new Ed25519Signer(),
            Ed448PrivateKeyParameters or Ed448PublicKeyParameters =>
                new Ed448Signer([]),
            MLDsaKeyParameters mlDsa =>
                new MLDsaSigner(mlDsa.Parameters, false),
            SlhDsaKeyParameters slhDsa =>
                new SlhDsaSigner(slhDsa.Parameters, false),
            _ => throw new NotSupportedException($"Unsupported key type for signing: {key.GetType().Name}")
        };
    }

    /// <summary>
    /// Serializes entry data (nonce, ciphertext, tag) without signatures for use as the signing input.
    /// </summary>
    private static byte[] SerializeEntryWithoutSignatures(byte[] nonce, byte[] ciphertext, byte[] tag)
    {
        using var ms = new MemoryStream();
        using var writer = new BinaryWriter(ms);

        // Match the format in WriteEntireKeystore
        writer.Write(nonce.Length);
        writer.Write(nonce);

        writer.Write(ciphertext.Length);
        writer.Write(ciphertext);

        writer.Write(tag.Length);
        writer.Write(tag);

        return ms.ToArray();
    }



    /// <summary>
    /// Appends a new entry to an existing keystore file at runtime. Delegates to
    /// <see cref="AppendEntries"/> with a one-element batch.
    /// </summary>
    public static KeystoreSaveResult AppendEntry(
        string keystorePath,
        string yamlPath,
        string keystoreName,
        byte[] newPayload,
        AsymmetricKeyParameter signer,
        ModularCADbContext db)
    {
        return AppendEntries(keystorePath, yamlPath, keystoreName, new[] { newPayload }, signer, db);
    }

    /// <summary>
    /// Appends one or more new entries to an existing keystore file at runtime. Loads the existing file,
    /// decrypts all entries, adds the new ones, and rewrites the entire file with fresh signatures.
    /// Acquires a process-wide <see cref="SemaphoreSlim"/> keyed on the absolute keystore
    /// path so concurrent callers serialize cleanly; zeros the decrypted plaintext buffers with
    /// <see cref="CryptographicOperations.ZeroMemory(Span{byte})"/> before returning; writes via
    /// the atomic-rename path in <see cref="KeystoreFileWriter.WriteEntireKeystore"/> so a crash
    /// mid-write preserves the prior <c>.bak</c> file for recovery. Also verifies the new file
    /// parses and its file-level signature validates before the lock is released.
    /// </summary>
    public static KeystoreSaveResult AppendEntries(
        string keystorePath,
        string yamlPath,
        string keystoreName,
        IReadOnlyCollection<byte[]> newPayloads,
        AsymmetricKeyParameter signer,
        ModularCADbContext db)
    {
        if (newPayloads == null || newPayloads.Count == 0)
            throw new ArgumentException("At least one payload must be supplied.", nameof(newPayloads));

        var fileLock = GetFileLock(keystorePath);
        fileLock.Wait();
        try
        {
            try
            {
                return AppendEntriesInner(keystorePath, yamlPath, keystoreName, newPayloads, signer, db);
            }
            catch (SecurityException ex)
            {
                var action = ex.Message.Contains("SPKI pin MAC", StringComparison.OrdinalIgnoreCase)
                    ? AuditActionType.KeystorePinMacFailed
                    : AuditActionType.KeystoreSignatureFailed;
                EmitKeystoreAudit(action, keystoreName, success: false, detail: ex.Message);
                throw;
            }
        }
        finally
        {
            fileLock.Release();
        }
    }

    /// <summary>
    /// Appends entries to a keystore that is created the first time something is written to it,
    /// which is how <c>ssh-ca.keystore</c> comes to exist: an install with no SSH CA has neither
    /// the file nor its <c>Keystores</c> row. With both present the entries are appended as
    /// <see cref="AppendEntries"/> appends them, except that the pin and its MAC must exist and
    /// the pin must be <paramref name="signerSpkiSha256Hex"/>, checked before anything is
    /// written. With neither present the file is created under a random main passphrase
    /// generated here, and its row is written with its own salt, scrypt parameters, wrapped main
    /// passphrase, pin, entry count and version 2 pin MAC. One without the other is refused with an
    /// <see cref="InvalidOperationException"/> and nothing is written: a file with no row cannot
    /// be read, and a row with no file means keys have gone missing.
    /// </summary>
    /// <param name="keystorePath">The keystore file.</param>
    /// <param name="yamlPath">The keystore configuration file the secondary passphrase falls back to.</param>
    /// <param name="keystoreName">The keystore's name, as its <c>Keystores</c> row carries it.</param>
    /// <param name="newPayloads">The entries to add.</param>
    /// <param name="signer">The private key of the system signer that signs the file.</param>
    /// <param name="signerSpkiSha256Hex">The SPKI SHA-256 of <paramref name="signer"/>'s certificate: the pin a new file gets, and the pin an existing file must have.</param>
    /// <param name="db">The application database.</param>
    internal static KeystoreSaveResult AppendOrCreateEntries(
        string keystorePath,
        string yamlPath,
        string keystoreName,
        IReadOnlyCollection<byte[]> newPayloads,
        AsymmetricKeyParameter signer,
        string signerSpkiSha256Hex,
        ModularCADbContext db)
    {
        if (newPayloads == null || newPayloads.Count == 0)
            throw new ArgumentException("At least one payload must be supplied.", nameof(newPayloads));
        ArgumentException.ThrowIfNullOrEmpty(signerSpkiSha256Hex);

        var fileLock = GetFileLock(keystorePath);
        fileLock.Wait();
        try
        {
            try
            {
                var hasRow = db.Keystores.AsNoTracking().Any(k => k.Name == keystoreName);
                CompleteInterruptedCreation(keystorePath, hasRow);
                var hasFile = File.Exists(keystorePath);
                if (hasFile && !hasRow)
                    throw new InvalidOperationException(
                        $"'{keystorePath}' exists, but the database has no Keystores row for '{keystoreName}', so it cannot be read or extended. "
                        + "Move the file aside if the database is the one you mean to run, or restore the database the file belongs to. Nothing was written.");
                if (!hasFile && hasRow)
                    throw new InvalidOperationException(
                        $"The database records the keystore '{keystoreName}', but '{keystorePath}' is missing. Restore the file; a new one is not started over keys that are gone. Nothing was written.");

                return hasFile
                    ? AppendEntriesInner(keystorePath, yamlPath, keystoreName, newPayloads, signer, db, signerSpkiSha256Hex)
                    : CreateKeystoreInner(keystorePath, yamlPath, keystoreName, newPayloads, signer, signerSpkiSha256Hex, db);
            }
            catch (SecurityException ex)
            {
                var action = ex.Message.Contains("SPKI pin MAC", StringComparison.OrdinalIgnoreCase)
                    ? AuditActionType.KeystorePinMacFailed
                    : AuditActionType.KeystoreSignatureFailed;
                EmitKeystoreAudit(action, keystoreName, success: false, detail: ex.Message);
                throw;
            }
        }
        finally
        {
            fileLock.Release();
        }
    }

    /// <summary>
    /// Creates a keystore file with <paramref name="payloads"/> and its <c>Keystores</c> row.
    /// The main passphrase is 256 random bits, generated here and kept only wrapped under a key
    /// derived from the secondary passphrase, as the bootstrap wraps the other keystores'. The
    /// written file is verified against <paramref name="signerSpkiSha256Hex"/> before the row
    /// pins it, and the file is removed again if the row cannot be written, so a failure leaves
    /// neither. The file takes the security policy's scrypt cost through
    /// <see cref="ApplySecurityPolicyScrypt"/>.
    /// </summary>
    /// <remarks>
    /// The file is written beside its place, as <c>name.creating</c>, and takes its name only
    /// once the row is in the database. A process that stops before the row is written leaves
    /// a staged file nothing loads and the next creation replaces; one that stops after it
    /// leaves a row and a staged file, which the next load or write puts in place
    /// (<see cref="CompleteInterruptedCreation"/>). At no point is there a keystore file under
    /// its own name without its row, which is the state that keeps the signer locked.
    /// </remarks>
    private static KeystoreSaveResult CreateKeystoreInner(
        string keystorePath,
        string yamlPath,
        string keystoreName,
        IReadOnlyCollection<byte[]> payloads,
        AsymmetricKeyParameter signer,
        string signerSpkiSha256Hex,
        ModularCADbContext db)
    {
        var secondary = KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, keystoreName);
        var mainBytes = GenerateMainPassphrase();
        var finalPath = keystorePath;
        keystorePath = finalPath + CreatingSuffix;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(keystorePath))!);
            if (File.Exists(keystorePath))
                File.Delete(keystorePath);
            using var service = new KeystoreService(keystorePath, (byte[])mainBytes.Clone(), secondary, signer);
            ApplySecurityPolicyScrypt(service, db);

            foreach (var payload in payloads)
                service.AddEntry(payload, secondary);

            var result = service.Save();
            try
            {
                VerifyFileSignature(KeystoreFileParser.Parse(keystorePath), db, signerSpkiSha256Hex);

                var wrapParams = new KeystoreFile
                {
                    ScryptSalt = Convert.ToBase64String(result.Salt),
                    ScryptN = result.Params.N,
                    ScryptR = result.Params.R,
                    ScryptP = result.Params.P,
                };
                var kek = ScryptKeyDeriver.DeriveFileKey(KeystorePasswordWrapping.WrapDomainTag, secondary, wrapParams);
                byte[] passblob;
                try
                {
                    var (nonce, ciphertext, tag) = AesGcmEncryptor.Encrypt(mainBytes, kek);
                    passblob = nonce.Concat(ciphertext).Concat(tag).ToArray();
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(kek);
                }

                var newRow = new ModularCA.Shared.Entities.KeystoreEntryEntity
                {
                    Name = keystoreName,
                    Passblob = passblob,
                    Salt = wrapParams.ScryptSalt,
                    ScryptN = wrapParams.ScryptN,
                    ScryptR = wrapParams.ScryptR,
                    ScryptP = wrapParams.ScryptP,
                    CreatedAt = DateTime.UtcNow,
                    Enabled = true,
                    SigningCaSpkiSha256 = signerSpkiSha256Hex.ToLowerInvariant(),
                    EntryCount = result.EntryCount,
                };
                newRow.SigningCaSpkiSha256Mac = ComputeKeystoreRowMac(newRow, secondary);
                db.Keystores.Add(newRow);
                db.SaveChanges();
            }
            catch
            {
                try { File.Delete(keystorePath); } catch { /* a staged file with no row is replaced by the next creation */ }
                throw;
            }

            // The row is written: from here a stop is finished by the next load or write.
            File.Move(keystorePath, finalPath);

            EmitKeystoreAudit(AuditActionType.KeystoreInitialized, keystoreName, success: true,
                detail: $"entries={payloads.Count} format=v{KeystoreFileWriter.CurrentFormatVersion}");
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mainBytes);
        }
    }

    /// <summary>What a keystore file is named while it is being created, after its own name.</summary>
    public const string CreatingSuffix = ".creating";

    /// <summary>
    /// Finishes the creation of a keystore that stopped between writing its <c>Keystores</c> row
    /// and giving its file its name: with the row there, no file under the name and the staged
    /// file beside it, the staged file takes the name. It is then loaded like any other, so it
    /// is verified against the row's pin and opened with the row's passphrase before any key in
    /// it is used. In every other state nothing is touched: a staged file with no row was never
    /// recorded, cannot be opened, and is replaced by the next creation.
    /// </summary>
    /// <param name="keystorePath">The keystore file's own path.</param>
    /// <param name="hasRow">Whether the database has a <c>Keystores</c> row for the keystore.</param>
    internal static void CompleteInterruptedCreation(string keystorePath, bool hasRow)
    {
        var staged = keystorePath + CreatingSuffix;
        if (!hasRow || File.Exists(keystorePath) || !File.Exists(staged))
            return;
        File.Move(staged, keystorePath);
        Console.WriteLine($"[KEYSTORE] The creation of '{Path.GetFileName(keystorePath)}' had stopped after its database row was written; its file was put in place.");
    }

    /// <summary>
    /// A main passphrase for a keystore the signer creates itself: 32 random bytes as 64
    /// lowercase hex characters, in a buffer the caller zeroes.
    /// </summary>
    private static byte[] GenerateMainPassphrase()
    {
        const string hex = "0123456789abcdef";
        Span<byte> raw = stackalloc byte[32];
        RandomNumberGenerator.Fill(raw);
        var text = new byte[raw.Length * 2];
        for (var i = 0; i < raw.Length; i++)
        {
            text[2 * i] = (byte)hex[raw[i] >> 4];
            text[2 * i + 1] = (byte)hex[raw[i] & 0x0F];
        }
        CryptographicOperations.ZeroMemory(raw);
        return text;
    }

    /// <summary>
    /// The body of <see cref="AppendEntries"/> and of an append through
    /// <see cref="AppendOrCreateEntries"/>, run under the file's lock: authenticates the pin,
    /// verifies and decrypts the existing file, and rewrites it with the new entries at the
    /// security policy's scrypt cost (<see cref="ApplySecurityPolicyScrypt"/>, which refuses a
    /// stored N that is not a power of two before anything is written). The pin and its MAC must
    /// exist and verify (<see cref="LoadVerifiedPinnedSpki"/>), and with
    /// <paramref name="requiredSignerSpkiSha256Hex"/> the pin must be that signer. With
    /// <paramref name="toNextPin"/> the existing file is verified under the current pin and the
    /// new one is written by the row's authenticated next pin, which must be
    /// <paramref name="requiredSignerSpkiSha256Hex"/> (<see cref="ResignForNextSigner"/>).
    /// </summary>
    private static KeystoreSaveResult AppendEntriesInner(
        string keystorePath,
        string yamlPath,
        string keystoreName,
        IReadOnlyCollection<byte[]> newPayloads,
        AsymmetricKeyParameter signer,
        ModularCADbContext db,
        string? requiredSignerSpkiSha256Hex = null,
        bool toNextPin = false)
    {
        {
            // Load existing keystore. Verify the SPKI-pin MAC
            // against the secondary passphrase before trusting the pin at all.
            var secondary = KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, keystoreName);
            var verifiedRow = VerifyKeystoreRow(db, keystoreName, secondary);
            var pinnedSpki = verifiedRow.Pin;
            var writtenPin = pinnedSpki;
            if (toNextPin)
            {
                if (verifiedRow.NextPin == null || !string.Equals(verifiedRow.NextPin, requiredSignerSpkiSha256Hex, StringComparison.OrdinalIgnoreCase))
                    throw new SecurityException(
                        $"Keystore '{keystoreName}' has no next pin for the key offered to re-sign it, so it is not moving to that key. Nothing was written.");
                writtenPin = verifiedRow.NextPin;
            }
            // Re-signing with another key than the pinned one would leave a file that no longer loads.
            else if (requiredSignerSpkiSha256Hex != null && !string.Equals(pinnedSpki, requiredSignerSpkiSha256Hex, StringComparison.OrdinalIgnoreCase))
                throw new SecurityException(
                    $"Keystore '{keystoreName}' is pinned to another signer than the one offered to re-sign it. Nothing was written.");
            var keystore = KeystoreFileParser.Parse(keystorePath);
            RequireNoRollback(verifiedRow, keystore, keystoreName);
            VerifyFileSignature(keystore, db, pinnedSpki);

            var mainBytes = LoadMainPassphraseBytes(db, keystoreName, secondary);
            byte[]? fileKey = null;
            var existingPayloads = new List<byte[]>(keystore.Entries.Count);
            try
            {
                fileKey = ScryptKeyDeriver.DeriveFileKey(mainBytes, secondary, keystore);

                // Decrypt existing entries to get their raw payloads. v4 entries need HKDF-derived
                // per-entry keys; v3 and earlier use the flat file key. Payload buffers are
                // zeroed in the outer finally regardless of success or failure.
                for (int i = 0; i < keystore.Entries.Count; i++)
                {
                    var entry = keystore.Entries[i];
                    byte[]? entryKey = null;
                    try
                    {
                        entryKey = keystore.FormatVersion >= 4 ? DeriveEntryKey(fileKey, i) : fileKey;
                        var decrypted = AesGcmDecryptor.Decrypt(entry.Nonce, entry.Ciphertext, entry.Tag, entryKey);
                        existingPayloads.Add(decrypted);
                    }
                    finally
                    {
                        if (entryKey != null && keystore.FormatVersion >= 4)
                            CryptographicOperations.ZeroMemory(entryKey);
                    }
                }

                // Create a new keystore service with all entries (existing + new). The service
                // takes ownership of a copy of the main bytes and zeros them on Dispose so the
                // passphrase doesn't outlive the critical section.
                using var service = new KeystoreService(keystorePath, (byte[])mainBytes.Clone(), secondary, signer);
                ApplySecurityPolicyScrypt(service, db);

                foreach (var payload in existingPayloads)
                    service.AddEntry(payload, secondary);
                foreach (var payload in newPayloads)
                    service.AddEntry(payload, secondary);

                var result = service.Save();

                // Sanity-check the freshly written file — if it doesn't parse,
                // the previous content is still available at {path}.bak and callers can recover.
                var verify = KeystoreFileParser.Parse(keystorePath);
                VerifyFileSignature(verify, db, writtenPin);
                // The row records the new count only after the file verified, so a stop in
                // between leaves a count behind the file, which the next load catches up.
                SealRow(db, keystoreName, secondary, verify.Entries.Count);

                EmitKeystoreAudit(AuditActionType.KeystoreAppended, keystoreName, success: true,
                    detail: $"added={newPayloads.Count} total={existingPayloads.Count + newPayloads.Count}");

                return result;
            }
            finally
            {
                // Zero every decrypted plaintext buffer before letting it escape to the GC.
                foreach (var buf in existingPayloads)
                {
                    if (buf != null && buf.Length > 0)
                        CryptographicOperations.ZeroMemory(buf);
                }
                if (fileKey != null && fileKey.Length > 0)
                    CryptographicOperations.ZeroMemory(fileKey);
                // Zero the main passphrase bytes before returning.
                CryptographicOperations.ZeroMemory(mainBytes);
            }
        }
    }

    /// <summary>
    /// Sets the scrypt cost of a keystore write to the operator's security policy. With no
    /// policy row, or no table to read it from (an install from before the migration), the
    /// defaults stay. A stored N that is not a power of two is refused with an
    /// <see cref="InvalidOperationException"/> naming the setting, before anything is written:
    /// it used to be accepted on save, and the write then failed inside scrypt with a message
    /// that named neither the setting nor the fix. Only reading the policy is allowed to fail
    /// quietly; a bad value is never swapped for the default silently. A stored cost above the
    /// 1 GiB ceiling (<see cref="ModularCA.Shared.Utils.KeystoreScryptPolicy.MaxMemoryBytes"/>),
    /// saved before the ceiling existed, is still used, with a warning: the ceiling refuses
    /// setting such a cost, and lowering an install's chosen cost behind its back is not this
    /// method's call. The policy is the one row bootstrap seeds, read in key order so that the
    /// query is deterministic (EF warns of a <c>FirstOrDefault</c> without filter or order).
    /// </summary>
    private static void ApplySecurityPolicyScrypt(KeystoreService service, ModularCADbContext db)
    {
        ModularCA.Shared.Entities.SecurityPolicyEntity? policy;
        try
        {
            policy = db.SecurityPolicies.AsNoTracking().OrderBy(p => p.Id).FirstOrDefault();
        }
        catch
        {
            return; // no policy table yet: leave the defaults
        }
        if (policy == null)
            return;

        ModularCA.Shared.Utils.KeystoreScryptPolicy.RequireUsableStoredN(policy.KeystoreScryptN);
        if (ModularCA.Shared.Utils.KeystoreScryptPolicy.ExceedsMemoryCeiling(policy.KeystoreScryptN, policy.KeystoreScryptR))
            Console.Error.WriteLine(
                $"[WARNING] The security policy's keystore scrypt cost (N={policy.KeystoreScryptN}, r={policy.KeystoreScryptR}) needs "
                + $"{ModularCA.Shared.Utils.KeystoreScryptPolicy.MemoryBytes(policy.KeystoreScryptN, policy.KeystoreScryptR) >> 20} MiB per "
                + $"derivation, more than the {ModularCA.Shared.Utils.KeystoreScryptPolicy.MaxMemoryBytes >> 20} MiB a new setting may ask for. "
                + "It was saved before that limit and is still used; lower KeystoreScryptN or KeystoreScryptR to bring it within the limit.");
        service.SetTargetScryptParams(policy.KeystoreScryptN, policy.KeystoreScryptR, policy.KeystoreScryptP);
    }

    /// <summary>
    /// Result of saving a keystore, containing the scrypt salt and parameters used, and how many
    /// entries the file holds, which its <c>Keystores</c> row records (<c>EntryCount</c>).
    /// </summary>
    public record KeystoreSaveResult(byte[] Salt, KeystoreFileWriter.ScryptParams Params)
    {
        /// <summary>How many entries the written file holds.</summary>
        public int EntryCount { get; init; }
    }

    /// <summary>
    /// A pending keystore entry with its target keystore, payload, and secondary password.
    /// </summary>
    public record AddKeystoreEntry(string Keystore, byte[] Payload, string SecondaryPass);

    /// <summary>
    /// Wraps a decrypted private key loaded from the keystore.
    /// </summary>
    internal record CertKey(AsymmetricKeyParameter PrivateKey);

    /// <summary>
    /// Pairs an X.509 certificate with its corresponding private key.
    /// </summary>
    internal record CertWithKey(X509Certificate Cert, AsymmetricKeyParameter PrivateKey);
}
