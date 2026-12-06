using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Keystore.Config;
using ModularCA.Keystore.Crypto;
using ModularCA.Shared.Enums;
using Org.BouncyCastle.Crypto;
using System.Security;

namespace ModularCA.Keystore.Services;

/// <summary>What <see cref="KeystoreService.DesignateNextSigner"/> found and did.</summary>
public enum NextSignerDesignation
{
    /// <summary>Every row now carries the next pin; at least one row was written.</summary>
    Designated,
    /// <summary>Every row already carried the next pin; nothing was written.</summary>
    AlreadyDesignated,
    /// <summary>Every row is already pinned to the new key; the move is complete and nothing was written.</summary>
    AlreadyPromoted,
}

public partial class KeystoreService
{
    /// <summary>
    /// Step B1 of the system key move (<c>docs/plans/ca-rekey-design.md</c>, section 9.1): gives
    /// every <c>Keystores</c> row the next pin <paramref name="nextSpkiSha256Hex"/> and seals it
    /// with the version 3 MAC, in one database save, under the file lock of every keystore so no
    /// append seals a row in between. From then on a loader accepts a file signed by either key.
    /// Every row's MAC must verify first and its pin must be <paramref name="currentSpkiSha256Hex"/>;
    /// a row already carrying this next pin is left as it is, a row already pinned to the new key
    /// with no next pin counts as moved, and a row with another next pin, another pin or no entry
    /// count is a <see cref="SecurityException"/> before anything is written. Repeating it is safe.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="yamlPath">The keystore configuration file, for each keystore's secondary passphrase.</param>
    /// <param name="keystoresDirectory">The directory holding the keystore files, for their locks.</param>
    /// <param name="currentSpkiSha256Hex">The pin every row has now.</param>
    /// <param name="nextSpkiSha256Hex">The new system key's SPKI SHA-256.</param>
    public static NextSignerDesignation DesignateNextSigner(ModularCADbContext db, string yamlPath, string keystoresDirectory,
        string currentSpkiSha256Hex, string nextSpkiSha256Hex)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentException.ThrowIfNullOrEmpty(currentSpkiSha256Hex);
        ArgumentException.ThrowIfNullOrEmpty(nextSpkiSha256Hex);
        var current = currentSpkiSha256Hex.ToLowerInvariant();
        var next = nextSpkiSha256Hex.ToLowerInvariant();
        if (current == next)
            throw new ArgumentException("The next system key is the key pinned now.", nameof(nextSpkiSha256Hex));

        var names = db.Keystores.AsNoTracking().Select(k => k.Name).ToList().Order(StringComparer.Ordinal).ToList();
        var locks = names.Select(n => GetFileLock(Path.Combine(keystoresDirectory, n))).ToList();
        foreach (var l in locks)
            l.Wait();
        try
        {
            var rows = db.Keystores.ToList();
            if (rows.Count == 0)
                throw new SecurityException("The database has no Keystores row, so there is nothing to move to the new system key.");
            var changed = new List<string>();
            var promoted = 0;
            foreach (var row in rows)
            {
                var secondary = KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, row.Name);
                RequireAuthenticatedPin(true, row.SigningCaSpkiSha256, row.SigningCaSpkiSha256Mac, row.Name);
                if (PinMacVersion(row, secondary) == 0)
                    ThrowPinMacMismatch(db, row.Name, secondary);
                var pin = row.SigningCaSpkiSha256!.ToLowerInvariant();
                var rowNext = row.NextSigningCaSpkiSha256?.ToLowerInvariant();
                if (rowNext == null && pin == next)
                {
                    promoted++;
                    continue;
                }
                if (pin != current)
                    throw new SecurityException($"Keystore '{row.Name}' is pinned to another key than the system key in force, so the system key cannot move. Nothing was written.");
                if (rowNext == next)
                    continue;
                if (rowNext != null)
                    throw new SecurityException($"Keystore '{row.Name}' is already moving to another system key. Nothing was written.");
                if (row.EntryCount == null)
                    throw new SecurityException($"Keystore '{row.Name}' records no entry count yet; restart the signer once so it is recorded, then try again. Nothing was written.");
                row.NextSigningCaSpkiSha256 = next;
                row.SigningCaSpkiSha256Mac = ComputeKeystoreRowMac(row, secondary);
                changed.Add(row.Name);
            }
            if (promoted == rows.Count)
                return NextSignerDesignation.AlreadyPromoted;
            if (promoted > 0)
                throw new SecurityException("Some keystores are pinned to the new system key and others to the earlier one. Nothing was written.");
            if (changed.Count == 0)
                return NextSignerDesignation.AlreadyDesignated;
            db.SaveChanges();
            foreach (var name in changed)
                EmitKeystoreAudit(AuditActionType.KeystoreKeyReplaced, name, success: true, detail: $"next system key designated: pin {current} -> next {next}");
            return NextSignerDesignation.Designated;
        }
        finally
        {
            foreach (var l in locks)
                l.Release();
        }
    }

    /// <summary>
    /// The next pin of keystore <paramref name="keystoreName"/>, authenticated by its version 3
    /// MAC, or null when the row has none (no move under way). Throws as a load does for a row
    /// whose MAC does not verify.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="yamlPath">The keystore configuration file.</param>
    /// <param name="keystoreName">The keystore's name.</param>
    public static string? LoadVerifiedNextPin(ModularCADbContext db, string yamlPath, string keystoreName)
        => VerifyKeystoreRow(db, keystoreName, KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, keystoreName)).NextPin;

    /// <summary>
    /// The next pin the system keystore's row carries, unauthenticated, for display only (the
    /// console's notice that a system key move waits for the signer's restart). Null when there
    /// is none or the row is missing.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="keystoreName">The keystore's name.</param>
    public static string? GetNextSignerSpki(ModularCADbContext db, string keystoreName)
        => db.Keystores.AsNoTracking().Where(k => k.Name == keystoreName).Select(k => k.NextSigningCaSpkiSha256).FirstOrDefault();

    /// <summary>
    /// Step B2 for one file: rewrites keystore <paramref name="keystoreName"/> signed by the new
    /// system key <paramref name="signer"/>, with <paramref name="newPayloads"/> appended, by the
    /// atomic replace every append uses (the earlier file kept as <c>.bak</c>), after verifying
    /// the existing file under the current pin; the new file is verified under the row's
    /// authenticated next pin, which must be <paramref name="nextSpkiSha256Hex"/>, before the row
    /// records its count. Returns false and writes nothing when the file is already signed by the
    /// new key (a start that stopped after writing it) or the row is already pinned to it.
    /// </summary>
    /// <param name="keystorePath">The keystore file.</param>
    /// <param name="yamlPath">The keystore configuration file.</param>
    /// <param name="keystoreName">The keystore's name.</param>
    /// <param name="newPayloads">Entries to append in the same write; may be empty.</param>
    /// <param name="signer">The new system key.</param>
    /// <param name="nextSpkiSha256Hex">The new system key's SPKI SHA-256.</param>
    /// <param name="db">The application database.</param>
    internal static bool ResignForNextSigner(string keystorePath, string yamlPath, string keystoreName, IReadOnlyCollection<byte[]> newPayloads,
        AsymmetricKeyParameter signer, string nextSpkiSha256Hex, ModularCADbContext db)
    {
        var fileLock = GetFileLock(keystorePath);
        fileLock.Wait();
        try
        {
            try
            {
                var secondary = KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, keystoreName);
                var row = VerifyKeystoreRow(db, keystoreName, secondary);
                var next = nextSpkiSha256Hex.ToLowerInvariant();
                if (row.NextPin == null)
                {
                    if (string.Equals(row.Pin, next, StringComparison.OrdinalIgnoreCase))
                        return false;
                    throw new SecurityException($"Keystore '{keystoreName}' is not moving to the new system key. Nothing was written.");
                }
                var keystore = KeystoreFileParser.Parse(keystorePath);
                RequireNoRollback(row, keystore, keystoreName);
                if (string.Equals(VerifyFileSignatureUnderRow(keystore, db, row), row.NextPin, StringComparison.Ordinal))
                    return false;
                AppendEntriesInner(keystorePath, yamlPath, keystoreName, newPayloads, signer, db, next, toNextPin: true);
                return true;
            }
            catch (SecurityException ex)
            {
                EmitKeystoreAudit(AuditActionType.KeystoreSignatureFailed, keystoreName, success: false, detail: ex.Message);
                throw;
            }
        }
        finally
        {
            fileLock.Release();
        }
    }

    /// <summary>
    /// The last transaction of step B2: once every keystore file present verifies under the
    /// next pin <paramref name="nextSpkiSha256Hex"/>, every row's pin becomes it, its next pin is
    /// cleared and it is sealed with the version 2 MAC again, in one database save. A row already
    /// pinned to the new key is left as it is; a row with another next pin, or a file that does
    /// not verify under the new key, is a <see cref="SecurityException"/> before anything is
    /// written. Returns whether any row was written.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="yamlPath">The keystore configuration file.</param>
    /// <param name="keystoresDirectory">The directory holding the keystore files.</param>
    /// <param name="nextSpkiSha256Hex">The new system key's SPKI SHA-256.</param>
    internal static bool PromoteNextSigner(ModularCADbContext db, string yamlPath, string keystoresDirectory, string nextSpkiSha256Hex)
    {
        var next = nextSpkiSha256Hex.ToLowerInvariant();
        var rows = db.Keystores.ToList();
        var changed = new List<(string Name, string From)>();
        foreach (var row in rows)
        {
            var secondary = KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, row.Name);
            RequireAuthenticatedPin(true, row.SigningCaSpkiSha256, row.SigningCaSpkiSha256Mac, row.Name);
            if (PinMacVersion(row, secondary) == 0)
                ThrowPinMacMismatch(db, row.Name, secondary);
            var rowNext = row.NextSigningCaSpkiSha256?.ToLowerInvariant();
            if (rowNext == null && string.Equals(row.SigningCaSpkiSha256, next, StringComparison.OrdinalIgnoreCase))
                continue;
            if (rowNext != next)
                throw new SecurityException($"Keystore '{row.Name}' is not moving to the new system key, so the move cannot be completed. Nothing was written.");
            var path = Path.Combine(keystoresDirectory, row.Name);
            if (!File.Exists(path))
                throw new SecurityException($"The database records the keystore '{row.Name}', but '{path}' is missing, so the system key cannot move. Restore the file. Nothing was written.");
            VerifyFileSignature(KeystoreFileParser.Parse(path), db, next);
            var from = row.SigningCaSpkiSha256!;
            row.SigningCaSpkiSha256 = next;
            row.NextSigningCaSpkiSha256 = null;
            row.SigningCaSpkiSha256Mac = ComputeKeystoreRowMac(row, secondary);
            changed.Add((row.Name, from));
        }
        if (changed.Count == 0)
            return false;
        db.SaveChanges();
        foreach (var (name, from) in changed)
            EmitKeystoreAudit(AuditActionType.KeystoreKeyReplaced, name, success: true, detail: $"system key moved: pin {from} -> {next}");
        return true;
    }
}
