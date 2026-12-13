using System.Security;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Keystore.Config;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Signing;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// Step B2 of the system key move (<c>docs/plans/ca-rekey-design.md</c>, section 9.1), run by
/// <see cref="SignerBootstrap.Unlock(string, string, DbContextOptions{ModularCADbContext}, bool)"/>
/// at the start of the signer only (never by a backup or another maintenance unlock), after
/// the keystores have loaded and before the signer serves: when the system keystore's row
/// carries an authenticated next pin, every keystore file is signed by the new key and the pin
/// is promoted. Each write is one atomic file replace or one database save, and each is
/// skipped when already done, so a start that stops anywhere is finished by the next one.
/// </summary>
internal static class SystemKeyMoveAtStart
{
    /// <summary>
    /// Whether a system key move is designated and not yet completed: the system keystore's row
    /// carries an authenticated next pin.
    /// </summary>
    /// <param name="yamlPath">The keystore configuration file.</param>
    /// <param name="db">The application database.</param>
    public static bool IsPending(string yamlPath, ModularCADbContext db)
        => db.Keystores.AsNoTracking().Any(k => k.Name == KeyRef.DefaultKeystore)
            && KeystoreService.LoadVerifiedNextPin(db, yamlPath, KeyRef.DefaultKeystore) != null;

    /// <summary>
    /// Completes a designated system key move, or does nothing when none is designated. In
    /// order: the next pin is given to any row created since the designation (an SSH keystore
    /// made in between); <c>journal.keystore</c> is rewritten by the new key with a new checkpoint
    /// key of the new key's family appended (<see cref="SignerJournalKeys.Generate"/>), after
    /// the journal keystore's own anomalies are handled as at any start
    /// (<see cref="KeystoreService.LoadJournalKeys"/>); then <c>ssh-ca.keystore</c>,
    /// <c>ca-trust.keystore</c>, any other, and <c>ca-certs.keystore</c> last are rewritten by the
    /// new key; then one save promotes the pin on every row.
    /// The journal's next segment records the change, vouched by both earlier keys, which the
    /// signer still holds. Returns whether a move was completed. Throws what the keystore code
    /// throws; the unlock then fails, and the next start resumes.
    /// </summary>
    /// <param name="yamlPath">The keystore configuration file.</param>
    /// <param name="keystoresDirectory">The directory holding the keystore files.</param>
    /// <param name="db">The application database.</param>
    /// <param name="held">The CA keys the unlock loaded; the new system key must be among them.</param>
    /// <param name="log">Where progress is reported.</param>
    public static bool Complete(string yamlPath, string keystoresDirectory, ModularCADbContext db, IReadOnlyList<KeystoreService.CertWithKey> held, Action<string> log)
    {
        if (!db.Keystores.AsNoTracking().Any(k => k.Name == KeyRef.DefaultKeystore))
            return false;
        var next = KeystoreService.LoadVerifiedNextPin(db, yamlPath, KeyRef.DefaultKeystore);
        if (next == null)
            return false;
        var current = KeystoreService.LoadVerifiedPinnedSpki(db, KeyRef.DefaultKeystore,
            KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, KeyRef.DefaultKeystore));
        var newKey = held.FirstOrDefault(h => string.Equals(KeystoreService.ComputeSpkiSha256Hex(h.Cert), next, StringComparison.OrdinalIgnoreCase))
            ?? throw new SecurityException(
                "The keystores are designated to move to a new system key that the signer does not hold, so the move cannot be completed. "
                + "Restore the keystore files and database of one archive together.");
        log($"[KEYSTORE] Moving the system key from {current} to {next}: each keystore file is signed by the new key, then the pin moves.");

        KeystoreService.DesignateNextSigner(db, yamlPath, keystoresDirectory, current, next);
        db.ChangeTracker.Clear();

        var journalPath = Path.Combine(keystoresDirectory, KeyRef.JournalKeystore);
        KeystoreService.LoadJournalKeys(journalPath, yamlPath, db, log);
        db.ChangeTracker.Clear();
        if (db.Keystores.AsNoTracking().Any(k => k.Name == KeyRef.JournalKeystore))
        {
            var checkpoint = SignerJournalKeys.Generate(KeyCodec.PublicKeyOf(newKey.Cert));
            var der = KeyCodec.PrivateKeyInfoOf(checkpoint.Private).GetDerEncoded();
            try
            {
                if (KeystoreService.ResignForNextSigner(journalPath, yamlPath, KeyRef.JournalKeystore, [der], newKey.PrivateKey, next, db))
                    log($"[KEYSTORE] '{KeyRef.JournalKeystore}' is signed by the new system key and holds a new checkpoint key of its family.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(der);
            }
        }

        string[] ordered = [KeyRef.SshKeystore, KeyRef.TrustKeystore];
        var present = db.Keystores.AsNoTracking().Select(k => k.Name).ToList();
        var names = ordered.Where(present.Contains)
            .Concat(present.Where(n => n != KeyRef.JournalKeystore && n != KeyRef.DefaultKeystore && !ordered.Contains(n)).Order(StringComparer.Ordinal))
            .Append(KeyRef.DefaultKeystore);
        foreach (var name in names)
        {
            db.ChangeTracker.Clear();
            if (KeystoreService.ResignForNextSigner(Path.Combine(keystoresDirectory, name), yamlPath, name, [], newKey.PrivateKey, next, db))
                log($"[KEYSTORE] '{name}' is signed by the new system key.");
        }

        db.ChangeTracker.Clear();
        KeystoreService.PromoteNextSigner(db, yamlPath, keystoresDirectory, next);
        log($"[KEYSTORE] The system key moved: every keystore is pinned to {next}.");
        return true;
    }
}
