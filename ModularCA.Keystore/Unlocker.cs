using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Keystore.Config;
using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.Services;
using ModularCA.Keystore.Utils;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace ModularCA.Keystore;

/// <summary>
/// Break-glass CLI that decrypts and displays or exports keystore entries.
/// <para>
/// Verifies the keystore's file-level signature against the pinned signing CA — and the MAC
/// protecting that pin — before decrypting any entry, verifies each entry's own signature, and
/// refuses to write decrypted output to disk unless the operator passes
/// <c>--insecure-no-verify</c>. Without a DB-backed verification step, an attacker who knows the
/// passphrases could swap <c>keystores/ca-certs.keystore</c> and use the Unlocker to extract
/// attacker-controlled CA private keys.
/// </para>
/// <para>
/// Decryption goes through <see cref="KeystoreService.DecryptEntries"/> rather than a local
/// loop. It previously had its own, which passed the file master key straight to AES-GCM. That
/// is correct only through MCAKSTR v3; v4 gives each entry an HKDF-derived key, so the tool
/// failed the authentication tag on every entry of every keystore the product had written. A
/// recovery tool that only runs during a disaster is exactly the code that must not carry its
/// own copy of a format-dependent routine.
/// </para>
/// <para>
/// Every keystore the product writes has a main passphrase that was generated at random — by
/// the bootstrap for <c>ca-certs.keystore</c> and <c>ca-trust.keystore</c>, by the signer for
/// <c>ssh-ca.keystore</c> and <c>journal.keystore</c> — and never shown to anyone. It exists
/// only in the keystore's <c>Keystores</c> row, wrapped under the secondary passphrase, so the
/// tool reads it from there and never asks for it. The tool used to prompt for it for every
/// keystore but the SSH one, and no answer could be right. The application database, or a
/// restored copy of it, is therefore required for every keystore, with or without
/// <c>--insecure-no-verify</c>.
/// </para>
/// </summary>
public static class Unlocker
{
    /// <summary>The keystore file names the product writes, each with a <c>Keystores</c> row holding its main passphrase.</summary>
    private static readonly string[] ProductKeystores =
        [KeyRef.DefaultKeystore, KeyRef.TrustKeystore, KeyRef.SshKeystore, KeyRef.JournalKeystore];

    /// <summary>
    /// Parses command-line arguments and decrypts keystore entries to stdout (as PEM) or to
    /// file (as DER), then exits with the code <see cref="Execute"/> returns. The default mode
    /// requires a DB-backed signature verification; <c>--insecure-no-verify</c> opts out
    /// explicitly, and writing decrypted output to disk requires that flag either way. The
    /// database is required in both modes, for the main passphrase. <c>--db-config &lt;dir&gt;</c>
    /// names the directory holding <c>config.yaml</c> and <c>db.yaml</c>, for example to open a
    /// copy of the database restored from a backup; the default is the tool's own
    /// <c>config</c> directory.
    /// </summary>
    public static void Run(string[] args)
    {
        var configDir = GetArg(args, "--db-config") ?? Path.Combine(AppContext.BaseDirectory, "config");
        var code = Execute(args, () => OpenAppDb(configDir), Console.Out, Console.Error, Console.IsOutputRedirected);
        if (code != 0)
            Environment.Exit(code);
    }

    /// <summary>
    /// The body of <see cref="Run"/>, with its database, its output and whether standard output
    /// is redirected supplied by the caller. Returns the process exit code: 0 on success, 1 when
    /// the database cannot be opened, 2 when a signature does not verify, 3 when a write is
    /// refused for want of <c>--insecure-no-verify</c>, 4 when an entry does not decrypt, 5 when
    /// the main passphrase cannot be read from the keystore's row, and 6 when the file is not
    /// named as a keystore the product writes.
    /// </summary>
    /// <param name="args">The command-line arguments.</param>
    /// <param name="openDb">Opens the application database, or returns null when it cannot.</param>
    /// <param name="output">Where entries and progress go.</param>
    /// <param name="error">Where errors and warnings go.</param>
    /// <param name="outputIsRedirected">Whether <paramref name="output"/> is a file rather than a terminal; a redirected output counts as a write.</param>
    internal static int Execute(string[] args, Func<ModularCADbContext?> openDb, TextWriter output, TextWriter error, bool outputIsRedirected)
    {
        var path = GetArg(args, "--keystore") ?? throw new ArgumentException("Missing --keystore");
        var yamlPath = GetArg(args, "--yaml") ?? "config/keystore.yaml";
        var outputPath = GetArg(args, "--output"); // optional
        var print = args.Contains("--print");
        var insecureNoVerify = args.Contains("--insecure-no-verify");

        output.WriteLine($"Loading keystore: {path}");

        var keystoreName = Path.GetFileName(path);
        // The row, the secondary passphrase and the pin are all found by file name, so a copy
        // under another name cannot be opened; say so before anything else is read.
        if (!HasMainPassphraseInDatabase(keystoreName))
        {
            error.WriteLine(
                $"[ERROR] '{keystoreName}' is not the name of a keystore the product writes ({string.Join(", ", ProductKeystores)}). " +
                "Its main passphrase and signer pin are found by that name; copy the file to a directory of its own under its original name and open the copy.");
            return 6;
        }

        var keystore = KeystoreFileParser.Parse(path);
        // The format version decides how entry keys are derived, so it is the first thing an
        // operator needs when a recovery attempt misbehaves.
        output.WriteLine($"Keystore format: v{keystore.FormatVersion}");

        // Loaded before the verification block because the SPKI pin's MAC is keyed by the
        // secondary passphrase, so the pin cannot be validated without it.
        var secondaryPass = KeystoreYamlLoader.LoadSecondaryPassphrase(yamlPath, keystoreName);
        string? pinnedSpki = null;

        // The trust keystore holds X.509 certificates; every other keystore holds PKCS#8
        // private keys. Both are DER on disk and indistinguishable without parsing, so the
        // PEM label is taken from the keystore name.
        var pemLabel = keystoreName.Equals(KeyRef.TrustKeystore, StringComparison.OrdinalIgnoreCase)
            ? "CERTIFICATE"
            : "PRIVATE KEY";

        var db = openDb();
        try
        {
            if (db == null)
            {
                error.WriteLine(
                    $"[ERROR] Unlocker could not open the application database. The main passphrase of '{keystoreName}' was generated at random " +
                    "and is kept only in its Keystores row, wrapped under the secondary passphrase, so no keystore can be opened without that " +
                    "database or a copy restored from a backup. --insecure-no-verify does not change this.");
                return 1;
            }

            // Verify the file-level signature against the pinned signing CA unless the operator
            // explicitly opted out. The pin comes from the Keystores row and its MAC must verify;
            // a row without either is refused and the message names --backfill-keystore-pins --write.
            if (!insecureNoVerify)
            {
                try
                {
                    // Verify the pin's own MAC before trusting it. GetPinnedSignerSpki, used here
                    // previously, returns the pin unchecked — so a DB-write-only compromise could
                    // swap it and this tool would validate the keystore against the attacker's CA.
                    // The entry count is checked too, so an older copy of the file is refused.
                    // Nothing is rewritten: this tool leaves the database as it found it.
                    // Verify the object we already parsed, NOT the path. Re-reading the file
                    // here would check different bytes from the ones about to be decrypted, and
                    // the window between the two reads is wide — a DB open and an EF query sit
                    // inside it. An attacker who can write to the keystore path could present a
                    // correctly-passphrase-encrypted file of their own, then swap the genuine
                    // signed file back in before the verification read.
                    pinnedSpki = KeystoreService.VerifyKeystoreRowAndFile(db, keystoreName, secondaryPass, keystore);
                }
                catch (SecurityException ex)
                {
                    error.WriteLine($"[ERROR] Keystore signature verification failed: {ex.Message}");
                    error.WriteLine("        Refusing to decrypt — pass --insecure-no-verify to override.");
                    return 2;
                }
                catch (CryptographicException ex)
                {
                    // The pin MAC did not match and the secondary does not open the row either.
                    error.WriteLine($"[ERROR] {ex.Message}");
                    return 5;
                }

                output.WriteLine("Keystore file-level signature verified against pinned CA.");
            }
            else
            {
                error.WriteLine(
                    "[WARNING] Unlocker running with --insecure-no-verify. Keystore signature is NOT checked; " +
                    "this mode exists for disaster recovery and must not be used in production.");
            }

            // Refuse to write decrypted plaintext key material to disk unless the
            // operator explicitly opted out via --insecure-no-verify. The file signature check
            // above doesn't make writing DER private keys to an arbitrary path safe by itself
            // (ACLs on the output directory are up to the operator), so the flag remains a
            // mandatory acknowledgement that the operator accepts the consequences.
            // Redirected stdout is a file. `unlocker > keys.pem` produced exactly the artifact
            // the --output gate exists to prevent — every CA private key in PEM, at default
            // permissions, with no acknowledgement flag and none of the owner-only ACL the
            // --output path applies. Treat a non-interactive stdout as a write.
            var writeRequested = !string.IsNullOrWhiteSpace(outputPath) || outputIsRedirected;
            if (writeRequested && !insecureNoVerify)
            {
                error.WriteLine(
                    "[ERROR] Unlocker refuses to write decrypted private keys to disk without " +
                    "--insecure-no-verify. Re-run with that flag to acknowledge the risk.");
                return 3;
            }

            byte[] mainPassBytes;
            try
            {
                mainPassBytes = KeystoreDbPassphraseLoader.RetrieveFromDatabase(db, keystoreName, secondaryPass);
                output.WriteLine("Main passphrase read from the keystore's database row; it was generated at random, so there is none to enter.");
            }
            catch (Exception ex)
            {
                error.WriteLine($"[ERROR] The main passphrase of '{keystoreName}' could not be read from the application database " +
                    $"(a wrong secondary passphrase, or no Keystores row for it): {ex.Message}");
                return 5;
            }

            byte[]? key = null;
            try
            {
                key = ScryptKeyDeriver.DeriveFileKey(mainPassBytes, secondaryPass, keystore);

                // Decrypt through KeystoreService rather than calling AES-GCM directly. The
                // direct call was correct only up to format v3; v4 gives every entry its own
                // HKDF-derived key, so the old loop failed the authentication tag on every
                // entry of every keystore the product writes.
                KeystoreService.DecryptEntries(
                    keystore,
                    key,
                    db,
                    pinnedSpki,
                    verifyEntrySignatures: !insecureNoVerify,
                    (index, decrypted) =>
                    {
                        if (print || string.IsNullOrWhiteSpace(outputPath))
                        {
                            // Entries hold DER, not text. Decoding as UTF-8 produced mojibake
                            // and, worse, looked like a decryption failure. PEM is what an
                            // operator can actually feed to openssl or re-import.
                            output.WriteLine($"Entry {index}:");
                            output.WriteLine(ToPem(decrypted, pemLabel));
                        }
                        else
                        {
                            var outputName = outputPath!;
                            var numberedPath = keystore.Entries.Count > 1
                                ? Path.Combine(Path.GetDirectoryName(outputName) ?? string.Empty,
                                    $"{Path.GetFileNameWithoutExtension(outputName)}_{index}{Path.GetExtension(outputName)}")
                                : outputName;

                            // A new file, created owner-only: a descriptor opened on any earlier
                            // file at this path (or during a create-then-chmod window, which the
                            // previous empty-file-first approach still had) never sees the key.
                            FileSecurityUtil.CreateOwnerOnly(numberedPath, decrypted, replaceExisting: true);
                            output.WriteLine($"Entry {index} written to: {numberedPath}");
                        }
                    });

                output.WriteLine($"Decrypted {keystore.Entries.Count} entr" +
                                  $"{(keystore.Entries.Count == 1 ? "y" : "ies")} successfully.");
            }
            catch (CryptographicException ex)
            {
                // The row's wrapped passphrase opened under the secondary passphrase (AES-GCM
                // authenticates it), so the passphrases are the ones on record. An entry that
                // still fails means the file and the row are not from the same install or the
                // same point in time.
                error.WriteLine(
                    $"[ERROR] Entry decryption failed: {ex.Message}");
                error.WriteLine(
                    "        The main passphrase came from this keystore's database row and opened under the secondary " +
                    "passphrase, so the file and that row do not belong together: a file from another install, or a " +
                    "database restored from a different backup than the file.");
                return 4;
            }
            finally
            {
                if (key != null)
                    CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(mainPassBytes);
            }
        }
        finally
        {
            db?.Dispose();
        }
        return 0;
    }

    /// <summary>
    /// Opens a <see cref="ModularCADbContext"/> against the app database named by
    /// <c>config.yaml</c> + <c>db.yaml</c> in <paramref name="configDir"/>, mirroring the loader
    /// path the API uses at startup. Returns null if <c>config.yaml</c> is missing.
    /// </summary>
    /// <param name="configDir">The directory holding <c>config.yaml</c> and <c>db.yaml</c>.</param>
    private static ModularCADbContext? OpenAppDb(string configDir)
    {
        try
        {
            var configPath = Path.Combine(configDir, "config.yaml");
            var dbYamlPath = Path.Combine(configDir, "db.yaml");
            if (!File.Exists(configPath))
            {
                Console.Error.WriteLine($"[WARNING] Unlocker found no config.yaml in '{configDir}'.");
                return null;
            }

            var cfg = YamlConfigLoader.Load(configPath);
            if (File.Exists(dbYamlPath))
            {
                var dbYaml = YamlDbConfigLoader.Load(dbYamlPath);
                if (dbYaml != null)
                {
                    cfg.DB.App.Host = dbYaml.App.Host;
                    cfg.DB.App.Port = dbYaml.App.Port;
                    cfg.DB.App.Database = dbYaml.App.Database;
                    cfg.DB.App.Username = dbYaml.App.Username;
                    cfg.DB.App.Password = dbYaml.App.Password;
                    cfg.DB.App.SslMode = dbYaml.App.SslMode;
                }
            }

            // TLS-Require by default; unparseable values clamp to Require.
            var connStr = ModularCA.Shared.Utils.PostgresConnection.Build(cfg.DB.App);
            var options = new DbContextOptionsBuilder<ModularCADbContext>()
                .UseNpgsql(connStr)
                .Options;
            return new ModularCADbContext(options);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[WARNING] Unlocker failed to open the application database: {ex.Message}");
            return null;
        }
    }

    /// <summary>
    /// Whether the keystore's main passphrase is kept in its <c>Keystores</c> row, wrapped under
    /// the secondary passphrase: true for every keystore the product writes
    /// (<c>ca-certs.keystore</c>, <c>ca-trust.keystore</c>, <c>ssh-ca.keystore</c> and
    /// <c>journal.keystore</c>), whose main passphrases were all generated at random and never
    /// shown. The tool reads it from there, and opens no file under any other name.
    /// </summary>
    /// <param name="keystoreName">The keystore's file name, or a path ending in it.</param>
    public static bool HasMainPassphraseInDatabase(string keystoreName)
        => ProductKeystores.Contains(Path.GetFileName(keystoreName), StringComparer.OrdinalIgnoreCase);

    private static string? GetArg(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index < args.Length - 1 ? args[index + 1] : null;
    }

    /// <summary>
    /// Wraps a DER buffer as PEM. Keystore entries hold either a PKCS#8 private key
    /// (<c>ca-certs.keystore</c>) or an X.509 certificate (<c>ca-trust.keystore</c>); the label
    /// is chosen from the keystore name so the output is directly usable rather than merely
    /// readable.
    /// </summary>
    private static string ToPem(byte[] der, string label)
    {
        var body = Convert.ToBase64String(der);
        var sb = new StringBuilder();
        sb.Append("-----BEGIN ").Append(label).AppendLine("-----");
        for (int i = 0; i < body.Length; i += 64)
            sb.AppendLine(body.Substring(i, Math.Min(64, body.Length - i)));
        sb.Append("-----END ").Append(label).AppendLine("-----");
        return sb.ToString();
    }
}
