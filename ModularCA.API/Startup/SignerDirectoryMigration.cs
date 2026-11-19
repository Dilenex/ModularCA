using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace ModularCA.API.Startup;

/// <summary>
/// <c>--role signer --signer-dir &lt;dir&gt; --migrate-signer-dir</c>: moves an existing split
/// install's signer onto its own directory. Run as the signer's account, which can still read the
/// shared files: it writes <c>signer.yaml</c> with only the sections the signer reads (the
/// signer's half of <c>Signer:</c>, <c>Hsm:</c>, <c>Schema:</c> and the logging levels),
/// <c>db.yaml</c> with only the application database, and copies <c>keystore.yaml</c> and the
/// identity files, all owner-only. It changes nothing under <c>config/</c>, refuses a directory
/// that is missing, and checks everything before it writes. A directory that already holds all
/// of them has been filled before: it is left as it is and the command exits zero, which lets
/// the pod run it as an init container on every start without ever copying from the node's
/// files again. A directory that holds <c>signer.yaml</c> and lacks some of the others is what a
/// factory reset given the directory leaves (it deletes <c>keystore.yaml</c> and <c>db.yaml</c>
/// there): the missing files are written and nothing that is there is replaced, provided the
/// existing <c>signer.yaml</c> names the HSM this install uses and no file already there is
/// another install's (<see cref="DisagreementsWith"/>); otherwise it is refused, naming what
/// disagrees. A directory that holds some of the files and no <c>signer.yaml</c> is refused.
/// </summary>
public static class SignerDirectoryMigration
{
    /// <summary>The flag.</summary>
    public const string Flag = "--migrate-signer-dir";

    /// <summary>Whether the command line names <see cref="Flag"/>.</summary>
    public static bool IsNamedIn(IReadOnlyList<string> args)
        => args.Any(a => string.Equals(a, Flag, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Copies what the signer reads from the shared layout <paramref name="from"/> into the
    /// signer's directory <paramref name="to"/> and returns the exit code: 0 done, or done before
    /// (every file it would write is already there, and none is touched), 1 refused with nothing
    /// written. Identity paths are rewritten to bare file names in the new directory; one
    /// the shared layout does not have is left for <c>--init-identity</c> to create there.
    /// With <c>signer.yaml</c> already in the directory and other files missing, it writes only
    /// the missing ones and leaves <c>signer.yaml</c> and every file there untouched, or returns
    /// 1 when what is there does not agree with this install.
    /// </summary>
    public static int Run(SignerPaths from, SignerPaths to, TextWriter output, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(from);
        ArgumentNullException.ThrowIfNull(to);
        if (from.IsDedicated || to.SignerDirectory is not { } dir)
        {
            error.WriteLine($"[FATAL] {Flag} copies from the shared layout into the directory {SignerPaths.Flag} names.");
            return 1;
        }
        if (!Directory.Exists(dir))
        {
            error.WriteLine($"[FATAL] {dir} does not exist. Create it owned by the signer's account, owner-only:");
            error.WriteLine($"        sudo install -d -o modularca-signer -g modularca-signer -m 0700 {dir}");
            return 1;
        }
        if (!File.Exists(from.ConfigPath) || !File.Exists(from.DbYamlPath))
        {
            error.WriteLine($"[FATAL] {from.ConfigPath} and {from.DbYamlPath} are both needed to migrate from; the signer's account must be able to read them.");
            return 1;
        }

        SystemConfig config;
        YamlDbConfigLoader.DbYamlConfig? db;
        try
        {
            config = YamlConfigLoader.Load(from.ConfigPath, error.WriteLine);
            db = YamlDbConfigLoader.Load(from.DbYamlPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or YamlDotNet.Core.YamlException or InvalidOperationException)
        {
            error.WriteLine($"[FATAL] Could not read the shared configuration: {ex.Message}");
            return 1;
        }
        if (db == null)
        {
            error.WriteLine($"[FATAL] {from.DbYamlPath} is empty.");
            return 1;
        }

        var signer = config.Signer;
        var copies = new List<(string Source, string Target)>();
        var serverCertificate = PlanIdentityFile(from, dir, signer.ServerCertificate, copies);
        var identityCa = PlanIdentityFile(from, dir, signer.IdentityCa, copies);
        if (File.Exists(from.KeystoreYamlPath))
            copies.Add((from.KeystoreYamlPath, to.KeystoreYamlPath));

        var targets = copies.Select(c => c.Target).Prepend(to.DbYamlPath).Prepend(to.ConfigPath).ToList();
        var existing = targets.Where(File.Exists).ToList();
        if (existing.Count == targets.Count)
        {
            // Done before: what is there is the signer's now, and is not replaced from config/.
            output.WriteLine($"Signer directory {dir} already holds {string.Join(", ", existing.Select(Path.GetFileName))}; nothing was changed.");
            output.WriteLine("Remove them first to migrate again.");
            return 0;
        }
        // signer.yaml without all of the rest is what a factory reset given this directory leaves
        // (it deletes keystore.yaml and db.yaml there): the missing files are written and
        // signer.yaml stays, when what is there agrees with this install.
        var completing = File.Exists(to.ConfigPath);
        if (existing.Count > 0 && !completing)
        {
            error.WriteLine($"[FATAL] {dir} already holds {string.Join(", ", existing.Select(Path.GetFileName))} and no {SignerPaths.ConfigFileName}; nothing was changed.");
            error.WriteLine("        Remove them first to migrate again.");
            return 1;
        }
        var differences = new List<string>();
        if (completing)
        {
            var problems = DisagreementsWith(config, db, from, to, copies, differences, out var unreadable);
            if (problems.Count > 0)
            {
                error.WriteLine(unreadable
                    ? $"[FATAL] {dir} already holds {SignerPaths.ConfigFileName}, and the files beside it could not be completed:"
                    : $"[FATAL] {dir} already holds {SignerPaths.ConfigFileName} and lacks {string.Join(", ", targets.Where(t => !File.Exists(t)).Select(Path.GetFileName))}, and what it holds does not agree with this install:");
                foreach (var problem in problems)
                    error.WriteLine($"        - {problem}");
                error.WriteLine("        Nothing was changed. Correct the file named above, or remove the directory's");
                error.WriteLine($"        {SignerPaths.ConfigFileName}, {SignerPaths.DbFileName} and {SignerPaths.KeystoreYamlFileName} to have all three written again from {Path.GetDirectoryName(from.ConfigPath)}.");
                return 1;
            }
            copies.RemoveAll(c => File.Exists(c.Target));
        }
        foreach (var (source, _) in copies)
        {
            try
            {
                File.OpenRead(source).Dispose();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                error.WriteLine($"[FATAL] Cannot read {source}: {ex.Message}. Nothing was changed.");
                return 1;
            }
        }

        var document = new
        {
            Signer = new
            {
                signer.Listen,
                ServerCertificate = serverCertificate,
                signer.ServerCertificatePassword,
                signer.PinnedClientSpki,
                IdentityCa = identityCa,
                signer.IdentityCaPassword,
            },
            config.Hsm,
            config.Schema,
            Logging = new
            {
                config.Logging.MinLevel,
                config.Logging.RetentionDays,
                config.Logging.MaxFileSizeMb,
                config.Logging.ConsoleFormat,
            },
        };
        var yaml = "# The signer's own settings: --role signer --signer-dir reads this file and nothing under config/.\n"
            + $"# Written by {Flag} from {from.ConfigPath} on {DateTime.UtcNow:yyyy-MM-dd}. Relative paths resolve against this directory.\n"
            + new SerializerBuilder().WithNamingConvention(PascalCaseNamingConvention.Instance).Build().Serialize(document);

        var writeDb = !File.Exists(to.DbYamlPath);
        if (!completing)
            ConfigYamlWriter.WriteKeepingAccess(to.ConfigPath, yaml);
        if (writeDb)
            YamlDbConfigLoader.Write(to.DbYamlPath, new YamlDbConfigLoader.DbYamlConfig { App = db.App });
        foreach (var (source, target) in copies)
        {
            File.Copy(source, target);
            FileSecurityUtil.SetOwnerOnly(target);
        }

        output.WriteLine(completing
            ? $"Signer directory {dir} completed: {to.ConfigPath} was already there and was kept as it is. Written:"
            : $"Signer directory {dir} written:");
        if (!completing)
            output.WriteLine($"  {to.ConfigPath}   Signer (the signer's half), Hsm, Schema, logging levels");
        if (writeDb)
            output.WriteLine($"  {to.DbYamlPath}   the application database only");
        foreach (var (source, target) in copies)
            output.WriteLine($"  {target}   copied from {source}");
        if (!File.Exists(from.KeystoreYamlPath))
            output.WriteLine($"  (no {from.KeystoreYamlPath}: the secondary passphrases must come from the unit's environment)");
        output.WriteLine();
        if (completing)
        {
            if (differences.Count > 0)
            {
                output.WriteLine($"{to.ConfigPath} differs from {from.ConfigPath} in {string.Join(", ", differences)}, and was kept:");
                output.WriteLine("the signer goes on reading its own file. A Signer.PinnedClientSpki that is not this install's node is");
                output.WriteLine($"replaced by {SignerIdentityCommands.IssueNodeFlag}, which the pod runs next and \"Two units\" in README-DEPLOY.md describes.");
            }
            return 0;
        }
        output.WriteLine($"Review {to.ConfigPath} before the signer reads it, Hsm.ModulePath above all: it was copied from a file the node can write.");
        output.WriteLine("Then, as README-DEPLOY.md, \"Two units\", describes: point the unit at the directory, restart the signer,");
        output.WriteLine("and remove the signer's files from config/ (keystore.yaml, signer-server.pfx, signer-identity-ca.pfx).");
        output.WriteLine($"(In the pod, --issue-node-identity --apply with {SignerPaths.Flag} removes them itself once it has checked these copies.)");
        return 0;
    }

    /// <summary>
    /// Checks a directory that already holds <c>signer.yaml</c> and lacks some of the other files
    /// against what the migration would have written, and returns every way in which completing
    /// it would leave a signer that cannot work; empty when the missing files may be written.
    /// <list type="bullet">
    /// <item><c>signer.yaml</c> cannot be read, or is empty.</item>
    /// <item>Its <c>Hsm:</c> section is not the shared file's: the signer would look for this
    /// install's keys in another place. The keys that differ are named, never their values.</item>
    /// <item>An identity file under <c>config/</c> that the existing <c>signer.yaml</c> names
    /// another file for, or that the directory holds with other contents: the node would pin a
    /// signer this directory is not.</item>
    /// <item>A <c>keystore.yaml</c> or <c>db.yaml</c> already there that differs from what would
    /// be written: it is another install's, and is never replaced.</item>
    /// </list>
    /// Settings that differ without breaking the signer (<c>Signer.Listen</c>,
    /// <c>Signer.PinnedClientSpki</c>, <c>Schema:</c>, the logging levels) are added to
    /// <paramref name="differences"/> by name for the output to mention; the existing file wins.
    /// It writes nothing.
    /// </summary>
    /// <param name="config">The shared <c>config.yaml</c>.</param>
    /// <param name="db">The shared <c>db.yaml</c>.</param>
    /// <param name="from">The shared layout.</param>
    /// <param name="to">The signer's directory.</param>
    /// <param name="copies">The files the migration would copy.</param>
    /// <param name="differences">Receives the names of the settings that differ harmlessly.</param>
    /// <param name="unreadable">Whether a file in the directory could not be read at all.</param>
    private static List<string> DisagreementsWith(SystemConfig config, YamlDbConfigLoader.DbYamlConfig db, SignerPaths from, SignerPaths to,
        List<(string Source, string Target)> copies, List<string> differences, out bool unreadable)
    {
        var problems = new List<string>();
        unreadable = false;
        SystemConfig? existing;
        try
        {
            existing = YamlConfigLoader.Load(to.ConfigPath, _ => { });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or YamlDotNet.Core.YamlException or InvalidOperationException)
        {
            unreadable = true;
            problems.Add($"{to.ConfigPath} could not be read: {ex.Message}");
            return problems;
        }
        if (existing == null)
        {
            unreadable = true;
            problems.Add($"{to.ConfigPath} is empty.");
            return problems;
        }

        var serializer = new SerializerBuilder().WithNamingConvention(PascalCaseNamingConvention.Instance).Build();
        bool Same(object? a, object? b) => string.Equals(serializer.Serialize(a ?? string.Empty), serializer.Serialize(b ?? string.Empty), StringComparison.Ordinal);

        var hsm = new List<string>();
        if (existing.Hsm.Enabled != config.Hsm.Enabled) hsm.Add("Hsm.Enabled");
        if (!string.Equals(existing.Hsm.ModulePath, config.Hsm.ModulePath, StringComparison.Ordinal)) hsm.Add("Hsm.ModulePath");
        if (existing.Hsm.SlotId != config.Hsm.SlotId) hsm.Add("Hsm.SlotId");
        if (!string.Equals(existing.Hsm.Pin, config.Hsm.Pin, StringComparison.Ordinal)) hsm.Add("Hsm.Pin");
        if (!Same(existing.Hsm.KeyMappings, config.Hsm.KeyMappings)) hsm.Add("Hsm.KeyMappings");
        if (hsm.Count > 0)
            problems.Add($"{string.Join(", ", hsm)} in {to.ConfigPath} {(hsm.Count == 1 ? "is" : "are")} not what {from.ConfigPath} holds: the signer would look for this install's keys somewhere else.");

        foreach (var (configured, existingConfigured, key) in new[]
        {
            (config.Signer.ServerCertificate, existing.Signer.ServerCertificate, "Signer.ServerCertificate"),
            (config.Signer.IdentityCa, existing.Signer.IdentityCa, "Signer.IdentityCa"),
        })
        {
            var source = from.ResolveFile(configured);
            var copy = copies.FirstOrDefault(c => string.Equals(c.Source, source, StringComparison.Ordinal));
            if (copy.Source == null)
                continue; // config/ holds no such file: the directory's own identity stands.
            if (!string.Equals(Path.GetFullPath(to.ResolveFile(existingConfigured)), Path.GetFullPath(copy.Target), StringComparison.Ordinal))
                problems.Add($"{key} in {to.ConfigPath} names {existingConfigured}, and {source} would be copied as {Path.GetFileName(copy.Target)}: the signer would not read it.");
            else if (File.Exists(copy.Target) && !SameBytes(source, copy.Target, out var why))
                problems.Add($"{copy.Target} is not the file {source} is{why}: the directory holds another identity than the one under config/, and is never overwritten.");
        }

        if (File.Exists(to.KeystoreYamlPath) && File.Exists(from.KeystoreYamlPath) && !SameBytes(from.KeystoreYamlPath, to.KeystoreYamlPath, out var keystoreWhy))
            problems.Add($"{to.KeystoreYamlPath} is not the file {from.KeystoreYamlPath} is{keystoreWhy}: it holds another install's passphrases, and is never overwritten.");

        if (File.Exists(to.DbYamlPath))
        {
            try
            {
                if (!Same(YamlDbConfigLoader.Load(to.DbYamlPath)?.App, db.App))
                    problems.Add($"{to.DbYamlPath} does not hold the application database {from.DbYamlPath} names: it is another install's, and is never overwritten.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or YamlDotNet.Core.YamlException)
            {
                unreadable = true;
                problems.Add($"{to.DbYamlPath} could not be read: {ex.Message}");
            }
        }

        if (!string.Equals(existing.Signer.Listen, config.Signer.Listen, StringComparison.Ordinal)) differences.Add("Signer.Listen");
        if (!string.Equals(existing.Signer.PinnedClientSpki, config.Signer.PinnedClientSpki, StringComparison.OrdinalIgnoreCase)) differences.Add("Signer.PinnedClientSpki");
        if (!Same(existing.Schema, config.Schema)) differences.Add("Schema");
        if (!string.Equals(existing.Logging.MinLevel, config.Logging.MinLevel, StringComparison.Ordinal)
            || existing.Logging.RetentionDays != config.Logging.RetentionDays
            || existing.Logging.MaxFileSizeMb != config.Logging.MaxFileSizeMb
            || !string.Equals(existing.Logging.ConsoleFormat, config.Logging.ConsoleFormat, StringComparison.Ordinal))
            differences.Add("Logging");
        return problems;
    }

    /// <summary>
    /// Whether two files hold the same bytes. A file that cannot be read is not the same, and
    /// <paramref name="why"/> then says so, for the message; it is empty otherwise.
    /// </summary>
    private static bool SameBytes(string a, string b, out string why)
    {
        why = string.Empty;
        try
        {
            return File.ReadAllBytes(a).AsSpan().SequenceEqual(File.ReadAllBytes(b));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            why = $" ({ex.Message})";
            return false;
        }
    }

    /// <summary>
    /// Plans the copy of one identity file and returns the path <c>signer.yaml</c> names it by: the
    /// bare file name in the signer's directory. A file the shared layout does not have is not
    /// copied, and is named the same way for <c>--init-identity</c> to create there.
    /// </summary>
    private static string PlanIdentityFile(SignerPaths from, string dir, string configured, List<(string Source, string Target)> copies)
    {
        var source = from.ResolveFile(configured);
        var name = Path.GetFileName(source);
        if (File.Exists(source))
            copies.Add((source, Path.Combine(dir, name)));
        return name;
    }
}
