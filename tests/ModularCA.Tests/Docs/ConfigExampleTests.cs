using System.Text.RegularExpressions;
using ModularCA.Core.Services.Settings;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Docs;

/// <summary>
/// The example files under <c>config/</c> say what the product does today.
/// <c>config.yaml.example</c> went on showing instance-wide settings (a <c>JWT:</c> section with
/// a secret, <c>LdapAuth:</c>, <c>Email:</c>) as file settings after they moved into the settings
/// store, where a value typed into the file is ignored with a warning. It may name, as a YAML
/// key, only what the file still decides, and it names every such key.
/// </summary>
public class ConfigExampleTests
{
    private static string Repo()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("ModularCA.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static string Read(params string[] parts)
        => File.ReadAllText(Path.Combine([Repo(), .. parts])).Replace("\r\n", "\n");

    private static readonly IReadOnlySet<string> NoEnvironment = new HashSet<string>();

    private static readonly Regex KeyLine = new(@"^( *)(- )?([A-Za-z0-9]+):(?: |$)", RegexOptions.Compiled);
    private static readonly Regex CommentLine = new(@"^( *)# ?(.*)$", RegexOptions.Compiled);

    /// <summary>
    /// Every dotted key path the example writes, live or commented out. A commented line counts
    /// with the indentation it would have uncommented, so <c>#   LoopbackPort: 8081</c> under
    /// <c># Health:</c> is <c>Health.LoopbackPort</c>.
    /// </summary>
    private static HashSet<string> KeyPaths(string yaml)
    {
        var paths = new HashSet<string>(StringComparer.Ordinal);
        var stack = new List<string>();
        foreach (var raw in yaml.Split('\n'))
        {
            var line = raw.TrimEnd();
            if (CommentLine.Match(line) is { Success: true } comment)
                line = comment.Groups[1].Value + comment.Groups[2].Value;
            if (KeyLine.Match(line) is not { Success: true } key)
                continue;
            var level = (key.Groups[1].Length + key.Groups[2].Length) / 2;
            if (level > stack.Count)
                continue;
            stack.RemoveRange(level, stack.Count - level);
            stack.Add(key.Groups[3].Value);
            paths.Add(string.Join('.', stack));
        }
        return paths;
    }

    /// <summary>Whether the settings store, not the file, decides <paramref name="definition"/>.</summary>
    private static bool DecidedByTheStore(SettingDefinition definition)
        => definition.Class == SettingClass.InstanceWide || definition.Secret == SettingSecretKind.Wrapped;

    [Fact]
    public void The_example_loads_as_it_stands_and_sets_nothing_the_settings_store_decides()
    {
        var warnings = new List<string>();
        var config = YamlConfigLoader.FromText(Read("config", "config.yaml.example"), "config.yaml.example", warnings.Add);

        Assert.Empty(warnings);
        // What the store would have to be told to match this file: nothing.
        var snapshot = new SettingsSnapshot(0, new Dictionary<string, StoredSetting>(), new Dictionary<string, StoredSecret>());
        Assert.Empty(SettingsRuntime.Differences(config, snapshot, NoEnvironment).Keys);
        Assert.Equal("auto-generated-by-bootstrap", config.Https.CertificatePassword);
        Assert.Equal(0, config.Http.Port);
        // No secret the signer wraps is given a value here.
        Assert.All(SettingsRuntime.CoveredSecrets(NoEnvironment), d =>
            Assert.Equal(SettingsCatalog.CanonicalJson(d, SettingsCatalog.Read(new(), d)), SettingsCatalog.CanonicalJson(d, SettingsCatalog.Read(config, d))));
    }

    [Fact]
    public void The_example_writes_no_key_that_lives_in_the_settings_store_even_commented_out()
    {
        var paths = KeyPaths(Read("config", "config.yaml.example"));

        var moved = SettingsCatalog.Definitions.Where(DecidedByTheStore).Select(d => d.Path).Where(paths.Contains).ToList();

        Assert.True(moved.Count == 0,
            "config.yaml.example shows keys the settings store decides, which the file no longer does: " + string.Join(", ", moved));
        foreach (var section in new[] { "JWT", "LdapAuth", "Email", "Tokens", "Webhook", "Acme", "WebAuthn", "Alert", "CertExpiryNotification", "IpWhitelist", "NetworkAudit" })
            Assert.DoesNotContain(section, paths);
    }

    [Fact]
    public void The_example_names_every_key_the_file_still_decides()
    {
        var paths = KeyPaths(Read("config", "config.yaml.example"));

        var missing = SettingsCatalog.Definitions
            .Where(d => !DecidedByTheStore(d))
            // The database sign-in is db.yaml's, and the Pending keys are setup's own notes for the first start.
            .Where(d => d.Section != "DB" && !d.Path.StartsWith("Https.Pending", StringComparison.Ordinal))
            .Select(d => d.Path)
            .Where(p => !paths.Contains(p))
            .ToList();

        Assert.True(missing.Count == 0, "config.yaml.example does not document these file settings: " + string.Join(", ", missing));
        // Read from the file outside SystemConfig, so the catalog does not list them.
        Assert.Contains("Msae.TemplateOidArc", paths);
        Assert.Contains("Msae.MoveGeneratedTemplateOids", paths);
    }

    [Fact]
    public void The_example_says_where_the_instance_wide_settings_went()
    {
        var example = Read("config", "config.yaml.example");

        Assert.Contains("settings store", example);
        Assert.Contains("--settings", example);
        Assert.Contains("config.yaml.pre-settings-<time>.bak", example);
        foreach (var section in new[] { "JWT", "LdapAuth", "Email", "Webhook", "Tokens" })
            Assert.Matches(new Regex(@"^#   " + section + @"\s{2,}\S", RegexOptions.Multiline), example);
    }

    [Fact]
    public void The_db_yaml_example_says_what_a_reset_does_to_db_yaml()
    {
        var example = Read("config", "db.yaml.example");
        Assert.DoesNotContain("survives --reset", example);
        Assert.Contains("--reset --force deletes this file", example);

        // What the reset keeps in config/, as the example names it.
        var reset = Read("ModularCA.Bootstrap", "BootstrapModularCA.cs");
        Assert.Contains("\"bootstrap.yaml\", \"bootstrap.yaml.example\", \"OIDSeed.yaml\"", reset);
        foreach (var kept in new[] { "bootstrap.yaml", "bootstrap.yaml.example", "OIDSeed.yaml" })
            Assert.Contains(kept, example);
        Assert.NotNull(YamlDbConfigLoader.Load(Path.Combine(Repo(), "config", "db.yaml.example")));
    }

    [Fact]
    public void The_reset_names_the_installed_command_and_the_documented_flag()
    {
        var start = Read("ModularCA.API", "StartModularCA.cs");
        var reset = start[start.IndexOf("if (args.Contains(\"--reset\"", StringComparison.Ordinal)..start.IndexOf("--setup-loopback-only", StringComparison.Ordinal)];
        Assert.DoesNotContain("dotnet run", reset);
        Assert.Contains("ModularCA.API --reset --force --confirm-db-name <database-name>", reset);

        var bootstrap = Read("ModularCA.Bootstrap", "BootstrapModularCA.cs");
        var factoryReset = bootstrap[..bootstrap.IndexOf("public static int Run(", StringComparison.Ordinal)];
        Assert.DoesNotContain("dotnet run", factoryReset);
        Assert.DoesNotContain("without --expected-db", factoryReset);
        Assert.Contains("Proceeding without --confirm-db-name", factoryReset);
        Assert.DoesNotContain("dotnet run", Read("ModularCA.API", "Middleware", "SetupRedirectMiddleware.cs"));
    }

    /// <summary>
    /// The console's Backup page shows the command line of an installed instance, which has no SDK
    /// and no project for <c>dotnet run</c>: the two commands the deploy guide gives, with flags
    /// the argument parsing reads.
    /// </summary>
    [Fact]
    public void The_backup_page_shows_the_installed_commands_the_deploy_guide_gives()
    {
        var page = Read("modularca.adminui", "src", "pages", "BackupRestore.tsx");
        Assert.DoesNotContain("dotnet run", page);

        const string backup = "sudo -u modularca /opt/modularca/ModularCA.API --backup";
        const string restore = "sudo -u modularca /opt/modularca/ModularCA.API --restore /opt/modularca/backups/<archive>.enc";
        Assert.Contains(backup + "\n", page);
        Assert.Contains(restore.Replace("<", "&lt;").Replace(">", "&gt;") + " [--restore-audit]\n", page);

        var guide = Read("packaging", "README-DEPLOY.md");
        Assert.Contains("    " + backup + "\n", guide);
        Assert.Contains("    " + restore + "\n", guide);
        Assert.Contains("add `--restore-audit`", guide);

        // Each flag shown is one the product reads.
        Assert.Contains("args.Contains(\"--backup\", StringComparer.OrdinalIgnoreCase)", Read("ModularCA.API", "StartModularCA.cs"));
        var restoreCommand = Read("ModularCA.API", "Startup", "RestoreCommand.cs");
        Assert.Contains("public const string Flag = \"--restore\";", restoreCommand);
        Assert.Contains("public const string RestoreAuditFlag = \"--restore-audit\";", restoreCommand);
        Assert.Contains("args.Contains(RestoreAuditFlag, StringComparer.OrdinalIgnoreCase)", restoreCommand);
    }
}
