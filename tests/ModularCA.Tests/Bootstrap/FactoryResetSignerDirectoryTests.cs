using ModularCA.Bootstrap;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Database;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// A scratch install directory for the factory reset tests: <c>config/</c>, <c>keystores/</c>, a
/// signer directory with <c>keystore.yaml</c> and <c>db.yaml</c> among files a reset must leave,
/// and a second directory that looks like a signer's and was never named to the reset.
/// </summary>
internal sealed class ResetSandbox : IDisposable
{
    /// <summary>The files a reset deletes from <c>keystores/</c>.</summary>
    public static readonly string[] KeystoreFiles = ["ca-certs.keystore", "ca-trust.keystore", "ssh-ca.keystore", "ssh-ca.keystore.creating"];

    /// <summary>The two files a reset deletes from the signer's directory when it is given it.</summary>
    public static readonly string[] SignerInstanceFiles = [SignerPaths.KeystoreYamlFileName, SignerPaths.DbFileName];

    /// <summary>Everything in the signer's directory but <c>keystore.yaml</c> and <c>db.yaml</c>, relative to it.</summary>
    public static readonly string[] SignerDecoys =
    [
        "signer.yaml", "db.yaml.bak", "db.yml", "signer-server.pfx", "signer-identity-ca.pfx", "keystore.yaml.bak", "keystore.yml",
        "ca-certs.keystore", "notes.txt", "audit-journal/keystore-audit-20261118.jsonl", "logs/modularca-.log",
        "journal/current/00000000000000000001.open.mcaj", "nested/keystore.yaml", "nested/db.yaml",
    ];

    /// <summary>Creates the directories and their files.</summary>
    /// <param name="signerDirectoryName">The signer directory's name beside the install directory's contents; <c>signer</c> is the packaged path.</param>
    public ResetSandbox(string signerDirectoryName = "signer-home")
    {
        Root = Path.Combine(Path.GetTempPath(), $"mca-reset-signer-{Guid.NewGuid():N}");
        Base = Path.Combine(Root, "opt", "modularca");
        Config = Path.Combine(Base, "config");
        Keystores = Path.Combine(Base, "keystores");
        SignerDirectory = Path.Combine(Base, signerDirectoryName);
        OtherDirectory = Path.Combine(Root, "another-signer");
        foreach (var name in KeystoreFiles.Append(KeyRef.JournalKeystore).Append("unrelated.txt"))
            Write(Path.Combine(Keystores, name));
        foreach (var name in new[] { "config.yaml", "keystore.yaml", "bootstrap.yaml", "OIDSeed.yaml", "api-tls.pfx" })
            Write(Path.Combine(Config, name), name == "config.yaml" ? "JWT:\n  Issuer: ModularCA\n" : "x");
        foreach (var name in SignerInstanceFiles.Concat(SignerDecoys))
            Write(Path.Combine(SignerDirectory, name));
        foreach (var name in SignerInstanceFiles)
            Write(Path.Combine(OtherDirectory, name));
        Write(Path.Combine(OtherDirectory, "ca-certs.keystore"));
    }

    /// <summary>The scratch root, removed on dispose.</summary>
    public string Root { get; }

    /// <summary>The install directory.</summary>
    public string Base { get; }

    /// <summary>Its <c>config/</c>.</summary>
    public string Config { get; }

    /// <summary>Its <c>keystores/</c>.</summary>
    public string Keystores { get; }

    /// <summary>The signer's own directory.</summary>
    public string SignerDirectory { get; }

    /// <summary>A directory with a <c>keystore.yaml</c> and a <c>db.yaml</c> that no command line named.</summary>
    public string OtherDirectory { get; }

    /// <summary>The signer's layout with its own directory.</summary>
    public SignerPaths Dedicated => SignerPaths.Dedicated(Base, SignerDirectory);

    /// <summary>The shared layout.</summary>
    public SignerPaths Shared => SignerPaths.Shared(Base);

    private static void Write(string path, string content = "x")
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
    }

    /// <summary>Every file under <paramref name="directory"/>, relative to it with forward slashes, sorted.</summary>
    public static string[] FilesIn(string directory) => Directory
        .GetFiles(directory, "*", SearchOption.AllDirectories)
        .Select(f => Path.GetRelativePath(directory, f).Replace('\\', '/'))
        .OrderBy(f => f, StringComparer.Ordinal)
        .ToArray();

    /// <summary>
    /// Asserts the signer's directory holds every decoy and, when <paramref name="yamlKept"/>, its
    /// <c>keystore.yaml</c> and <c>db.yaml</c>, or of those two exactly
    /// <paramref name="onlyKept"/>. With <paramref name="journalSetAside"/> the journal's <c>current/</c>
    /// is expected under its set-aside name, which is what a reset does to the journal in the
    /// default home <c>&lt;base&gt;/signer/journal</c>: renamed there, never deleted.
    /// </summary>
    public void AssertSignerDirectory(bool yamlKept, bool journalSetAside = false, string[]? onlyKept = null)
    {
        var expected = SignerDecoys.Concat(onlyKept ?? (yamlKept ? SignerInstanceFiles : []))
            .OrderBy(f => f, StringComparer.Ordinal).ToArray();
        var actual = FilesIn(SignerDirectory)
            .Select(f => journalSetAside
                ? System.Text.RegularExpressions.Regex.Replace(f, @"^journal/set-aside-reset-[0-9]{8}-[0-9]{6}-[0-9]{3}/", "journal/current/")
                : f)
            .OrderBy(f => f, StringComparer.Ordinal).ToArray();
        Assert.Equal(expected, actual);
    }

    /// <summary>Asserts the directory nobody named is as it was made.</summary>
    public void AssertOtherDirectoryUntouched()
        => Assert.Equal(new[] { "ca-certs.keystore", SignerPaths.DbFileName, SignerPaths.KeystoreYamlFileName }, FilesIn(OtherDirectory));

    /// <summary>Removes the scratch root.</summary>
    public void Dispose()
    {
        try { Directory.Delete(Root, recursive: true); } catch { }
    }
}

/// <summary>
/// Which of the signer's files a factory reset deletes when the signer has its own directory
/// (<c>--role signer --signer-dir</c>), and which it only names: <c>keystore.yaml</c> and the
/// signer's <c>db.yaml</c> in the named directory and nothing else there, never a directory that
/// was not named, and a list for the operator of what was out of reach.
/// </summary>
public sealed class FactoryResetSignerDirectoryTests
{
    [Fact]
    public void In_the_shared_layout_nothing_is_deleted_outside_config_and_nothing_is_left_to_remove()
    {
        using var sandbox = new ResetSandbox();
        Directory.Delete(sandbox.SignerDirectory, recursive: true);
        foreach (var name in ResetSandbox.KeystoreFiles)
            File.Delete(Path.Combine(sandbox.Keystores, name));
        var before = ResetSandbox.FilesIn(sandbox.Root);

        Assert.Empty(BootstrapModularCA.DeleteSignerInstanceFiles(sandbox.Shared));
        var left = BootstrapModularCA.SignerFilesLeftBehind(sandbox.Shared, absentSignerDirectory: null, signerRunsApart: false, signerFilesLeft: []);

        Assert.Empty(left);
        Assert.Equal(before, ResetSandbox.FilesIn(sandbox.Root));
    }

    [Fact]
    public void With_a_signer_directory_only_its_keystore_yaml_and_db_yaml_are_deleted()
    {
        using var sandbox = new ResetSandbox();

        Assert.Empty(BootstrapModularCA.DeleteSignerInstanceFiles(sandbox.Dedicated));

        sandbox.AssertSignerDirectory(yamlKept: false);
        sandbox.AssertOtherDirectoryUntouched();
        Assert.False(File.Exists(sandbox.Dedicated.KeystoreYamlPath));
        Assert.False(File.Exists(sandbox.Dedicated.DbYamlPath));
        // The node's config/ and the keystores are other steps' work, not this one's.
        Assert.True(File.Exists(Path.Combine(sandbox.Config, "keystore.yaml")));
        Assert.Equal(6, Directory.GetFiles(sandbox.Keystores).Length);

        // A second run finds nothing, says so, and still touches nothing.
        Assert.Empty(BootstrapModularCA.DeleteSignerInstanceFiles(sandbox.Dedicated));
        sandbox.AssertSignerDirectory(yamlKept: false);
    }

    [Fact]
    public void A_signer_directory_that_was_not_named_is_never_touched_and_is_named_to_the_operator()
    {
        // The packaged path, <base>/signer, with keystore.yaml and db.yaml in it, and a reset that was not given it.
        using var sandbox = new ResetSandbox("signer");
        foreach (var name in ResetSandbox.KeystoreFiles)
            File.Delete(Path.Combine(sandbox.Keystores, name));

        Assert.Empty(BootstrapModularCA.DeleteSignerInstanceFiles(sandbox.Shared));
        var left = BootstrapModularCA.SignerFilesLeftBehind(sandbox.Shared, null, signerRunsApart: false, signerFilesLeft: []);

        sandbox.AssertSignerDirectory(yamlKept: true);
        sandbox.AssertOtherDirectoryUntouched();
        Assert.Equal(2, left.Count);
        Assert.StartsWith(Path.Combine(sandbox.SignerDirectory, "keystore.yaml") + " (", left[0]);
        Assert.StartsWith(Path.Combine(sandbox.SignerDirectory, "db.yaml") + " (", left[1]);
        Assert.All(left, item => Assert.Contains("--role signer --signer-dir", item));
    }

    [Fact]
    public void At_the_packaged_path_only_the_files_that_are_there_are_named()
    {
        using var sandbox = new ResetSandbox("signer");
        foreach (var name in ResetSandbox.KeystoreFiles)
            File.Delete(Path.Combine(sandbox.Keystores, name));
        File.Delete(Path.Combine(sandbox.SignerDirectory, "keystore.yaml"));

        // signerRunsApart does not add a second, vaguer line for a file already named by path.
        var left = BootstrapModularCA.SignerFilesLeftBehind(sandbox.Shared, null, signerRunsApart: true, signerFilesLeft: []);

        Assert.StartsWith(Path.Combine(sandbox.SignerDirectory, "db.yaml") + " (", Assert.Single(left));
        sandbox.AssertSignerDirectory(yamlKept: false, onlyKept: ["db.yaml"]);
    }

    [Fact]
    public void A_named_directory_is_the_only_one_touched_even_beside_the_packaged_path()
    {
        using var sandbox = new ResetSandbox("signer");
        var named = SignerPaths.Dedicated(sandbox.Base, sandbox.OtherDirectory);

        Assert.Empty(BootstrapModularCA.DeleteSignerInstanceFiles(named));

        // Its keystore.yaml and db.yaml went; the file that only looks like a keystore stayed.
        Assert.Equal(new[] { "ca-certs.keystore" }, ResetSandbox.FilesIn(sandbox.OtherDirectory));
        sandbox.AssertSignerDirectory(yamlKept: true);
    }

    [Fact]
    public void Keystore_files_still_in_place_are_listed_by_path()
    {
        using var sandbox = new ResetSandbox();

        var left = BootstrapModularCA.SignerFilesLeftBehind(sandbox.Dedicated, null, signerRunsApart: false, signerFilesLeft: []);

        Assert.Equal(ResetSandbox.KeystoreFiles.Select(n => Path.Combine(sandbox.Keystores, n)), left);
        Assert.DoesNotContain(left, l => l.Contains(KeyRef.JournalKeystore));
        Assert.Equal(ResetSandbox.KeystoreFiles, BootstrapModularCA.ResetKeystoreFileNames);
        Assert.Equal(ResetSandbox.SignerInstanceFiles, BootstrapModularCA.ResetSignerDirectoryFileNames);
    }

    [Fact]
    public void A_signer_directory_named_on_the_command_line_that_is_not_on_this_host_is_named_not_guessed()
    {
        using var sandbox = new ResetSandbox();
        Directory.Delete(sandbox.Keystores, recursive: true);
        var absent = Path.Combine(sandbox.Root, "not-mounted");

        // What StartModularCA passes when --signer-dir names a directory that does not exist.
        Assert.Empty(BootstrapModularCA.DeleteSignerInstanceFiles(sandbox.Shared));
        var left = BootstrapModularCA.SignerFilesLeftBehind(sandbox.Shared, absent, signerRunsApart: false, signerFilesLeft: []);

        Assert.Equal(3, left.Count);
        Assert.StartsWith(Path.Combine(absent, "keystore.yaml") + " (", left[0]);
        Assert.StartsWith(Path.Combine(absent, "db.yaml") + " (", left[1]);
        Assert.Equal("ca-certs.keystore, ca-trust.keystore, ssh-ca.keystore in keystores/ of the signer's install directory", left[2]);
        Assert.False(Directory.Exists(absent));
        sandbox.AssertSignerDirectory(yamlKept: true);
        sandbox.AssertOtherDirectoryUntouched();
    }

    [Fact]
    public void A_node_whose_signer_is_another_process_is_told_what_to_remove_on_the_signers_host()
    {
        using var sandbox = new ResetSandbox();
        Directory.Delete(sandbox.Keystores, recursive: true);
        Directory.Delete(sandbox.SignerDirectory, recursive: true);
        File.WriteAllText(Path.Combine(sandbox.Config, "config.yaml"), "Signer:\n  Mode: \"Remote\"\n  Endpoint: \"https://signer.example:8446\"\n");

        Assert.True(BootstrapModularCA.SignerIsRemote(Path.Combine(sandbox.Config, "config.yaml")));
        var left = BootstrapModularCA.SignerFilesLeftBehind(sandbox.Shared, null, signerRunsApart: true, signerFilesLeft: []);

        Assert.Equal(2, left.Count);
        Assert.StartsWith("keystore.yaml and db.yaml in the signer's own directory", left[0]);
        Assert.StartsWith("ca-certs.keystore, ca-trust.keystore, ssh-ca.keystore in keystores/", left[1]);
    }

    [Fact]
    public void A_config_yaml_that_is_absent_unreadable_or_in_process_says_nothing_of_a_signer_apart()
    {
        using var sandbox = new ResetSandbox();
        var config = Path.Combine(sandbox.Config, "config.yaml");

        Assert.False(BootstrapModularCA.SignerIsRemote(config));
        File.WriteAllText(config, "Signer: [unclosed\n");
        Assert.False(BootstrapModularCA.SignerIsRemote(config));
        File.Delete(config);
        Assert.False(BootstrapModularCA.SignerIsRemote(config));
    }

    [Fact]
    public void A_keystore_yaml_that_cannot_be_deleted_is_left_and_named()
    {
        if (!OperatingSystem.IsWindows())
            return; // an open file can be unlinked elsewhere
        using var sandbox = new ResetSandbox();
        var yaml = Path.Combine(sandbox.SignerDirectory, "keystore.yaml");
        IReadOnlyList<string> returned;
        using (new FileStream(yaml, FileMode.Open, FileAccess.Read, FileShare.None))
            returned = BootstrapModularCA.DeleteSignerInstanceFiles(sandbox.Dedicated);

        // The other file still goes: one that is held does not stop the next.
        Assert.Equal(new[] { yaml }, returned);
        sandbox.AssertSignerDirectory(yamlKept: false, onlyKept: ["keystore.yaml"]);
        Assert.Contains(yaml, BootstrapModularCA.SignerFilesLeftBehind(sandbox.Dedicated, null, false, returned));
    }

    [Fact]
    public void A_db_yaml_that_cannot_be_deleted_is_left_and_named_with_its_reason()
    {
        if (!OperatingSystem.IsWindows())
            return; // an open file can be unlinked elsewhere
        using var sandbox = new ResetSandbox();
        Directory.Delete(sandbox.Keystores, recursive: true);
        var db = Path.Combine(sandbox.SignerDirectory, "db.yaml");
        IReadOnlyList<string> returned;
        using (new FileStream(db, FileMode.Open, FileAccess.Read, FileShare.None))
            returned = BootstrapModularCA.DeleteSignerInstanceFiles(sandbox.Dedicated);

        Assert.Equal(new[] { db }, returned);
        sandbox.AssertSignerDirectory(yamlKept: false, onlyKept: ["db.yaml"]);
        var left = BootstrapModularCA.SignerFilesLeftBehind(sandbox.Dedicated, null, false, returned);
        Assert.Equal(new[] { db }, left);

        var printed = Printed(left);
        Assert.Contains("ACTION REQUIRED", printed);
        Assert.Contains("The signer's db.yaml holds the reset instance's database password", printed);
        Assert.Contains($"      - {db}", printed);
    }

    [Fact]
    public void The_closing_instruction_explains_db_yaml_only_when_one_is_listed()
    {
        var keystore = Path.Combine("keystores", "ca-certs.keystore");

        var printed = Printed([keystore]);

        Assert.Contains("ACTION REQUIRED", printed);
        Assert.Contains($"      - {keystore}", printed);
        Assert.DoesNotContain("db.yaml", printed);
        Assert.Equal(string.Empty, Printed([]));
    }

    /// <summary>What <see cref="BootstrapModularCA.PrintSignerFilesLeftBehind"/> writes for <paramref name="left"/>.</summary>
    private static string Printed(IReadOnlyList<string> left)
        => string.Join("\n", BootstrapModularCA.SignerFilesLeftBehindNotice(left));

    [Fact]
    public void The_closing_instruction_names_each_file_and_says_to_leave_the_journal()
    {
        var source = RepositoryFile("ModularCA.Bootstrap", "BootstrapModularCA.cs");
        var start = source.IndexOf("internal static void PrintSignerFilesLeftBehind(", StringComparison.Ordinal);
        var print = source[start..source.IndexOf("internal static void SetJournalAside(", start, StringComparison.Ordinal)];
        Assert.Contains("ACTION REQUIRED", print);
        Assert.Contains("foreach (var item in leftBehind)", print);
        Assert.Contains("journal.keystore are kept on purpose", print);

        // The reset deletes the signer's keystore.yaml and db.yaml after the keystores, which go after the
        // drops are committed, and prints the list as the last thing before it returns.
        var reset = source[source.IndexOf("public static int FactoryReset(", StringComparison.Ordinal)..source.IndexOf("public static int Run(", StringComparison.Ordinal)];
        var commit = reset.IndexOf("tx.Commit()", StringComparison.Ordinal);
        var keystores = reset.IndexOf("DeleteArtifacts(certPath, trustPath)", StringComparison.Ordinal);
        var signerYaml = reset.IndexOf("DeleteSignerInstanceFiles(paths)", StringComparison.Ordinal);
        var printed = reset.IndexOf("PrintSignerFilesLeftBehind(leftBehind)", StringComparison.Ordinal);
        Assert.True(commit > 0 && commit < keystores && keystores < signerYaml && signerYaml < printed);
        Assert.Equal(1, reset.Split("DeleteSignerInstanceFiles(").Length - 1);
        Assert.DoesNotContain("AppContext.BaseDirectory, \"config\"", reset);

        // The deploy guide gives the same list.
        var guide = RepositoryFile("packaging", "README-DEPLOY.md");
        var section = guide[guide.IndexOf("### A factory reset on a split install", StringComparison.Ordinal)..];
        section = section[..section.IndexOf("\n## ", StringComparison.Ordinal)];
        foreach (var name in ResetSandbox.KeystoreFiles.Append("/opt/modularca/signer/keystore.yaml").Append("/opt/modularca/signer/db.yaml").Append("ACTION REQUIRED"))
            Assert.Contains(name, section);
        Assert.Contains("`keystore.yaml` and `db.yaml` in the signer's directory", section);
        Assert.Contains("deletes `<dir>/keystore.yaml` and `<dir>/db.yaml` itself", section);
        Assert.Contains("Leave `signer/journal/` and `keystores/journal.keystore` where they are", section);
    }

    private static string RepositoryFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("ModularCA.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine([dir!.FullName, .. parts])).Replace("\r\n", "\n");
    }
}

/// <summary>
/// The factory reset end to end against a real PostgreSQL server (<c>MODULARCA_TEST_PG</c>), in a
/// scratch install directory and databases of its own (<see cref="OwnershipFixture"/>): the
/// shared layout deletes what it always did, and with a signer directory the signer's
/// <c>keystore.yaml</c> and <c>db.yaml</c> go with the keystores while every other file there stays.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.One)]
public sealed class PostgresFactoryResetSignerDirectoryTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    private static void WriteDbYaml(ResetSandbox sandbox, OwnershipFixture f) =>
        YamlDbConfigLoader.Write(Path.Combine(sandbox.Config, "db.yaml"), new YamlDbConfigLoader.DbYamlConfig
        {
            App = new() { Host = f.App.Host, Port = f.App.Port, Database = f.App.Database, Username = f.App.Username, Password = f.App.Password, SslMode = f.App.SslMode },
            Audit = new() { Host = f.Audit.Host, Port = f.Audit.Port, Database = f.Audit.Database, Username = f.Audit.Username, Password = f.Audit.Password, SslMode = f.Audit.SslMode },
        });

    private static Task<long> AppTablesAsync(OwnershipFixture f)
        => f.CountAsync(f.AppDatabase, "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'");

    private static void AssertTheNodesSideWasReset(ResetSandbox sandbox)
    {
        // keystores/: the three keystores and the unfinished one are gone, the journal's key is set aside, nothing else moved.
        var keystores = ResetSandbox.FilesIn(sandbox.Keystores);
        Assert.Equal(2, keystores.Length);
        Assert.Contains("unrelated.txt", keystores);
        Assert.Contains(keystores, k => k.StartsWith(KeyRef.JournalKeystore + ".reset-", StringComparison.Ordinal));
        // config/: the generated files are gone, the three kept ones and the reset's log stay.
        Assert.Equal(new[] { "OIDSeed.yaml", "bootstrap.yaml", "factory-reset.log" }, ResetSandbox.FilesIn(sandbox.Config));
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_shared_layout_is_reset_as_before_and_a_directory_it_was_not_given_is_left_whole()
    {
        await using var f = await OwnershipFixture.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!, OwnershipLayout.Fresh);
        using var sandbox = new ResetSandbox("signer");
        WriteDbYaml(sandbox, f);
        Assert.True(await AppTablesAsync(f) > 0);

        Assert.Equal(0, BootstrapModularCA.FactoryReset(f.AppDatabase, sandbox.Shared));

        Assert.Equal(0, await AppTablesAsync(f));
        AssertTheNodesSideWasReset(sandbox);
        // <base>/signer is where the shared layout keeps its journal: set aside there as before, and kept.
        sandbox.AssertSignerDirectory(yamlKept: true, journalSetAside: true);
        Assert.False(Directory.Exists(Path.Combine(sandbox.SignerDirectory, "journal", "current")));
        sandbox.AssertOtherDirectoryUntouched();
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task With_the_signers_directory_its_keystore_yaml_and_db_yaml_go_and_every_other_file_there_stays()
    {
        await using var f = await OwnershipFixture.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!, OwnershipLayout.Fresh);
        using var sandbox = new ResetSandbox();
        WriteDbYaml(sandbox, f);

        Assert.Equal(0, BootstrapModularCA.FactoryReset(f.AppDatabase, sandbox.Dedicated));

        Assert.Equal(0, await AppTablesAsync(f));
        AssertTheNodesSideWasReset(sandbox);
        sandbox.AssertSignerDirectory(yamlKept: false);
        sandbox.AssertOtherDirectoryUntouched();
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task A_reset_that_is_refused_deletes_nothing_in_the_signers_directory()
    {
        await using var f = await OwnershipFixture.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!, OwnershipLayout.Fresh);
        using var sandbox = new ResetSandbox();
        WriteDbYaml(sandbox, f);
        var tables = await AppTablesAsync(f);

        Assert.Equal(1, BootstrapModularCA.FactoryReset("some-other-database", sandbox.Dedicated));

        Assert.Equal(tables, await AppTablesAsync(f));
        sandbox.AssertSignerDirectory(yamlKept: true);
        Assert.Equal(6, Directory.GetFiles(sandbox.Keystores).Length);
        Assert.True(File.Exists(Path.Combine(sandbox.Config, "db.yaml")));
    }
}
