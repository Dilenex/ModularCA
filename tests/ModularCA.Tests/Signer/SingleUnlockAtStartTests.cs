using ModularCA.Keystore.Signing;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// A start unlocks the keystores once. The settings step, which needs a signer to unwrap the
/// secret settings before the web host exists, and the signer the node runs on used to unlock
/// them one after the other, and deriving the keys is slow on purpose: on a host with three
/// keystores, twenty seconds of every start went to the second unlock.
/// </summary>
public sealed class SingleUnlockAtStartTests
{
    private static readonly string Startup = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "StartModularCA.cs"))
        .Replace("\r\n", "\n");

    private static readonly string Settings = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "Startup", "SettingsStartup.cs"))
        .Replace("\r\n", "\n");

    [Fact]
    public async Task A_signer_over_unlocked_keystores_reads_no_keystore_file()
    {
        var world = SignerTestWorld.Create();
        var files = SignerKeystoreFiles.Write(world);

        // The files are gone: anything that unlocked again would have to read them and would fail.
        foreach (var file in Directory.GetFiles(files.Directory, "*.keystore"))
            File.Delete(file);
        File.Delete(files.YamlPath);

        var signer = MaintenanceSigner.CreateOver(files.Bootstrap, files.Directory, files.YamlPath,
            "Host=127.0.0.1;Port=1;Database=unused;Username=unused;Password=unused");
        try
        {
            var health = await signer.HealthAsync();
            Assert.True(health.Unlocked);
            Assert.True(health.KeyCount > 0);
        }
        finally
        {
            (signer as IDisposable)?.Dispose();
        }
    }

    [Fact]
    public void The_start_hands_its_one_unlock_to_the_settings_step_and_to_the_running_signer()
    {
        var early = Startup.IndexOf("unlockedForStart = ModularCA.Keystore.Signing.SignerBootstrap.Unlock(", StringComparison.Ordinal);
        var settings = Startup.IndexOf("SettingsStartup.RunAsync(", StringComparison.Ordinal);
        var reuse = Startup.IndexOf("else if (unlockedForStart != null)", StringComparison.Ordinal);
        var later = Startup.IndexOf("        signerBootstrap = ModularCA.Keystore.Signing.SignerBootstrap.Unlock(", StringComparison.Ordinal);

        Assert.True(early > 0 && settings > early, "The start no longer unlocks before the settings step.");
        Assert.Contains("unlockedForStart, unlockForStartFailure));", Startup[settings..]);
        // The running signer takes the early unlock, and unlocks for itself only when there was none.
        Assert.True(reuse > settings && later > reuse, "The running signer no longer takes the unlock the settings step used.");
        Assert.Contains("    signerBootstrap = unlockedForStart;", Startup);
    }

    [Fact]
    public void The_early_unlock_is_for_this_process_own_keystores_only_and_a_failure_decides_nothing()
    {
        var at = Startup.IndexOf("unlockedForStart = ModularCA.Keystore.Signing.SignerBootstrap.Unlock(", StringComparison.Ordinal);
        var before = Startup[(at - 900)..at];
        // Not in setup mode, not on an ingress, not for a signer in another process, and only
        // over the files the running signer would unlock.
        Assert.Contains("if (!isSetupMode && !ingressOnly && !settingsSignerIsRemote", before);
        Assert.Contains("SameFile(signerPaths.KeystoreYamlPath,", before);
        Assert.Contains("SameFile(signerPaths.KeystoresDirectory,", before);
        // Its failure is kept for the settings step to report; whether the start goes on is
        // decided where it always was, by the signer's own attempt.
        Assert.Contains("unlockForStartFailure = ex;", Startup[at..(at + 600)]);
        Assert.Contains("[FATAL] Keystore integrity verification failed. Refusing to start.", Startup);
    }

    [Fact]
    public void The_settings_step_signs_over_a_given_unlock_and_does_not_try_again_after_a_failed_one()
    {
        var given = Settings.IndexOf("if (access.Unlocked != null)", StringComparison.Ordinal);
        var failed = Settings.IndexOf("if (access.UnlockFailure != null)", StringComparison.Ordinal);
        var own = Settings.IndexOf("return ModularCA.Keystore.Signing.MaintenanceSigner.CreateUnlocked(", StringComparison.Ordinal);
        Assert.True(given > 0 && failed > given && own > failed);
        Assert.Contains("MaintenanceSigner.CreateOver(", Settings[given..failed]);
        Assert.Contains("return null;", Settings[failed..own]);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("ModularCA.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
