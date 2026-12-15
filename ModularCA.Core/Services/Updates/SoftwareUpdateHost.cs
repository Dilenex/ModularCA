namespace ModularCA.Core.Services.Updates;

/// <summary>
/// The places on the host the service looks at to decide whether the console may apply an
/// update. Every one is readable by the unprivileged service under the unit's
/// <c>ProtectSystem=strict</c>, which makes the file system read-only, not unreadable. A test points
/// them at a directory of its own.
/// </summary>
public sealed class SoftwareUpdateHost
{
    /// <summary>The host as the product sees it.</summary>
    /// <param name="underSystemd">Whether the process runs as a systemd service.</param>
    public static SoftwareUpdateHost Production(bool underSystemd) => new() { UnderSystemd = underSystemd };

    /// <summary>Whether the process runs on Linux.</summary>
    public bool IsLinux { get; init; } = OperatingSystem.IsLinux();

    /// <summary>Whether the process runs as a systemd service.</summary>
    public bool UnderSystemd { get; init; }

    /// <summary>Where install.sh installs, and the host helper applies to.</summary>
    public string ExpectedBaseDirectory { get; init; } = "/opt/modularca";

    /// <summary>Files whose presence says the process runs in a container (Docker, Podman).</summary>
    public IReadOnlyList<string> ContainerMarkers { get; init; } = ["/.dockerenv", "/run/.containerenv"];

    /// <summary>
    /// Whether the environment says the process runs in a container: the .NET images set
    /// <c>DOTNET_RUNNING_IN_CONTAINER</c>, and systemd-nspawn and Podman set <c>container</c>.
    /// </summary>
    public bool ContainerVariable { get; init; } =
        string.Equals(Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase)
        || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("container"));

    /// <summary>The file list dpkg keeps for the installed <c>modularca</c> package.</summary>
    public string DpkgList { get; init; } = "/var/lib/dpkg/info/modularca.list";

    /// <summary>The unit install.sh installs; the Debian package puts its unit under <c>/lib</c>.</summary>
    public string ScriptUnit { get; init; } = "/etc/systemd/system/modularca.service";

    /// <summary>The host helper's script, which install.sh installs root-owned, on root's PATH for a manual upgrade.</summary>
    public string HelperScript { get; init; } = "/usr/local/sbin/modularca-apply-update.sh";

    /// <summary>The host helper's path unit, which install.sh installs and turns on unless an operator turned it off.</summary>
    public string HelperPathUnit { get; init; } = "/etc/systemd/system/modularca-update.path";

    /// <summary>
    /// The links <c>systemctl enable</c> makes for the path unit: its <c>WantedBy=paths.target</c>,
    /// or a <c>multi-user.target</c> an operator chose. Each is followed to the unit, so a dangling
    /// one does not count.
    /// </summary>
    public IReadOnlyList<string> HelperEnabledLinks { get; init; } =
    [
        "/etc/systemd/system/paths.target.wants/modularca-update.path",
        "/etc/systemd/system/multi-user.target.wants/modularca-update.path",
    ];

    /// <summary>What can be seen of the host now.</summary>
    /// <param name="layout">The update's directories.</param>
    public UpdateHostFacts Facts(SoftwareUpdateLayout layout)
    {
        ArgumentNullException.ThrowIfNull(layout);
        return new UpdateHostFacts(
            IsLinux: IsLinux,
            UnderSystemd: UnderSystemd,
            InContainer: ContainerVariable || ContainerMarkers.Any(Exists),
            DebianPackage: Exists(DpkgList),
            InExpectedDirectory: SameDirectory(layout.BaseDirectory, ExpectedBaseDirectory),
            InstalledByScript: Exists(ScriptUnit),
            HelperInstalled: Exists(HelperScript) && Exists(HelperPathUnit),
            HelperEnabled: HelperEnabledLinks.Any(Exists),
            UpdatesWritable: CanWrite(layout.UpdatesDirectory));
    }

    /// <summary>Whether <paramref name="path"/> names a file that exists, a link followed to its target; never throws.</summary>
    private static bool Exists(string path)
    {
        try { return File.Exists(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>Whether two directory paths name the same directory, ignoring a trailing separator.</summary>
    private static bool SameDirectory(string a, string b)
        => string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(a)), Path.TrimEndingDirectorySeparator(Path.GetFullPath(b)),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    /// <summary>Whether the service can create a file in <paramref name="directory"/>: one is made and removed again.</summary>
    internal static bool CanWrite(string directory)
    {
        try
        {
            if (!Directory.Exists(directory))
                return false;
            var probe = Path.Combine(directory, $".probe-{Guid.NewGuid():N}");
            using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
