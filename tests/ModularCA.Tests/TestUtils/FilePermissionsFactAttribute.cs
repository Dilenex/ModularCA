using Xunit;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// A <see cref="FactAttribute"/> for a test that relies on a read-only file or folder refusing a
/// write. Root ignores file modes on Linux and macOS, so there the test is reported as skipped
/// rather than failed; CI containers often run as root.
/// </summary>
public sealed class FilePermissionsFactAttribute : FactAttribute
{
    /// <summary>Skips the test when the process runs as root on a system with file modes.</summary>
    public FilePermissionsFactAttribute()
    {
        if (RunningAsRoot)
            Skip = "Running as root, which ignores read-only files and folders.";
    }

    /// <summary>
    /// True when the process's effective user is root on Linux or macOS. .NET reads
    /// <see cref="Environment.UserName"/> from the effective user id there.
    /// </summary>
    public static bool RunningAsRoot => !OperatingSystem.IsWindows() && Environment.UserName == "root";
}

/// <summary>
/// A <see cref="FactAttribute"/> for a test that relies on a read-only file refusing to be
/// replaced. Only Windows refuses: on Linux and macOS a rename over a read-only file succeeds
/// when its folder is writable, so there the test is reported as skipped.
/// </summary>
public sealed class ReadOnlyFileRefusesReplacementFactAttribute : FactAttribute
{
    /// <summary>Skips the test on systems where a read-only file can be replaced by a rename.</summary>
    public ReadOnlyFileRefusesReplacementFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
            Skip = "A read-only file is replaced by a rename on this system.";
    }
}
