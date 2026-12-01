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
