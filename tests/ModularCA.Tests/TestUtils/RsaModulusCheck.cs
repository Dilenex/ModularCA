using System.Runtime.CompilerServices;
using Xunit;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// Turns off BouncyCastle's primality test of an RSA modulus for the test process. The library
/// repeats it every time a key or certificate is read, about 25 ms for RSA 2048, and the suite
/// reads the same few keys many thousands of times. The product runs with it on, and so does
/// every product program a test starts: each start removes <see cref="Variable"/>.
/// </summary>
internal static class RsaModulusCheck
{
    public const string Variable = "Org.BouncyCastle.Rsa.MaxMRTests";

    [ModuleInitializer]
    internal static void TurnOff()
    {
        if (Environment.GetEnvironmentVariable(Variable) == null)
            Environment.SetEnvironmentVariable(Variable, "0");
    }
}

public sealed class RsaModulusCheckTests
{
    /// <summary>A test that starts the built node or signer starts it as it ships, with the library's check on.</summary>
    [Fact]
    public void No_started_product_program_inherits_the_setting()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("ModularCA.sln").Any())
            dir = dir.Parent;
        var starters = Directory.EnumerateFiles(Path.Combine(dir!.FullName, "tests", "ModularCA.Tests"), "*.cs", SearchOption.AllDirectories)
            .Where(f => Path.GetFileName(f) != "RsaModulusCheck.cs")
            .Select(f => (File: Path.GetFileName(f), Text: File.ReadAllText(f)))
            .Where(f => f.Text.Contains("new ProcessStartInfo(") && (f.Text.Contains("\"ModularCA.API.dll\"") || f.Text.Contains("ApiAssembly.Instance.Location")))
            .ToList();
        Assert.True(starters.Count >= 6, $"Only {starters.Count} files start the product; the check is not seeing them.");
        Assert.All(starters, f => Assert.True(f.Text.Contains("Environment.Remove(TestUtils.RsaModulusCheck.Variable)"), $"{f.File} starts the product with the test setting."));
    }
}
