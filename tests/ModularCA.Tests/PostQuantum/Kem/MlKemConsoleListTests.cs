using System.Text.RegularExpressions;
using ModularCA.Shared.Signing.Kem;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

/// <summary>
/// The console's list of ML-KEM sets (<c>shared/common/src/mlKem.ts</c>) is the server's
/// (<see cref="MlKem.Names"/>), name for name and in order, and the profile editor and the request
/// form take it from that module rather than spelling the names again.
/// </summary>
public sealed class MlKemConsoleListTests
{
    private static string RepoFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        var path = Path.Combine([dir!.FullName, .. parts]);
        Assert.True(File.Exists(path), $"expected source file at {path}");
        return File.ReadAllText(path);
    }

    [Fact]
    public void The_front_end_list_equals_the_server_list()
    {
        var source = RepoFile("shared", "common", "src", "mlKem.ts");
        var declaration = Regex.Match(source, @"export const ML_KEM_ALGORITHMS = \[(?<body>[^\]]*)\]");
        Assert.True(declaration.Success, "ML_KEM_ALGORITHMS was renamed and this guard went blind");
        var listed = Regex.Matches(declaration.Groups["body"].Value, "'([^']+)'").Select(m => m.Groups[1].Value).ToList();

        Assert.Equal(MlKem.Names, listed);
        Assert.Contains($"ML_KEM_FAMILY = '{MlKem.FamilyName}'", source);
    }

    [Theory]
    [InlineData("modularca.adminui", "src", "pages", "profiles", "keyPolicy.ts")]
    [InlineData("modularca.adminui", "src", "pages", "keyOptions.ts")]
    public void The_console_takes_the_list_from_the_shared_module(params string[] path)
    {
        var source = RepoFile(path);
        Assert.Contains("from '@shared/mlKem'", source);
        Assert.DoesNotContain("'ML-KEM-512'", source);
        Assert.DoesNotContain("'ML-KEM-768'", source);
    }
}
