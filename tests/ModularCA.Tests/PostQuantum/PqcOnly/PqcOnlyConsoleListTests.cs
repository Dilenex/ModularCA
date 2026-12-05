using System.Text.RegularExpressions;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The console's PQC Only predicate (<c>shared/common/src/pqcOnly.ts</c>) is the server's
/// (<see cref="PqcOnlyPolicy"/>): its list of pure post-quantum names is exactly the names the
/// server admits among every name the product knows that is not a composite, and its composite
/// switch is the server's constant.
/// </summary>
public sealed class PqcOnlyConsoleListTests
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

    /// <summary>
    /// Every key and signature name the product knows of besides the composites: the seeded lists,
    /// the ML-KEM sets, the family names the key policy takes, and classical and unknown names.
    /// </summary>
    private static IEnumerable<string> KnownNames()
        => KeyAlgorithmPolicy.SeededKeyAlgorithms
            .Concat(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms)
            .Concat(KeyAlgorithmPolicy.SeededSignatureAlgorithms)
            .Concat(MlKem.Names)
            .Concat(["ML-DSA", "DILITHIUM", "SLH-DSA", "SPHINCSPLUS", "DSA", "HMAC-SHA256", "ML-DSA-99"])
            .Where(name => CompositeMlDsaAlgorithm.FindByName(name) is null)
            .Distinct(StringComparer.OrdinalIgnoreCase);

    private static List<string> ConsoleList(string source)
    {
        var declaration = Regex.Match(source, @"export const PQC_ONLY_ALGORITHMS = \[(?<body>[^\]]*)\]");
        Assert.True(declaration.Success, "PQC_ONLY_ALGORITHMS was renamed and this guard went blind");
        return Regex.Matches(declaration.Groups["body"].Value, "'([^']+)'").Select(m => m.Groups[1].Value).ToList();
    }

    [Fact]
    public void The_console_list_is_every_known_name_the_server_admits_and_no_other()
    {
        var listed = ConsoleList(RepoFile("shared", "common", "src", "pqcOnly.ts"));

        Assert.Equal(listed.Count, listed.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(listed, name => Assert.True(PqcOnlyPolicy.IsPostQuantum(name), $"the console admits {name}, the server does not"));
        var admitted = KnownNames().Where(PqcOnlyPolicy.IsPostQuantum).ToList();
        Assert.Equal(admitted.Order(StringComparer.OrdinalIgnoreCase), listed.Order(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_composite_switch_is_the_servers_and_composites_are_recognized_by_the_shared_module()
    {
        var source = RepoFile("shared", "common", "src", "pqcOnly.ts");

        Assert.Contains($"PQC_ONLY_ADMITS_COMPOSITE = {(PqcOnlyPolicy.AdmitsComposite ? "true" : "false")};", source);
        Assert.Contains("from './compositeMlDsa'", source);
        Assert.Contains("from './mlKem'", source);
    }
}
