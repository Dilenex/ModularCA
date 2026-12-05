using System.Text.RegularExpressions;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Architecture;

/// <summary>
/// A CA's space is fixed at creation: no code moves a CA between spaces, so no CA can be moved into
/// a scope in PQC Only mode, or out of one, behind the mode's checks (design section 3, "Move a CA
/// into a scope"). The CA update request carries no space, and no product code outside a migration
/// writes a <c>SpaceId</c> after the row is created: the only statements that assign one set it on a
/// key ceremony row, and nothing sets it through a bulk update or SQL.
/// </summary>
public class CaSpaceIsFixedTests
{
    /// <summary>
    /// The <c>SpaceId</c> assignment statements product code may hold, by file and statement. Each
    /// stamps a key ceremony row, never a CA; a new one must be checked and added here.
    /// </summary>
    private static readonly (string File, string Statement)[] Allowed =
    [
        ("ModularCA.Core/Services/SpacePolicyChangeService.cs", "tracked.SpaceId = spaceId;"),
        ("ModularCA.Auth/Authorization/ControlledUserCeremonyService.cs", "tracked.SpaceId = await ScopeSpaceAsync(minted);"),
    ];

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    /// <summary>Every product source file outside build output and migrations, relative with forward slashes.</summary>
    private static List<(string Relative, string Text)> ProductSources()
    {
        var root = RepoRoot();
        var sep = Path.DirectorySeparatorChar;
        return Directory.EnumerateDirectories(root, "ModularCA.*")
            .SelectMany(project => Directory.EnumerateFiles(project, "*.cs", SearchOption.AllDirectories))
            .Where(file => !file.Contains($"{sep}obj{sep}") && !file.Contains($"{sep}bin{sep}") && !file.Contains($"{sep}Migrations{sep}"))
            .Select(file => (Path.GetRelativePath(root, file).Replace('\\', '/'), File.ReadAllText(file)))
            .ToList();
    }

    [Fact]
    public void No_product_code_writes_a_space_id_after_a_row_is_created_except_on_a_key_ceremony()
    {
        var assignment = new Regex(@"[\w\]\)]+\.SpaceId\s*=(?![=>])[^;]*;");
        var found = ProductSources()
            .SelectMany(f => assignment.Matches(f.Text).Select(m => (f.Relative, Statement: Regex.Replace(m.Value.Trim(), @"\s+", " "))))
            .ToList();

        var unexpected = found
            .Where(f => !Allowed.Any(a => a.File == f.Relative && f.Statement.EndsWith(a.Statement, StringComparison.Ordinal)))
            .Select(f => $"{f.Relative}: {f.Statement}")
            .ToList();
        Assert.True(unexpected.Count == 0, "SpaceId written after creation:\n" + string.Join("\n", unexpected));
        Assert.Equal(Allowed.Length, found.Count);
    }

    [Fact]
    public void No_bulk_update_or_sql_sets_a_space_id()
    {
        var bulk = new Regex(@"SetProperty\(\s*\w+\s*=>\s*\w+\.SpaceId");
        var sql = new Regex(@"UPDATE\s+""?CertificateAuthorities""?[^;""]*""?SpaceId", RegexOptions.IgnoreCase);
        var found = ProductSources()
            .Where(f => bulk.IsMatch(f.Text) || sql.IsMatch(f.Text))
            .Select(f => f.Relative)
            .ToList();
        Assert.Empty(found);
    }

    [Fact]
    public void The_ca_update_request_carries_no_space()
    {
        var request = ApiAssembly.Instance.GetTypes().Single(t => t.Name == "UpdateCaRequest");
        Assert.DoesNotContain(request.GetProperties(), p => p.Name.Contains("Space", StringComparison.OrdinalIgnoreCase)
            || string.Equals(p.Name, "Scope", StringComparison.OrdinalIgnoreCase));
    }
}
