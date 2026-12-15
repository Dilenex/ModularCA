using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// The example <c>setup-database.yaml</c> files and the loader's refusal of an unedited one. A
/// copy of either example must be refused by name of its placeholder, the refusal must not repeat
/// the password field, and the start-up code must turn it into a stop the unit does not retry.
/// </summary>
public class SetupDatabaseFileTests
{
    public static TheoryData<string> Examples => new()
    {
        "config/setup-database.yaml.example",
        "ModularCA.Bootstrap/setup-database.yaml.example",
    };

    [Theory]
    [MemberData(nameof(Examples))]
    public void An_unedited_copy_of_an_example_is_refused_without_repeating_the_password(string relative)
    {
        var copy = Path.Combine(Path.GetTempPath(), $"setup-database-{Guid.NewGuid():N}.yaml");
        File.Copy(Path.Combine(RepoRoot(), relative.Replace('/', Path.DirectorySeparatorChar)), copy);
        try
        {
            var ex = Assert.Throws<InvalidOperationException>(() => YamlSetupDatabaseLoader.Load(copy));
            Assert.Contains("placeholder", ex.Message);
            Assert.DoesNotContain("password-here", ex.Message);
        }
        finally
        {
            File.Delete(copy);
        }
    }

    [Fact]
    public void Both_examples_use_the_same_placeholder()
    {
        foreach (var relative in new[] { "config/setup-database.yaml.example", "ModularCA.Bootstrap/setup-database.yaml.example" })
        {
            var text = File.ReadAllText(Path.Combine(RepoRoot(), relative.Replace('/', Path.DirectorySeparatorChar)));
            Assert.Contains("Password: \"your-superuser-password-here\"", text);
        }
    }

    [Fact]
    public void Start_up_stops_with_status_3_on_a_file_it_cannot_use()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "StartModularCA.cs"));
        var load = text.IndexOf("setupDb = YamlSetupDatabaseLoader.Load(setupDbPath);", StringComparison.Ordinal);
        Assert.True(load > 0);
        var after = text.Substring(load, 900);
        Assert.Contains("catch (Exception ex) when (ex is InvalidOperationException or YamlDotNet.Core.YamlException", after);
        Assert.Contains("Environment.Exit(3);", after);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
