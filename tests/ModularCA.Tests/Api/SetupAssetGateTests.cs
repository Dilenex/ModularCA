using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The setup wizard's files name the version it was built from, so once the instance is set up
/// they are served to no one: the gate that runs before the static files refuses /setup and every
/// path under it, its assets included, and lets every other request through. While the instance
/// is not set up, the wizard's assets reach the static files and its routes get its page.
/// </summary>
public sealed class SetupAssetGateTests
{
    private static Type Middleware => ApiAssembly.TypeNamed("ModularCA.API.Middleware.SetupRedirectMiddleware");

    private static void InvalidateCache() => Middleware.GetMethod("InvalidateCache")!.Invoke(null, null);

    private static async Task<(int Status, bool Passed)> SendAsync(string path, bool configured, bool databaseDown = false)
    {
        InvalidateCache();
        var db = InMemoryDbContextFactory.Create();
        if (configured)
        {
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "root", Label = "root" });
            await db.SaveChangesAsync();
        }
        // A disposed context throws on the read, as a database that does not answer does.
        if (databaseDown)
            db.Dispose();
        var passed = false;
        var logger = typeof(NullLogger<>).MakeGenericType(Middleware).GetField("Instance")!.GetValue(null);
        var gate = Activator.CreateInstance(Middleware, (RequestDelegate)(_ => { passed = true; return Task.CompletedTask; }),
            logger, true, (Func<bool>)(() => !configured))!;
        var http = new DefaultHttpContext();
        http.Request.Method = HttpMethods.Get;
        http.Request.Path = path;
        try
        {
            await (Task)Middleware.GetMethod("InvokeAsync")!.Invoke(gate, [http, db])!;
        }
        finally
        {
            InvalidateCache();
            db.Dispose();
        }
        return (http.Response.StatusCode, passed);
    }

    /// <summary>Every spelling the static files would resolve to the wizard's folder.</summary>
    public static TheoryData<string> SetupSpellings() => new()
    {
        "/setup/assets/index-Abc123.js", "/setup/assets/index-Abc123.css", "/setup/favicon.svg", "/setup/", "/setup",
        "//setup/assets/a.js", "///setup/assets/a.js", "/\\setup/assets/a.js", "/%2Fsetup/assets/a.js", "/%5Csetup/assets/a.js",
        "/%2fsetup%2fassets%2fa.js", "/SETUP/assets/a.js", "/Setup/assets/a.js", "/setup;x/assets/a.js", "/setup./assets/a.js",
        "/./setup/assets/a.js", "/ setup/assets/a.js",
    };

    [Theory]
    [MemberData(nameof(SetupSpellings))]
    public async Task A_configured_instance_serves_none_of_the_wizard_s_files_however_spelled(string path)
    {
        var (status, passed) = await SendAsync(path, configured: true);

        Assert.False(passed);
        Assert.Equal(404, status);
    }

    [Theory]
    [MemberData(nameof(SetupSpellings))]
    public async Task With_config_yaml_present_and_the_database_down_the_wizard_s_files_are_refused(string path)
    {
        var (status, passed) = await SendAsync(path, configured: true, databaseDown: true);

        Assert.False(passed);
        Assert.Equal(404, status);
    }

    [Theory]
    [InlineData("/setup/assets/index-Abc123.js")]
    [InlineData("/SETUP/assets/index-Abc123.js")]
    public async Task An_unconfigured_instance_lets_the_wizard_s_assets_reach_the_static_files(string path)
    {
        Assert.True((await SendAsync(path, configured: false)).Passed);
        // A first run with no database yet still serves the wizard.
        Assert.True((await SendAsync(path, configured: false, databaseDown: true)).Passed);
    }

    [Theory]
    [InlineData("/admin/assets/index-Abc123.js")]
    [InlineData("/public/")]
    [InlineData("/setupx/assets/a.js")]
    [InlineData("/setup-kit")]
    [InlineData("/setup.x/y")]
    [InlineData("/api/v1/admin/msae/00000000-0000-0000-0000-000000000001/setup-kit")]
    public async Task Other_paths_pass_the_early_gate_untouched(string path)
    {
        foreach (var configured in new[] { true, false })
        {
            var (status, passed) = await SendAsync(path, configured);
            Assert.True(passed, $"{path} configured={configured}");
            Assert.Equal(200, status);
        }
    }

    /// <summary>The pipeline builds both instances as UseMiddleware does, from the next delegate and the arguments given.</summary>
    [Fact]
    public void The_pipeline_can_build_both_instances()
    {
        var sp = new ServiceCollection().AddLogging().BuildServiceProvider();
        RequestDelegate next = _ => Task.CompletedTask;
        Assert.NotNull(ActivatorUtilities.CreateInstance(sp, Middleware, next, true));
        Assert.NotNull(ActivatorUtilities.CreateInstance(sp, Middleware, next));
    }

    /// <summary>The SPA fallback never hands out the wizard's page; on an unconfigured instance the middleware serves it.</summary>
    [Fact]
    public void The_fallback_serves_no_wizard_page()
    {
        var program = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "StartModularCA.cs"));
        Assert.DoesNotContain("Path.Combine(webRoot, \"setup\", \"index.html\")", program);
    }

    [Fact]
    public void The_gate_runs_before_the_static_files_and_the_full_check_after_them()
    {
        var program = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "StartModularCA.cs")).Replace("\r\n", "\n");
        var early = program.IndexOf("app.UseMiddleware<ModularCA.API.Middleware.SetupRedirectMiddleware>(true);", StringComparison.Ordinal);
        var statics = program.IndexOf("app.UseStaticFiles(new StaticFileOptions", StringComparison.Ordinal);
        var late = program.IndexOf("app.UseMiddleware<ModularCA.API.Middleware.SetupRedirectMiddleware>();", StringComparison.Ordinal);
        Assert.True(early > 0 && early < statics && statics < late, $"{early} {statics} {late}");
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("The repository root was not found.");
    }
}
