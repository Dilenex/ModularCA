using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Profiles whose stored values make issuance refuse are listed in <c>/health/ready</c> for System
/// Health, without failing readiness: unreadable usage lists that inherit nothing readable, and
/// fixed or default subject values a certificate cannot carry.
/// </summary>
public class ProfileValuesHealthCheckTests
{
    private const string Usages = "[\"digitalSignature\"]";

    private static CertProfileEntity Cert(string name, string ku, string eku = "[]", CertProfileEntity? parent = null) => new()
    {
        Id = Guid.NewGuid(), Name = name, KeyUsages = ku, ExtendedKeyUsages = eku, InheritsFromId = parent?.Id, InheritanceEnabled = parent != null,
    };

    private static RequestProfileEntity Request(string name, string field, string? fixedValue, string? defaultValue = null) => new()
    {
        Id = Guid.NewGuid(), Name = name,
        SubjectDnRules = JsonSerializer.Serialize(new[] { new SubjectDnFieldRule { Field = field, Requirement = "Optional", FixedValue = fixedValue, DefaultValue = defaultValue } }),
    };

    private static async Task<JsonElement> ReadyAsync(IServiceProvider services)
    {
        var check = (IHealthCheck)Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.ProfileValuesHealthCheck"), services)!;
        var result = await check.CheckHealthAsync(new HealthCheckContext());
        Assert.Equal(HealthStatus.Healthy, result.Status);
        return JsonSerializer.SerializeToElement(result.Data["profileValues"]);
    }

    private static IServiceProvider Over(params object[] rows)
    {
        var db = InMemoryDbContextFactory.Create();
        db.AddRange(rows);
        db.SaveChanges();
        return new ServiceCollection().AddSingleton(db).BuildServiceProvider();
    }

    [Fact]
    public async Task Health_ready_names_the_profiles_to_correct_without_failing_readiness()
    {
        var good = Cert("Good", Usages);
        var bad = Cert("Blank", " ", "null");

        var entry = await ReadyAsync(Over(good, bad, Cert("Inherits usages", "null", parent: good), Cert("Under blank", Usages, parent: bad),
            Request("Lossy", "C", "\u00C9U"), Request("Fine", "O", "Z\u00FCrich")));

        Assert.Equal("warning", entry.GetProperty("status").GetString());
        var cert = Assert.Single(entry.GetProperty("certProfiles").EnumerateArray());
        Assert.Equal(("Blank", bad.Id), (cert.GetProperty("name").GetString(), cert.GetProperty("id").GetGuid()));
        Assert.Equal(["keyUsages", "extendedKeyUsages"], cert.GetProperty("fields").EnumerateArray().Select(f => f.GetString()));
        var request = Assert.Single(entry.GetProperty("requestProfiles").EnumerateArray());
        Assert.Equal("Lossy", request.GetProperty("name").GetString());
        Assert.Equal(["C"], request.GetProperty("fields").EnumerateArray().Select(f => f.GetString()));
        var message = entry.GetProperty("message").GetString()!;
        Assert.Contains("'Blank'", message);
        Assert.Contains("'Lossy'", message);
        Assert.Contains("Profiles page", message);
    }

    [Fact]
    public async Task Health_ready_says_ok_with_nothing_to_correct_and_unknown_without_a_database()
    {
        var ok = await ReadyAsync(Over(Cert("Good", Usages), Cert("None", "[]"), Request("Fine", "C", "US")));
        Assert.Equal("ok", ok.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, ok.GetProperty("message").ValueKind);

        Assert.Equal("unknown", (await ReadyAsync(new ServiceCollection().BuildServiceProvider())).GetProperty("status").GetString());
    }

    /// <summary>A console notice is 20 to 40 words, with one kind of profile, both, or more than it names.</summary>
    [Theory]
    [InlineData(1, 0)]
    [InlineData(0, 1)]
    [InlineData(1, 1)]
    [InlineData(5, 7)]
    public void The_notice_is_twenty_to_forty_words(int certs, int requests)
    {
        var message = ProfileValueFindings.Of(
            Enumerable.Range(1, certs).Select(i => Cert($"cert-{i}", "null")).ToList(),
            Enumerable.Range(1, requests).Select(i => Request($"request-{i}", "SERIALNUMBER", null, "\u00E9")).ToList()).Message()!;

        Assert.InRange(message.Split(' ').Length, 20, 40);
    }

    [Fact]
    public void The_check_is_registered()
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(dir, "ModularCA.sln"))) dir = Path.GetDirectoryName(dir)!;

        Assert.Contains(".AddCheck<ModularCA.API.HealthChecks.ProfileValuesHealthCheck>(\"profile-values\")",
            File.ReadAllText(Path.Combine(dir, "ModularCA.API", "StartModularCA.cs")));
    }
}
