using System.Text.Json;
using System.Text.RegularExpressions;
using ModularCA.Auth.Docs;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Docs;

/// <summary>
/// The documentation's API reference, generated from the OpenAPI document by
/// <c>scripts/generate-api-reference.mjs</c> into one file per API reference content unit
/// (<c>modularca.docsui/src/data/api-reference</c>). The generator itself fails on an operation in
/// no unit or in two, and CI fails when the checked-in files are stale; these tests read the
/// checked-in files and the sources they come from.
/// </summary>
public class ApiReferenceTests
{
    internal static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static string Docs(params string[] parts) => Path.Combine([RepoRoot(), "modularca.docsui", .. parts]);

    /// <summary>One operation of a generated unit: its key, and the capabilities its access record demands.</summary>
    private sealed record Operation(string Unit, string Key, IReadOnlyList<string> Capabilities);

    /// <summary>Every operation of every generated unit file.</summary>
    private static List<Operation> GeneratedOperations()
    {
        var operations = new List<Operation>();
        foreach (var file in Directory.EnumerateFiles(Docs("src", "data", "api-reference"), "*.json").OrderBy(f => f, StringComparer.Ordinal))
        {
            var unit = Path.GetFileNameWithoutExtension(file);
            using var json = JsonDocument.Parse(File.ReadAllText(file));
            foreach (var op in json.RootElement.GetProperty("operations").EnumerateArray())
            {
                var capabilities = new List<string>();
                if (op.TryGetProperty("access", out var access))
                {
                    foreach (var list in new[] { "policies", "capabilities" })
                        if (access.TryGetProperty(list, out var items))
                            capabilities.AddRange(items.EnumerateArray()
                                .Where(i => i.TryGetProperty("capability", out _))
                                .Select(i => i.GetProperty("capability").GetString()!));
                }
                operations.Add(new Operation(unit, $"{op.GetProperty("method").GetString()} {op.GetProperty("path").GetString()}", capabilities));
            }
        }
        return operations;
    }

    /// <summary>
    /// The audiences of each API reference unit, read from the catalog's source
    /// (<c>src/docs/catalog.ts</c>): the unit lines name one of the audience lists declared above them.
    /// </summary>
    internal static Dictionary<string, string[]> UnitAudiences()
    {
        var units = ContentUnitAudiences(api: true);
        Assert.True(units.Count >= 10, $"only {units.Count} API reference units were read from catalog.ts");
        return units;
    }

    /// <summary>
    /// The audiences of the catalog's content units (<c>src/docs/catalog.ts</c>): every unit, or with
    /// <paramref name="api"/> only the API reference units. A unit line names one of the audience
    /// lists declared above it, which the build writes into the manifest the server's gate reads.
    /// </summary>
    /// <param name="api">True for the API reference units alone.</param>
    internal static Dictionary<string, string[]> ContentUnitAudiences(bool api = false)
    {
        var source = File.ReadAllText(Docs("src", "docs", "catalog.ts"));
        var lists = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (Match m in Regex.Matches(source, @"const (\w+): readonly Audience\[\] = (\[[^\]]*\]|\w+);"))
        {
            var value = m.Groups[2].Value;
            lists[m.Groups[1].Value] = value.StartsWith('[')
                ? Regex.Matches(value, "'([a-z]+)'").Select(x => x.Groups[1].Value).ToArray()
                : lists[value];
        }
        var start = source.IndexOf("export const CONTENT_AUDIENCES", StringComparison.Ordinal);
        var block = source[start..source.IndexOf("} as const satisfies", start, StringComparison.Ordinal)];
        return Regex.Matches(block, api ? @"'(api-[a-z0-9-]+)': (\w+)," : @"'([a-z0-9-]+)': (\w+),")
            .ToDictionary(m => m.Groups[1].Value, m => lists[m.Groups[2].Value], StringComparer.Ordinal);
    }

    /// <summary>
    /// The generated files are exactly the catalog's API reference units, none is empty, and no
    /// operation is in two of them, which would give it the wider of two audiences.
    /// </summary>
    [Fact]
    public void Every_api_reference_unit_has_its_file_and_every_operation_is_in_exactly_one()
    {
        var units = UnitAudiences();
        var files = Directory.EnumerateFiles(Docs("src", "data", "api-reference"), "*.json")
            .Select(Path.GetFileNameWithoutExtension).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(units.Keys.Order(StringComparer.Ordinal), files);

        var operations = GeneratedOperations();
        Assert.True(operations.Count > 600, $"only {operations.Count} operations in the generated reference");
        foreach (var unit in units.Keys)
            Assert.Contains(operations, o => o.Unit == unit);
        var twice = operations.GroupBy(o => o.Key).Where(g => g.Count() > 1).Select(g => $"{g.Key}: {string.Join(", ", g.Select(o => o.Unit))}").ToList();
        Assert.True(twice.Count == 0, "In more than one unit:\n  " + string.Join("\n  ", twice));
    }

    /// <summary>
    /// Operations whose recorded policy demands a capability only the Administrator template
    /// carries (<see cref="DocsAudiences.AdministratorMarkers"/>) but whose unit an operator,
    /// auditor or requester can read, each with the owner's reason for leaving it there. Empty:
    /// on 2026-12-19 the owner moved all 58 such operations into the administrator-only
    /// "-administrators" units beside their pages' other parts.
    /// </summary>
    private static readonly string[] AcknowledgedAdministratorOperationsInWiderUnits = [];

    /// <summary>
    /// An operation whose recorded policy is administrator-only, in a unit that operators,
    /// auditors or requesters can open, is flagged: the audience mapping decides who reads it,
    /// and the policy the API records says who may call it. The ones already there are listed
    /// above for the owner; a new one fails here, and so does a listed one that is no longer
    /// flagged, so the list stays true.
    /// </summary>
    [Fact]
    public void An_administrator_only_operation_in_a_unit_others_can_read_is_one_the_owner_has_seen()
    {
        var audiences = UnitAudiences();
        var markers = DocsAudiences.AdministratorMarkers.ToHashSet(StringComparer.Ordinal);
        var flagged = GeneratedOperations()
            .Where(o => audiences[o.Unit].Any(a => a != DocsAudiences.Administrator))
            .Where(o => o.Capabilities.Any(markers.Contains))
            .Select(o => $"{o.Unit} {o.Key}")
            .Order(StringComparer.Ordinal)
            .ToList();

        var unseen = flagged.Except(AcknowledgedAdministratorOperationsInWiderUnits).ToList();
        Assert.True(unseen.Count == 0,
            "These operations need an administrator's capability, yet their API reference unit is open to operators, auditors or requesters. " +
            "Map them to an administrator unit in modularca.docsui/build/api-reference-units.json, or ask the owner and add them to the acknowledged list:\n  "
            + string.Join("\n  ", unseen));
        var gone = AcknowledgedAdministratorOperationsInWiderUnits.Except(flagged).ToList();
        Assert.True(gone.Count == 0, "No longer flagged; remove from the acknowledged list:\n  " + string.Join("\n  ", gone));
    }

    /// <summary>
    /// The unit map names controllers by their class name, which the OpenAPI document gives as
    /// the operation's tag; two controllers of one name in different namespaces would share a
    /// tag and an entry.
    /// </summary>
    [Fact]
    public void Controller_names_are_unique_so_the_unit_map_can_name_them()
    {
        var duplicates = ApiAssembly.ControllerTypes().GroupBy(t => t.Name).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        Assert.Empty(duplicates);
    }

    /// <summary>
    /// Every hand-kept operation (<c>build/api-reference-manual.json</c>: what the host maps
    /// outside a controller, so the OpenAPI document does not have it) is one the host still maps,
    /// with the authorization the entry records. <c>/metrics</c> is the default of the
    /// <c>Metrics.Path</c> setting.
    /// </summary>
    [Fact]
    public void Every_hand_kept_operation_is_one_the_host_maps_outside_a_controller()
    {
        var host = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "StartModularCA.cs"));
        using var manual = JsonDocument.Parse(File.ReadAllText(Docs("build", "api-reference-manual.json")));
        var entries = manual.RootElement.GetProperty("operations").EnumerateArray().ToList();
        Assert.NotEmpty(entries);

        foreach (var entry in entries)
        {
            var method = entry.GetProperty("method").GetString()!;
            var path = entry.GetProperty("path").GetString()!;
            Assert.Equal("GET", method);
            var anonymous = entry.GetProperty("access").GetProperty("access").GetString() == "anonymous";

            string registration;
            if (path == "/metrics")
            {
                Assert.Equal(path, new ModularCA.Shared.Models.Config.MetricsConfig().Path);
                registration = "app.MapGet(config.Metrics.Path,";
            }
            else
            {
                registration = host.Contains($"app.MapHealthChecks(\"{path}\",", StringComparison.Ordinal)
                    ? $"app.MapHealthChecks(\"{path}\","
                    : $"app.MapGet(\"{path}\",";
            }
            var at = host.IndexOf(registration, StringComparison.Ordinal);
            Assert.True(at >= 0, $"The host no longer maps {method} {path} the way the hand-kept list says ({registration}).");

            // The registration ends at the first AllowAnonymous() or RequireAuthorization(...) after it.
            var tail = host[at..];
            var allow = tail.IndexOf(".AllowAnonymous()", StringComparison.Ordinal);
            var require = tail.IndexOf(".RequireAuthorization(\"SystemAuditor\")", StringComparison.Ordinal);
            var first = new[] { allow, require }.Where(i => i >= 0).DefaultIfEmpty(-1).Min();
            Assert.True(first >= 0, $"{path}: no authorization found after its registration.");
            Assert.Equal(anonymous, first == allow);
        }
    }
}
