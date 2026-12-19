using ModularCA.Shared.Authorization;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// Pins <see cref="ControlledTier.Dominates"/> over every ordered pair of tiers against a table
/// written here, not derived from the implementation, plus the enum values persisted in ceremony
/// parameters and <see cref="ControlledTier.Covering"/>.
/// </summary>
public class ControlledTierDominanceTests
{
    private static readonly Guid T1 = Guid.Parse("00000000-0000-0000-0000-0000000000a1");
    private static readonly Guid T2 = Guid.Parse("00000000-0000-0000-0000-0000000000a2");
    private static readonly Guid X1 = Guid.Parse("00000000-0000-0000-0000-0000000000c1");
    private static readonly Guid X2 = Guid.Parse("00000000-0000-0000-0000-0000000000c2");
    private static readonly Guid Y = Guid.Parse("00000000-0000-0000-0000-0000000000c3");
    private static readonly Guid I = Guid.Parse("00000000-0000-0000-0000-0000000000c4");

    // Undefined levels carry CA X1 in space T1, so neither a CA nor a space scope can rescue them.
    private static readonly Dictionary<string, ControlledTier> Tiers = new()
    {
        ["Super"] = new(ControlledTierLevel.SystemSuper, null),
        ["Admin"] = new(ControlledTierLevel.SystemAdmin, null),
        ["SysOp"] = new(ControlledTierLevel.SystemOperator, null),
        ["OA(T1)"] = new(ControlledTierLevel.SpaceAdmin, null) { SpaceId = T1 },
        ["OA(T2)"] = new(ControlledTierLevel.SpaceAdmin, null) { SpaceId = T2 },
        ["OO(T1)"] = new(ControlledTierLevel.SpaceOperator, null) { SpaceId = T1 },
        ["OO(T2)"] = new(ControlledTierLevel.SpaceOperator, null) { SpaceId = T2 },
        ["CA(X1|T1)"] = new(ControlledTierLevel.CaAdmin, X1) { SpaceId = T1 },
        ["CA(X2|T1)"] = new(ControlledTierLevel.CaAdmin, X2) { SpaceId = T1 },
        ["CA(Y|T2)"] = new(ControlledTierLevel.CaAdmin, Y) { SpaceId = T2 },
        ["CA(I|null)"] = new(ControlledTierLevel.CaAdmin, I),
        ["CO(X1|T1)"] = new(ControlledTierLevel.CaOperator, X1) { SpaceId = T1 },
        ["CO(X2|T1)"] = new(ControlledTierLevel.CaOperator, X2) { SpaceId = T1 },
        ["CO(Y|T2)"] = new(ControlledTierLevel.CaOperator, Y) { SpaceId = T2 },
        ["raw0"] = new((ControlledTierLevel)0, X1) { SpaceId = T1 },
        ["raw1"] = new((ControlledTierLevel)1, X1) { SpaceId = T1 },
        ["raw99"] = new((ControlledTierLevel)99, X1) { SpaceId = T1 },
    };

    private static readonly string[] All = Tiers.Keys.ToArray();

    /// <summary>What each actor dominates. Anything not listed is not dominated.</summary>
    private static readonly Dictionary<string, string[]> Expected = new()
    {
        ["Super"] = All,
        ["Admin"] = All.Where(t => t != "Super").ToArray(),
        // An operator tier dominates nothing, not even its own (the owner's decision, 2026-12-18):
        // a change to an operator needs an administrator or a manager of its scope.
        ["SysOp"] = [],
        ["OA(T1)"] = ["OA(T1)", "OO(T1)", "CA(X1|T1)", "CA(X2|T1)", "CO(X1|T1)", "CO(X2|T1)"],
        ["OA(T2)"] = ["OA(T2)", "OO(T2)", "CA(Y|T2)", "CO(Y|T2)"],
        ["OO(T1)"] = [],
        ["OO(T2)"] = [],
        // A CA admin dominates its own CA's operators; a CA operator only its own tier. A space
        // operator dominates neither: it approves key ceremonies, not who operates a CA.
        ["CA(X1|T1)"] = ["CA(X1|T1)", "CO(X1|T1)"],
        ["CA(X2|T1)"] = ["CA(X2|T1)", "CO(X2|T1)"],
        ["CA(Y|T2)"] = ["CA(Y|T2)", "CO(Y|T2)"],
        ["CA(I|null)"] = ["CA(I|null)"],
        ["CO(X1|T1)"] = [],
        ["CO(X2|T1)"] = [],
        ["CO(Y|T2)"] = [],
        ["raw0"] = [],
        ["raw1"] = [],
        ["raw99"] = [],
    };

    public static TheoryData<string, string> Pairs()
    {
        var data = new TheoryData<string, string>();
        foreach (var actor in All)
            foreach (var target in All)
                data.Add(actor, target);
        return data;
    }

    [Theory]
    [MemberData(nameof(Pairs))]
    public void Dominance_matches_the_table(string actor, string target)
    {
        Assert.Equal(Expected[actor].Contains(target), Tiers[actor].Dominates(Tiers[target]));
    }

    /// <summary>
    /// Covers compares tiers, not people: a tier is at or above itself (an operator tier
    /// included) and above what it dominates, and never at or above a tier of another scope.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pairs))]
    public void Covers_is_the_same_tier_or_dominance(string actor, string target)
    {
        var same = actor == target && !actor.StartsWith("raw", StringComparison.Ordinal);
        Assert.Equal(same || Expected[actor].Contains(target), Tiers[actor].Covers(Tiers[target]));
    }

    [Fact]
    public void A_ca_tier_matches_on_the_ca_not_the_space()
    {
        var x1NoSpace = new ControlledTier(ControlledTierLevel.CaAdmin, X1);
        Assert.True(Tiers["CA(X1|T1)"].Dominates(x1NoSpace));
        Assert.True(x1NoSpace.Dominates(Tiers["CA(X1|T1)"]));
        Assert.False(Tiers["OA(T1)"].Dominates(x1NoSpace));
    }

    [Fact]
    public void Persisted_levels_are_pinned_and_1_is_reserved()
    {
        Assert.Equal(2, (int)ControlledTierLevel.CaAdmin);
        Assert.Equal(3, (int)ControlledTierLevel.SystemAdmin);
        Assert.Equal(4, (int)ControlledTierLevel.SystemSuper);
        Assert.Equal(5, (int)ControlledTierLevel.SpaceOperator);
        Assert.Equal(6, (int)ControlledTierLevel.SpaceAdmin);
        Assert.Equal(7, (int)ControlledTierLevel.SystemOperator);
        // The CA operator tier of 0.4.4 is a new value: 1 stays reserved, so a stored ceremony
        // that carries it keeps failing closed.
        Assert.Equal(8, (int)ControlledTierLevel.CaOperator);
        // The manager tiers of 0.4.7 (ca.manage) are appended.
        Assert.Equal(9, (int)ControlledTierLevel.SystemManager);
        Assert.Equal(10, (int)ControlledTierLevel.SpaceManager);
        Assert.Equal(11, (int)ControlledTierLevel.CaManager);
        Assert.False(Enum.IsDefined(typeof(ControlledTierLevel), 1));
        Assert.Equal(new[] { 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 }, Enum.GetValues<ControlledTierLevel>().Select(l => (int)l).OrderBy(v => v));
    }

    private static ControlledTier? Cover(params string[] names) => ControlledTier.Covering(names.Select(n => (ControlledTier?)Tiers[n]));

    [Fact]
    public void Covering_a_same_scope_set_is_its_maximum()
    {
        Assert.Equal(Tiers["OA(T1)"], Cover("CA(X1|T1)", "OO(T1)", "OA(T1)"));
        Assert.Equal(Tiers["CA(X1|T1)"], Cover("CA(X1|T1)"));
        Assert.Equal(Tiers["OO(T1)"], Cover("OO(T1)", "OO(T1)"));
        Assert.Equal(Tiers["SysOp"], Cover("SysOp"));
        Assert.Equal(Tiers["Admin"], Cover("SysOp", "Admin", "OA(T2)"));
    }

    [Fact]
    public void Covering_an_incomparable_set_is_system_admin()
    {
        var admin = Tiers["Admin"];
        Assert.Equal(admin, Cover("CA(X1|T1)", "CA(X2|T1)"));
        Assert.Equal(admin, Cover("CA(X1|T1)", "OO(T1)"));
        Assert.Equal(admin, Cover("OA(T1)", "OA(T2)"));
        Assert.Equal(admin, Cover("SysOp", "OO(T1)"));
        Assert.Equal(admin, Cover("SysOp", "CA(I|null)"));
        Assert.Equal(admin, Cover("raw1"));
        Assert.Equal(admin, Cover("raw0", "CA(X1|T1)"));
    }

    [Fact]
    public void Covering_with_any_super_is_super()
    {
        Assert.Equal(Tiers["Super"], Cover("CA(X1|T1)", "Super"));
        Assert.Equal(Tiers["Super"], Cover("raw99", "OA(T1)", "CA(Y|T2)", "Super"));
    }

    [Fact]
    public void Covering_nothing_is_null()
    {
        Assert.Null(ControlledTier.Covering([]));
        Assert.Null(ControlledTier.Covering([null, null]));
    }
}
