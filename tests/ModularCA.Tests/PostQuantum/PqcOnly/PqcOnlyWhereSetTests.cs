using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// Where a message says PQC Only is set, as Protocol Config's advisories and Windows
/// Autoenrollment's readiness both name it: the instance when the instance set it (not the space
/// it reaches), both when both did, the space when only the space did.
/// </summary>
public sealed class PqcOnlyWhereSetTests
{
    private static readonly DateTime Since = new(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);

    private static EffectivePolicy Space(string source)
        => EffectivePolicy.ForInstance(new SecurityPolicyEntity { PqcOnlySince = Since }) with { SpaceId = Guid.NewGuid(), Scope = "Lab", PqcOnlySource = source };

    [Fact]
    public void The_instance_s_own_mode_is_set_by_the_instance()
        => Assert.Equal("the instance", PqcOnlyWhereSet.Describe(EffectivePolicy.ForInstance(new SecurityPolicyEntity { PqcOnlySince = Since })));

    [Fact]
    public void A_space_in_the_mode_only_through_the_instance_names_the_instance_not_the_space()
        => Assert.Equal("the instance", PqcOnlyWhereSet.Describe(Space(EffectivePolicy.PqcOnlyInstance)));

    [Fact]
    public void A_space_that_set_it_itself_is_named()
        => Assert.Equal("space 'Lab'", PqcOnlyWhereSet.Describe(Space(EffectivePolicy.PqcOnlySpace)));

    [Fact]
    public void Both_are_named_when_both_set_it()
        => Assert.Equal("the instance and space 'Lab'", PqcOnlyWhereSet.Describe(Space(EffectivePolicy.PqcOnlyBoth)));
}
