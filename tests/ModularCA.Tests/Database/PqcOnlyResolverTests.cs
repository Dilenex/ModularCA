using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// PQC Only mode as <see cref="EffectivePolicyResolver"/> reports it: the instance's start for the
/// instance, and for a space the earlier of its own start and the instance's, with the source
/// naming which is set. A space id that names no live space reports the mode as on.
/// </summary>
public sealed class PqcOnlyResolverTests
{
    private static readonly DateTime Earlier = new(2026, 12, 1, 9, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime Later = new(2026, 12, 3, 9, 0, 0, DateTimeKind.Utc);

    private static (ModularCA.Database.ModularCADbContext Db, SpaceEntity Space, SpaceEntity Other) World(DateTime? instance, DateTime? space, DateTime? other = null)
    {
        var db = InMemoryDbContextFactory.Create();
        var a = new SpaceEntity { Name = "Acme", Slug = "acme", PqcOnlySince = space };
        var b = new SpaceEntity { Name = "Beta", Slug = "beta", PqcOnlySince = other };
        db.Spaces.AddRange(a, b);
        db.SecurityPolicies.Add(new SecurityPolicyEntity { PqcOnlySince = instance });
        db.SaveChanges();
        return (db, a, b);
    }

    [Fact]
    public async Task With_the_mode_off_everywhere_nothing_is_reported()
    {
        var (db, space, _) = World(null, null);
        using (db)
        {
            var resolver = new EffectivePolicyResolver(db);
            foreach (var policy in new[] { await resolver.ResolveAsync(null), await resolver.ResolveAsync(space.Id) })
            {
                Assert.Null(policy.PqcOnlySince);
                Assert.Null(policy.PqcOnlySource);
                Assert.False(policy.IsPqcOnly);
                Assert.False(policy.IsPqcOnlyByInstance);
            }
        }
    }

    [Fact]
    public async Task With_no_policy_row_the_instance_is_off()
    {
        using var db = InMemoryDbContextFactory.Create();
        var space = new SpaceEntity { Name = "Acme", Slug = "acme" };
        db.Spaces.Add(space);
        db.SaveChanges();
        var resolver = new EffectivePolicyResolver(db);

        Assert.False((await resolver.ResolveAsync(null)).IsPqcOnly);
        Assert.False((await resolver.ResolveAsync(space.Id)).IsPqcOnly);
    }

    [Fact]
    public async Task The_instance_on_puts_itself_and_every_space_in_the_mode()
    {
        var (db, space, other) = World(Earlier, null);
        using (db)
        {
            var resolver = new EffectivePolicyResolver(db);
            var instance = await resolver.ResolveAsync(null);
            Assert.Equal((Earlier, EffectivePolicy.PqcOnlyInstance), (instance.PqcOnlySince, instance.PqcOnlySource));
            foreach (var id in new[] { space.Id, other.Id })
            {
                var policy = await resolver.ResolveAsync(id);
                Assert.Equal((Earlier, EffectivePolicy.PqcOnlyInstance), (policy.PqcOnlySince, policy.PqcOnlySource));
                Assert.True(policy.IsPqcOnlyByInstance);
            }
        }
    }

    [Fact]
    public async Task A_space_on_is_in_the_mode_alone_and_the_instance_and_other_spaces_are_not()
    {
        var (db, space, other) = World(null, Later);
        using (db)
        {
            var resolver = new EffectivePolicyResolver(db);
            var own = await resolver.ResolveAsync(space.Id);
            Assert.Equal((Later, EffectivePolicy.PqcOnlySpace), (own.PqcOnlySince, own.PqcOnlySource));
            Assert.False(own.IsPqcOnlyByInstance);
            Assert.False((await resolver.ResolveAsync(null)).IsPqcOnly);
            Assert.False((await resolver.ResolveAsync(other.Id)).IsPqcOnly);
            Assert.True((await resolver.ResolveForCaAsync(AddCa(db, space.Id)))!.IsPqcOnly);
            Assert.False((await resolver.ResolveForCaAsync(AddCa(db, other.Id)))!.IsPqcOnly);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Both_on_is_reported_as_both_and_the_earlier_start_wins(bool instanceFirst)
    {
        var (db, space, _) = World(instanceFirst ? Earlier : Later, instanceFirst ? Later : Earlier);
        using (db)
        {
            var policy = await new EffectivePolicyResolver(db).ResolveAsync(space.Id);

            Assert.Equal((Earlier, EffectivePolicy.PqcOnlyBoth), (policy.PqcOnlySince, policy.PqcOnlySource));
            Assert.True(policy.IsPqcOnlyByInstance);
        }
    }

    [Fact]
    public async Task An_unknown_or_deleted_space_reports_the_mode_on_so_a_check_fails_closed()
    {
        var (db, _, _) = World(null, null);
        using (db)
        {
            var gone = new SpaceEntity { Name = "Gone", Slug = "gone", IsDeleted = true };
            db.Spaces.Add(gone);
            db.SaveChanges();
            var resolver = new EffectivePolicyResolver(db);

            foreach (var id in new[] { Guid.NewGuid(), gone.Id })
            {
                var policy = await resolver.ResolveAsync(id);
                Assert.False(policy.Found);
                Assert.True(policy.IsPqcOnly);
                Assert.Equal(DateTime.MinValue, policy.PqcOnlySince);
                Assert.Equal(EffectivePolicy.PqcOnlySpace, policy.PqcOnlySource);
            }
            Assert.True(EffectivePolicy.Unknown(Guid.NewGuid()).IsPqcOnly);
        }
    }

    private static Guid AddCa(ModularCA.Database.ModularCADbContext db, Guid? spaceId)
    {
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = $"CA {Guid.NewGuid():N}", Label = $"ca-{Guid.NewGuid():N}"[..20], SpaceId = spaceId };
        db.CertificateAuthorities.Add(ca);
        db.SaveChanges();
        return ca.Id;
    }
}
