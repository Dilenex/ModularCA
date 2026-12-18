using ModularCA.Bootstrap;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The protocol defaults a first setup writes, so a CA created later holds its protocols'
/// requests to the same seeded request profiles as the setup's own CA, in any space, and an
/// install that already has defaults is left as it is.
/// </summary>
public class BootstrapProtocolDefaultsTests
{
    [Fact]
    public void A_first_setup_gives_the_instance_defaults_the_seeded_request_profiles()
    {
        using var db = InMemoryDbContextFactory.Create();
        var profiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);

        BootstrapProfileSeeder.SeedProtocolDefaults(db, profiles);

        var rows = db.ProtocolDefaults.ToDictionary(d => d.Protocol);
        Assert.Equal(["ACME", "CMP", "EST", "SCEP"], rows.Keys.Order(StringComparer.Ordinal));
        Assert.All(rows.Values, r =>
        {
            Assert.Null(r.SpaceId);
            Assert.True(r.IsEnabled);
            Assert.Null(r.CertProfileId);
        });
        foreach (var (protocol, row) in rows)
            Assert.Equal(profiles[BootstrapProfileSeeder.RequestProfileKeyFor(protocol)!].Id, row.RequestProfileId);
    }

    [Fact]
    public async Task A_CA_in_any_space_created_after_setup_gets_the_same_request_profiles()
    {
        using var db = InMemoryDbContextFactory.Create();
        var profiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);
        BootstrapProfileSeeder.SeedProtocolDefaults(db, profiles);

        foreach (var space in new Guid?[] { null, Guid.NewGuid() })
        {
            var resolved = (await ProtocolDefaults.ResolveAsync(db, space, Guid.NewGuid())).ToDictionary(d => d.Protocol);
            Assert.Equal(profiles["WebServer"].Id, resolved["ACME"].RequestProfileId);
            Assert.Equal(profiles["EnterpriseServer"].Id, resolved["EST"].RequestProfileId);
            Assert.Equal(profiles["MdmDevice"].Id, resolved["SCEP"].RequestProfileId);
            Assert.Equal(profiles["EnterpriseUser"].Id, resolved["CMP"].RequestProfileId);
            Assert.Null(resolved["MSAE"].RequestProfileId);
            Assert.Null(resolved["OCSP"].RequestProfileId);
            Assert.All(resolved.Values, d => Assert.True(d.Enabled));
        }
    }

    [Fact]
    public void A_PQC_Only_setup_has_no_SCEP_profile_and_so_no_SCEP_default()
    {
        using var db = InMemoryDbContextFactory.Create();
        var profiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db, pqcOnly: true);

        BootstrapProfileSeeder.SeedProtocolDefaults(db, profiles);

        Assert.DoesNotContain(db.ProtocolDefaults, d => d.Protocol == "SCEP");
        Assert.Equal(3, db.ProtocolDefaults.Count());
    }

    [Fact]
    public void An_instance_that_has_a_default_of_its_own_is_left_as_it_is()
    {
        using var db = InMemoryDbContextFactory.Create();
        var profiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);
        db.ProtocolDefaults.Add(new ProtocolDefaultEntity { Protocol = "ACME", IsEnabled = false });
        db.SaveChanges();

        BootstrapProfileSeeder.SeedProtocolDefaults(db, profiles);

        var row = Assert.Single(db.ProtocolDefaults);
        Assert.False(row.IsEnabled);
        Assert.Null(row.RequestProfileId);
    }
}
