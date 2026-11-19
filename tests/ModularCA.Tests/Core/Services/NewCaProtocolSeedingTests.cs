using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The protocol configurations a CA is given when the real creation service makes it: from the
/// defaults for its scope (<see cref="ProtocolDefaults"/>), never under a profile the application
/// keeps for its own certificates, and with a protocol that cannot run on its key switched off.
/// </summary>
public class NewCaProtocolSeedingTests
{
    private static Dictionary<string, CaProtocolConfigEntity> ConfigsOf(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca)
        => w.Db.CaProtocolConfigs.Where(c => c.CaId == ca.Id).ToDictionary(c => c.Protocol);

    [Fact]
    public async Task With_no_default_stored_a_new_CA_issues_under_a_leaf_profile_that_is_not_a_system_one_and_SCEP_is_off_for_a_non_RSA_key()
    {
        var w = EdDsa.SeededWorld();
        var ca = await EdDsa.RootAsync(w, "ECDSA", "Seeding EC Root");

        var configs = ConfigsOf(w, ca);
        Assert.Equal(ProtocolDefaults.Protocols.Order(), configs.Keys.Order());
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
        foreach (var config in configs.Values)
        {
            Assert.Equal(signing.Id, config.SigningProfileId);
            var profile = w.Db.CertProfiles.Single(p => p.Id == config.CertProfileId);
            Assert.False(profile.IsCaProfile);
            Assert.False(SystemCertProfiles.IsNameBound(profile.Name), profile.Name);
            Assert.Equal(config.Protocol != "SCEP", config.IsEnabled);
        }
    }

    [Fact]
    public async Task A_new_CA_starts_from_the_defaults_of_its_space_and_an_existing_CA_is_not_changed_by_them()
    {
        var w = EdDsa.SeededWorld();
        var before = await EdDsa.RootAsync(w, "ECDSA", "Seeding Before Root");
        Assert.True(ConfigsOf(w, before)["ACME"].IsEnabled);

        // The instance turns ACME and EST off; the CA's space turns EST back on.
        w.Db.ProtocolDefaults.AddRange(
            new ProtocolDefaultEntity { Protocol = "ACME", IsEnabled = false },
            new ProtocolDefaultEntity { Protocol = "EST", IsEnabled = false },
            new ProtocolDefaultEntity { Protocol = "EST", SpaceId = w.SpaceId, IsEnabled = true });
        w.Db.SaveChanges();

        var after = await EdDsa.RootAsync(w, "RSA", "Seeding After Root");
        var configs = ConfigsOf(w, after);
        Assert.False(configs["ACME"].IsEnabled);
        Assert.True(configs["EST"].IsEnabled);
        Assert.True(configs["CMP"].IsEnabled);
        // An RSA key can serve SCEP, so it starts on.
        Assert.True(configs["SCEP"].IsEnabled);

        Assert.True(ConfigsOf(w, before)["ACME"].IsEnabled);
    }
}
