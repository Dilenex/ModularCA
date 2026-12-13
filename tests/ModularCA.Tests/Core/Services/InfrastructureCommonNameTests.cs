using ModularCA.Core.Services;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>The common name of a CA's helper certificates stays within the 64 characters a common name may have.</summary>
public class InfrastructureCommonNameTests
{
    [Fact]
    public void A_short_ca_name_is_kept_whole()
        => Assert.Equal("Issuing CA OCSP Responder", CaCreationService.InfrastructureCommonName("Issuing CA", "OCSP Responder"));

    [Theory]
    [InlineData("OCSP Responder")]
    [InlineData("TSA")]
    [InlineData("CMP Signer")]
    public void A_long_ca_name_is_cut_so_that_the_whole_fits(string certType)
    {
        var caName = new string('A', 20) + " " + new string('B', 43);

        var name = CaCreationService.InfrastructureCommonName(caName, certType);

        Assert.True(name.Length <= 64, name);
        Assert.EndsWith(" " + certType, name);
        Assert.StartsWith(new string('A', 20), name);
        Assert.DoesNotContain("  ", name);
    }

    [Fact]
    public void A_name_that_just_fits_is_not_cut()
    {
        var caName = new string('A', 64 - " TSA".Length);

        Assert.Equal(caName + " TSA", CaCreationService.InfrastructureCommonName(caName, "TSA"));
    }

    [Fact]
    public void A_cut_never_splits_a_character_outside_the_basic_plane()
    {
        var caName = new string('A', 59) + "\U0001F512" + "tail";

        var name = CaCreationService.InfrastructureCommonName(caName, "TSA");

        Assert.Equal(new string('A', 59) + " TSA", name);
    }
}
