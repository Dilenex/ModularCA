using System.Text.Json;
using ModularCA.Bootstrap;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// A new install is given a certificate profile for each kind of certificate its seeded request
/// profiles describe, and each of those request profiles defaults to the one made for it. Each
/// built-in end-entity profile whose maximum allows it gets the default validity of 365 days; CA
/// profiles and the system's own get none.
/// </summary>
public sealed class StandardCertProfileSeedTests
{
    [Fact]
    public void Bootstrap_seeds_the_standard_profiles_and_the_request_profiles_default_to_them()
    {
        using var db = InMemoryDbContextFactory.Create();
        BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.SigningProfiles.Add(signing);
        db.SaveChanges();

        BootstrapProfileSeeder.SeedInfrastructureCertProfiles(db);
        BootstrapProfileSeeder.SeedStandardCertProfiles(db, signing);
        BootstrapProfileSeeder.SeedStandardCertProfiles(db, signing);
        var requestProfiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);

        foreach (var standard in StandardCertProfiles.All)
        {
            var profile = Assert.Single(db.CertProfiles, p => p.Name == standard.Name);
            Assert.False(profile.IsCaProfile);
            Assert.True(profile.CanBeDeleted);
            Assert.Equal(standard.KeyUsages, JsonSerializer.Deserialize<string[]>(profile.KeyUsages));
            Assert.Equal(standard.ExtendedKeyUsageOids, JsonSerializer.Deserialize<string[]>(profile.ExtendedKeyUsages));
            Assert.Equal(StandardCertProfiles.ValidityPeriodMin, profile.ValidityPeriodMin);
            Assert.Equal(standard.ValidityPeriodMax, profile.ValidityPeriodMax);
            Assert.Equal(StandardCertProfiles.SeededValidityDefault, profile.ValidityPeriodDefault);
            Assert.Single(db.AllowedCertProfileSigningProfiles, l => l.CertProfileId == profile.Id && l.SigningProfileId == signing.Id);
            Assert.Null(SystemCertProfiles.PurposeOf(profile.Name));
        }

        Assert.Equal(6, requestProfiles.Count);
        Assert.Equal(6, StandardCertProfiles.DefaultForRequestProfile.Count);
        foreach (var (requestProfileName, certProfileName) in StandardCertProfiles.DefaultForRequestProfile)
        {
            var requestProfile = Assert.Single(db.RequestProfiles, p => p.Name == requestProfileName);
            Assert.Equal(db.CertProfiles.Single(p => p.Name == certProfileName).Id, requestProfile.DefaultCertProfileId);
            // Only the default, but for EST, which also allows TLS Server: an allowed list holds a
            // protocol's configured profile to it.
            Assert.Equal(requestProfileName == "Enterprise Server (EST)"
                    ? $"[\"{db.CertProfiles.Single(p => p.Name == StandardCertProfiles.TlsServer).Id}\"]"
                    : "[]",
                requestProfile.AllowedCertProfileIds);
        }
        Assert.Equal(StandardCertProfiles.TlsServerAndClient, StandardCertProfiles.DefaultForRequestProfile["Enterprise Server (EST)"]);
        Assert.Equal(StandardCertProfiles.TlsServer, Assert.Single(StandardCertProfiles.AlsoAllowedForRequestProfile).Value);

        // The system's own profiles take their maximum.
        foreach (var name in new[] { SystemCertProfiles.Tsa, SystemCertProfiles.OcspResponder, SystemCertProfiles.CmpSigner, SystemCertProfiles.WebTls })
            Assert.Null(db.CertProfiles.Single(p => p.Name == name).ValidityPeriodDefault);
    }

    [Fact]
    public void The_TLS_Server_and_Client_profile_serves_server_and_client_authentication()
    {
        var both = Assert.Single(StandardCertProfiles.All, p => p.Name == StandardCertProfiles.TlsServerAndClient);
        var tls = Assert.Single(StandardCertProfiles.All, p => p.Name == StandardCertProfiles.TlsServer);
        Assert.Equal(["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"], both.ExtendedKeyUsageOids);
        Assert.Equal(tls.KeyUsages, both.KeyUsages);
        Assert.Equal(tls.ValidityPeriodMax, both.ValidityPeriodMax);
        Assert.False(SystemCertProfiles.IsNameBound(both.Name));
    }

    /// <summary>
    /// The owner's rule for a new install: 365 days on every built-in end-entity profile whose
    /// maximum is at least that long, none on a shorter one, a CA profile or a system profile.
    /// </summary>
    [Theory]
    [InlineData("TLS Server", false, "P397D", "P365D")]
    [InlineData("Device Client", false, "P2Y", "P365D")]
    [InlineData("Code Signing", false, "P1Y", "P365D")]
    [InlineData("Main Certificate Profile", false, "P397D", "P365D")]
    [InlineData("Encryption (ML-KEM)", false, "P1Y", "P365D")]
    [InlineData("Short Lived", false, "P90D", null)]
    [InlineData("Short Lived", false, "P364D", null)]
    [InlineData("No Maximum", false, null, "P365D")]
    [InlineData("Main CA Certificate Profile", true, "P25Y", null)]
    [InlineData("Web TLS Certificate Profile", false, "P397D", null)]
    [InlineData("TSA Certificate Profile", false, "P10Y", null)]
    public void The_seeded_default_is_365_days_where_the_maximum_allows_it(string name, bool isCa, string? max, string? expected)
        => Assert.Equal(expected, StandardCertProfiles.SeededDefaultFor(name, isCa, max));

    [Fact]
    public void Bootstrap_gives_the_main_profiles_their_seeded_default()
    {
        using var db = InMemoryDbContextFactory.Create();
        BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());
        BootstrapProfileSeeder.CreateCertProfile(db, "Main CA Certificate Profile", "CA", ["Key Cert Sign", "CRL Sign"], [], false, true,
            "[]", "[]", "[]", "P5Y", "P25Y");
        BootstrapProfileSeeder.CreateCertProfile(db, "Main Certificate Profile", "leaf", ["Digital Signature"], ["Server Authentication"], false, false,
            "[]", "[]", "[]", "P47D", "P397D");

        Assert.Null(db.CertProfiles.Single(p => p.Name == "Main CA Certificate Profile").ValidityPeriodDefault);
        Assert.Equal("P365D", db.CertProfiles.Single(p => p.Name == "Main Certificate Profile").ValidityPeriodDefault);
    }
}
