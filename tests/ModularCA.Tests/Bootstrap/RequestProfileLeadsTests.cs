using ModularCA.Bootstrap;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Tests.PostQuantum.PqcOnly;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The request profile leads the certificate profile: a fresh setup gives each enrollment
/// protocol the certificate profile its request profile defaults to, a CA created later gets the
/// same through the defaults for new CAs, and a token's defaults follow the request profile when
/// the CA's configuration pairs it with a profile it does not allow.
/// </summary>
public sealed class RequestProfileLeadsTests
{
    private static readonly Dictionary<string, string> Expected = new()
    {
        ["ACME"] = StandardCertProfiles.TlsServer,
        ["EST"] = StandardCertProfiles.TlsServerAndClient,
        ["SCEP"] = StandardCertProfiles.DeviceClient,
        ["CMP"] = StandardCertProfiles.UserAuthenticationAndEmail,
    };

    private static string CertProfileName(ModularCADbContext db, Guid? id) => db.CertProfiles.Single(p => p.Id == id).Name;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_fresh_setup_pairs_each_protocol_as_its_request_profile_allows(bool pqcOnly)
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, root) = PqcOnlySetupTests.SeedLikeSetup(db, pqcOnly, DateTime.UtcNow);

        var rows = db.CaProtocolConfigs.Where(c => c.CaId == root.Id).ToList();
        foreach (var row in rows.Where(r => r.RequestProfileId != null))
        {
            Assert.Null((await RequestProfileCertProfiles.CheckAsync(db, row.RequestProfileId!.Value, row.CertProfileId!.Value)).Refusal);
            Assert.Equal(db.RequestProfiles.Single(p => p.Id == row.RequestProfileId).DefaultCertProfileId, row.CertProfileId);
        }
        foreach (var (protocol, profile) in Expected.Where(e => !(pqcOnly && e.Key == "SCEP")))
            Assert.Equal(profile, CertProfileName(db, rows.Single(r => r.Protocol == protocol).CertProfileId));
        // MSAE templates name their own pair, and OCSP issues nothing: both keep the setup's leaf profile.
        Assert.Equal("Main Certificate Profile", CertProfileName(db, rows.Single(r => r.Protocol == "MSAE").CertProfileId));
        Assert.Equal("Main Certificate Profile", CertProfileName(db, rows.Single(r => r.Protocol == "OCSP").CertProfileId));
        Assert.Null(rows.Single(r => r.Protocol == "MSAE").RequestProfileId);
    }

    [Fact]
    public void A_request_profile_with_no_usable_default_leaves_the_setup_choice()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (signing, _) = PqcOnlySetupTests.SeedLikeSetup(db, pqcOnly: false, DateTime.UtcNow);
        var main = db.CertProfiles.Single(p => p.Name == "Main Certificate Profile");
        var requestProfiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);
        // One designates nothing; another designates a profile bound to some other CA.
        requestProfiles["WebServer"].DefaultCertProfileId = null;
        var elsewhere = new CertProfileEntity { Name = "Elsewhere", CertificateAuthorityId = Guid.NewGuid(), KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        db.CertProfiles.Add(elsewhere);
        requestProfiles["EnterpriseServer"].DefaultCertProfileId = elsewhere.Id;
        requestProfiles["EnterpriseServer"].AllowedCertProfileIds = "[]";
        var second = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Second", Label = "second", Type = "Root" };
        db.CertificateAuthorities.Add(second);
        db.SaveChanges();

        BootstrapProfileSeeder.SeedProtocolConfigs(db, second, signing, main, requestProfiles);

        var rows = db.CaProtocolConfigs.Where(c => c.CaId == second.Id).ToDictionary(c => c.Protocol);
        Assert.Equal(main.Id, rows["ACME"].CertProfileId);
        Assert.Equal(main.Id, rows["EST"].CertProfileId);
        Assert.Equal(StandardCertProfiles.DeviceClient, CertProfileName(db, rows["SCEP"].CertProfileId));
    }

    [Fact]
    public async Task A_CA_created_later_takes_the_request_profiles_default_unless_the_default_names_a_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        PqcOnlySetupTests.SeedLikeSetup(db, pqcOnly: false, DateTime.UtcNow);
        var requestProfiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);
        BootstrapProfileSeeder.SeedProtocolDefaults(db, requestProfiles);

        var resolved = await ProtocolDefaults.ResolveAsync(db, Guid.NewGuid(), Guid.NewGuid());
        foreach (var (protocol, profile) in Expected)
        {
            var d = resolved.Single(r => r.Protocol == protocol);
            Assert.Equal(profile, d.CertProfileName);
            Assert.True(d.CertProfileFromRequestProfile);
            Assert.Null((await RequestProfileCertProfiles.CheckAsync(db, d.RequestProfileId!.Value, d.CertProfileId!.Value)).Refusal);
        }
        var msae = resolved.Single(r => r.Protocol == "MSAE");
        Assert.Equal("Main Certificate Profile", msae.CertProfileName);
        Assert.False(msae.CertProfileFromRequestProfile);

        // A default that names its certificate profile keeps it.
        var main = db.CertProfiles.Single(p => p.Name == "Main Certificate Profile");
        db.ProtocolDefaults.Single(d => d.Protocol == "EST").CertProfileId = main.Id;
        db.SaveChanges();
        var est = (await ProtocolDefaults.ResolveAsync(db, null)).Single(r => r.Protocol == "EST");
        Assert.Equal(main.Id, est.CertProfileId);
        Assert.False(est.CertProfileFromRequestProfile);
    }

    [Fact]
    public async Task A_token_follows_the_request_profile_when_the_configuration_pairs_it_with_a_profile_it_does_not_allow()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (signing, root) = PqcOnlySetupTests.SeedLikeSetup(db, pqcOnly: false, DateTime.UtcNow);
        var certificate = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N"), Pem = "", SubjectDN = "CN=Example Root CA",
            Issuer = "CN=Example Root CA", IsCA = true,
        };
        db.Certificates.Add(certificate);
        root.CertificateId = certificate.CertificateId;
        signing.IssuerId = certificate.CertificateId;
        db.SaveChanges();
        var est = db.CaProtocolConfigs.Single(c => c.CaId == root.Id && c.Protocol == "EST");
        var tlsServer = est.CertProfileId;

        // As a fresh setup pairs it: taken as it is.
        var fresh = await EnrollmentTokenRules.PageDefaultsAsync(db, root);
        Assert.Equal((tlsServer, est.RequestProfileId, "EST", false), (fresh.CertProfileId, fresh.RequestProfileId, fresh.FromProtocol, fresh.CertProfileFromRequestProfile));

        // As an earlier version paired it: the request profile leads, where it used to be left unset.
        est.CertProfileId = db.CertProfiles.Single(p => p.Name == "Main Certificate Profile").Id;
        db.SaveChanges();
        var earlier = await EnrollmentTokenRules.PageDefaultsAsync(db, root);
        Assert.Equal(tlsServer, earlier.CertProfileId);
        Assert.Equal(est.RequestProfileId, earlier.RequestProfileId);
        Assert.Equal(signing.Id, earlier.SigningProfileId);
        Assert.True(earlier.CertProfileFromRequestProfile);

        // A request profile whose profiles the CA cannot use: the configuration's profile, no request profile.
        var requestProfile = db.RequestProfiles.Single(p => p.Id == est.RequestProfileId);
        var elsewhere = new CertProfileEntity { Name = "Elsewhere", CertificateAuthorityId = Guid.NewGuid(), KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        db.CertProfiles.Add(elsewhere);
        requestProfile.DefaultCertProfileId = elsewhere.Id;
        requestProfile.AllowedCertProfileIds = "[]";
        db.SaveChanges();
        var unusable = await EnrollmentTokenRules.PageDefaultsAsync(db, root);
        Assert.Equal(est.CertProfileId, unusable.CertProfileId);
        Assert.Null(unusable.RequestProfileId);
        Assert.False(unusable.CertProfileFromRequestProfile);
    }

    /// <summary>
    /// A request profile that designates only profiles a new CA cannot use: the built-in profile
    /// is kept, and the resolution says the lead was not followed, for the creator of the CA.
    /// </summary>
    [Fact]
    public async Task A_lead_that_cannot_be_followed_keeps_the_built_in_profile_and_says_so()
    {
        using var db = InMemoryDbContextFactory.Create();
        PqcOnlySetupTests.SeedLikeSetup(db, pqcOnly: false, DateTime.UtcNow);
        var elsewhere = new CertProfileEntity { Name = "Elsewhere", CertificateAuthorityId = Guid.NewGuid(), KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        db.CertProfiles.Add(elsewhere);
        var stranded = new RequestProfileEntity { Name = "Stranded", DefaultCertProfileId = elsewhere.Id };
        var open = new RequestProfileEntity { Name = "Open" };
        db.RequestProfiles.AddRange(stranded, open);
        db.ProtocolDefaults.AddRange(
            new ProtocolDefaultEntity { Protocol = "EST", RequestProfileId = stranded.Id },
            new ProtocolDefaultEntity { Protocol = "ACME", RequestProfileId = open.Id });
        db.SaveChanges();

        var resolved = await ProtocolDefaults.ResolveAsync(db, null, Guid.NewGuid());
        var est = resolved.Single(d => d.Protocol == "EST");
        Assert.Equal("Main Certificate Profile", est.CertProfileName);
        Assert.True(est.RequestProfileLeadNotFollowed);
        Assert.False(est.CertProfileFromRequestProfile);
        // Designating nothing allows any profile: nothing to report.
        Assert.False(resolved.Single(d => d.Protocol == "ACME").RequestProfileLeadNotFollowed);
        Assert.True((await ProtocolDefaults.RequestProfileLeadAsync(db, stranded.Id, Guid.NewGuid(), null)).CannotFollow);
        Assert.False((await ProtocolDefaults.RequestProfileLeadAsync(db, Guid.NewGuid(), Guid.NewGuid(), null)).CannotFollow);
    }

    /// <summary>
    /// The refusal names only the allowed profiles the CA in question can use, and says so when
    /// that leaves none. A request profile that does not exist is reported as not found, not as allowing.
    /// </summary>
    [Fact]
    public async Task A_refusal_names_only_what_the_CA_can_use_and_a_missing_request_profile_is_not_found()
    {
        using var db = InMemoryDbContextFactory.Create();
        PqcOnlySetupTests.SeedLikeSetup(db, pqcOnly: false, DateTime.UtcNow);
        var main = db.CertProfiles.Single(p => p.Name == "Main Certificate Profile");
        var tls = db.CertProfiles.Single(p => p.Name == StandardCertProfiles.TlsServer);
        var secret = new CertProfileEntity { Name = "Another space's secret", SpaceId = Guid.NewGuid(), KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        db.CertProfiles.Add(secret);
        var mixed = new RequestProfileEntity { Name = "Mixed", DefaultCertProfileId = secret.Id, AllowedCertProfileIds = $"[\"{tls.Id}\"]" };
        var hidden = new RequestProfileEntity { Name = "Hidden", DefaultCertProfileId = secret.Id };
        db.RequestProfiles.AddRange(mixed, hidden);
        db.SaveChanges();
        var usable = await RequestProfileCertProfiles.UsableIdsAsync(db, Guid.NewGuid(), null);

        var named = (await RequestProfileCertProfiles.CheckAsync(db, mixed.Id, main.Id, usable)).Refusal!;
        Assert.EndsWith("Allowed: TLS Server.", named);
        Assert.DoesNotContain("secret", named);
        var none = (await RequestProfileCertProfiles.CheckAsync(db, hidden.Id, main.Id, usable)).Refusal!;
        Assert.EndsWith($"Allowed: {RequestProfileCertProfiles.NoneThisCaCanUse}.", none);
        Assert.DoesNotContain("secret", none);

        var missing = await RequestProfileCertProfiles.CheckAsync(db, Guid.NewGuid(), main.Id, usable);
        Assert.False(missing.RequestProfileFound);
        Assert.Null(missing.Refusal);
        Assert.Null(await RequestProfileCertProfiles.DesignationAsync(db, Guid.NewGuid()));
    }

    /// <summary>
    /// A fresh setup's EST request profile defaults to TLS Server and Client and also allows TLS
    /// Server, so an EST configuration on TLS Server, as an upgraded install has it, is a pair it
    /// allows, and a token follows the default, TLS Server and Client.
    /// </summary>
    [Fact]
    public async Task The_EST_request_profile_allows_TLS_Server_beside_its_default()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, root) = PqcOnlySetupTests.SeedLikeSetup(db, pqcOnly: false, DateTime.UtcNow);
        var est = db.CaProtocolConfigs.Single(c => c.CaId == root.Id && c.Protocol == "EST");
        var tls = db.CertProfiles.Single(p => p.Name == StandardCertProfiles.TlsServer);
        var both = db.CertProfiles.Single(p => p.Name == StandardCertProfiles.TlsServerAndClient);
        var main = db.CertProfiles.Single(p => p.Name == "Main Certificate Profile");

        Assert.Equal(both.Id, est.CertProfileId);
        var designation = (await RequestProfileCertProfiles.DesignationAsync(db, est.RequestProfileId!.Value))!.Value;
        Assert.Equal(both.Id, designation.Default);
        Assert.Equal([both.Id, tls.Id], designation.Designated);
        Assert.Null((await RequestProfileCertProfiles.CheckAsync(db, est.RequestProfileId!.Value, tls.Id)).Refusal);
        Assert.NotNull((await RequestProfileCertProfiles.CheckAsync(db, est.RequestProfileId!.Value, main.Id)).Refusal);

        // Enrollment under either profile the configuration may name: TLS Server stays TLS Server.
        var resolution = new RequestProfileValidationService(db, new ProfileResolutionService(db, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProfileResolutionService>.Instance));
        Assert.Equal(tls.Id, (await resolution.ResolveCertProfileIdAsync(null, tls.Id, est.RequestProfileId)).CertProfileId);
        Assert.Equal(both.Id, (await resolution.ResolveCertProfileIdAsync(null, both.Id, est.RequestProfileId)).CertProfileId);
    }

    [Fact]
    public async Task Token_defaults_follow_a_named_request_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (signing, root) = PqcOnlySetupTests.SeedLikeSetup(db, pqcOnly: false, DateTime.UtcNow);
        var certificate = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N"), Pem = "", SubjectDN = "CN=Example Root CA",
            Issuer = "CN=Example Root CA", IsCA = true,
        };
        db.Certificates.Add(certificate);
        root.CertificateId = certificate.CertificateId;
        signing.IssuerId = certificate.CertificateId;
        var device = db.CertProfiles.Single(p => p.Name == StandardCertProfiles.DeviceClient);
        var devices = new RequestProfileEntity { Name = "Devices", DefaultCertProfileId = device.Id };
        var open = new RequestProfileEntity { Name = "Open" };
        db.RequestProfiles.AddRange(devices, open);
        db.SaveChanges();
        var estProfile = db.CaProtocolConfigs.Single(c => c.CaId == root.Id && c.Protocol == "EST").CertProfileId;

        var led = await EnrollmentTokenRules.PageDefaultsAsync(db, root, devices.Id);
        Assert.Equal((device.Id, devices.Id), (led.CertProfileId!.Value, led.RequestProfileId!.Value));
        var kept = await EnrollmentTokenRules.PageDefaultsAsync(db, root, open.Id);
        Assert.Equal(estProfile, kept.CertProfileId);
        Assert.Equal(open.Id, kept.RequestProfileId);
    }
}
