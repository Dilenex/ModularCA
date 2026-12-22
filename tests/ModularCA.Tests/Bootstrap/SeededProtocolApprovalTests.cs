using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Bootstrap;
using ModularCA.Core.Services;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The built-in request profiles a new install seeds, and whether each waits for an approver. No
/// profile a protocol uses requires approval, so protocol enrollment stays unattended; a request
/// made by hand under the ones EST, SCEP and CMP use waits for an approver all the same, and one
/// under Web TLS, the generic profile ACME uses, does not. Code Signing requires approval.
/// </summary>
public sealed class SeededProtocolApprovalTests
{
    /// <summary>The seeded profiles, by name, with whether each requires approval.</summary>
    [Fact]
    public void A_new_install_seeds_one_web_tls_profile_and_only_code_signing_requires_approval()
    {
        using var db = InMemoryDbContextFactory.Create();

        var profiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);

        Assert.Equal(
            new Dictionary<string, bool>
            {
                ["Web TLS"] = false,
                ["Enterprise Server (EST)"] = false,
                ["MDM Device (SCEP)"] = false,
                ["Enterprise User (CMP)"] = false,
                ["Code Signing"] = true,
            },
            db.RequestProfiles.ToDictionary(p => p.Name, p => p.RequireApproval));
        Assert.Equal(BootstrapProfileSeeder.WebTlsRequestProfileName, profiles["WebServer"].Name);
        Assert.Contains("websites and services, issued over ACME or requested by hand", profiles["WebServer"].Description);
        Assert.DoesNotContain(db.RequestProfiles, p => p.Name.Contains("Internal") || p.Name.Contains("Web Server"));
    }

    /// <summary>
    /// Run again on an install that has request profiles, the seeder hands back the same keys,
    /// the renamed profile and an earlier install's Web Server (ACME) both under WebServer.
    /// </summary>
    [Theory]
    [InlineData("Web TLS")]
    [InlineData("Web Server (ACME)")]
    public void An_install_that_has_request_profiles_keeps_them_and_finds_its_web_profile(string name)
    {
        using var db = InMemoryDbContextFactory.Create();
        db.RequestProfiles.Add(new ModularCA.Shared.Entities.RequestProfileEntity { Name = name, SubjectDnRules = "[]", SanRules = "{}" });
        db.SaveChanges();

        var profiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);

        Assert.Equal(name, profiles["WebServer"].Name);
        Assert.Single(db.RequestProfiles);
    }

    /// <summary>
    /// An install that kept Web Server (ACME) and later gained a profile named Web TLS is keyed
    /// without throwing, the current name first; a look-alike name an operator chose is not taken
    /// for a seeded profile and keeps its own name.
    /// </summary>
    [Fact]
    public void Existing_profiles_are_matched_by_exact_name_and_extras_never_throw()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.RequestProfiles.AddRange(
            new ModularCA.Shared.Entities.RequestProfileEntity { Name = "Web Server (ACME)", SubjectDnRules = "[]", SanRules = "{}" },
            new ModularCA.Shared.Entities.RequestProfileEntity { Name = "Web TLS", SubjectDnRules = "[]", SanRules = "{}" },
            new ModularCA.Shared.Entities.RequestProfileEntity { Name = "Enterprise Server (EST) copy", SubjectDnRules = "[]", SanRules = "{}" },
            new ModularCA.Shared.Entities.RequestProfileEntity { Name = "MDM Device (SCEP)", SubjectDnRules = "[]", SanRules = "{}" });
        db.SaveChanges();

        var profiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);

        Assert.Equal("Web TLS", profiles["WebServer"].Name);
        Assert.Equal("Web Server (ACME)", profiles["Web Server (ACME)"].Name);
        Assert.False(profiles.ContainsKey("EnterpriseServer"));
        Assert.Equal("Enterprise Server (EST) copy", profiles["Enterprise Server (EST) copy"].Name);
        Assert.Equal("MDM Device (SCEP)", profiles["MdmDevice"].Name);
    }

    /// <summary>
    /// No protocol's seeded request profile requires approval, so the protocol enrolls unattended;
    /// once the first setup's protocol defaults name them, a request made by hand under the
    /// profiles EST, SCEP and CMP use waits for an approver, and one under Web TLS does not.
    /// </summary>
    [Theory]
    [InlineData("ACME", false)]
    [InlineData("EST", true)]
    [InlineData("SCEP", true)]
    [InlineData("CMP", true)]
    public async Task A_protocol_s_seeded_profile_needs_no_approval_and_a_request_by_hand_under_it_waits_unless_it_is_web_tls(string protocol, bool byHand)
    {
        using var db = InMemoryDbContextFactory.Create();
        var profiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db);
        BootstrapProfileSeeder.SeedProtocolDefaults(db, profiles);
        var profile = profiles[BootstrapProfileSeeder.RequestProfileKeyFor(protocol)!];

        Assert.False(profile.RequireApproval);
        Assert.DoesNotContain("approval", profile.Description ?? "", StringComparison.OrdinalIgnoreCase);
        var enforcement = new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));
        Assert.Equal(byHand, await enforcement.ByHandNeedsApprovalAsync(profile.Id, profile.DefaultCertProfileId));
    }

    /// <summary>The seeded defaults name the Web TLS request profile, and none names the console's own certificate profile.</summary>
    [Fact]
    public void The_seeded_defaults_name_web_tls_and_not_the_console_s_certificate_profile()
    {
        Assert.Equal(StandardCertProfiles.TlsServer, StandardCertProfiles.DefaultForRequestProfile["Web TLS"]);
        Assert.DoesNotContain(SystemCertProfiles.WebTls, StandardCertProfiles.DefaultForRequestProfile.Values);
    }

    /// <summary>
    /// Nothing in the product names the request profiles a new install no longer seeds, outside
    /// the seeder's lookup that still finds an earlier install's web profile and the database
    /// migrations that describe earlier installs.
    /// </summary>
    [Fact]
    public void Nothing_in_the_product_names_the_old_request_profiles()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root != null && !File.Exists(Path.Combine(root.FullName, "ModularCA.sln")))
            root = root.Parent;
        Assert.NotNull(root);

        var offenders = new List<string>();
        foreach (var dir in root!.GetDirectories())
        {
            var product = dir.Name.StartsWith("ModularCA.", StringComparison.Ordinal)
                || dir.Name is "modularca.adminui" or "modularca.docsui" or "modularca.setupui" or "modularca.publicui" or "shared";
            if (!product)
                continue;
            foreach (var file in dir.EnumerateFiles("*.*", SearchOption.AllDirectories))
            {
                var path = file.FullName.Replace('\\', '/');
                if (path.Contains("/bin/") || path.Contains("/obj/") || path.Contains("/node_modules/") || path.Contains("/dist/")
                    || path.Contains("/Migrations/") || path.Contains("/api-reference/")
                    || file.Extension is not (".cs" or ".ts" or ".tsx"))
                    continue;
                var text = File.ReadAllText(file.FullName);
                if (text.Contains("Web Server (ACME)") || text.Contains("Web TLS (Internal)"))
                    offenders.Add(path[(root.FullName.Length + 1)..]);
            }
        }
        // The seeder finds an earlier install's web profile by its exact name, and the guides say
        // what an earlier install keeps; nothing else names them.
        Assert.Equal(["ModularCA.Bootstrap/BootstrapProfileSeeder.cs", "modularca.docsui/src/pages/AdminUiGuide.tsx", "modularca.docsui/src/pages/WhatsNew.tsx"],
            offenders.Order(StringComparer.Ordinal));
    }
}
