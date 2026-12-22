using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// A request profile's default certificate profile counts as one it allows wherever its allowed
/// list is not empty: when a requester names a profile, and when a child request profile's allowed
/// list is held to its parent's. An empty allowed list still means no restriction, and a child list
/// none of which the parent designates takes the parent's set, never an empty list.
/// </summary>
public sealed class RequestProfileDefaultAllowedTests
{
    private sealed record World(ModularCADbContext Db, Guid Tls, Guid Both, Guid Other);

    private static World Seed()
    {
        var db = InMemoryDbContextFactory.Create();
        var tls = new CertProfileEntity { Name = "TLS Server" };
        var both = new CertProfileEntity { Name = "TLS Server and Client" };
        var other = new CertProfileEntity { Name = "Other" };
        db.CertProfiles.AddRange(tls, both, other);
        db.SaveChanges();
        return new World(db, tls.Id, both.Id, other.Id);
    }

    private static RequestProfileEntity Est(World w) => new()
    {
        Name = "Enterprise Server (EST)", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = w.Both, AllowedCertProfileIds = $"[\"{w.Tls}\"]",
    };

    private static ProfileResolutionService Resolver(World w) => new(w.Db, NullLogger<ProfileResolutionService>.Instance);

    [Fact]
    public async Task A_requester_may_name_the_default_of_a_request_profile_with_an_allowed_list()
    {
        var w = Seed();
        var est = Est(w);
        w.Db.RequestProfiles.Add(est);
        w.Db.SaveChanges();
        var service = new RequestProfileValidationService(w.Db, Resolver(w));

        Assert.Equal(w.Both, (await service.ResolveCertProfileIdAsync(w.Both, Guid.Empty, est.Id)).CertProfileId);
        Assert.Equal(w.Tls, (await service.ResolveCertProfileIdAsync(w.Tls, Guid.Empty, est.Id)).CertProfileId);
        var refused = await service.ResolveCertProfileIdAsync(w.Other, Guid.Empty, est.Id);
        Assert.Null(refused.CertProfileId);
        Assert.NotNull(refused.Error);
        // A configuration's profile is used as before when the request profile designates it.
        Assert.Equal(w.Tls, (await service.ResolveCertProfileIdAsync(null, w.Tls, est.Id)).CertProfileId);
        Assert.Equal(w.Both, (await service.ResolveCertProfileIdAsync(null, w.Both, est.Id)).CertProfileId);
    }

    /// <summary>
    /// An empty allowed list beside a default allows only the default, as saving holds it
    /// (MCA-CFG-022); a request profile that designates nothing restricts nothing.
    /// </summary>
    [Fact]
    public async Task An_empty_allowed_list_allows_only_the_default_and_no_designation_restricts_nothing()
    {
        var w = Seed();
        var defaultOnly = new RequestProfileEntity { Name = "Default only", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = w.Both };
        var open = new RequestProfileEntity { Name = "Open", SubjectDnRules = "[]", SanRules = "{}" };
        w.Db.RequestProfiles.AddRange(defaultOnly, open);
        w.Db.SaveChanges();
        var service = new RequestProfileValidationService(w.Db, Resolver(w));

        Assert.True((await service.ResolveCertProfileIdAsync(w.Other, Guid.Empty, defaultOnly.Id)).NotAllowed);
        Assert.True((await service.ResolveCertProfileIdAsync(null, w.Other, defaultOnly.Id)).NotAllowed);
        Assert.Equal(w.Both, (await service.ResolveCertProfileIdAsync(null, w.Both, defaultOnly.Id)).CertProfileId);
        Assert.Equal(w.Other, (await service.ResolveCertProfileIdAsync(w.Other, Guid.Empty, open.Id)).CertProfileId);
        Assert.Equal(w.Other, (await service.ResolveCertProfileIdAsync(null, w.Other, open.Id)).CertProfileId);
    }

    [Fact]
    public async Task A_child_may_list_its_parents_default_and_it_is_kept()
    {
        var w = Seed();
        var est = Est(w);
        var child = new RequestProfileEntity
        {
            Name = "Printers", SubjectDnRules = "[]", SanRules = "{}", InheritanceEnabled = true, InheritsFromId = est.Id,
            AllowedCertProfileIds = $"[\"{w.Both}\"]",
        };
        w.Db.RequestProfiles.AddRange(est, child);
        w.Db.SaveChanges();

        var effective = await Resolver(w).ResolveRequestProfileAsync(child.Id);

        Assert.Equal($"[\"{w.Both}\"]", effective.AllowedCertProfileIds);
        Assert.Empty(await Resolver(w).ValidateRequestProfileInheritanceAsync(child.Id));
    }

    [Fact]
    public async Task A_child_list_the_parent_does_not_designate_takes_the_parents_set_never_an_empty_one()
    {
        var w = Seed();
        var est = Est(w);
        var child = new RequestProfileEntity
        {
            Name = "Printers", SubjectDnRules = "[]", SanRules = "{}", InheritanceEnabled = true, InheritsFromId = est.Id,
            AllowedCertProfileIds = $"[\"{w.Other}\"]",
        };
        w.Db.RequestProfiles.AddRange(est, child);
        w.Db.SaveChanges();

        var effective = await Resolver(w).ResolveRequestProfileAsync(child.Id);

        var allowed = System.Text.Json.JsonSerializer.Deserialize<List<Guid>>(effective.AllowedCertProfileIds)!;
        Assert.Equal(new[] { w.Tls, w.Both }.Order(), allowed.Order());
        Assert.NotEmpty(await Resolver(w).ValidateRequestProfileInheritanceAsync(child.Id));
    }

    /// <summary>
    /// A parent with a default and an empty allowed list designates only that default, and a child
    /// is held to it: a child that lists another certificate profile is refused at save and
    /// resolves to the default alone, however the parent's empty list is written.
    /// </summary>
    [Theory]
    [InlineData("[]")]
    [InlineData("[ ]")]
    [InlineData("null")]
    public async Task A_child_of_a_default_only_parent_is_held_to_that_default(string parentList)
    {
        var w = Seed();
        var parent = new RequestProfileEntity { Name = "Default only", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = w.Both, AllowedCertProfileIds = parentList };
        w.Db.RequestProfiles.Add(parent);
        w.Db.SaveChanges();
        var adds = new RequestProfileEntity
        {
            Name = "Adds one", SubjectDnRules = "[]", SanRules = "{}", InheritanceEnabled = true, InheritsFromId = parent.Id,
            AllowedCertProfileIds = $"[\"{w.Other}\"]",
        };
        var mixes = new RequestProfileEntity
        {
            Name = "Mixes", SubjectDnRules = "[]", SanRules = "{}", InheritanceEnabled = true, InheritsFromId = parent.Id,
            AllowedCertProfileIds = $"[\"{w.Both}\",\"{w.Other}\"]", DefaultCertProfileId = w.Other,
        };
        var plain = new RequestProfileEntity { Name = "Plain", SubjectDnRules = "[]", SanRules = "{}", InheritanceEnabled = true, InheritsFromId = parent.Id, AllowedCertProfileIds = "[]" };
        w.Db.RequestProfiles.AddRange(adds, mixes, plain);
        w.Db.SaveChanges();
        var service = new RequestProfileValidationService(w.Db, Resolver(w));

        foreach (var child in new[] { adds, mixes, plain })
        {
            Assert.True((await service.ResolveCertProfileIdAsync(w.Other, Guid.Empty, child.Id)).NotAllowed);
            Assert.True((await service.ResolveCertProfileIdAsync(null, w.Other, child.Id)).NotAllowed);
            Assert.Equal(w.Both, (await service.ResolveCertProfileIdAsync(null, w.Both, child.Id)).CertProfileId);
            Assert.Equal(w.Both, (await Resolver(w).ResolveRequestProfileAsync(child.Id)).DefaultCertProfileId);
        }
        Assert.NotEmpty(await Resolver(w).ValidateRequestProfileInheritanceAsync(adds.Id));
        Assert.NotEmpty(await Resolver(w).ValidateRequestProfileInheritanceAsync(mixes.Id));
        Assert.Empty(await Resolver(w).ValidateRequestProfileInheritanceAsync(plain.Id));
    }

    [Fact]
    public void The_parents_set_is_its_list_plus_its_default_or_the_default_alone_when_the_list_is_empty()
    {
        var tls = Guid.NewGuid();
        var both = Guid.NewGuid();
        Assert.Equal($"[\"{tls}\",\"{both}\"]",
            ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = $"[\"{tls}\"]", DefaultCertProfileId = both }));
        foreach (var empty in new[] { "[]", "[ ]", "null", "", "  " })
            Assert.Equal($"[\"{both}\"]", ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = empty, DefaultCertProfileId = both }));
        Assert.Equal("[]", ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = "[]" }));
        Assert.Equal($"[\"{both}\"]", ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = $"[\"{both}\"]", DefaultCertProfileId = both }));
        Assert.Equal($"[\"{tls}\"]", ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = $"[\"{tls}\"]" }));
    }

    /// <summary>
    /// A parent whose allowed list cannot be read allows nothing, and a child that inherits from
    /// it is held to that: its own readable list does not escape the clamp, and no certificate
    /// profile, the parent's default among them, is allowed under the child.
    /// </summary>
    [Fact]
    public async Task A_parent_list_that_cannot_be_read_holds_a_readable_child_to_nothing()
    {
        var w = Seed();
        var parent = new RequestProfileEntity
        {
            Name = "Broken", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = w.Both, AllowedCertProfileIds = "{not a list",
        };
        var child = new RequestProfileEntity
        {
            Name = "Printers", SubjectDnRules = "[]", SanRules = "{}", InheritanceEnabled = true, InheritsFromId = parent.Id,
            AllowedCertProfileIds = $"[\"{w.Other}\"]",
        };
        w.Db.RequestProfiles.AddRange(parent, child);
        w.Db.SaveChanges();

        var effective = await Resolver(w).ResolveRequestProfileAsync(child.Id);

        Assert.True(ModularCA.Core.Helpers.RequestProfileCertProfiles.AllowedListUnreadable(effective.AllowedCertProfileIds));
        var service = new RequestProfileValidationService(w.Db, Resolver(w));
        Assert.Null((await service.ResolveCertProfileIdAsync(w.Other, Guid.Empty, child.Id)).CertProfileId);
        Assert.Null((await service.ResolveCertProfileIdAsync(null, w.Both, child.Id)).CertProfileId);
    }

    /// <summary>
    /// A request profile that requires approval and whose allowed list cannot be read is taken to
    /// designate every certificate profile: a request under no request profile needs an approver
    /// whatever its certificate profile, unattended and by hand.
    /// </summary>
    [Fact]
    public async Task An_approval_profile_whose_list_cannot_be_read_designates_every_certificate_profile()
    {
        var w = Seed();
        w.Db.RequestProfiles.Add(new RequestProfileEntity
        {
            Name = "Signing", RequireApproval = true, SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = w.Both,
            AllowedCertProfileIds = "{not a list",
        });
        w.Db.SaveChanges();
        var enforcement = new RequestProfileEnforcement(w.Db, Resolver(w));

        Assert.True(await enforcement.UnattendedIssuanceNeedsApprovalAsync(null, w.Other));
        Assert.True(await enforcement.ByHandNeedsApprovalAsync(null, w.Other));
    }

    /// <summary>
    /// A parent list that reads as strings but not as profile ids (as the pair rule reads it)
    /// allows nothing, and the child is held to it: a child listing one of its ids is not wider.
    /// </summary>
    [Fact]
    public async Task A_parent_list_of_strings_that_are_not_all_ids_holds_the_child_to_nothing()
    {
        var w = Seed();
        var parent = new RequestProfileEntity
        {
            Name = "Junk", SubjectDnRules = "[]", SanRules = "{}", AllowedCertProfileIds = $"[\"junk\",\"{w.Other}\"]",
        };
        var child = new RequestProfileEntity
        {
            Name = "Printers", SubjectDnRules = "[]", SanRules = "{}", InheritanceEnabled = true, InheritsFromId = parent.Id,
            AllowedCertProfileIds = $"[\"{w.Other}\"]",
        };
        w.Db.RequestProfiles.AddRange(parent, child);
        w.Db.SaveChanges();

        var effective = await Resolver(w).ResolveRequestProfileAsync(child.Id);

        Assert.True(ModularCA.Core.Helpers.RequestProfileCertProfiles.AllowedListUnreadable(effective.AllowedCertProfileIds));
        Assert.Null((await new RequestProfileValidationService(w.Db, Resolver(w)).ResolveCertProfileIdAsync(w.Other, Guid.Empty, child.Id)).CertProfileId);
    }

    /// <summary>
    /// An approval profile with an unreadable list holds profile-less requests only where it could
    /// serve: on its own CA, or anywhere when it is unbound or no CA is given; not on another CA.
    /// </summary>
    [Fact]
    public async Task An_unreadable_list_bound_to_one_CA_holds_only_that_CAs_profile_less_requests()
    {
        var w = Seed();
        var own = Guid.NewGuid();
        w.Db.RequestProfiles.Add(new RequestProfileEntity
        {
            Name = "Signing", RequireApproval = true, SubjectDnRules = "[]", SanRules = "{}", AllowedCertProfileIds = "{not a list",
            CertificateAuthorityId = own,
        });
        w.Db.SaveChanges();
        var enforcement = new RequestProfileEnforcement(w.Db, Resolver(w));

        Assert.True(await enforcement.UnattendedIssuanceNeedsApprovalAsync(null, w.Other, caId: own));
        Assert.True(await enforcement.UnattendedIssuanceNeedsApprovalAsync(null, w.Other));
        Assert.False(await enforcement.UnattendedIssuanceNeedsApprovalAsync(null, w.Other, caId: Guid.NewGuid()));
    }
}
