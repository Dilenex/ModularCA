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

    [Fact]
    public async Task An_empty_allowed_list_still_restricts_nothing()
    {
        var w = Seed();
        var open = new RequestProfileEntity { Name = "Open", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = w.Both };
        w.Db.RequestProfiles.Add(open);
        w.Db.SaveChanges();
        var service = new RequestProfileValidationService(w.Db, Resolver(w));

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

    [Fact]
    public void The_parents_set_is_its_list_plus_its_default_only_when_the_list_is_not_empty()
    {
        var tls = Guid.NewGuid();
        var both = Guid.NewGuid();
        Assert.Equal($"[\"{tls}\",\"{both}\"]",
            ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = $"[\"{tls}\"]", DefaultCertProfileId = both }));
        Assert.Equal("[]", ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = "[]", DefaultCertProfileId = both }));
        Assert.Equal($"[\"{both}\"]", ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = $"[\"{both}\"]", DefaultCertProfileId = both }));
        Assert.Equal($"[\"{tls}\"]", ProfileResolutionService.AllowedWithDefault(new RequestProfileEntity { AllowedCertProfileIds = $"[\"{tls}\"]" }));
    }
}
