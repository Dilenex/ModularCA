using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The enrollment resolver refuses exactly the protocol pairs saving refuses (MCA-CFG-022): one
/// table of request profiles and certificate profiles, asked of both.
/// </summary>
public class ProtocolPairRuleTests
{
    /// <summary>
    /// A request profile's default and allowed list (each "none", "A" or "B", the list possibly
    /// "A,B") and the protocol's certificate profile ("A", "B" or "C").
    /// </summary>
    public static TheoryData<string, string, string> Cases()
    {
        var data = new TheoryData<string, string, string>();
        foreach (var dflt in new[] { "none", "A" })
            foreach (var list in new[] { "none", "A", "B", "A,B" })
                foreach (var configured in new[] { "A", "B", "C" })
                    data.Add(dflt, list, configured);
        return data;
    }

    /// <summary>
    /// For every case: the resolver's refusal equals the save-time check's, a refused pair resolves
    /// to nothing (never the request profile's default in its place), and an allowed pair resolves
    /// to the configured profile itself.
    /// </summary>
    [Theory]
    [MemberData(nameof(Cases))]
    public async Task The_resolver_refuses_exactly_what_saving_refuses(string dflt, string list, string configured)
    {
        using var db = InMemoryDbContextFactory.Create();
        var profiles = new[] { "A", "B", "C" }.ToDictionary(n => n, n => new CertProfileEntity { Id = Guid.NewGuid(), Name = n });
        db.CertProfiles.AddRange(profiles.Values);
        var request = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Rule", SubjectDnRules = "[]", SanRules = "{}",
            DefaultCertProfileId = dflt == "none" ? null : profiles[dflt].Id,
            AllowedCertProfileIds = list == "none" ? "[]" : "[" + string.Join(",", list.Split(',').Select(n => $"\"{profiles[n].Id}\"")) + "]",
        };
        db.RequestProfiles.Add(request);
        await db.SaveChangesAsync();
        var resolver = new RequestProfileValidationService(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var saving = await RequestProfileCertProfiles.CheckAsync(db, request.Id, profiles[configured].Id);
        var enrolling = await resolver.ResolveCertProfileIdAsync(null, profiles[configured].Id, request.Id);

        Assert.Equal(saving.Refusal != null, enrolling.NotAllowed);
        if (enrolling.NotAllowed)
        {
            Assert.Null(enrolling.CertProfileId);
            Assert.Equal(saving.Refusal, enrolling.Error);
        }
        else
        {
            Assert.Equal(profiles[configured].Id, enrolling.CertProfileId);
        }
    }

    /// <summary>A caller that passes no protocol profile still gets the request profile's default, as before.</summary>
    [Fact]
    public async Task With_no_protocol_profile_the_request_profiles_default_applies()
    {
        using var db = InMemoryDbContextFactory.Create();
        var a = new CertProfileEntity { Id = Guid.NewGuid(), Name = "A" };
        db.CertProfiles.Add(a);
        var request = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "Rule", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = a.Id };
        db.RequestProfiles.Add(request);
        await db.SaveChangesAsync();
        var resolver = new RequestProfileValidationService(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var resolved = await resolver.ResolveCertProfileIdAsync(null, Guid.Empty, request.Id);

        Assert.Equal(a.Id, resolved.CertProfileId);
        Assert.False(resolved.NotAllowed);
    }

    /// <summary>
    /// A stored allowed list that is not blank and does not read allows nothing, on every path:
    /// the save-time check, the resolver for a protocol's profile, and the resolver falling back
    /// to the request profile's default; never "any", as an empty designation would be.
    /// </summary>
    [Fact]
    public async Task An_allowed_list_that_does_not_read_allows_nothing()
    {
        using var db = InMemoryDbContextFactory.Create();
        var a = new CertProfileEntity { Id = Guid.NewGuid(), Name = "A" };
        var b = new CertProfileEntity { Id = Guid.NewGuid(), Name = "B" };
        db.CertProfiles.AddRange(a, b);
        var broken = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "Broken", SubjectDnRules = "[]", SanRules = "{}", AllowedCertProfileIds = "not a list" };
        var brokenWithDefault = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Broken with default", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = a.Id, AllowedCertProfileIds = "{\"x\":1}",
        };
        db.RequestProfiles.AddRange(broken, brokenWithDefault);
        await db.SaveChangesAsync();
        var resolver = new RequestProfileValidationService(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        Assert.True(RequestProfileCertProfiles.AllowedListUnreadable("not a list"));
        Assert.False(RequestProfileCertProfiles.AllowedListUnreadable("  "));
        Assert.NotEmpty(RequestProfileCertProfiles.DesignatedIds(null, "not a list"));
        foreach (var (profile, cert) in new[] { (broken, b), (brokenWithDefault, a), (brokenWithDefault, b) })
        {
            var check = await RequestProfileCertProfiles.CheckAsync(db, profile.Id, cert.Id);
            Assert.NotNull(check.Refusal);
            Assert.Contains("cannot be read", check.Refusal);
            Assert.True((await resolver.ResolveCertProfileIdAsync(null, cert.Id, profile.Id)).NotAllowed);
            Assert.True((await resolver.ResolveCertProfileIdAsync(cert.Id, Guid.Empty, profile.Id)).NotAllowed);
        }
        var fallback = await resolver.ResolveCertProfileIdAsync(null, Guid.Empty, brokenWithDefault.Id);
        Assert.True(fallback.NotAllowed);
        Assert.Null(fallback.CertProfileId);
    }

    /// <summary>
    /// Given the CA, the resolver's refusal names only the allowed profiles that CA can use, as the
    /// console's does: one bound to another CA is left out.
    /// </summary>
    [Fact]
    public async Task The_resolvers_refusal_names_only_the_profiles_the_ca_can_use()
    {
        using var db = InMemoryDbContextFactory.Create();
        var space = Guid.NewGuid();
        var caId = Guid.NewGuid();
        var shared = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Shared TLS" };
        var elsewhere = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Other CA TLS", SpaceId = space, CertificateAuthorityId = Guid.NewGuid() };
        var configured = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Configured" };
        db.CertProfiles.AddRange(shared, elsewhere, configured);
        var request = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Rule", SubjectDnRules = "[]", SanRules = "{}",
            AllowedCertProfileIds = $"[\"{shared.Id}\",\"{elsewhere.Id}\"]",
        };
        db.RequestProfiles.Add(request);
        await db.SaveChangesAsync();
        var resolver = new RequestProfileValidationService(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var unfiltered = await resolver.ResolveCertProfileIdAsync(null, configured.Id, request.Id);
        var filtered = await resolver.ResolveCertProfileIdAsync(null, configured.Id, request.Id, (caId, space));

        Assert.Contains("Other CA TLS", unfiltered.Error);
        Assert.True(filtered.NotAllowed);
        Assert.Contains("Shared TLS", filtered.Error);
        Assert.DoesNotContain("Other CA TLS", filtered.Error);
    }

    /// <summary>
    /// Windows templates whose request profile does not allow their certificate profile are found
    /// per CA; MSAE cannot run where every enabled one is refused, and the sentence names no profile.
    /// </summary>
    [Fact]
    public async Task Templates_whose_pair_is_refused_are_found_and_msae_cannot_run_when_all_are()
    {
        using var db = InMemoryDbContextFactory.Create();
        var caId = Guid.NewGuid();
        var allowed = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Allowed" };
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Other" };
        db.CertProfiles.AddRange(allowed, other);
        var rule = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "Rule", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = allowed.Id };
        db.RequestProfiles.Add(rule);
        db.CertificateTemplates.AddRange(
            new CertificateTemplateEntity { Name = "Bad", CaId = caId, CertProfileId = other.Id, RequestProfileId = rule.Id, IsEnabled = true },
            new CertificateTemplateEntity { Name = "Off", CaId = caId, CertProfileId = other.Id, RequestProfileId = rule.Id, IsEnabled = false });
        await db.SaveChangesAsync();

        var found = (await RequestProfileCertProfiles.TemplatesNotAllowedAsync(db, [caId]))[caId];
        Assert.Equal(1, found.Enabled);
        Assert.Equal(["Bad"], found.Refused);
        var blockers = ModularCA.Shared.Enrollment.ProtocolRunnability.Blockers(
            new ModularCA.Shared.Enrollment.ProtocolRunFacts { Protocol = "MSAE", EveryTemplateNotAllowed = true }, DateTime.UtcNow);
        var advisory = Assert.Single(blockers, x => x.Reason == ModularCA.Shared.Enrollment.ProtocolRunnability.CertProfileNotAllowedByRequestProfile);
        Assert.DoesNotContain("Bad", advisory.Message);

        db.CertificateTemplates.Add(new CertificateTemplateEntity { Name = "Good", CaId = caId, CertProfileId = allowed.Id, RequestProfileId = rule.Id, IsEnabled = true });
        await db.SaveChangesAsync();
        var mixed = (await RequestProfileCertProfiles.TemplatesNotAllowedAsync(db, [caId]))[caId];
        Assert.Equal(2, mixed.Enabled);
        Assert.Equal(["Bad"], mixed.Refused);
    }
}
