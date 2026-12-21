using System.Text.Json;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// A public enrollment page token made before 0.4.7 that names neither a CA nor both a signing and
/// a certificate profile is expired from 0.5.0 on (<see cref="CaLessEnrollmentTokens"/>): every
/// lookup by value refuses it with an expired token's words, nothing in the database changes, and
/// the console lists it as expired with the reason and counts the ones that would otherwise still
/// work, for the sign-in warning.
/// </summary>
public sealed class CaLessEnrollmentTokenTests
{
    private const string Controller = "Admin.AdminEnrollmentTokenController";
    private const string Path = "/api/v1/admin/enrollment-tokens";

    private static Guid SystemAdmin(World w)
        => w.User("sys-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));

    private static EnrollmentTokenEntity Token(string value, Action<EnrollmentTokenEntity>? set = null)
    {
        var row = new EnrollmentTokenEntity
        {
            Id = Guid.NewGuid(), Token = EnrollmentTokenService.HashEnrollmentToken(value),
            ExpiresAt = DateTime.UtcNow.AddDays(1), MaxUses = 3, UsesRemaining = 3,
        };
        set?.Invoke(row);
        return row;
    }

    [Fact]
    public void Only_a_page_token_made_before_that_does_not_name_its_CA_is_in_the_set()
    {
        Assert.True(CaLessEnrollmentTokens.Is(Token("a")));
        Assert.True(CaLessEnrollmentTokens.Is(Token("a", t => t.Protocol = "qr")));
        Assert.True(CaLessEnrollmentTokens.Is(Token("a", t => t.SigningProfileId = Guid.NewGuid())));
        Assert.False(CaLessEnrollmentTokens.Is(Token("a", t => (t.SigningProfileId, t.CertProfileId) = (Guid.NewGuid(), Guid.NewGuid()))));
        Assert.False(CaLessEnrollmentTokens.Is(Token("a", t => t.CertificateAuthorityId = Guid.NewGuid())));
        Assert.False(CaLessEnrollmentTokens.Is(Token("a", t => t.NamedTarget = true)));
        Assert.False(CaLessEnrollmentTokens.Is(Token("a", t => t.UsedForCmp = true)));
        Assert.False(CaLessEnrollmentTokens.Is(Token("a", t => t.Protocol = "SCEP")));
    }

    [Fact]
    public async Task The_token_service_treats_it_as_expired_and_spends_nothing()
    {
        using var db = InMemoryDbContextFactory.Create();
        var space = Guid.NewGuid();
        var caLess = Token("old-token", t => t.SpaceId = space);
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "lab", Label = "lab", SpaceId = space, IsEnabled = true };
        db.EnrollmentTokens.Add(caLess);
        db.CertificateAuthorities.Add(ca);
        db.SaveChanges();
        var service = new EnrollmentTokenService(db);

        Assert.Null(await service.GetByTokenAsync("old-token"));
        var (valid, error) = await service.ValidateAndConsumeAsync("old-token", "CN=device", "SCEP", ca);
        Assert.False(valid);
        Assert.Equal("Enrollment token has expired", error);
        db.ChangeTracker.Clear();
        Assert.Equal(3, db.EnrollmentTokens.Single().UsesRemaining);
        Assert.NotNull(await CaLessEnrollmentTokens.FindEndedByRuleAsync(db, "old-token"));
        Assert.Null(await CaLessEnrollmentTokens.FindEndedByRuleAsync(db, "another-token"));
    }

    [Fact]
    public async Task An_old_scep_challenge_password_for_a_space_keeps_working()
    {
        using var db = InMemoryDbContextFactory.Create();
        var space = Guid.NewGuid();
        db.EnrollmentTokens.Add(Token("scep-secret", t => (t.SpaceId, t.Protocol) = (space, "SCEP")));
        db.SaveChanges();

        var row = await new EnrollmentTokenService(db).GetByTokenAsync("scep-secret");

        Assert.NotNull(row);
        Assert.False(CaLessEnrollmentTokens.Is(row));
    }

    /// <summary>
    /// A world with one token made before 0.4.7 without a CA that would otherwise still work, one
    /// that had expired on its own, one revoked, and space A's own token.
    /// </summary>
    private static (World World, EnrollmentTokenEntity Live, EnrollmentTokenEntity Expired, EnrollmentTokenEntity Revoked) Seed()
    {
        var w = new World();
        var live = Token("live", t => t.SpaceId = w.A.SpaceId);
        var expired = Token("expired", t => (t.SpaceId, t.ExpiresAt) = (w.A.SpaceId, DateTime.UtcNow.AddDays(-1)));
        var revoked = Token("revoked", t => (t.SpaceId, t.IsRevoked, t.RevokedAt) = (w.A.SpaceId, true, DateTime.UtcNow));
        w.Db.EnrollmentTokens.AddRange(live, expired, revoked);
        w.Db.SaveChanges();
        return (w, live, expired, revoked);
    }

    /// <summary>The count in an answer of the count endpoint, whatever the serializer's casing.</summary>
    private static int CountOf(string body)
        => JsonDocument.Parse(body).RootElement.EnumerateObject().Single(p => p.Name.Equals("count", StringComparison.OrdinalIgnoreCase)).Value.GetInt32();

    private static Dictionary<Guid, JsonElement> Items(string body)
        => JsonDocument.Parse(body).RootElement.GetProperty("items").EnumerateArray().ToDictionary(e => e.GetProperty("Id").GetGuid(), e => e.Clone());

    [Fact]
    public async Task The_list_shows_them_as_expired_with_the_reason_and_leaves_them_out_of_the_usable_list()
    {
        var (w, live, expired, revoked) = Seed();
        var admin = SystemAdmin(w);

        var (_, usable) = await SendAsync(w, admin, Get(Controller, "ListTokens", Path));
        Assert.DoesNotContain(live.Id, Items(usable).Keys);
        Assert.Contains(w.A.Token, Items(usable).Keys);

        var (status, all) = await SendAsync(w, admin, Get(Controller, "ListTokens", Path, ("includeInactive", true)));
        Assert.Equal(200, status);
        var items = Items(all);
        Assert.Equal("Expired", items[live.Id].GetProperty("Status").GetString());
        Assert.Equal(CaLessEnrollmentTokens.Reason, items[live.Id].GetProperty("StatusReason").GetString());
        Assert.Equal("Expired", items[expired.Id].GetProperty("Status").GetString());
        Assert.Equal("Revoked", items[revoked.Id].GetProperty("Status").GetString());
        Assert.Equal(JsonValueKind.Null, items[revoked.Id].GetProperty("StatusReason").ValueKind);
        Assert.Equal(JsonValueKind.Null, items[w.A.Token].GetProperty("StatusReason").ValueKind);
    }

    [Fact]
    public async Task The_count_and_the_filter_hold_only_those_that_would_otherwise_still_work_and_go_once_they_are_revoked()
    {
        var (w, live, _, _) = Seed();
        var admin = SystemAdmin(w);

        var (status, count) = await SendAsync(w, admin, Get(Controller, "CountEndedWithoutCa", $"{Path}/ended-without-ca"));
        Assert.True(status == 200, count);
        Assert.Equal(1, CountOf(count));
        var (_, filtered) = await SendAsync(w, admin, Get(Controller, "ListTokens", Path, ("endedWithoutCa", true)));
        Assert.Equal([live.Id], Items(filtered).Keys.ToList());

        var (revokeStatus, _) = await SendAsync(w, admin, Send("DELETE", Controller, "RevokeToken", $"{Path}/{live.Id}", ("id", live.Id)));
        Assert.Equal(200, revokeStatus);
        var (_, after) = await SendAsync(w, admin, Get(Controller, "CountEndedWithoutCa", $"{Path}/ended-without-ca"));
        Assert.Equal(0, CountOf(after));
    }

    [Fact]
    public async Task The_count_is_scoped_as_the_list_is()
    {
        var (w, _, _, _) = Seed();
        var caOnly = w.User("ca-revoker", w.Group("ca-revoker", w.A.SpaceId, w.A.CaId, [Capabilities.CertRevoke]));

        var (spaceStatus, spaceCount) = await SendAsync(w, w.Users["space admin"], Get(Controller, "CountEndedWithoutCa", $"{Path}/ended-without-ca"));
        var (caStatus, caCount) = await SendAsync(w, caOnly, Get(Controller, "CountEndedWithoutCa", $"{Path}/ended-without-ca"));

        Assert.True(spaceStatus == 200, spaceCount);
        Assert.Equal(1, CountOf(spaceCount));
        // A token without a CA belongs to its space: who holds the right on one CA only does not manage it.
        Assert.True(caStatus == 200, caCount);
        Assert.Equal(0, CountOf(caCount));
    }
}
