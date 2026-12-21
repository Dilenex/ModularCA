using System.Text.Json;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// A token made from 0.4.7 on names its target. A token the public enrollment page accepts is for
/// one CA and names the signing, certificate and request profiles the page issues under: those the
/// request leaves out come from the CA's protocol settings, and the server refuses what the CA
/// cannot use, whatever the console sent. A SCEP token may still be accepted across a space and
/// names no profile. The list shows expired, used-up and revoked rows on request, and the
/// requests a token made.
/// </summary>
public sealed class EnrollmentTokenNamedTargetTests
{
    private const string Controller = "Admin.AdminEnrollmentTokenController";
    private const string Path = "/api/v1/admin/enrollment-tokens";
    private const string PublicName = "ca.example.test";

    private static Guid SystemAdmin(World w)
        => w.User("sys-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));

    /// <summary>A world with SCEP on instance-wide, a public name, and an audit that is kept.</summary>
    private static (World World, RecordingAuditService Audit) NewWorld(bool scepOn = true, bool estNamesEverything = true)
    {
        var w = new World();
        if (scepOn)
            w.Db.FeatureFlags.Add(new FeatureFlagEntity { Name = "SCEP.Enabled", Enabled = true });
        if (estNamesEverything)
        {
            var est = w.Db.CaProtocolConfigs.Single(c => c.CaId == w.A.CaId && c.Protocol == "EST");
            est.CertProfileId = w.A.SpaceProfile;
            est.RequestProfileId = w.A.RequestProfile;
            est.IsEnabled = true;
        }
        w.Db.SaveChanges();
        var config = new SystemConfig();
        config.Https.PublicDomain = PublicName;
        w.Services[typeof(SystemConfig)] = config;
        var audit = new RecordingAuditService();
        w.Services[typeof(IAuditService)] = audit;
        return (w, audit);
    }

    private static Call Generate(params (string Property, object? Value)[] fields)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.GenerateEnrollmentTokenRequest");
        var request = Activator.CreateInstance(type)!;
        foreach (var (property, value) in fields)
            type.GetProperty(property)!.SetValue(request, value);
        return Send("POST", Controller, "GenerateToken", Path, ("request", request));
    }

    private static Call AtCa(World w, params (string Property, object? Value)[] fields)
        => Generate([("Scope", EnrollmentTokenScope.Ca), ("ScopeId", (Guid?)w.A.CaId), .. fields]);

    private static List<EnrollmentTokenEntity> Tokens(World w)
    {
        w.Db.ChangeTracker.Clear();
        return w.Db.EnrollmentTokens.ToList();
    }

    private static string? Code(string body) => JsonDocument.Parse(body).RootElement.TryGetProperty("code", out var code) ? code.GetString() : null;

    [Fact]
    public async Task A_page_token_left_without_profiles_takes_the_CAs_EST_settings_and_names_them()
    {
        var (w, audit) = NewWorld();
        var before = Tokens(w).Select(t => t.Id).ToHashSet();

        var (status, body) = await SendAsync(w, SystemAdmin(w), AtCa(w, ("Protocol", "QR"), ("Name", "  Lobby kiosk  ")));

        Assert.True(status == 200, body);
        var made = Assert.Single(Tokens(w), t => !before.Contains(t.Id));
        Assert.True(made.NamedTarget);
        Assert.Equal(w.A.CaId, made.CertificateAuthorityId);
        Assert.Equal(w.A.SigningProfile, made.SigningProfileId);
        Assert.Equal(w.A.SpaceProfile, made.CertProfileId);
        Assert.Equal(w.A.RequestProfile, made.RequestProfileId);
        Assert.Equal("Lobby kiosk", made.Name);

        var answer = JsonDocument.Parse(body).RootElement;
        var token = answer.GetProperty("token").GetString()!;
        Assert.Equal(made.Id, answer.GetProperty("id").GetGuid());
        var url = answer.GetProperty("enrollmentUrl").GetString()!;
        Assert.StartsWith($"https://{PublicName}", url);
        Assert.EndsWith($"/api/v1/public/enroll/{token}/page", url);

        // The token is in the answer and nowhere else.
        Assert.DoesNotContain(token, JsonSerializer.Serialize(audit.Entries.Select(e => e.Details)));
    }

    [Fact]
    public async Task A_profile_the_request_names_wins_over_the_default()
    {
        var (w, _) = NewWorld();
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "a-other", SpaceId = w.A.SpaceId, KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        w.Db.CertProfiles.Add(other);
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, SystemAdmin(w), AtCa(w, ("CertProfileId", (Guid?)other.Id)));

        Assert.True(status == 200, body);
        Assert.Equal(other.Id, Tokens(w).Single(t => t.NamedTarget).CertProfileId);
    }

    [Fact]
    public async Task Without_settings_to_take_a_profile_from_the_token_is_refused_and_none_is_made()
    {
        var (w, _) = NewWorld(estNamesEverything: false);
        var before = Tokens(w).Count;

        var (status, body) = await SendAsync(w, SystemAdmin(w), AtCa(w, ("Protocol", "QR")));

        Assert.Equal(400, status);
        Assert.Equal("MCA-CFG-052", Code(body));
        Assert.Contains("certificate profile", body);
        Assert.Equal(before, Tokens(w).Count);
    }

    [Theory]
    [InlineData("QR")]
    [InlineData(null)]
    public async Task A_page_token_is_for_one_CA_and_not_a_space(string? protocol)
    {
        var (w, _) = NewWorld();

        var (status, body) = await SendAsync(w, SystemAdmin(w),
            Generate(("Protocol", protocol), ("Scope", EnrollmentTokenScope.Space), ("ScopeId", (Guid?)w.A.SpaceId)));

        Assert.Equal(400, status);
        Assert.Equal("MCA-CFG-050", Code(body));
    }

    [Fact]
    public async Task A_SCEP_token_may_still_be_accepted_across_a_space_and_names_no_profile()
    {
        var (w, _) = NewWorld();
        var before = Tokens(w).Select(t => t.Id).ToHashSet();

        var (status, body) = await SendAsync(w, SystemAdmin(w),
            Generate(("Protocol", "SCEP"), ("Scope", EnrollmentTokenScope.Space), ("ScopeId", (Guid?)w.A.SpaceId)));

        Assert.True(status == 200, body);
        var made = Assert.Single(Tokens(w), t => !before.Contains(t.Id));
        Assert.Equal((w.A.SpaceId, (Guid?)null), (made.SpaceId!.Value, made.CertificateAuthorityId));
        Assert.Null(made.SigningProfileId);
        Assert.Null(made.CertProfileId);
        Assert.Null(made.RequestProfileId);
        Assert.True(JsonDocument.Parse(body).RootElement.GetProperty("enrollmentUrl").ValueKind == JsonValueKind.Null);
    }

    [Fact]
    public async Task A_SCEP_token_that_names_a_profile_or_where_SCEP_cannot_run_is_refused()
    {
        var (w, _) = NewWorld();
        var (withProfile, profileBody) = await SendAsync(w, SystemAdmin(w), AtCa(w, ("Protocol", "SCEP"), ("CertProfileId", (Guid?)w.A.SpaceProfile)));
        Assert.Equal(400, withProfile);
        Assert.Equal("MCA-CFG-051", Code(profileBody));

        var (off, _) = NewWorld(scepOn: false);
        var (offStatus, offBody) = await SendAsync(off, SystemAdmin(off), AtCa(off, ("Protocol", "SCEP")));
        Assert.Equal(400, offStatus);
        Assert.Equal("MCA-CFG-053", Code(offBody));
    }

    [Fact]
    public async Task Profiles_the_CA_cannot_use_are_refused_whatever_the_console_sent()
    {
        var (w, _) = NewWorld();
        var admin = SystemAdmin(w);

        var (cert, certBody) = await SendAsync(w, admin, AtCa(w, ("CertProfileId", (Guid?)w.B.SpaceProfile)));
        Assert.Equal(400, cert);
        Assert.Equal("MCA-CFG-051", Code(certBody));

        var (caProfile, caProfileBody) = await SendAsync(w, admin, AtCa(w, ("CertProfileId", (Guid?)w.A.CaProfile)));
        Assert.Equal(400, caProfile);
        Assert.Equal("MCA-CFG-051", Code(caProfileBody));

        var (request, requestBody) = await SendAsync(w, admin, AtCa(w, ("RequestProfileId", (Guid?)w.B.RequestProfile)));
        Assert.Equal(400, request);
        Assert.Equal("MCA-CFG-039", Code(requestBody));

        // A profile that does not exist reads like one of another scope.
        var (missing, missingBody) = await SendAsync(w, admin, AtCa(w, ("CertProfileId", (Guid?)Guid.NewGuid())));
        Assert.Equal(400, missing);
        Assert.Equal(JsonDocument.Parse(certBody).RootElement.GetProperty("error").GetString(), JsonDocument.Parse(missingBody).RootElement.GetProperty("error").GetString());

        Assert.DoesNotContain(Tokens(w), t => t.NamedTarget);
    }

    [Theory]
    [InlineData(0d)]
    [InlineData(-1d)]
    [InlineData(1e9)]
    public async Task A_lifetime_that_is_not_a_positive_number_of_hours_is_refused(double hours)
    {
        var (w, _) = NewWorld();
        var (status, body) = await SendAsync(w, SystemAdmin(w), AtCa(w, ("ExpiresInHours", (double?)hours)));
        Assert.Equal(400, status);
        Assert.Equal("MCA-REQ-000", Code(body));
    }

    [Fact]
    public async Task A_name_over_a_hundred_characters_is_refused()
    {
        var (w, _) = NewWorld();
        var (status, body) = await SendAsync(w, SystemAdmin(w), AtCa(w, ("Name", new string('n', 101))));
        Assert.Equal(400, status);
        Assert.Equal("MCA-REQ-000", Code(body));
    }

    [Fact]
    public async Task The_list_shows_expired_used_up_and_revoked_rows_on_request_with_their_status()
    {
        var (w, _) = NewWorld();
        EnrollmentTokenEntity Row(string hash, Action<EnrollmentTokenEntity> set)
        {
            var row = new EnrollmentTokenEntity
            {
                Id = Guid.NewGuid(), Token = hash, ExpiresAt = DateTime.UtcNow.AddDays(1), MaxUses = 1, UsesRemaining = 1,
                SpaceId = w.A.SpaceId, CertificateAuthorityId = w.A.CaId,
            };
            set(row);
            return row;
        }
        var expired = Row("h-expired", t => t.ExpiresAt = DateTime.UtcNow.AddDays(-1));
        var usedUp = Row("h-used", t => t.UsesRemaining = 0);
        var revoked = Row("h-revoked", t => { t.IsRevoked = true; t.RevokedAt = DateTime.UtcNow; });
        w.Db.EnrollmentTokens.AddRange(expired, usedUp, revoked);
        w.Db.SaveChanges();
        var admin = SystemAdmin(w);

        var (_, active) = await SendAsync(w, admin, Get(Controller, "ListTokens", Path));
        Assert.Contains(w.A.Token.ToString(), active, StringComparison.OrdinalIgnoreCase);
        foreach (var gone in new[] { expired.Id, usedUp.Id, revoked.Id })
            Assert.DoesNotContain(gone.ToString(), active, StringComparison.OrdinalIgnoreCase);

        var (status, all) = await SendAsync(w, admin, Get(Controller, "ListTokens", Path, ("includeInactive", true)));
        Assert.Equal(200, status);
        var statuses = JsonDocument.Parse(all).RootElement.GetProperty("items").EnumerateArray()
            .ToDictionary(e => e.GetProperty("Id").GetGuid(), e => e.GetProperty("Status").GetString());
        Assert.Equal("Active", statuses[w.A.Token]);
        Assert.Equal("Expired", statuses[expired.Id]);
        Assert.Equal("UsedUp", statuses[usedUp.Id]);
        Assert.Equal("Revoked", statuses[revoked.Id]);
    }

    [Fact]
    public async Task Revoking_records_when()
    {
        var (w, _) = NewWorld();
        var (status, _) = await SendAsync(w, SystemAdmin(w), Send("DELETE", Controller, "RevokeToken", $"{Path}/{w.A.Token}", ("id", w.A.Token)));
        Assert.Equal(200, status);
        var row = Tokens(w).Single(t => t.Id == w.A.Token);
        Assert.True(row.IsRevoked);
        Assert.NotNull(row.RevokedAt);
    }

    [Fact]
    public async Task The_defaults_name_the_EST_settings_and_offer_only_what_the_CA_can_use()
    {
        var (w, _) = NewWorld();

        var (status, body) = await SendAsync(w, w.Users["space admin"], Get(Controller, "Defaults", $"{Path}/by-ca/{w.A.CaId}/defaults", ("caId", w.A.CaId)));

        Assert.True(status == 200, body);
        var root = JsonDocument.Parse(body).RootElement;
        var page = root.GetProperty("Page");
        Assert.Equal("EST", page.GetProperty("FromProtocol").GetString());
        Assert.Equal(w.A.SigningProfile, page.GetProperty("SigningProfileId").GetGuid());
        Assert.Equal(w.A.SpaceProfile, page.GetProperty("CertProfileId").GetGuid());
        Assert.Equal(w.A.RequestProfile, page.GetProperty("RequestProfileId").GetGuid());
        var certs = root.GetProperty("CertProfiles").EnumerateArray().Select(p => p.GetProperty("Id").GetGuid()).ToList();
        Assert.Contains(w.A.SpaceProfile, certs);
        Assert.DoesNotContain(w.A.CaProfile, certs);
        Assert.DoesNotContain(w.B.SpaceProfile, certs);
        Assert.StartsWith($"https://{PublicName}", root.GetProperty("EnrollmentPageBase").GetString());
        Assert.True(root.GetProperty("Scep").GetProperty("Unavailable").ValueKind == JsonValueKind.Null);
    }

    [Fact]
    public async Task The_requests_a_token_made_are_listed_with_it()
    {
        var (w, _) = NewWorld();
        var made = new CertRequestEntity
        {
            Id = Guid.NewGuid(), CSR = "stub", Subject = "CN=made.a", Status = "PendingApproval", KeyAlgorithm = "ECDSA", KeySize = "P-256",
            SignatureAlgorithm = "SHA256withECDSA", CertProfileId = w.A.SpaceProfile, SigningProfileId = w.A.SigningProfile, EnrollmentTokenId = w.A.Token,
        };
        w.Db.CertificateRequests.Add(made);
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, w.Users["space admin"], Get(Controller, "ListRequests", $"{Path}/{w.A.Token}/requests", ("id", w.A.Token)));

        Assert.True(status == 200, body);
        var ids = JsonDocument.Parse(body).RootElement.EnumerateArray().Select(e => e.GetProperty("Id").GetGuid()).ToList();
        Assert.Equal([made.Id], ids);

        var (_, list) = await SendAsync(w, w.Users["space admin"], Get(Controller, "ListTokens", Path));
        var row = JsonDocument.Parse(list).RootElement.GetProperty("items").EnumerateArray().Single(e => e.GetProperty("Id").GetGuid() == w.A.Token);
        Assert.Equal(1, row.GetProperty("Issued").GetInt32());
        Assert.False(row.GetProperty("NamedTarget").GetBoolean());
    }

    /// <summary>A second CA of space A with a token of its own, a SCEP challenge password for the whole space, and a user holding cert.revoke on A's first CA only.</summary>
    private static (Guid OtherCaToken, Guid SpaceToken, Guid CaOnlyUser) SecondCaInSpaceA(World w)
    {
        var other = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "a second", Label = "a-second", SpaceId = w.A.SpaceId, Type = "Root", IsEnabled = true };
        w.Db.CertificateAuthorities.Add(other);
        var otherToken = new EnrollmentTokenEntity { Id = Guid.NewGuid(), Token = "hash-a-second", ExpiresAt = DateTime.UtcNow.AddDays(1), MaxUses = 1, UsesRemaining = 1, SpaceId = w.A.SpaceId, CertificateAuthorityId = other.Id };
        var spaceToken = new EnrollmentTokenEntity { Id = Guid.NewGuid(), Token = "hash-a-space", ExpiresAt = DateTime.UtcNow.AddDays(1), MaxUses = 1, UsesRemaining = 1, SpaceId = w.A.SpaceId, Protocol = "SCEP", NamedTarget = true };
        w.Db.EnrollmentTokens.AddRange(otherToken, spaceToken);
        w.Db.SaveChanges();
        var user = w.User("a-ca-revoker", w.Group("a-ca-revoker", w.A.SpaceId, w.A.CaId, [Capabilities.CertRevoke]));
        return (otherToken.Id, spaceToken.Id, user);
    }

    [Fact]
    public async Task Revoking_on_one_CA_opens_that_CAs_credentials_and_not_the_rest_of_its_space()
    {
        var (w, _) = NewWorld();
        var (otherCaToken, spaceToken, user) = SecondCaInSpaceA(w);

        var (status, body) = await SendAsync(w, user, Get(Controller, "ListTokens", Path, ("includeInactive", true)));
        Assert.Equal(200, status);
        Assert.Contains(w.A.Token.ToString(), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(otherCaToken.ToString(), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(spaceToken.ToString(), body, StringComparison.OrdinalIgnoreCase);

        foreach (var hidden in new[] { otherCaToken, spaceToken })
        {
            var (requests, _) = await SendAsync(w, user, Get(Controller, "ListRequests", $"{Path}/{hidden}/requests", ("id", hidden)));
            Assert.Equal(404, requests);
        }
        var (own, _) = await SendAsync(w, user, Get(Controller, "ListRequests", $"{Path}/{w.A.Token}/requests", ("id", w.A.Token)));
        Assert.Equal(200, own);

        // The space's administrator holds it across the space and sees both.
        var (_, spaceView) = await SendAsync(w, w.Users["space admin"], Get(Controller, "ListTokens", Path));
        Assert.Contains(otherCaToken.ToString(), spaceView, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(spaceToken.ToString(), spaceView, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Requests_of_a_credential_the_caller_may_not_manage_answer_404_even_without_any_right()
    {
        var (w, _) = NewWorld();
        var nobody = w.User("no-rights");
        var (status, _) = await SendAsync(w, nobody, Get(Controller, "ListRequests", $"{Path}/{w.A.Token}/requests", ("id", w.A.Token)));
        Assert.Equal(404, status);
        var (missing, _) = await SendAsync(w, SystemAdmin(w), Get(Controller, "ListRequests", $"{Path}/{Guid.NewGuid()}/requests", ("id", Guid.NewGuid())));
        Assert.Equal(404, missing);
    }

    [Fact]
    public async Task The_creator_is_named_only_to_the_creator_and_to_a_system_scope_holder()
    {
        var (w, _) = NewWorld();
        var creator = w.Users["space operator"];
        var row = w.Db.EnrollmentTokens.Single(t => t.Id == w.A.Token);
        row.CreatedByUserId = creator;
        w.Db.SaveChanges();
        string? CreatedBy(string body) => JsonDocument.Parse(body).RootElement.GetProperty("items").EnumerateArray()
            .Single(e => e.GetProperty("Id").GetGuid() == w.A.Token).GetProperty("CreatedBy").GetString();

        Assert.Equal("space-operator", CreatedBy((await SendAsync(w, creator, Get(Controller, "ListTokens", Path))).Body));
        Assert.Null(CreatedBy((await SendAsync(w, w.Users["space admin"], Get(Controller, "ListTokens", Path))).Body));
        Assert.Equal("space-operator", CreatedBy((await SendAsync(w, SystemAdmin(w), Get(Controller, "ListTokens", Path))).Body));
    }

    [Fact]
    public async Task The_list_is_paged_and_counted_on_the_server()
    {
        var (w, _) = NewWorld();
        for (var i = 0; i < 4; i++)
            w.Db.EnrollmentTokens.Add(new EnrollmentTokenEntity
            {
                Id = Guid.NewGuid(), Token = $"hash-page-{i}", ExpiresAt = DateTime.UtcNow.AddDays(1), MaxUses = 1, UsesRemaining = 1,
                SpaceId = w.A.SpaceId, CertificateAuthorityId = w.A.CaId, Name = $"Kiosk {i}", CreatedAt = DateTime.UtcNow.AddMinutes(i),
            });
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, w.Users["space admin"], Get(Controller, "ListTokens", Path, ("search", "kiosk"), ("page", 2), ("pageSize", 3)));

        Assert.Equal(200, status);
        var root = JsonDocument.Parse(body).RootElement;
        Assert.Equal(4, root.GetProperty("totalCount").GetInt32());
        Assert.Equal(2, root.GetProperty("totalPages").GetInt32());
        Assert.Equal("Kiosk 0", Assert.Single(root.GetProperty("items").EnumerateArray()).GetProperty("Name").GetString());
    }

    [Fact]
    public async Task A_scoped_request_for_a_CA_or_signing_profile_the_caller_holds_nothing_on_reads_as_a_missing_one()
    {
        var (w, _) = NewWorld();
        var caAdmin = w.Users["CA-X admin"];

        var (otherCa, otherCaBody) = await SendAsync(w, caAdmin, Generate(("Scope", EnrollmentTokenScope.Ca), ("ScopeId", (Guid?)w.B.CaId)));
        var (noCa, noCaBody) = await SendAsync(w, caAdmin, Generate(("Scope", EnrollmentTokenScope.Ca), ("ScopeId", (Guid?)Guid.NewGuid())));
        var (otherProfile, otherProfileBody) = await SendAsync(w, caAdmin, AtCa(w, ("SigningProfileId", (Guid?)w.B.SigningProfile)));
        var (otherSpace, _) = await SendAsync(w, caAdmin, Generate(("Protocol", "SCEP"), ("Scope", EnrollmentTokenScope.Space), ("ScopeId", (Guid?)w.B.SpaceId)));

        Assert.Equal((404, 404, 404, 404), (otherCa, noCa, otherProfile, otherSpace));
        Assert.Equal(noCaBody, otherCaBody);
        Assert.Equal(noCaBody, otherProfileBody);
    }

    /// <summary>
    /// A token that names a pair its request profile does not allow is refused. One that leaves the
    /// profiles to the CA's settings, which pair the same two, takes the certificate profile the
    /// request profile points at: the request profile leads.
    /// </summary>
    [Fact]
    public async Task A_request_profile_that_does_not_allow_the_certificate_profile_is_refused_and_leads_the_default()
    {
        var (w, _) = NewWorld();
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "a-other", SpaceId = w.A.SpaceId, KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        w.Db.CertProfiles.Add(other);
        w.Db.RequestProfiles.Single(p => p.Id == w.A.RequestProfile).DefaultCertProfileId = other.Id;
        w.Db.SaveChanges();
        var admin = SystemAdmin(w);

        var (named, namedBody) = await SendAsync(w, admin, AtCa(w, ("CertProfileId", (Guid?)w.A.SpaceProfile), ("RequestProfileId", (Guid?)w.A.RequestProfile)));
        Assert.Equal(400, named);
        Assert.Equal("MCA-CFG-022", Code(namedBody));
        Assert.Contains("a-other", namedBody);

        // The EST settings pair the same two, so the default takes the profile the request profile points at.
        var (defaulted, defaultedBody) = await SendAsync(w, admin, AtCa(w));
        Assert.True(defaulted == 200, defaultedBody);
        var made = Tokens(w).Single(t => t.NamedTarget);
        Assert.Equal(other.Id, made.CertProfileId);
        Assert.Equal(w.A.RequestProfile, made.RequestProfileId);

        var (allowed, allowedBody) = await SendAsync(w, admin, AtCa(w, ("CertProfileId", (Guid?)other.Id), ("RequestProfileId", (Guid?)w.A.RequestProfile)));
        Assert.True(allowed == 200, allowedBody);
    }

    /// <summary>
    /// A request that names its own request profile and leaves the certificate profile out gets
    /// the profile that request profile points at, not the configuration's: its first designated
    /// profile the CA can use, else the configuration's when it allows that, else none (MCA-CFG-052).
    /// </summary>
    [Fact]
    public async Task A_named_request_profile_leads_the_default_certificate_profile()
    {
        var (w, _) = NewWorld();
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "a-other", SpaceId = w.A.SpaceId, KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        var elsewhere = new CertProfileEntity { Id = Guid.NewGuid(), Name = "b-only", SpaceId = w.B.SpaceId, KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        w.Db.CertProfiles.AddRange(other, elsewhere);
        var leading = new RequestProfileEntity { Name = "Leads to other", DefaultCertProfileId = other.Id };
        var open = new RequestProfileEntity { Name = "Allows any" };
        var unusable = new RequestProfileEntity { Name = "Leads elsewhere", DefaultCertProfileId = elsewhere.Id };
        w.Db.RequestProfiles.AddRange(leading, open, unusable);
        w.Db.SaveChanges();
        var admin = SystemAdmin(w);

        var (led, ledBody) = await SendAsync(w, admin, AtCa(w, ("RequestProfileId", (Guid?)leading.Id)));
        Assert.True(led == 200, ledBody);
        var made = Tokens(w).Single(t => t.NamedTarget && t.RequestProfileId == leading.Id);
        Assert.Equal(other.Id, made.CertProfileId);

        var (kept, keptBody) = await SendAsync(w, admin, AtCa(w, ("RequestProfileId", (Guid?)open.Id)));
        Assert.True(kept == 200, keptBody);
        Assert.Equal(w.A.SpaceProfile, Tokens(w).Single(t => t.NamedTarget && t.RequestProfileId == open.Id).CertProfileId);

        var (none, noneBody) = await SendAsync(w, admin, AtCa(w, ("RequestProfileId", (Guid?)unusable.Id)));
        Assert.Equal(400, none);
        Assert.Equal("MCA-CFG-052", Code(noneBody));
    }

    /// <summary>
    /// The defaults say which certificate profile the settings named when their request profile
    /// does not allow it, so the console can name the pair that does not go together.
    /// </summary>
    [Fact]
    public async Task The_defaults_name_the_settings_certificate_profile_the_request_profile_does_not_allow()
    {
        var (w, _) = NewWorld();
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "a-other", SpaceId = w.A.SpaceId, KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        w.Db.CertProfiles.Add(other);
        w.Db.RequestProfiles.Single(p => p.Id == w.A.RequestProfile).DefaultCertProfileId = other.Id;
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, SystemAdmin(w), Get(Controller, "Defaults", $"{Path}/by-ca/{w.A.CaId}/defaults", ("caId", w.A.CaId)));

        Assert.True(status == 200, body);
        var page = JsonDocument.Parse(body).RootElement.GetProperty("Page");
        Assert.True(page.GetProperty("CertProfileFromRequestProfile").GetBoolean());
        Assert.Equal(other.Id, page.GetProperty("CertProfileId").GetGuid());
        Assert.Equal(w.A.SpaceProfile, page.GetProperty("SettingsCertProfileId").GetGuid());

        // Settings whose pair goes together name no other profile.
        var (fine, _) = NewWorld();
        var (_, fineBody) = await SendAsync(fine, SystemAdmin(fine), Get(Controller, "Defaults", $"{Path}/by-ca/{fine.A.CaId}/defaults", ("caId", fine.A.CaId)));
        Assert.Equal(JsonValueKind.Null, JsonDocument.Parse(fineBody).RootElement.GetProperty("Page").GetProperty("SettingsCertProfileId").ValueKind);
    }

    /// <summary>The System Signing CA of a world: an instance CA with the reserved label and a signing profile of its own.</summary>
    private static (Guid CaId, Guid SigningProfileId) SystemSigningCa(World w)
    {
        var certificate = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "5157534947", SubjectDN = "CN=System Signing CA", Issuer = "CN=System Signing CA",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1), IsCA = true,
        };
        certificate.IssuerCertificateId = certificate.CertificateId;
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = "System Signing CA", Label = PostQuantumReadinessService.SystemSigningCaLabel, SpaceId = null,
            CertificateId = certificate.CertificateId, Type = "Root", IsEnabled = true,
        };
        var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "system-signing", IssuerId = certificate.CertificateId };
        w.Db.Certificates.Add(certificate);
        w.Db.CertificateAuthorities.Add(ca);
        w.Db.SigningProfiles.Add(signing);
        w.Db.SaveChanges();
        return (ca.Id, signing.Id);
    }

    /// <summary>
    /// The System Signing CA issues nothing to a client, so a page token, a SCEP token and a CMP
    /// credential for it are refused with their own code and nothing is made; a SCEP token for the
    /// instance's CAs is still made.
    /// </summary>
    [Fact]
    public async Task No_credential_is_made_for_the_System_Signing_CA()
    {
        var (w, _) = NewWorld();
        var (systemCa, systemSigning) = SystemSigningCa(w);
        var admin = SystemAdmin(w);
        var before = Tokens(w).Count;

        foreach (var protocol in new[] { "QR", "SCEP" })
        {
            var (status, body) = await SendAsync(w, admin, Generate(("Protocol", protocol), ("Scope", EnrollmentTokenScope.Ca), ("ScopeId", (Guid?)systemCa)));
            Assert.Equal(400, status);
            Assert.Equal("MCA-CFG-054", Code(body));
            Assert.Contains("System Signing CA", body);
        }

        var unscoped = await SendAsync(w, admin, Generate(("Protocol", "QR"), ("SigningProfileId", (Guid?)systemSigning)));
        Assert.Equal((400, "MCA-CFG-054"), (unscoped.Status, Code(unscoped.Body)));

        var cmpType = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.GenerateCmpSharedSecretRequest");
        var cmp = Activator.CreateInstance(cmpType)!;
        cmpType.GetProperty("ReferenceValue")!.SetValue(cmp, "fleet");
        cmpType.GetProperty("SigningProfileId")!.SetValue(cmp, (Guid?)systemSigning);
        var (cmpStatus, cmpBody) = await SendAsync(w, admin, Send("POST", Controller, "GenerateCmpSharedSecret", $"{Path}/cmp-secret", ("request", cmp)));
        Assert.Equal(400, cmpStatus);
        Assert.Equal("MCA-CFG-054", Code(cmpBody));

        Assert.Equal(before, Tokens(w).Count);

        var (instance, instanceBody) = await SendAsync(w, admin, Generate(("Protocol", "SCEP"), ("Scope", EnrollmentTokenScope.Instance)));
        Assert.True(instance == 200, instanceBody);
    }
}
