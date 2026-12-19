using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// What a protocol starts with on a new CA: the rule (<see cref="ProtocolDefaults"/>: a space's
/// row, else the instance's, else the built-in choice, which never takes a profile the
/// application keeps for its own certificates), and the real
/// <c>AdminProtocolDefaultsController</c> over an in-memory database, loaded from the API's
/// build output as the other endpoint tests load theirs.
/// </summary>
public sealed class ProtocolDefaultsTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminProtocolDefaultsController";
    private const string RequestName = "ModularCA.API.Controllers.v1.Admin.ProtocolDefaultUpdateRequest";

    private static readonly Guid Caller = Guid.NewGuid();

    // ---- fixtures -------------------------------------------------------------------------

    private static CertProfileEntity Profile(string name, Guid? space = null, Guid? ca = null, bool isCa = false)
        => new() { Id = Guid.NewGuid(), Name = name, SpaceId = space, CertificateAuthorityId = ca, IsCaProfile = isCa, KeyUsages = "[]", ExtendedKeyUsages = "[]" };

    /// <summary>The profiles a fresh install has, plus one of a space: returns the space and the profiles by name.</summary>
    private static (Guid Space, Dictionary<string, CertProfileEntity> Profiles) Seed(ModularCADbContext db)
    {
        var space = Guid.NewGuid();
        db.Spaces.Add(new SpaceEntity { Id = space, Name = "Staging", Slug = "staging" });
        var profiles = new[]
        {
            Profile(SystemCertProfiles.CmpSigner), Profile(SystemCertProfiles.OcspResponder), Profile(SystemCertProfiles.Tsa),
            Profile(SystemCertProfiles.WebTls), Profile(SystemCertProfiles.MainCa, isCa: true),
            Profile("Client Authentication"), Profile(ProtocolDefaults.PreferredLeafProfileName), Profile("Web Server"),
            Profile("Staging Devices", space), Profile("Other Space Devices", Guid.NewGuid()),
            Profile("Bound To A CA", space, Guid.NewGuid()),
        };
        db.CertProfiles.AddRange(profiles);
        db.SaveChanges();
        return (space, profiles.ToDictionary(p => p.Name));
    }

    private static ProtocolDefault Of(IReadOnlyList<ProtocolDefault> all, string protocol) => all.Single(d => d.Protocol == protocol);

    // ---- the built-in rule ----------------------------------------------------------------

    [Fact]
    public async Task With_nothing_stored_every_protocol_is_on_under_the_main_profile_and_never_a_system_one()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, profiles) = Seed(db);

        foreach (var scope in new Guid?[] { null, space })
        {
            var resolved = await ProtocolDefaults.ResolveAsync(db, scope);
            Assert.Equal(ProtocolDefaults.Protocols, resolved.Select(d => d.Protocol));
            Assert.All(resolved, d =>
            {
                Assert.True(d.Enabled);
                Assert.Equal(ProtocolDefaults.SourceBuiltIn, d.Source);
                Assert.Equal(profiles[ProtocolDefaults.PreferredLeafProfileName].Id, d.CertProfileId);
                Assert.Null(d.StoredCertProfileId);
            });
        }
    }

    /// <summary>The defect this replaces: "CMP Signer Certificate Profile" sorts first among the leaf profiles.</summary>
    [Fact]
    public async Task Without_a_main_profile_the_built_in_choice_is_the_first_leaf_profile_by_name_that_is_not_a_system_one()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, profiles) = Seed(db);
        db.CertProfiles.Remove(profiles[ProtocolDefaults.PreferredLeafProfileName]);
        db.SaveChanges();

        Assert.Equal("Client Authentication", (await ProtocolDefaults.BuiltInLeafProfileAsync(db, Guid.NewGuid(), null))!.Name);
        Assert.Equal("Client Authentication", (await ProtocolDefaults.BuiltInLeafProfileAsync(db, Guid.NewGuid(), space))!.Name);

        db.CertProfiles.RemoveRange(db.CertProfiles.Where(p => p.SpaceId == null && !p.IsCaProfile && !SystemCertProfiles.Names.Contains(p.Name)));
        db.SaveChanges();
        Assert.Null(await ProtocolDefaults.BuiltInLeafProfileAsync(db, Guid.NewGuid(), null));
        Assert.Equal("Staging Devices", (await ProtocolDefaults.BuiltInLeafProfileAsync(db, Guid.NewGuid(), space))!.Name);
    }

    // ---- stored rows ----------------------------------------------------------------------

    [Fact]
    public async Task A_space_row_replaces_the_instance_row_for_that_space_and_for_no_other_scope()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, profiles) = Seed(db);
        db.ProtocolDefaults.AddRange(
            new ProtocolDefaultEntity { Protocol = "EST", IsEnabled = false, CertProfileId = profiles["Web Server"].Id },
            new ProtocolDefaultEntity { Protocol = "ACME", IsEnabled = true, CertProfileId = profiles["Web Server"].Id },
            new ProtocolDefaultEntity { Protocol = "EST", SpaceId = space, IsEnabled = true, CertProfileId = profiles["Staging Devices"].Id });
        db.SaveChanges();

        var instance = await ProtocolDefaults.ResolveAsync(db, null);
        Assert.False(Of(instance, "EST").Enabled);
        Assert.Equal(ProtocolDefaults.SourceInstance, Of(instance, "EST").Source);
        Assert.Equal(profiles["Web Server"].Id, Of(instance, "EST").CertProfileId);

        var inSpace = await ProtocolDefaults.ResolveAsync(db, space);
        Assert.True(Of(inSpace, "EST").Enabled);
        Assert.Equal(ProtocolDefaults.SourceSpace, Of(inSpace, "EST").Source);
        Assert.Equal(profiles["Staging Devices"].Id, Of(inSpace, "EST").CertProfileId);
        // The space has no ACME row of its own: the instance's applies there.
        Assert.Equal(ProtocolDefaults.SourceInstance, Of(inSpace, "ACME").Source);
        Assert.Equal(profiles["Web Server"].Id, Of(inSpace, "ACME").CertProfileId);
        // And a protocol with no row anywhere is the built-in rule.
        Assert.Equal(ProtocolDefaults.SourceBuiltIn, Of(inSpace, "CMP").Source);

        var elsewhere = await ProtocolDefaults.ResolveAsync(db, Guid.NewGuid());
        Assert.Equal(ProtocolDefaults.SourceInstance, Of(elsewhere, "EST").Source);
    }

    [Fact]
    public async Task A_row_whose_profile_is_gone_or_no_longer_fits_keeps_its_switch_and_takes_the_built_in_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, profiles) = Seed(db);
        db.ProtocolDefaults.AddRange(
            new ProtocolDefaultEntity { Protocol = "EST", IsEnabled = false, CertProfileId = null },
            // Stored before the profile was bound to a space, a CA, or made a system one.
            new ProtocolDefaultEntity { Protocol = "ACME", IsEnabled = true, CertProfileId = profiles["Other Space Devices"].Id },
            new ProtocolDefaultEntity { Protocol = "CMP", IsEnabled = true, CertProfileId = profiles[SystemCertProfiles.CmpSigner].Id });
        db.SaveChanges();

        var resolved = await ProtocolDefaults.ResolveAsync(db, null);
        var main = profiles[ProtocolDefaults.PreferredLeafProfileName].Id;
        Assert.False(Of(resolved, "EST").Enabled);
        Assert.Equal(main, Of(resolved, "EST").CertProfileId);
        foreach (var protocol in new[] { "ACME", "CMP" })
        {
            Assert.Equal(main, Of(resolved, protocol).CertProfileId);
            Assert.Null(Of(resolved, protocol).StoredCertProfileId);
            Assert.Equal(ProtocolDefaults.SourceInstance, Of(resolved, protocol).Source);
        }
    }

    [Theory]
    [InlineData("SCEP", "RSA", true)]
    [InlineData("SCEP", "ECDSA", false)]
    [InlineData("SCEP", "Ed25519", false)]
    [InlineData("EST", "Ed25519", true)]
    [InlineData("SCEP", null, true)] // an unread key refuses nothing on a guess
    public void A_protocol_that_cannot_run_on_the_CAs_key_starts_off_whatever_the_default_says(string protocol, string? key, bool expected)
    {
        var on = new ProtocolDefault(protocol, true, null, null, ProtocolDefaults.SourceBuiltIn, null);
        Assert.Equal(expected, ProtocolDefaults.StartsEnabled(on, key));
        Assert.False(ProtocolDefaults.StartsEnabled(on with { Enabled = false }, "RSA"));
    }

    [Fact]
    public void Only_a_leaf_profile_of_the_scope_bound_to_no_CA_and_not_a_system_one_may_be_a_default()
    {
        var space = Guid.NewGuid();
        Assert.True(ProtocolDefaults.MayBeDefault(Profile("Web Server"), null));
        Assert.True(ProtocolDefaults.MayBeDefault(Profile("Web Server"), space));
        Assert.True(ProtocolDefaults.MayBeDefault(Profile("Devices", space), space));
        Assert.False(ProtocolDefaults.MayBeDefault(Profile("Devices", space), null)); // an instance default takes instance-wide profiles only
        Assert.False(ProtocolDefaults.MayBeDefault(Profile("Devices", Guid.NewGuid()), space));
        Assert.False(ProtocolDefaults.MayBeDefault(Profile("Bound", space, Guid.NewGuid()), space));
        Assert.False(ProtocolDefaults.MayBeDefault(Profile("A CA profile", isCa: true), null));
        foreach (var name in SystemCertProfiles.Names)
            Assert.False(ProtocolDefaults.MayBeDefault(Profile(name), null), name);
    }

    // ---- infrastructure profiles ----------------------------------------------------------

    /// <summary>
    /// Two custom infrastructure profiles: one a CA names for its timestamp signer (its role), and
    /// one that lists OCSP signing (its kind). Neither is found by name.
    /// </summary>
    private static (CertProfileEntity ByRole, CertProfileEntity ByKind) SeedInfrastructure(ModularCADbContext db)
    {
        var byRole = Profile("AAA Custom TSA");
        var byKind = Profile("AAB Custom Responder");
        byKind.ExtendedKeyUsages = """["1.3.6.1.5.5.7.3.9"]""";
        db.CertProfiles.AddRange(byRole, byKind);
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Issuing", Label = "issuing", TsaCertProfileId = byRole.Id });
        db.SaveChanges();
        return (byRole, byKind);
    }

    [Fact]
    public async Task The_built_in_choice_never_takes_a_custom_infrastructure_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, profiles) = Seed(db);
        db.CertProfiles.Remove(profiles[ProtocolDefaults.PreferredLeafProfileName]);
        db.SaveChanges();
        SeedInfrastructure(db);

        // Both sort before "Client Authentication".
        Assert.Equal("Client Authentication", (await ProtocolDefaults.BuiltInLeafProfileAsync(db, Guid.NewGuid(), null))!.Name);
    }

    [Fact]
    public async Task A_custom_infrastructure_profile_is_refused_as_a_default_with_its_code()
    {
        using var db = InMemoryDbContextFactory.Create();
        Seed(db);
        var (byRole, byKind) = SeedInfrastructure(db);
        var h = New(db, systemAdmin: true);

        foreach (var profile in new[] { byRole, byKind })
        {
            var refused = Assert.IsType<BadRequestObjectResult>(await h.PutAsync("EST", null, true, profile.Id, h.StepUp(null)));
            var body = JsonDocument.Parse(JsonSerializer.Serialize(refused.Value, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })).RootElement;
            Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault, body.GetProperty("code").GetString());
            Assert.Contains(profile.Name, body.GetProperty("error").GetString());
        }
        Assert.Empty(db.ProtocolDefaults);
    }

    /// <summary>
    /// A default stored before the rule, or whose profile became an infrastructure profile since:
    /// the row is kept as it is, a new CA takes the built-in profile, and the feed names the one set aside.
    /// </summary>
    [Fact]
    public async Task A_stored_infrastructure_default_is_set_aside_and_reported_without_changing_the_row()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, profiles) = Seed(db);
        var (byRole, _) = SeedInfrastructure(db);
        db.ProtocolDefaults.Add(new ProtocolDefaultEntity { Protocol = "EST", IsEnabled = true, CertProfileId = byRole.Id });
        db.ProtocolDefaults.Add(new ProtocolDefaultEntity { Protocol = "ACME", IsEnabled = true, CertProfileId = profiles["Web Server"].Id });
        db.SaveChanges();

        var resolved = await ProtocolDefaults.ResolveAsync(db, null);
        Assert.Equal(profiles[ProtocolDefaults.PreferredLeafProfileName].Id, Of(resolved, "EST").CertProfileId);
        Assert.Null(Of(resolved, "EST").StoredCertProfileId);
        Assert.Equal(byRole.Name, Of(resolved, "EST").SetAsideCertProfileName);
        Assert.Null(Of(resolved, "ACME").SetAsideCertProfileName);
        Assert.Equal(byRole.Id, db.ProtocolDefaults.Single(d => d.Protocol == "EST").CertProfileId);

        var est = Protocol(await New(db, systemAdmin: true).GetAsync(null), "EST");
        Assert.Equal(byRole.Name, est.GetProperty("setAsideCertProfileName").GetString());
    }

    // ---- the endpoints --------------------------------------------------------------------

    private sealed class Harness
    {
        public required ModularCADbContext Db { get; init; }
        public required object Controller { get; init; }
        public required StubCache Cache { get; init; }
        public required RecordingAuditService Audit { get; init; }

        public string StepUp(Guid? space)
        {
            var token = "step-up-" + Guid.NewGuid().ToString("N");
            Cache.SetString($"mfa-stepup:{Caller}:{StepUpOps.UpdateProtocolConfig}:{space?.ToString() ?? "instance"}", token);
            return token;
        }

        public async Task<IActionResult> GetAsync(Guid? space)
            => await (Task<IActionResult>)Controller.GetType().GetMethod("Get")!.Invoke(Controller, new object?[] { space })!;

        /// <summary>Sends a PUT; <paramref name="enabled"/> and <paramref name="requestProfile"/> null leave the field out of the body.</summary>
        public async Task<IActionResult> PutAsync(string protocol, Guid? space, bool? enabled, Guid? profile, string? token, Guid? requestProfile = null)
        {
            var request = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
            request.GetType().GetProperty("SpaceId")!.SetValue(request, space);
            request.GetType().GetProperty("Enabled")!.SetValue(request, enabled);
            request.GetType().GetProperty("CertProfileId")!.SetValue(request, profile);
            request.GetType().GetProperty("RequestProfileId")!.SetValue(request, requestProfile);
            return await (Task<IActionResult>)Controller.GetType().GetMethod("Put")!.Invoke(Controller, new object?[] { protocol, request, token })!;
        }

        public async Task<IActionResult> DeleteAsync(string protocol, Guid? space, string? token)
            => await (Task<IActionResult>)Controller.GetType().GetMethod("Delete")!.Invoke(Controller, new object?[] { protocol, space, token })!;
    }

    private static Harness New(ModularCADbContext db, bool systemAdmin, params Guid[] managedSpaces)
    {
        var cache = new StubCache();
        var audit = new RecordingAuditService();
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(ControllerName),
            db, audit, new CurrentUserStub(Caller), cache, new GroupAuthStub(systemAdmin, managedSpaces))!;
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", Caller.ToString()) }, "test")),
        };
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return new Harness { Db = db, Controller = controller, Cache = cache, Audit = audit };
    }

    private static JsonElement Protocol(IActionResult result, string protocol)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        var json = JsonSerializer.Serialize(ok.Value, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        return JsonDocument.Parse(json).RootElement.GetProperty("protocols").EnumerateArray()
            .Single(p => p.GetProperty("protocol").GetString() == protocol);
    }

    private static int StatusOf(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => throw new InvalidOperationException(result.GetType().Name),
    };

    [Fact]
    public async Task The_instance_default_is_saved_read_back_audited_and_removed()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, profiles) = Seed(db);
        var h = New(db, systemAdmin: true);

        var saved = Protocol(await h.PutAsync("est", null, enabled: false, profiles["Web Server"].Id, h.StepUp(null)), "EST");
        Assert.False(saved.GetProperty("enabled").GetBoolean());
        Assert.Equal("instance", saved.GetProperty("source").GetString());
        Assert.Equal("Web Server", saved.GetProperty("certProfileName").GetString());
        Assert.Equal(profiles["Web Server"].Id, saved.GetProperty("storedCertProfileId").GetGuid());

        var row = Assert.Single(db.ProtocolDefaults);
        Assert.Equal("EST", row.Protocol);
        Assert.Null(row.SpaceId);
        var entry = Assert.Single(h.Audit.Entries);
        Assert.Equal(AuditActionType.ProtocolConfigUpdated, entry.Action);
        Assert.Equal("instance/EST", entry.TargetId);

        // Saving again writes the same row, not a second.
        await h.PutAsync("EST", null, enabled: true, null, h.StepUp(null));
        row = Assert.Single(db.ProtocolDefaults);
        Assert.True(row.IsEnabled);
        Assert.Null(row.CertProfileId);

        var removed = Protocol(await h.DeleteAsync("EST", null, h.StepUp(null)), "EST");
        Assert.Equal("builtIn", removed.GetProperty("source").GetString());
        Assert.Equal(ProtocolDefaults.PreferredLeafProfileName, removed.GetProperty("certProfileName").GetString());
        Assert.Empty(db.ProtocolDefaults);
    }

    /// <summary>
    /// A body without <c>enabled</c> keeps the switch in force: the scope's own row, or what the
    /// scope inherits when it has no row yet. An explicit value still sets it either way.
    /// </summary>
    [Fact]
    public async Task Enabled_left_out_keeps_the_switch_and_an_explicit_value_sets_it()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, profiles) = Seed(db);
        var h = New(db, systemAdmin: true);

        // No row anywhere: the built-in rule has the protocol on.
        await h.PutAsync("ACME", null, enabled: null, null, h.StepUp(null));
        Assert.True(db.ProtocolDefaults.Single(d => d.Protocol == "ACME").IsEnabled);

        await h.PutAsync("EST", null, enabled: false, null, h.StepUp(null));
        var instance = db.ProtocolDefaults.Single(d => d.Protocol == "EST" && d.SpaceId == null);

        // A new space row inherits the instance's off.
        await h.PutAsync("EST", space, enabled: null, profiles["Staging Devices"].Id, h.StepUp(space));
        Assert.False(db.ProtocolDefaults.Single(d => d.Protocol == "EST" && d.SpaceId == space).IsEnabled);

        // A body that only changes the profile leaves the stored switch alone.
        await h.PutAsync("EST", null, enabled: null, profiles["Web Server"].Id, h.StepUp(null));
        Assert.False(instance.IsEnabled);
        Assert.Equal(profiles["Web Server"].Id, instance.CertProfileId);

        await h.PutAsync("EST", null, enabled: true, null, h.StepUp(null));
        Assert.True(instance.IsEnabled);
        await h.PutAsync("EST", null, enabled: null, null, h.StepUp(null));
        Assert.True(instance.IsEnabled);
        await h.PutAsync("EST", null, enabled: false, null, h.StepUp(null));
        Assert.False(instance.IsEnabled);
    }

    [Fact]
    public async Task OCSP_takes_a_switch_and_no_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, profiles) = Seed(db);
        var h = New(db, systemAdmin: true);

        var saved = Protocol(await h.PutAsync("OCSP", null, enabled: false, profiles["Web Server"].Id, h.StepUp(null)), "OCSP");
        Assert.False(saved.GetProperty("takesProfile").GetBoolean());
        Assert.Equal(JsonValueKind.Null, saved.GetProperty("certProfileId").ValueKind);
        Assert.Null(Assert.Single(db.ProtocolDefaults).CertProfileId);
    }

    [Fact]
    public async Task A_save_without_a_step_up_token_for_the_scope_is_refused_and_writes_nothing()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, _) = Seed(db);
        var h = New(db, systemAdmin: true);

        Assert.Equal(403, StatusOf(await h.PutAsync("EST", null, true, null, null)));
        // A token asked for the instance does not open a space, nor the other way round.
        Assert.Equal(403, StatusOf(await h.PutAsync("EST", space, true, null, h.StepUp(null))));
        Assert.Equal(403, StatusOf(await h.DeleteAsync("EST", null, h.StepUp(space))));
        Assert.Empty(db.ProtocolDefaults);
        Assert.Empty(h.Audit.Entries);
    }

    [Fact]
    public async Task A_profile_that_may_not_be_a_default_and_an_unknown_protocol_are_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, profiles) = Seed(db);
        var h = New(db, systemAdmin: true);

        foreach (var name in new[] { SystemCertProfiles.CmpSigner, SystemCertProfiles.MainCa })
            Assert.IsType<BadRequestObjectResult>(await h.PutAsync("EST", null, true, profiles[name].Id, h.StepUp(null)));
        Assert.IsType<BadRequestObjectResult>(await h.PutAsync("EST", null, true, profiles["Staging Devices"].Id, h.StepUp(null)));
        Assert.IsType<BadRequestObjectResult>(await h.PutAsync("EST", space, true, profiles["Other Space Devices"].Id, h.StepUp(space)));
        Assert.IsType<BadRequestObjectResult>(await h.PutAsync("EST", space, true, profiles["Bound To A CA"].Id, h.StepUp(space)));
        Assert.IsType<BadRequestObjectResult>(await h.PutAsync("EST", null, true, Guid.NewGuid(), h.StepUp(null)));
        Assert.IsType<BadRequestObjectResult>(await h.PutAsync("TLS-ALPN", null, true, null, h.StepUp(null)));
        Assert.Empty(db.ProtocolDefaults);

        // The space's own profile is taken for the space.
        Assert.IsType<OkObjectResult>(await h.PutAsync("EST", space, true, profiles["Staging Devices"].Id, h.StepUp(space)));
        Assert.Equal(space, Assert.Single(db.ProtocolDefaults).SpaceId);
    }

    [Fact]
    public async Task A_manager_of_one_space_sets_that_spaces_defaults_and_no_others()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, _) = Seed(db);
        var other = Guid.NewGuid();
        db.Spaces.Add(new SpaceEntity { Id = other, Name = "Other", Slug = "other" });
        db.SaveChanges();
        var h = New(db, systemAdmin: false, space);

        Assert.IsType<OkObjectResult>(await h.GetAsync(space));
        Assert.IsType<OkObjectResult>(await h.PutAsync("EST", space, false, null, h.StepUp(space)));
        Assert.Equal(403, StatusOf(await h.GetAsync(null)));
        Assert.Equal(403, StatusOf(await h.PutAsync("EST", null, false, null, h.StepUp(null))));
        Assert.Equal(403, StatusOf(await h.GetAsync(other)));
        Assert.Equal(403, StatusOf(await h.DeleteAsync("EST", other, h.StepUp(other))));
        Assert.Single(db.ProtocolDefaults);

        // A space that does not exist is told only to someone who would be allowed there.
        Assert.Equal(403, StatusOf(await h.GetAsync(Guid.NewGuid())));
        Assert.Equal(404, StatusOf(await New(db, systemAdmin: true).GetAsync(Guid.NewGuid())));
    }

    /// <summary>
    /// A default's request profile: an unbound one is saved, read back and audited; left out it is
    /// kept, and the all-zero id sets none. One bound to a CA is refused as one that does not
    /// exist is, with its code. OCSP takes none.
    /// </summary>
    [Fact]
    public async Task A_default_names_an_unbound_request_profile_and_one_bound_to_a_CA_reads_as_missing()
    {
        using var db = InMemoryDbContextFactory.Create();
        Seed(db);
        var servers = new RequestProfileEntity { Name = "Servers" };
        var bound = new RequestProfileEntity { Name = "Secret", CertificateAuthorityId = Guid.NewGuid() };
        db.RequestProfiles.AddRange(servers, bound);
        db.SaveChanges();
        var h = New(db, systemAdmin: true);

        var saved = Protocol(await h.PutAsync("EST", null, true, null, h.StepUp(null), servers.Id), "EST");
        Assert.Equal(servers.Id, saved.GetProperty("requestProfileId").GetGuid());
        Assert.Equal("Servers", saved.GetProperty("requestProfileName").GetString());
        Assert.Equal(servers.Id, Assert.Single(db.ProtocolDefaults).RequestProfileId);
        Assert.Contains("Servers", JsonSerializer.Serialize(Assert.Single(h.Audit.Entries).Details));

        await h.PutAsync("EST", null, false, null, h.StepUp(null));
        Assert.Equal(servers.Id, Assert.Single(db.ProtocolDefaults).RequestProfileId);

        var foreign = Assert.IsType<BadRequestObjectResult>(await h.PutAsync("EST", null, true, null, h.StepUp(null), bound.Id));
        var missing = Assert.IsType<BadRequestObjectResult>(await h.PutAsync("EST", null, true, null, h.StepUp(null), Guid.NewGuid()));
        var foreignJson = JsonSerializer.Serialize(foreign.Value);
        Assert.Equal(JsonSerializer.Serialize(missing.Value), foreignJson);
        Assert.Contains(ModularCA.Shared.Errors.ErrorCodes.ProtocolRequestProfileNotUsable, foreignJson);
        Assert.DoesNotContain("Secret", foreignJson);
        Assert.Equal(servers.Id, Assert.Single(db.ProtocolDefaults).RequestProfileId);

        var cleared = Protocol(await h.PutAsync("EST", null, true, null, h.StepUp(null), Guid.Empty), "EST");
        Assert.Equal(JsonValueKind.Null, cleared.GetProperty("requestProfileId").ValueKind);
        Assert.Null(Assert.Single(db.ProtocolDefaults).RequestProfileId);

        await h.PutAsync("OCSP", null, true, null, h.StepUp(null), servers.Id);
        Assert.Null(db.ProtocolDefaults.Single(d => d.Protocol == "OCSP").RequestProfileId);
    }

    /// <summary>
    /// A space that gets a row of its own starts from the instance's request profile when the body
    /// leaves it out, and the space's choice applies to its CAs alone.
    /// </summary>
    [Fact]
    public async Task A_space_row_starts_from_the_instance_request_profile_and_may_name_another()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, _) = Seed(db);
        var servers = new RequestProfileEntity { Name = "Servers" };
        var devices = new RequestProfileEntity { Name = "Devices" };
        db.RequestProfiles.AddRange(servers, devices);
        db.SaveChanges();
        var h = New(db, systemAdmin: true);
        await h.PutAsync("CMP", null, true, null, h.StepUp(null), servers.Id);

        var inherited = Protocol(await h.GetAsync(space), "CMP");
        Assert.Equal("instance", inherited.GetProperty("source").GetString());
        Assert.Equal(servers.Id, inherited.GetProperty("requestProfileId").GetGuid());

        await h.PutAsync("CMP", space, false, null, h.StepUp(space));
        Assert.Equal(servers.Id, db.ProtocolDefaults.Single(d => d.SpaceId == space).RequestProfileId);
        await h.PutAsync("CMP", space, null, null, h.StepUp(space), devices.Id);
        Assert.Equal(devices.Id, Of(await ProtocolDefaults.ResolveAsync(db, space), "CMP").RequestProfileId);
        Assert.Equal(servers.Id, Of(await ProtocolDefaults.ResolveAsync(db, null), "CMP").RequestProfileId);
        Assert.Equal(servers.Id, Of(await ProtocolDefaults.ResolveAsync(db, Guid.NewGuid()), "CMP").RequestProfileId);
    }

    /// <summary>
    /// A stored request profile that has since been bound to a CA cannot be a default: new CAs get
    /// none, the read says which was set aside, and the row is left as it is.
    /// </summary>
    [Fact]
    public async Task A_stored_request_profile_bound_to_a_CA_since_is_set_aside_without_changing_the_row()
    {
        using var db = InMemoryDbContextFactory.Create();
        Seed(db);
        var profile = new RequestProfileEntity { Name = "Rebound", CertificateAuthorityId = Guid.NewGuid() };
        db.RequestProfiles.Add(profile);
        db.ProtocolDefaults.Add(new ProtocolDefaultEntity { Protocol = "ACME", RequestProfileId = profile.Id });
        db.SaveChanges();

        var acme = Of(await ProtocolDefaults.ResolveAsync(db, null), "ACME");
        Assert.Null(acme.RequestProfileId);
        Assert.Equal("Rebound", acme.SetAsideRequestProfileName);
        Assert.Equal(profile.Id, db.ProtocolDefaults.Single().RequestProfileId);
        Assert.Null(Of(await ProtocolDefaults.ResolveAsync(db, null), "EST").RequestProfileId);
    }

    /// <summary>
    /// A default that names a request profile and no certificate profile gives a new CA the one
    /// that request profile designates, when the CA can use it, and the built-in profile when not.
    /// </summary>
    [Fact]
    public async Task The_built_in_choice_follows_the_request_profile_when_the_CA_can_use_its_default()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (space, profiles) = Seed(db);
        var servers = new RequestProfileEntity { Name = "Servers", DefaultCertProfileId = profiles["Web Server"].Id };
        var staging = new RequestProfileEntity { Name = "Staging", DefaultCertProfileId = profiles["Staging Devices"].Id };
        db.RequestProfiles.AddRange(servers, staging);
        db.ProtocolDefaults.AddRange(
            new ProtocolDefaultEntity { Protocol = "ACME", RequestProfileId = servers.Id },
            new ProtocolDefaultEntity { Protocol = "EST", RequestProfileId = staging.Id },
            new ProtocolDefaultEntity { Protocol = "MSAE", RequestProfileId = servers.Id });
        db.SaveChanges();

        var instance = await ProtocolDefaults.ResolveAsync(db, null);
        Assert.Equal(profiles["Web Server"].Id, Of(instance, "ACME").CertProfileId);
        Assert.True(Of(instance, "ACME").CertProfileFromRequestProfile);
        // A space's profile is no default for the instance, nor is MSAE led by its request profile.
        Assert.Equal(profiles[ProtocolDefaults.PreferredLeafProfileName].Id, Of(instance, "EST").CertProfileId);
        Assert.False(Of(instance, "EST").CertProfileFromRequestProfile);
        Assert.Equal(profiles[ProtocolDefaults.PreferredLeafProfileName].Id, Of(instance, "MSAE").CertProfileId);
        Assert.Equal(profiles["Staging Devices"].Id, Of(await ProtocolDefaults.ResolveAsync(db, space), "EST").CertProfileId);

        var read = Protocol(await New(db, systemAdmin: true).GetAsync(null), "ACME");
        Assert.True(read.GetProperty("certProfileFromRequestProfile").GetBoolean());
        Assert.Equal("Web Server", read.GetProperty("certProfileName").GetString());
    }

    /// <summary>
    /// A default that names both profiles must pair them as the request profile allows when it is
    /// new or either changes (MCA-CFG-022); a stored row with its pair unchanged still saves.
    /// </summary>
    [Fact]
    public async Task A_new_default_pair_the_request_profile_does_not_allow_is_refused_and_a_stored_one_still_saves()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, profiles) = Seed(db);
        var servers = new RequestProfileEntity { Name = "Servers", DefaultCertProfileId = profiles["Web Server"].Id };
        db.RequestProfiles.Add(servers);
        db.SaveChanges();
        var h = New(db, systemAdmin: true);
        var main = profiles[ProtocolDefaults.PreferredLeafProfileName].Id;

        var refused = Assert.IsType<BadRequestObjectResult>(await h.PutAsync("ACME", null, true, main, h.StepUp(null), servers.Id));
        var body = JsonSerializer.Serialize(refused.Value);
        Assert.Contains(ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused, body);
        Assert.Contains("Allowed: Web Server", body);
        Assert.Empty(db.ProtocolDefaults);

        Assert.IsType<OkObjectResult>(await h.PutAsync("ACME", null, true, null, h.StepUp(null), servers.Id));
        Assert.IsType<OkObjectResult>(await h.PutAsync("ACME", null, true, profiles["Web Server"].Id, h.StepUp(null), servers.Id));
        Assert.IsType<BadRequestObjectResult>(await h.PutAsync("ACME", null, true, main, h.StepUp(null)));
        Assert.Equal(profiles["Web Server"].Id, Assert.Single(db.ProtocolDefaults).CertProfileId);

        // Stored by an earlier version: a change of switch alone still saves.
        db.ProtocolDefaults.Single().CertProfileId = main;
        db.SaveChanges();
        Assert.IsType<OkObjectResult>(await h.PutAsync("ACME", null, false, main, h.StepUp(null)));
        Assert.False(db.ProtocolDefaults.Single().IsEnabled);
        Assert.Equal(main, db.ProtocolDefaults.Single().CertProfileId);
    }

    [Fact]
    public void Both_writes_are_held_back_while_the_instance_is_frozen()
    {
        var controller = ApiAssembly.TypeNamed(ControllerName);
        foreach (var name in new[] { "Put", "Delete" })
            Assert.Contains(controller.GetMethod(name)!.GetCustomAttributes(), a => a.GetType().Name == "ModeGateAttribute");
    }

    // ---- stubs ----------------------------------------------------------------------------

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class GroupAuthStub(bool system, Guid[] managedSpaces) : ICaGroupAuthorizationService
    {
        public Task<bool> IsSystemAdminAsync(Guid userId) => Task.FromResult(system);
        public Task<bool> HasSpaceCapabilityAsync(Guid userId, Guid spaceId, string capability)
            => Task.FromResult(system || (capability == ModularCA.Shared.Authorization.Capabilities.CaManage && managedSpaces.Contains(spaceId)));
        public Task<bool> HasSystemCapabilityAsync(Guid userId, string capability) => Task.FromResult(system);
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability) => throw new NotSupportedException();
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability, Guid? spaceId) => throw new NotSupportedException();
        public Task<bool> HasCaCapabilityAsync(Guid userId, Guid caId, string capability) => throw new NotSupportedException();
        public Task<List<Guid>> GetSpaceIdsWithCapabilityAsync(Guid userId, string capability) => throw new NotSupportedException();
        public Task<List<CaGroupEntity>> GetUserGroupsAsync(Guid userId) => throw new NotSupportedException();
        public Task<SpaceFence> GetFenceAsync(Guid userId) => throw new NotSupportedException();
        public Task<EffectiveCapabilities> GetEffectiveCapabilitiesAsync(Guid userId) => throw new NotSupportedException();
        public Task<bool> HasResourceCapabilityAsync(Guid userId, string capability, string resourceType, Guid resourceId) => throw new NotSupportedException();
        public Task<(List<Guid> ResourceIds, bool HasWildcard)> GetGrantedResourceIdsAsync(Guid userId, string capabilityPrefix, string resourceType) => throw new NotSupportedException();
    }

    private sealed class StubCache : IDistributedCache
    {
        private readonly Dictionary<string, byte[]> _entries = new();
        public byte[]? Get(string key) => _entries.TryGetValue(key, out var v) ? v : null;
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult(Get(key));
        public void Refresh(string key) { }
        public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;
        public void Remove(string key) => _entries.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) { Remove(key); return Task.CompletedTask; }
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => _entries[key] = value;
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        { Set(key, value, options); return Task.CompletedTask; }
    }
}
