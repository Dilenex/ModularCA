using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Management;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// What the Users, Groups and Roles pages rely on: a built-in group takes no further role, a
/// role capability is limited only to a profile that exists, the explanation of what a group or
/// an account can do follows the resolver's scopes and the caller's fence, the two membership
/// routes apply one rule, and the account page is told what the caller may do.
/// </summary>
public sealed class AccessPagesEndpointTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static IDistributedCache NewCache() => new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    private static object New(string typeName, Guid actor, SpaceFence fence, params object?[] args)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(typeName), args)!;
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
        };
        SpaceFence.Store(http, fence);
        if (fence.IsSystemAdmin) http.Items["IsSystemAdmin"] = true;
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static readonly SpaceFence Everywhere = SpaceFence.Of([], instanceScope: true, isSystemAdmin: true);

    private static async Task<IActionResult> Call(object controller, string method, params object?[] args)
        => await (Task<IActionResult>)controller.GetType().GetMethod(method)!.Invoke(controller, args)!;

    private static int? Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    private static string Json(IActionResult result) => JsonSerializer.Serialize(((ObjectResult)result).Value);

    private static object Body(string typeName, params (string Name, object? Value)[] props)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + typeName))!;
        foreach (var (name, value) in props)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    private static CaGroupAuthorizationService GroupAuth(ControlledUserWorld w)
        => new(w.Db, NullLogger<CaGroupAuthorizationService>.Instance);

    private static object Assignments(ControlledUserWorld w, Guid actor)
        => New(Ns + "AdminRoleAssignmentController", actor, Everywhere, w.Db, new CurrentUserStub(actor), new RecordingAuditService(), w.Controlled, null);

    private static object Roles(ControlledUserWorld w, Guid actor)
        => New(Ns + "AdminRoleController", actor, Everywhere, w.Db, new CurrentUserStub(actor), new RecordingAuditService(), w.Controlled, null);

    private static object Groups(ControlledUserWorld w, Guid actor, SpaceFence fence)
        => New(Ns + "AdminGroupController", actor, fence, w.Db, new CurrentUserStub(actor), new RecordingAuditService(), NewCache(),
            GroupAuth(w), w.Controlled, null);

    private static object Users(ControlledUserWorld w, Guid actor, SpaceFence fence)
        => New(Ns + "Management.AdminUserManagerController", actor, fence,
            w.Db, new ModularCA.Auth.Services.UserManagementService(w.Db, NullLogger<ModularCA.Auth.Services.UserManagementService>.Instance,
                new ModularCA.Shared.Models.Config.SystemConfig(), null!, new ControlledUserBypassGuardTests.AllowAllPasswords()),
            new CurrentUserStub(actor), new RecordingAuditService(), NewCache(), new RecordingAlertService(),
            null, null, w.Controlled, GroupAuth(w));

    /// <summary>The fence of a caller who sees space A only.</summary>
    private static SpaceFence SpaceAOnly(ControlledUserWorld w) => SpaceFence.Of([w.SpaceA], instanceScope: false);

    // ---- built-in groups take no further role -------------------------------------------------

    [Fact]
    public async Task A_role_is_never_added_to_a_built_in_group_but_one_it_holds_can_be_removed()
    {
        var w = new ControlledUserWorld();
        var builtIn = w.Group("a1-auditors", w.SpaceA, w.CaA1, "Auditor", autoGenerated: true);
        var custom = w.Group("a1-reviewers", w.SpaceA, w.CaA1, "Auditor");
        var role = w.Role(Capabilities.CertRequest);
        var held = new RoleAssignmentEntity { RoleId = role.Id, GroupId = builtIn.Id, SpaceId = w.SpaceA, CertificateAuthorityId = w.CaA1 };
        w.Db.RoleAssignments.Add(held);
        w.Db.SaveChanges();

        var refused = await Call(Assignments(w, w.Super), "Create", Body("CreateRoleAssignmentRequest", ("RoleId", role.Id), ("GroupId", (Guid?)builtIn.Id)));
        Assert.Equal(409, Status(refused));
        Assert.Contains(ErrorCodes.BuiltInGroupRolesFixed, Json(refused));
        Assert.Equal(1, w.Db.RoleAssignments.Count(ra => ra.GroupId == builtIn.Id));

        var systemGroup = w.Group("system-x", null, null, "Auditor", system: true, autoGenerated: true);
        w.Db.SaveChanges();
        var systemRefused = await Call(Assignments(w, w.Super), "Create",
            Body("CreateRoleAssignmentRequest", ("RoleId", role.Id), ("GroupId", (Guid?)systemGroup.Id)));
        Assert.Equal(409, Status(systemRefused));

        Assert.Equal(201, Status(await Call(Assignments(w, w.Super), "Create", Body("CreateRoleAssignmentRequest", ("RoleId", role.Id), ("GroupId", (Guid?)custom.Id)))));
        Assert.Equal(200, Status(await Call(Assignments(w, w.Super), "Delete", held.Id)));
        Assert.False(w.Db.RoleAssignments.Any(ra => ra.Id == held.Id));
    }

    /// <summary>
    /// A built-in group and a built-in role are never deleted, whoever asks; the console hides
    /// Delete where nothing ticked could be deleted, and the server refuses all the same.
    /// </summary>
    [Fact]
    public async Task A_built_in_group_or_role_is_never_deleted()
    {
        var w = new ControlledUserWorld();
        var builtInGroup = w.Group("a1-auditors-builtin", w.SpaceA, w.CaA1, "Auditor", autoGenerated: true);
        var builtInRole = new RoleEntity { Name = "Auditor", IsBuiltIn = true };
        w.Db.Roles.Add(builtInRole);
        w.Db.SaveChanges();

        Assert.Equal(400, Status(await Call(Groups(w, w.Super, Everywhere), "Delete", builtInGroup.Id)));
        Assert.True(w.Db.CaGroups.Any(g => g.Id == builtInGroup.Id));
        Assert.Equal(400, Status(await Call(Roles(w, w.Super), "Delete", builtInRole.Id)));
        Assert.True(w.Db.Roles.Any(r => r.Id == builtInRole.Id));
    }

    /// <summary>
    /// A built-in group keeps its name on the server too: a new display name is 400 (MCA-REQ-000)
    /// and changes nothing, while the same name, or none, saves with the mTLS signing CA, as the
    /// group page's in-place control sends it. A custom group is still renamed.
    /// </summary>
    [Fact]
    public async Task A_built_in_group_keeps_its_name_but_its_mtls_signing_ca_still_changes()
    {
        var w = new ControlledUserWorld();
        var builtIn = w.Group("a1-auditors-named", w.SpaceA, w.CaA1, "Auditor", autoGenerated: true);
        var custom = w.Group("a1-reviewers-named", w.SpaceA, w.CaA1, "Auditor");
        var issuing = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "A1 Issuing CA", Label = "a1-issuing", SpaceId = w.SpaceA, Type = "Intermediate", IsEnabled = true };
        w.Db.CertificateAuthorities.Add(issuing);
        w.Db.SaveChanges();
        var name = builtIn.DisplayName;

        var renamed = await Call(Groups(w, w.Super, Everywhere), "Update", builtIn.Id,
            Body("UpdateGroupRequest", ("DisplayName", "Renamed"), ("MtlsSigningCaId", (Guid?)issuing.Id)));
        Assert.Equal(400, Status(renamed));
        Assert.Contains(ErrorCodes.RequestInvalid, Json(renamed));
        w.Db.ChangeTracker.Clear();
        var stored = w.Db.CaGroups.Single(g => g.Id == builtIn.Id);
        Assert.Equal(name, stored.DisplayName);
        Assert.Null(stored.MtlsSigningCaId);

        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", builtIn.Id,
            Body("UpdateGroupRequest", ("MtlsSigningCaId", (Guid?)issuing.Id)))));
        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", builtIn.Id,
            Body("UpdateGroupRequest", ("DisplayName", name), ("MtlsSigningCaId", (Guid?)issuing.Id)))));
        w.Db.ChangeTracker.Clear();
        Assert.Equal(issuing.Id, w.Db.CaGroups.Single(g => g.Id == builtIn.Id).MtlsSigningCaId);

        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", custom.Id, Body("UpdateGroupRequest", ("DisplayName", "Reviewers")))));
        w.Db.ChangeTracker.Clear();
        Assert.Equal("Reviewers", w.Db.CaGroups.Single(g => g.Id == custom.Id).DisplayName);
    }

    /// <summary>A group update body bound from <paramref name="json"/> as the host binds it.</summary>
    private static object GroupJson(string json)
        => JsonSerializer.Deserialize(json, ApiAssembly.TypeNamed(Ns + "UpdateGroupRequest"), new JsonSerializerOptions(JsonSerializerDefaults.Web))!;

    /// <summary>
    /// A group update changes only what its body names. A body that only renamed a group, or only
    /// set its quorum, used to clear its mTLS signing CA and so switch mTLS off for its members;
    /// switching it off now needs <c>mtlsSigningCaId</c> sent as null, as the group page sends it.
    /// </summary>
    [Fact]
    public async Task A_group_update_that_leaves_out_the_mtls_signing_ca_keeps_it()
    {
        var w = new ControlledUserWorld();
        var custom = w.Group("a1-mtls-users", w.SpaceA, w.CaA1, "Requester");
        var issuing = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "A1 mTLS CA", Label = "a1-mtls", SpaceId = w.SpaceA, Type = "Intermediate", IsEnabled = true };
        w.Db.CertificateAuthorities.Add(issuing);
        w.Db.SaveChanges();
        CaGroupEntity Stored() { w.Db.ChangeTracker.Clear(); return w.Db.CaGroups.Single(g => g.Id == custom.Id); }

        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", custom.Id, GroupJson($$"""{"mtlsSigningCaId": "{{issuing.Id}}"}"""))));
        Assert.Equal(issuing.Id, Stored().MtlsSigningCaId);

        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", custom.Id, GroupJson("""{"displayName": "mTLS users"}"""))));
        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", custom.Id, GroupJson("""{"requiredQuorum": 2}"""))));
        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", custom.Id, GroupJson("{}"))));
        var kept = Stored();
        Assert.Equal(issuing.Id, kept.MtlsSigningCaId);
        Assert.Equal("mTLS users", kept.DisplayName);
        Assert.Equal(2, kept.RequiredQuorum);

        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", custom.Id, GroupJson("""{"displayName": "mTLS users", "mtlsSigningCaId": null}"""))));
        var cleared = Stored();
        Assert.Null(cleared.MtlsSigningCaId);
        Assert.Equal(2, cleared.RequiredQuorum);
    }

    /// <summary>
    /// A group's display name is never stored empty or only spaces, and is stored trimmed; its
    /// approval quorum is at least 1, as every quorum the ceremonies read is. Both on create and
    /// on update; a role's and a space's name follow the same rule.
    /// </summary>
    [Fact]
    public async Task Names_are_not_blank_and_a_group_quorum_is_at_least_one()
    {
        var w = new ControlledUserWorld();
        var group = w.Group("a1-named", w.SpaceA, w.CaA1, "Requester");
        object Create(params (string, object?)[] fields)
            => Body("CreateGroupRequest", [("Name", "a1-new"), ("CertificateAuthorityId", (Guid?)w.CaA1), .. fields]);

        foreach (var refused in new[] { Create(("DisplayName", "   ")), Create(("DisplayName", "")), Create(("RequiredQuorum", (int?)0)), Create(("RequiredQuorum", (int?)-2)) })
            Assert.Equal(400, Status(await Call(Groups(w, w.Super, Everywhere), "Create", refused)));
        Assert.DoesNotContain(w.Db.CaGroups, g => g.Name == "a1-new");
        Assert.Equal(201, Status(await Call(Groups(w, w.Super, Everywhere), "Create", Create(("DisplayName", "  A1 New  "), ("RequiredQuorum", (int?)2)))));
        Assert.Equal("A1 New", w.Db.CaGroups.Single(g => g.Name == "a1-new").DisplayName);

        foreach (var refused in new[] { GroupJson("""{"displayName": " "}"""), GroupJson("""{"displayName": ""}"""), GroupJson("""{"requiredQuorum": 0}""") })
            Assert.Equal(400, Status(await Call(Groups(w, w.Super, Everywhere), "Update", group.Id, refused)));
        Assert.Equal(200, Status(await Call(Groups(w, w.Super, Everywhere), "Update", group.Id, GroupJson("""{"displayName": "  Named  "}"""))));
        w.Db.ChangeTracker.Clear();
        var stored = w.Db.CaGroups.Single(g => g.Id == group.Id);
        Assert.Equal("Named", stored.DisplayName);
        Assert.Equal(1, stored.RequiredQuorum);

        var role = w.Role(Capabilities.CertView);
        w.Db.SaveChanges();
        Assert.Equal(400, Status(await Call(Roles(w, w.Super), "Update", role.Id, Body("UpdateRoleRequest", ("Name", "   ")))));
        w.Db.ChangeTracker.Clear();
        Assert.False(string.IsNullOrWhiteSpace(w.Db.Roles.Single(r => r.Id == role.Id).Name));

        var audit = new RecordingAuditService();
        var ceremonies = new ModularCA.Core.Services.KeyCeremonyService(w.Db, audit);
        var spaces = New(Ns + "AdminSpaceController", w.Super, Everywhere, w.Db, new CurrentUserStub(w.Super), audit, NewCache(), GroupAuth(w),
            new ModularCA.Core.Services.SpacePolicyChangeService(w.Db, ceremonies, NullLogger<ModularCA.Core.Services.SpacePolicyChangeService>.Instance), w.Controlled);
        var nameBefore = w.Db.Spaces.AsQueryable().Single(s => s.Id == w.SpaceA).Name;
        Assert.Equal(400, Status(await Call(spaces, "Update", w.SpaceA, Body("UpdateSpaceRequest", ("Name", "  ")), null)));
        w.Db.ChangeTracker.Clear();
        Assert.Equal(nameBefore, w.Db.Spaces.Single(s => s.Id == w.SpaceA).Name);
    }

    [Fact]
    public async Task A_built_in_groups_base_role_is_never_taken_away_but_an_extra_one_is()
    {
        var w = new ControlledUserWorld();
        var builtIn = w.Group("a1-operators", w.SpaceA, w.CaA1, "Operator", autoGenerated: true);
        var custom = w.Group("a1-ops-custom", w.SpaceA, w.CaA1, "Operator");
        var operatorRole = BaseRole(w, builtIn, "Operator", Capabilities.OperatorTemplate);
        var baseAssignment = w.Db.RoleAssignments.Single(ra => ra.GroupId == builtIn.Id && ra.RoleId == operatorRole.Id);
        BaseRole(w, custom, "Operator", Capabilities.OperatorTemplate);
        var customBase = w.Db.RoleAssignments.Single(ra => ra.GroupId == custom.Id && ra.RoleId == operatorRole.Id);

        var refused = await Call(Assignments(w, w.Super), "Delete", baseAssignment.Id);
        Assert.Equal(409, Status(refused));
        Assert.Contains(ErrorCodes.BuiltInGroupRolesFixed, Json(refused));
        Assert.True(w.Db.RoleAssignments.Any(ra => ra.Id == baseAssignment.Id));
        // A custom group's base role is the administrator's to change.
        Assert.Equal(200, Status(await Call(Assignments(w, w.Super), "Delete", customBase.Id)));
    }

    // ---- sign-in facts only for who administers the account -----------------------------------

    /// <summary>The fence of a caller who sees every space, as a system group gives it.</summary>
    private static SpaceFence Instance() => SpaceFence.Of([], instanceScope: true, systemCapabilities: [Capabilities.GroupView], systemMember: true);

    private static ControlledUserWorld WorldWithSignInFacts(out Guid both)
    {
        var w = new ControlledUserWorld();
        var account = w.User("both-spaces", w.A1Requester, w.B1Requester);
        both = account;
        foreach (var u in w.Db.Users.Where(u => u.Id == w.SystemAdmin || u.Id == account || u.Id == w.Plain).ToList())
        {
            u.LockoutEndUtc = DateTime.UtcNow.AddMinutes(10);
            u.FailedLoginAttempts = 4;
            u.MfaEnrolledAt = DateTime.UtcNow.AddDays(-1);
        }
        w.Db.SaveChanges();
        return w;
    }

    [Fact]
    public async Task An_auditor_reads_no_sign_in_facts_of_an_account_it_does_not_administer()
    {
        var w = WorldWithSignInFacts(out _);

        var list = (List<UserEntityDto>)((ObjectResult)await Call(Users(w, w.Auditor, Instance()), "GetUsers")).Value!;
        var admin = list.Single(u => u.Id == w.SystemAdmin);
        Assert.False(admin.SignInFactsShown);
        Assert.Null(admin.LockoutEndUtc);
        Assert.Null(admin.FailedLoginAttempts);
        Assert.Null(admin.MfaEnrolledAt);
        Assert.True(list.Single(u => u.Id == w.Auditor).SignInFactsShown);

        var single = (UserEntityDto)((ObjectResult)await Call(Users(w, w.Auditor, Instance()), "GetUserById", w.SystemAdmin)).Value!;
        Assert.Null(single.SignIn);
        Assert.Null(single.LockoutEndUtc);
        Assert.False(single.Actions!.Unlock.Allowed);
        Assert.Equal("You cannot administer this account.", single.Actions.Disable.Reason);

        var byName = (UserEntityDto)((ObjectResult)await Call(Users(w, w.Auditor, Instance()), "GetUserByUsername", "sysadmin")).Value!;
        Assert.Null(byName.MfaEnrolledAt);

        var group = Json(await Call(Groups(w, w.Auditor, Instance()), "GetById", w.SystemAdminGroup.Id));
        Assert.Contains("\"LockoutEndUtc\":null", group);
    }

    [Fact]
    public async Task A_scoped_administrator_reads_sign_in_facts_only_of_the_accounts_it_administers()
    {
        var w = WorldWithSignInFacts(out var both);
        var fence = SpaceAOnly(w);

        var list = (List<UserEntityDto>)((ObjectResult)await Call(Users(w, w.A1AdminUser, fence), "GetUsers")).Value!;
        Assert.True(list.Single(u => u.Id == w.Plain).SignInFactsShown);
        Assert.Equal(4, list.Single(u => u.Id == w.Plain).FailedLoginAttempts);
        var outside = list.Single(u => u.Id == both);
        Assert.False(outside.SignInFactsShown);
        Assert.Null(outside.LockoutEndUtc);

        var single = (UserEntityDto)((ObjectResult)await Call(Users(w, w.A1AdminUser, fence), "GetUserById", both)).Value!;
        Assert.Null(single.SignIn);
        // Nothing of the space-B membership that puts the account beyond the caller's reach.
        Assert.Equal("You cannot administer this account.", single.Actions!.ResetPassword.Reason);
        Assert.NotNull(((UserEntityDto)((ObjectResult)await Call(Users(w, w.A1AdminUser, fence), "GetUserById", w.Plain)).Value!).SignIn);

        var group = Json(await Call(Groups(w, w.A1AdminUser, fence), "GetById", w.A1Requester.Id));
        Assert.Contains($"\"UserId\":\"{both}\"", group);
        var members = JsonDocument.Parse(group).RootElement.GetProperty("Members").EnumerateArray().ToList();
        Assert.Equal(JsonValueKind.Null, members.Single(m => m.GetProperty("UserId").GetGuid() == both).GetProperty("LockoutEndUtc").ValueKind);
        Assert.NotEqual(JsonValueKind.Null, members.Single(m => m.GetProperty("UserId").GetGuid() == w.Plain).GetProperty("LockoutEndUtc").ValueKind);

        // A system administrator administers every account.
        var all = (List<UserEntityDto>)((ObjectResult)await Call(Users(w, w.SystemAdmin, Everywhere), "GetUsers")).Value!;
        Assert.All(all, u => Assert.True(u.SignInFactsShown));
    }

    // ---- role capabilities limited to one resource --------------------------------------------

    [Fact]
    public async Task A_role_capability_is_limited_only_to_a_profile_that_exists()
    {
        var w = new ControlledUserWorld();
        var profile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "web", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        w.Db.CertProfiles.Add(profile);
        var role = w.Role(Capabilities.CertView);
        // A binding from before the check: kept as it is when the role is saved.
        w.Db.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = role.Id, Capability = Capabilities.CertView, ResourceType = "ca", ResourceId = w.CaA1 });
        w.Db.SaveChanges();

        object Input(string capability, string? type, Guid? id)
            => Body("RoleCapabilityInput", ("Capability", capability), ("ResourceType", type), ("ResourceId", id));
        object Update(params object[] inputs)
        {
            var list = (System.Collections.IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(ApiAssembly.TypeNamed(Ns + "RoleCapabilityInput")))!;
            foreach (var i in inputs) list.Add(i);
            return Body("UpdateRoleRequest", ("Capabilities", list));
        }
        var existing = new[] { Input(Capabilities.CertView, null, null), Input(Capabilities.CertView, "ca", w.CaA1) };

        var onCa = await Call(Roles(w, w.Super), "Update", role.Id, Update([.. existing, Input(Capabilities.CertRevoke, "ca", w.CaA1)]));
        Assert.Equal(400, Status(onCa));
        Assert.Contains(ErrorCodes.RoleCapabilityLimitUnusable, Json(onCa));

        var missing = await Call(Roles(w, w.Super), "Update", role.Id, Update([.. existing, Input(Capabilities.ProfileUse, "CertProfile", Guid.NewGuid())]));
        Assert.Equal(400, Status(missing));
        var halfFilled = await Call(Roles(w, w.Super), "Update", role.Id, Update([.. existing, Input(Capabilities.ProfileUse, "CertProfile", null)]));
        Assert.Equal(400, Status(halfFilled));
        Assert.Equal(2, w.Db.RoleCapabilities.Count(c => c.RoleId == role.Id));

        Assert.Equal(200, Status(await Call(Roles(w, w.Super), "Update", role.Id, Update([.. existing, Input(Capabilities.ProfileUse, "CertProfile", profile.Id)]))));
        Assert.True(w.Db.RoleCapabilities.Any(c => c.RoleId == role.Id && c.ResourceId == profile.Id));
        Assert.True(w.Db.RoleCapabilities.Any(c => c.RoleId == role.Id && c.ResourceType == "ca"));

        var single = await Call(Roles(w, w.Super), "AddCapability", role.Id,
            Body("AddRoleCapabilityRequest", ("Capability", Capabilities.CaManage), ("ResourceType", "CertProfile"), ("ResourceId", (Guid?)profile.Id)));
        Assert.Equal(400, Status(single));
    }

    [Fact]
    public void The_capability_catalog_describes_every_capability_once()
    {
        Assert.Equal(Capabilities.All.OrderBy(c => c), CapabilityCatalog.Entries.Select(e => e.Capability).OrderBy(c => c));
        Assert.All(CapabilityCatalog.Entries, e => Assert.Contains(e.Area, CapabilityCatalog.Areas));
        Assert.All(CapabilityCatalog.Entries, e => Assert.Equal(e.Capability.StartsWith("profile.", StringComparison.Ordinal), e.Limitable));
        Assert.All(CapabilityCatalog.Entries, e => Assert.False(string.IsNullOrWhiteSpace(e.Label)));
        Assert.Null(CapabilityCatalog.Describe("nothing.here"));
    }

    /// <summary>
    /// No two capabilities read alike: every label differs, and none starts as another's whole
    /// label does (three profile lines once all began "See profiles").
    /// </summary>
    [Fact]
    public void Every_capability_has_its_own_label()
    {
        var labels = CapabilityCatalog.Entries.Select(e => e.Label).ToList();
        Assert.Equal(labels.Count, labels.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        foreach (var a in labels)
            Assert.DoesNotContain(labels, b => !ReferenceEquals(a, b) && b.StartsWith(a + ";", StringComparison.OrdinalIgnoreCase));
        Assert.Single(labels, l => l.StartsWith("See profiles", StringComparison.Ordinal));
    }

    // ---- what a group or an account can do -----------------------------------------------------

    /// <summary>The built-in role of a template, assigned as <c>RoleAssignmentHelper</c> does.</summary>
    private static RoleEntity BaseRole(ControlledUserWorld w, CaGroupEntity group, string template, string[] caps)
    {
        var role = w.Db.Roles.FirstOrDefault(r => r.Name == template && r.IsBuiltIn);
        if (role == null)
        {
            role = new RoleEntity { Name = template, IsBuiltIn = true };
            w.Db.Roles.Add(role);
            foreach (var c in caps)
                w.Db.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = role.Id, Capability = c });
        }
        w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = role.Id, GroupId = group.Id, SpaceId = group.SpaceId, CertificateAuthorityId = group.CertificateAuthorityId });
        w.Db.SaveChanges();
        return role;
    }

    [Fact]
    public async Task A_groups_explanation_names_its_base_role_its_extra_roles_and_its_scope()
    {
        var w = new ControlledUserWorld();
        var group = w.Group("a1-custom-admins", w.SpaceA, w.CaA1, "Administrator");
        BaseRole(w, group, "Administrator", Capabilities.AdministratorTemplate);
        var extra = w.Role(Capabilities.CertRequest);
        w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = extra.Id, GroupId = group.Id });
        w.Db.SaveChanges();

        var access = await AccessExplainer.ExplainGroupAsync(w.Db, group);

        Assert.Equal("Administrator", access.BaseRole!.Name);
        Assert.Equal(extra.Name, Assert.Single(access.ExtraRoles).Name);
        Assert.Equal("ca", access.AppliesTo.Kind);
        Assert.Equal("a1", access.AppliesTo.CertificateAuthorityName);
        Assert.Equal("A", access.AppliesTo.SpaceName);
        Assert.False(access.Everything);
        // On one CA, system.manage makes members the CA's administrators, nothing instance-wide.
        var system = access.Capabilities.Single(c => c.Capability == Capabilities.SystemManage);
        Assert.Equal(CapabilityCatalog.Describe(Capabilities.SystemManage)!.BelowInstance, system.Label);
        // The template's grants written on the group are the base role's, shown once.
        Assert.Equal(AccessExplainer.BaseRole, Assert.Single(access.Capabilities.Single(c => c.Capability == Capabilities.CertView).Sources).Kind);
        var request = access.Capabilities.Single(c => c.Capability == Capabilities.CertRequest);
        Assert.Equal([AccessExplainer.BaseRole, AccessExplainer.ExtraRole], request.Sources.Select(s => s.Kind));
        Assert.Equal(Capabilities.All.Length, access.Capabilities.Count);
    }

    [Fact]
    public async Task A_system_group_with_system_manage_holds_everything_and_a_profile_limit_is_named()
    {
        var w = new ControlledUserWorld();
        var system = await AccessExplainer.ExplainGroupAsync(w.Db, w.SystemAdminGroup);
        Assert.True(system.Everything);
        Assert.Equal("instance", system.AppliesTo.Kind);
        Assert.Equal(CapabilityCatalog.Describe(Capabilities.SystemManage)!.Label,
            system.Capabilities.Single(c => c.Capability == Capabilities.SystemManage).Label);

        var profile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "web", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        w.Db.CertProfiles.Add(profile);
        var limited = w.Role();
        w.Db.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = limited.Id, Capability = Capabilities.ProfileUse, ResourceType = "CertProfile", ResourceId = profile.Id });
        w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = limited.Id, GroupId = w.A1Requester.Id });
        w.Db.SaveChanges();

        var requesters = await AccessExplainer.ExplainGroupAsync(w.Db, w.A1Requester);
        var use = requesters.Capabilities.Single(c => c.Capability == Capabilities.ProfileUse);
        Assert.True(use.LimitedToProfiles);
        Assert.Equal("web", Assert.Single(use.Sources).ResourceName);
        // A caller fenced to one space is not told the profile's name.
        var fenced = await AccessExplainer.ExplainGroupAsync(w.Db, w.A1Requester, SpaceAOnly(w));
        Assert.Null(Assert.Single(fenced.Capabilities.Single(c => c.Capability == Capabilities.ProfileUse).Sources).ResourceName);
    }

    [Fact]
    public async Task An_accounts_explanation_leaves_out_what_lies_outside_the_callers_fence()
    {
        var w = new ControlledUserWorld();
        var both = w.User("both", w.A1Requester, w.B1Requester);
        var roleA = w.Role(Capabilities.CertView);
        var roleB = w.Role(Capabilities.CertRevoke);
        var global = w.Role(Capabilities.AuditView);
        w.Db.RoleAssignments.AddRange(
            new RoleAssignmentEntity { RoleId = roleA.Id, UserId = both, CertificateAuthorityId = w.CaA1 },
            new RoleAssignmentEntity { RoleId = roleB.Id, UserId = both, CertificateAuthorityId = w.CaB1 },
            new RoleAssignmentEntity { RoleId = global.Id, UserId = both });
        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = both, Capability = Capabilities.CertRequest, SpaceId = w.SpaceB });
        w.Db.SaveChanges();

        var narrow = await AccessExplainer.ExplainUserAsync(w.Db, both, SpaceAOnly(w));
        Assert.Equal(w.A1Requester.Id, Assert.Single(narrow.Groups).GroupId);
        Assert.Equal(roleA.Id, Assert.Single(narrow.DirectRoles).RoleId);
        Assert.Empty(narrow.DirectGrants);
        var text = JsonSerializer.Serialize(narrow);
        foreach (var hidden in new[] { w.B1Requester.Id, roleB.Id, global.Id, w.CaB1, w.SpaceB })
            Assert.DoesNotContain(hidden.ToString(), text, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("ca", narrow.DirectRoles[0].AppliesTo.Kind);

        var wide = await AccessExplainer.ExplainUserAsync(w.Db, both, Everywhere.For(Capabilities.GroupView));
        Assert.Equal(2, wide.Groups.Count);
        Assert.Equal(3, wide.DirectRoles.Count);
        Assert.Equal("instance", wide.DirectRoles.Single(r => r.RoleId == global.Id).AppliesTo.Kind);
        Assert.Equal("space", Assert.Single(wide.DirectGrants).AppliesTo.Kind);
    }

    [Fact]
    public async Task The_access_reads_are_fenced_like_the_records_they_explain()
    {
        var w = new ControlledUserWorld();
        Assert.Equal(200, Status(await Call(Groups(w, w.A1AdminUser, SpaceAOnly(w)), "GetAccess", w.A1Requester.Id)));
        Assert.Equal(404, Status(await Call(Groups(w, w.A1AdminUser, SpaceAOnly(w)), "GetAccess", w.B1Requester.Id)));
        Assert.Equal(200, Status(await Call(Users(w, w.A1AdminUser, SpaceAOnly(w)), "GetUserAccess", w.Plain)));
        var outside = w.User("outside", w.B1Requester);
        Assert.Equal(404, Status(await Call(Users(w, w.A1AdminUser, SpaceAOnly(w)), "GetUserAccess", outside)));
    }

    // ---- one rule for memberships ---------------------------------------------------------------

    [Theory]
    [InlineData("AdminGroupController", "AddMember")]
    [InlineData("AdminGroupController", "AddMembersBulk")]
    [InlineData("AdminGroupController", "RemoveMember")]
    [InlineData("AdminGroupController", "RemoveMembersBulk")]
    [InlineData("Management.AdminUserManagerController", "AddUserToGroup")]
    [InlineData("Management.AdminUserManagerController", "RemoveUserFromGroup")]
    [InlineData("Management.AdminUserManagerController", "BulkUpdateUserGroups")]
    public void Both_membership_routes_are_gated_on_group_manage_at_some_scope(string controller, string action)
    {
        var method = ApiAssembly.TypeNamed(Ns + controller).GetMethod(action)!;
        var policies = method.GetCustomAttributes<AuthorizeAttribute>().Select(a => a.Policy).ToList();
        Assert.Equal(["GroupMembershipAdministrator"], policies);
    }

    [Fact]
    public async Task A_ca_administrator_changes_the_members_of_its_own_cas_groups_through_the_group_routes()
    {
        var w = new ControlledUserWorld();
        var reviewers = w.Group("a1-reviewers", w.SpaceA, w.CaA1, "Auditor");
        var bReviewers = w.Group("b1-reviewers", w.SpaceB, w.CaB1, "Auditor");
        var a2Reviewers = w.Group("a2-reviewers", w.SpaceA, w.CaA2, "Auditor");
        var inA = w.User("in-a", w.A1Requester);
        var inB = w.User("in-b", w.B1Requester);
        var only = w.User("only-reviewer", reviewers);
        var fence = SpaceAOnly(w);
        object Add(Guid user) => Body("AddGroupMemberRequest", ("UserId", user));

        Assert.Equal(200, Status(await Call(Groups(w, w.A1AdminUser, fence), "AddMember", reviewers.Id, Add(inA))));
        Assert.True(w.Db.CaGroupMembers.Any(m => m.GroupId == reviewers.Id && m.UserId == inA));
        // Another CA's group: the right is read on the group's own scope; one outside the fence is not there.
        Assert.Equal(403, Status(await Call(Groups(w, w.A1AdminUser, fence), "AddMember", a2Reviewers.Id, Add(inA))));
        Assert.Equal(404, Status(await Call(Groups(w, w.A1AdminUser, fence), "AddMember", bReviewers.Id, Add(inA))));
        // An account the caller cannot see answers as one that does not exist.
        Assert.Equal(404, Status(await Call(Groups(w, w.A1AdminUser, fence), "AddMember", reviewers.Id, Add(inB))));
        Assert.Equal(404, Status(await Call(Groups(w, w.A1AdminUser, fence), "AddMember", reviewers.Id, Add(Guid.NewGuid()))));
        // The account's last holding is not removed below system scope, by either route.
        Assert.Equal(409, Status(await Call(Groups(w, w.A1AdminUser, fence), "RemoveMember", reviewers.Id, only)));
        Assert.True(w.Db.CaGroupMembers.Any(m => m.GroupId == reviewers.Id && m.UserId == only));
        Assert.Equal(200, Status(await Call(Groups(w, w.A1AdminUser, fence), "RemoveMember", reviewers.Id, inA)));
    }

    [Fact]
    public async Task The_group_read_says_whether_the_caller_may_change_its_members_or_the_group()
    {
        var w = new ControlledUserWorld();
        var a1 = Json(await Call(Groups(w, w.A1AdminUser, SpaceAOnly(w)), "GetById", w.A1Requester.Id));
        Assert.Contains("\"CanEdit\":false", a1);
        Assert.Contains("\"MembershipRefusal\":null", a1);
        var a2 = Json(await Call(Groups(w, w.A1AdminUser, SpaceAOnly(w)), "GetById", w.A2Admin.Id));
        Assert.DoesNotContain("\"MembershipRefusal\":null", a2);
        Assert.Contains("\"CanEdit\":true", Json(await Call(Groups(w, w.SystemAdmin, Everywhere), "GetById", w.A1Requester.Id)));
    }

    // ---- what the caller may do to an account ---------------------------------------------------

    [Fact]
    public async Task The_account_read_says_what_the_caller_may_do_to_it()
    {
        var w = new ControlledUserWorld();

        var self = (UserEntityDto)((ObjectResult)await Call(Users(w, w.SystemAdmin, Everywhere), "GetUserById", w.SystemAdmin)).Value!;
        Assert.False(self.Actions!.Disable.Allowed);
        Assert.False(self.Actions.Delete.Allowed);
        Assert.False(self.Actions.ResetPassword.Allowed);
        Assert.False(self.Actions.ResetMfa.Allowed);
        Assert.True(self.Actions.Edit.Allowed);
        Assert.NotNull(self.SignIn);

        var plain = (UserEntityDto)((ObjectResult)await Call(Users(w, w.SystemAdmin, Everywhere), "GetUserById", w.Plain)).Value!;
        Assert.True(plain.Actions!.Disable.Allowed);
        Assert.False(plain.Actions.Disable.OpensCeremony);
        Assert.True(plain.Actions.ResetMfa.Allowed);

        // A CA administrator's account: a system administrator's change opens a ceremony.
        var admin = (UserEntityDto)((ObjectResult)await Call(Users(w, w.SystemAdmin, Everywhere), "GetUserById", w.A1AdminUser)).Value!;
        Assert.True(admin.Actions!.Disable.Allowed);
        Assert.True(admin.Actions.Disable.OpensCeremony);

        // A CA administrator may not reset another account's second factors.
        var scoped = (UserEntityDto)((ObjectResult)await Call(Users(w, w.A1AdminUser, SpaceAOnly(w)), "GetUserById", w.Plain)).Value!;
        Assert.True(scoped.Actions!.ResetPassword.Allowed);
        Assert.False(scoped.Actions.ResetMfa.Allowed);
    }

    [Fact]
    public async Task A_new_account_with_a_temporary_password_must_change_it_at_first_sign_in()
    {
        var w = new ControlledUserWorld();
        var service = new ModularCA.Auth.Services.UserManagementService(w.Db, NullLogger<ModularCA.Auth.Services.UserManagementService>.Instance,
            new ModularCA.Shared.Models.Config.SystemConfig(), null!, new ControlledUserBypassGuardTests.AllowAllPasswords());
        Assert.True((await service.CreateUser(new CreateUserRequest
        {
            Username = "temp", Email = "temp@x", Password = "a-long-temporary-password", FirstName = "T", LastName = "P",
            PasswordChangeOnNextLogon = true,
        })).Success);
        Assert.True(w.Db.Users.Single(u => u.Username == "temp").PasswordChangeOnNextLogon);
        Assert.True((await service.CreateUser(new CreateUserRequest
        {
            Username = "chosen", Email = "chosen@x", Password = "a-long-chosen-password", FirstName = "C", LastName = "P",
        })).Success);
        Assert.False(w.Db.Users.Single(u => u.Username == "chosen").PasswordChangeOnNextLogon);
    }

    [Fact]
    public async Task The_user_list_reports_a_temporary_lockout()
    {
        var w = new ControlledUserWorld();
        var user = w.Db.Users.Single(u => u.Id == w.Plain);
        user.LockoutEndUtc = DateTime.UtcNow.AddMinutes(10);
        user.FailedLoginAttempts = 5;
        w.Db.SaveChanges();

        var list = (List<UserEntityDto>)((ObjectResult)await Call(Users(w, w.SystemAdmin, Everywhere), "GetUsers")).Value!;
        var row = list.Single(u => u.Id == w.Plain);
        Assert.False(row.IsLocked);
        Assert.NotNull(row.LockoutEndUtc);
        Assert.Equal(5, row.FailedLoginAttempts);
        Assert.Null(row.Actions);
    }
}
