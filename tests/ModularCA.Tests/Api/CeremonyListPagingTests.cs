using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Services;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The Ceremonies list pages, filters and counts on the server, over the ceremonies the caller may
/// see only, so neither a row nor a count tells of another space's; and the requirement read says
/// whether key ceremonies are on in a scope, with approver counts for a system administrator only.
/// </summary>
public sealed class CeremonyListPagingTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static object Controller(ControlledUserWorld w, Guid actor)
    {
        var audit = new RecordingAuditService();
        var users = new UserManagementService(w.Db, NullLogger<UserManagementService>.Instance, new SystemConfig(), null!, new ControlledUserBypassGuardTests.AllowAllPasswords());
        var controlled = new ControlledUserCeremonyService(w.Db, new KeyCeremonyService(w.Db, audit), users, NullLogger<ControlledUserCeremonyService>.Instance);
        var groupAuth = new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance);
        IDistributedCache cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminKeyCeremonyController"),
            new KeyCeremonyService(w.Db, audit), new CurrentUserStub(actor), audit, cache, new RecordingAlertService(), null, w.Db,
            groupAuth, null, null, null, controlled)!;
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")) };
        SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static async Task<(int Status, JsonElement Body)> Call(object controller, string method, params object?[] args)
    {
        var result = await (Task<IActionResult>)controller.GetType().GetMethod(method)!.Invoke(controller, args)!;
        var status = result switch { ObjectResult o => o.StatusCode ?? 200, StatusCodeResult s => s.StatusCode, _ => 0 };
        var value = result is ObjectResult obj ? obj.Value : null;
        return (status, JsonDocument.Parse(JsonSerializer.Serialize(value)).RootElement);
    }

    private static Task<(int Status, JsonElement Body)> List(ControlledUserWorld w, Guid actor, string? view = null, string? family = null, int page = 1, int pageSize = 25)
        => Call(Controller(w, actor), "List", null, view, family, page, pageSize);

    private static KeyCeremonyEntity Ceremony(ControlledUserWorld w, Guid? spaceId, Guid initiator, string status = "Pending",
        string operation = "CreateIntermediateCA", CeremonyType type = CeremonyType.CaCreation, DateTime? createdAt = null, string approvals = "[]")
    {
        var ceremony = new KeyCeremonyEntity
        {
            Id = Guid.NewGuid(), OperationType = operation, CeremonyType = type, Description = "c", TargetEntityId = "",
            InitiatedByUserId = initiator, InitiatedByUsername = "initiator", RequiredApprovals = 1, Status = status,
            CreatedAt = createdAt ?? DateTime.UtcNow, ExpiresAt = DateTime.UtcNow.AddDays(1), ParametersJson = "{}", ApprovalsJson = approvals, SpaceId = spaceId,
        };
        w.Db.KeyCeremonies.Add(ceremony);
        return ceremony;
    }

    /// <summary>A page holds what was asked for; the total and the counts cover every ceremony the caller may see.</summary>
    [Fact]
    public async Task A_page_carries_the_total_and_the_counts_over_every_visible_ceremony()
    {
        var w = new ControlledUserWorld();
        var start = DateTime.UtcNow.AddHours(-1);
        for (var i = 0; i < 26; i++) Ceremony(w, w.SpaceA, w.Super, createdAt: start.AddMinutes(i));
        for (var i = 0; i < 4; i++) Ceremony(w, w.SpaceA, w.Super, status: "Executed", createdAt: start.AddMinutes(-i - 1));
        w.Db.SaveChanges();

        var (status, body) = await List(w, w.SystemAdmin, "all", null, 2, 10);
        Assert.Equal(200, status);
        Assert.Equal(10, body.GetProperty("items").GetArrayLength());
        Assert.Equal(30, body.GetProperty("totalCount").GetInt32());
        Assert.Equal(3, body.GetProperty("totalPages").GetInt32());
        Assert.Equal(30, body.GetProperty("counts").GetProperty("all").GetInt32());
        Assert.Equal(26, body.GetProperty("counts").GetProperty("pending").GetInt32());
        Assert.Equal(26, body.GetProperty("counts").GetProperty("needsMyAction").GetInt32());

        // Newest first: page 1 starts with the last one created.
        var first = await List(w, w.SystemAdmin, "all", null, 1, 1);
        var newest = w.Db.KeyCeremonies.OrderByDescending(c => c.CreatedAt).First().Id;
        Assert.Equal(newest.ToString(), first.Body.GetProperty("items")[0].GetProperty("Id").GetString());

        var mine = await List(w, w.SystemAdmin, "mine", null, 1, 100);
        Assert.Equal(26, mine.Body.GetProperty("totalCount").GetInt32());
        var pending = mine.Body.GetProperty("items")[0];
        Assert.True(pending.GetProperty("CanApprove").GetBoolean());
        Assert.False(pending.GetProperty("CanExecute").GetBoolean());
        Assert.Equal(JsonValueKind.True, pending.GetProperty("QuorumReachable").ValueKind);
    }

    /// <summary>Neither the rows nor the counts of a space administrator tell of another space's ceremonies.</summary>
    /// <summary>A page whose row offset overflows is empty, and the page size is held to the list's limit.</summary>
    [Fact]
    public async Task A_page_past_the_end_is_empty_and_the_page_size_is_held()
    {
        var w = new ControlledUserWorld();
        for (var i = 0; i < 3; i++) Ceremony(w, w.SpaceA, w.Super, createdAt: DateTime.UtcNow.AddMinutes(-i));
        w.Db.SaveChanges();

        var far = await List(w, w.SystemAdmin, "all", null, int.MaxValue, int.MaxValue);
        Assert.Equal(200, far.Status);
        Assert.Equal(0, far.Body.GetProperty("items").GetArrayLength());
        Assert.Equal(3, far.Body.GetProperty("totalCount").GetInt32());
        Assert.Equal(100, far.Body.GetProperty("pageSize").GetInt32());

        var low = await List(w, w.SystemAdmin, "all", null, int.MinValue, int.MinValue);
        Assert.Equal(1, low.Body.GetProperty("page").GetInt32());
        Assert.Equal(1, low.Body.GetProperty("pageSize").GetInt32());
        Assert.Equal(1, low.Body.GetProperty("items").GetArrayLength());
    }

    [Fact]
    public async Task Counts_and_totals_leave_out_what_the_caller_may_not_see()
    {
        var w = new ControlledUserWorld();
        var spaceAdmin = w.User("space-a-admin", w.SpaceAdminA);
        for (var i = 0; i < 3; i++) Ceremony(w, w.SpaceA, w.Super);
        for (var i = 0; i < 5; i++) Ceremony(w, w.SpaceB, w.Super);
        Ceremony(w, null, w.Super);
        w.Db.SaveChanges();

        var (status, body) = await List(w, spaceAdmin, "all");
        Assert.Equal(200, status);
        Assert.Equal(3, body.GetProperty("totalCount").GetInt32());
        Assert.Equal(3, body.GetProperty("counts").GetProperty("all").GetInt32());
        Assert.Equal(3, body.GetProperty("counts").GetProperty("pending").GetInt32());
        foreach (var id in w.Db.KeyCeremonies.Where(c => c.SpaceId != w.SpaceA).Select(c => c.Id.ToString()).ToList())
            Assert.DoesNotContain(id, body.GetRawText());

        var nobody = await List(w, w.Plain, "all");
        Assert.Equal(0, nobody.Body.GetProperty("totalCount").GetInt32());
        Assert.Equal(0, nobody.Body.GetProperty("counts").GetProperty("all").GetInt32());
    }

    /// <summary>The type filter files a policy change apart from a CA ceremony; the status filter still works.</summary>
    [Fact]
    public async Task The_type_and_status_filters_narrow_the_page_and_its_total()
    {
        var w = new ControlledUserWorld();
        Ceremony(w, w.SpaceA, w.Super);
        Ceremony(w, w.SpaceA, w.Super, operation: nameof(CeremonyType.SpacePolicyChange), type: CeremonyType.SpacePolicyChange);
        Ceremony(w, w.SpaceA, w.Super, status: "Rejected");
        w.Db.SaveChanges();

        Assert.Equal(1, (await List(w, w.SystemAdmin, "all", "PolicyChange")).Body.GetProperty("totalCount").GetInt32());
        Assert.Equal(2, (await List(w, w.SystemAdmin, "all", "CaCreation")).Body.GetProperty("totalCount").GetInt32());
        Assert.Equal(2, (await List(w, w.SystemAdmin, "pending")).Body.GetProperty("totalCount").GetInt32());
        var rejected = await Call(Controller(w, w.SystemAdmin), "List", "Rejected", null, null, 1, 25);
        Assert.Equal(1, rejected.Body.GetProperty("totalCount").GetInt32());
        Assert.Equal(3, rejected.Body.GetProperty("counts").GetProperty("all").GetInt32());
    }

    /// <summary>An approved ceremony needs the action of its initiator or an approver, as Execute decides, and of nobody else.</summary>
    [Fact]
    public async Task An_approved_ceremony_needs_the_action_of_its_initiator_or_approver_only()
    {
        var w = new ControlledUserWorld();
        var approver = w.User("space-a-admin-1", w.SpaceAdminA);
        var other = w.User("space-a-admin-2", w.SpaceAdminA);
        var ceremony = Ceremony(w, w.SpaceA, w.Super, status: "Approved",
            approvals: JsonSerializer.Serialize(new[] { new { UserId = approver, Username = "a", Timestamp = DateTime.UtcNow, Decision = "Approved" } }));
        w.Db.SaveChanges();

        foreach (var (actor, expected) in new[] { (w.Super, true), (approver, true), (other, false) })
        {
            var (_, body) = await List(w, actor, "all");
            Assert.Equal(expected, body.GetProperty("items")[0].GetProperty("CanExecute").GetBoolean());
            Assert.Equal(expected ? 1 : 0, body.GetProperty("counts").GetProperty("needsMyAction").GetInt32());
        }
        var detail = await Call(Controller(w, approver), "GetById", ceremony.Id);
        Assert.True(detail.Body.GetProperty("CanExecute").GetBoolean());
    }

    /// <summary>
    /// The requirement of a scope is read by a system administrator, with approver counts, and by a
    /// holder of ca.manage across that scope, without them; anyone else is refused before the space
    /// is looked up, and an unknown space is 404 to who may ask.
    /// </summary>
    [Fact]
    public async Task The_requirement_is_read_by_who_is_held_to_it_and_counts_go_to_a_system_admin_only()
    {
        var w = new ControlledUserWorld();
        var spaceA = w.Db.Spaces.Single(s => s.Id == w.SpaceA);
        spaceA.RequireKeyCeremony = false;
        spaceA.CeremonyRequiredApprovals = 2;
        w.Db.SecurityPolicies.Add(new SecurityPolicyEntity { RequireKeyCeremony = true, CeremonyRequiredApprovals = 1 });
        var spaceAdmin = w.User("space-a-admin", w.SpaceAdminA);
        w.Db.SaveChanges();

        var admin = await Call(Controller(w, w.SystemAdmin), "Requirement", (Guid?)w.SpaceA);
        Assert.Equal(200, admin.Status);
        Assert.False(admin.Body.GetProperty("requireKeyCeremony").GetBoolean());
        Assert.Equal(2, admin.Body.GetProperty("requiredApprovals").GetInt32());
        Assert.Equal("A", admin.Body.GetProperty("spaceName").GetString());
        Assert.Equal(JsonValueKind.Number, admin.Body.GetProperty("eligibleApprovers").ValueKind);
        Assert.True(admin.Body.GetProperty("canChange").GetBoolean());

        var instance = await Call(Controller(w, w.SystemAdmin), "Requirement", (Guid?)null);
        Assert.Equal("instance", instance.Body.GetProperty("scope").GetString());
        Assert.True(instance.Body.GetProperty("requireKeyCeremony").GetBoolean());

        var own = await Call(Controller(w, spaceAdmin), "Requirement", (Guid?)w.SpaceA);
        Assert.Equal(200, own.Status);
        Assert.Equal(JsonValueKind.Null, own.Body.GetProperty("eligibleApprovers").ValueKind);
        Assert.Equal(JsonValueKind.Null, own.Body.GetProperty("reachable").ValueKind);
        Assert.False(own.Body.GetProperty("canChange").GetBoolean());

        Assert.Equal(403, (await Call(Controller(w, spaceAdmin), "Requirement", (Guid?)w.SpaceB)).Status);
        Assert.Equal(403, (await Call(Controller(w, spaceAdmin), "Requirement", (Guid?)null)).Status);
        Assert.Equal(403, (await Call(Controller(w, spaceAdmin), "Requirement", (Guid?)Guid.NewGuid())).Status);
        Assert.Equal(404, (await Call(Controller(w, w.SystemAdmin), "Requirement", (Guid?)Guid.NewGuid())).Status);
    }
}
