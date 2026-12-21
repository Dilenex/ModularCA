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
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// A group's approval quorum is at most the number of accounts that could approve a ceremony of
/// the group's scope today (<see cref="QuorumBound.ForGroupAsync"/>): a CA's group counts the instance's
/// approvers, the space's and holders of <c>ca.approve</c> on that CA; a space-wide group the
/// instance's and the space's; an instance group the instance's. A higher quorum is refused on
/// create and on update, before anything changes; a stored quorum above the bound is kept while an
/// update leaves it out or sends it unchanged.
/// </summary>
public sealed class GroupQuorumBoundTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static object Groups(ControlledUserWorld w)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminGroupController"),
            w.Db, new CurrentUserStub(w.Super), new RecordingAuditService(),
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
            new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance), w.Controlled, null)!;
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", w.Super.ToString()) }, "test")),
        };
        var everywhere = SpaceFence.Of([], instanceScope: true, isSystemAdmin: true);
        SpaceFence.Store(http, everywhere);
        http.Items["IsSystemAdmin"] = true;
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static async Task<IActionResult> Call(object controller, string method, params object?[] args)
        => await (Task<IActionResult>)controller.GetType().GetMethod(method)!.Invoke(controller, args)!;

    private static int? Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    private static string Json(IActionResult result) => JsonSerializer.Serialize(((ObjectResult)result).Value);

    private static object Create(params (string Name, object? Value)[] props)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "CreateGroupRequest"))!;
        foreach (var (name, value) in props)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    private static object Update(string json)
        => JsonSerializer.Deserialize(json, ApiAssembly.TypeNamed(Ns + "UpdateGroupRequest"), new JsonSerializerOptions(JsonSerializerDefaults.Web))!;

    private static Task<int> MaxAsync(ControlledUserWorld w, Guid? caId, Guid? spaceId)
        => QuorumBound.ForGroupAsync(w.Db, new CeremonyQuorumGuard(w.Db), caId, spaceId);

    private static int StoredQuorum(ControlledUserWorld w, Guid groupId)
    {
        w.Db.ChangeTracker.Clear();
        return w.Db.CaGroups.Single(g => g.Id == groupId).RequiredQuorum;
    }

    /// <summary>
    /// The bound counts who could approve each scope's ceremonies: the instance's approvers
    /// (system-super, system administrator, system operator) everywhere, and a holder of
    /// <c>ca.approve</c> on a CA for that CA's groups only. One more such holder raises the bound
    /// of that CA's groups by one, and of nobody else's.
    /// </summary>
    [Fact]
    public async Task The_bound_is_who_could_approve_a_ceremony_of_the_group_scope()
    {
        var w = new ControlledUserWorld();
        Assert.Equal(3, await MaxAsync(w, null, null));
        Assert.Equal(3, await MaxAsync(w, null, w.SpaceB));
        Assert.Equal(4, await MaxAsync(w, w.CaA1, w.SpaceA));
        Assert.Equal(3, await MaxAsync(w, w.CaA2, w.SpaceA));

        w.User("a1peer", w.A1Admin);
        Assert.Equal(5, await MaxAsync(w, w.CaA1, w.SpaceA));
        Assert.Equal(3, await MaxAsync(w, w.CaA2, w.SpaceA));
        Assert.Equal(3, await MaxAsync(w, null, null));
    }

    [Fact]
    public async Task A_quorum_above_the_bound_is_refused_on_create_and_nothing_is_made()
    {
        var w = new ControlledUserWorld();
        var max = await MaxAsync(w, w.CaA1, w.SpaceA);

        var refused = await Call(Groups(w), "Create", Create(("Name", "a1-quorum-high"), ("CertificateAuthorityId", (Guid?)w.CaA1), ("RequiredQuorum", (int?)(max + 1))));
        Assert.Equal(400, Status(refused));
        Assert.Contains($"at most {max}", Json(refused));
        Assert.DoesNotContain(w.Db.CaGroups, g => g.Name == "a1-quorum-high");

        var instanceMax = await MaxAsync(w, null, null);
        Assert.Equal(400, Status(await Call(Groups(w), "Create", Create(("Name", "instance-quorum-high"), ("Scope", "instance"), ("RequiredQuorum", (int?)(instanceMax + 1))))));
        Assert.Equal(400, Status(await Call(Groups(w), "Create", Create(("Name", "space-quorum-high"), ("SpaceId", (Guid?)w.SpaceB), ("RequiredQuorum", (int?)(instanceMax + 1))))));

        Assert.Equal(201, Status(await Call(Groups(w), "Create", Create(("Name", "a1-quorum-max"), ("CertificateAuthorityId", (Guid?)w.CaA1), ("RequiredQuorum", (int?)max)))));
        Assert.Equal(max, w.Db.CaGroups.Single(g => g.Name == "a1-quorum-max").RequiredQuorum);
    }

    [Fact]
    public async Task A_quorum_above_the_bound_is_refused_on_update_and_a_stored_one_is_kept_until_it_changes()
    {
        var w = new ControlledUserWorld();
        var max = await MaxAsync(w, w.CaA1, w.SpaceA);
        var group = w.A1Admin;

        var refused = await Call(Groups(w), "Update", group.Id, Update($$"""{"requiredQuorum": {{max + 1}}, "displayName": "{{group.DisplayName}}"}"""));
        Assert.Equal(400, Status(refused));
        Assert.Contains($"at most {max}", Json(refused));
        Assert.Equal(1, StoredQuorum(w, group.Id));

        Assert.Equal(200, Status(await Call(Groups(w), "Update", group.Id, Update($$"""{"requiredQuorum": {{max}}}"""))));
        Assert.Equal(max, StoredQuorum(w, group.Id));

        // A quorum stored above the bound, from before it existed or since approvers left.
        w.Db.CaGroups.Single(g => g.Id == group.Id).RequiredQuorum = max + 3;
        w.Db.SaveChanges();
        Assert.Equal(200, Status(await Call(Groups(w), "Update", group.Id, Update("{}"))));
        Assert.Equal(200, Status(await Call(Groups(w), "Update", group.Id, Update($$"""{"requiredQuorum": {{max + 3}}}"""))));
        Assert.Equal(max + 3, StoredQuorum(w, group.Id));
        Assert.Equal(400, Status(await Call(Groups(w), "Update", group.Id, Update($$"""{"requiredQuorum": {{max + 1}}}"""))));
        Assert.Equal(max + 3, StoredQuorum(w, group.Id));
        Assert.Equal(200, Status(await Call(Groups(w), "Update", group.Id, Update($$"""{"requiredQuorum": {{max}}}"""))));
        Assert.Equal(max, StoredQuorum(w, group.Id));
    }

    [Fact]
    public void The_refusal_says_the_bound_and_how_to_raise_it()
    {
        string? Refuse(int? proposed, int? stored, int max) => QuorumBound.Refusal(proposed, stored, max, "requiredQuorum", "this group's ceremonies", "give more accounts ca.approve on its scope");
        Assert.Contains("at most 1", Refuse(2, 1, 1));
        Assert.Contains("ca.approve", Refuse(2, 1, 1));
        Assert.Contains("Use 4 or lower", Refuse(5, 1, 4));
        Assert.Null(Refuse(4, 1, 4));
        Assert.Null(Refuse(null, 9, 4));
        Assert.Null(Refuse(9, 9, 4));
    }
}
