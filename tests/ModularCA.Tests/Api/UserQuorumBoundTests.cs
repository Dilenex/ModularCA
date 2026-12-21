using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The user (controlled-user ceremony) quorums take the bound a group's quorum takes
/// (<see cref="QuorumBound"/>): each scope's quorum is at most the accounts that could approve a
/// change to one of its administrators today, as the ceremonies count them. The system's counts
/// system-supers and system administrators; a space's adds that space's administrators; a CA's adds
/// its space's administrators and its own. A higher value is refused on every save path; a stored
/// value above the bound is kept, and sending it again is accepted.
/// </summary>
public sealed class UserQuorumBoundTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static object New(string typeName, Guid actor, params object?[] args)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(typeName), args)!;
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
        };
        SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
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

    private static object Body(string typeName, params (string Name, object? Value)[] props)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + typeName))!;
        foreach (var (name, value) in props)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    private static object QuorumValue(int? quorum) => Body("QuorumValueRequest", ("Quorum", quorum));

    /// <summary>The world, with a security policy row and with a space-wide administrator of space A.</summary>
    private static ControlledUserWorld World()
    {
        var w = new ControlledUserWorld();
        w.Db.SecurityPolicies.Add(new SecurityPolicyEntity());
        w.User("space-a-admin", w.SpaceAdminA);
        w.Db.SaveChanges();
        return w;
    }

    private static object Quorum(ControlledUserWorld w)
        => New(Ns + "AdminUserQuorumController", w.Super, w.Db, new CurrentUserStub(w.Super), new RecordingAuditService(),
            InstanceCeremonyEndpointTests.Fake<ISpacePolicyChangeService>.Create(), w.Controlled);

    private static Task<int> Limit(ControlledUserWorld w, UserQuorumScope scope, Guid? id = null)
        => QuorumBound.ForUserQuorumAsync(w.Db, new CeremonyQuorumGuard(w.Db), scope, id);

    /// <summary>
    /// The bound of each scope is who could approve a change to one of its administrators:
    /// system-super and system administrator everywhere; a space's administrators for that space
    /// and its CAs; a CA's administrators for that CA alone.
    /// </summary>
    [Fact]
    public async Task Each_scope_counts_who_could_approve_a_change_to_one_of_its_administrators()
    {
        var w = World();
        Assert.Equal(2, await Limit(w, UserQuorumScope.System));
        Assert.Equal(2, await Limit(w, UserQuorumScope.Instance));
        Assert.Equal(3, await Limit(w, UserQuorumScope.Space, w.SpaceA));
        Assert.Equal(2, await Limit(w, UserQuorumScope.Space, w.SpaceB));
        Assert.Equal(4, await Limit(w, UserQuorumScope.Ca, w.CaA1));
        Assert.Equal(3, await Limit(w, UserQuorumScope.Ca, w.CaA2));
        Assert.Equal(2, await Limit(w, UserQuorumScope.Ca, w.CaB1));

        w.User("second-sysadmin", w.SystemAdminGroup);
        Assert.Equal(3, await Limit(w, UserQuorumScope.System));
        Assert.Equal(4, await Limit(w, UserQuorumScope.Space, w.SpaceA));
    }

    [Fact]
    public async Task The_list_gives_each_scope_its_limit()
    {
        var w = World();
        var json = Json(await Call(Quorum(w), "Get"));
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal(2, root.GetProperty("system").GetProperty("limit").GetInt32());
        Assert.Equal(2, root.GetProperty("instance").GetProperty("limit").GetInt32());
        var spaceA = root.GetProperty("spaces").EnumerateArray().Single(s => s.GetProperty("Id").GetGuid() == w.SpaceA);
        Assert.Equal(3, spaceA.GetProperty("limit").GetInt32());
        var a1 = spaceA.GetProperty("cas").EnumerateArray().Single(c => c.GetProperty("Id").GetGuid() == w.CaA1);
        Assert.Equal(4, a1.GetProperty("limit").GetInt32());
    }

    [Fact]
    public async Task A_space_quorum_above_the_bound_is_refused_one_at_it_saved_and_a_stored_one_kept()
    {
        var w = World();
        var refused = await Call(Quorum(w), "SetSpace", w.SpaceA, QuorumValue(4));
        Assert.Equal(400, Status(refused));
        Assert.Contains("at most 3", Json(refused));
        Assert.Contains("administrator of this space", Json(refused));
        Assert.Null(Space(w).UserCeremonyRequiredApprovals);

        Assert.Equal(200, Status(await Call(Quorum(w), "SetSpace", w.SpaceA, QuorumValue(3))));
        Assert.Equal(3, Space(w).UserCeremonyRequiredApprovals);

        SetStored(w, s => s.Spaces.Single(x => x.Id == w.SpaceA).UserCeremonyRequiredApprovals = 6);
        Assert.Equal(200, Status(await Call(Quorum(w), "SetSpace", w.SpaceA, QuorumValue(6))));
        Assert.Equal(400, Status(await Call(Quorum(w), "SetSpace", w.SpaceA, QuorumValue(5))));
        Assert.Equal(6, Space(w).UserCeremonyRequiredApprovals);
        Assert.Equal(200, Status(await Call(Quorum(w), "SetSpace", w.SpaceA, QuorumValue(null))));
        Assert.Null(Space(w).UserCeremonyRequiredApprovals);
    }

    [Fact]
    public async Task A_ca_quorum_above_the_bound_is_refused_one_at_it_saved_and_a_stored_one_kept()
    {
        var w = World();
        // The space's quorum is the CA's ceiling; raise it out of the way, as it was stored.
        SetStored(w, s => s.Spaces.Single(x => x.Id == w.SpaceA).UserCeremonyRequiredApprovals = 9);

        var refused = await Call(Quorum(w), "SetCa", w.CaA2, QuorumValue(4));
        Assert.Equal(400, Status(refused));
        Assert.Contains("at most 3", Json(refused));
        Assert.Null(Ca(w, w.CaA2).UserCeremonyRequiredApprovals);

        Assert.Equal(200, Status(await Call(Quorum(w), "SetCa", w.CaA2, QuorumValue(3))));
        Assert.Equal(3, Ca(w, w.CaA2).UserCeremonyRequiredApprovals);

        SetStored(w, s => s.CertificateAuthorities.Single(x => x.Id == w.CaA2).UserCeremonyRequiredApprovals = 7);
        Assert.Equal(200, Status(await Call(Quorum(w), "SetCa", w.CaA2, QuorumValue(7))));
        Assert.Equal(400, Status(await Call(Quorum(w), "SetCa", w.CaA2, QuorumValue(5))));
        Assert.Equal(7, Ca(w, w.CaA2).UserCeremonyRequiredApprovals);
    }

    [Fact]
    public async Task An_instance_quorum_above_the_bound_is_refused_and_a_stored_one_kept()
    {
        var w = World();
        Assert.Equal(400, Status(await Call(Quorum(w), "SetInstance", QuorumValue(3))));
        Assert.Equal(200, Status(await Call(Quorum(w), "SetInstance", QuorumValue(2))));
        SetStored(w, s => s.SecurityPolicies.Single().UserCeremonyRequiredApprovals = 5);
        Assert.Equal(200, Status(await Call(Quorum(w), "SetInstance", QuorumValue(5))));
        Assert.Equal(400, Status(await Call(Quorum(w), "SetInstance", QuorumValue(4))));
        Assert.Equal(5, Policy(w).UserCeremonyRequiredApprovals);
    }

    /// <summary>The space settings page saves the space's and its CAs' quorums under the same bound, before anything is saved.</summary>
    [Fact]
    public async Task The_space_settings_save_refuses_a_quorum_above_the_bound_before_saving_anything()
    {
        var w = World();
        var audit = new RecordingAuditService();
        object Spaces() => New(Ns + "AdminSpaceController", w.Super, w.Db, new CurrentUserStub(w.Super), audit,
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
            new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance),
            InstanceCeremonyEndpointTests.Fake<ISpacePolicyChangeService>.Create(), w.Controlled);
        object Settings(int? space, int? a1, string description) => Body("UpdateSpaceSettingsRequest",
            ("Description", description), ("ApplyUserQuorums", true), ("UserQuorum", space),
            ("CaQuorums", Activator.CreateInstance(SettingsListType())!.Also(list => AddCaQuorum(list, w.CaA1, a1))));

        var spaceTooHigh = await Call(Spaces(), "UpdateSettings", w.SpaceA, Settings(4, null, "changed"));
        Assert.Equal(400, Status(spaceTooHigh));
        Assert.Contains("at most 3", Json(spaceTooHigh));
        Assert.Null(Space(w).UserCeremonyRequiredApprovals);

        // A CA's bound only refuses under a space quorum stored above its own bound (a CA counts
        // every approver its space does, and more).
        SetStored(w, s => s.Spaces.Single(x => x.Id == w.SpaceA).UserCeremonyRequiredApprovals = 9);
        var caTooHigh = await Call(Spaces(), "UpdateSettings", w.SpaceA, Settings(9, 5, "changed"));
        Assert.Equal(400, Status(caTooHigh));
        Assert.Contains("a1:", Json(caTooHigh));
        Assert.Contains("at most 4", Json(caTooHigh));
        Assert.NotEqual("changed", Space(w).Description);
        Assert.Equal(9, Space(w).UserCeremonyRequiredApprovals);
        Assert.Null(Ca(w, w.CaA1).UserCeremonyRequiredApprovals);

        Assert.Equal(200, Status(await Call(Spaces(), "UpdateSettings", w.SpaceA, Settings(3, 3, "changed"))));
        Assert.Equal(3, Space(w).UserCeremonyRequiredApprovals);
        Assert.Equal(3, Ca(w, w.CaA1).UserCeremonyRequiredApprovals);
    }

    [Fact]
    public async Task The_system_quorum_above_the_bound_is_refused_and_a_stored_one_kept()
    {
        var w = World();
        IDistributedCache cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        object Policies() => New(Ns + "AdminSecurityPolicyController", w.Super,
            w.Db, InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.ISecurityPolicyService>.Create(),
            new RecordingAuditService(), new CurrentUserStub(w.Super), w.Controlled,
            new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance),
            InstanceCeremonyEndpointTests.Fake<ISpacePolicyChangeService>.Create(), cache);
        string Token()
        {
            var token = Guid.NewGuid().ToString("N");
            cache.SetString($"mfa-stepup:{w.Super}:{StepUpOps.UpdateConfig}", token);
            return token;
        }
        object Request(int quorum) => Body("SecurityPolicyUpdateRequest", ("UserQuorum", (int?)quorum));

        var refused = await Call(Policies(), "Update", Request(3), Token());
        Assert.Equal(400, Status(refused));
        Assert.Contains("at most 2", Json(refused));
        Assert.Contains("system administrator", Json(refused));
        Assert.Equal(1, Policy(w).UserQuorum);

        Assert.Equal(200, Status(await Call(Policies(), "Update", Request(2), Token())));
        Assert.Equal(2, Policy(w).UserQuorum);

        SetStored(w, s => s.SecurityPolicies.Single().UserQuorum = 6);
        Assert.Equal(200, Status(await Call(Policies(), "Update", Request(6), Token())));
        Assert.Equal(400, Status(await Call(Policies(), "Update", Request(4), Token())));
        Assert.Equal(6, Policy(w).UserQuorum);
    }

    private static Type SettingsListType()
        => typeof(List<>).MakeGenericType(ApiAssembly.TypeNamed(Ns + "UpdateSpaceSettingsRequest").GetProperty("CaQuorums")!.PropertyType.GetGenericArguments()[0]);

    private static void AddCaQuorum(object list, Guid caId, int? quorum)
    {
        var itemType = list.GetType().GetGenericArguments()[0];
        var item = Activator.CreateInstance(itemType)!;
        itemType.GetProperty("CaId")!.SetValue(item, caId);
        itemType.GetProperty("Quorum")!.SetValue(item, quorum);
        list.GetType().GetMethod("Add")!.Invoke(list, [item]);
    }

    private static void SetStored(ControlledUserWorld w, Action<ModularCA.Database.ModularCADbContext> change)
    {
        w.Db.ChangeTracker.Clear();
        change(w.Db);
        w.Db.SaveChanges();
        w.Db.ChangeTracker.Clear();
    }

    private static SpaceEntity Space(ControlledUserWorld w) { w.Db.ChangeTracker.Clear(); return w.Db.Spaces.AsNoTracking().Single(s => s.Id == w.SpaceA); }

    private static CertificateAuthorityEntity Ca(ControlledUserWorld w, Guid id) { w.Db.ChangeTracker.Clear(); return w.Db.CertificateAuthorities.AsNoTracking().Single(c => c.Id == id); }

    private static SecurityPolicyEntity Policy(ControlledUserWorld w) { w.Db.ChangeTracker.Clear(); return w.Db.SecurityPolicies.AsNoTracking().Single(); }
}

/// <summary>A small helper for building an object and acting on it in one expression.</summary>
internal static class UserQuorumBoundTestExtensions
{
    /// <summary>Runs <paramref name="act"/> on <paramref name="value"/> and returns it.</summary>
    public static T Also<T>(this T value, Action<T> act)
    {
        act(value);
        return value;
    }
}
