using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Tests.Roles;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// The membership rule both doors apply, sent the way a request reaches it: the fence the
/// middleware would store, the real policy set evaluated through the handlers, then the action.
/// A CA administrator of space A changes the members of its own CA's groups, a controlled one
/// through a ceremony; another space's group and a system group are out of its reach; an
/// account's last holding and a scope's last administrator are not removed.
/// </summary>
public sealed class GroupMembershipDoorTests
{
    private const string Groups = "Admin.AdminGroupController";
    private const string Users = "Admin.Management.AdminUserManagerController";

    private static object Body(string typeName, params (string Name, object? Value)[] props)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin." + typeName))!;
        foreach (var (name, value) in props)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    private static Call AddMember(Guid groupId, Guid userId)
        => Send("POST", Groups, "AddMember", $"/api/v1/admin/groups/{groupId}/members", ("id", groupId), ("request", Body("AddGroupMemberRequest", ("UserId", userId))));

    private static Call RemoveMember(Guid groupId, Guid userId)
        => Send("DELETE", Groups, "RemoveMember", $"/api/v1/admin/groups/{groupId}/members/{userId}", ("id", groupId), ("userId", userId));

    private static Call AddBulk(Guid groupId, params Guid[] userIds)
        => Send("POST", Groups, "AddMembersBulk", $"/api/v1/admin/groups/{groupId}/members/bulk", ("id", groupId),
            ("request", Body("AddGroupMembersBulkRequest", ("UserIds", userIds.ToList()))));

    private static Call RemoveBulk(Guid groupId, params Guid[] userIds)
        => Send("POST", Groups, "RemoveMembersBulk", $"/api/v1/admin/groups/{groupId}/members/bulk-remove", ("id", groupId),
            ("request", Body("RemoveGroupMembersBulkRequest", ("UserIds", userIds.ToList()))));

    private static Call UserDoorAdd(World w, Guid actor, Guid userId, Guid groupId)
        => Send("POST", Users, "AddUserToGroup", $"/api/v1/admin/users/{userId}/groups/{groupId}", ("id", userId), ("groupId", groupId),
            ("mfaToken", w.StepUp(actor, StepUpOps.AddGroupMember, userId)));

    private static (World W, Guid CaAdmin, Guid Controlled, Guid Reviewers, Guid Member) Setup()
    {
        var w = new World();
        // On CA A: an operator group (ca.manage, so membership is controlled) and an uncontrolled one.
        var controlled = w.Group("ca-a-operators", w.A.SpaceId, w.A.CaId, Capabilities.OperatorTemplate);
        var reviewers = w.Group("ca-a-reviewers", w.A.SpaceId, w.A.CaId, Capabilities.AuditorTemplate);
        var member = w.User("a-person", w.A.Group);
        w.Db.SaveChanges();
        return (w, w.Users["CA-X admin"], controlled, reviewers, member);
    }

    [Fact]
    public async Task A_ca_administrator_adds_to_and_removes_from_its_cas_groups_a_controlled_one_by_ceremony()
    {
        var (w, caAdmin, controlled, reviewers, member) = Setup();

        var (plain, _) = await SendAsync(w, caAdmin, AddMember(reviewers, member));
        Assert.Equal(200, plain);
        Assert.True(w.Db.CaGroupMembers.Any(m => m.GroupId == reviewers && m.UserId == member));

        var (promotion, body) = await SendAsync(w, caAdmin, AddMember(controlled, member));
        Assert.True(promotion == 202, body);
        Assert.False(w.Db.CaGroupMembers.Any(m => m.GroupId == controlled && m.UserId == member));

        w.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = controlled, UserId = member });
        w.Db.SaveChanges();
        var (demotion, removeBody) = await SendAsync(w, caAdmin, RemoveMember(controlled, member));
        Assert.True(demotion == 202, removeBody);
        Assert.True(w.Db.CaGroupMembers.Any(m => m.GroupId == controlled && m.UserId == member));
        Assert.Equal(200, (await SendAsync(w, caAdmin, RemoveMember(reviewers, member))).Status);
    }

    [Fact]
    public async Task Both_bulk_routes_decide_each_account_by_the_same_rule()
    {
        var (w, caAdmin, controlled, reviewers, member) = Setup();
        var outside = w.User("b-person", w.B.Group);

        var (status, body) = await SendAsync(w, caAdmin, AddBulk(controlled, member, outside));
        Assert.True(status == 200, body);
        Assert.Contains("\"Status\":\"ceremony\"", body);
        Assert.Contains("\"Status\":\"not_found\"", body);
        Assert.DoesNotContain(w.B.Group.ToString(), body, StringComparison.OrdinalIgnoreCase);

        (status, body) = await SendAsync(w, caAdmin, AddBulk(reviewers, member));
        Assert.Contains("\"Status\":\"added\"", body);
        (status, body) = await SendAsync(w, caAdmin, RemoveBulk(reviewers, member, outside));
        Assert.True(status == 200, body);
        Assert.Contains("\"Status\":\"removed\"", body);
        Assert.Contains("\"Status\":\"not_found\"", body);

        var tooMany = Enumerable.Range(0, 201).Select(_ => Guid.NewGuid()).ToArray();
        Assert.Equal(400, (await SendAsync(w, caAdmin, AddBulk(reviewers, tooMany))).Status);
        Assert.Equal(400, (await SendAsync(w, caAdmin, RemoveBulk(reviewers, tooMany))).Status);
    }

    [Fact]
    public async Task Another_spaces_group_is_not_there_on_either_door_and_a_system_group_is_refused()
    {
        var (w, caAdmin, _, _, member) = Setup();

        Assert.Equal(404, (await SendAsync(w, caAdmin, AddMember(w.B.Group, member))).Status);
        Assert.Equal(404, (await SendAsync(w, caAdmin, RemoveMember(w.B.Group, member))).Status);
        Assert.Equal(404, (await SendAsync(w, caAdmin, UserDoorAdd(w, caAdmin, member, w.B.Group))).Status);
        Assert.Equal(404, (await SendAsync(w, caAdmin, UserDoorAdd(w, caAdmin, member, Guid.NewGuid()))).Status);

        // A system group is outside a CA administrator's view, and a system administrator who
        // sees it still needs a system-super to change it.
        var systemGroup = w.Group("system-ops", null, null, Capabilities.AuditorTemplate, system: true);
        var sysAdmin = w.User("sys-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        Assert.Equal(404, (await SendAsync(w, caAdmin, AddMember(systemGroup, member))).Status);
        Assert.Equal(403, (await SendAsync(w, sysAdmin, AddMember(systemGroup, member))).Status);
        Assert.Equal(403, (await SendAsync(w, sysAdmin, UserDoorAdd(w, sysAdmin, member, systemGroup))).Status);
        Assert.False(w.Db.CaGroupMembers.Any(m => m.GroupId == systemGroup));
    }

    [Fact]
    public async Task The_last_holding_and_the_last_administrator_are_not_removed()
    {
        var (w, caAdmin, _, reviewers, _) = Setup();

        // Below system scope an account's only membership stays: it would belong to no scope.
        var only = w.User("only-reviewer", reviewers);
        var (stranded, body) = await SendAsync(w, caAdmin, RemoveMember(reviewers, only));
        Assert.True(stranded == 409, body);
        Assert.True(w.Db.CaGroupMembers.Any(m => m.GroupId == reviewers && m.UserId == only));

        // Space B's only CA administrator, removed by a system administrator, with nobody else
        // who could administer the CA: refused for every caller.
        var bAdmins = w.Group("ca-b-admin", w.B.SpaceId, w.B.CaId, Capabilities.AdministratorTemplate);
        var bAdmin = w.User("b-admin", bAdmins);
        var sysAdmin = w.User("sys-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        var (last, lastBody) = await SendAsync(w, sysAdmin, RemoveMember(bAdmins, bAdmin));
        Assert.True(last == 400, lastBody);
        Assert.True(w.Db.CaGroupMembers.Any(m => m.GroupId == bAdmins && m.UserId == bAdmin));
    }
}
