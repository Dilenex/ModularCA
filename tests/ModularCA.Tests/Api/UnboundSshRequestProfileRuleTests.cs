using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// An SSH request profile bound to no CA applies to every SSH CA, and one rule decides who may
/// create, change or delete it: <c>ca.manage</c> at system scope, as for the X.509 profiles bound
/// to no CA. Creating one used to need a system administrator besides, while changing or
/// deleting it needed only the capability, so a holder of <c>ca.manage</c> at system scope could
/// change and delete such a profile but not create one.
/// </summary>
public sealed class UnboundSshRequestProfileRuleTests
{
    private const string Ssh = "Admin.AdminSshProfileController";

    private static object CreateBody(string name)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.CreateSshRequestProfileRequest"))!;
        body.GetType().GetProperty("Name")!.SetValue(body, name);
        return body;
    }

    private static object UpdateBody(string name)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.UpdateSshRequestProfileRequest"))!;
        body.GetType().GetProperty("Name")!.SetValue(body, name);
        return body;
    }

    private static Guid Unbound(World w, string name)
    {
        var profile = new SshRequestProfileEntity { Id = Guid.NewGuid(), Name = name, AllowedSshSigningProfileIds = "[]", AllowedSshCertProfileIds = "[]" };
        w.Db.SshRequestProfiles.Add(profile);
        w.Db.SaveChanges();
        return profile.Id;
    }

    [Fact]
    public async Task Ca_manage_at_system_scope_creates_changes_and_deletes_an_unbound_ssh_request_profile()
    {
        var w = new World();
        var manager = w.User("system-ca-manager", w.Group("system-ca-managers", null, null, [Capabilities.CaManage], system: true));

        var (created, body) = await SendAsync(w, manager, Send("POST", Ssh, "CreateRequestProfile", "/api/v1/admin/ssh/profiles/request",
            ("request", CreateBody("unbound-new"))), skipPolicy: true);
        Assert.True(created == 200, body);
        Assert.Contains(w.Db.SshRequestProfiles, p => p.Name == "unbound-new" && p.CertificateAuthorityId == null);

        var existing = Unbound(w, "unbound-existing");
        var (updated, _) = await SendAsync(w, manager, Send("PUT", Ssh, "UpdateRequestProfile", $"/api/v1/admin/ssh/profiles/request/{existing}",
            ("id", existing), ("request", UpdateBody("unbound-renamed"))), skipPolicy: true);
        Assert.Equal(200, updated);
        var (deleted, _) = await SendAsync(w, manager, Send("DELETE", Ssh, "DeleteRequestProfile", $"/api/v1/admin/ssh/profiles/request/{existing}",
            ("id", existing)), skipPolicy: true);
        Assert.Equal(200, deleted);
    }

    [Fact]
    public async Task Ca_manage_in_one_space_neither_creates_nor_changes_an_unbound_ssh_request_profile()
    {
        var w = new World();
        var spaceManager = w.User("space-ca-manager", w.Group("a-ca-managers", w.A.SpaceId, null, [Capabilities.CaManage]));
        var existing = Unbound(w, "unbound-kept");

        var (created, _) = await SendAsync(w, spaceManager, Send("POST", Ssh, "CreateRequestProfile", "/api/v1/admin/ssh/profiles/request",
            ("request", CreateBody("unbound-refused"))), skipPolicy: true);
        Assert.Equal(404, created);
        Assert.DoesNotContain(w.Db.SshRequestProfiles, p => p.Name == "unbound-refused");

        var (updated, _) = await SendAsync(w, spaceManager, Send("PUT", Ssh, "UpdateRequestProfile", $"/api/v1/admin/ssh/profiles/request/{existing}",
            ("id", existing), ("request", UpdateBody("unbound-taken"))), skipPolicy: true);
        Assert.Equal(404, updated);
        var (deleted, _) = await SendAsync(w, spaceManager, Send("DELETE", Ssh, "DeleteRequestProfile", $"/api/v1/admin/ssh/profiles/request/{existing}",
            ("id", existing)), skipPolicy: true);
        Assert.Equal(404, deleted);
        Assert.Contains(w.Db.SshRequestProfiles, p => p.Id == existing && p.Name == "unbound-kept");
    }
}
