using ModularCA.Shared.Authorization;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>GET /api/v1/admin/quotas/{caId}</c> and <c>PUT /api/v1/admin/quotas/{groupId}</c> apply no
/// space fence of their own, and need none: the controller's <c>SystemOperator</c> policy is
/// system-only, so an administrator whose rights are in a space is refused before either runs.
/// </summary>
public sealed class QuotaSpaceReachTests
{
    [Fact]
    public async Task A_space_administrator_can_neither_read_nor_change_a_quota()
    {
        var w = new World();
        var read = Get("Admin.AdminQuotaController", "GetQuota", $"/api/v1/admin/quotas/{w.A.CaId}", ("caId", w.A.CaId));
        var write = Send("PUT", "Admin.AdminQuotaController", "UpdateQuota", $"/api/v1/admin/quotas/{w.A.Group}",
            ("groupId", w.A.Group), ("request", Activator.CreateInstance(ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.UpdateQuotaRequest"))));

        foreach (var user in new[] { "CA-X admin", "space admin", "space operator" })
        {
            Assert.Equal(403, (await SendAsync(w, w.Users[user], read)).Status);
            Assert.Equal(403, (await SendAsync(w, w.Users[user], write)).Status);
        }

        var systemAdmin = w.User("system-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        Assert.NotEqual(403, (await SendAsync(w, systemAdmin, read)).Status);
    }
}
