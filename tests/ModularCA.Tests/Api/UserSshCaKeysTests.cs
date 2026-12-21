using System.Text.Json;
using ModularCA.Shared.Authorization;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>GET /api/v1/user/ssh/ca-keys</c> lists the user CA keys that can sign: a disabled key is
/// left out, as <c>request-options</c> leaves it out; it was listed.
/// </summary>
public sealed class UserSshCaKeysTests
{
    [Fact]
    public async Task A_disabled_key_is_not_listed()
    {
        var w = new World();
        var systemAdmin = w.User("system-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        var call = Get("User.UserSshController", "GetCaKeys", "/api/v1/user/ssh/ca-keys");

        async Task<List<Guid>> ListedAsync()
        {
            var (status, body) = await SendAsync(w, systemAdmin, call);
            Assert.Equal(200, status);
            return JsonDocument.Parse(body).RootElement.EnumerateArray().Select(k => k.GetProperty("Id").GetGuid()).ToList();
        }

        Assert.Contains(w.Instance.SshKey, await ListedAsync());

        var key = w.Db.SshCaKeys.Single(k => k.Id == w.Instance.SshKey);
        key.IsEnabled = false;
        w.Db.SaveChanges();

        Assert.DoesNotContain(w.Instance.SshKey, await ListedAsync());
    }
}
