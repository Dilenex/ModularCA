using System.Text.Json;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// What the console reads to show an operator only what they can do: the ceremony kinds a viewer
/// could ever see and approve (the Ceremonies page's notice and Type filter), the key-ceremony
/// requirement a space operator is held to, and the CA display name on a CA's group (the global
/// search).
/// </summary>
public sealed class OperatorViewEndpointTests
{
    private static async Task<JsonElement> ReadAsync(World w, string user, Call call)
    {
        var (status, body) = await SendAsync(w, w.Users[user], call);
        Assert.True(status == 200, $"{call.Action} as {user}: {status} {body}");
        return JsonDocument.Parse(body).RootElement;
    }

    private static string[] Strings(JsonElement e) => e.EnumerateArray().Select(x => x.GetString()!).ToArray();

    private static JsonElement Prop(JsonElement e, string name)
        => e.EnumerateObject().First(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Value;

    [Theory]
    // An operator approves no privileged-account change; a CA's ca.approve approves that CA's ceremonies.
    [InlineData("space operator", new[] { "CaCreation", "PolicyChange" }, new[] { "CaCreation" })]
    [InlineData("CA-X admin", new[] { "CaCreation", "ControlledUserChange" }, new[] { "CaCreation", "ControlledUserChange" })]
    [InlineData("CA-X auditor", new string[0], new string[0])]
    public async Task The_ceremony_list_says_which_kinds_the_viewer_could_ever_see_and_approve(string user, string[] families, string[] approves)
    {
        var w = new World();
        var body = await ReadAsync(w, user, Get("Admin.AdminKeyCeremonyController", "List", "/api/v1/admin/ceremonies"));

        var viewer = Prop(body, "viewer");
        Assert.Equal(families, Strings(Prop(viewer, "families")));
        Assert.Equal(approves, Strings(Prop(viewer, "approves")));
        // The CAs approved for through a grant on the CA alone, and how far account approvals reach.
        var ca = w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId);
        Assert.Equal(user == "CA-X admin" ? new[] { ca.Name } : [], Strings(Prop(viewer, "cas")));
        Assert.Equal(user == "CA-X admin" ? "admin" : null, Prop(viewer, "reach").ValueKind == JsonValueKind.Null ? null : Prop(viewer, "reach").GetString());
    }

    [Fact]
    public async Task A_space_operator_reads_whether_key_ceremonies_are_on_for_their_space()
    {
        var w = new World();
        var body = await ReadAsync(w, "space operator", Get("Admin.AdminKeyCeremonyController", "Requirement",
            $"/api/v1/admin/ceremonies/requirement/{w.A.SpaceId}", ("spaceId", w.A.SpaceId)));

        Assert.Contains(Prop(body, "requireKeyCeremony").ValueKind, new[] { JsonValueKind.True, JsonValueKind.False });
        Assert.False(Prop(body, "canChange").GetBoolean());
        Assert.Equal(JsonValueKind.Null, Prop(body, "eligibleApprovers").ValueKind);
    }

    [Fact]
    public async Task A_ca_group_in_the_groups_list_carries_its_ca_display_name_and_label()
    {
        var w = new World();
        var ca = w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId);
        var body = await ReadAsync(w, "space admin", Get("Admin.AdminGroupController", "GetAll", "/api/v1/admin/groups"));

        var groups = body.EnumerateArray().ToList();
        var caGroup = groups.First(g => Prop(g, "certificateAuthorityId").ValueKind == JsonValueKind.String
            && Prop(g, "certificateAuthorityId").GetGuid() == w.A.CaId);
        Assert.Equal(ca.Name, Prop(caGroup, "caName").GetString());
        Assert.Equal(ca.Label, Prop(caGroup, "caLabel").GetString());
        var spaceGroup = groups.First(g => Prop(g, "certificateAuthorityId").ValueKind == JsonValueKind.Null);
        Assert.Equal(JsonValueKind.Null, Prop(spaceGroup, "caName").ValueKind);
    }
}
