using System.Reflection;
using System.Text.Json;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Four faults found while the API reference was written for 0.4.6. A PUT that leaves a flag out
/// of its body switched a disabled service identity or Kerberos realm back on; the audit reads
/// answered unscoped when no caller could be told; and the anonymous CSP report sink wrote to
/// the log without a budget. The first two are tested here. The audit reads are driven in
/// <see cref="AuditReadScopeTests"/> and the report sink's budget through the middleware in
/// <c>AuthRateLimitAndCsrfCookieTests</c>.
/// </summary>
public sealed class OmittedFlagAndFailClosedTests
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private static object Body(string typeName, string json) =>
        JsonSerializer.Deserialize(json, ApiAssembly.TypeNamed(typeName), Web)!;

    [Fact]
    public void A_service_identity_update_without_isActive_asks_for_no_change()
    {
        const string name = "ModularCA.API.Controllers.v1.Admin.ServiceIdentityUpdateRequest";
        var flag = ApiAssembly.TypeNamed(name).GetProperty("IsActive")!;

        Assert.Null(flag.GetValue(Body(name, """{ "displayName": "Deploy bot" }""")));
        Assert.Equal(false, flag.GetValue(Body(name, """{ "isActive": false }""")));
        Assert.Equal(true, flag.GetValue(Body(name, """{ "isActive": true }""")));
    }

    [Theory]
    [InlineData("""{ "realm": "CORP.EXAMPLE.LOCAL" }""", false, false, false, false, false, false)]
    [InlineData("""{ "realm": "CORP.EXAMPLE.LOCAL" }""", true, true, true, true, true, true)]
    [InlineData("""{ "realm": "CORP.EXAMPLE.LOCAL", "isEnabled": true }""", false, false, false, false, false, true)]
    [InlineData("""{ "realm": "CORP.EXAMPLE.LOCAL", "isEnabled": false, "allowUsers": false }""", true, true, true, true, false, false)]
    public void A_realm_body_keeps_each_flag_it_leaves_out(
        string json, bool machinesNow, bool usersNow, bool enabledNow, bool machines, bool users, bool enabled)
    {
        const string name = "ModularCA.API.Controllers.v1.Admin.KerberosRealmRequest";
        var toSpec = ApiAssembly.TypeNamed(name).GetMethod("ToSpec", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!;

        var spec = (ModularCA.Core.Services.Msae.Kerberos.KerberosRealmSpec)toSpec.Invoke(Body(name, json), [machinesNow, usersNow, enabledNow])!;

        Assert.Equal(machines, spec.AllowMachines);
        Assert.Equal(users, spec.AllowUsers);
        Assert.Equal(enabled, spec.IsEnabled);
    }
}
