using System.Text.Json;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Management;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>POST /api/v1/admin/manage/cert-permissions/revoke</c> removes the user's entry, and its message
/// says so; it said the access was revoked "to view only", as if the entry were downgraded.
/// </summary>
public sealed class CertPermissionRevokeMessageTests
{
    [Fact]
    public async Task Revoking_an_entry_removes_it_and_says_so()
    {
        var w = new World();
        var systemAdmin = w.User("system-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        var holder = w.Users["CA-X admin"];
        w.Db.CertificateAccessLists.Add(new CertificateAccessListEntity { CertificateId = w.A.Cert, UserId = holder, AccessLevel = CertificateAccessLevel.Manage });
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, systemAdmin, Send("POST", "Admin.Management.AdminCertPermissionManagerController", "RevokePermission",
            "/api/v1/admin/manage/cert-permissions/revoke", ("request", new PermissionChangeRequest { UserId = holder.ToString(), CertId = w.A.Cert.ToString() })),
            skipPolicy: true);

        Assert.Equal(200, status);
        Assert.Equal($"Revoked ACL access for user {holder} for cert {w.A.Cert}", JsonDocument.Parse(body).RootElement.GetProperty("message").GetString());
        Assert.False(w.Db.CertificateAccessLists.Any(a => a.UserId == holder && a.CertificateId == w.A.Cert));
    }
}
