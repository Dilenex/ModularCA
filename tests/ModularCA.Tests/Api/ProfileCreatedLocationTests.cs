using Microsoft.AspNetCore.Mvc;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Models.CertProfiles;
using ModularCA.Shared.Models.SigningProfiles;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// Creating a certificate or signing profile answers 201 with a <c>Location</c> that is the new
/// profile's own <c>GET</c>, as request profiles already did; it named the list.
/// </summary>
public sealed class ProfileCreatedLocationTests
{
    [Theory]
    [InlineData("Admin.AdminCertProfileController", "/api/v1/admin/cert-profiles")]
    [InlineData("Admin.AdminSigningProfileController", "/api/v1/admin/signing-profiles")]
    public async Task A_created_profile_is_located_at_its_own_GET(string controller, string path)
    {
        var w = new World();
        var systemAdmin = w.User("system-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        var name = $"new-{Guid.NewGuid():N}";
        var call = controller.EndsWith("CertProfileController", StringComparison.Ordinal)
            ? Send("POST", controller, "Create", path, ("request", new CreateCertProfileRequest { Name = name }))
            : Send("POST", controller, "Create", path, ("r", new CreateSigningProfileRequest { Name = name }));

        var created = Assert.IsType<CreatedAtActionResult>(await InvokeAsync(w, systemAdmin, call));

        Assert.Equal(201, created.StatusCode);
        Assert.Equal("GetById", created.ActionName);
        var id = (Guid)created.Value!.GetType().GetProperty("Id")!.GetValue(created.Value)!;
        Assert.Equal(id, Assert.IsType<Guid>(created.RouteValues!["id"]));
    }
}
