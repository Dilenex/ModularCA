using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Crl;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// A CRL schedule's last error is a server message that only system operators read before
/// GET /api/v1/admin/crl-schedules/current carried it. Every cert.view holder reads that list,
/// so the error text goes only to a caller holding ca.manage on the CA; an auditor still sees
/// that the run failed.
/// </summary>
public sealed class CrlStatusRunErrorTests
{
    private const string Error = "The signing key could not be reached.";

    private static (ModularCADbContext Db, Guid CaId) Seed()
    {
        var db = InMemoryDbContextFactory.Create();
        var cert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0a11", SubjectDN = "CN=Run CA", Issuer = "CN=Run CA", IsCA = true,
            NotBefore = DateTime.UtcNow.AddYears(-1), NotAfter = DateTime.UtcNow.AddYears(5),
        };
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Run CA", Label = "run-ca", CertificateId = cert.CertificateId, IsEnabled = true };
        var schedule = new CrlConfigurationEntity { Name = "run", CaCertificateId = cert.CertificateId, UpdateInterval = "0 */6 * * *" };
        db.Certificates.Add(cert);
        db.CertificateAuthorities.Add(ca);
        db.CrlConfigurations.Add(schedule);
        db.SchedulerJobStates.Add(new SchedulerJobStateEntity { JobName = $"CrlExport:{schedule.TaskId}", LastRunUtc = DateTime.UtcNow, LastResult = "failed", LastError = Error });
        db.SaveChanges();
        return (db, ca.Id);
    }

    private static async Task<CaCrlStatusDto> ReadAsAsync(ModularCADbContext db, List<Guid> managedCaIds)
    {
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCrlScheduleController"),
            new CrlConfigurationService(db), null, new CurrentUserStub(Guid.NewGuid()), null, db, new GroupAuthStub(managedCaIds))!;
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", Guid.NewGuid().ToString())], "test")) };
        SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, systemCapabilities: [Capabilities.CertView]));
        controller.ControllerContext = new ControllerContext { HttpContext = http };
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("GetCurrent", BindingFlags.Instance | BindingFlags.Public)!.Invoke(controller, null)!;
        var rows = Assert.IsAssignableFrom<IEnumerable<CaCrlStatusDto>>(Assert.IsType<OkObjectResult>(result).Value);
        return Assert.Single(rows);
    }

    [Fact]
    public async Task An_auditor_sees_that_the_run_failed_but_not_its_error()
    {
        var (db, _) = Seed();
        using var _db = db;

        var row = await ReadAsAsync(db, []);

        Assert.Equal("failed", row.LastRunResult);
        Assert.Null(row.LastRunError);
    }

    [Fact]
    public async Task A_caller_who_manages_the_ca_reads_the_error()
    {
        var (db, caId) = Seed();
        using var _db = db;

        var row = await ReadAsAsync(db, [caId]);

        Assert.Equal("failed", row.LastRunResult);
        Assert.Equal(Error, row.LastRunError);
    }

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "reader" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class GroupAuthStub(List<Guid> managed) : ICaGroupAuthorizationService
    {
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability)
            => Task.FromResult(capability == Capabilities.CaManage ? managed : []);
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability, Guid? spaceId) => throw new NotSupportedException();
        public Task<bool> HasSystemCapabilityAsync(Guid userId, string capability) => throw new NotSupportedException();
        public Task<bool> HasCaCapabilityAsync(Guid userId, Guid caId, string capability) => throw new NotSupportedException();
        public Task<bool> HasSpaceCapabilityAsync(Guid userId, Guid spaceId, string capability) => throw new NotSupportedException();
        public Task<List<Guid>> GetSpaceIdsWithCapabilityAsync(Guid userId, string capability) => throw new NotSupportedException();
        public Task<bool> IsSystemAdminAsync(Guid userId) => throw new NotSupportedException();
        public Task<List<CaGroupEntity>> GetUserGroupsAsync(Guid userId) => throw new NotSupportedException();
        public Task<SpaceFence> GetFenceAsync(Guid userId) => throw new NotSupportedException();
        public Task<EffectiveCapabilities> GetEffectiveCapabilitiesAsync(Guid userId) => throw new NotSupportedException();
        public Task<bool> HasResourceCapabilityAsync(Guid userId, string capability, string resourceType, Guid resourceId) => throw new NotSupportedException();
        public Task<(List<Guid> ResourceIds, bool HasWildcard)> GetGrantedResourceIdsAsync(Guid userId, string capability, string resourceType) => throw new NotSupportedException();
    }
}
