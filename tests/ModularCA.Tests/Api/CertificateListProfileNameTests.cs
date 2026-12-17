using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The Leaf Certificates list names each certificate's profile: the one the certificate row
/// names, or that of the request it was issued from; none for a certificate with neither.
/// </summary>
public sealed class CertificateListProfileNameTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminCertificateController";

    [Fact]
    public async Task Each_row_names_its_certificate_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        var tls = new CertProfileEntity { Id = Guid.NewGuid(), Name = "TLS Server" };
        var client = new CertProfileEntity { Id = Guid.NewGuid(), Name = "TLS Client" };
        db.CertProfiles.AddRange(tls, client);
        var own = Leaf(db, "own.example", tls.Id);
        var fromRequest = Leaf(db, "from-request.example", null);
        var adopted = Leaf(db, "adopted.example", null);
        var gone = Leaf(db, "gone.example", Guid.NewGuid());
        db.CertificateRequests.Add(new CertRequestEntity { Id = Guid.NewGuid(), Subject = "CN=from-request.example", CSR = "-", CertProfileId = client.Id, IssuedCertificateId = fromRequest.CertificateId });
        db.SaveChanges();

        var items = await ListAsync(NewController(db));

        Assert.Equal("TLS Server", items.Single(i => i.CertificateId == own.CertificateId).CertProfileName);
        Assert.Equal("TLS Client", items.Single(i => i.CertificateId == fromRequest.CertificateId).CertProfileName);
        Assert.Null(items.Single(i => i.CertificateId == adopted.CertificateId).CertProfileName);
        Assert.Null(items.Single(i => i.CertificateId == gone.CertificateId).CertProfileName);
    }

    private static CertificateEntity Leaf(ModularCADbContext db, string cn, Guid? certProfileId)
    {
        var leaf = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N")[..20], SubjectDN = $"CN={cn}", Issuer = "CN=Test CA",
            NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30), CertProfileId = certProfileId,
        };
        db.Certificates.Add(leaf);
        db.SaveChanges();
        return leaf;
    }

    private static object NewController(ModularCADbContext db)
    {
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed(ControllerName),
            new CertificateStore(db), new CurrentUserStub(Guid.NewGuid()), new AccessStub(), db, null,
            new RecordingAlertService(), null, new RecordingAuditService(), new GroupAuthStub())!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        return controller;
    }

    private static async Task<List<CertificateInfoModel>> ListAsync(object controller)
    {
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("ListCertificates")!.Invoke(controller,
            [null, null, null, null, null, null, null, null, null, null, null, null, null, null, 1, 100, null, null])!;
        var value = Assert.IsType<OkObjectResult>(result).Value!;
        return ((IEnumerable<CertificateInfoModel>)value.GetType().GetProperty("items")!.GetValue(value)!).ToList();
    }

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class AccessStub : ICertificateAccessEvaluator
    {
        public bool CanViewCertificate(Guid userId, Guid certificateId) => true;
        public bool CanManageCertificate(Guid userId, Guid certificateId) => false;
    }

    private sealed class GroupAuthStub : ICaGroupAuthorizationService
    {
        public Task<bool> HasSystemCapabilityAsync(Guid userId, string capability) => Task.FromResult(true);
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability) => Task.FromResult(new List<Guid>());
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability, Guid? spaceId) => Task.FromResult(new List<Guid>());
        public Task<bool> HasCaCapabilityAsync(Guid userId, Guid caId, string capability) => throw new NotSupportedException();
        public Task<bool> HasSpaceCapabilityAsync(Guid userId, Guid spaceId, string capability) => throw new NotSupportedException();
        public Task<List<Guid>> GetSpaceIdsWithCapabilityAsync(Guid userId, string capability) => throw new NotSupportedException();
        public Task<bool> IsSystemAdminAsync(Guid userId) => throw new NotSupportedException();
        public Task<List<CaGroupEntity>> GetUserGroupsAsync(Guid userId) => throw new NotSupportedException();
        public Task<SpaceFence> GetFenceAsync(Guid userId) => throw new NotSupportedException();
        public Task<EffectiveCapabilities> GetEffectiveCapabilitiesAsync(Guid userId) => throw new NotSupportedException();
        public Task<bool> HasResourceCapabilityAsync(Guid userId, string capability, string resourceType, Guid resourceId) => throw new NotSupportedException();
        public Task<(List<Guid> ResourceIds, bool HasWildcard)> GetGrantedResourceIdsAsync(Guid userId, string capabilityPrefix, string resourceType) => throw new NotSupportedException();
    }
}
