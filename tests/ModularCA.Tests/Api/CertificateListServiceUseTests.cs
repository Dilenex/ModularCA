using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The Leaf Certificates list marks each row a CA names as its OCSP responder, TSA or CMP signer
/// (<c>caServiceUse</c>), read for the page in one batch, and only for the rows the caller may
/// already see: a caller granted one certificate learns nothing about the CA's other service
/// certificates. Each row and the certificate's page also name the CA that issued it.
/// </summary>
public sealed class CertificateListServiceUseTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminCertificateController";

    [Fact]
    public async Task A_service_certificate_row_names_its_ca_and_role_and_a_leaf_row_names_none()
    {
        var (w, ca, leafId) = await WorldAsync();

        var items = await ListAsync(NewController(w.Db, Guid.NewGuid(), systemView: true));

        var responder = items.Single(i => i.CertificateId == ca.OcspResponderCertificateId);
        Assert.Equal(("ocspResponder", ca.Id, ca.Name, true), (responder.CaServiceUse!.Role, responder.CaServiceUse.CaId, responder.CaServiceUse.CaName, responder.CaServiceUse.CurrentKey));
        Assert.Equal("tsa", items.Single(i => i.CertificateId == ca.TsaCertificateId).CaServiceUse!.Role);
        Assert.Null(items.Single(i => i.CertificateId == leafId).CaServiceUse);
    }

    [Fact]
    public async Task A_caller_sees_the_use_only_of_the_rows_it_may_see()
    {
        var (w, ca, leafId) = await WorldAsync();
        var userId = Guid.NewGuid();
        w.Db.CertificateAccessLists.Add(new CertificateAccessListEntity
        {
            Id = Guid.NewGuid(), UserId = userId, CertificateId = ca.OcspResponderCertificateId!.Value, AccessLevel = CertificateAccessLevel.View,
        });
        await w.Db.SaveChangesAsync();

        var items = await ListAsync(NewController(w.Db, userId, systemView: false));

        var only = Assert.Single(items);
        Assert.Equal(ca.OcspResponderCertificateId, only.CertificateId);
        Assert.Equal("ocspResponder", only.CaServiceUse!.Role);
        Assert.DoesNotContain(items, i => i.CertificateId == ca.TsaCertificateId || i.CertificateId == leafId);
    }

    /// <summary>
    /// Each row and the certificate's page carry the CA that issued it (<c>caId</c>), on which the
    /// console asks for cert.revoke before it offers the certificate's actions.
    /// </summary>
    [Fact]
    public async Task Each_row_and_the_page_name_the_issuing_ca()
    {
        var (w, ca, leafId) = await WorldAsync();
        var controller = NewController(w.Db, Guid.NewGuid(), systemView: true);

        var items = await ListAsync(controller);
        Assert.Equal(ca.Id, items.Single(i => i.CertificateId == leafId).CaId);
        Assert.Equal(ca.Id, items.Single(i => i.CertificateId == ca.OcspResponderCertificateId).CaId);

        var serial = items.Single(i => i.CertificateId == leafId).SerialNumber;
        var result = await (Task<ActionResult<CertificateInfoModel>>)controller.GetType().GetMethod("GetCertificateInfo")!.Invoke(controller, [serial])!;
        var page = Assert.IsType<CertificateInfoModel>(Assert.IsType<OkObjectResult>(result.Result).Value);
        Assert.Equal(ca.Id, page.CaId);
    }

    private static async Task<(NameConstraintIssuanceTests.IssuanceWorld World, CertificateAuthorityEntity Ca, Guid LeafId)> WorldAsync()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var created = await w.CreateRootAsync("List Root", null, null);
        await w.IssueLeafAsync(created, "CN=leaf.list.test", []);
        var leafId = (await w.Db.CertificateRequests.AsNoTracking().SingleAsync(r => r.CertProfileId == w.LeafProfileId)).IssuedCertificateId!.Value;
        var ca = await w.Db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == created.Id);
        return (w, ca, leafId);
    }

    private static object NewController(ModularCADbContext db, Guid userId, bool systemView)
    {
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed(ControllerName),
            new CertificateStore(db), new CurrentUserStub(userId), new AccessStub(), db, null,
            new RecordingAlertService(), null, new RecordingAuditService(), new GroupAuthStub(systemView))!;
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

    /// <summary>Certificate viewing at system scope, or on no CA at all.</summary>
    private sealed class GroupAuthStub(bool systemView) : ICaGroupAuthorizationService
    {
        public Task<bool> HasSystemCapabilityAsync(Guid userId, string capability) => Task.FromResult(systemView);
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
