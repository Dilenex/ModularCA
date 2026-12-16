using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Who the audit reads of <c>AdminAuditController</c> answer, and with which rows. A request
/// with no caller is refused (401) or, for a protocol list, shown nothing: the scope filter is
/// what keeps a CA-scoped auditor to their CAs, and a read that skipped it showed every row. An
/// auditor of one CA reads that CA's rows and no others, and an instance-wide auditor reads all.
/// The controller is driven directly, over in-memory main and audit databases and the real
/// authorization service.
/// </summary>
public sealed class AuditReadScopeTests : IDisposable
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminAuditController";

    private sealed class Caller(Guid? id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User => null;
        public bool IsAuthenticated => id != null;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private readonly ModularCADbContext _main = InMemoryDbContextFactory.Create();
    private readonly AuditDbContext _audit = new(new DbContextOptionsBuilder<AuditDbContext>()
        .UseInMemoryDatabase($"audit-scope-{Guid.NewGuid():N}").Options);

    private readonly CertificateAuthorityEntity _caA = new() { Id = Guid.NewGuid(), Name = "CA A", Label = "ca-a", SpaceId = Guid.NewGuid() };
    private readonly CertificateAuthorityEntity _caB = new() { Id = Guid.NewGuid(), Name = "CA B", Label = "ca-b", SpaceId = Guid.NewGuid() };
    private readonly Guid _caAuditor = Guid.NewGuid();
    private readonly Guid _instanceAuditor = Guid.NewGuid();

    private readonly AuditLogEntity _rowA;
    private readonly AuditLogEntity _rowB;
    private readonly AuditLogEntity _rowSystem;
    private readonly AuditEstEntity _estA;
    private readonly AuditEstEntity _estB;

    public AuditReadScopeTests()
    {
        _main.CertificateAuthorities.AddRange(_caA, _caB);
        _main.Users.AddRange(
            new UserEntity { Id = _caAuditor, Username = "ca-a-auditor" },
            new UserEntity { Id = _instanceAuditor, Username = "instance-auditor" });

        // audit.view on CA A only, through a group of that CA.
        var caGroup = new CaGroupEntity { Id = Guid.NewGuid(), Name = "ca-a-auditors", DisplayName = "CA A auditors", CertificateAuthorityId = _caA.Id, SpaceId = _caA.SpaceId };
        // audit.view on the instance, through a system group.
        var systemGroup = new CaGroupEntity { Id = Guid.NewGuid(), Name = "system-auditor", DisplayName = "System auditor", IsSystemGroup = true };
        _main.CaGroups.AddRange(caGroup, systemGroup);
        _main.CapabilityGrants.AddRange(
            new CapabilityGrantEntity { GroupId = caGroup.Id, Capability = Capabilities.AuditView },
            new CapabilityGrantEntity { GroupId = systemGroup.Id, Capability = Capabilities.AuditView });
        _main.CaGroupMembers.AddRange(
            new CaGroupMemberEntity { GroupId = caGroup.Id, UserId = _caAuditor },
            new CaGroupMemberEntity { GroupId = systemGroup.Id, UserId = _instanceAuditor });
        _main.SaveChanges();

        _rowA = new AuditLogEntity { ActionType = "CertificateIssued", ActorUsername = "operator", Success = true, CertificateAuthorityId = _caA.Id };
        _rowB = new AuditLogEntity { ActionType = "CertificateRevoked", ActorUsername = "operator", Success = true, CertificateAuthorityId = _caB.Id };
        _rowSystem = new AuditLogEntity { ActionType = "UserLogin", ActorUsername = "admin", Success = true };
        _audit.AuditLogs.AddRange(_rowA, _rowB, _rowSystem);
        _estA = new AuditEstEntity { Operation = "simpleenroll", CaLabel = _caA.Label, CertificateAuthorityId = _caA.Id };
        _estB = new AuditEstEntity { Operation = "simpleenroll", CaLabel = _caB.Label, CertificateAuthorityId = _caB.Id };
        _audit.AuditEst.AddRange(_estA, _estB);
        _audit.SaveChanges();
    }

    public void Dispose()
    {
        _main.Dispose();
        _audit.Dispose();
    }

    /// <summary>The controller as <paramref name="caller"/> reaches it; null is a request with no caller.</summary>
    private object Controller(Guid? caller) => Activator.CreateInstance(
        ApiAssembly.TypeNamed(ControllerName),
        _main, new CaGroupAuthorizationService(_main, NullLogger<CaGroupAuthorizationService>.Instance),
        new Caller(caller), _audit, new AuditHashChainService())!;

    private static Task<IActionResult> Call(object controller, string action, params object?[] arguments)
        => (Task<IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, arguments)!;

    /// <summary><c>GetAuditLogs</c> with no filter: the first page of fifty.</summary>
    private Task<IActionResult> ListAsync(Guid? caller)
        => Call(Controller(caller), "GetAuditLogs", null, null, null, null, null, 1, 50, null, null, null, null, null, null, null, null, false);

    private Task<IActionResult> ByIdAsync(Guid? caller, Guid id) => Call(Controller(caller), "GetAuditLogById", id);

    private Task<IActionResult> EstListAsync(Guid? caller) => Call(Controller(caller), "GetEstAudit", null, null, null, 1, 50);

    private Task<IActionResult> EstByIdAsync(Guid? caller, Guid id) => Call(Controller(caller), "GetEstAuditById", id);

    /// <summary>The total and the ids of the rows a list answered with.</summary>
    private static (int Total, List<Guid> Ids) Page(IActionResult result)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        using var page = JsonDocument.Parse(JsonSerializer.Serialize(ok.Value));
        var ids = page.RootElement.GetProperty("items").EnumerateArray()
            .Select(i => (i.TryGetProperty("Id", out var id) ? id : i.GetProperty("id")).GetGuid())
            .ToList();
        return (page.RootElement.GetProperty("total").GetInt32(), ids);
    }

    // ---- no caller -------------------------------------------------------------------------

    [Fact]
    public async Task With_no_caller_the_audit_list_answers_401()
    {
        Assert.IsType<UnauthorizedResult>(await ListAsync(null));
    }

    [Fact]
    public async Task With_no_caller_an_audit_record_by_id_answers_401_whatever_its_ca()
    {
        foreach (var row in new[] { _rowA, _rowB, _rowSystem })
            Assert.IsType<UnauthorizedResult>(await ByIdAsync(null, row.Id));
    }

    [Fact]
    public async Task With_no_caller_a_protocol_record_by_id_answers_401()
    {
        Assert.IsType<UnauthorizedResult>(await EstByIdAsync(null, _estA.Id));
        Assert.IsType<UnauthorizedResult>(await EstByIdAsync(null, _estB.Id));
    }

    [Fact]
    public async Task With_no_caller_a_protocol_list_returns_no_rows()
    {
        var (total, ids) = Page(await EstListAsync(null));

        Assert.Equal(0, total);
        Assert.Empty(ids);
        // The rows are there: the instance-wide auditor is shown both.
        Assert.Equal(2, Page(await EstListAsync(_instanceAuditor)).Total);
    }

    // ---- an auditor of one CA --------------------------------------------------------------

    [Fact]
    public async Task An_auditor_of_one_ca_lists_only_that_cas_records()
    {
        var (total, ids) = Page(await ListAsync(_caAuditor));

        Assert.Equal(1, total);
        Assert.Equal([_rowA.Id], ids);
    }

    [Fact]
    public async Task An_auditor_of_one_ca_gets_404_for_a_record_of_another_ca_and_for_a_system_wide_one()
    {
        Assert.IsType<NotFoundResult>(await ByIdAsync(_caAuditor, _rowB.Id));
        Assert.IsType<NotFoundResult>(await ByIdAsync(_caAuditor, _rowSystem.Id));
        Assert.IsType<OkObjectResult>(await ByIdAsync(_caAuditor, _rowA.Id));
    }

    [Fact]
    public async Task An_auditor_of_one_ca_reads_only_that_cas_protocol_records()
    {
        Assert.Equal([_estA.Id], Page(await EstListAsync(_caAuditor)).Ids);
        Assert.IsType<OkObjectResult>(await EstByIdAsync(_caAuditor, _estA.Id));
        Assert.IsType<NotFoundResult>(await EstByIdAsync(_caAuditor, _estB.Id));
    }

    // ---- an instance-wide auditor ----------------------------------------------------------

    [Fact]
    public async Task An_instance_wide_auditor_reads_every_record()
    {
        var (total, ids) = Page(await ListAsync(_instanceAuditor));

        Assert.Equal(3, total);
        Assert.Equal(new[] { _rowA.Id, _rowB.Id, _rowSystem.Id }.Order(), ids.Order());
        foreach (var row in new[] { _rowA, _rowB, _rowSystem })
            Assert.IsType<OkObjectResult>(await ByIdAsync(_instanceAuditor, row.Id));
        Assert.Equal(new[] { _estA.Id, _estB.Id }.Order(), Page(await EstListAsync(_instanceAuditor)).Ids.Order());
        Assert.IsType<OkObjectResult>(await EstByIdAsync(_instanceAuditor, _estB.Id));
    }

    /// <summary>A user who holds nothing is a caller, and is shown nothing rather than refused as unknown.</summary>
    [Fact]
    public async Task A_caller_with_no_audit_grant_is_shown_no_rows()
    {
        var nobody = Guid.NewGuid();

        Assert.Equal(0, Page(await ListAsync(nobody)).Total);
        Assert.Equal(0, Page(await EstListAsync(nobody)).Total);
        Assert.IsType<NotFoundResult>(await ByIdAsync(nobody, _rowA.Id));
        Assert.IsType<NotFoundResult>(await EstByIdAsync(nobody, _estA.Id));
    }
}
