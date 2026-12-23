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

    private Task<IActionResult> EstListAsync(Guid? caller, Guid? spaceId = null) => Call(Controller(caller), "GetEstAudit", null, null, null, 1, 50, spaceId);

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

    // ---- an auditor of one space -----------------------------------------------------------

    /// <summary>
    /// An auditor of space A holds <c>audit.view</c> space-wide. They read the records of its CAs,
    /// of the space itself and of its groups, a deleted group's by its stamp. Another space's
    /// records, the instance's, a system group's, and a record that only carries the space stay
    /// hidden, in the list and by id; naming a space or the other one in the filter changes nothing.
    /// </summary>
    [Fact]
    public async Task An_auditor_of_one_space_reads_the_records_of_that_space_its_groups_and_its_cas_and_no_others()
    {
        Guid spaceA = _caA.SpaceId!.Value, spaceB = _caB.SpaceId!.Value;
        var auditor = Guid.NewGuid();
        var auditors = new CaGroupEntity { Id = Guid.NewGuid(), Name = "space-a-auditors", DisplayName = "Space A auditors", SpaceId = spaceA };
        var groupB = new CaGroupEntity { Id = Guid.NewGuid(), Name = "space-b-auditors", DisplayName = "Space B auditors", SpaceId = spaceB };
        _main.Users.Add(new UserEntity { Id = auditor, Username = "space-a-auditor" });
        _main.CaGroups.AddRange(auditors, groupB);
        _main.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = auditors.Id, Capability = Capabilities.AuditView });
        _main.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = auditors.Id, UserId = auditor });
        _main.SaveChanges();
        var systemGroup = _main.CaGroups.Single(g => g.IsSystemGroup).Id;
        AuditLogEntity Row(string action, string? type, Guid? target, Guid? ca = null, Guid? space = null) => new()
        {
            ActionType = action, ActorUsername = "admin", Success = true, TargetEntityType = type, TargetEntityId = target?.ToString(),
            CertificateAuthorityId = ca, SpaceId = space,
        };
        AuditLogEntity[] own =
        [
            Row("SpaceUpdated", "Space", spaceA),
            Row("SpaceDisabled", "Space", spaceA),
            Row("SpaceUpdated", "Tenant", spaceA),
            Row("GroupMemberAdded", "CaGroup", auditors.Id),
            Row("GroupMemberRemoved", "CaGroup", auditors.Id, space: spaceA),
            Row("GroupDeleted", "CaGroup", Guid.NewGuid(), space: spaceA),
            Row("CsrSubmitted", "CertificateRequest", Guid.NewGuid(), _caA.Id, spaceA),
        ];
        AuditLogEntity[] others =
        [
            Row("SpaceUpdated", "Space", spaceB),
            Row("GroupMemberAdded", "CaGroup", groupB.Id),
            Row("GroupDeleted", "CaGroup", Guid.NewGuid(), space: spaceB),
            Row("GroupDeleted", "CaGroup", Guid.NewGuid()),
            Row("GroupMemberAdded", "CaGroup", systemGroup),
            Row("CsrSubmitted", "CertificateRequest", Guid.NewGuid(), _caB.Id, spaceB),
            // The CA decides a record that has one, whatever space or target it names.
            Row("SpaceUpdated", "Space", spaceA, _caB.Id, spaceA),
            // The space alone opens nothing: a record about something else that carries it.
            Row("CaCreated", "CertificateAuthority", _caB.Id, space: spaceA),
            Row("UserUpdated", "User", spaceA, space: spaceA),
            Row("SecurityPolicyUpdated", "SecurityPolicy", null),
            Row("CsrSubmitted", "CertificateRequest", Guid.NewGuid()),
        ];
        _audit.AuditLogs.AddRange(own);
        _audit.AuditLogs.AddRange(others);
        _audit.SaveChanges();

        var (total, ids) = Page(await ListAsync(auditor));

        Assert.Equal(own.Select(r => r.Id).Append(_rowA.Id).Order(), ids.Order());
        Assert.Equal(own.Length + 1, total);
        foreach (var row in own)
            Assert.IsType<OkObjectResult>(await ByIdAsync(auditor, row.Id));
        foreach (var row in others.Append(_rowB).Append(_rowSystem))
            Assert.IsType<NotFoundResult>(await ByIdAsync(auditor, row.Id));
        // An auditor of one CA of that space still reads that CA's records and nothing of the space's.
        Assert.Equal(new[] { _rowA.Id, own[^1].Id }.Order(), Page(await ListAsync(_caAuditor)).Ids.Order());
        Assert.IsType<NotFoundResult>(await ByIdAsync(_caAuditor, own[0].Id));
        Assert.IsType<NotFoundResult>(await ByIdAsync(_caAuditor, own[3].Id));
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

    // ---- a space scope on the protocol lists ------------------------------------------------

    /// <summary>Each protocol and request list, called with a space; <c>null</c> page arguments as the console leaves them.</summary>
    private Task<IActionResult> ProtocolListAsync(string action, Guid? caller, Guid? spaceId) => action == "GetNetworkAudit"
        ? Call(Controller(caller), action, null, null, null, null, 1, 50, spaceId)
        : Call(Controller(caller), action, null, null, null, 1, 50, spaceId);

    [Fact]
    public async Task A_space_narrows_a_protocol_list_to_that_space_s_records()
    {
        var legacyA = new AuditEstEntity { Operation = "simpleenroll", CaLabel = _caA.Label };
        var stampedA = new AuditEstEntity { Operation = "simpleenroll", TenantId = _caA.SpaceId };
        _audit.AuditEst.AddRange(legacyA, stampedA);
        _audit.SaveChanges();

        Assert.Equal(new[] { _estA.Id, legacyA.Id, stampedA.Id }.Order(), Page(await EstListAsync(_instanceAuditor, _caA.SpaceId)).Ids.Order());
        Assert.Equal([_estB.Id], Page(await EstListAsync(_instanceAuditor, _caB.SpaceId)).Ids);
        Assert.Empty(Page(await EstListAsync(_instanceAuditor, Guid.NewGuid())).Ids);
        Assert.Equal(4, Page(await EstListAsync(_instanceAuditor)).Total);
    }

    [Fact]
    public async Task A_space_never_widens_the_fence_and_a_space_the_caller_may_not_see_shows_nothing()
    {
        Assert.Empty(Page(await EstListAsync(_caAuditor, _caB.SpaceId)).Ids);
        Assert.Equal([_estA.Id], Page(await EstListAsync(_caAuditor, _caA.SpaceId)).Ids);
        Assert.Empty(Page(await EstListAsync(null, _caA.SpaceId)).Ids);
    }

    [Theory]
    [InlineData("GetScepAudit")]
    [InlineData("GetCmpAudit")]
    [InlineData("GetAcmeAudit")]
    [InlineData("GetMsaeAudit")]
    [InlineData("GetNetworkAudit")]
    public async Task Every_protocol_and_request_list_takes_the_space(string action)
    {
        switch (action)
        {
            case "GetScepAudit": _audit.AuditScep.AddRange(new AuditScepEntity { Operation = "x", CertificateAuthorityId = _caA.Id }, new AuditScepEntity { Operation = "x", CertificateAuthorityId = _caB.Id }); break;
            case "GetCmpAudit": _audit.AuditCmp.AddRange(new AuditCmpEntity { MessageType = "ir", CertificateAuthorityId = _caA.Id }, new AuditCmpEntity { MessageType = "ir", CertificateAuthorityId = _caB.Id }); break;
            case "GetAcmeAudit": _audit.AuditAcme.AddRange(new AuditAcmeEntity { Operation = "x", CertificateAuthorityId = _caA.Id }, new AuditAcmeEntity { Operation = "x", CertificateAuthorityId = _caB.Id }); break;
            case "GetMsaeAudit": _audit.AuditMsae.AddRange(new AuditMsaeEntity { Operation = "x", CertificateAuthorityId = _caA.Id }, new AuditMsaeEntity { Operation = "x", CertificateAuthorityId = _caB.Id }); break;
            default: _audit.AuditNetwork.AddRange(new AuditNetworkEntity { SourceIp = "192.0.2.1", CertificateAuthorityId = _caA.Id }, new AuditNetworkEntity { SourceIp = "192.0.2.2", CertificateAuthorityId = _caB.Id }); break;
        }
        _audit.SaveChanges();

        Assert.Equal(2, Page(await ProtocolListAsync(action, _instanceAuditor, null)).Total);
        Assert.Equal(1, Page(await ProtocolListAsync(action, _instanceAuditor, _caA.SpaceId)).Total);
        Assert.Equal(0, Page(await ProtocolListAsync(action, _caAuditor, _caB.SpaceId)).Total);
    }

    // ---- protocol activity -----------------------------------------------------------------

    private Task<IActionResult> ActivityAsync(Guid? caller, int hours = 24, Guid? spaceId = null) => Call(Controller(caller), "GetProtocolActivity", hours, spaceId);

    /// <summary>The counts an activity answer carries, in the order EST, SCEP, CMP, ACME, MSAE, and its start.</summary>
    private static (int[] Counts, DateTime Since, int Hours) Activity(IActionResult result)
    {
        var ok = Assert.IsType<OkObjectResult>(result);
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(ok.Value));
        var root = doc.RootElement;
        return (new[] { "Est", "Scep", "Cmp", "Acme", "Msae" }.Select(n => root.GetProperty(n).GetInt32()).ToArray(),
            root.GetProperty("Since").GetDateTime(), root.GetProperty("Hours").GetInt32());
    }

    /// <summary>
    /// More than a hundred records in the period are all counted (the card used to count the first
    /// page of a hundred), records before the period are not, and each protocol is counted apart.
    /// A legacy row with only its CA's label counts for an auditor of that CA, as the list shows it.
    /// </summary>
    private void SeedActivity()
    {
        var now = DateTime.UtcNow;
        _audit.AuditEst.AddRange(Enumerable.Range(0, 150).Select(_ => new AuditEstEntity { Operation = "simpleenroll", CertificateAuthorityId = _caB.Id, Timestamp = now.AddHours(-1) }));
        _audit.AuditEst.Add(new AuditEstEntity { Operation = "simpleenroll", CertificateAuthorityId = _caA.Id, Timestamp = now.AddHours(-30) });
        _audit.AuditScep.Add(new AuditScepEntity { Operation = "PKIOperation", CertificateAuthorityId = _caA.Id, Timestamp = now.AddHours(-2) });
        _audit.AuditCmp.Add(new AuditCmpEntity { MessageType = "ir", CaLabel = _caA.Label, Timestamp = now.AddHours(-3) });
        _audit.AuditAcme.AddRange(
            new AuditAcmeEntity { Operation = "finalize", CertificateAuthorityId = _caB.Id, Timestamp = now.AddHours(-4) },
            new AuditAcmeEntity { Operation = "finalize", Timestamp = now.AddHours(-4) });
        _audit.AuditMsae.Add(new AuditMsaeEntity { Operation = "enroll", CertificateAuthorityId = _caA.Id, Timestamp = now.AddHours(-48) });
        _audit.SaveChanges();
    }

    [Fact]
    public async Task Protocol_activity_counts_every_record_of_the_period_past_a_hundred_for_an_instance_wide_auditor()
    {
        SeedActivity();
        var before = DateTime.UtcNow;

        var (counts, since, hours) = Activity(await ActivityAsync(_instanceAuditor));

        // EST: the two constructor rows (written now) and the 150 of CA B; the 30-hour-old one is out.
        Assert.Equal(new[] { 152, 1, 1, 2, 0 }, counts);
        Assert.Equal(24, hours);
        Assert.InRange(since, before.AddHours(-24).AddSeconds(-5), DateTime.UtcNow.AddHours(-24).AddSeconds(5));

        Assert.Equal(new[] { 153, 1, 1, 2, 1 }, Activity(await ActivityAsync(_instanceAuditor, 72)).Counts);
    }

    [Fact]
    public async Task Protocol_activity_counts_for_an_auditor_of_one_ca_only_what_its_lists_show()
    {
        SeedActivity();

        // EST: _estA only. SCEP by CA id, CMP by its legacy label. ACME: CA B's and the system-wide row are out.
        Assert.Equal(new[] { 1, 1, 1, 0, 0 }, Activity(await ActivityAsync(_caAuditor)).Counts);
        // Over a period that holds every record, the count is the list's total.
        Assert.Equal(Page(await EstListAsync(_caAuditor)).Total, Activity(await ActivityAsync(_caAuditor, 720)).Counts[0]);
    }

    [Fact]
    public async Task Protocol_activity_counts_only_the_space_asked_for_and_never_past_the_fence()
    {
        SeedActivity();

        // CA B's space: the 150 EST rows and the ACME row of CA B. CA A's: its EST row, SCEP, the CMP row by label.
        Assert.Equal(new[] { 151, 0, 0, 1, 0 }, Activity(await ActivityAsync(_instanceAuditor, spaceId: _caB.SpaceId)).Counts);
        Assert.Equal(new[] { 1, 1, 1, 0, 0 }, Activity(await ActivityAsync(_instanceAuditor, spaceId: _caA.SpaceId)).Counts);
        Assert.All(Activity(await ActivityAsync(_caAuditor, spaceId: _caB.SpaceId)).Counts, c => Assert.Equal(0, c));
    }

    [Fact]
    public async Task Protocol_activity_counts_nothing_with_no_caller_or_no_grant()
    {
        SeedActivity();

        Assert.All(Activity(await ActivityAsync(null)).Counts, c => Assert.Equal(0, c));
        Assert.All(Activity(await ActivityAsync(Guid.NewGuid())).Counts, c => Assert.Equal(0, c));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(721)]
    public async Task Protocol_activity_refuses_a_period_outside_1_to_720_hours(int hours)
    {
        var bad = Assert.IsType<BadRequestObjectResult>(await ActivityAsync(_instanceAuditor, hours));
        Assert.Contains("1 to 720", JsonSerializer.Serialize(bad.Value));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(720)]
    public async Task Protocol_activity_takes_the_ends_of_the_range(int hours)
    {
        Assert.Equal(hours, Activity(await ActivityAsync(_instanceAuditor, hours)).Hours);
    }
}
