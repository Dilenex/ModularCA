using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The queries added for the Audit Logs and Notifications pages, as PostgreSQL runs them. The
/// in-memory provider evaluates the predicates in C#; here they are translated to SQL: the space
/// filter of the protocol and request audit lists and of the protocol activity counts (the row's
/// stamped space, its CA id among the space's CAs, or a legacy row's label among theirs, with the
/// caller's fence after it), and the password expiry scan with its notification log. Opt-in
/// through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Five)]
public sealed class PostgresProtocolAuditSpaceTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminAuditController";

    private sealed class Caller(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User => null;
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class GroupAuthStub(List<Guid> caIds, bool system) : ICaGroupAuthorizationService
    {
        public Task<bool> HasSystemCapabilityAsync(Guid userId, string capability) => Task.FromResult(system);
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability) => Task.FromResult(caIds);
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability, Guid? spaceId) => Task.FromResult(caIds);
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

    private static object Controller(ModularCADbContext db, AuditDbContext audit, ICaGroupAuthorizationService auth) =>
        Activator.CreateInstance(ApiAssembly.TypeNamed(ControllerName), db, auth, new Caller(Guid.NewGuid()), audit, null)!;

    private static async Task<JsonElement> Json(Task<IActionResult> call)
    {
        var ok = Assert.IsType<OkObjectResult>(await call);
        return JsonSerializer.SerializeToElement(ok.Value, JsonSerializerOptions.Web);
    }

    private static Task<IActionResult> Call(object controller, string action, params object?[] args)
        => (Task<IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, args)!;

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_space_filter_of_the_protocol_lists_and_counts_translates_to_sql_and_keeps_to_the_fence()
    {
        await using var f = await OwnershipFixture.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!, OwnershipLayout.Fresh);
        await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseNpgsql(f.RuntimeConnectionString(f.App, f.AppDatabase)).Options);
        await using var audit = new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>()
            .UseNpgsql(f.RuntimeConnectionString(f.Audit, f.AuditDatabase)).Options);

        var a = await PostgresCaFixture.SeedCaAsync(db, "space-audit-a");
        var b = await PostgresCaFixture.SeedCaAsync(db, "space-audit-b");
        var spaceA = (await db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == a.CaId)).SpaceId!.Value;
        var spaceB = (await db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == b.CaId)).SpaceId!.Value;

        var byIdA = new AuditEstEntity { Operation = "simpleenroll", CertificateAuthorityId = a.CaId };
        var legacyA = new AuditEstEntity { Operation = "simpleenroll", CaLabel = "space-audit-a" };
        var stampedA = new AuditEstEntity { Operation = "simpleenroll", TenantId = spaceA };
        var byIdB = new AuditEstEntity { Operation = "simpleenroll", CertificateAuthorityId = b.CaId };
        var systemRow = new AuditEstEntity { Operation = "simpleenroll" };
        audit.AuditEst.AddRange(byIdA, legacyA, stampedA, byIdB, systemRow);
        audit.AuditNetwork.AddRange(
            new AuditNetworkEntity { SourceIp = "192.0.2.1", CertificateAuthorityId = a.CaId },
            new AuditNetworkEntity { SourceIp = "192.0.2.2", CertificateAuthorityId = b.CaId });
        await audit.SaveChangesAsync();
        audit.ChangeTracker.Clear();

        var instance = Controller(db, audit, new GroupAuthStub([], system: true));
        var ids = (await Json(Call(instance, "GetEstAudit", null, null, null, 1, 50, spaceA))).GetProperty("items").EnumerateArray()
            .Select(i => i.GetProperty("id").GetGuid()).Order().ToList();
        Assert.Equal(new[] { byIdA.Id, legacyA.Id, stampedA.Id }.Order(), ids);
        Assert.Equal(1, (await Json(Call(instance, "GetEstAudit", null, null, null, 1, 50, spaceB))).GetProperty("total").GetInt32());
        Assert.Equal(1, (await Json(Call(instance, "GetNetworkAudit", null, null, null, null, 1, 50, spaceA))).GetProperty("total").GetInt32());
        Assert.Equal(3, (await Json(Call(instance, "GetProtocolActivity", 24, spaceA))).GetProperty("est").GetInt32());

        var auditorOfA = Controller(db, audit, new GroupAuthStub([a.CaId], system: false));
        Assert.Equal(0, (await Json(Call(auditorOfA, "GetEstAudit", null, null, null, 1, 50, spaceB))).GetProperty("total").GetInt32());
        Assert.Equal(2, (await Json(Call(auditorOfA, "GetEstAudit", null, null, null, 1, 50, spaceA))).GetProperty("total").GetInt32());
        Assert.Equal(0, (await Json(Call(auditorOfA, "GetProtocolActivity", 24, spaceB))).GetProperty("est").GetInt32());
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_password_expiry_scan_translates_to_sql_and_logs_each_stage_once()
    {
        await using var f = await OwnershipFixture.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!, OwnershipLayout.Fresh);
        await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseNpgsql(f.RuntimeConnectionString(f.App, f.AppDatabase)).Options);

        var now = DateTime.UtcNow;
        var policy = await db.PasswordPolicies.FirstOrDefaultAsync();
        if (policy == null)
            db.PasswordPolicies.Add(policy = new PasswordPolicyEntity());
        policy.MaxAgeDays = 90;
        UserEntity Account(string name, DateTime expires, PasswordSource source = PasswordSource.Local) => new()
        {
            Id = Guid.NewGuid(), Username = name, Email = $"{name}@corp.example.test", PasswordHash = "hash", PasswordSource = source,
            PasswordExpirationDate = expires, IsActive = true,
        };
        db.Users.AddRange(Account("pg-expiring", now.AddDays(5)), Account("pg-directory", now.AddDays(5), PasswordSource.Directory), Account("pg-later", now.AddDays(40)));
        await db.SaveChangesAsync();

        var config = new SystemConfig();
        config.CertExpiryNotification.Enabled = true;
        var sp = new ServiceCollection().BuildServiceProvider();
        var sent = new List<string>();
        var job = new CertExpiryNotificationJob(sp, db, new Recording(sent), new RecordingAlertService(), config, NullLogger<CertExpiryNotificationJob>.Instance,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test"));

        Assert.Equal(1, await job.ProcessPasswordExpiryAsync(CancellationToken.None));
        Assert.Equal(0, await job.ProcessPasswordExpiryAsync(CancellationToken.None));
        Assert.Equal(["pg-expiring"], sent);
        Assert.Equal(new[] { "PasswordExpiring_14d", "PasswordExpiring_7d" }.Order(),
            (await db.NotificationLogs.AsNoTracking().Where(n => n.EventType.StartsWith("PasswordExpiring_")).Select(n => n.EventType).ToListAsync()).Order());
    }

    private sealed class Recording(List<string> sent) : NoopNotificationService
    {
        public override Task NotifyPasswordExpiringAsync(string username, string email, DateTime expiresAtUtc, DateTime nowUtc)
        {
            sent.Add(username);
            return Task.CompletedTask;
        }
    }
}
