using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// An audit row written by a signed-in administrator names them. The current-user service holds
/// only the caller's id until <see cref="ICurrentUserService.EnsureLoadedAsync"/> loads the
/// account, and an action that passed <c>User?.Id</c> and <c>User?.Username</c> without loading
/// it wrote both as null, which the audit service records as the actor <c>system</c>, beside the
/// browser's address.
/// </summary>
public sealed class AuditActorTests
{
    private static AuditDbContext NewAuditDb()
        => new(new DbContextOptionsBuilder<AuditDbContext>().UseInMemoryDatabase($"audit-{Guid.NewGuid():N}").Options);

    /// <summary>
    /// Adding and removing an extended key usage in the OID catalog, through the real policy set
    /// and the action, with the real audit service: both rows name the administrator.
    /// </summary>
    [Fact]
    public async Task The_oid_catalog_rows_name_the_administrator_not_system()
    {
        var w = new World();
        var audit = NewAuditDb();
        w.Services[typeof(IAuditService)] = new AuditService(NullLogger<AuditService>.Instance, audit);
        var admin = w.User("oid-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.CreateOidOptionRequest"))!;
        request.GetType().GetProperty("Oid")!.SetValue(request, "1.3.6.1.4.1.66874.9.1");
        request.GetType().GetProperty("FriendlyName")!.SetValue(request, "auditActorTest");

        var (created, _) = await SendAsync(w, admin, Send("POST", "Admin.AdminOidController", "Create", "/api/v1/admin/oid-options", ("request", request)));
        var (deleted, _) = await SendAsync(w, admin, Send("DELETE", "Admin.AdminOidController", "Delete", "/api/v1/admin/oid-options/1.3.6.1.4.1.66874.9.1", ("oid", "1.3.6.1.4.1.66874.9.1")));

        Assert.Equal(201, created);
        Assert.Equal(204, deleted);
        var rows = await audit.AuditLogs.AsNoTracking().Where(a => a.ActionType == AuditActionType.OidOptionCreated || a.ActionType == AuditActionType.OidOptionDeleted).ToListAsync();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, r => Assert.Equal("oid-admin", r.ActorUsername));
        Assert.All(rows, r => Assert.Equal(admin, r.ActorUserId));
    }

    /// <summary>
    /// What the audit service does with a row that names no actor at all: it records the actor
    /// <c>system</c>. This is how a user's request came to read as the system's.
    /// </summary>
    [Fact]
    public async Task A_row_with_neither_actor_id_nor_name_is_recorded_as_system()
    {
        var audit = NewAuditDb();

        await new AuditService(NullLogger<AuditService>.Instance, audit)
            .LogAsync(AuditActionType.BackupListed, null, null, "Backup", sourceIp: "203.0.113.7");

        var row = await audit.AuditLogs.AsNoTracking().SingleAsync();
        Assert.Equal("system", row.ActorUsername);
        Assert.Null(row.ActorUserId);
        Assert.Equal("203.0.113.7", row.SourceIp);
    }

    /// <summary>
    /// Listing the backups names the administrator who listed them: <c>ListBackups</c> loads the
    /// signed-in user before it writes <c>BackupListed</c>.
    /// </summary>
    [Fact]
    public async Task Listing_the_backups_names_the_administrator_not_system()
    {
        using var dir = new TempDirectory();
        File.WriteAllBytes(Path.Combine(dir.Path, "modularca-backup-20261201-000000.zip"), [1]);
        var userId = Guid.NewGuid();
        var audit = new ActorAudit();
        var config = new SystemConfig();
        config.Backup.OutputPath = dir.Path;
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminBackupController");
        var ctor = type.GetConstructors().Single();
        object?[] available = [config, audit, new UnloadedUser(userId, "backup-admin")];
        var controller = ctor.Invoke(ctor.GetParameters()
            .Select(p => available.FirstOrDefault(a => a != null && p.ParameterType.IsInstanceOfType(a)))
            .ToArray());
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", userId.ToString())], "test")) };
        http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.7");
        type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!.SetValue(controller, new ControllerContext { HttpContext = http });

        Assert.IsType<OkObjectResult>(await (Task<IActionResult>)type.GetMethod("ListBackups")!.Invoke(controller, [])!);

        var row = Assert.Single(audit.Rows, r => r.Action == AuditActionType.BackupListed);
        Assert.Equal(userId, row.UserId);
        Assert.Equal("backup-admin", row.Username);
    }

    /// <summary>A current-user service that knows the account only once it is loaded, as the real one does.</summary>
    private sealed class UnloadedUser(Guid id, string username) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; private set; }
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync()
        {
            User ??= new UserEntity { Id = id, Username = username };
            return Task.CompletedTask;
        }
    }

    /// <summary>Records each row's action and actor.</summary>
    private sealed class ActorAudit : IAuditService
    {
        public List<(string Action, Guid? UserId, string? Username)> Rows { get; } = [];

        public Task LogAsync(string actionType, Guid? actorUserId, string? actorUsername, string? targetEntityType = null,
            string? targetEntityId = null, object? details = null, string? sourceIp = null, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null)
        {
            Rows.Add((actionType, actorUserId, actorUsername));
            return Task.CompletedTask;
        }
    }

    private sealed class TempDirectory : IDisposable
    {
        public string Path { get; } = Directory.CreateDirectory(System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"mca-audit-actor-{Guid.NewGuid():N}")).FullName;
        public void Dispose() { try { Directory.Delete(Path, recursive: true); } catch (IOException) { } }
    }
}
