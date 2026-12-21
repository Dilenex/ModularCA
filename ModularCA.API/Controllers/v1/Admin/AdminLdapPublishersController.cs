using System.ComponentModel.DataAnnotations;
using System.Net;
using System.DirectoryServices.Protocols;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Scheduler;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing per-CA LDAP publishing configurations.
/// Mutations require step-up MFA via <c>X-MFA-Token</c> and enforce the
/// standard space fence: the target CA must be inside the caller's
/// space fence.
/// </summary>
[ApiController]
[Route("api/v1/admin/authorities/{caId:guid}/ldap-publishers")]
[Authorize(Policy = "CaAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminLdapPublishersController(
    ModularCADbContext dbContext,
    ICurrentUserService currentUser,
    IAuditService audit,
    ILdapSecretProtector secretProtector,
    ILogger<AdminLdapPublishersController> logger) : ControllerBase
{
    /// <summary>
    /// Resolves <paramref name="caId"/> to its owning scope and verifies the caller
    /// has access. Returns the scope on success (its space is null for an instance CA), or null
    /// if the CA is missing, deleted or outside the caller's space fence.
    /// </summary>
    private async Task<CaScope?> ResolveAndFenceCaAsync(Guid caId)
    {
        var ca = await dbContext.CertificateAuthorities
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == caId);
        var fence = ModularCA.Auth.Authorization.SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CaManage);
        return ca != null && fence.Allows(ca.SpaceId) ? new CaScope(ca.SpaceId) : null;
    }

    /// <summary>A fenced CA's scope: its space, or null for an instance CA.</summary>
    private sealed record CaScope(Guid? SpaceId);

    /// <summary>
    /// Lists all LDAP publisher configurations for the specified CA. Enforces the space fence
    /// so callers in other spaces cannot enumerate another space's LDAP catalog.
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<LdapPublisherSummary>), 200)]
    public async Task<IActionResult> List(Guid caId)
    {
        if (await ResolveAndFenceCaAsync(caId) == null)
            return NotFound(new { error = "Certificate authority not found." });

        var publishers = await dbContext.LdapConfigurations
            .AsNoTracking()
            .Where(c => c.CertificateAuthorityId == caId)
            .OrderBy(c => c.Name)
            .Select(c => new
            {
                c.Id,
                c.Name,
                c.Enabled,
                c.Host,
                c.Port,
                c.UseSsl,
                c.BaseDn,
                c.PublishCACert,
                c.PublishCRL,
                c.PublishDelta,
                c.PublishUserCerts,
                c.UpdateInterval,
                c.LastUpdatedUtc,
                c.NextUpdateUtc,
                Password = "***"
            })
            .ToListAsync();

        return Ok(publishers);
    }

    /// <summary>
    /// Returns detail for a single LDAP publisher configuration. Enforces the space fence
    /// on the owning CA before returning any row.
    /// </summary>
    [HttpGet("{id:guid}")]
    [ProducesResponseType(typeof(LdapPublisherDetail), 200)]
    public async Task<IActionResult> Get(Guid caId, Guid id)
    {
        if (await ResolveAndFenceCaAsync(caId) == null)
            return NotFound(new { error = "LDAP publisher not found." });

        var cfg = await dbContext.LdapConfigurations
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == id && c.CertificateAuthorityId == caId);

        if (cfg == null)
            return NotFound(new { error = "LDAP publisher not found." });

        return Ok(new
        {
            cfg.Id,
            cfg.Name,
            cfg.Enabled,
            cfg.Host,
            cfg.Port,
            cfg.UseSsl,
            cfg.Username,
            cfg.BaseDn,
            cfg.PublishCACert,
            cfg.PublishCRL,
            cfg.PublishDelta,
            cfg.PublishUserCerts,
            cfg.UserDnTemplate,
            cfg.UpdateInterval,
            cfg.LastUpdatedUtc,
            cfg.NextUpdateUtc,
            Password = "***"
        });
    }

    /// <summary>
    /// Creates a new LDAP publisher configuration for the specified CA. Requires step-up MFA
    /// (<c>create-ldap-publisher</c>) and enforces the space fence on the
    /// target CA. Emits an audit event on both success and access-failure paths.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [RequireStepUp(StepUpOps.CreateLdapPublisher, "caId")]
    [ProducesResponseType(typeof(LdapPublisherCreatedResult), 201)]
    public async Task<IActionResult> Create(Guid caId, [FromBody] CreateLdapPublisherRequest request)
    {
        await currentUser.EnsureLoadedAsync();

        var resolvedSpaceId = await ResolveAndFenceCaAsync(caId);
        if (resolvedSpaceId == null)
        {
            await audit.LogAsync(
                AuditActionType.LdapPublisherCreated,
                currentUser.User?.Id,
                currentUser.User?.Username,
                "LdapConfiguration", null,
                new { CaId = caId, request.Name, request.Host, Reason = "ca-not-found-or-cross-space" },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                errorMessage: "Certificate authority not found or outside accessible spaces.",
                certificateAuthorityId: caId);
            return NotFound(new { error = "Certificate authority not found." });
        }

        var entity = new LdapConfigurationEntity
        {
            Id = Guid.NewGuid(),
            CertificateAuthorityId = caId,
            Name = request.Name,
            Host = request.Host,
            Port = request.Port,
            UseSsl = request.UseSsl,
            Username = request.Username ?? string.Empty,
            // Encrypted before it reaches the column. The API already masked it on read and kept
            // it out of the audit payload; the value itself was the one place it stayed in clear.
            Password = secretProtector.Protect(request.Password),
            BaseDn = request.BaseDn,
            PublishCACert = request.PublishCACert,
            PublishCRL = request.PublishCRL,
            PublishDelta = request.PublishDelta,
            PublishUserCerts = request.PublishUserCerts,
            UserDnTemplate = request.UserDnTemplate,
            UpdateInterval = request.UpdateInterval ?? string.Empty,
            Enabled = request.Enabled,
        };

        dbContext.LdapConfigurations.Add(entity);
        await dbContext.SaveChangesAsync();

        await audit.LogAsync(
            AuditActionType.LdapPublisherCreated,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "LdapConfiguration", entity.Id.ToString(),
            new { entity.Name, entity.Host, entity.Port, CaId = caId },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caId,
            spaceId: resolvedSpaceId.SpaceId);

        return CreatedAtAction(nameof(Get), new { caId, id = entity.Id }, new { entity.Id });
    }

    /// <summary>
    /// Changes an LDAP publisher of a CA.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Only the fields the body sets change; a <c>password</c> of <c>***</c>, the value reads
    /// show, keeps the stored one. Changing <c>host</c>, <c>port</c> or <c>useSsl</c> while a
    /// password is stored needs the password entered again (400), so the stored password never
    /// follows the publisher to a server the caller has just chosen.
    /// </para>
    /// <para>
    /// Needs <c>ca.manage</c> on the CA and a step-up token for <c>update-ldap-publisher</c>,
    /// issued for the publisher's id, in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp: true</c> without one). 404 for an unknown publisher, one of another CA,
    /// and a CA outside the spaces where the caller holds <c>ca.manage</c>. Refused with 503
    /// unless the instance is in full mode.
    /// </para>
    /// <para>
    /// Writes an <c>LdapPublisherUpdated</c> audit entry with the fields before and after and
    /// whether the password changed, never the password itself; a 404 is audited as failed. The
    /// answer is a <c>message</c>.
    /// </para>
    /// </remarks>
    /// <param name="caId">The CA.</param>
    /// <param name="id">The publisher's id.</param>
    /// <param name="request">The fields to change.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}")]
    [RequireStepUp(StepUpOps.UpdateLdapPublisher, "id")]
    [ProducesResponseType(typeof(LdapPublisherMessage), 200)]
    public async Task<IActionResult> Update(Guid caId, Guid id, [FromBody] UpdateLdapPublisherRequest request)
    {
        await currentUser.EnsureLoadedAsync();

        var resolvedSpaceId = await ResolveAndFenceCaAsync(caId);
        if (resolvedSpaceId == null)
        {
            await audit.LogAsync(
                AuditActionType.LdapPublisherUpdated,
                currentUser.User?.Id,
                currentUser.User?.Username,
                "LdapConfiguration", id.ToString(),
                new { CaId = caId, Reason = "ca-not-found-or-cross-space" },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                errorMessage: "Certificate authority not found or outside accessible spaces.",
                certificateAuthorityId: caId);
            return NotFound(new { error = "LDAP publisher not found." });
        }

        var entity = await dbContext.LdapConfigurations
            .FirstOrDefaultAsync(c => c.Id == id && c.CertificateAuthorityId == caId);

        if (entity == null)
        {
            await audit.LogAsync(
                AuditActionType.LdapPublisherUpdated,
                currentUser.User?.Id,
                currentUser.User?.Username,
                "LdapConfiguration", id.ToString(),
                new { CaId = caId, Reason = "publisher-not-found" },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                errorMessage: "LDAP publisher not found.",
                certificateAuthorityId: caId,
                spaceId: resolvedSpaceId.SpaceId);
            return NotFound(new { error = "LDAP publisher not found." });
        }

        // Snapshot fields BEFORE mutation for the audit "before" payload. Password is
        // intentionally excluded — never write secrets to audit, even at trace level.
        var before = new
        {
            entity.Name,
            entity.Host,
            entity.Port,
            entity.UseSsl,
            entity.Username,
            entity.BaseDn,
            entity.PublishCACert,
            entity.PublishCRL,
            entity.PublishDelta,
            entity.PublishUserCerts,
            entity.UserDnTemplate,
            entity.UpdateInterval,
            entity.Enabled,
        };

        // The stored bind password never follows the publisher to a server the caller just chose.
        var endpointChanged = (request.Host != null && !string.Equals(request.Host, entity.Host, StringComparison.OrdinalIgnoreCase))
                              || (request.Port.HasValue && request.Port.Value != entity.Port)
                              || (request.UseSsl.HasValue && request.UseSsl.Value != entity.UseSsl);
        if (endpointChanged && !string.IsNullOrEmpty(entity.Password) && (request.Password == null || request.Password == "***"))
            return BadRequest(new { error = "Re-enter the password when changing the server." });

        if (request.Name != null) entity.Name = request.Name;
        if (request.Host != null) entity.Host = request.Host;
        if (request.Port.HasValue) entity.Port = request.Port.Value;
        if (request.UseSsl.HasValue) entity.UseSsl = request.UseSsl.Value;
        if (request.Username != null) entity.Username = request.Username;
        if (request.Password != null && request.Password != "***")
            entity.Password = secretProtector.Protect(request.Password);
        if (request.BaseDn != null) entity.BaseDn = request.BaseDn;
        if (request.PublishCACert.HasValue) entity.PublishCACert = request.PublishCACert.Value;
        if (request.PublishCRL.HasValue) entity.PublishCRL = request.PublishCRL.Value;
        if (request.PublishDelta.HasValue) entity.PublishDelta = request.PublishDelta.Value;
        if (request.PublishUserCerts.HasValue) entity.PublishUserCerts = request.PublishUserCerts.Value;
        if (request.UserDnTemplate != null) entity.UserDnTemplate = request.UserDnTemplate;
        if (request.UpdateInterval != null) entity.UpdateInterval = request.UpdateInterval;
        if (request.Enabled.HasValue) entity.Enabled = request.Enabled.Value;

        var passwordRotated = request.Password != null && request.Password != "***";

        await dbContext.SaveChangesAsync();

        var after = new
        {
            entity.Name,
            entity.Host,
            entity.Port,
            entity.UseSsl,
            entity.Username,
            entity.BaseDn,
            entity.PublishCACert,
            entity.PublishCRL,
            entity.PublishDelta,
            entity.PublishUserCerts,
            entity.UserDnTemplate,
            entity.UpdateInterval,
            entity.Enabled,
        };

        await audit.LogAsync(
            AuditActionType.LdapPublisherUpdated,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "LdapConfiguration", entity.Id.ToString(),
            new { CaId = caId, PasswordRotated = passwordRotated, Before = before, After = after },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caId,
            spaceId: resolvedSpaceId.SpaceId);

        return Ok(new { message = "LDAP publisher updated." });
    }

    /// <summary>
    /// Deletes an LDAP publisher configuration. Requires step-up MFA
    /// (<c>delete-ldap-publisher</c>) and enforces the space fence.
    /// Audit emits identifying fields of the deleted resource on success, and access-failure
    /// payloads on cross-space or missing-publisher paths.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}")]
    [RequireStepUp(StepUpOps.DeleteLdapPublisher, "id")]
    [ProducesResponseType(typeof(LdapPublisherMessage), 200)]
    public async Task<IActionResult> Delete(Guid caId, Guid id)
    {
        await currentUser.EnsureLoadedAsync();

        var resolvedSpaceId = await ResolveAndFenceCaAsync(caId);
        if (resolvedSpaceId == null)
        {
            await audit.LogAsync(
                AuditActionType.LdapPublisherDeleted,
                currentUser.User?.Id,
                currentUser.User?.Username,
                "LdapConfiguration", id.ToString(),
                new { CaId = caId, Reason = "ca-not-found-or-cross-space" },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                errorMessage: "Certificate authority not found or outside accessible spaces.",
                certificateAuthorityId: caId);
            return NotFound(new { error = "LDAP publisher not found." });
        }

        var entity = await dbContext.LdapConfigurations
            .FirstOrDefaultAsync(c => c.Id == id && c.CertificateAuthorityId == caId);

        if (entity == null)
        {
            await audit.LogAsync(
                AuditActionType.LdapPublisherDeleted,
                currentUser.User?.Id,
                currentUser.User?.Username,
                "LdapConfiguration", id.ToString(),
                new { CaId = caId, Reason = "publisher-not-found" },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                errorMessage: "LDAP publisher not found.",
                certificateAuthorityId: caId,
                spaceId: resolvedSpaceId.SpaceId);
            return NotFound(new { error = "LDAP publisher not found." });
        }

        var deletedSnapshot = new
        {
            entity.Id,
            entity.Name,
            entity.Host,
            entity.Port,
            entity.BaseDn,
            entity.Enabled,
            CaId = caId,
        };

        dbContext.LdapConfigurations.Remove(entity);
        await dbContext.SaveChangesAsync();

        await audit.LogAsync(
            AuditActionType.LdapPublisherDeleted,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "LdapConfiguration", entity.Id.ToString(),
            deletedSnapshot,
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caId,
            spaceId: resolvedSpaceId.SpaceId);

        return Ok(new { message = "LDAP publisher deleted." });
    }

    /// <summary>
    /// Applies a batch of enable/disable/delete actions across several LDAP publishers belonging to
    /// one CA behind a SINGLE step-up token (<c>bulk-ldap-publisher</c>, bound to
    /// <c>caId</c>), so a multi-row selection on the Distribution page prompts for MFA exactly once
    /// instead of once per row. The space fence is enforced on the CA up front; each publisher row
    /// is resolved within that CA, and rows that are missing are skipped (not failed). The batch
    /// never aborts on a single error; a per-id summary is returned. A failed row carries a generic
    /// message and the correlation id under which its exception is logged, not the exception's
    /// message, which can name hosts and DNs.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("bulk")]
    [RequireStepUp(StepUpOps.BulkLdapPublisher, "caId")]
    public async Task<IActionResult> BulkUpdate(Guid caId, [FromBody] BulkLdapPublisherRequest request)
    {
        await currentUser.EnsureLoadedAsync();

        if (request?.Actions == null || request.Actions.Count == 0)
            return BadRequest(new { error = "At least one action is required." });

        var resolvedSpaceId = await ResolveAndFenceCaAsync(caId);
        if (resolvedSpaceId == null)
        {
            await audit.LogAsync(
                AuditActionType.LdapPublisherUpdated,
                currentUser.User?.Id, currentUser.User?.Username,
                "LdapConfiguration", null,
                new { CaId = caId, Reason = "ca-not-found-or-cross-space", Bulk = true },
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                errorMessage: "Certificate authority not found or outside accessible spaces.",
                certificateAuthorityId: caId);
            return NotFound(new { error = "Certificate authority not found." });
        }

        var results = new List<object>();
        int ok = 0, skipped = 0, failed = 0;

        foreach (var action in request.Actions)
        {
            var id = action.Id;
            var verb = (action.Action ?? string.Empty).Trim().ToLowerInvariant();

            if (verb != "enable" && verb != "disable" && verb != "delete")
            {
                results.Add(new { id, status = "invalid_action" });
                skipped++;
                continue;
            }

            var entity = await dbContext.LdapConfigurations
                .FirstOrDefaultAsync(c => c.Id == id && c.CertificateAuthorityId == caId);
            if (entity == null)
            {
                results.Add(new { id, status = "not_found" });
                skipped++;
                continue;
            }

            try
            {
                if (verb == "delete")
                {
                    var deletedSnapshot = new { entity.Id, entity.Name, entity.Host, entity.Port, entity.BaseDn, entity.Enabled, CaId = caId };
                    dbContext.LdapConfigurations.Remove(entity);
                    await dbContext.SaveChangesAsync();

                    await audit.LogAsync(
                        AuditActionType.LdapPublisherDeleted,
                        currentUser.User?.Id, currentUser.User?.Username,
                        "LdapConfiguration", id.ToString(),
                        new { Bulk = true, Deleted = deletedSnapshot },
                        HttpContext.Connection.RemoteIpAddress?.ToString(),
                        certificateAuthorityId: caId,
                        spaceId: resolvedSpaceId.SpaceId);
                }
                else
                {
                    var enabled = verb == "enable";
                    entity.Enabled = enabled;
                    await dbContext.SaveChangesAsync();

                    await audit.LogAsync(
                        AuditActionType.LdapPublisherUpdated,
                        currentUser.User?.Id, currentUser.User?.Username,
                        "LdapConfiguration", id.ToString(),
                        new { CaId = caId, Bulk = true, Enabled = enabled },
                        HttpContext.Connection.RemoteIpAddress?.ToString(),
                        certificateAuthorityId: caId,
                        spaceId: resolvedSpaceId.SpaceId);
                }

                results.Add(new { id, status = "ok" });
                ok++;
            }
            catch (Exception ex)
            {
                var correlationId = ModularCA.API.Middleware.CorrelationIdMiddleware.Of(HttpContext);
                Serilog.Log.Error(ex, "Bulk {Verb} of LDAP publisher {PublisherId} failed (correlationId={CorrelationId})", verb, id, correlationId);
                results.Add(new { id, status = "failed", error = $"The change failed. The server log has the cause under correlation id {correlationId}.", correlationId });
                failed++;
            }
        }

        return Ok(new { ok, skipped, failed, results });
    }

    /// <summary>
    /// Tests the LDAP connection for the specified publisher configuration. Enforces the
    /// space fence on the owning CA so callers cannot probe directories belonging to
    /// other spaces.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("{id:guid}/test")]
    [ProducesResponseType(typeof(LdapPublisherTestResult), 200)]
    public async Task<IActionResult> TestConnection(Guid caId, Guid id)
    {
        if (await ResolveAndFenceCaAsync(caId) == null)
            return NotFound(new { error = "LDAP publisher not found." });

        var cfg = await dbContext.LdapConfigurations
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == id && c.CertificateAuthorityId == caId);

        if (cfg == null)
            return NotFound(new { error = "LDAP publisher not found." });

        try
        {
            var options = new LdapScheduleOptions
            {
                LdapHost = cfg.Host,
                LdapPort = cfg.Port,
                // Carried so the test exercises the connection the publisher will actually make.
                // Without it this reported success for a cleartext bind while the row said TLS,
                // which is worse than not testing at all: it confirmed a configuration that was
                // never in effect.
                UseSsl = cfg.UseSsl,
                BaseDn = cfg.BaseDn,
                Username = cfg.Username,
                Password = secretProtector.Unprotect(cfg.Password),
                TaskId = cfg.Id,
            };

            using var connection = LdapPublishHelper.Connect(options, TimeSpan.FromSeconds(10), logger);
            var transport = cfg.UseSsl ? "LDAPS" : "cleartext LDAP";
            return Ok(new { success = true, message = $"LDAP bind successful to {cfg.Host}:{cfg.Port} over {transport}." });
        }
        catch (Exception ex)
        {
            // Do NOT include ex.Message in the response — even admin-only messages
            // can end up in browser history and leak internal DNs/server paths.
            Serilog.Log.Warning(ex, "LDAP publisher test connection failed for CA {CaId}, publisher {PublisherId} ({Host}:{Port})", caId, id, cfg.Host, cfg.Port);
            return Ok(new { success = false, message = "LDAP connection failed." });
        }
    }
}

/// <summary>Request DTO for creating an LDAP publisher configuration.</summary>
public class CreateLdapPublisherRequest
{
    /// <summary>Display name of the publisher.</summary>
    [Required, MaxLength(255)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Directory server host name or address.</summary>
    [Required, MaxLength(255)]
    public string Host { get; set; } = string.Empty;

    /// <summary>Directory server port; 389 by default.</summary>
    public int Port { get; set; } = 389;
    /// <summary>Whether to connect to the directory over SSL/TLS (LDAPS).</summary>
    public bool UseSsl { get; set; }

    /// <summary>Bind identity for the directory; null stores an empty value.</summary>
    [MaxLength(255)]
    public string? Username { get; set; }

    /// <summary>Bind password, stored encrypted and never returned.</summary>
    [MaxLength(512)]
    public string? Password { get; set; }

    /// <summary>DN of the entry whose <c>cACertificate</c>, <c>certificateRevocationList</c> and <c>deltaRevocationList</c> attributes are replaced.</summary>
    [Required, MaxLength(1024)]
    public string BaseDn { get; set; } = string.Empty;

    /// <summary>Whether the CA certificate is published.</summary>
    public bool PublishCACert { get; set; }
    /// <summary>Whether the full CRL is published.</summary>
    public bool PublishCRL { get; set; }
    /// <summary>Whether delta CRLs are published alongside the full CRL.</summary>
    public bool PublishDelta { get; set; }
    /// <summary>Whether recently issued end-entity certificates are published to user entries.</summary>
    public bool PublishUserCerts { get; set; }

    /// <summary>DN template for a user certificate's entry, with <c>{email}</c> and <c>{cn}</c> taken from the subject, e.g. <c>uid={email},ou=People,dc=example,dc=com</c>.</summary>
    [MaxLength(1024)]
    public string? UserDnTemplate { get; set; }

    /// <summary>Cron expression for publisher runs; empty or invalid means hourly.</summary>
    [MaxLength(100)]
    public string? UpdateInterval { get; set; }

    /// <summary>Whether the publisher runs.</summary>
    public bool Enabled { get; set; } = true;
}

/// <summary>Request DTO for updating an LDAP publisher configuration. Non-null fields are applied.</summary>
public class UpdateLdapPublisherRequest
{
    /// <summary>Display name of the publisher.</summary>
    [MaxLength(255)]
    public string? Name { get; set; }

    /// <summary>Directory server host name or address. Changing it while a password is stored needs the password re-entered.</summary>
    [MaxLength(255)]
    public string? Host { get; set; }

    /// <summary>Directory server port. Changing it while a password is stored needs the password re-entered.</summary>
    public int? Port { get; set; }
    /// <summary>Whether to connect over SSL/TLS (LDAPS). Changing it while a password is stored needs the password re-entered.</summary>
    public bool? UseSsl { get; set; }

    /// <summary>Bind identity for the directory.</summary>
    [MaxLength(255)]
    public string? Username { get; set; }

    /// <summary>New bind password, stored encrypted; null or <c>***</c> keeps the stored one.</summary>
    [MaxLength(512)]
    public string? Password { get; set; }

    /// <summary>DN of the entry whose <c>cACertificate</c>, <c>certificateRevocationList</c> and <c>deltaRevocationList</c> attributes are replaced.</summary>
    [MaxLength(1024)]
    public string? BaseDn { get; set; }

    /// <summary>Whether the CA certificate is published.</summary>
    public bool? PublishCACert { get; set; }
    /// <summary>Whether the full CRL is published.</summary>
    public bool? PublishCRL { get; set; }
    /// <summary>Whether delta CRLs are published alongside the full CRL.</summary>
    public bool? PublishDelta { get; set; }
    /// <summary>Whether recently issued end-entity certificates are published to user entries.</summary>
    public bool? PublishUserCerts { get; set; }

    /// <summary>DN template for a user certificate's entry, with <c>{email}</c> and <c>{cn}</c> taken from the subject.</summary>
    [MaxLength(1024)]
    public string? UserDnTemplate { get; set; }

    /// <summary>Cron expression for publisher runs; empty or invalid means hourly.</summary>
    [MaxLength(100)]
    public string? UpdateInterval { get; set; }

    /// <summary>Whether the publisher runs.</summary>
    public bool? Enabled { get; set; }
}

/// <summary>Request body for the bulk LDAP publisher action endpoint.</summary>
public class BulkLdapPublisherRequest
{
    /// <summary>The set of per-publisher actions to apply in this batch (all within the route's CA).</summary>
    public List<BulkLdapPublisherAction> Actions { get; set; } = new();
}

/// <summary>A single publisher action within a bulk LDAP request.</summary>
public class BulkLdapPublisherAction
{
    /// <summary>The LDAP publisher configuration id.</summary>
    public Guid Id { get; set; }

    /// <summary>One of <c>enable</c>, <c>disable</c>, or <c>delete</c> (case-insensitive).</summary>
    public string Action { get; set; } = string.Empty;
}

/// <summary>One LDAP publisher in a CA's publisher list. The password is shown as <c>***</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="Enabled"/>
/// <param name="Host"/>
/// <param name="Port"/>
/// <param name="UseSsl">Whether the publisher connects over LDAPS.</param>
/// <param name="BaseDn">The entry whose CA certificate and CRL attributes are replaced.</param>
/// <param name="PublishCACert"/>
/// <param name="PublishCRL"/>
/// <param name="PublishDelta">Whether delta CRLs are published alongside the full CRL.</param>
/// <param name="PublishUserCerts">Whether recently issued end-entity certificates are published to user entries.</param>
/// <param name="UpdateInterval">The cron expression for publisher runs; empty means hourly.</param>
/// <param name="LastUpdatedUtc"/>
/// <param name="NextUpdateUtc">When the publisher runs next.</param>
/// <param name="Password">Always <c>***</c>; the stored password is never sent.</param>
public sealed record LdapPublisherSummary(
    Guid Id,
    string? Name,
    bool Enabled,
    string Host,
    int Port,
    bool UseSsl,
    string BaseDn,
    bool PublishCACert,
    bool PublishCRL,
    bool PublishDelta,
    bool PublishUserCerts,
    string UpdateInterval,
    DateTime LastUpdatedUtc,
    DateTime NextUpdateUtc,
    string Password);

/// <summary>One LDAP publisher of a CA, with its bind identity and user DN template. The password is shown as <c>***</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="Enabled"/>
/// <param name="Host"/>
/// <param name="Port"/>
/// <param name="UseSsl">Whether the publisher connects over LDAPS.</param>
/// <param name="Username">The bind identity.</param>
/// <param name="BaseDn">The entry whose CA certificate and CRL attributes are replaced.</param>
/// <param name="PublishCACert"/>
/// <param name="PublishCRL"/>
/// <param name="PublishDelta">Whether delta CRLs are published alongside the full CRL.</param>
/// <param name="PublishUserCerts">Whether recently issued end-entity certificates are published to user entries.</param>
/// <param name="UserDnTemplate">The DN template for a user certificate's entry, with <c>{email}</c> and <c>{cn}</c>.</param>
/// <param name="UpdateInterval">The cron expression for publisher runs; empty means hourly.</param>
/// <param name="LastUpdatedUtc"/>
/// <param name="NextUpdateUtc">When the publisher runs next.</param>
/// <param name="Password">Always <c>***</c>; the stored password is never sent.</param>
public sealed record LdapPublisherDetail(
    Guid Id,
    string? Name,
    bool Enabled,
    string Host,
    int Port,
    bool UseSsl,
    string Username,
    string BaseDn,
    bool PublishCACert,
    bool PublishCRL,
    bool PublishDelta,
    bool PublishUserCerts,
    string? UserDnTemplate,
    string UpdateInterval,
    DateTime LastUpdatedUtc,
    DateTime NextUpdateUtc,
    string Password);

/// <summary>The id of an LDAP publisher just created.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record LdapPublisherCreatedResult(Guid Id);

/// <summary>A confirmation message from an LDAP publisher change.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record LdapPublisherMessage(string Message);

/// <summary>The outcome of an LDAP publisher's connection test.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Success">Whether the bind succeeded.</param>
/// <param name="Message">What happened; a failure carries no server detail, which goes to the server log.</param>
public sealed record LdapPublisherTestResult(bool Success, string Message);
