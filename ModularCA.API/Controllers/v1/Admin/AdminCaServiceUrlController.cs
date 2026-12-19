using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing the per-CA public base URL. CDP, OCSP, and AIA endpoints are
/// always auto-generated from the base URL at cert-build time; no per-field overrides are stored.
/// CreateOrUpdate/Delete/GetByCa resolve the owning CA through the
/// cert → CertificateAuthority map, enforce the caller's <see cref="SpaceFence"/>, and audit-log the
/// before/after <c>PublicBaseUrl</c> on every change. Reads need <c>cert.revoke</c> (the
/// <c>CaOperator</c> policy), changes <c>ca.manage</c> (the <c>CaAdmin</c> policy).
/// </summary>
[ApiController]
[Route("api/v1/admin/ca-service-urls")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminCaServiceUrlController(
    ICaServiceUrlService caServiceUrlService,
    ICertificateStore certStore,
    ModularCADbContext db,
    IAuditService audit,
    ICurrentUserService currentUser) : ControllerBase
{
    /// <summary>
    /// Resolves the CA owning a given CA-certificate id and verifies that
    /// the caller's <see cref="SpaceFence"/> for <paramref name="capability"/> admits the CA's
    /// scope. Returns the CA entity (for audit-log enrichment) when access is granted, or null on
    /// deny or for a deleted CA.
    /// </summary>
    private async Task<Shared.Entities.CertificateAuthorityEntity?> ResolveOwningCaAsync(Guid caCertificateId, string capability)
    {
        var ca = await db.CertificateAuthorities
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == caCertificateId);
        return ca != null && SpaceFence.From(HttpContext, capability).Allows(ca.SpaceId) ? ca : null;
    }

    /// <summary>
    /// Returns the CA service URL configurations of the CAs inside the caller's
    /// <see cref="SpaceFence"/>; an instance-wide caller sees all.
    /// </summary>
    [HttpGet]
    [Authorize(Policy = "CaOperator")]
    public async Task<IActionResult> GetAll()
    {
        var all = await caServiceUrlService.GetAllAsync();

        var fence = SpaceFence.From(HttpContext, Capabilities.CertRevoke);
        if (!fence.InstanceWide)
        {
            var accessibleCaCertIds = await db.CertificateAuthorities
                .Where(fence.Predicate<Shared.Entities.CertificateAuthorityEntity>(ca => ca.SpaceId))
                .Where(ca => ca.CertificateId != null)
                .Select(ca => ca.CertificateId!.Value)
                .ToListAsync();
            var accessibleCaCertIdSet = new HashSet<Guid>(accessibleCaCertIds);
            all = all.Where(s => accessibleCaCertIdSet.Contains(s.CaCertificateId)).ToList();
        }

        return Ok(all.Select(s => new
        {
            s.Id,
            s.CaCertificateId,
            CaSubjectDN = s.CaCertificate?.SubjectDN,
            CaSerial = s.CaCertificate?.SerialNumber,
            s.PublicBaseUrl,
            s.CreatedAt,
            s.UpdatedAt
        }));
    }

    /// <summary>
    /// The service URL configuration of one CA, keyed by the id of the CA's certificate. Answers 404
    /// both when no configuration exists and when the CA lies outside the caller's
    /// <see cref="SpaceFence"/>, so the reply does not reveal whether the CA exists.
    /// </summary>
    [HttpGet("{caCertificateId:guid}")]
    [Authorize(Policy = "CaOperator")]
    public async Task<IActionResult> GetByCa(Guid caCertificateId)
    {
        // Space fence — 404 on mismatch to avoid existence oracles.
        var owningCa = await ResolveOwningCaAsync(caCertificateId, Capabilities.CertRevoke);
        if (owningCa == null)
            return NotFound();

        var entity = await caServiceUrlService.GetByCaCertificateIdAsync(caCertificateId);
        if (entity == null)
            return NotFound();
        return Ok(entity);
    }

    /// <summary>
    /// Creates or updates the per-CA public base URL used to derive CDP, OCSP, and AIA
    /// endpoints embedded in every issued certificate. Step-up MFA is required because
    /// redirecting these URLs is a classic certificate-poisoning vector. A URL that is not an
    /// absolute http or https URL with a host, or that has a query, fragment or user name, is
    /// refused with 400 (<see cref="ModularCA.Shared.Errors.ErrorCodes.PublicBaseUrlInvalid"/>).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{caCertificateId:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.UpdateCaServiceUrl, "caCertificateId")]
    public async Task<IActionResult> CreateOrUpdate(Guid caCertificateId, [FromBody] CaServiceUrlRequest request)
    {
        var cert = await certStore.GetCertificateByIdAsync(caCertificateId);
        if (cert == null || !cert.IsCA)
            return NotFound("CA certificate not found.");

        // Resolve the owning CA and enforce space access before
        // the write lands. A compromised or over-delegated SystemOperator can no
        // longer redirect another space's AIA/CDP/OCSP URLs.
        var owningCa = await ResolveOwningCaAsync(caCertificateId, Capabilities.CaManage);
        if (owningCa == null)
            return NotFound();

        if (ModularCA.Shared.Utils.PublicBaseUrlRules.Error(request.PublicBaseUrl) is string invalid)
            return BadRequest(new { error = invalid, code = ModularCA.Shared.Errors.ErrorCodes.PublicBaseUrlInvalid });

        // Capture before/after state for the audit emission.
        var existing = await caServiceUrlService.GetByCaCertificateIdAsync(caCertificateId);
        var previousBaseUrl = existing?.PublicBaseUrl;

        var entity = await caServiceUrlService.CreateOrUpdateAsync(
            caCertificateId,
            request.PublicBaseUrl);

        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(AuditActionType.CaUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "CaServiceUrl", caCertificateId.ToString(),
            new { Before = previousBaseUrl, After = request.PublicBaseUrl, Field = "PublicBaseUrl" },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: owningCa.Id, spaceId: owningCa.SpaceId);

        return Ok(entity);
    }

    /// <summary>
    /// Clears the per-CA public base URL configuration. Step-up MFA is required because
    /// removing the configured URL forces fall-back behavior that could be redirected
    /// elsewhere — a certificate-poisoning vector for CDP/AIA/OCSP lookups.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{caCertificateId:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.DeleteCaServiceUrl, "caCertificateId")]
    public async Task<IActionResult> Delete(Guid caCertificateId)
    {
        // Space fence.
        var owningCa = await ResolveOwningCaAsync(caCertificateId, Capabilities.CaManage);
        if (owningCa == null)
            return NotFound();

        // Capture the previous URL for audit purposes.
        var existing = await caServiceUrlService.GetByCaCertificateIdAsync(caCertificateId);
        var previousBaseUrl = existing?.PublicBaseUrl;

        var deleted = await caServiceUrlService.DeleteAsync(caCertificateId);
        if (!deleted)
            return NotFound();

        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(AuditActionType.CaUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "CaServiceUrl", caCertificateId.ToString(),
            new { Before = previousBaseUrl, After = (string?)null, Field = "PublicBaseUrl", Action = "Deleted" },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: owningCa.Id, spaceId: owningCa.SpaceId);

        return NoContent();
    }
}

/// <summary>Request body for setting a CA's public base URL.</summary>
public class CaServiceUrlRequest
{
    /// <summary>
    /// Per-CA public base URL (e.g. <c>http://path2.ca.example.com</c>). The certificate builder
    /// appends the standard short-URL paths at issuance time to produce the CDP, OCSP, and AIA
    /// endpoints embedded in every certificate. Null or empty clears the configuration.
    /// </summary>
    public string? PublicBaseUrl { get; set; }
}
