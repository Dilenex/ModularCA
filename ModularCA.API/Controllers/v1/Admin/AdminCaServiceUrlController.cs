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
/// cert → CertificateAuthority map, enforce the caller's space fence, and audit-log the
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
    /// the caller's space fence for <paramref name="capability"/> admits the CA's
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
    /// space fence; an instance-wide caller sees all.
    /// </summary>
    [HttpGet]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(List<CaServiceUrlItem>), 200)]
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
    /// space fence, so the reply does not reveal whether the CA exists. The answer is
    /// <see cref="CaServiceUrlView"/>: <c>id</c>, <c>caCertificateId</c>, <c>publicBaseUrl</c>,
    /// <c>createdAt</c> and <c>updatedAt</c>.
    /// </summary>
    [HttpGet("{caCertificateId:guid}")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(CaServiceUrlView), 200)]
    public async Task<IActionResult> GetByCa(Guid caCertificateId)
    {
        // Space fence — 404 on mismatch to avoid existence oracles.
        var owningCa = await ResolveOwningCaAsync(caCertificateId, Capabilities.CertRevoke);
        if (owningCa == null)
            return NotFound();

        var entity = await caServiceUrlService.GetByCaCertificateIdAsync(caCertificateId);
        if (entity == null)
            return NotFound();
        return Ok(CaServiceUrlView.From(entity));
    }

    /// <summary>
    /// Sets a CA's public base URL, from which the CRL, OCSP and CA certificate addresses in the
    /// certificates it issues are made.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every certificate the CA issues from then on carries <c>{base}/crl/{label}</c>,
    /// <c>{base}/ocsp</c> and <c>{base}/ca/{label}</c>. The base must be an absolute http or
    /// https URL with a host; it may have a path, but no query, fragment or user name (400
    /// <c>MCA-REQ-008</c>). A trailing slash is dropped, and an empty or null value clears the
    /// URL. The CA is named by the id of its certificate.
    /// </para>
    /// <para>
    /// Needs <c>ca.manage</c> on the CA and a step-up token for <c>update-ca-service-url</c>,
    /// issued for the CA certificate's id, in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp: true</c> without one): whoever changes these addresses decides where
    /// relying parties look for revocation. 404 for an id that is not a CA certificate, and for a
    /// CA outside the spaces where the caller holds <c>ca.manage</c>. Refused with 503 unless the
    /// instance is in full mode.
    /// </para>
    /// <para>
    /// The answer is the stored setting, with <c>id</c>, <c>caCertificateId</c>,
    /// <c>publicBaseUrl</c>, <c>createdAt</c> and <c>updatedAt</c>. Writes a <c>CaUpdated</c> audit
    /// entry with the URL before and after.
    /// </para>
    /// </remarks>
    /// <param name="caCertificateId">The id of the CA's certificate.</param>
    /// <param name="request">The new public base URL.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{caCertificateId:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.UpdateCaServiceUrl, "caCertificateId")]
    [ProducesResponseType(typeof(CaServiceUrlView), 200)]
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

        return Ok(CaServiceUrlView.From(entity));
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
    [ProducesResponseType(204)]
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
    /// The CA's public base URL, for example <c>http://pki.example.com</c>. The CRL, OCSP and CA
    /// certificate paths are added to it in every certificate the CA issues. Null or empty clears
    /// it.
    /// </summary>
    public string? PublicBaseUrl { get; set; }
}

/// <summary>One CA's service URL configuration in the list of <c>GET /api/v1/admin/ca-service-urls</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="CaCertificateId">The id of the CA's certificate, which names the CA here.</param>
/// <param name="CaSubjectDN">The subject of the CA's certificate.</param>
/// <param name="CaSerial">The serial of the CA's certificate.</param>
/// <param name="PublicBaseUrl">The base from which the CRL, OCSP and CA certificate addresses are made; null when cleared.</param>
/// <param name="CreatedAt"/>
/// <param name="UpdatedAt"/>
public sealed record CaServiceUrlItem(
    Guid Id,
    Guid CaCertificateId,
    string? CaSubjectDN,
    string? CaSerial,
    string? PublicBaseUrl,
    DateTime CreatedAt,
    DateTime UpdatedAt);

/// <summary>
/// A CA's stored public base URL setting. Never the entity itself: the entity's CA certificate,
/// filled in when the request has already loaded that certificate, would carry its key material.
/// </summary>
/// <param name="Id">The setting's id.</param>
/// <param name="CaCertificateId">The id of the CA's certificate.</param>
/// <param name="PublicBaseUrl">The public base URL, or null when none is set.</param>
/// <param name="CreatedAt">When the setting was first stored.</param>
/// <param name="UpdatedAt">When it last changed.</param>
public sealed record CaServiceUrlView(Guid Id, Guid CaCertificateId, string? PublicBaseUrl, DateTime CreatedAt, DateTime UpdatedAt)
{
    /// <summary>The view of <paramref name="entity"/>.</summary>
    public static CaServiceUrlView From(Shared.Entities.CaServiceUrlEntity entity)
        => new(entity.Id, entity.CaCertificateId, entity.PublicBaseUrl, entity.CreatedAt, entity.UpdatedAt);
}
