using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.CertificateTemplates;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for certificate templates: a CA, signing profile, cert profile and optional
/// request profile under one name, which Windows autoenrollment offers and issues from.
/// </summary>
/// <remarks>
/// A template belongs to its CA. A caller with <c>ca.manage</c> on that CA reads and manages it;
/// moving it to another CA needs the capability on both. Lists and reads are fenced to the CAs
/// the caller manages (a template outside them is not found), and a system operator, who holds
/// <c>ca.manage</c> at system scope, manages every CA's templates as before. The writes carry a
/// plain <c>[Authorize]</c> with <see cref="RequireCaCapabilityAttribute"/>: the class carries
/// no CA-scoped policy, which would fail closed on a body-targeted write.
/// </remarks>
[ApiController]
[Route("api/v1/admin/templates")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminCertificateTemplateController(
    CertificateTemplateService templateService,
    IAuditService audit,
    ICurrentUserService currentUser,
    ICaGroupAuthorizationService authorization) : ControllerBase
{
    /// <summary>
    /// Returns the certificate templates of the CAs the caller holds <c>ca.manage</c> on, with
    /// resolved CA and profile names; every template for a system operator.
    /// </summary>
    /// <param name="caId">Optional: only templates issued by this CA (the console's scope).</param>
    /// <param name="spaceId">Optional: only templates issued by CAs of this space. The pre-0.4.0 <c>tenantId</c> is refused (400).</param>
    [HttpGet]
    [RefuseQueryKey("tenantId", "spaceId")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.AnyCa)]
    public async Task<IActionResult> GetAll([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        var (allowed, visible) = await VisibleCaIdsAsync();
        if (!allowed) return Ok(Array.Empty<CertificateTemplateDto>());
        var templates = await templateService.GetAllAsync(caId, spaceId, visible);
        return Ok(templates);
    }

    /// <summary>
    /// Retrieves a single certificate template by its GUID. A template of a CA the caller does not
    /// manage is not found (404).
    /// </summary>
    [HttpGet("{id}")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.AnyCa)]
    public async Task<IActionResult> GetById(Guid id)
    {
        var template = await templateService.GetByIdAsync(id);
        if (template == null || !await MayManageAsync(template.CaId))
            return NotFound(new { message = "Certificate template not found" });
        return Ok(template);
    }

    /// <summary>
    /// Retrieves a single certificate template by its unique name, as protocol clients name it. A
    /// template of a CA the caller does not manage is not found (404).
    /// </summary>
    [HttpGet("by-name/{name}")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.AnyCa)]
    public async Task<IActionResult> GetByName(string name)
    {
        var template = await templateService.GetByNameAsync(name);
        if (template == null || !await MayManageAsync(template.CaId))
            return NotFound(new { message = "Certificate template not found" });
        return Ok(template);
    }

    /// <summary>
    /// Creates a certificate template on a CA the caller holds <c>ca.manage</c> on (403
    /// otherwise). It is offered to Windows as soon as it is enabled. Refused with 400 when the
    /// signing profile does not issue from the CA, the certificate profile is outside the CA's
    /// scope, a CA profile or an infrastructure profile, the request profile is bound to another
    /// CA, the OID is unusable, or <c>offerToWindows</c> is false on an enabled template
    /// (<c>MCA-CFG-038</c>). Requires step-up MFA via the X-MFA-Token header.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "request.CaId")]
    [RequireStepUp(StepUpOps.CreateCertificateTemplate)]
    public async Task<IActionResult> Create([FromBody] CreateCertificateTemplateRequest request)
    {
        CertificateTemplateDto result;
        try
        {
            result = await templateService.CreateAsync(request);
        }
        catch (ArgumentException ex)
        {
            return Refused(ex);
        }
        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync("CertificateTemplateCreated", currentUser.User?.Id, currentUser.User?.Username,
            "CertificateTemplate", result.Id.ToString(), new { request.Name },
            HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: result.CaId);
        return CreatedAtAction(nameof(GetById), new { id = result.Id }, result);
    }

    /// <summary>
    /// Updates a certificate template. Needs <c>ca.manage</c> on the template's CA and, when the
    /// request names another, on that CA too (403 otherwise). The template keeps its OID unless
    /// the request names one; a change to what it issues raises its minor version
    /// (<see cref="CertificateTemplateService.UpdateAsync"/>). Refused with 400 as on create.
    /// Requires step-up MFA via the X-MFA-Token header.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id}")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.CertificateTemplate, "id")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "request.CaId")]
    [RequireStepUp(StepUpOps.UpdateCertificateTemplate, "id")]
    public async Task<IActionResult> Update(Guid id, [FromBody] UpdateCertificateTemplateRequest request)
    {
        CertificateTemplateDto result;
        try
        {
            result = await templateService.UpdateAsync(id, request);
        }
        catch (KeyNotFoundException)
        {
            return NotFound(new { message = "Certificate template not found" });
        }
        catch (ArgumentException ex)
        {
            return Refused(ex);
        }
        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync("CertificateTemplateUpdated", currentUser.User?.Id, currentUser.User?.Username,
            "CertificateTemplate", id.ToString(), request,
            HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: result.CaId);
        return Ok(result);
    }

    /// <summary>
    /// Deletes a certificate template of a CA the caller holds <c>ca.manage</c> on (403 otherwise).
    /// Requires step-up MFA via the X-MFA-Token header.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id}")]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.CertificateTemplate, "id")]
    [RequireStepUp(StepUpOps.DeleteCertificateTemplate, "id")]
    public async Task<IActionResult> Delete(Guid id)
    {
        var caId = await templateService.CaOfAsync(id);
        var deleted = await templateService.DeleteAsync(id);
        if (!deleted)
            return NotFound(new { message = "Certificate template not found" });
        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync("CertificateTemplateDeleted", currentUser.User?.Id, currentUser.User?.Username,
            "CertificateTemplate", id.ToString(), sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: caId);
        return NoContent();
    }

    /// <summary>The 400 for a refused template, with its error code when it has one.</summary>
    private BadRequestObjectResult Refused(ArgumentException ex)
        => BadRequest(new { message = ex.Message, error = ex.Message, code = (ex as CertificateTemplateRefusedException)?.Code });

    /// <summary>
    /// The CAs whose templates the caller may see: null for every CA (a system administrator,
    /// or <c>ca.manage</c> at system scope), else the CAs they hold <c>ca.manage</c> on.
    /// <c>Allowed</c> is false when the caller is unknown.
    /// </summary>
    private async Task<(bool Allowed, IReadOnlyCollection<Guid>? Visible)> VisibleCaIdsAsync()
    {
        if (currentUser.UserId is not Guid userId) return (false, null);
        if (await authorization.IsSystemAdminAsync(userId) || await authorization.HasSystemCapabilityAsync(userId, Capabilities.CaManage))
            return (true, null);
        return (true, await authorization.GetAccessibleCaIdsAsync(userId, Capabilities.CaManage));
    }

    /// <summary>Whether the caller holds <c>ca.manage</c> on <paramref name="caId"/>.</summary>
    private async Task<bool> MayManageAsync(Guid caId)
        => currentUser.UserId is Guid userId && await authorization.HasCaCapabilityAsync(userId, caId, Capabilities.CaManage);
}
