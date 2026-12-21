using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Net.Http.Headers;
using ModularCA.API.Filters;
using ModularCA.API.Startup;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services.Updates;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// The console's software update: upload a signed release package to stage it, discard it, and
/// ask the host helper to install it. The service only stages and asks; the helper, a root
/// systemd unit on the host, installs. A package is checked against the release key built into
/// this binary and no other. System administrators only; every change takes step-up MFA and is
/// recorded in the audit log.
/// </summary>
[ApiController]
[Route("api/v1/admin/update")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminUpdateController(
    SoftwareUpdateService updates,
    IAuditService audit,
    ICurrentUserService currentUser) : ControllerBase
{
    /// <summary>The multipart part that carries the package.</summary>
    public const string PackagePart = "package";

    private readonly SoftwareUpdateService _updates = updates;
    private readonly IAuditService _audit = audit;
    private readonly ICurrentUserService _currentUser = currentUser;

    /// <summary>
    /// The running version, whether the console may apply an update here and why not, the staged
    /// package, a request waiting for the helper, and the helper's last result. A result not yet
    /// in the audit log is recorded first.
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(SoftwareUpdateStatus), 200)]
    public async Task<IActionResult> GetStatus(CancellationToken cancellationToken)
    {
        await _updates.ReportResultOnceAsync(_audit, cancellationToken);
        return Ok(_updates.Status());
    }

    /// <summary>
    /// Uploads a signed package (multipart, one part named <c>package</c>) and stages it in place
    /// of any staged before. The body is streamed to a file in <c>updates/</c>, never held in
    /// memory, and refused past the cap. The package is staged only when its signature holds under
    /// the built-in release key, the archive matches its signed trailer, and its signed version is
    /// newer than the running one. A refusal says which check failed and keeps nothing.
    /// Form binding is off, so the body reaches this action unread.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("upload")]
    [RequireStepUp(StepUpOps.StageUpdate)]
    [RequestSizeLimit(SoftwareUpdateService.MaxUploadRequestBytes)]
    [DisableFormValueModelBinding]
    [ProducesResponseType(typeof(StagedUpdate), 200)]
    public async Task<IActionResult> Upload(CancellationToken cancellationToken)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        var actor = _currentUser.User.Username;

        if (!MediaTypeHeaderValue.TryParse(Request.ContentType, out var mediaType)
            || !mediaType.MediaType.Equals("multipart/form-data", StringComparison.OrdinalIgnoreCase)
            || HeaderUtilities.RemoveQuotes(mediaType.Boundary).Value is not { Length: > 0 and <= 200 } boundary)
            return await Refused(new UpdateRefusal(UpdateRefusalCodes.BadUpload, "The upload must be a multipart form with the package in a part named \"package\"."), null);

        if (Request.ContentLength is { } incoming && _updates.CheckFreeSpace(incoming) is { } space)
            return await Refused(space, null);

        var area = _updates.BeginUpload();
        if (area == null)
            return await Refused(new UpdateRefusal(UpdateRefusalCodes.UpdatesUnavailable, "The updates directory is missing or cannot be written by the service, so nothing can be staged."), null);

        string? uploadedName = null;
        try
        {
            var reader = new MultipartReader(boundary, Request.Body);
            var seen = false;
            MultipartSection? section;
            while ((section = await reader.ReadNextSectionAsync(cancellationToken)) != null)
            {
                if (!ContentDispositionHeaderValue.TryParse(section.ContentDisposition, out var disposition)
                    || !disposition.IsFileDisposition()
                    || !string.Equals(HeaderUtilities.RemoveQuotes(disposition.Name).Value, PackagePart, StringComparison.Ordinal)
                    || seen)
                    return await Refused(new UpdateRefusal(UpdateRefusalCodes.BadUpload, "The upload must carry one file, in a part named \"package\", and nothing else."), uploadedName, area);
                seen = true;
                uploadedName = HeaderUtilities.RemoveQuotes(disposition.FileNameStar.HasValue ? disposition.FileNameStar : disposition.FileName).Value;
                var tooLarge = await SoftwareUpdateService.ReceiveAsync(area.PackagePath, section.Body, SoftwareUpdateService.MaxPackageBytes,
                    UpdateRefusalCodes.PackageTooLarge, cancellationToken);
                if (tooLarge != null)
                    return await Refused(tooLarge, uploadedName, area);
            }
            if (!seen)
                return await Refused(new UpdateRefusal(UpdateRefusalCodes.PackageMissing, "The upload carried no package."), null, area);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or BadHttpRequestException)
        {
            return await Refused(new UpdateRefusal(UpdateRefusalCodes.BadUpload, "The upload ended early or was malformed, so nothing was kept."), uploadedName, area);
        }

        var (staged, refusal) = _updates.Stage(area, uploadedName, actor);
        if (refusal != null)
            return await Refused(refusal, uploadedName);

        await _audit.LogAsync(
            AuditActionType.UpdateStaged,
            _currentUser.User.Id,
            actor,
            targetEntityType: "SoftwareUpdate",
            targetEntityId: staged!.Version,
            details: new { staged.Version, staged.Platform, staged.FileName, staged.UploadedName, staged.SizeBytes, staged.Sha256, staged.SigningKeyFingerprint },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        return Ok(staged);
    }

    /// <summary>Discards the staged package. Refused while a request waits for the host helper.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpDelete("staged")]
    [RequireStepUp(StepUpOps.StageUpdate)]
    [ProducesResponseType(204)]
    public async Task<IActionResult> DiscardStaged()
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var refusal = _updates.Discard(out var discarded);
        if (refusal != null)
            return refusal.Code == UpdateRefusalCodes.NothingStaged ? NotFound(Body(refusal)) : Conflict(Body(refusal));

        await _audit.LogAsync(
            AuditActionType.UpdateDiscarded,
            _currentUser.User.Id,
            _currentUser.User.Username,
            targetEntityType: "SoftwareUpdate",
            targetEntityId: discarded?.Version,
            details: new { discarded?.Version, discarded?.Sha256 },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        return NoContent();
    }

    /// <summary>
    /// Asks the host helper to install the staged package: the package is checked again from disk
    /// and a request is written for the helper's path unit. Returns 202 with the request id; the
    /// helper restarts the service, and its result shows in the status once it has finished.
    /// Refused when this install cannot be updated from the console.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("apply")]
    [RequireStepUp(StepUpOps.ApplyUpdate)]
    [ProducesResponseType(typeof(UpdateApplyAccepted), 202)]
    public async Task<IActionResult> Apply()
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var (request, refusal) = _updates.RequestApply(_currentUser.User.Username);
        if (refusal != null)
        {
            return refusal.Code switch
            {
                UpdateRefusalCodes.NothingStaged => NotFound(Body(refusal)),
                UpdateRefusalCodes.NotEligible => UnprocessableEntity(Body(refusal)),
                _ => Conflict(Body(refusal)),
            };
        }

        await _audit.LogAsync(
            AuditActionType.UpdateRequested,
            _currentUser.User.Id,
            _currentUser.User.Username,
            targetEntityType: "SoftwareUpdate",
            targetEntityId: request!.Version,
            details: new { request.RequestId, request.Version, request.FileName, request.Sha256, fromVersion = _updates.CurrentVersion },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        return Accepted(new { requestId = request.RequestId, version = request.Version });
    }

    /// <summary>Records a refused upload in the audit log, removes what it left, and answers 400 (413 over the cap, 409 while a request waits, 503 without an updates directory, 507 without room).</summary>
    private async Task<IActionResult> Refused(UpdateRefusal refusal, string? uploadedName, UpdateUploadArea? area = null)
    {
        if (area != null)
            SoftwareUpdateService.DiscardUpload(area);
        await _audit.LogAsync(
            AuditActionType.UpdateStagingRefused,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "SoftwareUpdate",
            details: new { reasonCode = refusal.Code, uploadedName = uploadedName is { Length: > 120 } ? uploadedName[..120] : uploadedName },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            success: false,
            errorMessage: refusal.Message);
        return refusal.Code switch
        {
            UpdateRefusalCodes.PackageTooLarge => StatusCode(StatusCodes.Status413PayloadTooLarge, Body(refusal)),
            UpdateRefusalCodes.ApplyPending => Conflict(Body(refusal)),
            UpdateRefusalCodes.UpdatesUnavailable => StatusCode(StatusCodes.Status503ServiceUnavailable, Body(refusal)),
            UpdateRefusalCodes.InsufficientSpace => StatusCode(StatusCodes.Status507InsufficientStorage, Body(refusal)),
            _ => BadRequest(Body(refusal)),
        };
    }

    /// <summary>The response body of a refusal.</summary>
    private static object Body(UpdateRefusal refusal) => new { code = refusal.Code, error = refusal.Message };
}

/// <summary>The answer to asking the host helper to install the staged package.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="RequestId">The id of the request written for the host helper; its result shows in the status under this id.</param>
/// <param name="Version">The version being installed.</param>
public sealed record UpdateApplyAccepted(string RequestId, string Version);
