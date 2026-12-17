using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Net.Http.Headers;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Bootstrap;
using ModularCA.Bootstrap.Crypto;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using System.IO.Compression;
using System.Text.Json;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for triggering backups, listing available backup archives, downloading an
/// encrypted archive, uploading one to restore from, deleting an uploaded one, and restoring from a previous backup. All
/// operations require the SystemAdmin authorization policy and are recorded in the audit log.
/// </summary>
[ApiController]
[Route("api/v1/admin/backup")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminBackupController(
    SystemConfig config,
    IAuditService audit,
    ICurrentUserService currentUser,
    IDistributedCache cache,
    ISecurityAlertService alertService,
    ModularCA.Shared.Signing.ISigningService signer,
    ModularCA.Shared.Utils.EnvVarConfigOverlay envOverlay,
    ModularCA.Auth.Services.IReplayGuard replayGuard,
    ModularCA.Database.ServingDatabaseLock servingLock,
    NodeRestoreGate restoreGate) : ControllerBase
{
    /// <summary>
    /// This node's restore gate: a restore from the console stops the node's own requests and
    /// jobs through it, and ends the process through it once it has changed the instance.
    /// </summary>
    private readonly NodeRestoreGate _restoreGate = restoreGate;
    /// <summary>
    /// This node's lock on the application database. A restore from the console asks for the
    /// same key exclusively on the connection that holds it, so the node does not block itself
    /// and the restore is refused only while another node, or another restore, uses the database.
    /// </summary>
    private readonly ModularCA.Database.ServingDatabaseLock _servingLock = servingLock;
    /// <summary>Spends restore-confirmation tokens atomically, so one token starts one restore.</summary>
    private readonly ModularCA.Auth.Services.IReplayGuard _replayGuard = replayGuard;
    /// <summary>Keeps environment-sourced secrets out of <c>config.yaml</c> when the configuration is persisted.</summary>
    private readonly ModularCA.Shared.Utils.EnvVarConfigOverlay _envOverlay = envOverlay;
    private readonly SystemConfig _config = config;
    /// <summary>The node's signer, which exports and imports the keystore files a backup carries.</summary>
    private readonly ModularCA.Shared.Signing.ISigningService _signer = signer;
    private readonly IAuditService _audit = audit;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IDistributedCache _cache = cache;
    private readonly ISecurityAlertService _alertService = alertService;

    /// <summary>
    /// Triggers an on-demand backup. Requires step-up MFA verification via X-MFA-Token header.
    /// The backup archive is written to the configured output directory and old backups
    /// beyond the retention count are pruned.
    /// </summary>
    /// <returns>The filename of the created backup archive: the encrypted <c>.enc</c> the list shows.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost]
    [RequireStepUp(StepUpOps.CreateBackup)]
    public async Task<IActionResult> CreateBackup()
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var backupDir = ResolveBackupDirectory();
        Directory.CreateDirectory(backupDir);

        // Append a 16-byte cryptographically-random suffix so directory enumeration
        // or timestamp-guessing cannot list backup file names.
        var timestamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss");
        var suffix = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var fileName = $"modularca-backup-{timestamp}-{suffix}.zip";
        var outputPath = Path.Combine(backupDir, fileName);

        var exitCode = await BackupRestore.Backup(outputPath, _ => _signer);

        if (exitCode != 0)
        {
            await _audit.LogAsync(
                AuditActionType.BackupCreated,
                _currentUser.User?.Id,
                _currentUser.User?.Username,
                targetEntityType: "Backup",
                targetEntityId: fileName,
                success: false,
                errorMessage: $"Backup failed with exit code {exitCode}",
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

            return StatusCode(500, new { error = "Backup failed", exitCode });
        }

        // The backup encrypts the .zip it was given into an .enc beside it and deletes the .zip.
        var encryptedName = Path.ChangeExtension(fileName, ".enc");
        if (System.IO.File.Exists(Path.Combine(backupDir, encryptedName)))
        {
            fileName = encryptedName;
            outputPath = Path.Combine(backupDir, encryptedName);
        }

        // Enforce retention policy — delete oldest archives beyond the configured limit
        EnforceRetention(backupDir);

        await _audit.LogAsync(
            AuditActionType.BackupCreated,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Backup",
            targetEntityId: fileName,
            details: new { outputPath },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { fileName, path = outputPath });
    }

    /// <summary>
    /// Lists the archives in the configured backup directory, newest first: this instance's
    /// backups and archives uploaded from the console (<see cref="BackupArchiveFiles.List"/>).
    /// Each entry says whether it was uploaded and what is known of its integrity: what the
    /// verification job recorded for a backup, or the header check an upload passed
    /// (<see cref="BackupArchiveFiles.VerificationOf"/>).
    /// </summary>
    /// <returns>An array of archive metadata: name, size, creation time, encrypted, uploaded and verification.</returns>
    [HttpGet]
    public async Task<IActionResult> ListBackups()
    {
        await _currentUser.EnsureLoadedAsync();
        var backupDir = ResolveBackupDirectory();

        if (!Directory.Exists(backupDir))
            return Ok(Array.Empty<object>());

        var record = BackupVerificationRecord.TryRead(backupDir);
        var files = BackupArchiveFiles.List(backupDir)
            .Select(f => new
            {
                fileName = f.Name,
                sizeBytes = f.Length,
                createdUtc = f.CreationTimeUtc,
                encrypted = f.Name.EndsWith(".enc", StringComparison.OrdinalIgnoreCase),
                uploaded = BackupArchiveFiles.IsUploaded(f.Name),
                verification = BackupArchiveFiles.VerificationOf(f, record),
            })
            .ToList();

        await _audit.LogAsync(
            AuditActionType.BackupListed,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Backup",
            details: new { count = files.Count },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(files);
    }

    /// <summary>
    /// Streams an encrypted archive from the backup directory as a file download. Requires
    /// step-up MFA (<c>download-backup</c>). Only a name <see cref="ListBackups"/> returns is
    /// accepted, its full path must lie directly in the backup directory
    /// (<see cref="BackupArchiveFiles.Find"/>), and only an encrypted <c>.enc</c> archive is
    /// released: a plain <c>.zip</c> left by an old version is refused. The file is streamed from
    /// disk, never held in memory. Every download and every refusal is audited with the caller,
    /// the archive, its size and the source address.
    /// </summary>
    /// <param name="request">The archive's file name.</param>
    /// <returns>The archive as <c>application/octet-stream</c>; 404 for a name that is not an archive here, 400 for a plain archive.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("download")]
    [RequireStepUp(StepUpOps.DownloadBackup)]
    public async Task<IActionResult> DownloadBackup([FromBody] BackupFileRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var requested = request?.FileName;
        var archive = BackupArchiveFiles.Find(ResolveBackupDirectory(), requested);
        if (archive == null)
            return await DownloadRefused(requested, StatusCodes.Status404NotFound, "No archive of that name is in the backup directory.");
        if (!archive.Name.EndsWith(".enc", StringComparison.Ordinal))
            return await DownloadRefused(archive.Name, StatusCodes.Status400BadRequest, "Only encrypted archives (.enc) are downloaded. A plain .zip is not released from the console.");

        FileStream stream;
        try
        {
            stream = new FileStream(archive.FullName, FileMode.Open, FileAccess.Read, FileShare.Read, 81920,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return await DownloadRefused(archive.Name, StatusCodes.Status404NotFound, "The archive was removed before it could be read.");
        }

        try
        {
            await _audit.LogAsync(
                AuditActionType.BackupDownloaded,
                _currentUser.User.Id,
                _currentUser.User.Username,
                targetEntityType: "Backup",
                targetEntityId: archive.Name,
                details: new { fileName = archive.Name, sizeBytes = stream.Length },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        }
        catch
        {
            await stream.DisposeAsync();
            throw;
        }

        Response.Headers.CacheControl = "no-store";
        return File(stream, "application/octet-stream", archive.Name, enableRangeProcessing: false);
    }

    /// <summary>Records a refused download in the audit log and answers with <paramref name="status"/>.</summary>
    private async Task<IActionResult> DownloadRefused(string? requested, int status, string error)
    {
        await _audit.LogAsync(
            AuditActionType.BackupDownloaded,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Backup",
            targetEntityId: Truncated(requested),
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            success: false,
            errorMessage: error);
        return StatusCode(status, new { error });
    }

    /// <summary>
    /// Takes in a backup archive (multipart, one file part named <c>archive</c>) and keeps it in
    /// the backup directory as <c>modularca-upload-&lt;stem&gt;.enc</c>
    /// (<see cref="BackupArchiveFiles.StoredNameForUpload"/>), where the list shows it and the
    /// restore flow can restore it; uploading restores nothing. Requires step-up MFA
    /// (<c>upload-backup</c>). The uploaded file must be named as an encrypted archive is
    /// (<c>modularca-backup-&lt;stem&gt;.enc</c>), must not be larger than
    /// <see cref="BackupArchiveFiles.MaxUploadBytes"/>, must start with the header of a current
    /// encrypted archive (<see cref="BackupArchiveFiles.CheckUploadedArchive"/>; nothing is
    /// decrypted), and is never written over an archive already there. The body is streamed to a
    /// temporary file in the backup directory and moved into place only once it passes, so a
    /// refused upload keeps nothing. Form binding is off, so the body reaches this action unread.
    /// Every upload and every refusal is audited.
    /// </summary>
    /// <param name="cancellationToken">Cancels the upload.</param>
    /// <returns>The name the archive is kept under, its size and the uploaded name; 400, 409, 413 or 507 with the reason when refused.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("upload")]
    [RequireStepUp(StepUpOps.UploadBackup)]
    [RequestSizeLimit(BackupArchiveFiles.MaxUploadRequestBytes)]
    [DisableFormValueModelBinding]
    public async Task<IActionResult> UploadBackup(CancellationToken cancellationToken)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (!MediaTypeHeaderValue.TryParse(Request.ContentType, out var mediaType)
            || !mediaType.MediaType.Equals("multipart/form-data", StringComparison.OrdinalIgnoreCase)
            || HeaderUtilities.RemoveQuotes(mediaType.Boundary).Value is not { Length: > 0 and <= 200 } boundary)
            return await UploadRefused(null, StatusCodes.Status400BadRequest, "The upload must be a multipart form with the archive in a part named \"archive\".");

        var backupDir = ResolveBackupDirectory();
        if (!Directory.Exists(backupDir))
            return await UploadRefused(null, StatusCodes.Status409Conflict, "The backup directory does not exist yet. Create a backup first, which creates it.");
        if (Request.ContentLength is { } incoming && !BackupArchiveFiles.HasRoomFor(backupDir, incoming))
            return await UploadRefused(null, StatusCodes.Status507InsufficientStorage, "The volume that holds the backup directory has less than twice the upload's size free.");

        string? uploadedName = null;
        string? partPath = null;
        string? storedName = null;
        long size = 0;
        try
        {
            var reader = new MultipartReader(boundary, Request.Body);
            MultipartSection? section;
            while ((section = await reader.ReadNextSectionAsync(cancellationToken)) != null)
            {
                if (!ContentDispositionHeaderValue.TryParse(section.ContentDisposition, out var disposition)
                    || !disposition.IsFileDisposition()
                    || !string.Equals(HeaderUtilities.RemoveQuotes(disposition.Name).Value, BackupArchiveFiles.UploadPart, StringComparison.Ordinal)
                    || partPath != null)
                    return await UploadRefused(uploadedName, StatusCodes.Status400BadRequest, "The upload must carry one file, in a part named \"archive\", and nothing else.");

                uploadedName = HeaderUtilities.RemoveQuotes(
                    disposition.FileNameStar.HasValue ? disposition.FileNameStar : disposition.FileName).Value;
                storedName = BackupArchiveFiles.StoredNameForUpload(uploadedName);
                if (storedName == null)
                    return await UploadRefused(uploadedName, StatusCodes.Status400BadRequest,
                        "The file must keep the name it was downloaded with, modularca-backup-<date>-<time>-<suffix>.enc: letters, digits and hyphens only, ending in .enc.");
                if (System.IO.File.Exists(Path.Combine(backupDir, storedName)))
                    return await UploadRefused(uploadedName, StatusCodes.Status409Conflict, $"{storedName} is already in the backup directory, and an upload never replaces an archive.");

                partPath = BackupArchiveFiles.UploadPartPath(backupDir);
                if (!await BackupArchiveFiles.ReceiveAsync(partPath, section.Body, BackupArchiveFiles.MaxUploadBytes, cancellationToken))
                {
                    partPath = null;
                    return await UploadRefused(uploadedName, StatusCodes.Status413PayloadTooLarge,
                        $"The archive is larger than the {BackupArchiveFiles.MaxUploadBytes / (1024 * 1024 * 1024)} GiB the console accepts. Copy a larger one onto the host instead.");
                }
            }
            if (partPath == null || storedName == null)
                return await UploadRefused(null, StatusCodes.Status400BadRequest, "The upload carried no archive.");

            var (valid, issues) = BackupArchiveFiles.CheckUploadedArchive(partPath);
            if (!valid)
                return await UploadRefused(uploadedName, StatusCodes.Status400BadRequest,
                    "The file is not a ModularCA encrypted backup archive: " + string.Join("; ", issues));

            size = new FileInfo(partPath).Length;
            try
            {
                System.IO.File.Move(partPath, Path.Combine(backupDir, storedName), overwrite: false);
                partPath = null;
            }
            catch (IOException) when (System.IO.File.Exists(Path.Combine(backupDir, storedName)))
            {
                return await UploadRefused(uploadedName, StatusCodes.Status409Conflict, $"{storedName} is already in the backup directory, and an upload never replaces an archive.");
            }
        }
        catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return await UploadRefused(uploadedName, StatusCodes.Status413PayloadTooLarge,
                $"The upload is larger than the {BackupArchiveFiles.MaxUploadBytes / (1024 * 1024 * 1024)} GiB the console accepts. Copy a larger archive onto the host instead.");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or BadHttpRequestException)
        {
            return await UploadRefused(uploadedName, StatusCodes.Status400BadRequest, "The upload ended early or was malformed, so nothing was kept.");
        }
        finally
        {
            if (partPath != null)
                BackupArchiveFiles.TryDelete(partPath);
        }

        await _audit.LogAsync(
            AuditActionType.BackupUploaded,
            _currentUser.User.Id,
            _currentUser.User.Username,
            targetEntityType: "Backup",
            targetEntityId: storedName,
            details: new { fileName = storedName, uploadedName = Truncated(uploadedName), sizeBytes = size },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { fileName = storedName, uploadedName, sizeBytes = size });
    }

    /// <summary>Records a refused upload in the audit log and answers with <paramref name="status"/>.</summary>
    private async Task<IActionResult> UploadRefused(string? uploadedName, int status, string error)
    {
        await _audit.LogAsync(
            AuditActionType.BackupUploaded,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Backup",
            details: new { uploadedName = Truncated(uploadedName) },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            success: false,
            errorMessage: error);
        return StatusCode(status, new { error });
    }

    /// <summary>
    /// Deletes an archive uploaded from the console (<c>modularca-upload-*.enc</c>), which
    /// retention never prunes. Requires step-up MFA (<c>delete-backup-upload</c>). The name is
    /// checked as the download checks it (<see cref="BackupArchiveFiles.Find"/>): a bare name that
    /// <see cref="ListBackups"/> returns, lying directly in the backup directory. A backup this
    /// instance made is refused (400): retention removes those. Every deletion and every refusal is
    /// audited (<c>BackupUploadDeleted</c>) with the caller, the archive, its size and the source address.
    /// </summary>
    /// <param name="request">The archive's file name.</param>
    /// <returns>The deleted name and its size; 404 for a name that is not an archive here, 400 for a backup the instance made, 500 when the file could not be removed.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("delete-upload")]
    [RequireStepUp(StepUpOps.DeleteBackupUpload)]
    public async Task<IActionResult> DeleteUploadedBackup([FromBody] BackupFileRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var requested = request?.FileName;
        var archive = BackupArchiveFiles.Find(ResolveBackupDirectory(), requested);
        if (archive == null)
            return await DeleteRefused(requested, StatusCodes.Status404NotFound, "No archive of that name is in the backup directory.");
        if (!BackupArchiveFiles.IsUploaded(archive.Name))
            return await DeleteRefused(archive.Name, StatusCodes.Status400BadRequest,
                "Only an archive uploaded from the console is deleted here. The backups this instance makes are removed by its retention setting.");

        var size = archive.Length;
        try
        {
            archive.Delete();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Serilog.Log.Warning(ex, "Deleting the uploaded backup archive {FileName} failed", archive.Name);
            return await DeleteRefused(archive.Name, StatusCodes.Status500InternalServerError,
                "The archive could not be deleted. The server log has the cause; check the backup directory's permissions.");
        }

        await _audit.LogAsync(
            AuditActionType.BackupUploadDeleted,
            _currentUser.User.Id,
            _currentUser.User.Username,
            targetEntityType: "Backup",
            targetEntityId: archive.Name,
            details: new { fileName = archive.Name, sizeBytes = size },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { fileName = archive.Name, sizeBytes = size });
    }

    /// <summary>Records a refused deletion of an uploaded archive in the audit log and answers with <paramref name="status"/>.</summary>
    private async Task<IActionResult> DeleteRefused(string? requested, int status, string error)
    {
        await _audit.LogAsync(
            AuditActionType.BackupUploadDeleted,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Backup",
            targetEntityId: Truncated(requested),
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            success: false,
            errorMessage: error);
        return StatusCode(status, new { error });
    }

    /// <summary>A caller-supplied name cut to 120 characters for the audit log.</summary>
    private static string? Truncated(string? name) => name is { Length: > 120 } ? name[..120] : name;

    /// <summary>
    /// Issues a single-use restore-confirmation token after returning a manifest summary so
    /// the admin UI can show the operator what would be restored before the destructive call.
    /// Replaces the trivially-bypassable static <c>X-Confirm-Restore</c> header.
    /// The token is bound to the requesting user and the specific archive filename, expires
    /// after 5 minutes, and is consumed atomically by <see cref="RestoreBackup"/>.
    /// </summary>
    /// <param name="request">Restore request containing the target archive filename.</param>
    /// <returns>A one-time confirmation token plus a manifest summary.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("preview-restore")]
    [RequireStepUp(StepUpOps.RestoreBackup)]
    public async Task<IActionResult> PreviewRestore(
        [FromBody] RestoreRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (string.IsNullOrWhiteSpace(request?.FileName))
            return BadRequest(new { error = "fileName is required" });

        var sanitized = Path.GetFileName(request.FileName);
        var backupDir = ResolveBackupDirectory();
        var archivePath = Path.Combine(backupDir, sanitized);
        if (!System.IO.File.Exists(archivePath))
            return NotFound(new { error = $"Backup file not found: {sanitized}" });

        var fileInfo = new FileInfo(archivePath);
        var manifest = BackupVerificationJob.ReadManifest(fileInfo);
        object? manifestObj = null;
        if (manifest != null)
        {
            try
            {
                manifestObj = JsonSerializer.Deserialize<JsonElement>(manifest.Value.GetRawText());
            }
            catch { /* best effort */ }
        }

        // Issue a one-time token bound to (user, file). Stored in the distributed cache
        // with a short TTL so a leaked token cannot be replayed long after the preview call.
        var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var cacheKey = $"restore-token:{_currentUser.User.Id}:{token}";
        var payload = JsonSerializer.Serialize(new { fileName = sanitized });
        await _cache.SetStringAsync(cacheKey, payload, new Microsoft.Extensions.Caching.Distributed.DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5)
        });

        return Ok(new
        {
            confirmationToken = token,
            expiresInSeconds = 300,
            fileName = sanitized,
            sizeBytes = fileInfo.Length,
            createdUtc = fileInfo.CreationTimeUtc,
            encrypted = sanitized.EndsWith(".enc", StringComparison.OrdinalIgnoreCase),
            manifest = manifestObj
        });
    }

    /// <summary>
    /// How long a spent restore-confirmation token is remembered: longer than the five minutes
    /// <see cref="PreviewRestore"/> lets the token live.
    /// </summary>
    internal static readonly TimeSpan RestoreTokenClaimLifetime = TimeSpan.FromMinutes(6);

    /// <summary>
    /// Spends a restore-confirmation token and returns the payload it was issued with, or null
    /// when the token is unknown, expired or already spent.
    /// <para>
    /// The token is claimed through <paramref name="replayGuard"/> (Redis <c>SET NX</c> when Redis
    /// is configured) before the payload is returned, so of two simultaneous restores carrying one
    /// token exactly one goes ahead. Reading the cache entry and then removing it, as this used to,
    /// let both pass and run two restores over each other.
    /// </para>
    /// </summary>
    /// <param name="cache">The distributed cache holding issued tokens.</param>
    /// <param name="replayGuard">The atomic single-use guard.</param>
    /// <param name="userId">The user the token was issued to.</param>
    /// <param name="token">The token as presented.</param>
    internal static async Task<string?> ConsumeRestoreTokenAsync(
        IDistributedCache cache, ModularCA.Auth.Services.IReplayGuard replayGuard, Guid userId, string token)
    {
        var tokenKey = $"restore-token:{userId}:{token}";
        var payload = await cache.GetStringAsync(tokenKey);
        if (payload == null)
            return null;
        var claimKey = "restore-token-used:" + Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(tokenKey)));
        if (!await replayGuard.TryClaimAsync(claimKey, RestoreTokenClaimLifetime))
            return null;
        await cache.RemoveAsync(tokenKey);
        return payload;
    }

    /// <summary>
    /// Restores the application from a previously created backup archive.
    /// The backup file must exist in the configured backup directory.
    /// Requires step-up MFA verification AND a single-use confirmation token from
    /// <see cref="PreviewRestore"/>.
    /// While the restore runs, this node answers nothing but its health and the console's files
    /// (<see cref="NodeRestoreGate"/>); it is refused (409), with nothing changed, when the node's
    /// own running requests and jobs do not end in time. After a restore that changed anything
    /// the answer says the node is restarting (<c>restarting</c>, or <c>stopping</c> after one
    /// that failed part way), and whether the signer service must be restarted
    /// (<c>signerRestartRequired</c>); the process ends shortly after the answer is sent.
    /// </summary>
    /// <param name="request">The request body containing the backup filename and confirmation token.</param>
    /// <returns>A success message or error details.</returns>
    // A restore is how an instance in DR mode is repaired, so it is not held to full mode.
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("restore")]
    [RequireStepUp(StepUpOps.RestoreBackup)]
    public async Task<IActionResult> RestoreBackup(
        [FromBody] RestoreRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (string.IsNullOrWhiteSpace(request?.FileName))
            return BadRequest(new { error = "fileName is required" });

        // Validate the single-use confirmation token issued by /preview-restore.
        if (string.IsNullOrWhiteSpace(request.ConfirmationToken))
            return BadRequest(new { error = "confirmationToken is required. Call /api/v1/admin/backup/preview-restore first." });

        var cachedPayload = await ConsumeRestoreTokenAsync(_cache, _replayGuard, _currentUser.User.Id, request.ConfirmationToken);
        if (cachedPayload == null)
            return BadRequest(new { error = "Invalid or expired confirmation token. Re-call /api/v1/admin/backup/preview-restore." });

        // Sanitize: only allow filenames, no path traversal
        var sanitized = Path.GetFileName(request.FileName);
        var backupDir = ResolveBackupDirectory();
        var archivePath = Path.Combine(backupDir, sanitized);

        // Confirm the token was issued for THIS archive — not just any archive the user could
        // see. Prevents bait-and-switch where preview is on file A and restore is on file B.
        try
        {
            using var doc = JsonDocument.Parse(cachedPayload);
            var tokenFile = doc.RootElement.GetProperty("fileName").GetString();
            if (!string.Equals(tokenFile, sanitized, StringComparison.Ordinal))
                return BadRequest(new { error = "Confirmation token does not match the supplied fileName." });
        }
        catch (JsonException)
        {
            return BadRequest(new { error = "Confirmation token payload is corrupt." });
        }

        if (!System.IO.File.Exists(archivePath))
        {
            return NotFound(new { error = $"Backup file not found: {sanitized}" });
        }

        // Run restore with schema check but skip interactive confirmation (API mode).
        // providedPassword is forwarded straight through — the restore path ignores it for
        // legacy and RandomKey archives, and only uses it when the archive is StoredPassword-mode
        // and the on-disk password file can't decrypt it.
        //
        // The restore takes the restore lock through this node's own lock connection: it is
        // refused, with nothing changed, while another node serves from the same database or
        // another restore runs, and while it runs no other node starts. The node's restore gate
        // wraps it: taking the lock also stops this node's own requests and jobs and waits for
        // those already running, and a restore that changed anything ends this process.
        var exclusion = _restoreGate.Around(_servingLock);
        RestoreResult? outcome = null;
        int? exitAfter;
        try
        {
            outcome = await BackupRestore.RestoreWithVerdictAsync(
                archivePath,
                _ => _signer,
                new RestoreOptions
                {
                    SkipSchemaCheck = false,
                    Keys = new BackupKeySource(Password: string.IsNullOrEmpty(request.Password) ? null : request.Password),
                    RestoreAudit = request.RestoreAudit,
                    AcceptKeysSetAside = request.AcceptKeysSetAside,
                    Interactive = false,
                    Exclusion = exclusion,
                });
        }
        finally
        {
            // An outcome that is not known, past the lock, is taken as a change made and failed.
            exitAfter = outcome != null
                ? NodeRestoreGate.ExitAfterRestore(outcome.ExitCode)
                : exclusion.Entered ? NodeRestoreGate.StopExitCode : null;
            exclusion.End(changed: exitAfter != null);
            if (exitAfter is int exitCodeAfter)
            {
                // What this process holds in memory is from before the restore: it serves
                // nothing more but its health, and ends once this answer has been sent.
                _servingLock.MarkRestartNeeded();
                var sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                Response.OnCompleted(() => { sent.TrySetResult(); return Task.CompletedTask; });
                _ = _restoreGate.ExitAfter(sent.Task, exitCodeAfter);
            }
        }
        var result = outcome!;
        Console.WriteLine(result.Verdict);
        var exitCode = result.ExitCode;
        var signerRestartRequired = exitAfter != null && _restoreGate.SignerIsRemote;

        // Restored, but the restore marker for the signer's journal was not queued: the node stops
        // (NodeRestoreGate.StopExitCode) and the verdict names the command to run before it starts.
        if (exitCode == RestoreExit.AppliedMarkerNotQueued)
        {
            await _audit.LogAsync(
                AuditActionType.BackupRestored,
                _currentUser.User?.Id,
                _currentUser.User?.Username,
                targetEntityType: "Backup",
                targetEntityId: sanitized,
                details: new { archivePath, request.RestoreAudit, request.AcceptKeysSetAside, MarkerQueued = false },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
            return StatusCode(500, new
            {
                error = "The restore was applied, but its marker for the signer's journal could not be queued. This node stops, and its service manager does not start it again: "
                    + "run the command the verdict names on the host, then start the node."
                    + (signerRestartRequired ? " Restart the signer service too, before the node." : string.Empty),
                exitCode,
                verdict = result.Verdict,
                restarting = false,
                stopping = true,
                signerRestartRequired,
            });
        }

        if (exitCode != 0)
        {
            await _audit.LogAsync(
                AuditActionType.BackupRestored,
                _currentUser.User?.Id,
                _currentUser.User?.Username,
                targetEntityType: "Backup",
                targetEntityId: sanitized,
                success: false,
                errorMessage: result.DatabaseInUse
                    ? $"Restore refused (exit code {exitCode}): {exclusion.Refusal ?? ModularCA.Database.RestoreLock.OtherNodeInUse}"
                    : $"Restore failed with exit code {exitCode}",
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

            // Another node is serving from the database, another restore is running, or this
            // node's own work did not end in time: nothing was changed, and the answer says what
            // has to be stopped or waited for.
            if (result.DatabaseInUse)
                return Conflict(new
                {
                    error = "Restore refused: " + (exclusion.Refusal ?? ModularCA.Database.RestoreLock.OtherNodeInUse) + ". Nothing was changed.",
                    exitCode,
                    verdict = result.Verdict,
                });

            // Failed after it changed something: the instance is part restored, and this node
            // stops without being restarted (NodeRestoreGate.StopExitCode).
            if (exitAfter != null)
                return StatusCode(500, new
                {
                    error = "Restore failed after it changed this instance, which is now part restored. This node stops, and its service manager does not start it again: "
                        + "put back the copy taken before the restore, or fix the cause and restore again from the command line, before starting it."
                        + (signerRestartRequired ? " Restart the signer service too, before the node." : string.Empty),
                    exitCode,
                    verdict = result.Verdict,
                    restarting = false,
                    stopping = true,
                    signerRestartRequired,
                });

            // Would set aside keys this host holds and the archive does not: the caller sees which,
            // and asks again accepting it.
            if (result.KeysSetAside is { Count: > 0 } setAside)
                return Conflict(new
                {
                    error = "Restore refused: it would set aside keys this host holds and the backup does not. Nothing was changed.",
                    exitCode,
                    verdict = result.Verdict,
                    keysSetAside = setAside,
                });

            // Refused for another reason the verdict gives (an unencrypted archive, a schema older
            // or newer than this build, a snapshot that could not be written): nothing was changed.
            if (exitCode == RestoreExit.Refused)
                return Conflict(new { error = "Restore refused. Nothing was changed.", exitCode, verdict = result.Verdict });

            return StatusCode(500, new { error = "Restore failed. Nothing was changed.", exitCode, verdict = result.Verdict });
        }

        await _audit.LogAsync(
            AuditActionType.BackupRestored,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Backup",
            targetEntityId: sanitized,
            details: new { archivePath, request.RestoreAudit, request.AcceptKeysSetAside },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        _ = _alertService.RaiseAlertAsync("BackupRestored", AlertSeverity.Critical, $"Backup restored from {sanitized} by {_currentUser.User?.Username}", new { FileName = sanitized });
        return Ok(new
        {
            message = signerRestartRequired
                ? "Restore complete. This node restarts by itself to run on the restored state. Restart the signer service now, so it runs on the restored keystores too. Sign in again once the node answers."
                : "Restore complete. This node restarts by itself to run on the restored state. Sign in again once it answers.",
            fileName = sanitized,
            verdict = result.Verdict,
            restarting = true,
            signerRestartRequired,
        });
    }

    /// <summary>
    /// Returns the current disaster recovery readiness status, including information about
    /// the most recent backup, its validity, and any issues that may impact recovery capability.
    /// DR readiness levels: Ready (recent valid backup), Warning (backup older than 3 days),
    /// Critical (no backup or latest backup is corrupted). It also names the backup directory: the
    /// archives are kept there, on this host, and nowhere else unless the operator copies them.
    /// </summary>
    /// <returns>A DR status summary with readiness level, the backup directory and any detected issues.</returns>
    [HttpGet("dr-status")]
    public async Task<IActionResult> GetDrStatus()
    {
        await _currentUser.EnsureLoadedAsync();
        var backupDir = ResolveBackupDirectory();
        var issues = new List<string>();

        DateTime? lastBackupTimestamp = null;
        double? lastBackupAgeHours = null;
        int backupCount = 0;
        bool latestBackupValid = false;
        bool? keystoreBackedUp = null;
        bool? configBackedUp = null;
        string drReadiness = "Critical";

        if (!Directory.Exists(backupDir))
        {
            issues.Add("Backup directory does not exist");
        }
        else
        {
            var drDirInfo = new DirectoryInfo(backupDir);
            var backupFiles = drDirInfo.GetFiles("modularca-backup-*.zip")
                .Concat(drDirInfo.GetFiles("modularca-backup-*.enc"))
                .OrderByDescending(f => f.CreationTimeUtc)
                .ToList();

            backupCount = backupFiles.Count;

            if (backupCount == 0)
            {
                issues.Add("No backup archives found");
            }
            else
            {
                var latestBackup = backupFiles[0];
                lastBackupTimestamp = latestBackup.CreationTimeUtc;
                lastBackupAgeHours = (DateTime.UtcNow - latestBackup.CreationTimeUtc).TotalHours;

                // Validate structural integrity
                var (isValid, validationIssues) = BackupVerificationJob.ValidateBackupIntegrity(latestBackup);
                latestBackupValid = isValid;

                if (!isValid)
                {
                    issues.AddRange(validationIssues);
                }

                // Content inspection is only possible for unencrypted ZIP archives.
                // Encrypted .enc files cannot be inspected without the decryption key,
                // so we skip keystore/config presence checks for them.
                if (!latestBackup.Name.EndsWith(".enc", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        using var zipStream = new FileStream(latestBackup.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
                        using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read);
                        var hasKeystores = archive.Entries.Any(e => e.FullName.StartsWith("keystores/", StringComparison.OrdinalIgnoreCase));
                        var hasConfig = archive.Entries.Any(e => e.FullName.StartsWith("config/", StringComparison.OrdinalIgnoreCase));
                        keystoreBackedUp = hasKeystores;
                        configBackedUp = hasConfig;

                        if (!hasKeystores)
                            issues.Add("Latest backup does not contain keystores");
                        if (!hasConfig)
                            issues.Add("Latest backup does not contain configuration");
                    }
                    catch (Exception ex)
                    {
                        Serilog.Log.Warning(ex, "Unable to inspect latest backup archive contents");
                        issues.Add("Unable to inspect latest backup archive contents");
                    }
                }

                // Determine readiness level
                if (!latestBackupValid)
                {
                    drReadiness = "Critical";
                }
                else if (lastBackupAgeHours > _config.Backup.MaxBackupAgeDays * 24)
                {
                    drReadiness = "Critical";
                    issues.Add($"Latest backup exceeds maximum age of {_config.Backup.MaxBackupAgeDays} days");
                }
                else if (lastBackupAgeHours > 72) // 3 days
                {
                    drReadiness = "Warning";
                    issues.Add("Latest backup is older than 3 days");
                }
                else
                {
                    drReadiness = "Ready";
                }
            }
        }

        await _audit.LogAsync(
            AuditActionType.BackupListed,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Backup",
            details: new { action = "dr-status", drReadiness },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new
        {
            lastBackupTimestamp,
            lastBackupAgeHours = lastBackupAgeHours.HasValue ? Math.Round(lastBackupAgeHours.Value, 1) : (double?)null,
            backupCount,
            latestBackupValid,
            keystoreBackedUp,
            configBackedUp,
            drReadiness,
            backupDirectory = backupDir,
            issues
        });
    }

    /// <summary>
    /// Returns the current backup encryption configuration: which mode is active
    /// (<c>RandomKey</c> or <c>StoredPassword</c>), whether each key file exists on disk,
    /// and the configured paths. This is a read-only status check and does not require
    /// step-up MFA verification.
    /// </summary>
    /// <returns>A <see cref="BackupEncryptionStatusResponse"/> describing the current mode and key file presence.</returns>
    [HttpGet("encryption")]
    public IActionResult GetEncryptionStatus()
    {
        var randomKeyPath = Path.Combine(AppContext.BaseDirectory, _config.Backup?.EncryptionKeyPath ?? "config/backup.key");
        var passwordKeyPath = Path.Combine(AppContext.BaseDirectory, _config.Backup?.PasswordFilePath ?? "config/backup-password.key");

        return Ok(new BackupEncryptionStatusResponse
        {
            Mode = BackupKeyManager.ParseMode(_config.Backup?.EncryptionMode).ToString(),
            PasswordSet = System.IO.File.Exists(passwordKeyPath),
            RandomKeySet = System.IO.File.Exists(randomKeyPath),
            PasswordFilePath = _config.Backup?.PasswordFilePath ?? "config/backup-password.key",
            RandomKeyFilePath = _config.Backup?.EncryptionKeyPath ?? "config/backup.key",
        });
    }

    /// <summary>
    /// Sets a stored password for backup encryption, switching the system into
    /// <c>StoredPassword</c> mode. Derives a KEK from the password via scrypt and writes it
    /// to the password key file. The password itself is never persisted, logged, or echoed back.
    /// Requires step-up MFA verification with operation token <c>set-backup-password</c>.
    /// </summary>
    /// <param name="request">Request body containing the new password.</param>
    /// <returns>Success message with the new mode, or an error response.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("encryption/set-password")]
    [RequireStepUp(StepUpOps.SetBackupPassword)]
    public async Task<IActionResult> SetBackupPassword(
        [FromBody] SetBackupPasswordRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        if (string.IsNullOrWhiteSpace(request?.Password))
            return BadRequest(new { error = "Password is required." });

        var validationError = BackupKeyManager.ValidatePassword(request.Password);
        if (validationError != null)
            return BadRequest(new { error = validationError });

        var passwordKeyPath = Path.Combine(AppContext.BaseDirectory, _config.Backup?.PasswordFilePath ?? "config/backup-password.key");
        var configDir = Path.GetDirectoryName(passwordKeyPath);
        if (!string.IsNullOrEmpty(configDir) && !Directory.Exists(configDir))
            Directory.CreateDirectory(configDir);

        // Derive + write the KEK file (BackupKeyManager handles atomic write + owner-only perms + zero-memory)
        try
        {
            BackupKeyManager.WritePasswordKeyFile(passwordKeyPath, request.Password);
        }
        catch (Exception ex)
        {
            Serilog.Log.Error(ex, "Failed to write backup password key file");
            return StatusCode(500, new { error = "Failed to write backup password key file. Please try again or contact your administrator." });
        }

        // Update the in-memory config and persist to config.yaml so future process restarts pick it up.
        if (_config.Backup != null)
            _config.Backup.EncryptionMode = "StoredPassword";
        TryPersistConfig();

        // Audit — NEVER include request.Password in the details object or any log call.
        await _audit.LogAsync(
            AuditActionType.ConfigUpdated,
            userId.Value,
            _currentUser.User?.Username,
            targetEntityType: "BackupEncryption",
            details: new { Action = "SetBackupPassword", Mode = "StoredPassword" },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "Backup encryption password set. New backups will use StoredPassword mode.", mode = "StoredPassword" });
    }

    /// <summary>
    /// Reverts backup encryption from <c>StoredPassword</c> mode back to <c>RandomKey</c> mode.
    /// Requires the random key file (<c>backup.key</c>) to already exist — if it is missing,
    /// the caller must bootstrap or regenerate it first. Deletes the password key file on success.
    /// Requires step-up MFA verification with operation token <c>change-backup-encryption-mode</c>.
    /// </summary>
    /// <returns>Success message with the new mode, or an error response.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("encryption/revert-to-random-key")]
    [RequireStepUp(StepUpOps.ChangeBackupEncryptionMode)]
    public async Task<IActionResult> RevertToRandomKey()
    {
        await _currentUser.EnsureLoadedAsync();
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        var passwordKeyPath = Path.Combine(AppContext.BaseDirectory, _config.Backup?.PasswordFilePath ?? "config/backup-password.key");
        var randomKeyPath = Path.Combine(AppContext.BaseDirectory, _config.Backup?.EncryptionKeyPath ?? "config/backup.key");

        if (!System.IO.File.Exists(randomKeyPath))
            return BadRequest(new { error = "Cannot revert to RandomKey mode: backup.key is missing. Run `--bootstrap` or regenerate the key first." });

        // Delete the password key file (if it exists)
        if (System.IO.File.Exists(passwordKeyPath))
        {
            try { System.IO.File.Delete(passwordKeyPath); }
            catch (Exception ex) { Serilog.Log.Warning(ex, "Failed to delete password key file"); }
        }

        if (_config.Backup != null)
            _config.Backup.EncryptionMode = "RandomKey";
        TryPersistConfig();

        await _audit.LogAsync(
            AuditActionType.ConfigUpdated,
            userId.Value,
            _currentUser.User?.Username,
            targetEntityType: "BackupEncryption",
            details: new { Action = "RevertToRandomKey", Mode = "RandomKey" },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "Reverted to RandomKey mode. Password file deleted.", mode = "RandomKey" });
    }

    /// <summary>
    /// Persists the current <see cref="SystemConfig"/> to <c>config/config.yaml</c> through
    /// <see cref="ModularCA.Shared.Utils.ConfigYamlWriter"/>, as every other settings page does:
    /// without the <c>DB</c> section, which <c>db.yaml</c> owns, with environment-sourced secrets
    /// held back, and in place, so the file keeps its owner, group and mode (on a split install
    /// the signer reads it through its group). Failures are swallowed: the in-memory change still
    /// applies for the running process even if the YAML file is read-only (e.g. container
    /// deployments). A request without the settings services
    /// (<see cref="SettingsServicesMissingException"/>) is not such a failure and is not
    /// swallowed: it fails the request.
    /// </summary>
    private void TryPersistConfig()
    {
        try
        {
            var configYamlPath = Path.Combine(AppContext.BaseDirectory, "config", "config.yaml");
            if (!System.IO.File.Exists(configYamlPath))
                return;
            // The encryption mode names a key file on this host, so the file alone is written.
            ConfigSave.WriteFile(HttpContext, _config, _envOverlay);
        }
        catch (Exception ex) when (ex is not SettingsServicesMissingException)
        {
            // Don't fail the request — the in-memory config change took effect.
            Serilog.Log.Warning(ex, "Failed to persist backup encryption mode to config.yaml — change is in-memory only until next save");
        }
    }

    /// <summary>
    /// Resolves the backup output directory to an absolute path, using the application base directory
    /// as the root for relative paths; the same directory the command-line <c>--backup</c> and the
    /// pre-restore snapshot use (<see cref="BackupRestore.ResolveBackupDirectory"/>).
    /// </summary>
    /// <returns>The absolute path to the backup directory.</returns>
    private string ResolveBackupDirectory() =>
        BackupRestore.ResolveBackupDirectory(AppContext.BaseDirectory, _config.Backup?.OutputPath);

    /// <summary>
    /// Deletes the oldest backup archives when the total count exceeds the configured retention limit,
    /// by the one rule every pruning of the backup directory uses
    /// (<see cref="ModularCA.Core.Services.BackupRetention"/>).
    /// </summary>
    /// <remarks>
    /// Honours <see cref="BackupConfig.MinimumRetentionDays"/> as a hard floor.
    /// Archives newer than the floor are never deleted, even if the count would otherwise exceed
    /// the configured retention. Each deletion is logged at warning level for forensic timeline
    /// reconstruction (no audit-log dependency injected here, so Serilog is the durable trail).
    /// </remarks>
    /// <param name="backupDir">The directory containing backup archives.</param>
    private void EnforceRetention(string backupDir)
    {
        var retentionCount = _config.Backup.RetentionCount;
        if (retentionCount <= 0) return;

        var minDays = Math.Max(0, _config.Backup.MinimumRetentionDays);
        var pruned = ModularCA.Core.Services.BackupRetention.Apply(backupDir, retentionCount, maxAge: null, minDays, DateTime.UtcNow);
        foreach (var kept in pruned.KeptByMinimumRetention)
            Serilog.Log.Information(
                "Backup retention: skipping delete of {FileName} — younger than MinimumRetentionDays={MinDays} floor",
                kept.FileName, minDays);
        foreach (var deleted in pruned.Deleted)
            Serilog.Log.Warning("Backup retention: deleted {FileName} (retentionCount={Count})", deleted.FileName, retentionCount);
        foreach (var (archive, error) in pruned.Failed)
            Serilog.Log.Warning("Backup retention: failed to delete {FileName}: {Error}", archive.FileName, error);
    }
}

/// <summary>
/// Request body naming one archive in the backup directory (the download endpoint).
/// </summary>
public class BackupFileRequest
{
    /// <summary>The archive's file name, exactly as the list endpoint returns it.</summary>
    public string FileName { get; set; } = string.Empty;
}

/// <summary>
/// Request body for the backup restore endpoint.
/// </summary>
public class RestoreRequest
{
    /// <summary>
    /// The filename of the backup archive to restore (e.g. "modularca-backup-20260410-020000.zip").
    /// Must be a file in the configured backup directory.
    /// </summary>
    public string FileName { get; set; } = string.Empty;

    /// <summary>
    /// Optional backup password for disaster-recovery restoration of <c>StoredPassword</c>-mode
    /// archives. Only consulted when the archive header indicates <c>StoredPassword</c> mode AND
    /// either (a) <c>config/backup-password.key</c> is missing, or (b) the file on disk was rotated
    /// and no longer matches the salt embedded in this specific archive. Leave blank for
    /// <c>RandomKey</c> archives, legacy archives, or when the current password file is expected
    /// to decrypt the archive normally.
    /// </summary>
    public string? Password { get; set; }

    /// <summary>
    /// Accepts that the restore sets aside keys this host holds and the backup does not (CAs or
    /// CA key generations made since the backup). Without it such a restore is refused (409) with
    /// the list (<c>keysSetAside</c>); the keys stay in the pre-restore snapshot and the
    /// keystores' <c>.bak</c> files.
    /// </summary>
    public bool AcceptKeysSetAside { get; set; }

    /// <summary>
    /// Single-use confirmation token returned by the <c>/preview-restore</c> endpoint.
    /// Bound to the requesting user and the specific <see cref="FileName"/>; consumed atomically
    /// by the restore call. Required for the destructive restore endpoint, ignored by preview.
    /// </summary>
    public string? ConfirmationToken { get; set; }

    /// <summary>
    /// Whether the archive's audit trail replaces this instance's audit database. False (the
    /// default) keeps the live audit history and records the restore in it; true is for
    /// rebuilding an instance whose own audit history is empty or lost.
    /// </summary>
    public bool RestoreAudit { get; set; }
}

/// <summary>
/// Response describing the current backup encryption configuration — the active mode,
/// whether each key file is present on disk, and the configured file paths.
/// </summary>
public class BackupEncryptionStatusResponse
{
    /// <summary>The active encryption mode: <c>RandomKey</c> or <c>StoredPassword</c>.</summary>
    public string Mode { get; set; } = "RandomKey";

    /// <summary>True if the password key file (derived KEK) exists on disk.</summary>
    public bool PasswordSet { get; set; }

    /// <summary>True if the random key file exists on disk.</summary>
    public bool RandomKeySet { get; set; }

    /// <summary>The configured relative path to the password key file.</summary>
    public string PasswordFilePath { get; set; } = "";

    /// <summary>The configured relative path to the random key file.</summary>
    public string RandomKeyFilePath { get; set; } = "";
}

/// <summary>
/// Request body for the set-backup-password endpoint. The password is used to derive a KEK
/// via scrypt and is never persisted, logged, or returned in responses.
/// </summary>
public class SetBackupPasswordRequest
{
    /// <summary>The plaintext password to derive the backup KEK from. Validated by <c>BackupKeyManager.ValidatePassword</c>.</summary>
    public string Password { get; set; } = "";
}
