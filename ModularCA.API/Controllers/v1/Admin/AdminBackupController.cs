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
    [ProducesResponseType(typeof(BackupCreateResult), 200)]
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
    /// Lists the archives in the backup directory, newest first: this instance's backups and
    /// archives uploaded from the console.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each entry has <c>fileName</c>, <c>sizeBytes</c>, <c>createdUtc</c>, <c>encrypted</c>
    /// (an <c>.enc</c> archive), <c>uploaded</c> (taken in by upload, named
    /// <c>modularca-upload-*.enc</c>) and <c>verification</c>: <c>state</c> (<c>passed</c>,
    /// <c>failed</c> or <c>unchecked</c>), <c>checkedAtUtc</c>, <c>issues</c> when it failed, and
    /// <c>source</c>: <c>job</c> for what the backup verification job recorded of a backup,
    /// <c>upload</c> for the header check an uploaded archive passed when it was taken in.
    /// Links are never listed. An empty array when the directory does not exist yet.
    /// </para>
    /// <para>
    /// Writes a <c>BackupListed</c> audit record with the count.
    /// </para>
    /// </remarks>
    /// <returns>The archives, newest first.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(List<BackupArchiveItem>), 200)]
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
    /// Downloads an encrypted archive from the backup directory.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body names the archive in <c>fileName</c>, exactly as the list returns it: a bare file
    /// name lying directly in the backup directory. Only an encrypted <c>.enc</c> archive is
    /// released; a plain <c>.zip</c> is refused with 400. 404 for a name that is not a listed
    /// archive, and for one removed before it could be read. The file is streamed with
    /// <c>Cache-Control: no-store</c>.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>download-backup</c>. Every download and every refusal writes a
    /// <c>BackupDownloaded</c> audit record with the caller, the archive, its size and the source
    /// address.
    /// </para>
    /// </remarks>
    /// <param name="request">The archive's file name.</param>
    /// <returns>The archive, as <c>application/octet-stream</c>.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("download")]
    [RequireStepUp(StepUpOps.DownloadBackup)]
    [ProducesResponseType(typeof(FileResult), 200, "application/octet-stream")]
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
    /// Uploads an encrypted backup archive into the backup directory, ready to restore from.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send <c>multipart/form-data</c> with one file part named <c>archive</c> and nothing else.
    /// The file must keep the name it was downloaded with, <c>modularca-backup-&lt;stem&gt;.enc</c>
    /// (or <c>modularca-upload-&lt;stem&gt;.enc</c>), the stem letters, digits and hyphens; it is
    /// kept as <c>modularca-upload-&lt;stem&gt;.enc</c>, where the list shows it and a restore can
    /// use it. Uploading restores nothing, and retention never prunes an uploaded archive.
    /// </para>
    /// <para>
    /// The archive must be at most 2 GiB and start with the header of a current encrypted
    /// archive; nothing is decrypted. It is received into a temporary file and kept only once it
    /// passes, so a refused upload leaves nothing behind. Refusals: 400 for a body that is not
    /// such a form, a wrong name, a file that is not an encrypted archive, or an upload that ended
    /// early; 409 when the backup directory does not exist yet (create a backup first) or an
    /// archive of the kept name is already there, which is never replaced; 413 for more than
    /// 2 GiB; 507 when the volume has less than twice the upload's size free.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>upload-backup</c>. Every upload and every refusal writes a
    /// <c>BackupUploaded</c> audit record.
    /// </para>
    /// </remarks>
    /// <param name="cancellationToken">Cancels the upload.</param>
    /// <returns><c>{ fileName, uploadedName, sizeBytes }</c>: the name the archive is kept under, the name it was sent with, and its size.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("upload")]
    [RequireStepUp(StepUpOps.UploadBackup)]
    [RequestSizeLimit(BackupArchiveFiles.MaxUploadRequestBytes)]
    [DisableFormValueModelBinding]
    [ProducesResponseType(typeof(BackupUploadResult), 200)]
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
    /// Deletes an archive uploaded from the console.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body names the archive in <c>fileName</c>, exactly as the list returns it. Only an
    /// uploaded archive (<c>modularca-upload-*.enc</c>) is deleted here, since retention never
    /// prunes one; a backup this instance made is refused with 400, as its retention setting
    /// removes those. 404 for a name that is not a listed archive; 500 when the file could not be
    /// removed (check the backup directory's permissions).
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>delete-backup-upload</c>. Every deletion and every refusal
    /// writes a <c>BackupUploadDeleted</c> audit record with the caller, the archive, its size and
    /// the source address.
    /// </para>
    /// </remarks>
    /// <param name="request">The archive's file name.</param>
    /// <returns><c>{ fileName, sizeBytes }</c> of the deleted archive.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("delete-upload")]
    [RequireStepUp(StepUpOps.DeleteBackupUpload)]
    [ProducesResponseType(typeof(BackupDeletedArchive), 200)]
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
    /// Describes an archive before a restore and issues the single-use token the restore needs.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body needs only <c>fileName</c>, an archive exactly as the list names it: a bare file
    /// name lying directly in the backup directory, not a link (400 when missing, 404 for any other
    /// name). The answer has <c>confirmationToken</c>, <c>expiresInSeconds</c> (300),
    /// <c>fileName</c>, <c>sizeBytes</c>, <c>createdUtc</c>, <c>encrypted</c>, <c>manifest</c>
    /// and <c>manifestNote</c>. Nothing is decrypted here, so <c>manifest</c> is the manifest of a
    /// plain archive and null for an encrypted one; <c>manifestNote</c> then says why it is null
    /// (encrypted, or no readable manifest), and is null when <c>manifest</c> is given.
    /// </para>
    /// <para>
    /// The token is good for five minutes, for this caller and this archive only, as it is now (its
    /// size and last write time), and for one <c>POST /api/v1/admin/backup/restore</c>. Nothing is
    /// changed. Needs a step-up token for <c>restore-backup</c>. A refused name is written to the
    /// audit log as a failed <c>BackupRestored</c>.
    /// </para>
    /// </remarks>
    /// <param name="request">The archive to restore, in <c>fileName</c>.</param>
    /// <returns>The confirmation token and what is known of the archive.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("preview-restore")]
    [RequireStepUp(StepUpOps.RestoreBackup)]
    [ProducesResponseType(typeof(BackupRestorePreview), 200)]
    public async Task<IActionResult> PreviewRestore(
        [FromBody] RestoreRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        if (string.IsNullOrWhiteSpace(request?.FileName))
            return BadRequest(new { error = "fileName is required" });

        // Only an archive the list names: a bare name, no link, nothing else in the directory. It is
        // opened once, and what is said about it is read through that handle.
        var opened = OpenListedArchive(request.FileName);
        if (opened == null)
            return await RestoreRefused(request.FileName, StatusCodes.Status404NotFound, NoSuchArchive, preview: true);
        var (fileInfo, held, stamp) = opened.Value;
        var sanitized = fileInfo.Name;

        var encrypted = sanitized.EndsWith(".enc", StringComparison.OrdinalIgnoreCase);
        object? manifestObj = null;
        string? manifestNote = null;
        using (held)
        {
            if (encrypted)
            {
                manifestNote = "The archive is encrypted, so its manifest is read only when the restore decrypts it.";
            }
            else
            {
                var manifest = BackupVerificationJob.ReadManifest(held);
                if (manifest != null)
                {
                    try
                    {
                        manifestObj = JsonSerializer.Deserialize<JsonElement>(manifest.Value.GetRawText());
                    }
                    catch { /* best effort */ }
                }
                if (manifestObj == null)
                    manifestNote = "No manifest could be read from the archive.";
            }
        }

        // Issue a one-time token bound to (user, file, its size and last write). Stored in the
        // distributed cache with a short TTL so a leaked token cannot be replayed long after the
        // preview call, and refused by the restore if the file changed in the meantime.
        var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var cacheKey = $"restore-token:{_currentUser.User.Id}:{token}";
        var payload = JsonSerializer.Serialize(new { fileName = sanitized, sizeBytes = stamp.Size, lastWriteTicks = stamp.LastWriteTicks });
        await _cache.SetStringAsync(cacheKey, payload, new Microsoft.Extensions.Caching.Distributed.DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5)
        });

        return Ok(new
        {
            confirmationToken = token,
            expiresInSeconds = 300,
            fileName = sanitized,
            sizeBytes = stamp.Size,
            createdUtc = fileInfo.CreationTimeUtc,
            encrypted,
            manifest = manifestObj,
            manifestNote,
        });
    }

    /// <summary>The refusal for a name that is not an archive the list shows.</summary>
    private const string NoSuchArchive = "No archive of that name is in the backup directory.";

    /// <summary>The size and last write time (UTC ticks) of an archive, which its restore token is bound to.</summary>
    internal readonly record struct ArchiveStamp(long Size, long LastWriteTicks);

    /// <summary>
    /// Finds <paramref name="fileName"/> as the list names it (<see cref="BackupArchiveFiles.Find"/>),
    /// opens it for reading with writes and deletion shut out while the handle is held, and returns
    /// it with the size and last write time read through that handle; null when the name is not a
    /// listed archive, it cannot be opened, or the path no longer leads to the file opened (replaced
    /// between the lookup and the open, or by a link). The caller disposes the stream.
    /// </summary>
    /// <param name="fileName">The name as the caller sent it.</param>
    private (FileInfo Info, FileStream Held, ArchiveStamp Stamp)? OpenListedArchive(string? fileName)
    {
        var backupDir = ResolveBackupDirectory();
        var found = BackupArchiveFiles.Find(backupDir, fileName);
        if (found == null)
            return null;
        FileStream held;
        try
        {
            held = new FileStream(found.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
        var stamp = new ArchiveStamp(RandomAccess.GetLength(held.SafeFileHandle), System.IO.File.GetLastWriteTimeUtc(held.SafeFileHandle).Ticks);
        // Looked up again with the handle held: still a listed archive, not a link, and the same size
        // and last write as the file the handle has.
        var again = BackupArchiveFiles.Find(backupDir, fileName);
        if (again == null || again.Length != stamp.Size || again.LastWriteTimeUtc.Ticks != stamp.LastWriteTicks)
        {
            held.Dispose();
            return null;
        }
        return (found, held, stamp);
    }

    /// <summary>
    /// Records a refused restore preview or restore in the audit log, as a failed
    /// <c>BackupRestored</c> naming the requested archive (cut to 120 characters), and answers with
    /// <paramref name="status"/>.
    /// </summary>
    private async Task<IActionResult> RestoreRefused(string? requested, int status, string error, bool preview)
    {
        await _audit.LogAsync(
            AuditActionType.BackupRestored,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType: "Backup",
            targetEntityId: Truncated(requested),
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            success: false,
            errorMessage: (preview ? "Restore preview refused: " : "Restore refused: ") + error);
        return StatusCode(status, new { error });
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
    /// Restores the instance from a backup archive in the backup directory.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body: <c>fileName</c>; <c>confirmationToken</c>, from
    /// <c>POST /api/v1/admin/backup/preview-restore</c> for the same caller and archive;
    /// <c>restoreAudit</c>, true to replace this instance's audit history with the archive's (for
    /// an instance whose own history is lost; by default the live history is kept and the restore
    /// recorded in it); <c>acceptKeysSetAside</c>, true to accept setting aside CA keys this host
    /// holds and the archive does not; and <c>password</c>, the backup password, needed only for an
    /// archive encrypted under a stored password that this host's password key no longer opens.
    /// </para>
    /// <para>
    /// 400 for a missing <c>fileName</c> or <c>confirmationToken</c>, a token that is unknown,
    /// expired, already spent or issued for another archive, and for an archive that changed (size or
    /// last write time) since the preview. 404 when the name is not an archive the list names
    /// (removed, or replaced by a link); that refusal does not spend the token. Both refusals are
    /// written to the audit log. The archive is held open from the check until the restore has read
    /// it, and it is decrypted and its manifest, contents and database version checked before
    /// anything is changed.
    /// While the restore runs this node answers nothing but its health and the console's files.
    /// 409, with nothing changed, while another node serves from the same database or another
    /// restore runs, when this node's own requests and jobs do not end in time, when the restore
    /// would set aside keys and <c>acceptKeysSetAside</c> is not set (with the list in
    /// <c>keysSetAside</c>), and for an archive the restore refuses (unencrypted, or of a database
    /// version this build cannot take); the <c>verdict</c> says why. 500 with nothing changed for
    /// another failure.
    /// </para>
    /// <para>
    /// After a restore that changed anything the node ends its process once the answer is sent.
    /// On success the answer has <c>message</c>, <c>fileName</c>, <c>verdict</c>,
    /// <c>restarting: true</c> (the node restarts by itself) and <c>signerRestartRequired</c>
    /// (true with a remote signer, which must be restarted too); sign in again once the node
    /// answers. A restore that failed after changing the instance, or applied but could not queue
    /// its marker for the signer's journal, answers 500 with <c>stopping: true</c>: the node stops
    /// and is not started again by its service manager until the operator acts on the
    /// <c>error</c> and <c>verdict</c>.
    /// </para>
    /// <para>
    /// Needs a step-up token for <c>restore-backup</c>. Allowed in every instance mode, since a
    /// restore is how an instance in DR mode is repaired. Writes a <c>BackupRestored</c> audit
    /// record, and on success raises a critical <c>BackupRestored</c> security alert.
    /// </para>
    /// </remarks>
    /// <param name="request">The archive, the confirmation token and the restore's options.</param>
    /// <returns>The restore's outcome and whether the node and the signer restart.</returns>
    // A restore is how an instance in DR mode is repaired, so it is not held to full mode.
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("restore")]
    [RequireStepUp(StepUpOps.RestoreBackup)]
    [ProducesResponseType(typeof(BackupRestoreResult), 200)]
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

        // Only an archive the list names: a bare name, no link, nothing else in the directory,
        // compared as sent so it is never cut down to a different file's. It is opened and held,
        // shut to writers and deletion, until the restore has read it. A name refused here does
        // not spend the token.
        var sanitized = request.FileName;
        var opened = OpenListedArchive(sanitized);
        if (opened == null)
            return await RestoreRefused(sanitized, StatusCodes.Status404NotFound, NoSuchArchive, preview: false);
        var (archive, heldArchive, stamp) = opened.Value;
        using var heldForRestore = heldArchive;
        var archivePath = archive.FullName;

        var cachedPayload = await ConsumeRestoreTokenAsync(_cache, _replayGuard, _currentUser.User.Id, request.ConfirmationToken);
        if (cachedPayload == null)
            return BadRequest(new { error = "Invalid or expired confirmation token. Re-call /api/v1/admin/backup/preview-restore." });

        // Confirm the token was issued for THIS archive — not just any archive the user could
        // see. Prevents bait-and-switch where preview is on file A and restore is on file B, and a
        // file replaced under the same name since the preview.
        try
        {
            using var doc = JsonDocument.Parse(cachedPayload);
            var tokenFile = doc.RootElement.GetProperty("fileName").GetString();
            if (!string.Equals(tokenFile, sanitized, StringComparison.Ordinal))
                return BadRequest(new { error = "Confirmation token does not match the supplied fileName." });
            if (doc.RootElement.GetProperty("sizeBytes").GetInt64() != stamp.Size
                || doc.RootElement.GetProperty("lastWriteTicks").GetInt64() != stamp.LastWriteTicks)
                return await RestoreRefused(sanitized, StatusCodes.Status400BadRequest,
                    "Invalid or expired confirmation token. The archive changed since the preview: preview it again.", preview: false);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            return BadRequest(new { error = "Confirmation token payload is corrupt." });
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
    [ProducesResponseType(typeof(BackupDrStatus), 200)]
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
    [ProducesResponseType(typeof(BackupEncryptionStatusResponse), 200)]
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
    /// Requires step-up MFA verification with operation token <c>set-backup-password</c>. 409
    /// when another settings save kept this node's settings for 15 seconds, and 500 when
    /// <c>config.yaml</c> could not be written: then the mode is unchanged and, unless backups
    /// already used a stored password, the password key file is removed again.
    /// </summary>
    /// <param name="request">Request body containing the new password.</param>
    /// <returns>Success message with the new mode, or an error response.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("encryption/set-password")]
    [RequireStepUp(StepUpOps.SetBackupPassword)]
    [ProducesResponseType(typeof(BackupEncryptionModeChanged), 200)]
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

        if (await SetEncryptionModeAsync("StoredPassword") is { } notSaved)
        {
            if (BackupKeyManager.ParseMode(_config.Backup?.EncryptionMode) != BackupEncryptionMode.StoredPassword)
            {
                try { System.IO.File.Delete(passwordKeyPath); }
                catch (Exception ex) { Serilog.Log.Warning(ex, "Failed to delete the unused password key file"); }
            }
            return notSaved;
        }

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
    /// the caller must bootstrap or regenerate it first. Deletes the password key file once the
    /// mode is saved. Requires step-up MFA verification with operation token
    /// <c>change-backup-encryption-mode</c>. 409 when another settings save kept this node's
    /// settings for 15 seconds, and 500 when <c>config.yaml</c> could not be written: then the
    /// mode and the password key file are unchanged.
    /// </summary>
    /// <returns>Success message with the new mode, or an error response.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("encryption/revert-to-random-key")]
    [RequireStepUp(StepUpOps.ChangeBackupEncryptionMode)]
    [ProducesResponseType(typeof(BackupEncryptionModeChanged), 200)]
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

        if (await SetEncryptionModeAsync("RandomKey") is { } notSaved)
            return notSaved;

        if (System.IO.File.Exists(passwordKeyPath))
        {
            try { System.IO.File.Delete(passwordKeyPath); }
            catch (Exception ex) { Serilog.Log.Warning(ex, "Failed to delete password key file"); }
        }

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
    /// Sets the backup encryption mode and saves it under the settings gate. The mode names a key
    /// file on this host, so only this host's <c>config.yaml</c> is written
    /// (<see cref="ConfigSave.WriteFile"/>). A save that fails changes nothing: the mode in memory
    /// is put back, so the running process and its next start agree on the mode. A mode already in
    /// force is not saved again. Null when the mode is in force; otherwise the 409 to answer when
    /// another settings save kept the gate, or a 500 with a <c>correlationId</c> when the file could
    /// not be written. A request without the settings services
    /// (<see cref="SettingsServicesMissingException"/>) also puts the mode back, and fails the request.
    /// </summary>
    private async Task<IActionResult?> SetEncryptionModeAsync(string mode)
    {
        if (_config.Backup is not { } backup || BackupKeyManager.ParseMode(backup.EncryptionMode) == BackupKeyManager.ParseMode(mode))
            return null;
        var (hold, busy) = await ConfigSave.HoldAsync(HttpContext);
        if (busy != null)
            return busy;
        await using var heldGate = hold;
        var before = backup.EncryptionMode;
        backup.EncryptionMode = mode;
        try
        {
            ConfigSave.WriteFile(HttpContext, _config, _envOverlay);
            return null;
        }
        catch (SettingsServicesMissingException)
        {
            backup.EncryptionMode = before;
            throw;
        }
        catch (Exception ex)
        {
            backup.EncryptionMode = before;
            var correlationId = ModularCA.API.Middleware.CorrelationIdMiddleware.Of(HttpContext);
            Serilog.Log.Error(ex, "config.yaml could not be written; the backup encryption mode stays {Mode} (correlationId={CorrelationId})",
                BackupKeyManager.ParseMode(before), correlationId);
            return new ObjectResult(new
            {
                error = $"config.yaml on this host could not be written, so the backup encryption mode was not changed and stays {BackupKeyManager.ParseMode(before)}. "
                    + $"The server log has the cause under correlation id {correlationId}.",
                correlationId,
            }) { StatusCode = 500 };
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
/// Request body naming one archive in the backup directory, for a download or a deletion.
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
    /// The file name of the archive to restore, as the list returns it. Must be a file in the
    /// backup directory.
    /// </summary>
    public string FileName { get; set; } = string.Empty;

    /// <summary>
    /// Optional backup password, for an archive encrypted in <c>StoredPassword</c> mode that this
    /// host's backup password key cannot open: the key is missing, or the password was changed
    /// since the archive was made. Leave it blank otherwise.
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
    /// Single-use confirmation token returned by <c>POST /api/v1/admin/backup/preview-restore</c>,
    /// bound to the caller and to <c>fileName</c> and spent by the restore. Required by the
    /// restore, ignored by the preview.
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

/// <summary>The answer to an on-demand backup: the archive written.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="FileName">The archive's file name: the encrypted <c>.enc</c> the list shows.</param>
/// <param name="Path">The archive's full path on this host.</param>
public sealed record BackupCreateResult(string FileName, string Path);

/// <summary>One archive in the backup directory.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="FileName">The archive's file name.</param>
/// <param name="SizeBytes">Its size in bytes.</param>
/// <param name="CreatedUtc">When it was created (UTC).</param>
/// <param name="Encrypted">Whether it is an encrypted <c>.enc</c> archive.</param>
/// <param name="Uploaded">Whether it was taken in by upload (<c>modularca-upload-*.enc</c>).</param>
/// <param name="Verification">The last check of the archive: <c>passed</c>, <c>failed</c> or <c>unchecked</c>, when, the issues, and its source.</param>
public sealed record BackupArchiveItem(string FileName, long SizeBytes, DateTime CreatedUtc, bool Encrypted, bool Uploaded, BackupArchiveVerification Verification);

/// <summary>The answer to uploading a backup archive.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="FileName">The name the archive is kept under.</param>
/// <param name="UploadedName">The name it was sent with.</param>
/// <param name="SizeBytes">Its size in bytes.</param>
public sealed record BackupUploadResult(string FileName, string? UploadedName, long SizeBytes);

/// <summary>An uploaded archive that was deleted.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="FileName">The deleted archive's file name.</param>
/// <param name="SizeBytes">Its size in bytes.</param>
public sealed record BackupDeletedArchive(string FileName, long SizeBytes);

/// <summary>What is known of an archive before a restore, with the single-use token the restore needs.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="ConfirmationToken">The token for one <c>POST /api/v1/admin/backup/restore</c> of this archive by this caller.</param>
/// <param name="ExpiresInSeconds">How long the token is good for: 300.</param>
/// <param name="FileName">The archive's file name.</param>
/// <param name="SizeBytes">Its size in bytes.</param>
/// <param name="CreatedUtc">When it was created (UTC).</param>
/// <param name="Encrypted">Whether it is an encrypted <c>.enc</c> archive.</param>
/// <param name="Manifest">The manifest of a plain archive, as the archive holds it; null for an encrypted one or when none could be read.</param>
/// <param name="ManifestNote">Why <c>manifest</c> is null; null when it is given.</param>
public sealed record BackupRestorePreview(
    string ConfirmationToken,
    int ExpiresInSeconds,
    string FileName,
    long SizeBytes,
    DateTime CreatedUtc,
    bool Encrypted,
    JsonElement? Manifest,
    string? ManifestNote);

/// <summary>The answer to a restore that succeeded.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened and what to do next.</param>
/// <param name="FileName">The archive restored.</param>
/// <param name="Verdict">The restore's verdict.</param>
/// <param name="Restarting">Always true: the node restarts by itself.</param>
/// <param name="SignerRestartRequired">True with a remote signer, which must be restarted too.</param>
public sealed record BackupRestoreResult(string Message, string FileName, string Verdict, bool Restarting, bool SignerRestartRequired);

/// <summary>Disaster recovery readiness: the latest backup, its validity, the backup directory and any issues.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="LastBackupTimestamp">When the latest backup was created (UTC); null when there is none.</param>
/// <param name="LastBackupAgeHours">Its age in hours, to one decimal; null when there is none.</param>
/// <param name="BackupCount">The backups this instance made that are in the directory.</param>
/// <param name="LatestBackupValid">Whether the latest backup passed the structural check.</param>
/// <param name="KeystoreBackedUp">Whether the latest backup holds keystores; null when it is encrypted or there is none.</param>
/// <param name="ConfigBackedUp">Whether the latest backup holds the configuration; null when it is encrypted or there is none.</param>
/// <param name="DrReadiness"><c>Ready</c>, <c>Warning</c> or <c>Critical</c>.</param>
/// <param name="BackupDirectory">The backup directory on this host.</param>
/// <param name="Issues">What affects recovery; empty when nothing does.</param>
public sealed record BackupDrStatus(
    DateTime? LastBackupTimestamp,
    double? LastBackupAgeHours,
    int BackupCount,
    bool LatestBackupValid,
    bool? KeystoreBackedUp,
    bool? ConfigBackedUp,
    string DrReadiness,
    string BackupDirectory,
    IReadOnlyList<string> Issues);

/// <summary>The answer to changing the backup encryption mode.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened.</param>
/// <param name="Mode">The mode now in force: <c>StoredPassword</c> or <c>RandomKey</c>.</param>
public sealed record BackupEncryptionModeChanged(string Message, string Mode);
