using System.Text.RegularExpressions;
using ModularCA.Core.Services.SchedulerJobs;

namespace ModularCA.Core.Services;

/// <summary>
/// The archives the console lists, downloads and takes in by upload, and the checks on their
/// names. Two kinds of file in the backup directory are archives here: backups this instance made
/// (<c>modularca-backup-*.zip</c> and <c>.enc</c>, <see cref="BackupRetention.Archives"/>) and
/// archives uploaded from the console (<c>modularca-upload-*.enc</c>). An uploaded archive is kept
/// under its own prefix so that retention never prunes a local backup to make room for it, and the
/// verification job, the DR status and the hub's inventory, which go by
/// <c>modularca-backup-*</c>, never take it for this instance's latest backup.
/// </summary>
public static class BackupArchiveFiles
{
    /// <summary>The prefix of a backup this instance made.</summary>
    public const string BackupPrefix = "modularca-backup-";

    /// <summary>The prefix an uploaded archive is kept under.</summary>
    public const string UploadPrefix = "modularca-upload-";

    /// <summary>The largest archive the console upload accepts: 2 GiB. A larger one goes onto the host by copy.</summary>
    public const long MaxUploadBytes = 2L * 1024 * 1024 * 1024;

    /// <summary>The largest upload request: the archive and the multipart framing around it.</summary>
    public const long MaxUploadRequestBytes = MaxUploadBytes + 64 * 1024;

    /// <summary>The multipart part that carries an uploaded archive.</summary>
    public const string UploadPart = "archive";

    /// <summary>The length of the header every current encrypted archive starts with (<c>MCAB</c>, version, mode, salt, scrypt parameters, nonce, tag).</summary>
    public const int EncryptedHeaderLength = 66;

    private static readonly Regex UploadName = new(@"^modularca-(?:backup|upload)-(?<stem>[A-Za-z0-9-]{1,120})\.enc\z",
        RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, TimeSpan.FromSeconds(1));

    private static StringComparison PathComparison =>
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    /// <summary>
    /// The archives in <paramref name="backupDirectory"/>, newest first: this instance's backups
    /// and the uploaded ones. A link is never listed. None when the directory does not exist.
    /// </summary>
    /// <param name="backupDirectory">The backup directory.</param>
    public static IReadOnlyList<FileInfo> List(string backupDirectory)
    {
        var directory = new DirectoryInfo(backupDirectory);
        if (!directory.Exists)
            return [];
        return BackupRetention.Archives(backupDirectory)
            .Concat(directory.GetFiles(UploadPrefix + "*.enc"))
            .Where(f => f.Extension is ".zip" or ".enc" && (f.Attributes & FileAttributes.ReparsePoint) == 0 && f.LinkTarget == null)
            .OrderByDescending(f => f.CreationTimeUtc)
            .ThenByDescending(f => f.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Whether <paramref name="fileName"/> names an archive uploaded from the console.</summary>
    /// <param name="fileName">An archive's file name.</param>
    public static bool IsUploaded(string fileName) => fileName.StartsWith(UploadPrefix, StringComparison.Ordinal);

    /// <summary>
    /// The archive named <paramref name="fileName"/>, or null. The name must be a bare file name
    /// (no directory, no separator of either kind, no leading dot), its full path must lie
    /// directly in <paramref name="backupDirectory"/>, and it must be one of the names
    /// <see cref="List"/> returns, compared exactly.
    /// </summary>
    /// <param name="backupDirectory">The backup directory.</param>
    /// <param name="fileName">The name as the caller sent it.</param>
    public static FileInfo? Find(string backupDirectory, string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Length > 255
            || fileName.StartsWith('.')
            || fileName.IndexOfAny(['/', '\\', ':', '\0']) >= 0
            || fileName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0
            || !string.Equals(Path.GetFileName(fileName), fileName, StringComparison.Ordinal)
            || !(fileName.StartsWith(BackupPrefix, StringComparison.Ordinal) || fileName.StartsWith(UploadPrefix, StringComparison.Ordinal)))
            return null;

        var directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(backupDirectory));
        var full = Path.GetFullPath(Path.Combine(directory, fileName));
        if (!string.Equals(Path.GetDirectoryName(full), directory, PathComparison))
            return null;

        return List(directory).FirstOrDefault(f => string.Equals(f.Name, fileName, StringComparison.Ordinal));
    }

    /// <summary>
    /// The name an uploaded archive is kept under, or null when <paramref name="uploadedName"/> is
    /// not the name of an encrypted archive: <c>modularca-backup-&lt;stem&gt;.enc</c> (or
    /// <c>modularca-upload-&lt;stem&gt;.enc</c>, one downloaded from an upload), where the stem is
    /// letters, digits and hyphens. It is kept as <c>modularca-upload-&lt;stem&gt;.enc</c>.
    /// </summary>
    /// <param name="uploadedName">The file name the browser sent.</param>
    public static string? StoredNameForUpload(string? uploadedName)
    {
        if (string.IsNullOrEmpty(uploadedName))
            return null;
        var match = UploadName.Match(uploadedName);
        return match.Success ? UploadPrefix + match.Groups["stem"].Value + ".enc" : null;
    }

    /// <summary>
    /// A new path in <paramref name="backupDirectory"/> to receive an upload into. Its name
    /// matches no archive pattern and has neither archive extension, so nothing that lists, prunes,
    /// verifies or inventories archives sees it while it arrives.
    /// </summary>
    /// <param name="backupDirectory">The backup directory.</param>
    public static string UploadPartPath(string backupDirectory)
        => Path.Combine(backupDirectory, $".upload-{Guid.NewGuid():N}.part");

    /// <summary>
    /// Streams <paramref name="source"/> to <paramref name="path"/>, a new owner-only file, one
    /// buffer at a time. Returns false, and removes what was written, once more than
    /// <paramref name="cap"/> bytes arrive.
    /// </summary>
    /// <param name="path">The file to create; it must not exist.</param>
    /// <param name="source">The upload's part.</param>
    /// <param name="cap">The most bytes accepted.</param>
    /// <param name="cancellationToken">Cancels the copy.</param>
    public static async Task<bool> ReceiveAsync(string path, Stream source, long cap, CancellationToken cancellationToken)
    {
        var tooLarge = false;
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, Options = FileOptions.Asynchronous };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        await using (var target = new FileStream(path, options))
        {
            var buffer = new byte[81920];
            long total = 0;
            int read;
            while ((read = await source.ReadAsync(buffer, cancellationToken)) > 0)
            {
                total += read;
                if (total > cap)
                {
                    tooLarge = true;
                    break;
                }
                await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }
            if (!tooLarge)
                await target.FlushAsync(cancellationToken);
        }
        if (tooLarge)
            TryDelete(path);
        return !tooLarge;
    }

    /// <summary>
    /// Whether the file at <paramref name="path"/> is an encrypted ModularCA backup archive, as far
    /// as can be told without its key: it starts with the current header
    /// (<see cref="BackupVerificationJob.ValidateEncryptedHeader"/>) and carries ciphertext after
    /// it. A legacy archive without the <c>MCAB</c> header is refused here, since any file passes
    /// the legacy check.
    /// </summary>
    /// <param name="path">The received file.</param>
    /// <returns>Whether it passed, and the reasons when it did not.</returns>
    public static (bool Valid, List<string> Issues) CheckUploadedArchive(string path)
        => BackupVerificationJob.ValidateEncryptedHeader(new FileInfo(path), requireCurrentFormat: true);

    /// <summary>Whether the volume holding <paramref name="directory"/> has twice <paramref name="bytes"/> free; true when that cannot be told.</summary>
    /// <param name="directory">The backup directory.</param>
    /// <param name="bytes">The size about to arrive.</param>
    public static bool HasRoomFor(string directory, long bytes)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(directory));
            if (string.IsNullOrEmpty(root))
                return true;
            var free = OperatingSystem.IsWindows()
                ? new DriveInfo(root).AvailableFreeSpace
                : new DriveInfo(directory).AvailableFreeSpace;
            return free >= Math.Max(0, bytes) * 2;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return true;
        }
    }

    /// <summary>Deletes <paramref name="path"/> if it is there, ignoring a failure.</summary>
    /// <param name="path">The file.</param>
    public static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    /// <summary>
    /// What is known of whether <paramref name="archive"/> passed its integrity checks: for a
    /// backup, what the verification job recorded for it (<see cref="BackupVerificationRecord"/>);
    /// for an uploaded archive, the header check it passed when it was taken in, since it would not
    /// have been kept otherwise and the job does not look at uploads.
    /// </summary>
    /// <param name="archive">The archive.</param>
    /// <param name="record">The job's record, or null when there is none.</param>
    public static BackupArchiveVerification VerificationOf(FileInfo archive, BackupVerificationRecord? record)
    {
        if (IsUploaded(archive.Name))
            return new BackupArchiveVerification(BackupArchiveVerification.Passed, archive.CreationTimeUtc, null, BackupArchiveVerification.FromUpload);
        var found = record?.Archives.FirstOrDefault(a => string.Equals(a.FileName, archive.Name, StringComparison.Ordinal));
        if (found == null)
            return new BackupArchiveVerification(BackupArchiveVerification.Unchecked, null, null, null);
        return new BackupArchiveVerification(
            found.Valid ? BackupArchiveVerification.Passed : BackupArchiveVerification.Failed,
            found.CheckedAtUtc ?? record!.VerifiedAtUtc,
            found.Valid ? null : found.Issues,
            BackupArchiveVerification.FromJob);
    }
}

/// <summary>Whether an archive passed its integrity checks, as the archive list reports it.</summary>
/// <param name="State"><see cref="Passed"/>, <see cref="Failed"/> or <see cref="Unchecked"/>.</param>
/// <param name="CheckedAtUtc">When it was checked; null when it has not been.</param>
/// <param name="Issues">Why it failed; null unless it failed and the reasons were recorded.</param>
/// <param name="Source"><see cref="FromJob"/> or <see cref="FromUpload"/>; null when unchecked.</param>
public sealed record BackupArchiveVerification(string State, DateTime? CheckedAtUtc, IReadOnlyList<string>? Issues, string? Source)
{
    /// <summary>The archive passed.</summary>
    public const string Passed = "passed";
    /// <summary>The archive failed.</summary>
    public const string Failed = "failed";
    /// <summary>No check has been recorded for the archive.</summary>
    public const string Unchecked = "unchecked";
    /// <summary>Checked by the verification job.</summary>
    public const string FromJob = "job";
    /// <summary>Checked when it was uploaded.</summary>
    public const string FromUpload = "upload";
}
