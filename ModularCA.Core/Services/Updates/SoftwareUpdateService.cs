using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto.Parameters;

namespace ModularCA.Core.Services.Updates;

/// <summary>
/// The service's half of a software update from the console: it receives a signed package,
/// checks it, keeps it staged in <c>updates/</c>, and writes a request for the host helper, which
/// runs as root from systemd and installs it. The service never replaces its own program files
/// and cannot: they belong to root.
/// <para>
/// A package is accepted only when its trailer (<see cref="SignedPackage"/>) holds a signature by
/// the release key over the archive's length, SHA-256, version and platform, the archive matches
/// them, the platform is <c>linux-x64</c>, and the signed version is newer than the one that runs.
/// The file name is not relied on. The key is the one the composition root hands in: the key built
/// into the binary, and no other, in the product. Nothing in the console can name another, and
/// nothing here can switch the check off.
/// </para>
/// </summary>
public sealed partial class SoftwareUpdateService
{
    /// <summary>The largest package accepted, trailer included.</summary>
    public const long MaxPackageBytes = 512L * 1024 * 1024 + SignedPackage.TrailerLength;

    /// <summary>The largest upload request: the package and the multipart framing around it.</summary>
    public const long MaxUploadRequestBytes = MaxPackageBytes + 64 * 1024;

    /// <summary>How many times the archive's size must be free on each volume before it is accepted.</summary>
    public const int FreeSpaceFactor = 3;

    /// <summary>The largest result file the service reads, and the largest log it passes on from it.</summary>
    private const int MaxResultBytes = 64 * 1024, MaxResultLogChars = 8 * 1024;

    /// <summary>The name a staged package is kept under, the version between the fixed parts.</summary>
    [GeneratedRegex(@"^modularca-(?<version>[0-9A-Za-z.\-]+)-linux-x64\.tar\.gz$", RegexOptions.CultureInvariant)]
    private static partial Regex PackageName();

    private static readonly JsonSerializerOptions FileJson = new() { WriteIndented = false };

    private readonly SoftwareUpdateLayout _layout;
    private readonly MLDsaPublicKeyParameters _releaseKey;
    private readonly SoftwareUpdateHost _host;
    private readonly TimeProvider _time;
    private readonly object _gate = new();
    private readonly SemaphoreSlim _reportGate = new(1, 1);
    private string? _reportedHere;

    /// <summary>Creates the service.</summary>
    /// <param name="layout">Where its files live.</param>
    /// <param name="releaseKey">The key a package must be signed with: the built-in release key in the product.</param>
    /// <param name="currentVersion">The running version.</param>
    /// <param name="host">What it looks at on the host.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    public SoftwareUpdateService(SoftwareUpdateLayout layout, MLDsaPublicKeyParameters releaseKey, string currentVersion,
        SoftwareUpdateHost host, TimeProvider? time = null)
    {
        _layout = layout ?? throw new ArgumentNullException(nameof(layout));
        _releaseKey = releaseKey ?? throw new ArgumentNullException(nameof(releaseKey));
        _host = host ?? throw new ArgumentNullException(nameof(host));
        _time = time ?? TimeProvider.System;
        CurrentVersion = currentVersion ?? "";
        ReleaseKeyFingerprint = ReleaseSignature.Fingerprint(releaseKey);
    }

    /// <summary>The running version.</summary>
    public string CurrentVersion { get; }

    /// <summary>The SHA-256 of the release key a package is checked against.</summary>
    public string ReleaseKeyFingerprint { get; }

    /// <summary>
    /// The free bytes on the volume holding a path, or null when that cannot be told. A test
    /// replaces it.
    /// </summary>
    public Func<string, long?> FreeSpace { get; init; } = DefaultFreeSpace;

    /// <summary>The version this build carries, from its informational version without the commit.</summary>
    public static string AssemblyVersion()
    {
        var informational = typeof(SoftwareUpdateService).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "";
        var plus = informational.IndexOf('+');
        return plus >= 0 ? informational[..plus] : informational;
    }

    /// <summary>Whether the console may apply an update here, and if not, why.</summary>
    public UpdateEligibility Eligibility() => UpdateEligibility.Evaluate(_host.Facts(_layout));

    /// <summary>Everything the Software Update page shows.</summary>
    public SoftwareUpdateStatus Status()
    {
        var eligibility = Eligibility();
        return new SoftwareUpdateStatus
        {
            CurrentVersion = CurrentVersion,
            CanApply = eligibility.CanApply,
            ReasonCode = eligibility.ReasonCode,
            Reason = eligibility.Reason,
            CanStage = SoftwareUpdateHost.CanWrite(_layout.UpdatesDirectory),
            ReleaseKeyFingerprint = ReleaseKeyFingerprint,
            Staged = ReadStaged(),
            PendingRequest = ReadPendingRequest(),
            LastResult = ReadLastResult(),
            MaxPackageBytes = MaxPackageBytes,
        };
    }

    // ---- staging --------------------------------------------------------------------------------

    /// <summary>
    /// Refuses an upload of <paramref name="incomingBytes"/> when a volume the update uses has less
    /// than <see cref="FreeSpaceFactor"/> times that free: the updates directory's, and the
    /// application directory's, where the host helper unpacks and installs. A volume whose free
    /// space cannot be read is not held against it.
    /// </summary>
    /// <param name="incomingBytes">The size of the upload, or of the package.</param>
    public UpdateRefusal? CheckFreeSpace(long incomingBytes)
    {
        var needed = Math.Max(0, incomingBytes) * FreeSpaceFactor;
        foreach (var path in new[] { _layout.UpdatesDirectory, _layout.BaseDirectory }.Distinct())
        {
            var free = FreeSpace(path);
            if (free is { } bytes && bytes < needed)
                return new UpdateRefusal(UpdateRefusalCodes.InsufficientSpace,
                    $"The volume holding {path} has {Megabytes(bytes)} free; the update needs {Megabytes(needed)} there ({FreeSpaceFactor} times the package). Nothing was kept.");
        }
        return null;
    }

    /// <summary>
    /// Makes the directory one upload streams into: <c>updates/.upload-&lt;random&gt;</c>, owner-only.
    /// Null when the updates directory is missing or cannot be written.
    /// </summary>
    public UpdateUploadArea? BeginUpload()
    {
        try
        {
            if (!Directory.Exists(_layout.UpdatesDirectory))
                return null;
            var directory = Path.Combine(_layout.UpdatesDirectory, ".upload-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)));
            if (OperatingSystem.IsWindows())
                Directory.CreateDirectory(directory);
            else
                Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            return new UpdateUploadArea(directory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Streams one uploaded file to <paramref name="path"/>, a new owner-only file, and refuses it
    /// with <paramref name="tooLargeCode"/> once more than <paramref name="cap"/> bytes arrive; the
    /// partial file is then removed. Nothing is held in memory beyond one buffer.
    /// </summary>
    /// <param name="path">The file to create.</param>
    /// <param name="source">The upload's part.</param>
    /// <param name="cap">The most bytes accepted.</param>
    /// <param name="tooLargeCode">The refusal code for a part over <paramref name="cap"/>.</param>
    /// <param name="cancellationToken">Cancels the copy.</param>
    public static async Task<UpdateRefusal?> ReceiveAsync(string path, Stream source, long cap, string tooLargeCode, CancellationToken cancellationToken)
    {
        var tooLarge = false;
        await using (var target = OpenNewOwnerOnly(path))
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
        if (!tooLarge)
            return null;
        TryDeleteFile(path);
        return new UpdateRefusal(tooLargeCode, $"The package is larger than the {Megabytes(cap)} accepted.");
    }

    /// <summary>
    /// Checks the package in <paramref name="area"/> and, when it passes, makes it the staged
    /// package in place of any staged before. The checks are those of <see cref="Verify"/>, in its
    /// order, the first failure refusing. The package is kept under the name its signed version
    /// gives it. The upload directory is removed whatever the outcome.
    /// </summary>
    /// <param name="area">The upload's directory.</param>
    /// <param name="uploadedName">The name the upload gave, kept for display only.</param>
    /// <param name="actor">Who uploaded it.</param>
    public (StagedUpdate? Staged, UpdateRefusal? Refusal) Stage(UpdateUploadArea area, string? uploadedName, string actor)
    {
        ArgumentNullException.ThrowIfNull(area);
        try
        {
            if (File.Exists(_layout.RequestPath))
                return (null, PendingRefusal());
            var refusal = Verify(area.PackagePath, out var verified);
            if (refusal != null)
                return (null, refusal);
            var space = CheckFreeSpace(verified!.SizeBytes);
            if (space != null)
                return (null, space);

            var staged = new StagedUpdate
            {
                Version = verified.Version.Text,
                Platform = verified.Trailer.Platform,
                FileName = PackageFileName(verified.Version),
                UploadedName = uploadedName is null ? null : Cut(new string(uploadedName.Where(c => !char.IsControl(c)).ToArray()), 120),
                SizeBytes = verified.SizeBytes,
                Sha256 = verified.Sha256,
                ArchiveSha256 = verified.Trailer.Sha256,
                ArchiveLength = verified.Trailer.Length,
                SigningKeyFingerprint = verified.Trailer.KeyFingerprint,
                StagedAt = _time.GetUtcNow(),
                StagedBy = actor,
            };
            File.Move(area.PackagePath, Path.Combine(area.Directory, staged.FileName));
            FileSecurityUtil.CreateOwnerOnly(Path.Combine(area.Directory, Path.GetFileName(_layout.StagedManifestPath)),
                JsonSerializer.SerializeToUtf8Bytes(staged, FileJson));

            lock (_gate)
            {
                if (File.Exists(_layout.RequestPath))
                    return (null, PendingRefusal());
                if (Directory.Exists(_layout.StagedDirectory))
                    Directory.Delete(_layout.StagedDirectory, recursive: true);
                Directory.Move(area.Directory, _layout.StagedDirectory);
                DurableFile.FlushDirectory(_layout.UpdatesDirectory);
            }
            return (staged, null);
        }
        finally
        {
            TryDeleteDirectory(area.Directory);
        }
    }

    /// <summary>Removes an upload's directory and what it holds, for an upload refused before <see cref="Stage"/>.</summary>
    /// <param name="area">The upload's directory.</param>
    public static void DiscardUpload(UpdateUploadArea area)
    {
        ArgumentNullException.ThrowIfNull(area);
        TryDeleteDirectory(area.Directory);
    }

    /// <summary>The staged package, or null when none is staged or what is there cannot be read.</summary>
    public StagedUpdate? ReadStaged()
    {
        var staged = ReadJson<StagedUpdate>(_layout.StagedManifestPath, 16 * 1024);
        if (staged == null || !IsPackageName(staged.FileName) || !File.Exists(Path.Combine(_layout.StagedDirectory, staged.FileName)))
            return null;
        return staged;
    }

    /// <summary>Discards the staged package. Refused while an apply request waits for the host helper.</summary>
    /// <param name="discarded">What was staged, when anything was.</param>
    public UpdateRefusal? Discard(out StagedUpdate? discarded)
    {
        lock (_gate)
        {
            discarded = ReadStaged();
            if (File.Exists(_layout.RequestPath))
                return PendingRefusal();
            if (!Directory.Exists(_layout.StagedDirectory))
                return new UpdateRefusal(UpdateRefusalCodes.NothingStaged, "Nothing is staged.");
            Directory.Delete(_layout.StagedDirectory, recursive: true);
            DurableFile.FlushDirectory(_layout.UpdatesDirectory);
            return null;
        }
    }

    // ---- applying -------------------------------------------------------------------------------

    /// <summary>
    /// Asks the host helper to install the staged package: checks it again from disk, as when it
    /// was staged, then writes <c>updates/apply.request</c> whole (a temporary file flushed and
    /// renamed, the directory flushed), which the helper's path unit waits for. Refused when the
    /// install cannot be updated from the console, nothing is staged, a request already waits, or
    /// the staged files no longer pass.
    /// </summary>
    /// <param name="actor">Who asked.</param>
    public (UpdateApplyRequest? Request, UpdateRefusal? Refusal) RequestApply(string actor)
    {
        var eligibility = Eligibility();
        if (!eligibility.CanApply)
            return (null, new UpdateRefusal(UpdateRefusalCodes.NotEligible, eligibility.Reason ?? "This install cannot be updated from the console."));

        lock (_gate)
        {
            if (File.Exists(_layout.RequestPath))
                return (null, PendingRefusal());
            var staged = ReadStaged();
            if (staged == null)
                return (null, new UpdateRefusal(UpdateRefusalCodes.NothingStaged, "Nothing is staged. Upload a package first."));

            var refusal = Verify(Path.Combine(_layout.StagedDirectory, staged.FileName), out var verified);
            if (refusal == null && (!string.Equals(verified!.Sha256, staged.Sha256, StringComparison.Ordinal)
                    || !string.Equals(verified.Version.Text, staged.Version, StringComparison.Ordinal)))
                refusal = new UpdateRefusal(SignedPackage.Codes.HashMismatch, "The staged package has changed since it was staged.");
            if (refusal != null)
                return (null, new UpdateRefusal(UpdateRefusalCodes.StagedInvalid, $"The staged package no longer passes its checks ({refusal.Code}): {refusal.Message} Discard it and upload it again."));

            var request = new UpdateApplyRequest
            {
                RequestId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)),
                FileName = staged.FileName,
                Sha256 = verified!.Sha256,
                Version = verified.Version.Text,
                RequestedBy = actor,
                RequestedAt = _time.GetUtcNow(),
            };
            WriteRequest(request);
            return (request, null);
        }
    }

    /// <summary>The apply request waiting for the host helper, or null.</summary>
    public UpdateApplyRequest? ReadPendingRequest() => ReadJson<UpdateApplyRequest>(_layout.RequestPath, 4 * 1024);

    /// <summary>The host helper's last result, its log cut to a few KB, or null when there is none or it cannot be read.</summary>
    public UpdateResult? ReadLastResult()
    {
        var result = ReadJson<UpdateResult>(_layout.ResultPath, MaxResultBytes);
        if (result == null)
            return null;
        return result.Log.Length > MaxResultLogChars ? result with { Log = result.Log[^MaxResultLogChars..] } : result;
    }

    /// <summary>
    /// Records the host helper's last result in the audit log, once: <see cref="AuditActionType.UpdateApplied"/>
    /// for an install, <see cref="AuditActionType.UpdateFailed"/> otherwise, then marks it reported.
    /// Called at start and whenever the status is read, so a refusal the helper wrote while the
    /// service kept running is recorded too. An install is recorded as unsuccessful when the
    /// running version is not the one installed. Where the mark cannot be written, the result is
    /// recorded once by this process. Returns the result recorded, or null.
    /// </summary>
    /// <param name="audit">The audit log.</param>
    /// <param name="cancellationToken">Cancels the wait for another caller doing the same.</param>
    public async Task<UpdateResult?> ReportResultOnceAsync(IAuditService audit, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(audit);
        await _reportGate.WaitAsync(cancellationToken);
        try
        {
            var result = ReadLastResult();
            if (result == null)
                return null;
            var key = !string.IsNullOrEmpty(result.RequestId) && IsHex(result.RequestId, 32)
                ? result.RequestId
                : "sha256:" + Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(_layout.ResultPath)));
            var reported = ReadSmallText(_layout.ReportedPath, 256)?.Trim();
            if (string.Equals(reported, key, StringComparison.Ordinal) || string.Equals(_reportedHere, key, StringComparison.Ordinal))
                return null;

            var applied = string.Equals(result.Outcome, UpdateResult.Applied, StringComparison.Ordinal);
            var running = applied && string.Equals(result.ToVersion, CurrentVersion, StringComparison.Ordinal);
            var details = new
            {
                result.RequestId, result.FromVersion, result.ToVersion, result.Outcome, result.Reason, result.FinishedAt,
                signatureVerified = result.SignatureVerified,
                runningVersion = CurrentVersion,
            };
            await audit.LogAsync(
                applied ? AuditActionType.UpdateApplied : AuditActionType.UpdateFailed,
                null,
                "system",
                targetEntityType: "SoftwareUpdate",
                targetEntityId: result.ToVersion,
                details: details,
                success: running,
                errorMessage: running ? null : applied ? $"The host helper installed {result.ToVersion}, and {CurrentVersion} runs." : Cut(result.Reason, 500));
            _reportedHere = key;
            try
            {
                FileSecurityUtil.WriteOwnerOnly(_layout.ReportedPath, key);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
            return result;
        }
        finally
        {
            _reportGate.Release();
        }
    }

    // ---- checks ---------------------------------------------------------------------------------

    /// <summary>What the checks established about a package that passed them.</summary>
    /// <param name="Version">The version its signed trailer carries.</param>
    /// <param name="Trailer">The trailer.</param>
    /// <param name="Sha256">The SHA-256 of the whole package.</param>
    /// <param name="SizeBytes">The package's size.</param>
    internal sealed record VerifiedPackage(ReleaseVersion Version, SignedPackage.Trailer Trailer, string Sha256, long SizeBytes);

    /// <summary>
    /// The checks a package must pass to be staged or applied, in order; the first failure is
    /// returned: present and within the size cap; the trailer, its signature under the release key
    /// and the archive against it, and the platform <c>linux-x64</c> (<see cref="SignedPackage.Verify"/>,
    /// whose codes are passed on); a signed version this build can read; newer than the running one.
    /// </summary>
    internal UpdateRefusal? Verify(string packagePath, out VerifiedPackage? verified)
    {
        verified = null;
        if (!File.Exists(packagePath))
            return new UpdateRefusal(UpdateRefusalCodes.PackageMissing, "No package was given.");
        var size = new FileInfo(packagePath).Length;
        if (size > MaxPackageBytes)
            return new UpdateRefusal(UpdateRefusalCodes.PackageTooLarge, $"The package is larger than the {Megabytes(MaxPackageBytes)} accepted.");

        var package = SignedPackage.Verify(packagePath, _releaseKey, SignedPackage.LinuxX64);
        if (!package.Verified)
            return new UpdateRefusal(package.Code!, package.Message);
        var trailer = package.Trailer!;

        if (!ReleaseVersion.TryParse(trailer.Version, out var version) || version!.Text != trailer.Version)
            return new UpdateRefusal(UpdateRefusalCodes.VersionInvalid, $"The package's signed version, {Shown(trailer.Version)}, is not a version this build can compare.");
        if (!ReleaseVersion.TryParse(CurrentVersion, out var current))
            return new UpdateRefusal(UpdateRefusalCodes.CurrentVersionUnknown, $"The running version, {Shown(CurrentVersion)}, cannot be compared, so no package is accepted.");
        var order = version.CompareTo(current);
        if (order == 0)
            return new UpdateRefusal(UpdateRefusalCodes.SameVersion, $"{version.Text} is the version that runs. A package is accepted only when it is newer.");
        if (order < 0)
            return new UpdateRefusal(UpdateRefusalCodes.Downgrade, $"{version.Text} is older than {current!.Text}, the version that runs. Going back is a restore, not an update.");

        verified = new VerifiedPackage(version, trailer, package.FileSha256!, size);
        return null;
    }

    /// <summary>The name a package of <paramref name="version"/> is kept under.</summary>
    public static string PackageFileName(ReleaseVersion version) => $"modularca-{version.Text}-linux-x64.tar.gz";

    /// <summary>Whether <paramref name="name"/> is the name a staged package is kept under, with no path in it.</summary>
    public static bool IsPackageName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.IndexOfAny(['/', '\\']) >= 0)
            return false;
        var match = PackageName().Match(name);
        return match.Success
            && ReleaseVersion.TryParse(match.Groups["version"].Value, out var version)
            && string.Equals(version!.Text, match.Groups["version"].Value, StringComparison.Ordinal);
    }

    // ---- files ----------------------------------------------------------------------------------

    /// <summary>Writes the request as a temporary file, flushed, renamed to its name and the directory flushed, so the helper never reads part of one.</summary>
    private void WriteRequest(UpdateApplyRequest request)
    {
        var temp = Path.Combine(_layout.UpdatesDirectory, $".{SoftwareUpdateLayout.RequestFileName}.{Guid.NewGuid():N}.tmp");
        DurableFile.WriteNewOwnerOnly(temp, JsonSerializer.SerializeToUtf8Bytes(request, FileJson));
        try
        {
            File.Move(temp, _layout.RequestPath, overwrite: false);
        }
        catch
        {
            TryDeleteFile(temp);
            throw;
        }
        DurableFile.FlushDirectory(_layout.UpdatesDirectory);
    }

    /// <summary>The refusal while an apply request waits for the host helper.</summary>
    private static UpdateRefusal PendingRefusal()
        => new(UpdateRefusalCodes.ApplyPending, "An update is waiting for the host helper to apply it. Wait for its result.");

    /// <summary>Reads a small JSON file as <typeparamref name="T"/>; null when it is missing, larger than <paramref name="cap"/>, a link, or not that shape.</summary>
    private static T? ReadJson<T>(string path, int cap) where T : class
    {
        var bytes = ReadSmall(path, cap);
        if (bytes == null)
            return null;
        try
        {
            return JsonSerializer.Deserialize<T>(bytes, FileJson);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Reads a small text file; null when it is missing, larger than <paramref name="cap"/> or a link.</summary>
    private static string? ReadSmallText(string path, int cap)
        => ReadSmall(path, cap) is { } bytes ? System.Text.Encoding.UTF8.GetString(bytes) : null;

    /// <summary>The bytes of a regular file of at most <paramref name="cap"/> bytes; null otherwise, never throwing.</summary>
    private static byte[]? ReadSmall(string path, int cap)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.LinkTarget != null || info.Length > cap)
                return null;
            return File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Creates <paramref name="path"/>, which must not exist, owner-only from the start.</summary>
    private static FileStream OpenNewOwnerOnly(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, Options = FileOptions.Asynchronous };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, options);
    }

    /// <summary>The free bytes of the volume holding <paramref name="path"/>, or null.</summary>
    private static long? DefaultFreeSpace(string path)
    {
        try
        {
            return Directory.Exists(path) ? new DriveInfo(path).AvailableFreeSpace : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Deletes a file; a failure is ignored.</summary>
    private static void TryDeleteFile(string path)
    {
        try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>Deletes a directory and what it holds; a failure is ignored.</summary>
    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>Whether <paramref name="text"/> is <paramref name="length"/> lowercase hex digits.</summary>
    private static bool IsHex(string text, int length) => text.Length == length && text.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');

    /// <summary>A size in MiB, for a message.</summary>
    private static string Megabytes(long bytes) => bytes >= 1024 * 1024 ? $"{bytes / (1024.0 * 1024.0):0.#} MiB" : $"{bytes / 1024.0:0.#} KiB";

    /// <summary>A name from the client, quoted and cut short, for a message.</summary>
    private static string Shown(string? text) => text is null ? "(none)" : $"\"{Cut(text, 120)}\"";

    /// <summary><paramref name="text"/> cut to <paramref name="max"/> characters.</summary>
    private static string Cut(string text, int max) => text.Length <= max ? text : text[..max] + "...";
}
