using System.Text.Json.Serialization;

namespace ModularCA.Core.Services.Updates;

/// <summary>
/// Where the software update keeps its files: <c>updates/</c> under the application directory, a
/// runtime directory the service account owns (install.sh <c>RUNTIME_DIRS</c>, the unit's
/// <c>ReadWritePaths=</c>). The host helper reads the same names.
/// </summary>
/// <param name="BaseDirectory">The application directory, <c>AppContext.BaseDirectory</c> in the product.</param>
public sealed record SoftwareUpdateLayout(string BaseDirectory)
{
    /// <summary>The name of the runtime directory under the application directory.</summary>
    public const string UpdatesFolder = "updates";

    /// <summary>The name of the request file the host helper's path unit watches.</summary>
    public const string RequestFileName = "apply.request";

    /// <summary>The name of the file the host helper writes when it has finished.</summary>
    public const string ResultFileName = "last-result.json";

    /// <summary>The directory that holds the runtime files of the update.</summary>
    public string UpdatesDirectory => Path.Combine(BaseDirectory, UpdatesFolder);

    /// <summary>The staged package and <c>staged.json</c>.</summary>
    public string StagedDirectory => Path.Combine(UpdatesDirectory, "staged");

    /// <summary>What the service recorded about the staged package when it accepted it.</summary>
    public string StagedManifestPath => Path.Combine(StagedDirectory, "staged.json");

    /// <summary>The request to apply the staged package, for the host helper.</summary>
    public string RequestPath => Path.Combine(UpdatesDirectory, RequestFileName);

    /// <summary>The host helper's account of its last run.</summary>
    public string ResultPath => Path.Combine(UpdatesDirectory, ResultFileName);

    /// <summary>The request id of the result already recorded in the audit log.</summary>
    public string ReportedPath => Path.Combine(UpdatesDirectory, "last-result.reported");
}

/// <summary>
/// Why staging or applying an update was refused: a stable code and a sentence. The codes of a
/// package that does not verify are <see cref="ModularCA.Shared.Signing.SignedPackage.Codes"/>,
/// passed on as they are.
/// </summary>
public static class UpdateRefusalCodes
{
    /// <summary>The upload carried no package.</summary>
    public const string PackageMissing = "package_missing";
    /// <summary>The upload is not a multipart form, or a part is unknown or repeated.</summary>
    public const string BadUpload = "bad_upload";
    /// <summary>The package is larger than the cap.</summary>
    public const string PackageTooLarge = "package_too_large";
    /// <summary>The trailer's version is not a version this build can compare.</summary>
    public const string VersionInvalid = "version_invalid";
    /// <summary>The package is the version that runs.</summary>
    public const string SameVersion = "same_version";
    /// <summary>The package is older than the version that runs.</summary>
    public const string Downgrade = "downgrade";
    /// <summary>The running version cannot be read, so nothing can be compared with it.</summary>
    public const string CurrentVersionUnknown = "current_version_unknown";
    /// <summary>A volume has less room than the update needs.</summary>
    public const string InsufficientSpace = "insufficient_space";
    /// <summary>The updates directory is missing or cannot be written.</summary>
    public const string UpdatesUnavailable = "updates_unavailable";
    /// <summary>An apply request is waiting for the host helper.</summary>
    public const string ApplyPending = "apply_pending";
    /// <summary>Nothing is staged.</summary>
    public const string NothingStaged = "nothing_staged";
    /// <summary>The staged package no longer passes the checks it passed when staged.</summary>
    public const string StagedInvalid = "staged_invalid";
    /// <summary>This install cannot be updated from the console.</summary>
    public const string NotEligible = "not_eligible";
}

/// <summary>A refusal of staging or of an apply request.</summary>
/// <param name="Code">One of <see cref="UpdateRefusalCodes"/>.</param>
/// <param name="Message">What was refused and why, for the console.</param>
public sealed record UpdateRefusal(string Code, string Message);

/// <summary>The package that is staged, as <c>staged.json</c> records it.</summary>
public sealed record StagedUpdate
{
    /// <summary>The version, from the signed trailer.</summary>
    [JsonPropertyName("version")] public required string Version { get; init; }
    /// <summary>The platform, from the signed trailer.</summary>
    [JsonPropertyName("platform")] public required string Platform { get; init; }
    /// <summary>The name the package is kept under, <c>modularca-&lt;version&gt;-linux-x64.tar.gz</c>, made from the signed version.</summary>
    [JsonPropertyName("fileName")] public required string FileName { get; init; }
    /// <summary>The name the upload gave, for display only; nothing relies on it.</summary>
    [JsonPropertyName("uploadedName")] public string? UploadedName { get; init; }
    /// <summary>The package's size in bytes, trailer included.</summary>
    [JsonPropertyName("sizeBytes")] public required long SizeBytes { get; init; }
    /// <summary>The SHA-256 of the whole package, trailer included, lowercase hex.</summary>
    [JsonPropertyName("sha256")] public required string Sha256 { get; init; }
    /// <summary>The SHA-256 of the archive before the trailer, as the trailer signs it.</summary>
    [JsonPropertyName("archiveSha256")] public required string ArchiveSha256 { get; init; }
    /// <summary>The length of the archive before the trailer.</summary>
    [JsonPropertyName("archiveLength")] public required long ArchiveLength { get; init; }
    /// <summary>The SHA-256 of the key that signed the package.</summary>
    [JsonPropertyName("signingKeyFingerprint")] public required string SigningKeyFingerprint { get; init; }
    /// <summary>When it was staged.</summary>
    [JsonPropertyName("stagedAt")] public required DateTimeOffset StagedAt { get; init; }
    /// <summary>Who staged it.</summary>
    [JsonPropertyName("stagedBy")] public required string StagedBy { get; init; }
}

/// <summary>The request the service writes for the host helper, <c>updates/apply.request</c>.</summary>
public sealed record UpdateApplyRequest
{
    /// <summary>A random id, 32 lowercase hex digits; the helper's result carries it back.</summary>
    [JsonPropertyName("requestId")] public required string RequestId { get; init; }
    /// <summary>The staged package's file name under <c>updates/staged/</c>.</summary>
    [JsonPropertyName("fileName")] public required string FileName { get; init; }
    /// <summary>The SHA-256 of the whole staged package, lowercase hex.</summary>
    [JsonPropertyName("sha256")] public required string Sha256 { get; init; }
    /// <summary>The version from the package's signed trailer.</summary>
    [JsonPropertyName("version")] public required string Version { get; init; }
    /// <summary>Who asked for it.</summary>
    [JsonPropertyName("requestedBy")] public required string RequestedBy { get; init; }
    /// <summary>When it was asked for.</summary>
    [JsonPropertyName("requestedAt")] public required DateTimeOffset RequestedAt { get; init; }
}

/// <summary>The host helper's account of its last run, <c>updates/last-result.json</c>.</summary>
public sealed record UpdateResult
{
    /// <summary>The request it ran for; empty when the request could not be read.</summary>
    [JsonPropertyName("requestId")] public string RequestId { get; init; } = "";
    /// <summary>The version installed before the run.</summary>
    [JsonPropertyName("fromVersion")] public string FromVersion { get; init; } = "";
    /// <summary>The version the run was for.</summary>
    [JsonPropertyName("toVersion")] public string ToVersion { get; init; } = "";
    /// <summary><c>applied</c>, <c>refused</c> (nothing was run) or <c>failed</c> (the installer did not finish, or refused).</summary>
    [JsonPropertyName("outcome")] public string Outcome { get; init; } = "";
    /// <summary>A short reason.</summary>
    [JsonPropertyName("reason")] public string Reason { get; init; } = "";
    /// <summary>When the run finished.</summary>
    [JsonPropertyName("finishedAt")] public string FinishedAt { get; init; } = "";
    /// <summary>The end of the installer's output, a few KB at most.</summary>
    [JsonPropertyName("log")] public string Log { get; init; } = "";
    /// <summary>
    /// False when an operator ran the helper by hand with <c>--no-verify-package</c>, so the
    /// package's signature was not checked; null when the result does not say.
    /// </summary>
    [JsonPropertyName("signatureVerified")] public bool? SignatureVerified { get; init; }

    /// <summary>The outcome of a run that installed the new build.</summary>
    public const string Applied = "applied";
}

/// <summary>What the service can see of the host, to decide whether the console may apply an update.</summary>
/// <param name="IsLinux">The process runs on Linux.</param>
/// <param name="UnderSystemd">The process runs as a systemd service.</param>
/// <param name="InContainer">A container marker is present.</param>
/// <param name="DebianPackage">The <c>modularca</c> Debian package is installed.</param>
/// <param name="InExpectedDirectory">The application directory is <c>/opt/modularca</c>.</param>
/// <param name="InstalledByScript">install.sh's unit is in <c>/etc/systemd/system</c>.</param>
/// <param name="HelperInstalled">The host helper's script and path unit are installed.</param>
/// <param name="HelperEnabled">The host helper's path unit is enabled.</param>
/// <param name="UpdatesWritable">The updates directory exists and the service can write it.</param>
public sealed record UpdateHostFacts(
    bool IsLinux, bool UnderSystemd, bool InContainer, bool DebianPackage, bool InExpectedDirectory,
    bool InstalledByScript, bool HelperInstalled, bool HelperEnabled, bool UpdatesWritable);

/// <summary>Whether the console may apply an update here, and if not, why.</summary>
/// <param name="CanApply">True when every condition holds.</param>
/// <param name="ReasonCode">The first condition that does not hold; null when <paramref name="CanApply"/>.</param>
/// <param name="Reason">The same, as a sentence.</param>
public sealed record UpdateEligibility(bool CanApply, string? ReasonCode, string? Reason)
{
    /// <summary>The reason codes, in the order they are checked.</summary>
    public static class Codes
    {
        /// <summary>Not Linux.</summary>
        public const string NotLinux = "not_linux";
        /// <summary>In a container.</summary>
        public const string Container = "container";
        /// <summary>Installed from the Debian package.</summary>
        public const string DebianPackage = "debian_package";
        /// <summary>Not a systemd service.</summary>
        public const string NotSystemd = "not_systemd";
        /// <summary>Not in <c>/opt/modularca</c>.</summary>
        public const string UnexpectedDirectory = "unexpected_directory";
        /// <summary>Not installed by install.sh.</summary>
        public const string NotScriptInstall = "not_script_install";
        /// <summary>The host helper is not installed (an install from before it).</summary>
        public const string HelperMissing = "helper_missing";
        /// <summary>The host helper is installed and an operator turned it off.</summary>
        public const string HelperDisabled = "helper_disabled";
        /// <summary>The updates directory cannot be written.</summary>
        public const string UpdatesUnavailable = "updates_unavailable";
    }

    /// <summary>Decides from <paramref name="facts"/>; the first condition that does not hold is the reason.</summary>
    /// <param name="facts">What the service sees of the host.</param>
    public static UpdateEligibility Evaluate(UpdateHostFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);
        if (!facts.IsLinux)
            return No(Codes.NotLinux, "This instance does not run on Linux.");
        if (facts.InContainer)
            return No(Codes.Container, "This instance runs in a container: upgrade it by replacing the image.");
        if (facts.DebianPackage)
            return No(Codes.DebianPackage, "This instance was installed from the Debian package: upgrade it with the release's .deb.");
        if (!facts.UnderSystemd)
            return No(Codes.NotSystemd, "This instance does not run as a systemd service.");
        if (!facts.InExpectedDirectory)
            return No(Codes.UnexpectedDirectory, "This instance does not run from /opt/modularca, where install.sh puts it.");
        if (!facts.InstalledByScript)
            return No(Codes.NotScriptInstall, "This instance was not installed by install.sh.");
        if (!facts.HelperInstalled)
            return No(Codes.HelperMissing, "The host update helper is not installed; install.sh installs it with the next manual upgrade.");
        if (!facts.HelperEnabled)
            return No(Codes.HelperDisabled, "The host update helper is turned off on this host.");
        if (!facts.UpdatesWritable)
            return No(Codes.UpdatesUnavailable, "The updates directory is missing or cannot be written by the service.");
        return new UpdateEligibility(true, null, null);
    }

    /// <summary>A refusal with <paramref name="code"/> and <paramref name="reason"/>.</summary>
    private static UpdateEligibility No(string code, string reason) => new(false, code, reason);
}

/// <summary>The status the console's Software Update page shows.</summary>
public sealed record SoftwareUpdateStatus
{
    /// <summary>The running version.</summary>
    public required string CurrentVersion { get; init; }
    /// <summary>Whether the console may apply an update here.</summary>
    public required bool CanApply { get; init; }
    /// <summary>Why not, as a code; null when it may.</summary>
    public string? ReasonCode { get; init; }
    /// <summary>Why not, as a sentence; null when it may.</summary>
    public string? Reason { get; init; }
    /// <summary>Whether the updates directory can be written, so a package can be staged.</summary>
    public required bool CanStage { get; init; }
    /// <summary>The SHA-256 of the built-in release key, the only key a package is checked against.</summary>
    public required string ReleaseKeyFingerprint { get; init; }
    /// <summary>The staged package, if any.</summary>
    public StagedUpdate? Staged { get; init; }
    /// <summary>The apply request waiting for the host helper, if any.</summary>
    public UpdateApplyRequest? PendingRequest { get; init; }
    /// <summary>The host helper's last result, if any.</summary>
    public UpdateResult? LastResult { get; init; }
    /// <summary>The largest package accepted, in bytes.</summary>
    public required long MaxPackageBytes { get; init; }
}

/// <summary>A directory under <c>updates/</c> that one upload streams its package into.</summary>
/// <param name="Directory">The directory, owner-only.</param>
public sealed record UpdateUploadArea(string Directory)
{
    /// <summary>Where the package is written while it arrives.</summary>
    public string PackagePath => Path.Combine(Directory, "package.part");
}
