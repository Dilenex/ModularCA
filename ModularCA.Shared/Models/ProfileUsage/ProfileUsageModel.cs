namespace ModularCA.Shared.Models.ProfileUsage;

/// <summary>
/// What uses one profile, for its "Used by" list and for the refusal that keeps it from being
/// deleted while anything does. Things the caller may not see are counted in
/// <see cref="HiddenUsers"/>, never named.
/// </summary>
public class ProfileUsageModel
{
    /// <summary>The live users the caller may see, by name.</summary>
    public List<ProfileUserModel> Users { get; set; } = new();

    /// <summary>Live users in spaces the caller cannot see: counted, not named.</summary>
    public int HiddenUsers { get; set; }

    /// <summary>Certificate requests made under the profile that still wait for approval or issuance.</summary>
    public int OpenRequests { get; set; }

    /// <summary>Enrollment tokens that can still be used and name the profile.</summary>
    public int EnrollmentTokens { get; set; }

    /// <summary>Bulk reissue runs, planned or under way, that issue under the profile.</summary>
    public int BulkReissueRuns { get; set; }

    /// <summary>Finished certificate requests that name the profile: history, kept true.</summary>
    public int PastRequests { get; set; }

    /// <summary>Certificates issued under the profile: history, kept true.</summary>
    public int IssuedCertificates { get; set; }

    /// <summary>What the application finds the profile by name for, or null.</summary>
    public string? SystemPurpose { get; set; }

    /// <summary>
    /// Why the profile cannot be deleted, in one sentence the console shows beside its disabled
    /// Delete, or null when it can be.
    /// </summary>
    public string? DeleteBlockedReason { get; set; }
}

/// <summary>One live user of a profile.</summary>
public class ProfileUserModel
{
    /// <summary>What uses the profile: one of the <see cref="ProfileUserKinds"/>.</summary>
    public string Kind { get; set; } = string.Empty;

    /// <summary>The user's id: the profile, template or CA it names; null for a protocol default.</summary>
    public Guid? Id { get; set; }

    /// <summary>The user's name as the console shows it.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>How it uses the profile, in a few words ("ACME", "OCSP Responder certificate", "default").</summary>
    public string? Detail { get; set; }

    /// <summary>
    /// Whether the user is a protocol switched off, for its CA or instance-wide, or the default of
    /// a protocol switched off instance-wide: it issues nothing now, yet still names the profile
    /// and keeps it from deletion.
    /// </summary>
    public bool Off { get; set; }
}

/// <summary>The values of <see cref="ProfileUserModel.Kind"/>.</summary>
public static class ProfileUserKinds
{
    /// <summary>A system purpose: the application finds the profile by its name.</summary>
    public const string System = "System";

    /// <summary>A CA issues one of its own certificates (OCSP responder, TSA, CMP signer) from it; <see cref="ProfileUserModel.Id"/> is the CA.</summary>
    public const string CaCertificate = "CaCertificate";

    /// <summary>A CA's only signing profile: its subordinate CAs and re-keys are signed under it; <see cref="ProfileUserModel.Id"/> is the CA.</summary>
    public const string IssuingCa = "IssuingCa";

    /// <summary>A CA's protocol issues under it; <see cref="ProfileUserModel.Id"/> is the CA.</summary>
    public const string Protocol = "Protocol";

    /// <summary>A protocol default for new CAs names it.</summary>
    public const string ProtocolDefault = "ProtocolDefault";

    /// <summary>A certificate template names it.</summary>
    public const string Template = "Template";

    /// <summary>A request profile names it as its default or among its allowed certificate profiles.</summary>
    public const string RequestProfile = "RequestProfile";

    /// <summary>A signing profile lists it among its allowed certificate profiles.</summary>
    public const string SigningProfile = "SigningProfile";

    /// <summary>A certificate profile names it as its parent.</summary>
    public const string ChildCertProfile = "ChildCertProfile";

    /// <summary>A signing profile names it as its parent.</summary>
    public const string ChildSigningProfile = "ChildSigningProfile";

    /// <summary>A request profile names it as its parent.</summary>
    public const string ChildRequestProfile = "ChildRequestProfile";

    /// <summary>An SSH request profile lists it among its allowed SSH profiles.</summary>
    public const string SshRequestProfile = "SshRequestProfile";
}
