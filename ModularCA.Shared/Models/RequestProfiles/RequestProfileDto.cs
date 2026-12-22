namespace ModularCA.Shared.Models.RequestProfiles;

public class RequestProfileDto
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public List<SubjectDnFieldRule> SubjectDnRules { get; set; } = new();
    public SanRules SanRules { get; set; } = new();
    public List<Guid> AllowedCertProfileIds { get; set; } = new();
    public Guid? DefaultCertProfileId { get; set; }
    public bool RequireApproval { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime UpdatedAt { get; set; }

    /// <summary>
    /// Optional CA scope. Null means system-wide profile.
    /// </summary>
    public Guid? CertificateAuthorityId { get; set; }

    /// <summary>
    /// ID of the parent profile this profile inherits from. Null means no inheritance.
    /// </summary>
    public Guid? InheritsFromId { get; set; }

    /// <summary>
    /// When true, this profile merges with its parent profile via inheritance.
    /// </summary>
    public bool InheritanceEnabled { get; set; }

    /// <summary>
    /// Whether a request made by hand under the profile needs an approver other than the
    /// requester: it requires approval, or EST, SCEP or CMP uses it, whose own check a request
    /// made by hand skips. Set on the admin list only, false elsewhere.
    /// </summary>
    public bool RequiresApprovalByHand { get; set; }

    /// <summary>
    /// Whether anything uses the profile now (<see cref="ModularCA.Shared.Models.ProfileUsage.ProfileUsageModel"/>'s
    /// users and counts, history aside): set on the admin list only, false elsewhere.
    /// </summary>
    public bool InUse { get; set; }

    /// <summary>
    /// The default certificate profile with inheritance applied, the one the profile leads a
    /// protocol to: set on the admin list only, null elsewhere.
    /// </summary>
    public Guid? EffectiveDefaultCertProfileId { get; set; }

    /// <summary>
    /// The certificate profiles the profile allows with inheritance applied, its default first;
    /// empty when it allows any: set on the admin list only, empty elsewhere.
    /// </summary>
    public List<Guid> DesignatedCertProfileIds { get; set; } = new();
}
