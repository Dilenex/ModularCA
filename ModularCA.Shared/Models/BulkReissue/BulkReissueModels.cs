using System.ComponentModel.DataAnnotations;

namespace ModularCA.Shared.Models.BulkReissue;

/// <summary>
/// Why a bulk reissue did not reissue a certificate. The set is closed: a plan, a run and the
/// report name nothing else. Each is produced by one check, named in its summary.
/// </summary>
public static class BulkReissueReasons
{
    // ---- Refused: a check issuance makes, or a rule of the bulk reissue, said no ------------

    /// <summary>The request profile, or a request profile that names the certificate profile as its default, requires approval (<c>RequestProfileEnforcement.UnattendedIssuanceNeedsApprovalAsync</c>).</summary>
    public const string RequiresApproval = "RequiresApproval";

    /// <summary>The certificate profile or the target's signing profile does not list the subject key's algorithm, size or signature algorithm (<c>ProfileValidationException</c>).</summary>
    public const string KeyNotAllowed = "KeyNotAllowed";

    /// <summary>The certificate's key is the key of a certificate revoked as compromised (key, CA or AA compromise), under any CA (<c>MCA-REQ-009</c>, <c>MCA-CFG-009</c>); a reissue keeps the key, so its holder enrolls with a new one.</summary>
    public const string KeyCompromised = "KeyCompromised";

    /// <summary>The algorithm policy or the system key policy refuses the certificate: a forbidden algorithm, a sunset date, a minimum key size (<c>MCA-POL-000</c>).</summary>
    public const string AlgorithmPolicy = "AlgorithmPolicy";

    /// <summary>A name is outside the name constraints of the target CA or of a CA above it (<c>MCA-POL-001</c>).</summary>
    public const string NameConstraints = "NameConstraints";

    /// <summary>
    /// PQC Only mode: the certificate's key is not post-quantum, or the target CA or a CA above it
    /// is not, in a scope in the mode (<c>MCA-POL-002</c>, <c>MCA-POL-003</c>). A reissue keeps the
    /// key, so such a certificate is replaced by a new enrollment with a post-quantum key.
    /// </summary>
    public const string PqcOnly = "PqcOnly";

    /// <summary>The certificate profile belongs to another space than the target CA (<c>MCA-CFG-019</c>, spaces differ).</summary>
    public const string DifferentSpace = "DifferentSpace";

    /// <summary>The certificate profile is bound to another CA than the target (<c>MCA-CFG-019</c>, same space).</summary>
    public const string ProfileNotAtTarget = "ProfileNotAtTarget";

    /// <summary>The request profile the certificate was requested under is bound to another CA, or its rules no longer admit the certificate's names (<c>MCA-CFG-022</c>).</summary>
    public const string RequestProfile = "RequestProfile";

    /// <summary>A CA certificate, or a certificate a CA issued for its own use (OCSP responder, timestamp signer, CMP signer, Web TLS). They have their own reissue.</summary>
    public const string CaOrInfrastructure = "CaOrInfrastructure";

    /// <summary>No stored request to reissue from: the certificate was adopted or imported, or its request holds no PKCS#10.</summary>
    public const string NoStoredRequest = "NoStoredRequest";

    /// <summary>The target CA's certificate quota is used up, or would be by the certificates before this one (<c>MCA-RES-002</c>).</summary>
    public const string Quota = "Quota";

    /// <summary>The administrator who made the plan does not hold <c>profile.use</c> on the certificate's certificate profile or signing profile.</summary>
    public const string ProfileUseDenied = "ProfileUseDenied";

    /// <summary>The certificate was retired: nothing is renewed or reissued from it (<c>MCA-RES-008</c>).</summary>
    public const string Retired = "Retired";

    /// <summary>The target CA cannot issue: revoked, expired or expiring before the profile's minimum validity, disabled, its space disabled, or its signing profile gone.</summary>
    public const string TargetCaUnusable = "TargetCaUnusable";

    /// <summary>A refusal of issuance that has no reason of its own here; the row's detail carries the message.</summary>
    public const string Other = "Other";

    // ---- Left to the client: a certificate issued here would not reach its holder -----------

    /// <summary>Enrolled by ACME, EST, SCEP, CMP or Windows autoenrollment: the client renews on its own and never fetches a certificate the server issued by itself.</summary>
    public const string EnrolledByProtocol = "EnrolledByProtocol";

    /// <summary>A sign-in certificate (an mTLS credential): the credential names this certificate, so its holder enrolls a new one.</summary>
    public const string SignInCredential = "SignInCredential";

    /// <summary>No account holds the certificate (an integration, cert-manager or an enrollment token asked for it), so nobody would be offered the replacement.</summary>
    public const string NoHolderAccount = "NoHolderAccount";

    // ---- Skipped by a run: the certificate changed after the plan ---------------------------

    /// <summary>Revoked after the plan.</summary>
    public const string Revoked = "Revoked";

    /// <summary>Expired after the plan.</summary>
    public const string Expired = "Expired";

    /// <summary>Reissued by someone else after the plan.</summary>
    public const string AlreadyReissued = "AlreadyReissued";

    // ---- Run only ---------------------------------------------------------------------------

    /// <summary>The replacement was issued, but revoking the certificate it replaces failed; that one has to be revoked by hand.</summary>
    public const string PredecessorNotRevoked = "PredecessorNotRevoked";

    /// <summary>An error that is not a refusal; the row's detail carries the message.</summary>
    public const string Error = "Error";

    /// <summary>The reasons a certificate is left to its client for.</summary>
    public static readonly IReadOnlyList<string> LeftToClient = [EnrolledByProtocol, SignInCredential, NoHolderAccount];

    /// <summary>Every reason, in the order the report lists them.</summary>
    public static readonly IReadOnlyList<string> All =
    [
        RequiresApproval, KeyNotAllowed, KeyCompromised, AlgorithmPolicy, NameConstraints, PqcOnly, DifferentSpace, ProfileNotAtTarget, RequestProfile,
        CaOrInfrastructure, NoStoredRequest, Quota, ProfileUseDenied, Retired, TargetCaUnusable, Other,
        EnrolledByProtocol, SignInCredential, NoHolderAccount,
        Revoked, Expired, AlreadyReissued,
        PredecessorNotRevoked, Error,
    ];
}

/// <summary>Which of a CA's live certificates a bulk reissue selects. Every filter left empty selects all of them.</summary>
public class BulkReissueFilters
{
    /// <summary>Only certificates issued under one of these certificate profiles.</summary>
    public List<Guid>? CertProfileIds { get; set; }

    /// <summary>Only certificates that expire before this instant.</summary>
    public DateTime? ExpiresBefore { get; set; }

    /// <summary>Only certificates that expire at or after this instant.</summary>
    public DateTime? ExpiresAfter { get; set; }

    /// <summary>Only certificates whose subject key is of this family: <c>classical</c>, <c>postQuantum</c> or <c>composite</c>.</summary>
    [MaxLength(16)]
    public string? KeyFamily { get; set; }

    /// <summary>Only certificates whose subject key algorithm is recorded under this name, such as <c>RSA</c>, <c>ECDSA</c> or <c>ML-DSA-65</c>.</summary>
    [MaxLength(64)]
    public string? KeyAlgorithm { get; set; }
}

/// <summary>The body of a request for a bulk reissue plan.</summary>
public class BulkReissuePlanRequest
{
    /// <summary>The CA that signs the replacements. Omitted or the source CA: the same CA, each certificate under its own signing profile.</summary>
    public Guid? TargetCaId { get; set; }

    /// <summary>The signing profile of the target CA to issue under. Needed only when the target is another CA with more than one signing profile.</summary>
    public Guid? TargetSigningProfileId { get; set; }

    /// <summary>Which certificates to select.</summary>
    public BulkReissueFilters? Filters { get; set; }

    /// <summary>Whether each replaced certificate is revoked as superseded once its replacement is issued. Off: it stays valid until it expires.</summary>
    public bool RevokeSuperseded { get; set; }

    /// <summary>Whether a notification is sent for each certificate reissued, and an e-mail to the account that holds it.</summary>
    public bool NotifyHolders { get; set; }

    /// <summary>The pace of the run, in certificates a minute. Omitted: <see cref="DefaultCertificatesPerMinute"/>.</summary>
    [Range(MinCertificatesPerMinute, MaxCertificatesPerMinute)]
    public int? CertificatesPerMinute { get; set; }

    /// <summary>The slowest pace a run may be given.</summary>
    public const int MinCertificatesPerMinute = 1;

    /// <summary>The fastest pace a run may be given.</summary>
    public const int MaxCertificatesPerMinute = 6000;

    /// <summary>The pace of a run that names none: ten certificates a second.</summary>
    public const int DefaultCertificatesPerMinute = 600;
}

/// <summary>Counts of one certificate profile within a bulk reissue.</summary>
public class BulkReissueProfileTotals
{
    /// <summary>The certificate profile; null for certificates that record none.</summary>
    public Guid? CertProfileId { get; set; }

    /// <summary>Its name when the totals were written.</summary>
    public string? Name { get; set; }

    /// <summary>Certificates of the profile the selection matched.</summary>
    public int Selected { get; set; }

    /// <summary>Of those, how many the plan would reissue.</summary>
    public int WouldReissue { get; set; }

    /// <summary>How many the plan refused.</summary>
    public int Refused { get; set; }

    /// <summary>How many are left to their client.</summary>
    public int LeftToClient { get; set; }

    /// <summary>How many the run reissued.</summary>
    public int Reissued { get; set; }

    /// <summary>How many the run refused, skipped or failed.</summary>
    public int NotReissued { get; set; }
}

/// <summary>The totals of a plan or of a run, counted from the per-certificate rows.</summary>
public class BulkReissueTotals
{
    /// <summary>Counts by outcome: the plan's (<c>WouldReissue</c>, <c>Refused</c>, <c>LeftToClient</c>) or the run's (<c>Reissued</c>, <c>Refused</c>, <c>Skipped</c>, <c>Failed</c>, <c>NotReached</c>).</summary>
    public Dictionary<string, int> ByOutcome { get; set; } = new();

    /// <summary>Counts by reason (<see cref="BulkReissueReasons"/>), for the certificates that were not reissued.</summary>
    public Dictionary<string, int> ByReason { get; set; } = new();

    /// <summary>Counts by certificate profile.</summary>
    public List<BulkReissueProfileTotals> ByProfile { get; set; } = new();

    /// <summary>The signing profiles the certificates the plan would reissue are issued under; the run checks its starter may use each.</summary>
    public List<Guid> SigningProfileIds { get; set; } = new();
}

/// <summary>A bulk reissue as the API answers it: the plan, and the run once there is one.</summary>
public class BulkReissueView
{
    /// <summary>The plan id, which is also the run id.</summary>
    public Guid Id { get; set; }

    /// <summary>The CA whose certificates are reissued.</summary>
    public Guid SourceCaId { get; set; }

    /// <summary>Its name.</summary>
    public string? SourceCaName { get; set; }

    /// <summary>The CA that signs the replacements.</summary>
    public Guid TargetCaId { get; set; }

    /// <summary>Its name.</summary>
    public string? TargetCaName { get; set; }

    /// <summary>The target CA's signing profile every replacement is issued under; null when each certificate keeps its own.</summary>
    public Guid? TargetSigningProfileId { get; set; }

    /// <summary>Its name.</summary>
    public string? TargetSigningProfileName { get; set; }

    /// <summary>The selection filters the plan was asked with.</summary>
    public BulkReissueFilters Filters { get; set; } = new();

    /// <summary>Whether replaced certificates are revoked as superseded.</summary>
    public bool RevokeSuperseded { get; set; }

    /// <summary>Whether holders are notified.</summary>
    public bool NotifyHolders { get; set; }

    /// <summary>The pace of the run, in certificates a minute.</summary>
    public int CertificatesPerMinute { get; set; }

    /// <summary><c>Planning</c>, <c>Planned</c>, <c>Running</c>, <c>Canceling</c>, <c>Completed</c>, <c>Canceled</c> or <c>Failed</c>.</summary>
    public string State { get; set; } = string.Empty;

    /// <summary>Live certificates the selection matched so far.</summary>
    public int Selected { get; set; }

    /// <summary>How many the plan would reissue.</summary>
    public int WouldReissue { get; set; }

    /// <summary>How many the plan refuses.</summary>
    public int Refused { get; set; }

    /// <summary>How many are left to their client.</summary>
    public int LeftToClient { get; set; }

    /// <summary>How many the run has reissued.</summary>
    public int Reissued { get; set; }

    /// <summary>How many issuance refused when the run reached them.</summary>
    public int RunRefused { get; set; }

    /// <summary>How many the run skipped because they changed after the plan.</summary>
    public int Skipped { get; set; }

    /// <summary>How many failed with an error.</summary>
    public int Failed { get; set; }

    /// <summary>How many the run has still to reach.</summary>
    public int Remaining { get; set; }

    /// <summary>The plan's totals by reason and by certificate profile; null while it is computed.</summary>
    public BulkReissueTotals? PlanTotals { get; set; }

    /// <summary>The run's report totals; null until the run has ended.</summary>
    public BulkReissueTotals? RunTotals { get; set; }

    /// <summary>When the plan was asked for.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Who asked.</summary>
    public string? CreatedBy { get; set; }

    /// <summary>When the plan was complete.</summary>
    public DateTime? PlannedAt { get; set; }

    /// <summary>Until when the plan can be run.</summary>
    public DateTime? RunnableUntil { get; set; }

    /// <summary>When the run was started.</summary>
    public DateTime? StartedAt { get; set; }

    /// <summary>Who started it.</summary>
    public string? StartedBy { get; set; }

    /// <summary>Who asked for a cancel.</summary>
    public string? CancelRequestedBy { get; set; }

    /// <summary>When the worker last made progress.</summary>
    public DateTime? HeartbeatAt { get; set; }

    /// <summary>When it reached its final state.</summary>
    public DateTime? FinishedAt { get; set; }

    /// <summary>Why the plan failed, when it did.</summary>
    public string? Error { get; set; }
}

/// <summary>One certificate of a bulk reissue.</summary>
public class BulkReissueRowView
{
    /// <summary>The certificate.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>Its serial number.</summary>
    public string? SerialNumber { get; set; }

    /// <summary>Its subject.</summary>
    public string? SubjectDN { get; set; }

    /// <summary>The certificate profile it was issued under.</summary>
    public Guid? CertProfileId { get; set; }

    /// <summary>What the plan decided: <c>WouldReissue</c>, <c>Refused</c> or <c>LeftToClient</c>.</summary>
    public string Plan { get; set; } = string.Empty;

    /// <summary>Why the plan refused it or left it to its client.</summary>
    public string? PlanReason { get; set; }

    /// <summary>What the run did: <c>Reissued</c>, <c>Refused</c>, <c>Skipped</c> or <c>Failed</c>; null when the run has not reached it.</summary>
    public string? Outcome { get; set; }

    /// <summary>Why the run did not reissue it.</summary>
    public string? Reason { get; set; }

    /// <summary>The refusal or error in words.</summary>
    public string? Detail { get; set; }

    /// <summary>The serial of the certificate that replaced it.</summary>
    public string? NewSerialNumber { get; set; }

    /// <summary>When the run reached it.</summary>
    public DateTime? ProcessedAt { get; set; }
}
