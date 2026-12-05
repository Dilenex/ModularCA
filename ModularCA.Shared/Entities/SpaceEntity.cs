using System.ComponentModel.DataAnnotations;
using ModularCA.Shared.Enums;

namespace ModularCA.Shared.Entities;

/// <summary>
/// A space: a scope that CAs and groups may belong to, for delegated administration. Table
/// <c>Spaces</c> (<c>Tenants</c> before 0.4.0). Instance CAs and groups (the system signing CA,
/// SSH CAs, the system groups) have no space; their policy is on
/// <see cref="SecurityPolicyEntity"/>. Bootstrap creates one space from the config's
/// Organization name for the root CA.
/// </summary>
public class SpaceEntity
{
    /// <summary>Primary key.</summary>
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>Human-readable space name.</summary>
    [Required]
    [MaxLength(255)]
    public string Name { get; set; } = string.Empty;

    /// <summary>URL-safe identifier used in route segments and API filters.</summary>
    [MaxLength(255)]
    public string Slug { get; set; } = string.Empty;

    /// <summary>Optional description of the space's purpose or organization.</summary>
    [MaxLength(500)]
    public string? Description { get; set; }

    /// <summary>Whether this space is active. Disabled spaces cannot issue certificates.</summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>Whether this space can be deleted by administrators. Bootstrap spaces are protected.</summary>
    public bool CanBeDeleted { get; set; } = true;

    /// <summary>Timestamp when this space was created.</summary>
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Longest validity, in days, that a leaf certificate issued by one of this space's CAs may
    /// carry. 0 means unlimited.
    /// </summary>
    /// <remarks>
    /// This replaced a single global <c>CertPolicy.MaxValidityDays</c> that defaulted to 825 — the
    /// CA/Browser Forum baseline for publicly trusted TLS, and the wrong shape of rule for a
    /// private CA. It governed every leaf in the installation regardless of space or profile, so
    /// an operator issuing a five-year device-identity certificate was refused by a number that
    /// only ever meant anything to public web PKI, and the only way to allow it was to relax the
    /// ceiling for everyone at once. Infrastructure certificates already carried an explicit
    /// exemption from it, which was the clearest sign that the rule belonged somewhere narrower.
    ///
    /// The ceiling is a ceiling, never a floor: a certificate profile may ask for less than the
    /// space allows and gets what it asks for, but a profile asking for more is shortened to this
    /// value. Being exceeded is not an error — issuance continues and the certificate carries a
    /// <c>MCA-ISS-004</c> diagnostic naming this space, the same way validity clamped by the
    /// issuing CA's own expiry reports <c>MCA-ISS-001</c>. Refusing instead would fail every ACME,
    /// EST and CMP enrollment whose profile happens to out-reach its space, for a condition the
    /// enrolling client can neither see nor do anything about.
    ///
    /// Publicly trusted TLS limits (398 days today, 825 historically) are compliance baselines
    /// rather than a property of this CA. The compliance scanner already reports them through
    /// <c>ComplianceConfig.WarnOverValidityDays</c> without blocking anything, which is where that
    /// knowledge belongs.
    /// </remarks>
    public int MaxValidityDays { get; set; } = 0;

    /// <summary>
    /// What happens when a request exceeds <see cref="MaxValidityDays"/>: shorten it (the
    /// default, and the behaviour the ceiling shipped with) or refuse it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Shortening is right for the enrollment protocols and wrong for an operator at a keyboard.
    /// An ACME client cannot see this space or change its own request, so refusing it would fail
    /// the enrollment over something nobody at the other end can act on. An admin issuing by hand
    /// is in the opposite position: they can see the ceiling, they can shorten the request, and a
    /// certificate that comes back quietly shorter than they asked for is a defect that surfaces
    /// years later as an unexpected expiry.
    /// </para>
    /// <para>
    /// So <see cref="ValidityCeilingBehavior.Refuse"/> binds interactive and admin issuance only.
    /// ACME, EST, SCEP, CMP, auto-renewal and Web TLS renewal always shorten regardless of what
    /// this says — enforced at the call site through
    /// <see cref="ValidityCeilingEnforcement"/>, whose default is the shortening one so a call
    /// site added later cannot start refusing by saying nothing. Infrastructure and CA
    /// certificates skip the ceiling entirely and are therefore never refused by it.
    /// </para>
    /// <para>
    /// Stored as an int rather than a string so that adding a third behaviour later does not
    /// require rewriting rows, and read back through the enum so an unrecognised value is a
    /// compile-time concern rather than a silent fall-through to "refuse everything".
    /// </para>
    /// </remarks>
    public ValidityCeilingBehavior ValidityCeilingBehavior { get; set; } = ValidityCeilingBehavior.Shorten;

    /// <summary>
    /// When true, CA creation for this space requires a key ceremony approval workflow.
    /// Direct creation endpoints auto-create a ceremony instead of creating the CA immediately.
    /// </summary>
    public bool RequireKeyCeremony { get; set; } = true;

    /// <summary>
    /// Number of approvals required for CA creation ceremonies in this space. Used when the
    /// target CA doesn't exist yet (CreateRootCA, CreateIntermediateCA). For operations on
    /// existing CAs (RevokeCA), the CA's admin group RequiredQuorum is used instead.
    /// </summary>
    public int CeremonyRequiredApprovals { get; set; } = 2;

    /// <summary>
    /// Per-space "user quorum" override for controlled-user ceremonies (promote/demote/delete
    /// of an admin/operator/CA-admin) scoped to this space's CAs. Null means 1. Distinct from
    /// <see cref="CeremonyRequiredApprovals"/> (the CA/key quorum).
    /// </summary>
    public int? UserCeremonyRequiredApprovals { get; set; }

    /// <summary>
    /// When PQC Only mode was turned on for this space, UTC; null while it is off. In the mode the
    /// space's CAs, and every certificate they sign or that certifies one of them, must be
    /// post-quantum (<see cref="ModularCA.Shared.Utils.PqcOnlyPolicy"/>). The instance's own value
    /// (<see cref="SecurityPolicyEntity.PqcOnlySince"/>) puts every space in the mode as well; the
    /// earlier of the two is the space's effective start.
    /// </summary>
    public DateTime? PqcOnlySince { get; set; }

    /// <summary>
    /// Soft-delete flag. When true, the row is hidden by the soft-delete query filter in
    /// <c>ModularCADbContext</c>; only <c>IgnoreQueryFilters()</c> reads it.
    /// </summary>
    public bool IsDeleted { get; set; } = false;

    /// <summary>Timestamp when <see cref="IsDeleted"/> was flipped to true. Null when active.</summary>
    public DateTime? DeletedAt { get; set; }
}
