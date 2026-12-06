using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// One certificate a CA has had (<c>docs/architecture/ca-certificate-renewal.md</c>). A CA has
/// one current certificate, the one <see cref="CertificateAuthorityEntity.CertificateId"/> names,
/// and over time several: each renewal adds one and supersedes the one before, which stays
/// valid, stays served at its own serial and is not revoked. A row says, without guessing from
/// names or keys, which CA a certificate belongs to, over which key it was issued, and how and
/// when it became the CA's.
/// <para>
/// A CA's first certificate has a row from its creation; a CA made before the table existed, or
/// by bootstrap, gets one from the background pass. Until then its one certificate is the one
/// its row names. <see cref="KeyId"/> attributes each certificate to one of the CA's keys
/// (<see cref="CaKeyGenerationEntity"/>), and <see cref="Kind"/> says whether the CA signs
/// under it.
/// </para>
/// </summary>
[Table("CaCertificates")]
public class CaCertificateEntity
{
    /// <summary>The CA's first certificate, as it was created or as it stood when it was first renewed.</summary>
    public const string OriginInitial = "Initial";

    /// <summary>A certificate made by renewing the CA's certificate over the same key.</summary>
    public const string OriginRenewal = "Renewal";

    /// <summary>
    /// A certificate over a new key of the CA, made by a re-key (<c>docs/plans/ca-rekey-design.md</c>):
    /// the head of a later key generation, signed by the parent for an intermediate.
    /// </summary>
    public const string OriginRekey = "Rekey";

    /// <summary>
    /// A new certificate over the CA's unchanged key, signed by its parent's new key after the
    /// parent was re-keyed (<c>docs/plans/ca-rekey-design.md</c>, section 2.3, R4).
    /// </summary>
    public const string OriginRecertification = "Recertification";

    /// <summary>
    /// A cross-certificate: the CA's key certified by another root of the instance
    /// (<c>docs/plans/ca-rekey-design.md</c>, section 8). Its <see cref="Kind"/> is <see cref="KindCross"/>.
    /// </summary>
    public const string OriginCrossCertification = "CrossCertification";

    /// <summary>A certificate the CA is known by and signs under: self-signed for a root, issued by the parent for an intermediate.</summary>
    public const string KindPrimary = "Primary";

    /// <summary>A link certificate of a root re-key: the old key certified by the new one.</summary>
    public const string KindLinkOldWithNew = "LinkOldWithNew";

    /// <summary>A link certificate of a root re-key: the new key certified by the old one.</summary>
    public const string KindLinkNewWithOld = "LinkNewWithOld";

    /// <summary>A cross-certificate: the CA's key certified by another CA of the instance.</summary>
    public const string KindCross = "Cross";

    /// <summary>The row id (UUID version 7).</summary>
    [Key]
    public Guid Id { get; set; } = Guid.CreateVersion7();

    /// <summary>The CA the certificate belongs to.</summary>
    public Guid CertificateAuthorityId { get; set; }

    /// <summary>The certificate row. A certificate belongs to one CA.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>The certificate row of <see cref="CertificateId"/>.</summary>
    [ForeignKey(nameof(CertificateId))]
    public CertificateEntity? Certificate { get; set; }

    /// <summary>SHA-256 of the certificate's public key (SubjectPublicKeyInfo, DER), in lower-case hex: the journal's <c>caKey</c>.</summary>
    [Required]
    [MaxLength(64)]
    public string KeyId { get; set; } = string.Empty;

    /// <summary>How the certificate became the CA's: <see cref="OriginInitial"/>, <see cref="OriginRenewal"/>, <see cref="OriginRekey"/>, <see cref="OriginRecertification"/> or <see cref="OriginCrossCertification"/>.</summary>
    [Required]
    [MaxLength(20)]
    public string Origin { get; set; } = OriginInitial;

    /// <summary>
    /// What the certificate is to the CA: <see cref="KindPrimary"/>, <see cref="KindLinkOldWithNew"/>,
    /// <see cref="KindLinkNewWithOld"/> (the link certificates of a root re-key) or <see cref="KindCross"/>.
    /// Readers of "the certificates the CA signs under" take primary rows only; ownership takes every kind.
    /// </summary>
    [Required]
    [MaxLength(20)]
    public string Kind { get; set; } = KindPrimary;

    /// <summary>
    /// SHA-256 of the SubjectPublicKeyInfo of the key that signed the certificate, lower-case hex;
    /// written for the certificates a re-key makes (its new head and the link certificates) and
    /// for a certificate whose parent signed it with another key than the one before (a
    /// re-certification); null otherwise and for rows written before.
    /// </summary>
    [MaxLength(64)]
    public string? SignerKeyId { get; set; }

    /// <summary>
    /// When the certificate was withdrawn: a link certificate taken out of service, or a
    /// certificate of a re-key that was abandoned. A withdrawn certificate is in no bundle and no
    /// chain and is not served by its serial; a link withdrawn while its issuer key still signs
    /// CRLs is also revoked. Null while it is in service.
    /// </summary>
    public DateTime? WithdrawnAt { get; set; }

    /// <summary>
    /// For a cross-certificate (<see cref="KindCross"/>), the CA whose key signed it; null for
    /// every other kind, whose signer is the CA itself or its parent.
    /// </summary>
    public Guid? IssuerCertificateAuthorityId { get; set; }

    /// <summary>
    /// For a cross-certificate, whether it is appended to the chains served under its CA as the
    /// bridge to the issuing root; off when it is issued. At most one bridge is served per root:
    /// turning it on turns off the root's link bridge and its other cross-certificates. Unused for
    /// every other kind.
    /// </summary>
    public bool InChains { get; set; }

    /// <summary>When the certificate became the CA's current certificate.</summary>
    public DateTime ActivatedAt { get; set; }

    /// <summary>When another certificate took its place as the current one; null while it is current.</summary>
    public DateTime? SupersededAt { get; set; }

    /// <summary>The key ceremony that licensed it, when one did.</summary>
    public Guid? CeremonyId { get; set; }

    /// <summary>Who made it the CA's certificate, when known.</summary>
    [MaxLength(255)]
    public string? Actor { get; set; }
}
