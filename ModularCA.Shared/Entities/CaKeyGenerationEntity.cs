using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// One key a CA has had (<c>docs/plans/ca-rekey-design.md</c>, section 1.2): the CA's first key
/// is generation 1, and each re-key adds the next. A CA keeps its identity (its row, name, label
/// and subject) across its keys; a generation says which key, in which state, and under which of
/// its certificates (<see cref="HeadCertificateId"/>) the CRL schedules and service URLs of that
/// key are kept. The certificates of a generation are the CA's <see cref="CaCertificateEntity"/>
/// rows whose <see cref="CaCertificateEntity.KeyId"/> is this <see cref="KeyId"/>.
/// <para>
/// The CA row's <c>CertificateId</c>, helper certificate ids, <c>KeyStorageType</c> and
/// <c>HsmKeyLabel</c> mirror the <see cref="StateActive"/> generation, and for that generation
/// the CA row is what every reader takes; the columns here are its copy, and the record of a
/// generation that is no longer active. A CA has at most one active generation and at most one
/// re-key in flight (<see cref="StatePending"/> or <see cref="StateStaged"/>), each held by a
/// filtered unique index.
/// </para>
/// </summary>
[Table("CaKeyGenerations")]
public class CaKeyGenerationEntity
{
    /// <summary>Rows written, the key generated but not yet durable in the signer.</summary>
    public const string StatePending = "Pending";

    /// <summary>The key is committed; it signs only the link certificate that certifies the active key under it.</summary>
    public const string StateStaged = "Staged";

    /// <summary>The CA's issuing key. Exactly one generation of a CA is active.</summary>
    public const string StateActive = "Active";

    /// <summary>A key a re-key superseded: it signs CRLs and OCSP for what it issued, and nothing new.</summary>
    public const string StateRevocationOnly = "RevocationOnly";

    /// <summary>A key whose last CRL is signed; it signs nothing.</summary>
    public const string StateRetired = "Retired";

    /// <summary>A re-key aborted before activation; the key signs nothing.</summary>
    public const string StateAbandoned = "Abandoned";

    /// <summary>Every state a generation can be in.</summary>
    public static readonly IReadOnlyList<string> States =
        [StatePending, StateStaged, StateActive, StateRevocationOnly, StateRetired, StateAbandoned];

    /// <summary>The row id (UUID version 7).</summary>
    [Key]
    public Guid Id { get; set; } = Guid.CreateVersion7();

    /// <summary>The CA whose key this is.</summary>
    public Guid CertificateAuthorityId { get; set; }

    /// <summary>1 for the key the CA was created with, then 2, 3 for each re-key.</summary>
    public int Generation { get; set; }

    /// <summary>SHA-256 of the key's SubjectPublicKeyInfo (DER), in lower-case hex: the journal's <c>caKey</c>.</summary>
    [Required]
    [MaxLength(64)]
    public string KeyId { get; set; } = string.Empty;

    /// <summary>The key's algorithm as the product names it (<c>RSA 4096</c>, <c>ML-DSA-65</c>), for display and reports.</summary>
    [Required]
    [MaxLength(64)]
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>One of <see cref="States"/>.</summary>
    [Required]
    [MaxLength(20)]
    public string State { get; set; } = StateActive;

    /// <summary>
    /// The certificate of this key under which its CRL schedules and service URLs are kept, and,
    /// while the generation is active, its signing profiles: the CA row's current certificate for
    /// the active generation. A renewal over the same key moves it to the renewed certificate.
    /// </summary>
    public Guid HeadCertificateId { get; set; }

    /// <summary>The delegated OCSP responder certificate issued under this key, when there is one.</summary>
    public Guid? OcspResponderCertificateId { get; set; }

    /// <summary>The timestamp signer certificate issued under this key, when there is one.</summary>
    public Guid? TsaCertificateId { get; set; }

    /// <summary>The CMP message-signing certificate issued under this key, when there is one.</summary>
    public Guid? CmpSigningCertificateId { get; set; }

    /// <summary>Where the key is held, as <see cref="CertificateAuthorityEntity.KeyStorageType"/> says it for the CA row.</summary>
    [Required]
    [MaxLength(20)]
    public string KeyStorageType { get; set; } = "Software";

    /// <summary>The PKCS#11 label of the key, when it is on a token.</summary>
    [MaxLength(255)]
    public string? HsmKeyLabel { get; set; }

    /// <summary>The signer's reference to a generated key until it is committed; null for a committed key.</summary>
    public Guid? PendingKeyRef { get; set; }

    /// <summary>The approved parameters of the re-key that made this generation, as JSON; null for generation 1.</summary>
    public string? PlanJson { get; set; }

    /// <summary>The key ceremony that licensed the re-key that made this generation.</summary>
    public Guid? RekeyCeremonyId { get; set; }

    /// <summary>The key ceremony that licensed this key's retirement.</summary>
    public Guid? RetireCeremonyId { get; set; }

    /// <summary>When the key was committed and the generation became staged.</summary>
    public DateTime? StagedAt { get; set; }

    /// <summary>When the generation became the CA's active key.</summary>
    public DateTime? ActivatedAt { get; set; }

    /// <summary>When another generation became active in its place.</summary>
    public DateTime? SupersededAt { get; set; }

    /// <summary>When the key was retired.</summary>
    public DateTime? RetiredAt { get; set; }

    /// <summary>The number of the last CRL the key signed, once retired.</summary>
    public long? FinalCrlNumber { get; set; }

    /// <summary>The <c>nextUpdate</c> of that last CRL.</summary>
    public DateTime? FinalCrlNextUpdate { get; set; }

    /// <summary>
    /// For the generation a root re-key made: whether, once it is active, enrollment chains carry
    /// the link certificate that certifies its key under the earlier key (<c>NewWithOld</c>) after
    /// the issuer chain, so a client that trusts only the earlier root still builds a path. On by
    /// default; off leaves the link served by serial and in the EST bundle, and out of chains.
    /// </summary>
    public bool LinkInChains { get; set; } = true;

    /// <summary>Who made the generation, when known.</summary>
    [MaxLength(255)]
    public string? Actor { get; set; }
}
