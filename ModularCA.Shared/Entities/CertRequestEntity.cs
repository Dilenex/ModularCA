using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

[Table("CertificateRequests")]
public class CertRequestEntity
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required]
    public string CSR { get; set; } = string.Empty; // PEM-encoded string or raw base64

    /// <summary>
    /// The DER SubjectPublicKeyInfo of the key the request asks to certify, for a request that
    /// holds no PKCS#10 (an ML-KEM key, which cannot sign one); <see cref="CSR"/> is then empty.
    /// Null on every other row. Read through <c>CertificateRequestKey.Read</c>, never directly.
    /// </summary>
    public byte[]? SubjectPublicKeyInfo { get; set; }

    /// <summary>
    /// How possession of the key in <see cref="SubjectPublicKeyInfo"/> was established: one of the
    /// <see cref="RequestKeyProof"/> values, or null on a row that holds a PKCS#10 or a CMP key.
    /// </summary>
    [MaxLength(RequestKeyProof.MaxLength)]
    public string? ProofOfPossession { get; set; }

    [Required]
    [MaxLength(1024)]
    public string Subject { get; set; } = string.Empty; // Extracted from CSR

    public string? SubjectAlternativeNames { get; set; } // Extracted from CSR

    [Required]
    public DateTime SubmittedAt { get; set; } = DateTime.UtcNow;

    [Required]
    [MaxLength(20)]
    // Canonical lifecycle states written across the codebase. One of:
    // "Pending" | "Approved" | "Rejected" | "Cancelled" | "Issued" | "Failed"
    public string Status { get; set; } = "Pending";

    public string KeyAlgorithm { get; set; } = string.Empty; // e.g., RSA, ECDSA

    public string KeySize { get; set; } = "2048"; // e.g., 2048, 4096

    public string SignatureAlgorithm { get; set; } = string.Empty; // e.g., SHA256WITHRSA

    public byte[]? EncryptedPrivateKey { get; set; }
    public byte[]? AesKeyEncryptionIv { get; set; }

    public byte[]? EncryptedAesForPrivateKey { get; set; }

    /// <summary>
    /// How <see cref="EncryptedAesForPrivateKey"/> is wrapped: one of the <see cref="StoredKeyWrap"/>
    /// values, or null on a row written before the column existed. Carried to the certificate
    /// row with the wrap when the request is issued.
    /// </summary>
    [MaxLength(StoredKeyWrap.MaxLength)]
    public string? PrivateKeyWrap { get; set; }

    public string? EncryptionCertSerialNumber { get; set; }

    public Guid? CertProfileId { get; set; }

    [ForeignKey("CertProfileId")]

    public CertProfileEntity CertProfile { get; set; } = default!;

    public Guid? SigningProfileId { get; set; }

    [ForeignKey("SigningProfileId")]

    public SigningProfileEntity? SigningProfile { get; set; }

    /// <summary>
    /// The request profile the request was made under, or null when it was made under none (a
    /// CA's own certificates, renewals, a protocol with no request profile, and requests older
    /// than the column). Approval and issuance hold the request's final names to this profile.
    /// </summary>
    public Guid? RequestProfileId { get; set; }

    /// <summary>
    /// Reason the CSR was rejected. Only set when Status is "Rejected".
    /// </summary>
    [MaxLength(500)]
    public string? RejectionReason { get; set; }

    public Guid? IssuedCertificateId { get; set; }

    [ForeignKey(nameof(IssuedCertificateId))]
    public CertificateEntity? IssuedCertificate { get; set; }

    public Guid? RequestorUserId { get; set; } // User ID of the requestor
    [ForeignKey(nameof(RequestorUserId))]

    public UserEntity? RequestorUser { get; set; } // Navigation property to UserEntity

    /// <summary>
    /// Current number of approvals received. Compared against the request profile's RequiredApprovalCount.
    /// </summary>
    public int ApprovalCount { get; set; } = 0;

    /// <summary>
    /// Navigation property to approval records.
    /// </summary>
    public virtual ICollection<CsrApprovalEntity> Approvals { get; set; } = new List<CsrApprovalEntity>();

    /// <summary>
    /// ID of the certificate being renewed, if this is a renewal request.
    /// </summary>
    public Guid? RenewalOfCertificateId { get; set; }

    /// <summary>
    /// The certificate this request replaces when it is issued: set on a console reissue under new
    /// names that waits for an approver. Issuing the request marks that certificate reissued and,
    /// unless the operator chooses to keep it valid, revokes it as superseded. Null for every other
    /// request, which replaces nothing when issued. Not a foreign key.
    /// </summary>
    public Guid? SupersedesCertificateId { get; set; }

    /// <summary>
    /// The enrollment token or CMP shared-secret credential this request was made with: the row
    /// id, never the token. Null for a request made any other way, and for every request made
    /// before 0.4.7. Not a foreign key: a token is deleted with the account that made it, and the
    /// request keeps the id.
    /// </summary>
    public Guid? EnrollmentTokenId { get; set; }

    /// <summary>
    /// When true, this CSR was created by the system for an infrastructure certificate
    /// (TSA signer, OCSP responder). Infrastructure CSRs bypass quota enforcement and
    /// are auto-approved at creation time.
    /// </summary>
    public bool IsInfrastructureCert { get; set; } = false;

    /// <summary>
    /// JSON dictionary of subject DN field overrides (keyed by field name: CN, O, OU, etc.).
    /// When set, these values replace the CSR's original subject fields at issuance time.
    /// </summary>
    public string? SubjectOverrides { get; set; }

    /// <summary>
    /// JSON array of SAN overrides. When set, these replace the CSR's original SANs at issuance time.
    /// </summary>
    public string? SanOverrides { get; set; }

    /// <summary>
    /// JSON array of <see cref="Models.RequestedExtension"/>: extensions the enrolling protocol asks
    /// to have stamped on the certificate beyond what the profiles produce, such as the Windows
    /// Certificate Template Information extension. Applied whenever the request is issued, so an
    /// approval that happens later still honours it. Null when there are none.
    /// </summary>
    public string? AdditionalExtensions { get; set; }

    /// <summary>
    /// Validity window requested when the CSR was submitted, or null to let the profile decide.
    /// </summary>
    /// <remarks>
    /// The Request Certificate page lets an operator pick Not Before / Not After, but neither
    /// submission path had anywhere to put them: the request creates a CSR, and issuance happens
    /// later from the Requests page. The values were accepted by the DTO and dropped on the
    /// floor, so the certificate came out with the profile default and nothing said otherwise.
    /// Issuance now falls back to these when the issuer does not specify a window explicitly.
    /// </remarks>
    public DateTime? RequestedNotBefore { get; set; }

    /// <inheritdoc cref="RequestedNotBefore"/>
    public DateTime? RequestedNotAfter { get; set; }

    /// <summary>
    /// The private key the CA generated for this request, in short custody: the PKCS#8 encoding
    /// wrapped with ASP.NET Core Data Protection under the purpose
    /// <c>ModularCA.CertificateRequests.HeldPrivateKey</c> plus this row's id, so the ciphertext
    /// cannot be moved to another row. Null when the requester supplied the CSR, and again the
    /// moment the key is delivered as PKCS#12 or discarded. The key never enters the keystore or
    /// the signer; it exists only to be handed over together with the certificate.
    /// </summary>
    public byte[]? HeldPrivateKey { get; set; }

    /// <summary>The algorithm of the held key (RSA, ECDSA, Ed25519, ...), kept for display after delivery.</summary>
    [MaxLength(64)]
    public string? HeldPrivateKeyAlgorithm { get; set; }

    /// <summary>
    /// When the held key left the CA as PKCS#12. Set in the same save that clears
    /// <see cref="HeldPrivateKey"/>; null while the key is held or when it was discarded unissued.
    /// </summary>
    public DateTime? HeldKeyDeliveredAt { get; set; }
}
