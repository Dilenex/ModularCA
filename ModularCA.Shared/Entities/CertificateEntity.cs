using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

[Table("Certificates")]
public class CertificateEntity
{
    [Key]
    public Guid CertificateId { get; set; }

    /// <summary>
    /// The serial number: upper-case hex in whole octets, as <c>openssl x509 -serial</c> prints
    /// it (<c>CertificateUtil.FormatSerialNumber</c>). Up to 0.4.5 it was the minimal form, with
    /// no leading zero; the <c>SerialNumbersInWholeOctets</c> migration rewrote the rows.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public string SerialNumber { get; set; } = string.Empty;

    public string Pem { get; set; } = string.Empty;


    /// <summary>
    /// Maximum stored subject DN length, matching <c>CertRequestEntity.Subject</c>.
    /// </summary>
    /// <remarks>
    /// This column was varchar(255) while the request it comes from allowed 1024, and
    /// <c>DnComponentSanitizer</c> permits CN 64 + O 128 + OU 128 and 128 per remaining RDN. A
    /// subject well inside every application rule therefore exceeded the column: MySQL 8 defaults
    /// to STRICT_TRANS_TABLES and nothing here overrides sql_mode, so the INSERT failed with error
    /// 1406 — <em>after</em> the certificate had been signed by the production CA. The result was a
    /// valid certificate with no row in Certificates: it could never appear in a CRL, never be
    /// revoked, and OCSP would never find it.
    ///
    /// The two limits are tied together now so the storage cannot be narrower than what may be
    /// requested. <c>CertificateIssuanceService</c> also refuses to sign a DN that would not fit,
    /// because signing is not something a failed INSERT can undo.
    /// </remarks>
    public const int SubjectDnMaxLength = 1024;

    [Required]
    [MaxLength(SubjectDnMaxLength)]
    public string SubjectDN { get; set; } = string.Empty;

    public string Issuer { get; set; } = string.Empty;

    public string SubjectAlternativeNamesJson { get; set; } = string.Empty;

    public string KeyUsagesJson { get; set; } = string.Empty;

    public string ExtendedKeyUsagesJson { get; set; } = string.Empty;

    public byte[]? EncryptedPrivateKey { get; set; }

    /// <summary>Serial number of the certificate whose public key was used to encrypt EncryptedPrivateKey.</summary>
    [MaxLength(255)]
    public string? EncryptionCertSerialNumber { get; set; }

    public DateTime NotBefore { get; set; }
    public DateTime NotAfter { get; set; }

    public string? Thumbprints { get; set; } = string.Empty;

    public bool IsCA { get; set; } = false;

    public bool IsReissued { get; set; } = false;

    /// <summary>
    /// True when the reissue that set <see cref="IsReissued"/> left this certificate in service by
    /// the operator's choice (the revoke box unticked), recorded in the same transaction; the
    /// 0.5.0 upgrade also set it on every row then reissued and not revoked, which could be
    /// renewed before. Only such a certificate may still be renewed; one whose revocation as
    /// superseded is pending or failed may not. False on every other row, including those a
    /// journal restore writes.
    /// </summary>
    public bool KeptValidAfterReissue { get; set; }
    public bool Revoked { get; set; } = false;

    /// <summary>
    /// Revocation reason stored as the <see cref="ModularCA.Shared.Enums.RevocationReason"/>
    /// enum name (string). Null when the certificate is not revoked. Arbitrary free-text values are
    /// rejected at API entry so CRL/OCSP consumers get the exact RFC 5280 §5.3.1 reason code.
    /// </summary>
    public string? RevocationReason { get; set; }
    public DateTime? RevocationDate { get; set; }

    /// <summary>
    /// RFC 5280 §5.3.2 invalidity date. Represents the time when compromise
    /// is believed to have actually occurred; may precede <see cref="RevocationDate"/>. Surfaced
    /// as a CRL entry extension when set so long-lived signature validators can distinguish pre-
    /// and post-compromise signatures.
    /// </summary>
    public DateTime? InvalidityDate { get; set; }

    /// <summary>
    /// When the soft (amber) expiry warning starts, from the certificate's profile at issuance
    /// (<see cref="ModularCA.Shared.Utils.ExpiryWarningRule"/>). Equal to <see cref="NotAfter"/>
    /// when the profile never warns. Re-computed when the profile's warning settings change.
    /// </summary>
    public DateTime ExpiryWarningAt { get; set; }

    /// <summary>
    /// When the expiry alert (red) starts; never before <see cref="ExpiryWarningAt"/>. Equal to
    /// <see cref="NotAfter"/> when the profile never warns.
    /// </summary>
    public DateTime ExpiryAlertAt { get; set; }

    /// <summary>
    /// When an operator dismissed this certificate's expiry warning, or null. A dismissed
    /// certificate leaves the expiry warnings and notifications and can still be renewed.
    /// </summary>
    public DateTime? ExpiryWarningDismissedAt { get; set; }

    /// <summary>Who dismissed the expiry warning.</summary>
    [MaxLength(255)]
    public string? ExpiryWarningDismissedBy { get; set; }

    /// <summary>
    /// When an operator retired this certificate, or null. A retired certificate stays valid until
    /// it expires, raises no expiry warning, and is never the basis of a renewal, reissue or
    /// protocol re-enrollment: its subject needs a new enrollment.
    /// </summary>
    public DateTime? RetiredAt { get; set; }

    /// <summary>Who retired the certificate.</summary>
    [MaxLength(255)]
    public string? RetiredBy { get; set; }

    /// <summary>Why it was retired, as the operator wrote it.</summary>
    [MaxLength(500)]
    public string? RetiredReason { get; set; }

    /// <summary>
    /// When an administrator adopted this certificate from outside, or null for a certificate
    /// this instance issued or imported itself. An adopted certificate was supplied as its own
    /// bytes, verified under the CA's key and stored with no request, no profile and no known
    /// requester (<c>docs/architecture/rollback-continuity.md</c>, section 5).
    /// </summary>
    public DateTime? AdoptedAt { get; set; }

    /// <summary>Who adopted the certificate.</summary>
    [MaxLength(255)]
    public string? AdoptedBy { get; set; }

    /// <summary>Why it was adopted, as the administrator wrote it.</summary>
    [MaxLength(1000)]
    public string? AdoptionNote { get; set; }

    /// <summary>
    /// When the node wrote this certificate back from the signer's journal, or null for every
    /// other row. The database had lost it (it went back in time, or the save after the signature
    /// failed); the row was rebuilt from the journal's <c>Certificate</c> record and verified under
    /// the CA's key. No escrowed private key is ever restored, and the row may lack its request.
    /// </summary>
    public DateTime? JournalRestoredAt { get; set; }

    /// <summary>The sequence of the journal record the row was rebuilt from.</summary>
    public long? JournalRestoredSeq { get; set; }

    /// <summary>What the restore took from the record and what it could not, in words.</summary>
    [MaxLength(2000)]
    public string? JournalRestoreNote { get; set; }

    /// <summary>
    /// FK to the CA certificate that issued this certificate. Preferred over the
    /// free-text <see cref="Issuer"/> DN for revocation lookup so two CAs that share a SubjectDN
    /// (renewal, cross-certification) can't have their revoked certs lumped together on the CRL.
    /// Nullable because self-signed CAs and legacy rows don't have a value.
    /// </summary>
    public Guid? IssuerCertificateId { get; set; }

    public byte[]? RawCertificate { get; set; }

    /// <summary>
    /// The fingerprint of the certificate's public key (<see cref="Signing.KeyFingerprint"/>, 32
    /// bytes), indexed, so a key is found among every certificate of the instance with one lookup.
    /// Set when the row is saved with its certificate; null on a row saved before it was recorded
    /// until the startup backfill reaches it, and <see cref="Signing.KeyFingerprint.Unreadable"/>
    /// on a row whose certificate cannot be read. The components of a composite key are in
    /// <see cref="CertificateKeyComponentEntity"/>.
    /// </summary>
    [MaxLength(Signing.KeyFingerprint.Length)]
    public byte[]? SubjectPublicKeySha256 { get; set; }

    /// <summary>
    /// JSON array of Signed Certificate Timestamps (SCTs) from CT log submissions.
    /// </summary>
    public string? SctJson { get; set; }

    public Guid? SigningProfileId { get; set; }
    public SigningProfileEntity? SigningProfile { get; set; }

    public Guid? CertProfileId { get; set; }
    public CertProfileEntity? CertProfile { get; set; }

    public byte[]? AesKeyEncryptionIv { get; set; }

    public byte[]? EncryptedAesForPrivateKey { get; set; }

    /// <summary>
    /// How <see cref="EncryptedAesForPrivateKey"/> is wrapped: one of the <see cref="StoredKeyWrap"/>
    /// values, or null on a row written before the column existed. The signer reads a stored
    /// key by this and by nothing else.
    /// </summary>
    [MaxLength(StoredKeyWrap.MaxLength)]
    public string? PrivateKeyWrap { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public virtual ICollection<CertificateAccessListEntity> AccessList { get; set; } = new List<CertificateAccessListEntity>();

    /// <summary>
    /// Key-value tags attached to this certificate for dependency tracking and service mapping.
    /// </summary>
    public virtual ICollection<CertificateTagEntity> Tags { get; set; } = new List<CertificateTagEntity>();

    public virtual CertificateAuthorityEntity? CertificateAuthority { get; set; }

}

/// <summary>Predicates over <see cref="CertificateEntity"/> that must not drift between callers.</summary>
public static class CertificateEntityExtensions
{
    /// <summary>
    /// True when this certificate has a stored private key that can be unwrapped and exported
    /// as PKCS#12. All three wrapping components must be present; a partial set is unusable.
    /// </summary>
    /// <remarks>
    /// This is the single definition of "PFX export will work". The admin UI's Export PFX button
    /// and <c>CertificateExportService.ExportPfxAsync</c> both consult it, so the button cannot
    /// offer an export the service will refuse — or, as happened, be hidden for a certificate
    /// that could in fact be exported.
    /// </remarks>
    public static bool HasExportablePrivateKey(this CertificateEntity entity) =>
        entity.EncryptedPrivateKey != null
        && entity.AesKeyEncryptionIv != null
        && entity.EncryptedAesForPrivateKey != null;

    /// <summary>
    /// True when the certificate's expiry raises no warning: it was retired, or its warning was
    /// dismissed. The lifecycle summary, the certificate list and the expiry notifications all
    /// ask this, so they cannot disagree.
    /// </summary>
    public static bool ExpiryWarningSilenced(this CertificateEntity entity) =>
        entity.RetiredAt != null || entity.ExpiryWarningDismissedAt != null;
}
