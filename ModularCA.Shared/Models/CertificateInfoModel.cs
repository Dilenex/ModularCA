using System.Text.Json.Serialization;

namespace ModularCA.Shared.Models
{
    public class CertificateInfoModel
    {
        public Guid CertificateId { get; set; } // <- Required for GET /cert/{id}
        public string Pem { get; set; } = string.Empty; // <- Required to return the PEM

        public string SubjectDN { get; set; } = string.Empty;
        public string Issuer { get; set; } = string.Empty;
        public string SerialNumber { get; set; } = string.Empty;
        public DateTime NotBefore { get; set; }
        public DateTime NotAfter { get; set; }
        public string? Thumbprints { get; set; } = string.Empty;

        public List<string> SubjectAlternativeNames { get; set; } = new();
        public List<string> KeyUsages { get; set; } = new();
        public List<string> ExtendedKeyUsages { get; set; } = new();

        public bool IsCA { get; set; }

        public string KeyAlgorithm { get; set; } = string.Empty;
        public string KeySize { get; set; } = string.Empty;
        public string SignatureAlgorithm { get; set; } = string.Empty;

        // Wrapped key material. Carried on this model only so the store can persist it on the
        // way IN; the read paths never populate it. JsonIgnore makes that structural rather than
        // incidental — this model is returned directly by API endpoints, and a future mapper
        // that filled these in would otherwise ship wrapped private keys to every browser that
        // lists certificates.
        [JsonIgnore]
        public byte[]? Iv { get; set; }
        [JsonIgnore]
        public byte[]? EncryptedAesKey { get; set; }
        [JsonIgnore]
        public byte[]? EncryptedPrivateKey { get; set; }

        /// <summary>How <see cref="EncryptedAesKey"/> is wrapped, as the row it was carried from says; null with no stored key or an unmarked one.</summary>
        [JsonIgnore]
        public string? PrivateKeyWrap { get; set; }

        /// <summary>
        /// Whether an exportable private key is stored for this certificate.
        /// </summary>
        /// <remarks>
        /// The user portal gated its "Export PFX" button on <c>encryptedPrivateKey</c> being
        /// present in the response — but the read mappings never populate that field (correctly:
        /// key material must not be sent to a browser), so the button rendered for nobody and
        /// PFX export was unreachable through the UI. This boolean is the safe answer to the
        /// question the UI was actually asking.
        /// </remarks>
        public bool HasPrivateKey { get; set; }

        /// <summary>Serial number of the certificate whose public key was used to encrypt EncryptedPrivateKey.</summary>
        public string? EncryptionCertSerialNumber { get; set; }

        public bool Revoked { get; set; }
        public string RevocationReason { get; set; } = string.Empty;

        public DateTime? RevocationDate { get; set; }
        public Guid SigningProfileId { get; set; }
        public Guid CertProfileId { get; set; }

        /// <summary>
        /// The name of the certificate profile the certificate was issued under: the one its row
        /// names, or that of the request it was issued from. Null when there is none, as for an
        /// adopted certificate, or when the profile no longer exists. Filled by the certificate list only.
        /// </summary>
        public string? CertProfileName { get; set; }

        /// <summary>
        /// FK to the issuing CA's <see cref="CertificateId"/>.
        /// Populated by the issuance path so <c>CertificateStore.SaveCertificateAsync</c>
        /// can persist it directly instead of relying on the CRL service's
        /// DN-based fallback resolution.
        /// </summary>
        public Guid? IssuerCertificateId { get; set; }

        /// <summary>
        /// Whether a newer certificate replaces this one: a reissue or renewal link, or a valid
        /// certificate from the same CA with the same subject and SAN set. Filled by the
        /// certificate list and detail reads only.
        /// </summary>
        public bool Replaced { get; set; }

        /// <summary>Serial of the replacing certificate, when known and visible to the caller.</summary>
        public string? ReplacedBySerial { get; set; }

        /// <summary>
        /// Whether the certificate is self-signed: it names itself as issuer and its signature
        /// verifies under its own key (<c>CertificateUtil.IsSelfSigned</c>), so a re-keyed root's
        /// link certificates, which carry the same name as both, are not. Filled by the Trusted
        /// CAs list (<c>GET /api/v1/user/authorities</c>) only; null elsewhere.
        /// </summary>
        public bool? SelfSigned { get; set; }

        /// <summary>How the certificate was issued (ACME, EST, SCEP, CMP, MSAE, Manual), when recorded. Detail reads only.</summary>
        public string? IssuanceChannel { get; set; }

        /// <summary>
        /// The CA that names this certificate as its OCSP responder, TSA or CMP signer, or null.
        /// Such a certificate is reissued from that CA's page; the ordinary reissue refuses it, and
        /// the console warns before it is revoked. Filled by the certificate list and detail reads.
        /// </summary>
        public CaServiceCertificateUse? CaServiceUse { get; set; }

        /// <summary>
        /// The id of the CA that issued the certificate, under any of its certificates, or null
        /// when it resolves to none. The console offers the certificate's actions (revoke, hold,
        /// release, reissue, retire, dismiss its warning, clear its flag) to who holds
        /// <c>cert.revoke</c> on this CA, which is what those endpoints ask. Filled by the
        /// certificate list and detail reads only.
        /// </summary>
        public Guid? CaId { get; set; }

        /// <summary>When the certificate was retired, or null. Filled by the certificate list and detail reads only.</summary>
        public DateTime? RetiredAt { get; set; }

        /// <summary>Who retired it.</summary>
        public string? RetiredBy { get; set; }

        /// <summary>Why it was retired.</summary>
        public string? RetiredReason { get; set; }

        /// <summary>
        /// When the certificate was adopted from outside, or null for one this instance issued.
        /// An adopted certificate has no profile, no request and no known requester. Filled by
        /// the certificate list and detail reads only.
        /// </summary>
        public DateTime? AdoptedAt { get; set; }

        /// <summary>Who adopted it.</summary>
        public string? AdoptedBy { get; set; }

        /// <summary>Why it was adopted, as the administrator wrote it.</summary>
        public string? AdoptionNote { get; set; }

        /// <summary>
        /// When the node wrote the certificate back from the signer's journal after the database
        /// had lost it, or null. Such a certificate has no escrowed private key and may lack its
        /// request. Filled by the certificate list and detail reads only.
        /// </summary>
        public DateTime? JournalRestoredAt { get; set; }

        /// <summary>The sequence of the journal record it was rebuilt from.</summary>
        public long? JournalRestoredSeq { get; set; }

        /// <summary>What the restore took from the record and what it could not.</summary>
        public string? JournalRestoreNote { get; set; }

        /// <summary>When its expiry warning was dismissed, or null. Filled by the certificate list and detail reads only.</summary>
        public DateTime? ExpiryWarningDismissedAt { get; set; }

        /// <summary>Who dismissed the expiry warning.</summary>
        public string? ExpiryWarningDismissedBy { get; set; }

        /// <summary>
        /// When the soft expiry warning starts; equal to <see cref="NotAfter"/> when the profile
        /// never warns. Set by issuance and by the certificate reads; null on a write means
        /// "compute it from the default rule".
        /// </summary>
        public DateTime? ExpiryWarningAt { get; set; }

        /// <summary>When the expiry alert starts; equal to <see cref="NotAfter"/> when the profile never warns.</summary>
        public DateTime? ExpiryAlertAt { get; set; }

        /// <summary>
        /// The open review flag a revocation of a certificate it was renewed from raised, or null.
        /// The list fills what the finding says; the detail read also names the revoked certificate.
        /// Filled by the admin certificate list and detail reads only.
        /// </summary>
        public RenewalFlagInfo? RenewalFlag { get; set; }

        /// <summary>
        /// The reissue of this certificate under new names that waits to be approved or issued, or
        /// null when none waits or the caller may not see that request (<c>cert.view</c> on its CA).
        /// Filled by the admin certificate detail read only.
        /// </summary>
        public PendingReissueInfo? PendingReissue { get; set; }

    }
}