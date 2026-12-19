namespace ModularCA.Shared.Models.Csr
{
    public class CertRequestDto
    {
        public Guid RequestId { get; set; } = Guid.Empty;
        public string SubjectName { get; set; } = default!;  // e.g., "CN=example.com,O=ModularCA"
        public List<String>? SubjectAlternativeNames { get; set; } // optional SANs
        public string KeyAlgorithm { get; set; } = string.Empty;
        public string SignatureAlgorithm { get; set; } = string.Empty;
        public string KeySize { get; set; } = string.Empty;
        public string Status { get; set; } = "Pending";
        public DateTime SubmittedAt { get; set; }
        public Guid SigningProfileId { get; set; }
        public Guid CertificateProfileId { get; set; }
        public Guid RequestorUserId { get; set; }
        public string? RequestorUsername { get; set; }
        public string? RejectionReason { get; set; }
        public Guid? IssuedCertificateId { get; set; }

        /// <summary>The serial of the certificate issued from the request, or null when none was issued or its row is gone.</summary>
        public string? IssuedCertificateSerial { get; set; }

        /// <summary>
        /// What the issued certificate is now: "active", "revoked" or "expired" (expired and not
        /// revoked), as the certificate list reads its status. Null with no issued certificate.
        /// </summary>
        public string? IssuedCertificateStatus { get; set; }

        /// <summary>
        /// Validity window the submitter asked for, or null to let the profile decide. Surfaced
        /// so an issuer can see what will be applied before approving, since issuance falls back
        /// to these when no explicit window is given.
        /// </summary>
        public DateTime? RequestedNotBefore { get; set; }

        /// <inheritdoc cref="RequestedNotBefore"/>
        public DateTime? RequestedNotAfter { get; set; }

        /// <summary>
        /// True while the CA holds the private key it generated for this request. The key is
        /// downloadable as PKCS#12 once the certificate is issued, and deleted on delivery.
        /// </summary>
        public bool KeyHeld { get; set; }

        /// <summary>When the held key was delivered as PKCS#12, or null if it was not (yet).</summary>
        public DateTime? HeldKeyDeliveredAt { get; set; }

        /// <summary>The request profile the request was made under, or null for one older than the column.</summary>
        public Guid? RequestProfileId { get; set; }

        /// <summary>The name of that request profile, or null when there is none.</summary>
        public string? RequestProfileName { get; set; }

        /// <summary>The name of the certificate profile, or null when there is none.</summary>
        public string? CertificateProfileName { get; set; }

        /// <summary>The CA that would issue the certificate, by its signing profile; null when the profile names none.</summary>
        public string? CertificateAuthorityName { get; set; }

        /// <summary>
        /// The id of that CA, or null when the profile names none. The console asks the caller's
        /// capabilities on it: approving and rejecting need <c>cert.approve</c>, issuing and
        /// cancelling <c>cert.revoke</c>.
        /// </summary>
        public Guid? CertificateAuthorityId { get; set; }

        /// <summary>The approvals the request has.</summary>
        public int ApprovalCount { get; set; }

        /// <summary>The approvals it needs while it waits for approval; null once it no longer waits.</summary>
        public int? RequiredCount { get; set; }

        /// <summary>The certificate this request renews, or null when it is not a renewal.</summary>
        public Guid? RenewalOfCertificateId { get; set; }
    }
}
