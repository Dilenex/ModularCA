namespace ModularCA.Shared.Models
{
    /// <summary>
    /// A certificate flagged for review because a certificate was revoked: one it was renewed from,
    /// directly or through other renewals (<c>RenewedFromRevoked</c>), or one revoked as
    /// compromised over the same key (<c>SharesCompromisedKey</c>). The flag is an open compliance
    /// finding; clearing it accepts that finding with a reason. The revoked certificate is named
    /// only to a reader who may see it.
    /// </summary>
    public class RenewalFlagInfo
    {
        /// <summary>The compliance finding that holds the flag.</summary>
        public Guid FindingId { get; set; }

        /// <summary>The finding type: <c>RenewedFromRevoked</c> or <c>SharesCompromisedKey</c>.</summary>
        public string Type { get; set; } = string.Empty;

        /// <summary><c>Critical</c> when the revocation made the key compromised, otherwise <c>Warning</c>.</summary>
        public string Severity { get; set; } = string.Empty;

        /// <summary>What the flag says, for any reader. It names no certificate.</summary>
        public string Description { get; set; } = string.Empty;

        /// <summary>When the flag was raised.</summary>
        public DateTime DetectedAt { get; set; }

        /// <summary>The revoked certificate the flag came from; null when the reader may not see it or it is gone.</summary>
        public Guid? RevokedCertificateId { get; set; }

        /// <summary>That certificate's serial; null as for <see cref="RevokedCertificateId"/>.</summary>
        public string? RevokedSerialNumber { get; set; }

        /// <summary>Its revocation reason; null as for <see cref="RevokedCertificateId"/>.</summary>
        public string? RevocationReason { get; set; }

        /// <summary>When it was revoked; null as for <see cref="RevokedCertificateId"/>.</summary>
        public DateTime? RevokedAt { get; set; }

        /// <summary>Whether this certificate certifies the same public key as the revoked one; null as for <see cref="RevokedCertificateId"/>, or when a key is not known.</summary>
        public bool? SameKey { get; set; }
    }
}
