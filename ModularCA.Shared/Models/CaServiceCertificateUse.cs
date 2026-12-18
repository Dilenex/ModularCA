namespace ModularCA.Shared.Models
{
    /// <summary>
    /// A certificate a CA names as one of its own service certificates: its delegated OCSP
    /// responder, its timestamp (TSA) signer or its CMP signer. Such a certificate is replaced
    /// from the CA's page, which points the CA at the new one; the ordinary reissue is refused.
    /// </summary>
    public class CaServiceCertificateUse
    {
        /// <summary>The CA that names the certificate.</summary>
        public Guid CaId { get; set; }

        /// <summary>The CA's name.</summary>
        public string CaName { get; set; } = string.Empty;

        /// <summary>
        /// What the certificate does for the CA, as the infrastructure roles name it:
        /// <c>ocspResponder</c>, <c>tsa</c> or <c>cmpSigner</c>.
        /// </summary>
        public string Role { get; set; } = string.Empty;

        /// <summary>
        /// Whether the CA row itself names it (its current key). False when only another of the
        /// CA's keys names it: a new key not yet active, or a replaced key that still answers for
        /// what it issued.
        /// </summary>
        public bool CurrentKey { get; set; }

        /// <summary>The key generation that names it when <see cref="CurrentKey"/> is false; null otherwise.</summary>
        public int? Generation { get; set; }
    }
}
