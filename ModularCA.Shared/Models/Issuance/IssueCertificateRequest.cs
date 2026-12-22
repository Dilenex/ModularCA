namespace ModularCA.Shared.Models.Issuance
{
    public class IssueCertificateRequest
    {
        public Guid CsrId { get; set; }
        public DateTime? NotBefore { get; set; }
        public DateTime? NotAfter { get; set; }

        /// <summary>
        /// For a request that replaces a certificate (a reissue under new names that waited for
        /// approval): whether that certificate is revoked as superseded once the replacement is
        /// issued. Left out, it is. False keeps it valid alongside the replacement until someone
        /// revokes it. Ignored for every other request.
        /// </summary>
        public bool? RevokeReplaced { get; set; }
    }
}
