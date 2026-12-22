namespace ModularCA.Shared.Models
{
    /// <summary>
    /// The certificate request that would replace a certificate once issued: a reissue under new
    /// names, waiting for approval or, approved, for an operator to issue it.
    /// </summary>
    public class PendingReissueInfo
    {
        /// <summary>The waiting request.</summary>
        public Guid RequestId { get; set; }

        /// <summary>The request's status: <c>PendingApproval</c>, <c>PartiallyApproved</c> or <c>Approved</c>.</summary>
        public string Status { get; set; } = string.Empty;

        /// <summary>The subject the replacement would carry, or null when it cannot be read.</summary>
        public string? SubjectName { get; set; }

        /// <summary>When the reissue was asked for.</summary>
        public DateTime SubmittedAt { get; set; }
    }
}
