using ModularCA.Shared.Signing;

namespace ModularCA.Shared.Errors;

/// <summary>
/// Raised when a revocation, a hold or a release that someone asked for is refused because the
/// signer's journal did not record it before the change was to be committed
/// (<c>docs/architecture/signer-journal.md</c>, section 10). The transaction that held the change
/// is rolled back, so nothing was changed. Answered with 503 and
/// <see cref="ErrorCodes.RevocationNotJournaled"/>.
/// </summary>
/// <remarks>
/// Not a <see cref="RequestValidationException"/>: that family tells a caller their request was
/// wrong, and here the same request succeeds once the signer's journal can record again.
/// </remarks>
public sealed class RevocationNotJournaledException : Exception
{
    /// <summary>The HTTP status: 503, with a Retry-After.</summary>
    public int Status => 503;

    /// <summary>Short problem-details title.</summary>
    public string Title => "The signer's journal did not record the change";

    /// <summary>The stable code, <see cref="ErrorCodes.RevocationNotJournaled"/>.</summary>
    public string Code => ErrorCodes.RevocationNotJournaled;

    /// <summary>What to do about it.</summary>
    public string Remediation =>
        "Try again when the signer and its journal are healthy. An administrator finds their state under checks.journal and checks.signer of /health/ready.";

    /// <summary>
    /// The signer's reason, when the signer refused; null when it did not answer in time or the
    /// call failed on the way.
    /// </summary>
    public SigningRefusalReason? SignerReason { get; }

    /// <summary>
    /// Whether the journal may hold the change all the same: the signer recorded part of it, or
    /// did not answer in time, or recorded it and the commit then failed. A revocation or a hold
    /// the journal holds may be made again in the database when the merge next runs for its CA
    /// (<c>docs/architecture/signer-journal.md</c>, section 16).
    /// </summary>
    public bool MayReappear { get; }

    /// <summary>Creates the refusal with the sentence the caller is shown.</summary>
    /// <param name="message">What was refused, that nothing was changed, and why.</param>
    /// <param name="signerReason">The signer's reason, when it refused.</param>
    /// <param name="mayReappear">Whether the journal may hold the change all the same.</param>
    /// <param name="innerException">The signer's refusal or the failure, when there was one.</param>
    public RevocationNotJournaledException(string message, SigningRefusalReason? signerReason = null, bool mayReappear = false, Exception? innerException = null)
        : base(message, innerException)
    {
        SignerReason = signerReason;
        MayReappear = mayReappear;
    }
}
