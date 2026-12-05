using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.PqcOnly;

/// <summary>
/// What the node answers when the signer refuses an operation under PQC Only
/// (<see cref="SigningRefusalReason.PqcOnly"/>), which happens only when the node's own guard did
/// not refuse it first. The refusal crosses the wire as its reason and a message for people; the
/// reason does not say whether a key, a signing key, a path or an SSH certificate was refused, and
/// the message is not parsed. Every such refusal is therefore answered as
/// <see cref="ErrorCodes.PqcOnlyKeyNotPostQuantum"/>, the code of a key that is not post-quantum,
/// which each of them comes down to, with the signer's message as the violation.
/// </summary>
public static class PqcOnlySignerRefusal
{
    /// <summary>Whether <paramref name="exception"/> is the signer's PQC Only refusal.</summary>
    /// <param name="exception">An exception from the signing path.</param>
    public static bool Is(Exception? exception)
        => exception is SigningRefusedException { Reason: SigningRefusalReason.PqcOnly };

    /// <summary>
    /// The signer's PQC Only refusal as a certificate-policy refusal the API answers 400:
    /// <see cref="ErrorCodes.PqcOnlyKeyNotPostQuantum"/>, one violation that starts with
    /// <c>[PqcOnly]</c> and carries the signer's own message.
    /// </summary>
    /// <param name="refusal">The signer's refusal, whose reason is <see cref="SigningRefusalReason.PqcOnly"/>.</param>
    /// <exception cref="ArgumentException">The refusal has another reason.</exception>
    public static CertificatePolicyViolationException AsPolicyViolation(SigningRefusedException refusal)
    {
        ArgumentNullException.ThrowIfNull(refusal);
        if (refusal.Reason != SigningRefusalReason.PqcOnly)
            throw new ArgumentException($"The refusal's reason is {refusal.Reason}, not {SigningRefusalReason.PqcOnly}.", nameof(refusal));
        return new CertificatePolicyViolationException(
            [$"[{PqcOnlyPolicy.RuleName}] The signer refused it, so nothing was signed: {refusal.Message}"],
            ErrorCodes.PqcOnlyKeyNotPostQuantum);
    }
}
