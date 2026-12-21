namespace ModularCA.Shared.Signing;

/// <summary>
/// The signer's refusal of a signature that would issue for a CA out of service: disabled or
/// deleted, in a disabled or deleted space, or beneath a CA that is ("A disabled CA stops
/// issuing, but continues responding and revoking through the protocols it has enabled.").
/// It crosses the wire as <see cref="SigningRefusalReason.OperationUnsupported"/> with a message
/// that starts with <see cref="Prefix"/>, so a node of any version reads it: a new reason name
/// would fail the call on a node older than it. The node answers it as its own refusal of an
/// issuing CA that is disabled.
/// </summary>
public static class CaNotIssuingRefusal
{
    /// <summary>What every such refusal's message starts with.</summary>
    public const string Prefix = "[CaNotIssuing] ";

    /// <summary>
    /// What a client is told: one fixed sentence. The refusal's own words name CA ids and causes
    /// that may lie outside what the caller may see, so they go to the log only.
    /// </summary>
    public const string ClientMessage = "The issuing CA is not issuing, so the signer refused to sign. It still signs CRLs and OCSP answers.";

    /// <summary>The refusal, saying <paramref name="detail"/>.</summary>
    public static SigningRefusedException Create(string detail)
        => new(SigningRefusalReason.OperationUnsupported, Prefix + detail);

    /// <summary>Whether <paramref name="exception"/> is this refusal.</summary>
    public static bool Is(Exception? exception)
        => exception is SigningRefusedException { Reason: SigningRefusalReason.OperationUnsupported } refusal
            && refusal.Message.StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>The refusal's message without <see cref="Prefix"/>.</summary>
    public static string Detail(SigningRefusedException refusal)
        => refusal.Message.StartsWith(Prefix, StringComparison.Ordinal) ? refusal.Message[Prefix.Length..] : refusal.Message;
}
