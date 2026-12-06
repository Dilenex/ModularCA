namespace ModularCA.Shared.Signing;

/// <summary>
/// The marker a node puts on the signing context of the last CRL of a CA key it is about to retire
/// (<c>docs/plans/ca-rekey-design.md</c>, section 6, step 4): <see cref="IssuanceOrigin.Protocol"/>
/// is <see cref="Protocol"/>. The signer holds such a CRL to what a last CRL must be, records it as
/// the key's final CRL, and retires a CA key only once its newest CRL is one.
/// </summary>
public static class FinalCrl
{
    /// <summary>The protocol a final CRL's signing context names.</summary>
    public const string Protocol = "CaKeyFinalCrl";

    /// <summary>Whether <paramref name="context"/> asks for a final CRL.</summary>
    public static bool IsFinal(SigningContext? context)
        => string.Equals(context?.Issuance?.Protocol, Protocol, StringComparison.Ordinal);

    /// <summary><paramref name="context"/> marked as the signing context of a final CRL.</summary>
    public static SigningContext Mark(SigningContext context)
        => context with { Issuance = (context.Issuance ?? new IssuanceOrigin()) with { Protocol = Protocol } };
}
