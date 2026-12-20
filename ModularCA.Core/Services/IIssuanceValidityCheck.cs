using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;

namespace ModularCA.Core.Services;

/// <summary>
/// Asks, before any request exists, whether issuance would refuse a validity window: the same
/// checks issuance makes, run by the same code, without signing anything. ACME's newOrder uses it
/// so that an order whose <c>notBefore</c> or <c>notAfter</c> issuance would refuse is refused when
/// it is placed rather than at finalize.
/// </summary>
public interface IIssuanceValidityCheck
{
    /// <summary>
    /// The refusal issuance would make of the window from <paramref name="notBefore"/> to
    /// <paramref name="notAfter"/> for a certificate of <paramref name="certProfileId"/> signed under
    /// <paramref name="signingProfileId"/>: past the certificate profile's maximum, under its
    /// minimum, past the space ceiling where the scope refuses and <paramref name="ceilingEnforcement"/>
    /// lets it, an issuing CA that ends too soon for the minimum, or no usable window at all; null
    /// when it would not refuse the window. A refusal that is not of the window (the CA cannot
    /// issue, a profile is gone) is not reported here: issuance reports it when asked to issue.
    /// </summary>
    Task<RequestValidationException?> ValidityRefusalAsync(
        Guid signingProfileId, Guid certProfileId, DateTime? notBefore, DateTime? notAfter,
        ValidityCeilingEnforcement ceilingEnforcement, CancellationToken cancellationToken = default);
}
