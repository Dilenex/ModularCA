using ModularCA.Shared.Enums;

namespace ModularCA.Shared.Models.Issuance;

/// <summary>
/// Everything an issuance form needs to state the effective validity ceiling for one
/// (signing profile, cert profile) pairing before the operator submits anything.
/// </summary>
/// <remarks>
/// <para>
/// The numbers alone are not enough. "Max 730 days" sends an operator to whichever screen they
/// guess first, and half the time it is the wrong one — they lengthen the certificate profile,
/// reload, and get 730 days again because the space was the binding layer all along. So each
/// layer's own answer is carried alongside the winner, which is what lets the UI say
/// "capped by space 'Acme Corp' (profile allows 3y)".
/// </para>
/// <para>
/// <see cref="SpaceBehavior"/> travels with it because the consequence of exceeding the ceiling
/// differs per space: on Shorten the operator gets a shorter certificate and an advisory, on
/// Refuse they get nothing. A form that warns identically in both cases is wrong in one of them.
/// </para>
/// </remarks>
/// <param name="Resolution">The effective ceiling and which layer set it.</param>
/// <param name="SigningProfileName">The signing profile the ceiling was resolved for.</param>
/// <param name="CertProfileName">The certificate profile the ceiling was resolved for.</param>
/// <param name="CertProfileValidityPeriodMax">
/// The profile's configured ISO-8601 maximum as written, or null when it is unset — in which case
/// the effective value is <c>P1Y</c>, the default every issuance path applies.
/// </param>
/// <param name="CertProfileValidityPeriodDefault">
/// The default validity a request that names no expiry is issued for: the profile's own after
/// inheritance, else 365 days for an end-entity profile whose maximum allows it; null when neither
/// applies (a CA profile, a profile the system keeps for its own certificates, or a shorter
/// maximum), and the maximum then applies.
/// </param>
/// <param name="IssuingCaName">The CA that would sign, or null when the signing profile has no CA.</param>
/// <param name="IssuingCaNotAfter">That CA certificate's own expiry, or null when unresolved.</param>
/// <param name="SpaceName">The owning space, or null when the signing profile has no CA.</param>
/// <param name="SpaceMaxValidityDays">The space's ceiling in days; 0 means unlimited.</param>
/// <param name="SpaceBehavior">Whether exceeding the space ceiling shortens or refuses.</param>
/// <param name="SpaceCeilingApplies">
/// False when this pairing is exempt from the space ceiling — a CA profile, which must never be
/// shortened. Infrastructure certificates are also exempt but are not issued through this form, so
/// that exemption cannot be determined from a profile pairing alone.
/// </param>
public sealed record ValidityCeilingPreflight(
    ValidityCeilingResolution Resolution,
    string SigningProfileName,
    string CertProfileName,
    string? CertProfileValidityPeriodMax,
    string? CertProfileValidityPeriodDefault,
    string? IssuingCaName,
    DateTime? IssuingCaNotAfter,
    string? SpaceName,
    int SpaceMaxValidityDays,
    ValidityCeilingBehavior SpaceBehavior,
    bool SpaceCeilingApplies);
