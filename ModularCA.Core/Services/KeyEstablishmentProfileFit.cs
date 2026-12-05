using ModularCA.Core.Models;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// Whether a profile pair can issue a certificate over an ML-KEM key, judged as issuance will
/// judge it: the key usages the certificate profile resolves to must include keyEncipherment, and
/// the extended key usages it resolves to under the signing profile must include none that
/// authenticate by signing (<see cref="SubjectKeyUsageRules.KeyEstablishmentProfileRefusal"/>). The
/// request form's key options and the request itself ask this, so a pair that cannot issue the
/// certificate refuses the request before a key is made, with the same remediation the
/// certificate builder would give.
/// </summary>
public static class KeyEstablishmentProfileFit
{
    /// <summary>
    /// Why <paramref name="effective"/> under <paramref name="signingProfile"/> cannot issue a
    /// certificate over a key of <paramref name="algorithm"/>, or null when it can.
    /// </summary>
    /// <param name="algorithm">The ML-KEM parameter set.</param>
    /// <param name="effective">The certificate profile after inheritance.</param>
    /// <param name="signingProfile">The signing profile.</param>
    /// <param name="validation">Resolves the profile's usages through the OID catalog, as issuance does.</param>
    public static ConfigurationValidationException? Refusal(
        string algorithm, EffectiveCertProfile effective, SigningProfileEntity signingProfile, IssuanceValidationService validation)
    {
        var keyUsages = validation.SetupAllowedStandardOids(effective.KeyUsages ?? "[]");
        var flags = keyUsages.Count == 0 ? 0 : KeyUsageFriendlyNames.ParseMany(keyUsages);
        List<string> extended;
        try
        {
            extended = validation.SetupAllowedExtendedOids(effective.ExtendedKeyUsages ?? "[]", signingProfile.AllowedEKUs ?? "[]");
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            // The pair issues no end-entity certificate at all; issuance gives the reason.
            return new ConfigurationValidationException(ex.Message, ErrorCodes.KeyUsageUnusableForKey);
        }
        return SubjectKeyUsageRules.KeyEstablishmentProfileRefusal(algorithm, flags, keyUsages, extended);
    }
}
