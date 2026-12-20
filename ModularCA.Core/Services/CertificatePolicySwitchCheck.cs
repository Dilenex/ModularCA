using ModularCA.Shared.Models.Config;

namespace ModularCA.Core.Services;

/// <summary>
/// Says when the certificate policy (<c>CertPolicy.Enabled</c>) is switched off. Until 0.4.7 the
/// scheduler's expired-certificate count wrote that switch, so an instance that turned the count
/// off, or a backup taken from one, comes up with the policy off and nothing else says so. The
/// setting is never changed here: the operator decides. Read-only.
/// </summary>
public static class CertificatePolicySwitchCheck
{
    /// <summary>The rules issuance does not enforce while the policy is off.</summary>
    public const string RulesNotEnforced = "the minimum RSA key size, required SANs, forbidden algorithms or algorithm sunset rules";

    /// <summary>The startup warning when <paramref name="policy"/> is switched off, or null when it is on.</summary>
    /// <param name="policy">The instance's certificate policy.</param>
    public static string? Warning(CertPolicyConfig policy) => policy.Enabled
        ? null
        : $"The certificate policy is switched off (CertPolicy.Enabled is false): issuance does not enforce {RulesNotEnforced}. "
          + "Turn it on in Settings, Certificates tab, Certificate Policy card, unless it is off on purpose.";
}
