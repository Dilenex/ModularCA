using ModularCA.Core.Models;
using ModularCA.Shared.Errors;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Whether the common ACME clients (certbot, acme.sh, Caddy, Traefik) can be issued a
/// certificate at a CA. They make RSA or ECDSA keys only, so a CA whose policy refuses all of
/// those answers its directory and still refuses every order they place. This only reports what
/// issuance would do; it refuses nothing itself.
/// </summary>
public static class AcmeStockClientKeys
{
    /// <summary>
    /// The keys, and the signatures on their requests, those clients make: RSA of 2048, 3072 and
    /// 4096 bits with SHA-256, and ECDSA on P-256 and P-384.
    /// </summary>
    public static IReadOnlyList<(string KeyAlgorithm, string KeySize, string SignatureAlgorithm)> Made { get; } =
    [
        ("RSA", "2048", "SHA256withRSA"),
        ("RSA", "3072", "SHA256withRSA"),
        ("RSA", "4096", "SHA256withRSA"),
        ("ECDSA", "P-256", "SHA256withECDSA"),
        ("ECDSA", "P-384", "SHA384withECDSA"),
    ];

    /// <summary>
    /// Why none of the keys in <see cref="Made"/> is issued at a CA, or null when at least one
    /// is: PQC Only mode for the CA's scope (<paramref name="pqcOnlyScope"/>, which issuance
    /// enforces through <c>PqcOnlyGuard.EnsureIssuanceAsync</c>), else the instance's algorithm
    /// policy refusing every one of them for an end-entity certificate, as issuance evaluates it
    /// (<see cref="ICertPolicyService.Evaluate"/>), else the effective certificate profile ACME
    /// issues under at the CA (<paramref name="acmeProfile"/>) admitting none of them, as issuance
    /// checks it (<see cref="IssuanceValidationService.ValidateAgainstCertProfile"/>).
    /// </summary>
    /// <param name="policy">The instance's certificate policy, as issuance evaluates it.</param>
    /// <param name="pqcOnlyScope">The CA's scope as a message names it when it is in PQC Only mode; null otherwise.</param>
    /// <param name="acmeProfile">The effective certificate profile ACME issues under at the CA; null when it is not known, which is not read as a refusal.</param>
    /// <param name="validation">Checks a key against <paramref name="acmeProfile"/>; needed with it.</param>
    public static string? Refusal(ICertPolicyService policy, string? pqcOnlyScope,
        EffectiveCertProfile? acmeProfile = null, IssuanceValidationService? validation = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (pqcOnlyScope != null)
            return $"PQC Only is on for {pqcOnlyScope}, so only a CSR for an ML-DSA, SLH-DSA or Composite ML-DSA key is issued. "
                + "Certbot, acme.sh, Caddy and Traefik make RSA or ECDSA keys, so their orders are refused.";
        if (Made.All(key => Refused(policy, key)))
            return "The algorithm policy under Settings, Certificate Policy forbids RSA and ECDSA keys, so only a CSR for a post-quantum key is issued. "
                + "Certbot, acme.sh, Caddy and Traefik make RSA or ECDSA keys, so their orders are refused.";
        if (acmeProfile != null && validation != null && Made.All(key => RefusedByProfile(validation, acmeProfile, key)))
            return $"ACME at this CA issues under certificate profile \"{acmeProfile.Name}\", which accepts no RSA or ECDSA key. "
                + "Certbot, acme.sh, Caddy and Traefik make only those keys, so their orders are refused.";
        return null;
    }

    private static bool RefusedByProfile(IssuanceValidationService validation, EffectiveCertProfile profile,
        (string KeyAlgorithm, string KeySize, string SignatureAlgorithm) key)
    {
        try
        {
            validation.ValidateAgainstCertProfile(key.KeyAlgorithm, key.KeySize, key.SignatureAlgorithm, profile);
            return false;
        }
        catch (ProfileValidationException)
        {
            return true;
        }
    }

    private static bool Refused(ICertPolicyService policy, (string KeyAlgorithm, string KeySize, string SignatureAlgorithm) key)
        => policy.Evaluate(new CertificateIssuanceContext
            {
                KeyAlgorithm = key.KeyAlgorithm,
                KeySize = key.KeySize,
                SignatureAlgorithm = key.SignatureAlgorithm,
                SubjectAlternativeNames = ["DNS:host.example.com"],
            })
            .Any(v => string.Equals(v.Severity, "Error", StringComparison.OrdinalIgnoreCase));
}
