using ModularCA.Shared.Models.Config;

namespace ModularCA.Shared.Utils;

/// <summary>
/// The key each place assumes when none is named, by <see cref="DefaultKeyFamily"/>. The
/// classical values are the ones each place had before the setting existed, which differ from
/// place to place; the post-quantum value is ML-DSA-65 everywhere.
/// </summary>
public static class KeyFamilyDefaults
{
    /// <summary>The post-quantum default: ML-DSA-65 (FIPS 204), which has no key size.</summary>
    public const string PostQuantumAlgorithm = "ML-DSA-65";

    /// <summary>
    /// The key of a new root or intermediate CA whose request names no key algorithm: ECDSA
    /// P-384, or ML-DSA-65. The size is 0 for ML-DSA-65.
    /// </summary>
    /// <param name="family">The instance's default key family.</param>
    public static (string Algorithm, int KeySize) NewCaKey(DefaultKeyFamily family)
        => family == DefaultKeyFamily.PostQuantum ? (PostQuantumAlgorithm, 0) : ("ECDSA", 384);

    /// <summary>
    /// The root key of a bootstrap.yaml whose <c>CA</c> section names no <c>Algorithm</c>:
    /// RSA 4096, or ML-DSA-65.
    /// </summary>
    /// <param name="family">The file's <c>CA.DefaultKeyFamily</c>.</param>
    public static (string Algorithm, int KeySize) BootstrapRootKey(DefaultKeyFamily family)
        => family == DefaultKeyFamily.PostQuantum ? (PostQuantumAlgorithm, 0) : ("RSA", 4096);

    /// <summary>
    /// The root key of a setup request that names no key algorithm, as the request carries it:
    /// ECDSA with <c>"384"</c>, or ML-DSA-65 with no size.
    /// </summary>
    /// <param name="family">The request's <c>rootCa.defaultKeyFamily</c>.</param>
    public static (string Algorithm, string? KeySize) SetupRootKey(DefaultKeyFamily family)
        => family == DefaultKeyFamily.PostQuantum ? (PostQuantumAlgorithm, null) : ("ECDSA", "384");

    /// <summary>Whether an offered key is the post-quantum default.</summary>
    /// <param name="algorithm">The key algorithm, as a key option names it.</param>
    public static bool IsPostQuantumDefault(string? algorithm)
        => string.Equals(algorithm, PostQuantumAlgorithm, StringComparison.OrdinalIgnoreCase);
}
