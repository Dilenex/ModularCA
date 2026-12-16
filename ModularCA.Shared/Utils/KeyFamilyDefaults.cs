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

    /// <summary>
    /// The key of the Issuing CA setup makes when its request or file names none: the root's own
    /// key, with two exceptions. RSA stops at 4096 bits, and under an SLH-DSA root the key is
    /// ML-DSA (ML-DSA-87 for a 256-bit set, ML-DSA-65 otherwise), so the certificates it issues do
    /// not carry an SLH-DSA signature. It stays RSA under an RSA root because SCEP needs an RSA CA.
    /// The setup wizard pre-selects the same key.
    /// </summary>
    /// <param name="rootAlgorithm">The root's algorithm in full, as <c>SetupKeySizeParser.ResolveAlgorithm</c> returns it.</param>
    /// <param name="rootKeySize">The root's key size: bits for RSA, the curve size for ECDSA; not read otherwise.</param>
    /// <returns>The algorithm, and its size: 0 for an algorithm that has none.</returns>
    public static (string Algorithm, int KeySize) IssuingCaKey(string rootAlgorithm, int rootKeySize)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootAlgorithm);
        if (rootAlgorithm.Equals("RSA", StringComparison.OrdinalIgnoreCase))
            return ("RSA", Math.Min(rootKeySize, 4096));
        if (rootAlgorithm.Equals("ECDSA", StringComparison.OrdinalIgnoreCase))
            return ("ECDSA", rootKeySize);
        if (rootAlgorithm.StartsWith("SLH-DSA-", StringComparison.OrdinalIgnoreCase))
            return (rootAlgorithm.Contains("-256", StringComparison.Ordinal) ? "ML-DSA-87" : "ML-DSA-65", 0);
        return (rootAlgorithm, 0);
    }

    /// <summary>The Issuing CA's name when the one made from the organization's name would be refused.</summary>
    public const string FallbackIssuingCaName = "ModularCA Issuing CA 1";

    /// <summary>The longest name setup gives a CA: a certificate's common name holds at most 64 characters (X.520 ub-common-name).</summary>
    public const int CaNameLimit = 64;

    /// <summary>
    /// The Issuing CA's common name when setup is given none: "<c>{organization} Issuing CA 1</c>",
    /// or <see cref="FallbackIssuingCaName"/> when that name would be refused
    /// (<see cref="GeneratedCaNameRefusal"/>), so a request or file that never mentions the Issuing
    /// CA is not stopped by it. Commas are left out of the organization's name and runs of spaces
    /// closed up, since a CA's common name may not hold a comma: "Example, Inc." gives
    /// "Example Inc. Issuing CA 1". The setup wizard fills in the same name.
    /// </summary>
    /// <param name="organization">The organization's name; "ModularCA" stands in for an empty one, or one of commas only.</param>
    public static string IssuingCaName(string? organization) => IssuingCaNameFor(organization).Name;

    /// <summary>
    /// <see cref="IssuingCaName"/>, with the name made from the organization and why it was
    /// refused when <see cref="FallbackIssuingCaName"/> stands in for it; both null otherwise.
    /// </summary>
    /// <param name="organization">The organization's name.</param>
    public static (string Name, string? Refused, string? Why) IssuingCaNameFor(string? organization)
    {
        var name = System.Text.RegularExpressions.Regex.Replace((organization ?? string.Empty).Replace(",", string.Empty), @"\s{2,}", " ").Trim();
        var own = $"{(name.Length == 0 ? "ModularCA" : name)} Issuing CA 1";
        return GeneratedCaNameRefusal(own) is { } why ? (FallbackIssuingCaName, own, why) : (own, null, null);
    }

    /// <summary>
    /// Why setup would refuse <paramref name="name"/> as a CA's name by its length or its label,
    /// or null when it would not: more than <see cref="CaNameLimit"/> characters, or a label
    /// (<see cref="CaLabelText.LabelFor"/>) that does not match <see cref="CaLabelText.Pattern"/>
    /// (a letter outside a to z, more than 63 characters) or starts with a reserved prefix.
    /// Clashes with another CA's name are not judged here.
    /// </summary>
    /// <param name="name">The CA name.</param>
    public static string? GeneratedCaNameRefusal(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name.Length > CaNameLimit)
            return $"it is {name.Length} characters, and a CA name holds at most {CaNameLimit}";
        var label = CaLabelText.LabelFor(name);
        if (!CaLabelText.Pattern.IsMatch(label))
            return $"its label '{label}' may hold only a to z, 0 to 9 and hyphens, at most 63";
        if (CaLabelText.ReservedPrefixes.Any(p => label.StartsWith(p, StringComparison.Ordinal)))
            return $"its label '{label}' starts with a reserved prefix (system-, space-, org-)";
        return null;
    }

    /// <summary>Whether an offered key is the post-quantum default.</summary>
    /// <param name="algorithm">The key algorithm, as a key option names it.</param>
    public static bool IsPostQuantumDefault(string? algorithm)
        => string.Equals(algorithm, PostQuantumAlgorithm, StringComparison.OrdinalIgnoreCase);
}
