namespace ModularCA.Shared.Utils;

/// <summary>One preset of the algorithm policy, as the console's policy editor is given it.</summary>
/// <param name="Id"><see cref="AlgorithmPolicyPresets.PostQuantumOnly"/> or <see cref="AlgorithmPolicyPresets.PostQuantumCas"/>.</param>
/// <param name="ForbiddenAlgorithms">The entries the preset adds to <c>CertPolicy.ForbiddenAlgorithms</c>.</param>
/// <param name="SunsetAlgorithms">The rules the preset adds to <c>CertPolicy.AlgorithmSunsetRules</c>, each without its date, which the operator enters.</param>
public sealed record AlgorithmPolicyPreset(string Id, IReadOnlyList<string> ForbiddenAlgorithms, IReadOnlyList<string> SunsetAlgorithms);

/// <summary>
/// The two post-quantum presets of the algorithm policy. A preset is a fill of the
/// forbidden-algorithm list and the sunset rules that an operator reviews and saves; nothing
/// enforces a preset as such. The console's policy editor reads them here
/// (<c>GET /api/v1/admin/config/certificate-policy/presets</c>) and adds them to what the lists
/// hold. Both name every classical algorithm a rule can be compared with,
/// taken from the lists the profiles are seeded with (<see cref="KeyAlgorithmPolicy"/>), so an
/// algorithm added there is in the presets without anyone remembering to add it. A Composite
/// ML-DSA algorithm is post-quantum here: neither preset names one.
/// </summary>
public static class AlgorithmPolicyPresets
{
    /// <summary>"Post-quantum only": every classical algorithm forbidden, for every certificate.</summary>
    public const string PostQuantumOnly = "post-quantum-only";

    /// <summary>
    /// "Post-quantum CAs, classical leaves until a date": every classical algorithm forbidden for
    /// CA certificates, and sunset for end-entity certificates on a date the operator enters.
    /// </summary>
    public const string PostQuantumCas = "post-quantum-cas";

    /// <summary>
    /// Every classical algorithm name the product issues under, as a rule names it: the
    /// classical key algorithms (<c>RSA</c>, <c>ECDSA</c>, <c>Ed25519</c>, <c>Ed448</c>), each RSA
    /// size and ECDSA curve (<c>RSA-2048</c>, <c>ECDSA-P-256</c>), and the classical signature
    /// algorithms (<c>SHA256withRSA</c> and the rest). A key algorithm alone already covers
    /// every size of it; the sizes and signatures are named so the stored policy says what it
    /// refuses.
    /// </summary>
    public static IReadOnlyList<string> ClassicalAlgorithms { get; } = BuildClassical();

    /// <summary>Both presets, in the order the editor offers them.</summary>
    public static IReadOnlyList<AlgorithmPolicyPreset> All { get; } =
    [
        new(PostQuantumOnly, ClassicalAlgorithms, []),
        new(PostQuantumCas,
            ClassicalAlgorithms.Select(a => AlgorithmRuleScopes.Prefix(AlgorithmRuleScope.CaCertificates) + a).ToList(),
            ClassicalAlgorithms.Select(a => AlgorithmRuleScopes.Prefix(AlgorithmRuleScope.EndEntityCertificates) + a).ToList()),
    ];

    private static List<string> BuildClassical()
    {
        static bool Classical(string name) => AlgorithmFamily.OfName(name) == AlgorithmFamily.Classical;
        var keys = KeyAlgorithmPolicy.SeededKeyAlgorithms.Where(Classical);
        var sized = KeyAlgorithmPolicy.SeededKeySizes.Select(size => int.TryParse(size, out _) ? $"RSA-{size}" : $"ECDSA-{size}");
        var signatures = KeyAlgorithmPolicy.SeededSignatureAlgorithms.Where(Classical);
        return keys.Concat(sized).Concat(signatures).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}
