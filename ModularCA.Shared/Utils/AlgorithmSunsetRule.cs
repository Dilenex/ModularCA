using System.Globalization;

namespace ModularCA.Shared.Utils;

/// <summary>
/// One rule of <c>CertPolicy.AlgorithmSunsetRules</c>, <c>[SCOPE:]ALGORITHM:YYYY-MM-DD</c>: split
/// at the last colon, the date taken as UTC, and what stands before it read as an optional scope
/// (<c>CA:</c> or <c>EndEntity:</c>, <see cref="AlgorithmRuleScopes"/>) and an algorithm. A rule
/// with no scope applies to every certificate, as every rule did before scopes existed. Issuance
/// (<see cref="AlgorithmPolicyEvaluation"/>), the post-quantum readiness report and the
/// compliance scan all read a rule here.
/// </summary>
/// <param name="Algorithm">What the rule names: a key algorithm, a key algorithm and size, or a signature algorithm.</param>
/// <param name="Date">The sunset date, midnight UTC: from it on, issuance refuses the algorithm.</param>
/// <param name="Scope">The certificates the rule applies to.</param>
public sealed record AlgorithmSunsetRule(string Algorithm, DateTime Date, AlgorithmRuleScope Scope = AlgorithmRuleScope.All)
{
    /// <summary>Reads one rule; false for a rule issuance skips.</summary>
    /// <param name="rule">The stored rule.</param>
    /// <param name="parsed">The rule, when it reads.</param>
    public static bool TryParse(string? rule, out AlgorithmSunsetRule parsed)
    {
        parsed = null!;
        if (string.IsNullOrWhiteSpace(rule))
            return false;
        var colon = rule.LastIndexOf(':');
        if (colon <= 0 || colon >= rule.Length - 1)
            return false;
        if (!AlgorithmRuleScopes.TrySplit(rule[..colon], out var scope, out var algorithm)
            || !DateTime.TryParse(rule[(colon + 1)..].Trim(), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
            return false;
        parsed = new AlgorithmSunsetRule(algorithm, date, scope);
        return true;
    }

    /// <summary>Every rule of a list that reads, in the list's order.</summary>
    /// <param name="rules">The stored rules, or null.</param>
    public static IReadOnlyList<AlgorithmSunsetRule> ParseAll(IEnumerable<string?>? rules)
    {
        var parsed = new List<AlgorithmSunsetRule>();
        foreach (var rule in rules ?? [])
        {
            if (TryParse(rule, out var one))
                parsed.Add(one);
        }
        return parsed;
    }

    /// <summary>
    /// Whether the rule names a certificate with this key and signature, compared as issuance
    /// compares a request, ignoring case: the key algorithm and size joined by a hyphen
    /// (<c>RSA-2048</c>, <c>ECDSA-P-256</c>), the key algorithm alone, or the signature algorithm.
    /// The scope is not looked at: ask <see cref="AlgorithmRuleScopes.Covers"/> of <see cref="Scope"/>.
    /// </summary>
    /// <param name="keyAlgorithm">The key algorithm, or null when none is on record.</param>
    /// <param name="keySize">The key size or curve, or null.</param>
    /// <param name="signatureAlgorithm">The signature algorithm, or null.</param>
    public bool Names(string? keyAlgorithm, string? keySize, string? signatureAlgorithm)
        => AlgorithmRuleScopes.Names(Algorithm, keyAlgorithm, keySize, signatureAlgorithm);
}
