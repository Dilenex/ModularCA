using ModularCA.Shared.Models.Config;

namespace ModularCA.Shared.Utils;

/// <summary>Which certificates a rule of the algorithm policy applies to.</summary>
public enum AlgorithmRuleScope
{
    /// <summary>Every certificate: a rule with no scope written, as every rule was before scopes existed.</summary>
    All,

    /// <summary>CA certificates only: a rule written <c>CA:ALGORITHM</c>.</summary>
    CaCertificates,

    /// <summary>End-entity certificates only: a rule written <c>EndEntity:ALGORITHM</c>.</summary>
    EndEntityCertificates,
}

/// <summary>
/// The scope a rule of <c>CertPolicy.ForbiddenAlgorithms</c> or
/// <c>CertPolicy.AlgorithmSunsetRules</c> is written with: nothing, <c>CA:</c> or
/// <c>EndEntity:</c> before the algorithm, read without regard to case. An algorithm name holds
/// no colon, so a rule stored before scopes existed reads as <see cref="AlgorithmRuleScope.All"/>.
/// </summary>
public static class AlgorithmRuleScopes
{
    /// <summary>The word before the colon of a rule for CA certificates only.</summary>
    public const string Ca = "CA";

    /// <summary>The word before the colon of a rule for end-entity certificates only.</summary>
    public const string EndEntity = "EndEntity";

    /// <summary>
    /// Splits <c>[SCOPE:]ALGORITHM</c>. False when the algorithm is blank, or when there is a
    /// colon and what stands before the first one is not a scope.
    /// </summary>
    /// <param name="text">The rule without its date.</param>
    /// <param name="scope">The scope written, or <see cref="AlgorithmRuleScope.All"/>.</param>
    /// <param name="algorithm">The algorithm, trimmed.</param>
    public static bool TrySplit(string? text, out AlgorithmRuleScope scope, out string algorithm)
    {
        scope = AlgorithmRuleScope.All;
        algorithm = (text ?? string.Empty).Trim();
        var colon = algorithm.IndexOf(':');
        if (colon >= 0)
        {
            var word = algorithm[..colon].Trim();
            if (string.Equals(word, Ca, StringComparison.OrdinalIgnoreCase))
                scope = AlgorithmRuleScope.CaCertificates;
            else if (string.Equals(word, EndEntity, StringComparison.OrdinalIgnoreCase))
                scope = AlgorithmRuleScope.EndEntityCertificates;
            else
                return false;
            algorithm = algorithm[(colon + 1)..].Trim();
        }
        return algorithm.Length > 0 && !algorithm.Contains(':');
    }

    /// <summary>What a rule of this scope starts with: nothing, <c>CA:</c> or <c>EndEntity:</c>.</summary>
    /// <param name="scope">The scope.</param>
    public static string Prefix(AlgorithmRuleScope scope) => scope switch
    {
        AlgorithmRuleScope.CaCertificates => Ca + ":",
        AlgorithmRuleScope.EndEntityCertificates => EndEntity + ":",
        _ => string.Empty,
    };

    /// <summary>Whether a rule of this scope applies to a certificate.</summary>
    /// <param name="scope">The rule's scope.</param>
    /// <param name="isCaCertificate">Whether the certificate is a CA certificate.</param>
    public static bool Covers(this AlgorithmRuleScope scope, bool isCaCertificate) => scope switch
    {
        AlgorithmRuleScope.CaCertificates => isCaCertificate,
        AlgorithmRuleScope.EndEntityCertificates => !isCaCertificate,
        _ => true,
    };

    /// <summary>The scope as a refusal words it: nothing, <c> for CA certificates</c> or <c> for end-entity certificates</c>.</summary>
    /// <param name="scope">The scope.</param>
    public static string Words(AlgorithmRuleScope scope) => scope switch
    {
        AlgorithmRuleScope.CaCertificates => " for CA certificates",
        AlgorithmRuleScope.EndEntityCertificates => " for end-entity certificates",
        _ => string.Empty,
    };

    /// <summary>
    /// Whether <paramref name="spec"/> names a certificate with this key and signature, ignoring
    /// case: the key algorithm and size joined by a hyphen (<c>RSA-2048</c>, <c>ECDSA-P-256</c>),
    /// the key algorithm alone, or the signature algorithm.
    /// </summary>
    /// <param name="spec">The algorithm a rule names.</param>
    /// <param name="keyAlgorithm">The key algorithm, or null when none is on record.</param>
    /// <param name="keySize">The key size or curve, or null.</param>
    /// <param name="signatureAlgorithm">The signature algorithm, or null.</param>
    public static bool Names(string spec, string? keyAlgorithm, string? keySize, string? signatureAlgorithm)
        => NamesKey(spec, keyAlgorithm, keySize)
            || (!string.IsNullOrEmpty(signatureAlgorithm) && string.Equals(spec, signatureAlgorithm, StringComparison.OrdinalIgnoreCase));

    /// <summary>Whether <paramref name="spec"/> names this key: its algorithm alone, or its algorithm and size joined by a hyphen.</summary>
    /// <param name="spec">The algorithm a rule names.</param>
    /// <param name="keyAlgorithm">The key algorithm, or null when none is on record.</param>
    /// <param name="keySize">The key size or curve, or null.</param>
    public static bool NamesKey(string spec, string? keyAlgorithm, string? keySize)
        => !string.IsNullOrEmpty(keyAlgorithm)
            && (string.Equals(spec, keyAlgorithm, StringComparison.OrdinalIgnoreCase)
                || string.Equals(spec, $"{keyAlgorithm}-{keySize}", StringComparison.OrdinalIgnoreCase));
}

/// <summary>
/// One entry of <c>CertPolicy.ForbiddenAlgorithms</c>, <c>[SCOPE:]ALGORITHM</c>: an algorithm
/// issuance refuses now, for every certificate or for the certificates of its scope. The
/// algorithm is compared as a sunset rule's is (<see cref="AlgorithmRuleScopes.Names"/>): a
/// signature algorithm, a key algorithm, or a key algorithm and size.
/// </summary>
/// <param name="Algorithm">What the entry names.</param>
/// <param name="Scope">The certificates it applies to.</param>
public sealed record ForbiddenAlgorithmRule(string Algorithm, AlgorithmRuleScope Scope = AlgorithmRuleScope.All)
{
    /// <summary>Reads one entry; false for a blank one or one whose scope is not a scope.</summary>
    /// <param name="entry">The stored entry.</param>
    /// <param name="parsed">The entry, when it reads.</param>
    public static bool TryParse(string? entry, out ForbiddenAlgorithmRule parsed)
    {
        parsed = null!;
        if (string.IsNullOrWhiteSpace(entry) || !AlgorithmRuleScopes.TrySplit(entry, out var scope, out var algorithm))
            return false;
        parsed = new ForbiddenAlgorithmRule(algorithm, scope);
        return true;
    }

    /// <summary>Every entry of a list that reads, in the list's order.</summary>
    /// <param name="entries">The stored entries, or null.</param>
    public static IReadOnlyList<ForbiddenAlgorithmRule> ParseAll(IEnumerable<string?>? entries)
    {
        var parsed = new List<ForbiddenAlgorithmRule>();
        foreach (var entry in entries ?? [])
        {
            if (TryParse(entry, out var one))
                parsed.Add(one);
        }
        return parsed;
    }

    /// <summary>The entry as it is stored.</summary>
    public override string ToString() => AlgorithmRuleScopes.Prefix(Scope) + Algorithm;
}

/// <summary>One refusal or warning of the algorithm rules of a certificate policy.</summary>
/// <param name="Rule"><c>ForbiddenAlgorithm</c>, <c>AlgorithmSunset</c> or <c>AlgorithmSunsetPending</c>.</param>
/// <param name="Blocks">Whether issuance is refused; false for the warning before a sunset.</param>
/// <param name="Message">The refusal or warning, as the requester reads it.</param>
public sealed record AlgorithmPolicyFinding(string Rule, bool Blocks, string Message);

/// <summary>
/// The forbidden-algorithm list and the sunset rules of a certificate policy, applied to one
/// certificate about to be issued. It looks at the certificate's own key and at the signature
/// on its request, never at the key of the CA that would sign it. Issuance and the creation of
/// a root CA both ask here, so the two cannot read a rule differently.
/// </summary>
public static class AlgorithmPolicyEvaluation
{
    /// <summary>How long before a sunset date issuance warns.</summary>
    public const int SunsetWarningDays = 90;

    /// <summary>
    /// What the rules say of a certificate with this key and request signature. Empty when the
    /// policy is off. At most one forbidden-algorithm finding, the signature algorithm's before
    /// the key's, and one finding for each sunset rule that names the certificate.
    /// </summary>
    /// <param name="policy">The certificate policy.</param>
    /// <param name="keyAlgorithm">The certificate's key algorithm.</param>
    /// <param name="keySize">Its key size or curve.</param>
    /// <param name="signatureAlgorithm">The signature algorithm of its request.</param>
    /// <param name="isCaCertificate">Whether it is a CA certificate.</param>
    /// <param name="now">The time of issuance, UTC.</param>
    /// <param name="unreadable">Told each sunset rule that cannot be read and is skipped.</param>
    public static List<AlgorithmPolicyFinding> Evaluate(CertPolicyConfig policy, string? keyAlgorithm, string? keySize,
        string? signatureAlgorithm, bool isCaCertificate, DateTime now, Action<string>? unreadable = null)
    {
        var findings = new List<AlgorithmPolicyFinding>();
        if (!policy.Enabled)
            return findings;

        var forbidden = ForbiddenAlgorithmRule.ParseAll(policy.ForbiddenAlgorithms)
            .Where(rule => rule.Scope.Covers(isCaCertificate))
            .ToList();
        var bySignature = forbidden.FirstOrDefault(rule => !string.IsNullOrEmpty(signatureAlgorithm)
            && string.Equals(rule.Algorithm, signatureAlgorithm, StringComparison.OrdinalIgnoreCase));
        var byKey = forbidden.FirstOrDefault(rule => AlgorithmRuleScopes.NamesKey(rule.Algorithm, keyAlgorithm, keySize));
        if (bySignature != null)
            findings.Add(new AlgorithmPolicyFinding("ForbiddenAlgorithm", true,
                $"Signature algorithm \"{signatureAlgorithm}\" is forbidden{AlgorithmRuleScopes.Words(bySignature.Scope)} by system policy."));
        else if (byKey != null)
            findings.Add(new AlgorithmPolicyFinding("ForbiddenAlgorithm", true,
                $"Key algorithm \"{byKey.Algorithm}\" is forbidden{AlgorithmRuleScopes.Words(byKey.Scope)} by system policy."));

        foreach (var stored in policy.AlgorithmSunsetRules ?? [])
        {
            if (!AlgorithmSunsetRule.TryParse(stored, out var rule))
            {
                unreadable?.Invoke(stored);
                continue;
            }
            if (!rule.Scope.Covers(isCaCertificate) || !rule.Names(keyAlgorithm, keySize, signatureAlgorithm))
                continue;
            var scope = AlgorithmRuleScopes.Words(rule.Scope);
            if (now >= rule.Date)
                findings.Add(new AlgorithmPolicyFinding("AlgorithmSunset", true,
                    $"Algorithm \"{rule.Algorithm}\" has been sunset{scope} as of {rule.Date:yyyy-MM-dd} and is no longer permitted for new certificates."));
            else if (now >= rule.Date.AddDays(-SunsetWarningDays))
                findings.Add(new AlgorithmPolicyFinding("AlgorithmSunsetPending", false,
                    $"Algorithm \"{rule.Algorithm}\" will be sunset{scope} on {rule.Date:yyyy-MM-dd}. Consider migrating to a stronger algorithm."));
        }
        return findings;
    }
}
