using System.Text.RegularExpressions;

namespace ModularCA.Shared.Utils;

/// <summary>
/// The text rules of a CA label, the path of its CRL, OCSP, AIA and enrollment URLs: the pattern,
/// the prefixes kept for bootstrap, and the label setup derives from a CA name. Shared so that the
/// Issuing CA's generated name (<see cref="KeyFamilyDefaults.IssuingCaName"/>) is judged by the
/// rules <c>CaLabelRules</c> enforces.
/// </summary>
public static class CaLabelText
{
    /// <summary>The pattern every label matches: <c>^[a-z0-9][a-z0-9-]{0,62}$</c>.</summary>
    public static readonly Regex Pattern = new(@"^[a-z0-9][a-z0-9-]{0,62}$", RegexOptions.Compiled);

    /// <summary>
    /// Prefixes kept for the CAs and groups bootstrap creates: <c>space-</c> names a space's
    /// groups from 0.4.0, and <c>org-</c> named them before.
    /// </summary>
    public static readonly string[] ReservedPrefixes = ["system-", "space-", "org-"];

    /// <summary>
    /// The label setup derives from a CA name: lower case, spaces as hyphens, letters, digits and
    /// hyphens kept, hyphens at either end trimmed. Letters outside a to z are kept, so the label
    /// of such a name does not match <see cref="Pattern"/>.
    /// </summary>
    /// <param name="name">The CA's name.</param>
    public static string LabelFor(string name) =>
        new string(name.ToLowerInvariant()
            .Replace(' ', '-')
            .Where(c => char.IsLetterOrDigit(c) || c == '-')
            .ToArray())
        .Trim('-');
}
