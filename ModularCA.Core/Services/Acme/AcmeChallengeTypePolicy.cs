namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Reads the per-CA <c>AcmeAllowedChallengeTypes</c> setting into the challenge types an
/// authorization may offer.
/// </summary>
/// <remarks>
/// The setting was stored and shown in the admin UI and read by nothing, so an operator who
/// restricted a CA to <c>dns-01</c> still saw <c>http-01</c> offered. The column is free text
/// with a 255-character limit; both the JSON-array form the UI may send and a plain
/// comma-separated list are accepted, so a value typed by hand works the same as one saved by
/// the form.
/// <para>
/// Only the types a challenge is created for are accepted: <c>http-01</c> and <c>dns-01</c>.
/// <c>tls-alpn-01</c> was once offered by the admin UI and accepted here although nothing
/// serves it, so a CA restricted to it alone offered no challenge at all. It is now read as any
/// other name that is not served: dropped. A value saved with it keeps enrolling.
/// </para>
/// </remarks>
public static class AcmeChallengeTypePolicy
{
    private static readonly HashSet<string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        "http-01", "dns-01",
    };

    /// <summary>
    /// The challenge types the policy accepts: exactly the ones
    /// <see cref="AcmeAuthorizationService"/> creates a challenge for.
    /// </summary>
    public static IReadOnlyCollection<string> Served => Known;

    /// <summary>
    /// Parses the stored value.
    /// </summary>
    /// <returns>
    /// The allowed types in canonical lower-case form, or null when the setting is empty, which
    /// means no restriction. Names that are not in <see cref="Served"/> (a typo, or
    /// <c>tls-alpn-01</c>, which no challenge is created for) are dropped rather than treated
    /// as a restriction to nothing, so neither silently disables enrollment: a list left empty
    /// by dropping means no restriction.
    /// </returns>
    public static IReadOnlyCollection<string>? Parse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var cleaned = raw.Trim().Trim('[', ']');
        var types = cleaned
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(s => s.Trim('"', '\'', ' ').ToLowerInvariant())
            .Where(Known.Contains)
            .Distinct()
            .ToList();

        return types.Count == 0 ? null : types;
    }

    /// <summary>
    /// Filters offered challenges to the allowed types. A null policy leaves the offer unchanged.
    /// </summary>
    public static IEnumerable<T> Filter<T>(IEnumerable<T> challenges, IReadOnlyCollection<string>? allowed, Func<T, string> typeOf)
    {
        if (allowed == null || allowed.Count == 0)
            return challenges;
        return challenges.Where(c => allowed.Contains(typeOf(c), StringComparer.OrdinalIgnoreCase));
    }
}
