namespace ModularCA.Shared.Utils;

/// <summary>
/// The rule a certificate profile's default validity (<c>ValidityPeriodDefault</c>) is saved under:
/// a positive ISO 8601 duration, no longer than the profile's effective maximum (a year when it has
/// none) and no shorter than its effective minimum, and only on an end-entity profile the
/// application does not find by name. CA certificates and the system's own certificates always
/// take the maximum, so those profiles have no default. Durations are measured from now, as
/// issuance measures them. An end-entity profile left without a default takes
/// <see cref="StandardCertProfiles.SeededValidityDefault"/> when its maximum allows it
/// (<see cref="InForce"/>).
/// </summary>
public static class ValidityDefaultRule
{
    /// <summary>The longest default the column holds.</summary>
    public const int MaxLength = 50;

    /// <summary>
    /// Why <paramref name="validityPeriodDefault"/> cannot be saved on the profile, or null when it
    /// can (an empty default always can: it means <see cref="InForce"/>).
    /// </summary>
    /// <param name="validityPeriodDefault">The default asked for.</param>
    /// <param name="name">The profile's name.</param>
    /// <param name="isCaProfile">Whether it is a CA profile.</param>
    /// <param name="effectiveMin">The profile's minimum after inheritance, or null for none.</param>
    /// <param name="effectiveMax">The profile's maximum after inheritance, or null for none (a year).</param>
    public static string? Problem(string? validityPeriodDefault, string name, bool isCaProfile, string? effectiveMin, string? effectiveMax)
    {
        if (string.IsNullOrWhiteSpace(validityPeriodDefault))
            return null;
        if (isCaProfile)
            return "A CA profile has no default validity: a CA certificate always takes the longest validity.";
        if (SystemCertProfiles.PurposeOf(name) is string purpose)
            return $"The certificate profile '{name}' has no default validity: {purpose}, and it always takes the longest validity.";

        var now = DateTime.UtcNow;
        if (validityPeriodDefault.Length > MaxLength || Until(now, validityPeriodDefault) is not DateTime chosen || chosen <= now)
            return $"The default validity '{validityPeriodDefault}' is not an ISO 8601 duration longer than zero, such as P90D.";
        var max = effectiveMax ?? "P1Y";
        if (Until(now, max) is DateTime ceiling && chosen > ceiling)
            return $"The default validity {validityPeriodDefault} is longer than the profile's longest validity, {max}.";
        if (!string.IsNullOrWhiteSpace(effectiveMin) && Until(now, effectiveMin) is DateTime floor && chosen < floor)
            return $"The default validity {validityPeriodDefault} is shorter than the profile's shortest validity, {effectiveMin}.";
        return null;
    }

    /// <summary>
    /// The default validity a profile issues with when a request names none: its own default on an
    /// end-entity profile; otherwise, for an end-entity profile the application does not find by
    /// name whose maximum is at least <see cref="StandardCertProfiles.SeededValidityDefault"/>, that
    /// duration; null (the maximum) for a CA profile, a profile the application finds by name, and a
    /// profile whose maximum is shorter. A profile an upgrade left without a default therefore
    /// issues as one a new install seeds.
    /// </summary>
    /// <param name="validityPeriodDefault">The profile's default after inheritance, or null for none.</param>
    /// <param name="name">The profile's name.</param>
    /// <param name="isCaProfile">Whether it is a CA profile.</param>
    /// <param name="effectiveMax">The profile's maximum after inheritance, or null for none (a year).</param>
    public static string? InForce(string? validityPeriodDefault, string name, bool isCaProfile, string? effectiveMax)
    {
        if (isCaProfile)
            return null;
        if (!string.IsNullOrWhiteSpace(validityPeriodDefault))
            return validityPeriodDefault;
        try
        {
            return StandardCertProfiles.SeededDefaultFor(name, false, effectiveMax);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary><paramref name="from"/> plus the ISO 8601 duration <paramref name="duration"/>, or null when it is not one.</summary>
    private static DateTime? Until(DateTime from, string duration)
    {
        try
        {
            return from.Add(Iso8601ParserUtil.ParseIso8601(duration));
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
