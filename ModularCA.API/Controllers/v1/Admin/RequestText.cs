namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// The rule for a name a request may send to change (a group's display name, a role's or a
/// space's name): left out, it is not changed; sent, it must have something besides spaces, and
/// it is stored trimmed.
/// </summary>
internal static class RequestText
{
    /// <summary>
    /// The refusal for <paramref name="value"/>, sent as the field <paramref name="field"/>, when
    /// it is empty or only spaces; null when it is left out or has text.
    /// </summary>
    public static string? BlankError(string? value, string field)
        => value != null && string.IsNullOrWhiteSpace(value) ? $"{field} cannot be empty or only spaces." : null;
}
