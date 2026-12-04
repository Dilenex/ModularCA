using ModularCA.Shared.Models.Config;

namespace ModularCA.API.Services;

/// <summary>
/// The instance's default key family as a request sees it: <c>CertPolicy.DefaultKeyFamily</c> of
/// the configuration in force, read on every request, so a saved change applies to the next one.
/// </summary>
public static class InstanceKeyDefault
{
    /// <summary>
    /// The default key family, or <see cref="DefaultKeyFamily.Classical"/> when there is no
    /// request or no configuration to read it from.
    /// </summary>
    /// <param name="http">The request.</param>
    public static DefaultKeyFamily Of(HttpContext? http)
        => http?.RequestServices?.GetService<SystemConfig>()?.CertPolicy?.DefaultKeyFamily ?? DefaultKeyFamily.Classical;
}
