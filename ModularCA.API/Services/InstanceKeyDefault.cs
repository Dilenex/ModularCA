using ModularCA.Database;
using ModularCA.Shared.Models.Config;

namespace ModularCA.API.Services;

/// <summary>
/// The default key family as a request sees it: <c>CertPolicy.DefaultKeyFamily</c> of the
/// configuration in force, read on every request, so a saved change applies to the next one; and,
/// for a scope in PQC Only mode, post-quantum whatever the instance's (<see cref="ForScopeAsync"/>).
/// </summary>
public static class InstanceKeyDefault
{
    /// <summary>
    /// The instance's default key family, or <see cref="DefaultKeyFamily.Classical"/> when there is
    /// no request or no configuration to read it from. It does not know the mode of any scope; a
    /// caller that creates something in a scope asks <see cref="ForScopeAsync"/>.
    /// </summary>
    /// <param name="http">The request.</param>
    public static DefaultKeyFamily Of(HttpContext? http)
        => http?.RequestServices?.GetService<SystemConfig>()?.CertPolicy?.DefaultKeyFamily ?? DefaultKeyFamily.Classical;

    /// <summary>
    /// The default key family for something created in <paramref name="spaceId"/> (null: the
    /// instance): <see cref="DefaultKeyFamily.PostQuantum"/> when that scope is in PQC Only mode, its
    /// own or the instance's, and the instance's default (<see cref="Of"/>) otherwise. A space id
    /// that names no space reads as in the mode, as the resolver fails closed.
    /// </summary>
    /// <param name="http">The request; its services give the policy resolver.</param>
    /// <param name="spaceId">The scope.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<DefaultKeyFamily> ForScopeAsync(HttpContext? http, Guid? spaceId, CancellationToken ct = default)
    {
        var policies = http?.RequestServices?.GetService<IEffectivePolicyResolver>();
        if (policies != null && (await policies.ResolveAsync(spaceId, ct)).IsPqcOnly)
            return DefaultKeyFamily.PostQuantum;
        return Of(http);
    }
}
