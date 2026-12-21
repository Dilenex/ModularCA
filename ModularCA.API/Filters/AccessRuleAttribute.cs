namespace ModularCA.API.Filters;

/// <summary>
/// Names, in reader words, who may call an action whose authorization attributes demand only a
/// sign-in (a plain <c>[Authorize]</c>) because the action checks the caller's rights in its own
/// code, as it must when the target comes from the body or the rule depends on what the target
/// is. Metadata only: nothing reads it at run time and it enforces nothing. The OpenAPI
/// document's access record carries it (<see cref="ModularCA.API.Startup.AccessRecordFilter"/>),
/// and the documentation's API reference shows <see cref="Badge"/> on the card and
/// <see cref="Rule"/> under "Who may call it". The reference's generator fails an action under
/// <c>/api/v1/admin</c> or <c>/api/v1/user</c> with a plain <c>[Authorize]</c> and no rule, so an
/// action open to any signed-in account says so with this attribute too. On a controller it
/// covers every action; an action's own replaces it.
/// </summary>
/// <param name="badge">A few words for the card's badge, such as <c>System administrator</c>.</param>
/// <param name="rule">The rule as one or two sentences, ending with a period.</param>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = false, Inherited = true)]
public sealed class AccessRuleAttribute(string badge, string rule) : Attribute
{
    /// <summary>The longest badge accepted, so it fits on a card's header.</summary>
    public const int MaxBadgeLength = 32;

    /// <summary>A few words for the card's badge.</summary>
    public string Badge { get; } = badge;

    /// <summary>Who may call the action, as one or two sentences.</summary>
    public string Rule { get; } = rule;
}
