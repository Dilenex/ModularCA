namespace ModularCA.API.Filters;

/// <summary>
/// The longest text a list's search or filter parameter takes, when it is not
/// <see cref="ModularCA.Core.ListPage.MaxSearchLength"/>: a parameter compared with a
/// distinguished name, for one, takes as much as the column holds. Also bounds the parameter of
/// an action that is not a paged list. <see cref="ListSearchBoundFilter"/> applies it.
/// </summary>
/// <param name="maxLength">The longest text the parameter takes.</param>
[AttributeUsage(AttributeTargets.Parameter, AllowMultiple = false, Inherited = true)]
public sealed class SearchLengthAttribute(int maxLength) : Attribute
{
    /// <summary>The longest text the parameter takes.</summary>
    public int MaxLength { get; } = maxLength;
}
