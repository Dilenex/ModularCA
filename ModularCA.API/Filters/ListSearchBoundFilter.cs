using System.Collections.Concurrent;
using System.Reflection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using ModularCA.Core;

namespace ModularCA.API.Filters;

/// <summary>
/// Refuses, with a 400 problem response naming the parameter, search or filter text longer than a
/// list takes (<see cref="ListPage.SearchTextError"/>), before the action reads anything. Every
/// text parameter a list binds from the query is bounded: a list is an action that binds an
/// integer <c>page</c> (a paged list) or <c>take</c> (a list read in pages after a cursor) from the
/// query. The bound is <see cref="ListPage.MaxSearchLength"/> unless the parameter carries
/// <see cref="SearchLengthAttribute"/>, which also bounds a parameter of any other action.
/// Registered once for every action.
/// </summary>
public sealed class ListSearchBoundFilter : IActionFilter
{
    private static readonly ConcurrentDictionary<string, IReadOnlyList<SearchBound>> Bounds = new(StringComparer.Ordinal);

    /// <summary>A bounded query parameter: the argument's name, the query key the message names, and the longest text it takes.</summary>
    /// <param name="Argument">The action argument's name.</param>
    /// <param name="QueryKey">The query key it is bound from.</param>
    /// <param name="MaxLength">The longest text it takes.</param>
    public readonly record struct SearchBound(string Argument, string QueryKey, int MaxLength);

    /// <summary>A parameter of an action, with whether it is bound from the query and the key it is bound from.</summary>
    /// <param name="Parameter">The parameter.</param>
    /// <param name="FromQuery">Whether it is bound from the query string.</param>
    /// <param name="QueryKey">The query key, when it is not the parameter's name.</param>
    public readonly record struct ActionParameter(ParameterInfo Parameter, bool FromQuery, string? QueryKey = null);

    /// <inheritdoc />
    public void OnActionExecuting(ActionExecutingContext context)
    {
        var bounds = Bounds.GetOrAdd(context.ActionDescriptor.Id, _ => Of(context.ActionDescriptor));
        if (bounds.Count == 0)
            return;
        Dictionary<string, string[]>? errors = null;
        string? first = null;
        foreach (var bound in bounds)
        {
            if (!context.ActionArguments.TryGetValue(bound.Argument, out var value) || value is not string text)
                continue;
            if (ListPage.SearchTextError(bound.QueryKey, text, bound.MaxLength) is not { } error)
                continue;
            (errors ??= new Dictionary<string, string[]>(StringComparer.Ordinal))[bound.QueryKey] = [error];
            first ??= error;
        }
        if (errors == null)
            return;
        context.Result = new BadRequestObjectResult(new ValidationProblemDetails(errors)
        {
            Status = StatusCodes.Status400BadRequest,
            Detail = first,
        });
    }

    /// <inheritdoc />
    public void OnActionExecuted(ActionExecutedContext context)
    {
    }

    /// <summary>The bounded parameters of <paramref name="action"/>, from how MVC binds each one; none for an action that is not a controller action.</summary>
    private static IReadOnlyList<SearchBound> Of(ActionDescriptor action)
        => For(action.Parameters
            .OfType<ControllerParameterDescriptor>()
            .Select(p => new ActionParameter(p.ParameterInfo,
                p.BindingInfo?.BindingSource == BindingSource.Query,
                p.BindingInfo?.BinderModelName)));

    /// <summary>
    /// The bounded parameters among <paramref name="parameters"/>: every text parameter bound from
    /// the query, when one integer parameter named <c>page</c> or <c>take</c> is bound from it too,
    /// at <see cref="ListPage.MaxSearchLength"/> or its <see cref="SearchLengthAttribute"/>; and
    /// every parameter that carries <see cref="SearchLengthAttribute"/>, at that.
    /// </summary>
    /// <param name="parameters">An action's parameters.</param>
    public static IReadOnlyList<SearchBound> For(IEnumerable<ActionParameter> parameters)
    {
        var all = parameters.ToList();
        var isList = all.Any(p => p.FromQuery
            && (Nullable.GetUnderlyingType(p.Parameter.ParameterType) ?? p.Parameter.ParameterType) == typeof(int)
            && (string.Equals(p.QueryKey ?? p.Parameter.Name, "page", StringComparison.OrdinalIgnoreCase)
                || string.Equals(p.QueryKey ?? p.Parameter.Name, "take", StringComparison.OrdinalIgnoreCase)));
        var bounds = new List<SearchBound>();
        foreach (var p in all)
        {
            if (p.Parameter.ParameterType != typeof(string) || p.Parameter.Name is not { } name)
                continue;
            var declared = p.Parameter.GetCustomAttribute<SearchLengthAttribute>();
            if (declared != null)
                bounds.Add(new SearchBound(name, p.QueryKey ?? name, declared.MaxLength));
            else if (isList && p.FromQuery)
                bounds.Add(new SearchBound(name, p.QueryKey ?? name, ListPage.MaxSearchLength));
        }
        return bounds;
    }
}
