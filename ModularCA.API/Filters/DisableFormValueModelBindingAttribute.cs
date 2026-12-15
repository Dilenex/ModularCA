using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace ModularCA.API.Filters;

/// <summary>
/// Keeps MVC from reading a form body before the action runs. Model binding otherwise reads the
/// whole form for any action that takes a parameter, which buffers an upload and leaves nothing
/// for an action that streams the multipart body itself.
/// </summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class)]
public sealed class DisableFormValueModelBindingAttribute : Attribute, IResourceFilter
{
    /// <summary>Removes the value provider factories that read a form.</summary>
    public void OnResourceExecuting(ResourceExecutingContext context)
    {
        var factories = context.ValueProviderFactories;
        factories.RemoveType<FormValueProviderFactory>();
        factories.RemoveType<FormFileValueProviderFactory>();
        factories.RemoveType<JQueryFormValueProviderFactory>();
    }

    /// <summary>Nothing to undo.</summary>
    public void OnResourceExecuted(ResourceExecutedContext context)
    {
    }
}
