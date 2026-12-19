using ModularCA.Database;

namespace ModularCA.Core.Services.PqcOnly;

/// <summary>
/// Where PQC Only mode is set for a scope in the mode, as a message names it once: the instance
/// when the instance puts the scope in the mode, "the instance and space 'X'" when both do, else
/// the space. A space in the mode only through the instance is not named.
/// </summary>
public static class PqcOnlyWhereSet
{
    /// <summary>The place that set the mode for <paramref name="mode"/>, a scope in it (see <see cref="EffectivePolicy.PqcOnlySource"/>).</summary>
    /// <param name="mode">The effective policy of a scope in PQC Only mode.</param>
    public static string Describe(EffectivePolicy mode)
    {
        var byInstance = mode.IsPqcOnlyByInstance || mode.SpaceId == null;
        if (!byInstance)
            return mode.Describe();
        return mode.PqcOnlySource == EffectivePolicy.PqcOnlyBoth && mode.SpaceId != null
            ? $"the instance and {mode.Describe()}"
            : "the instance";
    }
}
