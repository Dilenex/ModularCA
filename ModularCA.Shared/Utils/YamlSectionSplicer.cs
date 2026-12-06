using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace ModularCA.Shared.Utils;

/// <summary>
/// Replaces one top-level section of a YAML file and leaves every other byte alone.
/// <para>
/// <c>config.yaml</c> carries everything a deployment has been configured with. Rewriting it
/// from an object — which is what bootstrap does on a first install — is wrong for anything
/// that runs later: it discards whatever the operator has changed since, and it turns a
/// well-scoped change into "the whole file is different now". So a tool that needs to update one
/// section splices that section, and the caller proves the result by loading it back.
/// </para>
/// </summary>
public static class YamlSectionSplicer
{
    /// <summary>
    /// Returns the text with the named top-level section replaced, appending one if there is
    /// none. The block runs from the key at column zero to the next non-blank line at column
    /// zero; anything indented or empty in between belongs to it.
    /// </summary>
    /// <param name="yaml">The existing file contents.</param>
    /// <param name="section">The top-level key, such as <c>DB</c> or <c>Signer</c>.</param>
    /// <param name="value">The object to serialise under that key.</param>
    /// <returns>The new file contents, LF-terminated.</returns>
    public static string Replace(string yaml, string section, object value)
    {
        var rendered = Render(section, value);
        var lines = yaml.Replace("\r\n", "\n").Split('\n');
        var key = section + ":";

        var start = Array.FindIndex(lines, l => l.StartsWith(key, StringComparison.Ordinal));
        if (start < 0)
            return yaml.TrimEnd('\n', '\r') + "\n\n" + rendered;

        var end = start + 1;
        while (end < lines.Length && (lines[end].Length == 0 || char.IsWhiteSpace(lines[end][0])))
            end++;

        return string.Join("\n", lines[..start])
            + (start > 0 ? "\n" : "")
            + rendered
            + string.Join("\n", lines[end..]);
    }

    /// <summary>
    /// Returns the text with one scalar key of a top-level section set to <paramref name="value"/>,
    /// double-quoted, and every other line as it was, comments and the other keys of the section
    /// included. The key's line is replaced where it is, with the lines indented below it (a
    /// value spread over several lines); a key the section lacks is added after its last line; a
    /// section the file lacks is appended. The section is delimited as in <see cref="Replace"/>,
    /// and its keys are those at the indent of its first key.
    /// </summary>
    /// <param name="yaml">The existing file contents.</param>
    /// <param name="section">The top-level key, such as <c>Signer</c>.</param>
    /// <param name="key">The key inside the section, such as <c>PinnedServerSpki</c>.</param>
    /// <param name="value">The value to write.</param>
    /// <returns>The new file contents, LF-terminated lines.</returns>
    /// <exception cref="InvalidOperationException">The section is written in flow style (<c>Signer: { ... }</c>).</exception>
    public static string SetKey(string yaml, string section, string key, string value)
    {
        ArgumentNullException.ThrowIfNull(yaml);
        ArgumentNullException.ThrowIfNull(value);
        var quoted = "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        var lines = yaml.Replace("\r\n", "\n").Split('\n').ToList();
        var header = section + ":";
        var start = lines.FindIndex(l => l.StartsWith(header, StringComparison.Ordinal));
        if (start < 0)
            return yaml.Replace("\r\n", "\n").TrimEnd('\n') + "\n\n" + header + "\n  " + key + ": " + quoted + "\n";
        var rest = lines[start][header.Length..].Trim();
        if (rest.Length > 0 && !rest.StartsWith('#'))
            throw new InvalidOperationException($"The {section}: section is written on one line; set {section}.{key} by hand.");

        var end = start + 1;
        while (end < lines.Count && (lines[end].Length == 0 || char.IsWhiteSpace(lines[end][0])))
            end++;

        string? indent = null;
        for (var i = start + 1; i < end; i++)
        {
            var trimmed = lines[i].TrimStart();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
                continue;
            indent = lines[i][..(lines[i].Length - trimmed.Length)];
            break;
        }
        indent ??= "  ";
        var line = indent + key + ": " + quoted;

        for (var i = start + 1; i < end; i++)
        {
            if (!lines[i].StartsWith(indent + key + ":", StringComparison.Ordinal)
                || (lines[i].Length > indent.Length && char.IsWhiteSpace(lines[i][indent.Length])))
                continue;
            var last = i + 1;
            while (last < end && lines[last].Length > indent.Length && lines[last][..(indent.Length + 1)].All(char.IsWhiteSpace))
                last++;
            lines.RemoveRange(i, last - i);
            lines.Insert(i, line);
            return string.Join("\n", lines);
        }

        var insertAt = end;
        while (insertAt > start + 1 && lines[insertAt - 1].Trim().Length == 0)
            insertAt--;
        lines.Insert(insertAt, line);
        return string.Join("\n", lines);
    }

    /// <summary>
    /// Returns the text without the named top-level section, or unchanged when there is none.
    /// The block is delimited as in <see cref="Replace"/>.
    /// </summary>
    /// <param name="yaml">The existing file contents.</param>
    /// <param name="section">The top-level key to remove.</param>
    /// <returns>The new file contents.</returns>
    public static string Remove(string yaml, string section)
    {
        var lines = yaml.Replace("\r\n", "\n").Split('\n');
        var key = section + ":";

        var start = Array.FindIndex(lines, l => l.StartsWith(key, StringComparison.Ordinal));
        if (start < 0)
            return yaml;

        var end = start + 1;
        while (end < lines.Length && (lines[end].Length == 0 || char.IsWhiteSpace(lines[end][0])))
            end++;

        return string.Join("\n", lines[..start].Concat(lines[end..]));
    }

    /// <summary>
    /// Serialises one section with the conventions the loaders read by: Pascal-case keys, and
    /// any member marked for quoting rendered quoted.
    /// </summary>
    /// <param name="section">The top-level key.</param>
    /// <param name="value">The object to serialise under it.</param>
    /// <returns>The YAML for the section, ending in a newline.</returns>
    public static string Render(string section, object value)
    {
        var serializer = new SerializerBuilder()
            .WithNamingConvention(PascalCaseNamingConvention.Instance)
            .Build();

        // Serialising a dictionary rather than an anonymous type keeps the key's casing exactly
        // as given: the naming convention would otherwise reshape it.
        var yaml = serializer.Serialize(new Dictionary<string, object> { [section] = value })
            .Replace("\r\n", "\n");
        return yaml.EndsWith('\n') ? yaml : yaml + "\n";
    }
}
