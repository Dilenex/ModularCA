using System.Text.Json;
using System.Text.RegularExpressions;

namespace ModularCA.Auth.Docs;

/// <summary>What the documentation content gate decided about one request.</summary>
public enum DocsGateOutcome
{
    /// <summary>Not a documentation content file: the gate has no opinion and the request goes on.</summary>
    NotContent = 0,

    /// <summary>A content file the ticket's audiences may read.</summary>
    Serve = 1,

    /// <summary>A content file asked for with no ticket, or one that is expired or not ours (401).</summary>
    NoTicket = 2,

    /// <summary>
    /// A content file the ticket's audiences may not read, or a content path the manifest does not
    /// list (403). The two are answered alike so a reader cannot tell which files exist.
    /// </summary>
    Refused = 3,

    /// <summary>A content path asked for with a method other than GET or HEAD (405).</summary>
    MethodNotAllowed = 4,
}

/// <summary>
/// The build's record of the gated documentation files: each file under <c>docs/content/</c>
/// and the audiences allowed to read it. Written by the documentation build
/// (<c>content/manifest.json</c>) and shipped beside the files. A file it does not list is never
/// served, which includes the manifest itself.
/// </summary>
public sealed class DocsContentManifest
{
    /// <summary>The manifest's file name inside the content directory.</summary>
    public const string FileName = "manifest.json";

    /// <summary>A manifest that lists nothing, so that every content file is refused.</summary>
    public static DocsContentManifest Empty { get; } = new(new Dictionary<string, IReadOnlyList<string>>());

    private readonly IReadOnlyDictionary<string, IReadOnlyList<string>> _files;

    private DocsContentManifest(IReadOnlyDictionary<string, IReadOnlyList<string>> files) => _files = files;

    /// <summary>How many files the manifest lists.</summary>
    public int Count => _files.Count;

    /// <summary>
    /// The audiences allowed to read <paramref name="fileName"/>, or null when the manifest does
    /// not list it. Names are compared exactly, case included.
    /// </summary>
    /// <param name="fileName">The file's name inside the content directory.</param>
    public IReadOnlyList<string>? AudiencesOf(string fileName) => _files.GetValueOrDefault(fileName);

    /// <summary>
    /// Parses a manifest: <c>{ "version": 1, "files": { "&lt;file&gt;": { "id": "...", "audiences": [...] } } }</c>.
    /// An entry with no known audience is dropped, so it is refused rather than open to all.
    /// </summary>
    /// <param name="json">The manifest text.</param>
    /// <exception cref="JsonException">The text is not a version 1 manifest.</exception>
    public static DocsContentManifest Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number || version.GetInt32() != 1
            || !root.TryGetProperty("files", out var files) || files.ValueKind != JsonValueKind.Object)
            throw new JsonException("Not a version 1 documentation content manifest.");

        var map = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (var file in files.EnumerateObject())
        {
            if (file.Value.ValueKind != JsonValueKind.Object
                || !file.Value.TryGetProperty("audiences", out var audiences) || audiences.ValueKind != JsonValueKind.Array)
                continue;
            var allowed = audiences.EnumerateArray()
                .Where(a => a.ValueKind == JsonValueKind.String)
                .Select(a => a.GetString())
                .Where(DocsAudiences.IsKnown)
                .Select(a => a!)
                .Distinct(StringComparer.Ordinal)
                .ToList();
            if (allowed.Count > 0 && DocsContentGate.IsContentFileName(file.Name))
                map[file.Name] = allowed;
        }
        return new DocsContentManifest(map);
    }
}

/// <summary>
/// Decides whether a request may read a file under <c>/docs/content/</c>. Everything else under
/// <c>/docs</c> (the shell: <c>index.html</c>, the entry script, shared chunks, styles) holds no
/// documentation text and is served to anyone.
/// </summary>
/// <remarks>
/// The documentation ticket this reads authorizes nothing but GETs of documentation files; see
/// <see cref="DocsTicketProtector"/>. This class is the only reader of the ticket.
/// </remarks>
public static partial class DocsContentGate
{
    /// <summary>The URL prefix of the gated files.</summary>
    public const string ContentPrefix = "/docs/content/";

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9._-]{0,199}$")]
    private static partial Regex ContentFileName();

    /// <summary>
    /// Whether <paramref name="name"/> can be the name of a content file: letters, digits, dot,
    /// dash and underscore, not starting with a dot, and never the manifest.
    /// </summary>
    /// <param name="name">The file name.</param>
    public static bool IsContentFileName(string name)
        => ContentFileName().IsMatch(name) && !name.Equals(DocsContentManifest.FileName, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether a request path reaches for the gated content directory, in any spelling. A path
    /// under <c>/docs</c> counts when any of its segments is <c>content</c> in any letter case, or
    /// is a dot segment, with <c>/</c> and <c>\</c> both taken as separators and the Windows
    /// spellings of a name (trailing dots or spaces, a stream suffix) folded in: a file system that
    /// ignores case, or a path the file provider would normalize, must not be a way around the gate.
    /// </summary>
    /// <param name="path">The request path, already URL-decoded.</param>
    public static bool IsContentPath(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        var segments = path.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length < 2 || !segments[0].Trim().Equals("docs", StringComparison.OrdinalIgnoreCase))
            return false;
        return segments.Skip(1).Any(s =>
        {
            // Windows ignores trailing dots and spaces in a name and reads "name:stream" as the
            // file "name".
            var colon = s.IndexOf(':');
            var segment = (colon < 0 ? s : s[..colon]).Trim().TrimEnd('.', ' ');
            return segment.Length == 0 || segment.Equals("content", StringComparison.OrdinalIgnoreCase);
        });
    }

    /// <summary>
    /// The content file a path names, when the path is exactly <c>/docs/content/&lt;file&gt;</c>;
    /// null for any other spelling.
    /// </summary>
    /// <param name="path">The request path.</param>
    public static string? ContentFileOf(string? path)
    {
        if (path == null || !path.StartsWith(ContentPrefix, StringComparison.Ordinal))
            return null;
        var name = path[ContentPrefix.Length..];
        return IsContentFileName(name) ? name : null;
    }

    /// <summary>
    /// Decides one request. A path outside the content directory is <see cref="DocsGateOutcome.NotContent"/>.
    /// For a content path: only GET and HEAD are answered; a ticket that does not read is
    /// <see cref="DocsGateOutcome.NoTicket"/>; and the file is served only when the path is the
    /// exact spelling of a file the manifest lists and the ticket holds one of that file's audiences.
    /// </summary>
    /// <param name="method">The request method.</param>
    /// <param name="path">The request path, already URL-decoded.</param>
    /// <param name="ticket">The ticket read from the request's cookie, or null.</param>
    /// <param name="manifest">The build's manifest.</param>
    public static DocsGateOutcome Decide(string method, string? path, DocsTicket? ticket, DocsContentManifest manifest)
    {
        if (!IsContentPath(path))
            return DocsGateOutcome.NotContent;
        if (!string.Equals(method, "GET", StringComparison.OrdinalIgnoreCase) && !string.Equals(method, "HEAD", StringComparison.OrdinalIgnoreCase))
            return DocsGateOutcome.MethodNotAllowed;
        if (ticket == null)
            return DocsGateOutcome.NoTicket;

        var file = ContentFileOf(path);
        var allowed = file == null ? null : manifest.AudiencesOf(file);
        if (allowed == null)
            return DocsGateOutcome.Refused;
        return ticket.Audiences.Any(a => allowed.Contains(a, StringComparer.Ordinal))
            ? DocsGateOutcome.Serve
            : DocsGateOutcome.Refused;
    }
}
