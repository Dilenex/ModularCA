using System.Text.RegularExpressions;
using ModularCA.Shared.Models.Config;

namespace ModularCA.Core.Services;

/// <summary>
/// One webhook endpoint as <c>PUT /api/v1/admin/config/webhook</c> takes it. The list sent is the
/// whole new list, in order.
/// </summary>
public class WebhookEndpointUpdate
{
    /// <summary>
    /// The endpoint's position in the list as it was read (<c>GET /api/v1/admin/config</c>), for
    /// an endpoint kept or edited; null for a new one. Its signing secret is kept only when the URL
    /// is unchanged. Without a position, an entry whose <see cref="Secret"/> is the placeholder
    /// <c>***</c> names the stored endpoint with the same URL, so the list sent back as it was
    /// read keeps every secret.
    /// </summary>
    public int? Index { get; set; }

    /// <summary>The https URL events are posted to.</summary>
    public string? Url { get; set; }

    /// <summary>
    /// A new HMAC-SHA256 signing secret. Null, empty or the placeholder <c>***</c> keeps the
    /// stored one (see <see cref="Index"/>); it is never returned.
    /// </summary>
    public string? Secret { get; set; }

    /// <summary>True removes the stored signing secret, so deliveries are sent unsigned.</summary>
    public bool ClearSecret { get; set; }

    /// <summary>The event types delivered to the endpoint; null or empty means every event.</summary>
    public List<string>? Events { get; set; }
}

/// <summary>
/// The webhook endpoint list as the console edits it: how an edited list is checked and merged
/// with the stored one, which keeps each signing secret the browser never sees, and what is shown
/// and audited of it.
/// </summary>
public static partial class WebhookEndpointEdits
{
    /// <summary>The most endpoints the list may hold.</summary>
    public const int MaxEndpoints = 25;

    /// <summary>The longest signing secret accepted.</summary>
    public const int MaxSecretLength = 1024;

    /// <summary>What applying an edited list found.</summary>
    /// <param name="Endpoints">The new list; null when <paramref name="Error"/> is set.</param>
    /// <param name="Error">Why the list was refused, naming the endpoint by its position from 1; null when it was accepted.</param>
    /// <param name="Audit">What the audit record carries of each endpoint: position, host, events and what happened to its secret. Never a secret, and never a URL path or query, which can carry a token.</param>
    public sealed record Result(List<WebhookEndpoint>? Endpoints, string? Error, IReadOnlyList<object> Audit);

    [GeneratedRegex(@"^[A-Za-z0-9:._-]{1,100}$")]
    private static partial Regex EventName();

    /// <summary>
    /// Checks <paramref name="edits"/> and builds the list that replaces <paramref name="current"/>.
    /// An endpoint that names its old position and keeps its URL keeps its signing secret unless a
    /// new one is given or <see cref="WebhookEndpointUpdate.ClearSecret"/> is set. An endpoint
    /// whose URL changed must have its secret re-entered or cleared, so a stored secret is never
    /// sent to a destination the caller just chose. Each URL must pass
    /// <see cref="WebhookService.EndpointUrlProblem"/>; a URL may appear once.
    /// </summary>
    public static Result Apply(IReadOnlyList<WebhookEndpoint> current, IReadOnlyList<WebhookEndpointUpdate> edits)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(edits);
        if (edits.Count > MaxEndpoints)
            return Refused($"At most {MaxEndpoints} webhook endpoints can be set.");

        var result = new List<WebhookEndpoint>();
        var audit = new List<object>();
        var urls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var positions = new HashSet<int>();
        for (var n = 0; n < edits.Count; n++)
        {
            var edit = edits[n];
            var label = $"Endpoint {n + 1}";
            if (edit == null)
                return Refused($"{label}: A URL is required.");
            var url = edit.Url?.Trim();
            if (WebhookService.EndpointUrlProblem(url) is { } urlProblem)
                return Refused($"{label}: {urlProblem}");
            if (!urls.Add(url!))
                return Refused($"{label}: this URL is already in the list.");

            var events = new List<string>();
            foreach (var raw in edit.Events ?? [])
            {
                var name = raw?.Trim() ?? string.Empty;
                if (!EventName().IsMatch(name))
                    return Refused($"{label}: \"{Shorten(name)}\" is not an event name. Use names such as CertExpiring, without spaces or commas.");
                if (!events.Contains(name, StringComparer.OrdinalIgnoreCase))
                    events.Add(name);
            }

            WebhookEndpoint? before = null;
            if (edit.Index is { } index)
            {
                if (index < 0 || index >= current.Count)
                    return Refused($"{label}: the list changed since it was read. Reload and make the change again.");
                if (!positions.Add(index))
                    return Refused($"{label}: names the same stored endpoint as another entry. Reload and make the change again.");
                before = current[index];
            }
            else if (edit.Secret is "***" or "(env)")
            {
                // The list sent back as it was read: the placeholder names the endpoint at this URL.
                var match = Enumerable.Range(0, current.Count)
                    .FirstOrDefault(i => !positions.Contains(i) && string.Equals(current[i].Url?.Trim(), url, StringComparison.Ordinal), -1);
                if (match >= 0)
                {
                    positions.Add(match);
                    before = current[match];
                }
            }

            var newSecret = string.IsNullOrEmpty(edit.Secret) || edit.Secret is "***" or "(env)" ? null : edit.Secret;
            if (newSecret is { Length: > MaxSecretLength })
                return Refused($"{label}: the signing secret is longer than {MaxSecretLength} characters.");
            if (newSecret != null && string.IsNullOrWhiteSpace(newSecret))
                return Refused($"{label}: the signing secret is only spaces.");

            var sameDestination = before != null && string.Equals(before.Url?.Trim(), url, StringComparison.Ordinal);
            var hadSecret = !string.IsNullOrEmpty(before?.Secret);
            string? secret;
            string signing;
            if (edit.ClearSecret)
            {
                secret = null;
                signing = hadSecret ? "cleared" : "none";
            }
            else if (newSecret != null)
            {
                secret = newSecret;
                signing = hadSecret ? "replaced" : "set";
            }
            else if (sameDestination)
            {
                secret = before!.Secret;
                signing = hadSecret ? "kept" : "none";
            }
            else if (hadSecret)
            {
                return Refused($"{label}: re-enter its signing secret, or clear it, when changing its URL.");
            }
            else
            {
                secret = null;
                signing = "none";
            }

            result.Add(new WebhookEndpoint { Url = url!, Secret = secret, Events = events });
            audit.Add(new { Position = n + 1, Host = WebhookService.SafeHost(url), Events = events, Signing = signing });
        }
        return new Result(result, null, audit);
    }

    /// <summary>
    /// The endpoints as the console reads them: URL, events, and <c>Secret</c> as <c>***</c> when
    /// one is stored and empty when none is, the way the email password is shown.
    /// </summary>
    public static IReadOnlyList<object> View(IReadOnlyList<WebhookEndpoint> endpoints) =>
        endpoints.Select(e => (object)new
        {
            e.Url,
            e.Events,
            Secret = string.IsNullOrEmpty(e.Secret) ? string.Empty : "***",
        }).ToList();

    private static Result Refused(string error) => new(null, error, []);

    private static string Shorten(string value) => value.Length <= 40 ? value : value[..40] + "...";
}
