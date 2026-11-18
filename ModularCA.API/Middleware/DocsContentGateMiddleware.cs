using ModularCA.Auth.Docs;

namespace ModularCA.API.Middleware;

/// <summary>
/// Gates the documentation's content files. The documentation app is a shell that holds no
/// documentation text (<c>/docs/index.html</c>, its entry script, shared chunks and styles, served
/// to anyone) plus content files under <c>/docs/content/</c>: one per page and per API reference
/// part. A content file is served only to a request whose documentation ticket is valid and holds
/// one of the audiences the build's manifest gives that file.
/// </summary>
/// <remarks>
/// <para>
/// Runs before the static-file middleware, which would otherwise serve the content directory to
/// anyone, and before authentication, which it does not need: the ticket is read here and nowhere
/// else. <b>The ticket authorizes nothing but GETs of documentation files.</b> This middleware
/// never sets <c>HttpContext.User</c> and passes every request outside the content directory on
/// untouched, so no API endpoint can be reached with the cookie; see
/// <see cref="DocsTicketProtector"/> for why that matters.
/// </para>
/// <para>
/// A refusal is a bare status, never a redirect and never the shell's <c>index.html</c>: the
/// requester is a script loader, and the shell decides what to show.
/// </para>
/// </remarks>
public sealed class DocsContentGateMiddleware
{
    private readonly RequestDelegate _next;
    private readonly DocsTicketProtector _tickets;
    private readonly string _manifestPath;
    private readonly ILogger<DocsContentGateMiddleware> _logger;
    private readonly Lock _sync = new();
    private DocsContentManifest _manifest = DocsContentManifest.Empty;
    private (DateTime Written, long Length) _stamp;

    /// <summary>Creates the middleware.</summary>
    /// <param name="next">The next middleware in the pipeline: the static files.</param>
    /// <param name="tickets">Reads the documentation ticket.</param>
    /// <param name="logger">Logs a manifest that cannot be read.</param>
    /// <param name="manifestPath">Where the build's <c>content/manifest.json</c> is on disk.</param>
    public DocsContentGateMiddleware(RequestDelegate next, DocsTicketProtector tickets,
        ILogger<DocsContentGateMiddleware> logger, string manifestPath)
    {
        _next = next;
        _tickets = tickets;
        _logger = logger;
        _manifestPath = manifestPath;
    }

    /// <summary>
    /// Passes a request that is not for the content directory straight on. For a content path,
    /// answers 405 to anything but GET and HEAD, 401 without a valid ticket, 403 when the ticket's
    /// audiences may not read the file or the manifest does not list it, and otherwise lets the
    /// static files serve it.
    /// </summary>
    /// <param name="context">The current request.</param>
    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value;
        if (!DocsContentGate.IsContentPath(path))
        {
            await _next(context);
            return;
        }

        var ticket = _tickets.Read(context.Request.Cookies[DocsTicketProtector.CookieName]);
        var outcome = DocsContentGate.Decide(context.Request.Method, path, ticket, CurrentManifest());
        if (outcome == DocsGateOutcome.Serve)
        {
            await _next(context);
            return;
        }

        context.Response.StatusCode = outcome switch
        {
            DocsGateOutcome.NoTicket => StatusCodes.Status401Unauthorized,
            DocsGateOutcome.MethodNotAllowed => StatusCodes.Status405MethodNotAllowed,
            _ => StatusCodes.Status403Forbidden,
        };
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Vary = "Cookie";
    }

    /// <summary>
    /// The manifest, read again when the file on disk has changed. A manifest that is missing or
    /// cannot be read lists nothing, so every content file is refused.
    /// </summary>
    private DocsContentManifest CurrentManifest()
    {
        var file = new FileInfo(_manifestPath);
        var stamp = file.Exists ? (file.LastWriteTimeUtc, file.Length) : (default, -1L);
        lock (_sync)
        {
            if (stamp == _stamp)
                return _manifest;
            _stamp = stamp;
            try
            {
                _manifest = file.Exists ? DocsContentManifest.Parse(File.ReadAllText(_manifestPath)) : DocsContentManifest.Empty;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                _logger.LogError(e, "The documentation content manifest at {Path} could not be read; documentation pages are refused until it can", _manifestPath);
                _manifest = DocsContentManifest.Empty;
            }
            return _manifest;
        }
    }
}
