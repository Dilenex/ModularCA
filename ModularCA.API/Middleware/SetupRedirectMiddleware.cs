using ModularCA.Database;
using Microsoft.Extensions.Logging;

namespace ModularCA.API.Middleware;

/// <summary>
/// Redirects all requests to /setup/ when the system is unconfigured (no CAs exist).
/// After setup completes, this middleware returns 404 for every /setup path, the wizard's own
/// files included (which name the version it was built from), and for /api/v1/setup/ routes.
/// Uses a cached flag to avoid DB queries on every request. It runs twice in the pipeline: once
/// before the static files for /setup paths alone (<c>setupPathsOnly</c>), so the wizard's
/// files are never served on a configured instance, and once after them for everything else.
/// Nothing reaches /setup after configuration legitimately: the wizard loads all its files at
/// its start, and once initialization succeeds the server restarts into production mode and the
/// wizard's last page links to the sign-in page.
/// </summary>
public class SetupRedirectMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<SetupRedirectMiddleware> _logger;
    private readonly bool _setupPathsOnly;
    private readonly Func<bool> _setupMode;
    private static bool? _isConfigured;
    private static bool _staleDbWarned;
    private static readonly object _lock = new();

    /// <summary>
    /// Initializes the middleware with the next request delegate in the pipeline. With
    /// <paramref name="setupPathsOnly"/> it acts on /setup paths alone and passes every other
    /// request on untouched. <paramref name="setupMode"/> says whether the install is fresh (no
    /// <c>config/config.yaml</c>); null reads the file.
    /// </summary>
    public SetupRedirectMiddleware(RequestDelegate next, ILogger<SetupRedirectMiddleware> logger, bool setupPathsOnly = false, Func<bool>? setupMode = null)
    {
        _next = next;
        _logger = logger;
        _setupPathsOnly = setupPathsOnly;
        _setupMode = setupMode ?? IsSetupMode;
    }

    /// <summary>
    /// True for /setup and every path under it, however it is spelled to reach the wizard's files:
    /// the path is URL-decoded once more (an encoded <c>%2F</c> or <c>%5C</c> is a separator to the
    /// file provider), split on both <c>/</c> and <c>\</c> with empty and dot segments skipped (the
    /// static files trim leading separators), and its first segment, cut at <c>;</c> and <c>:</c>
    /// and with trailing dots and white space dropped, compared without regard to case. A route
    /// that only begins with the letters, such as <c>/setup-kit</c>, is not one.
    /// </summary>
    /// <param name="path">The request path, as the pipeline holds it.</param>
    public static bool IsSetupPath(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        string decoded;
        try
        {
            decoded = Uri.UnescapeDataString(path);
        }
        catch (UriFormatException)
        {
            decoded = path;
        }
        foreach (var raw in decoded.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries))
        {
            var segment = raw;
            var cut = segment.IndexOfAny([';', ':']);
            if (cut >= 0)
                segment = segment[..cut];
            segment = segment.Trim().TrimEnd('.', ' ');
            if (segment.Length == 0)
                continue;
            return segment.Equals("setup", StringComparison.OrdinalIgnoreCase);
        }
        return false;
    }

    /// <summary>
    /// Invalidates the cached configuration state, forcing a fresh DB check on the next request.
    /// Called after setup completes to transition the system from unconfigured to configured mode.
    /// </summary>
    public static void InvalidateCache() { lock (_lock) { _isConfigured = null; _staleDbWarned = false; } }

    /// <summary>
    /// True when the on-disk state indicates a fresh install (no <c>config/config.yaml</c>). The
    /// wizard treats stale DB rows under this condition as recoverable rather than terminal — see
    /// <c>SetupController.GetStatus</c> and the <c>/api/v1/setup/database/drop</c> endpoint.
    /// </summary>
    private static bool IsSetupMode()
    {
        var configPath = Path.Combine(AppContext.BaseDirectory, "config", "config.yaml");
        return !File.Exists(configPath);
    }

    /// <summary>
    /// Evaluates whether the system is configured and either redirects to /setup/, blocks setup routes, or passes through.
    /// </summary>
    public async Task InvokeAsync(HttpContext context, ModularCADbContext db)
    {
        var path = context.Request.Path.Value ?? "";
        if (_setupPathsOnly && !IsSetupPath(path))
        {
            await _next(context);
            return;
        }

        // Check cached state, query DB if needed.
        //
        // dbUnreadable is resolved inside the lock but acted on outside it: a database failure must
        // not be answered as "unconfigured", because that re-opens the unauthenticated setup wizard
        // — including the database-drop recovery action — on a system that may be fully deployed and
        // simply having an outage. config.yaml is written at the end of bootstrap, so its presence is
        // sufficient evidence that setup already completed.
        //
        // The failure is deliberately NOT cached. _isConfigured is a process-lifetime static, so
        // caching a value derived from a transient error would freeze the wrong answer in until the
        // next restart; leaving it null re-evaluates on the following request.
        var dbUnreadable = false;
        if (_isConfigured == null)
        {
            lock (_lock)
            {
                if (_isConfigured == null)
                {
                    try
                    {
                        _isConfigured = db.CertificateAuthorities.Any();
                    }
                    catch (Exception ex)
                    {
                        dbUnreadable = true;
                        Serilog.Log.Warning(ex,
                            "Setup middleware: database unreachable while determining configured state. "
                            + "Falling back to on-disk config.yaml presence; not caching the result.");
                    }
                }
            }
        }

        if (dbUnreadable)
        {
            // config.yaml present → already bootstrapped → let the request through untouched, so
            // setup routes stay closed, except the wizard's own pages and files, which are refused
            // here rather than left to the static files. Absent → genuinely a fresh install, fall
            // through to the normal unconfigured handling below.
            if (!_setupMode())
            {
                if (IsSetupPath(path))
                {
                    context.Response.StatusCode = 404;
                    return;
                }
                await _next(context);
                return;
            }
            _isConfigured = false;
        }

        // Snapshot the (now definitely resolved) state into a local. _isConfigured is a nullable
        // static that another thread could in principle reset via InvalidateCache between here and
        // the reads below, so reading it once keeps this request internally consistent — and lets
        // the compiler see it is non-null without a bare .Value assertion.
        var isConfigured = _isConfigured ?? false;

        // Stale-DB recovery: if the DB has CAs but on-disk state is fresh (no config.yaml), the
        // previous install left rows behind. Treat this as unconfigured so the wizard loads and
        // can offer the operator a "drop databases" recovery action. Log loudly once.
        var staleDb = isConfigured && _setupMode();
        if (staleDb && !_staleDbWarned)
        {
            lock (_lock)
            {
                if (!_staleDbWarned)
                {
                    _logger.LogWarning(
                        "Stale database state detected: CertificateAuthorities table has rows but config/config.yaml is missing. " +
                        "The setup wizard will load with a recovery option to drop the existing databases. " +
                        "Run `ModularCA.API --reset --force --confirm-db-name <database-name>` to clean up from the CLI.");
                    _staleDbWarned = true;
                }
            }
        }

        if (!isConfigured || staleDb)
        {
            // Unconfigured: allow setup routes and API, redirect everything else
            if (path.StartsWith("/api/v1/setup", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith("/health", StringComparison.OrdinalIgnoreCase))
            {
                await _next(context);
                return;
            }

            // Serve setup SPA directly for /setup/ routes (don't rely on downstream fallback)
            if (path.StartsWith("/setup", StringComparison.OrdinalIgnoreCase))
            {
                // Static assets (JS, CSS) — let UseStaticFiles handle them
                if (path.Contains('.'))
                {
                    await _next(context);
                    return;
                }

                // SPA route — serve index.html
                var webRoot = context.RequestServices.GetService<Microsoft.AspNetCore.Hosting.IWebHostEnvironment>()?.WebRootPath
                    ?? Path.Combine(AppContext.BaseDirectory, "wwwroot");
                var indexPath = Path.Combine(webRoot, "setup", "index.html");

                if (File.Exists(indexPath))
                {
                    context.Response.ContentType = "text/html";
                    await context.Response.SendFileAsync(indexPath);
                    return;
                }

                // Fallback: if the built SPA files are missing, show a helpful message
                context.Response.ContentType = "text/html";
                context.Response.StatusCode = 503;
                await context.Response.WriteAsync(
                    "<html><body style='font-family:sans-serif;padding:40px;background:#111;color:#eee'>" +
                    "<h1>ModularCA Setup</h1>" +
                    "<p>The setup wizard UI files are not found. Build the setup SPA first:</p>" +
                    "<pre style='background:#222;padding:16px;border-radius:8px'>cd modularca.setupui\nnpm install\nnpm run build</pre>" +
                    "<p>Then restart the application.</p></body></html>");
                return;
            }

            context.Response.Redirect("/setup/");
            return;
        }
        else
        {
            // Configured: block setup routes, and the wizard's files, which carry the version it
            // was built from and are no one's business once it has done its work.
            if (path.StartsWith("/api/v1/setup", StringComparison.OrdinalIgnoreCase)
                || IsSetupPath(path)
                || (path.StartsWith("/setup", StringComparison.OrdinalIgnoreCase) && !path.Contains('.')))
            {
                context.Response.StatusCode = 404;
                return;
            }

            await _next(context);
        }
    }
}
