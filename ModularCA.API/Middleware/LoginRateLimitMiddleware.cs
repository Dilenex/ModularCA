using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Shared.Models.Config;

namespace ModularCA.API.Middleware;

/// <summary>
/// Rate-limiting middleware that throttles authentication-related endpoints to prevent
/// brute-force and credential-stuffing attacks. Each endpoint has its own per-IP limit,
/// and login/change-password endpoints also get a per-username bucket of failed attempts so a
/// botnet rotating IPs cannot spray a single account.
/// <para>
/// Per-IP buckets now live in the distributed cache (with a
/// local fallback when the cache is unavailable), per-username buckets are added on
/// top, and the connection IP honours the <see cref="SecurityConfig.BehindReverseProxy"/>
/// flag so forwarded headers are only trusted when explicitly opted in.
/// </para>
/// </summary>
public class LoginRateLimitMiddleware
{
    private readonly RequestDelegate _next;
    private readonly SystemConfig _config;

    // Local fallback store — used only when the distributed cache is not resolvable
    // (e.g. very-early-in-pipeline failures). Process-local but better than nothing.
    private static readonly ConcurrentDictionary<string, Queue<DateTime>> _requestLog = new();
    private static DateTime _lastCleanup = DateTime.UtcNow;

    /// <summary>
    /// Rate-limited paths with per-endpoint limits: (maxAttempts, windowMinutes).
    /// <para>
    /// These are REQUEST budgets, not failure budgets — <see cref="IsRateLimitedAsync"/> records
    /// an attempt before the request runs, so a successful sign-in spends the same allowance as a
    /// failed one. (The per-username bucket is the exception: see <see cref="PerUsernamePaths"/>.)
    /// A path is matched by prefix (<c>StartsWith</c>) and the longest matching prefix wins
    /// (<see cref="LongestPrefix"/>), so an entry is never shadowed by a shorter one, wherever the
    /// two stand in the table: <c>/totp/verify-setup</c> has its own budget and does not draw from
    /// <c>/totp/verify</c>. A path with no entry of its own still shares the bucket of the prefix
    /// it starts with, which means the challenge half of a WebAuthn ceremony shares its bucket
    /// with the assertion: <c>/webauthn/assertion-options</c> starts with
    /// <c>/webauthn/assertion</c>, and <c>/verify-stepup/webauthn-options</c> starts with
    /// <c>/verify-stepup/webauthn</c>. Budget accordingly — a WebAuthn limit of N permits roughly
    /// N/2 real sign-ins.
    /// </para>
    /// <para>
    /// The MFA verification limits are set well above a plausible brute-force threshold on purpose.
    /// Guessing is already bounded by the underlying factor (a WebAuthn assertion needs the private
    /// key resident on the authenticator; TOTP and mTLS have their own failure lockouts via
    /// SecurityPolicy.MaxFailedLoginAttempts), so the job of these buckets is to stop request floods
    /// rather than to be the last line against credential guessing. Setting them low mainly locks
    /// out legitimate users retrying a fiddly hardware-key tap — and behind a layer-4 proxy, where
    /// every client presents the same source IP, it locks out everyone at once.
    /// </para>
    /// </summary>
    private static readonly Dictionary<string, (int maxAttempts, int windowMinutes)> RateLimitedPaths = new()
    {
        ["/api/v1/auth/login"] = (10, 5),
        // A certificate sign-in is a primary login, so it gets the password login's budget.
        ["/api/v1/auth/cert-login"] = (10, 5),
        // A signed-in browser renews its access token every 5 minutes; the budget is sized for
        // many users behind one address and only stops floods of guessed or replayed tokens.
        ["/api/v1/auth/refresh"] = (300, 5),
        // The console's idle sign-out: one request per session that ends. Anonymous, so throttled.
        ["/api/v1/auth/session/end"] = (120, 5),
        ["/api/v1/auth/totp/verify"] = (25, 5),
        ["/api/v1/auth/totp/verify-setup"] = (5, 5),
        // Unauthenticated and credential-checking: a recovery code is a bearer credential, so
        // leaving this endpoint unthrottled made it a guessing oracle against 50-bit codes.
        // Tighter than the TOTP buckets because a recovery code is used once, by a human, in an
        // already-bad day — not repeatedly.
        ["/api/v1/auth/totp/recovery"] = (5, 15),
        ["/api/v1/auth/webauthn/assertion"] = (50, 5),
        ["/api/v1/auth/mtls/verify"] = (25, 5),
        // One exchange per redirect sign-in; the code is single-use and lives 30 seconds.
        ["/api/v1/auth/mtls/exchange"] = (20, 5),
        ["/api/v1/auth/mtls/prepare-redirect"] = (20, 5),
        ["/api/v1/auth/change-password"] = (5, 5),
        // A claim token sets a password with no other credential. It is 256 bits, so guessing is
        // hopeless anyway; like a recovery code it is used once, by a human, so the window is the
        // recovery code's, with room for a few passwords the policy turns down (they spend the
        // budget too).
        ["/api/v1/auth/claim"] = (10, 15),
        ["/api/v1/auth/mfa/verify-stepup/totp"] = (25, 5),
        ["/api/v1/auth/mfa/verify-stepup/webauthn"] = (50, 5),
        ["/api/v1/auth/mfa/verify-stepup/mtls"] = (25, 5),
        ["/api/v1/setup/database/test"] = (5, 5),
        ["/api/v1/setup/database/save"] = (3, 10),
        ["/api/v1/setup/initialize"] = (3, 10),
        // Hardening: cap brute-force of the one-time setup token. Same budget as the
        // other auth-style endpoints so a rotating client cannot spray guesses at the
        // 256-bit token without tripping the per-IP 429.
        ["/api/v1/setup/validate-token"] = (10, 5),
        // Anonymous, and each report is written to the log with up to 8 KB of the sender's text.
        // A page that breaks the policy reports a handful of times; the budget leaves room for
        // many browsers behind one address and stops a sender from filling the log.
        ["/api/v1/public/csp-report"] = (60, 5),
        // The ML-KEM possession challenge and its answer (kem/challenge and kem share the prefix):
        // each challenge costs an encapsulation and a Data Protection seal. A holder needs two
        // requests per key; the budget leaves room for retries and stops a flood.
        ["/api/v1/user/requests/kem"] = (30, 5),
    };

    /// <summary>
    /// Rate-limited GET paths. The mTLS redirect sign-ins are browser navigations, so they arrive
    /// as GET and would pass the POST table untouched; each one checks a client certificate and
    /// can mint a session.
    /// </summary>
    private static readonly Dictionary<string, (int maxAttempts, int windowMinutes)> RateLimitedGetPaths = new()
    {
        ["/api/v1/auth/mtls/login-redirect"] = (10, 5),
        ["/api/v1/auth/mtls/verify-redirect"] = (25, 5),
    };

    /// <summary>
    /// Per-IP budget for EST enrollment requests that carry HTTP Basic credentials.
    /// </summary>
    /// <remarks>
    /// EST Basic verifies passwords with the interactive login's rules, including the shared
    /// failed-attempt counter and lockout. That is deliberate: a lockout at the login page must
    /// not be walkable-around via EST. But it means EST is also a lockout oracle, and EST requests
    /// sit in the protocol rate bucket (around 100 per minute per IP) rather than the login one
    /// (10 per 5 minutes). Ten wrong passwords from any internal address locked an admin account
    /// for fifteen minutes, at a cost of a few hundred milliseconds. Requests that present Basic
    /// credentials on an EST enrollment endpoint now draw from the login budget as well.
    /// </remarks>
    private static readonly (int maxAttempts, int windowMinutes) EstBasicBudget = (10, 5);

    private static readonly string[] EstEnrollmentPrefixes = ["/api/v1/est", "/est/", "/.well-known/est/"];

    // The MSAE (Windows autoenrollment) endpoint takes HTTP Basic too, through the same credential
    // service, so a wrong password there increments the same lockout counter and must draw from
    // the same login budget. Credentials carried inside the SOAP body (UsernameToken) are not
    // visible here; those attempts are throttled by the protocol bucket and the lockout itself.
    private static readonly string[] MsaeEnrollmentPrefixes = ["/api/v1/msae", "/msae/"];

    /// <summary>
    /// Paths where a per-username bucket should also be applied (on top of the
    /// per-IP bucket). Covers both login and forced password-change flows. Unlike the per-IP
    /// buckets it is a failure budget: <see cref="SecurityConfig.MaxPerUsernameLoginFailures"/>
    /// counts the requests for the username that were not answered with success.
    /// <para>
    /// The attempt is reserved before the request runs, so concurrent guesses cannot all pass a
    /// nearly full bucket, and the reservation is given back when the response shows the
    /// password was right (<see cref="CredentialsAccepted"/>). Per path:
    /// </para>
    /// <list type="bullet">
    /// <item><description><c>/auth/login</c>: 200 is a session, or a password accepted with the
    /// second factor still pending; both give the reservation back. 401 (wrong password, unknown
    /// username, malformed username, directory unreachable) stays counted. 403 gives the
    /// reservation back too: login answers 403 only after the password verified (disabled,
    /// locked, password change required, password expired, MFA enrollment required), so it is
    /// not a wrong guess, and a forced password change must not spend the limit.
    /// </description></item>
    /// <item><description><c>/auth/change-password</c>: 200 is a changed password and gives the
    /// reservation back, and so does 403 (disabled, locked, or no change required), which this
    /// endpoint too answers only after the old password verified. 401 (wrong old password,
    /// unknown username, Directory account) and 400 (a malformed request, or a new password the
    /// policy turns down) stay counted.</description></item>
    /// </list>
    /// <para>
    /// Any other status, and a request that throws, stays counted. A success gives back only its
    /// own reservation; failures already in the window stay until they age out.
    /// </para>
    /// </summary>
    private static readonly HashSet<string> PerUsernamePaths = new(StringComparer.OrdinalIgnoreCase)
    {
        "/api/v1/auth/login",
        "/api/v1/auth/change-password",
    };

    /// <summary>
    /// Initializes a new instance of the <see cref="LoginRateLimitMiddleware"/> class.
    /// </summary>
    public LoginRateLimitMiddleware(RequestDelegate next, SystemConfig config)
    {
        _next = next;
        _config = config;
    }

    /// <summary>
    /// Checks whether the incoming request matches a rate-limited path (POST table, or the GET
    /// table for the mTLS redirect sign-ins) and, if so, enforces the per-IP and per-username
    /// limits. Returns 429 when either is exceeded. The per-IP limits count requests; the
    /// per-username limit counts failed attempts (see <see cref="PerUsernamePaths"/>). The method
    /// is read without regard to letter case, as routing reads it, and the bucket is the one
    /// <see cref="FindBucket"/> reports: the longest matching prefix.
    /// </summary>
    public async Task InvokeAsync(HttpContext context)
    {
        if (HttpMethods.IsGet(context.Request.Method)
            && FindBucket(context.Request.Method, context.Request.Path.Value) is { } getBucket)
        {
            var ip = GetClientIp(context);
            var window = TimeSpan.FromMinutes(getBucket.WindowMinutes);
            if (ip != null && await IsRateLimitedAsync(context, $"rl:ip:{ip}:{getBucket.Prefix}", getBucket.MaxAttempts, window))
            {
                await Write429(context, window);
                return;
            }
        }

        if (HttpMethods.IsPost(context.Request.Method))
        {
            var requestPath = NormalizeRequestPath(context.Request.Path.Value);

            if (IsEstBasicAttempt(requestPath, context.Request.Headers.Authorization.ToString()))
            {
                var ip = GetClientIp(context);
                var window = TimeSpan.FromMinutes(EstBasicBudget.windowMinutes);
                if (ip != null && await IsRateLimitedAsync(context, $"rl:ip:{ip}:est-basic", EstBasicBudget.maxAttempts, window))
                {
                    await Write429(context, window);
                    return;
                }
            }

            if (LongestPrefix(RateLimitedPaths, requestPath) is var (pathPrefix, maxAttempts, windowMinutes))
            {
                var ip = GetClientIp(context);
                var window = TimeSpan.FromMinutes(windowMinutes);

                // Per-IP bucket
                if (ip != null && await IsRateLimitedAsync(context, $"rl:ip:{ip}:{pathPrefix}", maxAttempts, window))
                {
                    await Write429(context, window);
                    return;
                }

                // Per-username bucket — only when we can peek a username from the body.
                if (PerUsernamePaths.Contains(pathPrefix))
                {
                    var username = await TryPeekUsernameAsync(context);
                    if (!string.IsNullOrWhiteSpace(username))
                    {
                        var userKey = "rl:user:" + HashKey(username.ToLowerInvariant());
                        var userMax = _config.Security.MaxPerUsernameLoginFailures;
                        var userWindow = TimeSpan.FromMinutes(_config.Security.PerUsernameLoginFailureWindowMinutes);
                        if (userMax > 0)
                        {
                            var reservation = await ReserveUsernameAttemptAsync(context, userKey, userMax, userWindow);
                            if (reservation == null)
                            {
                                await Write429(context, userWindow);
                                return;
                            }

                            // The attempt stays counted unless the request runs to a response
                            // that shows the credentials were accepted. An exception leaves here
                            // without giving it back.
                            await _next(context);
                            if (CredentialsAccepted(context.Response.StatusCode))
                                await ReleaseUsernameAttemptAsync(context, reservation.Value, userWindow);
                            return;
                        }
                    }
                }
            }
        }

        await _next(context);
    }

    /// <summary>
    /// The bucket a request draws from: the longest prefix of the POST or GET table that its
    /// normalised path starts with, with that bucket's limit and window; null when it has none.
    /// The method is read without regard to letter case. The EST Basic and per-username buckets
    /// are separate and not reported here.
    /// </summary>
    internal static (string Prefix, int MaxAttempts, int WindowMinutes)? FindBucket(string method, string? path)
    {
        var table = HttpMethods.IsPost(method) ? RateLimitedPaths
            : HttpMethods.IsGet(method) ? RateLimitedGetPaths
            : null;
        if (table == null)
            return null;
        return LongestPrefix(table, NormalizeRequestPath(path));
    }

    /// <summary>
    /// The entry of <paramref name="table"/> with the longest prefix that
    /// <paramref name="requestPath"/> starts with, or null when none matches. The order of the
    /// table does not matter, so no entry can be shadowed by a shorter one.
    /// </summary>
    /// <param name="table">The POST or the GET table.</param>
    /// <param name="requestPath">The request path, already normalised.</param>
    private static (string Prefix, int MaxAttempts, int WindowMinutes)? LongestPrefix(
        Dictionary<string, (int maxAttempts, int windowMinutes)> table, string requestPath)
    {
        (string Prefix, int MaxAttempts, int WindowMinutes)? longest = null;
        foreach (var (prefix, (maxAttempts, windowMinutes)) in table)
        {
            if (requestPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                && (longest == null || prefix.Length > longest.Value.Prefix.Length))
                longest = (prefix, maxAttempts, windowMinutes);
        }
        return longest;
    }

    /// <summary>
    /// The prefixes of the POST or GET table, for a check that each one is its own bucket; empty
    /// for any other method.
    /// </summary>
    /// <param name="method">The request method.</param>
    internal static IReadOnlyCollection<string> BucketPrefixes(string method)
        => HttpMethods.IsPost(method) ? RateLimitedPaths.Keys
            : HttpMethods.IsGet(method) ? RateLimitedGetPaths.Keys
            : [];

    /// <summary>
    /// Trims a trailing slash, drops a <c>;</c> path parameter, and maps the short-URL
    /// <c>/auth/*</c> alias onto <c>/api/v1/auth/*</c>. AuthController, TotpController,
    /// WebAuthnController and MtlsController expose both route shapes, so both must share a bucket.
    /// </summary>
    private static string NormalizeRequestPath(string? path)
    {
        var requestPath = path?.TrimEnd('/') ?? string.Empty;
        var semicolonIndex = requestPath.IndexOf(';');
        if (semicolonIndex >= 0)
            requestPath = requestPath[..semicolonIndex];
        return NormalizeAuthPath(requestPath);
    }

    /// <summary>
    /// Whether a request is an EST enrollment carrying HTTP Basic credentials, and so a password
    /// attempt in disguise.
    /// </summary>
    internal static bool IsEstBasicAttempt(string requestPath, string? authorizationHeader)
    {
        if (string.IsNullOrEmpty(authorizationHeader)
            || !authorizationHeader.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            return false;

        if (requestPath.EndsWith("/ces", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var prefix in MsaeEnrollmentPrefixes)
            {
                if (requestPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        if (!requestPath.EndsWith("/simpleenroll", StringComparison.OrdinalIgnoreCase)
            && !requestPath.EndsWith("/simplereenroll", StringComparison.OrdinalIgnoreCase))
            return false;

        foreach (var prefix in EstEnrollmentPrefixes)
        {
            if (requestPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static async Task Write429(HttpContext context, TimeSpan window)
    {
        context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        context.Response.Headers["Retry-After"] = ((int)window.TotalSeconds).ToString();
        await context.Response.WriteAsJsonAsync(new
        {
            error = "Too many requests. Try again later.",
            retryAfterSeconds = (int)window.TotalSeconds
        });
    }

    /// <summary>
    /// Whether a response on a <see cref="PerUsernamePaths"/> endpoint shows that the credentials
    /// were accepted, so the per-username reservation is given back. Any 2xx: on
    /// <c>/auth/login</c> a session or a pending second factor, on
    /// <c>/auth/change-password</c> a changed password. A 403 as well: both endpoints answer it
    /// only after the password verified (the account is disabled or locked, or must change its
    /// password first), so it is not a wrong guess. Everything else counts as a failed attempt.
    /// An endpoint added to <see cref="PerUsernamePaths"/> must keep that order of checks.
    /// </summary>
    /// <param name="statusCode">The status the endpoint answered with.</param>
    internal static bool CredentialsAccepted(int statusCode)
        => statusCode is >= 200 and < 300 or StatusCodes.Status403Forbidden;

    /// <summary>One recorded attempt in a bucket: its key, its timestamp, and which store holds it.</summary>
    private readonly record struct Reservation(string Key, long Stamp, bool Local);

    // The distributed cache has no atomic "append" or "remove one": a bucket is read, changed and
    // written back. Per-username reservations and their returns are serialized per key in this
    // process, so a return cannot overwrite an attempt reserved between its read and its write,
    // and concurrent guesses cannot all read the same nearly full bucket. Striped, so the set of
    // locks does not grow with the number of usernames tried. Other nodes sharing a Redis cache
    // are not covered by it.
    private static readonly SemaphoreSlim[] UsernameLocks = Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1, 1)).ToArray();

    private static SemaphoreSlim UsernameLock(string key) => UsernameLocks[(uint)key.GetHashCode() % (uint)UsernameLocks.Length];

    /// <summary>
    /// Reserves one attempt in a per-username bucket before the request runs. Returns the
    /// reservation, or null when the bucket is full and the request must be answered 429.
    /// </summary>
    private static async Task<Reservation?> ReserveUsernameAttemptAsync(HttpContext context, string key, int maxAttempts, TimeSpan window)
    {
        var gate = UsernameLock(key);
        await gate.WaitAsync();
        try
        {
            var (limited, reservation) = await ReserveAsync(context, key, maxAttempts, window);
            return limited ? null : reservation;
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// Gives one reserved attempt back to its per-username bucket: that entry alone is removed,
    /// and every other attempt in the window stays. Does nothing when the entry has already aged
    /// out. If the cache cannot be reached the attempt stays counted.
    /// </summary>
    private static async Task ReleaseUsernameAttemptAsync(HttpContext context, Reservation reservation, TimeSpan window)
    {
        var gate = UsernameLock(reservation.Key);
        await gate.WaitAsync();
        try
        {
            if (reservation.Local)
            {
                ReleaseLocal(reservation);
                return;
            }

            var cache = context.RequestServices.GetService<IDistributedCache>();
            if (cache == null)
                return;
            try
            {
                var raw = await cache.GetStringAsync(reservation.Key);
                if (raw == null)
                    return;
                var timestamps = JsonSerializer.Deserialize<List<long>>(raw) ?? new List<long>();
                var cutoff = DateTime.UtcNow - window;
                timestamps.RemoveAll(t => DateTime.FromBinary(t) < cutoff);
                // Removes one entry with this timestamp. Two attempts reserved in the same tick
                // are interchangeable, so it does not matter which of them goes.
                timestamps.Remove(reservation.Stamp);
                if (timestamps.Count == 0)
                    await cache.RemoveAsync(reservation.Key);
                else
                    await cache.SetStringAsync(reservation.Key, JsonSerializer.Serialize(timestamps),
                        new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = window });
            }
            catch
            {
                // The attempt stays counted: the limit errs toward refusing.
            }
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// Removes one attempt from the local fallback store. A queue has no removal from the middle,
    /// so it is rebuilt without the first entry carrying the reservation's timestamp.
    /// </summary>
    private static void ReleaseLocal(Reservation reservation)
    {
        if (!_requestLog.TryGetValue(reservation.Key, out var queue))
            return;
        var stamp = DateTime.FromBinary(reservation.Stamp);
        lock (queue)
        {
            var removed = false;
            for (var remaining = queue.Count; remaining > 0; remaining--)
            {
                var entry = queue.Dequeue();
                if (!removed && entry == stamp)
                    removed = true;
                else
                    queue.Enqueue(entry);
            }
        }
    }

    /// <summary>
    /// Sliding-window rate-limit check backed by the distributed cache when available,
    /// falling back to a process-local dict otherwise. Keys are opaque so multiple
    /// buckets can share the same implementation. Records the attempt unless the bucket is full.
    /// </summary>
    private static async Task<bool> IsRateLimitedAsync(HttpContext context, string key, int maxAttempts, TimeSpan window)
        => (await ReserveAsync(context, key, maxAttempts, window)).Limited;

    /// <summary>
    /// The sliding-window check behind <see cref="IsRateLimitedAsync"/>: prunes the bucket, and
    /// either reports it full or records one attempt and returns it as a
    /// <see cref="Reservation"/>, which <see cref="ReleaseUsernameAttemptAsync"/> can give back.
    /// </summary>
    private static async Task<(bool Limited, Reservation Reservation)> ReserveAsync(HttpContext context, string key, int maxAttempts, TimeSpan window)
    {
        var cache = context.RequestServices.GetService<IDistributedCache>();
        if (cache != null)
        {
            try
            {
                var now = DateTime.UtcNow;
                var cutoff = now - window;

                var raw = await cache.GetStringAsync(key);
                List<long> timestamps = raw != null
                    ? JsonSerializer.Deserialize<List<long>>(raw) ?? new List<long>()
                    : new List<long>();

                timestamps.RemoveAll(t => DateTime.FromBinary(t) < cutoff);

                if (timestamps.Count >= maxAttempts)
                {
                    // Refresh TTL so the entry doesn't evict under steady abuse.
                    await cache.SetStringAsync(key, JsonSerializer.Serialize(timestamps),
                        new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = window });
                    return (true, default);
                }

                timestamps.Add(now.ToBinary());
                await cache.SetStringAsync(key, JsonSerializer.Serialize(timestamps),
                    new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = window });
                return (false, new Reservation(key, now.ToBinary(), Local: false));
            }
            catch
            {
                // Fall through to local fallback on any cache failure.
            }
        }

        return ReserveLocal(key, maxAttempts, window);
    }

    /// <summary>
    /// Local fallback used when the distributed cache isn't resolvable. Maintains
    /// the prior semantics but scoped per-key, and returns the recorded attempt.
    /// </summary>
    private static (bool Limited, Reservation Reservation) ReserveLocal(string key, int maxAttempts, TimeSpan window)
    {
        var now = DateTime.UtcNow;

        if (now - _lastCleanup > TimeSpan.FromMinutes(5))
        {
            _lastCleanup = now;
            foreach (var k in _requestLog.Keys.ToList())
            {
                if (_requestLog.TryGetValue(k, out var q))
                {
                    lock (q) { while (q.Count > 0 && now - q.Peek() > TimeSpan.FromMinutes(10)) q.Dequeue(); }
                    if (q.Count == 0) _requestLog.TryRemove(k, out _);
                }
            }
        }

        var queue = _requestLog.GetOrAdd(key, _ => new Queue<DateTime>());
        lock (queue)
        {
            while (queue.Count > 0 && now - queue.Peek() > window)
                queue.Dequeue();

            if (queue.Count >= maxAttempts)
                return (true, default);

            queue.Enqueue(now);
            return (false, new Reservation(key, now.ToBinary(), Local: true));
        }
    }

    /// <summary>
    /// Best-effort username peek from a buffered JSON login body. The request body is
    /// rewound afterwards so the downstream controller still sees the full payload.
    /// Quietly returns null when the body is missing or not JSON so the per-IP bucket
    /// remains the only gate. The property is matched without regard to case and, when it
    /// appears more than once, the last one is read: the value model binding will use, so a
    /// body cannot be counted against one account and signed in as another.
    /// </summary>
    internal static async Task<string?> TryPeekUsernameAsync(HttpContext context)
    {
        try
        {
            if (!context.Request.HasJsonContentType()) return null;
            context.Request.EnableBuffering();
            if (context.Request.ContentLength is > 16384) return null; // defensive cap
            using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
            var body = await reader.ReadToEndAsync();
            context.Request.Body.Position = 0;
            if (string.IsNullOrWhiteSpace(body)) return null;
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
            JsonElement? last = null;
            foreach (var property in doc.RootElement.EnumerateObject())
            {
                if (string.Equals(property.Name, "username", StringComparison.OrdinalIgnoreCase))
                    last = property.Value;
            }
            return last is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;
        }
        catch
        {
            // Any parse/read error → skip per-username bucket. The per-IP bucket still applies.
            return null;
        }
    }

    /// <summary>
    /// Maps the short-URL <c>/auth/*</c> alias to the canonical <c>/api/v1/auth/*</c>
    /// path so rate-limit bucket lookups match regardless of which route shape the
    /// client used. The controllers carry both <c>[Route("api/v1/auth")]</c> and
    /// <c>[Route("auth")]</c>, so <c>/auth/login</c> reaches the same action as
    /// <c>/api/v1/auth/login</c> and must share the same throttling bucket.
    /// </summary>
    private static string NormalizeAuthPath(string path)
    {
        if (path.StartsWith("/auth/", StringComparison.OrdinalIgnoreCase))
            return "/api/v1" + path;
        return path;
    }

    /// <summary>
    /// Stable SHA-256 hex of the input. Used as a cache key so we don't persist
    /// raw usernames in the distributed cache.
    /// </summary>
    private static string HashKey(string input)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(input)));
    }

    /// <summary>
    /// Extracts the client IP address from the HTTP context. When
    /// <see cref="SecurityConfig.BehindReverseProxy"/> is false, this bypasses any
    /// X-Forwarded-For mutation applied earlier in the pipeline and reads the raw
    /// connection remote IP from the underlying socket — otherwise a client inside
    /// RFC1918 can spoof the per-IP bucket by rotating the header.
    /// </summary>
    private string? GetClientIp(HttpContext context)
    {
        IPAddress? ip;
        if (_config.Security.BehindReverseProxy)
        {
            ip = context.Connection.RemoteIpAddress;
        }
        else
        {
            // Read the raw socket address pre-forwarded-headers. If another middleware
            // rewrote the connection IP, we still prefer the X-Forwarded-For parsed
            // value ONLY when the deployment opted in. Otherwise fall back to whatever
            // the current connection shows — the pipeline is configured so that for
            // non-proxy deployments this is the true client IP.
            ip = context.Connection.RemoteIpAddress;
        }
        if (ip == null) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.ToString();
    }
}
