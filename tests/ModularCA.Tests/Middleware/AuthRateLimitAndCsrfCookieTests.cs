using System.Net;
using System.Reflection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Middleware;

/// <summary>
/// The sign-in paths that had no throttle — certificate login, refresh, the mTLS code exchange and
/// the mTLS redirect sign-ins (GET navigations) — and the account claim draw from per-IP buckets
/// under both route shapes;
/// and the CSRF double-submit cookie is <c>__Host-CSRF-TOKEN</c> over HTTPS, where an unprefixed
/// cookie is neither accepted nor kept, while plain HTTP keeps <c>CSRF-TOKEN</c>.
/// </summary>
public sealed class AuthRateLimitAndCsrfCookieTests
{
    private const string RateLimitName = "ModularCA.API.Middleware.LoginRateLimitMiddleware";
    private const string CsrfName = "ModularCA.API.Middleware.CsrfProtectionMiddleware";

    private static (string Prefix, int Max, int Window)? Bucket(string method, string path)
    {
        var find = ApiAssembly.TypeNamed(RateLimitName).GetMethod("FindBucket", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)!;
        return ((string, int, int)?)find.Invoke(null, new object?[] { method, path });
    }

    [Theory]
    [InlineData("POST", "/api/v1/auth/cert-login", "/api/v1/auth/cert-login")]
    [InlineData("POST", "/auth/cert-login", "/api/v1/auth/cert-login")]
    [InlineData("POST", "/api/v1/auth/refresh", "/api/v1/auth/refresh")]
    [InlineData("POST", "/auth/refresh", "/api/v1/auth/refresh")]
    [InlineData("POST", "/api/v1/auth/mtls/exchange", "/api/v1/auth/mtls/exchange")]
    [InlineData("POST", "/auth/mtls/exchange/", "/api/v1/auth/mtls/exchange")]
    [InlineData("POST", "/auth/mfa/verify-stepup/mtls", "/api/v1/auth/mfa/verify-stepup/mtls")]
    [InlineData("POST", "/api/v1/auth/claim", "/api/v1/auth/claim")]
    [InlineData("POST", "/auth/claim", "/api/v1/auth/claim")]
    [InlineData("GET", "/api/v1/auth/mtls/login-redirect", "/api/v1/auth/mtls/login-redirect")]
    [InlineData("GET", "/auth/mtls/login-redirect", "/api/v1/auth/mtls/login-redirect")]
    [InlineData("GET", "/auth/mtls/verify-redirect", "/api/v1/auth/mtls/verify-redirect")]
    public void Sign_in_paths_draw_from_a_bucket_under_both_route_shapes(string method, string path, string expectedPrefix)
    {
        var bucket = Bucket(method, path);
        Assert.NotNull(bucket);
        Assert.Equal(expectedPrefix, bucket.Value.Prefix);
    }

    [Theory]
    [InlineData("GET", "/api/v1/auth/refresh")]
    [InlineData("GET", "/auth/mtls/auth-info")]
    [InlineData("GET", "/api/v1/me")]
    public void Ordinary_reads_are_not_throttled(string method, string path)
    {
        Assert.Null(Bucket(method, path));
    }

    /// <summary>
    /// The setup token check is a GET, so its 10-in-5-minutes budget sits in the GET table; in the
    /// POST table it throttled nothing.
    /// </summary>
    [Fact]
    public void The_setup_token_check_draws_from_its_budget_as_the_get_it_is()
    {
        var bucket = Bucket("GET", "/api/v1/setup/validate-token");
        Assert.NotNull(bucket);
        Assert.Equal(("/api/v1/setup/validate-token", 10, 5), bucket.Value);
        Assert.Null(Bucket("POST", "/api/v1/setup/validate-token"));
    }

    [Fact]
    public async Task Repeated_certificate_redirect_sign_ins_from_one_address_get_429()
    {
        var calls = 0;
        RequestDelegate next = _ => { calls++; return Task.CompletedTask; };
        var middleware = Activator.CreateInstance(ApiAssembly.TypeNamed(RateLimitName), next, new SystemConfig())!;
        var invoke = middleware.GetType().GetMethod("InvokeAsync")!;
        // A unique documentation-range address keeps this test's bucket its own.
        var ip = IPAddress.Parse($"198.51.100.{Random.Shared.Next(1, 254)}");
        var max = Bucket("GET", "/auth/mtls/login-redirect")!.Value.Max;

        int last = 0;
        for (var i = 0; i <= max; i++)
        {
            var http = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
            http.Request.Method = "GET";
            http.Request.Path = "/auth/mtls/login-redirect";
            http.Connection.RemoteIpAddress = ip;
            await (Task)invoke.Invoke(middleware, new object[] { http })!;
            last = http.Response.StatusCode;
        }

        Assert.Equal(max, calls);
        Assert.Equal(StatusCodes.Status429TooManyRequests, last);
    }

    /// <summary>The rate limiter in front of a counter, and a documentation-range address no other test uses.</summary>
    private sealed class Limiter
    {
        private readonly object _middleware;
        private readonly MethodInfo _invoke;
        private static int _next;

        // An address no other limiter in this process is given, so no two share a budget.
        private readonly IPAddress _ip = IPAddress.Parse($"2001:db8::{Interlocked.Increment(ref _next):x}");

        /// <summary>How many requests the limiter let through.</summary>
        public int Passed { get; private set; }

        public Limiter()
        {
            RequestDelegate next = _ => { Passed++; return Task.CompletedTask; };
            _middleware = Activator.CreateInstance(ApiAssembly.TypeNamed(RateLimitName), next, new SystemConfig())!;
            _invoke = _middleware.GetType().GetMethod("InvokeAsync")!;
        }

        /// <summary>Sends one request from this limiter's address and returns the status it was answered with.</summary>
        public async Task<int> SendAsync(string method, string path)
        {
            var http = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
            http.Request.Method = method;
            http.Request.Path = path;
            http.Connection.RemoteIpAddress = _ip;
            http.Response.Body = new MemoryStream();
            await (Task)_invoke.Invoke(_middleware, new object[] { http })!;
            return http.Response.StatusCode;
        }
    }

    /// <summary>
    /// The CSP report sink is anonymous and writes what it is sent to the log. Its budget is
    /// spent by POSTs through the middleware itself: sixty pass, and the next is answered 429.
    /// A GET of the same path is no report and draws from nothing.
    /// </summary>
    [Fact]
    public async Task The_csp_report_sink_answers_429_once_its_budget_is_spent()
    {
        var limiter = new Limiter();
        const string path = "/api/v1/public/csp-report";
        Assert.Equal((path, 60, 5), Bucket("POST", path));

        for (var i = 0; i < 60; i++)
            Assert.Equal(StatusCodes.Status200OK, await limiter.SendAsync("POST", path));
        Assert.Equal(60, limiter.Passed);

        Assert.Equal(StatusCodes.Status429TooManyRequests, await limiter.SendAsync("POST", path));
        Assert.Equal(60, limiter.Passed);

        Assert.Null(Bucket("GET", path));
        Assert.Equal(StatusCodes.Status200OK, await limiter.SendAsync("GET", path));
    }

    /// <summary>
    /// Routing matches a method without regard to letter case, so a request sent as
    /// <c>post</c> reaches the same action. It draws from the same budget as <c>POST</c>: the
    /// limiter compared the method exactly, and a lower-case one passed every POST budget.
    /// </summary>
    [Theory]
    [InlineData("post")]
    [InlineData("Post")]
    public async Task A_post_in_another_letter_case_draws_from_the_same_budget(string method)
    {
        var limiter = new Limiter();
        const string path = "/api/v1/auth/totp/recovery";
        var max = Bucket("POST", path)!.Value.Max;
        Assert.Equal(Bucket("POST", path), Bucket(method, path));

        for (var i = 0; i < max; i++)
            Assert.Equal(StatusCodes.Status200OK, await limiter.SendAsync(i % 2 == 0 ? method : "POST", path));

        Assert.Equal(StatusCodes.Status429TooManyRequests, await limiter.SendAsync(method, path));
        Assert.Equal(StatusCodes.Status429TooManyRequests, await limiter.SendAsync("POST", path));
        Assert.Equal(max, limiter.Passed);
    }

    /// <summary>
    /// Confirming a new authenticator has a budget of five, its own. It stood after
    /// <c>/totp/verify</c> in the table, whose prefix it starts with, and drew from that budget
    /// of twenty-five. Spending it leaves the sign-in verification's budget untouched.
    /// </summary>
    [Theory]
    [InlineData("/api/v1/auth/totp/verify-setup")]
    [InlineData("/auth/totp/verify-setup")]
    public async Task Confirming_a_new_authenticator_has_its_own_budget_of_five(string path)
    {
        var limiter = new Limiter();
        Assert.Equal(("/api/v1/auth/totp/verify-setup", 5, 5), Bucket("POST", path));
        Assert.Equal(("/api/v1/auth/totp/verify", 25, 5), Bucket("POST", "/api/v1/auth/totp/verify"));

        for (var i = 0; i < 5; i++)
            Assert.Equal(StatusCodes.Status200OK, await limiter.SendAsync("POST", path));
        Assert.Equal(StatusCodes.Status429TooManyRequests, await limiter.SendAsync("POST", path));
        Assert.Equal(5, limiter.Passed);

        Assert.Equal(StatusCodes.Status200OK, await limiter.SendAsync("POST", "/api/v1/auth/totp/verify"));
    }

    /// <summary>
    /// Every entry of both tables is its own bucket: a request for exactly that path, or for
    /// anything under it, draws from that entry and from no shorter one that it also starts
    /// with. Fails for an entry added later that another would shadow, whatever their order.
    /// </summary>
    [Theory]
    [InlineData("POST")]
    [InlineData("GET")]
    public void No_entry_of_the_table_is_shadowed_by_a_shorter_one(string method)
    {
        var prefixes = (IReadOnlyCollection<string>)ApiAssembly.TypeNamed(RateLimitName)
            .GetMethod("BucketPrefixes", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)!
            .Invoke(null, new object?[] { method })!;
        Assert.NotEmpty(prefixes);
        // The table does hold an entry that starts with another, so this is not vacuous.
        if (method == "POST")
            Assert.Contains(prefixes, p => prefixes.Any(q => q != p && p.StartsWith(q, StringComparison.OrdinalIgnoreCase)));

        foreach (var prefix in prefixes)
        {
            Assert.Equal(prefix, Bucket(method, prefix)!.Value.Prefix);
            Assert.Equal(prefix, Bucket(method, prefix + "/")!.Value.Prefix);
            Assert.Equal(prefix, Bucket(method, prefix + ";x=1")!.Value.Prefix);
        }
    }

    private static async Task<(HttpContext Http, bool Passed)> SendCsrfAsync(string scheme, string method, string path, string? cookie, string? header)
    {
        var passed = false;
        RequestDelegate next = _ => { passed = true; return Task.CompletedTask; };
        var middleware = Activator.CreateInstance(ApiAssembly.TypeNamed(CsrfName), next)!;
        var http = new DefaultHttpContext();
        http.Request.Scheme = scheme;
        http.Request.Method = method;
        http.Request.Path = path;
        http.Response.Body = new MemoryStream();
        if (cookie != null) http.Request.Headers.Cookie = cookie;
        if (header != null) http.Request.Headers["X-CSRF-Token"] = header;
        await (Task)middleware.GetType().GetMethod("InvokeAsync")!.Invoke(middleware, new object[] { http })!;
        return (http, passed);
    }

    private static string SetCookies(HttpContext http) => string.Join("\n", http.Response.Headers.SetCookie.ToArray());

    [Fact]
    public async Task Https_issues_a_host_prefixed_secure_cookie()
    {
        var (http, _) = await SendCsrfAsync("https", "GET", "/login", null, null);
        var set = SetCookies(http);

        Assert.StartsWith("__Host-CSRF-TOKEN=", set);
        Assert.Contains("secure", set, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", set, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("domain=", set, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Plain_http_keeps_the_unprefixed_cookie()
    {
        var (http, _) = await SendCsrfAsync("http", "GET", "/login", null, null);

        Assert.StartsWith("CSRF-TOKEN=", SetCookies(http));
    }

    [Fact]
    public async Task Https_accepts_the_prefixed_cookie_and_refuses_a_legacy_one()
    {
        var (_, passed) = await SendCsrfAsync("https", "POST", "/auth/login", "__Host-CSRF-TOKEN=abc", "abc");
        Assert.True(passed);

        var (legacy, legacyPassed) = await SendCsrfAsync("https", "POST", "/auth/login", "CSRF-TOKEN=abc", "abc");
        Assert.False(legacyPassed);
        Assert.Equal(StatusCodes.Status403Forbidden, legacy.Response.StatusCode);
        // The leftover cookie is deleted so clients stop reading it.
        Assert.Contains(legacy.Response.Headers.SetCookie.ToArray(), c => c!.StartsWith("CSRF-TOKEN=;", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Plain_http_accepts_the_unprefixed_cookie()
    {
        var (_, passed) = await SendCsrfAsync("http", "POST", "/auth/login", "CSRF-TOKEN=abc", "abc");
        Assert.True(passed);
    }
}
