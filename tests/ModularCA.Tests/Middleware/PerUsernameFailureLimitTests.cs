using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Middleware;

/// <summary>
/// <c>Security.MaxPerUsernameLoginFailures</c> counts failed attempts only. The login rate limit
/// middleware reserves an attempt for the username before the request runs and gives it back when
/// the response is a 2xx; any other answer, and a request that throws, stays counted. A success
/// gives back its own reservation and nothing else, so earlier failures stay in the window.
/// Every request comes from its own address, so only the per-username bucket can refuse.
/// </summary>
public sealed class PerUsernameFailureLimitTests
{
    private const string RateLimitName = "ModularCA.API.Middleware.LoginRateLimitMiddleware";
    private const int Limit = 3;

    /// <summary>The middleware under a limit of <see cref="Limit"/>, with a replaceable endpoint behind it.</summary>
    private sealed class Harness
    {
        private readonly object _middleware;
        private readonly System.Reflection.MethodInfo _invoke;
        private readonly IServiceProvider _services;

        /// <summary>What the endpoint behind the middleware does with a request that reaches it.</summary>
        public Func<HttpContext, Task> Endpoint { get; set; } = _ => Task.CompletedTask;

        /// <summary>How many requests reached the endpoint.</summary>
        public int Reached;

        public string Username { get; } = "limit-" + Guid.NewGuid().ToString("N");

        /// <param name="distributedCache">Whether the buckets live in a distributed cache or in the middleware's local fallback.</param>
        public Harness(bool distributedCache = false)
        {
            var services = new ServiceCollection();
            if (distributedCache)
                services.AddDistributedMemoryCache();
            _services = services.BuildServiceProvider();
            var config = new SystemConfig();
            config.Security.MaxPerUsernameLoginFailures = Limit;
            RequestDelegate next = async ctx =>
            {
                Interlocked.Increment(ref Reached);
                await Endpoint(ctx);
            };
            _middleware = Activator.CreateInstance(ApiAssembly.TypeNamed(RateLimitName), next, config)!;
            _invoke = _middleware.GetType().GetMethod("InvokeAsync")!;
        }

        /// <summary>Sends one request for the username and returns the status the client sees.</summary>
        public Task<int> SendAsync(string path = "/auth/login", string? username = null)
            => SendBodyAsync($$"""{"username":"{{username ?? Username}}","password":"x","oldPassword":"x"}""", path);

        /// <summary>Sends one request with <paramref name="json"/> as its body and returns the status the client sees.</summary>
        public async Task<int> SendBodyAsync(string json, string path = "/auth/login")
        {
            var http = new DefaultHttpContext { RequestServices = _services };
            http.Request.Method = "POST";
            http.Request.Path = path;
            http.Request.ContentType = "application/json";
            http.Request.Body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json));
            http.Connection.RemoteIpAddress = new IPAddress(RandomNumberGenerator.GetBytes(16));
            http.Response.Body = new MemoryStream();
            await (Task)_invoke.Invoke(_middleware, new object[] { http })!;
            return http.Response.StatusCode;
        }

        /// <summary>Makes the endpoint answer every request with <paramref name="status"/>.</summary>
        public void Answer(int status) => Endpoint = ctx => { ctx.Response.StatusCode = status; return Task.CompletedTask; };
    }

    [Theory]
    [InlineData(false, "/auth/login")]
    [InlineData(true, "/auth/login")]
    [InlineData(false, "/api/v1/auth/change-password")]
    [InlineData(true, "/api/v1/auth/change-password")]
    public async Task Successful_requests_do_not_spend_the_limit(bool distributedCache, string path)
    {
        var harness = new Harness(distributedCache);
        harness.Answer(StatusCodes.Status200OK);

        for (var i = 0; i < Limit * 4; i++)
            Assert.Equal(StatusCodes.Status200OK, await harness.SendAsync(path));

        Assert.Equal(Limit * 4, harness.Reached);
    }

    /// <summary>
    /// 401 is a wrong password or an unknown username; 400 a refused password change; 429 and
    /// 500 are no acceptance either. Once the limit is reached the
    /// endpoint is not run again, whatever it would have answered.
    /// </summary>
    [Theory]
    [InlineData(false, StatusCodes.Status401Unauthorized)]
    [InlineData(true, StatusCodes.Status401Unauthorized)]
    [InlineData(false, StatusCodes.Status400BadRequest)]
    [InlineData(false, StatusCodes.Status429TooManyRequests)]
    [InlineData(false, StatusCodes.Status500InternalServerError)]
    public async Task Requests_not_answered_with_success_count_and_the_next_one_is_refused(bool distributedCache, int status)
    {
        var harness = new Harness(distributedCache);
        harness.Answer(status);

        for (var i = 0; i < Limit; i++)
            Assert.Equal(status, await harness.SendAsync());

        // A correct password does not get through a full bucket either.
        harness.Answer(StatusCodes.Status200OK);
        Assert.Equal(StatusCodes.Status429TooManyRequests, await harness.SendAsync());
        Assert.Equal(Limit, harness.Reached);
    }

    /// <summary>
    /// Both endpoints answer 403 only after the password verified: the account is disabled or
    /// locked, or must change its password first. That is no wrong guess, so a forced password
    /// change (sign-in 403, change 200, sign-in 200) spends nothing.
    /// </summary>
    [Theory]
    [InlineData(false, "/auth/login")]
    [InlineData(true, "/auth/login")]
    [InlineData(false, "/auth/change-password")]
    [InlineData(true, "/auth/change-password")]
    public async Task A_403_follows_a_right_password_and_does_not_spend_the_limit(bool distributedCache, string path)
    {
        var harness = new Harness(distributedCache);
        harness.Answer(StatusCodes.Status403Forbidden);

        for (var i = 0; i < Limit * 4; i++)
            Assert.Equal(StatusCodes.Status403Forbidden, await harness.SendAsync(path));

        Assert.Equal(Limit * 4, harness.Reached);
    }

    /// <summary>
    /// The order the 403 rule rests on, read from the two endpoints: no 403 is answered before
    /// the password check.
    /// </summary>
    [Fact]
    public void Sign_in_and_the_pre_sign_in_password_change_answer_403_only_after_the_password_check()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("ModularCA.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        var source = File.ReadAllText(Path.Combine(dir!.FullName, "ModularCA.API", "Controllers", "v1", "Auth", "AuthController.cs"));

        var login = source.IndexOf("public async Task<IActionResult> Login(", StringComparison.Ordinal);
        var change = source.IndexOf("public async Task<IActionResult> ChangePassword(", StringComparison.Ordinal);
        Assert.True(login > 0 && change > login, "The sign-in and change-password actions were not found in the order expected.");
        var loginCheck = source.IndexOf("PasswordCredentialCheck.VerifyAsync(", login, StringComparison.Ordinal);
        var changeCheck = source.IndexOf("PasswordUtil.VerifyPassword(request.OldPassword", change, StringComparison.Ordinal);
        Assert.True(loginCheck > login && loginCheck < change && changeCheck > change, "A password check was not found where expected.");

        // No 403 between an action's start and its password check.
        foreach (var before in new[] { source[login..loginCheck], source[change..changeCheck] })
        {
            Assert.DoesNotContain("StatusCode(403", before);
            Assert.DoesNotContain("Forbid(", before);
        }
    }

    [Fact]
    public async Task A_request_that_throws_stays_counted()
    {
        var harness = new Harness();
        harness.Endpoint = _ => throw new InvalidOperationException("sign-in failed unexpectedly");

        for (var i = 0; i < Limit; i++)
            await Assert.ThrowsAsync<InvalidOperationException>(() => harness.SendAsync());

        harness.Answer(StatusCodes.Status200OK);
        Assert.Equal(StatusCodes.Status429TooManyRequests, await harness.SendAsync());
        Assert.Equal(Limit, harness.Reached);
    }

    /// <summary>
    /// The bucket is a sliding window with no reset: a success gives back the attempt it reserved
    /// and leaves the failures before it where they were.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_success_after_failures_does_not_clear_the_earlier_failures(bool distributedCache)
    {
        var harness = new Harness(distributedCache);

        harness.Answer(StatusCodes.Status401Unauthorized);
        for (var i = 0; i < Limit - 1; i++)
            await harness.SendAsync();

        harness.Answer(StatusCodes.Status200OK);
        Assert.Equal(StatusCodes.Status200OK, await harness.SendAsync());
        Assert.Equal(StatusCodes.Status200OK, await harness.SendAsync());

        // One more failure fills the bucket: the two before the successes still count.
        harness.Answer(StatusCodes.Status401Unauthorized);
        Assert.Equal(StatusCodes.Status401Unauthorized, await harness.SendAsync());
        harness.Answer(StatusCodes.Status200OK);
        Assert.Equal(StatusCodes.Status429TooManyRequests, await harness.SendAsync());
        Assert.Equal(Limit + 2, harness.Reached);
    }

    [Fact]
    public async Task Sign_in_and_password_change_share_one_bucket_per_username_and_usernames_do_not_share()
    {
        var harness = new Harness();
        harness.Answer(StatusCodes.Status401Unauthorized);

        await harness.SendAsync("/auth/login");
        await harness.SendAsync("/auth/change-password");
        // The username is compared without regard to case.
        await harness.SendAsync("/api/v1/auth/login", harness.Username.ToUpperInvariant());

        Assert.Equal(StatusCodes.Status429TooManyRequests, await harness.SendAsync("/auth/change-password"));
        Assert.Equal(StatusCodes.Status401Unauthorized, await harness.SendAsync(username: "other-" + Guid.NewGuid().ToString("N")));
    }

    /// <summary>
    /// The username is read as model binding reads it: the property name without regard to case,
    /// and the last of several. A body that spelled the name another way, or named a decoy first
    /// and the real account last, was counted against nobody or the decoy while signing in as the
    /// real account.
    /// </summary>
    [Fact]
    public async Task The_username_is_read_without_regard_to_case_and_the_last_one_counts()
    {
        var harness = new Harness();
        harness.Answer(StatusCodes.Status401Unauthorized);
        var decoy = "decoy-" + Guid.NewGuid().ToString("N");

        await harness.SendBodyAsync($$"""{"USERNAME":"{{harness.Username}}","password":"x"}""");
        await harness.SendBodyAsync($$"""{"UserName":"{{harness.Username}}","password":"x"}""");
        await harness.SendBodyAsync($$"""{"username":"{{decoy}}","Username":"{{harness.Username}}","password":"x"}""");

        Assert.Equal(StatusCodes.Status429TooManyRequests, await harness.SendAsync());
        Assert.Equal(StatusCodes.Status401Unauthorized, await harness.SendAsync(username: decoy));
    }

    /// <summary>
    /// The attempt is reserved before the request runs: of many requests in flight at once, only as
    /// many as the bucket has room for reach the endpoint, and the rest are refused without waiting
    /// for the first ones to finish. When those in flight succeed their reservations come back;
    /// when they fail the bucket stays full.
    /// </summary>
    [Theory]
    [InlineData(false, StatusCodes.Status200OK)]
    [InlineData(true, StatusCodes.Status200OK)]
    [InlineData(false, StatusCodes.Status401Unauthorized)]
    [InlineData(true, StatusCodes.Status401Unauthorized)]
    public async Task Concurrent_requests_cannot_all_pass_a_bucket_with_room_for_a_few(bool distributedCache, int status)
    {
        const int concurrent = 12;
        var harness = new Harness(distributedCache);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.Endpoint = async ctx =>
        {
            await finish.Task;
            ctx.Response.StatusCode = status;
        };

        var requests = Enumerable.Range(0, concurrent).Select(_ => Task.Run(() => harness.SendAsync())).ToArray();

        // Every request has either been refused or is waiting inside the endpoint.
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (requests.Count(r => r.IsCompleted) + Volatile.Read(ref harness.Reached) < concurrent && DateTime.UtcNow < deadline)
            await Task.Delay(10);

        Assert.Equal(Limit, Volatile.Read(ref harness.Reached));
        Assert.Equal(concurrent - Limit, requests.Count(r => r.IsCompleted));

        finish.SetResult();
        var statuses = await Task.WhenAll(requests);
        Assert.Equal(Limit, statuses.Count(s => s == status));
        Assert.Equal(concurrent - Limit, statuses.Count(s => s == StatusCodes.Status429TooManyRequests));

        // Afterwards: successes gave every reservation back; failures left the bucket full.
        harness.Answer(StatusCodes.Status200OK);
        var after = await harness.SendAsync();
        Assert.Equal(status == StatusCodes.Status200OK ? StatusCodes.Status200OK : StatusCodes.Status429TooManyRequests, after);
    }

    [Fact]
    public async Task A_limit_of_zero_turns_the_per_username_limit_off()
    {
        var next = 0;
        var config = new SystemConfig();
        config.Security.MaxPerUsernameLoginFailures = 0;
        RequestDelegate endpoint = ctx => { next++; ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return Task.CompletedTask; };
        var middleware = Activator.CreateInstance(ApiAssembly.TypeNamed(RateLimitName), endpoint, config)!;
        var invoke = middleware.GetType().GetMethod("InvokeAsync")!;
        var username = "off-" + Guid.NewGuid().ToString("N");

        for (var i = 0; i < 30; i++)
        {
            var http = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
            http.Request.Method = "POST";
            http.Request.Path = "/auth/login";
            http.Request.ContentType = "application/json";
            http.Request.Body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes($$"""{"username":"{{username}}","password":"x"}"""));
            http.Connection.RemoteIpAddress = new IPAddress(RandomNumberGenerator.GetBytes(16));
            http.Response.Body = new MemoryStream();
            await (Task)invoke.Invoke(middleware, new object[] { http })!;
            Assert.Equal(StatusCodes.Status401Unauthorized, http.Response.StatusCode);
        }

        Assert.Equal(30, next);
    }
}
