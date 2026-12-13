using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// What a node does around a restore started from its own console, without a database
/// (<see cref="NodeRestoreGate"/>): which requests it answers while the restore runs and after it
/// changed the instance, what it answers the others, how the restore waits for the work already
/// running and is refused when that does not end, that a refused restore leaves the node serving,
/// that one that changed anything ends the process once its answer is sent, and that the
/// scheduler, backups, the health check and the request pipeline follow the gate. The same on a
/// real lock connection is in <c>PostgresRestoreLockTests</c>.
/// </summary>
public sealed class NodeRestoreGateTests
{
    private static readonly string Repo = RepoRoot();

    [Theory]
    // Serving: everything is served; the requests a restore must wait for are counted.
    [InlineData("GET", "/api/v1/admin/certificates", NodeRestoreState.Serving, RestoreGateRoute.PassCounted)]
    [InlineData("POST", "/api/v1/admin/backup", NodeRestoreState.Serving, RestoreGateRoute.PassCounted)]
    [InlineData("POST", "/api/v1/admin/backup/preview-restore", NodeRestoreState.Serving, RestoreGateRoute.PassCounted)]
    [InlineData("POST", "/ocsp", NodeRestoreState.Serving, RestoreGateRoute.PassCounted)]
    [InlineData("POST", "/api/v1/admin/backup/restore", NodeRestoreState.Serving, RestoreGateRoute.Pass)]
    [InlineData("GET", "/api/v1/admin/backup/restore", NodeRestoreState.Serving, RestoreGateRoute.PassCounted)]
    [InlineData("GET", "/health", NodeRestoreState.Serving, RestoreGateRoute.Pass)]
    [InlineData("GET", "/health/live", NodeRestoreState.Serving, RestoreGateRoute.Pass)]
    [InlineData("GET", "/admin/assets/index.js", NodeRestoreState.Serving, RestoreGateRoute.Pass)]
    // Restoring: the health paths and the console's files alone.
    [InlineData("GET", "/health", NodeRestoreState.Restoring, RestoreGateRoute.Pass)]
    [InlineData("GET", "/health/live", NodeRestoreState.Restoring, RestoreGateRoute.Pass)]
    [InlineData("GET", "/health/ready/", NodeRestoreState.Restoring, RestoreGateRoute.Pass)]
    [InlineData("GET", "/admin", NodeRestoreState.Restoring, RestoreGateRoute.Pass)]
    [InlineData("HEAD", "/admin/backup", NodeRestoreState.Restoring, RestoreGateRoute.Pass)]
    [InlineData("GET", "/user/security", NodeRestoreState.Restoring, RestoreGateRoute.Pass)]
    [InlineData("POST", "/admin/anything", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("GET", "/administrator", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("GET", "/healthz", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("POST", "/api/v1/admin/backup/restore", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("POST", "/api/v1/admin/backup", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("POST", "/api/v1/auth/logout", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("GET", "/crl/root.crl", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("GET", "/ca/root.crt", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("POST", "/ocsp", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("POST", "/acme/root/new-order", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    [InlineData("GET", "/metrics", NodeRestoreState.Restoring, RestoreGateRoute.Refuse)]
    // Restarting: /health is refused too, so the console can tell this process from the next.
    [InlineData("GET", "/health", NodeRestoreState.Restarting, RestoreGateRoute.Refuse)]
    [InlineData("GET", "/health/live", NodeRestoreState.Restarting, RestoreGateRoute.Pass)]
    [InlineData("GET", "/health/ready", NodeRestoreState.Restarting, RestoreGateRoute.Pass)]
    [InlineData("GET", "/admin/assets/index.js", NodeRestoreState.Restarting, RestoreGateRoute.Pass)]
    [InlineData("GET", "/api/v1/admin/certificates", NodeRestoreState.Restarting, RestoreGateRoute.Refuse)]
    public void The_gate_serves_the_health_paths_and_the_consoles_files_and_refuses_everything_else_once_closed(
        string method, string path, NodeRestoreState state, RestoreGateRoute expected)
    {
        Assert.Equal(expected, NodeRestoreGate.Route(method, path, state));
    }

    [Fact]
    public void OCSP_gets_tryLater_and_every_other_refused_request_a_503_problem_that_says_why()
    {
        foreach (var path in new[] { "/ocsp", "/ocsp/MEUwQzBBMD8wPTAJBgUrDgMCGgUABBQ", "/api/v1/public/ocsp/root" })
        {
            var ocsp = NodeRestoreGate.Answer(path, NodeRestoreState.Restoring);
            Assert.Equal(200, ocsp.Status);
            Assert.Equal("application/ocsp-response", ocsp.ContentType);
            Assert.Equal(new byte[] { 0x30, 0x03, 0x0A, 0x01, 0x03 }, ocsp.Body);
        }

        foreach (var path in new[] { "/api/v1/admin/certificates", "/crl/root.crl", "/ca/root.crt", "/acme/root/directory", "/scep/root", "/cmp/root", "/.well-known/est/cacerts" })
        {
            var running = NodeRestoreGate.Answer(path, NodeRestoreState.Restoring);
            Assert.Equal(503, running.Status);
            Assert.Equal("application/problem+json", running.ContentType);
            Assert.Equal("60", running.RetryAfterSeconds);
            var body = JsonDocument.Parse(running.Body).RootElement;
            Assert.Equal(NodeRestoreGate.RestoringCode, body.GetProperty("code").GetString());
            Assert.Equal(503, body.GetProperty("status").GetInt32());
            Assert.Contains("restore", body.GetProperty("detail").GetString());
            Assert.Equal(body.GetProperty("detail").GetString(), body.GetProperty("error").GetString());

            var restarting = NodeRestoreGate.Answer(path, NodeRestoreState.Restarting);
            Assert.Equal(503, restarting.Status);
            Assert.Equal("15", restarting.RetryAfterSeconds);
            Assert.Equal(NodeRestoreGate.RestartingCode, JsonDocument.Parse(restarting.Body).RootElement.GetProperty("code").GetString());
        }
    }

    [Fact]
    public void A_completed_restore_exits_75_one_that_failed_part_way_exits_4_and_one_that_changed_nothing_does_not_exit()
    {
        Assert.Equal(75, NodeRestoreGate.ExitAfterRestore(0));
        Assert.Equal(4, NodeRestoreGate.ExitAfterRestore(4));
        Assert.Equal(4, NodeRestoreGate.ExitAfterRestore(6));
        Assert.Null(NodeRestoreGate.ExitAfterRestore(3));
        Assert.Null(NodeRestoreGate.ExitAfterRestore(75));
        // The statuses of the packaged unit: 75 is started again, 4 is not.
        var unit = File.ReadAllText(Path.Combine(Repo, "deploy", "modularca.service"));
        Assert.Contains("RestartPreventExitStatus=3 4", unit);
        Assert.Contains("Restart=always", unit);
    }

    [Fact]
    public void Work_is_counted_while_the_node_serves_and_refused_once_the_gate_is_closed()
    {
        var gate = new NodeRestoreGate();
        var ticket = gate.TryEnterWork();
        Assert.NotNull(ticket);
        Assert.Equal(1, gate.InFlight);
        ticket!.Dispose();
        ticket.Dispose();
        Assert.Equal(0, gate.InFlight);
        Assert.Null(gate.HoldReason);
    }

    [Fact]
    public async Task A_restore_waits_for_the_work_already_running_and_no_new_work_starts_meanwhile()
    {
        var gate = new NodeRestoreGate(drainTimeout: TimeSpan.FromSeconds(20));
        var inner = new FakeExclusion();
        var running = gate.TryEnterWork()!;

        var exclusion = gate.Around(inner);
        var taking = exclusion.TryTakeAsync("unused");
        await WaitUntilAsync(() => gate.State == NodeRestoreState.Restoring);
        Assert.False(taking.IsCompleted);
        Assert.Null(gate.TryEnterWork());
        Assert.NotNull(gate.HoldReason);

        running.Dispose();
        var attempt = await taking;
        Assert.NotNull(attempt.Hold);
        Assert.True(exclusion.Entered);
        Assert.Equal(NodeRestoreState.Restoring, gate.State);

        // A second restore of this node is refused at once, with nothing taken.
        var second = await gate.Around(inner).TryTakeAsync("unused");
        Assert.Null(second.Hold);
        Assert.Equal(GatedRestoreExclusion.AnotherRestoreHere, second.Refusal);
        Assert.Equal(1, inner.Taken);

        // It changed nothing: the node serves on, and the next restore may begin.
        await attempt.Hold!.DisposeAsync();
        exclusion.End(changed: false);
        Assert.Equal(NodeRestoreState.Serving, gate.State);
        using (var served = gate.TryEnterWork())
            Assert.NotNull(served);
        var third = gate.Around(new FakeExclusion());
        Assert.NotNull((await third.TryTakeAsync("unused")).Hold);
    }

    [Fact]
    public async Task A_restore_is_refused_with_the_lock_given_back_and_the_node_serving_when_running_work_does_not_end_in_time()
    {
        var gate = new NodeRestoreGate(drainTimeout: TimeSpan.FromMilliseconds(200));
        var inner = new FakeExclusion();
        var stuck = gate.TryEnterWork()!;

        var exclusion = gate.Around(inner);
        var attempt = await exclusion.TryTakeAsync("unused");

        Assert.Null(attempt.Hold);
        Assert.Equal(GatedRestoreExclusion.StillRunning(1, 0), attempt.Refusal);
        Assert.Equal(attempt.Refusal, exclusion.Refusal);
        Assert.False(exclusion.Entered);
        Assert.Equal(1, inner.Released);
        Assert.Equal(NodeRestoreState.Serving, gate.State);
        Assert.Equal(1, gate.InFlight);
        // The claim was given back: once the work has ended the next restore goes ahead.
        stuck.Dispose();
        Assert.NotNull((await gate.Around(new FakeExclusion()).TryTakeAsync("unused")).Hold);
    }

    [Fact]
    public async Task A_restore_the_lock_refuses_leaves_the_node_serving_and_passes_the_reason_on()
    {
        var gate = new NodeRestoreGate();
        var exclusion = gate.Around(new FakeExclusion { Refusal = RestoreLock.OtherNodeInUse });

        var attempt = await exclusion.TryTakeAsync("unused");

        Assert.Null(attempt.Hold);
        Assert.Equal(RestoreLock.OtherNodeInUse, exclusion.Refusal);
        exclusion.End(changed: false);
        Assert.Equal(NodeRestoreState.Serving, gate.State);
        Assert.NotNull((await gate.Around(new FakeExclusion()).TryTakeAsync("unused")).Hold);
    }

    [Fact]
    public async Task A_restore_that_changed_the_instance_closes_the_gate_for_good_and_ends_the_process_once_its_answer_is_sent()
    {
        var exits = new List<int>();
        var gate = new NodeRestoreGate(exit: exits.Add, responseWait: TimeSpan.FromSeconds(20), exitDelay: TimeSpan.FromMilliseconds(10));
        var exclusion = gate.Around(new FakeExclusion());
        var attempt = await exclusion.TryTakeAsync("unused");
        await attempt.Hold!.DisposeAsync();

        exclusion.End(changed: true);
        Assert.Equal(NodeRestoreState.Restarting, gate.State);
        Assert.Null(gate.TryEnterWork());
        Assert.Contains("restarting", gate.HoldReason);
        Assert.Null((await gate.Around(new FakeExclusion()).TryTakeAsync("unused")).Hold);

        var sent = new TaskCompletionSource();
        var exiting = gate.ExitAfter(sent.Task, NodeRestoreGate.RestartExitCode);
        Assert.Same(Task.CompletedTask, gate.ExitAfter(Task.CompletedTask, NodeRestoreGate.StopExitCode));
        await Task.Delay(100);
        Assert.Empty(exits);

        sent.SetResult();
        await exiting;
        Assert.Equal([75], exits);
    }

    [Fact]
    public async Task The_exit_goes_ahead_when_the_answer_is_never_reported_sent()
    {
        var exits = new List<int>();
        var gate = new NodeRestoreGate(exit: exits.Add, responseWait: TimeSpan.FromMilliseconds(50), exitDelay: TimeSpan.Zero);
        await gate.ExitAfter(new TaskCompletionSource().Task, NodeRestoreGate.StopExitCode);
        Assert.Equal([4], exits);
    }

    [Fact]
    public async Task A_restore_that_changed_the_instance_without_closing_the_gate_still_closes_it()
    {
        var gate = new NodeRestoreGate();
        var exclusion = gate.Around(new FakeExclusion { Refusal = "refused" });
        await exclusion.TryTakeAsync("unused");
        exclusion.End(changed: true);
        Assert.Equal(NodeRestoreState.Restarting, gate.State);
    }

    [Fact]
    public async Task No_backup_through_the_archiver_starts_while_a_restore_runs_here_and_a_restore_waits_for_one_that_runs()
    {
        var gate = new NodeRestoreGate(drainTimeout: TimeSpan.FromMilliseconds(200));
        var release = new TaskCompletionSource();
        var archiver = new RestoreGatedBackupArchiver(new SlowArchiver(release.Task), gate);

        var backup = archiver.CreateArchiveAsync("unused");
        Assert.Equal(1, gate.InFlight);
        Assert.Null((await gate.Around(new FakeExclusion()).TryTakeAsync("unused")).Hold);
        release.SetResult();
        Assert.Equal(0, await backup);
        Assert.Equal(0, gate.InFlight);

        var exclusion = gate.Around(new FakeExclusion());
        Assert.NotNull((await exclusion.TryTakeAsync("unused")).Hold);
        await Assert.ThrowsAsync<InvalidOperationException>(() => archiver.CreateArchiveAsync("unused"));
    }

    [Fact]
    public async Task The_scheduler_holds_every_job_while_the_gate_is_closed_and_a_cycle_holds_a_ticket_to_its_end()
    {
        var gate = new NodeRestoreGate();
        var services = new CountingProvider();
        var scheduler = new SchedulerService(services, new Silent(), new SystemConfig(),
            heldBecause: () => gate.HoldReason, enterWork: gate.TryEnterWork);
        var poll = typeof(SchedulerService).GetMethod("PollCycleAsync", BindingFlags.NonPublic | BindingFlags.Instance)!;

        // Serving: the cycle takes its ticket, goes on to its work, and gives the ticket back.
        services.OnAsk = () => Assert.Equal(1, gate.InFlight);
        await Assert.ThrowsAsync<InvalidOperationException>(() => (Task)poll.Invoke(scheduler, [CancellationToken.None])!);
        Assert.True(services.Asked > 0);
        Assert.Equal(0, gate.InFlight);

        // A restore runs here: the cycle reads nothing.
        var exclusion = gate.Around(new FakeExclusion());
        await exclusion.TryTakeAsync("unused");
        services.Asked = 0;
        await (Task)poll.Invoke(scheduler, [CancellationToken.None])!;
        Assert.Equal(0, services.Asked);

        // Without the hold, the ticket alone keeps a cycle out.
        var bare = new SchedulerService(services, new Silent(), new SystemConfig(), enterWork: gate.TryEnterWork);
        await (Task)poll.Invoke(bare, [CancellationToken.None])!;
        Assert.Equal(0, services.Asked);

        // And after a restore that changed the instance.
        exclusion.End(changed: true);
        await (Task)poll.Invoke(scheduler, [CancellationToken.None])!;
        Assert.Equal(0, services.Asked);
    }

    [Fact]
    public async Task The_health_check_says_restoring_and_unhealthy_while_a_restore_runs_here_and_restart_needed_after_it_changed_the_instance()
    {
        await using var servingLock = new ServingDatabaseLock("Host=unused.invalid;Database=app;Username=u", RestoreLock.NodeKey);
        var gate = new NodeRestoreGate();

        var (status, data) = await HealthAsync(servingLock, gate);
        Assert.Equal(HealthStatus.Healthy, status);
        Assert.Equal("not_taken", data.GetProperty("status").GetString());

        var exclusion = gate.Around(new FakeExclusion());
        await exclusion.TryTakeAsync("unused");
        (status, data) = await HealthAsync(servingLock, gate);
        Assert.Equal(HealthStatus.Unhealthy, status);
        Assert.Equal("restoring", data.GetProperty("status").GetString());
        Assert.True(data.GetProperty("scheduledJobsHeld").GetBoolean());

        exclusion.End(changed: true);
        (status, data) = await HealthAsync(servingLock, gate);
        Assert.Equal(HealthStatus.Unhealthy, status);
        Assert.Equal("restart_needed", data.GetProperty("status").GetString());

        servingLock.MarkRestartNeeded();
        Assert.Equal(ServingLockState.RestartNeeded, servingLock.State);
        Assert.NotNull(servingLock.HoldReason);
        (status, data) = await HealthAsync(servingLock, gate);
        Assert.Equal("restart_needed", data.GetProperty("status").GetString());
    }

    [Fact]
    public async Task While_the_gate_is_closed_the_health_answers_run_the_restore_locks_check_alone()
    {
        var gate = new NodeRestoreGate();
        var checksToRun = (Func<HealthCheckRegistration, bool>)ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.RestoreLockHealthCheck")
            .GetMethod("ChecksToRun", BindingFlags.Public | BindingFlags.Static)!.Invoke(null, [gate])!;
        var restoreLock = new HealthCheckRegistration("restore-lock", _ => null!, null, null);
        var database = new HealthCheckRegistration("modularca", _ => null!, null, null);

        Assert.True(checksToRun(restoreLock));
        Assert.True(checksToRun(database));
        await gate.Around(new FakeExclusion()).TryTakeAsync("unused");
        Assert.True(checksToRun(restoreLock));
        Assert.False(checksToRun(database));

        // /health/live, /health/ready and the hub's health.read use it, and the check is registered under that name.
        var startup = File.ReadAllText(Path.Combine(Repo, "ModularCA.API", "StartModularCA.cs"));
        Assert.Equal(2, CountOf(startup, "Predicate = ModularCA.API.HealthChecks.RestoreLockHealthCheck.ChecksToRun(restoreGate),"));
        Assert.Contains(".AddCheck<ModularCA.API.HealthChecks.RestoreLockHealthCheck>(\"restore-lock\")", startup);
        Assert.Contains("RestoreLockHealthCheck.ChecksToRun(restoreGate), cancellationToken)",
            File.ReadAllText(Path.Combine(Repo, "ModularCA.API", "Startup", "HubLocalConnection.cs")));
    }

    [Fact]
    public async Task The_middleware_answers_for_the_gate_and_counts_the_requests_it_lets_through()
    {
        var gate = new NodeRestoreGate();
        var seen = -1;
        RequestDelegate next = context => { seen = gate.InFlight; context.Response.StatusCode = 204; return Task.CompletedTask; };
        var type = ApiAssembly.TypeNamed("ModularCA.API.Middleware.RestoreGateMiddleware");
        var middleware = Activator.CreateInstance(type, next, gate)!;
        var invoke = type.GetMethod("InvokeAsync")!;

        async Task<HttpContext> SendAsync(string method, string path)
        {
            var context = new DefaultHttpContext();
            context.Request.Method = method;
            context.Request.Path = path;
            context.Response.Body = new MemoryStream();
            seen = -1;
            await (Task)invoke.Invoke(middleware, [context])!;
            return context;
        }

        var served = await SendAsync("GET", "/api/v1/admin/certificates");
        Assert.Equal(204, served.Response.StatusCode);
        Assert.Equal(1, seen);
        Assert.Equal(0, gate.InFlight);
        await SendAsync("POST", NodeRestoreGate.RestorePath);
        Assert.Equal(0, seen);

        await gate.Around(new FakeExclusion()).TryTakeAsync("unused");
        var refused = await SendAsync("GET", "/api/v1/admin/certificates");
        Assert.Equal(-1, seen);
        Assert.Equal(503, refused.Response.StatusCode);
        Assert.Equal("60", refused.Response.Headers.RetryAfter.ToString());
        Assert.Equal("no-store", refused.Response.Headers.CacheControl.ToString());
        Assert.Equal("application/problem+json", refused.Response.ContentType);
        refused.Response.Body.Position = 0;
        Assert.Equal(NodeRestoreGate.RestoringCode, JsonDocument.Parse(refused.Response.Body).RootElement.GetProperty("code").GetString());

        var ocsp = await SendAsync("POST", "/ocsp");
        Assert.Equal(200, ocsp.Response.StatusCode);
        Assert.Equal("application/ocsp-response", ocsp.Response.ContentType);

        var health = await SendAsync("GET", "/health");
        Assert.Equal(204, health.Response.StatusCode);
        Assert.Equal(0, seen);
    }

    [Fact]
    public void The_gate_sits_before_anything_that_reads_the_database_for_a_request_and_the_hub_and_run_now_go_through_it()
    {
        var startup = File.ReadAllText(Path.Combine(Repo, "ModularCA.API", "StartModularCA.cs"));
        var gate = startup.IndexOf("app.UseMiddleware<ModularCA.API.Middleware.RestoreGateMiddleware>();", StringComparison.Ordinal);
        Assert.True(gate > 0);
        Assert.InRange(startup.IndexOf("app.UseMiddleware<ModularCA.API.Middleware.SecurityHeadersMiddleware>();", StringComparison.Ordinal), 1, gate);
        foreach (var later in new[] { "RequestAuditMiddleware>", "MtlsMiddleware>", "app.UseStaticFiles(", "app.UseAuthentication();", "TokenRevocationMiddleware>", "app.MapControllers();" })
            Assert.True(startup.IndexOf(later, StringComparison.Ordinal) > gate, $"{later} runs before the restore gate.");
        Assert.Contains("new ModularCA.Core.Services.RestoreGatedBackupArchiver(", startup);
        Assert.Contains("HubLocalConnection.StartAsync(app, hubSocketPath!, instanceModeStore!, config, settingsPersistence, restoreGate);", startup);
        Assert.Contains("ModularCA.API.Startup.SchemaStartup.ExitProcess);", startup);
        Assert.Contains("restoreGate.SignerIsRemote = signerIsRemote;", startup);

        var hub = File.ReadAllText(Path.Combine(Repo, "ModularCA.API", "Startup", "HubLocalConnection.cs"));
        Assert.Contains("var operations = new RestoreGatedOperations(nodeOperations, restoreGate);", hub);
        Assert.Contains("GetService<NodeRestoreGate>()", File.ReadAllText(Path.Combine(Repo, "ModularCA.Core", "Services", "SchedulerJobRegistry.cs")));
    }

    private static async Task<(HealthStatus Status, JsonElement Data)> HealthAsync(ServingDatabaseLock servingLock, NodeRestoreGate gate)
    {
        var check = (IHealthCheck)Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.RestoreLockHealthCheck"), servingLock, gate)!;
        var result = await check.CheckHealthAsync(new HealthCheckContext());
        return (result.Status, JsonDocument.Parse(JsonSerializer.Serialize(result.Data["restoreLock"])).RootElement);
    }

    private static int CountOf(string text, string what)
    {
        var count = 0;
        for (var at = text.IndexOf(what, StringComparison.Ordinal); at >= 0; at = text.IndexOf(what, at + what.Length, StringComparison.Ordinal))
            count++;
        return count;
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (!condition())
        {
            Assert.True(waited.Elapsed < TimeSpan.FromSeconds(10), "the condition was not met in time");
            await Task.Delay(10);
        }
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("ModularCA.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    /// <summary>A restore lock that is granted, or refused with <see cref="Refusal"/>, and counts its holds.</summary>
    private sealed class FakeExclusion : IRestoreExclusion
    {
        public string? Refusal { get; init; }
        public int Taken { get; private set; }
        public int Released { get; private set; }

        public Task<RestoreExclusionAttempt> TryTakeAsync(string appConnectionString, CancellationToken cancellationToken = default)
        {
            if (Refusal != null)
                return Task.FromResult(new RestoreExclusionAttempt(null, Refusal));
            Taken++;
            return Task.FromResult(new RestoreExclusionAttempt(new Hold(this), null));
        }

        private sealed class Hold(FakeExclusion owner) : IRestoreExclusionHold
        {
            public Task<bool> StillHeldAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);
            public ValueTask DisposeAsync() { owner.Released++; return ValueTask.CompletedTask; }
        }
    }

    private sealed class SlowArchiver(Task release) : IBackupArchiver
    {
        public async Task<int> CreateArchiveAsync(string outputPath, CancellationToken cancellationToken = default)
        {
            await release;
            return 0;
        }
    }

    /// <summary>A provider that counts what it is asked for and throws, so a cycle that reaches its work stops there.</summary>
    private sealed class CountingProvider : IServiceProvider
    {
        public int Asked { get; set; }
        public Action? OnAsk { get; set; }

        public object? GetService(Type serviceType)
        {
            Asked++;
            OnAsk?.Invoke();
            throw new InvalidOperationException($"{serviceType.Name} was asked for.");
        }
    }

    private sealed class Silent : ILogger<SchedulerService>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => false;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) { }
    }
}
