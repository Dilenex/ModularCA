using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// How a <see cref="SingletonCronJob"/> catches up after downtime under each
/// <c>Scheduler.MissedRunPolicy</c>, what it records as its last and next run, and that it stays
/// on the cron grid through late polls, long runs, small clock steps, failures, shutdowns and an
/// upgrade from rows that held the scheduled slot in <c>LastRunUtc</c>. The scheduler polls every
/// 30 seconds; the tests drive <see cref="SingletonCronJob.TickAsync"/> on a fake clock the same way.
/// </summary>
public class SingletonCronJobMissedRunTests
{
    private const string Daily = "0 5 * * *";
    private const string FiveMinutes = "*/5 * * * *";
    private static readonly TimeSpan Poll = TimeSpan.FromSeconds(30);

    private sealed class Job(IServiceProvider sp, SystemConfig config, SchedulerJobRunner runner, TimeProvider time)
        : SingletonCronJob(sp, NullLogger.Instance, config, runner, time)
    {
        public string Cron = Daily;
        public readonly List<DateTime> Starts = [];
        public Func<CancellationToken, Task>? Body;
        public override string Name => "MissedRunTestJob";
        protected override string CronExpression => Cron;

        protected override async Task ExecuteAsync(CancellationToken cancellationToken)
        {
            Starts.Add(TimeProvider.GetUtcNow().UtcDateTime);
            if (Body != null)
                await Body(cancellationToken);
        }
    }

    private sealed class Harness
    {
        private readonly FixedTimeProvider _time;
        private readonly IServiceProvider _services;
        public readonly SystemConfig Config = new();
        public readonly SchedulerJobRunner Runner;
        public readonly Job Job;

        public Harness(string cron, string policy, DateTime start)
        {
            var dbName = $"missed-run-{Guid.NewGuid():N}";
            var services = new ServiceCollection();
            services.AddDbContext<ModularCADbContext>(o => o
                .UseInMemoryDatabase(dbName)
                .ConfigureWarnings(w => w.Ignore(InMemoryEventId.TransactionIgnoredWarning)));
            _services = services.BuildServiceProvider();
            _time = new FixedTimeProvider(new DateTimeOffset(start, TimeSpan.Zero));
            Config.Scheduler.MissedRunPolicy = policy;
            Runner = new SchedulerJobRunner(_services, NullLogger<SchedulerJobRunner>.Instance, Config, "test", _time);
            Job = new Job(_services, Config, Runner, _time) { Cron = cron };
        }

        public DateTime Now
        {
            get => _time.Now.UtcDateTime;
            set => _time.Now = new DateTimeOffset(DateTime.SpecifyKind(value, DateTimeKind.Utc), TimeSpan.Zero);
        }

        public int Runs => Job.Starts.Count;

        public Task TickAsync(CancellationToken cancellationToken = default) => Job.TickAsync(cancellationToken);

        /// <summary>Ticks at the current time, then <paramref name="count"/> - 1 more times a poll apart; returns the runs it caused.</summary>
        public async Task<int> PollAsync(int count)
        {
            var before = Runs;
            for (var i = 0; i < count; i++)
            {
                if (i > 0) Now += Poll;
                await TickAsync();
            }
            return Runs - before;
        }

        public async Task<SchedulerJobStateEntity?> StateAsync()
        {
            await using var scope = _services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            return await db.SchedulerJobStates.AsNoTracking().FirstOrDefaultAsync(s => s.JobName == Job.Name);
        }

        public async Task SeedAsync(DateTime? lastRun, DateTime? nextRun)
        {
            await using var scope = _services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            db.SchedulerJobStates.Add(new SchedulerJobStateEntity
            {
                JobName = Job.Name, LastRunUtc = lastRun, NextRunUtc = nextRun, LastResult = "success",
            });
            await db.SaveChangesAsync();
        }
    }

    private static DateTime At(int day, int hour, int minute, int second = 0)
        => new(2026, 4, day, hour, minute, second, DateTimeKind.Utc);

    /// <summary>A harness whose job last ran on time at 2026-04-01 05:00 (both crons have that slot).</summary>
    private static async Task<Harness> RanOnTimeAsync(string cron, string policy)
    {
        var h = new Harness(cron, policy, At(1, 5, 0, 20));
        await h.TickAsync();
        Assert.Equal(1, h.Runs);
        return h;
    }

    // ---- Ten days down ------------------------------------------------------------------

    [Fact]
    public async Task Daily_job_after_ten_days_down_RunOnce_runs_once_then_on_its_schedule()
    {
        var h = await RanOnTimeAsync(Daily, "RunOnce");
        h.Now = At(11, 7, 0, 10);

        Assert.Equal(1, await h.PollAsync(20));
        Assert.Equal(At(11, 7, 0, 10), h.Job.Starts[^1]);
        var state = await h.StateAsync();
        Assert.Equal(At(11, 7, 0, 10), state!.LastRunUtc);
        Assert.Equal(At(12, 5, 0), state.NextRunUtc);

        h.Now = At(12, 4, 59, 50);
        Assert.Equal(0, await h.PollAsync(1));
        h.Now = At(12, 5, 0, 10);
        Assert.Equal(1, await h.PollAsync(4));
        Assert.Equal(At(12, 5, 0, 10), h.Job.Starts[^1]);
    }

    [Fact]
    public async Task Daily_job_after_ten_days_down_SkipMissed_runs_none_and_waits_for_the_next_slot()
    {
        var h = await RanOnTimeAsync(Daily, "SkipMissed");
        h.Now = At(11, 7, 0, 10);

        Assert.Equal(0, await h.PollAsync(20));
        Assert.Equal(At(1, 5, 0, 20), (await h.StateAsync())!.LastRunUtc);

        h.Now = At(12, 5, 0, 10);
        Assert.Equal(1, await h.PollAsync(4));
        Assert.Equal(At(12, 5, 0, 10), (await h.StateAsync())!.LastRunUtc);
        Assert.Equal(At(13, 5, 0), (await h.StateAsync())!.NextRunUtc);
    }

    [Fact]
    public async Task Daily_job_after_ten_days_down_RunAll_replays_every_missed_slot_once()
    {
        var h = await RanOnTimeAsync(Daily, "RunAll");
        h.Now = At(11, 7, 0, 10);

        Assert.Equal(10, await h.PollAsync(20));
        var state = await h.StateAsync();
        Assert.Equal(At(12, 5, 0), state!.NextRunUtc);
        Assert.Equal(h.Job.Starts[^1], state.LastRunUtc);

        h.Now = At(12, 5, 0, 10);
        Assert.Equal(1, await h.PollAsync(4));
    }

    [Fact]
    public async Task Five_minute_job_after_ten_days_down_RunOnce_runs_once_then_on_its_schedule()
    {
        var h = await RanOnTimeAsync(FiveMinutes, "RunOnce");
        h.Now = At(11, 7, 2, 10);

        Assert.Equal(1, await h.PollAsync(5)); // 07:02:10 .. 07:04:10
        var state = await h.StateAsync();
        Assert.Equal(At(11, 7, 2, 10), state!.LastRunUtc);
        Assert.Equal(At(11, 7, 5), state.NextRunUtc);

        h.Now = At(11, 7, 4, 40);
        Assert.Equal(1, await h.PollAsync(11)); // 07:04:40 .. 07:09:40
        Assert.Equal(At(11, 7, 5, 10), h.Job.Starts[^1]);
        Assert.Equal(At(11, 7, 10), (await h.StateAsync())!.NextRunUtc);
    }

    [Fact]
    public async Task Five_minute_job_after_ten_days_down_SkipMissed_runs_the_latest_slot_only_when_it_is_recent()
    {
        var h = await RanOnTimeAsync(FiveMinutes, "SkipMissed");
        h.Now = At(11, 7, 2, 10);

        // 07:00 fell due 2 minutes before the first poll: seen late, not missed. The 2,879 before it are missed.
        Assert.Equal(1, await h.PollAsync(5));
        Assert.Equal(At(11, 7, 2, 10), h.Job.Starts[^1]);
        Assert.Equal(At(11, 7, 5), (await h.StateAsync())!.NextRunUtc);
    }

    [Fact]
    public async Task Five_minute_job_after_ten_days_down_RunAll_replays_one_slot_per_poll()
    {
        var h = await RanOnTimeAsync(FiveMinutes, "RunAll");
        h.Now = At(11, 7, 2, 10);

        Assert.Equal(20, await h.PollAsync(20));
        var state = await h.StateAsync();
        // 2026-04-01 05:00 ran; the twentieth replay is 05:00 + 20 × 5 min, and the next one is owed.
        Assert.Equal(At(1, 6, 45), state!.NextRunUtc);
        Assert.Equal(h.Now, state.LastRunUtc);
    }

    // ---- What LastRunUtc and NextRunUtc record ---------------------------------------------

    [Theory]
    [InlineData("SkipMissed")]
    [InlineData("RunOnce")]
    [InlineData("RunAll")]
    public async Task LastRunUtc_is_when_the_run_started_not_the_slot_or_the_end(string policy)
    {
        var h = await RanOnTimeAsync(Daily, policy);
        h.Job.Body = _ => { h.Now += TimeSpan.FromMinutes(3); return Task.CompletedTask; };
        h.Now = At(2, 5, 0, 40);

        await h.TickAsync();

        var state = await h.StateAsync();
        Assert.Equal(At(2, 5, 0, 40), state!.LastRunUtc);
        Assert.Equal(At(3, 5, 0), state.NextRunUtc);
    }

    [Theory]
    [InlineData("SkipMissed")]
    [InlineData("RunOnce")]
    [InlineData("RunAll")]
    public async Task Late_polls_over_a_day_run_every_slot_once_on_the_grid(string policy)
    {
        var h = await RanOnTimeAsync(FiveMinutes, policy);
        var poll = TimeSpan.FromSeconds(47);
        var end = At(2, 5, 0, 20);
        while (h.Now < end)
        {
            h.Now += poll;
            await h.TickAsync();
            var next = (await h.StateAsync())!.NextRunUtc!.Value;
            Assert.True(next > h.Now);
            Assert.Equal(0, next.Minute % 5);
            Assert.Equal(0, next.Second);
        }

        Assert.Equal(1 + 288, h.Runs);
        for (var i = 1; i < h.Runs; i++)
        {
            var slot = At(1, 5, 0).AddMinutes(5 * i);
            Assert.InRange(h.Job.Starts[i], slot, slot + poll);
        }
    }

    [Theory]
    [InlineData("SkipMissed")]
    [InlineData("RunOnce")]
    [InlineData("RunAll")]
    public async Task A_run_longer_than_the_interval_does_not_cost_the_next_slot(string policy)
    {
        var h = await RanOnTimeAsync(FiveMinutes, policy);
        h.Job.Body = _ => { h.Now += TimeSpan.FromMinutes(6); return Task.CompletedTask; };
        h.Now = At(1, 5, 5, 10);
        await h.TickAsync(); // runs the 05:05 slot until 05:11:10, past 05:10
        h.Job.Body = null;

        h.Now += Poll;
        await h.TickAsync();

        Assert.Equal(3, h.Runs);
        Assert.Equal(At(1, 5, 11, 40), h.Job.Starts[^1]);
        Assert.Equal(At(1, 5, 15), (await h.StateAsync())!.NextRunUtc);
    }

    // ---- Clock steps ---------------------------------------------------------------------

    [Theory]
    [InlineData("SkipMissed")]
    [InlineData("RunOnce")]
    [InlineData("RunAll")]
    public async Task A_small_step_back_after_a_run_does_not_run_the_slot_again(string policy)
    {
        var h = await RanOnTimeAsync(Daily, policy);
        h.Now = At(2, 5, 0, 10);
        await h.TickAsync();
        Assert.Equal(2, h.Runs);

        h.Now = At(2, 4, 58, 30);
        Assert.Equal(0, await h.PollAsync(10)); // 04:58:30 .. 05:03:00
    }

    [Theory]
    [InlineData("SkipMissed")]
    [InlineData("RunOnce")]
    [InlineData("RunAll")]
    public async Task A_small_step_forward_over_a_slot_runs_it_once(string policy)
    {
        var h = await RanOnTimeAsync(Daily, policy);
        h.Now = At(2, 4, 58, 0);
        Assert.Equal(0, await h.PollAsync(1));

        h.Now = At(2, 5, 3, 0);
        Assert.Equal(1, await h.PollAsync(10));
        Assert.Equal(At(3, 5, 0), (await h.StateAsync())!.NextRunUtc);
    }

    // ---- Failure and shutdown --------------------------------------------------------------

    [Fact]
    public async Task A_failed_run_is_recorded_with_its_start_and_waits_for_the_next_slot()
    {
        var h = await RanOnTimeAsync(Daily, "RunOnce");
        h.Job.Body = _ => throw new InvalidOperationException("boom");
        h.Now = At(2, 5, 0, 30);
        await h.TickAsync();
        h.Job.Body = null;

        var state = await h.StateAsync();
        Assert.Equal("failed", state!.LastResult);
        Assert.Equal(At(2, 5, 0, 30), state.LastRunUtc);
        Assert.Equal(At(3, 5, 0), state.NextRunUtc);
        Assert.Equal(1, state.ConsecutiveFailureCount);

        h.Now += Poll;
        Assert.Equal(0, await h.PollAsync(10));
        h.Now = At(3, 5, 0, 30);
        Assert.Equal(1, await h.PollAsync(1));
    }

    [Fact]
    public async Task A_run_cancelled_by_shutdown_records_nothing_and_runs_again_after_the_start()
    {
        var h = await RanOnTimeAsync(Daily, "RunOnce");
        using var stopping = new CancellationTokenSource();
        h.Job.Body = ct => { stopping.Cancel(); ct.ThrowIfCancellationRequested(); return Task.CompletedTask; };
        h.Now = At(2, 5, 0, 30);
        await h.TickAsync(stopping.Token);
        h.Job.Body = null;

        var state = await h.StateAsync();
        Assert.Equal(At(1, 5, 0, 20), state!.LastRunUtc);
        Assert.Equal("success", state.LastResult);

        h.Now = At(2, 5, 2, 0);
        Assert.Equal(1, await h.PollAsync(4));
        Assert.Equal(At(2, 5, 2, 0), (await h.StateAsync())!.LastRunUtc);
    }

    // ---- First install, upgrade, manual runs, cron changes ---------------------------------

    [Fact]
    public async Task SkipMissed_with_no_history_runs_at_the_next_slot()
    {
        var h = new Harness(Daily, "SkipMissed", At(1, 7, 0));
        Assert.Equal(0, await h.PollAsync(10));
        Assert.Null(await h.StateAsync());

        h.Now = At(2, 5, 0, 20);
        Assert.Equal(1, await h.PollAsync(4));
        Assert.Equal(At(2, 5, 0, 20), (await h.StateAsync())!.LastRunUtc);
    }

    [Fact]
    public async Task Upgrade_from_a_slot_valued_row_in_the_middle_of_a_catch_up_runs_once()
    {
        // As 0.4.7-dev.1.8 left it: catching up one slot per poll after a night down.
        var h = new Harness(FiveMinutes, "RunOnce", At(2, 0, 22, 10));
        await h.SeedAsync(lastRun: At(1, 20, 40), nextRun: At(2, 0, 25));

        Assert.Equal(1, await h.PollAsync(5)); // 00:22:10 .. 00:24:10
        var state = await h.StateAsync();
        Assert.Equal(At(2, 0, 22, 10), state!.LastRunUtc);
        Assert.Equal(At(2, 0, 25), state.NextRunUtc);

        h.Now = At(2, 0, 25, 10);
        Assert.Equal(1, await h.PollAsync(4));
    }

    [Fact]
    public async Task Upgrade_from_a_slot_valued_row_that_is_not_due_waits_for_its_slot()
    {
        var h = new Harness(Daily, "RunOnce", At(2, 3, 0));
        await h.SeedAsync(lastRun: At(1, 5, 0), nextRun: At(2, 5, 0));

        Assert.Equal(0, await h.PollAsync(10));
        h.Now = At(2, 5, 0, 30);
        Assert.Equal(1, await h.PollAsync(4));
        Assert.Equal(At(2, 5, 0, 30), (await h.StateAsync())!.LastRunUtc);
    }

    [Fact]
    public async Task A_manual_run_just_before_the_poll_does_not_take_the_scheduled_run()
    {
        var h = await RanOnTimeAsync(Daily, "RunOnce");
        h.Now = At(2, 5, 0, 5);
        await h.Runner.RunAsync(h.Job.Name, _ => Task.CompletedTask, CancellationToken.None);
        Assert.Equal(At(2, 5, 0, 5), (await h.StateAsync())!.LastRunUtc);

        h.Now = At(2, 5, 0, 20);
        Assert.Equal(1, await h.PollAsync(4));
    }

    [Fact]
    public async Task A_cron_moved_earlier_in_the_day_takes_effect_the_next_day()
    {
        var h = await RanOnTimeAsync(Daily, "RunOnce");
        h.Job.Cron = "0 3 * * *";

        h.Now = At(2, 3, 0, 20);
        Assert.Equal(1, await h.PollAsync(4));
        Assert.Equal(At(3, 3, 0), (await h.StateAsync())!.NextRunUtc);
    }
}
