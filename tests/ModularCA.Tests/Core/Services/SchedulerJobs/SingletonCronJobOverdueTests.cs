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
using NCrontab;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// When the Schedules page calls a job overdue (<see cref="SingletonCronJob.OverdueSince"/>): the
/// first occurrence after its last real start fell due longer ago than the grace, which covers the
/// poll, a lease handover, a job ahead in the cycle and the job's own run. And how one job waits
/// for another: Backup verification follows Backup creation on their shared schedule.
/// </summary>
public class SingletonCronJobOverdueTests
{
    private static readonly CrontabSchedule Daily = CrontabSchedule.Parse("0 2 * * *");
    private static DateTime At(int day, int hour, int minute = 0, int second = 0) => new(2026, 12, day, hour, minute, second, DateTimeKind.Utc);

    [Fact]
    public void The_grace_is_the_skip_grace_and_the_job_timeout()
    {
        var config = new SystemConfig();
        Assert.Equal(SingletonCronJob.SkipMissedGrace(config) + TimeSpan.FromSeconds(600), SingletonCronJob.OverdueGrace(config, 600));
        Assert.Equal(SingletonCronJob.SkipMissedGrace(config), SingletonCronJob.OverdueGrace(config, -5));
    }

    [Fact]
    public void A_job_that_has_never_started_is_not_overdue()
    {
        Assert.Null(SingletonCronJob.OverdueSince(Daily, null, At(16, 12), TimeSpan.FromMinutes(30)));
        Assert.Null(SingletonCronJob.OverdueSince(Daily, new SchedulerJobStateEntity { JobName = "x", NextRunUtc = At(10, 2) }, At(16, 12), TimeSpan.FromMinutes(30)));
    }

    [Fact]
    public void A_job_is_overdue_only_once_the_grace_after_its_next_occurrence_has_passed()
    {
        var state = new SchedulerJobStateEntity { JobName = "x", LastRunUtc = At(15, 2, 0, 5), NextRunUtc = At(16, 2) };
        var grace = TimeSpan.FromMinutes(30);

        Assert.Null(SingletonCronJob.OverdueSince(Daily, state, At(16, 1), grace));
        Assert.Null(SingletonCronJob.OverdueSince(Daily, state, At(16, 2, 20), grace));
        Assert.Null(SingletonCronJob.OverdueSince(Daily, state, At(16, 2, 30), grace));
        Assert.Equal(At(16, 2), SingletonCronJob.OverdueSince(Daily, state, At(16, 2, 31), grace));
        Assert.Equal(DateTimeKind.Utc, SingletonCronJob.OverdueSince(Daily, state, At(16, 12), grace)!.Value.Kind);
    }

    [Fact]
    public void Overdue_is_read_from_the_last_real_start_not_the_stored_next_run()
    {
        // A manual run at 10:00 on the 16th covers nothing of the grid but is a real start: the
        // job is due again at 02:00 on the 17th.
        var state = new SchedulerJobStateEntity { JobName = "x", LastRunUtc = At(16, 10), NextRunUtc = At(16, 2) };
        Assert.Null(SingletonCronJob.OverdueSince(Daily, state, At(16, 12), TimeSpan.FromMinutes(30)));
        Assert.Equal(At(17, 2), SingletonCronJob.OverdueSince(Daily, state, At(17, 3), TimeSpan.FromMinutes(30)));
    }

    private sealed class WaitingJob(IServiceProvider sp, SystemConfig config, SchedulerJobRunner runner, TimeProvider time)
        : SingletonCronJob(sp, NullLogger.Instance, config, runner, time)
    {
        public bool Wait = true;
        public int Runs;
        public override string Name => "WaitingTestJob";
        protected override string CronExpression => "0 2 * * *";
        protected override Task<bool> WaitsForAnotherJobAsync(DateTime now, CancellationToken cancellationToken) => Task.FromResult(Wait);

        protected override Task ExecuteAsync(CancellationToken cancellationToken)
        {
            Runs++;
            return Task.CompletedTask;
        }
    }

    private static IServiceProvider Services()
    {
        var dbName = $"overdue-{Guid.NewGuid():N}";
        var services = new ServiceCollection();
        services.AddDbContext<ModularCADbContext>(o => o
            .UseInMemoryDatabase(dbName)
            .ConfigureWarnings(w => w.Ignore(InMemoryEventId.TransactionIgnoredWarning)));
        return services.BuildServiceProvider();
    }

    private static SchedulerJobStateEntity? State(IServiceProvider services, string name)
    {
        using var scope = services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<ModularCADbContext>().SchedulerJobStates.AsNoTracking().FirstOrDefault(s => s.JobName == name);
    }

    [Fact]
    public async Task A_job_that_waits_does_not_run_and_writes_nothing_then_runs_when_it_no_longer_waits()
    {
        var services = Services();
        var time = new FixedTimeProvider(new DateTimeOffset(At(16, 2, 0, 10)));
        var config = new SystemConfig();
        var job = new WaitingJob(services, config, new SchedulerJobRunner(services, NullLogger<SchedulerJobRunner>.Instance, config, "test", time), time);

        await job.TickAsync(CancellationToken.None);
        Assert.Equal(0, job.Runs);
        Assert.Null(State(services, job.Name));

        job.Wait = false;
        time.Now = time.Now.AddSeconds(30);
        await job.TickAsync(CancellationToken.None);
        Assert.Equal(1, job.Runs);
        Assert.NotNull(State(services, job.Name)?.LastRunUtc);
    }

    private sealed class Verification(IServiceProvider sp, SystemConfig config, SchedulerJobRunner runner)
        : BackupVerificationJob(sp, config, new RecordingAlertService(), NullLogger<BackupVerificationJob>.Instance, runner)
    {
        public Task<bool> Waits(DateTime now) => WaitsForAnotherJobAsync(now, CancellationToken.None);
    }

    private static void Seed(IServiceProvider services, SchedulerJobStateEntity state)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        db.SchedulerJobStates.Add(state);
        db.SaveChanges();
    }

    [Fact]
    public async Task Backup_verification_waits_while_the_backup_on_its_schedule_is_still_owed()
    {
        var services = Services();
        var config = new SystemConfig();
        var verification = new Verification(services, config, new SchedulerJobRunner(services, NullLogger<SchedulerJobRunner>.Instance, config, "test"));
        var now = At(16, 2, 0, 10);

        // No backup has ever run: the next tick of Backup creation runs one, so verification waits.
        Assert.True(await verification.Waits(now));

        // Yesterday's backup ran; today's falls due at 02:00 and has not run yet.
        Seed(services, new SchedulerJobStateEntity { JobName = BackupCreationJob.JobName, LastRunUtc = At(15, 2, 0, 5), NextRunUtc = At(16, 2), LastResult = "success" });
        Assert.True(await verification.Waits(now));
        Assert.False(await verification.Waits(At(16, 1, 59)));
    }

    [Theory]
    [InlineData("success")]
    [InlineData("failed")]
    public async Task Backup_verification_runs_once_the_backup_has_run_whatever_its_result(string result)
    {
        var services = Services();
        var config = new SystemConfig();
        var verification = new Verification(services, config, new SchedulerJobRunner(services, NullLogger<SchedulerJobRunner>.Instance, config, "test"));
        Seed(services, new SchedulerJobStateEntity { JobName = BackupCreationJob.JobName, LastRunUtc = At(16, 2, 0, 5), NextRunUtc = At(17, 2), LastResult = result });

        Assert.False(await verification.Waits(At(16, 2, 0, 40)));
    }

    [Fact]
    public async Task Backup_verification_waits_for_nothing_when_backups_are_not_created_on_schedule()
    {
        var services = Services();
        var config = new SystemConfig();
        config.Backup.CreateOnSchedule = false;
        var verification = new Verification(services, config, new SchedulerJobRunner(services, NullLogger<SchedulerJobRunner>.Instance, config, "test"));

        Assert.False(await verification.Waits(At(16, 2, 0, 10)));
    }

    [Fact]
    public async Task Under_skip_missed_a_skipped_backup_holds_nothing_up()
    {
        var services = Services();
        var config = new SystemConfig();
        config.Scheduler.MissedRunPolicy = "SkipMissed";
        var verification = new Verification(services, config, new SchedulerJobRunner(services, NullLogger<SchedulerJobRunner>.Instance, config, "test"));
        Seed(services, new SchedulerJobStateEntity { JobName = BackupCreationJob.JobName, LastRunUtc = At(10, 2), NextRunUtc = At(11, 2), LastResult = "success" });

        // The backup owes the 11th, long past: SkipMissed skips it and waits for the 17th.
        Assert.False(await verification.Waits(At(16, 12)));
    }
}
