using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using NCrontab;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// Tests for <see cref="SingletonCronJob.DueOccurrence"/> and <see cref="SingletonCronJob.NextRun"/>.
/// The occurrence a job owes is always a point of the cron grid, whatever time its last run
/// started: deriving the schedule from a wall-clock run time instead would let a late or long
/// run move every following run off the grid ("X time after the last run" instead of "at the
/// next 05:00 UTC").
/// </summary>
public class SingletonCronJobAnchorTests
{
    private static readonly CrontabSchedule Daily = CrontabSchedule.TryParse("0 5 * * *")!; // daily at 05:00 UTC

    private static DateTime At(int day, int hour, int minute, int second = 0)
        => new(2026, 4, day, hour, minute, second, DateTimeKind.Utc);

    [Fact]
    public void A_job_with_no_history_owes_nothing()
    {
        Assert.Null(SingletonCronJob.DueOccurrence(Daily, null));
        Assert.Null(SingletonCronJob.DueOccurrence(Daily, new SchedulerJobStateEntity { JobName = "j" }));
    }

    [Fact]
    public void A_run_that_started_late_owes_the_next_grid_point()
    {
        var state = new SchedulerJobStateEntity { JobName = "j", LastRunUtc = At(26, 7, 30, 15), NextRunUtc = At(27, 5, 0) };

        Assert.Equal(At(27, 5, 0), SingletonCronJob.DueOccurrence(Daily, state));
    }

    [Fact]
    public void A_stored_next_run_older_than_the_last_run_is_still_owed()
    {
        // RunAll catching up: the last run started today, and yesterday's occurrence is still owed.
        var state = new SchedulerJobStateEntity { JobName = "j", LastRunUtc = At(26, 7, 0), NextRunUtc = At(25, 5, 0) };

        Assert.Equal(At(25, 5, 0), SingletonCronJob.DueOccurrence(Daily, state));
    }

    [Fact]
    public void A_slot_valued_row_from_an_earlier_version_owes_the_occurrence_after_that_slot()
    {
        var state = new SchedulerJobStateEntity { JobName = "j", LastRunUtc = At(20, 5, 0), NextRunUtc = At(26, 5, 0) };

        Assert.Equal(At(21, 5, 0), SingletonCronJob.DueOccurrence(Daily, state));
    }

    [Fact]
    public void A_stored_next_run_off_the_current_grid_moves_to_the_next_grid_point()
    {
        // The cron was every five minutes when the row was written.
        var state = new SchedulerJobStateEntity { JobName = "j", NextRunUtc = At(26, 5, 5) };

        Assert.Equal(At(27, 5, 0), SingletonCronJob.DueOccurrence(Daily, state));
    }

    [Fact]
    public void NextRun_shows_the_owed_occurrence_and_skips_what_SkipMissed_will_not_run()
    {
        var state = new SchedulerJobStateEntity { JobName = "j", LastRunUtc = At(20, 5, 0, 20), NextRunUtc = At(21, 5, 0) };
        var now = At(26, 7, 0);
        var config = new SystemConfig();

        config.Scheduler.MissedRunPolicy = "RunOnce";
        Assert.Equal(At(21, 5, 0), SingletonCronJob.NextRun(Daily, state, now, config));

        config.Scheduler.MissedRunPolicy = "SkipMissed";
        Assert.Equal(At(27, 5, 0), SingletonCronJob.NextRun(Daily, state, now, config));
        Assert.Equal(At(27, 5, 0), SingletonCronJob.NextRun(Daily, null, now, config));
    }
}
