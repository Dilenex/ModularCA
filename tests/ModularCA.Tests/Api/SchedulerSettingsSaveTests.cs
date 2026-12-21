using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Settings;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The scheduler's saves follow the rule every settings save follows: they take the settings gate
/// before changing anything, and a save that is refused or fails puts back what the request
/// changed, and only that, so the running scheduler never keeps a schedule, a switch, a timeout or
/// a scheduler-wide value that was not saved.
/// </summary>
public sealed class SchedulerSettingsSaveTests
{
    private const string Controller = "ModularCA.API.Controllers.v1.Admin.AdminSchedulerController";
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>The scheduler controller over <paramref name="config"/>, its request carrying <paramref name="services"/>.</summary>
    private static object Scheduler(SystemConfig config, IServiceProvider services)
    {
        var type = ApiAssembly.TypeNamed(Controller);
        var registry = new SchedulerJobRegistry(new ServiceCollection().BuildServiceProvider(), NullLogger<SchedulerJobRegistry>.Instance, config);
        var logger = Activator.CreateInstance(typeof(NullLogger<>).MakeGenericType(type))!;
        var actor = Guid.NewGuid();
        var controller = Activator.CreateInstance(type, config, registry, null, services, new RecordingAuditService(), new CurrentUserStub(actor), logger, null, null)!;
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
            RequestServices = services,
        };
        type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static async Task<IActionResult> Call(object controller, string method, params object?[] args)
        => await (Task<IActionResult>)controller.GetType().GetMethod(method)!.Invoke(controller, args)!;

    private static int? Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    private static object Body(string typeName, params (string Name, object? Value)[] props)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + typeName))!;
        foreach (var (name, value) in props)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    [Fact]
    public async Task A_failed_job_schedule_save_puts_back_the_schedule_and_the_timeout()
    {
        var config = new SystemConfig();
        var schedule = config.Audit.Retention.Schedule;
        var timeout = config.Scheduler.JobTimeouts["AuditRetention"];

        var failed = await Call(Scheduler(config, SettingsSaving.Unwritable(config)), "UpdateJob", "AuditRetention",
            Body("UpdateSchedulerJobRequest", ("CronExpression", "5 4 * * *"), ("TimeoutSeconds", (int?)(timeout + 60))));

        Assert.Equal(500, Status(failed));
        Assert.Equal(schedule, config.Audit.Retention.Schedule);
        Assert.Equal(timeout, config.Scheduler.JobTimeouts["AuditRetention"]);
    }

    [Fact]
    public async Task A_failed_job_switch_save_puts_back_every_setting_the_switch_moved()
    {
        var config = new SystemConfig();
        config.Backup.Enabled = true;
        config.Backup.CreateOnSchedule = true;
        config.Backup.VerifyOnSchedule = false;

        var failed = await Call(Scheduler(config, SettingsSaving.Unwritable(config)), "UpdateJobEnabled", "BackupCreation",
            Body("UpdateSchedulerJobEnabledRequest", ("Enabled", false)));

        Assert.Equal(500, Status(failed));
        Assert.True(config.Backup.Enabled);
        Assert.True(config.Backup.CreateOnSchedule);
        Assert.False(config.Backup.VerifyOnSchedule);
    }

    [Fact]
    public async Task A_failed_scheduler_wide_save_puts_back_its_values()
    {
        var config = new SystemConfig();
        var lease = config.Scheduler.LeaseTtlSeconds;
        var policy = config.Scheduler.MissedRunPolicy;

        var failed = await Call(Scheduler(config, SettingsSaving.Unwritable(config)), "UpdateConfig",
            Body("UpdateSchedulerConfigRequest", ("LeaseTtlSeconds", (int?)(lease + 30)), ("MissedRunPolicy", "RunAll")));

        Assert.Equal(500, Status(failed));
        Assert.Equal(lease, config.Scheduler.LeaseTtlSeconds);
        Assert.Equal(policy, config.Scheduler.MissedRunPolicy);
    }

    [Fact]
    public async Task A_saved_change_stands()
    {
        var config = new SystemConfig();
        var services = SettingsSaving.Writable(config);

        Assert.Equal(200, Status(await Call(Scheduler(config, services), "UpdateJob", "AuditRetention",
            Body("UpdateSchedulerJobRequest", ("CronExpression", "5 4 * * *"), ("TimeoutSeconds", (int?)900)))));
        Assert.Equal(200, Status(await Call(Scheduler(config, services), "UpdateJobEnabled", "AutoRenewal",
            Body("UpdateSchedulerJobEnabledRequest", ("Enabled", !config.AutoRenewal.Enabled)))));
        var renewal = config.AutoRenewal.Enabled;
        Assert.Equal(200, Status(await Call(Scheduler(config, services), "UpdateConfig",
            Body("UpdateSchedulerConfigRequest", ("ConsecutiveFailureAlertThreshold", (int?)7)))));

        Assert.Equal("5 4 * * *", config.Audit.Retention.Schedule);
        Assert.Equal(900, config.Scheduler.JobTimeouts["AuditRetention"]);
        Assert.Equal(renewal, config.AutoRenewal.Enabled);
        Assert.Equal(7, config.Scheduler.ConsecutiveFailureAlertThreshold);
    }

    /// <summary>
    /// A scheduler save waits for the settings gate before it changes anything; when it then
    /// fails, it puts back its own change and leaves a value another writer set while it waited.
    /// </summary>
    [Fact]
    public async Task A_scheduler_save_waits_its_turn_and_a_failed_one_puts_back_only_its_own_change()
    {
        var config = new SystemConfig();
        var services = SettingsSaving.Unwritable(config);
        var persistence = services.GetRequiredService<SettingsPersistence>();
        var schedule = config.AutoRenewal.Schedule;

        Task<IActionResult> save;
        await using (await persistence.HoldAsync(null))
        {
            save = Call(Scheduler(config, services), "UpdateJob", "AutoRenewal", Body("UpdateSchedulerJobRequest", ("CronExpression", "7 3 * * *")));
            await Task.Delay(300);
            Assert.False(save.IsCompleted);
            Assert.Equal(schedule, config.AutoRenewal.Schedule);
            config.Email.FromName = "set meanwhile";
        }

        Assert.Equal(500, Status(await save));
        Assert.Equal(schedule, config.AutoRenewal.Schedule);
        Assert.Equal("set meanwhile", config.Email.FromName);
    }

    [Fact]
    public async Task A_refused_job_change_changes_nothing()
    {
        var config = new SystemConfig();
        var timeouts = config.Scheduler.JobTimeouts.ToDictionary(kv => kv.Key, kv => kv.Value);

        Assert.Equal(400, Status(await Call(Scheduler(config, SettingsSaving.Writable(config)), "UpdateJobEnabled", "AcmeCleanup",
            Body("UpdateSchedulerJobEnabledRequest", ("Enabled", false)))));
        Assert.Equal(400, Status(await Call(Scheduler(config, SettingsSaving.Writable(config)), "UpdateJob", "AutoRenewal",
            Body("UpdateSchedulerJobRequest", ("CronExpression", "not a cron"), ("TimeoutSeconds", (int?)900)))));

        Assert.Equal(timeouts, config.Scheduler.JobTimeouts.ToDictionary(kv => kv.Key, kv => kv.Value));
    }
}
