using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Every area of the IP access lists falls back to the System catch-all when it has no enabled
/// rule of its own. Before 0.4.7 the Admin, Auth (sign-in), Setup and Public areas skipped the
/// catch-all, so disabling one of their rules let every address in. A request is still let in
/// when no enabled rule covers it at all, the catch-all included. Also the startup warning that
/// names the admin, setup and catch-all areas open to every address.
/// </summary>
public class WhitelistAreaFallbackTests
{
    private static readonly IPAddress Lan = WhitelistLockoutTests.Lan;
    private static readonly IPAddress Outside = WhitelistLockoutTests.Outside;
    private static readonly IPAddress OutsideV6 = WhitelistLockoutTests.OutsideV6;

    /// <summary>The four areas that used to skip the catch-all: a path in each, and its scope.</summary>
    public static TheoryData<string, WhitelistScope> Areas() => new()
    {
        { "/admin/", WhitelistScope.Admin },
        { "/api/v1/admin/whitelists", WhitelistScope.Admin },
        { "/api/v1/auth/login", WhitelistScope.Auth },
        { "/setup/", WhitelistScope.Setup },
        { "/api/v1/setup/status", WhitelistScope.Setup },
        { "/public/", WhitelistScope.Public },
        { "/", WhitelistScope.Public },
    };

    /// <summary>An internal-only catch-all and an any-address rule for <paramref name="area"/>, enabled or not.</summary>
    private static List<WhitelistEntity> Rows(WhitelistScope area, bool areaEnabled, bool systemEnabled = true) =>
    [
        new() { Name = "System Default", Scope = WhitelistScope.System, CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(), IsEnabled = systemEnabled, IsSystemDefault = true },
        new() { Name = "Area rule", Scope = area, CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(), IsEnabled = areaEnabled, IsSystemDefault = true },
    ];

    [Theory]
    [MemberData(nameof(Areas))]
    public async Task An_enabled_area_rule_decides_alone(string path, WhitelistScope area)
    {
        var (service, _) = await WhitelistLockoutTests.ServiceAsync(Rows(area, areaEnabled: true));

        var evaluation = service.Explain(path, Outside);

        Assert.Equal(WhitelistDecision.Allow, evaluation.Decision);
        Assert.Equal(area, evaluation.PathScope);
        Assert.Equal("Area rule", evaluation.Rule!.RuleName);
        Assert.Single(evaluation.Steps);
    }

    [Theory]
    [MemberData(nameof(Areas))]
    public async Task A_disabled_area_rule_hands_the_area_to_the_catch_all(string path, WhitelistScope area)
    {
        var (service, _) = await WhitelistLockoutTests.ServiceAsync(Rows(area, areaEnabled: false));

        var outside = service.Explain(path, Outside);
        Assert.Equal(WhitelistDecision.Deny, outside.Decision);
        Assert.Equal("System Default", outside.Rule!.RuleName);
        Assert.Equal([area, WhitelistScope.System], outside.Steps.Select(s => s.Scope));
        Assert.Null(outside.Steps[0].RuleId);

        Assert.Equal(WhitelistDecision.Deny, service.Evaluate(path, OutsideV6));
        Assert.Equal(WhitelistDecision.Allow, service.Evaluate(path, Lan));
    }

    [Theory]
    [MemberData(nameof(Areas))]
    public async Task A_missing_area_rule_hands_the_area_to_the_catch_all(string path, WhitelistScope area)
    {
        var rows = Rows(area, areaEnabled: true).Where(r => r.Scope != area).ToList();
        var (service, _) = await WhitelistLockoutTests.ServiceAsync(rows);

        var outside = service.Explain(path, Outside);
        Assert.Equal(WhitelistDecision.Deny, outside.Decision);
        Assert.Equal("System Default", outside.Rule!.RuleName);
        Assert.Equal(WhitelistDecision.Allow, service.Evaluate(path, Lan));
    }

    [Theory]
    [MemberData(nameof(Areas))]
    public async Task With_the_catch_all_disabled_too_nothing_covers_the_area_and_it_is_let_in(string path, WhitelistScope area)
    {
        var (service, _) = await WhitelistLockoutTests.ServiceAsync(Rows(area, areaEnabled: false, systemEnabled: false));

        var outside = service.Explain(path, Outside);
        Assert.Equal(WhitelistDecision.NotCovered, outside.Decision);
        Assert.Null(outside.Rule);
        Assert.Equal(area, outside.PathScope);
    }

    [Fact]
    public async Task An_empty_table_covers_nothing_as_before_seeding()
    {
        // The state before the seeder runs (and the CLI bootstrap's state before it seeded): no
        // rule at all, so every path is let in and the middleware's own fallbacks are what gate it.
        var (service, _) = await WhitelistLockoutTests.ServiceAsync([]);
        foreach (var path in new[] { "/admin/", "/api/v1/auth/login", "/setup/", "/public/", "/metrics", "/index.html" })
            Assert.Equal(WhitelistDecision.NotCovered, service.Evaluate(path, Outside));
    }

    // ---- the lock-out check ---------------------------------------------------------------------

    [Theory]
    [InlineData("203.0.113.7")]
    [InlineData("2001:db8::7")]
    public async Task Disabling_an_open_admin_rule_warns_an_outside_caller_of_the_lockout_through_the_catch_all(string caller)
    {
        var rows = WhitelistLockoutTests.SeededRows();
        rows.Single(r => r.Name == "Admin").CidrList = WhitelistDefaults.AllAddressesCidrs.ToList();
        var (service, _) = await WhitelistLockoutTests.ServiceAsync(rows);
        var admin = (await service.GetAllAsync()).Single(r => r.Name == "Admin").Id;

        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true },
            new WhitelistChange { SetEnabledIds = [admin], SetEnabled = false }, IPAddress.Parse(caller));

        Assert.True(result.LocksOut);
        Assert.All(result.Surfaces.Where(s => s.Surface == "admin"), s =>
        {
            Assert.False(s.DeniedBefore);
            Assert.True(s.DeniedAfter);
            Assert.Equal("System", s.RuleName);
        });
        Assert.All(result.Surfaces.Where(s => s.Surface == "auth"), s => Assert.False(s.DeniedAfter));
    }

    [Fact]
    public async Task Disabling_an_open_admin_rule_is_no_lockout_for_a_caller_the_catch_all_admits()
    {
        var rows = WhitelistLockoutTests.SeededRows();
        rows.Single(r => r.Name == "Admin").CidrList = WhitelistDefaults.AllAddressesCidrs.ToList();
        var (service, _) = await WhitelistLockoutTests.ServiceAsync(rows);
        var admin = (await service.GetAllAsync()).Single(r => r.Name == "Admin").Id;

        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true },
            new WhitelistChange { SetEnabledIds = [admin], SetEnabled = false }, Lan);

        Assert.False(result.LocksOut);
    }

    [Fact]
    public async Task Disabling_the_admin_rule_with_the_catch_all_off_too_is_no_lockout()
    {
        var rows = WhitelistLockoutTests.SeededRows();
        rows.Single(r => r.Name == "System").IsEnabled = false;
        rows.Single(r => r.Name == "Admin").CidrList = WhitelistDefaults.AllAddressesCidrs.ToList();
        var (service, _) = await WhitelistLockoutTests.ServiceAsync(rows);
        var admin = (await service.GetAllAsync()).Single(r => r.Name == "Admin").Id;

        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true },
            new WhitelistChange { SetEnabledIds = [admin], SetEnabled = false }, Outside);

        Assert.False(result.LocksOut);
    }

    // ---- areas open to every address ------------------------------------------------------------

    [Fact]
    public void The_seeded_defaults_leave_no_watched_area_open()
    {
        Assert.Empty(WhitelistService.AreasOpenToEveryAddress(WhitelistLockoutTests.SeededRows()));
    }

    [Fact]
    public void An_open_admin_or_setup_rule_is_named_and_open_sign_in_and_portal_rules_are_not()
    {
        var rows = WhitelistLockoutTests.SeededRows();
        rows.Single(r => r.Name == "Admin").CidrList = WhitelistDefaults.AllAddressesCidrs.ToList();
        rows.Add(new WhitelistEntity { Name = "Setup Wizard", Scope = WhitelistScope.Setup, CidrList = WhitelistDefaults.AllAddressesCidrs.ToList() });
        rows.Add(new WhitelistEntity { Name = "Public Portal", Scope = WhitelistScope.Public, CidrList = WhitelistDefaults.AllAddressesCidrs.ToList() });

        Assert.Equal(
            ["Admin console and API (rule \"Admin\")", "Setup wizard (rule \"Setup Wizard\")"],
            WhitelistService.AreasOpenToEveryAddress(rows));
    }

    [Fact]
    public void An_area_without_its_own_rule_is_judged_by_the_catch_all()
    {
        List<WhitelistEntity> rows =
        [
            new() { Name = "System Default", Scope = WhitelistScope.System, CidrList = WhitelistDefaults.AllAddressesCidrs.ToList() },
            new() { Name = "Admin", Scope = WhitelistScope.Admin, CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(), IsEnabled = false },
        ];

        Assert.Equal(
            ["Admin console and API (rule \"System Default\")", "Setup wizard (rule \"System Default\")", "Everything else (rule \"System Default\")"],
            WhitelistService.AreasOpenToEveryAddress(rows));
    }

    [Fact]
    public void Areas_no_enabled_rule_covers_are_named_as_such()
    {
        List<WhitelistEntity> rows =
        [
            new() { Name = "System Default", Scope = WhitelistScope.System, CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(), IsEnabled = false },
            new() { Name = "Setup Wizard", Scope = WhitelistScope.Setup, CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList() },
        ];

        Assert.Equal(
            ["Admin console and API (no enabled rule)", "Everything else (no enabled rule)"],
            WhitelistService.AreasOpenToEveryAddress(rows));
    }

    [Fact]
    public void Only_both_every_address_ranges_count_as_open()
    {
        var rows = WhitelistLockoutTests.SeededRows();
        rows.Single(r => r.Name == "Admin").CidrList = ["0.0.0.0/0"];
        Assert.Empty(WhitelistService.AreasOpenToEveryAddress(rows));
    }

    [Fact]
    public async Task The_startup_warning_is_logged_once_however_often_the_rules_reload()
    {
        var rows = WhitelistLockoutTests.SeededRows();
        rows.Single(r => r.Name == "Admin").CidrList = WhitelistDefaults.AllAddressesCidrs.ToList();
        var (_, scopes) = await WhitelistLockoutTests.ServiceAsync(rows);
        var logger = new RecordingLogger();
        var service = new WhitelistService(scopes, logger);

        await service.ReloadAsync();
        await service.ReloadAsync();

        var warning = Assert.Single(logger.Warnings);
        Assert.Contains("Admin console and API (rule \"Admin\")", warning);
        Assert.DoesNotContain("Everything else", warning);
    }

    [Fact]
    public async Task No_warning_is_logged_when_no_watched_area_is_open()
    {
        var (_, scopes) = await WhitelistLockoutTests.ServiceAsync(WhitelistLockoutTests.SeededRows());
        var logger = new RecordingLogger();
        await new WhitelistService(scopes, logger).ReloadAsync();
        Assert.Empty(logger.Warnings);
    }

    /// <summary>Keeps the text of each warning logged.</summary>
    private sealed class RecordingLogger : ILogger<WhitelistService>
    {
        public List<string> Warnings { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Warning)
                Warnings.Add(formatter(state, exception));
        }
    }
}
