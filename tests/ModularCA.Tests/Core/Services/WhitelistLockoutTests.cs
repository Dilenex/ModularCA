using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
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
/// The self-lock-out check and the explanation the IP Access Lists page shows, over the real
/// matcher (<see cref="WhitelistService"/>) and the seeded default rules. Calls the Core methods
/// directly; the endpoint tests drive the controller.
/// </summary>
public class WhitelistLockoutTests
{
    internal static readonly IPAddress Lan = IPAddress.Parse("10.1.2.3");
    internal static readonly IPAddress Outside = IPAddress.Parse("203.0.113.7");
    internal static readonly IPAddress LanV6 = IPAddress.Parse("fd00::17");
    internal static readonly IPAddress OutsideV6 = IPAddress.Parse("2001:db8::7");

    /// <summary>The rows the bootstrap seeder writes that matter here: System, Admin, Auth (open), and the global OCSP rule.</summary>
    internal static List<WhitelistEntity> SeededRows() =>
    [
        new() { Name = "System", Scope = WhitelistScope.System, CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(), IsSystemDefault = true },
        new() { Name = "Admin", Scope = WhitelistScope.Admin, CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(), IsSystemDefault = true },
        new() { Name = "Auth Endpoints", Scope = WhitelistScope.Auth, CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(), IsSystemDefault = true },
        new() { Name = "OCSP", Scope = WhitelistScope.Protocol, Protocol = "OCSP", CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(), IsSystemDefault = true },
    ];

    /// <summary>A warm <see cref="WhitelistService"/> over an in-memory table holding <paramref name="rows"/>, and its scope factory.</summary>
    internal static async Task<(WhitelistService Service, IServiceScopeFactory Scopes)> ServiceAsync(IEnumerable<WhitelistEntity> rows)
    {
        var databaseName = $"whitelist-lockout-{Guid.NewGuid():N}";
        var services = new ServiceCollection();
        services.AddDbContext<ModularCADbContext>(o => o.UseInMemoryDatabase(databaseName));
        var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        using (var scope = scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            db.Whitelists.AddRange(rows);
            await db.SaveChangesAsync();
        }
        var service = new WhitelistService(scopes, NullLogger<WhitelistService>.Instance);
        await service.ReloadAsync();
        return (service, scopes);
    }

    private static async Task<WhitelistLockoutResult> CheckAsync(WhitelistChange change, IPAddress caller, IpWhitelistConfig? config = null)
    {
        var (service, _) = await ServiceAsync(SeededRows());
        var current = await service.GetAllAsync();
        return WhitelistLockout.Check(service, current, config ?? new IpWhitelistConfig { Enabled = true }, change, caller);
    }

    private static async Task<Guid> IdOf(string name, WhitelistService service)
        => (await service.GetAllAsync()).Single(r => r.Name == name).Id;

    [Theory]
    [InlineData("10.1.2.3")]
    [InlineData("fd00::17")]
    public async Task Narrowing_the_admin_rule_to_another_network_locks_the_caller_out(string caller)
    {
        var (service, _) = await ServiceAsync(SeededRows());
        var admin = await IdOf("Admin", service);
        var change = new WhitelistChange { UpdateId = admin, Cidrs = ["192.168.50.0/24"] };

        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true }, change, IPAddress.Parse(caller));

        Assert.True(result.LocksOut);
        var adminProbe = result.Surfaces.First(s => s.Path == "/api/v1/admin/whitelists");
        Assert.False(adminProbe.DeniedBefore);
        Assert.True(adminProbe.DeniedAfter);
        Assert.Equal("Admin", adminProbe.RuleName);
        Assert.All(result.Surfaces.Where(s => s.Surface == "auth"), s => Assert.False(s.DeniedAfter));
    }

    [Theory]
    [InlineData("10.1.2.3", "10.0.0.0/8")]
    [InlineData("fd00::17", "fd00::/8")]
    public async Task A_change_that_keeps_the_caller_covered_is_not_a_lockout(string caller, string cidr)
    {
        var (service, _) = await ServiceAsync(SeededRows());
        var admin = await IdOf("Admin", service);
        var change = new WhitelistChange { UpdateId = admin, Cidrs = [cidr] };

        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true }, change, IPAddress.Parse(caller));

        Assert.False(result.LocksOut);
    }

    [Fact]
    public async Task Disabling_the_open_auth_rule_locks_an_outside_caller_out_because_sign_in_falls_to_the_catch_all()
    {
        // Since 0.4.7 sign-in falls back to System like every area: with its rule off, the
        // internal-only catch-all decides. Before, nothing covered it and every address got in.
        var (service, _) = await ServiceAsync(SeededRows());
        var auth = await IdOf("Auth Endpoints", service);
        var change = new WhitelistChange { SetEnabledIds = [auth], SetEnabled = false };

        var outside = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true }, change, Outside);
        Assert.True(outside.LocksOut);
        Assert.All(outside.Surfaces.Where(s => s.Surface == "auth"), s => Assert.Equal("System", s.RuleName));

        var inside = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true }, change, Lan);
        Assert.False(inside.LocksOut);
    }

    [Theory]
    [InlineData("203.0.113.7")]
    [InlineData("2001:db8::7")]
    public async Task Creating_a_closed_auth_rule_elsewhere_is_caught_for_an_outside_caller(string caller)
    {
        // The seeded Auth rule is open; a narrower one in its place is the classic way to lose sign-in.
        var (service, _) = await ServiceAsync(SeededRows());
        var auth = await IdOf("Auth Endpoints", service);
        var change = new WhitelistChange { UpdateId = auth, Cidrs = ["10.0.0.0/8", "fd00::/8"] };

        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true }, change, IPAddress.Parse(caller));

        Assert.True(result.LocksOut);
        Assert.Contains(result.Surfaces, s => s.Surface == "auth" && s.DeniedAfter && !s.DeniedBefore);
    }

    [Fact]
    public async Task Turning_the_master_switch_on_is_a_lockout_only_for_a_caller_the_rules_refuse()
    {
        var off = new IpWhitelistConfig { Enabled = false };
        var outside = await CheckAsync(new WhitelistChange { Enforce = true }, Outside, off);
        var inside = await CheckAsync(new WhitelistChange { Enforce = true }, Lan, off);
        var insideV6 = await CheckAsync(new WhitelistChange { Enforce = true }, LanV6, off);
        var outsideV6 = await CheckAsync(new WhitelistChange { Enforce = true }, OutsideV6, off);

        Assert.True(outside.LocksOut);
        Assert.True(outsideV6.LocksOut);
        Assert.False(inside.LocksOut);
        Assert.False(insideV6.LocksOut);
    }

    [Fact]
    public async Task While_not_enforcing_no_rule_change_is_a_lockout()
    {
        var (service, _) = await ServiceAsync(SeededRows());
        var admin = await IdOf("Admin", service);
        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = false },
            new WhitelistChange { UpdateId = admin, Cidrs = ["192.168.50.0/24"] }, Lan);

        Assert.False(result.EnforcingAfter);
        Assert.False(result.LocksOut);
    }

    [Fact]
    public async Task Removing_the_exempt_path_that_lets_an_outside_caller_in_is_a_lockout()
    {
        var exempt = new IpWhitelistConfig { Enabled = true, ExemptPaths = ["/admin", "/api/v1/admin"] };
        var removed = await CheckAsync(new WhitelistChange { ExemptPaths = [] }, Outside, exempt);
        var kept = await CheckAsync(new WhitelistChange { ExemptPaths = ["/admin", "/api/v1/admin"] }, Outside, exempt);

        Assert.True(removed.LocksOut);
        Assert.False(kept.LocksOut);
    }

    [Fact]
    public async Task A_caller_already_refused_somewhere_is_not_blocked_from_an_unrelated_change()
    {
        // Sign-in narrowed to the VPN while the operator is outside with a live session: renaming a
        // rule must not be refused for a denial that is already there.
        var rows = SeededRows();
        rows.Single(r => r.Name == "Auth Endpoints").CidrList = ["10.0.0.0/8"];
        rows.Single(r => r.Name == "Admin").CidrList = WhitelistDefaults.AllAddressesCidrs.ToList();
        var (service, _) = await ServiceAsync(rows);
        var ocsp = await IdOf("OCSP", service);

        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true },
            new WhitelistChange { UpdateId = ocsp, Name = "OCSP everywhere" }, Outside);

        Assert.Contains(result.Surfaces, s => s.DeniedBefore && s.DeniedAfter);
        Assert.False(result.LocksOut);
    }

    [Fact]
    public async Task Deleting_skips_system_defaults_as_the_service_does()
    {
        var (service, _) = await ServiceAsync(SeededRows());
        var admin = await IdOf("Admin", service);
        var after = WhitelistLockout.Apply(await service.GetAllAsync(), new WhitelistChange { DeleteIds = [admin] });
        Assert.Contains(after, r => r.Id == admin);
    }

    [Fact]
    public async Task Deleting_the_rule_that_let_the_caller_in_is_a_lockout()
    {
        // Two Admin rows: the unique index does not stop it (NULLs are distinct in PostgreSQL), and
        // the matcher takes the first enabled one. Deleting the one that admits the caller hands
        // the console to the other.
        var rows = SeededRows();
        rows.Add(new WhitelistEntity { Name = "Access from the partner network", Scope = WhitelistScope.Admin, CidrList = ["198.51.100.0/24"] });
        var (service, _) = await ServiceAsync(rows);
        var custom = await IdOf("Access from the partner network", service);
        var partner = IPAddress.Parse("198.51.100.9");

        var result = WhitelistLockout.Check(service, await service.GetAllAsync(), new IpWhitelistConfig { Enabled = true },
            new WhitelistChange { DeleteIds = [custom] }, partner);

        Assert.True(result.LocksOut);
        Assert.Equal("Admin", result.Surfaces.First(s => s.Surface == "admin").RuleName);
    }

    [Fact]
    public async Task Apply_leaves_the_current_rows_alone()
    {
        var (service, _) = await ServiceAsync(SeededRows());
        var current = await service.GetAllAsync();
        var admin = current.Single(r => r.Name == "Admin");
        WhitelistLockout.Apply(current, new WhitelistChange { UpdateId = admin.Id, Cidrs = ["192.0.2.0/24"], IsEnabled = false });
        Assert.True(admin.IsEnabled);
        Assert.Equal(WhitelistDefaults.InternalOnlyCidrs, admin.CidrList);
    }

    // ---- the explanation ------------------------------------------------------------------------

    [Fact]
    public async Task Explain_names_the_deciding_rule_and_every_step_probed()
    {
        var (service, _) = await ServiceAsync(SeededRows());

        var ocsp = service.Explain("/ocsp", Outside);
        Assert.Equal(WhitelistDecision.Allow, ocsp.Decision);
        Assert.Equal(WhitelistScope.ShortUrl, ocsp.PathScope);
        Assert.Equal("OCSP", ocsp.PathProtocol);
        Assert.Equal("OCSP", ocsp.Rule!.RuleName);
        Assert.Equal(WhitelistScope.Protocol, ocsp.Steps[0].Scope);
        Assert.Single(ocsp.Steps);

        var metrics = service.Explain("/metrics", Outside);
        Assert.Equal(WhitelistDecision.Deny, metrics.Decision);
        Assert.Equal([WhitelistScope.Api, WhitelistScope.System], metrics.Steps.Select(s => s.Scope));
        Assert.Null(metrics.Steps[0].RuleId);
        Assert.Equal("System", metrics.Rule!.RuleName);
    }

    [Fact]
    public async Task Explain_and_evaluate_agree_on_every_seeded_path()
    {
        var (service, _) = await ServiceAsync(SeededRows());
        foreach (var path in new[] { "/", "/admin/", "/api/v1/admin/x", "/api/v1/auth/login", "/ocsp", "/metrics", "/setup/", "/acme/x/directory", "/favicon.ico" })
            foreach (var ip in new[] { Lan, Outside, LanV6, OutsideV6, IPAddress.Parse("::ffff:10.1.2.3") })
                Assert.Equal(service.Evaluate(path, ip), service.Explain(path, ip).Decision);
    }

    [Fact]
    public async Task No_enabled_rule_for_a_path_is_not_covered_and_has_no_deciding_rule()
    {
        // Without the System catch-all nothing covers the setup wizard; with it, it decides.
        var (service, _) = await ServiceAsync(SeededRows().Where(r => r.Scope != WhitelistScope.System));
        var setup = service.Explain("/setup/", Outside);
        Assert.Equal(WhitelistDecision.NotCovered, setup.Decision);
        Assert.Null(setup.Rule);
        Assert.Equal(WhitelistScope.Setup, setup.PathScope);

        var (seeded, _) = await ServiceAsync(SeededRows());
        var fallback = seeded.Explain("/setup/", Outside);
        Assert.Equal(WhitelistDecision.Deny, fallback.Decision);
        Assert.Equal("System", fallback.Rule!.RuleName);
    }

    // ---- the address input ----------------------------------------------------------------------

    [Theory]
    [InlineData("192.0.2.10", "192.0.2.10")]
    [InlineData(" 10.0.0.1 ", "10.0.0.1")]
    [InlineData("2001:db8::1", "2001:db8::1")]
    [InlineData("::ffff:10.1.2.3", "10.1.2.3")]
    public void An_address_is_accepted_and_normalized(string input, string expected)
    {
        Assert.True(WhitelistLockout.TryParseAddress(input, out var ip));
        Assert.Equal(expected, ip.ToString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1")]
    [InlineData("10.1")]
    [InlineData("10.0.0.0/8")]
    [InlineData("fe80::1%2")]
    [InlineData("10.0.0.1 10.0.0.2")]
    [InlineData("host.example")]
    [InlineData("0x0a.0.0.1")]
    public void Anything_but_one_address_is_refused(string? input)
    {
        Assert.False(WhitelistLockout.TryParseAddress(input, out _));
    }

    [Fact]
    public void Exempt_prefixes_compare_without_case_and_by_prefix()
    {
        Assert.True(WhitelistLockout.IsExempt(["/API/v1/admin"], "/api/v1/admin/whitelists"));
        Assert.False(WhitelistLockout.IsExempt(["/api/v1/admin/x"], "/api/v1/admin/whitelists"));
        Assert.False(WhitelistLockout.IsExempt(null, "/admin/"));
    }
}
