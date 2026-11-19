using System.Collections;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Drives the real <c>AdminRateLimitPolicyController.Update</c> (loaded from the API build
/// output). A protocol name the rate-limit middleware has no bucket for was stored and audited
/// though the row limits nothing; it is now a 400 and nothing is stored. Rows stored before
/// that (an unknown name, or one protocol twice in different case) are left out of GET, so the
/// console can save what it read, and no longer make the limit reader drop every override.
/// </summary>
public sealed class RateLimitPolicyEndpointTests
{
    private const string ControllerType = "ModularCA.API.Controllers.v1.Admin.AdminRateLimitPolicyController";
    private const string RequestType = "ModularCA.API.Controllers.v1.Admin.RateLimitUpdateRequest";
    private const string MiddlewareType = "ModularCA.API.Middleware.ProtocolRateLimitMiddleware";

    private sealed class Operator : ICurrentUserService
    {
        public Guid? UserId { get; } = Guid.NewGuid();
        public UserEntity? User => new() { Id = UserId!.Value, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class CountingPolicyService : IProtocolRateLimitService
    {
        public int Invalidations { get; private set; }

        public Task<IReadOnlyDictionary<string, (int MaxRequests, int WindowMinutes)>> GetAllAsync()
            => Task.FromResult<IReadOnlyDictionary<string, (int MaxRequests, int WindowMinutes)>>(
                new Dictionary<string, (int MaxRequests, int WindowMinutes)>());

        public void InvalidateCache() => Invalidations++;
    }

    private sealed class World
    {
        public ModularCADbContext Db { get; } = InMemoryDbContextFactory.Create();
        public RecordingAuditService Audit { get; } = new();
        public CountingPolicyService Policy { get; } = new();

        public World(params ProtocolRateLimitEntity[] rows)
        {
            Db.ProtocolRateLimits.AddRange(rows);
            Db.SaveChanges();
        }

        public List<ProtocolRateLimitEntity> Rows()
        {
            Db.ChangeTracker.Clear();
            return Db.ProtocolRateLimits.OrderBy(r => r.Protocol).ToList();
        }

        /// <summary>PUT with the given (protocol, maxRequests, windowMinutes) entries.</summary>
        public async Task<IActionResult> PutAsync(params (string Protocol, int? Max, int? Window)[] entries)
        {
            var requestType = ApiAssembly.TypeNamed(RequestType);
            var body = (IDictionary)Activator.CreateInstance(typeof(Dictionary<,>).MakeGenericType(typeof(string), requestType))!;
            foreach (var (protocol, max, window) in entries)
            {
                var entry = Activator.CreateInstance(requestType)!;
                requestType.GetProperty("MaxRequests")!.SetValue(entry, max);
                requestType.GetProperty("WindowMinutes")!.SetValue(entry, window);
                body[protocol] = entry;
            }

            var controller = Controller();
            return await (Task<IActionResult>)controller.GetType().GetMethod("Update")!.Invoke(controller, [body])!;
        }

        /// <summary>GET: the rows as the endpoint returns them, as (protocol, maxRequests, windowMinutes).</summary>
        public async Task<List<(string Protocol, int Max, int Window)>> GetAsync()
        {
            var controller = Controller();
            var result = await (Task<IActionResult>)controller.GetType().GetMethod("List")!.Invoke(controller, [])!;
            var ok = Assert.IsType<OkObjectResult>(result);
            return JsonDocument.Parse(JsonSerializer.Serialize(ok.Value)).RootElement.EnumerateArray()
                .Select(e => (e.GetProperty("Protocol").GetString()!, e.GetProperty("MaxRequests").GetInt32(), e.GetProperty("WindowMinutes").GetInt32()))
                .ToList();
        }

        /// <summary>DELETE of the row stored under exactly <paramref name="protocol"/>.</summary>
        public async Task<IActionResult> DeleteAsync(string protocol)
        {
            var controller = Controller();
            return await (Task<IActionResult>)controller.GetType().GetMethod("Delete")!.Invoke(controller, [protocol])!;
        }

        private object Controller()
        {
            var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(ControllerType), Db, Policy, Audit, new Operator())!;
            controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = new DefaultHttpContext() });
            return controller;
        }
    }

    /// <summary>Collects what is logged at warning level or above.</summary>
    private sealed class Warnings : Microsoft.Extensions.Logging.ILogger<ModularCA.Core.Services.ProtocolRateLimitService>
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state,
            Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel >= Microsoft.Extensions.Logging.LogLevel.Warning)
                Messages.Add(formatter(state, exception));
        }
    }

    private static ModularCA.Core.Services.ProtocolRateLimitNames MiddlewareNames()
    {
        var canonical = ApiAssembly.TypeNamed(MiddlewareType).GetMethod("CanonicalProtocolOrNull", BindingFlags.Public | BindingFlags.Static)!;
        return new ModularCA.Core.Services.ProtocolRateLimitNames(name => (string?)canonical.Invoke(null, [name]));
    }

    private static ProtocolRateLimitEntity Row(string protocol, int max, int window, int ageMinutes = 0) => new()
    {
        Protocol = protocol,
        MaxRequests = max,
        WindowMinutes = window,
        UpdatedAt = new DateTime(2026, 11, 1, 12, 0, 0, DateTimeKind.Utc).AddMinutes(-ageMinutes),
    };

    // ── Rows stored before the names were checked ────────────────────────────────────────────

    [Fact]
    public async Task Get_leaves_out_a_stored_row_with_an_unknown_name_so_the_console_can_save_what_it_read()
    {
        var world = new World(Row("EST", 100, 1), Row("Bogus", 10, 1), Row("health", 30, 2));

        var listed = await world.GetAsync();

        Assert.Equal([("EST", 100, 1), ("HEALTH", 30, 2)], listed);
        // What the console sends: every row it read, back again. It was a 400 for 'Bogus'.
        Assert.IsType<OkObjectResult>(await world.PutAsync(listed.Select(r => (r.Protocol, (int?)r.Max, (int?)(r.Window + 1))).ToArray()));

        // The unknown row is still stored, as it was, and DELETE removes it by its stored name.
        var rows = world.Rows();
        Assert.Equal(["Bogus", "EST", "health"], rows.Select(r => r.Protocol).Order(StringComparer.Ordinal));
        Assert.Equal((10, 1), rows.Where(r => r.Protocol == "Bogus").Select(r => (r.MaxRequests, r.WindowMinutes)).Single());
        Assert.Equal((30, 3), rows.Where(r => r.Protocol == "health").Select(r => (r.MaxRequests, r.WindowMinutes)).Single());
        Assert.IsType<OkObjectResult>(await world.DeleteAsync("Bogus"));
        Assert.Equal(["EST", "health"], world.Rows().Select(r => r.Protocol).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Get_returns_one_row_for_a_protocol_stored_twice_in_different_case_and_a_save_updates_that_one()
    {
        var world = new World(Row("EST", 100, 1, ageMinutes: 60), Row("est", 5, 2), Row("SCEP", 50, 1));

        var listed = await world.GetAsync();

        // The newer row is the one in effect, under the middleware's spelling.
        Assert.Equal([("EST", 5, 2), ("SCEP", 50, 1)], listed);
        Assert.IsType<OkObjectResult>(await world.PutAsync(("EST", 7, 3), ("SCEP", 50, 1)));
        var rows = world.Rows();
        Assert.Equal((7, 3), rows.Where(r => r.Protocol == "est").Select(r => (r.MaxRequests, r.WindowMinutes)).Single());
        Assert.Equal((100, 1), rows.Where(r => r.Protocol == "EST").Select(r => (r.MaxRequests, r.WindowMinutes)).Single());
        Assert.Equal([("EST", 7, 3), ("SCEP", 50, 1)], await world.GetAsync());

        // The row that lost is removed by its stored name, and the other then stands alone.
        Assert.IsType<OkObjectResult>(await world.DeleteAsync("EST"));
        Assert.Equal([("EST", 7, 3), ("SCEP", 50, 1)], await world.GetAsync());
    }

    [Fact]
    public async Task The_reader_keeps_every_other_override_when_one_protocol_is_stored_twice_and_warns_once()
    {
        var world = new World(Row("EST", 100, 1, ageMinutes: 60), Row("est", 5, 2), Row("SCEP", 50, 1), Row("Bogus", 10, 1));
        var names = MiddlewareNames();
        var warnings = new Warnings();

        var limits = await new ModularCA.Core.Services.ProtocolRateLimitService(world.Db, names, warnings).GetAllAsync();

        // It used to throw on the second 'EST' and return no override at all.
        Assert.Equal(2, limits.Count);
        Assert.Equal((5, 2), limits["EST"]);
        Assert.Equal((50, 1), limits["scep"]);
        var warning = Assert.Single(warnings.Messages);
        Assert.Contains("unknown protocol names [Bogus]", warning);
        Assert.Contains("not the one in effect [EST]", warning);
        Assert.Contains("DELETE /api/v1/admin/rate-limit-policy/", warning);

        // Every request makes a new reader; the warning is the process's, and is not repeated.
        await new ModularCA.Core.Services.ProtocolRateLimitService(world.Db, names, warnings).GetAllAsync();
        Assert.Single(warnings.Messages);
    }

    [Fact]
    public async Task The_reader_says_nothing_when_every_stored_row_is_in_effect()
    {
        var world = new World();
        ModularCA.Bootstrap.BootstrapProfileSeeder.SeedProtocolRateLimits(world.Db);
        var warnings = new Warnings();

        var limits = await new ModularCA.Core.Services.ProtocolRateLimitService(world.Db, MiddlewareNames(), warnings).GetAllAsync();

        Assert.Equal(6, limits.Count);
        Assert.Empty(warnings.Messages);
    }

    [Fact]
    public void Of_rows_for_one_name_the_newest_applies_and_of_equally_new_ones_the_lowest_id()
    {
        var older = Row("est", 1, 1, ageMinutes: 5);
        var a = Row("EST", 2, 1);
        var b = Row("Est", 3, 1);
        a.Id = new Guid("00000000-0000-0000-0000-000000000002");
        b.Id = new Guid("00000000-0000-0000-0000-000000000001");

        var forward = ModularCA.Core.Services.ProtocolRateLimitService.Resolve([older, a, b]);
        var backward = ModularCA.Core.Services.ProtocolRateLimitService.Resolve([b, a, older]);

        Assert.Same(b, Assert.Single(forward.Effective).Row);
        Assert.Same(b, Assert.Single(backward.Effective).Row);
        Assert.Equal([a, older], forward.Shadowed);
        Assert.Empty(forward.Unknown);
    }

    private static string Error(IActionResult result)
    {
        var bad = Assert.IsType<BadRequestObjectResult>(result);
        return JsonDocument.Parse(JsonSerializer.Serialize(bad.Value)).RootElement.GetProperty("error").GetString()!;
    }

    private static IReadOnlyCollection<string> KnownProtocols() =>
        (IReadOnlyCollection<string>)ApiAssembly.TypeNamed(MiddlewareType)
            .GetProperty("KnownProtocols", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;

    [Fact]
    public async Task An_unknown_protocol_name_is_a_400_and_nothing_is_stored_or_audited()
    {
        var world = new World();

        var error = Error(await world.PutAsync(("ESTT", 10, 1)));

        Assert.StartsWith("Unknown protocol 'ESTT'. Known protocols: ", error);
        Assert.Contains("EST,", error);
        Assert.Empty(world.Rows());
        Assert.Empty(world.Audit.Entries);
        Assert.Equal(0, world.Policy.Invalidations);
    }

    [Fact]
    public async Task One_unknown_name_refuses_the_whole_body_including_the_known_names_before_it()
    {
        var world = new World(new ProtocolRateLimitEntity { Protocol = "EST", MaxRequests = 100, WindowMinutes = 1 });

        Error(await world.PutAsync(("EST", 5, 2), ("Bogus", 10, 1)));

        var row = Assert.Single(world.Rows());
        Assert.Equal((100, 1), (row.MaxRequests, row.WindowMinutes));
        Assert.Empty(world.Audit.Entries);
    }

    [Fact]
    public async Task Every_name_the_middleware_buckets_is_accepted()
    {
        var world = new World();
        var known = KnownProtocols();
        Assert.Contains("EST", known);
        Assert.Contains("HEALTH", known);

        var result = await world.PutAsync(known.Select(p => (p, (int?)7, (int?)3)).ToArray());

        Assert.IsType<OkObjectResult>(result);
        Assert.Equal(known.Order(StringComparer.Ordinal), world.Rows().Select(r => r.Protocol).Order(StringComparer.Ordinal));
        Assert.All(world.Rows(), r => Assert.Equal((7, 3), (r.MaxRequests, r.WindowMinutes)));
        Assert.Single(world.Audit.Entries);
        Assert.Equal(1, world.Policy.Invalidations);
    }

    [Fact]
    public async Task The_six_rows_setup_seeds_are_all_accepted()
    {
        var world = new World();
        ModularCA.Bootstrap.BootstrapProfileSeeder.SeedProtocolRateLimits(world.Db);
        var seeded = world.Rows();
        Assert.Equal(6, seeded.Count);

        // What the console sends: every row it read, back again.
        var result = await world.PutAsync(seeded.Select(r => (r.Protocol, (int?)r.MaxRequests, (int?)r.WindowMinutes)).ToArray());

        Assert.IsType<OkObjectResult>(result);
        Assert.Equal(6, world.Rows().Count);
    }

    [Fact]
    public async Task A_known_name_in_another_case_updates_the_one_row_and_is_stored_in_the_middleware_spelling()
    {
        var world = new World(new ProtocolRateLimitEntity { Protocol = "EST", MaxRequests = 100, WindowMinutes = 1 });

        Assert.IsType<OkObjectResult>(await world.PutAsync(("est", 9, null)));
        Assert.IsType<OkObjectResult>(await world.PutAsync(("health", 30, 2)));

        var rows = world.Rows();
        Assert.Equal(["EST", "HEALTH"], rows.Select(r => r.Protocol));
        Assert.Equal((9, 1), (rows[0].MaxRequests, rows[0].WindowMinutes));
        Assert.Equal((30, 2), (rows[1].MaxRequests, rows[1].WindowMinutes));
    }

    [Fact]
    public async Task One_protocol_given_twice_in_different_case_is_a_400()
    {
        var world = new World();

        var error = Error(await world.PutAsync(("EST", 5, 1), ("est", 6, 1)));

        Assert.Equal("Protocol 'EST' is given more than once.", error);
        Assert.Empty(world.Rows());
    }

    [Fact]
    public async Task The_limits_are_still_checked_for_a_known_name()
    {
        var world = new World();

        Assert.Equal("MaxRequests for 'EST' must be >= 1.", Error(await world.PutAsync(("EST", 0, 1))));
        Assert.Equal("WindowMinutes for 'EST' must be >= 1.", Error(await world.PutAsync(("EST", 1, 0))));
        Assert.Empty(world.Rows());
    }
}
