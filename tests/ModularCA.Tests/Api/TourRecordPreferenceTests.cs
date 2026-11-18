using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Modes;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The console remembers, per account, that the crash course was declined, started or finished,
/// so its offer on the dashboard is made once and follows the person to another browser. It keeps
/// that record in the account's own preference store (<c>/api/v1/me/preferences</c>) under the key
/// <c>tour:&lt;id&gt;</c>, with no endpoint or table of its own. These tests pin what the console
/// relies on: the record is read back as written, belongs to the caller alone, is replaced rather
/// than duplicated, and can be written in every instance mode.
/// </summary>
public sealed class TourRecordPreferenceTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Account.MeController";
    private const string AdminCourse = "tour:admin-crash-course";
    private const string SelfCourse = "tour:self-crash-course";

    private static readonly Guid Alice = Guid.NewGuid();
    private static readonly Guid Bob = Guid.NewGuid();

    /// <summary>Builds the controller for one caller. The preference endpoints use only the caller and the database.</summary>
    private static ControllerBase ControllerFor(ModularCADbContext db, Guid caller) =>
        (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed(ControllerName),
            new CurrentUserStub(caller), db, null, null, new AccessBadgeService(db))!;

    /// <summary>Writes one preference as the caller, the way <c>PUT /api/v1/me/preferences/{key}</c> does.</summary>
    private static async Task<IActionResult> PutAsync(ModularCADbContext db, Guid caller, string key, string json)
    {
        var controller = ControllerFor(db, caller);
        using var document = JsonDocument.Parse(json);
        return await (Task<IActionResult>)controller.GetType().GetMethod("PutPreference")!
            .Invoke(controller, [key, document.RootElement.Clone()])!;
    }

    /// <summary>Reads the caller's preferences, the way <c>GET /api/v1/me/preferences</c> does.</summary>
    private static async Task<Dictionary<string, JsonElement>> GetAsync(ModularCADbContext db, Guid caller)
    {
        var controller = ControllerFor(db, caller);
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("GetPreferences")!.Invoke(controller, [])!;
        return Assert.IsType<Dictionary<string, JsonElement>>(Assert.IsType<OkObjectResult>(result).Value);
    }

    [Fact]
    public async Task A_dismissed_offer_is_read_back_by_the_account_that_dismissed_it()
    {
        var name = $"tour-{Guid.NewGuid():N}";
        using (var db = InMemoryDbContextFactory.Create(name))
            Assert.IsType<NoContentResult>(await PutAsync(db, Alice, AdminCourse, """{"state":"dismissed","at":"2026-11-16T10:00:00.000Z"}"""));

        // A second context: the record reached the store, as it must to follow the person to another browser.
        using var fresh = InMemoryDbContextFactory.Create(name);
        var record = (await GetAsync(fresh, Alice))[AdminCourse];
        Assert.Equal("dismissed", record.GetProperty("state").GetString());
        Assert.Equal("2026-11-16T10:00:00.000Z", record.GetProperty("at").GetString());
    }

    [Fact]
    public async Task One_account_s_record_is_not_another_s()
    {
        using var db = InMemoryDbContextFactory.Create();
        await PutAsync(db, Alice, AdminCourse, """{"state":"dismissed","at":"2026-11-16T10:00:00.000Z"}""");

        Assert.Empty(await GetAsync(db, Bob));
        Assert.Equal(Alice, Assert.Single(db.UserPreferences).UserId);
    }

    [Fact]
    public async Task Finishing_the_course_replaces_the_record_of_starting_it()
    {
        using var db = InMemoryDbContextFactory.Create();
        await PutAsync(db, Alice, AdminCourse, """{"state":"started","at":"2026-11-16T10:00:00.000Z"}""");
        await PutAsync(db, Alice, AdminCourse, """{"state":"completed","at":"2026-11-16T10:05:00.000Z"}""");

        Assert.Single(db.UserPreferences);
        Assert.Equal("completed", (await GetAsync(db, Alice))[AdminCourse].GetProperty("state").GetString());
    }

    [Fact]
    public async Task The_two_sides_of_the_console_keep_separate_records()
    {
        using var db = InMemoryDbContextFactory.Create();
        await PutAsync(db, Alice, AdminCourse, """{"state":"dismissed","at":"2026-11-16T10:00:00.000Z"}""");

        var preferences = await GetAsync(db, Alice);
        Assert.True(preferences.ContainsKey(AdminCourse));
        Assert.False(preferences.ContainsKey(SelfCourse));
    }

    [Fact]
    public void Writing_the_record_is_allowed_in_every_instance_mode_and_asks_for_no_second_factor()
    {
        var put = ApiAssembly.TypeNamed(ControllerName).GetMethod("PutPreference")!;

        // Manage: a person's own console state, which touches no certificate, key, grant or setting.
        Assert.Equal(ModeOperation.Manage, put.GetCustomAttribute<ModeGateAttribute>()!.Operation);
        // The route names a key and no account: the account is always the caller's.
        Assert.Equal(["key", "value"], put.GetParameters().Select(p => p.Name));
        Assert.DoesNotContain(put.GetParameters(), p => p.Name!.Contains("mfa", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>A signed-in caller with the given id.</summary>
    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }
}
