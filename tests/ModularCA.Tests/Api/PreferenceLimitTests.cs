using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The per-account preference store (<c>PUT /api/v1/me/preferences/{key}</c>) is open to every
/// signed-in account, so it is bounded: a key of at most 200 characters, a value of at most 8 KB,
/// and at most 500 keys an account. A refusal is a 400 carrying <see cref="ErrorCodes.RequestInvalid"/>
/// and leaves what was stored as it was. These tests pin the limits against what the consoles
/// write (table layouts, saved views, tour records), which must stay well inside them.
/// </summary>
public sealed class PreferenceLimitTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Account.MeController";
    private static readonly Guid Alice = Guid.NewGuid();

    private static int Limit(string name) => (int)ApiAssembly.TypeNamed(ControllerName).GetField(name)!.GetValue(null)!;

    private static async Task<IActionResult> PutAsync(ModularCADbContext db, Guid caller, string key, string json)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(ControllerName),
            new CurrentUserStub(caller), db, null, null, new AccessBadgeService(db))!;
        using var document = JsonDocument.Parse(json);
        return await (Task<IActionResult>)controller.GetType().GetMethod("PutPreference")!
            .Invoke(controller, [key, document.RootElement.Clone()])!;
    }

    /// <summary>Asserts a 400 that carries the request-invalid code.</summary>
    private static void AssertRefused(IActionResult result)
    {
        var bad = Assert.IsType<BadRequestObjectResult>(result);
        var code = bad.Value!.GetType().GetProperty("code")!.GetValue(bad.Value);
        Assert.Equal(ErrorCodes.RequestInvalid, code);
    }

    /// <summary>A JSON string value whose JSON text is exactly <paramref name="bytes"/> bytes.</summary>
    private static string ValueOfBytes(int bytes) => "\"" + new string('x', bytes - 2) + "\"";

    [Fact]
    public void The_limits_are_the_ones_documented()
    {
        Assert.Equal(200, Limit("MaxPreferenceKeyLength"));
        Assert.Equal(8 * 1024, Limit("MaxPreferenceValueBytes"));
        Assert.Equal(500, Limit("MaxPreferencesPerUser"));
    }

    [Fact]
    public async Task A_key_longer_than_the_limit_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        Assert.IsType<NoContentResult>(await PutAsync(db, Alice, new string('k', 200), "{}"));
        AssertRefused(await PutAsync(db, Alice, new string('k', 201), "{}"));
        AssertRefused(await PutAsync(db, Alice, " ", "{}"));
        Assert.Single(db.UserPreferences);
    }

    [Fact]
    public async Task A_value_over_8_KB_is_refused_and_the_stored_value_is_kept()
    {
        using var db = InMemoryDbContextFactory.Create();
        Assert.IsType<NoContentResult>(await PutAsync(db, Alice, "views:certificates", ValueOfBytes(8 * 1024)));
        Assert.IsType<NoContentResult>(await PutAsync(db, Alice, "views:certificates", """{"views":[]}"""));

        AssertRefused(await PutAsync(db, Alice, "views:certificates", ValueOfBytes(8 * 1024 + 1)));
        Assert.Equal("""{"views":[]}""", Assert.Single(db.UserPreferences).ValueJson);

        // Counted in UTF-8 bytes, not characters: 3 000 three-byte characters are 9 000 bytes.
        AssertRefused(await PutAsync(db, Alice, "views:requests", "\"" + new string('\u20AC', 3000) + "\""));
    }

    [Fact]
    public async Task A_new_key_past_the_count_is_refused_but_a_held_key_can_still_be_replaced()
    {
        using var db = InMemoryDbContextFactory.Create();
        for (var i = 0; i < 500; i++)
            db.UserPreferences.Add(new UserPreferenceEntity { UserId = Alice, Key = $"table:t{i}", ValueJson = "{}" });
        // Another account's keys do not count toward Alice's.
        db.UserPreferences.Add(new UserPreferenceEntity { UserId = Guid.NewGuid(), Key = "table:other", ValueJson = "{}" });
        db.SaveChanges();

        AssertRefused(await PutAsync(db, Alice, "tour:admin-crash-course", """{"state":"dismissed","at":"2026-11-27T10:00:00.000Z"}"""));
        Assert.Equal(500, db.UserPreferences.Count(p => p.UserId == Alice));

        Assert.IsType<NoContentResult>(await PutAsync(db, Alice, "table:t0", """{"widths":{"name":240},"hidden":[]}"""));
        Assert.Equal("""{"widths":{"name":240},"hidden":[]}""", db.UserPreferences.Single(p => p.UserId == Alice && p.Key == "table:t0").ValueJson);
        Assert.IsType<NoContentResult>(await PutAsync(db, Guid.NewGuid(), "table:certificates", "{}"));
    }

    [Fact]
    public async Task What_the_consoles_write_fits_comfortably()
    {
        using var db = InMemoryDbContextFactory.Create();
        // A wide table's layout, forty saved views with long filters, and a tour record.
        var layout = JsonSerializer.Serialize(new
        {
            widths = Enumerable.Range(0, 30).ToDictionary(i => $"column{i}", i => 120 + i),
            hidden = Enumerable.Range(0, 15).Select(i => $"column{i}").ToArray(),
        });
        var views = JsonSerializer.Serialize(new
        {
            views = Enumerable.Range(0, 40).Select(i => new { name = $"Expiring soon on staging-ca-r{i}", query = $"status=active&ca=staging-ca-r{i}&expires=30d&sort=expires:asc" }).ToArray(),
        });
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(views) < 8 * 1024);

        Assert.IsType<NoContentResult>(await PutAsync(db, Alice, "table:certificates", layout));
        Assert.IsType<NoContentResult>(await PutAsync(db, Alice, "views:certificates", views));
        Assert.IsType<NoContentResult>(await PutAsync(db, Alice, "tour:admin-crash-course", """{"state":"completed","at":"2026-11-27T10:00:00.000Z"}"""));
        Assert.Equal(3, db.UserPreferences.Count());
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
