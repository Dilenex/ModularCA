using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The 0.4.7 migration <c>RestartFlagsAndAccessRuleWording</c> on PostgreSQL: the startup feature
/// flags get <c>RequiresRestart</c> with their <c>Enabled</c> kept and other flags untouched; the
/// built-in catch-all named <c>System Default</c> becomes <c>Default</c>, while a renamed one and
/// an administrator's own rule of that name keep theirs; a built-in rule whose description is
/// still setup's old one gets the new one, and one an administrator rewrote keeps it; and a
/// second run changes nothing. The migration's statements are run again on a migrated copy
/// holding the rows of each case. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresRestartFlagsAndAccessRuleWordingTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    private const string OldAdminDescription = "Locks the admin SPA (/admin/*) and admin API (/api/v1/admin/*) to internal networks so a public deployment cannot serve the admin console or receive admin API calls from the internet. Pairs with JWT + MFA as layered defense.";
    private const string OldOcspDescription = "OCSP responder must be publicly reachable so relying parties (browsers, OS trust stores) can validate certificates. Applies to every CA's OCSP endpoint via both the /ocsp short URL and /api/v1/public/ocsp.";
    private const string OldCatchAllDescription = "Catch-all for any path without a more-specific scope. Covers SPA assets, favicons, root path, and anything uncategorized. Restricts to internal networks by default.";

    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_fresh_database_gets_no_rows() =>
        OnPostgresAsync(async db =>
        {
            await RunUpAsync(db);
            Assert.Equal(0, await db.Whitelists.CountAsync());
            Assert.Equal(0, await db.FeatureFlags.CountAsync());
        });

    [RequiresEnvironmentFact(ServerVariable)]
    public Task Rows_setup_wrote_are_updated_and_rows_an_administrator_changed_are_kept() =>
        OnPostgresAsync(async db =>
        {
            db.FeatureFlags.AddRange(
                new FeatureFlagEntity { Name = StartupFeatureFlags.Syslog, Enabled = false, Description = "Enable syslog (RFC 5424) log forwarding", RequiresRestart = false },
                new FeatureFlagEntity { Name = StartupFeatureFlags.EventLog, Enabled = true, Description = "Enable Windows Event Log sink (Windows only)", RequiresRestart = true },
                new FeatureFlagEntity { Name = StartupFeatureFlags.Metrics, Enabled = true, Description = "Enable Prometheus metrics endpoint at /metrics", RequiresRestart = false },
                new FeatureFlagEntity { Name = "OCSP.Enabled", Enabled = true, Description = "Enable OCSP responder", RequiresRestart = false });

            var old = new DateTime(2026, 10, 1, 8, 0, 0, DateTimeKind.Utc);
            WhitelistEntity Row(string name, WhitelistScope scope, bool systemDefault, string? description, string? protocol = null)
                => new()
                {
                    Name = name, Scope = scope, IsEnabled = true, IsSystemDefault = systemDefault, Protocol = protocol,
                    CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(), Description = description, CreatedAt = old, UpdatedAt = old,
                };
            db.Whitelists.AddRange(
                // The built-in catch-all as setup wrote it.
                Row("System Default", WhitelistScope.System, true, OldCatchAllDescription),
                // A second System row, an administrator's, with the same name: not built in, kept.
                Row("System Default", WhitelistScope.System, false, "Ours"),
                // Built in, description as setup wrote it.
                Row("Admin Surface", WhitelistScope.Admin, true, OldAdminDescription),
                Row("OCSP (global)", WhitelistScope.Protocol, true, OldOcspDescription, protocol: "OCSP"),
                // Built in, description rewritten by an administrator.
                Row("Setup Wizard", WhitelistScope.Setup, true, "Only the jump host."),
                // Not built in, carrying an old description word for word: kept.
                Row("Sign-in copy", WhitelistScope.Auth, false, OldAdminDescription));
            await db.SaveChangesAsync();
            db.ChangeTracker.Clear();

            await RunUpAsync(db);

            var flags = await db.FeatureFlags.AsNoTracking().ToDictionaryAsync(f => f.Name);
            Assert.True(flags[StartupFeatureFlags.Syslog].RequiresRestart);
            Assert.False(flags[StartupFeatureFlags.Syslog].Enabled);
            Assert.True(flags[StartupFeatureFlags.EventLog].RequiresRestart);
            Assert.True(flags[StartupFeatureFlags.Metrics].RequiresRestart);
            Assert.True(flags[StartupFeatureFlags.Metrics].Enabled);
            Assert.False(flags["OCSP.Enabled"].RequiresRestart);

            var rows = await db.Whitelists.AsNoTracking().ToListAsync();
            Assert.Equal(6, rows.Count);
            var catchAll = Assert.Single(rows, r => r.Scope == WhitelistScope.System && r.IsSystemDefault);
            Assert.Equal("Default", catchAll.Name);
            Assert.Equal("Decides every request that no more specific rule covers.", catchAll.Description);
            Assert.Equal(old, catchAll.UpdatedAt);
            var ours = Assert.Single(rows, r => r.Scope == WhitelistScope.System && !r.IsSystemDefault);
            Assert.Equal("System Default", ours.Name);
            Assert.Equal("Ours", ours.Description);

            Assert.Equal("Who can reach the admin console and its API.", rows.Single(r => r.Name == "Admin Surface").Description);
            Assert.Equal("Who can check certificate status with every CA's OCSP responder.", rows.Single(r => r.Name == "OCSP (global)").Description);
            Assert.Equal("Only the jump host.", rows.Single(r => r.Name == "Setup Wizard").Description);
            Assert.Equal(OldAdminDescription, rows.Single(r => r.Name == "Sign-in copy").Description);

            // A second run finds nothing left to change.
            await RunUpAsync(db);
            var again = await db.Whitelists.AsNoTracking().ToListAsync();
            Assert.Equal(
                rows.OrderBy(r => r.Id).Select(r => (r.Id, r.Name, r.Description, r.UpdatedAt)),
                again.OrderBy(r => r.Id).Select(r => (r.Id, r.Name, r.Description, r.UpdatedAt)));
            var flagsAgain = await db.FeatureFlags.AsNoTracking().ToDictionaryAsync(f => f.Name);
            Assert.Equal(
                flags.Values.OrderBy(f => f.Name).Select(f => (f.Name, f.Enabled, f.RequiresRestart)),
                flagsAgain.Values.OrderBy(f => f.Name).Select(f => (f.Name, f.Enabled, f.RequiresRestart)));
        });

    /// <summary>Runs the migration's <c>Up</c> statements, which are SQL only, on <paramref name="db"/>, in one transaction.</summary>
    private static async Task RunUpAsync(ModularCADbContext db)
    {
        await using var transaction = await db.Database.BeginTransactionAsync();
        foreach (var sql in RestartFlagsAndAccessRuleWordingMigrationTests.UpSql())
        {
            await using var command = db.Database.GetDbConnection().CreateCommand();
            command.Transaction = transaction.GetDbTransaction();
            command.CommandText = sql;
            await command.ExecuteNonQueryAsync();
        }
        await transaction.CommitAsync();
    }

    private static async Task OnPostgresAsync(Func<ModularCADbContext, Task> scenario)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_flagwording");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);
            await scenario(db);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }
}
