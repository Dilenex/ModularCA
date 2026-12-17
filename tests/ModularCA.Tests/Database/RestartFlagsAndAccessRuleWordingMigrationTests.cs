using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using ModularCA.Bootstrap;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The 0.4.7 migration <c>RestartFlagsAndAccessRuleWording</c>, read without a database: it marks
/// the startup feature flags as needing a restart, renames the built-in catch-all IP access rule
/// to the name setup now gives it, and gives the built-in rules setup's new descriptions.
/// <see cref="PostgresRestartFlagsAndAccessRuleWordingTests"/> runs it on PostgreSQL.
/// </summary>
public class RestartFlagsAndAccessRuleWordingMigrationTests
{
    internal static Migration Load()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var assembly = db.GetService<IMigrationsAssembly>();
        var (_, type) = Assert.Single(assembly.Migrations, m => m.Key.EndsWith("_RestartFlagsAndAccessRuleWording", StringComparison.Ordinal));
        return assembly.CreateMigration(type, db.Database.ProviderName!);
    }

    /// <summary>The statements of <c>Up</c>, in order.</summary>
    internal static IReadOnlyList<string> UpSql()
        => Load().UpOperations.Select(o => Assert.IsType<SqlOperation>(o).Sql).ToList();

    private static string Quoted(string value) => $"'{value.Replace("'", "''")}'";

    [Fact]
    public void It_sorts_after_the_compliance_migration()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var id = Assert.Single(db.GetService<IMigrationsAssembly>().Migrations.Keys, k => k.EndsWith("_RestartFlagsAndAccessRuleWording", StringComparison.Ordinal));
        Assert.True(string.CompareOrdinal(id, "20261217050723_ComplianceFindingAcceptance") > 0);
    }

    [Fact]
    public void It_changes_data_only_inside_the_migration_transaction_and_has_nothing_to_undo()
    {
        var migration = Load();
        Assert.Equal(3, migration.UpOperations.Count);
        Assert.All(migration.UpOperations, o => Assert.False(Assert.IsType<SqlOperation>(o).SuppressTransaction));
        Assert.Empty(migration.DownOperations);
    }

    [Fact]
    public void It_marks_every_flag_read_at_startup_and_only_where_it_is_not_marked()
    {
        var sql = UpSql()[0];
        Assert.StartsWith("UPDATE \"FeatureFlags\"", sql);
        Assert.Contains($"IN ({string.Join(", ", StartupFeatureFlags.Names.Select(Quoted))})", sql);
        Assert.Contains("AND NOT \"RequiresRestart\"", sql);
        Assert.DoesNotContain("\"Enabled\"", sql);
    }

    [Fact]
    public void It_renames_the_catch_all_to_the_name_setup_gives_it()
    {
        var databaseName = $"seed-{Guid.NewGuid():N}";
        using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseInMemoryDatabase(databaseName).Options);
        BootstrapProfileSeeder.SeedWhitelists(db);
        var catchAll = db.Whitelists.Single(w => w.Scope == WhitelistScope.System && w.CertificateAuthorityId == null && w.Protocol == null);

        var sql = UpSql()[1];
        Assert.Equal("Default", catchAll.Name);
        Assert.Contains($"SET \"Name\" = {Quoted(catchAll.Name)}", sql);
        Assert.Contains("WHERE \"Name\" = 'System Default'", sql);
        Assert.Contains("AND \"IsSystemDefault\"", sql);
    }

    [Fact]
    public void Every_built_in_rule_gets_the_description_setup_now_writes()
    {
        var databaseName = $"seed-{Guid.NewGuid():N}";
        using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseInMemoryDatabase(databaseName).Options);
        BootstrapProfileSeeder.SeedWhitelists(db);

        var sql = UpSql()[2];
        Assert.Contains("AND w.\"Description\" = d.\"Old\"", sql);
        var seeded = db.Whitelists.ToList();
        Assert.Equal(9, seeded.Count);
        Assert.All(seeded, row =>
        {
            Assert.True(row.IsSystemDefault);
            Assert.NotNull(row.Description);
            Assert.Contains(Quoted(row.Description!), sql);
            Assert.DoesNotContain('/', row.Description!);
            Assert.Equal(1, row.Description!.Count(c => c == '.'));
        });
    }
}
