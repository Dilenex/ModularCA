using System.Text.Json;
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
/// The 0.4.7 migration that keeps open, on upgrade, each IP access area (Admin, Auth, Setup,
/// Public) that had no enabled rule, now that such an area falls back to the System catch-all.
/// These read the migration's SQL without a database; <see cref="PostgresIpAccessAreasKeptOpenTests"/>
/// runs it on PostgreSQL.
/// </summary>
public class IpAccessAreasKeptOpenMigrationTests
{
    internal static Migration Load()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var assembly = db.GetService<IMigrationsAssembly>();
        var (_, type) = Assert.Single(assembly.Migrations, m => m.Key.EndsWith("_IpAccessAreasKeptOpen", StringComparison.Ordinal));
        return assembly.CreateMigration(type, db.Database.ProviderName!);
    }

    /// <summary>The statements of <c>Up</c>, in order.</summary>
    internal static IReadOnlyList<string> UpSql()
        => Load().UpOperations.Select(o => Assert.IsType<SqlOperation>(o).Sql).ToList();

    [Fact]
    public void It_changes_data_only_inside_the_migration_transaction_and_has_nothing_to_undo()
    {
        var migration = Load();
        Assert.Equal(2, migration.UpOperations.Count);
        Assert.All(migration.UpOperations, o => Assert.False(Assert.IsType<SqlOperation>(o).SuppressTransaction));
        Assert.Empty(migration.DownOperations);
    }

    [Fact]
    public void It_writes_the_any_address_list_as_the_entity_serializes_it()
    {
        var json = JsonSerializer.Serialize(WhitelistDefaults.AllAddressesCidrs.ToList());
        Assert.All(UpSql(), sql => Assert.Contains($"'{json}'", sql));
    }

    [Fact]
    public void It_inserts_only_into_a_table_that_already_has_rows()
    {
        var insert = UpSql()[1];
        Assert.StartsWith("INSERT INTO \"Whitelists\"", insert);
        Assert.Contains("WHERE EXISTS (SELECT 1 FROM \"Whitelists\")", insert);
    }

    [Fact]
    public void It_names_the_rows_it_adds_as_the_bootstrap_seeder_names_them()
    {
        var databaseName = $"seed-{Guid.NewGuid():N}";
        using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseInMemoryDatabase(databaseName).Options);
        BootstrapProfileSeeder.SeedWhitelists(db);
        var insert = UpSql()[1];

        foreach (var scope in new[] { WhitelistScope.Admin, WhitelistScope.Auth, WhitelistScope.Setup, WhitelistScope.Public })
        {
            var seeded = db.Whitelists.Single(w => w.Scope == scope && w.CertificateAuthorityId == null && w.Protocol == null);
            Assert.True(seeded.IsSystemDefault);
            Assert.Contains($"('{scope}', '{seeded.Name}')", insert);
        }
    }
}
