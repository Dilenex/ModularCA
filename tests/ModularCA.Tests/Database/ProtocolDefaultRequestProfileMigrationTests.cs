using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The 0.4.7 migration <c>ProtocolDefaultRequestProfile</c>, read without a database: it adds a
/// nullable request profile to the protocol defaults under a RESTRICT key and writes no data, so
/// no existing default, and no CA, is given a request profile by the upgrade.
/// </summary>
public class ProtocolDefaultRequestProfileMigrationTests
{
    private const string Suffix = "_ProtocolDefaultRequestProfile";

    private static Migration Load()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var assembly = db.GetService<IMigrationsAssembly>();
        var (_, type) = Assert.Single(assembly.Migrations, m => m.Key.EndsWith(Suffix, StringComparison.Ordinal));
        return assembly.CreateMigration(type, db.Database.ProviderName!);
    }

    [Fact]
    public void It_sorts_after_the_restart_flags_migration()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var id = Assert.Single(db.GetService<IMigrationsAssembly>().Migrations.Keys, k => k.EndsWith(Suffix, StringComparison.Ordinal));
        Assert.True(string.CompareOrdinal(id, "20261217120000_RestartFlagsAndAccessRuleWording") > 0);
    }

    [Fact]
    public void It_adds_a_nullable_column_under_a_restrict_key_and_writes_no_data()
    {
        var up = Load().UpOperations;
        var column = Assert.Single(up.OfType<AddColumnOperation>());
        Assert.Equal(("ProtocolDefaults", "RequestProfileId"), (column.Table, column.Name));
        Assert.True(column.IsNullable);
        Assert.Null(column.DefaultValue);
        Assert.Null(column.DefaultValueSql);

        var key = Assert.Single(up.OfType<AddForeignKeyOperation>());
        Assert.Equal("RequestProfiles", key.PrincipalTable);
        Assert.Equal(ReferentialAction.Restrict, key.OnDelete);

        Assert.Empty(up.OfType<SqlOperation>());
        Assert.Empty(up.OfType<UpdateDataOperation>());
        Assert.Empty(up.OfType<InsertDataOperation>());
    }

    [Fact]
    public void The_model_keeps_the_key_restrict()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var key = db.Model.FindEntityType(typeof(ProtocolDefaultEntity))!.GetForeignKeys()
            .Single(k => k.PrincipalEntityType.ClrType == typeof(RequestProfileEntity));
        Assert.Equal(DeleteBehavior.Restrict, key.DeleteBehavior);
    }
}
