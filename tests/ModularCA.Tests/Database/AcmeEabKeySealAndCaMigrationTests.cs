using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The 0.4.7 migration <c>AcmeEabKeySealAndCa</c>, read without a database: the key in the clear
/// becomes nullable and is erased from every used key, an unused key keeps it (the start-time pass
/// seals it), and the sealed key and the CA a key is bound to are new nullable columns, the CA under
/// a key that deletes the key with its CA. No existing key is bound to a CA.
/// </summary>
public class AcmeEabKeySealAndCaMigrationTests
{
    private const string Suffix = "_AcmeEabKeySealAndCa";

    private static Migration Load()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var assembly = db.GetService<IMigrationsAssembly>();
        var (_, type) = Assert.Single(assembly.Migrations, m => m.Key.EndsWith(Suffix, StringComparison.Ordinal));
        return assembly.CreateMigration(type, db.Database.ProviderName!);
    }

    [Fact]
    public void It_sorts_after_the_protocol_default_request_profile_migration()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var id = Assert.Single(db.GetService<IMigrationsAssembly>().Migrations.Keys, k => k.EndsWith(Suffix, StringComparison.Ordinal));
        Assert.True(string.CompareOrdinal(id, "20261217231218_ProtocolDefaultRequestProfile") > 0);
    }

    [Fact]
    public void It_keeps_unused_keys_erases_used_ones_and_binds_none()
    {
        var up = Load().UpOperations;

        var hmac = Assert.Single(up.OfType<AlterColumnOperation>());
        Assert.Equal(("AcmeEabKeys", "HmacKey"), (hmac.Table, hmac.Name));
        Assert.True(hmac.IsNullable);

        var columns = up.OfType<AddColumnOperation>().ToDictionary(c => c.Name);
        Assert.Equal(new[] { "CertificateAuthorityId", "HmacKeyWrapped" }, columns.Keys.Order());
        Assert.All(columns.Values, c => Assert.True(c.IsNullable && c.DefaultValue == null && c.DefaultValueSql == null));

        var key = Assert.Single(up.OfType<AddForeignKeyOperation>());
        Assert.Equal("CertificateAuthorities", key.PrincipalTable);
        Assert.Equal(ReferentialAction.Cascade, key.OnDelete);

        var sql = Assert.Single(up.OfType<SqlOperation>()).Sql;
        Assert.Equal("UPDATE \"AcmeEabKeys\" SET \"HmacKey\" = NULL WHERE \"IsUsed\";", sql);
        Assert.Empty(up.OfType<UpdateDataOperation>());
    }

    /// <summary>
    /// Down deletes the unused keys with no key in the clear before the column is required again:
    /// an older build would read their empty key as a key every CA accepts.
    /// </summary>
    [Fact]
    public void Down_deletes_the_keys_an_older_build_could_not_hold_to_their_seal_or_their_ca()
    {
        var down = Load().DownOperations;
        var first = Assert.IsType<SqlOperation>(down[0]);
        Assert.Equal("DELETE FROM \"AcmeEabKeys\" WHERE \"HmacKey\" IS NULL AND NOT \"IsUsed\";", first.Sql);
    }

    [Fact]
    public void The_model_deletes_a_key_with_its_ca()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var key = db.Model.FindEntityType(typeof(AcmeEabKeyEntity))!.GetForeignKeys()
            .Single(k => k.PrincipalEntityType.ClrType == typeof(CertificateAuthorityEntity));
        Assert.Equal(DeleteBehavior.Cascade, key.DeleteBehavior);
    }
}
