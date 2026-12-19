using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The 0.4.7 migration <c>EnrollmentCredentialTargets</c>, read without a database: it adds a name,
/// a revocation time and the named-target flag to enrollment tokens and the token a request was
/// made with, and writes no data, so every existing token keeps the earlier resolution
/// (<c>NamedTarget</c> false) and no existing request names a token.
/// </summary>
public class EnrollmentCredentialTargetsMigrationTests
{
    private const string Suffix = "_EnrollmentCredentialTargets";

    private static Migration Load()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var assembly = db.GetService<IMigrationsAssembly>();
        var (_, type) = Assert.Single(assembly.Migrations, m => m.Key.EndsWith(Suffix, StringComparison.Ordinal));
        return assembly.CreateMigration(type, db.Database.ProviderName!);
    }

    [Fact]
    public void It_sorts_after_the_acme_key_migration()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var id = Assert.Single(db.GetService<IMigrationsAssembly>().Migrations.Keys, k => k.EndsWith(Suffix, StringComparison.Ordinal));
        Assert.True(string.CompareOrdinal(id, "20261218003001_AcmeEabKeySealAndCa") > 0);
    }

    [Fact]
    public void It_adds_the_columns_and_writes_no_data()
    {
        var up = Load().UpOperations;
        var columns = up.OfType<AddColumnOperation>().ToDictionary(c => (c.Table, c.Name));
        Assert.Equal(
            [("CertificateRequests", "EnrollmentTokenId"), ("EnrollmentTokens", "Name"), ("EnrollmentTokens", "NamedTarget"), ("EnrollmentTokens", "RevokedAt")],
            columns.Keys.Order().ToList());

        var named = columns[("EnrollmentTokens", "NamedTarget")];
        Assert.False(named.IsNullable);
        Assert.Equal(false, named.DefaultValue);
        Assert.Null(named.DefaultValueSql);
        foreach (var key in new[] { ("CertificateRequests", "EnrollmentTokenId"), ("EnrollmentTokens", "Name"), ("EnrollmentTokens", "RevokedAt") })
        {
            Assert.True(columns[key].IsNullable);
            Assert.Null(columns[key].DefaultValue);
        }

        var index = Assert.Single(up.OfType<CreateIndexOperation>());
        Assert.Equal("CertificateRequests", index.Table);
        Assert.Equal(["EnrollmentTokenId"], index.Columns);
        Assert.Empty(up.OfType<AddForeignKeyOperation>());
        Assert.Empty(up.OfType<SqlOperation>());
        Assert.Empty(up.OfType<UpdateDataOperation>());
        Assert.Empty(up.OfType<InsertDataOperation>());
    }

    [Fact]
    public void The_model_keeps_the_request_column_free_of_a_key()
    {
        using var db = new ModularCADbContextFactory().CreateDbContext([]);
        var request = db.Model.FindEntityType(typeof(CertRequestEntity))!;
        Assert.DoesNotContain(request.GetForeignKeys(), k => k.Properties.Any(p => p.Name == nameof(CertRequestEntity.EnrollmentTokenId)));
        Assert.Contains(request.GetIndexes(), i => i.Properties.Count == 1 && i.Properties[0].Name == nameof(CertRequestEntity.EnrollmentTokenId));
    }
}
