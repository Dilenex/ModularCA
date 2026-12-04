using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The post-quantum readiness report against a real PostgreSQL database migrated to the latest
/// migration: the same rows and the same numbers as <see cref="PostQuantumReadinessServiceTests"/>,
/// which runs on the in-memory provider and translates nothing. Opt-in through
/// <c>MODULARCA_TEST_PG</c>, as <see cref="PostgresUpgradeHarnessTests"/>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.One)]
public class PostgresPostQuantumReadinessTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    [RequiresEnvironmentFact(ServerVariable)]
    public Task Every_number_of_the_whole_instance_report() =>
        OnPostgresAsync(PostQuantumReadinessScenarios.Every_number_of_the_whole_instance_report);

    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_scoped_caller_gets_their_cas_and_no_instance_row() =>
        OnPostgresAsync(PostQuantumReadinessScenarios.A_scoped_caller_gets_their_cas_and_no_instance_row);

    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_report_narrowed_to_a_space_or_a_ca_counts_only_that() =>
        OnPostgresAsync(PostQuantumReadinessScenarios.A_report_narrowed_to_a_space_or_a_ca_counts_only_that);

    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_date_asked_for_replaces_the_sunset_date_as_the_reference() =>
        OnPostgresAsync(PostQuantumReadinessScenarios.A_date_asked_for_replaces_the_sunset_date_as_the_reference);

    /// <summary>The indexes the certificate aggregate leans on exist in a migrated database.</summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task The_indexes_the_certificate_aggregate_uses_exist() =>
        OnPostgresAsync(async db =>
        {
            var names = await db.Database
                .SqlQuery<string>($"""
                    SELECT indexname::text AS "Value" FROM pg_catalog.pg_indexes
                    WHERE schemaname = 'public'
                      AND indexname IN ('IX_Certificates_IssuerCertificateId', 'IX_Certificates_NotAfter', 'IX_CertificateRequests_IssuedCertificateId')
                    """)
                .ToListAsync();
            Assert.Equal(["IX_CertificateRequests_IssuedCertificateId", "IX_Certificates_IssuerCertificateId", "IX_Certificates_NotAfter"], names.Order(StringComparer.Ordinal));
        });

    private static async Task OnPostgresAsync(Func<ModularCADbContext, Task> scenario)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_pqready");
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

/// <summary>
/// Needs no server: the one question the readiness report asks of the certificate table
/// translates for PostgreSQL as a single aggregate statement. It reduces the request rows to
/// one line for each certificate, joins and groups in the database, and selects no
/// certificate: no row and no certificate body leaves the database, only counts.
/// </summary>
public class PostQuantumReadinessQueryTests
{
    private static readonly DateTime Now = new(2026, 12, 3, 12, 0, 0, DateTimeKind.Utc);

    private static string Sql(List<Guid>? issuers)
    {
        using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseNpgsql("Host=localhost;Database=none;Username=none;Password=none").Options);
        var after = Enumerable.Range(1, 5).Select(year => Now.AddYears(year)).ToList();
        return PostQuantumReadinessService.LiveCertificateGroups(db, Now, Now.AddYears(1), Now.AddYears(3), after, issuers).ToQueryString();
    }

    [Fact]
    public void The_live_certificates_are_counted_in_one_aggregate_that_selects_no_certificate()
    {
        var sql = Sql(null);

        // The request rows are reduced to one line for each certificate, joined, and the result grouped: both in the database.
        Assert.Equal(2, sql.Split("GROUP BY").Length - 1);
        Assert.Contains("WHERE c0.\"IssuedCertificateId\" IS NOT NULL\n    GROUP BY c0.\"IssuedCertificateId\"", sql.ReplaceLineEndings("\n"));
        Assert.Contains("LEFT JOIN (", sql);
        Assert.Contains("ON c.\"CertificateId\" = c1.\"CertificateId\"", sql);
        Assert.Contains("NOT (c.\"IsCA\") AND NOT (c.\"Revoked\") AND c.\"NotAfter\" >= @now", sql);
        Assert.EndsWith("GROUP BY c.\"IssuerCertificateId\", c1.\"KeyAlgorithm\", c1.\"KeySize\", c1.\"SignatureAlgorithm\"", sql.TrimEnd());
        // Eight counts: the total, the two expiry buckets and the five dates.
        Assert.Equal(8, sql.Split("count(*)").Length - 1);
        // One statement over each table, and nothing of a certificate or a request but the grouping columns.
        Assert.Equal(1, sql.Split("FROM \"Certificates\"").Length - 1);
        Assert.Equal(1, sql.Split("FROM \"CertificateRequests\"").Length - 1);
        foreach (var column in new[] { "RawCertificate", "\"Pem\"", "SubjectDN", "EncryptedPrivateKey", "\"CSR\"" })
            Assert.DoesNotContain(column, sql);
        Assert.DoesNotContain("IssuerCertificateId\" = ANY", sql);
    }

    [Fact]
    public void A_scoped_report_keeps_to_the_issuing_certificates_in_scope()
    {
        var sql = Sql([Guid.NewGuid(), Guid.NewGuid()]);

        Assert.Contains("c.\"IssuerCertificateId\" IS NOT NULL AND c.\"IssuerCertificateId\" = ANY (@", sql);
        Assert.Contains("GROUP BY", sql);
    }

    /// <summary>The aggregate groups on the issuer link, which is indexed, and joins on the request's link to its certificate, which is too.</summary>
    [Fact]
    public void The_columns_the_aggregate_groups_and_joins_on_are_indexed()
    {
        using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseNpgsql("Host=localhost;Database=none;Username=none;Password=none").Options);

        static bool Leads(Microsoft.EntityFrameworkCore.Metadata.IEntityType entity, string column)
            => entity.GetIndexes().Any(i => i.Properties[0].Name == column);
        Assert.True(Leads(db.Model.FindEntityType(typeof(CertificateEntity))!, nameof(CertificateEntity.IssuerCertificateId)));
        Assert.True(Leads(db.Model.FindEntityType(typeof(CertificateEntity))!, nameof(CertificateEntity.NotAfter)));
        Assert.True(Leads(db.Model.FindEntityType(typeof(CertRequestEntity))!, nameof(CertRequestEntity.IssuedCertificateId)));
    }
}
