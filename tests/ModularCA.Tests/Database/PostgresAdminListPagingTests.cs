using System.Reflection;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The admin certificate list paged on PostgreSQL when many certificates share the sort key:
/// without a unique tie-breaker, <c>OFFSET</c>/<c>LIMIT</c> pages over rows with one timestamp
/// repeated one certificate and left out another (a hub run with 218 certificates issued within
/// one second). Every order of the list now ends with the certificate id. Opt-in through
/// <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresAdminListPagingTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    /// <summary>
    /// 160 certificates under two issuers, the same serials under each, all with one subject and
    /// one validity: every sort key the list offers is shared by many rows. Each order, the
    /// default included, pages through all of them exactly once, and the same page read twice is
    /// the same rows.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task Certificates_sharing_every_sort_key_page_without_repeats_or_gaps() =>
        OnPostgresAsync(async db =>
        {
            var notBefore = new DateTime(2026, 12, 6, 8, 30, 4, DateTimeKind.Utc);
            var all = new List<Guid>();
            foreach (var issuer in new[] { "CN=Issuer A", "CN=Issuer B" })
            {
                for (var i = 0; i < 80; i++)
                {
                    var id = Guid.NewGuid();
                    all.Add(id);
                    db.Certificates.Add(new CertificateEntity
                    {
                        CertificateId = id, SerialNumber = i.ToString("X4"), SubjectDN = "CN=same", Issuer = issuer, Pem = "x",
                        NotBefore = notBefore, NotAfter = notBefore.AddDays(90),
                    });
                }
            }
            await db.SaveChangesAsync();
            db.ChangeTracker.Clear();

            var applySort = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCertificateController")
                .GetMethod("ApplySort", BindingFlags.NonPublic | BindingFlags.Static)!;
            IQueryable<CertificateEntity> Sorted(string? sort)
                => (IQueryable<CertificateEntity>)applySort.Invoke(null, [db.Certificates.AsNoTracking(), sort])!;

            const int pageSize = 7;
            foreach (var sort in new string?[] { null, "notBefore", "-notBefore", "notAfter", "-notAfter", "subject", "-subject", "serial", "-serial", "issuer", "-issuer" })
            {
                var seen = new List<Guid>();
                for (var page = 0; ; page++)
                {
                    var rows = await Sorted(sort).Skip(page * pageSize).Take(pageSize).Select(c => c.CertificateId).ToListAsync();
                    if (rows.Count == 0)
                        break;
                    Assert.Equal(rows, await Sorted(sort).Skip(page * pageSize).Take(pageSize).Select(c => c.CertificateId).ToListAsync());
                    seen.AddRange(rows);
                }
                Assert.True(seen.Count == all.Count && seen.Distinct().Count() == all.Count,
                    $"sort '{sort ?? "(default)"}': {seen.Count} rows paged, {seen.Distinct().Count()} distinct, of {all.Count}");
                Assert.Equal(all.Order(), seen.Order());
            }
        });

    private static async Task OnPostgresAsync(Func<ModularCADbContext, Task> scenario)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_paging");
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
