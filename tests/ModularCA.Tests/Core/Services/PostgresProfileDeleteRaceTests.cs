using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Tests.TestUtils;
using ModularCA.Tests.Database;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The delete of a profile (<see cref="ProfileUsage.DeleteAsync"/>) on PostgreSQL, where its row
/// lock is real: a template being saved under the profile while the delete runs is seen, so the
/// delete is refused and the template is not cascaded away, and a profile nothing uses goes.
/// Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresProfileDeleteRaceTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task A_template_saved_while_its_profile_is_deleted_keeps_the_profile()
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_profiledel");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            ModularCADbContext Open() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);

            var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "race-root", Label = "race-root", IsEnabled = true };
            var used = new CertProfileEntity { Id = Guid.NewGuid(), Name = "race-used", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
            var unused = new CertProfileEntity { Id = Guid.NewGuid(), Name = "race-unused", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
            var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "race-signing" };
            await using (var seed = Open())
            {
                seed.AddRange(ca, used, unused, signing);
                await seed.SaveChangesAsync();
            }

            await using var writer = Open();
            await using var saving = await writer.Database.BeginTransactionAsync();
            writer.CertificateTemplates.Add(new CertificateTemplateEntity
            {
                Id = Guid.NewGuid(), Name = "race-template", CaId = ca.Id, CertProfileId = used.Id, SigningProfileId = signing.Id, IsEnabled = true,
            });
            await writer.SaveChangesAsync();

            var delete = Task.Run(() => DeleteAsync(Open, used.Id));
            Assert.NotSame(delete, await Task.WhenAny(delete, Task.Delay(TimeSpan.FromSeconds(2))));
            await saving.CommitAsync();

            var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => delete.WaitAsync(TimeSpan.FromSeconds(30)));
            Assert.Contains("race-template", refused.Message);

            Assert.True(await DeleteAsync(Open, unused.Id));

            await using var after = Open();
            Assert.Equal(1, await after.CertificateTemplates.CountAsync(t => t.Name == "race-template"));
            Assert.Equal([used.Id], await after.CertProfiles.Where(p => p.Id == used.Id || p.Id == unused.Id).Select(p => p.Id).ToListAsync());
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }

    private static async Task<bool> DeleteAsync(Func<ModularCADbContext> open, Guid id)
    {
        await using var db = open();
        return await ProfileUsage.DeleteAsync(db, ProfileKind.Certificate, id, async () =>
        {
            db.CertProfiles.Remove(await db.CertProfiles.SingleAsync(p => p.Id == id));
            await db.SaveChangesAsync();
        }, null, ErrorCodes.CertProfileInUse);
    }
}
