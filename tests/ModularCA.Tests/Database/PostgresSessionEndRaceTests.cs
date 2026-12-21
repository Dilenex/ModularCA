using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// A sign-out of one session (<see cref="RefreshTokenRotation.EndSessionAsync"/>) racing a renewal
/// of the same session on PostgreSQL, where READ COMMITTED and row locks are real: the renewal
/// holds the presented row, the sign-out's first UPDATE waits for it and cannot see the successor
/// the renewal inserts, and the session must still end with the successor revoked. Opt-in through
/// <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Two)]
public class PostgresSessionEndRaceTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task A_sign_out_waiting_on_a_renewal_revokes_the_successor_the_renewal_commits()
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_sessionend");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            ModularCADbContext Open() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);

            var userId = Guid.NewGuid();
            var jwt = new JwtTokenService(new SystemConfig { JWT = new JwtConfig { Secret = new string('k', 64) } });
            var presented = jwt.GenerateRefreshToken(userId, "127.0.0.1", 0);
            var successor = jwt.GenerateRefreshToken(userId, "127.0.0.1", 0);
            successor.FamilyId = presented.FamilyId;
            await using (var seed = Open())
            {
                seed.Users.Add(new UserEntity { Id = userId, Username = "race-rita", Email = "race-rita@example.test", IsActive = true, SecurityStamp = "s" });
                seed.RefreshTokens.Add(presented);
                await seed.SaveChangesAsync();
            }

            // The renewal, as RefreshTokenRotation.RotateAsync writes it, left open.
            await using var renewer = Open();
            await using var rotation = await renewer.Database.BeginTransactionAsync();
            Assert.Equal(1, await renewer.RefreshTokens
                .Where(t => t.Id == presented.Id && !t.IsRevoked)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(t => t.IsRevoked, true)
                    .SetProperty(t => t.RevokedAt, DateTime.UtcNow)
                    .SetProperty(t => t.ReplacedByToken, successor.Token)));
            renewer.RefreshTokens.Add(successor);
            await renewer.SaveChangesAsync();

            var end = Task.Run(async () =>
            {
                await using var db = Open();
                return await RefreshTokenRotation.EndSessionAsync(db, presented.Id, presented.FamilyId, DateTime.UtcNow);
            });
            Assert.NotSame(end, await Task.WhenAny(end, Task.Delay(TimeSpan.FromSeconds(2))));
            await rotation.CommitAsync();

            Assert.Equal(1, await end.WaitAsync(TimeSpan.FromSeconds(30)));
            await using var after = Open();
            Assert.True(await after.RefreshTokens.Where(t => t.Id == successor.Id).Select(t => t.IsRevoked).SingleAsync());
            Assert.False(await after.RefreshTokens.AnyAsync(t => t.FamilyId == presented.FamilyId && !t.IsRevoked));
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }
}
