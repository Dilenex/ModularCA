using System.Data.Common;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// The failed-validation budget the challenge endpoint now reads, and the key-change conflict
/// that loses the race to the unique thumbprint index.
/// </summary>
public class AcmeAccountLimitsAndKeyRaceTests
{
    /// <summary>
    /// Nothing to wait for until the fifth failure in the hour; then about an hour, until the
    /// first of the five leaves the window. Reading the budget records nothing.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_failed_validation_budget_names_a_wait_once_spent(bool distributedCache)
    {
        IDistributedCache? cache = distributedCache
            ? new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()))
            : null;
        var limiter = new AcmeAccountRateLimiter(cache);
        var account = Guid.NewGuid();

        for (var i = 0; i < 5; i++)
        {
            Assert.Null(await limiter.FailedValidationRetryAfterAsync(account));
            Assert.True(await limiter.TryRecordFailedValidationAsync(account));
        }

        var wait = await limiter.FailedValidationRetryAfterAsync(account);
        Assert.NotNull(wait);
        Assert.InRange(wait.Value, TimeSpan.FromMinutes(59), TimeSpan.FromHours(1));
        Assert.Null(await limiter.FailedValidationRetryAfterAsync(Guid.NewGuid()));
        Assert.False(await limiter.TryRecordFailedValidationAsync(account));
    }

    /// <summary>Inserts a competing account holding <see cref="Thumbprint"/> just before the next save.</summary>
    private sealed class Competitor : SaveChangesInterceptor
    {
        public required string Thumbprint { get; init; }
        public Guid? InsertedId { get; private set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (InsertedId == null)
            {
                InsertedId = Guid.NewGuid();
                var connection = eventData.Context!.Database.GetDbConnection();
                await using DbCommand insert = connection.CreateCommand();
                insert.CommandText = "INSERT INTO \"AcmeAccounts\" (\"Id\", \"JwkJson\", \"JwkThumbprint\", \"ContactsJson\", \"Status\", \"TermsOfServiceAgreed\", \"CreatedAt\") "
                    + "VALUES ($id, '{}', $thumb, '[]', 'Valid', 1, $now)";
                AddParameter(insert, "$id", InsertedId.Value.ToString().ToUpperInvariant());
                AddParameter(insert, "$thumb", Thumbprint);
                AddParameter(insert, "$now", DateTime.UtcNow);
                await insert.ExecuteNonQueryAsync(cancellationToken);
            }
            return result;
        }

        private static void AddParameter(DbCommand command, string name, object value)
        {
            var parameter = command.CreateParameter();
            parameter.ParameterName = name;
            parameter.Value = value;
            command.Parameters.Add(parameter);
        }
    }

    /// <summary>
    /// The finding: two rollovers to one key that both passed the in-use check ended with one of
    /// them failing on the unique index, unmapped. The loser's failure is now the same conflict
    /// the check raises, naming the account that holds the key, and the loser's account and
    /// context are left as they were.
    /// </summary>
    [Fact]
    public async Task A_key_change_that_loses_the_race_to_the_index_names_the_holder()
    {
        using var connection = new SqliteConnection("DataSource=:memory:");
        connection.Open();
        var taken = $"race-{Guid.NewGuid():N}";
        var competitor = new Competitor { Thumbprint = taken };
        Guid accountId;
        await using (var setup = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(connection).Options))
        {
            setup.Database.EnsureCreated();
            var account = new AcmeAccountEntity { JwkJson = "{}", JwkThumbprint = "original" };
            setup.AcmeAccounts.Add(account);
            await setup.SaveChangesAsync();
            accountId = account.Id;
        }

        await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseSqlite(connection).AddInterceptors(competitor).Options);
        var service = new AcmeAccountService(db);

        var conflict = await Assert.ThrowsAsync<AcmeAccountKeyConflictException>(
            () => service.KeyChangeAsync(accountId, "{\"new\":true}", taken));

        Assert.Equal(competitor.InsertedId, conflict.ExistingAccountId);
        Assert.DoesNotContain(db.ChangeTracker.Entries(), e => e.State != EntityState.Unchanged);
        db.ChangeTracker.Clear();
        Assert.Equal("original", (await db.AcmeAccounts.SingleAsync(a => a.Id == accountId)).JwkThumbprint);
    }
}
