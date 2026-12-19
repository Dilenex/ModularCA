using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// A deactivation on SQLite, so the conditional statements run as they do on PostgreSQL: the
/// account changes only from valid, so of two deactivations exactly one takes effect; the work
/// it cancels is moved only from the states it expects, so an order a finalize already claimed
/// is left to finish; and a challenge validated after the deactivation does not make its order
/// ready again.
/// </summary>
public sealed class AcmeDeactivationRaceTests : IDisposable
{
    private readonly SqliteConnection _connection = new("DataSource=:memory:");

    public AcmeDeactivationRaceTests()
    {
        _connection.Open();
        using var db = Context();
        db.Database.EnsureCreated();
    }

    public void Dispose() => _connection.Dispose();

    private ModularCADbContext Context() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

    private async Task<Guid> AccountAsync(string status = "Valid")
    {
        await using var db = Context();
        var account = new AcmeAccountEntity { JwkJson = "{}", JwkThumbprint = Guid.NewGuid().ToString("N"), Status = status };
        db.AcmeAccounts.Add(account);
        await db.SaveChangesAsync();
        return account.Id;
    }

    [Fact]
    public async Task Of_two_deactivations_only_the_first_changes_the_account()
    {
        var id = await AccountAsync();

        await using (var db = Context())
            Assert.Equal("revoked", (await new AcmeAccountService(db).DeactivateAsync(id, byAdministrator: true))?.Status);
        await using (var db = Context())
            Assert.Null(await new AcmeAccountService(db).DeactivateAsync(id));
        await using (var db = Context())
            Assert.Null(await new AcmeAccountService(db).DeactivateAsync(Guid.NewGuid()));

        await using var read = Context();
        Assert.Equal("Revoked", (await read.AcmeAccounts.SingleAsync()).Status);
    }

    [Fact]
    public async Task A_deactivation_cancels_pending_work_and_leaves_an_order_being_processed()
    {
        var id = await AccountAsync();
        AcmeDeactivationWork work;
        await using (var db = Context())
        {
            work = AcmeDeactivationWork.Seed(db, id);
            await db.SaveChangesAsync();
        }

        await using (var db = Context())
        {
            // A row the context already tracks is read again after the statements.
            var tracked = await db.AcmeOrders.SingleAsync(o => o.Id == work.ReadyOrder);
            Assert.NotNull(await new AcmeAccountService(db).DeactivateAsync(id));
            Assert.Equal("Invalid", tracked.Status);
        }

        await using var read = Context();
        work.AssertCancelled(read);
    }

    /// <summary>
    /// A finalize that claimed the ready order first keeps it: the deactivation does not overwrite
    /// processing. One that comes second finds the order invalid and cannot claim it.
    /// </summary>
    [Fact]
    public async Task A_finalize_and_a_deactivation_do_not_overwrite_each_other()
    {
        var first = await AccountAsync();
        var second = await AccountAsync();
        Guid claimedFirst, claimedSecond;
        await using (var db = Context())
        {
            var a = new AcmeOrderEntity { AccountId = first, Status = "Ready" };
            var b = new AcmeOrderEntity { AccountId = second, Status = "Ready" };
            db.AcmeOrders.AddRange(a, b);
            await db.SaveChangesAsync();
            (claimedFirst, claimedSecond) = (a.Id, b.Id);
        }

        await using (var db = Context())
        {
            var order = await db.AcmeOrders.SingleAsync(o => o.Id == claimedFirst);
            Assert.True(await AcmeOrderService.TryBeginProcessingAsync(db, order));
        }
        await using (var db = Context())
            Assert.NotNull(await new AcmeAccountService(db).DeactivateAsync(first));

        await using (var db = Context())
            Assert.NotNull(await new AcmeAccountService(db).DeactivateAsync(second));
        await using (var db = Context())
        {
            var order = await db.AcmeOrders.SingleAsync(o => o.Id == claimedSecond);
            Assert.False(await AcmeOrderService.TryBeginProcessingAsync(db, order));
        }

        await using var read = Context();
        Assert.Equal("Processing", (await read.AcmeOrders.SingleAsync(o => o.Id == claimedFirst)).Status);
        Assert.Equal("Invalid", (await read.AcmeOrders.SingleAsync(o => o.Id == claimedSecond)).Status);
    }

    /// <summary>
    /// A challenge validated after its account was deactivated, whose authorization the
    /// deactivation had not reached: the authorization may complete, but the order of a
    /// deactivated account never becomes ready. With a valid account it does.
    /// </summary>
    [Theory]
    [InlineData("Revoked", "Pending")]
    [InlineData("Deactivated", "Pending")]
    [InlineData("Valid", "Ready")]
    public async Task A_late_challenge_does_not_make_an_order_of_a_deactivated_account_ready(string accountStatus, string expectedOrder)
    {
        var id = await AccountAsync(accountStatus);
        Guid order, authz;
        await using (var db = Context())
        {
            var o = new AcmeOrderEntity { AccountId = id, Status = "Pending" };
            var a = new AcmeAuthorizationEntity { OrderId = o.Id, IdentifierValue = "late.example", Status = "Pending" };
            db.AcmeOrders.Add(o);
            db.AcmeAuthorizations.Add(a);
            db.AcmeChallenges.Add(new AcmeChallengeEntity { AuthorizationId = a.Id, Type = "http-01", Token = "t", Status = "Valid" });
            await db.SaveChangesAsync();
            (order, authz) = (o.Id, a.Id);
        }

        await using (var db = Context())
            await new AcmeAuthorizationService(db).EvaluateAsync(authz);

        await using var read = Context();
        Assert.Equal(expectedOrder, (await read.AcmeOrders.SingleAsync(o => o.Id == order)).Status);
    }

    /// <summary>An authorization a deactivation made invalid stays invalid when its challenge is validated late.</summary>
    [Fact]
    public async Task A_late_challenge_does_not_revive_an_authorization_the_deactivation_ended()
    {
        var id = await AccountAsync();
        Guid authz;
        await using (var db = Context())
        {
            var o = new AcmeOrderEntity { AccountId = id, Status = "Pending" };
            var a = new AcmeAuthorizationEntity { OrderId = o.Id, IdentifierValue = "late.example", Status = "Pending" };
            db.AcmeOrders.Add(o);
            db.AcmeAuthorizations.Add(a);
            db.AcmeChallenges.Add(new AcmeChallengeEntity { AuthorizationId = a.Id, Type = "http-01", Token = "t", Status = "Valid" });
            await db.SaveChangesAsync();
            authz = a.Id;
        }

        await using (var db = Context())
        {
            var service = new AcmeAuthorizationService(db);
            _ = await db.AcmeAuthorizations.SingleAsync(a => a.Id == authz);
            await using (var other = Context())
                Assert.NotNull(await new AcmeAccountService(other).DeactivateAsync(id));
            await service.EvaluateAsync(authz);
        }

        await using var read = Context();
        Assert.Equal("Invalid", (await read.AcmeAuthorizations.SingleAsync()).Status);
        Assert.Equal("Invalid", (await read.AcmeOrders.SingleAsync()).Status);
    }
}
