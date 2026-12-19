using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// The work an ACME account has when it is deactivated, for the tests of both deactivations, the
/// client's and an administrator's: a pending order with a pending authorization, which has a
/// pending challenge and one being validated; a ready order; an order a finalize is processing;
/// and a valid order with its valid authorization and challenge.
/// </summary>
internal sealed class AcmeDeactivationWork
{
    public Guid PendingOrder { get; private init; }
    public Guid ReadyOrder { get; private init; }
    public Guid ProcessingOrder { get; private init; }
    public Guid ValidOrder { get; private init; }
    public Guid PendingAuthorization { get; private init; }
    public Guid PendingChallenge { get; private init; }
    public Guid ProcessingChallenge { get; private init; }
    public Guid ValidAuthorization { get; private init; }
    public Guid ValidChallenge { get; private init; }

    /// <summary>Adds the work of account <paramref name="accountId"/> to <paramref name="db"/>; the caller saves.</summary>
    public static AcmeDeactivationWork Seed(ModularCADbContext db, Guid accountId)
    {
        var pending = new AcmeOrderEntity { AccountId = accountId, Status = "Pending" };
        var ready = new AcmeOrderEntity { AccountId = accountId, Status = "Ready" };
        var processing = new AcmeOrderEntity { AccountId = accountId, Status = "Processing" };
        var valid = new AcmeOrderEntity { AccountId = accountId, Status = "Valid" };
        var pendingAuthz = new AcmeAuthorizationEntity { OrderId = pending.Id, IdentifierValue = "pending.example", Status = "Pending" };
        var validAuthz = new AcmeAuthorizationEntity { OrderId = valid.Id, IdentifierValue = "valid.example", Status = "Valid" };
        var pendingChallenge = new AcmeChallengeEntity { AuthorizationId = pendingAuthz.Id, Type = "dns-01", Token = "t-pending", Status = "Pending" };
        var processingChallenge = new AcmeChallengeEntity { AuthorizationId = pendingAuthz.Id, Type = "http-01", Token = "t-processing", Status = "Processing" };
        var validChallenge = new AcmeChallengeEntity { AuthorizationId = validAuthz.Id, Type = "http-01", Token = "t-valid", Status = "Valid" };
        db.AcmeOrders.AddRange(pending, ready, processing, valid);
        db.AcmeAuthorizations.AddRange(pendingAuthz, validAuthz);
        db.AcmeChallenges.AddRange(pendingChallenge, processingChallenge, validChallenge);
        return new AcmeDeactivationWork
        {
            PendingOrder = pending.Id, ReadyOrder = ready.Id, ProcessingOrder = processing.Id, ValidOrder = valid.Id,
            PendingAuthorization = pendingAuthz.Id, PendingChallenge = pendingChallenge.Id, ProcessingChallenge = processingChallenge.Id,
            ValidAuthorization = validAuthz.Id, ValidChallenge = validChallenge.Id,
        };
    }

    /// <summary>
    /// The pending work is invalid; an order being processed and a challenge being validated are
    /// left to finish; the valid work is as it was.
    /// </summary>
    public void AssertCancelled(ModularCADbContext db)
    {
        string Order(Guid id) => db.AcmeOrders.AsNoTracking().Single(o => o.Id == id).Status;
        string Authorization(Guid id) => db.AcmeAuthorizations.AsNoTracking().Single(a => a.Id == id).Status;
        string Challenge(Guid id) => db.AcmeChallenges.AsNoTracking().Single(c => c.Id == id).Status;

        Assert.Equal(("Invalid", "Invalid", "Processing", "Valid"), (Order(PendingOrder), Order(ReadyOrder), Order(ProcessingOrder), Order(ValidOrder)));
        Assert.Equal(("Invalid", "Valid"), (Authorization(PendingAuthorization), Authorization(ValidAuthorization)));
        Assert.Equal(("Invalid", "Processing", "Valid"), (Challenge(PendingChallenge), Challenge(ProcessingChallenge), Challenge(ValidChallenge)));
    }
}
