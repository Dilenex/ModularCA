using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Database-backed ACME account management including creation, lookup, deactivation, and key change.
/// </summary>
public class AcmeAccountService(ModularCADbContext db) : IAcmeAccountService
{
    private readonly ModularCADbContext _db = db;

    /// <summary>
    /// Creates a new ACME account bound to <paramref name="certificateAuthorityId"/>, the CA its
    /// new-account request addressed. <paramref name="caLabel"/> is the route label it came in
    /// under, kept for display and audit.
    /// </summary>
    public async Task<AcmeAccountDto> CreateAsync(string jwkJson, string thumbprint, List<string>? contacts, bool termsAgreed, Guid certificateAuthorityId, string? caLabel = null)
    {
        var entity = new AcmeAccountEntity
        {
            JwkJson = jwkJson,
            JwkThumbprint = thumbprint,
            ContactsJson = JsonSerializer.Serialize(contacts ?? []),
            TermsOfServiceAgreed = termsAgreed,
            Status = nameof(AcmeAccountStatus.Valid),
            CreatedAt = DateTime.UtcNow,
            CaLabel = string.IsNullOrWhiteSpace(caLabel) ? null : caLabel,
            CertificateAuthorityId = certificateAuthorityId,
        };

        _db.AcmeAccounts.Add(entity);
        await _db.SaveChangesAsync();
        return MapToDto(entity);
    }

    /// <summary>
    /// Returns the raw account status string so the
    /// <c>new-account</c> fast path can reject deactivated accounts with
    /// <c>urn:ietf:params:acme:error:unauthorized</c>.
    /// </summary>
    public async Task<string?> GetStatusByThumbprintAsync(string thumbprint)
    {
        return await _db.AcmeAccounts
            .Where(a => a.JwkThumbprint == thumbprint)
            .Select(a => a.Status)
            .FirstOrDefaultAsync();
    }

    /// <inheritdoc />
    public async Task<Guid?> GetBoundCaIdAsync(Guid id)
    {
        return await _db.AcmeAccounts
            .Where(a => a.Id == id)
            .Select(a => a.CertificateAuthorityId)
            .FirstOrDefaultAsync();
    }

    /// <inheritdoc />
    public async Task<CertificateAuthorityEntity?> GetBoundCaAsync(Guid id)
    {
        var caId = await GetBoundCaIdAsync(id);
        if (caId == null)
            return null;
        return await _db.CertificateAuthorities.AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == caId && c.IsEnabled);
    }

    /// <inheritdoc />
    public async Task<bool> BindAsync(Guid id, Guid certificateAuthorityId, string? caLabel)
    {
        var entity = await _db.AcmeAccounts.FindAsync(id);
        if (entity == null || entity.CertificateAuthorityId != null)
            return false;

        entity.CertificateAuthorityId = certificateAuthorityId;
        entity.CaLabel = string.IsNullOrWhiteSpace(caLabel) ? null : caLabel;
        await _db.SaveChangesAsync();
        return true;
    }

    public async Task<AcmeAccountDto?> GetByIdAsync(Guid id)
    {
        var entity = await _db.AcmeAccounts.FindAsync(id);
        return entity == null ? null : MapToDto(entity);
    }

    public async Task<string?> GetJwkByIdAsync(Guid id)
    {
        var entity = await _db.AcmeAccounts.FindAsync(id);
        return entity?.JwkJson;
    }

    public async Task<AcmeAccountDto?> GetByThumbprintAsync(string thumbprint)
    {
        var entity = await _db.AcmeAccounts
            .Where(a => a.JwkThumbprint == thumbprint)
            .FirstOrDefaultAsync();
        return entity == null ? null : MapToDto(entity);
    }

    public async Task<AcmeAccountDto> UpdateAsync(Guid id, UpdateAcmeAccountRequest request)
    {
        var entity = await _db.AcmeAccounts.FindAsync(id)
            ?? throw new InvalidOperationException("Account not found.");

        if (entity.Status != nameof(AcmeAccountStatus.Valid))
            throw new InvalidOperationException("Account is not active.");

        if (request.Contact != null)
            entity.ContactsJson = JsonSerializer.Serialize(request.Contact);

        await _db.SaveChangesAsync();
        return MapToDto(entity);
    }

    /// <inheritdoc />
    /// <remarks>
    /// On a relational database each change is a conditional UPDATE on the state it expects, in
    /// one transaction: the account from valid, orders from pending or ready, authorizations
    /// from pending, challenges from pending. A finalize that claimed an order (ready to
    /// processing) first keeps it, and the order completes; one that comes second finds it
    /// invalid. The in-memory provider, which has neither, gets the same checks on tracked rows;
    /// it serves the unit tests only.
    /// </remarks>
    public async Task<AcmeAccountDto?> DeactivateAsync(Guid id, bool byAdministrator = false)
    {
        var valid = nameof(AcmeAccountStatus.Valid);
        var to = byAdministrator ? nameof(AcmeAccountStatus.Revoked) : nameof(AcmeAccountStatus.Deactivated);
        var pending = nameof(AcmeOrderStatus.Pending);
        var ready = nameof(AcmeOrderStatus.Ready);
        var invalidOrder = nameof(AcmeOrderStatus.Invalid);
        var pendingAuthz = nameof(AcmeAuthorizationStatus.Pending);
        var invalidAuthz = nameof(AcmeAuthorizationStatus.Invalid);
        var pendingChallenge = nameof(AcmeChallengeStatus.Pending);
        var invalidChallenge = nameof(AcmeChallengeStatus.Invalid);
        var orderIds = _db.AcmeOrders.Where(o => o.AccountId == id).Select(o => o.Id);

        if (_db.Database.IsRelational())
        {
            await using var tx = _db.Database.CurrentTransaction == null ? await _db.Database.BeginTransactionAsync() : null;
            if (await _db.AcmeAccounts.Where(a => a.Id == id && a.Status == valid)
                    .ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, to)) != 1)
                return null;
            await _db.AcmeOrders.Where(o => o.AccountId == id && (o.Status == pending || o.Status == ready))
                .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, invalidOrder));
            await _db.AcmeAuthorizations.Where(a => orderIds.Contains(a.OrderId) && a.Status == pendingAuthz)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, invalidAuthz));
            await _db.AcmeChallenges.Where(c => c.Status == pendingChallenge
                    && _db.AcmeAuthorizations.Any(a => a.Id == c.AuthorizationId && a.Status == invalidAuthz && orderIds.Contains(a.OrderId)))
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.Status, invalidChallenge));
            if (tx != null)
                await tx.CommitAsync();
            // The statements bypass the change tracker; rows it already holds are read again.
            foreach (var entry in _db.ChangeTracker.Entries()
                         .Where(e => e.Entity is AcmeAccountEntity or AcmeOrderEntity or AcmeAuthorizationEntity or AcmeChallengeEntity).ToList())
                await entry.ReloadAsync();
        }
        else
        {
            var entity = await _db.AcmeAccounts.FindAsync(id);
            if (entity == null)
                return null;
            await _db.Entry(entity).ReloadAsync();
            if (entity.Status != valid)
                return null;
            entity.Status = to;
            foreach (var order in await _db.AcmeOrders.Where(o => o.AccountId == id && (o.Status == pending || o.Status == ready)).ToListAsync())
                order.Status = invalidOrder;
            var ids = await orderIds.ToListAsync();
            var authorizations = await _db.AcmeAuthorizations.Where(a => ids.Contains(a.OrderId) && a.Status == pendingAuthz).ToListAsync();
            foreach (var authorization in authorizations)
                authorization.Status = invalidAuthz;
            await _db.SaveChangesAsync();
            var invalidIds = await _db.AcmeAuthorizations.Where(a => ids.Contains(a.OrderId) && a.Status == invalidAuthz).Select(a => a.Id).ToListAsync();
            foreach (var challenge in await _db.AcmeChallenges.Where(c => invalidIds.Contains(c.AuthorizationId) && c.Status == pendingChallenge).ToListAsync())
                challenge.Status = invalidChallenge;
            await _db.SaveChangesAsync();
        }

        var account = await _db.AcmeAccounts.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id);
        return account == null ? null : MapToDto(account);
    }

    /// <summary>
    /// Replaces the key of account <paramref name="accountId"/> (RFC 8555 §7.3.5). A key that
    /// already belongs to another account is refused with
    /// <see cref="AcmeAccountKeyConflictException"/> naming that account, whether the check finds
    /// it or the unique index on the thumbprint refuses the write because another request took
    /// the key in between; the account then keeps its key.
    /// </summary>
    public async Task KeyChangeAsync(Guid accountId, string newJwkJson, string newThumbprint)
    {
        var entity = await _db.AcmeAccounts.FindAsync(accountId)
            ?? throw new InvalidOperationException("Account not found.");

        if (entity.Status != nameof(AcmeAccountStatus.Valid))
            throw new InvalidOperationException("Account is not active.");

        if (await HolderOfKeyAsync(newThumbprint, accountId) is Guid holder)
            throw new AcmeAccountKeyConflictException(holder);

        entity.JwkJson = newJwkJson;
        entity.JwkThumbprint = newThumbprint;
        try
        {
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            var entry = _db.Entry(entity);
            entry.CurrentValues.SetValues(entry.OriginalValues);
            entry.State = EntityState.Unchanged;
            if (await HolderOfKeyAsync(newThumbprint, accountId) is Guid racer)
                throw new AcmeAccountKeyConflictException(racer);
            throw;
        }
    }

    /// <summary>The account other than <paramref name="exceptAccountId"/> whose key has <paramref name="thumbprint"/>, read from the database.</summary>
    private Task<Guid?> HolderOfKeyAsync(string thumbprint, Guid exceptAccountId) =>
        _db.AcmeAccounts.AsNoTracking()
            .Where(a => a.JwkThumbprint == thumbprint && a.Id != exceptAccountId)
            .Select(a => (Guid?)a.Id)
            .FirstOrDefaultAsync();

    private static AcmeAccountDto MapToDto(AcmeAccountEntity entity) => new()
    {
        Id = entity.Id,
        Status = entity.Status.ToLowerInvariant(),
        Contact = JsonSerializer.Deserialize<List<string>>(entity.ContactsJson) ?? [],
        TermsOfServiceAgreed = entity.TermsOfServiceAgreed,
        CreatedAt = entity.CreatedAt
    };
}

/// <summary>
/// A key rollover refused because the new key already belongs to another account. RFC 8555 §7.3.5
/// answers it 409 (Conflict) with the URL of that account in the <c>Location</c> header.
/// </summary>
/// <param name="existingAccountId">The account the key belongs to.</param>
public sealed class AcmeAccountKeyConflictException(Guid existingAccountId)
    : InvalidOperationException("New key is already associated with another account.")
{
    /// <summary>The account the key belongs to.</summary>
    public Guid ExistingAccountId { get; } = existingAccountId;
}
