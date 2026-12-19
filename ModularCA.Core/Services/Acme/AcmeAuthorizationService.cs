using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Database-backed ACME authorization management for domain validation workflows.
/// </summary>
public class AcmeAuthorizationService(ModularCADbContext db) : IAcmeAuthorizationService
{
    private readonly ModularCADbContext _db = db;

    /// <summary>
    /// The authorization object, its challenge URLs under the path of its order's CA
    /// (<see cref="AcmeCaPolicy.PathPrefix"/>).
    /// </summary>
    public async Task<AcmeAuthorizationDto?> GetByIdAsync(Guid authzId, string baseUrl)
    {
        var entity = await _db.AcmeAuthorizations.FindAsync(authzId);
        if (entity == null) return null;

        var challenges = await _db.AcmeChallenges
            .Where(c => c.AuthorizationId == authzId)
            .ToListAsync();

        return MapToDto(entity, challenges, baseUrl + AcmeCaPolicy.PathPrefix(await OrderCaLabelAsync(entity.OrderId)));
    }

    /// <summary>
    /// The authorizations of an order, their challenge URLs under the path of the order's CA
    /// (<see cref="AcmeCaPolicy.PathPrefix"/>).
    /// </summary>
    public async Task<List<AcmeAuthorizationDto>> GetByOrderIdAsync(Guid orderId, string baseUrl)
    {
        var authzs = await _db.AcmeAuthorizations
            .Where(a => a.OrderId == orderId)
            .ToListAsync();

        var authzIds = authzs.Select(a => a.Id).ToList();
        var challenges = await _db.AcmeChallenges
            .Where(c => authzIds.Contains(c.AuthorizationId))
            .ToListAsync();

        var acmeBase = baseUrl + AcmeCaPolicy.PathPrefix(await OrderCaLabelAsync(orderId));
        return authzs.Select(a => MapToDto(a, challenges.Where(c => c.AuthorizationId == a.Id).ToList(), acmeBase)).ToList();
    }

    /// <summary>The CA label order <paramref name="orderId"/> was placed under.</summary>
    private Task<string?> OrderCaLabelAsync(Guid orderId)
        => _db.AcmeOrders.AsNoTracking().Where(o => o.Id == orderId).Select(o => o.CaLabel).FirstOrDefaultAsync();

    public async Task DeactivateAsync(Guid authzId)
    {
        var entity = await _db.AcmeAuthorizations.FindAsync(authzId)
            ?? throw new InvalidOperationException("Authorization not found.");

        entity.Status = nameof(AcmeAuthorizationStatus.Deactivated);

        var challenges = await _db.AcmeChallenges
            .Where(c => c.AuthorizationId == authzId)
            .ToListAsync();

        foreach (var challenge in challenges)
        {
            if (challenge.Status == nameof(AcmeChallengeStatus.Pending) ||
                challenge.Status == nameof(AcmeChallengeStatus.Processing))
            {
                challenge.Status = nameof(AcmeChallengeStatus.Invalid);
            }
        }

        await _db.SaveChangesAsync();
    }

    /// <summary>
    /// Re-evaluates a pending authorization against its challenges and propagates the
    /// result to the parent order. If any challenge is <c>valid</c> the authorization
    /// becomes <c>valid</c> (and the order may become <c>ready</c>). If no challenge is
    /// valid but at least one is <c>invalid</c>, the authorization fails: per RFC 8555
    /// §7.1.6 a failed challenge attempt invalidates the whole authorization. Previously
    /// this required <em>all</em> challenges to be invalid, but a non-wildcard authz
    /// carries both http-01 and dns-01 and the client only attempts one — so a single
    /// failed challenge left the others <c>pending</c> and the authz/order stalled in
    /// <c>pending</c> until expiry (finalize then 403'd with orderNotReady). No-op while
    /// every challenge is still pending. Each move is made only from the state it expects
    /// (<see cref="MoveAsync{T}"/>), so an authorization a deactivation of its account made
    /// invalid meanwhile stays invalid, and its order is not touched.
    /// </summary>
    public async Task EvaluateAsync(Guid authzId)
    {
        var entity = await _db.AcmeAuthorizations.FindAsync(authzId)
            ?? throw new InvalidOperationException("Authorization not found.");

        var pending = nameof(AcmeAuthorizationStatus.Pending);
        if (entity.Status != pending)
            return;

        var challenges = await _db.AcmeChallenges
            .Where(c => c.AuthorizationId == authzId)
            .ToListAsync();

        var anyValid = challenges.Any(c => c.Status == nameof(AcmeChallengeStatus.Valid));
        var anyInvalid = challenges.Any(c => c.Status == nameof(AcmeChallengeStatus.Invalid));

        if (anyValid)
        {
            if (!await MoveAsync(_db.AcmeAuthorizations, entity, a => a.Id == authzId && a.Status == pending, nameof(AcmeAuthorizationStatus.Valid)))
                return;

            // Check if the parent order is now ready
            await EvaluateParentOrderAsync(entity.OrderId);
        }
        else if (anyInvalid)
        {
            if (!await MoveAsync(_db.AcmeAuthorizations, entity, a => a.Id == authzId && a.Status == pending, nameof(AcmeAuthorizationStatus.Invalid)))
                return;

            // Invalidate the parent order
            var order = await _db.AcmeOrders.FindAsync(entity.OrderId);
            var pendingOrder = nameof(AcmeOrderStatus.Pending);
            if (order != null && order.Status == pendingOrder)
                await MoveAsync(_db.AcmeOrders, order, o => o.Id == order.Id && o.Status == pendingOrder, nameof(AcmeOrderStatus.Invalid));
        }
    }

    /// <summary>
    /// Sets the status of <paramref name="tracked"/> to <paramref name="to"/> only while its row
    /// still matches <paramref name="expected"/>, and says whether it did. On a relational database
    /// that is one conditional UPDATE, after which the tracked row is read again; the in-memory
    /// provider, which has none, gets the row read again and checked, for the unit tests.
    /// </summary>
    private async Task<bool> MoveAsync<T>(DbSet<T> rows, T tracked, System.Linq.Expressions.Expression<Func<T, bool>> expected, string to)
        where T : class
    {
        var entry = _db.Entry(tracked);
        if (_db.Database.IsRelational())
        {
            var moved = await rows.Where(expected).ExecuteUpdateAsync(s => s.SetProperty(r => EF.Property<string>(r, "Status"), to)) == 1;
            await entry.ReloadAsync();
            return moved;
        }

        await entry.ReloadAsync();
        if (!expected.Compile()(tracked))
            return false;
        entry.Property("Status").CurrentValue = to;
        await _db.SaveChangesAsync();
        return true;
    }

    /// <summary>
    /// Retrieves the account ID that owns the order containing this authorization.
    /// </summary>
    public async Task<Guid?> GetAccountIdForAuthorizationAsync(Guid authzId)
    {
        var authz = await _db.AcmeAuthorizations
            .Include(a => a.Order)
            .FirstOrDefaultAsync(a => a.Id == authzId);
        return authz?.Order?.AccountId;
    }

    /// <summary>
    /// Creates an ACME authorization entity for the given identifier.
    /// For wildcard identifiers (e.g. *.example.com), the authorization stores
    /// the base domain (example.com) with <see cref="AcmeAuthorizationEntity.IsWildcard"/> set
    /// to true, per RFC 8555 section 7.1.4.
    /// </summary>
    internal static AcmeAuthorizationEntity CreateAuthorizationWithChallenges(Guid orderId, AcmeIdentifier identifier)
    {
        var isWildcard = identifier.Value.StartsWith("*.");
        // Per RFC 8555 §7.1.4, the authorization identifier is the base domain without the wildcard prefix
        var baseDomain = isWildcard ? identifier.Value[2..] : identifier.Value;

        var authz = new AcmeAuthorizationEntity
        {
            OrderId = orderId,
            IdentifierType = identifier.Type,
            IdentifierValue = baseDomain,
            IsWildcard = isWildcard,
            Status = nameof(AcmeAuthorizationStatus.Pending),
            ExpiresAt = DateTime.UtcNow.AddHours(24)
        };

        return authz;
    }

    /// <summary>
    /// Creates challenge entities for an authorization. Wildcard authorizations only receive
    /// a dns-01 challenge (per RFC 8555 §7.4.1); non-wildcard authorizations receive both
    /// http-01 and dns-01 challenges.
    /// </summary>
    internal static List<AcmeChallengeEntity> CreateChallengesForAuthorization(
        Guid authzId, bool isWildcard, IReadOnlyCollection<string>? allowedTypes = null)
    {
        var challenges = new List<AcmeChallengeEntity>();

        // Wildcards only support dns-01
        if (isWildcard)
        {
            challenges.Add(new AcmeChallengeEntity
            {
                AuthorizationId = authzId,
                Type = "dns-01",
                Token = GenerateToken(),
                Status = nameof(AcmeChallengeStatus.Pending)
            });
        }
        else
        {
            challenges.Add(new AcmeChallengeEntity
            {
                AuthorizationId = authzId,
                Type = "http-01",
                Token = GenerateToken(),
                Status = nameof(AcmeChallengeStatus.Pending)
            });
            challenges.Add(new AcmeChallengeEntity
            {
                AuthorizationId = authzId,
                Type = "dns-01",
                Token = GenerateToken(),
                Status = nameof(AcmeChallengeStatus.Pending)
            });
        }

        // Per-CA policy. A wildcard authorization on a CA that forbids dns-01 ends up with no
        // challenges and can never be satisfied, which is the operator's stated intent.
        return AcmeChallengeTypePolicy.Filter(challenges, allowedTypes, c => c.Type).ToList();
    }

    /// <summary>
    /// Moves order <paramref name="orderId"/> from pending to ready once every authorization of
    /// it is valid, and only while its account is still valid: an order of an account deactivated
    /// meanwhile, by its client or an administrator, never becomes ready.
    /// </summary>
    private async Task EvaluateParentOrderAsync(Guid orderId)
    {
        var allAuthzs = await _db.AcmeAuthorizations
            .Where(a => a.OrderId == orderId)
            .ToListAsync();

        if (allAuthzs.All(a => a.Status == nameof(AcmeAuthorizationStatus.Valid)))
        {
            var order = await _db.AcmeOrders.FindAsync(orderId);
            var pending = nameof(AcmeOrderStatus.Pending);
            var validAccount = nameof(AcmeAccountStatus.Valid);
            var validAuthz = nameof(AcmeAuthorizationStatus.Valid);
            if (order != null && order.Status == pending)
            {
                var accountId = order.AccountId;
                if (!_db.Database.IsRelational()
                    && !await _db.AcmeAccounts.AnyAsync(a => a.Id == accountId && a.Status == validAccount))
                    return;
                await MoveAsync(_db.AcmeOrders, order, o => o.Id == orderId && o.Status == pending
                    && _db.AcmeAccounts.Any(a => a.Id == o.AccountId && a.Status == validAccount)
                    && !_db.AcmeAuthorizations.Any(a => a.OrderId == orderId && a.Status != validAuthz), nameof(AcmeOrderStatus.Ready));
            }
        }
    }

    private static string GenerateToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes)
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>
    /// Deserializes a challenge's stored <c>ErrorJson</c> into an
    /// <see cref="AcmeErrorResponse"/> for inclusion in the challenge object.
    /// Returns null when there is no stored error or the payload is unparseable,
    /// so a malformed record never breaks the authorization response.
    /// </summary>
    private static AcmeErrorResponse? DeserializeError(string? errorJson)
    {
        if (string.IsNullOrWhiteSpace(errorJson)) return null;
        try { return JsonSerializer.Deserialize<AcmeErrorResponse>(errorJson); }
        catch (JsonException) { return null; }
    }

    private static AcmeAuthorizationDto MapToDto(
        AcmeAuthorizationEntity entity,
        List<AcmeChallengeEntity> challenges,
        string acmeBase) => new()
        {
            Id = entity.Id,
            Identifier = new AcmeIdentifier { Type = entity.IdentifierType, Value = entity.IdentifierValue },
            Status = entity.Status.ToLowerInvariant(),
            ExpiresAt = entity.ExpiresAt,
            IsWildcard = entity.IsWildcard,
            Challenges = challenges.Select(c => new AcmeChallengeDto
            {
                Id = c.Id,
                Type = c.Type,
                Url = $"{acmeBase}/challenge/{c.Id}",
                Token = c.Token,
                Status = c.Status.ToLowerInvariant(),
                ValidatedAt = c.ValidatedAt,
                // Surface the stored validation-failure problem document (RFC 8555 §8)
                // so polling clients can display why the challenge went invalid.
                Error = DeserializeError(c.ErrorJson)
            }).ToList()
        };
}
