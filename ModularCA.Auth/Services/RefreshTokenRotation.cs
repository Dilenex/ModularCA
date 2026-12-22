using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Auth.Services;

/// <summary>
/// The write half of refresh-token rotation: revoking the presented token and inserting its
/// successor as one atomic step, so two requests carrying the same token cannot both rotate it.
/// </summary>
public static class RefreshTokenRotation
{
    /// <summary>
    /// Whether every session of the token's account was ended after the session of
    /// <paramref name="token"/> began. First and exact: the presented token carries the end tag of
    /// an earlier end of the account's sessions (<see cref="ModularCA.Auth.Utils.SessionEndTag"/>),
    /// which also catches a session opened from the account's row as it was before an end
    /// committed. Then by time: <see cref="UserEntity.SessionsNotValidBefore"/> is later than the
    /// family's sign-in, <c>FamilyCreatedAt</c>, or the token's own creation when it has none.
    /// Such a token must mint nothing: a rotation that committed while the sessions were being
    /// ended leaves a live successor the revocation could not see. Every place that mints an
    /// access token from a stored refresh token asks this first, and on true calls
    /// <see cref="RevokeEndedSessionAsync"/> and answers 401 <c>SESSION_ENDED</c>.
    /// </summary>
    /// <param name="token">The stored refresh token presented.</param>
    /// <param name="presentedToken">The refresh token as the client presented it.</param>
    /// <param name="sessionsNotValidBefore">
    /// The account's <see cref="UserEntity.SessionsNotValidBefore"/>, read now. By time, null
    /// refuses nothing, nor does one further ahead of the clock than
    /// <see cref="ModularCA.Core.Helpers.UserSessionTermination.FutureMargin"/>; the tag compares it exactly.
    /// </param>
    /// <param name="nowUtc">The clock reading to judge it by; now when null.</param>
    public static bool SessionEndedSinceItBegan(RefreshTokenEntity token, string? presentedToken,
        DateTime? sessionsNotValidBefore, DateTime? nowUtc = null)
        => ModularCA.Auth.Utils.SessionEndTag.IssuedBeforeAnEnd(presentedToken, sessionsNotValidBefore)
           || ModularCA.Core.Helpers.UserSessionTermination.InForce(sessionsNotValidBefore, nowUtc ?? DateTime.UtcNow) is DateTime notValidBefore
           && (token.FamilyCreatedAt ?? token.CreatedAt) < notValidBefore;

    /// <summary>
    /// Revokes the session of <paramref name="token"/>, a token
    /// <see cref="SessionEndedSinceItBegan"/> refused: its whole family and the token itself.
    /// </summary>
    /// <param name="db">The context to write through.</param>
    /// <param name="token">The stored refresh token presented.</param>
    /// <param name="now">The revocation instant.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task RevokeEndedSessionAsync(ModularCADbContext db, RefreshTokenEntity token, DateTime now, CancellationToken ct = default)
    {
        await RevokeFamilyAsync(db, token.FamilyId, now, ct);
        await db.RefreshTokens.Where(t => t.Id == token.Id && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true).SetProperty(t => t.RevokedAt, now), ct);
    }

    /// <summary>
    /// Revokes the presented token with a conditional UPDATE that only matches while it is still
    /// live, and inserts <paramref name="successor"/> in the same transaction. When the UPDATE
    /// matches nothing, another request already rotated or revoked the token: nothing is written
    /// and false is returned. Losing is reuse unless the caller's second chance applies
    /// (<see cref="RefreshGrace"/>), so the caller revokes the family itself
    /// (<see cref="RevokeFamilyAsync"/>) once that is ruled out.
    /// </summary>
    /// <param name="db">The context to write through.</param>
    /// <param name="presentedId">Id of the refresh token the client presented.</param>
    /// <param name="successor">The rotated token to insert; its <c>Token</c> hash is recorded as the replacement.</param>
    /// <param name="now">The revocation instant.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True when this call rotated the token; false when it lost.</returns>
    public static async Task<bool> RotateAsync(
        ModularCADbContext db, Guid presentedId, RefreshTokenEntity successor, DateTime now,
        CancellationToken ct = default)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var replacedBy = successor.Token;
        var claimed = await db.RefreshTokens
            .Where(t => t.Id == presentedId && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.IsRevoked, true)
                .SetProperty(t => t.RevokedAt, now)
                .SetProperty(t => t.ReplacedByToken, replacedBy), ct);

        if (claimed == 0)
        {
            await tx.RollbackAsync(ct);
            return false;
        }

        db.RefreshTokens.Add(successor);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return true;
    }

    /// <summary>The most times <see cref="EndSessionAsync"/> revokes the family again after its first statement.</summary>
    internal const int SessionEndRounds = 5;

    /// <summary>
    /// Ends a session for a sign-out: revokes <paramref name="presentedId"/> while it is live and
    /// every live token of <paramref name="familyId"/>, including a successor a rotation running at
    /// the same time commits, and returns how many tokens this call revoked. The family is checked
    /// again until no live token is left, at most <see cref="SessionEndRounds"/> more times.
    /// </summary>
    /// <param name="db">The context to write through.</param>
    /// <param name="presentedId">Id of the refresh token the client presented.</param>
    /// <param name="familyId">The session family, or null for a token from before families.</param>
    /// <param name="now">The revocation instant.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<int> EndSessionAsync(
        ModularCADbContext db, Guid presentedId, Guid? familyId, DateTime now, CancellationToken ct = default)
    {
        var first = familyId is Guid f
            ? db.RefreshTokens.Where(t => !t.IsRevoked && (t.Id == presentedId || t.FamilyId == f))
            : db.RefreshTokens.Where(t => !t.IsRevoked && t.Id == presentedId);
        var revoked = await first.ExecuteUpdateAsync(s => s
            .SetProperty(t => t.IsRevoked, true)
            .SetProperty(t => t.RevokedAt, now), ct);
        if (familyId is not Guid family) return revoked;

        // Under READ COMMITTED each statement reads its own snapshot. When a rotation holds the
        // presented row, the UPDATE above waits for it, re-checks only that row and never sees the
        // successor the rotation inserted. A later statement sees everything committed since, and
        // a plain read sees a row whose rotation is still open as live, so this stops only once
        // nothing in the family is live or in the middle of a rotation.
        for (var round = 0; round < SessionEndRounds
             && await db.RefreshTokens.AnyAsync(t => t.FamilyId == family && !t.IsRevoked, ct); round++)
        {
            revoked += await db.RefreshTokens
                .Where(t => t.FamilyId == family && !t.IsRevoked)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(t => t.IsRevoked, true)
                    .SetProperty(t => t.RevokedAt, now), ct);
        }
        return revoked;
    }

    /// <summary>
    /// Revokes every live token of <paramref name="familyId"/> at <paramref name="now"/>; nothing
    /// when the token had no family.
    /// </summary>
    public static async Task RevokeFamilyAsync(ModularCADbContext db, Guid? familyId, DateTime now, CancellationToken ct = default)
    {
        if (familyId is not Guid family) return;
        await db.RefreshTokens
            .Where(t => t.FamilyId == family && !t.IsRevoked)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.IsRevoked, true)
                .SetProperty(t => t.RevokedAt, now), ct);
    }
}
