using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services;

/// <summary>
/// Enrollment tokens made before the named-target change (0.4.7, <see cref="EnrollmentTokenEntity.NamedTarget"/>
/// false), shown to readers as "made before 0.5.0 without a CA", that do not themselves determine
/// the CA that would issue:
/// a token the public enrollment page accepts (its protocol is unset or QR; not a CMP credential)
/// that is not <see cref="EnrollmentTokenEntity.NamedTarget"/>, names no CA, and does not name both
/// a signing and a certificate profile. A token restricted to SCEP or EST is not one of them: the
/// request's own address names the CA there. The public enrollment
/// page used to send such a token to the default CA, and on to the next enabled CA when that one
/// was disabled. From 0.5.0 such a token is expired: every lookup by value treats it as one, the
/// public enrollment page and SCEP refuse it with the answer an expired token gets, and the
/// console lists it as expired with <see cref="Reason"/>. Nothing is stored: the rule is read from
/// the row's own columns, so a database restored from before 0.5.0 is held to it too.
/// </summary>
public static class CaLessEnrollmentTokens
{
    /// <summary>Why such a token is expired, for the console's list and the audit.</summary>
    public const string Reason = "Made before 0.5.0 without a CA; no longer valid. Create a new token.";

    /// <summary>The rule, as a query predicate.</summary>
    public static readonly Expression<Func<EnrollmentTokenEntity, bool>> Predicate =
        t => !t.NamedTarget && !t.UsedForCmp && t.CertificateAuthorityId == null && (t.SigningProfileId == null || t.CertProfileId == null)
            && (t.Protocol == null || t.Protocol.Trim() == "" || t.Protocol.ToUpper() == "QR");

    /// <summary>Every other row: the negation of <see cref="Predicate"/>.</summary>
    public static readonly Expression<Func<EnrollmentTokenEntity, bool>> NotPredicate =
        t => t.NamedTarget || t.UsedForCmp || t.CertificateAuthorityId != null || (t.SigningProfileId != null && t.CertProfileId != null)
            || !(t.Protocol == null || t.Protocol.Trim() == "" || t.Protocol.ToUpper() == "QR");

    private static readonly Func<EnrollmentTokenEntity, bool> Compiled = Predicate.Compile();

    /// <summary>Whether <paramref name="token"/> is one of these tokens, and so expired.</summary>
    public static bool Is(EnrollmentTokenEntity token) => Compiled(token);

    /// <summary>
    /// Those of <paramref name="tokens"/> that are expired only by this rule: not revoked, not past
    /// their own expiry, not used up. The console's sign-in warning counts these.
    /// </summary>
    public static IQueryable<EnrollmentTokenEntity> EndedByRule(IQueryable<EnrollmentTokenEntity> tokens, DateTime nowUtc)
        => tokens.Where(Predicate).Where(t => !t.IsRevoked && t.ExpiresAt > nowUtc && (t.MaxUses <= 0 || t.UsesRemaining > 0));

    /// <summary>
    /// The row of a presented token value that is expired only by this rule, or null for any other
    /// value: for the audit of a refusal, which records the real reason while the caller is given
    /// the answer of an expired token.
    /// </summary>
    public static Task<EnrollmentTokenEntity?> FindEndedByRuleAsync(ModularCADbContext db, string token, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(token))
            return Task.FromResult<EnrollmentTokenEntity?>(null);
        var hashed = EnrollmentTokenService.HashEnrollmentToken(token);
        return EndedByRule(db.EnrollmentTokens.AsNoTracking(), DateTime.UtcNow).FirstOrDefaultAsync(t => t.Token == hashed, ct);
    }
}
