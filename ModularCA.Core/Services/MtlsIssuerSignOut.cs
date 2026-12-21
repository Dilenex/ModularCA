using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;

namespace ModularCA.Core.Services;

/// <summary>
/// The sessions a change above client certificates ends: a disable of a CA or a space, or a
/// revocation or hold of CA certificates. A client certificate signs in only while every CA above
/// it is in good standing (<see cref="MtlsIssuerStanding"/>), so such a change stops the
/// certificates beneath it, and the sessions their holders hold end as a revocation of the
/// certificate itself ends them (<see cref="UserSessionTermination"/>). Refresh tokens do not
/// record in the database which factor opened them, so every session of each holder ends, not
/// only those the certificate opened. A holder is an account with a credential that signs in now
/// (<see cref="MtlsCredentialStatus.Usable"/>) and would not once the change is saved, read with
/// <see cref="MtlsIssuerStanding.LoadAssumingAsync(ModularCADbContext, Guid?, Guid?, IReadOnlyCollection{Guid}?, CancellationToken)"/>:
/// CAs beneath, CAs in the space, and certificates issued under a revoked CA certificate count,
/// through the same walk sign-in refuses with.
/// </summary>
/// <param name="Ended">The accounts whose sessions end, with how many refresh tokens each lost.</param>
/// <param name="Reason">
/// The audit reason: <c>mtls_issuer_disabled</c> for a CA, <c>mtls_issuer_space_disabled</c> for a
/// space, <c>mtls_issuer_revoked</c> or <c>mtls_issuer_on_hold</c> for CA certificates, or the one
/// the caller of <see cref="EndForRevocationAsync"/> names.
/// </param>
/// <param name="CaId">The CA disabled, or null.</param>
/// <param name="SpaceId">The space disabled, or null.</param>
/// <param name="CertificateIds">The certificates revoked or held, empty for a disable.</param>
public sealed record MtlsIssuerSignOut(IReadOnlyList<EndedSessions> Ended, string Reason, Guid? CaId, Guid? SpaceId, IReadOnlyList<Guid> CertificateIds)
{
    /// <summary>The live refresh tokens revoked, one for each session that ended.</summary>
    public int SessionsEnded => Ended.Sum(e => e.RefreshTokensRevoked);

    /// <summary>The accounts signed out.</summary>
    public int UsersSignedOut => Ended.Count;

    /// <summary>Whether <paramref name="userId"/> is among the accounts signed out.</summary>
    public bool Includes(Guid? userId) => userId is Guid id && Ended.Any(e => e.UserId == id);

    /// <summary>
    /// Ends, on the tracked context, the sessions of every account whose client certificate stops
    /// signing in when the CA <paramref name="caId"/> or the space <paramref name="spaceId"/> is
    /// disabled. Call it before the save that disables, so both commit together (saved through
    /// <see cref="UserSessionTermination.SaveChangesAsync"/>); after the save, call <see cref="RecordAsync"/>.
    /// </summary>
    /// <param name="db">The context the disable is saved through.</param>
    /// <param name="caId">The CA being disabled, or null.</param>
    /// <param name="spaceId">The space being disabled, or null.</param>
    /// <param name="nowUtc">The instant expiry and revocation are judged at.</param>
    /// <param name="ct">Cancels the reads.</param>
    public static async Task<MtlsIssuerSignOut> EndAsync(ModularCADbContext db, Guid? caId, Guid? spaceId, DateTime nowUtc, CancellationToken ct = default)
    {
        var reason = caId != null ? "mtls_issuer_disabled" : "mtls_issuer_space_disabled";
        var holders = await HoldersStoppedAsync(db, caId, spaceId, null, nowUtc, ct);
        return new MtlsIssuerSignOut(await UserSessionTermination.EndAllSessionsAsync(db, holders, nowUtc, ct), reason, caId, spaceId, []);
    }

    /// <summary>
    /// Ends, on the tracked context, the sessions of every account whose client certificate stops
    /// signing in once the certificates <paramref name="revokedCertificateIds"/> are revoked or
    /// held: certificates issued beneath a CA certificate among them, and a credential issued as
    /// one of them. Call it before the save that revokes, with the rows already marked; after the
    /// save, call <see cref="RecordAsync"/>.
    /// </summary>
    /// <param name="db">The context the revocation is saved through.</param>
    /// <param name="revokedCertificateIds">The certificates being revoked or held.</param>
    /// <param name="reason">The audit reason, such as <c>mtls_issuer_revoked</c>.</param>
    /// <param name="nowUtc">The instant expiry and revocation are judged at.</param>
    /// <param name="alreadyEnded">Accounts whose sessions the caller already ended in this save; left out.</param>
    /// <param name="ct">Cancels the reads.</param>
    public static async Task<MtlsIssuerSignOut> EndForRevocationAsync(ModularCADbContext db, IReadOnlyCollection<Guid> revokedCertificateIds, string reason,
        DateTime nowUtc, IReadOnlyCollection<Guid>? alreadyEnded = null, CancellationToken ct = default)
    {
        var holders = await HoldersStoppedAsync(db, null, null, revokedCertificateIds, nowUtc, ct);
        if (alreadyEnded is { Count: > 0 })
            holders = [.. holders.Where(h => !alreadyEnded.Contains(h))];
        return new MtlsIssuerSignOut(await UserSessionTermination.EndAllSessionsAsync(db, holders, nowUtc, ct), reason, null, null, [.. revokedCertificateIds]);
    }

    /// <summary>
    /// The accounts with a client certificate that signs in now and would not once the CA
    /// <paramref name="caId"/> or the space <paramref name="spaceId"/> is disabled, or the
    /// certificates <paramref name="revokedCertificateIds"/> are revoked.
    /// </summary>
    /// <param name="db">The application database, read as it stands before the change is saved.</param>
    /// <param name="caId">The CA being disabled, or null.</param>
    /// <param name="spaceId">The space being disabled, or null.</param>
    /// <param name="revokedCertificateIds">The certificates being revoked or held, or null.</param>
    /// <param name="nowUtc">The instant expiry is judged at.</param>
    /// <param name="ct">Cancels the reads.</param>
    public static async Task<List<Guid>> HoldersStoppedAsync(ModularCADbContext db, Guid? caId, Guid? spaceId,
        IReadOnlyCollection<Guid>? revokedCertificateIds, DateTime nowUtc, CancellationToken ct = default)
    {
        if (caId == null && spaceId == null && revokedCertificateIds is not { Count: > 0 })
            return [];
        var usable = await db.MtlsCredentials.AsNoTracking()
            .Where(await MtlsCredentialStatus.UsableAsync(db, nowUtc, ct))
            .Select(c => new { c.UserId, c.SigningCaId, c.CertificateId, c.Certificate!.IssuerCertificateId })
            .ToListAsync(ct);
        if (usable.Count == 0)
            return [];
        var after = await MtlsIssuerStanding.LoadAssumingAsync(db, caId, spaceId, revokedCertificateIds, ct);
        return usable
            .Where(c => (c.CertificateId is Guid own && revokedCertificateIds?.Contains(own) == true)
                || after.RefusalFor(c.SigningCaId, c.IssuerCertificateId) != MtlsCredentialRefusal.None)
            .Select(c => c.UserId)
            .Distinct()
            .ToList();
    }

    /// <summary>
    /// After the save that made the change and ended the sessions: drops the cached stamps of the
    /// accounts signed out, so their access tokens are refused on the next request, and logs and
    /// audits each as <c>UserSessionsEnded</c> by <paramref name="actorUsername"/>. Failures are
    /// logged to the server log and never thrown; the change is committed.
    /// </summary>
    /// <param name="cache">The stamp cache, or null (the stamp check catches up within its cache lifetime).</param>
    /// <param name="audit">The audit service, or null.</param>
    /// <param name="actorUserId">The administrator who made the change, or null for the product.</param>
    /// <param name="actorUsername">Their username.</param>
    public async Task RecordAsync(IDistributedCache? cache, IAuditService? audit, Guid? actorUserId, string? actorUsername)
    {
        if (Ended.Count == 0)
            return;

        try { await UserSessionTermination.InvalidateStampCacheAsync(cache, Ended.Select(e => e.UserId)); }
        catch (Exception ex) { Serilog.Log.Warning(ex, "Could not drop cached security stamps after a change above client certificates ended sessions"); }

        var target = CaId != null ? $"disabling CA {CaId}" : SpaceId != null ? $"disabling space {SpaceId}" : $"revoking certificate(s) {string.Join(", ", CertificateIds)}";
        foreach (var e in Ended)
        {
            Serilog.Log.Information(
                "{Target} ({Reason}) stopped an mTLS sign-in credential of user {UserId}; ended all of that user's sessions ({Count} refresh token(s) revoked).",
                target, Reason, e.UserId, e.RefreshTokensRevoked);
            if (audit == null)
                continue;
            try
            {
                object details = CertificateIds.Count > 0
                    ? new { reason = Reason, username = e.Username, certificateIds = CertificateIds, refreshTokensRevoked = e.RefreshTokensRevoked }
                    : new { reason = Reason, username = e.Username, caId = CaId, spaceId = SpaceId, refreshTokensRevoked = e.RefreshTokensRevoked };
                await audit.LogAsync(AuditActionType.UserSessionsEnded, actorUserId, actorUsername,
                    targetEntityType: "User", targetEntityId: e.UserId.ToString(), details: details);
            }
            catch (Exception ex)
            {
                Serilog.Log.Warning(ex, "Could not audit the sessions ended for user {UserId}", e.UserId);
            }
        }
    }
}
