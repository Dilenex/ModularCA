using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>A live certificate a revocation flagged: its id, serial and the finding type it got.</summary>
/// <param name="CertificateId">The flagged certificate.</param>
/// <param name="SerialNumber">Its serial.</param>
/// <param name="Type">The finding type (<see cref="RenewalFlags.FindingType"/> or <see cref="RenewalFlags.SameKeyType"/>).</param>
public sealed record RenewedCertificate(Guid CertificateId, string SerialNumber, string Type = RenewalFlags.FindingType);

/// <summary>What a revocation flagged: the certificates newly flagged, and whether a lookup stopped at its cap.</summary>
/// <param name="Flagged">The certificates a new finding was written for.</param>
/// <param name="Truncated">True when more were found than <see cref="RenewalFlags.MaxFlagged"/>.</param>
public sealed record RenewalFlagResult(IReadOnlyList<RenewedCertificate> Flagged, bool Truncated);

/// <summary>
/// Flags for review, without revoking anything, the live certificates a revocation casts doubt
/// on: those renewed from the revoked certificate, directly or through other renewals
/// (<see cref="FindingType"/>), and, when the revocation made its key compromised, every other
/// live certificate of the instance over that key, under any CA, renewal link or not
/// (<see cref="SameKeyType"/>; this is how an ACME renewal, which records no link, is reached). A
/// flag is a compliance finding on the flagged certificate that names the revoked one in
/// <see cref="CertComplianceFindingEntity.SourceCertificateId"/>; its description is the same for
/// every flag of its type and names nothing, and the revoked certificate is shown only to a reader
/// who may see it (<see cref="OpenFlagsAsync"/>).
/// </summary>
/// <remarks>
/// <para>
/// Every revocation reason flags the renewals but <c>certificateHold</c> (a hold is not a finding
/// about the holder or the key, and is released as often as not) and <c>superseded</c> (the
/// certificate was replaced, which is what a renewal is). A revocation that makes the key
/// compromised (<see cref="CompromisedKeyGuard.IsCompromiseFor"/>; never a cross-certificate's)
/// flags as <c>Critical</c>, any other as <c>Warning</c>. A renewal made with a new key is flagged
/// too: the holder that lost one key may have lost the other.
/// </para>
/// <para>
/// The renewal walk follows renewals of renewals, through certificates that are revoked or
/// expired, and flags each one that is still valid (on hold counts). It visits each certificate
/// once and stops at <see cref="MaxDepth"/> generations; one revocation writes at most
/// <see cref="MaxFlagged"/> findings in all. A certificate that already has an unresolved finding
/// of the same type from the same revoked certificate, accepted or not, is not flagged again, so
/// flagging can run again (<see cref="ReconcileAsync"/>) without raising anything twice; nor is
/// anything renewed from a certificate whose flag from it was cleared (accepted).
/// </para>
/// </remarks>
public static class RenewalFlags
{
    /// <summary>The finding type of a certificate renewed from a revoked one.</summary>
    public const string FindingType = "RenewedFromRevoked";

    /// <summary>The finding type of a certificate over a key another certificate was revoked for as compromised.</summary>
    public const string SameKeyType = "SharesCompromisedKey";

    /// <summary>Both flag types.</summary>
    public static readonly IReadOnlyList<string> Types = [FindingType, SameKeyType];

    /// <summary>What a <see cref="FindingType"/> flag says, to any reader.</summary>
    public const string RenewedDescription = "Renewed, directly or through later renewals, from a certificate that was revoked.";

    /// <summary>What a <see cref="SameKeyType"/> flag says, to any reader.</summary>
    public const string SameKeyDescription = "Certifies a public key that another certificate was revoked for as compromised.";

    /// <summary>The most certificates one revocation flags; the rest are reported as truncated.</summary>
    public const int MaxFlagged = 1000;

    /// <summary>The most generations of renewals the walk follows.</summary>
    public const int MaxDepth = 64;

    /// <summary>How far back <see cref="ReconcileAsync"/> looks for revocations whose flags may be missing.</summary>
    public static readonly TimeSpan ReconcileLookback = TimeSpan.FromDays(30);

    /// <summary>The most revocations one <see cref="ReconcileAsync"/> pass flags from, newest first.</summary>
    public const int ReconcileMaxSources = 500;

    /// <summary>Whether a revocation for <paramref name="reason"/> flags the certificates renewed from the one revoked.</summary>
    public static bool Flags(RevocationReason reason)
        => reason is not (RevocationReason.CertificateHold or RevocationReason.Superseded);

    /// <summary>Whether a stored revocation reason flags; a reason the enum does not know flags, to err toward review.</summary>
    public static bool Flags(string? storedReason)
        => !string.IsNullOrWhiteSpace(storedReason)
           && (!Enum.TryParse<RevocationReason>(storedReason.Trim(), ignoreCase: true, out var parsed) || Flags(parsed));

    /// <summary>Whether <paramref name="type"/> is a flag type.</summary>
    public static bool IsFlagType(string? type) => type is FindingType or SameKeyType;

    /// <summary>The description every flag of <paramref name="type"/> carries.</summary>
    public static string DescriptionOf(string type) => type == SameKeyType ? SameKeyDescription : RenewedDescription;

    /// <summary>
    /// The live certificates renewed from <paramref name="certificateId"/>, directly or through
    /// other renewals, in walk order, at most <paramref name="cap"/> of them. The walk does not go
    /// past a certificate in <paramref name="cleared"/>: what was renewed from a certificate whose
    /// flag was cleared is not flagged again, as a cleared flag is not carried.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="certificateId">The certificate revoked, or about to be.</param>
    /// <param name="now">The moment a certificate is judged live at.</param>
    /// <param name="cap">The most to return.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="cleared">Certificates whose flag from <paramref name="certificateId"/> was cleared; none when null.</param>
    /// <returns>The certificates, and whether more were found than <paramref name="cap"/>.</returns>
    public static async Task<(IReadOnlyList<RenewedCertificate> Live, bool Truncated)> LiveRenewalsAsync(
        ModularCADbContext db, Guid certificateId, DateTime now, int cap = MaxFlagged, CancellationToken ct = default, IReadOnlySet<Guid>? cleared = null)
    {
        var visited = new HashSet<Guid> { certificateId };
        var live = new List<RenewedCertificate>();
        var frontier = new List<Guid> { certificateId };
        for (var depth = 0; depth < MaxDepth && frontier.Count > 0; depth++)
        {
            var next = new List<Guid>();
            foreach (var chunk in frontier.Where(id => cleared == null || !cleared.Contains(id)).Chunk(500))
            {
                var children = await db.CertificateRequests.AsNoTracking()
                    .Where(r => r.RenewalOfCertificateId != null && chunk.Contains(r.RenewalOfCertificateId.Value) && r.IssuedCertificateId != null)
                    .Select(r => r.IssuedCertificateId!.Value)
                    .Distinct()
                    .ToListAsync(ct);
                next.AddRange(children.Where(visited.Add));
            }
            if (next.Count == 0)
                break;

            foreach (var chunk in next.Chunk(500))
            {
                var rows = await db.Certificates.AsNoTracking()
                    .Where(c => chunk.Contains(c.CertificateId))
                    .Select(c => new { c.CertificateId, c.SerialNumber, c.Revoked, c.RevocationReason, c.NotAfter })
                    .ToListAsync(ct);
                foreach (var row in rows.Where(r => IsLive(r.Revoked, r.RevocationReason, r.NotAfter, now)))
                {
                    if (live.Count >= cap)
                        return (live, true);
                    live.Add(new RenewedCertificate(row.CertificateId, row.SerialNumber));
                }
            }
            frontier = next;
        }
        return (live, false);
    }

    /// <summary>
    /// The live certificates other than <paramref name="revoked"/> over its key: by fingerprint, or
    /// sharing a component of a composite key, under any CA. Empty when the revocation does not
    /// make the key compromised, or <paramref name="revoked"/> is a cross-certificate.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="revoked">The certificate revoked.</param>
    /// <param name="storedReason">Its revocation reason.</param>
    /// <param name="now">The moment a certificate is judged live at.</param>
    /// <param name="cap">The most to return.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<(IReadOnlyList<RenewedCertificate> Live, bool Truncated)> LiveSameKeyAsync(
        ModularCADbContext db, CertificateEntity revoked, string storedReason, DateTime now, int cap = MaxFlagged, CancellationToken ct = default)
    {
        if (!CompromisedKeyGuard.IsCompromiseFor(storedReason, revoked.IsCA)
            || (await CompromisedKeyGuard.CrossCertificateIdsAsync(db, [revoked.CertificateId], ct)).Count > 0
            || KeyFingerprint.TryOfStored(revoked.RawCertificate, revoked.Pem) is not { } stored)
            return ([], false);
        var holders = await CompromisedKeyGuard.CertificatesOfKeyAsync(db, [stored.Key, .. stored.Components], revokedOnly: false, ct);
        var live = holders
            .Where(h => h.CertificateId != revoked.CertificateId && IsLive(h.Revoked, h.RevocationReason, h.NotAfter, now))
            .OrderBy(h => h.CertificateId)
            .Select(h => new RenewedCertificate(h.CertificateId, h.SerialNumber, SameKeyType))
            .ToList();
        return live.Count > cap ? (live.Take(cap).ToList(), true) : (live, false);
    }

    /// <summary>
    /// Flags what revoking <paramref name="revoked"/> for <paramref name="storedReason"/> casts
    /// doubt on: its live renewals and, for a compromise, the live certificates over its key. One
    /// unresolved finding each, naming <paramref name="revoked"/> as its source, saved here; one a
    /// certificate already has (same type, same source, accepted or not) is not written again.
    /// </summary>
    /// <param name="db">The database; its pending changes are saved with the findings.</param>
    /// <param name="revoked">The certificate revoked.</param>
    /// <param name="storedReason">Why, as stored.</param>
    /// <param name="revokedAt">When; the findings' detection time.</param>
    /// <param name="liveAt">The moment a certificate is judged live at; <paramref name="revokedAt"/> when null.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<RenewalFlagResult> FlagAsync(ModularCADbContext db, CertificateEntity revoked, string storedReason,
        DateTime revokedAt, DateTime? liveAt = null, CancellationToken ct = default)
    {
        var at = liveAt ?? revokedAt;
        var candidates = new List<RenewedCertificate>();
        var truncated = false;
        if (Flags(storedReason))
        {
            var cleared = (await db.CertComplianceFindings.AsNoTracking()
                    .Where(f => f.SourceCertificateId == revoked.CertificateId && f.Type == FindingType && !f.IsResolved)
                    .Where(CertComplianceFindingEntity.IsAcceptedAt(at))
                    .Select(f => f.CertificateId)
                    .ToListAsync(ct))
                .ToHashSet();
            var (renewals, cut) = await LiveRenewalsAsync(db, revoked.CertificateId, at, MaxFlagged, ct, cleared);
            candidates.AddRange(renewals);
            truncated |= cut;
        }
        var (sameKey, sameKeyCut) = await LiveSameKeyAsync(db, revoked, storedReason, at, MaxFlagged, ct);
        candidates.AddRange(sameKey);
        truncated |= sameKeyCut;
        if (candidates.Count > MaxFlagged)
        {
            candidates = candidates.Take(MaxFlagged).ToList();
            truncated = true;
        }
        if (candidates.Count == 0)
            return new RenewalFlagResult([], truncated);

        var severity = await IsCompromiseSourceAsync(db, revoked, storedReason, ct) ? "Critical" : "Warning";
        var ids = candidates.Select(c => c.CertificateId).Distinct().ToList();
        var existing = new HashSet<(Guid, string)>();
        foreach (var chunk in ids.Chunk(500))
        {
            var open = await db.CertComplianceFindings.AsNoTracking()
                .Where(f => chunk.Contains(f.CertificateId) && f.SourceCertificateId == revoked.CertificateId && !f.IsResolved)
                .Select(f => new { f.CertificateId, f.Type })
                .ToListAsync(ct);
            foreach (var f in open)
                existing.Add((f.CertificateId, f.Type));
        }

        var flagged = new List<RenewedCertificate>();
        foreach (var cert in candidates)
        {
            if (!existing.Add((cert.CertificateId, cert.Type)))
                continue;
            db.CertComplianceFindings.Add(new CertComplianceFindingEntity
            {
                CertificateId = cert.CertificateId,
                Severity = severity,
                Type = cert.Type,
                Description = DescriptionOf(cert.Type),
                SourceCertificateId = revoked.CertificateId,
                DetectedAt = revokedAt,
            });
            flagged.Add(cert);
        }
        if (flagged.Count > 0)
            await db.SaveChangesAsync(ct);
        return new RenewalFlagResult(flagged, truncated);
    }

    /// <summary>
    /// <see cref="FlagAsync(ModularCADbContext, CertificateEntity, string, DateTime, DateTime?, CancellationToken)"/>
    /// for a reason as the enum gives it, judged live at the revocation.
    /// </summary>
    public static Task<RenewalFlagResult> FlagAsync(ModularCADbContext db, CertificateEntity revoked, RevocationReason reason,
        DateTime revokedAt, CancellationToken ct = default)
        => FlagAsync(db, revoked, reason.ToString(), revokedAt, null, ct);

    /// <summary>Where the next <see cref="ReconcileAsync"/> pass goes on from, by database: one place for compromise revocations, one for the rest.</summary>
    private static readonly ConcurrentDictionary<string, (ReconcileCursor? Compromise, ReconcileCursor? Other)> ReconcileCursors = new();

    /// <summary>A place in the newest-first order of revocations: after this revocation date and certificate id.</summary>
    private sealed record ReconcileCursor(DateTime RevokedAt, Guid CertificateId);

    /// <summary>The stored reasons, trimmed and lower-cased, of a revocation that makes the key compromised.</summary>
    private static readonly string[] CompromiseReasonNames =
        [.. new[] { RevocationReason.KeyCompromise, RevocationReason.CACompromise, RevocationReason.AaCompromise }.Select(r => r.ToString().ToLowerInvariant())];

    /// <summary>The stored reasons, trimmed and lower-cased, that flag nothing.</summary>
    private static readonly string[] NonFlaggingReasonNames =
        [.. new[] { RevocationReason.CertificateHold, RevocationReason.Superseded }.Select(r => r.ToString().ToLowerInvariant())];

    /// <summary>Forgets where reconciliation got to, for tests.</summary>
    internal static void ResetReconcileCursors() => ReconcileCursors.Clear();

    /// <summary>
    /// Raises the flags that recent revocations should have raised and did not: a flagging that
    /// failed after its revocation committed, a certificate adopted already revoked, or a
    /// certificate whose key fingerprint was not yet recorded then. The revocations it looks at
    /// are those permanently revoked, or adopted, in the last <see cref="ReconcileLookback"/> for a
    /// reason that flags; a hold and superseded are left out by the query. Compromise revocations
    /// come first, then the rest, each newest first, at most <paramref name="maxSources"/> in one
    /// pass; the next pass goes on where this one stopped and starts again from the newest after
    /// the last, so every revocation in the window is reached however many there are. What is
    /// already flagged is not written twice. Returns how many findings it wrote.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="now">When the pass runs.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="maxSources">The most revocations one pass flags from; <see cref="ReconcileMaxSources"/> when null.</param>
    public static async Task<int> ReconcileAsync(ModularCADbContext db, DateTime now, CancellationToken ct = default, int? maxSources = null)
    {
        var budget = maxSources ?? ReconcileMaxSources;
        var store = CompromisedKeyGuard.StoreKey(db);
        var (compromiseAt, otherAt) = ReconcileCursors.GetValueOrDefault(store);
        var written = 0;

        var (compromise, compromiseNext) = await ReconcilePageAsync(db, now, compromise: true, compromiseAt, budget, ct);
        written += compromise.Written;
        var otherNext = otherAt;
        if (budget - compromise.Read > 0)
        {
            var (other, next) = await ReconcilePageAsync(db, now, compromise: false, otherAt, budget - compromise.Read, ct);
            written += other.Written;
            otherNext = next;
        }

        ReconcileCursors[store] = (compromiseNext, otherNext);
        return written;
    }

    /// <summary>
    /// Flags from the next <paramref name="take"/> revocations of one kind after
    /// <paramref name="after"/>; returns how many it read and wrote, and where the next page
    /// starts (null, the newest, once the end was reached).
    /// </summary>
    private static async Task<((int Read, int Written) Done, ReconcileCursor? Next)> ReconcilePageAsync(ModularCADbContext db, DateTime now,
        bool compromise, ReconcileCursor? after, int take, CancellationToken ct)
    {
        var since = now - ReconcileLookback;
        var query = db.Certificates.AsNoTracking()
            .Where(c => c.Revoked && c.RevocationDate != null && c.RevocationReason != null
                && (c.RevocationDate >= since || (c.AdoptedAt != null && c.AdoptedAt >= since))
                && !NonFlaggingReasonNames.Contains(c.RevocationReason.Trim().ToLower()));
        query = compromise
            ? query.Where(c => CompromiseReasonNames.Contains(c.RevocationReason!.Trim().ToLower()))
            : query.Where(c => !CompromiseReasonNames.Contains(c.RevocationReason!.Trim().ToLower()));
        if (after != null)
            query = query.Where(c => c.RevocationDate < after.RevokedAt
                || (c.RevocationDate == after.RevokedAt && c.CertificateId.CompareTo(after.CertificateId) > 0));
        var sources = await query
            .OrderByDescending(c => c.RevocationDate).ThenBy(c => c.CertificateId)
            .Take(take)
            .Select(c => new { c.CertificateId, c.RevocationReason, c.RevocationDate })
            .ToListAsync(ct);

        var written = 0;
        foreach (var source in sources.Where(s => Flags(s.RevocationReason)))
        {
            var row = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == source.CertificateId, ct);
            if (row == null)
                continue;
            written += (await FlagAsync(db, row, source.RevocationReason!, source.RevocationDate!.Value, now, ct)).Flagged.Count;
        }
        var next = sources.Count < take || sources.Count == 0 ? null : new ReconcileCursor(sources[^1].RevocationDate!.Value, sources[^1].CertificateId);
        return ((sources.Count, written), next);
    }

    /// <summary>
    /// Carries the open flags of <paramref name="predecessorId"/> to <paramref name="newCertificateId"/>,
    /// its renewal or replacement, so renewing a flagged certificate does not shed the flag, and
    /// saves them. An accepted (cleared) flag is not carried. Called after the new certificate has
    /// committed: a failure here cannot undo the issuance, and <see cref="ReconcileAsync"/> raises a
    /// renewal flag that was not carried.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="predecessorId">The certificate renewed or replaced; nothing is done for null.</param>
    /// <param name="newCertificateId">The certificate issued for it; nothing is done for null.</param>
    /// <param name="now">When the new certificate was issued.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>How many flags were carried.</returns>
    public static async Task<int> CarryAsync(ModularCADbContext db, Guid? predecessorId, Guid? newCertificateId, DateTime now, CancellationToken ct = default)
    {
        if (predecessorId is not Guid from || newCertificateId is not Guid to || from == to)
            return 0;
        var open = await db.CertComplianceFindings.AsNoTracking()
            .Where(f => f.CertificateId == from && (f.Type == FindingType || f.Type == SameKeyType))
            .Where(CertComplianceFindingEntity.IsOpenAt(now))
            .Select(f => new { f.Severity, f.Type, f.SourceCertificateId })
            .ToListAsync(ct);
        var already = await db.CertComplianceFindings.AsNoTracking()
            .Where(f => f.CertificateId == to && (f.Type == FindingType || f.Type == SameKeyType) && !f.IsResolved)
            .Select(f => new { f.Type, f.SourceCertificateId })
            .ToListAsync(ct);
        var carried = 0;
        foreach (var f in open.DistinctBy(f => (f.Type, f.SourceCertificateId)))
        {
            // A renewal is renewed from what its predecessor was renewed from; a same-key flag
            // carries as such only while the new certificate keeps the key, which the guard
            // refuses, so it is carried as a renewal flag.
            var type = FindingType;
            if (already.Any(a => a.Type == type && a.SourceCertificateId == f.SourceCertificateId))
                continue;
            db.CertComplianceFindings.Add(new CertComplianceFindingEntity
            {
                CertificateId = to,
                Severity = f.Severity,
                Type = type,
                Description = DescriptionOf(type),
                SourceCertificateId = f.SourceCertificateId,
                DetectedAt = now,
            });
            already.Add(new { Type = type, f.SourceCertificateId });
            carried++;
        }
        if (carried > 0)
            await db.SaveChangesAsync(ct);
        return carried;
    }

    /// <summary>
    /// The open flag of each of <paramref name="certificateIds"/> that has one, the most severe and
    /// then the earliest. The revoked certificate behind it, its reason and date, and whether it
    /// certifies the same key, are filled only when <paramref name="mayViewSource"/> admits it.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="certificateIds">The certificates.</param>
    /// <param name="now">The moment a flag is judged open at.</param>
    /// <param name="mayViewSource">Whether the reader may see a revoked certificate, by id.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<Dictionary<Guid, RenewalFlagInfo>> OpenFlagsAsync(ModularCADbContext db, IReadOnlyCollection<Guid> certificateIds,
        DateTime now, Func<Guid, bool> mayViewSource, CancellationToken ct = default)
    {
        var result = new Dictionary<Guid, RenewalFlagInfo>();
        if (certificateIds.Count == 0)
            return result;
        var sources = new Dictionary<Guid, Guid>();
        foreach (var chunk in certificateIds.Distinct().Chunk(500))
        {
            var rows = await db.CertComplianceFindings.AsNoTracking()
                .Where(f => chunk.Contains(f.CertificateId) && (f.Type == FindingType || f.Type == SameKeyType))
                .Where(CertComplianceFindingEntity.IsOpenAt(now))
                .Select(f => new { f.Id, f.CertificateId, f.Type, f.Severity, f.DetectedAt, f.SourceCertificateId })
                .ToListAsync(ct);
            foreach (var group in rows.GroupBy(r => r.CertificateId))
            {
                var first = group.OrderBy(r => r.Severity == "Critical" ? 0 : 1).ThenBy(r => r.DetectedAt).First();
                result[group.Key] = new RenewalFlagInfo
                {
                    FindingId = first.Id,
                    Type = first.Type,
                    Severity = first.Severity,
                    Description = DescriptionOf(first.Type),
                    DetectedAt = first.DetectedAt,
                };
                if (first.SourceCertificateId is Guid source && mayViewSource(source))
                    sources[group.Key] = source;
            }
        }
        if (sources.Count == 0)
            return result;

        var keyIds = sources.Values.Concat(sources.Keys).Distinct().ToList();
        var rowsById = new Dictionary<Guid, (string Serial, string? Reason, DateTime? RevokedAt, byte[]? Key)>();
        foreach (var chunk in keyIds.Chunk(500))
        {
            var rows = await db.Certificates.AsNoTracking()
                .Where(c => chunk.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.SerialNumber, c.RevocationReason, c.RevocationDate, c.SubjectPublicKeySha256 })
                .ToListAsync(ct);
            foreach (var r in rows)
                rowsById[r.CertificateId] = (r.SerialNumber, r.RevocationReason, r.RevocationDate, r.SubjectPublicKeySha256);
        }
        foreach (var (certificateId, sourceId) in sources)
        {
            if (!rowsById.TryGetValue(sourceId, out var source))
                continue;
            var flag = result[certificateId];
            flag.RevokedCertificateId = sourceId;
            flag.RevokedSerialNumber = source.Serial;
            flag.RevocationReason = source.Reason;
            flag.RevokedAt = source.RevokedAt;
            var mine = rowsById.TryGetValue(certificateId, out var own) ? own.Key : null;
            flag.SameKey = Known(mine) && Known(source.Key) ? mine!.AsSpan().SequenceEqual(source.Key) : null;
        }
        return result;
    }

    /// <summary>Whether a revocation of <paramref name="revoked"/> for <paramref name="storedReason"/> made its key compromised: a compromise of the key, never through a cross-certificate.</summary>
    private static async Task<bool> IsCompromiseSourceAsync(ModularCADbContext db, CertificateEntity revoked, string storedReason, CancellationToken ct)
        => CompromisedKeyGuard.IsCompromiseFor(storedReason, revoked.IsCA)
           && (await CompromisedKeyGuard.CrossCertificateIdsAsync(db, [revoked.CertificateId], ct)).Count == 0;

    /// <summary>Whether a certificate is live: unexpired, and not revoked or only on hold.</summary>
    private static bool IsLive(bool revoked, string? reason, DateTime notAfter, DateTime now)
        => notAfter > now && (!revoked || RevocationStatus.IsOnHold(revoked, reason));

    /// <summary>Whether a stored fingerprint is a key's (not NULL, not unreadable).</summary>
    private static bool Known(byte[]? fingerprint) => fingerprint is { Length: KeyFingerprint.Length } && !KeyFingerprint.IsUnreadable(fingerprint);
}
