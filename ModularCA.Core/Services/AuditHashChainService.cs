using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services;

/// <summary>
/// Computes and verifies SHA-256 hash chains for audit records. Writes to one tenant's chain
/// are serialised by an in-process semaphore and, on PostgreSQL, by a transaction-scoped
/// advisory lock shared by every process on the audit database; tenants proceed in parallel.
/// From 0.4.0 new records go to the instance chain (a null tenant); the per-tenant chains are
/// retired and sealed by <see cref="SealRetiredChainsAsync"/>.
/// </summary>
public class AuditHashChainService
{
    /// <summary>
    /// The canonical form in use. Version 1 is everything written before the form was versioned
    /// and is not verifiable: it hashed <c>ToString("O")</c>, which renders seven fractional
    /// digits where the column holds six, so the value the hash was taken from was destroyed by
    /// the write that stored it.
    /// </summary>
    public const int CurrentHashVersion = 2;

    /// <summary>
    /// The timestamp format the canonical form uses: microseconds, to match what the column can
    /// hold, and a literal Z rather than a designator that varies with
    /// <see cref="DateTimeKind"/> — which no database stores, so rendering it made the hash
    /// depend on how a driver happened to label the value on the way out.
    /// </summary>
    private const string TimestampFormat = "yyyy-MM-ddTHH:mm:ss.ffffff'Z'";

    /// <summary>
    /// The action type of a record that begins a new chain epoch. Its <c>PreviousRecordHash</c>
    /// is null by design — it links to nothing — and verification treats it as a genesis rather
    /// than as a break. Every restart is itself a hashed, audited record naming who did it and
    /// why, and the verification report counts them, so a restart is visible rather than a way
    /// to hide something.
    /// </summary>
    public const string ChainRestartAction = "AuditChainRestarted";

    /// <summary>The actor recorded when the node restarts a chain on its own at startup.</summary>
    public const string SystemActor = "system";

    /// <summary>
    /// The action type of a record written by audit retention after it pruned the oldest records
    /// of a chain. Unlike a restart it chains forward; it declares the oldest surviving record so
    /// verification can start an epoch there. See <see cref="RecordPruneAsync"/>.
    /// </summary>
    public const string ChainPrunedAction = "AuditChainPruned";

    /// <summary>The last record of a retired per-tenant chain; see <see cref="SealRetiredChainsAsync"/>.</summary>
    public const string ChainSealedAction = "AuditChainSealed";

    /// <summary>The instance-chain record that anchors a sealed chain's final hash.</summary>
    public const string ChainSuccessionAction = "AuditChainSuccession";

    /// <summary>The migration that retired the per-tenant chains, named in every seal.</summary>
    public const string FoldMigrationId = "20260929051025_FoldSystemTenant";

    private readonly ConcurrentDictionary<string, SemaphoreSlim> _tenantLocks = new();
    private readonly TimeProvider _time;

    /// <summary>Creates the service on the system clock.</summary>
    public AuditHashChainService() : this(TimeProvider.System) { }

    /// <summary>Creates the service on <paramref name="time"/>, which stamps every record.</summary>
    public AuditHashChainService(TimeProvider time) => _time = time;

    /// <summary>
    /// Begins a new epoch of the chain for a tenant: a record that links to nothing, after which
    /// every record verifies fully.
    /// <para>
    /// This exists because records written before the canonical form was versioned can never be
    /// recomputed — they were hashed from values the column did not keep — and a report that
    /// says "1,698 unverifiable, 40 verified" forever is a report nobody reads. A restart draws a
    /// line: the verification report says what is fully verifiable and since when, the old
    /// records keep their link checks, and an operator has one number to look at.
    /// </para>
    /// <para>
    /// The trade-off is stated rather than hidden. A restart resets the link, so a range deleted
    /// immediately before one would not show as a break. That is why the marker is a normal
    /// audited record — hashed, chained forward, naming its actor and reason — and why the
    /// report counts epochs: an unexpected restart is itself the finding.
    /// </para>
    /// </summary>
    /// <param name="db">The audit context.</param>
    /// <param name="tenantId">The tenant whose chain restarts, or null for the system chain.</param>
    /// <param name="actorUserId">Who did it, or null for the node itself.</param>
    /// <param name="actorUsername">The actor's name as recorded.</param>
    /// <param name="reason">Why, recorded in the details.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The marker record, already saved.</returns>
    public async Task<AuditLogEntity> RestartChainAsync(
        AuditDbContext db, Guid? tenantId, Guid? actorUserId, string actorUsername, string reason,
        CancellationToken ct = default)
    {
        var lockKey = LockKey(tenantId);
        var marker = new AuditLogEntity
        {
            ActorUserId = actorUserId,
            ActorUsername = actorUsername,
            ActionType = ChainRestartAction,
            TargetEntityType = "AuditChain",
            TargetEntityId = lockKey,
            Success = true,
            TenantId = tenantId,
        };

        await AppendCoreAsync(db, marker, genesis: true, async () =>
        {
            var preceding = await db.AuditLogs.CountAsync(a => a.TenantId == tenantId, ct);
            var unverifiable = await db.AuditLogs.CountAsync(
                a => a.TenantId == tenantId && a.RecordHash != null && a.HashVersion == null, ct);
            marker.DetailsJson = JsonSerializer.Serialize(new
            {
                reason,
                recordsBefore = preceding,
                unverifiableBefore = unverifiable,
                hashVersion = CurrentHashVersion,
            });
        }, ct);
        return marker;
    }

    /// <summary>
    /// Records that retention pruned the oldest records of a tenant's chain. The marker chains
    /// forward like any record, and declares the oldest surviving record and the hash it links
    /// to, so <see cref="VerifyAsync"/> starts a verifiable epoch at that record instead of
    /// reporting a break where the pruned prefix used to be. A prefix removed any other way has
    /// no such declaration and is still reported. When the prune stopped short of
    /// <paramref name="cutoff"/> (cancelled or failed between batches), the recorded cutoff is the
    /// anchor's timestamp, so the marker never claims more was deleted than was.
    /// </summary>
    /// <param name="db">The audit context.</param>
    /// <param name="tenantId">The tenant whose chain was pruned, or null for the system chain.</param>
    /// <param name="cutoff">Records before this instant were deleted.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The marker record, already saved.</returns>
    public async Task<AuditLogEntity> RecordPruneAsync(
        AuditDbContext db, Guid? tenantId, DateTime cutoff, CancellationToken ct = default)
    {
        var marker = new AuditLogEntity
        {
            ActorUsername = SystemActor,
            ActionType = ChainPrunedAction,
            TargetEntityType = "AuditChain",
            TargetEntityId = LockKey(tenantId),
            Success = true,
            TenantId = tenantId,
        };

        await AppendCoreAsync(db, marker, genesis: false, async () =>
        {
            var anchor = await db.AuditLogs
                .Where(a => a.TenantId == tenantId && a.RecordHash != null)
                .OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
                .Select(a => new { a.Id, a.PreviousRecordHash, a.Timestamp })
                .FirstOrDefaultAsync(ct);
            var recorded = ToStorablePrecision(cutoff);
            if (anchor != null && anchor.Timestamp < recorded)
                recorded = ToStorablePrecision(DateTime.SpecifyKind(anchor.Timestamp, DateTimeKind.Utc));
            marker.DetailsJson = JsonSerializer.Serialize(new PruneDetails(
                "Audit retention deleted the records before the cutoff; the chain resumes at the anchor record.",
                recorded,
                anchor?.Id,
                anchor?.PreviousRecordHash));
        }, ct);
        return marker;
    }

    /// <summary>What a prune marker declares; serialised into its details and read back by verification.</summary>
    private sealed record PruneDetails(string Reason, DateTime Cutoff, Guid? AnchorRecordId, string? AnchorPreviousHash);

    /// <summary>
    /// Restarts the chain for every tenant that still has records from before the canonical
    /// form was versioned and has not been restarted since. A retired chain is never restarted once
    /// it carries a seal or the retired chains were sealed. Idempotent: a second call finds nothing to do.
    /// </summary>
    /// <param name="db">The audit context.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The tenants whose chains were restarted.</returns>
    public async Task<IReadOnlyList<Guid?>> RestartLegacyChainsAsync(AuditDbContext db, CancellationToken ct = default)
    {
        var tenants = await db.AuditLogs
            .Where(a => a.RecordHash != null && a.HashVersion == null)
            .Select(a => a.TenantId)
            .Distinct()
            .ToListAsync(ct);

        var restarted = new List<Guid?>();
        foreach (var tenant in tenants)
        {
            if (tenant != null && (await db.AuditLogs.AnyAsync(a => a.TenantId == tenant && a.ActionType == ChainSealedAction, ct)
                                   || await AnySuccessionAsync(db, ct)))
                continue;

            var lastLegacy = await db.AuditLogs
                .Where(a => a.TenantId == tenant && a.RecordHash != null && a.HashVersion == null)
                .OrderByDescending(a => a.Timestamp).ThenByDescending(a => a.Id)
                .Select(a => new { a.Timestamp, a.Id })
                .FirstAsync(ct);

            var alreadyRestarted = await db.AuditLogs.AnyAsync(
                a => a.TenantId == tenant
                     && a.ActionType == ChainRestartAction
                     && (a.Timestamp > lastLegacy.Timestamp
                         || (a.Timestamp == lastLegacy.Timestamp && a.Id.CompareTo(lastLegacy.Id) > 0)), ct);
            if (alreadyRestarted)
                continue;

            await RestartChainAsync(db, tenant, null, SystemActor,
                "The audit hash canonical form was versioned; records before this point were hashed at a "
                + "precision the column does not keep and cannot be recomputed. Their chain links are still "
                + "checked. Everything from here on verifies fully.", ct);
            restarted.Add(tenant);
        }

        return restarted;
    }

    /// <summary>What a seal declares: why, which migration, and the chain's head before the seal.</summary>
    private sealed record SealDetails(string Reason, string Migration, Guid? FinalRecordId, string? FinalRecordHash);

    /// <summary>What a succession record declares about the chain it anchors.</summary>
    private sealed record SuccessionDetails(string Reason, string Migration, Guid SealedChain, Guid SealRecordId, string SealRecordHash, DateTime SealTimestamp);

    /// <summary>The reason every seal and succession record gives.</summary>
    private const string SealReason = "Release 0.4.0 folded the tenants' audit chains into the single instance chain. "
        + "This chain is retired; its records stay as recorded and verify as an earlier epoch.";

    /// <summary>
    /// Seals every retired per-tenant chain (every chain with a non-null tenant) once, at control
    /// start, in one step: holding the instance chain's lock and every retired chain's, in one
    /// transaction on PostgreSQL, it appends to each retired chain an <see cref="ChainSealedAction"/>
    /// record naming the reason, <see cref="FoldMigrationId"/> and the chain's head, and to the
    /// instance chain an <see cref="ChainSuccessionAction"/> record naming that seal's id, hash and
    /// timestamp. The seal is a retired chain's tail, and a tail can be deleted without breaking any
    /// link; anchoring it in the live chain makes that detectable (see <see cref="CheckRetiredChainAsync"/>).
    /// <para>
    /// Sealing happens once. When the instance chain holds any succession record, current or
    /// carried forward by retention, every retired chain was anchored then, and nothing is sealed or
    /// anchored again: a chain whose seal or succession is gone stays reported instead of being
    /// sealed afresh. While no succession exists anywhere, a seal left without one by a sealing
    /// interrupted before sealing was one step is anchored as it stands. Nothing recorded is rewritten.
    /// </para>
    /// </summary>
    /// <param name="db">The audit context.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The chains sealed by this call.</returns>
    public async Task<IReadOnlyList<Guid>> SealRetiredChainsAsync(AuditDbContext db, CancellationToken ct = default)
    {
        var chains = await db.AuditLogs
            .Where(a => a.TenantId != null && a.RecordHash != null)
            .Select(a => a.TenantId!.Value)
            .Distinct()
            .ToListAsync(ct);
        if (chains.Count == 0)
            return [];
        chains.Sort();

        return await UnderLocksAsync(db, [null, .. chains.Select(c => (Guid?)c)], async written =>
        {
            var sealedNow = new List<Guid>();
            if (await AnySuccessionAsync(db, ct))
                return sealedNow;
            foreach (var tenant in chains)
            {
                var present = await db.AuditLogs.AsNoTracking()
                    .Where(a => a.TenantId == tenant && a.ActionType == ChainSealedAction && a.RecordHash != null)
                    .OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
                    .Select(a => new { a.Id, a.RecordHash, a.Timestamp })
                    .FirstOrDefaultAsync(ct);
                (Guid Id, string Hash, DateTime Timestamp) seal;
                if (present != null)
                {
                    seal = (present.Id, present.RecordHash!, present.Timestamp);
                }
                else
                {
                    var entry = new AuditLogEntity
                    {
                        ActorUsername = SystemActor,
                        ActionType = ChainSealedAction,
                        TargetEntityType = "AuditChain",
                        TargetEntityId = LockKey(tenant),
                        Success = true,
                        TenantId = tenant,
                    };
                    await AddStampedAsync(db, entry, written, async () =>
                    {
                        var head = await db.AuditLogs
                            .Where(a => a.TenantId == tenant && a.RecordHash != null)
                            .OrderByDescending(a => a.Timestamp).ThenByDescending(a => a.Id)
                            .Select(a => new { a.Id, a.RecordHash })
                            .FirstOrDefaultAsync(ct);
                        entry.DetailsJson = JsonSerializer.Serialize(new SealDetails(SealReason, FoldMigrationId, head?.Id, head?.RecordHash));
                    }, ct);
                    seal = (entry.Id, entry.RecordHash!, entry.Timestamp);
                    sealedNow.Add(tenant);
                }

                await AddStampedAsync(db, new AuditLogEntity
                {
                    ActorUsername = SystemActor,
                    ActionType = ChainSuccessionAction,
                    TargetEntityType = "AuditChain",
                    TargetEntityId = LockKey(tenant),
                    Success = true,
                    TenantId = null,
                    DetailsJson = JsonSerializer.Serialize(new SuccessionDetails(
                        SealReason, FoldMigrationId, tenant, seal.Id, seal.Hash, seal.Timestamp)),
                }, written, null, ct);
            }
            return sealedNow;
        }, ct);
    }

    /// <summary>
    /// Deletes one batch of the instance chain's records older than <paramref name="cutoff"/>
    /// through <paramref name="deleteBatch"/>, after carrying every succession record forward, under
    /// the instance chain's lock and, on PostgreSQL, in the same transaction: each succession older
    /// than the cutoff with no copy at or after it is appended again with its target and details
    /// copied verbatim, so the seal id, hash and timestamp it anchors are the ones first recorded,
    /// never read again from the seal. The copies and the delete commit together or not at all.
    /// </summary>
    /// <param name="db">The audit context <paramref name="deleteBatch"/> deletes through.</param>
    /// <param name="cutoff">Records before this instant are due for deletion.</param>
    /// <param name="deleteBatch">Deletes one batch of the instance chain's due records and returns how many went.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>What <paramref name="deleteBatch"/> returned.</returns>
    public Task<int> PruneInstanceBatchAsync(
        AuditDbContext db, DateTime cutoff, Func<CancellationToken, Task<int>> deleteBatch, CancellationToken ct = default) =>
        UnderLocksAsync(db, [null], async written =>
        {
            await CarrySuccessionsForwardAsync(db, cutoff, written, ct);
            return await deleteBatch(ct);
        }, ct);

    /// <summary>
    /// Under the instance chain's lock: appends a verbatim copy of each succession record older
    /// than <paramref name="cutoff"/> that has no identical copy at or after it. Throws rather than
    /// write a copy that would itself be due.
    /// </summary>
    private async Task CarrySuccessionsForwardAsync(AuditDbContext db, DateTime cutoff, List<AuditLogEntity> written, CancellationToken ct)
    {
        var successions = await db.AuditLogs.AsNoTracking()
            .Where(a => a.TenantId == null && a.ActionType == ChainSuccessionAction && a.RecordHash != null)
            .OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
            .Select(a => new { a.TargetEntityId, a.DetailsJson, a.Timestamp })
            .ToListAsync(ct);
        var kept = successions.Where(s => s.Timestamp >= cutoff).Select(s => (s.TargetEntityId, s.DetailsJson)).ToHashSet();
        foreach (var due in successions.Where(s => s.Timestamp < cutoff))
        {
            if (!kept.Add((due.TargetEntityId, due.DetailsJson)))
                continue;
            var copy = new AuditLogEntity
            {
                ActorUsername = SystemActor,
                ActionType = ChainSuccessionAction,
                TargetEntityType = "AuditChain",
                TargetEntityId = due.TargetEntityId,
                Success = true,
                TenantId = null,
                DetailsJson = due.DetailsJson,
            };
            await StampAsync(db, copy, genesis: false, prepare: null, ct);
            if (copy.Timestamp < cutoff)
                throw new InvalidOperationException(
                    $"A succession record carried forward would be stamped {copy.Timestamp:O}, before the retention cutoff {cutoff:O}; nothing is pruned.");
            db.AuditLogs.Add(copy);
            written.Add(copy);
            await db.SaveChangesAsync(ct);
        }
    }

    /// <summary>
    /// The cutoff retention may prune <paramref name="chain"/> to, or null when it must keep all of
    /// it. The instance chain: <paramref name="cutoff"/>. A retired chain: never past the seal the
    /// instance chain anchors, which is the earliest <c>SealTimestamp</c> a succession naming the
    /// chain records, whether or not that seal is still there, nor past a seal present in it; so the
    /// seal and the prune markers after it stay. Null when a succession naming the chain cannot be
    /// read, or when the retired chains were sealed and none anchors this one: what is left of it is
    /// evidence.
    /// </summary>
    /// <param name="db">The audit context.</param>
    /// <param name="chain">The chain, or null for the instance chain.</param>
    /// <param name="cutoff">Records before this instant are due for deletion.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The earliest of <paramref name="cutoff"/> and the anchored and present seals' timestamps, or null.</returns>
    public async Task<DateTime?> PruneCutoffAsync(AuditDbContext db, Guid? chain, DateTime cutoff, CancellationToken ct = default)
    {
        if (chain is not Guid tenant)
            return cutoff;
        var target = LockKey(tenant);
        var anchors = await db.AuditLogs.AsNoTracking()
            .Where(a => a.TenantId == null && a.ActionType == ChainSuccessionAction && a.TargetEntityId == target && a.RecordHash != null)
            .Select(a => a.DetailsJson)
            .ToListAsync(ct);
        if (anchors.Count == 0 && await AnySuccessionAsync(db, ct))
            return null;

        var bound = cutoff;
        foreach (var json in anchors)
        {
            if (ReadSuccessionDetails(json) is not { } details || details.SealedChain != tenant)
                return null;
            bound = Earlier(bound, details.SealTimestamp);
        }
        var seal = await db.AuditLogs.AsNoTracking()
            .Where(a => a.TenantId == tenant && a.ActionType == ChainSealedAction && a.RecordHash != null)
            .OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
            .Select(a => (DateTime?)a.Timestamp)
            .FirstOrDefaultAsync(ct);
        return seal is DateTime at ? Earlier(bound, at) : bound;

        static DateTime Earlier(DateTime current, DateTime candidate)
        {
            var utc = DateTime.SpecifyKind(candidate, DateTimeKind.Utc);
            return utc < current ? utc : current;
        }
    }

    /// <summary>Whether the instance chain holds any succession record: the retired chains were sealed.</summary>
    private static Task<bool> AnySuccessionAsync(AuditDbContext db, CancellationToken ct) =>
        db.AuditLogs.AnyAsync(a => a.TenantId == null && a.ActionType == ChainSuccessionAction && a.RecordHash != null, ct);

    /// <summary>Reads a succession record's details, or null when they are not a succession declaration.</summary>
    private static SuccessionDetails? ReadSuccessionDetails(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<SuccessionDetails>(json); }
        catch (JsonException) { return null; }
    }

    /// <summary>
    /// Every retired chain: each tenant that still has chained records, together with each chain a
    /// succession record in the instance chain names, so a retired chain deleted outright, seal
    /// and all, is still listed and reports its missing tail.
    /// </summary>
    public async Task<IReadOnlyList<Guid>> ListRetiredChainsAsync(AuditDbContext db, CancellationToken ct = default)
    {
        var withRecords = await db.AuditLogs.AsNoTracking()
            .Where(a => a.TenantId != null && a.RecordHash != null)
            .Select(a => a.TenantId!.Value)
            .Distinct()
            .ToListAsync(ct);
        var successions = await db.AuditLogs.AsNoTracking()
            .Where(a => a.TenantId == null && a.ActionType == ChainSuccessionAction && a.RecordHash != null)
            .Select(a => new { a.TargetEntityId, a.DetailsJson })
            .ToListAsync(ct);

        var chains = new HashSet<Guid>(withRecords);
        foreach (var succession in successions)
        {
            if (Guid.TryParse(succession.TargetEntityId, out var target))
                chains.Add(target);
            if (ReadSuccessionDetails(succession.DetailsJson) is { } details && details.SealedChain != Guid.Empty)
                chains.Add(details.SealedChain);
        }
        return chains.ToList();
    }

    /// <summary>
    /// Checks a retired chain's tail against the succession records that anchor it in the instance
    /// chain (the first one and every copy retention carried forward, which must all agree).
    /// <see cref="RetiredChainState.Sealed"/> when the seal they name is present with the anchored
    /// hash; <see cref="RetiredChainState.TailMissing"/> when it is gone, prune marker or not, since
    /// retention never prunes a seal; <see cref="RetiredChainState.TailAltered"/> when its hash
    /// differs, the successions disagree or cannot be read, or the chain is not anchored although
    /// it carries a seal or the retired chains were sealed. <see cref="RetiredChainState.Unsealed"/>
    /// only when no chain has been sealed yet.
    /// </summary>
    /// <param name="db">The audit context.</param>
    /// <param name="tenantId">The retired chain.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<RetiredChainStatus> CheckRetiredChainAsync(AuditDbContext db, Guid tenantId, CancellationToken ct = default)
    {
        var target = LockKey(tenantId);
        var successionJson = await db.AuditLogs.AsNoTracking()
            .Where(a => a.TenantId == null && a.ActionType == ChainSuccessionAction && a.TargetEntityId == target && a.RecordHash != null)
            .OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
            .Select(a => a.DetailsJson)
            .ToListAsync(ct);
        if (successionJson.Count == 0)
        {
            if (await db.AuditLogs.AnyAsync(a => a.TenantId == tenantId && a.ActionType == ChainSealedAction && a.RecordHash != null, ct))
                return new RetiredChainStatus(tenantId, RetiredChainState.TailAltered,
                    "This chain carries a seal, but no succession record in the instance chain anchors it.");
            if (await AnySuccessionAsync(db, ct))
                return new RetiredChainStatus(tenantId, RetiredChainState.TailAltered,
                    "The retired chains were sealed, but no succession record in the instance chain anchors this one.");
            return new RetiredChainStatus(tenantId, RetiredChainState.Unsealed, "No succession record in the instance chain names this chain.");
        }

        var anchors = successionJson.Select(ReadSuccessionDetails).ToList();
        if (anchors.Any(d => d == null || d.SealedChain != tenantId))
            return new RetiredChainStatus(tenantId, RetiredChainState.TailAltered, "A succession record naming this chain cannot be read.");
        if (anchors.Select(d => (d!.SealRecordId, d.SealRecordHash, d.SealTimestamp)).Distinct().Count() > 1)
            return new RetiredChainStatus(tenantId, RetiredChainState.TailAltered,
                "The succession records naming this chain disagree about its seal.");
        var details = anchors[0]!;

        var seal = await db.AuditLogs.AsNoTracking()
            .Where(a => a.Id == details.SealRecordId && a.TenantId == tenantId)
            .Select(a => new { a.RecordHash })
            .FirstOrDefaultAsync(ct);
        if (seal == null)
            return new RetiredChainStatus(tenantId, RetiredChainState.TailMissing,
                $"The seal record {details.SealRecordId} the instance chain anchors is missing.");
        return seal.RecordHash == details.SealRecordHash
            ? new RetiredChainStatus(tenantId, RetiredChainState.Sealed, null)
            : new RetiredChainStatus(tenantId, RetiredChainState.TailAltered,
                $"The seal record {details.SealRecordId} no longer has the hash the instance chain recorded for it.");
    }

    /// <summary>
    /// Holds the locks of every chain in <paramref name="chains"/>, taken in a fixed order, and on
    /// PostgreSQL one transaction they all live in, while <paramref name="work"/> runs; commits when
    /// it returns. On failure the transaction rolls back and the entries <paramref name="work"/>
    /// recorded as written are detached, so none can be saved later with a stale link.
    /// </summary>
    private async Task<T> UnderLocksAsync<T>(
        AuditDbContext db, IReadOnlyList<Guid?> chains, Func<List<AuditLogEntity>, Task<T>> work, CancellationToken ct)
    {
        var written = new List<AuditLogEntity>();
        var leases = new List<AuditChainLease>();
        IDbContextTransaction? transaction = null;
        var committed = false;
        try
        {
            if (db.Database.IsNpgsql() && db.Database.CurrentTransaction == null)
                transaction = await db.Database.BeginTransactionAsync(ct);
            foreach (var chain in chains.Distinct().OrderBy(LockKey, StringComparer.Ordinal))
                leases.Add(await AcquireLockAsync(db, chain, ct));
            var result = await work(written);
            if (transaction != null)
                await transaction.CommitAsync(ct);
            committed = true;
            return result;
        }
        finally
        {
            if (!committed)
            {
                foreach (var entry in written)
                    db.Entry(entry).State = EntityState.Detached;
                if (transaction != null)
                    try { await transaction.RollbackAsync(CancellationToken.None); } catch { }
            }
            if (transaction != null)
                await transaction.DisposeAsync();
            for (var i = leases.Count - 1; i >= 0; i--)
                await leases[i].DisposeAsync();
        }
    }

    /// <summary>
    /// Under a lock the caller holds: stamps <paramref name="entry"/> onto its chain, adds it to
    /// <paramref name="written"/> and saves it, so the next entry stamped on that chain links to it.
    /// </summary>
    private async Task AddStampedAsync(
        AuditDbContext db, AuditLogEntity entry, List<AuditLogEntity> written, Func<Task>? prepare, CancellationToken ct)
    {
        await StampAsync(db, entry, genesis: false, prepare, ct);
        db.AuditLogs.Add(entry);
        written.Add(entry);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Drops a timestamp to the precision a database column can hold, so the value that is hashed
    /// is the value that comes back.
    /// </summary>
    /// <param name="value">A timestamp at .NET tick resolution.</param>
    /// <returns>The same instant, truncated to whole microseconds.</returns>
    public static DateTime ToStorablePrecision(DateTime value) =>
        new(value.Ticks - (value.Ticks % 10), value.Kind);

    /// <summary>
    /// Acquires the tenant's chain lock and computes the hash chain fields on the entry: string
    /// fields are fitted to their columns, the timestamp is re-stamped after the chain head, and
    /// the entry is linked to the head. On PostgreSQL the lock is also a transaction-scoped
    /// advisory lock, so writers in other processes sharing the audit database serialise too.
    /// <para>
    /// The caller adds the entry, saves, then calls <see cref="AuditChainLease.CommitAsync"/>
    /// before disposing the lease. Disposing without committing rolls the transaction back.
    /// <see cref="AppendAsync"/> does all of that and is what writers should use.
    /// </para>
    /// </summary>
    public Task<AuditChainLease> AcquireAndComputeAsync(
        AuditDbContext db, AuditLogEntity entry, CancellationToken ct = default)
        => AcquireAndStampAsync(db, entry, genesis: false, prepare: null, ct);

    /// <summary>
    /// Links, saves and commits one audit record under the tenant's chain lock. On failure the
    /// entry is detached from <paramref name="db"/>, so a failed write cannot poison later
    /// writes in the same scope or be committed later with a stale link.
    /// </summary>
    public Task AppendAsync(AuditDbContext db, AuditLogEntity entry, CancellationToken ct = default)
        => AppendCoreAsync(db, entry, genesis: false, prepare: null, ct);

    /// <summary>
    /// The one write path behind <see cref="AppendAsync"/> and the chain markers.
    /// <paramref name="prepare"/> runs under the lock, before the entry is hashed.
    /// </summary>
    private async Task AppendCoreAsync(
        AuditDbContext db, AuditLogEntity entry, bool genesis, Func<Task>? prepare, CancellationToken ct)
    {
        await using var lease = await AcquireAndStampAsync(db, entry, genesis, prepare, ct);
        try
        {
            db.AuditLogs.Add(entry);
            await db.SaveChangesAsync(ct);
            await lease.CommitAsync(ct);
        }
        catch
        {
            db.Entry(entry).State = EntityState.Detached;
            throw;
        }
    }

    /// <summary>
    /// Takes the lock, reads the chain head, fits and re-stamps the entry, and hashes it.
    /// A <paramref name="genesis"/> entry links to nothing but is still stamped after the head.
    /// </summary>
    private async Task<AuditChainLease> AcquireAndStampAsync(
        AuditDbContext db, AuditLogEntity entry, bool genesis, Func<Task>? prepare, CancellationToken ct)
    {
        var lease = await AcquireLockAsync(db, entry.TenantId, ct);
        try
        {
            await StampAsync(db, entry, genesis, prepare, ct);
            return lease;
        }
        catch
        {
            await lease.DisposeAsync();
            throw;
        }
    }

    /// <summary>
    /// Under a chain lock the caller holds: reads the chain head, runs <paramref name="prepare"/>,
    /// fits and re-stamps the entry, and hashes it.
    /// </summary>
    private async Task StampAsync(AuditDbContext db, AuditLogEntity entry, bool genesis, Func<Task>? prepare, CancellationToken ct)
    {
        var tenantId = entry.TenantId;
        var head = await db.AuditLogs
            .Where(a => a.TenantId == tenantId && a.RecordHash != null)
            .OrderByDescending(a => a.Timestamp)
            .ThenByDescending(a => a.Id)
            .Select(a => new { a.RecordHash, a.Timestamp })
            .FirstOrDefaultAsync(ct);

        if (prepare != null)
            await prepare();

        FitToColumns(entry);

        // The chain is ordered by Timestamp, so the entry is stamped here, under the lock and
        // after the head, rather than when the caller built it. Truncated before it is hashed
        // AND before it is stored, so the two agree.
        entry.Timestamp = NextTimestamp(_time.GetUtcNow().UtcDateTime, head?.Timestamp);

        var previousHash = genesis ? null : head?.RecordHash;
        entry.PreviousRecordHash = previousHash;
        entry.HashVersion = CurrentHashVersion;
        entry.RecordHash = ComputeHash(entry, previousHash);
    }

    /// <summary>
    /// Serialises writers to one tenant's chain: an in-process semaphore as the fast path and,
    /// on PostgreSQL, <c>pg_advisory_xact_lock</c> inside a transaction the lease owns, which
    /// serialises every process sharing the audit database and is released at commit or rollback.
    /// Other providers (InMemory, SQLite) get the semaphore only.
    /// </summary>
    private async Task<AuditChainLease> AcquireLockAsync(AuditDbContext db, Guid? tenantId, CancellationToken ct)
    {
        var lockKey = LockKey(tenantId);
        var semaphore = _tenantLocks.GetOrAdd(lockKey, _ => new SemaphoreSlim(1, 1));
        await semaphore.WaitAsync(ct);

        IDbContextTransaction? transaction = null;
        try
        {
            if (db.Database.IsNpgsql())
            {
                if (db.Database.CurrentTransaction == null)
                    transaction = await db.Database.BeginTransactionAsync(ct);
                await db.Database.ExecuteSqlRawAsync(
                    "SELECT pg_advisory_xact_lock({0})", new object[] { AdvisoryLockKey(lockKey) }, ct);
            }
            return new AuditChainLease(semaphore, transaction);
        }
        catch
        {
            if (transaction != null)
            {
                try { await transaction.RollbackAsync(CancellationToken.None); } catch { }
                await transaction.DisposeAsync();
            }
            semaphore.Release();
            throw;
        }
    }

    /// <summary>The per-tenant lock name; the system chain has its own.</summary>
    private static string LockKey(Guid? tenantId) => tenantId?.ToString() ?? "__system__";

    /// <summary>
    /// The 64-bit advisory lock key for a chain, derived from a namespaced hash of its lock name
    /// so it cannot collide with advisory locks taken for other purposes by accident.
    /// </summary>
    internal static long AdvisoryLockKey(string lockKey) =>
        BinaryPrimitives.ReadInt64BigEndian(SHA256.HashData(Encoding.UTF8.GetBytes("modularca.audit-chain:" + lockKey)));

    /// <summary>
    /// The timestamp for the next record: now, or one microsecond after the chain head when the
    /// head is not earlier than now (clock skew between processes, or a head stamped in the
    /// future), truncated to storable precision.
    /// </summary>
    internal static DateTime NextTimestamp(DateTime utcNow, DateTime? previous)
    {
        var now = ToStorablePrecision(DateTime.SpecifyKind(utcNow, DateTimeKind.Utc));
        if (previous is { } p)
        {
            var floor = ToStorablePrecision(DateTime.SpecifyKind(p, DateTimeKind.Utc)).AddTicks(10);
            if (floor > now)
                return floor;
        }
        return now;
    }

    /// <summary>String columns of <see cref="AuditLogEntity"/> with a declared length, excluding the hash columns.</summary>
    private static readonly (PropertyInfo Property, int Max)[] BoundedColumns = typeof(AuditLogEntity)
        .GetProperties()
        .Where(p => p.PropertyType == typeof(string)
                    && p.Name is not nameof(AuditLogEntity.RecordHash) and not nameof(AuditLogEntity.PreviousRecordHash))
        .Select(p => (p, p.GetCustomAttribute<MaxLengthAttribute>()?.Length ?? 0))
        .Where(x => x.Item2 > 0)
        .ToArray();

    /// <summary>
    /// Truncates every length-bounded string field to its column limit, before it is hashed and
    /// saved, so an over-long value (a long exception message) cannot fail the audit write.
    /// </summary>
    internal static void FitToColumns(AuditLogEntity entry)
    {
        foreach (var (property, max) in BoundedColumns)
        {
            if (property.GetValue(entry) is string value && value.Length > max)
            {
                var cut = char.IsHighSurrogate(value[max - 1]) ? max - 1 : max;
                property.SetValue(entry, value[..cut]);
            }
        }
    }

    /// <summary>
    /// The most breaks a verification lists unless the caller asks for another number.
    /// <see cref="HashChainVerificationResult.BreakCount"/> counts every break found.
    /// </summary>
    public const int DefaultMaxBreaksReported = 100;

    /// <summary>The most walks one verification makes when the chain was pruned while it was being read.</summary>
    private const int MaxVerifyAttempts = 3;

    /// <summary>
    /// How many records verification reads per query. Settable so tests can put batch boundaries
    /// where they want them.
    /// </summary>
    internal int VerifyBatchSize { get; set; } = 5000;

    /// <summary>
    /// Test seam: runs before each batch of a walk after the first, with the number of batches
    /// already read, so a test can append or prune while a verification is under way.
    /// </summary>
    internal Func<int, Task>? BeforeNextVerifyBatch { get; set; }

    private readonly ConcurrentDictionary<string, PruneActivity> _prunes = new();

    /// <summary>
    /// Marks a retention prune of one chain as running in this process until the returned scope
    /// is disposed. Verification of that chain waits for running prunes to finish before it starts
    /// a walk, and walks again when a prune ran while it was reading and it found breaks. Nothing
    /// here waits: the prune and every audit write go on as before.
    /// </summary>
    /// <param name="tenantId">The chain being pruned, or null for the instance chain.</param>
    /// <returns>A scope that ends the mark when disposed.</returns>
    public IDisposable BeginPrune(Guid? tenantId)
    {
        var activity = _prunes.GetOrAdd(LockKey(tenantId), _ => new PruneActivity());
        activity.Begin();
        return new PruneScope(activity);
    }

    /// <summary>
    /// Verifies the hash chain for a tenant: reads it oldest first in batches of
    /// <see cref="VerifyBatchSize"/>, keyset-paged on the chain's order, recomputes each hash,
    /// checks each link and returns the breaks. Memory does not grow with the chain: only the link
    /// state, the oldest record and the listed breaks are kept between batches.
    /// <para>
    /// The walk ends at the record that was the chain's last when it began, so records appended
    /// meanwhile are neither read nor reported. With <paramref name="limit"/> the walk stops after
    /// that many records, and the result says so (<see cref="HashChainVerificationResult.Truncated"/>)
    /// rather than implying the unexamined records are clean; without it the whole chain is read.
    /// </para>
    /// <para>
    /// The oldest record links to a deleted record after retention pruned the chain. Its link is
    /// excused only by a prune marker that declares that record and that link, with a cutoff not
    /// later than its timestamp, whose own hash recomputes and which links to the record walked
    /// before it. The walk judges this when it reaches the marker, wherever the marker sits, and
    /// reports the oldest record's link at the end when no marker excused it. A marker past a
    /// <paramref name="limit"/> is not walked, so it is believed only when, in addition, the record
    /// just before it and the record just after it link to it.
    /// </para>
    /// <para>
    /// A retention prune that runs while the chain is read can delete records the walk has not yet
    /// reached, which reads as a gap. A walk that found breaks is therefore repeated, up to
    /// <see cref="MaxVerifyAttempts"/> walks in all, when a prune of the chain ran in this process
    /// meanwhile (<see cref="BeginPrune"/>) or the chain up to the walk's end lost records; a
    /// repeated walk waits for this process's running prunes of the chain to finish first. A real
    /// break is stored and shows again in every walk. A record after a seal, other than a prune
    /// marker, is a break; null <paramref name="tenantId"/> is the instance chain.
    /// </para>
    /// </summary>
    /// <param name="db">The audit context.</param>
    /// <param name="tenantId">The chain, or null for the instance chain.</param>
    /// <param name="limit">The most records to read, or null for the whole chain; at least 1 when given.</param>
    /// <param name="maxBreaks">The most breaks to list; all are counted.</param>
    /// <param name="ct">Cancellation token, checked between batches and passed to every query.</param>
    public async Task<HashChainVerificationResult> VerifyAsync(
        AuditDbContext db, Guid? tenantId, int? limit = null, int maxBreaks = DefaultMaxBreaksReported,
        CancellationToken ct = default)
    {
        if (limit is < 1)
            throw new ArgumentOutOfRangeException(nameof(limit), limit, "The limit must be at least 1.");
        maxBreaks = Math.Max(0, maxBreaks);
        var activity = _prunes.GetOrAdd(LockKey(tenantId), _ => new PruneActivity());

        for (var attempt = 1; ; attempt++)
        {
            var generation = await activity.WaitIdleAsync(ct);
            var walk = await WalkAsync(db, tenantId, limit, maxBreaks, ct);
            if (walk.Result.BreakCount == 0 || walk.End is not { } end || attempt == MaxVerifyAttempts)
                return walk.Result;

            var prunedMeanwhile = activity.Generation != generation
                || await UpTo(db, tenantId, end).CountAsync(ct) < walk.CountAtStart;
            if (!prunedMeanwhile)
                return walk.Result;
        }
    }

    /// <summary>A position in a chain's order: timestamp, then id.</summary>
    private readonly record struct ChainKey(DateTime Timestamp, Guid Id);

    /// <summary>One walk's result, the end it was fixed to, and how many records were up to that end when it began.</summary>
    private sealed record ChainWalk(HashChainVerificationResult Result, ChainKey? End, int CountAtStart);

    /// <summary>
    /// One walk of <see cref="VerifyAsync"/>: fixes the end at the chain's last record, then reads
    /// up to it in batches, carrying the link state across batch boundaries.
    /// </summary>
    private async Task<ChainWalk> WalkAsync(
        AuditDbContext db, Guid? tenantId, int? limit, int maxBreaks, CancellationToken ct)
    {
        var head = await db.AuditLogs.AsNoTracking()
            .Where(a => a.TenantId == tenantId && a.RecordHash != null)
            .OrderByDescending(a => a.Timestamp).ThenByDescending(a => a.Id)
            .Select(a => new { a.Timestamp, a.Id })
            .FirstOrDefaultAsync(ct);
        if (head == null)
            return new ChainWalk(new HashChainVerificationResult { ChainId = tenantId }, null, 0);
        var end = new ChainKey(head.Timestamp, head.Id);
        var countAtStart = await UpTo(db, tenantId, end).CountAsync(ct);

        var breaks = new List<HashChainBreak>();
        var breakCount = 0;
        void Report(AuditLogEntity record, string issue)
        {
            breakCount++;
            if (breaks.Count < maxBreaks)
                breaks.Add(new HashChainBreak { RecordId = record.Id, Timestamp = record.Timestamp, Issue = issue });
        }

        var batchSize = Math.Max(1, VerifyBatchSize);
        var walked = 0;
        var batches = 0;
        var unverifiable = 0;
        var epochs = 0;
        var sealedChain = false;
        DateTime? verifiableSince = null;
        string? expectedPreviousHash = null;
        string? previousRecordHash = null;
        AuditLogEntity? first = null;
        var startPending = false;
        var startExcused = false;
        ChainKey? last = null;

        while (true)
        {
            var take = limit is int cap ? Math.Min(batchSize, cap - walked) : batchSize;
            if (take <= 0)
                break;
            if (batches > 0 && BeforeNextVerifyBatch != null)
                await BeforeNextVerifyBatch(batches);
            ct.ThrowIfCancellationRequested();

            var range = UpTo(db, tenantId, end);
            if (last is { } after)
                range = After(range, after);
            var batch = await Project(range.OrderBy(a => a.Timestamp).ThenBy(a => a.Id).Take(take)).ToListAsync(ct);
            batches++;

            foreach (var record in batch)
            {
                var i = walked++;
                first ??= record;

                if (record.ActionType == ChainPrunedAction
                    && ReadPruneDetails(record.DetailsJson) is { AnchorRecordId: Guid anchorId, AnchorPreviousHash: not null } details
                    && await LocateAnchorAsync(db, tenantId, end, anchorId, record, first, ct) is { } anchor)
                {
                    var fault = !anchor.Before
                        ? "it does not come after the anchor record it names"
                        : details.Cutoff > anchor.Timestamp
                            ? $"its cutoff {details.Cutoff:O} is later than the anchor's timestamp {anchor.Timestamp:O}"
                            : null;
                    if (fault != null)
                        Report(record, $"Prune marker not honoured: {fault} (anchor {anchorId})");
                    else if (anchorId == first.Id && startPending
                             && first.PreviousRecordHash == details.AnchorPreviousHash
                             && record.HashVersion is not null
                             && record.RecordHash == ComputeHash(record, record.PreviousRecordHash)
                             && record.PreviousRecordHash == previousRecordHash)
                        startExcused = true;
                }

                // Nothing but retention's prune markers may follow a seal.
                if (sealedChain && record.ActionType != ChainPrunedAction)
                    Report(record, "Record written after the chain was sealed");
                if (record.ActionType == ChainSealedAction && record.HashVersion is not null)
                    sealedChain = true;

                // The oldest surviving record after a retention prune links to a deleted record.
                // Whether a prune marker excuses that is known only when the walk reaches the
                // marker, so the stored link is followed now and judged at the end of the walk.
                if (i == 0 && record.PreviousRecordHash != null)
                {
                    startPending = true;
                    expectedPreviousHash = record.PreviousRecordHash;
                }

                // A restart marker is a genesis by declaration: its own hash must still recompute,
                // and every record after it chains from it, but it is not expected to link to what
                // came before. Counted, so an unexpected one is visible in the report.
                if (record.ActionType == ChainRestartAction && record.HashVersion is not null
                    && record.PreviousRecordHash is null)
                {
                    epochs++;
                    verifiableSince = record.Timestamp;
                    expectedPreviousHash = null;
                }
                else if (verifiableSince is null && record.HashVersion is not null)
                {
                    // No restart yet, but this record is the first that can be recomputed.
                    verifiableSince = record.Timestamp;
                }

                if (record.PreviousRecordHash != expectedPreviousHash)
                    Report(record, $"PreviousRecordHash mismatch: stored '{record.PreviousRecordHash}', expected '{expectedPreviousHash}'");

                // A record written before the canonical form was versioned cannot be re-hashed: the
                // timestamp it was hashed from carried precision the column did not keep. Its place in
                // the chain is still checked above, because PreviousRecordHash is a stored value and
                // links fine; only the recomputation is skipped.
                if (record.HashVersion is null)
                {
                    unverifiable++;
                }
                else
                {
                    var recomputed = ComputeHash(record, record.PreviousRecordHash);
                    if (record.RecordHash != recomputed)
                        Report(record, $"RecordHash tampered: stored '{record.RecordHash}', recomputed '{recomputed}'");
                }

                expectedPreviousHash = record.RecordHash;
                previousRecordHash = record.RecordHash;
                last = new ChainKey(record.Timestamp, record.Id);
            }

            if (batch.Count < take)
                break;
        }

        var truncated = limit is int bound && walked >= bound && last is { } stop
            && await After(UpTo(db, tenantId, end), stop).AnyAsync(ct);

        var pruned = false;
        if (startPending)
        {
            if (!startExcused && truncated)
                startExcused = await MarkerBeyondWalkExcusesAsync(db, tenantId, end, last!.Value, first!, ct);
            if (startExcused)
            {
                epochs++;
                pruned = true;
            }
            else
            {
                breakCount++;
                if (maxBreaks > 0)
                {
                    breaks.Insert(0, new HashChainBreak
                    {
                        RecordId = first!.Id,
                        Timestamp = first.Timestamp,
                        Issue = $"PreviousRecordHash mismatch: stored '{first.PreviousRecordHash}', expected ''",
                    });
                    if (breaks.Count > maxBreaks)
                        breaks.RemoveAt(breaks.Count - 1);
                }
            }
        }

        return new ChainWalk(new HashChainVerificationResult
        {
            ChainId = tenantId,
            RecordsVerified = walked - unverifiable,
            UnverifiableRecords = unverifiable,
            Epochs = epochs,
            Pruned = pruned,
            Sealed = sealedChain,
            VerifiableSince = verifiableSince,
            Breaks = breaks,
            BreakCount = breakCount,
            FirstRecord = first?.Timestamp,
            LastRecord = last?.Timestamp,
            TotalRecords = truncated ? Math.Max(countAtStart, walked) : walked,
            Truncated = truncated,
        }, end, countAtStart);
    }

    /// <summary>
    /// Where the anchor a prune marker names sits: its timestamp and whether it comes before the
    /// marker in the chain's order, or null when it is not a hashed record of the chain up to
    /// <paramref name="end"/> (deleted by a later prune, say). The oldest walked record and the
    /// marker itself are known without a query.
    /// </summary>
    private static async Task<(DateTime Timestamp, bool Before)?> LocateAnchorAsync(
        AuditDbContext db, Guid? tenantId, ChainKey end, Guid anchorId, AuditLogEntity marker, AuditLogEntity first,
        CancellationToken ct)
    {
        if (anchorId == marker.Id)
            return (marker.Timestamp, false);
        if (anchorId == first.Id)
            return (first.Timestamp, true);

        var found = await UpTo(db, tenantId, end)
            .Where(a => a.Id == anchorId)
            .Select(a => new { a.Timestamp })
            .FirstOrDefaultAsync(ct);
        if (found == null)
            return null;
        if (found.Timestamp != marker.Timestamp)
            return (found.Timestamp, found.Timestamp < marker.Timestamp);
        var before = await Before(UpTo(db, tenantId, end), new ChainKey(marker.Timestamp, marker.Id))
            .AnyAsync(a => a.Id == anchorId, ct);
        return (found.Timestamp, before);
    }

    /// <summary>
    /// For a walk that stopped at its limit with the oldest record's link unexcused: whether a prune
    /// marker past the stop excuses it. Such a marker was not walked, so it is believed only when it
    /// declares the oldest record and the hash that record links to, its cutoff is not later than
    /// that record's timestamp, its own hash recomputes, the record just before it is the one it
    /// links to, and the record just after it (up to <paramref name="end"/>), if any, links to it.
    /// </summary>
    private static async Task<bool> MarkerBeyondWalkExcusesAsync(
        AuditDbContext db, Guid? tenantId, ChainKey end, ChainKey stop, AuditLogEntity first, CancellationToken ct)
    {
        var candidates = await After(UpTo(db, tenantId, end), stop)
            .Where(a => a.ActionType == ChainPrunedAction)
            .OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
            .Select(a => new { a.Id, a.DetailsJson })
            .ToListAsync(ct);

        foreach (var candidate in candidates)
        {
            if (ReadPruneDetails(candidate.DetailsJson) is not { AnchorRecordId: Guid anchorId, AnchorPreviousHash: not null } details
                || anchorId != first.Id
                || details.AnchorPreviousHash != first.PreviousRecordHash
                || details.Cutoff > first.Timestamp)
                continue;

            var id = candidate.Id;
            var marker = await Project(UpTo(db, tenantId, end).Where(a => a.Id == id)).FirstOrDefaultAsync(ct);
            if (marker is null || marker.HashVersion is null || marker.RecordHash != ComputeHash(marker, marker.PreviousRecordHash))
                continue;

            var at = new ChainKey(marker.Timestamp, marker.Id);
            var preceding = await Before(UpTo(db, tenantId, end), at)
                .OrderByDescending(a => a.Timestamp).ThenByDescending(a => a.Id)
                .Select(a => a.RecordHash)
                .FirstOrDefaultAsync(ct);
            if (preceding == null || preceding != marker.PreviousRecordHash)
                continue;

            var following = await After(UpTo(db, tenantId, end), at)
                .OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
                .Select(a => new { a.PreviousRecordHash })
                .FirstOrDefaultAsync(ct);
            if (following != null && following.PreviousRecordHash != marker.RecordHash)
                continue;

            return true;
        }
        return false;
    }

    /// <summary>
    /// The chain's hashed records up to and including <paramref name="end"/>, untracked. The
    /// timestamp bound is stated on its own as well, so PostgreSQL can range-scan the chain index.
    /// </summary>
    private static IQueryable<AuditLogEntity> UpTo(AuditDbContext db, Guid? tenantId, ChainKey end)
    {
        var endTimestamp = end.Timestamp;
        var endId = end.Id;
        return db.AuditLogs.AsNoTracking()
            .Where(a => a.TenantId == tenantId && a.RecordHash != null
                && a.Timestamp <= endTimestamp
                && (a.Timestamp < endTimestamp || a.Id.CompareTo(endId) <= 0));
    }

    /// <summary>The records of <paramref name="query"/> after <paramref name="key"/> in the chain's order.</summary>
    private static IQueryable<AuditLogEntity> After(IQueryable<AuditLogEntity> query, ChainKey key)
    {
        var timestamp = key.Timestamp;
        var id = key.Id;
        return query.Where(a => a.Timestamp >= timestamp && (a.Timestamp > timestamp || a.Id.CompareTo(id) > 0));
    }

    /// <summary>The records of <paramref name="query"/> before <paramref name="key"/> in the chain's order.</summary>
    private static IQueryable<AuditLogEntity> Before(IQueryable<AuditLogEntity> query, ChainKey key)
    {
        var timestamp = key.Timestamp;
        var id = key.Id;
        return query.Where(a => a.Timestamp <= timestamp && (a.Timestamp < timestamp || a.Id.CompareTo(id) < 0));
    }

    /// <summary>The columns verification needs: every hashed field and the hash columns; the badge columns are left out.</summary>
    private static IQueryable<AuditLogEntity> Project(IQueryable<AuditLogEntity> query) =>
        query.Select(a => new AuditLogEntity
        {
            Id = a.Id,
            Timestamp = a.Timestamp,
            ActorUserId = a.ActorUserId,
            ActorUsername = a.ActorUsername,
            ActionType = a.ActionType,
            TargetEntityType = a.TargetEntityType,
            TargetEntityId = a.TargetEntityId,
            DetailsJson = a.DetailsJson,
            SourceIp = a.SourceIp,
            Success = a.Success,
            ErrorMessage = a.ErrorMessage,
            CertificateAuthorityId = a.CertificateAuthorityId,
            TenantId = a.TenantId,
            SpaceId = a.SpaceId,
            RecordHash = a.RecordHash,
            HashVersion = a.HashVersion,
            PreviousRecordHash = a.PreviousRecordHash,
        });

    /// <summary>
    /// The retention prunes of one chain running in this process: how many, and a generation that
    /// moves whenever one starts or ends, so a verification can tell one ran while it was reading.
    /// </summary>
    private sealed class PruneActivity
    {
        private readonly object _gate = new();
        private int _active;
        private long _generation;
        private TaskCompletionSource _idle = Idle();

        private static TaskCompletionSource Idle()
        {
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            done.SetResult();
            return done;
        }

        /// <summary>The current generation.</summary>
        public long Generation { get { lock (_gate) return _generation; } }

        /// <summary>Counts a prune as started.</summary>
        public void Begin()
        {
            lock (_gate)
            {
                if (_active++ == 0)
                    _idle = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _generation++;
            }
        }

        /// <summary>Counts a prune as ended, and releases the waiters when it was the last.</summary>
        public void End()
        {
            TaskCompletionSource? released = null;
            lock (_gate)
            {
                _generation++;
                if (--_active == 0)
                    released = _idle;
            }
            released?.TrySetResult();
        }

        /// <summary>Waits until no prune is running and returns the generation at that moment.</summary>
        public async Task<long> WaitIdleAsync(CancellationToken ct)
        {
            while (true)
            {
                Task idle;
                lock (_gate)
                {
                    if (_active == 0)
                        return _generation;
                    idle = _idle.Task;
                }
                await idle.WaitAsync(ct);
            }
        }
    }

    /// <summary>Ends one prune's mark on its chain, once.</summary>
    private sealed class PruneScope(PruneActivity activity) : IDisposable
    {
        private int _disposed;

        /// <summary>Ends the mark.</summary>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                activity.End();
        }
    }

    /// <summary>Reads a prune marker's details, or null when they are not a prune declaration.</summary>
    private static PruneDetails? ReadPruneDetails(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<PruneDetails>(json); }
        catch (JsonException) { return null; }
    }

    /// <summary>
    /// Builds a canonical pipe-delimited representation and computes SHA-256.
    /// The previous hash is included in the input to create the chain link.
    /// Hash is computed on the SCRUBBED DetailsJson (safe/redacted version).
    /// A record's <see cref="AuditLogEntity.SpaceId"/> joins the form, as <c>space:&lt;id&gt;</c>
    /// before the previous hash, only when it is set: a record without one hashes exactly as every
    /// record written before the column existed did.
    /// </summary>
    internal static string ComputeHash(AuditLogEntity e, string? previousHash)
    {
        string[] space = e.SpaceId is Guid spaceId ? ["space:" + spaceId] : [];
        string[] fields =
        [
            e.Id.ToString(),
            ToStorablePrecision(e.Timestamp).ToString(TimestampFormat, CultureInfo.InvariantCulture),
            e.ActorUserId?.ToString() ?? "",
            e.ActorUsername ?? "",
            e.ActionType ?? "",
            e.TargetEntityType ?? "",
            e.TargetEntityId ?? "",
            e.DetailsJson ?? "",
            e.SourceIp ?? "",
            e.Success.ToString(),
            e.ErrorMessage ?? "",
            e.CertificateAuthorityId?.ToString() ?? "",
            e.TenantId?.ToString() ?? "",
            .. space,
            previousHash ?? "GENESIS",
        ];
        var canonical = string.Join("|", fields);

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

}

/// <summary>
/// Holds a tenant's audit chain lock between computing an entry's link and saving it. On
/// PostgreSQL it owns the transaction the advisory lock lives in: <see cref="CommitAsync"/>
/// commits it after a successful save, and disposing an uncommitted lease rolls it back, so an
/// exception can never lead to a commit. Disposal always releases the in-process lock.
/// </summary>
public sealed class AuditChainLease : IDisposable, IAsyncDisposable
{
    private readonly SemaphoreSlim _semaphore;
    private readonly IDbContextTransaction? _transaction;
    private bool _committed;
    private bool _disposed;

    internal AuditChainLease(SemaphoreSlim semaphore, IDbContextTransaction? transaction)
    {
        _semaphore = semaphore;
        _transaction = transaction;
    }

    /// <summary>Commits the owned transaction, if any. Call only after SaveChanges succeeded.</summary>
    public async Task CommitAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed) return;
        if (_transaction != null)
            await _transaction.CommitAsync(ct);
        _committed = true;
    }

    /// <summary>Rolls back an uncommitted transaction and releases the lock.</summary>
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            if (_transaction != null)
            {
                if (!_committed)
                    try { _transaction.Rollback(); } catch { }
                _transaction.Dispose();
            }
        }
        finally
        {
            _semaphore.Release();
        }
    }

    /// <summary>Rolls back an uncommitted transaction and releases the lock.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            if (_transaction != null)
            {
                if (!_committed)
                    try { await _transaction.RollbackAsync(CancellationToken.None); } catch { }
                await _transaction.DisposeAsync();
            }
        }
        finally
        {
            _semaphore.Release();
        }
    }
}

/// <summary>Result of a hash chain verification run.</summary>
public class HashChainVerificationResult
{
    /// <summary>The chain verified, or null for the instance chain.</summary>
    public Guid? ChainId { get; set; }

    /// <summary>Records the run read whose hash it recomputed.</summary>
    public int RecordsVerified { get; set; }

    /// <summary>
    /// Records whose hash predates the versioned canonical form and cannot be reproduced. Not
    /// breaks: their chain links are still checked, only the recomputation is skipped.
    /// </summary>
    public int UnverifiableRecords { get; set; }

    /// <summary>
    /// How many times the chain was deliberately restarted. Each restart is an audited record
    /// naming its actor; one the operator did not expect is a finding in its own right.
    /// </summary>
    public int Epochs { get; set; }

    /// <summary>
    /// True when the walk began at the oldest surviving record of a chain that audit retention
    /// pruned, as declared by a prune marker. Counted in <see cref="Epochs"/> as well.
    /// </summary>
    public bool Pruned { get; set; }

    /// <summary>
    /// True when the walk met a seal: the chain was retired in 0.4.0 and only prune markers may
    /// follow the seal. Any other later record is reported as a break.
    /// </summary>
    public bool Sealed { get; set; }

    /// <summary>
    /// The hashed records of the chain up to the record that was its last when the run began:
    /// those the run read when it read to that end, else the count taken when it began, whether
    /// or not the run examined them. Records appended during the run are not included.
    /// </summary>
    public int TotalRecords { get; set; }

    /// <summary>
    /// True when the run stopped at the caller's limit before the record that was the chain's last
    /// when it began. A truncated run with no breaks says nothing about the records it never
    /// looked at.
    /// </summary>
    public bool Truncated { get; set; }

    /// <summary>
    /// The moment from which every record recomputes and links: the latest restart, or the first
    /// record written under the versioned canonical form. Null when nothing is verifiable yet.
    /// </summary>
    public DateTime? VerifiableSince { get; set; }

    /// <summary>
    /// The breaks found, oldest record first, up to the number the caller allowed
    /// (<see cref="AuditHashChainService.DefaultMaxBreaksReported"/> unless it asked for another);
    /// <see cref="BreakCount"/> counts them all.
    /// </summary>
    public List<HashChainBreak> Breaks { get; set; } = new();

    /// <summary>Every break found, including those beyond the listed <see cref="Breaks"/>.</summary>
    public int BreakCount { get; set; }

    /// <summary>The timestamp of the oldest record read.</summary>
    public DateTime? FirstRecord { get; set; }

    /// <summary>The timestamp of the newest record read.</summary>
    public DateTime? LastRecord { get; set; }
}

/// <summary>The state of a retired chain's tail; see <see cref="AuditHashChainService.CheckRetiredChainAsync"/>.</summary>
public enum RetiredChainState
{
    /// <summary>No retired chain has been sealed yet.</summary>
    Unsealed,
    /// <summary>The seal the instance chain anchors is present with the anchored hash.</summary>
    Sealed,
    /// <summary>The anchored seal is missing. Retention never prunes a seal, so the tail was deleted.</summary>
    TailMissing,
    /// <summary>
    /// The anchored seal's hash differs, the succession records naming the chain disagree or cannot
    /// be read, or none anchors a chain that should be anchored.
    /// </summary>
    TailAltered,
}

/// <summary>A retired chain's tail check.</summary>
/// <param name="TenantId">The retired chain.</param>
/// <param name="State">What the check found.</param>
/// <param name="Issue">A description when the state is a finding, else null.</param>
public sealed record RetiredChainStatus(Guid TenantId, RetiredChainState State, string? Issue);

/// <summary>A single break detected in the hash chain.</summary>
public class HashChainBreak
{
    public Guid RecordId { get; set; }
    public DateTime Timestamp { get; set; }
    public string Issue { get; set; } = string.Empty;
}
