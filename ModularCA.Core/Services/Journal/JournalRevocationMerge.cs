using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.Continuity;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services.Journal;

/// <summary>Where the merge of one CA's revocations from the signer's journal stands.</summary>
/// <param name="CaId">The CA.</param>
/// <param name="CaName">Its name.</param>
/// <param name="State">
/// <see cref="JournalMergeState.Running"/>, <see cref="JournalMergeState.Pending"/> (the instance
/// is in DR mode: the revocations are counted and not made), <see cref="JournalMergeState.Done"/>,
/// <see cref="JournalMergeState.NotTrusted"/> (the signer does not answer from its journal) or
/// <see cref="JournalMergeState.Failed"/> (the signer could not be asked, or a write failed; it is
/// tried again).
/// </param>
/// <param name="Merged">Revocations made again so far.</param>
/// <param name="Remaining">Journaled entries not looked at yet while running; revocations waiting to be made while pending.</param>
/// <param name="Total">Entries the journal holds for the CA.</param>
/// <param name="AtUtc">When the state was last set.</param>
/// <param name="Message">What an administrator should read, when there is something to say.</param>
public sealed record CaMergeStatus(Guid CaId, string CaName, string State, int Merged, int Remaining, int Total, DateTime AtUtc, string? Message);

/// <summary>What one pass of the merge over one CA did.</summary>
/// <param name="State">The state it ended in.</param>
/// <param name="Merged">Revocations made again in this pass.</param>
/// <param name="Pending">Revocations it would have made, in DR mode.</param>
public sealed record JournalMergeResult(string State, int Merged, int Pending);

/// <summary>
/// The merge's state for every CA, kept in memory for <c>/health/ready</c> and so that a CRL is
/// not generated for a CA before its merge has run, and the continuity events the merge recorded
/// in this process (<see cref="RecordedEvent"/>). It is rebuilt at every start: the merge is
/// worked out again from the journal and the database, which is what makes it resumable.
/// </summary>
public sealed class JournalMergeState
{
    /// <summary>The merge is reading the journal's list and making revocations.</summary>
    public const string Running = "running";
    /// <summary>The instance is in DR mode: the missing revocations are counted and wait.</summary>
    public const string Pending = "pending";
    /// <summary>The merge ran; nothing is missing any more.</summary>
    public const string Done = "done";
    /// <summary>The signer does not answer from its journal for this CA; nothing was taken from it.</summary>
    public const string NotTrusted = "not_trusted";
    /// <summary>The signer could not be asked or a write failed; the merge is tried again.</summary>
    public const string Failed = "failed";
    /// <summary>
    /// Certificates only: records written before this process started are still too young to be
    /// told from an issuance whose row is being saved; they are looked at again shortly.
    /// </summary>
    public const string Waiting = "waiting";

    private readonly ConcurrentDictionary<Guid, CaMergeStatus> _status = new();
    private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _locks = new();
    private readonly ConcurrentDictionary<Guid, byte> _eventsRecorded = new();
    private readonly ConcurrentDictionary<Guid, CertificateMergeStatus> _certificates = new();

    /// <summary>
    /// Whether the merge in this process, since it started, recorded the continuity event
    /// <paramref name="eventId"/> (a <c>RevocationsMergedFromJournal</c> notice). The health
    /// check's <c>recordedAtThisStart</c> reads it beside the events the start itself recorded.
    /// </summary>
    /// <param name="eventId">The event's identifier.</param>
    public bool RecordedEvent(Guid eventId) => _eventsRecorded.ContainsKey(eventId);

    /// <summary>Records that the merge in this process recorded continuity event <paramref name="eventId"/>.</summary>
    /// <param name="eventId">The event's identifier.</param>
    internal void EventRecorded(Guid eventId) => _eventsRecorded[eventId] = 0;

    /// <summary>The state of every CA the merge has looked at, by name.</summary>
    public IReadOnlyList<CaMergeStatus> Snapshot() => _status.Values.OrderBy(s => s.CaName, StringComparer.Ordinal).ThenBy(s => s.CaId).ToList();

    /// <summary>The state of one CA; null when the merge has not looked at it since this process started.</summary>
    public CaMergeStatus? Of(Guid caId) => _status.TryGetValue(caId, out var status) ? status : null;

    internal void Set(CaMergeStatus status) => _status[status.CaId] = status;

    internal SemaphoreSlim LockOf(Guid caId) => _locks.GetOrAdd(caId, _ => new SemaphoreSlim(1, 1));

    /// <summary>Where the comparison of every CA's certificates with the journal stands, by name.</summary>
    public IReadOnlyList<CertificateMergeStatus> CertificateSnapshot()
        => _certificates.Values.OrderBy(s => s.CaName, StringComparer.Ordinal).ThenBy(s => s.CaId).ToList();

    /// <summary>Where the comparison of one CA's certificates stands; null when it has not run since this process started.</summary>
    public CertificateMergeStatus? CertificatesOf(Guid caId) => _certificates.TryGetValue(caId, out var status) ? status : null;

    internal void SetCertificates(CertificateMergeStatus status) => _certificates[status.CaId] = status;

    /// <summary>Whether <paramref name="state"/> is one a later pass has to come back to.</summary>
    public static bool NeedsAnotherPass(string state) => state is Pending or Failed or Running or Waiting;
}

/// <summary>Makes again, in the database, the revocations the signer's journal holds and the database has lost.</summary>
public interface IJournalRevocationMerge
{
    /// <summary>Runs one pass of the merge for CA <paramref name="caId"/>.</summary>
    Task<JournalMergeResult> MergeAsync(Guid caId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Runs the merge for the CA whose current certificate, or the head of one of whose earlier
    /// keys, is <paramref name="caCertificateId"/>, unless it has already run to an end in this
    /// process. A CRL is generated after it.
    /// </summary>
    Task EnsureMergedAsync(Guid caCertificateId, CancellationToken cancellationToken = default);

    /// <summary>Runs a pass for the CA whose current certificate, or the head of one of whose earlier keys, is <paramref name="caCertificateId"/>, whatever its state; null when there is no such CA.</summary>
    Task<JournalMergeResult?> MergeForCertificateAsync(Guid caCertificateId, CancellationToken cancellationToken = default);
}

/// <summary>
/// The merge (<c>docs/architecture/signer-journal.md</c>, "The merge"): after a database has gone
/// back in time, the node asks the signer for the revocations its journal holds for a CA and
/// makes again, in its own database, each one the database no longer has. It only ever adds a
/// revocation; it never releases or removes one.
/// </summary>
/// <remarks>
/// <para>
/// <b>What it takes.</b> The signer's answer for each key of the CA
/// (<see cref="ISigningService.JournaledRevocationsAsync"/> for the current key,
/// <see cref="ISigningService.JournaledRevocationsOfKeyAsync"/> for each earlier key generation
/// that is staged, revocation-only or retired): the entries of the newest full CRL the signer
/// journaled for that key, a newer delta's, and the revocation facts recorded after it, less
/// the holds released since. The node reads no journal file. An answer that is not trusted is
/// not used at all; the other keys' answers still are, and the CA is left
/// <see cref="JournalMergeState.NotTrusted"/>, naming the key generation refused. Each key's
/// entries are compared with the certificates issued under that key, and a serial with no row
/// is recorded under that key's head certificate, so the key's own CRL lists it.
/// </para>
/// <para>
/// <b>What it does with an entry.</b> A certificate the database holds under this CA and that is
/// not revoked is revoked with the entry's date and reason (a hold as a hold), unless it has
/// expired, when it would not be on a CRL anyway. One that is revoked keeps its revocation; the
/// earlier of the two dates stands, and a hold the journal has as permanent becomes permanent.
/// A serial the database does not hold is recorded as revoked with no certificate (a tombstone,
/// as <see cref="RevokedSerialService"/> writes them), with the entry's date and reason; a hold
/// on a serial the database does not hold is passed over, because a tombstone cannot be
/// released.
/// </para>
/// <para>
/// <b>How.</b> In batches of <see cref="BatchSize"/>, each its own save, so a CA with very many
/// entries holds no long transaction and a pass that is interrupted goes on where the database
/// then stands: an entry already made again is found revoked and passed over. On PostgreSQL a
/// batch's save is one transaction that locks the certificate rows it changes
/// (<see cref="CertificateRowLock"/>) and judges each again as it then stands, so a revocation,
/// hold or release committed meanwhile, or one whose request still holds the row, is waited for
/// and not overwritten; the locks are held from that reading to the commit, with no call to the
/// signer in between. Each revocation
/// made is audited (<see cref="AuditActionType.RevocationMergedFromJournal"/>; above
/// <see cref="IndividualAuditLimit"/> for the CA and pass, each batch with one
/// <see cref="AuditActionType.RevocationsMergedFromJournalBatch"/>), each pass that
/// made any writes one summary (<see cref="AuditActionType.JournalRevocationMergeCompleted"/>)
/// and one continuity event that stands as a notice until an administrator acknowledges it. The
/// save queues a <c>Revocation</c> fact for each, as for any revocation.
/// </para>
/// <para>
/// <b>The mode.</b> A revocation is a restriction, so the merge runs in full, restricted and
/// maintenance mode. In DR mode it changes nothing: it counts what is missing and leaves the CA
/// <see cref="JournalMergeState.Pending"/>, and the pass that follows a change of mode makes
/// them.
/// </para>
/// </remarks>
/// <param name="scopes">Opens the scope each pass reads and writes the database in.</param>
/// <param name="signer">Answers for the journal.</param>
/// <param name="state">The merge's state, shared with the health check and the CRL jobs.</param>
/// <param name="modeGate">The instance's mode.</param>
/// <param name="logger">Receives what each pass did.</param>
/// <param name="certificates">
/// The certificate half (<see cref="JournalCertificateMerge"/>), run first in each pass under the
/// same lock, so that a certificate written back is there for its revocation; null runs the
/// revocation half alone.
/// </param>
public sealed class JournalRevocationMerge(
    IServiceScopeFactory scopes,
    ISigningService signer,
    JournalMergeState state,
    IInstanceModeGate modeGate,
    ILogger<JournalRevocationMerge> logger,
    IJournalCertificateMerge? certificates = null) : IJournalRevocationMerge
{
    /// <summary>The audit actor of everything the merge does.</summary>
    public const string Actor = "journal-merge";

    /// <summary>How many entries are looked up and written in one save.</summary>
    public const int BatchSize = 500;

    /// <summary>
    /// Up to and including this many revocations to make for one CA in one pass, each is audited
    /// with a record of its own (<see cref="AuditActionType.RevocationMergedFromJournal"/>).
    /// Above it, each save of <see cref="BatchSize"/> is audited with one record that carries
    /// its serials (<see cref="AuditActionType.RevocationsMergedFromJournalBatch"/>): a record
    /// of the audit trail is a link of its hash chain, written one at a time, and a hundred
    /// thousand of them take minutes and close to a hundred megabytes.
    /// </summary>
    /// <remarks>
    /// A constant and not a setting: the journal's settings are the signer's, and this is the
    /// node's. The pass decides from what it counted missing before it wrote anything. A pass
    /// that was interrupted is not continued in its form: the next pass counts what is still
    /// missing and decides again, and only a pass that reached its end writes a summary.
    /// </remarks>
    public const int DefaultIndividualAuditLimit = 1000;

    /// <summary>The limit in force; <see cref="DefaultIndividualAuditLimit"/> unless a test sets another.</summary>
    public int IndividualAuditLimit { get; init; } = DefaultIndividualAuditLimit;

    /// <summary>The summary's <c>AuditForm</c> when each revocation has a record of its own.</summary>
    public const string AuditFormIndividual = "individual";

    /// <summary>The summary's <c>AuditForm</c> when each batch has one record.</summary>
    public const string AuditFormBatch = "batch";

    /// <summary>How many entries are asked of the signer in one call.</summary>
    public const int PageSize = 2000;

    private const string HoldReason = nameof(RevocationReason.CertificateHold);

    private static readonly JsonSerializerOptions DetailsJson = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <inheritdoc />
    public async Task EnsureMergedAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
    {
        var caId = await CaOfAsync(caCertificateId, cancellationToken);
        if (caId is not Guid id)
            return;
        await MergeAsync(id, unlessSettled: true, cancellationToken);
    }

    private static bool Settled(CaMergeStatus? known)
        => known != null && known.State is JournalMergeState.Done or JournalMergeState.NotTrusted or JournalMergeState.Pending;

    /// <inheritdoc />
    public async Task<JournalMergeResult?> MergeForCertificateAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
        => await CaOfAsync(caCertificateId, cancellationToken) is Guid id ? await MergeAsync(id, cancellationToken) : null;

    /// <summary>
    /// The X.509 CA whose current certificate is <paramref name="caCertificateId"/>, or whose
    /// earlier key generation has it as its head (<see cref="CaKeyRing.HeadAsync"/>): the CRL of
    /// an earlier key waits for the merge of the whole CA as the current key's does. Null for
    /// any other certificate.
    /// </summary>
    private async Task<Guid?> CaOfAsync(Guid caCertificateId, CancellationToken cancellationToken)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var current = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.CertificateId == caCertificateId && !c.IsSshCa)
            .Select(c => (Guid?)c.Id)
            .FirstOrDefaultAsync(cancellationToken);
        if (current != null)
            return current;
        if (await CaKeyRing.HeadAsync(db, caCertificateId, cancellationToken) is not { Active: false } head)
            return null;
        return await db.CertificateAuthorities.AsNoTracking().AnyAsync(c => c.Id == head.CaId && !c.IsSshCa, cancellationToken) ? head.CaId : null;
    }

    /// <inheritdoc />
    public Task<JournalMergeResult> MergeAsync(Guid caId, CancellationToken cancellationToken = default)
        => MergeAsync(caId, unlessSettled: false, cancellationToken);

    private async Task<JournalMergeResult> MergeAsync(Guid caId, bool unlessSettled, CancellationToken cancellationToken)
    {
        var gate = state.LockOf(caId);
        await gate.WaitAsync(cancellationToken);
        var name = caId.ToString("D");
        try
        {
            // A pass that another caller finished while this one waited is not run twice.
            if (unlessSettled && Settled(state.Of(caId)))
                return new JournalMergeResult(state.Of(caId)!.State, 0, 0);
            using var scope = scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            var audit = scope.ServiceProvider.GetService<IAuditService>();
            var stampCache = scope.ServiceProvider.GetService<Microsoft.Extensions.Caching.Distributed.IDistributedCache>();
            if (certificates != null)
                await certificates.MergeHoldingLockAsync(db, audit, caId, cancellationToken);
            return await MergeLockedAsync(db, audit, stampCache, caId, n => name = n, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The signer could not be asked, or the database refused a write. What was saved stays; the next pass goes on.
            var before = state.Of(caId);
            // Said once as a warning; while it keeps failing for the same CA, quietly.
            if (before?.State == JournalMergeState.Failed)
                logger.LogDebug(ex, "Journal merge: the pass for CA {CaId} stopped again ({Kind}).", caId, ex.GetType().Name);
            // A signer that is not up yet is what every start of a split install meets, and no fault: said plainly, without the exception.
            else if (ex is SigningRefusedException { Reason: SigningRefusalReason.SignerUnavailable })
                logger.LogInformation("Journal merge: the signer cannot be reached yet, so the pass for CA {CaId} waits; it is tried again.", caId);
            else
                logger.LogWarning(ex, "Journal merge: the pass for CA {CaId} stopped ({Kind}); it is tried again.", caId, ex.GetType().Name);
            state.Set(new CaMergeStatus(caId, name, JournalMergeState.Failed, before?.Merged ?? 0, before?.Remaining ?? 0, before?.Total ?? 0, DateTime.UtcNow,
                $"The merge could not be completed ({ex.GetType().Name}: {ex.Message}). It is tried again."));
            return new JournalMergeResult(JournalMergeState.Failed, 0, 0);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// One key of the CA a pass asks the signer about: the current key, or an earlier key
    /// generation that still answers for what it issued (staged, revocation-only or retired).
    /// Each has its own CRLs and its own list in the journal, its own scope of certificates in the
    /// database, and its own head certificate, under which a serial with no row is recorded so
    /// that the key's own CRL lists it.
    /// </summary>
    private sealed class KeySource
    {
        /// <summary>The key's id: lower-case hex of the SHA-256 of its SubjectPublicKeyInfo; null when the current certificate's key cannot be read.</summary>
        public required string? KeyId { get; init; }
        /// <summary>The generation number; 1 for a CA with no generation row.</summary>
        public required int Generation { get; init; }
        /// <summary>The generation's state (<see cref="CaKeyGenerationEntity"/>).</summary>
        public required string State { get; init; }
        /// <summary>Whether it is the key of the certificate the CA row names.</summary>
        public required bool Current { get; init; }
        /// <summary>The key's head certificate: the CA row's certificate for the current key.</summary>
        public required Guid HeadId { get; init; }
        /// <summary>The CA's name as the head certificate carries it, which a legacy row with no issuer row is matched by.</summary>
        public required string IssuerDn { get; init; }
        /// <summary>The CA certificates over this key that certificates name as their issuer.</summary>
        public required List<Guid> Scope { get; init; }
        /// <summary>The end of the head certificate, past which no serial of the key needs listing.</summary>
        public required DateTime HeadNotAfter { get; init; }
        /// <summary>The signer's first answer for the key; null when the journal holds nothing for it.</summary>
        public SignerJournaledRevocations? First { get; set; }
        /// <summary>Why nothing is taken for this key: the signer does not answer from its journal for it.</summary>
        public string? Refused { get; set; }
        /// <summary>The signer predates answers for one key, so this earlier key was not asked about.</summary>
        public bool NotAsked { get; set; }
        /// <summary>Revocations made again from this key's list in this pass.</summary>
        public int Merged { get; set; }
        /// <summary>Whether the pass takes this key's list.</summary>
        public bool Usable => First is { Trusted: true } && Refused == null && !NotAsked;
    }

    /// <summary>
    /// The keys of CA <paramref name="caId"/> a pass asks about: the current key first, then each
    /// earlier generation that is neither pending nor abandoned, newest first. A generation whose
    /// head certificate cannot be read, or does not carry the generation's key, is left out.
    /// </summary>
    private static async Task<List<KeySource>> KeySourcesAsync(ModularCADbContext db, Guid caId, Guid currentId, X509Certificate currentCertificate,
        DateTime currentNotAfter, CancellationToken cancellationToken)
    {
        var currentKey = CaKeyRing.KeyIdOf(currentCertificate);
        var generations = await CaKeyRing.GenerationsAsync(db, caId, cancellationToken);
        var currentGeneration = currentKey == null ? null : generations.FirstOrDefault(g => g.KeyId == currentKey);
        var currentScope = await IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, currentId, currentCertificate, cancellationToken);
        if (currentGeneration != null)
            currentScope = currentScope.Union(await CaKeyRing.CertificateIdsAsync(db, currentGeneration, cancellationToken)).ToList();
        var sources = new List<KeySource>
        {
            new()
            {
                KeyId = currentKey, Generation = currentGeneration?.Generation ?? 1, State = currentGeneration?.State ?? CaKeyGenerationEntity.StateActive,
                Current = true, HeadId = currentId, IssuerDn = currentCertificate.SubjectDN.ToString(), Scope = currentScope, HeadNotAfter = currentNotAfter,
            },
        };
        if (currentKey == null)
            return sources;
        foreach (var generation in generations.OrderByDescending(g => g.Generation))
        {
            if (generation.KeyId == currentKey || generation.State is CaKeyGenerationEntity.StatePending or CaKeyGenerationEntity.StateAbandoned)
                continue;
            var row = await db.Certificates.AsNoTracking()
                .Where(c => c.CertificateId == generation.HeadCertificateId)
                .Select(c => new { c.RawCertificate, c.Pem, c.NotAfter })
                .FirstOrDefaultAsync(cancellationToken);
            if (row == null || CaKeyRing.ParseStored(row.RawCertificate, row.Pem) is not { } head || CaKeyRing.KeyIdOf(head) != generation.KeyId)
                continue;
            var scope = (await IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, generation.HeadCertificateId, head, cancellationToken))
                .Union(await CaKeyRing.CertificateIdsAsync(db, generation, cancellationToken)).ToList();
            sources.Add(new KeySource
            {
                KeyId = generation.KeyId, Generation = generation.Generation, State = generation.State, Current = false,
                HeadId = generation.HeadCertificateId, IssuerDn = head.SubjectDN.ToString(), Scope = scope, HeadNotAfter = row.NotAfter,
            });
        }
        return sources;
    }

    /// <summary>
    /// Asks the signer for a part of the revocations its journal holds for one key of CA
    /// <paramref name="caId"/>. The current key is asked for as the CA's, as every signer
    /// answers it; when the answer names another key (the signer keeps a CA's key for a minute
    /// after an activation), the current key is asked for by its id. An earlier key is asked for
    /// by its id.
    /// </summary>
    /// <param name="signer">The signer.</param>
    /// <param name="caId">The CA.</param>
    /// <param name="keyId">The key's id; null only for a current key that cannot be read.</param>
    /// <param name="current">Whether it is the CA's current key.</param>
    /// <param name="skip">How many entries of the list to pass over.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    internal static async Task<SignerJournaledRevocations?> AskKeyAsync(ISigningService signer, Guid caId, string? keyId, bool current, int skip, CancellationToken cancellationToken)
    {
        if (!current && keyId != null)
            return await signer.JournaledRevocationsOfKeyAsync(caId, keyId, skip, PageSize, cancellationToken);
        var answer = await signer.JournaledRevocationsAsync(caId, skip, PageSize, cancellationToken);
        if (answer?.KeyId == null || keyId == null || answer.KeyId == keyId)
            return answer;
        return await signer.JournaledRevocationsOfKeyAsync(caId, keyId, skip, PageSize, cancellationToken);
    }

    /// <summary>
    /// Whether <paramref name="answer"/> is the list of the key asked about: it names that key,
    /// or it names none (a signer older than 0.4.7, which answers for the CA's current key
    /// whatever key is asked) and the key is the current one.
    /// </summary>
    internal static bool IsFor(SignerJournaledRevocations answer, string? keyId, bool current)
        => answer.KeyId == null ? current : keyId == null || string.Equals(answer.KeyId, keyId, StringComparison.Ordinal);

    /// <summary>
    /// Every revocation the signer's journal holds for one key of CA <paramref name="caId"/>,
    /// by serial in stored form: what the certificate half gives a certificate it writes back
    /// under that key. Empty when the signer does not answer from its journal for the key, or
    /// answers for another.
    /// </summary>
    /// <param name="signer">The signer.</param>
    /// <param name="caId">The CA.</param>
    /// <param name="keyId">The key's id (lower-case hex of the SHA-256 of its SubjectPublicKeyInfo).</param>
    /// <param name="current">Whether it is the CA's current key.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    internal static async Task<Dictionary<string, SignerJournaledRevocation>> AllOfKeyAsync(ISigningService signer, Guid caId, string keyId, bool current, CancellationToken cancellationToken)
    {
        var bySerial = new Dictionary<string, SignerJournaledRevocation>(StringComparer.Ordinal);
        var page = await AskKeyAsync(signer, caId, keyId, current, 0, cancellationToken);
        var looked = 0;
        while (page is { Trusted: true } && IsFor(page, keyId, current))
        {
            foreach (var entry in page.Entries)
                bySerial[CertificateUtil.NormalizeSerialForLookup(entry.Serial)] = entry;
            looked += page.Entries.Count;
            if (page.Entries.Count == 0 || looked >= page.Total)
                break;
            page = await AskKeyAsync(signer, caId, keyId, current, looked, cancellationToken);
        }
        return bySerial;
    }

    /// <summary>
    /// One pass of the revocation half for CA <paramref name="caId"/>, with the CA's merge lock
    /// held. The sessions a restored revocation ends are recorded with
    /// <paramref name="audit"/>, and their cached stamps dropped from <paramref name="stampCache"/>
    /// so access tokens already issued are refused on their next request.
    /// </summary>
    /// <param name="db">The pass's context.</param>
    /// <param name="audit">The audit service, or null.</param>
    /// <param name="stampCache">The security-stamp cache, or null (stamps then lapse within the cache lifetime).</param>
    /// <param name="caId">The CA.</param>
    /// <param name="named">Receives the CA's name for the log.</param>
    /// <param name="cancellationToken">Cancels the pass.</param>
    private async Task<JournalMergeResult> MergeLockedAsync(ModularCADbContext db, IAuditService? audit,
        Microsoft.Extensions.Caching.Distributed.IDistributedCache? stampCache, Guid caId, Action<string> named, CancellationToken cancellationToken)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId && !c.IsSshCa)
            .Select(c => new { c.Id, c.Name, c.CertificateId, c.SpaceId, Row = c.Certificate })
            .FirstOrDefaultAsync(cancellationToken);
        if (ca?.CertificateId is not Guid caCertificateId || ca.Row == null)
            return new JournalMergeResult(JournalMergeState.Done, 0, 0);
        named(ca.Name);

        X509Certificate caCertificate = ca.Row.RawCertificate is { Length: > 0 } raw
            ? new X509CertificateParser().ReadCertificate(raw)
            : CertificateUtil.ParseFromPem(ca.Row.Pem);
        var sources = await KeySourcesAsync(db, caId, caCertificateId, caCertificate, ca.Row.NotAfter, cancellationToken);
        var currentSource = sources[0];
        var several = sources.Count > 1;
        var deferred = !InstanceModeGate.Allows(modeGate.Current.Mode, ModeOperation.Restriction);

        // Each key is asked once before anything is written: a refusal for one key leaves the others to merge.
        foreach (var source in sources)
        {
            var answer = await AskKeyAsync(signer, caId, source.KeyId, source.Current, 0, cancellationToken);
            if (answer == null)
                continue;
            source.First = answer;
            if (!IsFor(answer, source.KeyId, source.Current))
            {
                if (answer.KeyId == null)
                    source.NotAsked = true;
                else
                    source.Refused = $"The signer answered for another key ({answer.KeyId}).";
            }
            else if (!answer.Trusted)
                source.Refused = answer.NotTrustedReason ?? "The signer does not answer from its journal.";
        }
        string RefusalText(KeySource source) => several
            ? $"The signer does not answer from its journal for key generation {source.Generation} of this CA, so no revocation of that key was taken from it: {source.Refused}"
            : $"The signer does not answer from its journal for this CA, so no revocation was taken from it: {source.Refused}";
        var refused = sources.Where(s => s.Refused != null).ToList();
        var notAsked = sources.Where(s => s.NotAsked).ToList();
        var usable = sources.Where(s => s.Usable).ToList();
        foreach (var source in refused)
            logger.LogError("Journal merge, CA {Ca}: {Why}", ca.Name, RefusalText(source));
        if (usable.Count == 0)
        {
            if (refused.Count == 0)
            {
                state.Set(new CaMergeStatus(caId, ca.Name, JournalMergeState.Done, 0, 0, 0, DateTime.UtcNow, NotAskedText()));
                return new JournalMergeResult(JournalMergeState.Done, 0, 0);
            }
            state.Set(new CaMergeStatus(caId, ca.Name, JournalMergeState.NotTrusted, 0, 0, 0, DateTime.UtcNow, string.Join(" ", refused.Select(RefusalText))));
            return new JournalMergeResult(JournalMergeState.NotTrusted, 0, 0);
        }

        var total = usable.Sum(s => s.First!.Total);
        var looked = 0;
        var merged = new List<object>();
        var mergedCount = 0;
        var pending = 0;
        var passedOverHolds = 0;
        TimeSpan? longestValidity = null;
        state.Set(new CaMergeStatus(caId, ca.Name, deferred ? JournalMergeState.Pending : JournalMergeState.Running, 0, total, total, DateTime.UtcNow, null));

        // The lists are gone through twice when anything is missing: once to count, writing
        // nothing, and once to write. The count decides, before the first write, in which form
        // the pass is audited, so a pass is audited in one form throughout.
        var batched = false;
        var batchRecords = 0;
        async Task RunAsync(bool counting)
        {
            looked = 0;
            pending = 0;
            passedOverHolds = 0;
            foreach (var source in usable)
            {
                var scope = source.Scope;
                var issuerDn = source.IssuerDn;
                var page = source.First!;
                var lookedHere = 0;
                while (true)
                {
                    foreach (var batch in page.Entries.Chunk(BatchSize))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var now = DateTime.UtcNow;
                        // One query for the certificates of a whole batch and one for its tombstones, each by
                        // the serials as the tables store them (upper-case hex in whole octets; also the
                        // minimal form and the form with a zero octet in front, which the upgrade leaves no
                        // row in but a row written by other means may have), so that the serial indexes answer them.
                        var forms = batch.SelectMany(e => CertificateUtil.SerialForms(e.Serial).Append("00" + Plain(e.Serial))).Distinct().ToList();
                        // Only the columns the comparison needs are read, and nothing is tracked: at an
                        // ordinary start every entry is found as it should be and no row is loaded whole.
                        var known = await db.Certificates.AsNoTracking()
                            .Where(c => EF.Parameter(forms).Contains(c.SerialNumber))
                            .Where(c => (c.IssuerCertificateId != null && scope.Contains(c.IssuerCertificateId.Value))
                                     || (c.IssuerCertificateId == null && c.Issuer == issuerDn))
                            .Select(c => new KnownCertificate(c.CertificateId, c.SerialNumber, c.Revoked, c.RevocationReason, c.RevocationDate, c.NotAfter))
                            .ToListAsync(cancellationToken);
                        var bySerial = known.GroupBy(c => Plain(c.SerialNumber)).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
                        var changes = new List<(KnownCertificate Read, SignerJournaledRevocation Entry)>();
                        var tombstoned = (await db.RevokedSerialTombstones.AsNoTracking()
                                .Where(t => scope.Contains(t.CaCertificateId) && EF.Parameter(forms).Contains(t.SerialNumber))
                                .Select(t => t.SerialNumber)
                                .ToListAsync(cancellationToken))
                            .Select(Plain).ToHashSet(StringComparer.Ordinal);

                        var made = new List<(SignerJournaledRevocation Entry, string What, Guid? CertificateId)>();
                        foreach (var entry in batch)
                        {
                            var reason = ReasonName(entry);
                            var serial = Plain(entry.Serial);
                            if (bySerial.TryGetValue(serial, out var rows))
                            {
                                foreach (var row in rows)
                                {
                                    if (Judge(row.Revoked, row.RevocationReason, row.RevocationDate, row.NotAfter, entry, now) == null)
                                        continue;
                                    if (counting) { pending++; continue; }
                                    changes.Add((row, entry));
                                }
                                continue;
                            }

                            if (tombstoned.Contains(serial))
                                continue;
                            if (entry.Hold)
                            {
                                // A hold on a certificate the database does not hold: a tombstone cannot be released, so none is made.
                                passedOverHolds++;
                                continue;
                            }
                            if (counting) { pending++; continue; }
                            longestValidity ??= await RevokedSerialService.LongestValidityAsync(db, caId, cancellationToken);
                            var until = entry.RevokedAtUtc.Add(longestValidity.Value);
                            if (source.HeadNotAfter > entry.RevokedAtUtc && source.HeadNotAfter < until)
                                until = source.HeadNotAfter;
                            db.RevokedSerialTombstones.Add(new RevokedSerialTombstoneEntity
                            {
                                CaCertificateId = source.HeadId,
                                CertificateAuthorityId = caId,
                                IssuerDN = issuerDn,
                                SerialNumber = serial,
                                RevocationDate = entry.RevokedAtUtc,
                                RevocationReason = reason,
                                ListedUntil = until,
                                Note = $"Restored from the signer's journal after the database went back in time ({SourceText(entry)}"
                                    + (source.Current ? ")." : $", key generation {source.Generation})."),
                                CreatedByUserId = null,
                                CreatedByUsername = Actor,
                                CreatedAt = now,
                            });
                            tombstoned.Add(serial);
                            made.Add((entry, "serial without a certificate", null));
                        }

                        // The batch is written in one transaction, which on PostgreSQL holds the row locks of the
                        // rows it changes from their reading to the commit, and no longer: no call to the signer
                        // is made in it.
                        await using var transaction = !counting && (changes.Count > 0 || made.Count > 0)
                            ? await CertificateRowLock.BeginAsync(db, cancellationToken)
                            : null;
                        if (changes.Count > 0)
                        {
                            // The rows to change, and only those, are loaded, locked and judged again as they now
                            // stand: a revocation, hold or release committed since the comparison read them is
                            // not overwritten.
                            var ids = changes.Select(c => c.Read.CertificateId).Distinct().ToList();
                            var rows = await db.Certificates.Where(c => ids.Contains(c.CertificateId)).ToDictionaryAsync(c => c.CertificateId, cancellationToken);
                            await CertificateRowLock.LockAsync(db, rows.Values, cancellationToken);
                            foreach (var (read, entry) in changes)
                            {
                                if (!rows.TryGetValue(read.CertificateId, out var row))
                                    continue;
                                // Changed since the comparison read it: a release, or a revocation for good, is the newer
                                // word and is kept as it stands, reason and date; the next pass asks the journal again.
                                // A hold placed meanwhile is judged as any hold is.
                                if (ChangedMeanwhile(read, row) && (!row.Revoked || !string.Equals(row.RevocationReason, HoldReason, StringComparison.OrdinalIgnoreCase)))
                                    continue;
                                if (Judge(row.Revoked, row.RevocationReason, row.RevocationDate, row.NotAfter, entry, now) is not { } judged)
                                    continue;
                                if (!row.Revoked)
                                {
                                    row.Revoked = true;
                                    row.RevocationReason = ReasonName(entry);
                                    row.RevocationDate = entry.RevokedAtUtc;
                                }
                                else
                                {
                                    if (judged.Permanent)
                                        row.RevocationReason = ReasonName(entry);
                                    if (judged.Earlier)
                                        row.RevocationDate = entry.RevokedAtUtc;
                                }
                                made.Add((entry, judged.What, row.CertificateId));
                            }
                        }

                        MtlsIssuerSignOut? signedOut = null;
                        if (made.Count == 0)
                            db.ChangeTracker.Clear();
                        else
                        {
                            try
                            {
                                // A revocation restored here stops client certificates as any revocation does.
                                var revokedIds = made.Where(m => m.CertificateId != null).Select(m => m.CertificateId!.Value).Distinct().ToList();
                                if (revokedIds.Count > 0)
                                    signedOut = await MtlsIssuerSignOut.EndForRevocationAsync(db, revokedIds, "mtls_revocation_merged_from_journal", now, ct: cancellationToken);
                                await UserSessionTermination.SaveChangesAsync(db, now, ct: cancellationToken);
                                if (transaction != null)
                                    await transaction.CommitAsync(cancellationToken);
                            }
                            catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
                            {
                                // Another process made one of them at the same moment. Nothing of this batch was saved; the next pass sees what is there.
                                db.ChangeTracker.Clear();
                                throw;
                            }
                            db.ChangeTracker.Clear();
                            if (signedOut != null)
                                await signedOut.RecordAsync(stampCache, audit, null, Actor);
                            foreach (var (entry, what, _) in made)
                            {
                                MetricsService.CertsRevoked.WithLabels(issuerDn, ReasonName(entry)).Inc();
                                if (merged.Count < 200)
                                    merged.Add(new { entry.Serial, entry.Source, entry.SourceSeq, Made = what });
                            }
                            if (batched)
                            {
                                // One record for what this save made. The serials are in its details, each with
                                // its date, its reason (a hold is the reason CertificateHold), what was made and
                                // its source; the record's target is the CA.
                                batchRecords++;
                                await TryAuditAsync(audit, AuditActionType.RevocationsMergedFromJournalBatch, "CertificateAuthority", caId.ToString(), new
                                {
                                    CertificateAuthorityId = caId,
                                    CaName = ca.Name,
                                    Batch = batchRecords,
                                    Count = made.Count,
                                    source.Generation,
                                    SpkiSha256 = source.KeyId,
                                    JournaledCrlNumber = page.CrlNumber,
                                    JournaledCrlSeq = page.CrlSeq,
                                    Revocations = made.Select(m => new
                                    {
                                        m.Entry.Serial,
                                        Date = m.Entry.RevokedAtUtc,
                                        Reason = ReasonName(m.Entry),
                                        Made = m.What,
                                        m.CertificateId,
                                        m.Entry.Source,
                                        SourceCrlNumber = m.Entry.Source == "fact" ? (long?)null : m.Entry.SourceNumber,
                                        m.Entry.SourceSeq,
                                    }).ToList(),
                                }, caId, ca.SpaceId);
                            }
                            else foreach (var (entry, what, certificateId) in made)
                            {
                                var details = new
                                {
                                    CertificateAuthorityId = caId,
                                    CaName = ca.Name,
                                    SerialNumber = entry.Serial,
                                    RevocationDate = entry.RevokedAtUtc,
                                    Reason = ReasonName(entry),
                                    ReasonCode = entry.Reason,
                                    entry.Hold,
                                    Made = what,
                                    CertificateId = certificateId,
                                    entry.Source,
                                    SourceCrlNumber = entry.Source == "fact" ? (long?)null : entry.SourceNumber,
                                    entry.SourceSeq,
                                    source.Generation,
                                    SpkiSha256 = source.KeyId,
                                    JournaledCrlNumber = page.CrlNumber,
                                    JournaledCrlSeq = page.CrlSeq,
                                };
                                await TryAuditAsync(audit, AuditActionType.RevocationMergedFromJournal, certificateId == null ? "RevokedSerial" : "Certificate",
                                    certificateId?.ToString() ?? entry.Serial, details, caId, ca.SpaceId);
                            }
                            mergedCount += made.Count;
                            source.Merged += made.Count;
                        }
                        looked += batch.Length;
                        lookedHere += batch.Length;
                        state.Set(new CaMergeStatus(caId, ca.Name, deferred ? JournalMergeState.Pending : JournalMergeState.Running,
                            mergedCount, deferred ? pending : Math.Max(0, total - looked), total, DateTime.UtcNow, null));
                    }

                    if (page.Entries.Count == 0 || lookedHere >= page.Total)
                        break;
                    page = await AskKeyAsync(signer, caId, source.KeyId, source.Current, lookedHere, cancellationToken)
                           ?? throw new InvalidOperationException("The signer no longer answers for this CA's journaled revocations.");
                    if (!IsFor(page, source.KeyId, source.Current))
                        throw new InvalidOperationException($"The signer answered for another key while the revocations of key generation {source.Generation} were being read.");
                    if (!page.Trusted)
                        throw new InvalidOperationException($"The signer stopped answering from its journal: {page.NotTrustedReason}");
                }
            }
        }

        await RunAsync(counting: true);
        var missing = pending;
        if (!deferred && missing > 0)
        {
            batched = missing > IndividualAuditLimit;
            await RunAsync(counting: false);
        }

        if (deferred)
        {
            var waiting = pending == 0 ? null
                : $"{pending} revocation(s) that the signer's journal holds for this CA are missing from the database. The instance is in DR mode, which changes nothing: they are made when the mode is changed.";
            var deferredState = pending > 0 ? JournalMergeState.Pending : refused.Count > 0 ? JournalMergeState.NotTrusted : JournalMergeState.Done;
            state.Set(new CaMergeStatus(caId, ca.Name, deferredState, 0, pending, total, DateTime.UtcNow, Join(waiting, string.Join(" ", refused.Select(RefusalText)), NotAskedText())));
            if (pending > 0)
                logger.LogWarning("Journal merge, CA {Ca}: {Message}", ca.Name, waiting);
            return new JournalMergeResult(deferredState, 0, pending);
        }

        if (mergedCount > 0)
        {
            if (batched)
                logger.LogWarning("Journal merge, CA {Ca}: {Count} revocation(s) that the signer's journal holds were missing from the database and were made again. "
                    + "The database had gone back in time. They are in the audit trail in {Records} {Action} record(s).", ca.Name, mergedCount, batchRecords, AuditActionType.RevocationsMergedFromJournalBatch);
            else
                logger.LogWarning("Journal merge, CA {Ca}: {Count} revocation(s) that the signer's journal holds were missing from the database and were made again. "
                    + "The database had gone back in time. Each is in the audit trail as {Action}.", ca.Name, mergedCount, AuditActionType.RevocationMergedFromJournal);
            // What each key gave: the current key's CRL stays the one the summary names, and every key asked is listed.
            // No property name holds "key": the audit trail blanks such a property as a secret.
            var generations = sources.Select(s => new
            {
                s.Generation,
                SpkiSha256 = s.KeyId,
                s.State,
                s.Current,
                Journaled = s.First != null && !s.NotAsked,
                JournalEntries = s.Usable ? s.First!.Total : 0,
                JournaledCrlNumber = s.NotAsked ? null : s.First?.CrlNumber,
                JournaledCrlSeq = s.NotAsked ? null : s.First?.CrlSeq,
                s.Merged,
                NotTrustedReason = s.Refused,
                s.NotAsked,
            }).ToList();
            var currentFirst = currentSource.Usable ? currentSource.First : null;
            var summary = new
            {
                CertificateAuthorityId = caId,
                CaName = ca.Name,
                Merged = mergedCount,
                AuditForm = batched ? AuditFormBatch : AuditFormIndividual,
                AuditAction = batched ? AuditActionType.RevocationsMergedFromJournalBatch : AuditActionType.RevocationMergedFromJournal,
                BatchRecords = batchRecords,
                IndividualAuditLimit,
                JournalEntries = total,
                JournaledCrlNumber = currentFirst?.CrlNumber,
                JournaledCrlSeq = currentFirst?.CrlSeq,
                HoldsOnUnknownCertificatesPassedOver = passedOverHolds,
                Generations = generations,
                First = merged,
            };
            await TryAuditAsync(audit, AuditActionType.JournalRevocationMergeCompleted, "CertificateAuthority", caId.ToString(), summary, caId, ca.SpaceId);
            var continuityEvent = new InstanceContinuityEventEntity
            {
                Kind = ContinuityEventKind.RevocationsMergedFromJournal,
                DetectedAt = DateTime.UtcNow,
                DetailsJson = JsonSerializer.Serialize(new
                {
                    detector = "journal-merge",
                    caId,
                    caName = ca.Name,
                    merged = mergedCount,
                    auditForm = batched ? AuditFormBatch : AuditFormIndividual,
                    auditAction = batched ? AuditActionType.RevocationsMergedFromJournalBatch : AuditActionType.RevocationMergedFromJournal,
                    batchRecords,
                    journalEntries = total,
                    journaledCrlNumber = currentFirst?.CrlNumber,
                    journaledCrlSeq = currentFirst?.CrlSeq,
                    holdsOnUnknownCertificatesPassedOver = passedOverHolds,
                    generations,
                    first = merged,
                }, DetailsJson),
            };
            db.InstanceContinuityEvents.Add(continuityEvent);
            await db.SaveChangesAsync(cancellationToken);
            state.EventRecorded(continuityEvent.Id);
        }
        var finalState = refused.Count > 0 ? JournalMergeState.NotTrusted : JournalMergeState.Done;
        state.Set(new CaMergeStatus(caId, ca.Name, finalState, mergedCount, 0, total, DateTime.UtcNow,
            Join(mergedCount == 0 ? null : $"{mergedCount} revocation(s) were restored from the signer's journal.", string.Join(" ", refused.Select(RefusalText)), NotAskedText())));
        return new JournalMergeResult(finalState, mergedCount, 0);

        string? NotAskedText() => notAsked.Count == 0 ? null
            : $"The signer predates answers for one key, so the revocations of key generation(s) {string.Join(", ", notAsked.Select(s => s.Generation))} were not asked for; an upgraded signer gives them.";

        static string? Join(params string?[] parts)
        {
            var text = string.Join(" ", parts.Where(p => !string.IsNullOrEmpty(p)));
            return text.Length == 0 ? null : text;
        }
    }

    /// <summary>
    /// What the merge writes on a certificate row for a journaled entry, judged on the row's
    /// revocation state as given; null when nothing. A certificate that has expired at
    /// <paramref name="now"/> is on no CRL and is left as it is. One that is not revoked is
    /// revoked (<c>certificate</c>). One that is revoked stays revoked: a hold the journal has as
    /// permanent becomes permanent, and the earlier of the two dates stands; a permanent
    /// revocation keeps its reason.
    /// </summary>
    /// <param name="revoked">Whether the row is revoked.</param>
    /// <param name="revocationReason">Its revocation reason.</param>
    /// <param name="revocationDate">Its revocation date.</param>
    /// <param name="notAfter">Its notAfter.</param>
    /// <param name="entry">The journaled entry.</param>
    /// <param name="now">The time the comparison is made at.</param>
    /// <returns>What is made, for the audit record, and for a revoked row whether its reason becomes the entry's and whether its date does.</returns>
    internal static (string What, bool Permanent, bool Earlier)? Judge(bool revoked, string? revocationReason, DateTime? revocationDate, DateTime notAfter,
        SignerJournaledRevocation entry, DateTime now)
    {
        if (notAfter <= now)
            return null;
        if (!revoked)
            return ("certificate", false, false);
        var permanent = !entry.Hold && string.Equals(revocationReason, HoldReason, StringComparison.OrdinalIgnoreCase);
        var earlier = revocationDate is not DateTime at || entry.RevokedAtUtc < at.AddSeconds(-1);
        if (!permanent && !earlier)
            return null;
        return (permanent ? "hold made permanent" : "earlier date", permanent, earlier);
    }

    /// <summary>Whether a row's revocation state, reloaded under its lock, is not what the comparison read.</summary>
    private static bool ChangedMeanwhile(KnownCertificate read, CertificateEntity now)
        => read.Revoked != now.Revoked
           || !string.Equals(read.RevocationReason, now.RevocationReason, StringComparison.Ordinal)
           || read.RevocationDate != now.RevocationDate;

    /// <summary>What the comparison reads of a certificate the database holds.</summary>
    private sealed record KnownCertificate(Guid CertificateId, string SerialNumber, bool Revoked, string? RevocationReason, DateTime? RevocationDate, DateTime NotAfter);

    /// <summary>
    /// One spelling for a serial, whatever the row or the signer wrote: the stored form, whole
    /// octets (<see cref="CertificateUtil.NormalizeSerialForLookup"/>). Rows and journal entries
    /// are compared by this, so a signer of 0.4.5 or earlier, which sends the minimal form, and
    /// a row not yet rewritten both meet their counterpart.
    /// </summary>
    private static string Plain(string serial) => CertificateUtil.NormalizeSerialForLookup(serial);

    /// <summary>The reason a row is given for a journaled revocation: a hold is <c>CertificateHold</c>, an unknown code <c>Unspecified</c>.</summary>
    internal static string ReasonName(SignerJournaledRevocation entry)
        => entry.Hold ? HoldReason
            : Enum.IsDefined(typeof(RevocationReason), entry.Reason) && entry.Reason != (int)RevocationReason.CertificateHold
                ? ((RevocationReason)entry.Reason).ToString()
                : nameof(RevocationReason.Unspecified);

    private static string SourceText(SignerJournaledRevocation entry) => entry.Source switch
    {
        "fact" => $"a revocation the node recorded, journal sequence {entry.SourceSeq}",
        "delta" => $"delta CRL number {entry.SourceNumber}, journal sequence {entry.SourceSeq}",
        _ => $"CRL number {entry.SourceNumber}, journal sequence {entry.SourceSeq}",
    };

    private async Task TryAuditAsync(IAuditService? audit, string action, string targetType, string targetId, object details, Guid caId, Guid? spaceId)
    {
        if (audit == null)
            return;
        try
        {
            await audit.LogAsync(action, null, Actor, targetType, targetId, details, certificateAuthorityId: caId, spaceId: spaceId);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Journal merge: the audit row {Action} for {Target} could not be written. The revocation itself is made.", action, targetId);
        }
    }
}

/// <summary>
/// Runs the merge for every X.509 CA after the node has started, in the background: the node is
/// ready without waiting for it. It comes back every <see cref="Interval"/> to a CA whose pass
/// could not finish (the signer was not reachable yet) or is pending because the instance is in
/// DR mode, so the revocations are made once the mode is changed, and stops when no CA needs
/// another pass. The control role runs it, as it runs the CRL jobs.
/// </summary>
/// <param name="scopes">Opens the scope the CAs are listed in.</param>
/// <param name="merge">The revocation half, which runs the certificate half first.</param>
/// <param name="state">The merge's state.</param>
/// <param name="modeGate">The instance's mode.</param>
/// <param name="logger">Receives why the CAs could not be listed.</param>
/// <param name="certificates">The certificate half, run alone for a CA whose revocations are settled and whose certificates need another pass.</param>
public sealed class JournalMergeService(IServiceScopeFactory scopes, IJournalRevocationMerge merge, JournalMergeState state,
    IInstanceModeGate modeGate, ILogger<JournalMergeService> logger, IJournalCertificateMerge? certificates = null) : BackgroundService
{
    /// <summary>How long it waits before it comes back to a CA that needs another pass.</summary>
    public static TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(15);

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                if (!await PassAsync(stoppingToken))
                    return;
                await Task.Delay(Interval, stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Stopping.
        }
    }

    /// <summary>
    /// One pass over the CAs that need one: the whole merge for a CA whose revocations need it,
    /// the certificate half alone for one whose certificates do. Returns whether any still needs another.
    /// </summary>
    public async Task<bool> PassAsync(CancellationToken cancellationToken)
    {
        List<Guid> cas;
        try
        {
            using var scope = scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            cas = await db.CertificateAuthorities.AsNoTracking()
                .Where(c => !c.IsSshCa && c.CertificateId != null)
                .OrderBy(c => c.Name)
                .Select(c => c.Id)
                .ToListAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug(ex, "Journal merge: the CAs could not be listed yet.");
            return true;
        }

        var again = false;
        var allowed = InstanceModeGate.Allows(modeGate.Current.Mode, ModeOperation.Restriction);
        var factsAllowed = InstanceModeGate.Allows(modeGate.Current.Mode, ModeOperation.Fact);
        foreach (var caId in cas)
        {
            var known = state.Of(caId);
            var knownCertificates = certificates == null ? null : state.CertificatesOf(caId);
            var certificatesAgain = knownCertificates != null && JournalMergeState.NeedsAnotherPass(knownCertificates.State);
            if (known != null && !JournalMergeState.NeedsAnotherPass(known.State))
            {
                if (!certificatesAgain)
                    continue;
                if (knownCertificates!.State == JournalMergeState.Pending && !factsAllowed)
                {
                    again = true;
                    continue;
                }
                var restored = await certificates!.MergeAsync(caId, cancellationToken);
                again |= JournalMergeState.NeedsAnotherPass(restored.State);
                continue;
            }
            // Pending waits for the mode: asking the signer for the whole list again every few seconds would find the same.
            if (known?.State == JournalMergeState.Pending && !allowed)
            {
                again = true;
                continue;
            }
            var result = await merge.MergeAsync(caId, cancellationToken);
            again |= JournalMergeState.NeedsAnotherPass(result.State);
            if (certificates != null && state.CertificatesOf(caId) is { } after)
                again |= JournalMergeState.NeedsAnotherPass(after.State);
        }
        return again;
    }
}
