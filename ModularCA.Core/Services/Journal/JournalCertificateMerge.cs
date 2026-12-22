using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.Continuity;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services.Journal;

/// <summary>Where the comparison of one CA's certificates with the signer's journal stands.</summary>
/// <param name="CaId">The CA.</param>
/// <param name="CaName">Its name.</param>
/// <param name="State">
/// <see cref="JournalMergeState.Running"/>, <see cref="JournalMergeState.Pending"/> (DR mode:
/// counted and not written), <see cref="JournalMergeState.Waiting"/> (records too young to be
/// told from an issuance still being saved; looked at again shortly), <see cref="JournalMergeState.Done"/>
/// or <see cref="JournalMergeState.Failed"/>.
/// </param>
/// <param name="Restored">Certificates written back in this process.</param>
/// <param name="Pending">Certificates missing and waiting for the mode, in DR mode.</param>
/// <param name="Refused">Records that could not be used (they do not verify, or name a CA certificate the database lacks).</param>
/// <param name="Unlinked">Restored certificates whose request or order was left as it was.</param>
/// <param name="FirstSeq">The journal sequence of the first certificate restored, when any was.</param>
/// <param name="LastSeq">The journal sequence of the last certificate restored, when any was.</param>
/// <param name="AtUtc">When the state was last set.</param>
/// <param name="Message">What an administrator should read, when there is something to say.</param>
public sealed record CertificateMergeStatus(Guid CaId, string CaName, string State, int Restored, int Pending, int Refused, int Unlinked,
    ulong? FirstSeq, ulong? LastSeq, DateTime AtUtc, string? Message);

/// <summary>What one pass over one CA's certificates did.</summary>
/// <param name="State">The state it ended in.</param>
/// <param name="Restored">Certificates written back.</param>
/// <param name="Pending">Certificates missing that wait for the mode.</param>
/// <param name="Refused">Records that could not be used.</param>
/// <param name="Unlinked">Restored certificates whose request or order was left as it was.</param>
public sealed record JournalCertificateMergeResult(string State, int Restored, int Pending, int Refused, int Unlinked);

/// <summary>Writes back, into the database, the certificates the signer's journal holds and the database has lost.</summary>
public interface IJournalCertificateMerge
{
    /// <summary>Runs one pass for CA <paramref name="caId"/>, taking the CA's merge lock.</summary>
    Task<JournalCertificateMergeResult> MergeAsync(Guid caId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Runs one pass for CA <paramref name="caId"/> in <paramref name="db"/>, with the CA's merge
    /// lock already held by the caller (the revocation half, which runs it first). A failure is
    /// recorded as the state, never thrown.
    /// </summary>
    Task<JournalCertificateMergeResult> MergeHoldingLockAsync(ModularCADbContext db, IAuditService? audit, Guid caId, CancellationToken cancellationToken = default);
}

/// <summary>
/// The certificate half of the merge (<c>docs/architecture/signer-journal.md</c>, "The merge"):
/// after a database has gone back in time, or a save after a signature failed, the node asks the
/// signer for the certificate records its journal holds for a CA and writes back each
/// certificate the database lacks, rebuilt from the record and verified under the CA's key.
/// </summary>
/// <remarks>
/// <para>
/// <b>Which records.</b> Those after the last record the node compared
/// (<see cref="CertificateAuthorityEntity.JournalCertificatesThroughSeq"/>, kept with the
/// record's hash so another journal is noticed), in the journal's order. A database taken back
/// carries the mark it had then, so everything after that point is compared again; a normal
/// start compares what was issued since the last pass. A record younger than
/// <see cref="SettleTime"/>, or than <see cref="SettleTimeBeforeStart"/> when it was written
/// before this process started, is left for a later pass: it may be an issuance whose row is
/// being saved. A CA certificate is passed over and reported (a subordinate CA is not written back
/// this way), and so is a certificate that has expired.
/// </para>
/// <para>
/// <b>What proves a record.</b> The certificate rebuilt from the record's to-be-signed bytes and
/// signature must carry the record's serial, name the CA as issuer, and verify under the key of
/// the CA certificate the record names (any of the CA's certificates, of any key generation),
/// or, for a record that names none the database holds, of a CA certificate over the key the
/// record names. What the node passed with the request (profile, request or order) is believed
/// only from a record the journal vouches for, and is used only when the row it names exists.
/// </para>
/// <para>
/// <b>The row</b> is marked as restored (<see cref="CertificateEntity.JournalRestoredAt"/>,
/// <see cref="CertificateEntity.JournalRestoredSeq"/>, <see cref="CertificateEntity.JournalRestoreNote"/>).
/// No escrowed private key is restored: a key the database kept is lost with it. A serial
/// recorded as revoked with no certificate (a tombstone) becomes the row's revocation, and
/// otherwise a revocation the signer's journal holds for the serial does, so this half and the
/// revocation half give the same result in either order.
/// </para>
/// <para>
/// <b>A request or ACME order the certificate answers</b>, when the database still shows it
/// unanswered, is linked and marked issued only when it is clearly the same issuance: a request
/// that is pending or approved, linked to no certificate, whose key is the certificate's; an
/// ACME order that is pending, ready or processing, has not expired, has no certificate, and
/// whose identifiers the certificate names. Anything else (a request rejected, canceled or
/// failed, an order made invalid, an enrollment transaction of SCEP or CMP) is left as it is and
/// reported.
/// </para>
/// <para>
/// <b>Mode.</b> Writing a certificate back records a fact, so in DR mode nothing is written: the
/// missing certificates are counted and wait for the mode to change.
/// </para>
/// </remarks>
public sealed class JournalCertificateMerge(
    IServiceScopeFactory scopes,
    ISigningService signer,
    JournalMergeState state,
    IInstanceModeGate modeGate,
    ILogger<JournalCertificateMerge> logger) : IJournalCertificateMerge
{
    /// <summary>The audit actor of everything the merge does.</summary>
    public const string Actor = JournalRevocationMerge.Actor;

    /// <summary>How many records are asked of the signer in one call, without their bodies.</summary>
    public const int PageSize = SignerJournaledCertificatesQuery.MaxEntries;

    /// <summary>How many records are looked up and written in one save.</summary>
    public const int BatchSize = 200;

    /// <summary>Up to this many certificates written back for one CA in one pass each have an audit record of their own; above it, each save has one.</summary>
    public const int DefaultIndividualAuditLimit = 1000;

    /// <summary>The limit in force; <see cref="DefaultIndividualAuditLimit"/> unless a test sets another.</summary>
    public int IndividualAuditLimit { get; init; } = DefaultIndividualAuditLimit;

    /// <summary>How old a record must be before a missing row is taken to be lost and not still being saved.</summary>
    public static readonly TimeSpan DefaultSettleTime = TimeSpan.FromMinutes(10);

    /// <summary>The settle time in force; <see cref="DefaultSettleTime"/> unless a test sets another.</summary>
    public TimeSpan SettleTime { get; init; } = DefaultSettleTime;

    /// <summary>
    /// How old a record written before this process started must be. Nothing in this process is
    /// still saving it, so the margin only covers another node that was saving when this one
    /// started; a certificate lost in a failover is back about this long after it was issued.
    /// </summary>
    public static readonly TimeSpan DefaultSettleTimeBeforeStart = TimeSpan.FromSeconds(60);

    /// <summary>The settle time for records from before this start; <see cref="DefaultSettleTimeBeforeStart"/> unless a test sets another, and never more than <see cref="SettleTime"/>.</summary>
    public TimeSpan SettleTimeBeforeStart { get; init; } = DefaultSettleTimeBeforeStart;

    /// <summary>
    /// When this process started (when the merge was made). A young record written after it is
    /// left for the next start's pass and does not keep the CA waiting: a CA that issues all the
    /// time would otherwise never be done.
    /// </summary>
    public DateTime StartedAtUtc { get; init; } = DateTime.UtcNow;

    /// <summary>What every restored row says of its private key.</summary>
    public const string NoEscrowNote = "No escrowed private key is restored: a key the database kept for this certificate was lost with it.";

    private static readonly JsonSerializerOptions DetailsJson = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <inheritdoc />
    public async Task<JournalCertificateMergeResult> MergeAsync(Guid caId, CancellationToken cancellationToken = default)
    {
        var gate = state.LockOf(caId);
        await gate.WaitAsync(cancellationToken);
        try
        {
            using var scope = scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            return await MergeHoldingLockAsync(db, scope.ServiceProvider.GetService<IAuditService>(), caId, cancellationToken);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <inheritdoc />
    /// <remarks>A failure is logged and recorded as the state: the revocations go on whatever happens to the certificates.</remarks>
    public async Task<JournalCertificateMergeResult> MergeHoldingLockAsync(ModularCADbContext db, IAuditService? audit, Guid caId, CancellationToken cancellationToken = default)
    {
        try
        {
            return await RunLockedAsync(db, audit, caId, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            db.ChangeTracker.Clear();
            var before = state.CertificatesOf(caId);
            if (before?.State == JournalMergeState.Failed)
                logger.LogDebug(ex, "Journal merge: the certificate pass for CA {CaId} stopped again ({Kind}).", caId, ex.GetType().Name);
            else if (ex is SigningRefusedException { Reason: SigningRefusalReason.SignerUnavailable })
                logger.LogInformation("Journal merge: the signer cannot be reached yet, so the certificate pass for CA {CaId} waits; it is tried again.", caId);
            else
                logger.LogWarning(ex, "Journal merge: the certificate pass for CA {CaId} stopped ({Kind}); it is tried again.", caId, ex.GetType().Name);
            state.SetCertificates(new CertificateMergeStatus(caId, before?.CaName ?? caId.ToString("D"), JournalMergeState.Failed, before?.Restored ?? 0, 0,
                before?.Refused ?? 0, before?.Unlinked ?? 0, before?.FirstSeq, before?.LastSeq, DateTime.UtcNow,
                $"The certificates could not be compared with the signer's journal ({ex.GetType().Name}: {ex.Message}). It is tried again."));
            return new JournalCertificateMergeResult(JournalMergeState.Failed, 0, 0, 0, 0);
        }
    }

    /// <summary>A certificate rebuilt from a record and verified, with what it is written back as.</summary>
    private sealed class Restore(SignerJournaledCertificate entry, X509Certificate certificate, CaKeyRing.CaIssuer issuer, CertificateEntity row)
    {
        public SignerJournaledCertificate Entry { get; } = entry;
        public X509Certificate Certificate { get; } = certificate;
        public CaKeyRing.CaIssuer Issuer { get; } = issuer;
        public CertificateEntity Row { get; } = row;
        /// <summary>What was linked to the row: its profile, its request or order, the certificate it replaces.</summary>
        public List<string> Linked { get; } = new();
        /// <summary>Other sentences for the row's note.</summary>
        public List<string> Notes { get; } = new();
        public string? Unlinked { get; set; }
        public string? Revocation { get; set; }
    }

    /// <summary>What one pass counted and kept for its report.</summary>
    private sealed class Pass
    {
        public int Restored;
        public int Pending;
        public int Expired;
        public int AlreadyThere;
        public int Unlinked;
        public ulong? FirstSeq;
        public ulong? LastSeq;
        public int AuditRecords;
        public int BatchRecords;
        public readonly List<object> Refused = new();
        public readonly List<object> UnlinkedAnswers = new();
        public readonly List<string> CaCertificates = new();
        public readonly List<object> First = new();
    }

    /// <summary>One pass for the CA, with its lock held: reads the CA's records after the stored mark, writes back what is missing, and reports.</summary>
    private async Task<JournalCertificateMergeResult> RunLockedAsync(ModularCADbContext db, IAuditService? audit, Guid caId, CancellationToken cancellationToken)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId && !c.IsSshCa)
            .Select(c => new { c.Id, c.Name, c.SpaceId, c.CertificateId, c.JournalCertificatesThroughSeq, c.JournalCertificatesThroughHash })
            .FirstOrDefaultAsync(cancellationToken);
        if (ca?.CertificateId is not Guid currentId)
            return new JournalCertificateMergeResult(JournalMergeState.Done, 0, 0, 0, 0);
        var issuers = await CaKeyRing.IssuersAsync(db, caId, currentId, cancellationToken);
        if (issuers.Count == 0)
            return new JournalCertificateMergeResult(JournalMergeState.Done, 0, 0, 0, 0);
        var scope = issuers.Select(i => i.Id).Distinct().ToList();
        var issuerDns = issuers.Select(i => i.Certificate.SubjectDN.ToString()).Distinct(StringComparer.Ordinal).ToList();

        var deferred = !InstanceModeGate.Allows(modeGate.Current.Mode, ModeOperation.Fact);
        var now = DateTime.UtcNow;
        var settled = now - SettleTime;
        var settledBeforeStart = now - (SettleTimeBeforeStart < SettleTime ? SettleTimeBeforeStart : SettleTime);
        var pass = new Pass();
        void Report(string status, string? message)
            => state.SetCertificates(new CertificateMergeStatus(caId, ca.Name, status, pass.Restored, pass.Pending, pass.Refused.Count, pass.Unlinked,
                pass.FirstSeq, pass.LastSeq, DateTime.UtcNow, message));
        Report(deferred ? JournalMergeState.Pending : JournalMergeState.Running, null);

        var after = (ulong)Math.Max(0, ca.JournalCertificatesThroughSeq ?? 0);
        var afterHash = after == 0 ? null : ca.JournalCertificatesThroughHash;
        var page = await signer.JournaledCertificatesAsync(caId, new SignerJournaledCertificatesQuery(after, afterHash, PageSize), cancellationToken);
        if (page == null)
        {
            Report(JournalMergeState.Done, null);
            return new JournalCertificateMergeResult(JournalMergeState.Done, 0, 0, 0, 0);
        }
        var startedAgain = false;
        if (!page.Anchored)
        {
            // Another journal, or one that began again: everything it holds is compared.
            logger.LogInformation("Journal merge, CA {Ca}: the journal holds no record {Seq} as the database last compared it; its certificates are compared from the beginning.", ca.Name, after);
            startedAgain = true;
            page = await signer.JournaledCertificatesAsync(caId, new SignerJournaledCertificatesQuery(0, null, PageSize), cancellationToken)
                   ?? throw new InvalidOperationException("The signer no longer answers for this CA's journaled certificates.");
        }
        var incomplete = page.Complete ? null : page.IncompleteReason;

        (ulong Seq, string Hash)? through = null;
        var throughSaved = startedAgain ? ((ulong, string)?)(0UL, string.Empty) : null;
        var journaled = new Dictionary<string, Dictionary<string, SignerJournaledRevocation>>(StringComparer.Ordinal);
        var currentKey = issuers.FirstOrDefault(i => i.Current)?.KeyHash;
        var waiting = false;
        var young = false;
        while (true)
        {
            foreach (var batch in page.Entries.Chunk(BatchSize))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var usable = new List<SignerJournaledCertificate>();
                (ulong Seq, string Hash)? batchThrough = null;
                foreach (var entry in batch)
                {
                    if (entry.Problem == null && entry.RecordedAtUtc > (entry.RecordedAtUtc < StartedAtUtc ? settledBeforeStart : settled))
                    {
                        // Not looked at yet; the mark stays before it. Written before this start, it is looked at again shortly.
                        waiting = entry.RecordedAtUtc < StartedAtUtc;
                        young = true;
                        break;
                    }
                    batchThrough = (entry.Seq, entry.RecordHash);
                    if (entry.Problem != null)
                        pass.Refused.Add(new { entry.Seq, Serial = (string?)null, Reason = entry.Problem });
                    else if (entry.IsCa)
                        pass.CaCertificates.Add(entry.Serial);
                    else if (entry.NotAfterUtc <= now)
                        pass.Expired++;
                    else
                        usable.Add(entry);
                }

                var present = await PresentAsync(db, usable.Select(e => e.Serial).ToList(), scope, issuerDns, cancellationToken);
                var missing = usable.Where(e => !present.Contains(e.Serial)).GroupBy(e => e.Serial, StringComparer.Ordinal).Select(g => g.First()).ToList();
                if (deferred)
                {
                    pass.Pending += missing.Count;
                }
                else if (missing.Count > 0)
                {
                    var restores = await RebuildAsync(caId, missing, issuers, pass, cancellationToken);
                    foreach (var key in restores.Select(r => r.Issuer.KeyHash).Distinct(StringComparer.Ordinal).Where(k => !journaled.ContainsKey(k)).ToList())
                        journaled[key] = await JournalRevocationMerge.AllOfKeyAsync(signer, caId, key, key == currentKey, cancellationToken);
                    await SaveAsync(db, audit, caId, ca.Name, ca.SpaceId, restores, scope, issuerDns, journaled, batchThrough, pass, cancellationToken);
                    if (batchThrough != null)
                        throughSaved = batchThrough;
                }
                if (batchThrough != null)
                    through = batchThrough;
                Report(deferred ? JournalMergeState.Pending : JournalMergeState.Running, null);
                if (young)
                    break;
            }

            if (!deferred && through is { } mark && throughSaved != mark)
            {
                await SaveThroughAsync(db, caId, mark, cancellationToken);
                throughSaved = mark;
            }
            if (young || page.Remaining == 0 || page.Entries.Count == 0)
                break;
            var last = page.Entries[^1];
            page = await signer.JournaledCertificatesAsync(caId, new SignerJournaledCertificatesQuery(last.Seq, last.RecordHash, PageSize), cancellationToken)
                   ?? throw new InvalidOperationException("The signer no longer answers for this CA's journaled certificates.");
            if (!page.Anchored)
                throw new InvalidOperationException("The signer's journal changed while its certificates were being read.");
            incomplete ??= page.Complete ? null : page.IncompleteReason;
        }
        if (!deferred && startedAgain && through == null)
            await SaveThroughAsync(db, caId, null, cancellationToken);

        var anything = pass.Restored > 0 || pass.Refused.Count > 0 || pass.UnlinkedAnswers.Count > 0 || pass.CaCertificates.Count > 0;
        if (!deferred && anything)
            await RecordPassAsync(db, audit, caId, ca.Name, ca.SpaceId, pass, incomplete, cancellationToken);

        string finalState;
        string? message;
        if (deferred)
        {
            finalState = pass.Pending == 0 ? JournalMergeState.Done : JournalMergeState.Pending;
            message = pass.Pending == 0 ? null
                : $"{pass.Pending} certificate(s) that the signer's journal holds for this CA are missing from the database. The instance is in DR mode, which changes nothing: they are written back when the mode is changed.";
            if (pass.Pending > 0)
                logger.LogWarning("Journal merge, CA {Ca}: {Message}", ca.Name, message);
        }
        else
        {
            finalState = waiting ? JournalMergeState.Waiting : JournalMergeState.Done;
            message = Sentence(pass, incomplete);
        }
        Report(finalState, message);
        return new JournalCertificateMergeResult(finalState, pass.Restored, pass.Pending, pass.Refused.Count, pass.Unlinked);
    }

    /// <summary>The status line for a pass that wrote, or found something to say; null when there is nothing.</summary>
    private static string? Sentence(Pass pass, string? incomplete)
    {
        var parts = new List<string>();
        if (pass.Restored > 0)
            parts.Add($"{pass.Restored} certificate(s) were restored from the signer's journal.");
        if (pass.Unlinked > 0)
            parts.Add($"{pass.Unlinked} of them answer a request or order that was left as it was.");
        if (pass.Refused.Count > 0)
            parts.Add($"{pass.Refused.Count} journal record(s) could not be used.");
        if (pass.CaCertificates.Count > 0)
            parts.Add($"{pass.CaCertificates.Count} CA certificate(s) in the journal were passed over.");
        if (incomplete != null)
            parts.Add(incomplete);
        return parts.Count == 0 ? null : string.Join(" ", parts);
    }

    /// <summary>
    /// Of <paramref name="serials"/> (stored form), those the database holds a certificate row for
    /// under one of the CA's certificates, or, for a row that names no issuer row, under the CA's
    /// name. Every spelling of a serial a row may carry is asked for.
    /// </summary>
    private static async Task<HashSet<string>> PresentAsync(ModularCADbContext db, List<string> serials, List<Guid> scope, List<string> issuerDns, CancellationToken cancellationToken)
    {
        var present = new HashSet<string>(StringComparer.Ordinal);
        if (serials.Count == 0)
            return present;
        var forms = serials.SelectMany(s => CertificateUtil.SerialForms(s).Append("00" + s)).Distinct().ToList();
        var found = await db.Certificates.AsNoTracking()
            .Where(c => EF.Parameter(forms).Contains(c.SerialNumber))
            .Where(c => (c.IssuerCertificateId != null && scope.Contains(c.IssuerCertificateId.Value))
                     || (c.IssuerCertificateId == null && issuerDns.Contains(c.Issuer)))
            .Select(c => c.SerialNumber)
            .ToListAsync(cancellationToken);
        foreach (var serial in found)
            present.Add(CertificateUtil.NormalizeSerialForLookup(serial));
        return present;
    }

    /// <summary>
    /// Asks the signer for the bodies of <paramref name="missing"/> and rebuilds each certificate,
    /// keeping those that prove themselves and recording why each other one does not.
    /// </summary>
    private async Task<List<Restore>> RebuildAsync(Guid caId, List<SignerJournaledCertificate> missing, List<CaKeyRing.CaIssuer> issuers, Pass pass, CancellationToken cancellationToken)
    {
        var restores = new List<Restore>();
        foreach (var chunk in missing.Chunk(SignerJournaledCertificatesQuery.MaxBodies))
        {
            var answer = await signer.JournaledCertificatesAsync(caId,
                new SignerJournaledCertificatesQuery(Bodies: true, Seqs: chunk.Select(e => e.Seq).ToList()), cancellationToken)
                ?? throw new InvalidOperationException("The signer no longer answers for this CA's journaled certificates.");
            var bodies = answer.Entries.ToDictionary(e => e.Seq);
            foreach (var listed in chunk)
            {
                if (!bodies.TryGetValue(listed.Seq, out var entry))
                {
                    pass.Refused.Add(new { listed.Seq, listed.Serial, Reason = "the signer did not return the record" });
                    continue;
                }
                var (restore, refusal) = Rebuild(entry, issuers);
                if (restore != null)
                    restores.Add(restore);
                else if (refusal == null)
                    pass.CaCertificates.Add(entry.Serial);
                else
                {
                    pass.Refused.Add(new { entry.Seq, entry.Serial, Reason = refusal });
                    logger.LogWarning("Journal merge, CA {CaId}: the certificate record at sequence {Seq} (serial {Serial}) is not restored: {Reason}.", caId, entry.Seq, entry.Serial, refusal);
                }
            }
        }
        return restores;
    }

    /// <summary>
    /// Rebuilds the certificate of one record and proves it: the to-be-signed bytes and the
    /// signature make a certificate that carries the record's serial, names a certificate of the
    /// CA as its issuer and verifies under that certificate's key. Returns the restore, or why
    /// not; both null for a CA certificate, which is passed over.
    /// </summary>
    private static (Restore? Restore, string? Refusal) Rebuild(SignerJournaledCertificate entry, List<CaKeyRing.CaIssuer> issuers)
    {
        if (entry.Problem != null)
            return (null, entry.Problem);
        if (entry.Tbs is not { Length: > 0 } tbsBytes || entry.Signature is not { Length: > 0 } signature)
            return (null, "the record carries no certificate");
        X509Certificate certificate;
        byte[] der;
        try
        {
            var tbs = TbsCertificateStructure.GetInstance(Asn1Object.FromByteArray(tbsBytes));
            der = new DerSequence(tbs, tbs.Signature, new DerBitString(signature)).GetDerEncoded();
            certificate = new X509CertificateParser().ReadCertificate(der);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return (null, $"the certificate cannot be rebuilt from the record ({ex.GetType().Name})");
        }
        var serial = CertificateUtil.FormatSerialNumber(certificate.SerialNumber);
        if (!string.Equals(serial, entry.Serial, StringComparison.Ordinal))
            return (null, $"the certificate carries serial {serial}, and the record's index names {entry.Serial}");
        if (certificate.GetBasicConstraints() >= 0)
            return (null, null);

        var issuer = issuers.FirstOrDefault(i => entry.CaCert != null && string.Equals(i.CertHash, entry.CaCert, StringComparison.OrdinalIgnoreCase))
            ?? issuers.Where(i => string.Equals(i.KeyHash, entry.CaKey, StringComparison.OrdinalIgnoreCase) && i.Certificate.SubjectDN.Equivalent(certificate.IssuerDN, true))
                .OrderByDescending(i => i.Current).ThenByDescending(i => i.Primary).ThenByDescending(i => i.Certificate.NotBefore).FirstOrDefault();
        if (issuer == null)
            return (null, "the database holds no certificate of this CA that the record names or that carries the key that signed it");
        if (!string.Equals(issuer.KeyHash, entry.CaKey, StringComparison.OrdinalIgnoreCase))
            return (null, "the CA certificate the record names does not carry the key the record says signed it");
        if (!issuer.Certificate.SubjectDN.Equivalent(certificate.IssuerDN, true))
            return (null, $"the certificate names another issuer ({certificate.IssuerDN})");
        try
        {
            SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(issuer.Certificate));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return (null, "the signature does not verify under the key of the CA certificate the record names");
        }

        var info = CertificateUtil.ParseCertificate(certificate);
        if (info.SubjectDN.Length > CertificateEntity.SubjectDnMaxLength)
            return (null, $"the certificate's subject is longer than the {CertificateEntity.SubjectDnMaxLength} characters a certificate row holds");
        var notBefore = certificate.NotBefore.ToUniversalTime();
        var notAfter = certificate.NotAfter.ToUniversalTime();
        var (warningAt, alertAt) = ExpiryWarningRule.Compute(notBefore, notAfter, false, null);
        var row = new CertificateEntity
        {
            CertificateId = Guid.CreateVersion7(),
            SerialNumber = serial,
            SubjectDN = info.SubjectDN,
            Issuer = issuer.Certificate.SubjectDN.ToString(),
            IssuerCertificateId = issuer.Id,
            Pem = CertificateUtil.ConvertDerToPem(der, "CERTIFICATE"),
            RawCertificate = der,
            NotBefore = notBefore,
            NotAfter = notAfter,
            Thumbprints = info.Thumbprints,
            IsCA = false,
            SubjectAlternativeNamesJson = JsonSerializer.Serialize(info.SubjectAlternativeNames),
            KeyUsagesJson = JsonSerializer.Serialize(info.KeyUsages),
            ExtendedKeyUsagesJson = JsonSerializer.Serialize(info.ExtendedKeyUsages),
            ExpiryWarningAt = warningAt,
            ExpiryAlertAt = alertAt,
            CreatedAt = entry.RecordedAtUtc,
            JournalRestoredSeq = (long)entry.Seq,
        };
        return (new Restore(entry, certificate, issuer, row), null);
    }

    /// <summary>
    /// Writes one batch of restored certificates: in one transaction behind the CA's advisory
    /// lock on PostgreSQL, so two nodes do not both write a certificate, after looking once more
    /// for each serial; a serial found there now is passed over as already there.
    /// </summary>
    private async Task SaveAsync(ModularCADbContext db, IAuditService? audit, Guid caId, string caName, Guid? spaceId, List<Restore> restores,
        List<Guid> scope, List<string> issuerDns, Dictionary<string, Dictionary<string, SignerJournaledRevocation>> journaled, (ulong Seq, string Hash)? through,
        Pass pass, CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        await using var transaction = db.Database.IsNpgsql() ? await db.Database.BeginTransactionAsync(cancellationToken) : null;
        if (transaction != null)
            await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock({LockKey(caId)})", cancellationToken);

        var present = await PresentAsync(db, restores.Select(r => r.Row.SerialNumber).ToList(), scope, issuerDns, cancellationToken);
        var written = new List<Restore>();
        foreach (var restore in restores)
        {
            if (!present.Add(restore.Row.SerialNumber))
            {
                pass.AlreadyThere++;
                continue;
            }
            await DescribeAsync(db, restore, now, cancellationToken);
            var serialForms = CertificateUtil.SerialForms(restore.Row.SerialNumber).ToList();
            var tombstone = await db.RevokedSerialTombstones
                .FirstOrDefaultAsync(t => serialForms.Contains(t.SerialNumber) && scope.Contains(t.CaCertificateId), cancellationToken);
            if (tombstone != null)
            {
                restore.Row.Revoked = true;
                restore.Row.RevocationReason = tombstone.RevocationReason;
                restore.Row.RevocationDate = tombstone.RevocationDate;
                restore.Row.InvalidityDate = tombstone.InvalidityDate;
                db.RevokedSerialTombstones.Remove(tombstone);
                restore.Revocation = "the serial recorded as revoked with no certificate";
            }
            else if (journaled.TryGetValue(restore.Issuer.KeyHash, out var ofKey) && ofKey.TryGetValue(restore.Row.SerialNumber, out var revocation))
            {
                restore.Row.Revoked = true;
                restore.Row.RevocationReason = JournalRevocationMerge.ReasonName(revocation);
                restore.Row.RevocationDate = revocation.RevokedAtUtc;
                restore.Revocation = $"the revocation the signer's journal holds (journal sequence {revocation.SourceSeq})";
            }
            restore.Row.JournalRestoredAt = now;
            restore.Row.JournalRestoreNote = Note(restore);
            db.Certificates.Add(restore.Row);
            written.Add(restore);
        }

        if (written.Count > 0 || through != null)
        {
            try
            {
                await db.SaveChangesAsync(cancellationToken);
                if (through is { } mark)
                    await SaveThroughAsync(db, caId, mark, cancellationToken);
                if (transaction != null)
                    await transaction.CommitAsync(cancellationToken);
            }
            catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
            {
                // Another writer got there first; nothing of this batch was saved, and the next pass sees what is there.
                db.ChangeTracker.Clear();
                pass.AlreadyThere += written.Count;
                logger.LogInformation("Journal merge, CA {Ca}: {Count} certificate(s) were written by someone else at the same moment; they are already there.", caName, written.Count);
                return;
            }
        }
        db.ChangeTracker.Clear();

        foreach (var restore in written)
        {
            pass.Restored++;
            pass.FirstSeq ??= restore.Entry.Seq;
            pass.LastSeq = restore.Entry.Seq;
            if (restore.Unlinked != null)
            {
                pass.Unlinked++;
                pass.UnlinkedAnswers.Add(new { restore.Entry.Seq, Serial = restore.Row.SerialNumber, restore.Row.CertificateId, restore.Entry.AnswersKind, restore.Entry.AnswersId, Why = restore.Unlinked });
            }
            if (pass.First.Count < 200)
                pass.First.Add(new { Serial = restore.Row.SerialNumber, restore.Row.CertificateId, restore.Entry.Seq });
        }
        if (written.Count == 0)
            return;

        if (pass.AuditRecords + written.Count <= IndividualAuditLimit)
        {
            foreach (var restore in written)
            {
                pass.AuditRecords++;
                await TryAuditAsync(audit, AuditActionType.CertificateRestoredFromJournal, "Certificate", restore.Row.CertificateId.ToString(), Details(caId, caName, restore), caId, spaceId);
            }
        }
        else
        {
            pass.BatchRecords++;
            await TryAuditAsync(audit, AuditActionType.CertificatesRestoredFromJournalBatch, "CertificateAuthority", caId.ToString(), new
            {
                CertificateAuthorityId = caId,
                CaName = caName,
                Batch = pass.BatchRecords,
                Count = written.Count,
                Certificates = written.Select(r => Details(caId, caName, r)).ToList(),
            }, caId, spaceId);
        }
    }

    /// <summary>The audit details of one restored certificate.</summary>
    private static object Details(Guid caId, string caName, Restore restore) => new
    {
        CertificateAuthorityId = caId,
        CaName = caName,
        SerialNumber = restore.Row.SerialNumber,
        CertificateId = restore.Row.CertificateId,
        restore.Row.SubjectDN,
        JournalSeq = restore.Entry.Seq,
        restore.Entry.Vouched,
        IssuerCertificateId = restore.Issuer.Id,
        IssuedUnderCurrentCertificate = restore.Issuer.Current,
        restore.Row.CertProfileId,
        Linked = restore.Linked,
        Unlinked = restore.Unlinked,
        Revocation = restore.Revocation,
        RevocationReason = restore.Row.Revoked ? restore.Row.RevocationReason : null,
        EscrowedKeyRestored = false,
        restore.Entry.Protocol,
        restore.Entry.Requester,
    };

    /// <summary>
    /// Takes from a vouched record what the node passed with the request, each only where the
    /// row it names exists: the certificate profile, the request or ACME order the certificate
    /// answers (linked only when that is clearly safe), and the certificate it replaces; the
    /// space, owner and template, which a certificate row has no column for, are named in the
    /// row's note.
    /// </summary>
    private static async Task DescribeAsync(ModularCADbContext db, Restore restore, DateTime now, CancellationToken cancellationToken)
    {
        var entry = restore.Entry;
        if (!entry.Vouched)
        {
            restore.Notes.Add("The journal does not vouch for the record, so only the certificate was taken from it.");
            if (entry.AnswersKind is > AnswersKind.None)
                restore.Unlinked = "the journal does not vouch for the record";
            return;
        }

        if (Guid.TryParse(entry.Profile, out var profileId))
        {
            var profile = await db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == profileId, cancellationToken);
            if (profile != null)
            {
                restore.Row.CertProfileId = profile.Id;
                var settings = await CertificateExpiry.EffectiveSettingsAsync(db, profile, cancellationToken);
                (restore.Row.ExpiryWarningAt, restore.Row.ExpiryAlertAt) = ExpiryWarningRule.Compute(restore.Row.NotBefore, restore.Row.NotAfter, false, settings);
                restore.Linked.Add($"certificate profile {profile.Id:D}");
            }
            else
                restore.Notes.Add($"The certificate profile {profileId:D} the journal names is not in the database.");
        }
        if (Guid.TryParse(entry.Space, out var spaceId) && await db.Spaces.AsNoTracking().AnyAsync(s => s.Id == spaceId, cancellationToken))
            restore.Notes.Add($"Space {spaceId:D}.");
        if (entry.OwnerKind == OwnerKind.User && Guid.TryParse(entry.Owner, out var ownerId) && await db.Users.AsNoTracking().AnyAsync(u => u.Id == ownerId, cancellationToken))
            restore.Notes.Add($"Owner: user {ownerId:D}.");
        if (Guid.TryParse(entry.Template, out var templateId) && await db.CertificateTemplates.AsNoTracking().AnyAsync(t => t.Id == templateId, cancellationToken))
            restore.Notes.Add($"Template {templateId:D}.");

        switch (entry.AnswersKind)
        {
            case AnswersKind.PendingRequest:
                await LinkRequestAsync(db, restore, cancellationToken);
                break;
            case AnswersKind.AcmeOrder:
                await LinkOrderAsync(db, restore, now, cancellationToken);
                break;
            case AnswersKind.EnrollmentTransaction:
                restore.Unlinked = $"enrollment transaction {entry.AnswersId}: a SCEP or CMP transaction is not linked by the restore";
                break;
        }

        if (entry.ReplacesSerial != null && entry.ReplacesCaKey != null)
        {
            var forms = CertificateUtil.SerialForms(entry.ReplacesSerial).ToList();
            var issuers = await db.CaCertificates.AsNoTracking()
                .Where(h => h.KeyId == entry.ReplacesCaKey.ToLowerInvariant())
                .Select(h => h.CertificateId)
                .ToListAsync(cancellationToken);
            var replaced = issuers.Count == 0 ? null : await db.Certificates
                .FirstOrDefaultAsync(c => forms.Contains(c.SerialNumber) && c.IssuerCertificateId != null && issuers.Contains(c.IssuerCertificateId.Value), cancellationToken);
            if (replaced != null && !replaced.IsReissued)
            {
                // KeptValidAfterReissue stays false: the journal does not say the operator kept
                // it, so it is not renewable.
                replaced.IsReissued = true;
                restore.Linked.Add($"replaces certificate {replaced.CertificateId:D}, marked as reissued");
            }
        }
    }

    /// <summary>
    /// Links the pending request the certificate answers and marks it issued, when it is clearly
    /// the same issuance: the request is pending or approved, is linked to no certificate, and
    /// asks for the key the certificate certifies. Otherwise says why it is left as it is.
    /// </summary>
    private static async Task LinkRequestAsync(ModularCADbContext db, Restore restore, CancellationToken cancellationToken)
    {
        if (!Guid.TryParse(restore.Entry.AnswersId, out var requestId))
        {
            restore.Unlinked = "the journal names no request identifier";
            return;
        }
        var request = await db.CertificateRequests.FirstOrDefaultAsync(r => r.Id == requestId, cancellationToken);
        if (request == null)
        {
            restore.Notes.Add($"The request {requestId:D} it answered is not in the database.");
            return;
        }
        if (request.IssuedCertificateId != null)
            restore.Unlinked = $"request {requestId:D} is linked to another certificate";
        else if (request.Status is not ("Pending" or "Approved"))
            restore.Unlinked = $"request {requestId:D} is {request.Status}";
        else if (!KeyMatches(request, restore.Certificate))
            restore.Unlinked = $"request {requestId:D} asks for another key than the certificate certifies";
        if (restore.Unlinked != null)
            return;
        request.IssuedCertificateId = restore.Row.CertificateId;
        request.Status = "Issued";
        restore.Linked.Add($"request {requestId:D}, marked as issued");
    }

    /// <summary>Whether the request asks for the key the certificate certifies.</summary>
    private static bool KeyMatches(CertRequestEntity request, X509Certificate certificate)
    {
        try
        {
            var asked = CertificateRequestKey.Read(request);
            return asked.HasKey && asked.SubjectPublicKeyInfoDer().AsSpan().SequenceEqual(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate)).GetDerEncoded());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    /// <summary>
    /// Links the ACME order the certificate answers and makes it valid, when it is clearly the
    /// same issuance: the order is pending, ready or processing, has not expired, has no
    /// certificate, and every identifier it carries is a name in the certificate. Otherwise says
    /// why it is left as it is.
    /// </summary>
    private static async Task LinkOrderAsync(ModularCADbContext db, Restore restore, DateTime now, CancellationToken cancellationToken)
    {
        if (!Guid.TryParse(restore.Entry.AnswersId, out var orderId))
        {
            restore.Unlinked = "the journal names no ACME order identifier";
            return;
        }
        var order = await db.AcmeOrders.FirstOrDefaultAsync(o => o.Id == orderId, cancellationToken);
        if (order == null)
        {
            restore.Notes.Add($"The ACME order {orderId:D} it answered is not in the database.");
            return;
        }
        if (order.CertificateId != null)
            restore.Unlinked = $"ACME order {orderId:D} already has a certificate";
        else if (order.Status is not (nameof(AcmeOrderStatus.Pending) or nameof(AcmeOrderStatus.Ready) or nameof(AcmeOrderStatus.Processing)))
            restore.Unlinked = $"ACME order {orderId:D} is {order.Status}";
        else if (order.ExpiresAt <= now)
            restore.Unlinked = $"ACME order {orderId:D} has expired";
        else if (!IdentifiersNamed(order.IdentifiersJson, restore.Certificate))
            restore.Unlinked = $"ACME order {orderId:D} carries identifiers the certificate does not name";
        if (restore.Unlinked != null)
            return;
        order.CertificateId = restore.Row.CertificateId;
        order.Status = nameof(AcmeOrderStatus.Valid);
        restore.Linked.Add($"ACME order {orderId:D}, made valid");
    }

    /// <summary>Whether every identifier of the ACME order is a subject alternative name of the certificate.</summary>
    private static bool IdentifiersNamed(string identifiersJson, X509Certificate certificate)
    {
        try
        {
            var identifiers = JsonSerializer.Deserialize<List<AcmeIdentifier>>(identifiersJson) ?? [];
            if (identifiers.Count == 0)
                return false;
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var name in certificate.GetSubjectAlternativeNames() ?? [])
                if (name is { Count: >= 2 } && name[1] is string value)
                    names.Add(value);
            return identifiers.All(i => names.Contains(i.Value));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    /// <summary>The row's note: what the restore is, what it took and what it could not.</summary>
    private static string Note(Restore restore)
    {
        var text = $"Restored from the signer's journal (record {restore.Entry.Seq}, {(restore.Entry.Vouched ? "vouched for" : "not vouched for")}) "
            + $"after the database had lost it. {NoEscrowNote}";
        if (restore.Linked.Count > 0)
            text += " Linked: " + string.Join("; ", restore.Linked) + ".";
        if (restore.Unlinked != null)
            text += $" Left as it was: {restore.Unlinked}.";
        if (restore.Revocation != null)
            text += $" Revoked from {restore.Revocation}.";
        if (restore.Notes.Count > 0)
            text += " " + string.Join(" ", restore.Notes);
        return text.Length <= 2000 ? text : text[..1997] + "...";
    }

    /// <summary>Stores how far the CA's certificates were compared; null forgets it.</summary>
    private static async Task SaveThroughAsync(ModularCADbContext db, Guid caId, (ulong Seq, string Hash)? mark, CancellationToken cancellationToken)
    {
        long? seq = mark is { } m ? (long)m.Seq : null;
        var hash = mark?.Hash is { Length: > 0 } h ? (h.Length > 64 ? h[..64] : h) : null;
        if (db.Database.IsRelational())
        {
            // Past the row's concurrency token: the mark is the merge's alone, and an edit of the CA meanwhile is not undone by it.
            await db.Database.ExecuteSqlAsync(
                $"""UPDATE "CertificateAuthorities" SET "JournalCertificatesThroughSeq" = {seq}, "JournalCertificatesThroughHash" = {hash} WHERE "Id" = {caId}""", cancellationToken);
            return;
        }
        var row = await db.CertificateAuthorities.FirstOrDefaultAsync(c => c.Id == caId, cancellationToken);
        if (row == null)
            return;
        row.JournalCertificatesThroughSeq = seq;
        row.JournalCertificatesThroughHash = hash;
        await db.SaveChangesAsync(cancellationToken);
        db.ChangeTracker.Clear();
    }

    /// <summary>The advisory lock two nodes writing back the certificates of one CA take in turn.</summary>
    private static long LockKey(Guid caId) => BitConverter.ToInt64(caId.ToByteArray(), 0) ^ 0x4D43415F4A43_5254; // "MCA_JCRT"

    /// <summary>
    /// What a pass that had anything to say leaves behind: a summary audit record, and, when it
    /// wrote certificates back, a fact for the signer's journal and a continuity event that
    /// stands as a notice until an administrator acknowledges it.
    /// </summary>
    private async Task RecordPassAsync(ModularCADbContext db, IAuditService? audit, Guid caId, string caName, Guid? spaceId, Pass pass, string? incomplete, CancellationToken cancellationToken)
    {
        if (pass.Restored > 0)
            logger.LogWarning("Journal merge, CA {Ca}: {Count} certificate(s) that the signer's journal holds were missing from the database and were written back "
                + "(journal sequences {First} to {Last}). No escrowed private key is restored. Each is in the audit trail as {Action}.",
                caName, pass.Restored, pass.FirstSeq, pass.LastSeq, AuditActionType.CertificateRestoredFromJournal);
        if (pass.Refused.Count > 0)
            logger.LogWarning("Journal merge, CA {Ca}: {Count} certificate record(s) of the signer's journal could not be used; the audit record {Action} lists them.",
                caName, pass.Refused.Count, AuditActionType.JournalCertificateMergeCompleted);
        var summary = new
        {
            CertificateAuthorityId = caId,
            CaName = caName,
            Restored = pass.Restored,
            FirstSeq = pass.FirstSeq,
            LastSeq = pass.LastSeq,
            AuditForm = pass.BatchRecords == 0 ? JournalRevocationMerge.AuditFormIndividual : pass.AuditRecords == 0 ? JournalRevocationMerge.AuditFormBatch : "mixed",
            IndividualRecords = pass.AuditRecords,
            BatchRecords = pass.BatchRecords,
            AlreadyThere = pass.AlreadyThere,
            ExpiredPassedOver = pass.Expired,
            CaCertificatesPassedOver = pass.CaCertificates,
            Refused = pass.Refused,
            Unlinked = pass.UnlinkedAnswers,
            EscrowedKeysRestored = 0,
            Incomplete = incomplete,
            First = pass.First,
        };
        await TryAuditAsync(audit, AuditActionType.JournalCertificateMergeCompleted, "CertificateAuthority", caId.ToString(), summary, caId, spaceId);
        if (pass.Restored == 0)
            return;

        db.QueueSignerFact(RecordType.CertificatesRestored, new CertificatesRestoredPayload(caId.ToString("D"), (ulong)pass.Restored,
            pass.FirstSeq!.Value, pass.LastSeq!.Value, JournalFormat.ToMicros(DateTime.UtcNow)).Encode());
        var continuityEvent = new InstanceContinuityEventEntity
        {
            Kind = ContinuityEventKind.CertificatesRestoredFromJournal,
            DetectedAt = DateTime.UtcNow,
            DetailsJson = JsonSerializer.Serialize(new
            {
                detector = "journal-merge",
                caId,
                caName,
                restored = pass.Restored,
                firstSeq = pass.FirstSeq,
                lastSeq = pass.LastSeq,
                unlinked = pass.Unlinked,
                refused = pass.Refused.Count,
                caCertificatesPassedOver = pass.CaCertificates.Count,
                first = pass.First,
            }, DetailsJson),
        };
        db.InstanceContinuityEvents.Add(continuityEvent);
        await db.SaveChangesAsync(cancellationToken);
        db.ChangeTracker.Clear();
        state.EventRecorded(continuityEvent.Id);
    }

    /// <summary>Writes an audit row; a failure is logged and does not undo the restore.</summary>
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
            logger.LogError(ex, "Journal merge: the audit row {Action} for {Target} could not be written. The certificate itself is restored.", action, targetId);
        }
    }
}
