using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services.Journal;

/// <summary>What <see cref="JournaledRevocation.SaveAndCommitAsync"/> did with the facts of the save.</summary>
public enum JournalingOutcome
{
    /// <summary>The signer's journal recorded every fact before the commit, and their queue rows were removed in the same transaction.</summary>
    Recorded,

    /// <summary>The signer keeps no journal: the change was committed as before, with its facts left on the queue.</summary>
    NoJournal,

    /// <summary>No signer was given (the caller chose the queued path): the change was committed with its facts on the queue.</summary>
    Queued,

    /// <summary>The save queued no fact, so there was nothing to record; the change was committed.</summary>
    NothingToRecord,
}

/// <summary>
/// A revocation, a hold or a release that someone asked for takes effect only once the signer's
/// journal has recorded it (<c>docs/architecture/signer-journal.md</c>, section 10, decided by
/// the owner on 2026-12-08). Inside the transaction that holds the change, after the save that
/// queued its facts (<see cref="ModularCADbContext.SignerFacts"/>) and before the commit, the
/// facts of that save are offered to the signer in the drain's waves
/// (<see cref="SignerFactWaves"/>), their rows are removed, and the transaction commits. If the
/// signer does not take every one of them within <see cref="SignerWait"/>, the transaction is
/// rolled back and the request is refused with <see cref="RevocationNotJournaledException"/>.
/// </summary>
/// <remarks>
/// <para>
/// The rows are not committed while they are offered, so the drain, in this process or another,
/// never sees them: it reads committed rows only (<c>FOR UPDATE SKIP LOCKED</c> under read
/// committed). A row whose removal is rolled back is rolled back with its insert.
/// </para>
/// <para>
/// A signer that keeps no journal refuses a fact as
/// <see cref="SigningRefusalReason.OperationUnsupported"/>; that answer is not a refusal of the
/// request. The change commits as it did before, its facts left on the queue.
/// </para>
/// <para>
/// The journal may hold a change the database lacks: when the signer recorded part of a
/// request's facts, did not answer in time, or recorded them and the commit then failed. That
/// is the accepted direction: the merge from the journal makes a lost revocation or hold again
/// (section 16) when it next runs for the CA, and at the latest with the CA's next full CRL. The
/// signer does not sign a full CRL that leaves out a serial an unreleased revocation fact after
/// its newest journaled CRL revokes, unless the database shows it needs no listing (section 9);
/// the node answers that refusal with the merge and generates the CRL once more. A release the
/// database lacks leaves the certificate on hold. The refusal then says that the change may
/// reappear, and when at the latest, and asks the caller to check the certificate.
/// </para>
/// <para>
/// The in-memory provider of the unit tests has no transaction: there a refused save stays in
/// the store. PostgreSQL and SQLite roll it back.
/// </para>
/// </remarks>
public static class JournaledRevocation
{
    /// <summary>The caller the signer records for a fact recorded before its commit.</summary>
    public const string Caller = "RevocationRequest";

    /// <summary>
    /// How long the transaction waits for the signer's answer, its row locks held. A call not
    /// answered by then is a refusal; the signer may still record it, which is the accepted
    /// direction.
    /// </summary>
    public static readonly TimeSpan SignerWait = TimeSpan.FromSeconds(10);

    /// <summary>A shorter wait for a test, in its own flow only; <see cref="SignerWait"/> when unset.</summary>
    internal static readonly AsyncLocal<TimeSpan?> WaitInTest = new();

    /// <summary>
    /// Opens the transaction a requested change of revocation state is saved in, when
    /// <paramref name="db"/> has none: on PostgreSQL the row-lock transaction
    /// (<see cref="CertificateRowLock.BeginAsync"/>), on another relational provider a plain one so
    /// that a refusal rolls back. Null when a transaction is already open (the caller that opened
    /// it commits) or the provider has none.
    /// </summary>
    public static async Task<IDbContextTransaction?> BeginAsync(ModularCADbContext db, CancellationToken cancellationToken = default)
    {
        if (db.Database.CurrentTransaction != null)
            return null;
        if (db.Database.IsNpgsql())
            return await CertificateRowLock.BeginAsync(db, cancellationToken);
        return db.Database.IsRelational() ? await db.Database.BeginTransactionAsync(cancellationToken) : null;
    }

    /// <summary>
    /// Saves the tracked changes and commits <paramref name="transaction"/>, with the signer's
    /// journal recording the facts of the save in between. With no <paramref name="signer"/> the
    /// facts stay queued for the drain (<see cref="JournalingOutcome.Queued"/>), as for a
    /// revocation the product makes by itself.
    /// </summary>
    /// <param name="db">The context holding the change.</param>
    /// <param name="transaction">The transaction to commit, from <see cref="BeginAsync"/>; null when the caller's own transaction is open (it commits) or there is none.</param>
    /// <param name="signer">The signer whose journal records the facts first; null for the queued path.</param>
    /// <param name="what">The change in a word or two for the refusal: "revocation", "hold", "release of the hold".</param>
    /// <param name="logger">Where a refusal is logged with the signer's own words.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="RevocationNotJournaledException">
    /// The journal did not record every fact, or recorded them and the removal of their rows or
    /// the commit failed. The transaction is not committed and the tracked entities are put back
    /// as they were before the save.
    /// </exception>
    public static async Task<JournalingOutcome> SaveAndCommitAsync(ModularCADbContext db, IDbContextTransaction? transaction, ISigningService? signer,
        string what, ILogger logger, CancellationToken cancellationToken = default)
    {
        if (signer == null)
        {
            await SaveAsync(db, acceptAll: true, cancellationToken);
            if (transaction != null)
                await transaction.CommitAsync(cancellationToken);
            return JournalingOutcome.Queued;
        }

        // Saved without accepting: what was written stays as it was before the save in the
        // tracker's original values, so a refusal can put the tracker back as the rollback puts
        // the database back. The facts the save queued are the facts added in it.
        await SaveAsync(db, acceptAll: false, cancellationToken);
        var pending = db.ChangeTracker.Entries()
            .Where(e => e.State is EntityState.Added or EntityState.Modified or EntityState.Deleted)
            .Select(e => new Pending(e, e.State, e.State == EntityState.Added ? null : e.OriginalValues.Clone()))
            .ToList();
        var facts = pending.Where(p => p.State == EntityState.Added && p.Entry.Entity is SignerFactEntity)
            .Select(p => (SignerFactEntity)p.Entry.Entity)
            .OrderBy(f => f.Id)
            .ToList();

        JournalingOutcome outcome;
        if (facts.Count == 0)
        {
            logger.LogWarning("A requested {What} queued no fact for the signer's journal (its issuer's key or its serial could not be read); it is committed without a journal record.", what);
            outcome = JournalingOutcome.NothingToRecord;
        }
        else
        {
            try
            {
                outcome = await RecordAsync(signer, facts, what, logger, cancellationToken);
            }
            catch
            {
                Revert(pending);
                throw;
            }
        }

        db.ChangeTracker.AcceptAllChanges();
        try
        {
            if (outcome == JournalingOutcome.Recorded)
            {
                db.SignerFacts.RemoveRange(facts);
                await db.SaveChangesAsync(cancellationToken);
            }
            if (transaction != null)
                await transaction.CommitAsync(cancellationToken);
        }
        catch (Exception ex) when (outcome == JournalingOutcome.Recorded && ex is not OperationCanceledException)
        {
            Revert(pending);
            logger.LogError(ex, "The signer's journal recorded a requested {What} and the database did not keep it ({Kind}: {Message}).", what, ex.GetType().Name, ex.Message);
            throw new RevocationNotJournaledException(Refusal(what, "The database did not keep the change after the journal recorded it.", mayReappear: true),
                mayReappear: true, innerException: ex);
        }
        catch
        {
            Revert(pending);
            throw;
        }
        return outcome;
    }

    /// <summary>
    /// Offers <paramref name="facts"/> to the signer wave by wave within <see cref="SignerWait"/>.
    /// <see cref="JournalingOutcome.Recorded"/> when it took each, <see cref="JournalingOutcome.NoJournal"/>
    /// when it answered the first wave that it keeps no journal; anything else is thrown as the refusal.
    /// </summary>
    private static async Task<JournalingOutcome> RecordAsync(ISigningService signer, List<SignerFactEntity> facts, string what, ILogger logger, CancellationToken cancellationToken)
    {
        var context = new SigningContext(Caller, SigningPurpose.JournalFact, null, null);
        var wait = WaitInTest.Value ?? SignerWait;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(wait);
        var started = Stopwatch.GetTimestamp();
        var index = 0;
        var recorded = 0;
        while (index < facts.Count)
        {
            var wave = SignerFactWaves.NextWave(facts, ref index);
            Exception?[] answers;
            try
            {
                var left = wait - Stopwatch.GetElapsedTime(started);
                // WaitAsync bounds a call that does not watch its token, as the in-process journal's flush does not.
                answers = await SignerFactWaves.OfferAsync(signer, wave, context, limit.Token)
                    .WaitAsync(left > TimeSpan.Zero ? left : TimeSpan.Zero, cancellationToken);
            }
            catch (Exception ex) when (ex is TimeoutException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                logger.LogWarning("The signer did not answer within {Seconds} seconds for a requested {What}; it is refused and nothing is committed. The journal may record it all the same.",
                    wait.TotalSeconds, what);
                throw new RevocationNotJournaledException(Refusal(what, $"The signer did not answer within {wait.TotalSeconds:0} seconds.", mayReappear: true),
                    mayReappear: true, innerException: ex);
            }

            var failures = answers.OfType<Exception>().ToList();
            if (failures.Count == 0)
            {
                recorded += wave.Count;
                continue;
            }
            if (recorded == 0 && failures.Count == wave.Count && failures.All(f => f is SigningRefusedException { Reason: SigningRefusalReason.OperationUnsupported }))
                return JournalingOutcome.NoJournal;

            var first = failures[0];
            var mayReappear = recorded > 0 || failures.Count < wave.Count;
            logger.LogWarning("The signer's journal did not record a requested {What} ({Kind}: {Message}); it is refused and nothing is committed.",
                what, first is SigningRefusedException r ? r.Reason.ToString() : first.GetType().Name, first.Message);
            throw new RevocationNotJournaledException(Refusal(what, Why(first), mayReappear),
                (first as SigningRefusedException)?.Reason, mayReappear, first);
        }
        return JournalingOutcome.Recorded;
    }

    /// <summary>Why the signer did not record a fact, in a sentence for the caller; the signer's own words go to the log.</summary>
    private static string Why(Exception failure) => failure switch
    {
        SigningRefusedException { Reason: SigningRefusalReason.JournalUnavailable } => "The signer reports that its journal cannot take a record.",
        SigningRefusedException { Reason: SigningRefusalReason.SignerUnavailable } => "The signer could not be reached.",
        SigningRefusedException { Reason: SigningRefusalReason.SignerLocked } => "The signer has not unlocked its keystore.",
        SigningRefusedException { Reason: SigningRefusalReason.FactNotAccepted } => "The signer refused the record as not acceptable.",
        SigningRefusedException r => $"The signer refused the record ({r.Reason}).",
        _ => "The call to the signer failed.",
    };

    /// <summary>
    /// The sentence of the refusal: that nothing was changed and why, or, when the journal may
    /// hold the change, what becomes of it.
    /// </summary>
    private static string Refusal(string what, string why, bool mayReappear)
    {
        if (!mayReappear)
            return $"Nothing was changed: the signer's journal could not record the {what}. {why}";
        if (what.StartsWith("release", StringComparison.OrdinalIgnoreCase))
            return $"Nothing was changed: the {what} was not saved and the certificate stays on hold. {why}";
        return $"The {what} was not saved, but the signer's journal may have recorded it. {why} "
            + $"If it did, the {what} may reappear when the node next merges from the journal, and does at the latest with the CA's next full CRL, which the signer does not sign without it; "
            + $"check the certificate, and ask again if it still lacks the {what}.";
    }

    /// <summary>
    /// Saves; when the save fails, the facts it queued are let go before the failure is thrown,
    /// so a later save of the same context does not write facts of a change that was not made.
    /// </summary>
    private static async Task SaveAsync(ModularCADbContext db, bool acceptAll, CancellationToken cancellationToken)
    {
        var before = db.ChangeTracker.Entries<SignerFactEntity>().Where(e => e.State == EntityState.Added).Select(e => e.Entity).ToHashSet();
        try
        {
            // Sessions a revocation ends are saved with it; a sign-in at the same moment does not fail it.
            await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(db, DateTime.UtcNow, acceptAll, cancellationToken);
        }
        catch
        {
            foreach (var entry in db.ChangeTracker.Entries<SignerFactEntity>().Where(e => e.State == EntityState.Added && !before.Contains(e.Entity)).ToList())
                entry.State = EntityState.Detached;
            throw;
        }
    }

    /// <summary>Puts the tracked entities of a refused save back as they were before it, as the rollback puts the rows.</summary>
    private static void Revert(List<Pending> pending)
    {
        foreach (var p in pending)
        {
            if (p.State == EntityState.Added)
            {
                p.Entry.State = EntityState.Detached;
                continue;
            }
            p.Entry.CurrentValues.SetValues(p.Original!);
            p.Entry.OriginalValues.SetValues(p.Original!);
            p.Entry.State = EntityState.Unchanged;
        }
    }

    /// <summary>An entity the save wrote, with its state and, unless it was added, its values before the save.</summary>
    private sealed record Pending(EntityEntry Entry, EntityState State, PropertyValues? Original);
}
