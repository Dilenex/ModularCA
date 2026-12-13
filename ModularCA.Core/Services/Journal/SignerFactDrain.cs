using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services.Journal;

/// <summary>
/// Offers the queued facts to the signer, oldest first, and removes each once the signer has
/// flushed its record (<c>docs/architecture/signer-journal.md</c>, "Facts the node asserts").
/// The queue is a table of the application database (<see cref="SignerFactEntity"/>), written
/// in the same save as the change a fact describes, so it survives a restart of the node and
/// holds no fact for a change that was rolled back. A fact the signer does not take stays
/// queued and is offered again, after a wait that grows to five minutes; it never stops or
/// undoes what it describes. A fact the signer will never take (it judged the fact itself:
/// <see cref="SigningRefusalReason.FactNotAccepted"/>) is set aside on its own: it stays in the
/// queue with the reason, logged as an error and offered again once a day, and the facts after
/// it go on. A failure that is not the signer's refusal holds back the rest of the pass, and the
/// later facts about the same serial wait for it, so that their order holds. A revocation, hold
/// or release someone asked for does not wait here: it is recorded before its own commit
/// (<see cref="JournaledRevocation"/>), and reaches this queue only from a signer that keeps no
/// journal. What the product revokes by itself, everything else, and whatever a crash left,
/// still goes this way.
/// </summary>
/// <remarks>
/// Several processes of one instance may drain the same queue: each takes its rows with
/// <c>FOR UPDATE SKIP LOCKED</c>, so a fact is offered by one of them. Should a process stop
/// between the signer's answer and the removal of the row, the fact is recorded twice, which
/// the facts tolerate: each states something that is true however often it is said.
/// </remarks>
public sealed class SignerFactDrain : BackgroundService
{
    /// <summary>The caller the signer records for a fact.</summary>
    public const string Caller = nameof(SignerFactDrain);

    private static readonly TimeSpan Idle = TimeSpan.FromSeconds(15);
    /// <summary>How many facts one pass takes from the queue.</summary>
    public const int Batch = 500;

    private readonly IServiceScopeFactory _scopes;
    private readonly ISigningService _signer;
    private readonly ILogger<SignerFactDrain> _logger;
    private readonly SemaphoreSlim _signal = new(0, 1);

    /// <summary>Creates the drain.</summary>
    public SignerFactDrain(IServiceScopeFactory scopes, ISigningService signer, ILogger<SignerFactDrain> logger)
    {
        _scopes = scopes;
        _signer = signer;
        _logger = logger;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        void Wake()
        {
            try { _signal.Release(); }
            catch (SemaphoreFullException) { /* already asked to look */ }
        }
        ModularCADbContext.SignerFactQueued += Wake;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var more = false;
                try
                {
                    using var scope = _scopes.CreateScope();
                    var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
                    more = await DrainOnceAsync(db, _signer, _logger, stoppingToken) == Batch;
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("The queue of facts for the signer's journal could not be read ({Kind}: {Message}); it is read again shortly.",
                        ex.GetType().Name, ex.Message);
                }
                if (more)
                    continue;
                try
                {
                    await _signal.WaitAsync(Idle, stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            ModularCADbContext.SignerFactQueued -= Wake;
        }
    }

    /// <summary>
    /// Offers up to a batch of the facts that are due and returns how many it looked at. A fact
    /// the signer took is removed; one it did not is kept with the reason and a later time to
    /// try again. A failure of one fact (a refusal, or any other error short of cancellation)
    /// is kept on that fact and never undoes the answers to the others. The waves and their
    /// order are <see cref="SignerFactWaves"/>'s. A fact a request is still recording before its
    /// commit (<see cref="JournaledRevocation"/>) is not read here: its row is not committed.
    /// </summary>
    public static async Task<int> DrainOnceAsync(ModularCADbContext db, ISigningService signer, ILogger logger, CancellationToken cancellationToken = default)
    {
        var now = DateTime.UtcNow;
        await using var transaction = db.Database.IsNpgsql() ? await db.Database.BeginTransactionAsync(cancellationToken) : null;
        var due = db.Database.IsNpgsql()
            ? await db.SignerFacts.FromSqlInterpolated(
                $"""SELECT * FROM "SignerFactQueue" WHERE "NextAttemptAt" IS NULL OR "NextAttemptAt" <= {now} ORDER BY "Id" LIMIT {Batch} FOR UPDATE SKIP LOCKED""")
                .ToListAsync(cancellationToken)
            : await db.SignerFacts.Where(f => f.NextAttemptAt == null || f.NextAttemptAt <= now).OrderBy(f => f.Id).Take(Batch).ToListAsync(cancellationToken);
        if (due.Count == 0)
            return 0;

        var context = new SigningContext(Caller, SigningPurpose.JournalFact, null, null);
        var stopped = false;
        var index = 0;
        // A serial whose fact is to be offered again: a later fact about it waits until then.
        var heldUntil = new Dictionary<string, DateTime>(StringComparer.Ordinal);
        bool Held(SignerFactEntity fact, string subject)
        {
            if (!heldUntil.TryGetValue(subject, out var until))
                return false;
            fact.NextAttemptAt = until;
            return true;
        }
        while (index < due.Count && !stopped)
        {
            var wave = SignerFactWaves.NextWave(due, ref index, Held);
            if (wave.Count == 0)
                break;

            var answers = await SignerFactWaves.OfferAsync(signer, wave, context, cancellationToken);

            for (var i = 0; i < wave.Count; i++)
            {
                var fact = wave[i];
                if (answers[i] is not { } failure)
                {
                    db.SignerFacts.Remove(fact);
                    continue;
                }
                fact.Attempts++;
                fact.LastError = failure.Message.Length > 1000 ? failure.Message[..1000] : failure.Message;
                var backoff = TimeSpan.FromSeconds(Math.Min(300, 5 * Math.Pow(2, Math.Min(fact.Attempts, 6))));

                if (failure is not SigningRefusedException ex)
                {
                    // Not the signer's answer about the fact: something failed on the way. It is
                    // offered again, and the rest of the pass waits with it.
                    fact.NextAttemptAt = now + backoff;
                    if (SignerFactWaves.SubjectOf(fact) is { } failed)
                        heldUntil[failed] = fact.NextAttemptAt.Value;
                    logger.LogWarning("The {Type} fact {Id} could not be offered to the signer's journal ({Kind}: {Message}); it stays queued and is offered again.",
                        RecordType.Name((ushort)fact.Type), fact.Id, failure.GetType().Name, failure.Message);
                    stopped = true;
                    continue;
                }

                if (ex.Reason == SigningRefusalReason.FactNotAccepted)
                {
                    // The signer judged the fact itself and will refuse it however often it is
                    // offered. It is set aside, not removed: it stays in the queue, is looked at
                    // once a day so that it is seen and not lost, and blocks nothing after it.
                    fact.NextAttemptAt = now + TimeSpan.FromDays(1);
                    logger.LogError("The signer refused the {Type} fact {Id} for its journal as not acceptable ({Message}). It is set aside in the queue and offered again once a day; the facts after it go on. Attempts so far: {Attempts}.",
                        RecordType.Name((ushort)fact.Type), fact.Id, ex.Message, fact.Attempts);
                    continue;
                }

                fact.NextAttemptAt = now + backoff;
                if (SignerFactWaves.SubjectOf(fact) is { } refused)
                    heldUntil[refused] = fact.NextAttemptAt.Value;
                if (ex.Reason is SigningRefusalReason.OperationUnsupported or SigningRefusalReason.JournalUnavailable or SigningRefusalReason.SignerUnavailable or SigningRefusalReason.SignerLocked)
                {
                    // The signer as a whole cannot take facts now: the rest of the batch waits with this one.
                    if (!stopped)
                        logger.LogDebug("The signer did not take a fact for its journal ({Reason}: {Message}); {Count} fact(s) stay queued.", ex.Reason, ex.Message, due.Count);
                    stopped = true;
                    continue;
                }
                logger.LogWarning("The signer did not take the {Type} fact {Id} for its journal ({Reason}: {Message}); it stays queued.",
                    RecordType.Name((ushort)fact.Type), fact.Id, ex.Reason, ex.Message);
            }
        }
        if (stopped)
        {
            for (; index < due.Count; index++)
            {
                var wait = now + TimeSpan.FromSeconds(5);
                due[index].NextAttemptAt = SignerFactWaves.SubjectOf(due[index]) is { } subject && heldUntil.TryGetValue(subject, out var until) && until > wait ? until : wait;
            }
        }

        db.SuppressSignerFacts = true;
        await db.SaveChangesAsync(cancellationToken);
        if (transaction != null)
            await transaction.CommitAsync(cancellationToken);
        return due.Count;
    }
}
