using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services.Journal;

/// <summary>
/// How queued facts are offered to the signer, for the drain (<see cref="SignerFactDrain"/>) and
/// for a revocation recorded before its commit (<see cref="JournaledRevocation"/>) alike: in
/// waves, oldest first. The signer flushes its journal once for the records that arrive
/// together, where one fact after another costs a flush each. Order matters only between facts
/// about the same thing (a hold and its release), so a wave holds revocation facts of different
/// serials and nothing else; any other fact, and a second fact about a serial already in the
/// wave, waits for the wave before it to be answered.
/// </summary>
public static class SignerFactWaves
{
    /// <summary>
    /// What a fact is about, for the order in which facts must reach the journal: the CA key
    /// and serial of a revocation or a released hold. Null for every other fact, which is
    /// offered alone, after everything before it.
    /// </summary>
    public static string? SubjectOf(SignerFactEntity fact)
    {
        try
        {
            switch ((ushort)fact.Type)
            {
                case RecordType.Revocation:
                    var revoked = RevocationPayload.Decode(fact.Payload);
                    return Convert.ToHexStringLower(revoked.CaKey) + "/" + Convert.ToHexStringLower(revoked.Serial);
                case RecordType.Unrevocation:
                    var released = UnrevocationPayload.Decode(fact.Payload);
                    return Convert.ToHexStringLower(released.CaKey) + "/" + Convert.ToHexStringLower(released.Serial);
                default:
                    return null;
            }
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>
    /// The next wave of <paramref name="facts"/> from <paramref name="index"/> on, which it moves
    /// past what the wave took and what was passed over. A fact about a subject that
    /// <paramref name="passOver"/> answers true for is passed over: it is in no wave.
    /// </summary>
    /// <param name="facts">The facts in queue order.</param>
    /// <param name="index">Where the wave begins; on return, where the next one begins.</param>
    /// <param name="passOver">For a fact with a subject, whether to leave it out; null takes every fact.</param>
    /// <returns>The wave; empty only when <paramref name="index"/> reached the end.</returns>
    public static List<SignerFactEntity> NextWave(IReadOnlyList<SignerFactEntity> facts, ref int index, Func<SignerFactEntity, string, bool>? passOver = null)
    {
        var wave = new List<SignerFactEntity>();
        var subjects = new HashSet<string>(StringComparer.Ordinal);
        while (index < facts.Count)
        {
            var subject = SubjectOf(facts[index]);
            if (subject != null && passOver != null && passOver(facts[index], subject))
            {
                index++;
                continue;
            }
            if (wave.Count > 0 && (subject == null || !subjects.Add(subject)))
                break;
            if (subject != null)
                subjects.Add(subject);
            wave.Add(facts[index++]);
            if (subject == null)
                break;
        }
        return wave;
    }

    /// <summary>
    /// Offers every fact of <paramref name="wave"/> to the signer at once and returns, for each in
    /// order, null when the signer took it and the failure when it did not. Only cancellation of
    /// <paramref name="cancellationToken"/> is thrown.
    /// </summary>
    public static async Task<Exception?[]> OfferAsync(ISigningService signer, IReadOnlyList<SignerFactEntity> wave, SigningContext context, CancellationToken cancellationToken)
    {
        var offered = wave.Select(async fact =>
        {
            try
            {
                await signer.RecordFactAsync((ushort)fact.Type, fact.Payload, context, cancellationToken);
                return (Exception?)null;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                return ex;
            }
        }).ToList();
        return await Task.WhenAll(offered);
    }
}
