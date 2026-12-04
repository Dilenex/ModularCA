using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services;

/// <summary>A stored key a pass left as it was, and what the signer said of it.</summary>
/// <param name="Stored">The row.</param>
/// <param name="Reason">The signer's refusal reason, or <see cref="StoredKeyRewrapReport.Failed"/> when the call failed outright.</param>
/// <param name="Detail">The signer's sentence. It names rows and serials, never anything of a key.</param>
public sealed record StoredKeyLeft(StoredKeyRef Stored, string Reason, string Detail);

/// <summary>What one pass of <see cref="StoredKeyRewrap"/> did and what it left.</summary>
/// <param name="Rewrapped">Stored keys moved off RSA-OAEP onto the passphrase-derived wrap.</param>
/// <param name="Confirmed">Stored keys that were already on the passphrase-derived wrap and are now marked so.</param>
/// <param name="Left">How many stored keys the signer refused, by its refusal reason (or <see cref="StoredKeyRewrapReport.Failed"/>).</param>
/// <param name="Examples">The first few of the keys left, with the signer's sentence for each.</param>
/// <param name="AwaitingCertificates">Certificate rows that still hold a stored key with no wrap marker after the pass.</param>
/// <param name="AwaitingRequests">Request rows that still do.</param>
/// <param name="AwaitingRsaWrapped">Of those rows, the ones whose wrapping CA key is RSA: still wrapped with RSA-OAEP.</param>
/// <param name="AwaitingWrapNotKnown">Of those rows, the ones whose wrapping CA cannot be read from the database, so their wrap is not known.</param>
/// <param name="WaitingOnSigner">The pass stopped, or did not begin, because the signer is locked or out of reach; it is run again.</param>
/// <param name="SignerState">Why the pass waits on the signer, as a sentence; null otherwise.</param>
/// <param name="HeldByAnotherNode">Another process of this instance is running the pass; this one touched nothing.</param>
/// <param name="StoppedEarly">The signer answered "unsupported" for every key of a whole batch, so the rest were not offered to it.</param>
public sealed record StoredKeyRewrapReport(
    int Rewrapped,
    int Confirmed,
    IReadOnlyDictionary<string, int> Left,
    IReadOnlyList<StoredKeyLeft> Examples,
    int AwaitingCertificates,
    int AwaitingRequests,
    int AwaitingRsaWrapped,
    int AwaitingWrapNotKnown,
    bool WaitingOnSigner = false,
    string? SignerState = null,
    bool HeldByAnotherNode = false,
    bool StoppedEarly = false)
{
    /// <summary>The <see cref="Left"/> entry for a key whose call failed without the signer refusing it.</summary>
    public const string Failed = "Failed";

    /// <summary>A pass that found nothing to do.</summary>
    public static StoredKeyRewrapReport Nothing { get; } =
        new(0, 0, new Dictionary<string, int>(), [], 0, 0, 0, 0);

    /// <summary>Stored keys the signer was asked about in this pass.</summary>
    public int Examined => Rewrapped + Confirmed + Left.Values.Sum();

    /// <summary>Rows that still hold a stored key with no wrap marker after the pass.</summary>
    public int Awaiting => AwaitingCertificates + AwaitingRequests;

    /// <summary>Whether the pass has to be run again without waiting for the next start.</summary>
    public bool RunAgain => WaitingOnSigner || HeldByAnotherNode;
}

/// <summary>The stored keys that hold no wrap marker, as <see cref="StoredKeyRewrap.CountAwaitingAsync"/> counts them.</summary>
/// <param name="Certificates">Certificate rows that hold a stored key with no wrap marker.</param>
/// <param name="Requests">Request rows that do.</param>
/// <param name="RsaWrapped">Of those rows, the ones whose wrapping CA key is RSA: still wrapped with RSA-OAEP.</param>
/// <param name="WrapNotKnown">Of those rows, the ones whose wrapping CA cannot be read from the database.</param>
public sealed record StoredKeysAwaiting(int Certificates, int Requests, int RsaWrapped, int WrapNotKnown)
{
    /// <summary>Rows that hold a stored key with no wrap marker.</summary>
    public int Total => Certificates + Requests;
}

/// <summary>
/// The start-time re-wrap of stored end-entity keys: private keys a version up to 0.2.0
/// generated for a request and kept, wrapped, on the request and certificate rows. Under an RSA
/// CA their AES key was wrapped with RSA-OAEP, which opens with the CA's private key alone.
/// This finds every row whose stored key has no wrap marker and asks the signer to move it to
/// the passphrase-derived wrap (<see cref="ISigningService.RewrapStoredKeyAsync"/>). It runs in
/// the control role and holds no key: the signer reads and writes each row.
/// </summary>
/// <remarks>
/// <para>
/// It runs at every start, because a restore of an older backup brings unmarked rows back. On
/// an install with none, which is nearly every install, a pass is two indexed questions that
/// find nothing. Rows are taken in batches by id and each row is its own unit of work at the
/// signer, so a pass that stops anywhere is resumed by the next: what was moved is marked, and
/// what was not is still found.
/// </para>
/// <para>
/// A key the signer refuses (its CA key is gone or on a PKCS#11 token, the row is corrupt or
/// does not hold an end-entity key) is left exactly as it is, counted and reported, and stops
/// neither the other keys nor the start. A locked or unreachable signer stops the pass, which
/// is run again when the signer answers. Two processes do not run the pass at once: a
/// PostgreSQL advisory lock is taken for its length, and the signer's own write is conditional
/// on the row still holding the wrap it read, so a row is never written twice.
/// </para>
/// </remarks>
public sealed class StoredKeyRewrap
{
    /// <summary>The caller identity the pass asks the signer under.</summary>
    public const string SignerCaller = "stored-key-rewrap";

    /// <summary>How many rows a batch reads.</summary>
    public const int DefaultBatchSize = 200;

    /// <summary>How many of the keys left a report carries as examples.</summary>
    public const int MaxExamples = 10;

    /// <summary>The first integer of the advisory lock: the ASCII bytes of "MCAW".</summary>
    public const int LockClass = StartupPassLock.LockClass;

    /// <summary>The second integer of the advisory lock.</summary>
    public const int LockKey = 1;

    private readonly ModularCADbContext _db;
    private readonly ISigningService _signer;
    private readonly IAuditService _audit;
    private readonly ILogger<StoredKeyRewrap> _logger;
    private readonly int _batchSize;

    /// <summary>Creates the pass over the application database, the signer and the audit.</summary>
    /// <param name="db">The application database, in a scope of the pass's own.</param>
    /// <param name="signer">The signer that re-wraps.</param>
    /// <param name="audit">Where a pass that looked at any row is recorded.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="batchSize">How many rows a batch reads.</param>
    public StoredKeyRewrap(ModularCADbContext db, ISigningService signer, IAuditService audit, ILogger<StoredKeyRewrap> logger, int batchSize = DefaultBatchSize)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(batchSize, 1);
        _db = db;
        _signer = signer;
        _audit = audit;
        _logger = logger;
        _batchSize = batchSize;
    }

    /// <summary>The certificate rows that hold a stored key with no wrap marker.</summary>
    public static IQueryable<CertificateEntity> Awaiting(IQueryable<CertificateEntity> rows)
        => rows.Where(c => c.EncryptedAesForPrivateKey != null && c.PrivateKeyWrap == null);

    /// <summary>The request rows that hold a stored key with no wrap marker.</summary>
    public static IQueryable<CertRequestEntity> Awaiting(IQueryable<CertRequestEntity> rows)
        => rows.Where(r => r.EncryptedAesForPrivateKey != null && r.PrivateKeyWrap == null);

    /// <summary>
    /// Runs one pass and returns what it did. Nothing here throws for a key that cannot be
    /// re-wrapped; the report carries it. A pass that looked at a row is logged and audited.
    /// </summary>
    public async Task<StoredKeyRewrapReport> RunAsync(CancellationToken cancellationToken = default)
    {
        if (!await Awaiting(_db.Certificates.AsNoTracking()).AnyAsync(cancellationToken)
            && !await Awaiting(_db.CertificateRequests.AsNoTracking()).AnyAsync(cancellationToken))
        {
            _logger.LogDebug("Stored keys: none awaits a re-wrap.");
            return StoredKeyRewrapReport.Nothing;
        }

        await using var held = await StartupPassLock.TryTakeAsync(_db, LockKey, cancellationToken);
        if (held == null)
        {
            _logger.LogInformation("Stored keys: another process of this instance is re-wrapping them; this one leaves it to that process.");
            return await ReportAsync(new Tally(), cancellationToken) with { HeldByAnotherNode = true };
        }

        var tally = new Tally();
        SignerHealth health;
        try
        {
            health = await _signer.HealthAsync(cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning("Stored keys: the signer did not report its state ({Error}).", ex.GetType().Name);
            health = SignerHealth.Unreachable();
        }
        if (!health.Unlocked)
            tally.SignerState = health.Backend == SignerHealth.UnreachableBackend ? "the signer cannot be reached" : "the signer is locked";

        if (tally.SignerState == null)
            await PassAsync(StoredKeyHolder.Certificate, tally, cancellationToken);
        if (tally.SignerState == null && !tally.StoppedEarly)
            await PassAsync(StoredKeyHolder.CertificateRequest, tally, cancellationToken);

        var report = await ReportAsync(tally, cancellationToken);
        Log(report);
        await AuditAsync(report);
        return report;
    }

    /// <summary>What a pass counts as it goes.</summary>
    private sealed class Tally
    {
        public int Rewrapped;
        public int Confirmed;
        public readonly Dictionary<string, int> Left = new(StringComparer.Ordinal);
        public readonly List<StoredKeyLeft> Examples = [];
        public string? SignerState;
        public bool StoppedEarly;

        public void Leave(StoredKeyRef stored, string reason, string detail)
        {
            Left[reason] = Left.GetValueOrDefault(reason) + 1;
            if (Examples.Count < MaxExamples)
                Examples.Add(new StoredKeyLeft(stored, reason, detail));
        }
    }

    /// <summary>
    /// Offers every unmarked row of one table to the signer, a batch at a time in id order. A
    /// row the signer moves or marks leaves the set; a row it refuses stays in it and is passed
    /// by the id it was read at, so the pass ends.
    /// </summary>
    private async Task PassAsync(StoredKeyHolder holder, Tally tally, CancellationToken cancellationToken)
    {
        var context = new SigningContext(SignerCaller, SigningPurpose.StoredKeyRewrap, null, null);
        Guid? after = null;
        while (true)
        {
            var batch = await NextAsync(holder, after, cancellationToken);
            if (batch.Count == 0)
                return;
            after = batch[^1];

            var done = 0;
            var unsupported = 0;
            foreach (var id in batch)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var stored = new StoredKeyRef(holder, id);
                try
                {
                    switch (await _signer.RewrapStoredKeyAsync(stored, context, cancellationToken))
                    {
                        case StoredKeyRewrapOutcome.Rewrapped: tally.Rewrapped++; break;
                        case StoredKeyRewrapOutcome.Confirmed: tally.Confirmed++; break;
                    }
                    done++;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (SigningRefusedException ex) when (ex.Reason is SigningRefusalReason.SignerLocked or SigningRefusalReason.SignerUnavailable)
                {
                    tally.SignerState = ex.Reason == SigningRefusalReason.SignerLocked ? "the signer is locked" : "the signer cannot be reached";
                    return;
                }
                catch (SigningRefusedException ex)
                {
                    if (ex.Reason == SigningRefusalReason.OperationUnsupported)
                        unsupported++;
                    tally.Leave(stored, ex.Reason.ToString(), ex.Message);
                }
                catch (Exception ex)
                {
                    _logger.LogError("Stored keys: the re-wrap of {Stored} failed with {Error}; the row was left as it is.", stored, ex.GetType().Name);
                    tally.Leave(stored, StoredKeyRewrapReport.Failed, $"The call failed ({ex.GetType().Name}).");
                }
            }

            if (batch.Count < _batchSize)
                return;
            if (done == 0 && unsupported == batch.Count)
            {
                tally.StoppedEarly = true;
                return;
            }
        }
    }

    private async Task<List<Guid>> NextAsync(StoredKeyHolder holder, Guid? after, CancellationToken cancellationToken)
    {
        if (holder == StoredKeyHolder.Certificate)
        {
            var rows = Awaiting(_db.Certificates.AsNoTracking());
            if (after is Guid last)
                rows = rows.Where(c => c.CertificateId.CompareTo(last) > 0);
            return await rows.OrderBy(c => c.CertificateId).Take(_batchSize).Select(c => c.CertificateId).ToListAsync(cancellationToken);
        }

        var requests = Awaiting(_db.CertificateRequests.AsNoTracking());
        if (after is Guid lastRequest)
            requests = requests.Where(r => r.Id.CompareTo(lastRequest) > 0);
        return await requests.OrderBy(r => r.Id).Take(_batchSize).Select(r => r.Id).ToListAsync(cancellationToken);
    }

    /// <summary>
    /// Counts what still awaits the re-wrap, from the database, and sorts it by the wrap each
    /// row has: RSA-OAEP when the CA its row names by serial has an RSA key, not known when the
    /// row names none or one the database does not hold. Two grouped counts over the partial
    /// indexes, and the CA certificates only when a row awaits. The pass reports with it, and
    /// so does the post-quantum readiness report.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public static async Task<StoredKeysAwaiting> CountAwaitingAsync(ModularCADbContext db, CancellationToken cancellationToken = default)
    {
        var certificates = await Awaiting(db.Certificates.AsNoTracking())
            .GroupBy(c => c.EncryptionCertSerialNumber).Select(g => new { Serial = g.Key, Count = g.Count() }).ToListAsync(cancellationToken);
        var requests = await Awaiting(db.CertificateRequests.AsNoTracking())
            .GroupBy(r => r.EncryptionCertSerialNumber).Select(g => new { Serial = g.Key, Count = g.Count() }).ToListAsync(cancellationToken);

        var rsa = 0;
        var notKnown = 0;
        var bySerial = certificates.Concat(requests).ToList();
        if (bySerial.Count > 0)
        {
            var wrappers = await WrappingCaKeysAsync(db, cancellationToken);
            foreach (var group in bySerial)
            {
                var isRsa = string.IsNullOrEmpty(group.Serial) ? null
                    : wrappers.GetValueOrDefault(CertificateUtil.NormalizeSerialForLookup(group.Serial));
                if (isRsa == null) notKnown += group.Count;
                else if (isRsa.Value) rsa += group.Count;
            }
        }

        return new StoredKeysAwaiting(certificates.Sum(g => g.Count), requests.Sum(g => g.Count), rsa, notKnown);
    }

    private async Task<StoredKeyRewrapReport> ReportAsync(Tally tally, CancellationToken cancellationToken)
    {
        var awaiting = await CountAwaitingAsync(_db, cancellationToken);
        return new StoredKeyRewrapReport(tally.Rewrapped, tally.Confirmed, tally.Left, tally.Examples,
            awaiting.Certificates, awaiting.Requests, awaiting.RsaWrapped, awaiting.WrapNotKnown,
            WaitingOnSigner: tally.SignerState != null, SignerState: tally.SignerState, StoppedEarly: tally.StoppedEarly);
    }

    /// <summary>
    /// Whether the key of each CA certificate in the database is RSA, by serial. A serial two CA
    /// certificates share with keys of different kinds is left out: the wrap under it is not known.
    /// </summary>
    private static async Task<Dictionary<string, bool?>> WrappingCaKeysAsync(ModularCADbContext db, CancellationToken cancellationToken)
    {
        var rows = await db.Certificates.AsNoTracking().Where(c => c.IsCA)
            .Select(c => new { c.RawCertificate, c.Pem }).ToListAsync(cancellationToken);
        var result = new Dictionary<string, bool?>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            try
            {
                var certificate = row.RawCertificate is { Length: > 0 } ? new X509Certificate(row.RawCertificate)
                    : string.IsNullOrWhiteSpace(row.Pem) ? null : CertificateUtil.ParseFromPem(row.Pem);
                if (certificate == null)
                    continue;
                var serial = CertificateUtil.FormatSerialNumber(certificate.SerialNumber);
                var isRsa = KeyCodec.PublicKeyOf(certificate) is RsaKeyParameters;
                result[serial] = result.TryGetValue(serial, out var known) && known != isRsa ? null : isRsa;
            }
            catch (Exception)
            {
                // A CA row that does not parse names no wrapping key.
            }
        }
        return result;
    }

    private void Log(StoredKeyRewrapReport report)
    {
        if (report.Examined > 0)
            _logger.LogInformation(
                "Stored keys: {Rewrapped} moved off RSA-OAEP to the passphrase-derived wrap, {Confirmed} already on it and now marked, {Left} left as they are.",
                report.Rewrapped, report.Confirmed, report.Left.Values.Sum());

        foreach (var (reason, count) in report.Left.OrderBy(l => l.Key, StringComparer.Ordinal))
        {
            var first = report.Examples.FirstOrDefault(e => e.Reason == reason);
            _logger.LogWarning("Stored keys: {Count} left as they are because {Why}. The first: {Stored}: {Detail}",
                count, Why(reason), first?.Stored.ToString() ?? "(not kept)", first?.Detail ?? string.Empty);
        }

        if (report.StoppedEarly)
            _logger.LogWarning("Stored keys: the signer answered \"unsupported\" for every key of a batch of {Batch}, so the rest were not offered to it in this pass.", _batchSize);
        if (report.WaitingOnSigner)
            _logger.LogWarning("Stored keys: {Awaiting} stored key(s) await the re-wrap and {SignerState}; the pass runs again when it answers.",
                report.Awaiting, report.SignerState);

        if (report.Awaiting > 0)
            _logger.LogWarning(
                "Stored keys: {Awaiting} stored key(s) are not on the passphrase-derived wrap ({Certificates} on certificates, {Requests} on requests): "
                + "{Rsa} still wrapped with RSA-OAEP, which opens with the CA's private key alone, and {NotKnown} under a CA the database does not name.",
                report.Awaiting, report.AwaitingCertificates, report.AwaitingRequests, report.AwaitingRsaWrapped, report.AwaitingWrapNotKnown);
        else if (report.Examined > 0)
            _logger.LogInformation("Stored keys: every stored key is on the passphrase-derived wrap.");
    }

    /// <summary>Why the signer left a key, for the log, from its refusal reason.</summary>
    public static string Why(string reason) => reason switch
    {
        nameof(SigningRefusalReason.UnknownKey) => "the CA that wrapped them is not one the signer holds a key for",
        nameof(SigningRefusalReason.OperationUnsupported) =>
            "the signer cannot unwrap them (the CA key is on a PKCS#11 token, the signer has no key-wrapping passphrase, or the signer predates the re-wrap)",
        nameof(SigningRefusalReason.IntegrityFailure) => "the stored key is incomplete or does not open",
        nameof(SigningRefusalReason.PurposeNotPermitted) => "the row does not hold an end-entity key",
        StoredKeyRewrapReport.Failed => "the call to the signer failed",
        _ => $"the signer refused ({reason})",
    };

    private async Task AuditAsync(StoredKeyRewrapReport report)
    {
        if (report.Examined == 0)
            return;
        try
        {
            await _audit.LogAsync(AuditActionType.StoredKeyRewrapRun, null, "system", "StoredKeys", null,
                new
                {
                    report.Rewrapped,
                    report.Confirmed,
                    Left = report.Left,
                    report.AwaitingCertificates,
                    report.AwaitingRequests,
                    report.AwaitingRsaWrapped,
                    report.AwaitingWrapNotKnown,
                    report.StoppedEarly,
                    report.WaitingOnSigner,
                    Wrap = StoredKeyWrap.Passphrase,
                });
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Stored keys: the audit entry for the re-wrap pass could not be written ({Error}).", ex.GetType().Name);
        }
    }
}
