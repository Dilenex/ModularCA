using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services;

/// <summary>
/// Fills <see cref="CertificateEntity.SubjectPublicKeySha256"/>, and the component rows of a
/// composite key (<see cref="CertificateKeyComponentEntity"/>), on certificate rows saved before
/// the fingerprint was recorded. Every row saved since gets them when it is saved.
/// </summary>
/// <remarks>
/// The revoked rows are filled first, since the compromised-key check parses those while they are
/// unfilled; then the rest. A batch reads the next <c>batchSize</c> rows whose fingerprint is NULL, in certificate id order
/// after the last one it read, parses each, adds a composite key's component rows (a row another
/// node added first is a unique violation, ignored), then writes the fingerprint with an UPDATE of
/// that row alone that only applies while it is still NULL: a stop between the two leaves the row
/// NULL, so it is read again. It holds no lock beyond each row's
/// update and runs no transaction across rows, so issuance and revocation go on while it works.
/// A row whose certificate cannot be read, or that has none, gets
/// <see cref="KeyFingerprint.Unreadable"/>, so it is not read again. Idempotent: a row filled by
/// another node, or saved meanwhile, is left as it is; it resumes from the first NULL row after a
/// restart. Until a row is filled the compromised-key check parses it
/// (<see cref="CompromisedKeyGuard"/>), so the check is right throughout.
/// </remarks>
public static class KeyFingerprintBackfill
{
    /// <summary>What one batch did.</summary>
    /// <param name="Read">Rows read.</param>
    /// <param name="Filled">Rows given a fingerprint.</param>
    /// <param name="Unreadable">Rows marked unreadable.</param>
    /// <param name="Last">The last certificate id read, where the next batch starts after; null when none was read.</param>
    public sealed record Batch(int Read, int Filled, int Unreadable, Guid? Last);

    /// <summary>Fills the next batch of rows after <paramref name="after"/>; see the class remarks.</summary>
    /// <param name="db">The database.</param>
    /// <param name="after">The last certificate id a previous batch read, or null to start from the first.</param>
    /// <param name="batchSize">The most rows to read.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="revokedOnly">Only revoked rows: the ones the compromised-key check parses while they are unfilled, filled first.</param>
    public static async Task<Batch> RunBatchAsync(ModularCADbContext db, Guid? after, int batchSize = 500, CancellationToken ct = default, bool revokedOnly = false)
    {
        var query = db.Certificates.AsNoTracking().Where(c => c.SubjectPublicKeySha256 == null);
        if (revokedOnly)
            query = query.Where(c => c.Revoked);
        if (after is Guid last)
            query = query.Where(c => c.CertificateId.CompareTo(last) > 0);
        var rows = await query.OrderBy(c => c.CertificateId).Take(batchSize)
            .Select(c => new { c.CertificateId, c.RawCertificate, c.Pem })
            .ToListAsync(ct);
        int filled = 0, unreadable = 0;
        foreach (var row in rows)
        {
            var stored = KeyFingerprint.TryOfStored(row.RawCertificate, row.Pem);
            // Components first: a stop between the two leaves the fingerprint NULL, so the row is
            // read again and its components are already there.
            if (stored is { Components.Count: > 0 })
                await AddComponentsAsync(db, row.CertificateId, stored.Value.Components, ct);
            if (!await SetAsync(db, row.CertificateId, stored?.Key ?? KeyFingerprint.Unreadable, ct))
                continue;
            if (stored == null)
                unreadable++;
            else
                filled++;
        }
        return new Batch(rows.Count, filled, unreadable, rows.Count == 0 ? null : rows[^1].CertificateId);
    }

    /// <summary>
    /// The smallest stored certificate a composite key fits in: the smallest composite public key
    /// (ML-DSA-44 with Ed25519) is over 1,340 bytes, so a smaller DER, or a PEM under 1,700
    /// characters, holds no composite key. It narrows <see cref="RunRepairBatchAsync"/> to the
    /// rows worth reading.
    /// </summary>
    internal const int CompositeMinimumDer = 1300;

    /// <summary>The PEM length that matches <see cref="CompositeMinimumDer"/>.</summary>
    internal const int CompositeMinimumPem = 1700;

    /// <summary>
    /// Repairs the next batch of filled rows after <paramref name="after"/> that could hold a
    /// composite key (<see cref="CompositeMinimumDer"/>) and have no component rows: each is read,
    /// and a composite's components are added. A row saved before the components were written in
    /// one step with its fingerprint may lack them.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="after">The last certificate id a previous batch read, or null to start from the first.</param>
    /// <param name="batchSize">The most rows to read.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>How many rows were read, how many got components, and the last id read.</returns>
    public static async Task<(int Read, int Repaired, Guid? Last)> RunRepairBatchAsync(ModularCADbContext db, Guid? after, int batchSize = 200, CancellationToken ct = default)
    {
        var unreadable = KeyFingerprint.Unreadable;
        var query = db.Certificates.AsNoTracking()
            .Where(c => c.SubjectPublicKeySha256 != null && c.SubjectPublicKeySha256 != unreadable
                && ((c.RawCertificate != null && c.RawCertificate.Length >= CompositeMinimumDer)
                    || ((c.RawCertificate == null || c.RawCertificate.Length == 0) && c.Pem.Length >= CompositeMinimumPem))
                && !db.CertificateKeyComponents.Any(k => k.CertificateId == c.CertificateId));
        if (after is Guid last)
            query = query.Where(c => c.CertificateId.CompareTo(last) > 0);
        var rows = await query.OrderBy(c => c.CertificateId).Take(batchSize)
            .Select(c => new { c.CertificateId, c.RawCertificate, c.Pem })
            .ToListAsync(ct);
        var repaired = 0;
        foreach (var row in rows)
        {
            if (KeyFingerprint.TryOfStored(row.RawCertificate, row.Pem) is not { Components.Count: > 0 } stored)
                continue;
            await AddComponentsAsync(db, row.CertificateId, stored.Components, ct);
            repaired++;
        }
        return (rows.Count, repaired, rows.Count == 0 ? null : rows[^1].CertificateId);
    }

    /// <summary>Runs <see cref="RunRepairBatchAsync"/> to the end; returns how many rows got components.</summary>
    /// <param name="db">The database.</param>
    /// <param name="batchSize">The most rows per batch.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<int> RepairAsync(ModularCADbContext db, int batchSize = 200, CancellationToken ct = default)
    {
        var repaired = 0;
        Guid? after = null;
        while (true)
        {
            var batch = await RunRepairBatchAsync(db, after, batchSize, ct);
            repaired += batch.Repaired;
            if (batch.Last == null || batch.Read < batchSize)
                return repaired;
            after = batch.Last;
        }
    }

    /// <summary>
    /// Runs batches over the revoked rows, then over the rest, until no NULL row is left after the
    /// last one read, and returns the totals.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="batchSize">The most rows per batch.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<(int Filled, int Unreadable)> RunAsync(ModularCADbContext db, int batchSize = 500, CancellationToken ct = default)
    {
        int filled = 0, unreadable = 0;
        foreach (var revokedOnly in new[] { true, false })
        {
            Guid? after = null;
            while (true)
            {
                var batch = await RunBatchAsync(db, after, batchSize, ct, revokedOnly);
                filled += batch.Filled;
                unreadable += batch.Unreadable;
                if (batch.Last == null || batch.Read < batchSize)
                    break;
                after = batch.Last;
            }
        }
        return (filled, unreadable);
    }

    /// <summary>Writes <paramref name="fingerprint"/> on the row while it is still NULL; whether it did.</summary>
    private static async Task<bool> SetAsync(ModularCADbContext db, Guid id, byte[] fingerprint, CancellationToken ct)
    {
        var target = db.Certificates.Where(c => c.CertificateId == id && c.SubjectPublicKeySha256 == null);
        if (db.Database.IsRelational())
            return await target.ExecuteUpdateAsync(s => s.SetProperty(c => c.SubjectPublicKeySha256, fingerprint), ct) == 1;
        var row = await target.FirstOrDefaultAsync(ct);
        if (row == null)
            return false;
        row.SubjectPublicKeySha256 = fingerprint;
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
        return true;
    }

    /// <summary>Adds the component rows of a composite key that are not there yet.</summary>
    private static async Task AddComponentsAsync(ModularCADbContext db, Guid id, IReadOnlyList<byte[]> components, CancellationToken ct)
    {
        var existing = await db.CertificateKeyComponents.AsNoTracking().Where(k => k.CertificateId == id).Select(k => k.KeySha256).ToListAsync(ct);
        var added = false;
        foreach (var component in components)
        {
            if (existing.Any(e => e.AsSpan().SequenceEqual(component)))
                continue;
            db.CertificateKeyComponents.Add(new CertificateKeyComponentEntity { CertificateId = id, KeySha256 = component });
            added = true;
        }
        if (!added)
            return;
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
        {
            // Another node added them first.
        }
        finally
        {
            db.ChangeTracker.Clear();
        }
    }
}

/// <summary>
/// Runs <see cref="KeyFingerprintBackfill"/> in the background after the node has started, as
/// <see cref="CaCertificateHistoryService"/> records the CA history: one batch at a time with a
/// short pause between batches, the revoked rows first, nothing while the instance is in DR mode
/// (it looks again every <see cref="Interval"/>), and again after a failure, with a warning once
/// <see cref="FailuresBeforeWarning"/> batches in a row have failed. Once no unfilled row is left
/// it repairs, once, the filled composite rows that lack their components
/// (<see cref="KeyFingerprintBackfill.RunRepairBatchAsync"/>), then looks for unfilled rows again
/// every <see cref="Recheck"/>: a node of an older version still saves rows without a
/// fingerprint. Each look is one indexed query when nothing is left.
/// </summary>
public sealed class KeyFingerprintBackfillService(IServiceScopeFactory scopes, IInstanceModeGate modeGate,
    ILogger<KeyFingerprintBackfillService> logger) : BackgroundService
{
    /// <summary>How long it waits before it looks at the mode again, or tries again after a failure.</summary>
    public static TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>The pause between two batches, so the backfill never takes the database for itself.</summary>
    public static TimeSpan Pause { get; set; } = TimeSpan.FromMilliseconds(200);

    /// <summary>How long it waits, once nothing is left, before it looks for unfilled rows again.</summary>
    public static TimeSpan Recheck { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>How many batches in a row fail before the failure is logged as a warning.</summary>
    public const int FailuresBeforeWarning = 5;

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        var repaired = false;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var done = await FillAsync(stoppingToken);
                if (done && !repaired)
                    repaired = await RepairAsync(stoppingToken);
                await Task.Delay(done ? Recheck : Interval, stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Stopping; the next start resumes from the first unfilled row.
        }
    }

    /// <summary>
    /// Fills unfilled rows, the revoked ones first, until none is left (true) or a batch fails
    /// (false, to be tried again after <see cref="Interval"/>).
    /// </summary>
    private async Task<bool> FillAsync(CancellationToken stoppingToken)
    {
        Guid? after = null;
        var revokedOnly = true;
        int filled = 0, unreadable = 0, failures = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            if (!InstanceModeGate.Allows(modeGate.Current.Mode, ModeOperation.Fact))
            {
                await Task.Delay(Interval, stoppingToken);
                continue;
            }
            KeyFingerprintBackfill.Batch batch;
            try
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
                batch = await KeyFingerprintBackfill.RunBatchAsync(db, after, 500, stoppingToken, revokedOnly);
                failures = 0;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failures++;
                if (failures == FailuresBeforeWarning)
                    logger.LogWarning(ex, "The key fingerprint backfill has failed {Count} batches in a row; it keeps trying every {Interval}.", failures, Interval);
                else
                    logger.LogDebug(ex, "The key fingerprint backfill could not run a batch yet.");
                await Task.Delay(Interval, stoppingToken);
                continue;
            }
            filled += batch.Filled;
            unreadable += batch.Unreadable;
            if (batch.Last == null && revokedOnly)
            {
                revokedOnly = false;
                after = null;
                continue;
            }
            if (batch.Last == null)
            {
                if (filled + unreadable > 0)
                    logger.LogInformation("Recorded the key fingerprint of {Filled} certificate(s); {Unreadable} could not be read.", filled, unreadable);
                return true;
            }
            after = batch.Last;
            await Task.Delay(Pause, stoppingToken);
        }
        return false;
    }

    /// <summary>Runs the repair pass to the end; false when a batch failed or the instance left the mode that writes facts, to be tried again later.</summary>
    private async Task<bool> RepairAsync(CancellationToken stoppingToken)
    {
        Guid? after = null;
        var repaired = 0;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                if (!InstanceModeGate.Allows(modeGate.Current.Mode, ModeOperation.Fact))
                    return false;
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
                var batch = await KeyFingerprintBackfill.RunRepairBatchAsync(db, after, 200, stoppingToken);
                repaired += batch.Repaired;
                if (batch.Last == null)
                    break;
                after = batch.Last;
                await Task.Delay(Pause, stoppingToken);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "The repair of composite key components stopped; it runs again later.");
            return false;
        }
        if (repaired > 0)
            logger.LogInformation("Recorded the components of {Count} composite key(s) that lacked them.", repaired);
        return true;
    }
}
