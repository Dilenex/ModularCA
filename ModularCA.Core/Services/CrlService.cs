using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Scheduler;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using NCrontab;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System.Text;

namespace ModularCA.Core.Services;

/// <summary>
/// Generates and manages full and delta CRLs using BouncyCastle, storing them in the database.
/// </summary>
/// <remarks>
/// Highlights:
/// <list type="bullet">
/// <item>Signing algorithm is derived from the CA's own public key via
/// <see cref="KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey"/>, not from
/// the signature the parent CA produced on the CA cert.</item>
/// <item>All lookups are by <c>CaCertificateId</c> / <c>CertificateId</c> rather than the
/// stringified SubjectDN.</item>
/// <item>Expired certs are no longer included in the CRL — entries with
/// <c>NotAfter &lt; now</c> are excluded per RFC 5280 §3.3.</item>
/// <item>A CRL is valid past the run that replaces it by the schedule's overlap
/// (<see cref="CrlValidity"/>), so there is always a current one.</item>
/// <item>Per-CA monotonic CRL number counter stored on <see cref="CrlConfigurationEntity.LastCrlNumber"/>
/// and incremented under <c>SELECT ... FOR UPDATE</c>.</item>
/// <item><see cref="GenerateCrlAsync"/> and <see cref="GenerateDeltaCrlAsync"/> emit an
/// <c>IssuingDistributionPoint</c> extension.</item>
/// <item>Delta <c>removeFromCRL</c> lookup uses a single batched <c>WHERE IN (...)</c> query
/// instead of N individual round-trips.</item>
/// </list>
/// </remarks>
public class CrlService : ICrlService
{
    private readonly ModularCADbContext _dbContext;
    private readonly IKeystoreCertificates _keystore;
    private readonly ILogger<CrlService> _logger;
    private readonly IAuditService _audit;

    /// <summary>
    /// Signs every CRL. The service holds a <see cref="KeyRef"/> to the CA row and a context
    /// naming the CA; the key stays with the signer.
    /// </summary>
    private readonly ISigningService _signer;

    /// <summary>The caller identity CRL generation signs under; the signer audits it with every decision.</summary>
    private const string SignerCaller = nameof(CrlService);

    /// <summary>
    /// Resolves the CA's published CDP URLs — the same ones <c>CertificateBuilderService</c>
    /// stamps into issued certificates — so the CRL's IssuingDistributionPoint can name the
    /// identical distribution point. See <see cref="AddIssuingDistributionPoint"/>.
    /// </summary>
    private readonly ICaServiceUrlService _caServiceUrls;

    /// <summary>
    /// Decrypts the LDAP publisher bind password before the fire-and-forget CRL publish hands it
    /// to a background task — the scoped protector must be used while this scope is still alive.
    /// </summary>
    private readonly ILdapSecretProtector _ldapSecretProtector;

    /// <summary>
    /// The instance's mode. In DR mode no new CRL is signed: both generators throw
    /// <see cref="ModularCA.Shared.Modes.InstanceModeException"/> before anything is read or
    /// signed, and the CRLs already signed go on being served. Null allows everything.
    /// </summary>
    private readonly ModularCA.Shared.Modes.IInstanceModeGate? _modeGate;

    /// <summary>
    /// The merge of revocations from the signer's journal, run for a CA before its CRL is
    /// generated when it has not run yet in this process, and again when the signer refuses a
    /// CRL for leaving out revoked serials. Null where nothing registers one (tests, tools).
    /// </summary>
    private readonly ModularCA.Core.Services.Journal.IJournalRevocationMerge? _merge;

    /// <summary>
    /// Constructs the CRL service. The unused <c>IFeatureFlagService</c> dependency
    /// that was wired in but never referenced has been removed.
    /// Added <see cref="IAuditService"/> so each
    /// successful full or delta CRL generation emits an
    /// <see cref="AuditActionType.CrlGenerated"/> record (distinct from the
    /// scheduler's <c>CrlExported</c> dispatch event).
    /// </summary>
    public CrlService(ModularCADbContext dbContext, IKeystoreCertificates keystore, ILogger<CrlService> logger, IAuditService audit,
        ICaServiceUrlService caServiceUrls, ILdapSecretProtector ldapSecretProtector, ISigningService signer,
        ModularCA.Shared.Modes.IInstanceModeGate? modeGate = null,
        ModularCA.Core.Services.Journal.IJournalRevocationMerge? merge = null)
    {
        _modeGate = modeGate;
        _merge = merge;
        _dbContext = dbContext;
        _keystore = keystore;
        _logger = logger;
        _audit = audit;
        _caServiceUrls = caServiceUrls;
        _ldapSecretProtector = ldapSecretProtector;
        _signer = signer ?? throw new ArgumentNullException(nameof(signer));
    }

    /// <summary>
    /// Generates a new full CRL for the specified CA certificate. Signs with the CA's own
    /// public key algorithm (not the issuer's), excludes expired entries, increments the
    /// monotonic CRL number atomically, and emits the <c>IssuingDistributionPoint</c>
    /// extension when the configuration scopes over a subset. Covers certificates issued under the
    /// CA's current certificate and any superseded certificate of the same CA with the same name and
    /// key (see <see cref="IssuerChainResolver.SameKeyCaCertificateIdsAsync"/>), and the serials
    /// revoked under them with no certificate row (<see cref="RevokedSerialTombstoneEntity"/>),
    /// each until its <c>ListedUntil</c>. Its number is drawn under an advisory lock on the issuer
    /// name (<see cref="LockIssuerAsync"/>), which every key generation of that name shares. Emits an
    /// <see cref="AuditActionType.CrlGenerated"/> audit record after successful persistence,
    /// with <c>IsDelta=false</c> in the details payload.
    /// </summary>
    /// <remarks>
    /// The signer holds a CRL to the newest one in its journal. When it refuses this one because
    /// the number does not rise, the database's counter is behind the journal: a CRL was signed
    /// and its save failed, or the database was taken back. The counters are then raised to
    /// the time-derived floor a restore applies (<see cref="CrlNumberFloor"/>) and the CRL is
    /// generated once more.
    /// <para>
    /// A database that has gone back in time has also lost revocations. Before the CA's first
    /// CRL of this process the merge makes again every revocation the signer's journal holds and
    /// the database lacks (<see cref="ModularCA.Core.Services.Journal.JournalRevocationMerge"/>).
    /// When the signer still refuses the CRL for leaving out revoked serials, the merge runs
    /// once more and the CRL is generated once more, unless the merge could not run (the signer
    /// could not be asked, a write failed, or the instance is in DR mode); a second refusal is
    /// the caller's, and stands in the health answer. The CRL is generated once more also when
    /// the merge made nothing: a revocation that was being committed when the CRL was read, and
    /// that the signer's journal had already recorded, holds the serial by then.
    /// </para>
    /// <para>
    /// A CA certificate with two full schedules (made before a second was refused) is generated
    /// under the one <see cref="CrlScheduleOrder.Preferred"/> puts first, the same one every time;
    /// the number is above the counter of every schedule of that CA certificate, so it never goes
    /// back whichever schedule signed the CRL before. A disabled schedule signs nothing here: the
    /// CRL already stored is returned. Only <see cref="GenerateFinalCrlAsync"/> signs under one.
    /// </para>
    /// </remarks>
    public Task<string> GenerateCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
        => GenerateFullCrlAsync(caCertificateId, final: false, cancellationToken);

    /// <inheritdoc />
    /// <remarks>
    /// The CRL is generated as <see cref="GenerateCrlAsync"/> generates one, with three
    /// differences: its signing context is marked final (<see cref="FinalCrl.Mark"/>), so the
    /// signer holds it to what a key's last CRL must be and records it as final; its nextUpdate is
    /// the latest notAfter among the certificates it lists, or the latest <c>ListedUntil</c> of a
    /// serial revoked without its certificate, whichever is later (the schedule's next run when
    /// it lists nothing); and it is generated even when the key's CRL schedule is disabled.
    /// </remarks>
    public async Task<CrlBlob> GenerateFinalCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
    {
        await GenerateFullCrlAsync(caCertificateId, final: true, cancellationToken);
        _dbContext.ChangeTracker.Clear();
        return await GetLatestCrlRawAsync(caCertificateId, cancellationToken)
            ?? throw new InvalidOperationException($"The final CRL of CA certificate {caCertificateId} was signed and is not on record.");
    }

    /// <summary>The full CRL of <see cref="GenerateCrlAsync"/>, or with <paramref name="final"/> the last CRL of <see cref="GenerateFinalCrlAsync"/>.</summary>
    private async Task<string> GenerateFullCrlAsync(Guid caCertificateId, bool final, CancellationToken cancellationToken)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(_modeGate, ModularCA.Shared.Modes.ModeOperation.Fact, "Signing a new CRL");
        // A CA whose certificate was renewed has one CRL, kept under its current certificate. A
        // caller that names an earlier certificate over the same key (a leaf's issuer row) gets it.
        caCertificateId = await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(_dbContext, caCertificateId, cancellationToken);
        if (_merge != null)
            await _merge.EnsureMergedAsync(caCertificateId, cancellationToken);
        try
        {
            return await GenerateCrlNumberedAsync(caCertificateId, final, cancellationToken);
        }
        catch (SigningRefusedException ex) when (_merge != null && ex.Reason == SigningRefusalReason.CrlNotContinuous && !IsNumberBehindJournal(ex))
        {
            // The signer's journal lists revocations this CRL left out. Make them again, once, and generate again.
            _dbContext.ChangeTracker.Clear();
            var merged = await _merge.MergeForCertificateAsync(caCertificateId, cancellationToken);
            if (merged is null || merged.State is ModularCA.Core.Services.Journal.JournalMergeState.Failed or ModularCA.Core.Services.Journal.JournalMergeState.Pending)
                throw;
            if (merged.Merged > 0)
                _logger.LogWarning("The signer refused a CRL for CA certificate {CaId} because it left out revoked serials; {Count} revocation(s) were restored from the signer's journal and the CRL is generated again.",
                    caCertificateId, merged.Merged);
            else
                _logger.LogInformation("The signer refused a CRL for CA certificate {CaId} because it left out revoked serials; the merge made nothing (a revocation committed meanwhile may hold them) and the CRL is generated again.",
                    caCertificateId);
            return await GenerateCrlNumberedAsync(caCertificateId, final, cancellationToken);
        }
    }

    /// <summary>Generates the CRL, and once more after raising the counters when the signer says its number is behind the journal.</summary>
    private async Task<string> GenerateCrlNumberedAsync(Guid caCertificateId, bool final, CancellationToken cancellationToken)
    {
        try
        {
            return await GenerateCrlOnceAsync(caCertificateId, final, cancellationToken);
        }
        catch (SigningRefusedException ex) when (IsNumberBehindJournal(ex))
        {
            await RaiseNumbersPastJournalAsync(caCertificateId, ex, cancellationToken);
            return await GenerateCrlOnceAsync(caCertificateId, final, cancellationToken);
        }
    }

    /// <summary>Whether the signer refused a CRL because its number does not rise above the one in its journal.</summary>
    internal static bool IsNumberBehindJournal(SigningRefusedException ex)
        => ex.Reason == SigningRefusalReason.CrlNotContinuous && ex.Message.Contains("carries number", StringComparison.Ordinal);

    /// <summary>
    /// Raises every CRL counter to the time-derived floor after the signer said a number was
    /// behind its journal, and forgets what this context tracked of the attempt that was rolled
    /// back, so the second attempt reads the counters as they now are.
    /// </summary>
    private async Task RaiseNumbersPastJournalAsync(Guid caCertificateId, SigningRefusedException refusal, CancellationToken cancellationToken)
    {
        _dbContext.ChangeTracker.Clear();
        var floor = CrlNumberFloor.FloorAt(DateTimeOffset.UtcNow);
        var raised = await CrlNumberFloor.ApplyAsync(_dbContext, floor, cancellationToken);
        _logger.LogWarning(
            "The signer refused a CRL for CA certificate {CaId} because its number is not above the one in the signer's journal ({Refusal}). "
            + "The database's CRL counters were behind; {Count} were raised to {Floor} and the CRL is generated again.",
            caCertificateId, refusal.Message, raised.Count, floor);
    }

    /// <summary>One attempt at the full CRL of <paramref name="caCertificateId"/>; with <paramref name="final"/>, its last CRL (<see cref="GenerateFinalCrlAsync"/>).</summary>
    private async Task<string> GenerateCrlOnceAsync(Guid caCertificateId, bool final, CancellationToken cancellationToken)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(_modeGate, ModularCA.Shared.Modes.ModeOperation.Fact, "Signing a new CRL");
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();

        // Override the default 30s command timeout — CRLs for CAs with
        // large revoked-cert histories can legitimately take several minutes to assemble.
        _dbContext.Database.SetCommandTimeout(TimeSpan.FromMinutes(5));

        var ca = await _dbContext.Certificates
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == caCertificateId, cancellationToken);

        if (ca == null)
            throw new InvalidOperationException($"CA certificate {caCertificateId} not found.");

        var (caPubKey, caKey, signingContext) = await ResolveCaKeyAsync(ca, cancellationToken);
        if (final)
            signingContext = FinalCrl.Mark(signingContext);

        // Look up the config by CaCertificateId — not SubjectDN — and
        // reject disabled configs.
        var crlJob = await CrlScheduleOrder.Preferred(_dbContext.CrlConfigurations
            .Where(j => j.CaCertificateId == caCertificateId && !j.IsDelta))
            .FirstOrDefaultAsync(cancellationToken);

        if (crlJob == null)
            throw new InvalidOperationException($"No CRL configuration exists for CA certificate {caCertificateId}.");

        if (!crlJob.Enabled && !final)
        {
            _logger.LogInformation("CRL config {TaskId} for CA {CaId} is disabled; skipping generation.",
                crlJob.TaskId, caCertificateId);
            var existing = await _dbContext.Crls
                .AsNoTracking()
                .Where(c => c.TaskId == crlJob.TaskId && !c.IsDelta)
                .OrderByDescending(c => c.CrlNumber)
                .FirstOrDefaultAsync(cancellationToken);
            return BuildPem(existing?.RawData) ?? string.Empty;
        }

        var now = DateTime.UtcNow;
        var parsedUpdate = CrontabSchedule.Parse(crlJob.UpdateInterval);
        var nextRun = parsedUpdate.GetNextOccurrence(now);
        var nextUpdate = CrlValidity.NextUpdate(nextRun, crlJob.OverlapPeriod);

        byte[] encoded;
        string pemString;
        long newCrlNumber;
        int revokedCount = 0;

        // Use RepeatableRead + row-level lock on the CrlConfigurations row
        // so two concurrent generators can't issue the same number. A plain
        // `SELECT ... FOR UPDATE` is simple and enough for single-node. HA distributed
        // lock lives in the scheduler. The issuer lock covers the other configurations
        // (another key generation) whose CRLs share this issuer name and so its number sequence.
        var issuerDnString = caPubKey.SubjectDN.ToString();
        await using var issuerLock = await LockIssuerAsync(issuerDnString, cancellationToken);
        using var transaction = await _dbContext.Database.BeginTransactionAsync(
            System.Data.IsolationLevel.RepeatableRead, cancellationToken);
        try
        {
            var lockedCrlJob = await _dbContext.CrlConfigurations
                .FromSqlRaw("""SELECT * FROM "CrlConfigurations" WHERE "TaskId" = {0} FOR UPDATE""", crlJob.TaskId)
                .FirstOrDefaultAsync(cancellationToken)
                ?? crlJob;

            // Persistent per-CA counter. Start from max(existing CRL numbers,
            // LastCrlNumber) so legacy installs where the counter is still 0 don't regress.
            //
            // Scope this by ISSUER, not by TaskId. The unique index is (IssuerName, CrlNumber)
            // and the delta path already allocates across the issuer's whole history so that
            // full and delta share one sequence. Scoping the full path per-config meant that as
            // soon as a separate delta configuration existed, the delta would take number N and
            // the next full CRL — seeing only its own TaskId's rows — would recompute N and hit
            // a duplicate-key violation. That failure is permanent: every subsequent run
            // recomputes the same number, so the CA silently stops publishing CRLs for good.
            var existingMax = await _dbContext.Crls
                .Where(c => c.IssuerName == issuerDnString || c.IssuerName == ca.SubjectDN)
                .Select(c => (long?)c.CrlNumber)
                .MaxAsync(cancellationToken) ?? 0L;
            newCrlNumber = Math.Max(Math.Max(lockedCrlJob.LastCrlNumber, existingMax),
                await CrlScheduleOrder.HighestCounterAsync(_dbContext, caCertificateId, cancellationToken)) + 1;
            lockedCrlJob.LastCrlNumber = newCrlNumber;

            var crlGen = new X509V2CrlGenerator();
            crlGen.SetIssuerDN(caPubKey.SubjectDN);
            crlGen.SetThisUpdate(now);

            // Filter by issuer certificate FK when set, fall back to
            // Issuer-DN match for legacy rows pre-migration. Exclude expired entries per
            // RFC 5280 §3.3.
            var scope = await IssuerChainResolver.SameKeyCaCertificateIdsAsync(_dbContext, caCertificateId, caPubKey, cancellationToken);
            var revokedCerts = await _dbContext.Certificates
                .Where(c => c.Revoked
                    && c.NotAfter > now
                    && ((c.IssuerCertificateId != null && scope.Contains(c.IssuerCertificateId.Value))
                        || (c.IssuerCertificateId == null && c.Issuer == issuerDnString)))
                .AsNoTracking()
                .ToListAsync(cancellationToken);
            revokedCount = revokedCerts.Count;

            var listedSerials = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var cert in revokedCerts)
            {
                var revocationDate = cert.RevocationDate ?? now;
                var reasonCode = GetCrlReasonCode(cert.RevocationReason);
                var extensions = BuildEntryExtensions(cert.RevocationReason, cert.InvalidityDate);
                if (extensions != null)
                    crlGen.AddCrlEntry(new BigInteger(cert.SerialNumber, 16), revocationDate, extensions);
                else
                    crlGen.AddCrlEntry(new BigInteger(cert.SerialNumber, 16), revocationDate, reasonCode);
                listedSerials.Add(CertificateUtil.NormalizeSerialForLookup(cert.SerialNumber));
            }

            // Serials revoked with no certificate row (RevokedSerialService). A tombstone has no
            // notAfter, so it is listed until its own ListedUntil. A serial a certificate row
            // already lists is not listed twice; the two are compared in the stored form, so a
            // row and a tombstone written in different forms are still one serial.
            var tombstones = await _dbContext.RevokedSerialTombstones
                .Where(t => scope.Contains(t.CaCertificateId) && t.ListedUntil > now)
                .AsNoTracking()
                .ToListAsync(cancellationToken);
            foreach (var tombstone in tombstones)
            {
                if (!listedSerials.Add(CertificateUtil.NormalizeSerialForLookup(tombstone.SerialNumber)))
                    continue;
                AddTombstoneEntry(crlGen, tombstone);
                revokedCount++;
            }

            // A key's last CRL stands until the last thing it lists has expired.
            if (final)
            {
                var latest = revokedCerts.Select(c => DateTime.SpecifyKind(c.NotAfter, DateTimeKind.Utc))
                    .Concat(tombstones.Select(t => DateTime.SpecifyKind(t.ListedUntil, DateTimeKind.Utc)))
                    .DefaultIfEmpty(DateTime.MinValue)
                    .Max();
                if (latest > now)
                    nextRun = nextUpdate = latest;
            }
            crlGen.SetNextUpdate(nextUpdate);

            crlGen.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.ValueOf(newCrlNumber)));

            var caPubKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(caPubKey));
            var aki = X509ExtensionUtilities.CreateAuthorityKeyIdentifier(caPubKeyInfo);
            crlGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, aki);

            // IssuingDistributionPoint extension.
            var fullCdp = (await _caServiceUrls.ResolveForCaAsync(ca.CertificateId)).CdpUrls;
            AddIssuingDistributionPoint(crlGen, ca, lockedCrlJob, isDelta: false, fullCdp);

            // Sign with the CA's own public-key algorithm, not the SigAlgName
            // field that reflects how its parent signed this cert.
            var sigAlg = KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(KeyCodec.PublicKeyOf(caPubKey));
            var signer = new SigningServiceSignatureFactory(_signer, caKey, SignatureAlgorithm.FromName(sigAlg), signingContext);
            var crl = crlGen.Generate(signer);
            encoded = crl.GetEncoded();

            pemString = BuildPemString(encoded);

            // === Single source of truth: persist CRL + schedule in one place ===
            var existingCrl = await _dbContext.Crls
                .Where(c => c.TaskId == lockedCrlJob.TaskId && !c.IsDelta)
                .FirstOrDefaultAsync(cancellationToken);

            if (existingCrl != null)
            {
                existingCrl.NextUpdate = nextUpdate;
                existingCrl.RawData = encoded;
                existingCrl.PemData = pemString;
                existingCrl.BaseCrlNumber = null; // full CRLs leave this null
                existingCrl.GeneratedAt = now;
                existingCrl.CrlNumber = newCrlNumber;
                existingCrl.ThisUpdate = now;
                _dbContext.Crls.Update(existingCrl);
            }
            else
            {
                _dbContext.Crls.Add(new CrlEntity
                {
                    CrlNumber = newCrlNumber,
                    IsDelta = false,
                    RawData = encoded,
                    PemData = pemString,
                    BaseCrlNumber = null,
                    GeneratedAt = now,
                    IssuerName = issuerDnString,
                    ThisUpdate = now,
                    NextUpdate = nextUpdate,
                    TaskId = lockedCrlJob.TaskId
                });
            }

            lockedCrlJob.LastUpdatedUtc = now;
            lockedCrlJob.LastGenerated = now;
            lockedCrlJob.NextUpdateUtc = nextRun;
            _dbContext.CrlConfigurations.Update(lockedCrlJob);

            await _dbContext.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }

        // Resolve the CertificateAuthority entity ID for the FK-based LDAP config lookup.
        var caAuthorityId = await _dbContext.CertificateAuthorities
            .Where(ca => ca.CertificateId == caCertificateId)
            .Select(ca => (Guid?)ca.Id)
            .FirstOrDefaultAsync(cancellationToken);

        if (caAuthorityId.HasValue)
            FireAndForgetLdapCrlPublish(encoded, caAuthorityId.Value, caPubKey.SubjectDN.ToString());

        // CRL generation is a security-relevant lifecycle
        // event distinct from the scheduler's CrlExported dispatch. Wrapped so an audit
        // failure cannot mask a successful CRL emission.
        try
        {
            await _audit.LogAsync(
                AuditActionType.CrlGenerated,
                actorUserId: null,
                actorUsername: SchedulerService.AuditActor,
                targetEntityType: "CRL",
                targetEntityId: caCertificateId.ToString(),
                details: new
                {
                    CaCertificateId = caCertificateId,
                    CrlNumber = newCrlNumber,
                    ThisUpdate = now,
                    NextUpdate = nextUpdate,
                    RevokedCount = revokedCount,
                    IsDelta = false,
                    IsFinal = final,
                },
                certificateAuthorityId: caAuthorityId);
        }
        catch (Exception auditEx)
        {
            _logger.LogWarning(auditEx, "Audit emission for CrlGenerated failed for CA {CaId}; CRL was still persisted.", caCertificateId);
        }

        stopwatch.Stop();
        MetricsService.CrlGenerationDuration.Observe(stopwatch.Elapsed.TotalSeconds);
        MetricsService.CrlGenerations.WithLabels(caPubKey.SubjectDN.ToString()).Inc();

        return pemString;
    }

    /// <summary>
    /// Generates a delta CRL against the last full CRL: every unexpired revocation dated after the
    /// base was generated, and every one the base does not list with the same reason whatever its
    /// date (one committed after the base's snapshot, or written with a past date by a restore)
    /// (<see cref="BelongsInDelta"/>), and removeFromCRL for each serial the base lists whose
    /// certificate is no longer revoked.
    /// RFC 5280 §5.2.4 — includes DeltaCRLIndicator and IssuingDistributionPoint extensions.
    /// Scoped like the full CRL: the CA's certificates that share the signing key, and the
    /// tombstones recorded under them. Its base, and
    /// the delta row it replaces, are this CA certificate's own (by configuration, not issuer DN).
    /// Its number is drawn under the issuer-name lock of <see cref="LockIssuerAsync"/>, as a full CRL's is.
    /// Audit findings #26: emits an <see cref="AuditActionType.CrlGenerated"/> audit record
    /// with <c>IsDelta=true</c> in the details payload after successful persistence.
    /// </summary>
    /// <remarks>
    /// As for a full CRL, a number the signer says is behind its journal raises the counters and the
    /// delta is generated once more. When the schedule that carries the delta (the delta schedule,
    /// else the full one) is disabled, nothing is signed and the stored delta is returned.
    /// </remarks>
    public async Task<string> GenerateDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
    {
        // The mode is asked before anything is read, as for a full CRL.
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(_modeGate, ModularCA.Shared.Modes.ModeOperation.Fact, "Signing a new delta CRL");
        caCertificateId = await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(_dbContext, caCertificateId, cancellationToken);
        try
        {
            return await GenerateDeltaCrlOnceAsync(caCertificateId, cancellationToken);
        }
        catch (SigningRefusedException ex) when (IsNumberBehindJournal(ex))
        {
            await RaiseNumbersPastJournalAsync(caCertificateId, ex, cancellationToken);
            return await GenerateDeltaCrlOnceAsync(caCertificateId, cancellationToken);
        }
    }

    private async Task<string> GenerateDeltaCrlOnceAsync(Guid caCertificateId, CancellationToken cancellationToken)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(_modeGate, ModularCA.Shared.Modes.ModeOperation.Fact, "Signing a new delta CRL");
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        _dbContext.Database.SetCommandTimeout(TimeSpan.FromMinutes(5));

        var ca = await _dbContext.Certificates
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == caCertificateId, cancellationToken);

        if (ca == null)
            throw new InvalidOperationException($"CA certificate {caCertificateId} not found.");

        var (caPubKey, caKey, signingContext) = await ResolveCaKeyAsync(ca, cancellationToken);
        var issuerDn = caPubKey.SubjectDN.ToString();

        // Find this CA's latest full CRL — the delta is relative to this. By its configuration's
        // CA certificate, not the issuer DN, which another CA can share.
        var baseFullCrl = await _dbContext.Crls
            .Where(c => !c.IsDelta && c.Task != null && c.Task.CaCertificateId == caCertificateId)
            .OrderByDescending(c => c.CrlNumber)
            .FirstOrDefaultAsync(cancellationToken);

        if (baseFullCrl == null)
            throw new InvalidOperationException("No base full CRL exists. Generate a full CRL first before creating a delta.");

        // By CaCertificateId, not DN.
        var deltaCrlJob = await CrlScheduleOrder.Preferred(_dbContext.CrlConfigurations
            .Where(j => j.CaCertificateId == caCertificateId && j.IsDelta))
            .FirstOrDefaultAsync(cancellationToken);

        var fullCrlJob = await CrlScheduleOrder.Preferred(_dbContext.CrlConfigurations
            .Where(j => j.CaCertificateId == caCertificateId && !j.IsDelta))
            .FirstOrDefaultAsync(cancellationToken);

        if (deltaCrlJob == null && fullCrlJob == null)
            throw new InvalidOperationException("Could not find CRL configuration for delta CRL generation.");

        if ((deltaCrlJob ?? fullCrlJob) is { Enabled: false } off)
        {
            _logger.LogInformation("CRL config {TaskId} for CA {CaId} is disabled; skipping delta generation.", off.TaskId, caCertificateId);
            var stored = await _dbContext.Crls
                .AsNoTracking()
                .Where(c => c.IsDelta && c.Task != null && c.Task.CaCertificateId == caCertificateId)
                .OrderByDescending(c => c.CrlNumber)
                .FirstOrDefaultAsync(cancellationToken);
            return BuildPem(stored?.RawData) ?? string.Empty;
        }

        var now = DateTime.UtcNow;
        DateTime nextRun;

        if (deltaCrlJob != null)
        {
            var own = string.IsNullOrWhiteSpace(deltaCrlJob.DeltaInterval) ? deltaCrlJob.UpdateInterval : deltaCrlJob.DeltaInterval;
            nextRun = string.IsNullOrWhiteSpace(own) ? now.AddHours(1) : CrontabSchedule.Parse(own).GetNextOccurrence(now);
        }
        else if (fullCrlJob != null && !string.IsNullOrWhiteSpace(fullCrlJob.DeltaInterval))
        {
            // This delta is signed with the full CRL, not on an interval of its own, so it has to
            // last until the next full run when that is later.
            var deltaDue = CrontabSchedule.Parse(fullCrlJob.DeltaInterval).GetNextOccurrence(now);
            var fullDue = CrontabSchedule.Parse(fullCrlJob.UpdateInterval).GetNextOccurrence(now);
            nextRun = deltaDue > fullDue ? deltaDue : fullDue;
        }
        else
        {
            nextRun = now.AddHours(1);
        }
        var nextUpdate = CrlValidity.NextUpdate(nextRun, (deltaCrlJob ?? fullCrlJob!).OverlapPeriod);

        byte[] encoded;
        string pemString;
        long newCrlNumber;
        int revokedCount = 0;

        await using var issuerLock = await LockIssuerAsync(issuerDn, cancellationToken);
        using var transaction = await _dbContext.Database.BeginTransactionAsync(
            System.Data.IsolationLevel.RepeatableRead, cancellationToken);
        try
        {
            var counterRow = deltaCrlJob ?? fullCrlJob!;
            var lockedCounter = await _dbContext.CrlConfigurations
                .FromSqlRaw("""SELECT * FROM "CrlConfigurations" WHERE "TaskId" = {0} FOR UPDATE""", counterRow.TaskId)
                .FirstOrDefaultAsync(cancellationToken)
                ?? counterRow;

            var existingMax = await _dbContext.Crls
                .Where(c => c.IssuerName == issuerDn)
                .Select(c => (long?)c.CrlNumber)
                .MaxAsync(cancellationToken) ?? 0L;
            // Per-CA monotonic counter. We use the max across the CA's
            // entire CRL history (full + delta) so full and delta CRLs share one sequence.
            newCrlNumber = Math.Max(Math.Max(lockedCounter.LastCrlNumber, existingMax),
                await CrlScheduleOrder.HighestCounterAsync(_dbContext, caCertificateId, cancellationToken)) + 1;
            lockedCounter.LastCrlNumber = newCrlNumber;

            var crlGen = new X509V2CrlGenerator();
            crlGen.SetIssuerDN(caPubKey.SubjectDN);
            crlGen.SetThisUpdate(now);
            crlGen.SetNextUpdate(nextUpdate);

            // The delta lists every unexpired revocation (RFC 5280 §3.3) dated after its base was
            // generated, as it always has, and also every one its base does not list with the same
            // reason, read from the base CRL itself: the date alone missed a revocation committed
            // after the base's snapshot with an earlier date and one written with a past date
            // (restored from the signer's journal).
            var scope = await IssuerChainResolver.SameKeyCaCertificateIdsAsync(_dbContext, caCertificateId, caPubKey, cancellationToken);
            var baseFullCrlObj = new X509CrlParser().ReadCrl(baseFullCrl.RawData);
            var revokedInBase = baseFullCrlObj?.GetRevokedCertificates();
            var baseReasons = BaseEntryReasons(revokedInBase);

            var revokedNow = await _dbContext.Certificates
                .Where(c => c.Revoked
                    && c.NotAfter > now
                    && ((c.IssuerCertificateId != null && scope.Contains(c.IssuerCertificateId.Value))
                        || (c.IssuerCertificateId == null && c.Issuer == issuerDn)))
                .Select(c => new { c.SerialNumber, c.RevocationReason, c.RevocationDate, c.InvalidityDate })
                .AsNoTracking()
                .ToListAsync(cancellationToken);

            var listedSerials = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var cert in revokedNow)
            {
                var serial = new BigInteger(cert.SerialNumber, 16);
                if (!listedSerials.Add(CertificateUtil.NormalizeSerialForLookup(cert.SerialNumber))
                    || !BelongsInDelta(baseReasons, baseFullCrl.GeneratedAt, serial, cert.RevocationReason, cert.RevocationDate))
                    continue;
                var extensions = BuildEntryExtensions(cert.RevocationReason, cert.InvalidityDate);
                var revocationDate = cert.RevocationDate ?? now;
                if (extensions != null)
                    crlGen.AddCrlEntry(serial, revocationDate, extensions);
                else
                    crlGen.AddCrlEntry(serial, revocationDate, GetCrlReasonCode(cert.RevocationReason));
                revokedCount++;
            }

            // Tombstones, as the certificate rows above.
            var tombstones = await _dbContext.RevokedSerialTombstones
                .Where(t => scope.Contains(t.CaCertificateId) && t.ListedUntil > now)
                .AsNoTracking()
                .ToListAsync(cancellationToken);
            foreach (var tombstone in tombstones)
            {
                if (!listedSerials.Add(CertificateUtil.NormalizeSerialForLookup(tombstone.SerialNumber))
                    || !BelongsInDelta(baseReasons, baseFullCrl.GeneratedAt, new BigInteger(tombstone.SerialNumber, 16), tombstone.RevocationReason, tombstone.RevocationDate))
                    continue;
                AddTombstoneEntry(crlGen, tombstone);
                revokedCount++;
            }

            // Batched removeFromCRL lookup. Collect base CRL serials into a
            // HashSet and query the matching unrevoked cert rows in one shot rather than N
            // per-entry round-trips.
            if (revokedInBase != null)
            {
                var baseSerials = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var baseEntries = new Dictionary<string, X509CrlEntry>(StringComparer.OrdinalIgnoreCase);
                foreach (X509CrlEntry entry in revokedInBase)
                {
                    var serialHex = CertificateUtil.FormatSerialNumber(entry.SerialNumber);
                    baseSerials.Add(serialHex);
                    baseEntries[serialHex] = entry;
                }

                if (baseSerials.Count > 0)
                {
                    // One query — "which base-CRL serials are now not revoked anymore?" The rows
                    // are asked for in the stored form and in the minimal form of 0.4.5. The upgrade
                    // leaves no row in the minimal form; one put in it by other means still gets its
                    // removeFromCRL entry.
                    var baseForms = baseSerials.SelectMany(CertificateUtil.SerialForms).Distinct().ToList();
                    var reinstated = await _dbContext.Certificates
                        .Where(c => baseForms.Contains(c.SerialNumber)
                            && !c.Revoked
                            && ((c.IssuerCertificateId != null && scope.Contains(c.IssuerCertificateId.Value))
                                || (c.IssuerCertificateId == null && c.Issuer == issuerDn)))
                        .Select(c => c.SerialNumber)
                        .AsNoTracking()
                        .ToListAsync(cancellationToken);

                    foreach (var serialHex in reinstated)
                    {
                        if (baseEntries.TryGetValue(CertificateUtil.NormalizeSerialForLookup(serialHex), out var entry))
                            crlGen.AddCrlEntry(entry.SerialNumber, now, CrlReason.RemoveFromCrl);
                    }
                }
            }

            crlGen.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.ValueOf(newCrlNumber)));
            crlGen.AddExtension(X509Extensions.DeltaCrlIndicator, true, new DerInteger(BigInteger.ValueOf(baseFullCrl.CrlNumber)));

            var caPubKeyInfo2 = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(caPubKey));
            var aki = X509ExtensionUtilities.CreateAuthorityKeyIdentifier(caPubKeyInfo2);
            crlGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, aki);

            var deltaCdp = (await _caServiceUrls.ResolveForCaAsync(ca.CertificateId)).CdpUrls;
            AddIssuingDistributionPoint(crlGen, ca, lockedCounter, isDelta: true, deltaCdp);

            var sigAlg = KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(KeyCodec.PublicKeyOf(caPubKey));
            var signer = new SigningServiceSignatureFactory(_signer, caKey, SignatureAlgorithm.FromName(sigAlg), signingContext);
            var crl = crlGen.Generate(signer);
            encoded = crl.GetEncoded();
            pemString = BuildPemString(encoded);

            var taskId = lockedCounter.TaskId;

            var existingDelta = await _dbContext.Crls
                .Where(c => c.IsDelta && c.Task != null && c.Task.CaCertificateId == caCertificateId)
                .OrderByDescending(c => c.CrlNumber)
                .FirstOrDefaultAsync(cancellationToken);

            if (existingDelta != null)
            {
                existingDelta.NextUpdate = nextUpdate;
                existingDelta.RawData = encoded;
                existingDelta.PemData = pemString;
                existingDelta.BaseCrlNumber = baseFullCrl.CrlNumber;
                existingDelta.GeneratedAt = now;
                existingDelta.CrlNumber = newCrlNumber;
                existingDelta.ThisUpdate = now;
                _dbContext.Crls.Update(existingDelta);
            }
            else
            {
                _dbContext.Crls.Add(new CrlEntity
                {
                    CrlNumber = newCrlNumber,
                    IsDelta = true,
                    RawData = encoded,
                    PemData = pemString,
                    BaseCrlNumber = baseFullCrl.CrlNumber,
                    GeneratedAt = now,
                    IssuerName = issuerDn,
                    ThisUpdate = now,
                    NextUpdate = nextUpdate,
                    TaskId = taskId
                });
            }

            if (deltaCrlJob != null)
            {
                deltaCrlJob.LastUpdatedUtc = now;
                deltaCrlJob.LastGenerated = now;
                deltaCrlJob.NextUpdateUtc = nextRun;
                _dbContext.CrlConfigurations.Update(deltaCrlJob);
            }
            _dbContext.CrlConfigurations.Update(lockedCounter);

            await _dbContext.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }

        // Resolve the CertificateAuthority entity ID for the FK-based LDAP config lookup.
        var caAuthorityIdDelta = await _dbContext.CertificateAuthorities
            .Where(ca => ca.CertificateId == caCertificateId)
            .Select(ca => (Guid?)ca.Id)
            .FirstOrDefaultAsync(cancellationToken);

        if (caAuthorityIdDelta.HasValue)
            FireAndForgetLdapCrlPublish(encoded, caAuthorityIdDelta.Value, issuerDn);

        // Delta CRL generation gets the same audit record
        // shape as a full CRL with IsDelta=true so SIEM can distinguish them by the details
        // payload. Wrapped so an audit failure cannot mask a successful delta emission.
        try
        {
            await _audit.LogAsync(
                AuditActionType.CrlGenerated,
                actorUserId: null,
                actorUsername: SchedulerService.AuditActor,
                targetEntityType: "CRL",
                targetEntityId: caCertificateId.ToString(),
                details: new
                {
                    CaCertificateId = caCertificateId,
                    CrlNumber = newCrlNumber,
                    ThisUpdate = now,
                    NextUpdate = nextUpdate,
                    RevokedCount = revokedCount,
                    BaseCrlNumber = baseFullCrl.CrlNumber,
                    IsDelta = true,
                },
                certificateAuthorityId: caAuthorityIdDelta);
        }
        catch (Exception auditEx)
        {
            _logger.LogWarning(auditEx, "Audit emission for CrlGenerated (delta) failed for CA {CaId}; delta CRL was still persisted.", caCertificateId);
        }

        stopwatch.Stop();
        MetricsService.CrlGenerationDuration.Observe(stopwatch.Elapsed.TotalSeconds);
        MetricsService.CrlGenerations.WithLabels(issuerDn).Inc();

        return pemString;
    }

    /// <summary>
    /// Resolves the CA public certificate from the database-backed <see cref="CertificateEntity"/>
    /// without round-tripping through the <c>SubjectDN</c> string (<c>RawCertificate</c> when
    /// present, else its PEM, else the keystore's public copy with the same subject and serial for
    /// legacy rows), together with the reference the
    /// signer knows the CA key by and the context naming the CA and its space. The CA is the one
    /// whose row names the certificate, or whose key generation that is no longer active has it
    /// as its head (<see cref="CaKeyRing.HeadAsync"/>). The key itself is never resolved here.
    /// </summary>
    private async Task<(X509Certificate Cert, KeyRef Key, SigningContext Context)> ResolveCaKeyAsync(CertificateEntity ca, CancellationToken cancellationToken)
    {
        X509Certificate? caCert = null;
        if (ca.RawCertificate != null && ca.RawCertificate.Length > 0)
        {
            try { caCert = new X509Certificate(ca.RawCertificate); }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to parse RawCertificate for CA {CaId}; will fall back to keystore lookup.", ca.CertificateId);
            }
        }

        if (caCert == null && !string.IsNullOrWhiteSpace(ca.Pem))
        {
            try { caCert = CertificateUtil.ParseFromPem(ca.Pem); }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to parse the PEM of CA {CaId}; will fall back to keystore lookup.", ca.CertificateId);
            }
        }

        if (caCert == null)
        {
            // Subject DN and serial together: two CAs can share a subject DN.
            caCert = _keystore.GetTrustedAuthorities()
                .FirstOrDefault(c => c.SubjectDN.ToString() == ca.SubjectDN
                    && CertificateUtil.SameSerial(CertificateUtil.FormatSerialNumber(c.SerialNumber), ca.SerialNumber))
                ?? throw new InvalidOperationException($"CA certificate {ca.CertificateId} not found in keystore.");
        }

        // The CA whose key it is: the one whose row names it (its active key), else the one with a
        // key generation that is no longer active whose head it is.
        var owner = await CaKeyRing.HeadAsync(_dbContext, ca.CertificateId, cancellationToken)
            ?? throw new InvalidOperationException($"No certificate authority record names CA certificate {ca.CertificateId}; the signer cannot attribute its key.");

        return (caCert, new KeyRef(ca.CertificateId), SigningContext.ForCa(SignerCaller, SigningPurpose.Crl, owner.CaId, owner.SpaceId));
    }

    /// <summary>
    /// Builds the per-entry CRL extension set when the entry carries an invalidity date: the
    /// invalidity date, and the reason code unless the reason is unspecified, where RFC 5280
    /// §5.3.1 says the extension SHOULD be absent (as the reason-only overload already leaves it).
    /// Returns null when the entry has no invalidity date, so the caller uses the reason-only overload.
    /// </summary>
    internal static X509Extensions? BuildEntryExtensions(string? revocationReason, DateTime? invalidityDate)
    {
        if (invalidityDate == null)
            return null;

        var ext = new Dictionary<DerObjectIdentifier, X509Extension>();
        var reasonCode = GetCrlReasonCode(revocationReason);
        if (reasonCode != CrlReason.Unspecified)
            ext[X509Extensions.ReasonCode] = new X509Extension(false, new DerOctetString(new CrlReason(reasonCode)));
        ext[X509Extensions.InvalidityDate] = new X509Extension(false,
            new DerOctetString(new Org.BouncyCastle.Asn1.X509.Time(invalidityDate.Value.ToUniversalTime())));
        return new X509Extensions(ext);
    }

    /// <summary>
    /// The serials a base full CRL lists, each with the reason code of its entry: the reasonCode
    /// extension's value, unspecified when the entry has none (RFC 5280 §5.3.1).
    /// </summary>
    internal static Dictionary<BigInteger, int> BaseEntryReasons(IEnumerable<X509CrlEntry>? entries)
    {
        var reasons = new Dictionary<BigInteger, int>();
        foreach (var entry in entries ?? [])
        {
            var value = entry.GetExtensionValue(X509Extensions.ReasonCode);
            reasons[entry.SerialNumber] = value == null
                ? CrlReason.Unspecified
                : DerEnumerated.GetInstance(X509ExtensionUtilities.FromExtensionValue(value)).IntValueExact;
        }
        return reasons;
    }

    /// <summary>
    /// Whether a base full CRL (<see cref="BaseEntryReasons"/>) already lists <paramref name="serial"/>
    /// with the reason of <paramref name="revocationReason"/>, so a delta against it leaves the
    /// serial out. A serial listed with another reason (a hold since revoked for good) is listed again.
    /// </summary>
    internal static bool ListedInBase(IReadOnlyDictionary<BigInteger, int> baseReasons, BigInteger serial, string? revocationReason)
        => baseReasons.TryGetValue(serial, out var listed) && listed == GetCrlReasonCode(revocationReason);

    /// <summary>
    /// Whether a delta against a base generated at <paramref name="baseGeneratedAt"/> lists a
    /// revocation: when it is dated after the base was generated, or the base does not list it
    /// with its reason (<see cref="ListedInBase"/>). A revocation with no date is listed.
    /// </summary>
    internal static bool BelongsInDelta(IReadOnlyDictionary<BigInteger, int> baseReasons, DateTime baseGeneratedAt, BigInteger serial,
        string? revocationReason, DateTime? revocationDate)
        => revocationDate is not DateTime at || at > baseGeneratedAt || !ListedInBase(baseReasons, serial, revocationReason);

    /// <summary>Advisory-lock class of <see cref="LockIssuerAsync"/>.</summary>
    private const int CrlNumberLockClass = 0x4D43434C;

    /// <summary>
    /// Takes a PostgreSQL session advisory lock keyed on <paramref name="issuerName"/> before a
    /// CRL's transaction opens; disposing the handle releases it and closes the connection it was
    /// taken on. Every CRL of one issuer name, full or delta and of any key generation, draws its
    /// number from one sequence (the unique index is <c>(IssuerName, CrlNumber)</c>), and the row
    /// lock on one configuration does not stop another generation's configuration from reading the
    /// same highest number. Session-level, not transaction-level: the repeatable-read snapshot is
    /// taken at the transaction's first statement, so a waiter for a lock taken inside it would go
    /// on to read the highest number as it stood before the holder committed. Null off PostgreSQL.
    /// </summary>
    private async Task<IAsyncDisposable?> LockIssuerAsync(string issuerName, CancellationToken cancellationToken)
    {
        if (!_dbContext.Database.IsNpgsql())
            return null;
        await _dbContext.Database.OpenConnectionAsync(cancellationToken);
        try
        {
            await _dbContext.Database.ExecuteSqlAsync(
                $"SELECT pg_advisory_lock({CrlNumberLockClass}, hashtext({issuerName}))", cancellationToken);
        }
        catch
        {
            await _dbContext.Database.CloseConnectionAsync();
            throw;
        }
        return new IssuerLock(_dbContext, issuerName, _logger);
    }

    /// <summary>
    /// The handle of <see cref="LockIssuerAsync"/>. A failure to release is logged, not thrown, so
    /// it never hides the CRL's own outcome; a broken connection has released the lock with its
    /// session, and a pooled connection is reset (its advisory locks dropped) before it is reused.
    /// </summary>
    private sealed class IssuerLock(ModularCADbContext db, string issuerName, ILogger logger) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            try
            {
                await db.Database.ExecuteSqlAsync(
                    $"SELECT pg_advisory_unlock({CrlNumberLockClass}, hashtext({issuerName}))", CancellationToken.None);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Could not release the CRL number lock of issuer {Issuer}.", issuerName);
            }
            finally
            {
                await db.Database.CloseConnectionAsync();
            }
        }
    }

    /// <summary>
    /// Adds the CRL entry of a serial revoked with no certificate row, with its recorded date,
    /// reason and, when it has one, invalidity date: the same entry a certificate row gets.
    /// </summary>
    private static void AddTombstoneEntry(X509V2CrlGenerator crlGen, RevokedSerialTombstoneEntity tombstone)
    {
        var serial = new BigInteger(tombstone.SerialNumber, 16);
        var extensions = BuildEntryExtensions(tombstone.RevocationReason, tombstone.InvalidityDate);
        if (extensions != null)
            crlGen.AddCrlEntry(serial, tombstone.RevocationDate, extensions);
        else
            crlGen.AddCrlEntry(serial, tombstone.RevocationDate, GetCrlReasonCode(tombstone.RevocationReason));
    }

    /// <summary>
    /// Adds the <c>IssuingDistributionPoint</c> extension. The CDP URI is
    /// not directly tracked on <see cref="CrlConfigurationEntity"/>, so we set the scope bits
    /// (<c>onlyContainsUserCerts</c> / <c>onlyContainsCACerts</c>) and the
    /// <c>indirectCRL</c>/<c>onlySomeReasons</c> defaults. The extension is marked critical.
    /// </summary>
    private static void AddIssuingDistributionPoint(
        X509V2CrlGenerator crlGen,
        CertificateEntity ca,
        CrlConfigurationEntity config,
        bool isDelta,
        IReadOnlyList<string> cdpUrls)
    {
        // The distributionPoint here must name the SAME point the covered certificates carry in
        // their CRLDistributionPoints extension, because RFC 5280 §6.3.3(b)(2)(i) matches the two
        // by name. Issued certificates get a uniformResourceIdentifier
        // (CertificateBuilderService: GeneralName.UniformResourceIdentifier), so a URI is the
        // only name form that can ever match.
        //
        // This used to synthesise a directoryName from the CA's subject DN when no CDP URI was
        // to hand. A directoryName never matches a URI, and the extension is CRITICAL, so every
        // CRL this CA published was rejected by any validator that performs the check —
        // `openssl verify -crl_check` among them. Revocation checking did not work at all.
        //
        // When no CDP URL is configured we now omit the distributionPoint rather than inventing
        // one. Per §6.3.3(b)(2), an IDP with no distributionPoint simply does not trigger the
        // name-matching test, so the CRL covers the issuer's certificates as intended — and we
        // skip the extension entirely when it would carry no information at all.
        DistributionPointName? dpName = null;
        if (cdpUrls.Count > 0)
        {
            var names = cdpUrls
                .Where(u => !string.IsNullOrWhiteSpace(u))
                .Select(u => new GeneralName(GeneralName.UniformResourceIdentifier, u))
                .ToArray();
            if (names.Length > 0)
                dpName = new DistributionPointName(DistributionPointName.FullName, new GeneralNames(names));
        }

        var scoped = config.OnlyContainsUserCerts || config.OnlyContainsCACerts;
        if (dpName == null && !scoped)
            return;

        var idp = new IssuingDistributionPoint(
            distributionPoint: dpName,
            onlyContainsUserCerts: config.OnlyContainsUserCerts,
            onlyContainsCACerts: config.OnlyContainsCACerts,
            onlySomeReasons: null,
            indirectCRL: false,
            onlyContainsAttributeCerts: false);

        // RFC 5280 §5.2.5: when present, IssuingDistributionPoint MUST be critical.
        crlGen.AddExtension(X509Extensions.IssuingDistributionPoint, true, idp);
    }

    /// <summary>
    /// Looks up enabled LDAP configurations for the given CA and, if any
    /// have <c>PublishCRL</c> enabled, publishes the DER-encoded CRL to each
    /// configured LDAP directory in a fire-and-forget background task.
    /// Snapshots all values before starting the task so the scoped
    /// DbContext is not touched inside <see cref="Task.Run(Action)"/>.
    /// </summary>
    private void FireAndForgetLdapCrlPublish(byte[] crlDer, Guid caId, string issuerDn)
    {
        // Snapshot LDAP configs before the task starts — the DbContext will be disposed
        // when the enclosing scope ends.
        var ldapConfigs = _dbContext.LdapConfigurations
            .Where(c => c.Enabled && c.CertificateAuthorityId == caId && c.PublishCRL)
            .AsNoTracking()
            .ToList();

        if (ldapConfigs.Count == 0)
            return;

        // Snapshot: build all LdapScheduleOptions instances up front. The task only closes
        // over value-type snapshots (no _dbContext reference).
        var snapshots = ldapConfigs.Select(cfg => new LdapScheduleOptions
        {
            LdapHost = cfg.Host,
            LdapPort = cfg.Port,
            UseSsl = cfg.UseSsl,
            BaseDn = cfg.BaseDn,
            Username = cfg.Username,
            // Decrypted on this thread, while the request scope and its protector are still
            // alive. A row still holding a plaintext password reads through unchanged; the
            // scheduled publisher owns upgrading those, since this path has no writable context.
            Password = _ldapSecretProtector.Unprotect(cfg.Password),
            CertificateAuthorityId = cfg.CertificateAuthorityId,
            PublishCRL = true,
            TaskId = cfg.Id,
        }).ToList();

        var logger = _logger;
        var derCopy = (byte[])crlDer.Clone();

        _ = Task.Run(() =>
        {
            foreach (var options in snapshots)
            {
                try
                {
                    using var connection = LdapPublishHelper.Connect(options, timeout: null, logger: logger);
                    LdapPublishHelper.PublishCrl(connection, options, derCopy, logger);
                }
                catch (Exception ex)
                {
                    logger.LogWarning(ex, "Fire-and-forget LDAP CRL publish failed for issuer {Issuer}", issuerDn);
                }
            }
        });
    }

    /// <summary>
    /// Maps a stored <see cref="RevocationReason"/> enum name back to its
    /// RFC 5280 §5.3.1 integer code. Throws on unknown values so a typo in the DB surfaces
    /// immediately instead of being laundered through <c>CrlReason.Unspecified</c>.
    /// </summary>
    internal static int GetCrlReasonCode(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
            return CrlReason.Unspecified;

        if (!Enum.TryParse<RevocationReason>(reason, ignoreCase: true, out var parsed))
            throw new InvalidOperationException(
                $"Unknown revocation reason '{reason}'. Expected one of: {string.Join(", ", Enum.GetNames<RevocationReason>())}.");

        return parsed switch
        {
            RevocationReason.Unspecified => CrlReason.Unspecified,
            RevocationReason.KeyCompromise => CrlReason.KeyCompromise,
            RevocationReason.CACompromise => CrlReason.CACompromise,
            RevocationReason.AffiliationChanged => CrlReason.AffiliationChanged,
            RevocationReason.Superseded => CrlReason.Superseded,
            RevocationReason.CessationOfOperation => CrlReason.CessationOfOperation,
            RevocationReason.CertificateHold => CrlReason.CertificateHold,
            RevocationReason.PrivilegeWithdrawn => CrlReason.PrivilegeWithdrawn,
            RevocationReason.AaCompromise => CrlReason.AACompromise,
            _ => throw new InvalidOperationException($"Unmapped revocation reason '{parsed}'."),
        };
    }

    public async Task<string?> GetLatestCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
    {
        var blob = await GetLatestCrlRawAsync(caCertificateId, cancellationToken);
        return blob == null ? null : BuildPem(blob.Der);
    }

    public async Task<string?> GetLatestDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
    {
        var blob = await GetLatestDeltaCrlRawAsync(caCertificateId, cancellationToken);
        return blob == null ? null : BuildPem(blob.Der);
    }

    /// <summary>
    /// Returns the raw DER bytes of the latest full CRL plus cache
    /// metadata the controllers need for HTTP cache headers. Avoids the PEM round-trip on
    /// every public CRL fetch. The CRL is the one whose configuration names
    /// <paramref name="caCertificateId"/>, never one matched by issuer DN.
    /// </summary>
    /// <remarks>
    /// An earlier certificate of a CA whose certificate was renewed over the same key is answered
    /// with the CA's one CRL (<see cref="IssuerChainResolver.CurrentSameKeyCertificateIdAsync"/>):
    /// it names the same issuer, is signed by the same key and lists what was issued under either
    /// certificate, so a URL that carries the old serial keeps serving a CRL that is current.
    /// </remarks>
    public async Task<CrlBlob?> GetLatestCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
    {
        caCertificateId = await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(_dbContext, caCertificateId, cancellationToken);
        var ca = await _dbContext.Certificates
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == caCertificateId, cancellationToken);

        if (ca == null)
            return null;

        // By the configuration's CA certificate only. Every CRL row has a configuration (TaskId
        // is required and restricted), and an IssuerName fallback served another CA's CRL when
        // two CAs share a subject DN.
        var blob = await _dbContext.Crls
            .AsNoTracking()
            .Where(c => !c.IsDelta && c.Task != null && c.Task.CaCertificateId == caCertificateId)
            .OrderByDescending(c => c.CrlNumber)
            .Select(c => new { c.RawData, c.ThisUpdate, c.NextUpdate, c.CrlNumber, NextRun = c.Task!.Enabled ? (DateTime?)c.Task.NextUpdateUtc : null })
            .FirstOrDefaultAsync(cancellationToken);

        if (blob?.RawData == null || blob.RawData.Length == 0)
            return null;

        return new CrlBlob(blob.RawData, blob.ThisUpdate, blob.NextUpdate, blob.CrlNumber, blob.NextRun);
    }

    /// <summary>
    /// Raw-DER variant of <see cref="GetLatestDeltaCrlAsync"/>, matched by configuration like
    /// <see cref="GetLatestCrlRawAsync"/>. A retired key has none: its last full CRL is final, and
    /// a delta against an earlier base would only contradict it.
    /// </summary>
    public async Task<CrlBlob?> GetLatestDeltaCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
    {
        caCertificateId = await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(_dbContext, caCertificateId, cancellationToken);
        var ca = await _dbContext.Certificates
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == caCertificateId, cancellationToken);

        if (ca == null)
            return null;
        if (CaKeyRing.IsMapped(_dbContext)
            && await _dbContext.CaKeyGenerations.AsNoTracking().AnyAsync(g => g.HeadCertificateId == caCertificateId && g.State == CaKeyGenerationEntity.StateRetired, cancellationToken))
            return null;

        var blob = await _dbContext.Crls
            .AsNoTracking()
            .Where(c => c.IsDelta && c.Task != null && c.Task.CaCertificateId == caCertificateId)
            .OrderByDescending(c => c.CrlNumber)
            .Select(c => new { c.RawData, c.ThisUpdate, c.NextUpdate, c.CrlNumber, NextRun = c.Task!.Enabled ? (DateTime?)c.Task.NextUpdateUtc : null })
            .FirstOrDefaultAsync(cancellationToken);

        if (blob?.RawData == null || blob.RawData.Length == 0)
            return null;

        return new CrlBlob(blob.RawData, blob.ThisUpdate, blob.NextUpdate, blob.CrlNumber, blob.NextRun);
    }

    private static string? BuildPem(byte[]? der)
    {
        if (der == null || der.Length == 0)
            return null;
        return BuildPemString(der);
    }

    private static string BuildPemString(byte[] encoded)
    {
        var sb = new StringBuilder();
        sb.AppendLine("-----BEGIN X509 CRL-----");
        sb.AppendLine(Convert.ToBase64String(encoded, Base64FormattingOptions.InsertLineBreaks));
        sb.AppendLine("-----END X509 CRL-----");
        return sb.ToString();
    }
}
