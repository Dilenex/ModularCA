using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using ModularCA.Shared.Interfaces;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.Journal;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services
{
    /// <summary>
    /// Handles certificate revocation, hold/unhold, and reissuance using the database and keystore.
    /// After every successful state change this service synchronously (but
    /// best-effort) triggers a full CRL regeneration so revocations become visible to CRL-based
    /// validators without waiting for the next scheduled CRL export. Failures in the CRL regen
    /// are logged but don't fail the revoke — the alternative (either fully sync with an HTTP
    /// stall or fully async via an outbox) is worse in this pass.
    /// <para>
    /// Revoking or holding a certificate that is an mTLS sign-in credential also ends every session
    /// of the accounts holding it (<see cref="UserSessionTermination"/>), in the same save.
    /// </para>
    /// <para>
    /// Revoking a root's certificate for good withdraws and revokes, in the same save, the
    /// cross-certificates of its key, both those another root signed over it and those it signed
    /// for another root, and generates the other roots' CRLs after
    /// (<see cref="WithdrawCrossCertificatesAsync"/>).
    /// </para>
    /// <para>
    /// Every operation refuses a missing certificate with <see cref="ResourceNotFoundException"/>
    /// (404) and an ambiguous serial with <see cref="ResourceConflictException"/> (409,
    /// <see cref="ErrorCodes.CertificateSerialAmbiguous"/>); see <see cref="ResolveCertificateEntityAsync"/>.
    /// </para>
    /// <para>
    /// A revocation, hold or release takes effect only once the signer's journal has recorded it:
    /// its facts are offered to the signer inside the transaction, after the save and before the
    /// commit (<see cref="JournaledRevocation"/>). When the journal cannot record them the
    /// transaction is rolled back and <see cref="RevocationNotJournaledException"/> (503) is
    /// thrown; no notification, CRL or audit row follows. A revocation the product makes by
    /// itself asks for <see cref="RevocationJournaling.Queued"/> and leaves its fact on the queue.
    /// </para>
    /// </summary>
    public class CertificateRevocationService : ICertificateRevocationService
    {
        private readonly ModularCADbContext _db;
        private readonly IKeystoreCertificates _keystore;
        private readonly ICertificateStore _certStore;
        private readonly INotificationService _notifications;
        private readonly ICrlService _crlService;
        private readonly ILogger<CertificateRevocationService> _logger;
        private readonly IDistributedCache? _cache;
        private readonly IAuditService? _audit;
        private readonly ISigningService? _signer;

        /// <summary>
        /// Creates the service. <paramref name="cache"/> drops the cached security stamp of an
        /// account whose sessions a revocation ends, and <paramref name="audit"/> records the ending;
        /// without them the stamp check catches up when its cache entry lapses and the ending is
        /// only logged. <paramref name="signer"/> is the signer whose journal records a requested
        /// change before it commits; without one (tests and tools) every change leaves its facts
        /// on the queue, as a product-made one does.
        /// </summary>
        public CertificateRevocationService(
            ModularCADbContext db,
            IKeystoreCertificates keystore,
            ICertificateStore certStore,
            INotificationService notifications,
            ICrlService crlService,
            ILogger<CertificateRevocationService> logger,
            IDistributedCache? cache = null,
            IAuditService? audit = null,
            ISigningService? signer = null)
        {
            _db = db;
            _keystore = keystore;
            _certStore = certStore;
            _notifications = notifications;
            _crlService = crlService;
            _logger = logger;
            _cache = cache;
            _audit = audit;
            _signer = signer;
        }

        /// <summary>The signer to record a change with before its commit; null for <see cref="RevocationJournaling.Queued"/>.</summary>
        private ISigningService? SignerFor(RevocationJournaling journaling)
            => journaling == RevocationJournaling.Queued ? null : _signer;

        /// <summary>
        /// Permanently revokes a certificate by ID or serial number with the specified reason.
        /// Throws <see cref="CertificateRevocationStateException"/> (409) if the certificate is
        /// already permanently revoked, or is on hold and <paramref name="reason"/> is
        /// <see cref="RevocationReason.CertificateHold"/> again.
        /// <para>
        /// A certificate on hold may be revoked permanently without being released first, as
        /// RFC 5280 §5.3.1 allows: the entry's reason becomes <paramref name="reason"/> and its
        /// revocation date becomes now, the moment the CA processed the permanent revocation. The
        /// date moves so the change reaches the next delta CRL, which carries the entries revoked
        /// after its base (RFC 5280 §5.2.4), and OCSP reports the new reason and time. Unless the
        /// caller gives an <paramref name="invalidityDate"/> (or one is already stored), the hold's
        /// own date becomes the invalidity date, so the CRL entry still says the certificate has
        /// not been trusted since it was suspended. The result's
        /// <see cref="RevocationResult.PreviousReason"/> is <see cref="RevocationReason.CertificateHold"/>.
        /// </para>
        /// Any mTLS sign-in credential issued as the certificate is revoked in the same save, and
        /// every session of the accounts holding one is ended.
        /// Triggers a full CRL regeneration after persistence and an
        /// opportunistic delta CRL regen if a delta config exists.
        /// </summary>
        public Task<RevocationResult> RevokeCertificateAsync(
            Guid? certificateId,
            string? certificateSerialNumber,
            RevocationReason reason,
            DateTime? invalidityDate = null)
            => RevokeCertificateAsync(certificateId, certificateSerialNumber, reason, invalidityDate, NoActor);

        /// <summary>The actor of a call that names none: an internal caller (a reissue, a protocol). Its rows say so.</summary>
        private static readonly RevocationActor NoActor = new(null, "system");

        /// <inheritdoc />
        public Task<RevocationResult> RevokeCertificateAsync(
            Guid? certificateId,
            string? certificateSerialNumber,
            RevocationReason reason,
            DateTime? invalidityDate,
            RevocationActor actor)
            => RevokeAsync(certificateId, certificateSerialNumber, reason, invalidityDate, actor, quiet: false, RevocationJournaling.BeforeCommit);

        /// <inheritdoc />
        public Task<RevocationResult> RevokeCertificateAsync(
            Guid? certificateId,
            string? certificateSerialNumber,
            RevocationReason reason,
            DateTime? invalidityDate,
            RevocationActor actor,
            RevocationJournaling journaling)
            => RevokeAsync(certificateId, certificateSerialNumber, reason, invalidityDate, actor, quiet: false, journaling);

        /// <inheritdoc />
        public Task<RevocationResult> RevokeQuietlyAsync(Guid certificateId, RevocationReason reason, RevocationActor actor)
            => RevokeAsync(certificateId, null, reason, null, actor, quiet: true, RevocationJournaling.BeforeCommit);

        /// <inheritdoc />
        public Task<RevocationResult> RevokeQuietlyAsync(Guid certificateId, RevocationReason reason, RevocationActor actor, RevocationJournaling journaling)
            => RevokeAsync(certificateId, null, reason, null, actor, quiet: true, journaling);

        /// <inheritdoc />
        public async Task<int> RegenerateCrlsOfCaAsync(Guid caId)
        {
            // One CRL for each key the CA has signed under: a renewed CA's certificates share one.
            var heads = new HashSet<Guid>();
            foreach (var caCertificateId in await IssuerChainResolver.CaCertificateIdsAsync(_db, caId))
                heads.Add(await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(_db, caCertificateId));
            var regenerated = 0;
            foreach (var head in heads)
                if ((await TryRegenerateCrlOfAsync(head, $"CA {caId}")).Regenerated)
                    regenerated++;
            return regenerated;
        }

        /// <summary>
        /// The revocation behind <see cref="RevokeCertificateAsync(Guid?, string?, RevocationReason, DateTime?, RevocationActor)"/>
        /// and <see cref="RevokeQuietlyAsync"/>. When <paramref name="quiet"/>, the notification
        /// and the CRL regeneration are left out; everything else is the same. The certificate and
        /// the same-key rows the cascade writes are locked (<see cref="CertificateRowLock"/>) and
        /// their state is judged as it stands under the lock, so a concurrent hold or release
        /// cannot overwrite or clear the revocation. <paramref name="journaling"/> says whether the
        /// signer's journal records the revocation, the cascade's included, before the commit
        /// (<see cref="JournaledRevocation"/>) or after it from the queue. Once committed, the live
        /// certificates renewed from each certificate revoked, and for a compromise of its key the
        /// live certificates over that key, are flagged for review (<see cref="RenewalFlags"/>),
        /// unless the reason is a hold or superseded; quiet or not, only the notice of the flags
        /// depends on <paramref name="quiet"/>.
        /// </summary>
        private async Task<RevocationResult> RevokeAsync(
            Guid? certificateId,
            string? certificateSerialNumber,
            RevocationReason reason,
            DateTime? invalidityDate,
            RevocationActor actor,
            bool quiet,
            RevocationJournaling journaling)
        {
            var certEntity = await ResolveCertificateEntityAsync(certificateId, certificateSerialNumber);
            await EnsureIssuerKeyNotRetiredAsync(certEntity);

            await using var transaction = await JournaledRevocation.BeginAsync(_db);
            var siblings = await SameKeyCaSiblingsAsync(certEntity, reason);
            await CertificateRowLock.LockAsync(_db, siblings.Prepend(certEntity));

            var wasOnHold = RevocationStatus.IsOnHold(certEntity.Revoked, certEntity.RevocationReason);
            if (certEntity.Revoked && !wasOnHold)
                throw new CertificateRevocationStateException(
                    $"Certificate is already revoked (reason: {certEntity.RevocationReason}).", certEntity.RevocationReason);
            if (wasOnHold && reason == RevocationReason.CertificateHold)
                throw new CertificateRevocationStateException(
                    "Certificate is already on hold. Revoke it with a permanent reason, or release the hold.", certEntity.RevocationReason);

            var now = DateTime.UtcNow;
            var holdDate = wasOnHold ? certEntity.RevocationDate : null;
            certEntity.Revoked = true;
            certEntity.RevocationReason = reason.ToString();
            certEntity.RevocationDate = now;
            if (invalidityDate.HasValue)
                certEntity.InvalidityDate = invalidityDate.Value.ToUniversalTime();
            else if (holdDate.HasValue && certEntity.InvalidityDate == null)
                certEntity.InvalidityDate = holdDate.Value;

            // A CA's certificates over one key stand or fall together: what revokes one revokes
            // each of the others that is not already permanently revoked, with the same reason
            // and date, in this same save.
            var alsoRevoked = new List<CertificateEntity>();
            foreach (var sibling in siblings)
            {
                var siblingOnHold = RevocationStatus.IsOnHold(sibling.Revoked, sibling.RevocationReason);
                if (sibling.Revoked && !siblingOnHold)
                    continue;
                if (reason == RevocationReason.CertificateHold && siblingOnHold)
                    continue;
                var siblingHoldDate = siblingOnHold ? sibling.RevocationDate : null;
                sibling.Revoked = true;
                sibling.RevocationReason = reason.ToString();
                sibling.RevocationDate = now;
                if (invalidityDate.HasValue)
                    sibling.InvalidityDate = invalidityDate.Value.ToUniversalTime();
                else if (siblingHoldDate.HasValue && sibling.InvalidityDate == null)
                    sibling.InvalidityDate = siblingHoldDate.Value;
                alsoRevoked.Add(sibling);
            }
            var (crossRevoked, crossCrls) = reason == RevocationReason.CertificateHold
                ? ([], [])
                : await WithdrawCrossCertificatesAsync(certEntity, reason, siblings, now);
            var holders = await MtlsCredentialStatus.HoldersOfCertificateAsync(_db, certEntity.CertificateId);
            var ended = await UserSessionTermination.EndAllSessionsAsync(_db, holders, now);
            var beneath = await EndSessionsBeneathAsync(alsoRevoked.Concat(crossRevoked).Prepend(certEntity), holders,
                reason == RevocationReason.CertificateHold ? "mtls_issuer_on_hold" : "mtls_issuer_revoked", now);
            var mtlsRevoked = await MtlsCredentialStatus.MarkRevokedForCertificateAsync(_db, certEntity.CertificateId, now);
            await JournaledRevocation.SaveAndCommitAsync(_db, transaction, SignerFor(journaling),
                reason == RevocationReason.CertificateHold ? "hold" : "revocation", _logger);
            if (mtlsRevoked > 0)
                _logger.LogInformation("Revoking certificate {CertId} also revoked {Count} mTLS sign-in credential(s) issued as it.",
                    certEntity.CertificateId, mtlsRevoked);
            await RecordEndedSessionsAsync(certEntity, ended, "mtls_certificate_revoked");
            if (beneath != null)
                await beneath.RecordAsync(_cache, _audit, actor.UserId, actor.Username);

            MetricsService.CertsRevoked.WithLabels(certEntity.Issuer ?? "unknown", reason.ToString()).Inc();

            long? crlNumber = null;
            if (!quiet)
            {
                try { await NotifyRevocationAsync(certEntity.SubjectDN, certEntity.SerialNumber, reason.ToString()); }
                catch (Exception notifyEx) { _logger.LogWarning(notifyEx, "Revocation notification failed for cert {CertId}", certEntity.SerialNumber); }

                crlNumber = await TryRegenerateCrlAsync(certEntity);
                foreach (var head in crossCrls)
                    await TryRegenerateCrlOfAsync(head, $"the root that cross-certified CA certificate {certEntity.SerialNumber}");
            }
            await AuditSiblingsAsync(AuditActionType.CertificateRevoked, certEntity, alsoRevoked, reason.ToString(), actor);
            await AuditSiblingsAsync(AuditActionType.CertificateRevoked, certEntity, crossRevoked, null, actor,
                "A cross-certificate of a root's key is withdrawn and revoked with the root's certificate.");

            var flagged = 0;
            foreach (var revokedRow in alsoRevoked.Prepend(certEntity))
                flagged += await FlagRenewalsAsync(revokedRow, reason, now, actor, notify: !quiet);

            return new RevocationResult(
                certEntity.CertificateId,
                certEntity.SerialNumber,
                "Revoked",
                reason,
                now,
                crlNumber,
                wasOnHold ? RevocationReason.CertificateHold : null)
            { AlsoSerialNumbers = alsoRevoked.Concat(crossRevoked).Select(s => s.SerialNumber).ToList(), RenewalsFlagged = flagged };
        }

        /// <summary>
        /// Flags for review what revoking <paramref name="revoked"/> casts doubt on
        /// (<see cref="RenewalFlags.FlagAsync(ModularCADbContext, CertificateEntity, string, DateTime, DateTime?, CancellationToken)"/>):
        /// its live renewals and, when the revocation made its key compromised, the live
        /// certificates over its key. Runs after the revocation has committed, audits the flags as
        /// <see cref="AuditActionType.CertificateRenewalsFlagged"/> under the revoked certificate's
        /// CA and, when <paramref name="notify"/>, tells those told of revocations. A failure does
        /// not undo the revocation: it is logged, audited as a failed
        /// <see cref="AuditActionType.CertificateRenewalsFlagged"/>, and the compliance scan raises
        /// the flags later (<see cref="RenewalFlags.ReconcileAsync"/>).
        /// </summary>
        /// <returns>How many certificates were flagged.</returns>
        private async Task<int> FlagRenewalsAsync(CertificateEntity revoked, RevocationReason reason, DateTime now, RevocationActor actor, bool notify)
        {
            if (!RenewalFlags.Flags(reason))
                return 0;
            var storedReason = revoked.RevocationReason ?? reason.ToString();
            RenewalFlagResult result;
            try
            {
                result = await RenewalFlags.FlagAsync(_db, revoked, storedReason, now);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Revoking certificate {Serial} could not flag the certificates it casts doubt on; the compliance scan raises them later.", revoked.SerialNumber);
                foreach (var entry in _db.ChangeTracker.Entries<CertComplianceFindingEntity>().Where(e => e.State == EntityState.Added).ToList())
                    entry.State = EntityState.Detached;
                await AuditFlagsAsync(revoked, storedReason, actor, null, ex.GetType().Name);
                return 0;
            }
            if (result.Flagged.Count == 0)
                return 0;

            var serials = result.Flagged.Select(f => f.SerialNumber).ToList();
            _logger.LogWarning("Revoking certificate {Serial} ({Reason}) flagged {Count} certificate(s) for review{More}.",
                revoked.SerialNumber, storedReason, serials.Count, result.Truncated ? $"; more than {RenewalFlags.MaxFlagged} were found and the rest were not flagged" : "");
            await AuditFlagsAsync(revoked, storedReason, actor, result, null);
            if (notify)
            {
                try { await _notifications.NotifyRenewalsFlaggedAsync(revoked.SerialNumber, storedReason, serials.Take(50).ToList(), serials.Count); }
                catch (Exception ex) { _logger.LogWarning(ex, "The notice of certificates flagged by revoking certificate {Serial} failed", revoked.SerialNumber); }
            }
            return serials.Count;
        }

        /// <summary>
        /// Audits the flags a revocation raised, or (<paramref name="result"/> null) that raising them
        /// failed with <paramref name="failure"/>. The row under the CA of the revoked certificate
        /// lists the flagged certificates of that CA and counts the others; each other CA whose
        /// certificates were flagged gets a row of its own that lists them and names the revoked
        /// certificate only as another CA's.
        /// </summary>
        private async Task AuditFlagsAsync(CertificateEntity revoked, string reason, RevocationActor actor, RenewalFlagResult? result, string? failure)
        {
            if (_audit == null)
                return;
            try
            {
                var owner = await CompromisedKeyGuard.ScopeOfAsync(_db, revoked.CertificateId, revoked.IsCA, revoked.IssuerCertificateId, revoked.SigningProfileId);
                if (result == null)
                {
                    await _audit.LogAsync(AuditActionType.CertificateRenewalsFlagged, actor.UserId, actor.Username, "Certificate", revoked.CertificateId.ToString(),
                        new { revoked.SerialNumber, Reason = reason, Failure = failure, actor.CeremonyId }, sourceIp: actor.SourceIp, success: false,
                        errorMessage: "The certificates this revocation casts doubt on could not be flagged; the compliance scan flags them later.",
                        certificateAuthorityId: owner?.CaId, spaceId: owner?.SpaceId);
                    return;
                }

                var byCa = await FlaggedByCaAsync(result.Flagged);
                var ownCa = owner?.CaId ?? Guid.Empty;
                var own = byCa.Where(g => g.Key == ownCa).SelectMany(g => g.Value.Flagged).ToList();
                static List<string> SerialsOf(IEnumerable<RenewedCertificate> flagged, string type)
                    => flagged.Where(f => f.Type == type).Select(f => f.SerialNumber).Take(200).ToList();
                await _audit.LogAsync(AuditActionType.CertificateRenewalsFlagged, actor.UserId, actor.Username, "Certificate", revoked.CertificateId.ToString(),
                    new
                    {
                        revoked.SerialNumber, Reason = reason, Count = result.Flagged.Count, result.Truncated,
                        Renewed = SerialsOf(own, RenewalFlags.FindingType),
                        SameKey = SerialsOf(own, RenewalFlags.SameKeyType),
                        UnderOtherCas = result.Flagged.Count - own.Count,
                        actor.CeremonyId,
                    },
                    sourceIp: actor.SourceIp, success: true, certificateAuthorityId: owner?.CaId, spaceId: owner?.SpaceId);
                foreach (var (caId, group) in byCa.Where(g => g.Key != ownCa))
                    await _audit.LogAsync(AuditActionType.CertificateRenewalsFlagged, null, null, "Certificate", null,
                        new
                        {
                            RevokedUnder = "another CA", Reason = reason, Count = group.Flagged.Count,
                            Renewed = SerialsOf(group.Flagged, RenewalFlags.FindingType),
                            SameKey = SerialsOf(group.Flagged, RenewalFlags.SameKeyType),
                        },
                        success: true, certificateAuthorityId: caId == Guid.Empty ? null : caId, spaceId: group.SpaceId);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not audit the flags raised by revoking certificate {Serial}", revoked.SerialNumber);
            }
        }

        /// <summary>The flagged certificates by the CA each belongs to (<see cref="Guid.Empty"/> when none can be named), with that CA's space.</summary>
        private async Task<Dictionary<Guid, (Guid? SpaceId, List<RenewedCertificate> Flagged)>> FlaggedByCaAsync(IReadOnlyList<RenewedCertificate> flagged)
        {
            var groups = new Dictionary<Guid, (Guid? SpaceId, List<RenewedCertificate> Flagged)>();
            var byId = flagged.GroupBy(f => f.CertificateId).ToDictionary(g => g.Key, g => g.ToList());
            var issuerOwners = new Dictionary<(Guid?, Guid?), ModularCA.Core.Helpers.IssuerChainResolver.CaOwner?>();
            foreach (var chunk in byId.Keys.Chunk(500))
            {
                var rows = await _db.Certificates.AsNoTracking().Where(c => chunk.Contains(c.CertificateId))
                    .Select(c => new { c.CertificateId, c.IsCA, c.IssuerCertificateId, c.SigningProfileId })
                    .ToListAsync();
                foreach (var row in rows)
                {
                    ModularCA.Core.Helpers.IssuerChainResolver.CaOwner? owner;
                    if (row.IsCA)
                        owner = await CompromisedKeyGuard.ScopeOfAsync(_db, row.CertificateId, true, row.IssuerCertificateId, row.SigningProfileId);
                    else if (!issuerOwners.TryGetValue((row.IssuerCertificateId, row.SigningProfileId), out owner))
                        issuerOwners[(row.IssuerCertificateId, row.SigningProfileId)] = owner =
                            await CompromisedKeyGuard.ScopeOfAsync(_db, row.CertificateId, false, row.IssuerCertificateId, row.SigningProfileId);
                    var key = owner?.CaId ?? Guid.Empty;
                    if (!groups.TryGetValue(key, out var group))
                        groups[key] = group = (owner?.SpaceId, []);
                    group.Flagged.AddRange(byId[row.CertificateId]);
                }
            }
            return groups;
        }

        /// <summary>
        /// The cross-certificates (<c>docs/plans/ca-rekey-design.md</c>, section 8) that a permanent
        /// revocation of <paramref name="certificate"/> ends, withdrawn in the caller's save. When
        /// the certificate is itself a cross-certificate, its row is marked withdrawn (out of
        /// chains) and nothing else changes. When it is a certificate a root signs under, over key
        /// K, every cross-certificate not yet withdrawn over K (another root certifies it) or
        /// signed by K (it certifies another root) is withdrawn, and revoked unless it already is
        /// for good or is among <paramref name="siblings"/>: as cessation of operation, or for a
        /// compromise with <paramref name="reason"/> for one over K and <c>cACompromise</c> for one K
        /// signed. A link certificate changes nothing here. The certificate rows of those
        /// cross-certificates are locked (<see cref="CertificateRowLock"/>) before their state is judged.
        /// </summary>
        /// <returns>The certificates this revoked, and the CA certificates under which the other roots' CRLs that list a cross-certificate over K are kept.</returns>
        private async Task<(List<CertificateEntity> Revoked, List<Guid> OtherCrls)> WithdrawCrossCertificatesAsync(
            CertificateEntity certificate, RevocationReason reason, IReadOnlyCollection<CertificateEntity> siblings, DateTime now)
        {
            if (!certificate.IsCA || !CaKeyRing.CrossIsMapped(_db))
                return ([], []);
            var history = await _db.CaCertificates.FirstOrDefaultAsync(h => h.CertificateId == certificate.CertificateId);
            if (history?.Kind == CaCertificateEntity.KindCross)
            {
                if (history.WithdrawnAt == null)
                {
                    history.WithdrawnAt = now;
                    history.SupersededAt ??= now;
                    history.InChains = false;
                }
                return ([], []);
            }
            if (history != null && history.Kind != CaCertificateEntity.KindPrimary)
                return ([], []);
            if (IssuerChainResolver.OwnerOf(_db, certificate) is not { } owner)
                return ([], []);
            var keyId = history?.KeyId ?? KeyIdOf(certificate);
            if (keyId == null)
                return ([], []);

            var crosses = await CaKeyRing.CrossCertificatesOfKeyAsync(_db, owner.CaId, keyId);
            var compromise = reason is RevocationReason.KeyCompromise or RevocationReason.CACompromise;
            var revoked = new List<CertificateEntity>();
            var otherCrls = new List<Guid>();
            var crossIds = crosses.Select(c => c.CertificateId).ToList();
            var crossRows = await _db.Certificates.Where(c => crossIds.Contains(c.CertificateId)).ToListAsync();
            await CertificateRowLock.LockAsync(_db, crossRows.Where(r => !siblings.Contains(r)));
            foreach (var cross in crosses)
            {
                cross.WithdrawnAt = now;
                cross.SupersededAt ??= now;
                cross.InChains = false;
                var overKey = cross.CertificateAuthorityId == owner.CaId && cross.KeyId == keyId;
                var row = siblings.FirstOrDefault(s => s.CertificateId == cross.CertificateId)
                          ?? crossRows.FirstOrDefault(c => c.CertificateId == cross.CertificateId);
                if (row != null && !siblings.Contains(row) && !RevocationStatus.IsPermanentlyRevoked(row.Revoked, row.RevocationReason))
                {
                    if (RevocationStatus.IsOnHold(row.Revoked, row.RevocationReason) && row.InvalidityDate == null)
                        row.InvalidityDate = row.RevocationDate;
                    row.Revoked = true;
                    row.RevocationDate = now;
                    row.RevocationReason = (compromise ? (overKey ? reason : RevocationReason.CACompromise) : RevocationReason.CessationOfOperation).ToString();
                    revoked.Add(row);
                }
                if (overKey && await CaKeyRing.CrossCrlHeadAsync(_db, cross, row?.IssuerCertificateId) is Guid head && !otherCrls.Contains(head))
                    otherCrls.Add(head);
            }
            if (crosses.Count > 0)
                _logger.LogWarning("Revoking CA certificate {Serial} withdrew {Count} cross-certificate(s) of its key.", certificate.SerialNumber, crosses.Count);
            return (revoked, otherCrls);
        }

        /// <summary>The key id (SHA-256 of the SubjectPublicKeyInfo, lower-case hex) of a stored certificate; null when it cannot be read.</summary>
        private static string? KeyIdOf(CertificateEntity row)
        {
            try
            {
                var parsed = row.RawCertificate is { Length: > 0 }
                    ? new Org.BouncyCastle.X509.X509Certificate(row.RawCertificate)
                    : CertificateUtil.ParseFromPem(row.Pem);
                return CaKeyRing.KeyIdOf(parsed);
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>
        /// Refuses a change of status of a certificate whose issuing key was retired
        /// (<c>docs/plans/ca-rekey-design.md</c>, section 6), or is being retired and has signed its
        /// last CRL (<see cref="CaKeyGenerationEntity.FinalCrlNumber"/> set, the retirement's step
        /// 4): that key signs no CRL ever again, so no later CRL could carry the change. Raises
        /// <see cref="ResourceConflictException"/> with <see cref="ErrorCodes.CaKeyRetired"/>.
        /// </summary>
        private async Task EnsureIssuerKeyNotRetiredAsync(CertificateEntity certificate)
        {
            if (certificate.IssuerCertificateId is not Guid issuer
                || await CaKeyRing.GenerationOfCertificateAsync(_db, issuer) is not { } generation)
                return;
            if (generation.State == CaKeyGenerationEntity.StateRetired)
                throw new ResourceConflictException(
                    $"Certificate {certificate.SerialNumber} was issued by key generation {generation.Generation} of its CA, which was retired"
                    + (generation.RetiredAt is DateTime at ? $" at {at:O}" : string.Empty)
                    + ". That key signs nothing ever again, so its last CRL is final and this certificate's revocation status can no longer change.",
                    ErrorCodes.CaKeyRetired);
            if (generation.FinalCrlNumber is long final)
                throw new ResourceConflictException(
                    $"Certificate {certificate.SerialNumber} was issued by key generation {generation.Generation} of its CA, which is being retired and has issued its last CRL (number {final}). "
                    + "That key signs no CRL ever again, so no CRL could carry a change, and this certificate's revocation status can no longer change.",
                    ErrorCodes.CaKeyRetired);
        }

        /// <summary>
        /// The other certificates the CA of <paramref name="certificate"/> has over the same key,
        /// tracked for change: empty unless <paramref name="certificate"/> is a CA certificate that
        /// a CA owns, current or earlier (<see cref="IssuerChainResolver.SameKeyScopeAsync"/>). A CA
        /// whose certificate was renewed has more than one, and a compromised key compromises each.
        /// A link certificate of a root re-key (<c>docs/plans/ca-rekey-design.md</c>, section 5.3)
        /// stands alone unless <paramref name="reason"/> is a compromise; for a compromise the
        /// CA's link certificates over the same key are among the siblings too. A cross-certificate
        /// stands alone too, and for a compromise its siblings are only the other cross-certificates
        /// the same issuing CA signed over the same key: never the certified CA's own certificates,
        /// which the caller was not authorized for when it was authorized on the issuer.
        /// </summary>
        private async Task<List<CertificateEntity>> SameKeyCaSiblingsAsync(CertificateEntity certificate, RevocationReason? reason = null)
        {
            if (!certificate.IsCA || IssuerChainResolver.OwnerOf(_db, certificate) is not { } owner)
                return [];
            var compromise = reason is RevocationReason.KeyCompromise or RevocationReason.CACompromise;
            var history = CaKeyRing.KindIsMapped(_db)
                ? await _db.CaCertificates.AsNoTracking().FirstOrDefaultAsync(h => h.CertificateId == certificate.CertificateId)
                : null;
            if (history != null && history.Kind != CaCertificateEntity.KindPrimary && !compromise)
                return [];
            if (history?.Kind == CaCertificateEntity.KindCross)
            {
                if (history.IssuerCertificateAuthorityId is not Guid issuerCa)
                    return [];
                var sameIssuer = await _db.CaCertificates.AsNoTracking()
                    .Where(h => h.Kind == CaCertificateEntity.KindCross && h.CertificateAuthorityId == history.CertificateAuthorityId
                        && h.KeyId == history.KeyId && h.IssuerCertificateAuthorityId == issuerCa && h.CertificateId != certificate.CertificateId)
                    .Select(h => h.CertificateId)
                    .ToListAsync();
                return sameIssuer.Count == 0 ? [] : await _db.Certificates.Where(c => sameIssuer.Contains(c.CertificateId)).ToListAsync();
            }
            var scope = await IssuerChainResolver.SameKeyScopeAsync(_db, certificate.CertificateId);
            if (compromise && history != null)
                scope.AddRange(await _db.CaCertificates.AsNoTracking()
                    .Where(h => h.CertificateAuthorityId == owner.CaId && h.KeyId == history.KeyId && h.Kind != CaCertificateEntity.KindPrimary)
                    .Select(h => h.CertificateId)
                    .ToListAsync());
            scope = scope.Distinct().Where(id => id != certificate.CertificateId).ToList();
            return scope.Count == 0 ? [] : await _db.Certificates.Where(c => scope.Contains(c.CertificateId)).ToListAsync();
        }

        /// <summary>
        /// One audit row for each other certificate of the CA that the action on
        /// <paramref name="primary"/> also changed, naming <paramref name="actor"/> with the address
        /// and ceremony of the request, as the caller's own row for the primary does. A failure
        /// to audit is logged and does not undo the change, which is committed. Each row says why
        /// in <c>because</c>: by default that every certificate of a CA over one key changes
        /// together. A null <c>reason</c> records each certificate's own.
        /// </summary>
        private async Task AuditSiblingsAsync(string action, CertificateEntity primary, IReadOnlyList<CertificateEntity> siblings, string? reason, RevocationActor actor,
            string because = "Every certificate of a CA over one key is revoked, held and released together.")
        {
            if (siblings.Count == 0)
                return;
            _logger.LogWarning("{Action} of CA certificate {Serial} also applied to {Count} other certificate(s): {Serials}. {Because}",
                action, primary.SerialNumber, siblings.Count, string.Join(", ", siblings.Select(s => s.SerialNumber)), because);
            if (_audit == null)
                return;
            var owner = IssuerChainResolver.OwnerOf(_db, primary);
            foreach (var sibling in siblings)
            {
                try
                {
                    await _audit.LogAsync(action, actor.UserId, actor.Username, "Certificate", sibling.CertificateId.ToString(),
                        new { sibling.SerialNumber, Reason = reason ?? sibling.RevocationReason, SameKeyAs = primary.SerialNumber, actor.CeremonyId, Because = because },
                        sourceIp: actor.SourceIp, certificateAuthorityId: owner?.CaId, spaceId: owner?.SpaceId);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Could not audit {Action} of certificate {Serial}", action, sibling.SerialNumber);
                }
            }
        }

        /// <summary>
        /// Places a certificate on hold. Idempotent — repeating on an already-held
        /// cert returns the current state without bumping <c>RevocationDate</c>. A permanently
        /// revoked certificate throws <see cref="CertificateRevocationStateException"/> (409).
        /// An mTLS sign-in credential issued as the certificate stays unrevoked, so a release
        /// restores it, but every session of the accounts holding one is ended in the same save.
        /// The rows are judged under a row lock (<see cref="CertificateRowLock"/>), so a hold never
        /// overwrites a permanent revocation committed at the same moment. The hold takes effect
        /// only once the signer's journal has recorded it (<see cref="JournaledRevocation"/>).
        /// </summary>
        public Task<RevocationResult> HoldCertificateAsync(Guid? certificateId, string? certificateSerialNumber)
            => HoldCertificateAsync(certificateId, certificateSerialNumber, NoActor);

        /// <inheritdoc />
        public async Task<RevocationResult> HoldCertificateAsync(Guid? certificateId, string? certificateSerialNumber, RevocationActor actor)
        {
            var certEntity = await ResolveCertificateEntityAsync(certificateId, certificateSerialNumber);
            await EnsureIssuerKeyNotRetiredAsync(certEntity);

            await using var transaction = await JournaledRevocation.BeginAsync(_db);
            var siblings = await SameKeyCaSiblingsAsync(certEntity);
            await CertificateRowLock.LockAsync(_db, siblings.Prepend(certEntity));

            // Idempotent — already-held is a no-op.
            if (RevocationStatus.IsOnHold(certEntity.Revoked, certEntity.RevocationReason))
            {
                return new RevocationResult(
                    certEntity.CertificateId,
                    certEntity.SerialNumber,
                    "OnHold",
                    RevocationReason.CertificateHold,
                    certEntity.RevocationDate ?? DateTime.UtcNow,
                    null);
            }

            if (RevocationStatus.IsPermanentlyRevoked(certEntity.Revoked, certEntity.RevocationReason))
                throw new CertificateRevocationStateException(
                    "Certificate is already permanently revoked and cannot be placed on hold.", certEntity.RevocationReason);

            var now = DateTime.UtcNow;
            certEntity.Revoked = true;
            certEntity.RevocationReason = nameof(RevocationReason.CertificateHold);
            certEntity.RevocationDate = now;
            // A hold on a CA certificate holds every certificate of that CA over the same key.
            var alsoHeld = siblings.Where(s => !s.Revoked).ToList();
            foreach (var sibling in alsoHeld)
            {
                sibling.Revoked = true;
                sibling.RevocationReason = nameof(RevocationReason.CertificateHold);
                sibling.RevocationDate = now;
            }
            var holders = await MtlsCredentialStatus.HoldersOfCertificateAsync(_db, certEntity.CertificateId);
            var ended = await UserSessionTermination.EndAllSessionsAsync(_db, holders, now);
            var beneath = await EndSessionsBeneathAsync(alsoHeld.Prepend(certEntity), holders, "mtls_issuer_on_hold", now);
            await JournaledRevocation.SaveAndCommitAsync(_db, transaction, _signer, "hold", _logger);
            await RecordEndedSessionsAsync(certEntity, ended, "mtls_certificate_on_hold");
            if (beneath != null)
                await beneath.RecordAsync(_cache, _audit, actor.UserId, actor.Username);

            var crlNumber = await TryRegenerateCrlAsync(certEntity);
            await AuditSiblingsAsync(AuditActionType.CertificateHeld, certEntity, alsoHeld, nameof(RevocationReason.CertificateHold), actor);
            return new RevocationResult(
                certEntity.CertificateId,
                certEntity.SerialNumber,
                "OnHold",
                RevocationReason.CertificateHold,
                now,
                crlNumber)
            { AlsoSerialNumbers = alsoHeld.Select(s => s.SerialNumber).ToList() };
        }

        /// <summary>
        /// Releases a certificate from hold, so it is good again. A certificate that is not
        /// revoked, or is revoked permanently, throws <see cref="CertificateRevocationStateException"/> (409).
        /// The rows are judged under a row lock (<see cref="CertificateRowLock"/>), so a release never
        /// clears a permanent revocation committed at the same moment. The release takes effect
        /// only once the signer's journal has recorded it (<see cref="JournaledRevocation"/>).
        /// </summary>
        public Task<RevocationResult> UnholdCertificateAsync(Guid? certificateId, string? certificateSerialNumber)
            => UnholdCertificateAsync(certificateId, certificateSerialNumber, NoActor);

        /// <inheritdoc />
        public async Task<RevocationResult> UnholdCertificateAsync(Guid? certificateId, string? certificateSerialNumber, RevocationActor actor)
        {
            var certEntity = await ResolveCertificateEntityAsync(certificateId, certificateSerialNumber);
            await EnsureIssuerKeyNotRetiredAsync(certEntity);

            await using var transaction = await JournaledRevocation.BeginAsync(_db);
            var siblings = await SameKeyCaSiblingsAsync(certEntity);
            await CertificateRowLock.LockAsync(_db, siblings.Prepend(certEntity));

            if (!certEntity.Revoked)
                throw new CertificateRevocationStateException("Certificate is not revoked or on hold.", null);

            if (!RevocationStatus.IsOnHold(certEntity.Revoked, certEntity.RevocationReason))
                throw new CertificateRevocationStateException("Certificate is permanently revoked (reason: " +
                    certEntity.RevocationReason + "). Only certificates on hold can be reinstated.", certEntity.RevocationReason);

            var now = DateTime.UtcNow;
            certEntity.Revoked = false;
            certEntity.RevocationReason = null;
            certEntity.RevocationDate = null;
            certEntity.InvalidityDate = null;
            // Releasing a CA certificate releases every certificate of that CA over the same key
            // that is on hold. One that is permanently revoked stays revoked.
            var alsoReleased = siblings.Where(s => RevocationStatus.IsOnHold(s.Revoked, s.RevocationReason)).ToList();
            foreach (var sibling in alsoReleased)
            {
                sibling.Revoked = false;
                sibling.RevocationReason = null;
                sibling.RevocationDate = null;
                sibling.InvalidityDate = null;
            }
            await JournaledRevocation.SaveAndCommitAsync(_db, transaction, _signer, "release of the hold", _logger);

            var crlNumber = await TryRegenerateCrlAsync(certEntity);
            await AuditSiblingsAsync(AuditActionType.CertificateUnheld, certEntity, alsoReleased, null, actor);
            return new RevocationResult(
                certEntity.CertificateId,
                certEntity.SerialNumber,
                "Good",
                null,
                now,
                crlNumber)
            { AlsoSerialNumbers = alsoReleased.Select(s => s.SerialNumber).ToList() };
        }

        /// <summary>
        /// Ends, on the tracked context, the sessions of the holders of client certificates issued
        /// beneath the CA certificates among <paramref name="rows"/>, which this save revokes or
        /// holds (<see cref="MtlsIssuerSignOut.EndForRevocationAsync"/>); accounts in
        /// <paramref name="alreadyEnded"/> are left out. Null when no row is a CA certificate.
        /// A release from hold ends nothing: the certificates beneath count again.
        /// </summary>
        private async Task<MtlsIssuerSignOut?> EndSessionsBeneathAsync(IEnumerable<CertificateEntity> rows, IReadOnlyCollection<Guid> alreadyEnded, string reason, DateTime now)
        {
            var caCertificates = rows.Where(r => r.IsCA).Select(r => r.CertificateId).Distinct().ToList();
            return caCertificates.Count == 0
                ? null
                : await MtlsIssuerSignOut.EndForRevocationAsync(_db, caCertificates, reason, now, alreadyEnded);
        }

        /// <summary>
        /// After the save that ended them, drops the cached stamps of the accounts whose sessions a
        /// revocation or hold of <paramref name="cert"/> ended, and logs and audits each. Failures
        /// are logged and do not fail the revocation, which is already committed; a stale cached
        /// stamp lapses within the stamp cache's lifetime.
        /// </summary>
        private async Task RecordEndedSessionsAsync(CertificateEntity cert, IReadOnlyList<EndedSessions> ended, string reason)
        {
            if (ended.Count == 0)
                return;

            try { await UserSessionTermination.InvalidateStampCacheAsync(_cache, ended.Select(e => e.UserId)); }
            catch (Exception ex) { _logger.LogWarning(ex, "Could not drop cached security stamps after certificate {CertId} ended sessions", cert.CertificateId); }

            foreach (var e in ended)
            {
                _logger.LogInformation(
                    "Certificate {CertId} ({Reason}) was an mTLS sign-in credential of user {UserId}; ended all of that user's sessions ({Count} refresh token(s) revoked).",
                    cert.CertificateId, reason, e.UserId, e.RefreshTokensRevoked);
                if (_audit == null)
                    continue;
                try
                {
                    await _audit.LogAsync(AuditActionType.UserSessionsEnded, null, null,
                        targetEntityType: "User", targetEntityId: e.UserId.ToString(),
                        details: new { reason, username = e.Username, certificateId = cert.CertificateId, serialNumber = cert.SerialNumber, refreshTokensRevoked = e.RefreshTokensRevoked });
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Could not audit the sessions ended for user {UserId}", e.UserId);
                }
            }
        }

        /// <summary>
        /// Deprecated stub — use <see cref="CertificateIssuanceService.ReissueCertificateAsync"/> instead.
        /// </summary>
        [Obsolete("Use CertificateIssuanceService.ReissueCertificateAsync instead")]
        public Task ReissueCertificateAsync(Guid certificateId, DateTime notBefore, DateTime notAfter)
        {
            throw new InvalidOperationException("Use CertificateIssuanceService.ReissueCertificateAsync for certificate reissuance.");
        }

        /// <summary>
        /// Best-effort synchronous CRL regeneration. Resolves the CA from
        /// <see cref="CertificateEntity.IssuerCertificateId"/> when set, otherwise falls back to
        /// the signing profile linkage / issuer DN. Returns the new CRL number (or null when the
        /// CA could not be resolved, its CRL schedule is off or the regen failed) so callers can
        /// surface it in responses.
        /// Failures are logged but do not bubble up — the primary revoke write is already
        /// committed by the time this runs.
        /// </summary>
        private async Task<long?> TryRegenerateCrlAsync(CertificateEntity cert)
        {
            Guid? caId;
            try
            {
                caId = await ResolveIssuerCaIdAsync(cert);
                // The CRL is kept under the issuing CA's current certificate; a certificate issued
                // before that CA's certificate was renewed names an earlier one.
                if (caId is Guid named)
                    caId = await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(_db, named);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex,
                    "Post-revocation CRL regeneration failed for cert {CertId} / serial {Serial}; CRL will be refreshed on next scheduled run.",
                    cert.CertificateId, cert.SerialNumber);
                return null;
            }
            if (caId == null)
            {
                _logger.LogWarning(
                    "Could not resolve issuing CA for cert {CertId} / serial {Serial}; skipping CRL regeneration.",
                    cert.CertificateId, cert.SerialNumber);
                return null;
            }
            return (await TryRegenerateCrlOfAsync(caId.Value, $"cert {cert.CertificateId} / serial {cert.SerialNumber}")).Number;
        }

        /// <summary>
        /// Regenerates the full CRL kept under CA certificate <paramref name="caCertificateId"/>,
        /// and the delta CRL where one is configured. Says whether it was regenerated, with the
        /// new CRL number; a failure is logged, naming <paramref name="forWhat"/>, and not thrown.
        /// With the CA certificate's full CRL schedule turned off no full CRL is signed, and it says so.
        /// </summary>
        private async Task<(bool Regenerated, long? Number)> TryRegenerateCrlOfAsync(Guid caCertificateId, string forWhat)
        {
            try
            {
                var off = await CrlScheduleOrder.IsOffAsync(_db, caCertificateId);
                if (off)
                {
                    _logger.LogWarning(
                        "No full CRL was signed for {ForWhat}: the CRL schedule of CA certificate {CaCertificateId} is turned off, so the published CRL does not show the change.",
                        forWhat, caCertificateId);
                }
                else
                {
                    await _crlService.GenerateCrlAsync(caCertificateId);
                }

                // A delta schedule of its own is on or off by itself.
                var hasDelta = await _db.CrlConfigurations
                    .AnyAsync(c => c.CaCertificateId == caCertificateId && c.IsDelta && c.Enabled);
                if (hasDelta)
                {
                    try { await _crlService.GenerateDeltaCrlAsync(caCertificateId); }
                    catch (Exception dex) { _logger.LogWarning(dex, "Delta CRL regen failed for CA {CaId}", caCertificateId); }
                }
                if (off)
                    return (false, null);

                var latest = await _db.Crls
                    .AsNoTracking()
                    .Where(c => !c.IsDelta && c.Task != null && c.Task.CaCertificateId == caCertificateId)
                    .OrderByDescending(c => c.CrlNumber)
                    .Select(c => (long?)c.CrlNumber)
                    .FirstOrDefaultAsync();
                return (true, latest);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex,
                    "Post-revocation CRL regeneration failed for {ForWhat}; CRL will be refreshed on next scheduled run.", forWhat);
                return (false, null);
            }
        }

        /// <summary>
        /// Resolves the issuing CA's certificate ID for the supplied cert. Prefers the direct
        /// <see cref="CertificateEntity.IssuerCertificateId"/> FK; falls back to the signing
        /// profile's issuer when the FK is null (legacy rows); last resort is the CA certificates
        /// with the issuer DN: one is taken as it is, and several (a renewed CA's old and new
        /// certificates share the DN) are narrowed by key (<see cref="ResolveByKeyAsync"/>).
        /// </summary>
        private async Task<Guid?> ResolveIssuerCaIdAsync(CertificateEntity cert)
        {
            if (cert.IssuerCertificateId != null)
                return cert.IssuerCertificateId;

            if (cert.SigningProfileId != null)
            {
                var issuerId = await _db.SigningProfiles
                    .AsNoTracking()
                    .Where(sp => sp.Id == cert.SigningProfileId)
                    .Select(sp => sp.IssuerId)
                    .FirstOrDefaultAsync();
                if (issuerId != null)
                    return issuerId;
            }

            if (!string.IsNullOrWhiteSpace(cert.Issuer))
            {
                var caCerts = await _db.Certificates
                    .AsNoTracking()
                    .Where(c => c.IsCA && c.SubjectDN == cert.Issuer)
                    .Select(c => new { c.CertificateId, c.Pem })
                    .ToListAsync();
                if (caCerts.Count == 1)
                    return caCerts[0].CertificateId;
                if (caCerts.Count > 1)
                    return await ResolveByKeyAsync(cert, caCerts.Select(c => (c.CertificateId, c.Pem)).ToList());
            }

            return null;
        }

        /// <summary>
        /// Picks the issuer of <paramref name="cert"/> among CA certificates sharing its issuer DN:
        /// those whose key verifies its signature. One such certificate is the issuer. Several
        /// (a CA renewed on the same key) must all belong to one CA
        /// (<see cref="IssuerChainResolver.OwnerOf(ModularCADbContext, Guid)"/>), whose current
        /// certificate is preferred when it carries that key, since its CRL covers every same-key
        /// certificate; otherwise the newest of them. Null when no candidate signed it, the signers
        /// belong to different CAs, or the certificate cannot be parsed.
        /// </summary>
        private async Task<Guid?> ResolveByKeyAsync(CertificateEntity cert, List<(Guid Id, string Pem)> candidates)
        {
            Org.BouncyCastle.X509.X509Certificate leaf;
            try
            {
                leaf = cert.RawCertificate is { Length: > 0 } raw
                    ? new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(raw)
                    : ModularCA.Shared.Utils.CertificateUtil.ParseFromPem(cert.Pem);
            }
            catch
            {
                return null;
            }

            var signers = new List<(Guid Id, DateTime NotBefore)>();
            foreach (var (id, pem) in candidates)
            {
                try
                {
                    var issuer = ModularCA.Shared.Utils.CertificateUtil.ParseFromPem(pem);
                    SignatureVerification.VerifyCertificate(leaf, KeyCodec.PublicKeyOf(issuer));
                    signers.Add((id, issuer.NotBefore));
                }
                catch
                {
                    // Not this key, or not a parsable certificate.
                }
            }
            if (signers.Count == 0)
                return null;
            if (signers.Count == 1)
                return signers[0].Id;

            var owners = signers.Select(s => IssuerChainResolver.OwnerOf(_db, s.Id)?.CaId).Distinct().ToList();
            if (owners.Count != 1 || owners[0] is not Guid caId)
                return null;

            var currentId = await _db.CertificateAuthorities.AsNoTracking()
                .Where(ca => ca.Id == caId)
                .Select(ca => ca.CertificateId)
                .FirstOrDefaultAsync();
            if (currentId is Guid current && signers.Any(s => s.Id == current))
                return current;
            return signers.OrderByDescending(s => s.NotBefore).First().Id;
        }

        /// <summary>
        /// Sends a fire-and-forget revocation notification to administrators.
        /// Errors are logged but do not propagate to the caller.
        /// </summary>
        private async Task NotifyRevocationAsync(string subjectDN, string serial, string reason)
        {
            try
            {
                await _notifications.NotifyCertRevokedAsync(subjectDN, serial, reason);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send revocation notification for certificate {Serial}", serial);
            }
        }

        /// <summary>
        /// Resolves the certificate a revocation operation targets, preferring the primary key.
        /// <para>
        /// A serial number does NOT identify a certificate on its own. X.509 requires serials to be
        /// unique only within an issuer, and the schema models exactly that: the unique index on
        /// <c>Certificates</c> is <c>(SerialNumber, Issuer)</c>, not <c>SerialNumber</c>. So a
        /// bare <c>FirstOrDefault(c =&gt; c.SerialNumber == s)</c> asks the database for "any row
        /// with this serial" and silently accepts whichever one it returns first — a choice with
        /// no defined ordering, which the engine may answer differently between two calls in the
        /// same request.
        /// </para>
        /// <para>
        /// For a mutation that revokes a certificate that is not an acceptable failure mode, so a
        /// serial matching more than one row is rejected outright rather than resolved by guess.
        /// Callers that can supply <paramref name="certificateId"/> should always do so; the serial
        /// overload exists for protocol paths that only ever see a serial on the wire.
        /// </para>
        /// <para>
        /// The refusals belong to the <see cref="RequestValidationException"/> family, so a path
        /// without its own catch answers them through <c>RequestValidationMiddleware</c> instead of
        /// the global handler's 500. They used to be bare <see cref="InvalidOperationException"/>s.
        /// </para>
        /// </summary>
        /// <exception cref="ResourceNotFoundException">
        /// No certificate matches (404, <see cref="ErrorCodes.ResourceNotFound"/>).
        /// </exception>
        /// <exception cref="ResourceConflictException">
        /// The serial matches certificates of more than one issuer (409,
        /// <see cref="ErrorCodes.CertificateSerialAmbiguous"/>).
        /// </exception>
        /// <exception cref="InvalidRequestException">
        /// Neither an ID nor a serial number was supplied (400, <see cref="ErrorCodes.RequestInvalid"/>).
        /// </exception>
        private async Task<CertificateEntity> ResolveCertificateEntityAsync(Guid? certificateId, string? certificateSerialNumber)
        {
            if (certificateId.HasValue)
            {
                return await _db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == certificateId.Value)
                    ?? throw new ResourceNotFoundException("Certificate", "Certificate not found.", certificateId.Value.ToString());
            }

            if (string.IsNullOrWhiteSpace(certificateSerialNumber))
                throw new InvalidRequestException("Neither a certificate ID nor a serial number was supplied.");

            var resolution = await _db.Certificates.ResolveBySerialAsync(certificateSerialNumber);

            if (resolution.Outcome == SerialResolution.NotFound)
                throw new ResourceNotFoundException("Certificate", "Certificate not found.", certificateSerialNumber);

            if (resolution.Outcome == SerialResolution.Ambiguous)
            {
                _logger.LogError(
                    "Refusing to act on serial {Serial}: it matches more than one certificate (issuers differ). "
                    + "Re-issue the request against the certificate ID.", certificateSerialNumber);
                throw new ResourceConflictException(
                    $"Serial number '{certificateSerialNumber}' matches more than one certificate. "
                    + "Serials are unique only per issuer — retry using the certificate ID.",
                    ErrorCodes.CertificateSerialAmbiguous);
            }

            return resolution.Certificate!;
        }
    }
}
