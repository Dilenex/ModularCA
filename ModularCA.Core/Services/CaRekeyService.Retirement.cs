using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>A certificate the retirement of a CA key revokes: issued by that key, not expired and not already revoked for good.</summary>
/// <param name="CertificateId">The certificate.</param>
/// <param name="SerialNumber">Its serial.</param>
/// <param name="SubjectDN">Its subject.</param>
/// <param name="NotAfter">Its end of validity.</param>
/// <param name="Kind"><c>Leaf</c>, <c>Helper</c> (the key's timestamp or CMP signer), <c>ChildCa</c> (a child CA's certificate), <c>Link</c> (a link certificate of a root re-key) or <c>Cross</c> (a cross-certificate the key signed over another root's key).</param>
/// <param name="Reason">The reason it is revoked with: <c>Superseded</c> for a leaf or helper, <c>CessationOfOperation</c> for a child CA's certificate, a link or a cross-certificate.</param>
/// <param name="OnHold">Whether it is on hold now; a hold becomes the permanent reason.</param>
public sealed record CaKeyRetirementCertificate(Guid CertificateId, string SerialNumber, string SubjectDN, DateTime NotAfter, string Kind, string Reason, bool OnHold)
{
    /// <summary>
    /// For a child CA's certificate (<c>ChildCa</c>): how many certificates that have not expired
    /// and are not revoked for good sit below it, issued while it was the child's certificate and
    /// below any CA certificate among those; their chains through it stop validating once it is
    /// revoked. 0 for every other kind.
    /// </summary>
    public int ValidBelow { get; init; }
}

/// <summary>What retiring one key of a CA would do, worked out before anything is revoked or signed (dry run).</summary>
/// <param name="Ca">The CA.</param>
/// <param name="Generation">The key generation retired.</param>
/// <param name="HeadSerialNumber">Serial of the generation's head certificate.</param>
/// <param name="StillValid">The certificates the key issued that it revokes.</param>
/// <param name="OwnCertificates">An intermediate's own certificates over the key, revoked once the key is retired; empty for a root.</param>
/// <param name="Blocking">What stops the retirement now, each with its reason; empty when nothing does.</param>
/// <param name="FinalCrlNextUpdate">The nextUpdate the key's last CRL would carry: the latest notAfter of what it lists; null when it lists nothing.</param>
/// <param name="OcspResponderNotAfter">When the key's OCSP responder certificate expires, after which OCSP for its certificates ends; null when it has none.</param>
public sealed record CaKeyRetirementPlan(CertificateAuthorityEntity Ca, CaKeyGenerationEntity Generation, string? HeadSerialNumber,
    IReadOnlyList<CaKeyRetirementCertificate> StillValid, IReadOnlyList<CaKeyRetirementCertificate> OwnCertificates, IReadOnlyList<string> Blocking, DateTime? FinalCrlNextUpdate, DateTime? OcspResponderNotAfter)
{
    /// <summary>
    /// How many certificates sit below the child CA certificates the retirement revokes, all of
    /// them together (<see cref="CaKeyRetirementCertificate.ValidBelow"/>). Above zero, the
    /// retirement proceeds only with the operator's acknowledgment.
    /// </summary>
    public int ValidBelow => StillValid.Sum(c => c.ValidBelow);

    /// <summary>The parameters a <c>RetireCaKey</c> ceremony carries for this plan, with whether the initiator acknowledged the old chains below it.</summary>
    public RetireCaKeyCeremonyParameters ToParameters(bool acknowledgeOldChains = false) => new()
    {
        CaId = Ca.Id,
        CaName = Ca.Name,
        Generation = Generation.Generation,
        KeyId = Generation.KeyId,
        HeadCertificateId = Generation.HeadCertificateId,
        HeadSerialNumber = HeadSerialNumber ?? string.Empty,
        StillValid = StillValid.Count,
        ValidBelow = ValidBelow,
        AcknowledgeOldChains = acknowledgeOldChains,
        SpaceId = Ca.SpaceId,
    };
}

/// <summary>A retired key.</summary>
/// <param name="Generation">The generation, retired.</param>
/// <param name="Revoked">How many certificates this call revoked.</param>
/// <param name="FinalCrlNumber">The number of the key's last CRL.</param>
/// <param name="FinalCrlNextUpdate">Its nextUpdate.</param>
/// <param name="Resumed">Whether the signer had already retired the key and this call only brought the database to it.</param>
/// <param name="Incomplete">What of the after-steps did not finish, or what to know, each with its reason.</param>
public sealed record CaKeyRetirementResult(CaKeyGenerationEntity Generation, int Revoked, long? FinalCrlNumber, DateTime? FinalCrlNextUpdate, bool Resumed,
    IReadOnlyList<string> Incomplete)
{
    /// <summary>How many certificates sat below the child CA certificates this call revoked, counted when it ran; the acknowledgment covered them.</summary>
    public int ValidBelow { get; init; }
}

/// <summary>
/// Retirement of a CA key a re-key replaced (<c>docs/plans/ca-rekey-design.md</c>, section 6,
/// slice 4): the key signs nothing ever again, its last CRL stays served at its address, and the
/// certificates it issued that are still valid are revoked first.
/// </summary>
/// <remarks>
/// <para>
/// <b>Plan</b> (<see cref="PlanRetirementAsync"/>), a dry run: what is revoked and what stops it.
/// Step 1 refuses while a child CA would be left with no certificate in service over one of its
/// keys that still has unexpired certificates below it, and, without the operator's
/// acknowledgment, while unexpired certificates sit below the child CA certificates it revokes.
/// <b>Retire</b> (<see cref="RetireKeyAsync"/>), each step repeatable: (2) every certificate the
/// key issued that has not expired and is not revoked for good is revoked, leaves and helpers as
/// superseded, child CAs' certificates, link certificates and cross-certificates as cessation of
/// operation, a hold made permanent, each certificate alone; the key's link certificates are
/// withdrawn, and so is every cross-certificate the key signed or that certifies it, the CRL of the
/// other root's key that signed one over this key being generated at once; (3) the key keeps
/// the OCSP responder it has, and when that certificate ends before the last CRL does this is
/// reported; (4) the key signs its last CRL (<see cref="ICrlService.GenerateFinalCrlAsync"/>), and
/// one transaction records its number and nextUpdate on the generation and stops the key's CRL
/// schedules; (5) the signer retires the key; (6) one transaction makes the generation retired
/// and, for an intermediate, revokes its own certificates over the key (cessation of operation),
/// which the parent's next CRL lists.
/// The signer acts before the database: a stop after step 5 leaves the key retired in the signer
/// and revocation-only in the database, which reconcile completes (<see cref="ReconcileAsync"/>).
/// Each revocation these steps write judges the row as it stands under its row lock
/// (<see cref="CertificateRowLock"/>): one revoked for good meanwhile keeps its reason and date.
/// </para>
/// </remarks>
public sealed partial class CaRekeyService
{
    /// <summary>The kinds of <see cref="CaKeyRetirementCertificate"/>.</summary>
    private const string RetiredLeaf = "Leaf", RetiredHelper = "Helper", RetiredChildCa = "ChildCa", RetiredLink = "Link", RetiredCross = "Cross", RetiredOwn = "OwnCertificate";

    /// <summary>
    /// Works out the retirement of key generation <paramref name="generation"/> of CA
    /// <paramref name="caId"/> at <paramref name="now"/>, and refuses what cannot be retired.
    /// What stops it until something else is done is listed in <see cref="CaKeyRetirementPlan.Blocking"/>;
    /// the certificates below the child CA certificates it revokes, which need the operator's
    /// acknowledgment, are counted on each (<see cref="CaKeyRetirementCertificate.ValidBelow"/>).
    /// </summary>
    /// <exception cref="ResourceNotFoundException">No such X.509 CA or key generation.</exception>
    /// <exception cref="ConfigurationValidationException">The CA is the system signing CA (<see cref="ErrorCodes.CaRekeyNotBuiltForCa"/>), or the key is on a token (<see cref="ErrorCodes.CaRekeyHsmKeyUnsupported"/>).</exception>
    /// <exception cref="ResourceConflictException">The generation is not revocation-only (<see cref="ErrorCodes.CaRekeyState"/>).</exception>
    public async Task<CaKeyRetirementPlan> PlanRetirementAsync(Guid caId, int generation, DateTime now, CancellationToken ct = default)
    {
        var (ca, row) = await RetirementTargetAsync(caId, generation, ct);
        if (row.State != CaKeyGenerationEntity.StateRevocationOnly)
            throw new ResourceConflictException(
                row.State == CaKeyGenerationEntity.StateRetired
                    ? $"Key generation {generation} of CA '{ca.Name}' is already retired."
                    : $"Key generation {generation} of CA '{ca.Name}' is {row.State}; only a key a re-key replaced (revocation-only) is retired.",
                ErrorCodes.CaRekeyState);
        var issuers = await KeyCertificateIdsAsync(row, ct);
        var stillValid = await WithValidBelowAsync(await StillValidAsync(ca, row, issuers, now, ct), now, ct);
        var blocking = await RetirementBlockersAsync(ca, issuers, now, ct);
        var listedUntil = await db.Certificates.AsNoTracking()
            .Where(c => c.IssuerCertificateId != null && issuers.Contains(c.IssuerCertificateId.Value) && !issuers.Contains(c.CertificateId)
                        && c.NotAfter > now && c.CertificateId != row.OcspResponderCertificateId)
            .Select(c => (DateTime?)c.NotAfter)
            .MaxAsync(ct);
        var responderEnds = row.OcspResponderCertificateId is Guid responder
            ? await db.Certificates.AsNoTracking().Where(c => c.CertificateId == responder).Select(c => (DateTime?)c.NotAfter).FirstOrDefaultAsync(ct)
            : null;
        var headSerial = await db.Certificates.AsNoTracking().Where(c => c.CertificateId == row.HeadCertificateId).Select(c => c.SerialNumber).FirstOrDefaultAsync(ct);
        var own = (await OwnCertificatesAsync(ca, row, now, ct))
            .Select(c => new CaKeyRetirementCertificate(c.CertificateId, c.SerialNumber, c.SubjectDN, DateTime.SpecifyKind(c.NotAfter, DateTimeKind.Utc),
                RetiredOwn, nameof(RevocationReason.CessationOfOperation), RevocationStatus.IsOnHold(c.Revoked, c.RevocationReason)))
            .ToList();
        return new CaKeyRetirementPlan(ca, row, headSerial, stillValid, own, blocking, listedUntil, responderEnds);
    }

    /// <summary>
    /// Retires key generation <paramref name="generation"/> of CA <paramref name="caId"/>; see the
    /// type's remarks for the steps. When the signer already reports the key retired, only the
    /// database is brought to it, and nothing blocks that. <paramref name="ceremonyId"/> is the
    /// approved <c>RetireCaKey</c> ceremony, or null where the CA's scope waives one; the signer
    /// checks it either way. The certificates below the child CA certificates it revokes are
    /// counted again here: with any, it proceeds only when <paramref name="acknowledgeOldChains"/>,
    /// and reports the count in <see cref="CaKeyRetirementResult.Incomplete"/>, beside
    /// <paramref name="acknowledgedValidBelow"/> (the count the ceremony carried) when the two differ.
    /// </summary>
    /// <exception cref="ResourceConflictException">The generation is already retired or not revocation-only (<see cref="ErrorCodes.CaRekeyState"/>).</exception>
    /// <exception cref="ConfigurationValidationException">A child CA still depends on the key, or certificates sit below the child CA certificates it revokes and the old chains were not acknowledged (<see cref="ErrorCodes.CaKeyRetirementBlocked"/>); or as <see cref="PlanRetirementAsync"/>.</exception>
    /// <exception cref="SigningRefusedException">The signer refused the last CRL or the retirement.</exception>
    public async Task<CaKeyRetirementResult> RetireKeyAsync(Guid caId, int generation, Guid? ceremonyId, string? actor, CancellationToken ct = default,
        bool acknowledgeOldChains = false, int? acknowledgedValidBelow = null)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Retiring a CA key");
        var (ca, row) = await RetirementTargetAsync(caId, generation, ct);
        if (row.State == CaKeyGenerationEntity.StateRetired)
            throw new ResourceConflictException($"Key generation {generation} of CA '{ca.Name}' is already retired.", ErrorCodes.CaRekeyState);
        if (row.State != CaKeyGenerationEntity.StateRevocationOnly)
            throw new ResourceConflictException(
                $"Key generation {generation} of CA '{ca.Name}' is {row.State}; only a key a re-key replaced (revocation-only) is retired.", ErrorCodes.CaRekeyState);

        if (await SignerStateAsync(ca, row.HeadCertificateId, ct) == CaKeyGenerationEntity.StateRetired)
        {
            var resumed = await CompleteRetirementAsync(row.Id, ceremonyId, ct);
            logger.LogWarning("CA '{Name}' ({CaId}): the signer had already retired key generation {Generation}; the database now says so too.", ca.Name, ca.Id, generation);
            return resumed with { Resumed = true };
        }

        var now = DateTime.UtcNow;
        var issuers = await KeyCertificateIdsAsync(row, ct);
        var blocking = await RetirementBlockersAsync(ca, issuers, now, ct);
        if (blocking.Count > 0)
            throw new ConfigurationValidationException(
                $"Key generation {generation} of CA '{ca.Name}' is not retired yet: {string.Join(" ", blocking)}", ErrorCodes.CaKeyRetirementBlocked);
        var stillValid = await WithValidBelowAsync(await StillValidAsync(ca, row, issuers, now, ct), now, ct);
        var validBelow = stillValid.Sum(c => c.ValidBelow);
        if (validBelow > 0 && !acknowledgeOldChains)
            throw new ConfigurationValidationException(
                $"Key generation {generation} of CA '{ca.Name}' is not retired yet: {OldChainsRefusal(validBelow)}"
                + (ceremonyId != null ? " This ceremony was opened without that acknowledgment; open a new retirement with it." : string.Empty),
                ErrorCodes.CaKeyRetirementBlocked);

        var incomplete = new List<string>();
        if (validBelow > 0)
        {
            var counted = acknowledgedValidBelow is int carried && carried != validBelow
                ? $" The retirement was approved with {carried} counted; {validBelow} were counted when it ran, and the acknowledgment covers them."
                : string.Empty;
            incomplete.Add($"{validBelow} certificate(s) that have not expired sit below the child CA certificates this retirement revokes (old chains, acknowledged). "
                + "Servers that still send those child certificates need the child's current chain installed, or their certificates reissued." + counted);
            logger.LogWarning("CA '{Name}' ({CaId}): retiring key generation {Generation} revokes child CA certificates with {ValidBelow} unexpired certificate(s) below them (acknowledged; {Carried} counted when approved).",
                ca.Name, ca.Id, generation, validBelow, acknowledgedValidBelow);
        }
        // Step 2: what the key issued that is still valid is revoked, each certificate alone; its links are withdrawn.
        var revoked = await RevokeStillValidAsync(ca, row, stillValid, now, actor, ct);
        var withdrawnOldWithNew = await WithdrawLinksOfAsync(ca, row, now, ct);
        foreach (var otherRootCrl in await WithdrawCrossesOfAsync(ca, row, now, ct))
        {
            try
            {
                await crlService.GenerateCrlAsync(otherRootCrl, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "CA '{Name}': the CRL of the root that cross-certified the retired key could not be generated; the scheduler generates the next one.", ca.Name);
                incomplete.Add($"The CRL of the root that cross-certified this key, which lists the withdrawn cross-certificate, was not generated: {ex.Message}");
            }
            db.ChangeTracker.Clear();
        }
        if (withdrawnOldWithNew && ca.CertificateId is Guid activeHead)
        {
            try
            {
                await crlService.GenerateCrlAsync(activeHead, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "CA '{Name}': the active key's CRL listing the withdrawn OldWithNew link could not be generated; the scheduler generates the next one.", ca.Name);
                incomplete.Add($"The active key's CRL, which lists the withdrawn OldWithNew link, was not generated: {ex.Message}");
            }
            db.ChangeTracker.Clear();
        }

        // Step 4: the last CRL, then its number and nextUpdate on the generation and the key's schedules stopped.
        var final = await crlService.GenerateFinalCrlAsync(row.HeadCertificateId, ct);
        db.ChangeTracker.Clear();
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            var tracked = await db.CaKeyGenerations.FirstAsync(g => g.Id == row.Id, ct);
            tracked.FinalCrlNumber = final.CrlNumber;
            tracked.FinalCrlNextUpdate = DateTime.SpecifyKind(final.NextUpdate, DateTimeKind.Utc);
            tracked.RetireCeremonyId = ceremonyId;
            foreach (var schedule in await db.CrlConfigurations.Where(c => c.CaCertificateId == row.HeadCertificateId && c.Enabled).ToListAsync(ct))
                schedule.Enabled = false;
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();

        // Step 3, reported: the key's responder keeps answering until its certificate ends.
        if (row.OcspResponderCertificateId is Guid responder
            && await db.Certificates.AsNoTracking().Where(c => c.CertificateId == responder).Select(c => (DateTime?)c.NotAfter).FirstOrDefaultAsync(ct) is DateTime responderEnds
            && responderEnds < final.NextUpdate)
            incomplete.Add($"The key's OCSP responder certificate ends at {responderEnds:O}, before its last CRL does ({final.NextUpdate:O}); after that its certificates' status is in the last CRL only.");

        // Step 5: the signer; from its answer on the key signs nothing.
        await signer.RetireKeyAsync(new KeyRef(row.HeadCertificateId), KeyContext(ca, ceremonyId), ct);

        // Step 6.
        var result = await CompleteRetirementAsync(row.Id, ceremonyId, ct);
        logger.LogWarning("CA '{Name}' ({CaId}): key generation {Generation} was retired by {Actor}; {Revoked} certificate(s) revoked, last CRL number {Number} stands until {NextUpdate:O}.",
            ca.Name, ca.Id, generation, actor, revoked, final.CrlNumber, final.NextUpdate);
        return result with { Revoked = revoked + result.Revoked, Incomplete = [.. incomplete, .. result.Incomplete], ValidBelow = validBelow };
    }

    /// <summary>
    /// The refusal of a retirement whose child CA certificates have <paramref name="validBelow"/>
    /// unexpired certificates below them and no acknowledgment: what happens to their chains and
    /// what to do first.
    /// </summary>
    public static string OldChainsRefusal(int validBelow)
        => $"{validBelow} certificate(s) that have not expired sit below the child CA certificates this retirement revokes. "
           + "Servers that still send those earlier child certificates in their chain stop validating for clients that do not find the child's current certificate themselves. "
           + "Install the child's current chain on those servers or reissue those certificates, then retire with the acknowledgment (acknowledgeOldChains).";

    /// <summary>
    /// Step 6: in one transaction the generation becomes retired, with when, the ceremony, and its
    /// last CRL's number and nextUpdate (the CRL stored for the key when step 4's record was lost);
    /// the key's CRL schedules stay stopped. An intermediate's own certificates over the key
    /// (<see cref="OwnCertificatesAsync"/>) are revoked in the same transaction, each judged again
    /// under its row lock, and the CRL of each parent key that issued one is generated after it;
    /// one that fails is reported, and the scheduler generates the next.
    /// </summary>
    private async Task<CaKeyRetirementResult> CompleteRetirementAsync(Guid generationId, Guid? ceremonyId, CancellationToken ct)
    {
        db.ChangeTracker.Clear();
        var ownIssuers = new List<Guid>();
        var ownRevoked = 0;
        CertificateAuthorityEntity? ca = null;
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            var row = await db.CaKeyGenerations.FirstAsync(g => g.Id == generationId, ct);
            if (row.State != CaKeyGenerationEntity.StateRetired)
            {
                var now = DateTime.UtcNow;
                ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == row.CertificateAuthorityId, ct);
                var own = ca == null ? [] : (await OwnCertificatesAsync(ca, row, now, ct)).Select(c => c.CertificateId).ToList();
                foreach (var tracked in await LockedCertificatesAsync(own, ct))
                {
                    if (RevocationStatus.IsPermanentlyRevoked(tracked.Revoked, tracked.RevocationReason))
                        continue;
                    Revoke(tracked, now);
                    ownRevoked++;
                    if (tracked.IssuerCertificateId is Guid issuer && !ownIssuers.Contains(issuer))
                        ownIssuers.Add(issuer);
                }
                if (row.FinalCrlNumber == null && await crlService.GetLatestCrlRawAsync(row.HeadCertificateId, ct) is { } stored)
                {
                    row.FinalCrlNumber = stored.CrlNumber;
                    row.FinalCrlNextUpdate = DateTime.SpecifyKind(stored.NextUpdate, DateTimeKind.Utc);
                }
                row.State = CaKeyGenerationEntity.StateRetired;
                row.RetiredAt = DateTime.UtcNow;
                row.RetireCeremonyId ??= ceremonyId;
                row.PendingKeyRef = null;
                foreach (var schedule in await db.CrlConfigurations.Where(c => c.CaCertificateId == row.HeadCertificateId && c.Enabled).ToListAsync(ct))
                    schedule.Enabled = false;
                await db.SaveChangesAsync(ct);
            }
            await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();
        var incomplete = new List<string>();
        foreach (var issuer in ownIssuers)
        {
            // The parent key's CRL is stored under the head certificate of its generation.
            var parentKey = await CaKeyRing.GenerationOfCertificateAsync(db, issuer, ct);
            if (parentKey is { State: not (CaKeyGenerationEntity.StateActive or CaKeyGenerationEntity.StateRevocationOnly) })
                continue;
            try
            {
                await crlService.GenerateCrlAsync(parentKey?.HeadCertificateId ?? issuer, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "CA '{Name}': the parent's CRL listing the retired key's own certificate could not be generated; the scheduler generates the next one.", ca?.Name);
                incomplete.Add($"The parent CA's CRL, which lists this CA's revoked certificate over the retired key, was not generated: {ex.Message}");
            }
            db.ChangeTracker.Clear();
        }
        if (ownRevoked > 0)
            logger.LogWarning("CA '{Name}': {Count} certificate(s) of its own over retired key generation were revoked (cessation of operation).", ca?.Name, ownRevoked);
        var retired = await db.CaKeyGenerations.AsNoTracking().FirstAsync(g => g.Id == generationId, ct);
        return new CaKeyRetirementResult(retired, ownRevoked, retired.FinalCrlNumber, retired.FinalCrlNextUpdate, false, incomplete);
    }

    /// <summary>
    /// The certificates of intermediate <paramref name="ca"/> over the generation's key that its
    /// parent issued, not expired at <paramref name="now"/> and not revoked for good: what
    /// retirement revokes last. Empty for a root, whose certificates over the key are self-signed
    /// or links.
    /// </summary>
    private async Task<List<CertificateEntity>> OwnCertificatesAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity row, DateTime now, CancellationToken ct)
    {
        if (ca.ParentCaId == null)
            return [];
        var ids = CaKeyRing.KindIsMapped(db)
            ? await db.CaCertificates.AsNoTracking()
                .Where(h => h.CertificateAuthorityId == ca.Id && h.KeyId == row.KeyId && h.Kind == CaCertificateEntity.KindPrimary)
                .Select(h => h.CertificateId)
                .ToListAsync(ct)
            : [];
        if (!ids.Contains(row.HeadCertificateId))
            ids.Add(row.HeadCertificateId);
        var rows = await db.Certificates.AsNoTracking()
            .Where(c => ids.Contains(c.CertificateId) && c.NotAfter > now && c.IssuerCertificateId != null && c.IssuerCertificateId != c.CertificateId)
            .ToListAsync(ct);
        return rows.Where(c => !RevocationStatus.IsPermanentlyRevoked(c.Revoked, c.RevocationReason)).ToList();
    }

    /// <summary>
    /// The retirement part of reconcile: a revocation-only generation of <paramref name="ca"/> that
    /// the signer reports retired is brought to retired (step 6). Null when there is none.
    /// </summary>
    private async Task<CaRekeyReconcileResult?> ReconcileRetirementAsync(CertificateAuthorityEntity ca, List<CaKeyGenerationEntity> generations, CancellationToken ct)
    {
        var replaced = generations.Where(g => g.State == CaKeyGenerationEntity.StateRevocationOnly).ToList();
        if (replaced.Count == 0)
            return null;
        var keys = await signer.ListKeysAsync(SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, ca.Id, ca.SpaceId), ct);
        var completed = new List<int>();
        foreach (var row in replaced)
        {
            if (X509SignerKeys.Find(keys, row.HeadCertificateId)?.State != CaKeyGenerationEntity.StateRetired)
                continue;
            await CompleteRetirementAsync(row.Id, row.RetireCeremonyId, ct);
            completed.Add(row.Generation);
        }
        if (completed.Count == 0)
            return null;
        return new CaRekeyReconcileResult(ca.Id,
            $"The signer had retired key generation(s) {string.Join(", ", completed)} of CA '{ca.Name}'; the database now says so too.", true, []);
    }

    /// <summary>The state the signer reports for the key of <paramref name="headCertificateId"/>; null when it reports none.</summary>
    private async Task<string?> SignerStateAsync(CertificateAuthorityEntity ca, Guid headCertificateId, CancellationToken ct)
    {
        var keys = await signer.ListKeysAsync(SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, ca.Id, ca.SpaceId), ct);
        return X509SignerKeys.Find(keys, headCertificateId)?.State;
    }

    /// <summary>The CA and the generation a retirement names, with what is never retired in this version refused.</summary>
    private async Task<(CertificateAuthorityEntity Ca, CaKeyGenerationEntity Generation)> RetirementTargetAsync(Guid caId, int generation, CancellationToken ct)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, ct)
            ?? throw new ResourceNotFoundException("Certificate authority", $"No X.509 certificate authority {caId} exists.", caId.ToString());
        var row = CaKeyRing.IsMapped(db)
            ? await db.CaKeyGenerations.AsNoTracking().FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.Generation == generation, ct)
            : null;
        if (row == null)
            throw new ResourceNotFoundException("Key generation", $"CA {caId} has no key generation {generation}.", generation.ToString());
        if (string.Equals(ca.Label, "system-signing-ca", StringComparison.OrdinalIgnoreCase))
            throw new ConfigurationValidationException(
                "The system signing CA's keys are not retired in this version: secrets sealed before its re-key keep naming the earlier key, and nothing moves them yet. "
                + "The earlier key stays revocation-only and signs nothing new.", ErrorCodes.CaRekeyNotBuiltForCa);
        if (!string.Equals(row.KeyStorageType, "Software", StringComparison.OrdinalIgnoreCase) || row.HsmKeyLabel != null)
            throw new ConfigurationValidationException(
                $"Key generation {generation} of CA '{ca.Name}' is held on a token; this version retires only keys the signer holds in software.", ErrorCodes.CaRekeyHsmKeyUnsupported);
        return (ca, row);
    }

    /// <summary>The certificates over the generation's key (every kind the CA records with that key) and its head: what the key's own certificates are, and what certificates it issued name as issuer.</summary>
    private async Task<List<Guid>> KeyCertificateIdsAsync(CaKeyGenerationEntity row, CancellationToken ct)
    {
        var ids = CaKeyRing.KindIsMapped(db)
            ? await db.CaCertificates.AsNoTracking()
                .Where(h => h.CertificateAuthorityId == row.CertificateAuthorityId && h.KeyId == row.KeyId)
                .Select(h => h.CertificateId)
                .ToListAsync(ct)
            : [];
        if (!ids.Contains(row.HeadCertificateId))
            ids.Add(row.HeadCertificateId);
        return ids;
    }

    /// <summary>
    /// What the key issued that has not expired at <paramref name="now"/> and is not revoked for
    /// good, but its own certificates and its OCSP responder's, which keeps answering; each with
    /// its kind and the reason retirement revokes it with.
    /// </summary>
    private async Task<List<CaKeyRetirementCertificate>> StillValidAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity row, List<Guid> issuers, DateTime now, CancellationToken ct)
    {
        var rows = await db.Certificates.AsNoTracking()
            .Where(c => c.IssuerCertificateId != null && issuers.Contains(c.IssuerCertificateId.Value) && !issuers.Contains(c.CertificateId)
                        && c.NotAfter > now && c.CertificateId != row.OcspResponderCertificateId)
            .Select(c => new { c.CertificateId, c.SerialNumber, c.SubjectDN, c.NotAfter, c.Revoked, c.RevocationReason, c.IsCA })
            .ToListAsync(ct);
        rows = rows.Where(c => !RevocationStatus.IsPermanentlyRevoked(c.Revoked, c.RevocationReason)).ToList();
        var ids = rows.Select(c => c.CertificateId).ToList();
        var links = CaKeyRing.LinksAreMapped(db)
            ? await db.CaCertificates.AsNoTracking()
                .Where(h => h.CertificateAuthorityId == ca.Id && ids.Contains(h.CertificateId) && h.Kind != CaCertificateEntity.KindPrimary)
                .Select(h => h.CertificateId)
                .ToListAsync(ct)
            : [];
        // A cross-certificate the key signed is owned by the root it certifies, not by this CA.
        var crosses = CaKeyRing.CrossIsMapped(db)
            ? await db.CaCertificates.AsNoTracking()
                .Where(h => ids.Contains(h.CertificateId) && h.Kind == CaCertificateEntity.KindCross)
                .Select(h => h.CertificateId)
                .ToListAsync(ct)
            : [];
        var helpers = new[] { row.TsaCertificateId, row.CmpSigningCertificateId }.OfType<Guid>().ToHashSet();
        return rows.Select(c =>
        {
            var kind = links.Contains(c.CertificateId) ? RetiredLink
                : crosses.Contains(c.CertificateId) ? RetiredCross
                : helpers.Contains(c.CertificateId) ? RetiredHelper
                : c.IsCA ? RetiredChildCa : RetiredLeaf;
            var reason = kind is RetiredLink or RetiredChildCa or RetiredCross ? nameof(RevocationReason.CessationOfOperation) : nameof(RevocationReason.Superseded);
            return new CaKeyRetirementCertificate(c.CertificateId, c.SerialNumber, c.SubjectDN, DateTime.SpecifyKind(c.NotAfter, DateTimeKind.Utc), kind, reason,
                RevocationStatus.IsOnHold(c.Revoked, c.RevocationReason));
        }).OrderBy(c => c.Kind).ThenBy(c => c.NotAfter).ToList();
    }

    /// <summary>How deep below a child CA's certificate <see cref="ValidBelowAsync"/> looks: CA certificates under CA certificates, this many levels at most.</summary>
    private const int ValidBelowDepth = 8;

    /// <summary>How many certificate rows one locked revocation write of step 2 takes at most.</summary>
    private const int RevocationBatch = 500;

    /// <summary>
    /// <paramref name="stillValid"/> with each child CA's certificate given the count of what sits
    /// below it (<see cref="ValidBelowAsync"/>); every other entry unchanged.
    /// </summary>
    private async Task<List<CaKeyRetirementCertificate>> WithValidBelowAsync(List<CaKeyRetirementCertificate> stillValid, DateTime now, CancellationToken ct)
    {
        var counted = new List<CaKeyRetirementCertificate>(stillValid.Count);
        foreach (var entry in stillValid)
            counted.Add(entry.Kind == RetiredChildCa ? entry with { ValidBelow = await ValidBelowAsync(entry.CertificateId, now, ct) } : entry);
        return counted;
    }

    /// <summary>
    /// How many certificates that have not expired at <paramref name="now"/> and are not revoked
    /// for good name <paramref name="certificateId"/> as their issuer, and, recursively, name a
    /// CA certificate among those, to <see cref="ValidBelowDepth"/> levels. A certificate's
    /// issuer is the CA certificate that was current when it was issued; neither renewal nor
    /// re-certification rewrites it, so what names a child's earlier certificate was issued
    /// while that certificate was the child's and may be served with it in its chain.
    /// </summary>
    private async Task<int> ValidBelowAsync(Guid certificateId, DateTime now, CancellationToken ct)
    {
        var seen = new List<Guid> { certificateId };
        var frontier = new List<Guid> { certificateId };
        var count = 0;
        for (var depth = 0; depth < ValidBelowDepth && frontier.Count > 0; depth++)
        {
            var level = frontier;
            var visited = seen.ToList();
            var below = db.Certificates.AsNoTracking()
                .Where(c => c.IssuerCertificateId != null && level.Contains(c.IssuerCertificateId.Value) && !visited.Contains(c.CertificateId)
                            && c.NotAfter > now && (!c.Revoked || c.RevocationReason == HoldReason));
            count += await below.CountAsync(ct);
            frontier = await below.Where(c => c.IsCA).Select(c => c.CertificateId).ToListAsync(ct);
            seen.AddRange(frontier);
        }
        return count;
    }

    /// <summary>The stored name of the hold reason, which leaves a certificate not revoked for good.</summary>
    private const string HoldReason = nameof(RevocationReason.CertificateHold);

    /// <summary>
    /// What stops a retirement (step 1, R4), one line per child CA key that would be stranded.
    /// For each enabled child CA of <paramref name="ca"/>: when its current certificate was
    /// signed by the key, it would be left with no certificate in service, and it is certified
    /// again by the active key first (the line counts what its current key issued). For each
    /// other key generation of the child that is active or revocation-only: when every unexpired
    /// certificate over that key not revoked for good was signed by the retiring key, and the
    /// generation has issued certificates that have not expired and are not revoked for good
    /// (its OCSP responder's aside), those would lose their chain; that key of the child is
    /// retired first, or what it issued expires. A disabled child is left out, as before: the
    /// certificates below its revoked certificate are counted for the acknowledgment instead.
    /// </summary>
    private async Task<List<string>> RetirementBlockersAsync(CertificateAuthorityEntity ca, List<Guid> issuers, DateTime now, CancellationToken ct)
    {
        var blockers = new List<string>();
        var children = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.ParentCaId == ca.Id && !c.IsDeleted && c.IsEnabled && !c.IsSshCa)
            .OrderBy(c => c.Name)
            .Select(c => new { c.Id, c.Name, c.CertificateId, c.OcspResponderCertificateId })
            .ToListAsync(ct);
        foreach (var child in children)
        {
            var currentSigned = child.CertificateId is Guid current && await db.Certificates.AsNoTracking()
                .AnyAsync(c => c.CertificateId == current && c.IssuerCertificateId != null && issuers.Contains(c.IssuerCertificateId.Value), ct);
            var generations = CaKeyRing.IsMapped(db)
                ? await db.CaKeyGenerations.AsNoTracking()
                    .Where(g => g.CertificateAuthorityId == child.Id
                                && (g.State == CaKeyGenerationEntity.StateActive || g.State == CaKeyGenerationEntity.StateRevocationOnly))
                    .OrderBy(g => g.Generation)
                    .ToListAsync(ct)
                : [];
            if (currentSigned)
            {
                var active = generations.FirstOrDefault(g => g.State == CaKeyGenerationEntity.StateActive);
                var below = active != null
                    ? await IssuedByGenerationAsync(active, child.CertificateId, child.OcspResponderCertificateId, now, ct)
                    : await IssuedUnderAsync([child.CertificateId!.Value], [child.OcspResponderCertificateId], now, ct);
                blockers.Add($"Child CA '{child.Name}'{(active != null ? $" (key generation {active.Generation}, its current key)" : string.Empty)} still has only a certificate signed by this key, "
                    + $"and {below} certificate(s) it issued would lose their chain; certify it again with the active key first (POST /api/v1/admin/authorities/{{childId}}/recertify).");
            }
            foreach (var generation in generations)
            {
                var isActive = generation.State == CaKeyGenerationEntity.StateActive;
                if (isActive && currentSigned)
                    continue;
                if (!await StrandedByAsync(generation, isActive ? child.CertificateId : null, issuers, now, ct))
                    continue;
                var below = await IssuedByGenerationAsync(generation, isActive ? child.CertificateId : null, isActive ? child.OcspResponderCertificateId : null, now, ct);
                if (below == 0)
                    continue;
                blockers.Add(isActive
                    ? $"Child CA '{child.Name}' (key generation {generation.Generation}, its current key) has only certificates signed by this key, and {below} certificate(s) it issued would lose their chain; "
                      + "certify it again with the active key first (POST /api/v1/admin/authorities/{childId}/recertify)."
                    : $"Child CA '{child.Name}' key generation {generation.Generation} ({generation.State}) has only certificates signed by this key, and {below} certificate(s) it issued would lose their chain; "
                      + $"retire that key of the child first (POST /api/v1/admin/authorities/{{childId}}/keys/{generation.Generation}/retire), or wait until what it issued has expired"
                      + $"{(await LastIssuedEndAsync(generation, now, ct) is DateTime last ? $" (the last on {last:yyyy-MM-dd})" : string.Empty)}.");
            }
        }
        return blockers;
    }

    /// <summary>
    /// Whether every certificate over the key of <paramref name="generation"/> that the child
    /// signs under (and <paramref name="current"/>, the child's current certificate, for its
    /// active generation) that has not expired and is not revoked for good was signed by the
    /// retiring key, whose certificates are <paramref name="issuers"/>; false when there is none.
    /// </summary>
    private async Task<bool> StrandedByAsync(CaKeyGenerationEntity generation, Guid? current, List<Guid> issuers, DateTime now, CancellationToken ct)
    {
        var own = await CaKeyRing.CertificateIdsAsync(db, generation, ct);
        foreach (var id in new[] { generation.HeadCertificateId, current ?? Guid.Empty })
            if (id != Guid.Empty && !own.Contains(id))
                own.Add(id);
        var live = await db.Certificates.AsNoTracking()
            .Where(c => own.Contains(c.CertificateId) && c.NotAfter > now && (!c.Revoked || c.RevocationReason == HoldReason))
            .Select(c => c.IssuerCertificateId)
            .ToListAsync(ct);
        return live.Count > 0 && live.All(issuer => issuer is Guid id && issuers.Contains(id));
    }

    /// <summary>
    /// How many certificates the key of <paramref name="generation"/> issued that have not
    /// expired and are not revoked for good, its own certificates and its OCSP responder's aside:
    /// what loses its chain when nothing certifies that key any more.
    /// </summary>
    private async Task<int> IssuedByGenerationAsync(CaKeyGenerationEntity generation, Guid? current, Guid? currentResponder, DateTime now, CancellationToken ct)
        => await IssuedUnderAsync(await GenerationIssuersAsync(generation, current, ct), [generation.OcspResponderCertificateId, currentResponder], now, ct);

    /// <summary>Every certificate of the CA over the key of <paramref name="generation"/>, of any kind, with its head and, for the active one, <paramref name="current"/>: what certificates the key issued name as issuer.</summary>
    private async Task<List<Guid>> GenerationIssuersAsync(CaKeyGenerationEntity generation, Guid? current, CancellationToken ct)
    {
        var ids = await KeyCertificateIdsAsync(generation, ct);
        if (current is Guid id && !ids.Contains(id))
            ids.Add(id);
        return ids;
    }

    /// <summary>How many certificates naming one of <paramref name="issuerIds"/> as issuer, other than those and <paramref name="responders"/>, have not expired and are not revoked for good.</summary>
    private Task<int> IssuedUnderAsync(List<Guid> issuerIds, IEnumerable<Guid?> responders, DateTime now, CancellationToken ct)
    {
        var excluded = issuerIds.Concat(responders.OfType<Guid>()).Distinct().ToList();
        return db.Certificates.AsNoTracking()
            .Where(c => c.IssuerCertificateId != null && issuerIds.Contains(c.IssuerCertificateId.Value) && !excluded.Contains(c.CertificateId)
                        && c.NotAfter > now && (!c.Revoked || c.RevocationReason == HoldReason))
            .CountAsync(ct);
    }

    /// <summary>When the last certificate the key of a child's earlier <paramref name="generation"/> issued that has not expired ends; null when none.</summary>
    private async Task<DateTime?> LastIssuedEndAsync(CaKeyGenerationEntity generation, DateTime now, CancellationToken ct)
    {
        var issuerIds = await GenerationIssuersAsync(generation, null, ct);
        return await db.Certificates.AsNoTracking()
            .Where(c => c.IssuerCertificateId != null && issuerIds.Contains(c.IssuerCertificateId.Value) && !issuerIds.Contains(c.CertificateId)
                        && c.CertificateId != generation.OcspResponderCertificateId
                        && c.NotAfter > now && (!c.Revoked || c.RevocationReason == HoldReason))
            .Select(c => (DateTime?)c.NotAfter)
            .MaxAsync(ct);
    }

    /// <summary>
    /// The certificate rows of <paramref name="ids"/>, tracked, locked for update and reloaded
    /// (<see cref="CertificateRowLock"/>) in the transaction the caller holds: the state a
    /// revocation write judges. Off PostgreSQL they are only loaded.
    /// </summary>
    private async Task<List<CertificateEntity>> LockedCertificatesAsync(IReadOnlyCollection<Guid> ids, CancellationToken ct)
    {
        if (ids.Count == 0)
            return [];
        var rows = await db.Certificates.Where(c => ids.Contains(c.CertificateId)).ToListAsync(ct);
        await CertificateRowLock.LockAsync(db, rows, ct);
        return rows;
    }

    /// <summary>
    /// Step 2: revokes each certificate of <paramref name="stillValid"/>, alone, in locked batches;
    /// each is judged again under its row lock, and one revoked for good meanwhile keeps its reason
    /// and date. Ends, in each batch's save, the sessions of the holders of an mTLS sign-in
    /// certificate among them, and of the holders of a client certificate that stops signing in
    /// once a child CA certificate among them is revoked
    /// (<see cref="MtlsIssuerSignOut.EndForRevocationAsync"/>), as a revocation through
    /// <see cref="CertificateRevocationService"/> does; after each commit their cached stamps are
    /// dropped and the ended sessions audited. Returns how many it revoked.
    /// </summary>
    /// <param name="ca">The CA whose key retires.</param>
    /// <param name="row">The key generation that retires.</param>
    /// <param name="stillValid">What the key issued that is still valid.</param>
    /// <param name="now">The revocation instant of the certificates. Sessions ended in a batch are ended at that batch's own instant, and the account records when its save is made.</param>
    /// <param name="actor">Who retires the key, for the audit rows of ended sessions.</param>
    /// <param name="ct">Cancels the work.</param>
    private async Task<int> RevokeStillValidAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity row, IReadOnlyList<CaKeyRetirementCertificate> stillValid, DateTime now, string? actor, CancellationToken ct)
    {
        if (stillValid.Count == 0)
            return 0;
        var revoked = 0;
        foreach (var batch in stillValid.Chunk(RevocationBatch))
        {
            var leafEnded = new List<EndedSessions>();
            var leafHolders = new List<Guid>();
            var revokedLeaves = new List<Guid>();
            var revokedChildCas = new List<Guid>();
            MtlsIssuerSignOut? beneath = null;
            var endedAt = DateTime.UtcNow;
            await using (var tx = await CertificateRowLock.BeginAsync(db, ct))
            {
                foreach (var certificate in await LockedCertificatesAsync(batch.Select(p => p.CertificateId).ToList(), ct))
                {
                    if (RevocationStatus.IsPermanentlyRevoked(certificate.Revoked, certificate.RevocationReason))
                        continue;
                    var entry = batch.First(p => p.CertificateId == certificate.CertificateId);
                    Revoke(certificate, now, entry.Reason);
                    revoked++;
                    if (entry.Kind == RetiredLeaf)
                    {
                        var holders = await MtlsCredentialStatus.HoldersOfCertificateAsync(db, certificate.CertificateId, ct);
                        leafEnded.AddRange(await UserSessionTermination.EndAllSessionsAsync(db, holders.Where(h => !leafHolders.Contains(h)).ToList(), endedAt, ct));
                        leafHolders.AddRange(holders);
                        if (holders.Count > 0)
                            revokedLeaves.Add(certificate.CertificateId);
                        await MtlsCredentialStatus.MarkRevokedForCertificateAsync(db, certificate.CertificateId, endedAt, ct);
                    }
                    else if (entry.Kind == RetiredChildCa)
                    {
                        revokedChildCas.Add(certificate.CertificateId);
                    }
                }
                if (revokedChildCas.Count > 0)
                    beneath = await MtlsIssuerSignOut.EndForRevocationAsync(db, revokedChildCas, "mtls_issuer_revoked", endedAt, leafHolders.Distinct().ToList(), ct);
                await UserSessionTermination.SaveChangesAsync(db, endedAt, ct: ct);
                if (tx != null)
                    await tx.CommitAsync(ct);
            }
            db.ChangeTracker.Clear();
            if (leafEnded.Count > 0 || beneath?.Ended.Count > 0)
                WarnIfUnrecorded();
            if (leafEnded.Count > 0)
                await new MtlsIssuerSignOut(leafEnded, "mtls_certificate_revoked", null, null, revokedLeaves).RecordAsync(stampCache, audit, null, actor);
            if (beneath != null)
                await beneath.RecordAsync(stampCache, audit, null, actor);
        }
        logger.LogWarning("CA '{Name}': retiring key generation {Generation} revoked {Count} certificate(s) it issued that were still valid.", ca.Name, row.Generation, revoked);
        return revoked;
    }

    /// <summary>
    /// Logs a warning when sessions were ended but this service was built without the stamp cache
    /// or the audit service: the cached stamps then lapse on their own, or the ended sessions are
    /// not in the audit trail. Both are optional only so tests can build the service without them.
    /// </summary>
    private void WarnIfUnrecorded()
    {
        if (stampCache == null)
            logger.LogWarning("Sessions were ended, but no stamp cache was given: old access tokens are refused only once their cached stamp lapses.");
        if (audit == null)
            logger.LogWarning("Sessions were ended, but no audit service was given: the ended sessions are not in the audit trail.");
    }

    /// <summary>
    /// Step 2, for a root: every link certificate to or from the key not yet withdrawn is withdrawn
    /// and revoked (cessation of operation) unless it already was, judged under its row lock.
    /// Returns whether an <c>OldWithNew</c> link was among them, which the active key's CRL lists.
    /// Cross-certificates are <see cref="WithdrawCrossesOfAsync"/>'s.
    /// </summary>
    private async Task<bool> WithdrawLinksOfAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity row, DateTime now, CancellationToken ct)
    {
        if (!CaKeyRing.LinksAreMapped(db))
            return false;
        var oldWithNew = false;
        await using (var tx = await CertificateRowLock.BeginAsync(db, ct))
        {
            var links = await db.CaCertificates
                .Where(h => h.CertificateAuthorityId == ca.Id && h.WithdrawnAt == null
                            && (h.Kind == CaCertificateEntity.KindLinkOldWithNew || h.Kind == CaCertificateEntity.KindLinkNewWithOld)
                            && (h.KeyId == row.KeyId || h.SignerKeyId == row.KeyId))
                .ToListAsync(ct);
            var rows = await LockedCertificatesAsync(links.Select(l => l.CertificateId).ToList(), ct);
            foreach (var link in links)
            {
                link.WithdrawnAt = now;
                link.SupersededAt ??= now;
                oldWithNew |= link.Kind == CaCertificateEntity.KindLinkOldWithNew;
                if (rows.FirstOrDefault(c => c.CertificateId == link.CertificateId) is { } linkRow
                    && !RevocationStatus.IsPermanentlyRevoked(linkRow.Revoked, linkRow.RevocationReason))
                    Revoke(linkRow, now);
            }
            if (links.Count > 0)
                await db.SaveChangesAsync(ct);
            if (tx != null)
                await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();
        return oldWithNew;
    }

    /// <summary>
    /// Step 2, for a root: every cross-certificate not yet withdrawn that the key signed, or that
    /// certifies the key for another root, is withdrawn (out of chains too) and revoked (cessation
    /// of operation) unless it already was, judged under its row lock. One the key signed is on
    /// the key's last CRL; one over the key is on the other root's CRL. Returns the CA
    /// certificates under which those other roots' CRLs are kept, for the caller to generate.
    /// </summary>
    private async Task<List<Guid>> WithdrawCrossesOfAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity row, DateTime now, CancellationToken ct)
    {
        var otherCrls = new List<Guid>();
        await using (var tx = await CertificateRowLock.BeginAsync(db, ct))
        {
            var crosses = await CaKeyRing.CrossCertificatesOfKeyAsync(db, ca.Id, row.KeyId, ct);
            var rows = await LockedCertificatesAsync(crosses.Select(c => c.CertificateId).ToList(), ct);
            foreach (var cross in crosses)
            {
                cross.WithdrawnAt = now;
                cross.SupersededAt ??= now;
                cross.InChains = false;
                var certificate = rows.FirstOrDefault(c => c.CertificateId == cross.CertificateId);
                if (certificate != null && !RevocationStatus.IsPermanentlyRevoked(certificate.Revoked, certificate.RevocationReason))
                    Revoke(certificate, now);
                if (cross.CertificateAuthorityId == ca.Id
                    && await CaKeyRing.CrossCrlHeadAsync(db, cross, certificate?.IssuerCertificateId, ct) is Guid head && !otherCrls.Contains(head))
                    otherCrls.Add(head);
            }
            if (crosses.Count > 0)
            {
                await db.SaveChangesAsync(ct);
                logger.LogWarning("CA '{Name}': retiring key generation {Generation} withdrew {Count} cross-certificate(s) it signed or that certified it.", ca.Name, row.Generation, crosses.Count);
            }
            if (tx != null)
                await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();
        return otherCrls;
    }
}
