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
public sealed record CaKeyRetirementCertificate(Guid CertificateId, string SerialNumber, string SubjectDN, DateTime NotAfter, string Kind, string Reason, bool OnHold);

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
    /// <summary>The parameters a <c>RetireCaKey</c> ceremony carries for this plan.</summary>
    public RetireCaKeyCeremonyParameters ToParameters() => new()
    {
        CaId = Ca.Id,
        CaName = Ca.Name,
        Generation = Generation.Generation,
        KeyId = Generation.KeyId,
        HeadCertificateId = Generation.HeadCertificateId,
        HeadSerialNumber = HeadSerialNumber ?? string.Empty,
        StillValid = StillValid.Count,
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
    IReadOnlyList<string> Incomplete);

/// <summary>
/// Retirement of a CA key a re-key replaced (<c>docs/plans/ca-rekey-design.md</c>, section 6,
/// slice 4): the key signs nothing ever again, its last CRL stays served at its address, and the
/// certificates it issued that are still valid are revoked first.
/// </summary>
/// <remarks>
/// <para>
/// <b>Plan</b> (<see cref="PlanRetirementAsync"/>), a dry run: what is revoked and what stops it.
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
/// </para>
/// </remarks>
public sealed partial class CaRekeyService
{
    /// <summary>The kinds of <see cref="CaKeyRetirementCertificate"/>.</summary>
    private const string RetiredLeaf = "Leaf", RetiredHelper = "Helper", RetiredChildCa = "ChildCa", RetiredLink = "Link", RetiredCross = "Cross", RetiredOwn = "OwnCertificate";

    /// <summary>
    /// Works out the retirement of key generation <paramref name="generation"/> of CA
    /// <paramref name="caId"/> at <paramref name="now"/>, and refuses what cannot be retired.
    /// What stops it until something else is done is listed in <see cref="CaKeyRetirementPlan.Blocking"/>.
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
        var stillValid = await StillValidAsync(ca, row, issuers, now, ct);
        var blocking = await RetirementBlockersAsync(ca, issuers, ct);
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
    /// database is brought to it. <paramref name="ceremonyId"/> is the approved <c>RetireCaKey</c>
    /// ceremony, or null where the CA's scope waives one; the signer checks it either way.
    /// </summary>
    /// <exception cref="ResourceConflictException">The generation is already retired or not revocation-only (<see cref="ErrorCodes.CaRekeyState"/>).</exception>
    /// <exception cref="ConfigurationValidationException">A child CA still depends on the key (<see cref="ErrorCodes.CaKeyRetirementBlocked"/>), or as <see cref="PlanRetirementAsync"/>.</exception>
    /// <exception cref="SigningRefusedException">The signer refused the last CRL or the retirement.</exception>
    public async Task<CaKeyRetirementResult> RetireKeyAsync(Guid caId, int generation, Guid? ceremonyId, string? actor, CancellationToken ct = default)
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
        var blocking = await RetirementBlockersAsync(ca, issuers, ct);
        if (blocking.Count > 0)
            throw new ConfigurationValidationException(
                $"Key generation {generation} of CA '{ca.Name}' is not retired yet: {string.Join(" ", blocking)}", ErrorCodes.CaKeyRetirementBlocked);

        var incomplete = new List<string>();
        // Step 2: what the key issued that is still valid is revoked, each certificate alone; its links are withdrawn.
        var revoked = await RevokeStillValidAsync(ca, row, issuers, now, ct);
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
        return result with { Revoked = revoked + result.Revoked, Incomplete = [.. incomplete, .. result.Incomplete] };
    }

    /// <summary>
    /// Step 6: in one transaction the generation becomes retired, with when, the ceremony, and its
    /// last CRL's number and nextUpdate (the CRL stored for the key when step 4's record was lost);
    /// the key's CRL schedules stay stopped. An intermediate's own certificates over the key
    /// (<see cref="OwnCertificatesAsync"/>) are revoked in the same transaction, and the CRL of each
    /// parent key that issued one is generated after it; one that fails is reported, and the
    /// scheduler generates the next.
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
                if (ca != null)
                    foreach (var own in await OwnCertificatesAsync(ca, row, now, ct))
                    {
                        var tracked = await db.Certificates.FirstAsync(c => c.CertificateId == own.CertificateId, ct);
                        if (RevocationStatus.IsOnHold(tracked.Revoked, tracked.RevocationReason) && tracked.InvalidityDate == null)
                            tracked.InvalidityDate = tracked.RevocationDate;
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

    /// <summary>
    /// What stops a retirement (step 1, R4): each enabled child CA of <paramref name="ca"/> whose
    /// current certificate was signed by the key, so it would be left with no certificate in
    /// service. It is certified again by the active key first.
    /// </summary>
    private async Task<List<string>> RetirementBlockersAsync(CertificateAuthorityEntity ca, List<Guid> issuers, CancellationToken ct)
    {
        var children = await (from child in db.CertificateAuthorities.AsNoTracking()
                              join cert in db.Certificates.AsNoTracking() on child.CertificateId equals cert.CertificateId
                              where child.ParentCaId == ca.Id && !child.IsDeleted && child.IsEnabled
                                    && cert.IssuerCertificateId != null && issuers.Contains(cert.IssuerCertificateId.Value)
                              select child.Name).ToListAsync(ct);
        return children.Select(name =>
            $"Child CA '{name}' still has only a certificate signed by this key; certify it again with the active key first (POST /api/v1/admin/authorities/{{childId}}/recertify).").ToList();
    }

    /// <summary>Step 2: revokes each certificate <see cref="StillValidAsync"/> lists, alone, and ends the sessions an mTLS sign-in certificate among them carried. Returns how many.</summary>
    private async Task<int> RevokeStillValidAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity row, List<Guid> issuers, DateTime now, CancellationToken ct)
    {
        var plan = await StillValidAsync(ca, row, issuers, now, ct);
        if (plan.Count == 0)
            return 0;
        var ids = plan.Select(p => p.CertificateId).ToList();
        var tracked = await db.Certificates.Where(c => ids.Contains(c.CertificateId)).ToListAsync(ct);
        foreach (var certificate in tracked)
        {
            var entry = plan.First(p => p.CertificateId == certificate.CertificateId);
            if (entry.OnHold && certificate.InvalidityDate == null)
                certificate.InvalidityDate = certificate.RevocationDate;
            certificate.Revoked = true;
            certificate.RevocationDate = now;
            certificate.RevocationReason = entry.Reason;
            if (entry.Kind == RetiredLeaf)
            {
                var holders = await MtlsCredentialStatus.HoldersOfCertificateAsync(db, certificate.CertificateId, ct);
                await UserSessionTermination.EndAllSessionsAsync(db, holders, now, ct);
                await MtlsCredentialStatus.MarkRevokedForCertificateAsync(db, certificate.CertificateId, now, ct);
            }
        }
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
        logger.LogWarning("CA '{Name}': retiring key generation {Generation} revoked {Count} certificate(s) it issued that were still valid.", ca.Name, row.Generation, tracked.Count);
        return tracked.Count;
    }

    /// <summary>
    /// Step 2, for a root: every link certificate to or from the key not yet withdrawn is withdrawn
    /// and revoked (cessation of operation) unless it already was. Returns whether an
    /// <c>OldWithNew</c> link was among them, which the active key's CRL lists. Cross-certificates
    /// are <see cref="WithdrawCrossesOfAsync"/>'s.
    /// </summary>
    private async Task<bool> WithdrawLinksOfAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity row, DateTime now, CancellationToken ct)
    {
        if (!CaKeyRing.LinksAreMapped(db))
            return false;
        var links = await db.CaCertificates
            .Where(h => h.CertificateAuthorityId == ca.Id && h.WithdrawnAt == null
                        && (h.Kind == CaCertificateEntity.KindLinkOldWithNew || h.Kind == CaCertificateEntity.KindLinkNewWithOld)
                        && (h.KeyId == row.KeyId || h.SignerKeyId == row.KeyId))
            .ToListAsync(ct);
        var oldWithNew = false;
        foreach (var link in links)
        {
            link.WithdrawnAt = now;
            link.SupersededAt ??= now;
            oldWithNew |= link.Kind == CaCertificateEntity.KindLinkOldWithNew;
            if (await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == link.CertificateId, ct) is { } linkRow
                && !RevocationStatus.IsPermanentlyRevoked(linkRow.Revoked, linkRow.RevocationReason))
                Revoke(linkRow, now);
        }
        if (links.Count > 0)
            await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
        return oldWithNew;
    }

    /// <summary>
    /// Step 2, for a root: every cross-certificate not yet withdrawn that the key signed, or that
    /// certifies the key for another root, is withdrawn (out of chains too) and revoked (cessation
    /// of operation) unless it already was. One the key signed is on the key's last CRL; one over
    /// the key is on the other root's CRL. Returns the CA certificates under which those other
    /// roots' CRLs are kept, for the caller to generate.
    /// </summary>
    private async Task<List<Guid>> WithdrawCrossesOfAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity row, DateTime now, CancellationToken ct)
    {
        var crosses = await CaKeyRing.CrossCertificatesOfKeyAsync(db, ca.Id, row.KeyId, ct);
        var otherCrls = new List<Guid>();
        foreach (var cross in crosses)
        {
            cross.WithdrawnAt = now;
            cross.SupersededAt ??= now;
            cross.InChains = false;
            var certificate = await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == cross.CertificateId, ct);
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
        db.ChangeTracker.Clear();
        return otherCrls;
    }
}
