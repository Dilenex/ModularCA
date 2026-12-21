using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Core.Services;

/// <summary>What a renewal of a CA's certificate would do, worked out before anything is signed.</summary>
/// <param name="Ca">The CA whose certificate is renewed.</param>
/// <param name="CurrentRow">Its current certificate row.</param>
/// <param name="Current">That certificate, parsed.</param>
/// <param name="IsRoot">Whether the CA signs its own certificate.</param>
/// <param name="Parent">The CA that signs the new certificate of an intermediate; null for a root.</param>
/// <param name="ParentRow">The parent's current certificate row.</param>
/// <param name="ParentCertificate">That certificate, parsed.</param>
/// <param name="NotAfter">The end of validity the new certificate will carry, UTC, to the second.</param>
/// <param name="ShortenedToParent">Whether the validity asked for ran past the parent's certificate and was shortened to it.</param>
public sealed record CaRenewalPlan(
    CertificateAuthorityEntity Ca, CertificateEntity CurrentRow, X509Certificate Current, bool IsRoot,
    CertificateAuthorityEntity? Parent, CertificateEntity? ParentRow, X509Certificate? ParentCertificate,
    DateTime NotAfter, bool ShortenedToParent);

/// <summary>A renewal that was made.</summary>
/// <param name="Ca">The CA, now naming the new certificate.</param>
/// <param name="Previous">The certificate it had before; still valid, still served, not revoked.</param>
/// <param name="Renewed">The new certificate row.</param>
/// <param name="Certificate">The new certificate.</param>
public sealed record CaRenewalResult(CertificateAuthorityEntity Ca, CertificateEntity Previous, CertificateEntity Renewed, X509Certificate Certificate);

/// <summary>
/// Renews a CA's certificate over the key it already has
/// (<c>docs/architecture/ca-certificate-renewal.md</c>): the same key, the same subject and the
/// same extensions, a new serial and a new validity. A root signs its own new certificate; an
/// intermediate's is signed by its parent CA of this instance. The signer signs it as an
/// operation of its own (<see cref="SigningPurpose.CaCertificateRenewal"/>) and checks all of
/// that itself.
/// </summary>
/// <remarks>
/// <para>
/// <b>What changes.</b> The CA row names the new certificate, which is from then on the issuer
/// certificate of everything the CA signs. What belongs to the CA's key and was kept under the
/// old certificate's id moves to the new one in the same transaction: the signing profiles that
/// issue from it, its CRL schedules (so the CRL number continues and one CRL covers both
/// certificates), its service URLs, and the head of the key's generation
/// (<see cref="CaKeyRing.MoveActiveHeadAsync"/>). Both certificates are recorded in <c>CaCertificates</c>.
/// </para>
/// <para>
/// <b>What does not.</b> The earlier certificate stays as it is: valid until it expires, served
/// at its serial, and not revoked. The certificates issued under it keep naming it as their
/// issuer and stay on the CA's CRL and in its OCSP answers, which are found through the key.
/// The CA's children, its delegated OCSP, timestamp and CMP certificates and the keystore files
/// are not touched.
/// </para>
/// <para>
/// <b>Not built.</b> A new key, a changed subject, a certificate signed by a CA outside this
/// instance, cross-certificates and renewal on a schedule.
/// </para>
/// <para>
/// <b>The system signing CA</b> is renewed by the same call. <see cref="RenewAsync"/> takes the
/// CA, the end of validity and the ceremony, and nothing of a request, so a scheduled trigger
/// can call it as the controller does; none is registered.
/// </para>
/// <para>
/// <b>PQC Only.</b> In a scope in the mode (the CA's or its parent's), a CA whose key is not
/// post-quantum, or whose parent's chain is not, is not renewed (decision D5); the system signing
/// CA is outside the mode (D6). See <see cref="PqcOnlyGuard.EnsureCaRenewalAsync"/>.
/// </para>
/// </remarks>
public sealed class CaCertificateRenewalService(
    ModularCADbContext db,
    ISigningService signer,
    IKeystoreCertificates keystore,
    ICaServiceUrlService caServiceUrls,
    ICrlService crlService,
    ILogger<CaCertificateRenewalService> logger,
    ModularCA.Shared.Modes.IInstanceModeGate? modeGate = null,
    ICaCertificateChangeListener? caCertificateChanges = null,
    IAuditService? audit = null)
{
    private const string SignerCaller = nameof(CaCertificateRenewalService);

    /// <summary>The PQC Only guard over this service's database context.</summary>
    private readonly PqcOnlyGuard pqcOnly = new(db);

    /// <summary>The longest validity a renewal may ask for, in years.</summary>
    public const int MaxValidityYears = 50;

    /// <summary>
    /// Works out the renewal of CA <paramref name="caId"/> for <paramref name="validityYears"/>
    /// from <paramref name="now"/>, and refuses what cannot be renewed.
    /// </summary>
    /// <exception cref="ResourceNotFoundException">No such X.509 CA.</exception>
    /// <exception cref="ConfigurationValidationException">
    /// The validity is not from 1 to <see cref="MaxValidityYears"/> years; the CA is the system
    /// signing CA, has no certificate or a revoked one; it is out of service (disabled, in a
    /// disabled space or beneath a disabled CA, <see cref="CaServiceRule"/>); it is an intermediate
    /// whose issuer is not a CA of this instance, or whose parent is disabled, revoked or outside its validity;
    /// or the new certificate would not end after the current one (for an intermediate, because
    /// its parent's certificate ends first: renew the parent before it).
    /// </exception>
    /// <exception cref="CertificatePolicyViolationException">PQC Only mode refuses the renewal (<see cref="PqcOnlyGuard.EnsureCaRenewalAsync"/>).</exception>
    /// <param name="caId">The CA.</param>
    /// <param name="validityYears">The validity asked for, in years from <paramref name="now"/>.</param>
    /// <param name="now">The instant the renewal is worked out at.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="mayNameParentIn">
    /// Whether whoever reads a refusal may see a CA of the space given (null for an instance CA):
    /// the caller's space fence. A refusal names the parent CA only when it admits the parent's
    /// space; null, the default, never names it. The dates in a refusal stay: they bound the
    /// renewed certificate itself, whose own end the answer carries.
    /// </param>
    public async Task<CaRenewalPlan> PlanAsync(Guid caId, int validityYears, DateTime now, CancellationToken ct = default,
        Func<Guid?, bool>? mayNameParentIn = null)
    {
        if (validityYears is < 1 or > MaxValidityYears)
            throw new ConfigurationValidationException($"The validity of a renewed CA certificate is from 1 to {MaxValidityYears} years; {validityYears} was asked for.");
        var requested = Seconds(now.AddYears(validityYears));
        var plan = await LoadAsync(caId, requested, now, mayNameParentIn, ct);
        await pqcOnly.EnsureCaRenewalAsync(plan.Ca, plan.CurrentRow, plan.Parent, plan.ParentRow, ct);
        if (plan.ShortenedToParent)
            logger.LogInformation("Renewal of CA {CaId}: the validity asked for runs past the parent's certificate and is shortened to {NotAfter:O}.", caId, plan.NotAfter);
        return plan;
    }

    /// <summary>
    /// Renews the certificate of CA <paramref name="caId"/> so that it ends at
    /// <paramref name="notAfter"/>, as <see cref="PlanAsync"/> worked it out (and, under a
    /// ceremony, as the ceremony's parameters record it).
    /// </summary>
    /// <param name="caId">The CA.</param>
    /// <param name="notAfter">The end of validity of the new certificate, UTC.</param>
    /// <param name="ceremonyId">The approved <c>RenewCaCertificate</c> ceremony this executes, when the CA's scope requires one; the signer verifies it.</param>
    /// <param name="actor">Who asked, for the CA's certificate history.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="mayNameParentIn">As for <see cref="PlanAsync"/>: whether a refusal may name the parent CA, by the parent's space; null never names it.</param>
    /// <exception cref="SigningRefusedException">The signer refused: the key, the certificate offered or the ceremony is not what a renewal needs.</exception>
    /// <exception cref="CertificatePolicyViolationException">PQC Only mode refuses the renewal, judged again here so a mode turned on after the plan is caught.</exception>
    public async Task<CaRenewalResult> RenewAsync(Guid caId, DateTime notAfter, Guid? ceremonyId, string? actor, CancellationToken ct = default,
        Func<Guid?, bool>? mayNameParentIn = null)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Renewing a CA certificate");

        var now = DateTime.UtcNow;
        var plan = await LoadAsync(caId, Seconds(DateTime.SpecifyKind(notAfter, DateTimeKind.Utc)), now, mayNameParentIn, ct);
        if (plan.ShortenedToParent)
            throw new ConfigurationValidationException(
                $"The renewed certificate would end at {notAfter:yyyy-MM-dd}, after the certificate of its {ParentPhrase(plan.Parent!, mayNameParentIn)} ({plan.ParentCertificate!.NotAfter:yyyy-MM-dd}). Renew the parent first, or ask for a shorter validity.");
        return await IssueAsync(plan, ceremonyId, actor, recertification: false, now, ct, mayNameParentIn);
    }

    /// <summary>
    /// Works out the re-certification of CA <paramref name="caId"/> after its parent was re-keyed
    /// (<c>docs/plans/ca-rekey-design.md</c>, R4): the same key, subject and extensions, certified
    /// by the parent's active key, ending when the current certificate ends (or the parent's, if
    /// that is sooner). No "must end later" rule applies.
    /// </summary>
    /// <exception cref="ConfigurationValidationException">
    /// The CA is a root (its own new key certifies it), has no certificate or a revoked one, its
    /// parent cannot sign, or its certificate is already signed by the parent's active key
    /// (<see cref="ErrorCodes.CaRecertificationNotNeeded"/>).
    /// </exception>
    /// <exception cref="CertificatePolicyViolationException">PQC Only mode refuses it, as it refuses a renewal.</exception>
    /// <param name="caId">The CA.</param>
    /// <param name="now">The instant the plan is worked out at.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="mayNameParentIn">As for <see cref="PlanAsync"/>.</param>
    public async Task<CaRenewalPlan> PlanRecertificationAsync(Guid caId, DateTime now, CancellationToken ct = default, Func<Guid?, bool>? mayNameParentIn = null)
    {
        var plan = await LoadRecertificationAsync(caId, null, now, mayNameParentIn, ct);
        await pqcOnly.EnsureCaRenewalAsync(plan.Ca, plan.CurrentRow, plan.Parent, plan.ParentRow, ct);
        return plan;
    }

    /// <summary>
    /// Re-certifies CA <paramref name="caId"/> as <see cref="PlanRecertificationAsync"/> works it
    /// out, ending at <paramref name="notAfter"/> (under a ceremony, as it records) or, when null,
    /// when the current certificate ends. The signer signs it as a renewal
    /// (<see cref="SigningPurpose.CaCertificateRenewal"/>), which accepts a current certificate
    /// signed by an earlier key of the parent. The CA row, its signing profiles, CRL schedules and
    /// service URLs move to the new certificate as for a renewal; its history row is
    /// <see cref="CaCertificateEntity.OriginRecertification"/>, and its authority key identifier
    /// names the parent's active key.
    /// </summary>
    /// <exception cref="SigningRefusedException">The signer refused.</exception>
    /// <param name="caId">The CA.</param>
    /// <param name="notAfter">The end of validity; null for the current certificate's.</param>
    /// <param name="ceremonyId">The approved <c>RenewCaCertificate</c> ceremony (with <c>Recertification</c>) this executes, when the scope requires one.</param>
    /// <param name="actor">Who asked.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="mayNameParentIn">As for <see cref="PlanAsync"/>.</param>
    public async Task<CaRenewalResult> RecertifyAsync(Guid caId, DateTime? notAfter, Guid? ceremonyId, string? actor, CancellationToken ct = default,
        Func<Guid?, bool>? mayNameParentIn = null)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Re-certifying a CA");
        var now = DateTime.UtcNow;
        var plan = await LoadRecertificationAsync(caId, notAfter is DateTime end ? Seconds(DateTime.SpecifyKind(end, DateTimeKind.Utc)) : null, now, mayNameParentIn, ct);
        if (notAfter != null && plan.ShortenedToParent)
            throw new ConfigurationValidationException(
                $"The re-certified certificate would end at {notAfter:yyyy-MM-dd}, after the certificate of its {ParentPhrase(plan.Parent!, mayNameParentIn)} ({plan.ParentCertificate!.NotAfter:yyyy-MM-dd}).");
        return await IssueAsync(plan, ceremonyId, actor, recertification: true, now, ct, mayNameParentIn);
    }

    /// <summary>
    /// The CAs under <paramref name="parentCaId"/> whose current certificate its active key did
    /// not sign: what is left to re-certify after the parent was re-keyed.
    /// </summary>
    /// <param name="parentCaId">The parent CA.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<List<CertificateAuthorityEntity>> ChildrenToRecertifyAsync(Guid parentCaId, CancellationToken ct = default)
    {
        var parent = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == parentCaId, ct);
        if (parent?.Certificate == null)
            return [];
        var parentKey = KeyCodec.PublicKeyOf(Parse(parent.Certificate));
        var children = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate)
            .Where(c => c.ParentCaId == parentCaId && !c.IsSshCa && c.Certificate != null)
            .ToListAsync(ct);
        return children.Where(c => !c.Certificate!.Revoked && !SignedBy(Parse(c.Certificate), parentKey)).ToList();
    }

    /// <summary>
    /// Signs and records the new certificate of <paramref name="plan"/>: a renewal, or with
    /// <paramref name="recertification"/> a re-certification. Where the current certificate was
    /// signed by another key than the one signing now (the parent was re-keyed), the authority key
    /// identifier names the signing key and the history row records it. PQC Only is asked first,
    /// as it is for a renewal (decision D5). A CA key that a certificate of the instance was revoked
    /// for as compromised is not certified again (<see cref="CompromisedKeyGuard"/>; audited when the service has an audit service). Once stored, the node's CA certificates and its mTLS
    /// trust anchors (<see cref="ICaCertificateChangeListener"/>) learn the new certificate.
    /// </summary>
    private async Task<CaRenewalResult> IssueAsync(CaRenewalPlan plan, Guid? ceremonyId, string? actor, bool recertification, DateTime now, CancellationToken ct,
        Func<Guid?, bool>? mayNameParentIn)
    {
        await pqcOnly.EnsureCaRenewalAsync(plan.Ca, plan.CurrentRow, plan.Parent, plan.ParentRow, ct);
        await new CompromisedKeyGuard(db, audit, logger).EnsureNotCompromisedAsync(KeyCodec.PublicKeyOf(plan.Current), "CaRenewal", ct, plan.Ca.Id, plan.Ca.SpaceId, null, actor);
        var ca = plan.Ca;
        var signingCa = plan.Parent ?? ca;
        var signingRow = plan.ParentRow ?? plan.CurrentRow;
        var signingCertificate = plan.ParentCertificate ?? plan.Current;

        var keys = await signer.ListKeysAsync(SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, signingCa.Id, signingCa.SpaceId), ct);
        if (!X509SignerKeys.Holds(keys, signingRow.CertificateId))
            throw new ConfigurationValidationException(
                $"The signer does not hold the key of {(plan.Parent == null ? $"CA '{signingCa.Name}'" : $"the {ParentPhrase(plan.Parent, mayNameParentIn)}")}, which signs the renewed certificate.", ErrorCodes.IssuingCaKeyUnavailable);

        // The new certificate: everything of the current one but the serial and the validity.
        var serialBytes = new byte[17];
        RandomNumberGenerator.Fill(serialBytes.AsSpan(1));
        var serial = new BigInteger(1, serialBytes);
        var notBefore = Seconds(CertificateValidityUtil.DefaultNotBefore());
        if (!plan.IsRoot && notBefore < signingCertificate.NotBefore.ToUniversalTime())
            notBefore = signingCertificate.NotBefore.ToUniversalTime();

        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(serial);
        generator.SetIssuerDN(signingCertificate.SubjectDN);
        generator.SetSubjectDN(plan.Current.SubjectDN);
        generator.SetNotBefore(notBefore);
        generator.SetNotAfter(plan.NotAfter);
        generator.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(plan.Current)));

        // Where the issuer is found may have moved since the certificate was issued; for an
        // intermediate those two extensions are written from the parent's URLs as they are now.
        var parentUrls = plan.IsRoot ? null : await caServiceUrls.ResolveForCaAsync(signingRow.CertificateId);
        var rewriteLocators = parentUrls != null && (parentUrls.CdpUrls.Count > 0 || parentUrls.OcspUrls.Count > 0 || parentUrls.CaIssuerUrls.Count > 0);
        var signingKey = KeyCodec.PublicKeyOf(signingCertificate);
        var otherSigner = !plan.IsRoot && !SignedBy(plan.Current, signingKey);
        var extensions = plan.Current.CertificateStructure.TbsCertificate.Extensions;
        if (extensions != null)
        {
            foreach (var oid in extensions.GetExtensionOids())
            {
                if (rewriteLocators && (oid.Equals(X509Extensions.CrlDistributionPoints) || oid.Equals(X509Extensions.AuthorityInfoAccess)))
                    continue;
                var extension = extensions.GetExtension(oid);
                if (otherSigner && oid.Equals(X509Extensions.AuthorityKeyIdentifier))
                    generator.AddExtension(oid, extension.IsCritical, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(signingKey)));
                else
                    generator.AddExtension(oid, extension.IsCritical, Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(extension.Value.GetOctets()));
            }
        }
        if (rewriteLocators)
            CaCreationService.AddCdpAndAiaFromResolved(generator, parentUrls!);

        // The certificate replaced is named by its serial and the key that signed it.
        var replacedIssuer = otherSigner && plan.CurrentRow.IssuerCertificateId is Guid issuerId
            ? await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == issuerId, ct)
            : null;
        var caKey = SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(replacedIssuer != null ? KeyCodec.PublicKeyOf(Parse(replacedIssuer)) : signingKey).GetDerEncoded());
        var context = SigningContext.ForCa(SignerCaller, SigningPurpose.CaCertificateRenewal, signingCa.Id, signingCa.SpaceId) with
        {
            CeremonyId = ceremonyId,
            Issuance = new IssuanceOrigin(
                Answers: new IssuanceAnswers(ModularCA.Journal.AnswersKind.None, ceremonyId?.ToString("D")),
                Replaces: new IssuanceReplaces(plan.Current.SerialNumber.ToByteArrayUnsigned(), caKey),
                Belongs: ca.SpaceId is Guid space ? new IssuanceBelongs(Space: space.ToString("D")) : null,
                Protocol: recertification ? "CaRecertification" : "CaRenewal"),
        };
        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(KeyCodec.PublicKeyOf(signingCertificate)));
        var renewed = generator.Generate(new SigningServiceSignatureFactory(signer, new KeyRef(signingRow.CertificateId), algorithm, context));
        SignatureVerification.VerifyCertificate(renewed, KeyCodec.PublicKeyOf(signingCertificate));

        // Signed. From here the database is brought to it in one transaction.
        var previous = plan.CurrentRow;
        var row = CaCreationService.BuildCaCertEntity(renewed, plan.ParentRow?.CertificateId);
        row.CertificateId = Guid.NewGuid();
        if (plan.IsRoot)
            row.IssuerCertificateId = row.CertificateId;
        row.KeyUsagesJson = previous.KeyUsagesJson;
        row.ExtendedKeyUsagesJson = previous.ExtendedKeyUsagesJson;
        row.SubjectAlternativeNamesJson = previous.SubjectAlternativeNamesJson;
        row.SigningProfileId = previous.SigningProfileId;
        row.CertProfileId = previous.CertProfileId;
        row.CreatedAt = now;

        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            var tracked = await db.CertificateAuthorities.FirstAsync(c => c.Id == ca.Id, ct);
            if (tracked.CertificateId != previous.CertificateId)
                throw new ResourceConflictException($"CA '{ca.Name}' was given another certificate while this renewal ran; nothing was changed.");
            db.Certificates.Add(row);
            await db.SaveChangesAsync(ct);

            tracked.CertificateId = row.CertificateId;
            foreach (var profile in await db.SigningProfiles.Where(p => p.IssuerId == previous.CertificateId).ToListAsync(ct))
                profile.IssuerId = row.CertificateId;
            foreach (var schedule in await db.CrlConfigurations.Where(c => c.CaCertificateId == previous.CertificateId).ToListAsync(ct))
                schedule.CaCertificateId = row.CertificateId;
            foreach (var urls in await db.CaServiceUrls.Where(u => u.CaCertificateId == previous.CertificateId).ToListAsync(ct))
                urls.CaCertificateId = row.CertificateId;

            // The earlier certificate is a CA's own and has been replaced: its expiry is no longer
            // something to warn about in the certificate list.
            var earlier = await db.Certificates.FirstAsync(c => c.CertificateId == previous.CertificateId, ct);
            earlier.ExpiryWarningDismissedAt ??= now;
            earlier.ExpiryWarningDismissedBy ??= "CA certificate renewed";

            var keyId = Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(renewed)).GetDerEncoded()));
            var history = await db.CaCertificates.FirstOrDefaultAsync(h => h.CertificateId == previous.CertificateId, ct);
            if (history == null)
            {
                history = new CaCertificateEntity
                {
                    CertificateAuthorityId = ca.Id,
                    CertificateId = previous.CertificateId,
                    KeyId = keyId,
                    Origin = CaCertificateEntity.OriginInitial,
                    ActivatedAt = previous.CreatedAt == default ? previous.NotBefore : previous.CreatedAt,
                };
                db.CaCertificates.Add(history);
            }
            history.SupersededAt = now;
            db.CaCertificates.Add(new CaCertificateEntity
            {
                CertificateAuthorityId = ca.Id,
                CertificateId = row.CertificateId,
                KeyId = keyId,
                Origin = recertification ? CaCertificateEntity.OriginRecertification : CaCertificateEntity.OriginRenewal,
                SignerKeyId = otherSigner ? CaKeyRing.KeyIdOf(signingCertificate) : null,
                ActivatedAt = now,
                CeremonyId = ceremonyId,
                Actor = actor,
            });
            // The key's generation keeps its key and is kept under the renewed certificate.
            var keySince = await db.CaCertificates.AsNoTracking()
                .Where(h => h.CertificateAuthorityId == ca.Id && h.KeyId == keyId)
                .MinAsync(h => (DateTime?)h.ActivatedAt, ct);
            await CaKeyRing.MoveActiveHeadAsync(db, tracked, row, keySince is DateTime since && since < history.ActivatedAt ? since : history.ActivatedAt, ct);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }

        // The node's view of its CAs learns the new certificate at once, its mTLS trust anchors too.
        keystore.RegisterRenewedCaCertificate(renewed);
        caCertificateChanges?.CaCertificatesChanged();
        logger.LogInformation("CA '{Name}' ({CaId}): certificate {What} over the same key. Serial {Old} is superseded by {New}, valid until {NotAfter:O}.",
            ca.Name, ca.Id, recertification ? "re-certified by the parent's active key" : "renewed", previous.SerialNumber, row.SerialNumber, plan.NotAfter);

        try
        {
            // Not needed for correctness: the CRL in force names the same issuer and key. It
            // shows at once that the CA signs under its new certificate.
            await crlService.GenerateCrlAsync(row.CertificateId, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "CA '{Name}': the CRL could not be generated right after the renewal; the scheduler generates the next one.", ca.Name);
        }

        return new CaRenewalResult(await db.CertificateAuthorities.AsNoTracking().FirstAsync(c => c.Id == ca.Id, ct), previous, row, renewed);
    }

    /// <summary>
    /// "parent CA 'Name'" for a reader who may see <paramref name="parent"/>, and "parent CA" for
    /// one who may not: a refusal does not carry a CA's name across the space fence.
    /// </summary>
    private static string ParentPhrase(CertificateAuthorityEntity parent, Func<Guid?, bool>? mayNameParentIn)
        => mayNameParentIn?.Invoke(parent.SpaceId) == true ? $"parent CA '{parent.Name}'" : "parent CA";

    /// <summary>
    /// Loads the CA, its certificate and its parent, refuses what cannot be renewed, and bounds
    /// <paramref name="requested"/> by the parent's certificate; with <paramref name="extend"/>
    /// (a renewal) a validity that does not end after the current certificate is refused. A CA
    /// out of service (<see cref="CaServiceRule"/>: disabled, in a disabled space or beneath a
    /// disabled CA) is refused, whoever would sign; a parent out of service puts its child out of
    /// service, so that is refused by the same check. A refusal
    /// names the parent, a space or a CA above only where <paramref name="mayNameParentIn"/>
    /// admits that space.
    /// </summary>
    private async Task<CaRenewalPlan> LoadAsync(Guid caId, DateTime requested, DateTime now, Func<Guid?, bool>? mayNameParentIn, CancellationToken ct, bool extend = true)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, ct)
            ?? throw new ResourceNotFoundException("Certificate authority", $"No X.509 certificate authority {caId} exists.", caId.ToString());
        // The system signing CA is renewed like any root. What depends on it depends on its key:
        // the keystore pins and signatures, the instance identifier, the hub's systemKey, the
        // journal's checkpoint key block and the wrapped settings are all read by public key.
        var currentRow = ca.Certificate
            ?? throw new ConfigurationValidationException($"CA '{ca.Name}' has no certificate to renew.");
        if (currentRow.Revoked)
            throw new ConfigurationValidationException($"The certificate of CA '{ca.Name}' is revoked. A revoked CA certificate is not renewed: its key is no longer trusted.");
        var current = Parse(currentRow);
        var selfIssued = current.IssuerDN.Equivalent(current.SubjectDN, true);
        // A CA out of service has no CA certificate renewed or re-certified, by itself or by its parent.
        if (await CaServiceRule.OwnRefusalAsync(db, ca, "its certificate is renewed", mayNameParentIn, ct) is string refusal)
            throw new ConfigurationValidationException(refusal, ErrorCodes.IssuingCaDisabled);

        if (ca.ParentCaId == null)
        {
            if (!selfIssued)
                throw new ConfigurationValidationException(
                    $"The certificate of CA '{ca.Name}' was issued by '{current.IssuerDN}', which is not a CA of this instance. Renewal by an outside CA is not built: this version has no way to send a request out and take a certificate back.");
            var rootPlan = new CaRenewalPlan(ca, currentRow, current, true, null, null, null, requested, false);
            return extend ? EnsureExtends(rootPlan, mayNameParentIn) : rootPlan;
        }

        var parent = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == ca.ParentCaId, ct);
        if (parent?.Certificate == null)
            throw new ConfigurationValidationException($"The parent CA of '{ca.Name}' no longer exists, so nothing can sign its renewed certificate.");
        var parentCertificate = Parse(parent.Certificate);
        // The guard names the parent by its subject DN, which the child's own certificate carries as its issuer.
        await IssuingCaGuard.EnsureUsableAsync(db, parent.Certificate, parentCertificate, requireAuthority: true, now, ct);

        var parentEnd = parentCertificate.NotAfter.ToUniversalTime();
        var shortened = requested > parentEnd;
        var plan = new CaRenewalPlan(ca, currentRow, current, false, parent, parent.Certificate, parentCertificate, shortened ? parentEnd : requested, shortened);
        return extend ? EnsureExtends(plan, mayNameParentIn) : plan;
    }

    /// <summary>
    /// Loads a re-certification (R4): an intermediate whose current certificate its parent's
    /// active key did not sign, ending at <paramref name="requested"/> or the current
    /// certificate's end, shortened to the parent's.
    /// </summary>
    private async Task<CaRenewalPlan> LoadRecertificationAsync(Guid caId, DateTime? requested, DateTime now, Func<Guid?, bool>? mayNameParentIn, CancellationToken ct)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, ct)
            ?? throw new ResourceNotFoundException("Certificate authority", $"No X.509 certificate authority {caId} exists.", caId.ToString());
        if (ca.ParentCaId == null)
            throw new ConfigurationValidationException($"CA '{ca.Name}' is a root. A root is not re-certified: after its re-key its new key certifies itself.");
        var plan = await LoadAsync(caId, DateTime.MaxValue, now, mayNameParentIn, ct, extend: false);
        if (SignedBy(plan.Current, KeyCodec.PublicKeyOf(plan.ParentCertificate!)))
            throw new ConfigurationValidationException(
                $"The certificate of CA '{ca.Name}' is already signed by the active key of its {ParentPhrase(plan.Parent!, mayNameParentIn)}; there is nothing to re-certify.",
                ErrorCodes.CaRecertificationNotNeeded);
        var currentEnd = Seconds(plan.Current.NotAfter.ToUniversalTime());
        var wanted = requested ?? currentEnd;
        var parentEnd = Seconds(plan.ParentCertificate!.NotAfter.ToUniversalTime());
        var shortened = wanted > parentEnd;
        var notAfter = shortened ? parentEnd : wanted;
        if (notAfter <= now)
            throw new ConfigurationValidationException(
                $"A re-certified certificate of '{ca.Name}' would end on {notAfter:yyyy-MM-dd}, which is no validity. Renew the {ParentPhrase(plan.Parent!, mayNameParentIn)} or this CA instead.");
        return plan with { NotAfter = notAfter, ShortenedToParent = shortened };
    }

    /// <summary>Whether <paramref name="certificate"/>'s signature verifies under <paramref name="key"/>.</summary>
    private static bool SignedBy(X509Certificate certificate, Org.BouncyCastle.Crypto.AsymmetricKeyParameter key)
    {
        try
        {
            SignatureVerification.VerifyCertificate(certificate, key);
            return true;
        }
        catch (Exception ex) when (ex is Org.BouncyCastle.Security.GeneralSecurityException or InvalidOperationException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>A renewal that would not end after the current certificate is refused: it renews nothing. The refusal names the parent only where <paramref name="mayNameParentIn"/> admits its space.</summary>
    private static CaRenewalPlan EnsureExtends(CaRenewalPlan plan, Func<Guid?, bool>? mayNameParentIn)
    {
        var currentEnd = plan.Current.NotAfter.ToUniversalTime();
        if (plan.NotAfter > currentEnd)
            return plan;
        throw new ConfigurationValidationException(plan.ShortenedToParent
            ? $"The certificate of the {ParentPhrase(plan.Parent!, mayNameParentIn)} ends on {plan.ParentCertificate!.NotAfter:yyyy-MM-dd}, so a renewed certificate of '{plan.Ca.Name}' could not end later than the current one ({currentEnd:yyyy-MM-dd}). Renew the parent's certificate first."
            : $"The renewed certificate would end on {plan.NotAfter:yyyy-MM-dd}, which is not after the current one ({currentEnd:yyyy-MM-dd}). Ask for a longer validity.");
    }

    private static X509Certificate Parse(CertificateEntity row)
        => row.RawCertificate is { Length: > 0 } ? new X509Certificate(row.RawCertificate) : CertificateUtil.ParseFromPem(row.Pem);

    /// <summary>The instant without its fraction of a second: a certificate's validity carries none.</summary>
    private static DateTime Seconds(DateTime value)
    {
        var utc = value.ToUniversalTime();
        return new DateTime(utc.Ticks - (utc.Ticks % TimeSpan.TicksPerSecond), DateTimeKind.Utc);
    }
}
