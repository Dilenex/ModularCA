using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Core.Services;

/// <summary>What a re-key of a CA would do, worked out before anything is generated or signed.</summary>
/// <param name="Ca">The CA being re-keyed.</param>
/// <param name="CurrentRow">Its current certificate row, over the key being replaced.</param>
/// <param name="Current">That certificate, parsed.</param>
/// <param name="Parent">The parent CA, which certifies the new key; null for a root, which certifies it itself.</param>
/// <param name="ParentRow">The parent's current certificate row; null for a root.</param>
/// <param name="ParentCertificate">That certificate, parsed; null for a root.</param>
/// <param name="KeyAlgorithm">The new key's algorithm, by its product name.</param>
/// <param name="KeySize">The new key's RSA size or ECDSA curve size; 0 for an algorithm that has none.</param>
/// <param name="NotAfter">The end of validity of the certificate over the new key, UTC, to the second.</param>
/// <param name="ShortenedToParent">Whether the validity asked for ran past the parent's certificate and was shortened to it.</param>
/// <param name="Advisories">What to know before the re-key: the warnings must be acknowledged, the notices only travel with the answer.</param>
/// <param name="IssueNewWithOld">For a root: whether the earlier key certifies the new one (<c>NewWithOld</c>).</param>
/// <param name="IssueOldWithNew">For a root: whether the new key certifies the earlier one (<c>OldWithNew</c>).</param>
/// <param name="LinkNotAfter">For a root issuing either link: the end of validity of the link certificates, UTC, to the second.</param>
public sealed record CaRekeyPlan(
    CertificateAuthorityEntity Ca, CertificateEntity CurrentRow, X509Certificate Current,
    CertificateAuthorityEntity? Parent, CertificateEntity? ParentRow, X509Certificate? ParentCertificate,
    string KeyAlgorithm, int KeySize, DateTime NotAfter, bool ShortenedToParent, IReadOnlyList<CaKeyAdvisory> Advisories,
    bool IssueNewWithOld = false, bool IssueOldWithNew = false, DateTime? LinkNotAfter = null)
{
    /// <summary>Whether the CA is a root: it signs the certificate over its new key itself, and its two keys are joined by link certificates.</summary>
    public bool IsRoot => Parent == null;

    /// <summary>The plan as a ceremony or a key generation keeps it (<see cref="RekeyCaCeremonyParameters"/>).</summary>
    /// <param name="activateOnExecute">Whether the new key becomes active as soon as it is staged.</param>
    /// <param name="acknowledged">The reasons of the warnings the initiator acknowledged.</param>
    public RekeyCaCeremonyParameters ToParameters(bool activateOnExecute, IEnumerable<string>? acknowledged) => new()
    {
        CaId = Ca.Id,
        CaName = Ca.Name,
        CurrentCertificateId = CurrentRow.CertificateId,
        CurrentSerialNumber = CurrentRow.SerialNumber,
        KeyAlgorithm = KeyAlgorithm,
        KeySize = KeySize,
        NotAfter = NotAfter,
        ActivateOnExecute = activateOnExecute,
        IssueNewWithOld = IssueNewWithOld,
        IssueOldWithNew = IssueOldWithNew,
        LinkNotAfter = LinkNotAfter,
        SpaceId = Ca.SpaceId,
        Advisories = Advisories.Select(a => new RenewalAdvisory { Reason = a.Reason, Severity = a.Severity, Title = a.Title, Message = a.Message }).ToList(),
        Acknowledged = (acknowledged ?? []).Where(r => Advisories.Any(a => a.Severity != CaKeyAdvisory.Notice && a.Reason == r)).Distinct().ToList(),
    };
}

/// <summary>A staged new key.</summary>
/// <param name="Ca">The CA, still naming its earlier certificate.</param>
/// <param name="Generation">The new key generation, staged.</param>
/// <param name="Head">The certificate over the new key, signed by the parent.</param>
/// <param name="Certificate">That certificate.</param>
/// <param name="Resumed">Whether a re-key that had stopped part way was completed rather than a new one begun.</param>
/// <param name="Links">For a root: the link certificates between its active key and the new one, on record now; empty for an intermediate.</param>
public sealed record CaRekeyStageResult(CertificateAuthorityEntity Ca, CaKeyGenerationEntity Generation, CertificateEntity Head, X509Certificate Certificate, bool Resumed,
    IReadOnlyList<CaRekeyLink>? Links = null);

/// <summary>A link certificate of a root re-key (RFC 4210, section 4.4).</summary>
/// <param name="Kind"><see cref="CaCertificateEntity.KindLinkNewWithOld"/> or <see cref="CaCertificateEntity.KindLinkOldWithNew"/>.</param>
/// <param name="History">Its row in the CA's certificate history.</param>
/// <param name="Row">The certificate row.</param>
public sealed record CaRekeyLink(string Kind, CaCertificateEntity History, CertificateEntity Row);

/// <summary>An activated new key.</summary>
/// <param name="Ca">The CA, now naming the new key's certificate.</param>
/// <param name="Active">The new key's generation, active.</param>
/// <param name="Replaced">The earlier key's generation, revocation-only.</param>
/// <param name="Incomplete">What of the after-steps did not finish (helpers, CRLs), each with its reason; reconcile repeats them.</param>
public sealed record CaRekeyActivationResult(CertificateAuthorityEntity Ca, CaKeyGenerationEntity Active, CaKeyGenerationEntity Replaced, IReadOnlyList<string> Incomplete);

/// <summary>An abandoned re-key.</summary>
/// <param name="Generation">The generation, abandoned.</param>
/// <param name="RevokedSerial">The serial of the certificate over the abandoned key, revoked; null when none was signed.</param>
public sealed record CaRekeyAbortResult(CaKeyGenerationEntity Generation, string? RevokedSerial);

/// <summary>What a reconcile found and did.</summary>
/// <param name="CaId">The CA.</param>
/// <param name="Outcome">One sentence: what was found and what was done.</param>
/// <param name="Changed">Whether anything was written.</param>
/// <param name="Incomplete">What of the after-steps did not finish, each with its reason.</param>
public sealed record CaRekeyReconcileResult(Guid CaId, string Outcome, bool Changed, IReadOnlyList<string> Incomplete);

/// <summary>
/// Re-keys a CA of this instance (<c>docs/plans/ca-rekey-design.md</c>, section 2, slices 2 and
/// 3): the CA keeps its row, name, label and subject, and gets a new key, of any algorithm its key
/// policy allows, certified by its parent, or, for a root, by itself, with link certificates
/// joining its two keys (RFC 4210, section 4.4).
/// </summary>
/// <remarks>
/// <para>
/// <b>Plan</b> (<see cref="PlanAsync"/>) refuses what cannot be re-keyed and says what to know.
/// <b>Stage</b> (<see cref="StageAsync"/>): the signer generates the new key; one transaction
/// reserves the CA's next key generation, pending; the parent certifies the new key
/// (<see cref="SigningPurpose.CaRekey"/>); one transaction stores the certificate; the signer
/// commits the key; one transaction makes the generation staged. Staged changes nothing for
/// clients: the CA still issues with its earlier key. <b>Activate</b> (<see cref="ActivateAsync"/>):
/// the signer first, then one transaction moves the CA row, its signing profiles and a copy of its
/// CRL schedules and service URLs to the new key, and the earlier key's generation becomes
/// revocation-only; then the new key gets its OCSP responder, timestamp and CMP signers, the
/// earlier timestamp and CMP signers are revoked as superseded, and both keys sign a CRL. The
/// earlier key keeps its CRL at its own address and its OCSP responder. <b>Abort</b>
/// (<see cref="AbortAsync"/>) before activation. <b>Reconcile</b> (<see cref="ReconcileAsync"/>)
/// completes what a stop left.
/// </para>
/// <para>
/// <b>A root</b> signs the certificate over its new key with the new key (G2), and once the new
/// key is staged the two keys sign the link certificates (G6, <see cref="EnsureLinksAsync"/>):
/// <c>NewWithOld</c>, the new key under the earlier one, which activation needs, and
/// <c>OldWithNew</c>, the earlier key under the new one, by the initiator's choice. A link is
/// withdrawn on its own (<see cref="WithdrawLinkAsync"/>); its CA's children are certified again
/// by the new key after activation (<see cref="CaCertificateRenewalService.RecertifyAsync"/>).
/// </para>
/// <para>
/// <b>Retirement</b> of the earlier key once nothing depends on it (<see cref="RetireKeyAsync"/>,
/// slice 4) is in <c>CaRekeyService.Retirement.cs</c>. The sessions a retirement ends are recorded
/// through the optional stamp cache (so access tokens are refused at once) and audit service.
/// </para>
/// <para>
/// <b>Not built here.</b> A CA whose key is on a PKCS#11 token is refused with the reason, and a
/// retired key stays in the keystore. Cross-certification between two roots is
/// <see cref="CaCrossCertificationService"/>'s.
/// </para>
/// </remarks>
public sealed partial class CaRekeyService(
    ModularCADbContext db,
    ISigningService signer,
    IKeystoreCertificates keystore,
    ICaServiceUrlService caServiceUrls,
    ICrlService crlService,
    CaCreationService creation,
    ILogger<CaRekeyService> logger,
    ModularCA.Shared.Modes.IInstanceModeGate? modeGate = null,
    ICaCertificateChangeListener? caCertificateChanges = null,
    Microsoft.Extensions.Caching.Distributed.IDistributedCache? stampCache = null,
    IAuditService? audit = null)
{
    private const string SignerCaller = nameof(CaRekeyService);

    /// <summary>The PQC Only guard over this service's database context.</summary>
    private readonly PqcOnlyGuard pqcOnly = new(db);

    /// <summary>The longest validity a certificate over a new key may ask for, in years.</summary>
    public const int MaxValidityYears = 50;

    /// <summary>A warning: SCEP is on for the CA and the new key is not RSA, so SCEP stops at activation.</summary>
    public const string ScepStopsAdvisory = "CaRekeyScepStops";

    /// <summary>A warning: the CA issues TLS client certificates and the new key is post-quantum, which some TLS stacks cannot verify.</summary>
    public const string PostQuantumTlsClientsAdvisory = "CaRekeyPostQuantumTlsClients";

    /// <summary>A notice: the CA signs sign-in certificates, and the handshake's trust anchors take the new key's certificate at the next restart.</summary>
    public const string MtlsRestartAdvisory = "CaRekeyMtlsAnchorsAtRestart";

    /// <summary>A notice, for a root with children: after activation each child is certified again by the new key.</summary>
    public const string RecertifyChildrenAdvisory = "CaRekeyRecertifyChildren";

    /// <summary>A notice, for a root issuing <c>OldWithNew</c>: what that link is for.</summary>
    public const string OldWithNewAdvisory = "CaRekeyOldWithNew";

    /// <summary>A warning, for a root in PQC Only mode whose earlier key is classical: no link certificates are issued.</summary>
    public const string NoLinksAdvisory = "CaRekeyNoLinkCertificates";

    /// <summary>A warning, for the system signing CA: activating the new key moves the system key, which completes only at the signer's next restart.</summary>
    public const string SystemKeyMoveAdvisory = "CaRekeySystemKeyMove";

    /// <summary>The longest validity of a link certificate, in years (section 5.3).</summary>
    public const int MaxLinkValidityYears = 3;

    /// <summary>
    /// How long a pending key generation is taken for a stage that is still running rather than
    /// one that stopped: a stage begun while another of the same CA is younger than this is
    /// refused as a re-key in progress, and an older one is completed or begun again. Two minutes
    /// by default, longer than a stage takes.
    /// </summary>
    public TimeSpan PendingResumeAfter { get; init; } = TimeSpan.FromMinutes(2);

    // ── Plan ───────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Works out the re-key of CA <paramref name="caId"/> to a new key of
    /// <paramref name="keyAlgorithm"/> and <paramref name="keySize"/>, certified for
    /// <paramref name="validityYears"/> from <paramref name="now"/>, and refuses what cannot be re-keyed.
    /// </summary>
    /// <exception cref="ResourceNotFoundException">No such X.509 CA.</exception>
    /// <exception cref="ConfigurationValidationException">
    /// The validity is not from 1 to <see cref="MaxValidityYears"/> years, or a link's from 1 to
    /// <see cref="MaxLinkValidityYears"/>; the CA is the system signing CA and the new key is a
    /// Composite ML-DSA one (<see cref="ErrorCodes.CaRekeyNotBuiltForCa"/>), its key is on a token
    /// (<see cref="ErrorCodes.CaRekeyHsmKeyUnsupported"/>), it has no public base URL
    /// (<see cref="ErrorCodes.CaRekeyNeedsPublicBaseUrl"/>) or certificates with no issuer link
    /// (<see cref="ErrorCodes.CaRekeyUnlinkedCertificates"/>); it is disabled, in a disabled space or
    /// revoked; its parent is out of service (<see cref="CaServiceRule"/>) or cannot sign a CA; the key is one a new CA may not have or the profiles do not list.
    /// </exception>
    /// <exception cref="ResourceConflictException">A re-key of the CA is already under way, or for the system signing CA a system key move waits for the signer's restart (<see cref="ErrorCodes.CaRekeyInProgress"/>).</exception>
    /// <exception cref="CertificatePolicyViolationException">PQC Only or the certificate policy refuses the new key.</exception>
    /// <remarks>
    /// The system signing CA is re-keyed as a root with no link certificates and no public base
    /// URL needed, since it issues nothing (<c>docs/plans/ca-rekey-design.md</c>, section 9.1 A);
    /// its plan carries <see cref="SystemKeyMoveAdvisory"/>, to be acknowledged.
    /// </remarks>
    /// <param name="caId">The CA.</param>
    /// <param name="keyAlgorithm">The new key's algorithm.</param>
    /// <param name="keySize">The new key's RSA size or ECDSA curve size; 0 for none.</param>
    /// <param name="validityYears">The validity of the certificate over the new key, in years.</param>
    /// <param name="now">The instant the plan is worked out at.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="mayNameParentIn">Whether a refusal may name the parent CA, by its space.</param>
    /// <param name="issueOldWithNew">For a root: whether the new key certifies the earlier one (decision D2: yes by default).</param>
    /// <param name="linkValidityYears">For a root: how long the link certificates are valid, 1 to <see cref="MaxLinkValidityYears"/> years, bounded by the root's certificate and the earlier algorithm's sunset.</param>
    public async Task<CaRekeyPlan> PlanAsync(Guid caId, string keyAlgorithm, int keySize, int validityYears, DateTime now, CancellationToken ct = default,
        Func<Guid?, bool>? mayNameParentIn = null, bool issueOldWithNew = true, int linkValidityYears = 1)
    {
        if (validityYears is < 1 or > MaxValidityYears)
            throw new ConfigurationValidationException($"The validity of the certificate over a new CA key is from 1 to {MaxValidityYears} years; {validityYears} was asked for.");
        if (linkValidityYears is < 1 or > MaxLinkValidityYears)
            throw new ConfigurationValidationException($"The validity of a link certificate is from 1 to {MaxLinkValidityYears} years; {linkValidityYears} was asked for.");
        var plan = await LoadAsync(caId, keyAlgorithm, keySize, Seconds(now.AddYears(validityYears)), now, mayNameParentIn, ct,
            issueOldWithNew, Seconds(now.AddYears(linkValidityYears)));
        if (await InFlightAsync(caId, ct) is { } inFlight)
            throw new ResourceConflictException(
                $"A re-key of CA '{plan.Ca.Name}' is already {inFlight.State.ToLowerInvariant()} (key generation {inFlight.Generation}). Activate it or abort it before planning another.",
                ErrorCodes.CaRekeyInProgress);
        return plan;
    }

    /// <summary>
    /// Loads the CA, its certificate and its parent, refuses what cannot be re-keyed, bounds
    /// <paramref name="requested"/> by the parent's certificate and works out the advisories. For
    /// a root it works out the link certificates: <c>NewWithOld</c> always and <c>OldWithNew</c>
    /// when <paramref name="issueOldWithNew"/>, both only where PQC Only admits them, ending at
    /// <paramref name="linkRequested"/> bounded by the root's certificate and the earlier
    /// algorithm's sunset. A refusal names the parent only where <paramref name="mayNameParentIn"/> admits its space.
    /// </summary>
    private async Task<CaRekeyPlan> LoadAsync(Guid caId, string keyAlgorithm, int keySize, DateTime requested, DateTime now,
        Func<Guid?, bool>? mayNameParentIn, CancellationToken ct, bool issueOldWithNew = true, DateTime? linkRequested = null)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, ct)
            ?? throw new ResourceNotFoundException("Certificate authority", $"No X.509 certificate authority {caId} exists.", caId.ToString());
        var currentRow = ca.Certificate
            ?? throw new ConfigurationValidationException($"CA '{ca.Name}' has no certificate, so it has no key to replace.");
        var current = Parse(currentRow);
        var systemCa = IsSystemSigningCa(ca);
        if (systemCa && (ca.ParentCaId != null || ca.SpaceId != null))
            throw new ConfigurationValidationException(
                $"CA '{ca.Name}' carries the system signing CA's label but is not an instance root, so it is not re-keyed as the system signing CA.",
                ErrorCodes.CaRekeyNotBuiltForCa);
        if (systemCa && CompositeMlDsaAlgorithm.FindByName(ProductNameOf(keyAlgorithm)) != null)
            throw new ConfigurationValidationException(
                $"CA '{ca.Name}' is the system signing CA. Its key signs the keystore files and the journal's key block, and neither takes a Composite ML-DSA key; "
                + "choose ML-DSA, SLH-DSA, ECDSA, Ed25519, Ed448 or RSA.", ErrorCodes.CaRekeyNotBuiltForCa);
        if (systemCa && await db.Keystores.AsNoTracking().AnyAsync(k => k.NextSigningCaSpkiSha256 != null, ct))
            throw new ResourceConflictException(
                $"The system key of this instance is moving to the system signing CA's new key and waits for the signer's restart. Restart the signer first, then re-key CA '{ca.Name}' again.",
                ErrorCodes.CaRekeyInProgress);
        var isRoot = ca.ParentCaId == null;
        if (isRoot && !current.IssuerDN.Equivalent(current.SubjectDN, true))
            throw new ConfigurationValidationException(
                $"The certificate of CA '{ca.Name}' was issued by '{current.IssuerDN}', which is not a CA of this instance. A CA certified from outside is not re-keyed here.",
                ErrorCodes.CaRekeyNotBuiltForCa);
        if (!string.Equals(ca.KeyStorageType, "Software", StringComparison.OrdinalIgnoreCase) || ca.HsmKeyLabel != null)
            throw new ConfigurationValidationException(
                $"The key of CA '{ca.Name}' is held on a PKCS#11 token. Re-keying a CA whose key is on a token is not built in this version.",
                ErrorCodes.CaRekeyHsmKeyUnsupported);
        if (await CaServiceRule.OwnRefusalAsync(db, ca, "it is re-keyed", mayNameParentIn, ct) is string outOfService)
            throw new ConfigurationValidationException(outOfService, ErrorCodes.IssuingCaDisabled);
        if (currentRow.Revoked)
            throw new ConfigurationValidationException(
                $"The certificate of CA '{ca.Name}' is revoked. A revoked CA is not re-keyed: whoever relies on it has been told not to.", ErrorCodes.IssuingCaRevoked);

        var baseUrl = await db.CaServiceUrls.AsNoTracking()
            .Where(u => u.CaCertificateId == currentRow.CertificateId)
            .Select(u => u.PublicBaseUrl)
            .FirstOrDefaultAsync(ct);
        if (string.IsNullOrWhiteSpace(baseUrl) && !systemCa)
            throw new ConfigurationValidationException(
                $"CA '{ca.Name}' has no public base URL. After a re-key each of its keys has a CRL of its own under one issuer name, and only the CRL distribution point a base URL gives "
                + "tells them apart. Set the CA's public base URL first.", ErrorCodes.CaRekeyNeedsPublicBaseUrl);
        var subject = currentRow.SubjectDN;
        if (await db.Certificates.AsNoTracking().AnyAsync(c => c.IssuerCertificateId == null && c.Issuer == subject && c.CertificateId != currentRow.CertificateId, ct))
            throw new ConfigurationValidationException(
                $"CA '{ca.Name}' has certificates recorded with no link to the certificate that issued them, and after a re-key its name alone no longer says which key signed them. "
                + "Run the issuer back-fill first (it links each certificate by its signature), then re-key.", ErrorCodes.CaRekeyUnlinkedCertificates);

        CertificateAuthorityEntity? parent = null;
        X509Certificate? parentCertificate = null;
        if (!isRoot)
        {
            parent = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == ca.ParentCaId, ct);
            if (parent?.Certificate == null)
                throw new ConfigurationValidationException($"The parent CA of '{ca.Name}' no longer exists, so nothing can certify its new key.");
            parentCertificate = Parse(parent.Certificate);
            await IssuingCaGuard.EnsureUsableAsync(db, parent.Certificate, parentCertificate, requireAuthority: true, now, ct);
            if (!CaCreationService.MaySignSubordinateCa(parentCertificate))
                throw new ConfigurationValidationException(CaCreationService.ParentCannotSignCaMessage(mayNameParentIn?.Invoke(parent.SpaceId) == true ? parent.Name : "parent"),
                    ErrorCodes.ParentCaCannotSignCa);
        }

        keyAlgorithm = ProductNameOf(keyAlgorithm);
        if (!KeyAlgorithmPolicy.IsAllowed(keyAlgorithm, keySize))
            throw new ConfigurationValidationException($"{keyAlgorithm} ({keySize}) is not a key algorithm and size a CA may have.");
        if (CaKeyPolicy.RefusalForNewCa(keyAlgorithm, keySize) is { } keyRefusal)
            throw new ConfigurationValidationException(keyRefusal);
        creation.EnsureCertPolicyAdmitsCaKey(keyAlgorithm, keySize);
        if (parent != null)
        {
            var parentSigningProfile = await db.SigningProfiles.AsNoTracking().FirstOrDefaultAsync(sp => sp.IssuerId == parent.CertificateId, ct)
                ?? throw new ConfigurationValidationException($"The {ParentPhrase(parent, mayNameParentIn)} has no signing profile, so it cannot certify a new key.");
            var caCertProfile = (currentRow.CertProfileId is Guid profileId
                                    ? await db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(cp => cp.Id == profileId && cp.IsCaProfile, ct)
                                    : null)
                                ?? await db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(cp => cp.IsCaProfile && cp.Name == SystemCertProfiles.MainCa, ct);
            if (caCertProfile != null)
                CaCreationService.EnsureProfilesAdmitCaKey(keyAlgorithm, keySize, mayNameParentIn?.Invoke(parent.SpaceId) == true ? parent.Name : "parent", parentSigningProfile, caCertProfile);
        }
        await pqcOnly.EnsureCaRekeyAsync(ca, keyAlgorithm, parent, parent?.Certificate, ct);

        var shortened = false;
        var notAfter = requested;
        if (parentCertificate != null)
        {
            var parentEnd = parentCertificate.NotAfter.ToUniversalTime();
            shortened = requested > parentEnd;
            notAfter = shortened ? Seconds(parentEnd) : requested;
            if (notAfter <= now)
                throw new ConfigurationValidationException(
                    $"The certificate of the {ParentPhrase(parent!, mayNameParentIn)} ends on {parentEnd:yyyy-MM-dd}, so a certificate over the new key would have no validity. Renew the parent first.");
        }
        var advisories = new List<CaKeyAdvisory>(CaKeyPolicy.ValidityAdvisories(isRoot, now, notAfter,
            string.Equals(keyAlgorithm, "RSA", StringComparison.OrdinalIgnoreCase) ? keySize : null));
        advisories.AddRange(await ProtocolAdvisoriesAsync(ca, keyAlgorithm, ct));
        if (!isRoot)
            return new CaRekeyPlan(ca, currentRow, current, parent, parent!.Certificate, parentCertificate, keyAlgorithm, keySize, notAfter, shortened, advisories);
        if (systemCa)
        {
            // The system signing CA issues nothing, so no relying party needs a link (section 9.1 A).
            advisories.Add(new CaKeyAdvisory(SystemKeyMoveAdvisory,
                "Activating this key makes it the system key: the keystore files and the journal move to it at the signer's next restart, which must follow. "
                + "Back up first; an archive from before the restart puts the earlier key back.",
                CaKeyAdvisory.Warning, "System key moves"));
            return new CaRekeyPlan(ca, currentRow, current, null, null, null, keyAlgorithm, keySize, notAfter, false, advisories);
        }

        // G6 for a root: the link certificates, as PQC Only admits them and the bounds of section 5.3 allow.
        var earlierPostQuantum = PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(current));
        var linksAdmitted = await pqcOnly.RekeyLinksAdmittedAsync(ca, earlierPostQuantum, keyAlgorithm, ct);
        DateTime? linkNotAfter = null;
        if (linksAdmitted)
        {
            var linkEnd = Seconds(linkRequested ?? now.AddYears(1));
            var rootEnd = Seconds(current.NotAfter.ToUniversalTime());
            if (rootEnd < linkEnd)
                linkEnd = rootEnd;
            if (creation.CaSunsetOf(current) is DateTime sunset && Seconds(sunset) < linkEnd)
                linkEnd = Seconds(sunset);
            if (linkEnd <= now)
                throw new ConfigurationValidationException(
                    $"The certificate of root CA '{ca.Name}' ends, or its key's algorithm is sunset, on {linkEnd:yyyy-MM-dd}, so a link certificate from its key would have no validity. Renew the root first.");
            linkNotAfter = linkEnd;
            if (issueOldWithNew && !earlierPostQuantum && PqcOnlyPolicy.IsPostQuantum(keyAlgorithm))
                advisories.Add(new CaKeyAdvisory(OldWithNewAdvisory,
                    $"OldWithNew certifies the earlier classical key under the new root until {linkEnd:yyyy-MM-dd}, so clients that trust only the new root accept what the earlier key signed. "
                    + "Withdraw it at once if the classical algorithm falls.",
                    CaKeyAdvisory.Notice, "OldWithNew link"));
        }
        else
        {
            advisories.Add(new CaKeyAdvisory(NoLinksAdvisory,
                $"Root CA '{ca.Name}' is in PQC Only mode and its earlier key is classical, so no link certificates are issued. Clients that trust only the earlier root do not reach the new key: "
                + "give them the new root before activation.",
                CaKeyAdvisory.Warning, "No link certificates"));
        }
        if (await db.CertificateAuthorities.AsNoTracking().AnyAsync(c => c.ParentCaId == ca.Id && !c.IsSshCa, ct))
            advisories.Add(new CaKeyAdvisory(RecertifyChildrenAdvisory,
                "This root has subordinate CAs, signed by its earlier key. After activation, certify each again with the new key (Re-certify on the subordinate's page); until then they chain to the earlier root.",
                CaKeyAdvisory.Notice, "Re-certify subordinate CAs"));
        return new CaRekeyPlan(ca, currentRow, current, null, null, null, keyAlgorithm, keySize, notAfter, false, advisories,
            IssueNewWithOld: linksAdmitted, IssueOldWithNew: linksAdmitted && issueOldWithNew, LinkNotAfter: linkNotAfter);
    }

    /// <summary>
    /// What the CA's protocols mean for the new key: SCEP needs an RSA CA key; a CA that signs
    /// TLS client certificates (a group's sign-in CA, or EST) and moves to a post-quantum key
    /// signs certificates some TLS stacks cannot verify; and the sign-in handshake's trust anchors
    /// are read at start.
    /// </summary>
    private async Task<List<CaKeyAdvisory>> ProtocolAdvisoriesAsync(CertificateAuthorityEntity ca, string keyAlgorithm, CancellationToken ct)
    {
        var advisories = new List<CaKeyAdvisory>();
        var enabled = await db.CaProtocolConfigs.AsNoTracking()
            .Where(p => p.CaId == ca.Id && p.IsEnabled)
            .Select(p => p.Protocol)
            .ToListAsync(ct);
        var rsa = string.Equals(keyAlgorithm, "RSA", StringComparison.OrdinalIgnoreCase);
        if (!rsa && enabled.Contains("SCEP", StringComparer.OrdinalIgnoreCase))
            advisories.Add(new CaKeyAdvisory(ScepStopsAdvisory,
                $"SCEP is on for CA '{ca.Name}', and SCEP needs an RSA CA key. From activation SCEP refuses every request to this CA, because the new key is {keyAlgorithm}.",
                CaKeyAdvisory.Warning, "SCEP stops at activation"));
        var signsSignIn = await db.CaGroups.AsNoTracking().AnyAsync(g => g.MtlsSigningCaId == ca.Id, ct);
        if (PqcOnlyPolicy.IsPostQuantum(keyAlgorithm) && (signsSignIn || enabled.Contains("EST", StringComparer.OrdinalIgnoreCase)))
            advisories.Add(new CaKeyAdvisory(PostQuantumTlsClientsAdvisory,
                $"CA '{ca.Name}' signs TLS client certificates ({(signsSignIn ? "sign-in" : "EST")}), and the new key is post-quantum. A TLS handshake with a certificate it issues after activation "
                + "fails on a platform that cannot verify that signature. Certificates issued before activation keep working.",
                CaKeyAdvisory.Warning, "Post-quantum TLS client certificates"));
        if (signsSignIn)
            advisories.Add(new CaKeyAdvisory(MtlsRestartAdvisory,
                "This CA signs sign-in certificates. The sign-in handshake reads its trust anchors when the node starts: restart the node after activation so sign-in certificates of the new key are accepted.",
                CaKeyAdvisory.Notice, "Restart after activation"));
        return advisories;
    }

    // ── Stage ──────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Stages a new key for CA <paramref name="caId"/> as <paramref name="parameters"/> say (and,
    /// under a ceremony, as it approved them), or completes a re-key under the same ceremony (or
    /// none) that stopped part way. The new key signs nothing yet; the CA goes on issuing with its
    /// earlier key. With <see cref="RekeyCaCeremonyParameters.ActivateOnExecute"/> the caller
    /// activates next. A root's new key signs its own certificate, and once it is staged the link
    /// certificates the plan asks for are signed (<see cref="EnsureLinksAsync"/>), also when a
    /// staged re-key is run again.
    /// </summary>
    /// <param name="caId">The CA.</param>
    /// <param name="parameters">The approved parameters: the CA's certificate when planned, the key, the end of validity.</param>
    /// <param name="ceremonyId">The approved <c>RekeyCa</c> ceremony this executes, when the CA's scope requires one; the signer verifies it.</param>
    /// <param name="actor">Who asked, for the key generation and the certificate history.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="mayNameParentIn">As for <see cref="PlanAsync"/>: whether a refusal may name the parent CA, by its space.</param>
    /// <exception cref="ResourceConflictException">Another re-key of the CA is under way, or the CA's certificate changed since the plan.</exception>
    /// <exception cref="SigningRefusedException">The signer refused the key, the certificate or the commit.</exception>
    public async Task<CaRekeyStageResult> StageAsync(Guid caId, RekeyCaCeremonyParameters parameters, Guid? ceremonyId, string? actor, CancellationToken ct = default,
        Func<Guid?, bool>? mayNameParentIn = null)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Re-keying a CA");
        if (parameters.CaId != caId)
            throw new ConfigurationValidationException($"The re-key parameters are for CA {parameters.CaId}, not CA {caId}.");

        if (await InFlightAsync(caId, ct) is { } inFlight)
        {
            if (inFlight.RekeyCeremonyId != ceremonyId)
                throw new ResourceConflictException(
                    $"A re-key of this CA is already {inFlight.State.ToLowerInvariant()} (key generation {inFlight.Generation}) under {(inFlight.RekeyCeremonyId is Guid other ? $"ceremony {other}" : "no ceremony")}. Activate it or abort it first.",
                    ErrorCodes.CaRekeyInProgress);
            if (inFlight.State == CaKeyGenerationEntity.StateStaged)
                return await StagedResultAsync(inFlight, resumed: true, ct);
            if (ReservedAt(inFlight) is DateTime reserved && DateTime.UtcNow - reserved < PendingResumeAfter)
                throw new ResourceConflictException(
                    $"A re-key of this CA began at {reserved:O} and is being staged now (key generation {inFlight.Generation}). Wait for it; if it does not finish, run the re-key again after {PendingResumeAfter.TotalMinutes:0} minutes to complete it, or abort it.",
                    ErrorCodes.CaRekeyInProgress);
            if (await ResumePendingAsync(inFlight, ceremonyId, ct) is { } resumed)
                return resumed;
        }

        var now = DateTime.UtcNow;
        var linkRequested = parameters.LinkNotAfter is DateTime planned ? Seconds(DateTime.SpecifyKind(planned, DateTimeKind.Utc)) : (DateTime?)null;
        var plan = await LoadAsync(caId, parameters.KeyAlgorithm, parameters.KeySize, Seconds(DateTime.SpecifyKind(parameters.NotAfter, DateTimeKind.Utc)), now, mayNameParentIn, ct,
            parameters.IssueOldWithNew, linkRequested);
        if (plan.CurrentRow.CertificateId != parameters.CurrentCertificateId)
            throw new ResourceConflictException(
                $"CA '{plan.Ca.Name}' was given another certificate since the re-key was planned; nothing was changed. Plan the re-key again.", ErrorCodes.CaRekeyState);
        if (plan.ShortenedToParent)
            throw new ConfigurationValidationException(
                $"The certificate over the new key would end at {parameters.NotAfter:yyyy-MM-dd}, after the certificate of its {ParentPhrase(plan.Parent!, mayNameParentIn)} ({plan.ParentCertificate!.NotAfter:yyyy-MM-dd}). Renew the parent first, or plan a shorter validity.");
        if (plan.IsRoot && (plan.IssueNewWithOld != parameters.IssueNewWithOld || plan.IssueOldWithNew != parameters.IssueOldWithNew || plan.LinkNotAfter != linkRequested))
            throw new ResourceConflictException(
                $"The link certificates of root CA '{plan.Ca.Name}' would no longer be what was planned (PQC Only, the root's certificate or a sunset date changed since); nothing was changed. Plan the re-key again.",
                ErrorCodes.CaRekeyState);

        var signingCa = plan.Parent ?? plan.Ca;
        var signingRow = plan.ParentRow ?? plan.CurrentRow;
        var signingKeys = await signer.ListKeysAsync(SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, signingCa.Id, signingCa.SpaceId), ct);
        if (!X509SignerKeys.Holds(signingKeys, signingRow.CertificateId))
            throw new ConfigurationValidationException(plan.IsRoot
                    ? $"The signer does not hold the key of root CA '{plan.Ca.Name}', which certifies the new key in its link certificate."
                    : $"The signer does not hold the key of the {ParentPhrase(plan.Parent!, mayNameParentIn)}, which certifies the new key.",
                ErrorCodes.IssuingCaKeyUnavailable);

        // G1: the new key, inside the signer, pending, for this CA and this ceremony only.
        var keyContext = KeyContext(plan.Ca, ceremonyId);
        var generated = await signer.GenerateKeyAsync(
            new KeySpec(plan.KeyAlgorithm, KeyAlgorithmPolicy.FormatKeySizeForProfile(plan.KeyAlgorithm, plan.KeySize), Usage: KeySpec.RekeyUsage), keyContext, ct);

        // G0: the generation is reserved, pending, before anything is signed for the key: a
        // second re-key of the CA racing this one fails here, on the one-in-flight index.
        CaKeyGenerationEntity generation;
        try
        {
            generation = await ReserveGenerationAsync(plan, generated, parameters, ceremonyId, actor, now, ct);
        }
        catch
        {
            await RetireQuietlyAsync(keyContext, generated.Key);
            throw;
        }

        // G2: the parent certifies the new key; a root's new key certifies itself.
        X509Certificate certificate;
        try
        {
            certificate = plan.IsRoot
                ? await SelfSignRootCertificateAsync(plan, generated, keyContext, ct)
                : await SignRekeyCertificateAsync(plan, generated, ceremonyId, ct);
        }
        catch
        {
            await AbandonReservationAsync(generation.Id, ct);
            await RetireQuietlyAsync(keyContext, generated.Key);
            throw;
        }

        // G3: the certificate is stored under the id the generation reserved.
        var head = await StoreHeadAsync(plan, generation, certificate, ceremonyId, actor, now, ct);

        // G4, G5: the signer commits the key to the certificate; the generation is staged.
        await signer.CommitKeyAsync(generated.Key, head.CertificateId, keyContext, ct);
        generation = await MarkStagedAsync(generation.Id, ct);
        logger.LogInformation("CA '{Name}' ({CaId}): new key staged as key generation {Generation} ({Algorithm}), certificate {Serial}. The CA still issues with its earlier key.",
            plan.Ca.Name, plan.Ca.Id, generation.Generation, plan.KeyAlgorithm, head.SerialNumber);

        // G6, for a root: the link certificates between its two keys.
        var links = plan.IsRoot ? (await EnsureLinksAsync(plan.Ca.Id, generation, actor, ct)).Links : [];
        return new CaRekeyStageResult(plan.Ca, generation, head, certificate, Resumed: false, links);
    }

    /// <summary>
    /// Completes a pending re-key that stopped part way (section 2.4): with its certificate stored,
    /// the signer commits the key and the generation is staged. A pending generation with no
    /// certificate, or whose key the signer no longer holds (it restarted), is abandoned, its
    /// certificate revoked, and null is returned so the caller begins again under the same ceremony.
    /// A key is not committed while the CA is out of service (<see cref="CaServiceRule"/>): that is
    /// refused with <see cref="ErrorCodes.IssuingCaDisabled"/>, and the pending generation is left as it is.
    /// </summary>
    private async Task<CaRekeyStageResult?> ResumePendingAsync(CaKeyGenerationEntity pending, Guid? ceremonyId, CancellationToken ct)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstAsync(c => c.Id == pending.CertificateAuthorityId, ct);
        var keyContext = KeyContext(ca, ceremonyId);
        var head = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == pending.HeadCertificateId, ct);
        if (head != null && pending.PendingKeyRef is Guid pendingRef)
        {
            // Committing makes the new key one the CA signs with: not while the CA is out of service.
            if (await CaServiceRule.OwnRefusalAsync(db, ca, "it is re-keyed", null, ct) is string refusal)
                throw new ConfigurationValidationException(refusal, ErrorCodes.IssuingCaDisabled);
            try
            {
                await signer.CommitKeyAsync(new KeyRef(pendingRef), head.CertificateId, keyContext, ct);
                var staged = await MarkStagedAsync(pending.Id, ct);
                logger.LogInformation("CA '{Name}' ({CaId}): the pending re-key (key generation {Generation}) was completed and is staged.", ca.Name, ca.Id, staged.Generation);
                return await StagedResultAsync(staged, resumed: true, ct);
            }
            catch (SigningRefusedException ex) when (ex.Reason == SigningRefusalReason.UnknownKey)
            {
                // The signer holds the key no longer (it restarted before the commit), or committed
                // it before this process stopped: the head names a key the signer holds then.
                var keys = await signer.ListKeysAsync(SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, ca.Id, ca.SpaceId), ct);
                if (X509SignerKeys.Holds(keys, head.CertificateId))
                {
                    var staged = await MarkStagedAsync(pending.Id, ct);
                    return await StagedResultAsync(staged, resumed: true, ct);
                }
                logger.LogWarning("CA '{Name}' ({CaId}): the pending re-key's key is gone from the signer ({Message}); the re-key begins again.", ca.Name, ca.Id, ex.Message);
            }
        }
        else if (pending.PendingKeyRef is Guid unsigned)
        {
            await RetireQuietlyAsync(keyContext, new KeyRef(unsigned));
        }
        await AbandonInDatabaseAsync(pending.Id, ct);
        return null;
    }

    /// <summary>The signer context the new key is generated, committed, activated and abandoned under: a ceremony context naming the CA and its scope, and the ceremony when there is one.</summary>
    private static SigningContext KeyContext(CertificateAuthorityEntity ca, Guid? ceremonyId)
        => SigningContext.ForScope(SignerCaller, SigningPurpose.Ceremony, ca.SpaceId, ca.Id, ceremonyId) with
        {
            Issuance = new IssuanceOrigin(
                Answers: new IssuanceAnswers(ModularCA.Journal.AnswersKind.None, ceremonyId?.ToString("D")),
                Belongs: ca.SpaceId is Guid space ? new IssuanceBelongs(Space: space.ToString("D")) : null,
                Protocol: "CaRekey"),
        };

    /// <summary>
    /// Transaction G0: the CA's next key generation, pending, over the generated key, with the
    /// id its head certificate will have, the plan and the ceremony. A CA the start-time pass has
    /// not reached yet gets its first generation in the same transaction. The one-in-flight index
    /// refuses a second; that is reported as <see cref="ErrorCodes.CaRekeyInProgress"/>.
    /// </summary>
    private async Task<CaKeyGenerationEntity> ReserveGenerationAsync(CaRekeyPlan plan, GeneratedKey generated, RekeyCaCeremonyParameters parameters,
        Guid? ceremonyId, string? actor, DateTime now, CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        try
        {
            var existing = await db.CaKeyGenerations.Where(g => g.CertificateAuthorityId == plan.Ca.Id).ToListAsync(ct);
            if (existing.Count == 0)
            {
                var keySince = await db.CaCertificates.AsNoTracking()
                    .Where(h => h.CertificateAuthorityId == plan.Ca.Id)
                    .MinAsync(h => (DateTime?)h.ActivatedAt, ct);
                if (CaKeyRing.InitialGeneration(plan.Ca, plan.CurrentRow, keySince ?? plan.CurrentRow.NotBefore) is { } first)
                {
                    db.CaKeyGenerations.Add(first);
                    existing.Add(first);
                }
            }
            var keyId = Convert.ToHexStringLower(SHA256.HashData(generated.PublicKeyDer));
            var generation = new CaKeyGenerationEntity
            {
                CertificateAuthorityId = plan.Ca.Id,
                Generation = existing.Count == 0 ? 2 : existing.Max(g => g.Generation) + 1,
                KeyId = keyId,
                KeyAlgorithm = DescribeKey(generated.PublicKeyDer),
                State = CaKeyGenerationEntity.StatePending,
                HeadCertificateId = Guid.NewGuid(),
                KeyStorageType = "Software",
                PendingKeyRef = generated.Key.CertificateId,
                PlanJson = System.Text.Json.JsonSerializer.Serialize(parameters, SafeJsonOptions.Stored),
                RekeyCeremonyId = ceremonyId,
                Actor = actor,
            };
            db.CaKeyGenerations.Add(generation);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
            return generation;
        }
        catch (Exception ex) when (ex is DbUpdateException || PostgresErrorUtil.IsDeadlock(ex))
        {
            db.ChangeTracker.Clear();
            throw new ResourceConflictException(
                $"A re-key of CA '{plan.Ca.Name}' began at the same time as this one, and that one holds the CA's one re-key in progress; nothing was changed by this one. ({ex.InnerException?.Message ?? ex.Message})",
                ErrorCodes.CaRekeyInProgress);
        }
    }

    /// <summary>
    /// Step G2: builds the certificate over the new key from the CA's current one (the same
    /// subject and extensions; a new serial and validity; the key identifiers of the new key and the
    /// parent; where the parent is found as its URLs are now) and has the parent's active key sign
    /// it under <see cref="SigningPurpose.CaRekey"/>. PQC Only is asked first, as the signer asks it again.
    /// </summary>
    private async Task<X509Certificate> SignRekeyCertificateAsync(CaRekeyPlan plan, GeneratedKey generated, Guid? ceremonyId, CancellationToken ct)
    {
        var parent = plan.Parent!;
        var parentRow = plan.ParentRow!;
        var parentCertificate = plan.ParentCertificate!;
        await pqcOnly.EnsureCaRekeyAsync(plan.Ca, plan.KeyAlgorithm, parent, parentRow, ct);

        var notBefore = Seconds(CertificateValidityUtil.DefaultNotBefore());
        if (notBefore < parentCertificate.NotBefore.ToUniversalTime())
            notBefore = parentCertificate.NotBefore.ToUniversalTime();

        var newKey = KeyCodec.PublicKey(generated.PublicKeyDer);
        var newSpki = KeyCodec.SubjectPublicKeyInfoOf(newKey);
        var parentKey = KeyCodec.PublicKeyOf(parentCertificate);
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(NewSerial());
        generator.SetIssuerDN(parentCertificate.SubjectDN);
        generator.SetSubjectDN(plan.Current.SubjectDN);
        generator.SetNotBefore(notBefore);
        generator.SetNotAfter(plan.NotAfter);
        generator.SetSubjectPublicKeyInfo(newSpki);

        var parentUrls = await caServiceUrls.ResolveForCaAsync(parentRow.CertificateId);
        var rewriteLocators = parentUrls != null && (parentUrls.CdpUrls.Count > 0 || parentUrls.OcspUrls.Count > 0 || parentUrls.CaIssuerUrls.Count > 0);
        var extensions = plan.Current.CertificateStructure.TbsCertificate.Extensions;
        foreach (var oid in extensions?.GetExtensionOids() ?? [])
        {
            var extension = extensions!.GetExtension(oid);
            if (oid.Equals(X509Extensions.SubjectKeyIdentifier))
                generator.AddExtension(oid, extension.IsCritical, X509ExtensionUtilities.CreateSubjectKeyIdentifier(newSpki));
            else if (oid.Equals(X509Extensions.AuthorityKeyIdentifier))
                generator.AddExtension(oid, extension.IsCritical, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(parentKey)));
            else if (rewriteLocators && (oid.Equals(X509Extensions.CrlDistributionPoints) || oid.Equals(X509Extensions.AuthorityInfoAccess)))
                continue;
            else
                generator.AddExtension(oid, extension.IsCritical, Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(extension.Value.GetOctets()));
        }
        if (rewriteLocators)
            CaCreationService.AddCdpAndAiaFromResolved(generator, parentUrls!);

        var context = SigningContext.ForCa(SignerCaller, SigningPurpose.CaRekey, parent.Id, parent.SpaceId) with
        {
            CeremonyId = ceremonyId,
            Issuance = new IssuanceOrigin(
                Answers: new IssuanceAnswers(ModularCA.Journal.AnswersKind.None, ceremonyId?.ToString("D")),
                Replaces: new IssuanceReplaces(plan.Current.SerialNumber.ToByteArrayUnsigned(),
                    SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(parentKey).GetDerEncoded())),
                Belongs: plan.Ca.SpaceId is Guid space ? new IssuanceBelongs(Space: space.ToString("D")) : null,
                Protocol: "CaRekey"),
        };
        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(parentKey));
        var certificate = generator.Generate(new SigningServiceSignatureFactory(signer, new KeyRef(parentRow.CertificateId), algorithm, context));
        SignatureVerification.VerifyCertificate(certificate, parentKey);
        return certificate;
    }

    /// <summary>
    /// Step G2 for a root (section 2.3): the new self-signed certificate (<c>NewWithNew</c>),
    /// built from the root's current one (the same subject bytes and every extension but the key
    /// identifiers, which name the new key; a new serial; the planned validity), signed by the
    /// pending new key under the ceremony context it was generated under. The signer holds it to
    /// all of that (its re-key key judgment) and records the key as certified by itself.
    /// </summary>
    private async Task<X509Certificate> SelfSignRootCertificateAsync(CaRekeyPlan plan, GeneratedKey generated, SigningContext keyContext, CancellationToken ct)
    {
        await pqcOnly.EnsureCaRekeyAsync(plan.Ca, plan.KeyAlgorithm, null, null, ct);
        var newKey = KeyCodec.PublicKey(generated.PublicKeyDer);
        var newSpki = KeyCodec.SubjectPublicKeyInfoOf(newKey);
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(NewSerial());
        generator.SetIssuerDN(plan.Current.SubjectDN);
        generator.SetSubjectDN(plan.Current.SubjectDN);
        generator.SetNotBefore(Seconds(CertificateValidityUtil.DefaultNotBefore()));
        generator.SetNotAfter(plan.NotAfter);
        generator.SetSubjectPublicKeyInfo(newSpki);
        AddRepeatedExtensions(generator, plan.Current, newSpki, newSpki, requireAuthorityKeyIdentifier: false);

        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(newKey));
        var certificate = generator.Generate(new SigningServiceSignatureFactory(signer, generated.Key, algorithm, keyContext));
        SignatureVerification.VerifyCertificate(certificate, newKey);
        return certificate;
    }

    /// <summary>
    /// Adds every extension of <paramref name="current"/> to <paramref name="generator"/> as it is,
    /// except the subject key identifier, which names <paramref name="subjectKey"/>, and the
    /// authority key identifier, which names <paramref name="issuerKey"/> (added when
    /// <paramref name="current"/> has none only with <paramref name="requireAuthorityKeyIdentifier"/>).
    /// </summary>
    private static void AddRepeatedExtensions(X509V3CertificateGenerator generator, X509Certificate current, SubjectPublicKeyInfo subjectKey,
        SubjectPublicKeyInfo issuerKey, bool requireAuthorityKeyIdentifier)
    {
        var extensions = current.CertificateStructure.TbsCertificate.Extensions;
        var hadAki = false;
        foreach (var oid in extensions?.GetExtensionOids() ?? [])
        {
            var extension = extensions!.GetExtension(oid);
            if (oid.Equals(X509Extensions.SubjectKeyIdentifier))
                generator.AddExtension(oid, extension.IsCritical, X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectKey));
            else if (oid.Equals(X509Extensions.AuthorityKeyIdentifier))
            {
                hadAki = true;
                generator.AddExtension(oid, extension.IsCritical, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuerKey));
            }
            else
                generator.AddExtension(oid, extension.IsCritical, Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(extension.Value.GetOctets()));
        }
        if (!hadAki && requireAuthorityKeyIdentifier)
            generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuerKey));
    }

    /// <summary>A random positive serial of 128 bits.</summary>
    private static BigInteger NewSerial()
    {
        var serialBytes = new byte[17];
        RandomNumberGenerator.Fill(serialBytes.AsSpan(1));
        return new BigInteger(1, serialBytes);
    }

    /// <summary>
    /// Transaction G3: the certificate over the new key, under the id the generation reserved,
    /// with the current certificate's usages and profiles, and its entry in the CA's certificate
    /// history (<see cref="CaCertificateEntity.OriginRekey"/>, primary, over the new key, naming
    /// the key that signed it). A root's is linked to itself as its issuer.
    /// </summary>
    private async Task<CertificateEntity> StoreHeadAsync(CaRekeyPlan plan, CaKeyGenerationEntity generation, X509Certificate certificate,
        Guid? ceremonyId, string? actor, DateTime now, CancellationToken ct)
    {
        var row = CaCreationService.BuildCaCertEntity(certificate, plan.ParentRow?.CertificateId);
        row.CertificateId = generation.HeadCertificateId;
        if (plan.IsRoot)
            row.IssuerCertificateId = row.CertificateId;
        row.KeyUsagesJson = plan.CurrentRow.KeyUsagesJson;
        row.ExtendedKeyUsagesJson = plan.CurrentRow.ExtendedKeyUsagesJson;
        row.SubjectAlternativeNamesJson = plan.CurrentRow.SubjectAlternativeNamesJson;
        row.SigningProfileId = plan.CurrentRow.SigningProfileId;
        row.CertProfileId = plan.CurrentRow.CertProfileId;
        row.CreatedAt = now;
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        db.Certificates.Add(row);
        await db.SaveChangesAsync(ct);
        db.CaCertificates.Add(new CaCertificateEntity
        {
            CertificateAuthorityId = plan.Ca.Id,
            CertificateId = row.CertificateId,
            KeyId = generation.KeyId,
            Origin = CaCertificateEntity.OriginRekey,
            Kind = CaCertificateEntity.KindPrimary,
            SignerKeyId = plan.IsRoot ? generation.KeyId : CaKeyRing.KeyIdOf(plan.ParentCertificate!),
            ActivatedAt = now,
            CeremonyId = ceremonyId,
            Actor = actor,
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        db.ChangeTracker.Clear();
        return row;
    }

    /// <summary>Transaction G5: the pending generation becomes staged; the signer's reference to the generated key is spent.</summary>
    private async Task<CaKeyGenerationEntity> MarkStagedAsync(Guid generationId, CancellationToken ct)
    {
        var generation = await db.CaKeyGenerations.FirstAsync(g => g.Id == generationId, ct);
        generation.State = CaKeyGenerationEntity.StateStaged;
        generation.StagedAt = DateTime.UtcNow;
        generation.PendingKeyRef = null;
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
        return generation;
    }

    /// <summary>
    /// The answer for a staged generation: the CA, the generation, its head row and certificate;
    /// for a root, the link certificates, the ones a stop left unsigned signed now (G6).
    /// </summary>
    private async Task<CaRekeyStageResult> StagedResultAsync(CaKeyGenerationEntity generation, bool resumed, CancellationToken ct)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstAsync(c => c.Id == generation.CertificateAuthorityId, ct);
        var head = await db.Certificates.AsNoTracking().FirstAsync(c => c.CertificateId == generation.HeadCertificateId, ct);
        var links = ca.ParentCaId == null ? (await EnsureLinksAsync(ca.Id, generation, generation.Actor, ct)).Links : [];
        return new CaRekeyStageResult(ca, generation, head, Parse(head), resumed, links);
    }

    // ── Link certificates (G6, a root only) ────────────────────────────────────────────────

    /// <summary>
    /// Step G6 for a root whose new key is staged (section 2.3): signs each link certificate the
    /// plan asks for that is not on record yet, and returns every link of this staging with how
    /// many were signed now. <c>NewWithOld</c> is signed by the active key over the staged one,
    /// <c>OldWithNew</c> by the staged key over the active one, both under
    /// <see cref="SigningPurpose.CaRekey"/> and the generation's ceremony, with the root's subject
    /// as subject and issuer, its current certificate's extensions (the key identifiers naming
    /// the subject and the signing key), and a validity within the root's current certificate
    /// ending at the plan's link end. Each is stored in one transaction with its history row
    /// (<see cref="CaCertificateEntity.KindLinkNewWithOld"/> or
    /// <see cref="CaCertificateEntity.KindLinkOldWithNew"/>, over the subject key, naming the
    /// signing key). A stop between signing and storing leaves the link unrecorded, and it is
    /// signed again by the next call. A link still to sign is refused while the root is out of
    /// service (<see cref="CaServiceRule"/>), with <see cref="ConfigurationValidationException"/>
    /// (<see cref="ErrorCodes.IssuingCaDisabled"/>).
    /// </summary>
    private async Task<(IReadOnlyList<CaRekeyLink> Links, int Signed)> EnsureLinksAsync(Guid caId, CaKeyGenerationEntity staged, string? actor, CancellationToken ct)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstAsync(c => c.Id == caId, ct);
        if (ca.ParentCaId != null || staged.State != CaKeyGenerationEntity.StateStaged || ca.Certificate == null)
            return (await LinksOfAsync(caId, staged.KeyId, ct), 0);
        var plan = await RekeyPlanOfAsync(staged, ct);
        if (plan?.LinkNotAfter is not DateTime planned)
            return (await LinksOfAsync(caId, staged.KeyId, ct), 0);

        var activeRow = ca.Certificate;
        var active = Parse(activeRow);
        var stagedRow = await db.Certificates.AsNoTracking().FirstAsync(c => c.CertificateId == staged.HeadCertificateId, ct);
        var stagedCertificate = Parse(stagedRow);
        var activeKeyId = CaKeyRing.KeyIdOf(active)!;
        var linkEnd = Seconds(DateTime.SpecifyKind(planned, DateTimeKind.Utc));
        if (active.NotAfter.ToUniversalTime() < linkEnd)
            linkEnd = Seconds(active.NotAfter.ToUniversalTime());
        var signed = 0;
        foreach (var (kind, wanted) in new[] { (CaCertificateEntity.KindLinkNewWithOld, plan.IssueNewWithOld), (CaCertificateEntity.KindLinkOldWithNew, plan.IssueOldWithNew) })
        {
            if (!wanted)
                continue;
            var newWithOld = kind == CaCertificateEntity.KindLinkNewWithOld;
            var (signerRow, signerCertificate, subjectRow, subjectCertificate) = newWithOld ? (activeRow, active, stagedRow, stagedCertificate) : (stagedRow, stagedCertificate, activeRow, active);
            var subjectKeyId = newWithOld ? staged.KeyId : activeKeyId;
            var signerKeyId = newWithOld ? activeKeyId : staged.KeyId;
            if (await db.CaCertificates.AsNoTracking().AnyAsync(h => h.CertificateAuthorityId == caId && h.Kind == kind && h.KeyId == subjectKeyId && h.SignerKeyId == signerKeyId, ct))
                continue;
            // A link is a new CA certificate: a root out of service signs none, whoever asks.
            if (await CaServiceRule.OwnRefusalAsync(db, ca, "its link certificates are signed", null, ct) is string refusal)
                throw new ConfigurationValidationException(refusal, ErrorCodes.IssuingCaDisabled);
            await SignLinkAsync(ca, staged, kind, activeRow, active, signerRow, signerCertificate, subjectRow, subjectCertificate, subjectKeyId, signerKeyId, linkEnd, actor, ct);
            signed++;
        }
        return (await LinksOfAsync(caId, staged.KeyId, ct), signed);
    }

    /// <summary>Signs one link certificate (see <see cref="EnsureLinksAsync"/>), once PQC Only admits it, and stores it with its history row.</summary>
    private async Task SignLinkAsync(CertificateAuthorityEntity ca, CaKeyGenerationEntity staged, string kind, CertificateEntity activeRow, X509Certificate active,
        CertificateEntity signerRow, X509Certificate signerCertificate, CertificateEntity subjectRow, X509Certificate subjectCertificate, string subjectKeyId, string signerKeyId,
        DateTime linkEnd, string? actor, CancellationToken ct)
    {
        await pqcOnly.EnsureRekeyLinkAsync(ca, signerRow, subjectRow, ct);
        var signerKey = KeyCodec.PublicKeyOf(signerCertificate);
        var subjectSpki = subjectCertificate.CertificateStructure.SubjectPublicKeyInfo;
        var notBefore = Seconds(CertificateValidityUtil.DefaultNotBefore());
        if (notBefore < active.NotBefore.ToUniversalTime())
            notBefore = active.NotBefore.ToUniversalTime();
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(NewSerial());
        generator.SetIssuerDN(active.SubjectDN);
        generator.SetSubjectDN(active.SubjectDN);
        generator.SetNotBefore(notBefore);
        generator.SetNotAfter(linkEnd);
        generator.SetSubjectPublicKeyInfo(subjectSpki);
        AddRepeatedExtensions(generator, active, subjectSpki, KeyCodec.SubjectPublicKeyInfoOf(signerKey), requireAuthorityKeyIdentifier: true);

        var ceremonyId = staged.RekeyCeremonyId;
        var context = SigningContext.ForCa(SignerCaller, SigningPurpose.CaRekey, ca.Id, ca.SpaceId) with
        {
            CeremonyId = ceremonyId,
            Issuance = new IssuanceOrigin(
                Answers: new IssuanceAnswers(ModularCA.Journal.AnswersKind.None, ceremonyId?.ToString("D")),
                Belongs: ca.SpaceId is Guid space ? new IssuanceBelongs(Space: space.ToString("D")) : null,
                Protocol: "CaRekeyLink"),
        };
        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(signerKey));
        var certificate = generator.Generate(new SigningServiceSignatureFactory(signer, new KeyRef(signerRow.CertificateId), algorithm, context));
        SignatureVerification.VerifyCertificate(certificate, signerKey);

        var now = DateTime.UtcNow;
        var row = CaCreationService.BuildCaCertEntity(certificate, signerRow.CertificateId);
        row.CertificateId = Guid.NewGuid();
        row.KeyUsagesJson = activeRow.KeyUsagesJson;
        row.ExtendedKeyUsagesJson = activeRow.ExtendedKeyUsagesJson;
        row.SubjectAlternativeNamesJson = activeRow.SubjectAlternativeNamesJson;
        row.CertProfileId = activeRow.CertProfileId;
        row.CreatedAt = now;
        // A link is not a certificate of the CA's to renew; its end is the plan's.
        row.ExpiryWarningDismissedAt = now;
        row.ExpiryWarningDismissedBy = "Link certificate of a root re-key";
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        db.Certificates.Add(row);
        await db.SaveChangesAsync(ct);
        db.CaCertificates.Add(new CaCertificateEntity
        {
            CertificateAuthorityId = ca.Id,
            CertificateId = row.CertificateId,
            KeyId = subjectKeyId,
            SignerKeyId = signerKeyId,
            Origin = CaCertificateEntity.OriginRekey,
            Kind = kind,
            ActivatedAt = now,
            CeremonyId = ceremonyId,
            Actor = actor,
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        db.ChangeTracker.Clear();
        logger.LogInformation("Root CA '{Name}' ({CaId}): {Kind} link certificate {Serial} signed for key generation {Generation}, valid until {NotAfter:O}.",
            ca.Name, ca.Id, kind, row.SerialNumber, staged.Generation, linkEnd);
    }

    /// <summary>The link certificates of CA <paramref name="caId"/> between key <paramref name="keyId"/> and another, oldest first.</summary>
    private async Task<List<CaRekeyLink>> LinksOfAsync(Guid caId, string keyId, CancellationToken ct)
        => (await LinksAsync(caId, ct)).Where(l => l.History.KeyId == keyId || l.History.SignerKeyId == keyId).ToList();

    /// <summary>
    /// Every link certificate of CA <paramref name="caId"/> (a root re-keyed at least once), oldest
    /// first, withdrawn ones included; empty for a CA with none or a schema without the columns.
    /// </summary>
    public async Task<List<CaRekeyLink>> LinksAsync(Guid caId, CancellationToken ct = default)
    {
        if (!CaKeyRing.LinksAreMapped(db))
            return [];
        var rows = await (from h in db.CaCertificates.AsNoTracking()
                          join c in db.Certificates.AsNoTracking() on h.CertificateId equals c.CertificateId
                          where h.CertificateAuthorityId == caId
                                && (h.Kind == CaCertificateEntity.KindLinkNewWithOld || h.Kind == CaCertificateEntity.KindLinkOldWithNew)
                          orderby h.ActivatedAt
                          select new { History = h, Row = c }).ToListAsync(ct);
        return rows.Select(r => new CaRekeyLink(r.History.Kind, r.History, r.Row)).ToList();
    }

    /// <summary>
    /// The plan a generation was staged under, as the signer reads it: the parameters of its
    /// <c>RekeyCa</c> ceremony when it has one, else the plan kept on the generation.
    /// </summary>
    private async Task<RekeyCaCeremonyParameters?> RekeyPlanOfAsync(CaKeyGenerationEntity generation, CancellationToken ct)
    {
        var json = generation.RekeyCeremonyId is Guid ceremonyId
            ? await db.KeyCeremonies.AsNoTracking().Where(c => c.Id == ceremonyId).Select(c => c.ParametersJson).FirstOrDefaultAsync(ct)
            : generation.PlanJson;
        try
        {
            return string.IsNullOrEmpty(json) ? null : CeremonyParametersJson.Read<RekeyCaCeremonyParameters>(json);
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Withdraws link certificate <paramref name="certificateId"/> of CA <paramref name="caId"/>
    /// (section 5.3): it is revoked (cessation of operation) unless it already was for good, judged
    /// under its row lock (<see cref="CertificateRowLock"/>), and a hold's date kept as the
    /// invalidity date; marked withdrawn, so it is in no bundle and no chain and is not served by its serial; and the CRL of
    /// the key that signed it is generated when that key signs CRLs (active or revocation-only); a
    /// link signed by a staged key is on that key's first CRL. Nothing else is revoked with it.
    /// </summary>
    /// <returns>The link, withdrawn, and what of the after-step did not finish.</returns>
    /// <exception cref="ResourceNotFoundException">The CA has no such link certificate.</exception>
    /// <exception cref="ResourceConflictException">It is already withdrawn (<see cref="ErrorCodes.CaRekeyState"/>).</exception>
    public async Task<(CaRekeyLink Link, IReadOnlyList<string> Incomplete)> WithdrawLinkAsync(Guid caId, Guid certificateId, string? actor, CancellationToken ct = default)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Withdrawing a link certificate");
        var history = CaKeyRing.LinksAreMapped(db)
            ? await db.CaCertificates.FirstOrDefaultAsync(h => h.CertificateAuthorityId == caId && h.CertificateId == certificateId
                && (h.Kind == CaCertificateEntity.KindLinkNewWithOld || h.Kind == CaCertificateEntity.KindLinkOldWithNew), ct)
            : null;
        if (history == null)
            throw new ResourceNotFoundException("Link certificate", $"CA {caId} has no link certificate {certificateId}.", certificateId.ToString());
        if (history.WithdrawnAt != null)
            throw new ResourceConflictException($"Link certificate {certificateId} was withdrawn at {history.WithdrawnAt:O}; there is nothing more to withdraw.", ErrorCodes.CaRekeyState);
        var now = DateTime.UtcNow;
        CertificateEntity row;
        await using (var tx = await CertificateRowLock.BeginAsync(db, ct))
        {
            row = (await LockedCertificatesAsync([certificateId], ct)).Single();
            history.WithdrawnAt = now;
            history.SupersededAt ??= now;
            if (!RevocationStatus.IsPermanentlyRevoked(row.Revoked, row.RevocationReason))
                Revoke(row, now);
            await db.SaveChangesAsync(ct);
            if (tx != null)
                await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();
        logger.LogWarning("CA {CaId}: {Kind} link certificate {Serial} withdrawn by {Actor}.", caId, history.Kind, row.SerialNumber, actor);

        var incomplete = new List<string>();
        var signerGeneration = history.SignerKeyId is { } signerKeyId ? await CaKeyRing.GenerationOfKeyAsync(db, caId, signerKeyId, ct) : null;
        if (signerGeneration?.State is CaKeyGenerationEntity.StateActive or CaKeyGenerationEntity.StateRevocationOnly)
        {
            try
            {
                await crlService.GenerateCrlAsync(signerGeneration.HeadCertificateId, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "CA {CaId}: the CRL listing withdrawn link certificate {Serial} could not be generated; the scheduler generates the next one.", caId, row.SerialNumber);
                incomplete.Add($"The CRL of the key that signed the link was not generated: {ex.Message}");
            }
            db.ChangeTracker.Clear();
        }
        var withdrawn = await db.CaCertificates.AsNoTracking().FirstAsync(h => h.Id == history.Id, ct);
        return (new CaRekeyLink(withdrawn.Kind, withdrawn, await db.Certificates.AsNoTracking().FirstAsync(c => c.CertificateId == certificateId, ct)), incomplete);
    }

    /// <summary>
    /// Whether enrollment chains carry the <c>NewWithOld</c> link of CA <paramref name="caId"/>'s
    /// key generation <paramref name="generation"/> once it is active (on by default). The link
    /// stays served by its serial and in the EST bundle either way. One bridge is served per root:
    /// turning the link on turns off the root's cross-certificates in chains
    /// (<see cref="CaCrossCertificationService.SetInChainsAsync"/>).
    /// </summary>
    /// <exception cref="ResourceNotFoundException">The CA has no such key generation.</exception>
    public async Task<CaKeyGenerationEntity> SetLinkInChainsAsync(Guid caId, int generation, bool linkInChains, CancellationToken ct = default)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Changing where a link certificate is served");
        var row = CaKeyRing.IsMapped(db)
            ? await db.CaKeyGenerations.FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.Generation == generation, ct)
            : null;
        if (row == null)
            throw new ResourceNotFoundException("Key generation", $"CA {caId} has no key generation {generation}.", generation.ToString());
        row.LinkInChains = linkInChains;
        if (linkInChains && CaKeyRing.CrossIsMapped(db))
            foreach (var cross in await db.CaCertificates.Where(h => h.CertificateAuthorityId == caId && h.Kind == CaCertificateEntity.KindCross && h.InChains).ToListAsync(ct))
                cross.InChains = false;
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
        return row;
    }

    /// <summary>A reservation whose certificate was never signed is abandoned; best effort, since the failure being unwound is the one to report.</summary>
    private async Task AbandonReservationAsync(Guid generationId, CancellationToken ct)
    {
        try
        {
            db.ChangeTracker.Clear();
            await AbandonInDatabaseAsync(generationId, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "The reserved key generation {GenerationId} could not be marked abandoned after a failed re-key; abort the re-key to clear it.", generationId);
        }
    }

    /// <summary>
    /// The database half of an abandonment: the generation is abandoned and the signer's reference
    /// dropped; a certificate signed for the key is revoked (cessation of operation), so it is on
    /// the parent's next CRL, and its history entry marked superseded. For a root (section 2.4)
    /// the new self-signed certificate and every link certificate to or from the abandoned key are
    /// also withdrawn, so none is served again, and revoked: <c>NewWithOld</c> is then on the
    /// earlier key's next CRL. A certificate is revoked only when it is not revoked at all, judged
    /// under its row lock (<see cref="CertificateRowLock"/>).
    /// </summary>
    private async Task<string?> AbandonInDatabaseAsync(Guid generationId, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        string? revoked = null;
        await using (var tx = await CertificateRowLock.BeginAsync(db, ct))
        {
            var generation = await db.CaKeyGenerations.FirstAsync(g => g.Id == generationId, ct);
            generation.State = CaKeyGenerationEntity.StateAbandoned;
            generation.PendingKeyRef = null;
            generation.SupersededAt = now;
            var root = await db.CertificateAuthorities.AsNoTracking().AnyAsync(c => c.Id == generation.CertificateAuthorityId && c.ParentCaId == null, ct);
            var links = root
                ? await db.CaCertificates
                    .Where(h => h.CertificateAuthorityId == generation.CertificateAuthorityId && h.Kind != CaCertificateEntity.KindPrimary
                                && (h.KeyId == generation.KeyId || h.SignerKeyId == generation.KeyId))
                    .ToListAsync(ct)
                : [];
            var rows = await LockedCertificatesAsync(links.Select(l => l.CertificateId).Append(generation.HeadCertificateId).Distinct().ToList(), ct);
            var head = rows.FirstOrDefault(c => c.CertificateId == generation.HeadCertificateId);
            if (head is { Revoked: false })
            {
                Revoke(head, now);
                revoked = head.SerialNumber;
            }
            if (await db.CaCertificates.FirstOrDefaultAsync(h => h.CertificateId == generation.HeadCertificateId, ct) is { } history)
            {
                history.SupersededAt ??= now;
                if (root)
                    history.WithdrawnAt ??= now;
            }
            foreach (var link in links)
            {
                link.WithdrawnAt ??= now;
                link.SupersededAt ??= now;
                if (rows.FirstOrDefault(c => c.CertificateId == link.CertificateId) is { Revoked: false } linkRow)
                    Revoke(linkRow, now);
            }
            await db.SaveChangesAsync(ct);
            if (tx != null)
                await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();
        return revoked;
    }

    /// <summary>
    /// Marks <paramref name="row"/> revoked at <paramref name="now"/> with <paramref name="reason"/>,
    /// cessation of operation when null. A hold made permanent keeps its date as the invalidity
    /// date when none is recorded. The caller judged the row under its lock first.
    /// </summary>
    private static void Revoke(CertificateEntity row, DateTime now, string? reason = null)
    {
        if (RevocationStatus.IsOnHold(row.Revoked, row.RevocationReason) && row.InvalidityDate == null)
            row.InvalidityDate = row.RevocationDate;
        row.Revoked = true;
        row.RevocationDate = now;
        row.RevocationReason = reason ?? nameof(RevocationReason.CessationOfOperation);
    }

    // ── Activate ───────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Makes the staged new key of CA <paramref name="caId"/> its active key (R3): the signer first,
    /// which from then on refuses the earlier key for anything but its CRLs, OCSP and OCSP
    /// responder; then the database (<see cref="CompleteActivationAsync"/>); then the new key's
    /// helpers and both keys' CRLs. A stop between the signer and the database leaves a CA that
    /// issues nothing until <see cref="ReconcileAsync"/> runs; it is never left with two active keys.
    /// A root's link certificates are completed first (<see cref="EnsureLinksAsync"/>): the signer
    /// activates a root only with its <c>NewWithOld</c> link on record. Its children keep the
    /// certificates the earlier key signed until each is re-certified. A CA out of service
    /// (<see cref="CaServiceRule"/>) is refused, as at <see cref="PlanAsync"/>.
    /// </summary>
    /// <exception cref="ResourceConflictException">The CA has no staged key (<see cref="ErrorCodes.CaRekeyState"/>).</exception>
    /// <exception cref="ConfigurationValidationException">The CA is out of service (<see cref="ErrorCodes.IssuingCaDisabled"/>).</exception>
    /// <exception cref="SigningRefusedException">The signer refused the activation.</exception>
    /// <param name="caId">The CA whose staged key is activated.</param>
    /// <param name="actor">Who activates it, for the record.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="mayNameParentIn">The caller's space fence: a refusal names the CA's space, or a CA or space above, only where it admits that space; null never names them.</param>
    public async Task<CaRekeyActivationResult> ActivateAsync(Guid caId, string? actor, CancellationToken ct = default, Func<Guid?, bool>? mayNameParentIn = null)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Activating a CA's new key");
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, ct)
            ?? throw new ResourceNotFoundException("Certificate authority", $"No X.509 certificate authority {caId} exists.", caId.ToString());
        var staged = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.State == CaKeyGenerationEntity.StateStaged, ct)
            ?? throw new ResourceConflictException(
                $"CA '{ca.Name}' has no staged new key to activate. Stage one first (POST /api/v1/admin/authorities/{caId}/rekey), or reconcile a re-key that stopped part way.",
                ErrorCodes.CaRekeyState);
        if (await CaServiceRule.OwnRefusalAsync(db, ca, "its new key is activated", mayNameParentIn, ct) is string refusal)
            throw new ConfigurationValidationException(refusal, ErrorCodes.IssuingCaDisabled);
        if (ca.ParentCaId == null)
        {
            await pqcOnly.EnsureCaRekeyAsync(ca, staged.KeyAlgorithm, null, null, ct);
            // The signer activates a root only with its NewWithOld link on record: a link a stop left unsigned is signed first.
            await EnsureLinksAsync(caId, staged, actor, ct);
        }
        else
        {
            var parent = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == ca.ParentCaId, ct);
            if (parent?.Certificate != null)
                await pqcOnly.EnsureCaRekeyAsync(ca, staged.KeyAlgorithm, parent, parent.Certificate, ct);
        }

        await signer.ActivateCaKeyAsync(new KeyRef(staged.HeadCertificateId), KeyContext(ca, staged.RekeyCeremonyId), ct);
        return await CompleteActivationAsync(caId, staged.Id, actor, ct);
    }

    /// <summary>Whether <paramref name="ca"/> is the system signing CA, whose key is the system key.</summary>
    private static bool IsSystemSigningCa(CertificateAuthorityEntity ca)
        => string.Equals(ca.Label, PostQuantumReadinessService.SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Change B of the system signing CA's re-key (<c>docs/plans/ca-rekey-design.md</c>, section
    /// 9.1): once its new key is active, asks the signer to designate it the system key
    /// (<see cref="ISigningService.DesignateSystemKeyAsync"/>), which records it and gives every
    /// keystore row the next pin; the files and the pin move at the signer's next start. Nothing
    /// for any other CA, or when the keystores are already pinned to the active key. Returns what
    /// did not finish, for the activation's or the reconcile's <c>incomplete</c>; a refusal is
    /// reported there and not thrown, since the activation it follows stands.
    /// </summary>
    private async Task<List<string>> DesignateSystemKeyAsync(Guid caId, CancellationToken ct)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstAsync(c => c.Id == caId, ct);
        if (!IsSystemSigningCa(ca) || ca.CertificateId is not Guid head)
            return [];
        var active = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.State == CaKeyGenerationEntity.StateActive, ct);
        if (active == null || active.Generation < 2)
            return [];
        var pins = await db.Keystores.AsNoTracking().Select(k => new { k.SigningCaSpkiSha256, k.NextSigningCaSpkiSha256 }).ToListAsync(ct);
        if (pins.Count > 0 && pins.All(p => string.Equals(p.SigningCaSpkiSha256, active.KeyId, StringComparison.OrdinalIgnoreCase) && p.NextSigningCaSpkiSha256 == null))
            return [];
        try
        {
            var outcome = await signer.DesignateSystemKeyAsync(new KeyRef(head), KeyContext(ca, active.RekeyCeremonyId), ct);
            logger.LogWarning("The system key is designated to move to key generation {Generation} of the system signing CA ({Outcome}); restart the signer to complete the move.",
                active.Generation, outcome);
            return [];
        }
        catch (SigningRefusedException ex)
        {
            logger.LogWarning("The system key was not designated to move to key generation {Generation} of the system signing CA: {Reason}", active.Generation, ex.Message);
            return [$"The system key was not moved to the new key: {ex.Message} Reconcile the re-key to try again."];
        }
    }

    /// <summary>
    /// R3 step 2 and step 3, after the signer made the change: in one transaction the earlier
    /// generation becomes revocation-only (keeping its helper certificates), the staged one active,
    /// and the CA row, its signing profiles, a copy of its CRL schedules (the counter carried; one
    /// of each kind, chosen by <see cref="CrlScheduleOrder.Preferred"/>) and
    /// of its service URLs move to the new key's certificate; the node's CA certificates and its
    /// mTLS trust anchors (<see cref="ICaCertificateChangeListener"/>) learn the new one; then each
    /// after-step is tried and what does not finish is reported (<see cref="AfterActivationAsync"/>).
    /// </summary>
    private async Task<CaRekeyActivationResult> CompleteActivationAsync(Guid caId, Guid stagedId, string? actor, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        CaKeyGenerationEntity replaced;
        CaKeyGenerationEntity active;
        Guid oldHead;
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            var tracked = await db.CertificateAuthorities.FirstAsync(c => c.Id == caId, ct);
            active = await db.CaKeyGenerations.FirstAsync(g => g.Id == stagedId, ct);
            if (active.State != CaKeyGenerationEntity.StateStaged)
                throw new ResourceConflictException($"Key generation {active.Generation} of CA '{tracked.Name}' is {active.State}, not Staged; it is not activated.", ErrorCodes.CaRekeyState);
            oldHead = tracked.CertificateId ?? throw new ConfigurationValidationException($"CA '{tracked.Name}' has no certificate.");
            replaced = await db.CaKeyGenerations.FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.State == CaKeyGenerationEntity.StateActive, ct)
                ?? AddFirstGeneration(tracked, await db.Certificates.AsNoTracking().FirstAsync(c => c.CertificateId == oldHead, ct));

            // The earlier key keeps the helpers the CA row names for it; the filtered index
            // allows one active generation, so it stops being active before the new one starts.
            replaced.OcspResponderCertificateId = tracked.OcspResponderCertificateId;
            replaced.TsaCertificateId = tracked.TsaCertificateId;
            replaced.CmpSigningCertificateId = tracked.CmpSigningCertificateId;
            replaced.HeadCertificateId = oldHead;
            replaced.State = CaKeyGenerationEntity.StateRevocationOnly;
            replaced.SupersededAt = now;
            await db.SaveChangesAsync(ct);
            active.State = CaKeyGenerationEntity.StateActive;
            active.ActivatedAt = now;
            active.PendingKeyRef = null;
            await db.SaveChangesAsync(ct);

            tracked.CertificateId = active.HeadCertificateId;
            tracked.OcspResponderCertificateId = active.OcspResponderCertificateId;
            tracked.TsaCertificateId = active.TsaCertificateId;
            tracked.CmpSigningCertificateId = active.CmpSigningCertificateId;
            tracked.KeyStorageType = active.KeyStorageType;
            tracked.HsmKeyLabel = active.HsmKeyLabel;
            foreach (var profile in await db.SigningProfiles.Where(p => p.IssuerId == oldHead).ToListAsync(ct))
                profile.IssuerId = active.HeadCertificateId;
            // One schedule of each kind: an old head holding two full ones (made before a second
            // was refused) passes on the one its CRLs were generated under.
            var copiedKinds = new HashSet<bool>();
            foreach (var schedule in await CrlScheduleOrder.Preferred(db.CrlConfigurations.AsNoTracking().Where(c => c.CaCertificateId == oldHead)).ToListAsync(ct))
            {
                if (!copiedKinds.Add(schedule.IsDelta)
                    || await db.CrlConfigurations.AnyAsync(c => c.CaCertificateId == active.HeadCertificateId && c.IsDelta == schedule.IsDelta, ct))
                    continue;
                db.CrlConfigurations.Add(new CrlConfigurationEntity
                {
                    Name = $"{schedule.Name} (key generation {active.Generation})",
                    Description = schedule.Description,
                    IssuerDN = schedule.IssuerDN,
                    CaCertificateId = active.HeadCertificateId,
                    UpdateInterval = schedule.UpdateInterval,
                    DeltaInterval = schedule.DeltaInterval,
                    IsDelta = schedule.IsDelta,
                    Enabled = schedule.Enabled,
                    OverlapPeriod = schedule.OverlapPeriod,
                    LastCrlNumber = schedule.LastCrlNumber,
                    LastGenerated = now,
                    NextUpdateUtc = now,
                    OnlyContainsUserCerts = schedule.OnlyContainsUserCerts,
                    OnlyContainsCACerts = schedule.OnlyContainsCACerts,
                });
            }
            foreach (var urls in await db.CaServiceUrls.AsNoTracking().Where(u => u.CaCertificateId == oldHead).ToListAsync(ct))
            {
                if (await db.CaServiceUrls.AnyAsync(u => u.CaCertificateId == active.HeadCertificateId, ct))
                    continue;
                db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = active.HeadCertificateId, PublicBaseUrl = urls.PublicBaseUrl });
            }
            if (await db.CaCertificates.FirstOrDefaultAsync(h => h.CertificateId == oldHead, ct) is { } oldHistory)
                oldHistory.SupersededAt ??= now;
            if (await db.CaCertificates.FirstOrDefaultAsync(h => h.CertificateId == active.HeadCertificateId, ct) is { } newHistory)
                newHistory.ActivatedAt = now;
            var earlier = await db.Certificates.FirstAsync(c => c.CertificateId == oldHead, ct);
            earlier.ExpiryWarningDismissedAt ??= now;
            earlier.ExpiryWarningDismissedBy ??= "CA re-keyed";
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();

        var newCertificate = Parse(await db.Certificates.AsNoTracking().FirstAsync(c => c.CertificateId == active.HeadCertificateId, ct));
        keystore.RegisterRenewedCaCertificate(newCertificate);
        caCertificateChanges?.CaCertificatesChanged();
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstAsync(c => c.Id == caId, ct);
        logger.LogInformation("CA '{Name}' ({CaId}): key generation {New} is active; key generation {Old} is revocation-only and keeps its CRL and OCSP responder.",
            ca.Name, ca.Id, active.Generation, replaced.Generation);
        var incomplete = await AfterActivationAsync(caId, replaced.Id, ct);
        incomplete.AddRange(await DesignateSystemKeyAsync(caId, ct));
        return new CaRekeyActivationResult(await db.CertificateAuthorities.AsNoTracking().FirstAsync(c => c.Id == caId, ct),
            await db.CaKeyGenerations.AsNoTracking().FirstAsync(g => g.Id == active.Id, ct),
            await db.CaKeyGenerations.AsNoTracking().FirstAsync(g => g.Id == replaced.Id, ct), incomplete);
    }

    /// <summary>The first key generation of a CA the start-time pass has not reached, added to the context: active, over its current certificate.</summary>
    private CaKeyGenerationEntity AddFirstGeneration(CertificateAuthorityEntity ca, CertificateEntity current)
    {
        var first = CaKeyRing.InitialGeneration(ca, current, current.NotBefore)
            ?? throw new ConfigurationValidationException($"The key of CA '{ca.Name}' cannot be read from its certificate.");
        db.CaKeyGenerations.Add(first);
        return first;
    }

    /// <summary>
    /// R3 step 3, each step on its own: the new key's OCSP responder, and its timestamp and CMP
    /// signers where the earlier key had them (the earlier responder keeps answering for the
    /// earlier key); the earlier timestamp and CMP signer certificates revoked as superseded when
    /// they are not revoked at all, judged under their row locks (<see cref="CertificateRowLock"/>); a
    /// CRL from each key. Returns what did not finish, each with its reason; reconcile repeats it.
    /// The system signing CA gets no OCSP responder, timestamp or CMP signer: it issues nothing.
    /// A CA out of service (<see cref="CaServiceRule"/>) is issued its OCSP responder alone; the
    /// timestamp and CMP signers are reported as not finished.
    /// </summary>
    private async Task<List<string>> AfterActivationAsync(Guid caId, Guid replacedId, CancellationToken ct)
    {
        var incomplete = new List<string>();
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstAsync(c => c.Id == caId, ct);
        var replaced = await db.CaKeyGenerations.AsNoTracking().FirstAsync(g => g.Id == replacedId, ct);
        var helpers = !IsSystemSigningCa(ca);
        var missingOcsp = helpers && ca.OcspResponderCertificateId == null;
        var missingTsa = helpers && ca.TsaCertificateId == null && replaced.TsaCertificateId != null;
        var missingCmp = helpers && ca.CmpSigningCertificateId == null && replaced.CmpSigningCertificateId != null;
        // A CA out of service is issued its OCSP responder alone (CaServiceRule.OwnOcspResponderExceptionAsync);
        // asking for the others too would have the whole reissue refused.
        if ((missingTsa || missingCmp) && await CaServiceRule.OutOfServiceAsync(db, ca, ct))
        {
            incomplete.Add("The new key's timestamp or CMP signer was not issued: the CA is not issuing. Reconcile the re-key once it issues again.");
            (missingTsa, missingCmp) = (false, false);
        }
        if (missingOcsp || missingTsa || missingCmp)
        {
            try
            {
                await creation.ReissueInfrastructureCertsAsync(caId, reissueOcsp: missingOcsp, reissueTsa: missingTsa, revokeSuperseded: false, reissueCmpSigner: missingCmp);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "CA '{Name}': the new key's OCSP responder, timestamp or CMP signer could not be issued after the re-key.", ca.Name);
                incomplete.Add($"The new key's OCSP responder, timestamp or CMP signer was not issued: {ex.Message}");
            }
            db.ChangeTracker.Clear();
        }

        var superseded = new[] { replaced.TsaCertificateId, replaced.CmpSigningCertificateId }.OfType<Guid>().ToList();
        if (superseded.Count > 0)
        {
            try
            {
                var now = DateTime.UtcNow;
                await using var tx = await CertificateRowLock.BeginAsync(db, ct);
                foreach (var row in await LockedCertificatesAsync(superseded, ct))
                    if (!row.Revoked)
                        Revoke(row, now, nameof(RevocationReason.Superseded));
                await db.SaveChangesAsync(ct);
                if (tx != null)
                    await tx.CommitAsync(ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                incomplete.Add($"The earlier key's timestamp and CMP signer certificates were not revoked as superseded: {ex.Message}");
            }
            db.ChangeTracker.Clear();
        }

        foreach (var (head, which) in new[] { (ca.CertificateId!.Value, "new"), (replaced.HeadCertificateId, "earlier") })
        {
            try
            {
                await crlService.GenerateCrlAsync(head, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "CA '{Name}': the {Which} key's CRL could not be generated after the re-key; the scheduler generates the next one.", ca.Name, which);
                incomplete.Add($"The {which} key's CRL was not generated: {ex.Message}");
            }
            db.ChangeTracker.Clear();
        }
        return incomplete;
    }

    // ── Abort ──────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Abandons the re-key of CA <paramref name="caId"/> before activation: the signer abandons the
    /// committed key (or discards the pending one) and records it; the generation becomes
    /// abandoned and a certificate signed for the key is revoked. The key stays in the keystore and
    /// signs nothing. Once the signer has activated the key nothing is abandoned. For a root its
    /// new certificate and link certificates are withdrawn too, and the earlier key's CRL, which
    /// lists <c>NewWithOld</c>, is generated.
    /// </summary>
    /// <exception cref="ResourceConflictException">No re-key is under way, or the new key is already active (<see cref="ErrorCodes.CaRekeyState"/>).</exception>
    public async Task<CaRekeyAbortResult> AbortAsync(Guid caId, string? actor, CancellationToken ct = default)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Abandoning a CA's new key");
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, ct)
            ?? throw new ResourceNotFoundException("Certificate authority", $"No X.509 certificate authority {caId} exists.", caId.ToString());
        var inFlight = await InFlightAsync(caId, ct)
            ?? throw new ResourceConflictException($"No re-key of CA '{ca.Name}' is under way; there is nothing to abort.", ErrorCodes.CaRekeyState);
        var context = KeyContext(ca, inFlight.RekeyCeremonyId);

        // The signer first: from its answer on the key signs nothing.
        var keys = await signer.ListKeysAsync(SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, ca.Id, ca.SpaceId), ct);
        var held = X509SignerKeys.Find(keys, inFlight.HeadCertificateId);
        if (held?.State is CaKeyGenerationEntity.StateActive or CaKeyGenerationEntity.StateRevocationOnly)
            throw new ResourceConflictException(
                $"The signer has already made the new key of CA '{ca.Name}' its active key, so the re-key is not abandoned. Reconcile it to complete the change.", ErrorCodes.CaRekeyState);
        if (held != null)
        {
            try
            {
                await signer.RetireKeyAsync(new KeyRef(inFlight.HeadCertificateId), context, ct);
            }
            catch (SigningRefusedException ex) when (ex.Reason == SigningRefusalReason.PurposeNotPermitted && ex.Message.Contains("already made", StringComparison.Ordinal))
            {
                throw new ResourceConflictException(ex.Message, ErrorCodes.CaRekeyState);
            }
        }
        if (inFlight.PendingKeyRef is Guid pendingRef)
            await RetireQuietlyAsync(context, new KeyRef(pendingRef));

        db.ChangeTracker.Clear();
        var revoked = await AbandonInDatabaseAsync(inFlight.Id, ct);
        logger.LogInformation("CA '{Name}' ({CaId}): the re-key (key generation {Generation}) was abandoned by {Actor}; its key signs nothing.",
            ca.Name, ca.Id, inFlight.Generation, actor);
        if (ca.ParentCaId == null && ca.CertificateId is Guid activeHead)
        {
            try
            {
                await crlService.GenerateCrlAsync(activeHead, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Root CA '{Name}': the CRL listing the withdrawn NewWithOld link could not be generated; the scheduler generates the next one.", ca.Name);
            }
            db.ChangeTracker.Clear();
        }
        return new CaRekeyAbortResult(await db.CaKeyGenerations.AsNoTracking().FirstAsync(g => g.Id == inFlight.Id, ct), revoked);
    }

    // ── Reconcile ──────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Completes a re-key of CA <paramref name="caId"/> that stopped part way (section 2.4). First a
    /// retirement: a revocation-only key the signer reports retired is recorded retired. With a
    /// staged key: when the signer reports it active, or reports the earlier key revocation-only
    /// (it stopped between its two records, and is asked to complete), the database is brought to
    /// it; a staged root's link certificates a stop left unsigned are signed (G6). With an active
    /// key of a later generation whose helpers are missing: the after-steps are
    /// repeated. The system signing CA's active later key that is not yet the system key and not
    /// designated to become it is designated (<see cref="DesignateSystemKeyAsync"/>). A pending re-key is left for its ceremony to be executed again, or aborted.
    /// While the CA is out of service (<see cref="CaServiceRule"/>) a staged key the signer has not
    /// made active is left as it is: neither activated nor its links signed. A
    /// signer that reports no state (older than re-key) changes nothing.
    /// </summary>
    public async Task<CaRekeyReconcileResult> ReconcileAsync(Guid caId, string? actor, CancellationToken ct = default)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Fact, "Completing a CA's re-key");
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, ct)
            ?? throw new ResourceNotFoundException("Certificate authority", $"No X.509 certificate authority {caId} exists.", caId.ToString());
        if (!CaKeyRing.IsMapped(db))
            return new CaRekeyReconcileResult(caId, "This database has no key generations.", false, []);
        var generations = await db.CaKeyGenerations.AsNoTracking().Where(g => g.CertificateAuthorityId == caId).ToListAsync(ct);
        if (await ReconcileRetirementAsync(ca, generations, ct) is { } retirement)
            return retirement;

        if (generations.FirstOrDefault(g => g.State == CaKeyGenerationEntity.StateStaged) is { } staged)
        {
            var keys = await signer.ListKeysAsync(SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, ca.Id, ca.SpaceId), ct);
            var newState = X509SignerKeys.Find(keys, staged.HeadCertificateId)?.State;
            var oldState = ca.CertificateId is Guid current ? X509SignerKeys.Find(keys, current)?.State : null;
            // What the signer already did is recorded whatever the CA's state; asking it to
            // activate a key, or signing a root's missing links, waits until the CA issues again.
            if (newState != CaKeyGenerationEntity.StateActive && await CaServiceRule.OwnRefusalAsync(db, ca, "its new key is activated", null, ct) is string refusal)
                return new CaRekeyReconcileResult(caId, $"Key generation {staged.Generation} of CA '{ca.Name}' is staged; nothing was changed. {refusal}", false, []);
            if (newState != CaKeyGenerationEntity.StateActive && oldState == CaKeyGenerationEntity.StateRevocationOnly)
            {
                await signer.ActivateCaKeyAsync(new KeyRef(staged.HeadCertificateId), KeyContext(ca, staged.RekeyCeremonyId), ct);
                newState = CaKeyGenerationEntity.StateActive;
            }
            if (newState == CaKeyGenerationEntity.StateStaged && ca.ParentCaId == null && (await EnsureLinksAsync(caId, staged, actor, ct)).Signed is > 0 and var signed)
                return new CaRekeyReconcileResult(caId,
                    $"Key generation {staged.Generation} of root CA '{ca.Name}' is staged; {signed} link certificate(s) a stop had left unsigned were signed. Activate it or abort it.", true, []);
            if (newState != CaKeyGenerationEntity.StateActive)
                return new CaRekeyReconcileResult(caId,
                    newState == null
                        ? $"Key generation {staged.Generation} of CA '{ca.Name}' is staged, and the signer reports no state for it (it may predate re-key); nothing was changed."
                        : $"Key generation {staged.Generation} of CA '{ca.Name}' is staged and the signer has not activated it; nothing was changed. Activate it or abort it.",
                    false, []);
            var activation = await CompleteActivationAsync(caId, staged.Id, actor, ct);
            return new CaRekeyReconcileResult(caId,
                $"The signer had made key generation {staged.Generation} of CA '{ca.Name}' active; the database now says so too.", true, activation.Incomplete);
        }

        var active = generations.FirstOrDefault(g => g.State == CaKeyGenerationEntity.StateActive);
        var replaced = generations.Where(g => g.State == CaKeyGenerationEntity.StateRevocationOnly).OrderByDescending(g => g.Generation).FirstOrDefault();
        if (IsSystemSigningCa(ca) && active is { Generation: > 1 }
            && await db.Keystores.AsNoTracking().AnyAsync(k => k.SigningCaSpkiSha256 != active.KeyId && k.NextSigningCaSpkiSha256 == null, ct))
        {
            var incomplete = await DesignateSystemKeyAsync(caId, ct);
            return new CaRekeyReconcileResult(caId, incomplete.Count == 0
                    ? $"The system key is designated to move to key generation {active.Generation} of CA '{ca.Name}'. Restart the signer to complete the move."
                    : $"The system key of CA '{ca.Name}' was not designated to move to key generation {active.Generation}.",
                incomplete.Count == 0, incomplete);
        }
        if (active is { Generation: > 1 } && replaced != null && !IsSystemSigningCa(ca)
            && (ca.OcspResponderCertificateId == null || (ca.TsaCertificateId == null && replaced.TsaCertificateId != null)
                || (ca.CmpSigningCertificateId == null && replaced.CmpSigningCertificateId != null)))
        {
            var incomplete = await AfterActivationAsync(caId, replaced.Id, ct);
            return new CaRekeyReconcileResult(caId,
                $"The new key of CA '{ca.Name}' lacked its OCSP responder, timestamp or CMP signer; they were issued again.", true, incomplete);
        }
        if (generations.FirstOrDefault(g => g.State == CaKeyGenerationEntity.StatePending) is { } pending)
            return new CaRekeyReconcileResult(caId,
                $"Key generation {pending.Generation} of CA '{ca.Name}' is pending: execute its ceremony again (or the re-key call, where no ceremony is required) to complete it, or abort it.",
                false, []);
        return new CaRekeyReconcileResult(caId, $"Nothing of a re-key of CA '{ca.Name}' is left to complete.", false, []);
    }

    /// <summary>
    /// The CAs whose re-key reconcile might complete at start: those with a staged key generation,
    /// with an active one after the first that lacks an OCSP responder (the system signing CA,
    /// which has none, instead when a keystore is pinned to another key with no move designated), or with a revocation-only
    /// one whose last CRL is recorded (retirement step 4), which the signer may already have
    /// retired. A revocation-only key with no last CRL recorded is left to the retirement call or
    /// an explicit reconcile, so a re-keyed CA is not visited at every start.
    /// </summary>
    public async Task<List<Guid>> CasToReconcileAsync(CancellationToken ct = default)
    {
        if (!CaKeyRing.IsMapped(db))
            return [];
        var staged = await db.CaKeyGenerations.AsNoTracking()
            .Where(g => g.State == CaKeyGenerationEntity.StateStaged || (g.State == CaKeyGenerationEntity.StateRevocationOnly && g.FinalCrlNumber != null))
            .Select(g => g.CertificateAuthorityId)
            .ToListAsync(ct);
        var helperless = await (from g in db.CaKeyGenerations.AsNoTracking()
                                join c in db.CertificateAuthorities.AsNoTracking() on g.CertificateAuthorityId equals c.Id
                                where g.State == CaKeyGenerationEntity.StateActive && g.Generation > 1 && c.OcspResponderCertificateId == null
                                      && c.Label != PostQuantumReadinessService.SystemSigningCaLabel
                                select c.Id).ToListAsync(ct);
        var undesignated = await (from g in db.CaKeyGenerations.AsNoTracking()
                                  join c in db.CertificateAuthorities.AsNoTracking() on g.CertificateAuthorityId equals c.Id
                                  where g.State == CaKeyGenerationEntity.StateActive && g.Generation > 1 && c.Label == PostQuantumReadinessService.SystemSigningCaLabel
                                        && db.Keystores.Any(k => k.SigningCaSpkiSha256 != g.KeyId && k.NextSigningCaSpkiSha256 == null)
                                  select c.Id).ToListAsync(ct);
        return staged.Concat(helperless).Concat(undesignated).Distinct().ToList();
    }

    /// <summary>The key generations of CA <paramref name="caId"/>, by number, each with the serial of its head certificate.</summary>
    public async Task<List<(CaKeyGenerationEntity Generation, string? HeadSerial)>> GenerationsAsync(Guid caId, CancellationToken ct = default)
    {
        var generations = await CaKeyRing.GenerationsAsync(db, caId, ct);
        var heads = generations.Select(g => g.HeadCertificateId).ToList();
        var serials = await db.Certificates.AsNoTracking()
            .Where(c => heads.Contains(c.CertificateId))
            .Select(c => new { c.CertificateId, c.SerialNumber })
            .ToListAsync(ct);
        return generations.Select(g => (g, serials.FirstOrDefault(s => s.CertificateId == g.HeadCertificateId)?.SerialNumber)).ToList();
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────

    /// <summary>When a generation row was reserved, read from its identifier (a version 7 UUID carries its creation time in milliseconds); null for any other identifier.</summary>
    private static DateTime? ReservedAt(CaKeyGenerationEntity generation)
    {
        if (generation.Id.Version != 7)
            return null;
        var milliseconds = Convert.ToInt64(generation.Id.ToString("N")[..12], 16);
        return DateTime.UnixEpoch.AddMilliseconds(milliseconds);
    }

    /// <summary>The CA's key generation of a re-key under way (pending or staged), or null.</summary>
    private async Task<CaKeyGenerationEntity?> InFlightAsync(Guid caId, CancellationToken ct)
        => CaKeyRing.IsMapped(db)
            ? await db.CaKeyGenerations.AsNoTracking()
                .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId
                                          && (g.State == CaKeyGenerationEntity.StatePending || g.State == CaKeyGenerationEntity.StateStaged), ct)
            : null;

    /// <summary>Retires pending keys after a failure, best effort: a key that cannot be retired is logged, not thrown.</summary>
    private async Task RetireQuietlyAsync(SigningContext context, params KeyRef[] keys)
    {
        foreach (var key in keys)
        {
            try
            {
                await signer.RetireKeyAsync(key, context);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Pending key {Key} could not be retired after a failed re-key.", key);
            }
        }
    }

    /// <summary>A key's algorithm as the product names it, from its SubjectPublicKeyInfo, at most 64 characters.</summary>
    private static string DescribeKey(byte[] spki)
    {
        try
        {
            var name = AlgorithmFamily.Describe(KeyCodec.PublicKey(spki));
            return name.Length <= 64 ? name : name[..64];
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }

    /// <summary>A Composite ML-DSA algorithm by its product name, whichever of its names was given; any other algorithm as given.</summary>
    private static string ProductNameOf(string keyAlgorithm)
        => string.IsNullOrWhiteSpace(keyAlgorithm) ? keyAlgorithm : CompositeMlDsaAlgorithm.FindByName(keyAlgorithm.Trim())?.ProductName ?? keyAlgorithm.Trim();

    /// <summary>"parent CA 'Name'" for a reader who may see the parent, and "parent CA" for one who may not.</summary>
    private static string ParentPhrase(CertificateAuthorityEntity parent, Func<Guid?, bool>? mayNameParentIn)
        => mayNameParentIn?.Invoke(parent.SpaceId) == true ? $"parent CA '{parent.Name}'" : "parent CA";

    private static X509Certificate Parse(CertificateEntity row)
        => row.RawCertificate is { Length: > 0 } ? new X509Certificate(row.RawCertificate) : CertificateUtil.ParseFromPem(row.Pem);

    /// <summary>The instant without its fraction of a second: a certificate's validity carries none.</summary>
    private static DateTime Seconds(DateTime value)
    {
        var utc = value.ToUniversalTime();
        return new DateTime(utc.Ticks - (utc.Ticks % TimeSpan.TicksPerSecond), DateTimeKind.Utc);
    }
}
