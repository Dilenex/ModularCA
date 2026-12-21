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
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Core.Services;

/// <summary>What a cross-certification between two roots would do, worked out before anything is signed.</summary>
/// <param name="Subject">The root whose key the issuer certifies: the CA the request was made for.</param>
/// <param name="SubjectRow">Its current certificate row.</param>
/// <param name="SubjectCertificate">That certificate, parsed.</param>
/// <param name="Issuer">The root whose key signs the cross-certificate over the subject's key.</param>
/// <param name="IssuerRow">Its current certificate row.</param>
/// <param name="IssuerCertificate">That certificate, parsed.</param>
/// <param name="NotAfter">The end of validity of each cross-certificate, UTC, to the second.</param>
/// <param name="SubjectPathLength">The path length of the cross-certificate over the subject's key.</param>
/// <param name="Reverse">Whether the subject also certifies the issuer's key.</param>
/// <param name="IssuerPathLength">The path length of that second cross-certificate; null without <paramref name="Reverse"/>.</param>
/// <param name="Advisories">What to know first: the warnings must be acknowledged, the notices only travel with the answer.</param>
public sealed record CaCrossCertificationPlan(
    CertificateAuthorityEntity Subject, CertificateEntity SubjectRow, X509Certificate SubjectCertificate,
    CertificateAuthorityEntity Issuer, CertificateEntity IssuerRow, X509Certificate IssuerCertificate,
    DateTime NotAfter, int SubjectPathLength, bool Reverse, int? IssuerPathLength, IReadOnlyList<CaKeyAdvisory> Advisories)
{
    /// <summary>The plan as a ceremony keeps it (<see cref="CrossCertifyCeremonyParameters"/>).</summary>
    /// <param name="acknowledged">The reasons of the warnings the initiator acknowledged.</param>
    public CrossCertifyCeremonyParameters ToParameters(IEnumerable<string>? acknowledged) => new()
    {
        SubjectCaId = Subject.Id,
        SubjectCaName = Subject.Name,
        SubjectCertificateId = SubjectRow.CertificateId,
        SubjectSerialNumber = SubjectRow.SerialNumber,
        SubjectSpaceId = Subject.SpaceId,
        IssuerCaId = Issuer.Id,
        IssuerCaName = Issuer.Name,
        IssuerCertificateId = IssuerRow.CertificateId,
        IssuerSerialNumber = IssuerRow.SerialNumber,
        IssuerSpaceId = Issuer.SpaceId,
        SubjectPathLength = SubjectPathLength,
        Reverse = Reverse,
        IssuerPathLength = Reverse ? IssuerPathLength : null,
        NotAfter = NotAfter,
        SpaceId = null,
        Advisories = Advisories.Select(a => new RenewalAdvisory { Reason = a.Reason, Severity = a.Severity, Title = a.Title, Message = a.Message }).ToList(),
        Acknowledged = (acknowledged ?? []).Where(r => Advisories.Any(a => a.Severity != CaKeyAdvisory.Notice && a.Reason == r)).Distinct().ToList(),
    };
}

/// <summary>A cross-certificate: one root's key certified by another root of this instance.</summary>
/// <param name="History">Its row in the subject root's certificate history (<see cref="CaCertificateEntity.KindCross"/>).</param>
/// <param name="Row">The certificate row.</param>
/// <param name="Resumed">Whether it was already on record under this ceremony and was not signed again.</param>
public sealed record CaCrossCertificate(CaCertificateEntity History, CertificateEntity Row, bool Resumed = false);

/// <summary>
/// Cross-certification between two roots of this instance (<c>docs/plans/ca-rekey-design.md</c>,
/// section 8, roadmap Q1.2): a new root and an existing one certify each other's active key, so a
/// relying party that trusts either root builds a path to what the other issues.
/// </summary>
/// <remarks>
/// <para>
/// <b>Plan</b> (<see cref="PlanAsync"/>) refuses what cannot be cross-certified and says what to
/// know. <b>Issue</b> (<see cref="IssueAsync"/>): for each planned direction, the signer signs
/// under <see cref="SigningPurpose.CaCrossCertification"/> and journals the certificate; then one
/// transaction stores the certificate row (issued by the signing root's current certificate) and
/// the subject root's <c>CaCertificates</c> row (<see cref="CaCertificateEntity.KindCross"/>, over
/// the subject's key, naming the signing key and the signing root). A direction already on record
/// under the same ceremony is not signed again, so a stop is completed by running the issue again.
/// </para>
/// <para>
/// <b>Served</b>: by its serial, in the subject root's EST <c>cacerts</c>, and, once the operator
/// turns it on (<see cref="SetInChainsAsync"/>), appended to the chains served under the subject
/// root as its one bridge (<see cref="CaKeyRing.ChainBridgeAsync"/>). <b>Withdrawn</b> on its own
/// (<see cref="WithdrawAsync"/>): revoked as cessation of operation and listed on the signing
/// root's next CRL, generated at once.
/// </para>
/// <para>
/// <b>Not built here.</b> A CA outside this instance, an intermediate, the system signing CA, and
/// a root whose key is on a PKCS#11 token: each is refused with the reason
/// (<see cref="ErrorCodes.CaCrossCertificationIneligible"/>).
/// </para>
/// </remarks>
public sealed class CaCrossCertificationService(
    ModularCADbContext db,
    ISigningService signer,
    ICaServiceUrlService caServiceUrls,
    ICrlService crlService,
    ILogger<CaCrossCertificationService> logger,
    ModularCA.Shared.Modes.IInstanceModeGate? modeGate = null,
    IAuditService? audit = null)
{
    private const string SignerCaller = nameof(CaCrossCertificationService);

    /// <summary>The PQC Only guard over this service's database context.</summary>
    private readonly PqcOnlyGuard pqcOnly = new(db);

    /// <summary>The longest validity a cross-certificate may ask for, in years.</summary>
    public const int MaxValidityYears = 10;

    /// <summary>A warning: one root's key is post-quantum and the other's classical, so a relying party that trusts the post-quantum root accepts what the classical key signs.</summary>
    public const string MixedFamiliesAdvisory = "CaCrossMixedKeyFamilies";

    /// <summary>A warning: the path length is shorter than the subject root's hierarchy is deep, so its deepest CAs do not validate through the cross-certificate.</summary>
    public const string ShortPathAdvisory = "CaCrossPathLengthShort";

    /// <summary>A notice: a cross-certificate is served in EST <c>cacerts</c> and by its serial, and appended to enrollment chains only once turned on.</summary>
    public const string InChainsAdvisory = "CaCrossNotInChains";

    // ── Plan ───────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Works out the cross-certification of root <paramref name="subjectCaId"/> by root
    /// <paramref name="issuerCaId"/>, and of the issuer by the subject too with
    /// <paramref name="reverse"/>, each valid <paramref name="validityYears"/> from
    /// <paramref name="now"/> (shortened to both roots' certificates), and refuses what cannot be
    /// cross-certified. A path length not given is the depth of the certified root's hierarchy,
    /// bounded by the signing root's.
    /// </summary>
    /// <exception cref="ResourceNotFoundException">No such X.509 CA.</exception>
    /// <exception cref="ConfigurationValidationException">
    /// The validity is not from 1 to <see cref="MaxValidityYears"/> years; either CA is not an
    /// eligible root (<see cref="ErrorCodes.CaCrossCertificationIneligible"/>); a path length is
    /// negative, wider than the certified root's own or not below the signing root's.
    /// </exception>
    /// <exception cref="ResourceConflictException">A cross-certificate planned is already in service (<see cref="ErrorCodes.CaCrossCertificateState"/>).</exception>
    /// <exception cref="CertificatePolicyViolationException">PQC Only refuses a classical key on either side.</exception>
    /// <param name="subjectCaId">The root whose key is certified.</param>
    /// <param name="issuerCaId">The root whose key signs.</param>
    /// <param name="reverse">Whether the subject also certifies the issuer's key.</param>
    /// <param name="validityYears">The validity in years.</param>
    /// <param name="subjectPathLength">The path length over the subject's key, or null for the default.</param>
    /// <param name="issuerPathLength">With <paramref name="reverse"/>, the path length over the issuer's key, or null for the default.</param>
    /// <param name="now">The instant the plan is worked out at.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<CaCrossCertificationPlan> PlanAsync(Guid subjectCaId, Guid issuerCaId, bool reverse, int validityYears,
        int? subjectPathLength, int? issuerPathLength, DateTime now, CancellationToken ct = default)
    {
        if (validityYears is < 1 or > MaxValidityYears)
            throw new ConfigurationValidationException($"The validity of a cross-certificate is from 1 to {MaxValidityYears} years; {validityYears} was asked for.");
        var (subject, subjectRow, subjectCertificate, issuer, issuerRow, issuerCertificate) = await LoadPairAsync(subjectCaId, issuerCaId, now, ct);

        await pqcOnly.EnsureCrossCertificateAsync(issuer, issuerRow, subject, subjectRow, ct);
        if (reverse)
            await pqcOnly.EnsureCrossCertificateAsync(subject, subjectRow, issuer, issuerRow, ct);

        var notAfter = Seconds(now.AddYears(validityYears));
        foreach (var end in new[] { subjectCertificate.NotAfter.ToUniversalTime(), issuerCertificate.NotAfter.ToUniversalTime() })
            if (Seconds(end) < notAfter)
                notAfter = Seconds(end);
        if (notAfter <= now)
            throw new ConfigurationValidationException("One of the two root certificates ends now, so a cross-certificate would have no validity. Renew it first.");

        var advisories = new List<CaKeyAdvisory>();
        var subjectPath = await PathLengthAsync(subject, subjectCertificate, issuer, issuerCertificate, subjectPathLength, advisories, ct);
        int? issuerPath = reverse ? await PathLengthAsync(issuer, issuerCertificate, subject, subjectCertificate, issuerPathLength, advisories, ct) : null;

        if (await InServiceAsync(subjectRow, issuerRow, ct) is { } existing)
            throw new ResourceConflictException(
                $"Root CA '{subject.Name}' already has a cross-certificate by '{issuer.Name}' in service ({existing.SerialNumber}). Withdraw it before another is issued.",
                ErrorCodes.CaCrossCertificateState);
        if (reverse && await InServiceAsync(issuerRow, subjectRow, ct) is { } existingReverse)
            throw new ResourceConflictException(
                $"Root CA '{issuer.Name}' already has a cross-certificate by '{subject.Name}' in service ({existingReverse.SerialNumber}). Withdraw it, or issue this direction only.",
                ErrorCodes.CaCrossCertificateState);

        var subjectPostQuantum = PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(subjectCertificate));
        var issuerPostQuantum = PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(issuerCertificate));
        if (subjectPostQuantum != issuerPostQuantum)
        {
            var (quantum, classical) = subjectPostQuantum ? (subject, issuer) : (issuer, subject);
            advisories.Add(new CaKeyAdvisory(MixedFamiliesAdvisory,
                $"'{classical.Name}' has a classical key. Clients that trust only '{quantum.Name}' would accept what that classical key signs. "
                + "Withdraw the cross-certificate at once if the classical algorithm falls.",
                CaKeyAdvisory.Warning, "Classical key joined to a post-quantum root"));
        }
        advisories.Add(new CaKeyAdvisory(InChainsAdvisory,
            "A cross-certificate is served in EST cacerts and by its serial. Enrollment chains carry it only once you turn it on, and then instead of a re-key link.",
            CaKeyAdvisory.Notice, "Not in chains yet"));

        return new CaCrossCertificationPlan(subject, subjectRow, subjectCertificate, issuer, issuerRow, issuerCertificate,
            notAfter, subjectPath, reverse, issuerPath, advisories);
    }

    /// <summary>
    /// Loads both CAs and their current certificates and refuses a pair that cannot be
    /// cross-certified: each must be an enabled, undeleted X.509 root of this instance, outside any
    /// disabled space (<see cref="CaServiceRule"/>), with a
    /// self-signed, unrevoked, unexpired certificate over its active key, held in software, and
    /// not the system signing CA; the two must be different CAs with different subjects.
    /// </summary>
    private async Task<(CertificateAuthorityEntity Subject, CertificateEntity SubjectRow, X509Certificate SubjectCertificate,
        CertificateAuthorityEntity Issuer, CertificateEntity IssuerRow, X509Certificate IssuerCertificate)> LoadPairAsync(
        Guid subjectCaId, Guid issuerCaId, DateTime now, CancellationToken ct)
    {
        if (subjectCaId == issuerCaId)
            throw new ConfigurationValidationException("A root is not cross-certified by itself; choose another root of this instance.", ErrorCodes.CaCrossCertificationIneligible);
        var (subject, subjectRow, subjectCertificate) = await LoadRootAsync(subjectCaId, now, ct);
        var (issuer, issuerRow, issuerCertificate) = await LoadRootAsync(issuerCaId, now, ct);
        if (subjectCertificate.SubjectDN.GetEncoded().AsSpan().SequenceEqual(issuerCertificate.SubjectDN.GetEncoded()))
            throw new ConfigurationValidationException(
                $"Root CAs '{subject.Name}' and '{issuer.Name}' have the same subject. A cross-certificate between them would read as self-issued and paths would not build.",
                ErrorCodes.CaCrossCertificationIneligible);
        return (subject, subjectRow, subjectCertificate, issuer, issuerRow, issuerCertificate);
    }

    /// <summary>Loads one root and refuses it when it cannot take part (see <see cref="LoadPairAsync"/>).</summary>
    private async Task<(CertificateAuthorityEntity Ca, CertificateEntity Row, X509Certificate Certificate)> LoadRootAsync(Guid caId, DateTime now, CancellationToken ct)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa && !c.IsDeleted, ct)
            ?? throw new ResourceNotFoundException("Certificate authority", $"No X.509 certificate authority {caId} exists.", caId.ToString());
        var row = ca.Certificate
            ?? throw new ConfigurationValidationException($"CA '{ca.Name}' has no certificate.", ErrorCodes.CaCrossCertificationIneligible);
        var certificate = Parse(row);
        if (ca.ParentCaId != null)
            throw new ConfigurationValidationException(
                $"CA '{ca.Name}' is an intermediate. Cross-certification is between two roots of this instance.", ErrorCodes.CaCrossCertificationIneligible);
        if (!certificate.IssuerDN.Equivalent(certificate.SubjectDN, true))
            throw new ConfigurationValidationException(
                $"The certificate of CA '{ca.Name}' was issued by '{certificate.IssuerDN}', not by itself. A root certified from outside is not cross-certified here.",
                ErrorCodes.CaCrossCertificationIneligible);
        if (string.Equals(ca.Label, "system-signing-ca", StringComparison.OrdinalIgnoreCase))
            throw new ConfigurationValidationException(
                $"CA '{ca.Name}' is the system signing CA. It issues nothing for relying parties and takes part in no cross-certification.",
                ErrorCodes.CaCrossCertificationIneligible);
        if (!string.Equals(ca.KeyStorageType, "Software", StringComparison.OrdinalIgnoreCase) || ca.HsmKeyLabel != null)
            throw new ConfigurationValidationException(
                $"The key of CA '{ca.Name}' is held on a PKCS#11 token. Cross-certifying a root whose key is on a token is not built in this version.",
                ErrorCodes.CaCrossCertificationIneligible);
        // The space is not named: this path has no reader's fence.
        if (await CaServiceRule.OwnRefusalAsync(db, ca, "it is cross-certified", null, ct) is string outOfService)
            throw new ConfigurationValidationException(outOfService, ErrorCodes.CaCrossCertificationIneligible);
        if (row.Revoked)
            throw new ConfigurationValidationException($"The certificate of CA '{ca.Name}' is revoked; it is not cross-certified.", ErrorCodes.CaCrossCertificationIneligible);
        if (certificate.NotAfter.ToUniversalTime() <= now)
            throw new ConfigurationValidationException($"The certificate of CA '{ca.Name}' has expired; renew it first.", ErrorCodes.CaCrossCertificationIneligible);
        if (await CaKeyRing.ActiveAsync(db, ca.Id, ct) is { } active && active.KeyId != CaKeyRing.KeyIdOf(certificate))
            throw new ConfigurationValidationException(
                $"The current certificate of CA '{ca.Name}' is not over its active key. Complete or reconcile its re-key first.", ErrorCodes.CaCrossCertificationIneligible);
        return (ca, row, certificate);
    }

    /// <summary>
    /// The path length of a cross-certificate over <paramref name="subject"/>'s key signed by
    /// <paramref name="issuer"/>: <paramref name="requested"/>, or the depth of the subject's
    /// hierarchy (CA levels below it); never wider than the subject's own path length, and below
    /// the issuer's. A default shorter than the hierarchy adds <see cref="ShortPathAdvisory"/>.
    /// </summary>
    private async Task<int> PathLengthAsync(CertificateAuthorityEntity subject, X509Certificate subjectCertificate, CertificateAuthorityEntity issuer,
        X509Certificate issuerCertificate, int? requested, List<CaKeyAdvisory> advisories, CancellationToken ct)
    {
        var subjectLimit = Limit(subjectCertificate);
        var issuerLimit = Limit(issuerCertificate);
        if (issuerLimit == 0)
            throw new ConfigurationValidationException(
                $"The certificate of root CA '{issuer.Name}' has a path length of 0, so it certifies no CA.", ErrorCodes.CaCrossCertificationIneligible);
        var depth = await HierarchyDepthAsync(subject.Id, ct);
        var maximum = Math.Min(subjectLimit ?? int.MaxValue, issuerLimit is int i ? i - 1 : int.MaxValue);
        int pathLength;
        if (requested is int asked)
        {
            if (asked < 0)
                throw new ConfigurationValidationException($"A path length is 0 or more; {asked} was asked for.");
            if (asked > maximum)
                throw new ConfigurationValidationException(
                    $"The cross-certificate over '{subject.Name}' carries a path length of at most {maximum}: no wider than '{subject.Name}' allows and below '{issuer.Name}'s; {asked} was asked for.");
            pathLength = asked;
        }
        else
            pathLength = Math.Min(depth, maximum);
        if (pathLength < depth)
            advisories.Add(new CaKeyAdvisory(ShortPathAdvisory,
                $"'{subject.Name}' has {depth} level(s) of CAs below it, and the cross-certificate allows {pathLength}. Certificates from its deepest CAs do not validate through it.",
                CaKeyAdvisory.Warning, "Path length shorter than the hierarchy"));
        return pathLength;
    }

    /// <summary>The path length a CA certificate allows, or null when it sets none.</summary>
    private static int? Limit(X509Certificate certificate)
        => certificate.GetBasicConstraints() is var limit && limit >= 0 && limit != int.MaxValue ? limit : null;

    /// <summary>How many levels of X.509 CAs are below CA <paramref name="caId"/>: 0 when it has no subordinate CA.</summary>
    private async Task<int> HierarchyDepthAsync(Guid caId, CancellationToken ct)
    {
        var edges = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.ParentCaId != null && !c.IsSshCa && !c.IsDeleted)
            .Select(c => new { c.Id, Parent = c.ParentCaId!.Value })
            .ToListAsync(ct);
        var depth = 0;
        var level = new HashSet<Guid> { caId };
        var seen = new HashSet<Guid> { caId };
        while (true)
        {
            var next = edges.Where(e => level.Contains(e.Parent) && seen.Add(e.Id)).Select(e => e.Id).ToHashSet();
            if (next.Count == 0 || depth >= 16)
                return depth;
            depth++;
            level = next;
        }
    }

    /// <summary>The cross-certificate over <paramref name="subjectRow"/>'s key by <paramref name="issuerRow"/>'s key that is in service (not withdrawn), or null.</summary>
    private async Task<CertificateEntity?> InServiceAsync(CertificateEntity subjectRow, CertificateEntity issuerRow, CancellationToken ct)
    {
        if (!CaKeyRing.CrossIsMapped(db))
            return null;
        var subjectKey = CaKeyRing.KeyIdOf(Parse(subjectRow));
        var issuerKey = CaKeyRing.KeyIdOf(Parse(issuerRow));
        return await (from h in db.CaCertificates.AsNoTracking()
                      join c in db.Certificates.AsNoTracking() on h.CertificateId equals c.CertificateId
                      where h.Kind == CaCertificateEntity.KindCross && h.KeyId == subjectKey && h.SignerKeyId == issuerKey && h.WithdrawnAt == null
                      select c).FirstOrDefaultAsync(ct);
    }

    // ── Issue ──────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Issues the cross-certificates <paramref name="parameters"/> plan, under ceremony
    /// <paramref name="ceremonyId"/> when one licensed them: the subject's key by the issuer, and
    /// with <see cref="CrossCertifyCeremonyParameters.Reverse"/> the issuer's key by the subject.
    /// Each root must still have the current certificate the plan names. A direction already on
    /// record under this ceremony is returned as it is, not signed again.
    /// </summary>
    /// <returns>The cross-certificates, the subject's first.</returns>
    /// <exception cref="ConfigurationValidationException">A root is no longer eligible, or its current certificate changed since the plan.</exception>
    /// <exception cref="ResourceConflictException">A cross-certificate over the same keys is in service from another request (<see cref="ErrorCodes.CaCrossCertificateState"/>).</exception>
    /// <exception cref="CertificatePolicyViolationException">PQC Only refuses it now.</exception>
    /// <exception cref="SigningRefusedException">The signer refuses it.</exception>
    public async Task<IReadOnlyList<CaCrossCertificate>> IssueAsync(CrossCertifyCeremonyParameters parameters, Guid? ceremonyId, string? actor, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Cross-certifying a root");
        var now = DateTime.UtcNow;
        var (subject, subjectRow, subjectCertificate, issuer, issuerRow, issuerCertificate) = await LoadPairAsync(parameters.SubjectCaId, parameters.IssuerCaId, now, ct);
        if (subjectRow.CertificateId != parameters.SubjectCertificateId || issuerRow.CertificateId != parameters.IssuerCertificateId)
            throw new ConfigurationValidationException(
                $"The current certificate of root CA '{subject.Name}' or '{issuer.Name}' changed since the cross-certification was planned. Plan it again.",
                ErrorCodes.CaCrossCertificationIneligible);
        var notAfter = DateTime.SpecifyKind(parameters.NotAfter, DateTimeKind.Utc);
        var issued = new List<CaCrossCertificate>
        {
            await EnsureAsync(issuer, issuerRow, issuerCertificate, subject, subjectRow, subjectCertificate, parameters.SubjectPathLength, notAfter, ceremonyId, actor, ct),
        };
        if (parameters.Reverse)
        {
            if (parameters.IssuerPathLength is not int reversePath)
                throw new ConfigurationValidationException("The cross-certification plans both directions but no path length for the second.");
            issued.Add(await EnsureAsync(subject, subjectRow, subjectCertificate, issuer, issuerRow, issuerCertificate, reversePath, notAfter, ceremonyId, actor, ct));
        }
        return issued;
    }

    /// <summary>One direction of <see cref="IssueAsync"/>: the one on record under the ceremony, or a new one signed and stored.</summary>
    private async Task<CaCrossCertificate> EnsureAsync(CertificateAuthorityEntity issuer, CertificateEntity issuerRow, X509Certificate issuerCertificate,
        CertificateAuthorityEntity subject, CertificateEntity subjectRow, X509Certificate subjectCertificate, int pathLength, DateTime notAfter,
        Guid? ceremonyId, string? actor, CancellationToken ct)
    {
        var subjectKeyId = CaKeyRing.KeyIdOf(subjectCertificate)!;
        var issuerKeyId = CaKeyRing.KeyIdOf(issuerCertificate)!;
        if (ceremonyId != null)
        {
            var done = await (from h in db.CaCertificates.AsNoTracking()
                              join c in db.Certificates.AsNoTracking() on h.CertificateId equals c.CertificateId
                              where h.Kind == CaCertificateEntity.KindCross && h.KeyId == subjectKeyId && h.SignerKeyId == issuerKeyId && h.CeremonyId == ceremonyId
                              select new { h, c }).FirstOrDefaultAsync(ct);
            if (done != null)
                return new CaCrossCertificate(done.h, done.c, Resumed: true);
        }
        if (await InServiceAsync(subjectRow, issuerRow, ct) is { } existing)
            throw new ResourceConflictException(
                $"Root CA '{subject.Name}' already has a cross-certificate by '{issuer.Name}' in service ({existing.SerialNumber}). Withdraw it before another is issued.",
                ErrorCodes.CaCrossCertificateState);
        return await SignCrossAsync(issuer, issuerRow, issuerCertificate, subject, subjectRow, subjectCertificate, subjectKeyId, issuerKeyId, pathLength, notAfter, ceremonyId, actor, ct);
    }

    /// <summary>
    /// Signs one cross-certificate, once PQC Only admits it, and stores it with its history row.
    /// It repeats the subject root's certificate (subject, key, subject key identifier, key usage,
    /// name constraints and every other extension) but for basic constraints, with
    /// <paramref name="pathLength"/>, the authority key identifier, naming the signing key, and the
    /// CRL distribution points and authority information access, which are the signing root's
    /// where it has them and are left out otherwise (the subject root's would point at the wrong
    /// CRL); a policy mapping, policy constraint or inhibit any-policy extension is left out. It starts now, or at the signing root's certificate if later.
    /// A subject key that a certificate of the instance was revoked for as compromised is refused (<see cref="CompromisedKeyGuard"/>; audited when the service has an audit service).
    /// A cross-certificate this root signed over another root's key never makes that key compromised.
    /// </summary>
    private async Task<CaCrossCertificate> SignCrossAsync(CertificateAuthorityEntity issuer, CertificateEntity issuerRow, X509Certificate issuerCertificate,
        CertificateAuthorityEntity subject, CertificateEntity subjectRow, X509Certificate subjectCertificate, string subjectKeyId, string issuerKeyId,
        int pathLength, DateTime notAfter, Guid? ceremonyId, string? actor, CancellationToken ct)
    {
        await pqcOnly.EnsureCrossCertificateAsync(issuer, issuerRow, subject, subjectRow, ct);
        var issuerKey = KeyCodec.PublicKeyOf(issuerCertificate);
        var subjectSpki = subjectCertificate.CertificateStructure.SubjectPublicKeyInfo;
        await new CompromisedKeyGuard(db, audit, logger).EnsureNotCompromisedAsync(subjectSpki, "CaCrossCertificate", ct, issuer.Id, issuer.SpaceId);
        var notBefore = Seconds(CertificateValidityUtil.DefaultNotBefore());
        if (notBefore < issuerCertificate.NotBefore.ToUniversalTime())
            notBefore = issuerCertificate.NotBefore.ToUniversalTime();
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(NewSerial());
        generator.SetIssuerDN(issuerCertificate.SubjectDN);
        generator.SetSubjectDN(subjectCertificate.SubjectDN);
        generator.SetNotBefore(notBefore);
        generator.SetNotAfter(notAfter);
        generator.SetSubjectPublicKeyInfo(subjectSpki);

        var issuerUrls = await caServiceUrls.ResolveForCaAsync(issuerRow.CertificateId);
        var rewriteLocators = issuerUrls != null && (issuerUrls.CdpUrls.Count > 0 || issuerUrls.OcspUrls.Count > 0 || issuerUrls.CaIssuerUrls.Count > 0);
        var extensions = subjectCertificate.CertificateStructure.TbsCertificate.Extensions;
        var basicCritical = true;
        foreach (var oid in extensions?.GetExtensionOids() ?? [])
        {
            var extension = extensions!.GetExtension(oid);
            if (oid.Equals(X509Extensions.BasicConstraints))
                basicCritical = extension.IsCritical;
            else if (oid.Equals(X509Extensions.AuthorityKeyIdentifier) || oid.Equals(X509Extensions.PolicyMappings)
                     || oid.Equals(X509Extensions.PolicyConstraints) || oid.Equals(X509Extensions.InhibitAnyPolicy))
                continue;
            else if (oid.Equals(X509Extensions.CrlDistributionPoints) || oid.Equals(X509Extensions.AuthorityInfoAccess))
                continue;
            else
                generator.AddExtension(oid, extension.IsCritical, Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(extension.Value.GetOctets()));
        }
        generator.AddExtension(X509Extensions.BasicConstraints, basicCritical, new BasicConstraints(pathLength));
        generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(issuerKey)));
        if (rewriteLocators)
            CaCreationService.AddCdpAndAiaFromResolved(generator, issuerUrls!);

        var context = SigningContext.ForCa(SignerCaller, SigningPurpose.CaCrossCertification, issuer.Id, issuer.SpaceId) with
        {
            CeremonyId = ceremonyId,
            Issuance = new IssuanceOrigin(
                Answers: new IssuanceAnswers(ModularCA.Journal.AnswersKind.None, ceremonyId?.ToString("D")),
                Belongs: subject.SpaceId is Guid space ? new IssuanceBelongs(Space: space.ToString("D")) : null,
                Protocol: "CaCrossCertification"),
        };
        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(issuerKey));
        var certificate = generator.Generate(new SigningServiceSignatureFactory(signer, new KeyRef(issuerRow.CertificateId), algorithm, context));
        SignatureVerification.VerifyCertificate(certificate, issuerKey);

        var now = DateTime.UtcNow;
        var row = CaCreationService.BuildCaCertEntity(certificate, issuerRow.CertificateId);
        row.CertificateId = Guid.NewGuid();
        row.KeyUsagesJson = subjectRow.KeyUsagesJson;
        row.ExtendedKeyUsagesJson = subjectRow.ExtendedKeyUsagesJson;
        row.SubjectAlternativeNamesJson = subjectRow.SubjectAlternativeNamesJson;
        row.CertProfileId = subjectRow.CertProfileId;
        row.CreatedAt = now;
        // A cross-certificate is not a certificate of the CA's to renew; its end is the plan's.
        row.ExpiryWarningDismissedAt = now;
        row.ExpiryWarningDismissedBy = "Cross-certificate";
        var history = new CaCertificateEntity
        {
            CertificateAuthorityId = subject.Id,
            CertificateId = row.CertificateId,
            KeyId = subjectKeyId,
            SignerKeyId = issuerKeyId,
            IssuerCertificateAuthorityId = issuer.Id,
            Origin = CaCertificateEntity.OriginCrossCertification,
            Kind = CaCertificateEntity.KindCross,
            InChains = false,
            ActivatedAt = now,
            CeremonyId = ceremonyId,
            Actor = actor,
        };
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            db.Certificates.Add(row);
            await db.SaveChangesAsync(ct);
            db.CaCertificates.Add(history);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();
        logger.LogInformation("Root CA '{Subject}' ({SubjectId}) cross-certified by root CA '{Issuer}' ({IssuerId}): certificate {Serial}, path length {PathLength}, valid until {NotAfter:O}.",
            subject.Name, subject.Id, issuer.Name, issuer.Id, row.SerialNumber, pathLength, notAfter);
        return new CaCrossCertificate(history, row);
    }

    // ── List, withdraw, serve ──────────────────────────────────────────────────────────────

    /// <summary>
    /// The cross-certificates root <paramref name="caId"/> takes part in, withdrawn ones included,
    /// newest first: those over its keys (it is the subject, it owns the row) and those its keys
    /// signed (it is the issuer). Empty for a schema without the columns.
    /// </summary>
    public async Task<List<CaCrossCertificate>> ListAsync(Guid caId, CancellationToken ct = default)
    {
        if (!CaKeyRing.CrossIsMapped(db))
            return [];
        var rows = await (from h in db.CaCertificates.AsNoTracking()
                          join c in db.Certificates.AsNoTracking() on h.CertificateId equals c.CertificateId
                          where h.Kind == CaCertificateEntity.KindCross && (h.CertificateAuthorityId == caId || h.IssuerCertificateAuthorityId == caId)
                          orderby h.ActivatedAt descending
                          select new { h, c }).ToListAsync(ct);
        return rows.Select(r => new CaCrossCertificate(r.h, r.c)).ToList();
    }

    /// <summary>
    /// The cross-certificate <paramref name="certificateId"/> root <paramref name="caId"/> takes
    /// part in, as subject or as issuer.
    /// </summary>
    /// <exception cref="ResourceNotFoundException">There is none.</exception>
    public async Task<CaCrossCertificate> GetAsync(Guid caId, Guid certificateId, CancellationToken ct = default)
        => (await ListAsync(caId, ct)).FirstOrDefault(c => c.Row.CertificateId == certificateId)
            ?? throw new ResourceNotFoundException("Cross-certificate", $"CA {caId} takes part in no cross-certificate {certificateId}.", certificateId.ToString());

    /// <summary>
    /// Withdraws cross-certificate <paramref name="certificateId"/>, which root
    /// <paramref name="caId"/> takes part in as subject or issuer (section 5.3): it is revoked
    /// (cessation of operation) unless it already was for good, judged under its row lock
    /// (<see cref="CertificateRowLock"/>), an on-hold one revoked for good with the hold's date as
    /// its invalidity date; marked
    /// withdrawn, so it is in no bundle and no chain and is not served by its serial; and the CRL
    /// of the key that signed it is generated when that key signs CRLs (active or
    /// revocation-only). Nothing else is revoked with it.
    /// </summary>
    /// <returns>The cross-certificate, withdrawn, and what of the after-step did not finish.</returns>
    /// <exception cref="ResourceNotFoundException">There is no such cross-certificate.</exception>
    /// <exception cref="ResourceConflictException">It is already withdrawn (<see cref="ErrorCodes.CaCrossCertificateState"/>).</exception>
    public async Task<(CaCrossCertificate Cross, IReadOnlyList<string> Incomplete)> WithdrawAsync(Guid caId, Guid certificateId, string? actor, CancellationToken ct = default)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Withdrawing a cross-certificate");
        var found = await GetAsync(caId, certificateId, ct);
        if (found.History.WithdrawnAt != null)
            throw new ResourceConflictException($"Cross-certificate {found.Row.SerialNumber} was withdrawn at {found.History.WithdrawnAt:O}; there is nothing more to withdraw.",
                ErrorCodes.CaCrossCertificateState);
        var now = DateTime.UtcNow;
        CaCertificateEntity history;
        CertificateEntity row;
        await using (var tx = await CertificateRowLock.BeginAsync(db, ct))
        {
            history = await db.CaCertificates.FirstAsync(h => h.Id == found.History.Id, ct);
            row = await db.Certificates.FirstAsync(c => c.CertificateId == certificateId, ct);
            await CertificateRowLock.LockAsync(db, [row], ct);
            history.WithdrawnAt = now;
            history.SupersededAt ??= now;
            history.InChains = false;
            if (!RevocationStatus.IsPermanentlyRevoked(row.Revoked, row.RevocationReason))
            {
                if (RevocationStatus.IsOnHold(row.Revoked, row.RevocationReason) && row.InvalidityDate == null)
                    row.InvalidityDate = row.RevocationDate;
                row.Revoked = true;
                row.RevocationDate = now;
                row.RevocationReason = nameof(RevocationReason.CessationOfOperation);
            }
            await db.SaveChangesAsync(ct);
            if (tx != null)
                await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();
        logger.LogWarning("Cross-certificate {Serial} of CA {SubjectId} by CA {IssuerId} withdrawn by {Actor}.",
            row.SerialNumber, history.CertificateAuthorityId, history.IssuerCertificateAuthorityId, actor);

        var incomplete = new List<string>();
        if (await CaKeyRing.CrossCrlHeadAsync(db, history, row.IssuerCertificateId, ct) is Guid head)
        {
            try
            {
                await crlService.GenerateCrlAsync(head, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "The CRL listing withdrawn cross-certificate {Serial} could not be generated; the scheduler generates the next one.", row.SerialNumber);
                incomplete.Add($"The CRL of the root that signed the cross-certificate was not generated: {ex.Message}");
            }
            db.ChangeTracker.Clear();
        }
        return (await GetAsync(caId, certificateId, ct), incomplete);
    }

    /// <summary>
    /// Whether the chains served under the subject root carry cross-certificate
    /// <paramref name="certificateId"/> as their bridge to the issuing root (off when issued). One
    /// bridge is served per root, the operator's pick: turning one on turns off the subject root's
    /// other cross-certificates and the re-key link of its key generations
    /// (<see cref="CaKeyGenerationEntity.LinkInChains"/>). It stays in EST <c>cacerts</c> and
    /// served by its serial either way.
    /// </summary>
    /// <exception cref="ResourceNotFoundException">Root <paramref name="caId"/> is not the subject of such a cross-certificate.</exception>
    /// <exception cref="ResourceConflictException">Turning on a withdrawn one (<see cref="ErrorCodes.CaCrossCertificateState"/>).</exception>
    public async Task<CaCrossCertificate> SetInChainsAsync(Guid caId, Guid certificateId, bool inChains, CancellationToken ct = default)
    {
        ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, "Changing where a cross-certificate is served");
        var found = await GetAsync(caId, certificateId, ct);
        if (found.History.CertificateAuthorityId != caId)
            throw new ResourceNotFoundException("Cross-certificate",
                $"CA {caId} signed cross-certificate {certificateId}; whether it is in chains is set on the root it certifies.", certificateId.ToString());
        if (inChains && found.History.WithdrawnAt != null)
            throw new ResourceConflictException($"Cross-certificate {found.Row.SerialNumber} is withdrawn and is served nowhere.", ErrorCodes.CaCrossCertificateState);
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            if (inChains)
            {
                foreach (var other in await db.CaCertificates.Where(h => h.CertificateAuthorityId == caId && h.Kind == CaCertificateEntity.KindCross && h.InChains).ToListAsync(ct))
                    other.InChains = false;
                if (CaKeyRing.IsMapped(db))
                    foreach (var generation in await db.CaKeyGenerations.Where(g => g.CertificateAuthorityId == caId && g.LinkInChains).ToListAsync(ct))
                        generation.LinkInChains = false;
            }
            var history = await db.CaCertificates.FirstAsync(h => h.Id == found.History.Id, ct);
            history.InChains = inChains;
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        db.ChangeTracker.Clear();
        return await GetAsync(caId, certificateId, ct);
    }

    /// <summary>A random positive serial of 128 bits.</summary>
    private static BigInteger NewSerial()
    {
        var serialBytes = new byte[17];
        System.Security.Cryptography.RandomNumberGenerator.Fill(serialBytes.AsSpan(1));
        return new BigInteger(1, serialBytes);
    }

    /// <summary>A certificate row, parsed: its DER when stored, else its PEM.</summary>
    private static X509Certificate Parse(CertificateEntity row)
        => row.RawCertificate is { Length: > 0 } ? new X509Certificate(row.RawCertificate) : CertificateUtil.ParseFromPem(row.Pem);

    /// <summary>The instant without its fraction of a second: a certificate's validity carries none.</summary>
    private static DateTime Seconds(DateTime value)
    {
        var utc = value.ToUniversalTime();
        return new DateTime(utc.Ticks - (utc.Ticks % TimeSpan.TicksPerSecond), DateTimeKind.Utc);
    }
}
