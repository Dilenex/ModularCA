using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.PqcOnly;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services.PqcOnly;

/// <summary>
/// What turning PQC Only mode on for a scope does to what already exists there
/// (<c>docs/plans/pqc-only-design.md</c>, section 4): the preview an administrator reads and
/// acknowledges before the switch. It changes nothing.
/// <para>
/// The scope of the instance's preview is every CA of the instance and of every space not already
/// in the mode on its own; a space's preview is its own CAs. In scope it lists: CAs with a
/// classical key, each with its OCSP responder's expiry (not renewed, decision D5); post-quantum
/// CAs with a classical CA above them; profiles left with no post-quantum key; enabled protocols
/// and what the mode does to them; pending requests and open CA-creation ceremonies the mode will
/// refuse; automatic renewals due within 90 days that will fail; for the instance, SSH CA keys
/// (decision D7); and the console's TLS certificate, the one exception (decision D4), which needs no
/// acknowledgment.
/// </para>
/// </summary>
/// <param name="db">The database context.</param>
/// <param name="policies">The policy resolver; null for one over <paramref name="db"/>.</param>
/// <param name="config">The configuration in force, for automatic renewal; null reads it as off.</param>
public sealed class PqcOnlyImpactService(ModularCADbContext db, IEffectivePolicyResolver? policies = null, SystemConfig? config = null)
{
    private readonly IEffectivePolicyResolver _policies = policies ?? new EffectivePolicyResolver(db);

    /// <summary>How far ahead a due automatic renewal is listed.</summary>
    public const int RenewalHorizonDays = 90;

    private const string SystemSigningCaLabel = "system-signing-ca";

    /// <summary>
    /// The impact of turning PQC Only on for <paramref name="spaceId"/>, or for the instance when it
    /// is null. Its <see cref="PqcOnlyImpact.Reasons"/> are the codes a turn-on request must
    /// acknowledge; none when the scope is already in the mode.
    /// </summary>
    /// <param name="spaceId">The space, or null for the instance.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="ResourceNotFoundException">No live space has the id.</exception>
    public async Task<PqcOnlyImpact> PreviewAsync(Guid? spaceId, CancellationToken ct = default)
    {
        var policy = await _policies.ResolveAsync(spaceId, ct);
        if (!policy.Found)
            throw new ResourceNotFoundException("Space", $"Space {spaceId} was not found.", spaceId?.ToString());

        // The spaces already in the mode on their own are left out of the instance's preview: the
        // instance's switch changes nothing for them.
        var spacesInModeAlready = spaceId == null
            ? (await db.Spaces.AsNoTracking().Where(s => !s.IsDeleted && s.PqcOnlySince != null).Select(s => s.Id).ToListAsync(ct)).ToHashSet()
            : [];
        bool InScope(Guid? caSpaceId) => spaceId == null
            ? caSpaceId is not Guid id || !spacesInModeAlready.Contains(id)
            : caSpaceId == spaceId;

        var impact = new PqcOnlyImpact
        {
            SpaceId = spaceId,
            Scope = spaceId == null ? EffectivePolicy.InstanceScope : policy.Scope,
            AlreadyInMode = policy.IsPqcOnly,
            AutoRenewalEnabled = config?.AutoRenewal?.Enabled == true,
        };

        var cas = (await db.CertificateAuthorities.AsNoTracking()
                .Include(c => c.Certificate)
                .Where(c => !c.IsDeleted && !c.IsSshCa && c.Certificate != null)
                .ToListAsync(ct))
            .Where(c => !string.Equals(c.Label, SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase) && InScope(c.SpaceId))
            .OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var history = await db.CaCertificates.AsNoTracking()
            .Select(h => new { h.CertificateAuthorityId, h.CertificateId })
            .ToListAsync(ct);
        var certificateIdsOf = cas.ToDictionary(c => c.Id, c => history.Where(h => h.CertificateAuthorityId == c.Id).Select(h => h.CertificateId)
            .Append(c.CertificateId!.Value).ToHashSet());
        var caByCertificate = new Dictionary<Guid, CertificateAuthorityEntity>();
        foreach (var ca in cas)
            foreach (var certificateId in certificateIdsOf[ca.Id])
                caByCertificate[certificateId] = ca;

        var guard = new PqcOnlyGuard(db, _policies);
        var now = DateTime.UtcNow;
        var stopped = new HashSet<Guid>();
        foreach (var ca in cas)
        {
            var postQuantum = KeyOf(ca.Certificate!, out var key);
            PqcOnlyChainFinding? chain = null;
            if (postQuantum && (chain = await guard.ChainFindingAsync(ca.Certificate!, ct)) == null)
                continue;
            stopped.Add(ca.Id);
            var row = new PqcOnlyCaImpact
            {
                CaId = ca.Id,
                Name = ca.Name,
                SpaceId = ca.SpaceId,
                Key = key,
                IsEnabled = ca.IsEnabled,
                NotAfter = ca.Certificate!.NotAfter,
                ClassicalAbove = chain?.Certificate.SubjectDN,
            };
            if (ca.OcspResponderCertificateId is Guid responder)
                row.OcspResponderNotAfter = await db.Certificates.AsNoTracking()
                    .Where(c => c.CertificateId == responder).Select(c => (DateTime?)c.NotAfter).FirstOrDefaultAsync(ct);
            var issuedFrom = certificateIdsOf[ca.Id];
            row.LiveCertificates = await db.Certificates.AsNoTracking()
                .CountAsync(c => c.IssuerCertificateId != null && issuedFrom.Contains(c.IssuerCertificateId.Value)
                    && !issuedFrom.Contains(c.CertificateId) && !c.Revoked && c.NotAfter > now, ct);
            (postQuantum ? impact.ClassicalChainCas : impact.ClassicalCas).Add(row);
        }
        impact.ClassicalCaCount = impact.ClassicalCas.Count;
        impact.ClassicalChainCaCount = impact.ClassicalChainCas.Count;
        impact.ClassicalCas = Capped(impact.ClassicalCas);
        impact.ClassicalChainCas = Capped(impact.ClassicalChainCas);

        var working = cas.Where(c => !stopped.Contains(c.Id)).ToList();
        await AddProfilesAsync(impact, spaceId, working, InScope, ct);
        await AddProtocolsAsync(impact, cas, stopped, ct);
        await AddPendingRequestsAsync(impact, caByCertificate, stopped, ct);
        await AddCeremoniesAsync(impact, guard, InScope, ct);
        if (impact.AutoRenewalEnabled)
            await AddAutoRenewalsAsync(impact, caByCertificate, stopped, now, ct);
        if (spaceId == null)
            impact.SshCas = await db.SshCaKeys.AsNoTracking()
                .Where(k => !k.CertificateAuthority.IsDeleted)
                .OrderBy(k => k.Name)
                .Select(k => new PqcOnlySshImpact { SshCaKeyId = k.Id, Name = k.Name, KeyType = k.KeyType, IsEnabled = k.IsEnabled })
                .ToListAsync(ct);
        impact.ConsoleCertificate = await ConsoleCertificateAsync(spaceId, caByCertificate, ct);

        if (!impact.AlreadyInMode)
        {
            void Need(string code, int count) { if (count > 0) impact.Reasons.Add(code); }
            Need(PqcOnlyImpactReasons.ClassicalCas, impact.ClassicalCaCount);
            Need(PqcOnlyImpactReasons.ClassicalChainCas, impact.ClassicalChainCaCount);
            Need(PqcOnlyImpactReasons.ProfilesWithoutKey, impact.ProfileCount);
            Need(PqcOnlyImpactReasons.ProtocolsRefuseClassical, impact.ProtocolCount);
            Need(PqcOnlyImpactReasons.PendingRequests, impact.PendingRequestCount);
            Need(PqcOnlyImpactReasons.CaCeremonies, impact.CeremonyCount);
            Need(PqcOnlyImpactReasons.AutoRenewals, impact.AutoRenewalCount);
            Need(PqcOnlyImpactReasons.SshCas, impact.SshCas.Count);
        }
        return impact;
    }

    /// <summary>
    /// The reason codes of <paramref name="impact"/> that <paramref name="acknowledged"/> does not
    /// name, in the preview's order; empty when every one is acknowledged.
    /// </summary>
    /// <param name="impact">The preview.</param>
    /// <param name="acknowledged">The codes the request names, in any case.</param>
    public static IReadOnlyList<string> Unacknowledged(PqcOnlyImpact impact, IEnumerable<string>? acknowledged)
    {
        var named = new HashSet<string>((acknowledged ?? []).Select(a => a.Trim()), StringComparer.OrdinalIgnoreCase);
        return impact.Reasons.Where(r => !named.Contains(r)).ToList();
    }

    /// <summary>
    /// Profiles whose key list names algorithms but no post-quantum one, so nothing can be issued
    /// under them in the mode. Signing profiles of the working CAs; certificate profiles owned by the
    /// scope (bound to a working CA of it, or to it with no CA) and, for a space, the instance-wide
    /// certificate profiles its working CAs' signing profiles allow. Profiles of a CA that stops
    /// anyway are not listed, nor the console's Web TLS profile, the one exception.
    /// </summary>
    private async Task AddProfilesAsync(PqcOnlyImpact impact, Guid? spaceId, List<CertificateAuthorityEntity> working,
        Func<Guid?, bool> inScope, CancellationToken ct)
    {
        var workingCertificates = working.Select(c => c.CertificateId!.Value).ToHashSet();
        var signing = await db.SigningProfiles.AsNoTracking()
            .Where(p => p.IssuerId != null && workingCertificates.Contains(p.IssuerId.Value))
            .ToListAsync(ct);
        var found = new List<PqcOnlyProfileImpact>();
        foreach (var profile in signing.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
            if (NoPostQuantumKey(profile.AllowedAlgorithms) is { } listed)
                found.Add(new PqcOnlyProfileImpact { ProfileId = profile.Id, Name = profile.Name, Kind = "signing", KeyAlgorithms = listed });

        var workingCas = working.Select(c => c.Id).ToHashSet();
        var signingIds = signing.Select(p => p.Id).ToHashSet();
        var linked = (await db.AllowedCertProfileSigningProfiles.AsNoTracking()
            .Where(l => signingIds.Contains(l.SigningProfileId))
            .Select(l => l.CertProfileId)
            .ToListAsync(ct)).ToHashSet();
        var certificateProfiles = await db.CertProfiles.AsNoTracking()
            .Where(p => p.Name != SystemCertProfiles.WebTls)
            .ToListAsync(ct);
        foreach (var profile in certificateProfiles.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
        {
            var used = profile.CertificateAuthorityId is Guid boundTo
                ? workingCas.Contains(boundTo)
                : spaceId == null
                    ? inScope(profile.SpaceId)
                    : profile.SpaceId == spaceId || (profile.SpaceId == null && linked.Contains(profile.Id));
            if (used && NoPostQuantumKey(profile.AllowedKeyAlgorithms) is { } listed)
                found.Add(new PqcOnlyProfileImpact { ProfileId = profile.Id, Name = profile.Name, Kind = "certificate", KeyAlgorithms = listed });
        }
        impact.ProfileCount = found.Count;
        impact.Profiles = Capped(found);
    }

    /// <summary>The listed key algorithms when the list names some and none is post-quantum; null otherwise.</summary>
    private static List<string>? NoPostQuantumKey(string? stored)
    {
        var listed = ProfileConstraintReader.ReadList(stored);
        return listed.Count > 0 && PqcOnlyPolicy.Narrow(listed).Count == 0 ? listed : null;
    }

    /// <summary>Every enabled protocol of a CA in scope, OCSP aside (it issues nothing), with what the mode does to it.</summary>
    private async Task AddProtocolsAsync(PqcOnlyImpact impact, List<CertificateAuthorityEntity> cas, HashSet<Guid> stopped, CancellationToken ct)
    {
        var byId = cas.ToDictionary(c => c.Id);
        var ids = byId.Keys.ToList();
        var rows = await db.CaProtocolConfigs.AsNoTracking()
            .Where(p => p.IsEnabled && p.Protocol != "OCSP" && ids.Contains(p.CaId))
            .ToListAsync(ct);
        var found = rows
            .OrderBy(r => byId[r.CaId].Name, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Protocol, StringComparer.Ordinal)
            .Select(r => new PqcOnlyProtocolImpact
            {
                CaId = r.CaId,
                CaName = byId[r.CaId].Name,
                Protocol = r.Protocol,
                Effect = ProtocolEffect(r.Protocol, stopped.Contains(r.CaId)),
            })
            .ToList();
        impact.ProtocolCount = found.Count;
        impact.Protocols = Capped(found);
    }

    /// <summary>What the mode does to the requests of <paramref name="protocol"/> on a CA, as a sentence.</summary>
    /// <param name="protocol">The protocol.</param>
    /// <param name="caStops">Whether the CA's key or a CA above it is classical.</param>
    public static string ProtocolEffect(string protocol, bool caStops)
    {
        var name = protocol.Trim().ToUpperInvariant();
        if (caStops)
            return $"The CA's key or a CA above it is classical, so every {name} request is refused.";
        return name switch
        {
            "SCEP" => "Every SCEP request is refused: SCEP enrolls RSA keys only.",
            "MSAE" => "Windows clients that enroll with RSA or ECDSA keys are refused; only a template that asks for a post-quantum key can enroll.",
            _ => $"{name} requests with RSA, ECDSA or EdDSA keys are refused; requests with post-quantum keys are still issued.",
        };
    }

    /// <summary>Requests not yet issued (pending or approved) under a CA in scope whose key is classical or whose CA stops.</summary>
    private async Task AddPendingRequestsAsync(PqcOnlyImpact impact, Dictionary<Guid, CertificateAuthorityEntity> caByCertificate,
        HashSet<Guid> stopped, CancellationToken ct)
    {
        var issuers = caByCertificate.Keys.ToList();
        var rows = await (from r in db.CertificateRequests.AsNoTracking()
                          join p in db.SigningProfiles.AsNoTracking() on r.SigningProfileId equals p.Id
                          where (r.Status == "Pending" || r.Status == "Approved") && r.IssuedCertificateId == null
                              && p.IssuerId != null && issuers.Contains(p.IssuerId.Value)
                          orderby r.SubmittedAt
                          select new { r.Id, r.Subject, r.KeyAlgorithm, IssuerId = p.IssuerId!.Value })
            .ToListAsync(ct);
        var found = rows
            .Where(r => !PqcOnlyPolicy.IsPostQuantum(r.KeyAlgorithm) || stopped.Contains(caByCertificate[r.IssuerId].Id))
            .Select(r => new PqcOnlyRequestImpact
            {
                RequestId = r.Id,
                Subject = r.Subject ?? string.Empty,
                KeyAlgorithm = r.KeyAlgorithm,
                CaName = caByCertificate[r.IssuerId].Name,
            })
            .ToList();
        impact.PendingRequestCount = found.Count;
        impact.PendingRequests = Capped(found);
    }

    /// <summary>
    /// Open (pending or approved) root and intermediate creation ceremonies whose new CA or parent is
    /// in scope and whose key is not one a CA may have in the mode, or whose parent's chain is classical.
    /// </summary>
    private async Task AddCeremoniesAsync(PqcOnlyImpact impact, PqcOnlyGuard guard, Func<Guid?, bool> inScope, CancellationToken ct)
    {
        var open = await db.KeyCeremonies.AsNoTracking()
            .Where(k => (k.Status == "Pending" || k.Status == "Approved")
                && (k.OperationType == "CreateRootCA" || k.OperationType == "CreateIntermediateCA"))
            .OrderBy(k => k.CreatedAt)
            .ToListAsync(ct);
        var found = new List<PqcOnlyCeremonyImpact>();
        foreach (var ceremony in open)
        {
            KeyCeremonyParameters? parameters;
            try
            {
                parameters = CeremonyParametersJson.Read<KeyCeremonyParameters>(ceremony.ParametersJson);
            }
            catch (System.Text.Json.JsonException)
            {
                continue;
            }
            if (parameters == null)
                continue;
            CertificateAuthorityEntity? parent = null;
            if (ceremony.OperationType == "CreateIntermediateCA" && parameters.ParentCaId is Guid parentId)
                parent = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate)
                    .FirstOrDefaultAsync(c => c.Id == parentId, ct);
            if (!inScope(parameters.SpaceId) && (parent == null || !inScope(parent.SpaceId)))
                continue;
            string? reason = null;
            if (!PqcOnlyPolicy.AdmitsCaKey(parameters.KeyAlgorithm))
                reason = $"Its key algorithm {parameters.KeyAlgorithm} is not post-quantum, so the CA is not created.";
            else if (parent?.Certificate != null && await guard.ChainFindingAsync(parent.Certificate, ct) != null)
                reason = $"Its parent CA '{parent.Name}' or a CA above it has a classical key, so the CA is not created.";
            if (reason == null)
                continue;
            found.Add(new PqcOnlyCeremonyImpact
            {
                CeremonyId = ceremony.Id,
                OperationType = ceremony.OperationType,
                Status = ceremony.Status,
                SubjectCn = parameters.SubjectCN,
                KeyAlgorithm = parameters.KeyAlgorithm,
                Reason = reason,
            });
        }
        impact.CeremonyCount = found.Count;
        impact.Ceremonies = Capped(found);
    }

    /// <summary>
    /// Certificates the automatic renewal job will reach within <see cref="RenewalHorizonDays"/> days
    /// (unrevoked, not retired, not a CA, expiring within the horizon plus the renewal window) whose
    /// renewal the mode refuses: their CA stops, or their key is classical.
    /// </summary>
    private async Task AddAutoRenewalsAsync(PqcOnlyImpact impact, Dictionary<Guid, CertificateAuthorityEntity> caByCertificate,
        HashSet<Guid> stopped, DateTime now, CancellationToken ct)
    {
        var horizon = now.AddDays(RenewalHorizonDays + Math.Max(0, config!.AutoRenewal.RenewDaysBeforeExpiry));
        var issuers = caByCertificate.Keys.ToList();
        var due = await db.Certificates.AsNoTracking()
            .Where(c => !c.Revoked && c.RetiredAt == null && !c.IsCA && c.NotAfter > now && c.NotAfter <= horizon
                && c.IssuerCertificateId != null && issuers.Contains(c.IssuerCertificateId.Value))
            .OrderBy(c => c.NotAfter)
            .ToListAsync(ct);
        var found = new List<PqcOnlyRenewalImpact>();
        foreach (var certificate in due)
        {
            var ca = caByCertificate[certificate.IssuerCertificateId!.Value];
            string? reason = stopped.Contains(ca.Id)
                ? "Its CA's key or a CA above it is classical, so the CA renews nothing."
                : !KeyOf(certificate, out var key) ? $"Its key ({key}) is not post-quantum, so the renewal is refused." : null;
            if (reason == null)
                continue;
            found.Add(new PqcOnlyRenewalImpact
            {
                CertificateId = certificate.CertificateId,
                SerialNumber = certificate.SerialNumber,
                Subject = certificate.SubjectDN,
                NotAfter = certificate.NotAfter,
                CaName = ca.Name,
                Reason = reason,
            });
        }
        impact.AutoRenewalCount = found.Count;
        impact.AutoRenewals = Capped(found);
    }

    /// <summary>
    /// The console's current TLS certificate (the newest unrevoked certificate under the Web TLS
    /// profile) when a CA in scope issued it; for the instance, wherever it came from.
    /// </summary>
    private async Task<PqcOnlyConsoleCertificate?> ConsoleCertificateAsync(Guid? spaceId,
        Dictionary<Guid, CertificateAuthorityEntity> caByCertificate, CancellationToken ct)
    {
        var current = await db.Certificates.AsNoTracking()
            .Where(c => !c.IsCA && !c.Revoked && c.CertProfile != null && c.CertProfile.Name == SystemCertProfiles.WebTls)
            .OrderByDescending(c => c.NotBefore)
            .FirstOrDefaultAsync(ct);
        if (current == null)
            return null;
        CertificateAuthorityEntity? issuer = null;
        if (current.IssuerCertificateId is Guid issuerId)
            caByCertificate.TryGetValue(issuerId, out issuer);
        if (spaceId != null && issuer == null)
            return null;
        KeyOf(current, out var key);
        return new PqcOnlyConsoleCertificate
        {
            CertificateId = current.CertificateId,
            SerialNumber = current.SerialNumber,
            Subject = current.SubjectDN,
            Key = key,
            CaName = issuer?.Name,
            NotAfter = current.NotAfter,
        };
    }

    /// <summary>Whether the key of the certificate a row holds is post-quantum; <paramref name="description"/> names it.</summary>
    private static bool KeyOf(CertificateEntity row, out string description)
    {
        try
        {
            var certificate = row.RawCertificate is { Length: > 0 } raw ? new X509Certificate(raw) : CertificateUtil.ParseFromPem(row.Pem);
            var key = KeyCodec.PublicKeyOf(certificate);
            description = AlgorithmFamily.Describe(key);
            return PqcOnlyPolicy.IsPostQuantum(key);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            description = "a certificate that could not be read";
            return false;
        }
    }

    private static List<T> Capped<T>(List<T> items) => items.Count > PqcOnlyImpact.ItemLimit ? items.Take(PqcOnlyImpact.ItemLimit).ToList() : items;
}
