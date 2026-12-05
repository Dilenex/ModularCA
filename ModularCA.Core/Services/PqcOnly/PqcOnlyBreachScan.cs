using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services.PqcOnly;

/// <summary>Why a certificate breaks the PQC Only guarantee, as <see cref="PqcOnlyBreach.Reason"/> names it.</summary>
public static class PqcOnlyBreachReasons
{
    /// <summary>The certificate's own key is not post-quantum.</summary>
    public const string SubjectKey = "subjectKey";

    /// <summary>The certificate is signed with an algorithm that is not post-quantum.</summary>
    public const string Signature = "signature";

    /// <summary>A certificate on its recorded issuer path has a key that is not post-quantum, or is signed with one.</summary>
    public const string Path = "path";

    /// <summary>Its recorded issuer path does not end at a root.</summary>
    public const string PathUnreadable = "pathUnreadable";

    /// <summary>The certificate itself could not be read.</summary>
    public const string Unreadable = "unreadable";
}

/// <summary>
/// One certificate that breaks the PQC Only guarantee (<c>docs/plans/pqc-only-design.md</c>,
/// section 1): in a scope in the mode, issued at or after that scope's start, and not
/// post-quantum along its recorded path.
/// </summary>
/// <param name="CertificateId">The certificate's row.</param>
/// <param name="SerialNumber">Its serial number.</param>
/// <param name="Subject">Its subject.</param>
/// <param name="IsCa">Whether it is a CA certificate.</param>
/// <param name="SpaceId">The scope it breaks: a space, or null for the instance.</param>
/// <param name="Scope">That scope's name, as a sentence names it.</param>
/// <param name="Since">When that scope's current period in the mode began.</param>
/// <param name="IssuedAt">When it was issued, as the scan reads it (<see cref="PqcOnlyBreachScan"/>).</param>
/// <param name="Reason">One of <see cref="PqcOnlyBreachReasons"/>.</param>
/// <param name="Detail">One sentence that says what was found.</param>
public sealed record PqcOnlyBreach(
    Guid CertificateId, string SerialNumber, string Subject, bool IsCa, Guid? SpaceId, string Scope, DateTime Since, DateTime IssuedAt,
    string Reason, string Detail);

/// <summary>
/// The check that proves the PQC Only guarantee: finds every certificate that breaks it. It is
/// the compliance finding <see cref="FindingType"/> and the property the guarantee tests hold.
/// <para>
/// The rule. A certificate is in scope S when its recorded issuer (<c>IssuerCertificateId</c>) is
/// a certificate of a CA of S, or it is itself a certificate of a CA of S (a CA's current
/// certificate or one in its history); a row that records no issuer is placed by its issuer name
/// and a signature that verifies under the key of a CA certificate of a scope in the mode. It is
/// a breach when S is in the mode, it was issued at or after S's start, and any of these holds:
/// its own key is not post-quantum; it is signed with an algorithm that is not post-quantum; a
/// certificate on its recorded path to the root has a key that is not post-quantum or is signed
/// with one; the path does not end at a root; or it cannot be read. Every key and algorithm is
/// read from the certificates themselves (<see cref="PqcOnlyPolicy"/>); no column that records an
/// algorithm is read.
/// </para>
/// <para>
/// What it does trust from the rows: the issuer link and the CA rows (which CA owns a
/// certificate, its space, its label), the scopes' starts, and when a row was issued: its
/// <c>CreatedAt</c>, or for a certificate adopted from outside its own notBefore. A certificate's
/// notBefore is not the issuance time otherwise: a requester may ask for an earlier one.
/// </para>
/// <para>
/// Outside the rule, by decision: the system signing CA, its certificates and anything it signs
/// (D6, recognized by its label on an instance CA); and the console's Web TLS certificate (D4),
/// recognized by <see cref="PqcOnlyPolicy.IsWebTlsCertificate"/> over the request row that names
/// the certificate as issued: an infrastructure request under the Web TLS certificate profile,
/// with an RSA or ECDSA key read from the certificate. What could hide there: any certificate
/// issued from such a request row with such a key, whoever wrote the row.
/// </para>
/// <para>
/// Cost. Four small queries read the scopes, the CAs and their history; one reads the
/// certificates that the records place in a scope in the mode and that were created since the
/// earliest start (or record no issuer, or were adopted); one reads the request rows of those
/// whose key is classical. Each of those certificates is parsed once, and each distinct issuer's
/// path is walked once. Nothing is read when no scope is in the mode.
/// </para>
/// </summary>
/// <param name="db">The database context.</param>
public sealed class PqcOnlyBreachScan(ModularCADbContext db)
{
    /// <summary>The compliance finding type for a breach.</summary>
    public const string FindingType = "PqcOnlyBreach";

    private const string SystemSigningCaLabel = "system-signing-ca";

    /// <summary>A CA of a scope in the mode, as the scan places certificates.</summary>
    private sealed record ScopedCa(Guid CaId, string CaName, Guid? SpaceId, string Scope, DateTime Since);

    /// <summary>What the scan knows of the scopes in the mode and the CA certificates in them.</summary>
    private sealed class ModeMap
    {
        public Dictionary<Guid, ScopedCa> ByCertificate { get; } = new();
        public DateTime? Earliest { get; set; }
        public bool IsEmpty => ByCertificate.Count == 0;
    }

    /// <summary>
    /// The breaches among every certificate the records place in a scope in the mode: all of them
    /// with <paramref name="liveOnly"/> false, the unrevoked and unexpired ones otherwise.
    /// </summary>
    /// <param name="liveOnly">Whether to leave out revoked and expired certificates.</param>
    /// <param name="now">The time that decides "expired"; the system clock when null.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<IReadOnlyList<PqcOnlyBreach>> ScanAsync(bool liveOnly = false, DateTime? now = null, CancellationToken ct = default)
    {
        var map = await LoadAsync(ct);
        if (map.IsEmpty)
            return [];
        var inMode = map.ByCertificate.Keys.ToList();
        var earliest = map.Earliest!.Value;
        var query = db.Certificates.AsNoTracking()
            .Where(c => c.CreatedAt >= earliest || c.AdoptedAt != null)
            .Where(c => c.IssuerCertificateId == null || inMode.Contains(c.IssuerCertificateId.Value) || inMode.Contains(c.CertificateId));
        if (liveOnly)
        {
            var at = now ?? DateTime.UtcNow;
            query = query.Where(c => !c.Revoked && c.NotAfter > at);
        }
        return await JudgeAsync(map, await query.ToListAsync(ct), ct);
    }

    /// <summary>
    /// The breaches among <paramref name="certificates"/>, rows already read by the caller (the
    /// compliance scan reads every live one): the same rule as <see cref="ScanAsync"/>.
    /// </summary>
    /// <param name="certificates">The rows to judge; those outside every scope in the mode are passed over.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<IReadOnlyList<PqcOnlyBreach>> JudgeAsync(IEnumerable<CertificateEntity> certificates, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        var map = await LoadAsync(ct);
        return map.IsEmpty ? [] : await JudgeAsync(map, certificates, ct);
    }

    /// <summary>
    /// The scopes in the mode and the CA certificates in them. A space's start is merged with the
    /// instance's as <see cref="EffectivePolicy.ForSpace"/> merges it; a soft-deleted space keeps
    /// the start its row holds, and a CA whose space has no row at all is held to the mode from the
    /// earliest time, as the resolver fails closed. SSH CAs and the system signing CA are left out.
    /// </summary>
    private async Task<ModeMap> LoadAsync(CancellationToken ct)
    {
        var map = new ModeMap();
        var instanceSince = await db.SecurityPolicies.AsNoTracking().Select(p => p.PqcOnlySince).FirstOrDefaultAsync(ct);
        var spaces = await db.Spaces.IgnoreQueryFilters().AsNoTracking().ToDictionaryAsync(s => s.Id, ct);
        if (instanceSince == null && spaces.Values.All(s => s.PqcOnlySince == null))
            return map;

        var cas = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(c => !c.IsSshCa)
            .Select(c => new { c.Id, c.Name, c.SpaceId, c.CertificateId, c.Label })
            .ToListAsync(ct);
        var history = await db.CaCertificates.AsNoTracking()
            .Select(h => new { h.CertificateAuthorityId, h.CertificateId })
            .ToListAsync(ct);
        var historyOf = history.ToLookup(h => h.CertificateAuthorityId, h => h.CertificateId);

        foreach (var ca in cas)
        {
            if (ca.SpaceId == null && string.Equals(ca.Label, SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase))
                continue;
            DateTime? since;
            string scope;
            if (ca.SpaceId is not Guid spaceId)
                (since, scope) = (instanceSince, "the instance");
            else if (spaces.TryGetValue(spaceId, out var space))
                (since, scope) = (EffectivePolicy.ForSpace(space, instanceSince).PqcOnlySince, $"space '{space.Name}'");
            else
                (since, scope) = (DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc), $"space {spaceId}");
            if (since is not DateTime start)
                continue;
            var scoped = new ScopedCa(ca.Id, ca.Name, ca.SpaceId, scope, start);
            foreach (var certificateId in historyOf[ca.Id])
                map.ByCertificate[certificateId] = scoped;
            if (ca.CertificateId is Guid current)
                map.ByCertificate[current] = scoped;
            if (map.Earliest == null || start < map.Earliest)
                map.Earliest = start;
        }
        return map;
    }

    private async Task<IReadOnlyList<PqcOnlyBreach>> JudgeAsync(ModeMap map, IEnumerable<CertificateEntity> certificates, CancellationToken ct)
    {
        var found = new List<(CertificateEntity Row, ScopedCa Scope, DateTime IssuedAt, string Reason, string Detail, AsymmetricKeyParameter? Key)>();
        var paths = new Dictionary<Guid, (string Reason, string Detail)?>();
        Dictionary<Guid, X509Certificate>? inModeCaCertificates = null;

        foreach (var row in certificates)
        {
            ct.ThrowIfCancellationRequested();
            var certificate = Parse(row);
            var issuerId = row.IssuerCertificateId is Guid linked && linked != row.CertificateId ? linked : (Guid?)null;
            var scopes = new List<ScopedCa>();
            if (map.ByCertificate.TryGetValue(row.CertificateId, out var own))
                scopes.Add(own);
            if (issuerId is Guid recorded && map.ByCertificate.TryGetValue(recorded, out var byIssuer))
                scopes.Add(byIssuer);
            if (row.IssuerCertificateId == null && own == null && certificate != null && !SelfIssued(certificate))
            {
                inModeCaCertificates ??= await LoadCaCertificatesAsync(map, ct);
                if (IssuerBySignature(certificate, inModeCaCertificates) is Guid verified)
                {
                    issuerId = verified;
                    scopes.Add(map.ByCertificate[verified]);
                }
            }
            if (scopes.Count == 0)
                continue;
            var scope = scopes.MinBy(s => s.Since)!;
            var issuedAt = row.AdoptedAt != null && certificate != null ? certificate.NotBefore.ToUniversalTime() : AsUtc(row.CreatedAt);
            if (issuedAt < scope.Since)
                continue;

            if (certificate == null)
            {
                found.Add((row, scope, issuedAt, PqcOnlyBreachReasons.Unreadable, "the certificate could not be read, so nothing shows it is post-quantum", null));
                continue;
            }
            var key = KeyOf(certificate);
            if (!PqcOnlyPolicy.IsPostQuantum(key))
            {
                found.Add((row, scope, issuedAt, PqcOnlyBreachReasons.SubjectKey, $"its key ({Describe(key)}) is not post-quantum", key));
                continue;
            }
            if (!PqcOnlyPolicy.IsSignedPostQuantum(certificate))
            {
                found.Add((row, scope, issuedAt, PqcOnlyBreachReasons.Signature,
                    $"it is signed with {CertificateUtil.SignatureAlgorithmNameOf(certificate)}, which is not post-quantum", key));
                continue;
            }
            if (issuerId is not Guid pathStart)
                continue;
            if (!paths.TryGetValue(pathStart, out var pathFinding))
                paths[pathStart] = pathFinding = await PathFindingAsync(pathStart, ct);
            if (pathFinding is { } path)
                found.Add((row, scope, issuedAt, path.Reason, path.Detail, key));
        }

        // The one exemption, read last and only for the rows it could apply to.
        var candidates = found.Where(f => f.Reason == PqcOnlyBreachReasons.SubjectKey).Select(f => f.Row.CertificateId).ToList();
        var webTls = candidates.Count == 0 ? new Dictionary<Guid, List<string?>>()
            : (await db.CertificateRequests.AsNoTracking()
                    .Where(r => r.IssuedCertificateId != null && candidates.Contains(r.IssuedCertificateId.Value) && r.IsInfrastructureCert)
                    .Select(r => new { Id = r.IssuedCertificateId!.Value, Profile = r.CertProfile == null ? null : r.CertProfile.Name })
                    .ToListAsync(ct))
                .GroupBy(r => r.Id)
                .ToDictionary(g => g.Key, g => g.Select(r => r.Profile).ToList());

        return found
            .Where(f => !(f.Reason == PqcOnlyBreachReasons.SubjectKey && webTls.TryGetValue(f.Row.CertificateId, out var profiles)
                && profiles.Any(profile => PqcOnlyPolicy.IsWebTlsCertificate(true, profile, f.Key))))
            .Select(f => new PqcOnlyBreach(f.Row.CertificateId, f.Row.SerialNumber, f.Row.SubjectDN, f.Row.IsCA, f.Scope.SpaceId, f.Scope.Scope,
                f.Scope.Since, f.IssuedAt, f.Reason,
                $"Issued {f.IssuedAt:yyyy-MM-dd HH:mm} UTC in {f.Scope.Scope}, which is PQC Only since {f.Scope.Since:yyyy-MM-dd HH:mm} UTC, and {f.Detail}."))
            .OrderBy(b => b.IssuedAt).ThenBy(b => b.SerialNumber, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>
    /// What is wrong with the recorded path that starts at <paramref name="issuerCertificateId"/>
    /// (that certificate, then <see cref="IssuerChainResolver.ResolveIssuerPathAsync"/> to the
    /// root): the first certificate whose key is not post-quantum, or that is not a root and is
    /// signed with an algorithm that is not; a path that does not end at a root; or null.
    /// </summary>
    private async Task<(string Reason, string Detail)?> PathFindingAsync(Guid issuerCertificateId, CancellationToken ct)
    {
        var issuer = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == issuerCertificateId, ct);
        if (issuer == null)
            return (PqcOnlyBreachReasons.PathUnreadable, "its recorded issuer certificate is not on record");
        var path = new List<CertificateEntity> { issuer };
        path.AddRange(await IssuerChainResolver.ResolveIssuerPathAsync(db, issuer));
        foreach (var row in path)
        {
            var certificate = Parse(row);
            if (certificate == null)
                return (PqcOnlyBreachReasons.Path, $"the CA certificate '{row.SubjectDN}' on its recorded issuer path could not be read");
            var key = KeyOf(certificate);
            if (!PqcOnlyPolicy.IsPostQuantum(key))
                return (PqcOnlyBreachReasons.Path, $"the CA certificate '{row.SubjectDN}' on its recorded issuer path has a key ({Describe(key)}) that is not post-quantum");
            if (!PqcOnlyPolicy.IsSignedPostQuantum(certificate))
                return (PqcOnlyBreachReasons.Path, $"the CA certificate '{row.SubjectDN}' on its recorded issuer path is signed with {CertificateUtil.SignatureAlgorithmNameOf(certificate)}, which is not post-quantum");
        }
        var top = path[^1];
        var isRoot = top.IssuerCertificateId is Guid link
            ? link == top.CertificateId
            : !string.IsNullOrEmpty(top.Issuer) && string.Equals(top.SubjectDN, top.Issuer, StringComparison.OrdinalIgnoreCase);
        return isRoot ? null : (PqcOnlyBreachReasons.PathUnreadable, $"its recorded issuer path ends at '{top.SubjectDN}', which is not a root");
    }

    /// <summary>The certificates of the CAs in the mode, parsed, for a row that records no issuer.</summary>
    private async Task<Dictionary<Guid, X509Certificate>> LoadCaCertificatesAsync(ModeMap map, CancellationToken ct)
    {
        var ids = map.ByCertificate.Keys.ToList();
        var rows = await db.Certificates.AsNoTracking().Where(c => ids.Contains(c.CertificateId)).ToListAsync(ct);
        var parsed = new Dictionary<Guid, X509Certificate>();
        foreach (var row in rows)
            if (Parse(row) is { } certificate)
                parsed[row.CertificateId] = certificate;
        return parsed;
    }

    /// <summary>The CA certificate of a scope in the mode whose subject is the certificate's issuer and whose key verifies its signature.</summary>
    private static Guid? IssuerBySignature(X509Certificate certificate, Dictionary<Guid, X509Certificate> caCertificates)
    {
        foreach (var (id, ca) in caCertificates)
        {
            if (!ca.SubjectDN.Equivalent(certificate.IssuerDN, true))
                continue;
            try
            {
                SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(ca));
                return id;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Not this CA's signature; the next with the same name may be.
            }
        }
        return null;
    }

    /// <summary>The certificate's public key, or null for a key the product cannot decode.</summary>
    private static AsymmetricKeyParameter? KeyOf(X509Certificate certificate)
    {
        try
        {
            return KeyCodec.PublicKeyOf(certificate);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    private static string Describe(AsymmetricKeyParameter? key) => key == null ? "a key the product cannot read" : AlgorithmFamily.Describe(key);

    private static bool SelfIssued(X509Certificate certificate) => certificate.IssuerDN.Equivalent(certificate.SubjectDN, true);

    private static DateTime AsUtc(DateTime value) => value.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(value, DateTimeKind.Utc) : value.ToUniversalTime();

    private static X509Certificate? Parse(CertificateEntity row)
    {
        try
        {
            if (row.RawCertificate is { Length: > 0 } raw)
                return new X509Certificate(raw);
            return string.IsNullOrWhiteSpace(row.Pem) ? null : CertificateUtil.ParseFromPem(row.Pem);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }
}
