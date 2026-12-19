using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Net;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services;

/// <summary>
/// Whose report <see cref="PostQuantumReadinessService"/> builds.
/// </summary>
/// <param name="InstanceWide">The caller may see every CA and the instance's own rows.</param>
/// <param name="AccessibleCaIds">The CAs the caller may see; read only when <paramref name="InstanceWide"/> is false.</param>
/// <param name="CaId">Narrows the report to one CA.</param>
/// <param name="SpaceId">Narrows the report to the CAs of one space.</param>
public sealed record PostQuantumReadinessScope(bool InstanceWide, IReadOnlyCollection<Guid> AccessibleCaIds, Guid? CaId = null, Guid? SpaceId = null)
{
    /// <summary>The whole instance.</summary>
    public static PostQuantumReadinessScope WholeInstance { get; } = new(true, []);

    /// <summary>The CAs a caller without instance-wide access may see.</summary>
    public static PostQuantumReadinessScope Of(IEnumerable<Guid> accessibleCaIds) => new(false, accessibleCaIds.ToHashSet());
}

/// <summary>
/// The extension point for the count the readiness report cannot make itself: how many sealed
/// secrets (secret settings, CMP shared secrets) are still sealed under a key derived from the
/// system signing key alone. <see cref="SealedSecretReadiness"/> answers from the rows the
/// start-time re-seal has not yet moved; without one the report leaves the count null.
/// </summary>
public interface ISealedSecretReadiness
{
    /// <summary>The count, or null when it cannot be told.</summary>
    /// <param name="cancellationToken">Cancels the read.</param>
    Task<int?> CountUnderSignerKeyAloneAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Counts the sealed secrets still in an envelope of version 1 or 2, which rest on the system
/// signing key alone: the rows <see cref="SealedSecretReseal"/> has not yet sealed again. The
/// ACME external account binding keys it has not sealed at all, still in the clear, are counted
/// with them.
/// </summary>
public sealed class SealedSecretReadiness(ModularCADbContext db) : ISealedSecretReadiness
{
    /// <inheritdoc />
    public async Task<int?> CountUnderSignerKeyAloneAsync(CancellationToken cancellationToken = default)
    {
        var (settings, cmpSecrets) = await SealedSecretReseal.CountAwaitingAsync(db, cancellationToken);
        return settings + cmpSecrets + await SealedSecretReseal.CountEabAwaitingAsync(db, cancellationToken);
    }
}

/// <summary>
/// Keeps each readiness report for <see cref="Lifetime"/>, per scope, and lets one be built at
/// a time: the certificate counts are one aggregate over every live certificate, which a large
/// instance should not be asked for on every page load.
/// </summary>
public sealed class PostQuantumReadinessCache
{
    /// <summary>How long a report is served again.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(60);

    /// <summary>The most reports kept; past it the cache is emptied.</summary>
    public const int MaxEntries = 64;

    private readonly ConcurrentDictionary<string, (DateTime At, PostQuantumReadinessReport Report)> _entries = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>The report kept under <paramref name="key"/> when it is younger than <see cref="Lifetime"/>, otherwise the one <paramref name="build"/> makes.</summary>
    /// <param name="key">The scope and reference date the report is for.</param>
    /// <param name="now">The current time, UTC.</param>
    /// <param name="build">Builds the report.</param>
    /// <param name="cancellationToken">Cancels the wait for another build.</param>
    public async Task<PostQuantumReadinessReport> GetOrBuildAsync(string key, DateTime now, Func<Task<PostQuantumReadinessReport>> build,
        CancellationToken cancellationToken = default)
    {
        if (Fresh(key, now) is { } kept)
            return kept;

        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (Fresh(key, now) is { } builtMeanwhile)
                return builtMeanwhile;

            var report = await build();
            foreach (var stale in _entries.Where(e => now - e.Value.At >= Lifetime).Select(e => e.Key).ToList())
                _entries.TryRemove(stale, out _);
            if (_entries.Count >= MaxEntries)
                _entries.Clear();
            _entries[key] = (now, report);
            return report;
        }
        finally
        {
            _gate.Release();
        }
    }

    private PostQuantumReadinessReport? Fresh(string key, DateTime now)
        => _entries.TryGetValue(key, out var entry) && now >= entry.At && now - entry.At < Lifetime ? entry.Report : null;
}

/// <summary>
/// One group of the live-certificate aggregate: the certificates of one issuing CA certificate
/// whose request rows record one key algorithm, size and signature algorithm.
/// </summary>
internal sealed class LiveCertificateGroup
{
    /// <summary>The issuing CA certificate, or null where the row names none.</summary>
    public Guid? IssuerCertificateId { get; set; }

    /// <summary>The key algorithm the certificate's request row records, or null when it has no request row.</summary>
    public string? KeyAlgorithm { get; set; }

    /// <summary>The key size or curve the request row records.</summary>
    public string? KeySize { get; set; }

    /// <summary>The signature algorithm the request row records.</summary>
    public string? SignatureAlgorithm { get; set; }

    /// <summary>The certificates in the group.</summary>
    public int Total { get; set; }

    /// <summary>Those that expire less than one year from now.</summary>
    public int Within1Year { get; set; }

    /// <summary>Those that expire less than three years from now.</summary>
    public int Within3Years { get; set; }

    /// <summary>Those still valid after the first of the dates the aggregate was given.</summary>
    public int After0 { get; set; }

    /// <summary>Those still valid after the second date.</summary>
    public int After1 { get; set; }

    /// <summary>Those still valid after the third date.</summary>
    public int After2 { get; set; }

    /// <summary>Those still valid after the fourth date.</summary>
    public int After3 { get; set; }

    /// <summary>Those still valid after the fifth date.</summary>
    public int After4 { get; set; }

    /// <summary>Those still valid after the date in <paramref name="slot"/>.</summary>
    public int After(int slot) => slot switch { 0 => After0, 1 => After1, 2 => After2, 3 => After3, _ => After4 };
}

/// <summary>
/// Builds the post-quantum readiness report: what on this instance is classical,
/// what is post-quantum, and what cannot move yet. It reads and changes nothing.
/// </summary>
/// <remarks>
/// <para>
/// Every number comes from the instance's records. The certificate table has no column for a
/// certificate's key algorithm or for the algorithm that signed it, so the live certificates
/// are counted in one aggregate statement grouped by the issuing CA certificate
/// (<c>Certificates.IssuerCertificateId</c>, indexed) and by the key algorithm, size and
/// signature algorithm of the request row that names the certificate
/// (<c>CertificateRequests.IssuedCertificateId</c>, indexed). The signing algorithm of a group is
/// the key of its issuing CA certificate, read from that certificate. A certificate with no
/// request row, or whose issuer is not on record, is counted as not recorded.
/// </para>
/// <para>
/// Cost: about fifteen queries, none of which loads an end-entity certificate. One is the
/// aggregate: a pass over the request rows that name a certificate and a pass over the live
/// certificates, however many there are. The rest read the CA rows, the CA certificates, small
/// tables and the two partial indexes of the stored-key re-wrap. A report is kept for
/// <see cref="PostQuantumReadinessCache.Lifetime"/> per scope, and one is built at a time.
/// </para>
/// <para>
/// The PQC Only group (<see cref="ReadinessPqcOnlyGroup"/>) reads the scopes' starts, walks the
/// recorded chain of each CA of a scope in the mode, and for each such scope counts the live
/// certificates of its stopped CAs and those issued before the mode in two more aggregates. It
/// parses no end-entity certificate: its breaches are the unresolved findings of the last
/// compliance scan, which parses them (<see cref="PqcOnlyBreachScan"/>). With no scope in the
/// mode it costs two small queries and the console certificate's.
/// </para>
/// </remarks>
public sealed class PostQuantumReadinessService
{
    /// <summary>The label of the system signing CA.</summary>
    public const string SystemSigningCaLabel = "system-signing-ca";

    /// <summary>How many distinct sunset dates of classical algorithms the aggregate counts against, earliest first.</summary>
    public const int MaxCountedSunsetDates = 4;

    private const string HashedSecretKind = "hash";
    private const string Pkcs11Storage = "Pkcs11";
    private static readonly DateTime NoDate = new(9999, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private static readonly string[] CaProtocols = ["SCEP", "ACME", "MSAE"];

    private readonly ModularCADbContext _db;
    private readonly SystemConfig _config;
    private readonly ApiCertificateProvider? _webTls;
    private readonly PostQuantumReadinessCache? _cache;
    private readonly ISealedSecretReadiness? _sealedSecrets;
    private readonly TimeProvider _time;
    private readonly TlsObservations? _tls;

    /// <summary>Creates the service over the application database and the instance's settings.</summary>
    /// <param name="db">The application database.</param>
    /// <param name="config">The settings: the certificate policy, the signer mode, passkeys and the HSM.</param>
    /// <param name="webTls">The Web TLS certificate in service; null where there is none to read.</param>
    /// <param name="cache">Where reports are kept between calls; null to build every time.</param>
    /// <param name="sealedSecrets">Counts the secrets still sealed under the system signing key alone; null while nothing does.</param>
    /// <param name="time">The clock; the system's when null.</param>
    /// <param name="tls">What this process's TLS connections negotiated; null where nothing measures them.</param>
    public PostQuantumReadinessService(ModularCADbContext db, SystemConfig config, ApiCertificateProvider? webTls = null,
        PostQuantumReadinessCache? cache = null, ISealedSecretReadiness? sealedSecrets = null, TimeProvider? time = null,
        TlsObservations? tls = null)
    {
        _db = db;
        _config = config;
        _webTls = webTls;
        _cache = cache;
        _sealedSecrets = sealedSecrets;
        _time = time ?? TimeProvider.System;
        _tls = tls;
    }

    /// <summary>
    /// The report for <paramref name="scope"/>. A caller without instance-wide access gets the CAs
    /// in the scope, their certificates and their SSH CA keys, and no instance row.
    /// </summary>
    /// <param name="scope">Whose report it is.</param>
    /// <param name="outlives">
    /// A date to count the certificates still valid after; when null, the earliest sunset date
    /// of a classical algorithm is used, if a rule sets one.
    /// </param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public Task<PostQuantumReadinessReport> ReadAsync(PostQuantumReadinessScope scope, DateTime? outlives = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var now = _time.GetUtcNow().UtcDateTime;
        var reference = outlives is DateTime date ? DateTime.SpecifyKind(date.Date, DateTimeKind.Utc) : (DateTime?)null;
        return _cache == null
            ? BuildAsync(scope, reference, now, cancellationToken)
            : _cache.GetOrBuildAsync(CacheKey(scope, reference), now, () => BuildAsync(scope, reference, now, cancellationToken), cancellationToken);
    }

    private static string CacheKey(PostQuantumReadinessScope scope, DateTime? reference)
    {
        var cas = scope.InstanceWide ? "*"
            : Convert.ToHexString(SHA256.HashData(scope.AccessibleCaIds.Order().SelectMany(id => id.ToByteArray()).ToArray()));
        return string.Join('|', cas, scope.CaId, scope.SpaceId, reference?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
    }

    /// <summary>What a CA certificate says of its key and of the algorithm that signed it.</summary>
    private sealed record CertificateFacts(AsymmetricKeyParameter PublicKey, string Algorithm, string AlgorithmName, string Family,
        string SignedByAlgorithm, string SignedByFamily, bool SelfIssued, DateTime NotAfter);

    private static CertificateFacts? Facts(byte[]? raw, string? pem)
    {
        try
        {
            var certificate = raw is { Length: > 0 } ? new X509Certificate(raw)
                : string.IsNullOrWhiteSpace(pem) ? null : CertificateUtil.ParseFromPem(pem);
            if (certificate == null)
                return null;
            var key = KeyCodec.PublicKeyOf(certificate);
            return new CertificateFacts(key, AlgorithmFamily.Describe(key), KeyAlgorithmPolicy.DetectKeyAlgorithm(key), AlgorithmFamily.OfKey(key),
                CertificateUtil.SignatureAlgorithmNameOf(certificate), AlgorithmFamily.OfSignatureOn(certificate),
                certificate.IssuerDN.Equivalent(certificate.SubjectDN, true), certificate.NotAfter.ToUniversalTime());
        }
        catch (Exception)
        {
            return null;
        }
    }

    private async Task<PostQuantumReadinessReport> BuildAsync(PostQuantumReadinessScope scope, DateTime? requested, DateTime now, CancellationToken ct)
    {
        var allCas = await _db.CertificateAuthorities.AsNoTracking()
            .Select(ca => new { ca.Id, ca.Name, ca.Label, ca.SpaceId, ca.IsEnabled, ca.IsSshCa, ca.CertificateId, ca.KeyStorageType })
            .ToListAsync(ct);
        var caCertificates = (await _db.Certificates.AsNoTracking().Where(c => c.IsCA)
                .Select(c => new { c.CertificateId, c.RawCertificate, c.Pem })
                .ToListAsync(ct))
            .Select(c => (c.CertificateId, Facts: Facts(c.RawCertificate, c.Pem)))
            .Where(c => c.Facts != null)
            .ToDictionary(c => c.CertificateId, c => c.Facts!);
        var owners = await IssuerChainResolver.ResolveCaCertificateOwnersAsync(_db);

        bool InScope(Guid caId, Guid? spaceId)
            => (scope.InstanceWide || scope.AccessibleCaIds.Contains(caId))
                && (scope.CaId == null || scope.CaId == caId)
                && (scope.SpaceId == null || scope.SpaceId == spaceId);

        var narrowed = !scope.InstanceWide || scope.CaId != null || scope.SpaceId != null;
        var visibleCas = allCas.Where(ca => !ca.IsSshCa && InScope(ca.Id, ca.SpaceId)).ToList();
        var visibleCaIds = visibleCas.Select(ca => ca.Id).ToHashSet();
        List<Guid>? issuerIds = !narrowed ? null
            : owners.Where(o => visibleCaIds.Contains(o.Value.CaId)).Select(o => o.Key)
                .Concat(visibleCas.Where(ca => ca.CertificateId != null).Select(ca => ca.CertificateId!.Value))
                .Distinct().ToList();

        // The policy first: its sunset dates are among the dates the aggregate counts against.
        var policy = _config.CertPolicy;
        var sunsets = AlgorithmSunsetRule.ParseAll(policy.AlgorithmSunsetRules).Distinct()
            .Select(rule => (Rule: rule, Family: AlgorithmFamily.OfName(rule.Algorithm)))
            .OrderBy(s => s.Rule.Date).ThenBy(s => s.Rule.Algorithm, StringComparer.OrdinalIgnoreCase)
            .ToList();
        // The certificates counted are end-entity ones, so a rule for CA certificates only names none of them.
        var countedDates = sunsets.Where(s => s.Family == AlgorithmFamily.Classical && s.Rule.Scope.Covers(isCaCertificate: false))
            .Select(s => s.Rule.Date).Distinct().Take(MaxCountedSunsetDates).ToList();
        DateTime? earliestClassicalSunset = countedDates.Count > 0 ? countedDates[0] : null;
        var reference = requested ?? earliestClassicalSunset;
        var after = new List<DateTime> { reference ?? NoDate };
        after.AddRange(countedDates);
        while (after.Count < 1 + MaxCountedSunsetDates)
            after.Add(NoDate);

        var oneYear = now.AddYears(1);
        var threeYears = now.AddYears(3);
        var groups = issuerIds is { Count: 0 } ? new List<LiveCertificateGroup>()
            : await LiveCertificateGroups(_db, now, oneYear, threeYears, after, issuerIds).ToListAsync(ct);

        ReadinessExpiryCounts Empty() => new() { AfterReferenceDate = reference != null ? 0 : null };
        void Add(ReadinessExpiryCounts to, LiveCertificateGroup group)
        {
            to.Total += group.Total;
            to.Within1Year += group.Within1Year;
            to.OneToThreeYears += group.Within3Years - group.Within1Year;
            to.Beyond3Years += group.Total - group.Within3Years;
            if (reference != null)
                to.AfterReferenceDate = (to.AfterReferenceDate ?? 0) + group.After0;
        }

        var (all, classical, postQuantum, unknown) = (Empty(), Empty(), Empty(), Empty());
        var bySubjectKey = new Dictionary<string, ReadinessAlgorithmCounts>(StringComparer.Ordinal);
        var bySigning = new Dictionary<string, ReadinessAlgorithmCounts>(StringComparer.Ordinal);
        var byFamily = new Dictionary<(string, string), ReadinessFamilyCounts>();
        var byKeyAndSigner = new Dictionary<(string, string), ReadinessKeySignerCounts>();
        var liveByCa = new Dictionary<Guid, int>();
        var outlivingSunset = 0;
        var afterRule = sunsets.ToDictionary(s => s.Rule, _ => 0);

        ReadinessAlgorithmCounts Row(Dictionary<string, ReadinessAlgorithmCounts> rows, string algorithm, string family, string? compositeName)
        {
            if (rows.TryGetValue(algorithm, out var row))
                return row;
            var halves = AlgorithmFamily.CompositeHalves(compositeName);
            return rows[algorithm] = new ReadinessAlgorithmCounts
            {
                Algorithm = algorithm, Family = family, PostQuantumHalf = halves?.PostQuantum, ClassicalHalf = halves?.Classical,
                AfterReferenceDate = reference != null ? 0 : null,
            };
        }

        foreach (var group in groups)
        {
            var issuer = group.IssuerCertificateId is Guid issuerId && caCertificates.TryGetValue(issuerId, out var facts) ? facts : null;
            var subjectFamily = AlgorithmFamily.OfName(group.KeyAlgorithm);
            var signedByFamily = issuer?.Family ?? AlgorithmFamily.Unknown;
            var exposure = Exposure(subjectFamily, signedByFamily);

            Add(all, group);
            Add(exposure switch { AlgorithmFamily.Classical => classical, AlgorithmFamily.PostQuantum => postQuantum, _ => unknown }, group);
            Add(Row(bySubjectKey, KeyAlgorithmName(group.KeyAlgorithm), subjectFamily, group.KeyAlgorithm), group);
            Add(Row(bySigning, issuer?.Algorithm ?? ReadinessAlgorithmCounts.NotRecorded, signedByFamily, issuer?.AlgorithmName), group);
            if (!byFamily.TryGetValue((subjectFamily, signedByFamily), out var cell))
                byFamily[(subjectFamily, signedByFamily)] = cell = new ReadinessFamilyCounts
                {
                    SubjectKeyFamily = subjectFamily, SignedByFamily = signedByFamily, Exposure = exposure,
                    AfterReferenceDate = reference != null ? 0 : null,
                };
            Add(cell, group);
            var keyName = KeyAlgorithmName(group.KeyAlgorithm);
            var signedBy = issuer?.Algorithm ?? ReadinessAlgorithmCounts.NotRecorded;
            if (!byKeyAndSigner.TryGetValue((keyName, signedBy), out var pair))
            {
                var keyHalves = AlgorithmFamily.CompositeHalves(group.KeyAlgorithm);
                var signerHalves = AlgorithmFamily.CompositeHalves(issuer?.AlgorithmName);
                byKeyAndSigner[(keyName, signedBy)] = pair = new ReadinessKeySignerCounts
                {
                    Algorithm = keyName, Family = subjectFamily, PostQuantumHalf = keyHalves?.PostQuantum, ClassicalHalf = keyHalves?.Classical,
                    SignedByAlgorithm = signedBy, SignedByFamily = signedByFamily,
                    SignedByPostQuantumHalf = signerHalves?.PostQuantum, SignedByClassicalHalf = signerHalves?.Classical,
                    Exposure = exposure, AfterReferenceDate = reference != null ? 0 : null,
                };
            }
            Add(pair, group);

            if (group.IssuerCertificateId is Guid owned && owners.TryGetValue(owned, out var owner))
                liveByCa[owner.CaId] = liveByCa.GetValueOrDefault(owner.CaId) + group.Total;

            var earliestNaming = -1;
            foreach (var (rule, family) in sunsets)
            {
                var slot = family == AlgorithmFamily.Classical && rule.Scope.Covers(isCaCertificate: false) ? countedDates.IndexOf(rule.Date) : -1;
                if (slot < 0 || !rule.Names(group.KeyAlgorithm, group.KeySize, group.SignatureAlgorithm))
                    continue;
                afterRule[rule] += group.After(slot + 1);
                if (earliestNaming < 0 || slot < earliestNaming)
                    earliestNaming = slot;
            }
            if (earliestNaming >= 0)
                outlivingSunset += group.After(earliestNaming + 1);
        }

        var cas = visibleCas.Select(ca =>
            {
                var facts = ca.CertificateId is Guid id ? caCertificates.GetValueOrDefault(id) : null;
                var halves = AlgorithmFamily.CompositeHalves(facts?.AlgorithmName);
                return new ReadinessCa
                {
                    Id = ca.Id, Name = ca.Name, Label = ca.Label, SpaceId = ca.SpaceId, Enabled = ca.IsEnabled, KeyStorage = ca.KeyStorageType,
                    IsSystemSigning = string.Equals(ca.Label, SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase),
                    Kind = facts == null ? null : facts.SelfIssued ? "root" : "intermediate",
                    KeyAlgorithm = facts?.Algorithm, Family = facts?.Family ?? AlgorithmFamily.Unknown,
                    PostQuantumHalf = halves?.PostQuantum, ClassicalHalf = halves?.Classical,
                    SignedByAlgorithm = facts?.SignedByAlgorithm, SignedByFamily = facts?.SignedByFamily ?? AlgorithmFamily.Unknown,
                    NotAfter = facts?.NotAfter, LiveCertificates = liveByCa.GetValueOrDefault(ca.Id),
                };
            })
            .OrderBy(ca => FamilyOrder(ca.Family)).ThenBy(ca => ca.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var sshKeys = (await _db.SshCaKeys.AsNoTracking()
                .Select(k => new { k.KeyType, k.KeySize, k.IsEnabled, k.CertificateAuthorityId, k.KeyStorage })
                .ToListAsync(ct))
            .Where(k => InScope(k.CertificateAuthorityId, allCas.FirstOrDefault(ca => ca.Id == k.CertificateAuthorityId)?.SpaceId))
            .ToList();

        var storedKeys = scope.InstanceWide ? await StoredKeyRewrap.CountAwaitingAsync(_db, ct) : null;
        var policyRules = (policy.ForbiddenAlgorithms ?? [])
            .Where(a => !string.IsNullOrWhiteSpace(a))
            .Select(a => ForbiddenAlgorithmRule.TryParse(a, out var rule) ? rule : new ForbiddenAlgorithmRule(a.Trim()))
            .Select(rule => new ReadinessPolicyRule
            {
                Kind = ReadinessPolicyRule.KindForbidden, Algorithm = rule.Algorithm, Family = AlgorithmFamily.OfName(rule.Algorithm),
                Scope = ReadinessPolicyRule.ScopeName(rule.Scope), InEffect = policy.Enabled,
            })
            .Concat(sunsets.Select(s => new ReadinessPolicyRule
            {
                Kind = ReadinessPolicyRule.KindSunset, Algorithm = s.Rule.Algorithm, Family = s.Family, Date = s.Rule.Date,
                Scope = ReadinessPolicyRule.ScopeName(s.Rule.Scope),
                InEffect = policy.Enabled && now >= s.Rule.Date,
                LiveCertificatesAfter = s.Family == AlgorithmFamily.Classical && s.Rule.Scope.Covers(isCaCertificate: false)
                    && countedDates.Contains(s.Rule.Date) ? afterRule[s.Rule] : null,
            }))
            .ToList();

        return new PostQuantumReadinessReport
        {
            GeneratedAt = now,
            Scope = new ReadinessScope
            {
                Visibility = scope.InstanceWide ? ReadinessScope.Instance : ReadinessScope.Scoped, CaId = scope.CaId, SpaceId = scope.SpaceId,
            },
            Summary = new ReadinessSummary
            {
                CasClassical = cas.Count(ca => ca.Family == AlgorithmFamily.Classical),
                CasPostQuantum = cas.Count(ca => ca.Family == AlgorithmFamily.PostQuantum),
                CasComposite = cas.Count(ca => ca.Family == AlgorithmFamily.Composite),
                CasUnknown = cas.Count(ca => ca.Family == AlgorithmFamily.Unknown),
                LiveCertificatesClassical = classical.Total,
                LiveCertificatesPostQuantum = postQuantum.Total,
                LiveCertificatesUnknown = unknown.Total,
                ClassicalCertificatesBeyond3Years = classical.Beyond3Years,
                StoredKeysRsaWrapped = storedKeys?.RsaWrapped,
            },
            Cas = new ReadinessCaGroup
            {
                Basis = "The X.509 CAs of this instance that are not deleted, each by the key of its current certificate, read from that certificate. "
                    + "Live certificates are the unexpired, unrevoked end-entity certificates issued under any certificate the CA has had.",
                Total = cas.Count,
                Classical = cas.Count(ca => ca.Family == AlgorithmFamily.Classical),
                PostQuantum = cas.Count(ca => ca.Family == AlgorithmFamily.PostQuantum),
                Composite = cas.Count(ca => ca.Family == AlgorithmFamily.Composite),
                Unknown = cas.Count(ca => ca.Family == AlgorithmFamily.Unknown),
                Items = cas,
            },
            Certificates = new ReadinessCertificateGroup
            {
                Basis = "End-entity certificates that are not revoked and not expired, counted in one aggregate query. "
                    + "The key algorithm is the one the certificate's request row records; the signing algorithm is the key of the issuing CA certificate. "
                    + "A certificate with no request row or no issuer on record is counted as not recorded."
                    + (narrowed ? " This view counts only certificates whose issuer is on record and in scope." : string.Empty),
                OneYearFrom = oneYear,
                ThreeYearsFrom = threeYears,
                ReferenceDate = reference,
                ReferenceSource = requested != null ? "request" : reference != null ? "sunsetRule" : "none",
                All = all,
                Classical = classical,
                PostQuantum = postQuantum,
                Unknown = unknown,
                BySubjectKey = Sorted(bySubjectKey.Values),
                BySigningAlgorithm = Sorted(bySigning.Values),
                ByFamily = byFamily.Values.OrderBy(c => FamilyOrder(c.SubjectKeyFamily)).ThenBy(c => FamilyOrder(c.SignedByFamily)).ToList(),
                ByKeyAndSigner = byKeyAndSigner.Values.OrderBy(r => FamilyOrder(r.Exposure)).ThenByDescending(r => r.Total)
                    .ThenBy(r => r.Algorithm, StringComparer.Ordinal).ThenBy(r => r.SignedByAlgorithm, StringComparer.Ordinal).ToList(),
            },
            StoredKeys = storedKeys == null ? null : new ReadinessStoredKeyGroup
            {
                Basis = "Certificate and request rows that hold a stored private key with no wrap marker, as the start-time re-wrap counts them. "
                    + "A row is RSA-wrapped when the CA certificate it names by serial has an RSA key.",
                AwaitingRewrap = storedKeys.Total,
                OnCertificates = storedKeys.Certificates,
                OnRequests = storedKeys.Requests,
                RsaWrapped = storedKeys.RsaWrapped,
                WrapNotKnown = storedKeys.WrapNotKnown,
            },
            InstanceKeys = scope.InstanceWide ? await InstanceKeysAsync(allCas.FirstOrDefault(ca =>
                    string.Equals(ca.Label, SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase))?.CertificateId is Guid systemCertificate
                ? caCertificates.GetValueOrDefault(systemCertificate) : null, ct) : null,
            SshCas = new ReadinessSshGroup
            {
                Basis = "The SSH CA keys of this instance, by the key type each row records. Every SSH CA key type the product offers is classical: "
                    + "no post-quantum SSH key type exists in it, and none will until an OpenSSH release ships one.",
                Total = sshKeys.Count,
                Classical = sshKeys.Count,
                Items = sshKeys.GroupBy(k => (Type: (k.KeyType ?? string.Empty).ToLowerInvariant(), k.KeySize))
                    .Select(g => new ReadinessSshKeyType
                    {
                        KeyType = SshKeyType(g.Key.Type, g.Key.KeySize), Algorithm = SshAlgorithm(g.Key.Type, g.Key.KeySize),
                        Family = AlgorithmFamily.Classical, Count = g.Count(), Enabled = g.Count(k => k.IsEnabled),
                    })
                    .OrderByDescending(t => t.Count).ThenBy(t => t.Algorithm, StringComparer.Ordinal)
                    .ToList(),
            },
            PqcOnly = await PqcOnlyAsync(scope, narrowed,
                visibleCas.Select(ca => new PqcCa(ca.Id, ca.Name, ca.Label, ca.SpaceId, ca.IsEnabled, ca.CertificateId)).ToList(),
                allCas.Where(ca => !ca.IsSshCa).Select(ca => new PqcCa(ca.Id, ca.Name, ca.Label, ca.SpaceId, ca.IsEnabled, ca.CertificateId)).ToList(),
                caCertificates, owners, now, ct),
            Protocols = await ProtocolsAsync(scope, visibleCaIds,
                visibleCas.Count(ca => ca.KeyStorageType == Pkcs11Storage) + sshKeys.Count(k => k.KeyStorage == Pkcs11Storage), ct),
            AlgorithmPolicy = new ReadinessPolicyGroup
            {
                Basis = "The forbidden-algorithm list and the sunset rules of the certificate policy. A sunset rule names a certificate "
                    + "as issuance compares a request: by the key algorithm, the key algorithm and size, or the signature algorithm its request row records. "
                    + $"Counts are given for the {MaxCountedSunsetDates} earliest sunset dates of classical algorithms.",
                Enforced = policy.Enabled,
                Rules = policyRules,
                EarliestClassicalSunset = earliestClassicalSunset,
                CertificatesOutlivingClassicalSunset = earliestClassicalSunset != null ? outlivingSunset : null,
            },
        };
    }

    /// <summary>
    /// The live end-entity certificates, grouped by issuing CA certificate and by the key
    /// algorithm, size and signature algorithm of the request row that names each one, with the
    /// expiry buckets counted in the database. The request rows are first reduced to one line
    /// for each certificate, so a certificate two request rows name is still counted once.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="now">The current time, UTC.</param>
    /// <param name="oneYear">One year from now.</param>
    /// <param name="threeYears">Three years from now.</param>
    /// <param name="after">The five dates the <c>After</c> counts are taken against.</param>
    /// <param name="issuerCertificateIds">The issuing CA certificates to keep to, or null for every live certificate.</param>
    internal static IQueryable<LiveCertificateGroup> LiveCertificateGroups(ModularCADbContext db, DateTime now, DateTime oneYear, DateTime threeYears,
        IReadOnlyList<DateTime> after, List<Guid>? issuerCertificateIds)
    {
        var (after0, after1, after2, after3, after4) = (after[0], after[1], after[2], after[3], after[4]);
        var live = db.Certificates.AsNoTracking().Where(c => !c.IsCA && !c.Revoked && c.NotAfter >= now);
        if (issuerCertificateIds != null)
            live = live.Where(c => c.IssuerCertificateId != null && issuerCertificateIds.Contains(c.IssuerCertificateId.Value));

        var recorded = db.CertificateRequests.AsNoTracking()
            .Where(r => r.IssuedCertificateId != null)
            .GroupBy(r => r.IssuedCertificateId)
            .Select(r => new
            {
                CertificateId = r.Key,
                KeyAlgorithm = r.Max(x => x.KeyAlgorithm),
                KeySize = r.Max(x => x.KeySize),
                SignatureAlgorithm = r.Max(x => x.SignatureAlgorithm),
            });

        return from certificate in live
               join request in recorded on (Guid?)certificate.CertificateId equals request.CertificateId into requests
               from request in requests.DefaultIfEmpty()
               group certificate by new
               {
                   certificate.IssuerCertificateId,
                   KeyAlgorithm = (string?)request!.KeyAlgorithm,
                   KeySize = (string?)request.KeySize,
                   SignatureAlgorithm = (string?)request.SignatureAlgorithm,
               }
               into g
               select new LiveCertificateGroup
               {
                   IssuerCertificateId = g.Key.IssuerCertificateId,
                   KeyAlgorithm = g.Key.KeyAlgorithm,
                   KeySize = g.Key.KeySize,
                   SignatureAlgorithm = g.Key.SignatureAlgorithm,
                   Total = g.Count(),
                   Within1Year = g.Count(c => c.NotAfter < oneYear),
                   Within3Years = g.Count(c => c.NotAfter < threeYears),
                   After0 = g.Count(c => c.NotAfter > after0),
                   After1 = g.Count(c => c.NotAfter > after1),
                   After2 = g.Count(c => c.NotAfter > after2),
                   After3 = g.Count(c => c.NotAfter > after3),
                   After4 = g.Count(c => c.NotAfter > after4),
               };
    }

    /// <summary>A CA as the PQC Only group reads it.</summary>
    private sealed record PqcCa(Guid Id, string Name, string? Label, Guid? SpaceId, bool Enabled, Guid? CertificateId);

    /// <summary>The live end-entity certificates of one issuing CA certificate whose request rows record one key algorithm.</summary>
    private sealed class IssuedBeforeGroup
    {
        public Guid? IssuerCertificateId { get; set; }
        public string? KeyAlgorithm { get; set; }
        public int Count { get; set; }
        public DateTime Last { get; set; }
    }

    /// <summary>
    /// The PQC Only group: the instance, then the spaces in view (every live space for a caller
    /// who sees the whole instance; otherwise the spaces of the CAs in view and the one asked
    /// for). For a scope in the mode: its CAs in view that the mode stops, judged from the key of
    /// each one's certificate and the walk of its recorded chain (<see cref="PqcOnlyGuard.ChainFindingAsync"/>);
    /// the live certificates issued before the mode that it would not issue now; and the
    /// unresolved <see cref="PqcOnlyBreachScan.FindingType"/> findings of certificates whose
    /// issuing CA or own CA is in the scope and in view, accepted ones included: accepting a breach
    /// stops its alert, not its listing here. The system signing CA is outside the
    /// mode (D6) and is not listed.
    /// </summary>
    private async Task<ReadinessPqcOnlyGroup> PqcOnlyAsync(PostQuantumReadinessScope scope, bool narrowed, List<PqcCa> visibleCas, List<PqcCa> allCas,
        Dictionary<Guid, CertificateFacts> caCertificates, Dictionary<Guid, IssuerChainResolver.CaOwner> owners, DateTime now, CancellationToken ct)
    {
        var instanceSince = await _db.SecurityPolicies.AsNoTracking().Select(p => p.PqcOnlySince).FirstOrDefaultAsync(ct);
        var spaces = await _db.Spaces.AsNoTracking().ToListAsync(ct);
        var visibleSpaceIds = visibleCas.Where(ca => ca.SpaceId != null).Select(ca => ca.SpaceId!.Value).ToHashSet();
        if (scope.SpaceId is Guid asked)
            visibleSpaceIds.Add(asked);
        var policies = new List<EffectivePolicy> { EffectivePolicy.ForInstance(new SecurityPolicyEntity { PqcOnlySince = instanceSince }) };
        policies.AddRange(spaces.Where(s => !narrowed || visibleSpaceIds.Contains(s.Id))
            .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .Select(s => EffectivePolicy.ForSpace(s, instanceSince)));
        var onSince = policies.Where(p => p.IsPqcOnly).ToDictionary(p => p.SpaceId ?? Guid.Empty, p => p.PqcOnlySince!.Value);
        DateTime? SinceOf(Guid? spaceId) => onSince.TryGetValue(spaceId ?? Guid.Empty, out var since) ? since : null;

        bool OutsideMode(PqcCa ca) => string.Equals(ca.Label, SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase) || ca.CertificateId == null;
        var inMode = visibleCas.Where(ca => !OutsideMode(ca) && SinceOf(ca.SpaceId) != null).ToList();
        var certificateIdsOf = owners.GroupBy(o => o.Value.CaId).ToDictionary(g => g.Key, g => g.Select(o => o.Key).ToHashSet());
        foreach (var ca in inMode)
        {
            if (!certificateIdsOf.TryGetValue(ca.Id, out var ids))
                certificateIdsOf[ca.Id] = ids = [];
            ids.Add(ca.CertificateId!.Value);
        }

        // The CAs the mode stops, by the key of the current certificate and the walk of the recorded chain.
        var guard = new PqcOnlyGuard(_db);
        var rows = inMode.Count == 0 ? new Dictionary<Guid, CertificateEntity>()
            : await _db.Certificates.AsNoTracking()
                .Where(c => inMode.Select(ca => ca.CertificateId!.Value).Contains(c.CertificateId))
                .ToDictionaryAsync(c => c.CertificateId, ct);
        var stopped = new List<(PqcCa Ca, string Stopped, string Key, string? Above, DateTime NotAfter)>();
        foreach (var ca in inMode)
        {
            var facts = caCertificates.GetValueOrDefault(ca.CertificateId!.Value);
            var row = rows.GetValueOrDefault(ca.CertificateId!.Value);
            var notAfter = facts?.NotAfter ?? row?.NotAfter ?? DateTime.MinValue;
            if (facts == null || !PqcOnlyPolicy.IsPostQuantum(facts.PublicKey))
            {
                stopped.Add((ca, ReadinessPqcOnlyStoppedCa.ClassicalKey, facts?.Algorithm ?? "a certificate that could not be read", null, notAfter));
                continue;
            }
            if (row != null && await guard.ChainFindingAsync(row, ct) is { } chain)
                stopped.Add((ca, ReadinessPqcOnlyStoppedCa.ClassicalChain, facts.Algorithm, chain.Certificate.SubjectDN, notAfter));
        }
        var stoppedIds = stopped.Select(s => s.Ca.Id).ToHashSet();

        // Their live certificates and responders.
        var stoppedCertificates = stopped.SelectMany(s => certificateIdsOf[s.Ca.Id]).Distinct().ToList();
        var liveByIssuer = stoppedCertificates.Count == 0 ? []
            : await _db.Certificates.AsNoTracking()
                .Where(c => !c.IsCA && !c.Revoked && c.NotAfter >= now && c.IssuerCertificateId != null && stoppedCertificates.Contains(c.IssuerCertificateId.Value))
                .GroupBy(c => c.IssuerCertificateId)
                .Select(g => new { Issuer = g.Key, Count = g.Count(), Last = g.Max(c => c.NotAfter) })
                .ToListAsync(ct);
        var stoppedCaIds = stoppedIds.ToList();
        var responders = stoppedCaIds.Count == 0 ? []
            : await (from ca in _db.CertificateAuthorities.AsNoTracking()
                     join responder in _db.Certificates.AsNoTracking() on ca.OcspResponderCertificateId equals responder.CertificateId
                     where stoppedCaIds.Contains(ca.Id)
                     select new { ca.Id, responder.NotAfter }).ToListAsync(ct);

        // The live certificates of each scope issued before its start that the mode would not issue now.
        var before = new Dictionary<Guid, (int Count, DateTime? Last)>();
        foreach (var (spaceKey, since) in onSince)
        {
            Guid? spaceId = spaceKey == Guid.Empty ? null : spaceKey;
            var cas = inMode.Where(ca => ca.SpaceId == spaceId).ToList();
            var issuers = cas.SelectMany(ca => certificateIdsOf[ca.Id]).Distinct().ToList();
            if (issuers.Count == 0)
                continue;
            var stoppedIssuers = cas.Where(ca => stoppedIds.Contains(ca.Id)).SelectMany(ca => certificateIdsOf[ca.Id]).ToHashSet();
            var groups = await IssuedBefore(_db, now, since, issuers).ToListAsync(ct);
            var classical = groups.Where(g => (g.IssuerCertificateId is Guid issuer && stoppedIssuers.Contains(issuer)) || !PqcOnlyPolicy.IsPostQuantum(g.KeyAlgorithm)).ToList();
            before[spaceKey] = (classical.Sum(g => g.Count), classical.Count == 0 ? null : classical.Max(g => g.Last));
        }

        // The breaches the last compliance scan found, in the scopes of the CAs in view. Unresolved
        // takes in accepted breaches, which stay listed.
        var visibleIds = visibleCas.Select(ca => ca.Id).ToHashSet();
        var breaches = await (from finding in _db.CertComplianceFindings.AsNoTracking()
                              join certificate in _db.Certificates.AsNoTracking() on finding.CertificateId equals certificate.CertificateId
                              where !finding.IsResolved && finding.Type == PqcOnlyBreachScan.FindingType
                              orderby finding.DetectedAt
                              select new { finding.DetectedAt, finding.Description, certificate.CertificateId, certificate.IssuerCertificateId, certificate.SerialNumber, certificate.SubjectDN })
            .ToListAsync(ct);
        var breachesOf = new Dictionary<Guid, List<ReadinessPqcOnlyBreach>>();
        foreach (var breach in breaches)
        {
            var inScopes = new HashSet<Guid>();
            foreach (var id in new[] { breach.IssuerCertificateId, breach.CertificateId })
                if (id is Guid certificateId && owners.TryGetValue(certificateId, out var owner) && visibleIds.Contains(owner.CaId) && SinceOf(owner.SpaceId) != null)
                    inScopes.Add(owner.SpaceId ?? Guid.Empty);
            foreach (var spaceKey in inScopes)
            {
                if (!breachesOf.TryGetValue(spaceKey, out var list))
                    breachesOf[spaceKey] = list = [];
                list.Add(new ReadinessPqcOnlyBreach
                {
                    CertificateId = breach.CertificateId, SerialNumber = breach.SerialNumber, Subject = breach.SubjectDN,
                    DetectedAt = breach.DetectedAt, Description = breach.Description,
                });
            }
        }

        var scan = await ComplianceScanStatus.ReadAsync(_db, _config, ct);
        var scopes = policies.Select(p =>
        {
            var key = p.SpaceId ?? Guid.Empty;
            var mine = stopped.Where(s => s.Ca.SpaceId == p.SpaceId)
                .OrderBy(s => s.Stopped == ReadinessPqcOnlyStoppedCa.ClassicalKey ? 0 : 1).ThenBy(s => s.Ca.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var found = breachesOf.GetValueOrDefault(key) ?? [];
            var (classicalBefore, lastBefore) = before.GetValueOrDefault(key);
            return new ReadinessPqcOnlyScope
            {
                SpaceId = p.SpaceId, Name = p.SpaceId == null ? EffectivePolicy.InstanceScope : p.Scope, On = p.IsPqcOnly, Since = p.PqcOnlySince,
                Source = p.PqcOnlySource, StoppedCaCount = mine.Count,
                StoppedCas = mine.Take(ReadinessPqcOnlyScope.ItemLimit).Select(s =>
                {
                    var issued = certificateIdsOf[s.Ca.Id];
                    var live = liveByIssuer.Where(l => l.Issuer is Guid issuer && issued.Contains(issuer)).ToList();
                    return new ReadinessPqcOnlyStoppedCa
                    {
                        CaId = s.Ca.Id, Name = s.Ca.Name, Stopped = s.Stopped, Key = s.Key, ClassicalAbove = s.Above, Enabled = s.Ca.Enabled,
                        NotAfter = s.NotAfter, LiveCertificates = live.Sum(l => l.Count), LastExpiry = live.Count == 0 ? null : live.Max(l => l.Last),
                        OcspResponderNotAfter = responders.Where(r => r.Id == s.Ca.Id).Select(r => (DateTime?)r.NotAfter).FirstOrDefault(),
                    };
                }).ToList(),
                ClassicalBeforeMode = classicalBefore, ClassicalBeforeModeLastExpiry = lastBefore,
                Breaches = found.Count, BreachItems = found.Take(ReadinessPqcOnlyScope.ItemLimit).ToList(),
            };
        }).ToList();

        return new ReadinessPqcOnlyGroup
        {
            Basis = "PQC Only mode for the instance and each space in view: whether it is on, the start of its current period, and where it comes from. "
                + "For a scope in the mode, the CAs it stops, by the key of each one's current certificate and by the walk of its recorded chain to the root; "
                + "their live end-entity certificates; and the live end-entity certificates issued before the start whose request records a key that is not post-quantum, or whose CA stops. "
                + "The system signing CA is outside the mode.",
            AnyOn = policies.Any(p => p.IsPqcOnly),
            Scopes = scopes,
            ConsoleCertificate = scope.InstanceWide ? await ConsoleCertificateAsync(allCas, owners, SinceOf, ct) : null,
            BreachScan = new ReadinessPqcOnlyBreachScan
            {
                Basis = "A breach is a certificate in a scope in the mode, issued at or after its start, whose key, signature or recorded path is not post-quantum, "
                    + "read from the certificates themselves. The compliance scan finds them among the live certificates and raises a critical alert; "
                    + "the counts here are its unresolved findings, as of its last run, accepted ones included.",
                Enabled = scan.Enabled,
                LastRunAt = scan.LastRunAt,
            },
        };
    }

    /// <summary>
    /// The console's current Web TLS certificate: the newest unrevoked certificate under the Web
    /// TLS certificate profile, with its key read from it, and whether its CA is in the mode.
    /// </summary>
    private async Task<ReadinessPqcOnlyConsoleCertificate?> ConsoleCertificateAsync(List<PqcCa> cas,
        Dictionary<Guid, IssuerChainResolver.CaOwner> owners, Func<Guid?, DateTime?> sinceOf, CancellationToken ct)
    {
        var current = await _db.Certificates.AsNoTracking()
            .Where(c => !c.IsCA && !c.Revoked && c.CertProfile != null && c.CertProfile.Name == SystemCertProfiles.WebTls)
            .OrderByDescending(c => c.NotBefore)
            .FirstOrDefaultAsync(ct);
        if (current == null)
            return null;
        var owner = current.IssuerCertificateId is Guid issuer ? owners.GetValueOrDefault(issuer) : null;
        return new ReadinessPqcOnlyConsoleCertificate
        {
            CertificateId = current.CertificateId, SerialNumber = current.SerialNumber, Subject = current.SubjectDN,
            Key = Facts(current.RawCertificate, current.Pem)?.Algorithm ?? "a certificate that could not be read",
            CaName = owner == null ? null : cas.FirstOrDefault(ca => ca.Id == owner.CaId)?.Name,
            NotAfter = current.NotAfter,
            IssuedInMode = owner != null && sinceOf(owner.SpaceId) != null,
        };
    }

    /// <summary>
    /// The live end-entity certificates of <paramref name="issuerCertificateIds"/> created before
    /// <paramref name="since"/>, grouped by issuing certificate and by the key algorithm of the
    /// request row that names each one (one line per certificate, as <see cref="LiveCertificateGroups"/> reduces them).
    /// </summary>
    private static IQueryable<IssuedBeforeGroup> IssuedBefore(ModularCADbContext db, DateTime now, DateTime since, List<Guid> issuerCertificateIds)
    {
        var live = db.Certificates.AsNoTracking()
            .Where(c => !c.IsCA && !c.Revoked && c.NotAfter >= now && c.CreatedAt < since
                && c.IssuerCertificateId != null && issuerCertificateIds.Contains(c.IssuerCertificateId.Value));
        var recorded = db.CertificateRequests.AsNoTracking()
            .Where(r => r.IssuedCertificateId != null)
            .GroupBy(r => r.IssuedCertificateId)
            .Select(r => new { CertificateId = r.Key, KeyAlgorithm = r.Max(x => x.KeyAlgorithm) });
        return from certificate in live
               join request in recorded on (Guid?)certificate.CertificateId equals request.CertificateId into requests
               from request in requests.DefaultIfEmpty()
               group certificate by new { certificate.IssuerCertificateId, KeyAlgorithm = (string?)request!.KeyAlgorithm } into g
               select new IssuedBeforeGroup
               {
                   IssuerCertificateId = g.Key.IssuerCertificateId,
                   KeyAlgorithm = g.Key.KeyAlgorithm,
                   Count = g.Count(),
                   Last = g.Max(c => c.NotAfter),
               };
    }

    /// <summary>How a certificate counts in the summary, from the family of its key and of the algorithm that signed it.</summary>
    internal static string Exposure(string subjectKeyFamily, string signedByFamily)
    {
        if (subjectKeyFamily == AlgorithmFamily.Classical || signedByFamily == AlgorithmFamily.Classical)
            return AlgorithmFamily.Classical;
        static bool Holds(string family) => family is AlgorithmFamily.PostQuantum or AlgorithmFamily.Composite;
        return Holds(subjectKeyFamily) && Holds(signedByFamily) ? AlgorithmFamily.PostQuantum : AlgorithmFamily.Unknown;
    }

    /// <summary>
    /// A recorded key algorithm as a table names it: one spelling for each algorithm however a
    /// request row wrote it (an ML-DSA, SLH-DSA or ML-KEM set in upper case), and
    /// <see cref="ReadinessAlgorithmCounts.NotRecorded"/> for none.
    /// </summary>
    internal static string KeyAlgorithmName(string? recorded)
    {
        var name = recorded?.Trim();
        if (string.IsNullOrEmpty(name) || name.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
            return ReadinessAlgorithmCounts.NotRecorded;
        if (ModularCA.Shared.Signing.Composite.CompositeMlDsaAlgorithm.FindByName(name) is { } composite)
            return composite.ProductName;
        var upper = name.ToUpperInvariant();
        return upper switch
        {
            "RSA" => "RSA",
            "ECDSA" or "EC" => "ECDSA",
            "ED25519" => "Ed25519",
            "ED448" => "Ed448",
            "DSA" => "DSA",
            "DILITHIUM" => "ML-DSA",
            "SPHINCSPLUS" => "SLH-DSA",
            _ => upper.StartsWith("ML-DSA", StringComparison.Ordinal) || upper.StartsWith("SLH-DSA", StringComparison.Ordinal)
                || upper.StartsWith("ML-KEM", StringComparison.Ordinal) ? upper : name,
        };
    }

    /// <summary>
    /// The algorithm of the journal's checkpoint key for a system key, by the rule the signer
    /// makes it by (<c>SignerJournalKeys.Generate</c>): the system key's family and size, RSA of
    /// 4096 bits at most, and ML-DSA-65 for any other key.
    /// </summary>
    internal static string CheckpointKeyAlgorithm(AsymmetricKeyParameter systemPublicKey) => systemPublicKey switch
    {
        RsaKeyParameters rsa => "RSA " + rsa.Modulus.BitLength switch { <= 2048 => "2048", <= 3072 => "3072", _ => "4096" },
        ECPublicKeyParameters ec => "ECDSA " + ec.Parameters.Curve.FieldSize switch { <= 256 => "P-256", <= 384 => "P-384", _ => "P-521" },
        Ed25519PublicKeyParameters => "Ed25519",
        Ed448PublicKeyParameters => "Ed448",
        MLDsaPublicKeyParameters mlDsa => mlDsa.Parameters.Name,
        _ => "ML-DSA-65",
    };

    private static int FamilyOrder(string family) => family switch
    {
        AlgorithmFamily.Classical => 0,
        AlgorithmFamily.Composite => 1,
        AlgorithmFamily.PostQuantum => 2,
        _ => 3,
    };

    private static List<ReadinessAlgorithmCounts> Sorted(IEnumerable<ReadinessAlgorithmCounts> rows)
        => rows.OrderBy(r => FamilyOrder(r.Family)).ThenByDescending(r => r.Total).ThenBy(r => r.Algorithm, StringComparer.Ordinal).ToList();

    private static string SshKeyType(string keyType, int? keySize) => keyType switch
    {
        "ed25519" => ModularCA.Ssh.SshKeyTypes.Ed25519,
        "ecdsa" => $"ecdsa-sha2-nistp{keySize ?? 256}",
        "rsa" => ModularCA.Ssh.SshKeyTypes.Rsa,
        _ => keyType,
    };

    private static string SshAlgorithm(string keyType, int? keySize) => keyType switch
    {
        "ed25519" => "Ed25519",
        "ecdsa" => $"ECDSA P-{keySize ?? 256}",
        "rsa" => keySize is int bits ? $"RSA {bits}" : "RSA",
        _ => keyType,
    };

    private async Task<ReadinessInstanceKeyGroup> InstanceKeysAsync(CertificateFacts? systemKey, CancellationToken ct)
    {
        var checkpoint = systemKey == null ? null : CheckpointKeyAlgorithm(systemKey.PublicKey);
        CertificateFacts? webTls = null;
        try
        {
            if (_webTls?.GetCertificate() is { } served)
                webTls = Facts(served.RawData, null);
        }
        catch (Exception)
        {
            // A certificate that was disposed while it was read: reported as not read.
        }

        var onRecord = await _db.SettingsSecrets.AsNoTracking().CountAsync(s => s.Kind != HashedSecretKind && s.Value != null, ct)
            + await _db.EnrollmentTokens.AsNoTracking().CountAsync(t => t.CmpSecretWrapped != null, ct);
        var underSignerKeyAlone = _sealedSecrets == null ? null : await _sealedSecrets.CountUnderSignerKeyAloneAsync(ct);

        return new ReadinessInstanceKeyGroup
        {
            Basis = "The system signing key and the Web TLS key are read from their certificates. The journal's checkpoint key is not read: "
                + "the signer makes it of the system key's family by a fixed rule. The signer channel and the session token key are made one way only.",
            Items =
            [
                new ReadinessInstanceKey
                {
                    Key = "systemSigningKey", Algorithm = systemKey?.Algorithm, Family = systemKey?.Family ?? AlgorithmFamily.Unknown,
                    SignedByAlgorithm = systemKey?.SignedByAlgorithm, SignedByFamily = systemKey?.SignedByFamily, NotAfter = systemKey?.NotAfter,
                    Source = "certificate",
                    RestsOnIt = "Signs the keystore files and the journal's checkpoint key. Secret settings, CMP shared secrets and the secrets "
                        + "in a backup archive are sealed under the keystore's secondary passphrase and this key together; one an earlier "
                        + "version sealed rests on this key alone until the start-time re-seal has moved it.",
                },
                new ReadinessInstanceKey
                {
                    Key = "journalCheckpointKey", Algorithm = checkpoint, Family = AlgorithmFamily.OfName(checkpoint?.Split(' ')[0]),
                    Source = "rule", RestsOnIt = "Signs the checkpoints of the signer's journal.",
                },
                new ReadinessInstanceKey
                {
                    Key = "webTlsKey", Algorithm = webTls?.Algorithm, Family = webTls?.Family ?? AlgorithmFamily.Unknown,
                    SignedByAlgorithm = webTls?.SignedByAlgorithm, SignedByFamily = webTls?.SignedByFamily, NotAfter = webTls?.NotAfter,
                    InUse = webTls != null, Source = "certificate",
                    RestsOnIt = "The certificate browsers and API clients verify. It may be RSA, ECDSA or ML-DSA; only some browsers open the console over an ML-DSA one.",
                },
                new ReadinessInstanceKey
                {
                    Key = "signerChannelIdentity", Algorithm = "ECDSA P-256", Family = AlgorithmFamily.Classical, InUse = _config.Signer.IsRemote,
                    Source = "construction",
                    RestsOnIt = "Mutual TLS between a node and a remote signer; each side pins the other's key. The signer offers no post-quantum identity yet.",
                },
                new ReadinessInstanceKey
                {
                    Key = "sessionTokenKey", Algorithm = "HMAC-SHA256", Family = AlgorithmFamily.Symmetric, Source = "construction",
                    RestsOnIt = "Signs session tokens (JWT, HS256). It is symmetric, so it stands if classical public-key cryptography falls.",
                },
            ],
            SealedSecrets = new ReadinessSealedSecrets
            {
                Basis = "Secret settings stored wrapped and CMP shared secrets, counted from their rows. Secrets inside backup archives are not counted. "
                    + (underSignerKeyAlone == null
                        ? "How many are still sealed under the system signing key alone, as versions before 0.4.7 sealed them, was not read."
                        : "The second count is of those still sealed under a key derived from the system signing key alone, as versions before 0.4.7 sealed them."),
                OnRecord = onRecord,
                UnderSignerKeyAlone = underSignerKeyAlone,
            },
        };
    }

    /// <summary>
    /// The TLS key exchange row. With nothing measuring the process's connections it is not
    /// measured; a caller without instance-wide access is not shown it; otherwise it carries one
    /// entry per kind of connection, and is measured once one of them has made a connection.
    /// </summary>
    private ReadinessProtocol TlsKeyExchange(PostQuantumReadinessScope scope)
    {
        var sessions = _tls == null || !scope.InstanceWide ? null : _tls.Snapshot().Select(o => new ReadinessTlsSession
        {
            Kind = o.Kind, State = o.State, Protocol = o.Session?.Protocol, CipherSuite = o.Session?.CipherSuite,
            KeyExchangeGroup = o.Session?.KeyExchangeGroup, KeyExchangeGroupNote = o.Session?.KeyExchangeGroupNote,
            Classification = o.Session?.Classification, ObservedAt = o.AtUtc, Detail = o.Detail,
        }).ToList();
        return new ReadinessProtocol
        {
            Key = "tlsKeyExchange", Name = "TLS key exchange (console, signer, database)",
            ClassicalBecause = "Not set by the product: the operating system's TLS library chooses the group.",
            WaitsOn = "Platforms that offer a post-quantum group, then a setting that requires one.",
            State = _tls == null ? ReadinessProtocol.StateNotMeasured
                : sessions == null ? ReadinessProtocol.StateNotVisible
                : sessions.Any(s => s.State is TlsObservation.StateObserved or TlsObservation.StateNoTls) ? ReadinessProtocol.StateMeasured
                : ReadinessProtocol.StateNotMeasured,
            TlsSessions = sessions,
        };
    }

    private async Task<ReadinessProtocolGroup> ProtocolsAsync(PostQuantumReadinessScope scope, HashSet<Guid> visibleCaIds, int keysOnToken, CancellationToken ct)
    {
        var flagNames = CaProtocols.Select(ModularCA.Shared.Enrollment.ProtocolCompatibility.FeatureFlagName).ToList();
        var switchedOn = (await _db.FeatureFlags.AsNoTracking().Where(f => flagNames.Contains(f.Name) && f.Enabled).Select(f => f.Name).ToListAsync(ct))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var enabledOn = (await _db.CaProtocolConfigs.AsNoTracking().Where(c => c.IsEnabled).Select(c => new { c.CaId, c.Protocol }).ToListAsync(ct))
            .Where(c => visibleCaIds.Contains(c.CaId))
            .GroupBy(c => (c.Protocol ?? string.Empty).ToUpperInvariant())
            .ToDictionary(g => g.Key, g => g.Count());
        int? passkeys = scope.InstanceWide ? await _db.Fido2Credentials.AsNoTracking().CountAsync(ct) : null;

        ReadinessProtocol OnCas(string key, string protocol, string name, string because, string waitsOn)
        {
            var count = enabledOn.GetValueOrDefault(protocol);
            var on = count > 0 && switchedOn.Contains(ModularCA.Shared.Enrollment.ProtocolCompatibility.FeatureFlagName(protocol));
            return new ReadinessProtocol
            {
                Key = key, Name = name, ClassicalBecause = because, WaitsOn = waitsOn,
                State = on ? ReadinessProtocol.StateEnabled : ReadinessProtocol.StateDisabled, Count = count, CountOf = "CAs that enable it",
            };
        }

        var hsmOn = keysOnToken > 0 || (scope.InstanceWide && _config.Hsm.Enabled);
        return new ReadinessProtocolGroup
        {
            Basis = "A fixed list of what cannot be post-quantum yet. A protocol served per CA is enabled when its instance-wide switch is on and "
                + "at least one CA in view enables it. TLS key exchange is what the first handshake of each kind of connection negotiated "
                + "since the process that answered started; another node of the instance reports its own.",
            Items =
            [
                OnCas("scep", "SCEP", "SCEP", "RSA only, by the protocol: a client encrypts its request to the CA certificate with RSA key transport.",
                    "Nothing: no fix exists. Point devices to EST or CMP."),
                OnCas("acmeAccountKeys", "ACME", "ACME account keys",
                    "Clients sign with RS256, PS256, ES256 or ES384. The server also accepts ML-DSA-44, -65 and -87 account keys (RFC 9964), which few clients can make yet.",
                    "ACME clients that sign with ML-DSA."),
                new ReadinessProtocol
                {
                    Key = "dpop", Name = "DPoP session binding", ClassicalBecause = "ES256, with a key the browser holds.",
                    WaitsOn = "Browsers (WebCrypto) and authenticators.", State = ReadinessProtocol.StateEnabled,
                },
                new ReadinessProtocol
                {
                    Key = "passkeys", Name = "WebAuthn passkeys",
                    ClassicalBecause = "A classical COSE algorithm, agreed between the WebAuthn library and the authenticator.",
                    WaitsOn = "Browsers (WebCrypto) and authenticators.",
                    State = _config.WebAuthn.Enabled ? ReadinessProtocol.StateEnabled : ReadinessProtocol.StateDisabled,
                    Count = passkeys, CountOf = passkeys == null ? null : "Passkeys registered",
                },
                TlsKeyExchange(scope),
                new ReadinessProtocol
                {
                    Key = "hsm", Name = "HSM-held keys (PKCS#11)",
                    ClassicalBecause = "RSA, ECDSA and EdDSA mechanisms only: a post-quantum CA key cannot be kept on a token.",
                    WaitsOn = "HSMs that implement PKCS#11 3.2.",
                    State = hsmOn ? ReadinessProtocol.StateEnabled : scope.InstanceWide ? ReadinessProtocol.StateDisabled : ReadinessProtocol.StateNotVisible,
                    Count = keysOnToken, CountOf = "CA and SSH CA keys on a token",
                },
                OnCas("windowsAutoenrollment", "MSAE", "Windows autoenrollment and CMC",
                    "RSA and ECC templates. CMC refuses a composite key: no standard defines a composite signature in CMS.",
                    "Windows clients."),
            ],
        };
    }
}
