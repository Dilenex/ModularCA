using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;

namespace ModularCA.Core.Services;

/// <summary>The certificate whose revocation makes a key compromised: its id, serial, stored revocation reason and the CA it belongs to.</summary>
/// <param name="CertificateId">The revoked certificate.</param>
/// <param name="SerialNumber">Its serial, as stored.</param>
/// <param name="Reason">Its revocation reason, as stored.</param>
/// <param name="CaId">The CA it belongs to (the CA that issued a leaf, the CA a CA certificate is of), when known.</param>
/// <param name="SpaceId">That CA's space, when known.</param>
public sealed record CompromisedKeyMatch(Guid CertificateId, string SerialNumber, string Reason, Guid? CaId = null, Guid? SpaceId = null);

/// <summary>
/// Refuses to certify a public key that a certificate of this instance was revoked for as
/// compromised, under any CA and in any space. A certificate on hold does not count, and one
/// released from hold never did.
/// </summary>
/// <remarks>
/// <para>
/// Which revocations make a key compromised (<see cref="IsCompromiseFor"/>): <c>keyCompromise</c>
/// of any certificate; <c>cACompromise</c> and <c>aACompromise</c> only of a CA certificate, since
/// for an end-entity certificate they say its issuer was compromised, not its key. A
/// cross-certificate (<c>CaCertificates.Kind</c> = cross) never makes a key compromised: another
/// root certified the key, and its revocation, a cascade from that root included, says nothing
/// about the key. A root's key is compromised only through its own certificates.
/// </para>
/// <para>
/// The key is matched by fingerprint (<see cref="KeyFingerprint"/>): an RSA key by its modulus, an
/// EC key by its curve and point however encoded, a composite key by itself and by each of its
/// components in both directions (a compromised composite compromises its components, a
/// compromised component the composites that contain it). Each check is an indexed lookup of the
/// request's fingerprints in <c>Certificates.SubjectPublicKeySha256</c> and
/// <c>CertificateKeyComponents</c>; rows not yet backfilled (fingerprint NULL) that are revoked
/// for a compromise are found by a query that filters the reason and are parsed once per process,
/// so the check is right before the backfill ends.
/// A stored certificate that cannot be read is logged and skipped: refusing every request because
/// one row is unreadable would stop all issuance.
/// </para>
/// <para>
/// The refusal is an <see cref="InvalidRequestException"/> with
/// <see cref="ErrorCodes.KeyRevokedForCompromise"/> and a fixed message that names no certificate
/// and no holder. When the guard has an audit service, the refusal is audited as
/// <see cref="AuditActionType.CompromisedKeyRefused"/> under the requesting CA, naming the
/// revoked certificate only when it is that CA's; when it is another CA's, a second row under
/// that CA names it (<see cref="EnsureNotCompromisedAsync(AsymmetricKeyParameter, string, CancellationToken, Guid?, Guid?, Guid?, string?)"/>).
/// </para>
/// </remarks>
public sealed class CompromisedKeyGuard
{
    /// <summary>What a requester is told. It names no certificate and no holder.</summary>
    public const string RefusalMessage =
        "This public key belongs to a certificate that was revoked because its key was compromised, so it is not certified again. "
        + "Generate a new key pair and send a new request.";

    /// <summary>Fingerprints of not-yet-backfilled stored keys by certificate id. One that could not be read is not kept.</summary>
    private static readonly ConcurrentDictionary<Guid, (byte[] Key, IReadOnlyList<byte[]> Components)> ParsedFingerprints = new();

    /// <summary>Not-yet-backfilled revoked rows whose certificate could not be read, so they are not read or warned about again.</summary>
    private static readonly ConcurrentDictionary<Guid, byte> UnreadableUnfilled = new();

    /// <summary>The stored reasons, trimmed and lower-cased, that can make a key compromised.</summary>
    private static readonly string[] CompromiseReasonNames =
        [.. new[] { RevocationReason.KeyCompromise, RevocationReason.CACompromise, RevocationReason.AaCompromise }.Select(r => r.ToString().ToLowerInvariant())];

    /// <summary>That no unfilled revoked row could make a key compromised, as of a version of <see cref="ModularCADbContext.UnfilledRevokedVersion"/>, until a time.</summary>
    private sealed record NoneUnfilledMark(long Version, DateTime Until);

    /// <summary>The marks by database (<see cref="StoreKey"/>), since a process may open more than one.</summary>
    private static readonly ConcurrentDictionary<string, NoneUnfilledMark> NoneUnfilled = new();

    /// <summary>
    /// How long "no unfilled revoked row is left" is trusted without asking again. A row saved
    /// in this process ends it at once; this bounds a row revoked unfilled by another node, which
    /// only an older version saves.
    /// </summary>
    public static TimeSpan NoneUnfilledFor { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Forgets what the guard remembers about unfilled rows, for tests.</summary>
    internal static void ResetUnfilledMemory()
    {
        NoneUnfilled.Clear();
        UnreadableUnfilled.Clear();
    }

    private readonly ModularCADbContext _db;
    private readonly IAuditService? _audit;
    private readonly ILogger? _logger;

    /// <summary>
    /// A guard over <paramref name="db"/>. With <paramref name="audit"/>, a refusal is audited; with
    /// <paramref name="logger"/>, it and an unreadable stored certificate are logged.
    /// </summary>
    public CompromisedKeyGuard(ModularCADbContext db, IAuditService? audit = null, ILogger? logger = null)
    {
        _db = db;
        _audit = audit;
        _logger = logger;
    }

    /// <summary>Whether <paramref name="reason"/>, a stored revocation reason, is one of the compromise reasons (key, CA or AA), in any case.</summary>
    /// <param name="reason">The stored reason.</param>
    public static bool IsCompromiseReason(string? reason)
        => IsReason(reason, RevocationReason.KeyCompromise) || IsReason(reason, RevocationReason.CACompromise) || IsReason(reason, RevocationReason.AaCompromise);

    /// <summary>
    /// Whether revoking a certificate for <paramref name="reason"/> makes its key compromised:
    /// <c>keyCompromise</c> always; <c>cACompromise</c> and <c>aACompromise</c> only for a CA
    /// certificate (<paramref name="isCa"/>).
    /// </summary>
    /// <param name="reason">The stored reason, in any case.</param>
    /// <param name="isCa">Whether the revoked certificate is a CA certificate.</param>
    public static bool IsCompromiseFor(string? reason, bool isCa)
        => IsReason(reason, RevocationReason.KeyCompromise)
           || (isCa && (IsReason(reason, RevocationReason.CACompromise) || IsReason(reason, RevocationReason.AaCompromise)));

    /// <summary>The fingerprint the guard compares (<see cref="KeyFingerprint.Of"/>).</summary>
    /// <param name="key">A public key.</param>
    public static byte[] Fingerprint(AsymmetricKeyParameter key) => KeyFingerprint.Of(key);

    /// <summary>The certificate a revocation for compromise made <paramref name="key"/> compromised under, or null when none did.</summary>
    /// <param name="key">The public key a request asks to have certified.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<CompromisedKeyMatch?> FindAsync(AsymmetricKeyParameter key, CancellationToken ct = default)
    {
        var wanted = Wanted(key);
        var candidates = await CertificatesOfKeyAsync(_db, wanted, revokedOnly: true, ct);
        candidates.AddRange(await UnfilledRevokedMatchesAsync(wanted, ct));

        var compromised = candidates
            .Where(c => IsCompromiseFor(c.RevocationReason, c.IsCA))
            .DistinctBy(c => c.CertificateId)
            .ToList();
        if (compromised.Count == 0)
            return null;
        var crosses = await CrossCertificateIdsAsync(_db, compromised.Select(c => c.CertificateId).ToList(), ct);
        var match = compromised.Where(c => !crosses.Contains(c.CertificateId)).OrderBy(c => c.CertificateId).FirstOrDefault();
        if (match == null)
            return null;
        var scope = await ScopeOfAsync(_db, match.CertificateId, match.IsCA, match.IssuerCertificateId, match.SigningProfileId, ct);
        return new CompromisedKeyMatch(match.CertificateId, match.SerialNumber, match.RevocationReason!, scope?.CaId, scope?.SpaceId);
    }

    /// <summary><see cref="FindAsync(AsymmetricKeyParameter, CancellationToken)"/> for a DER SubjectPublicKeyInfo.</summary>
    /// <param name="subjectPublicKeyInfoDer">The key, DER-encoded.</param>
    /// <param name="ct">Cancellation token.</param>
    public Task<CompromisedKeyMatch?> FindAsync(byte[] subjectPublicKeyInfoDer, CancellationToken ct = default)
        => FindAsync(KeyCodec.PublicKey(subjectPublicKeyInfoDer), ct);

    /// <summary>
    /// Refuses <paramref name="key"/> when a certificate was revoked for its compromise: throws
    /// <see cref="InvalidRequestException"/> (400, <see cref="ErrorCodes.KeyRevokedForCompromise"/>)
    /// with <see cref="RefusalMessage"/>, after auditing the refusal when the guard has an audit
    /// service. The row under the requesting CA (<paramref name="certificateAuthorityId"/>) names
    /// the actor, the path and the key's fingerprint, and names the revoked certificate only when it
    /// belongs to that CA; when it belongs to another, a second row under that CA names it, with the
    /// path and the fingerprint and without the requester. An audit write that fails is logged and
    /// does not change the refusal.
    /// </summary>
    /// <param name="key">The public key a request asks to have certified.</param>
    /// <param name="path">Which path refused it, for the audit row and the log (for example <c>Issuance</c> or <c>CsrUpload</c>).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="certificateAuthorityId">The CA the request was for, when known.</param>
    /// <param name="spaceId">That CA's space, when known.</param>
    /// <param name="actorUserId">The user who made the request, when there is one.</param>
    /// <param name="actorUsername">That user's name.</param>
    /// <exception cref="InvalidRequestException">The key is compromised.</exception>
    public async Task EnsureNotCompromisedAsync(AsymmetricKeyParameter key, string path, CancellationToken ct = default,
        Guid? certificateAuthorityId = null, Guid? spaceId = null, Guid? actorUserId = null, string? actorUsername = null)
    {
        if (await FindAsync(key, ct) is not { } match)
            return;
        await AuditRefusalAsync(match, key, path, certificateAuthorityId, spaceId, actorUserId, actorUsername);
        throw Refusal();
    }

    /// <summary>
    /// Logs and, when the guard has an audit service, audits the refusal of <paramref name="key"/>
    /// for <paramref name="match"/>: a row under the requesting CA that names the actor, the path
    /// and the key's fingerprint, and the revoked certificate only when it belongs to that CA; when
    /// it belongs to another, a second row under that CA that names it, with the path and the
    /// fingerprint and without the requester. An audit write that fails is logged.
    /// </summary>
    /// <param name="match">What <see cref="FindAsync(AsymmetricKeyParameter, CancellationToken)"/> found.</param>
    /// <param name="key">The key refused.</param>
    /// <param name="path">Which path refused it.</param>
    /// <param name="certificateAuthorityId">The CA the request was for, when known.</param>
    /// <param name="spaceId">That CA's space, when known.</param>
    /// <param name="actorUserId">The user who made the request, when there is one.</param>
    /// <param name="actorUsername">That user's name, or the protocol principal's.</param>
    public async Task AuditRefusalAsync(CompromisedKeyMatch match, AsymmetricKeyParameter key, string path,
        Guid? certificateAuthorityId, Guid? spaceId, Guid? actorUserId = null, string? actorUsername = null)
    {
        var fingerprint = Convert.ToHexString(Fingerprint(key));
        var sameCa = certificateAuthorityId != null && match.CaId == certificateAuthorityId;
        _logger?.LogWarning(
            "{Path}: refused a request for a key revoked as compromised under certificate {Serial} ({CertificateId}, reason {Reason}).",
            path, match.SerialNumber, match.CertificateId, match.Reason);
        if (_audit == null)
            return;
        try
        {
            object details = sameCa
                ? new { Path = path, KeyFingerprint = fingerprint, CompromisedCertificateId = match.CertificateId, CompromisedSerialNumber = match.SerialNumber, RevocationReason = match.Reason }
                : new { Path = path, KeyFingerprint = fingerprint, CompromisedUnder = "another CA" };
            await _audit.LogAsync(AuditActionType.CompromisedKeyRefused, actorUserId, actorUsername,
                "PublicKey", fingerprint, details, success: false, errorMessage: RefusalMessage,
                certificateAuthorityId: certificateAuthorityId, spaceId: spaceId);
            if (!sameCa)
                await _audit.LogAsync(AuditActionType.CompromisedKeyRefused, null, null,
                    "Certificate", match.SerialNumber,
                    new { Path = path, KeyFingerprint = fingerprint, CompromisedCertificateId = match.CertificateId, CompromisedSerialNumber = match.SerialNumber, RevocationReason = match.Reason, RequestedUnder = "another CA" },
                    success: false, errorMessage: RefusalMessage,
                    certificateAuthorityId: match.CaId, spaceId: match.SpaceId);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger?.LogError(ex, "The audit row of a refused compromised key could not be written.");
        }
    }

    /// <summary><see cref="EnsureNotCompromisedAsync(AsymmetricKeyParameter, string, CancellationToken, Guid?, Guid?, Guid?, string?)"/> for a DER SubjectPublicKeyInfo.</summary>
    public Task EnsureNotCompromisedAsync(byte[] subjectPublicKeyInfoDer, string path, CancellationToken ct = default,
        Guid? certificateAuthorityId = null, Guid? spaceId = null, Guid? actorUserId = null, string? actorUsername = null)
        => EnsureNotCompromisedAsync(KeyCodec.PublicKey(subjectPublicKeyInfoDer), path, ct, certificateAuthorityId, spaceId, actorUserId, actorUsername);

    /// <summary><see cref="EnsureNotCompromisedAsync(AsymmetricKeyParameter, string, CancellationToken, Guid?, Guid?, Guid?, string?)"/> for a SubjectPublicKeyInfo.</summary>
    public Task EnsureNotCompromisedAsync(SubjectPublicKeyInfo subjectPublicKeyInfo, string path, CancellationToken ct = default,
        Guid? certificateAuthorityId = null, Guid? spaceId = null, Guid? actorUserId = null, string? actorUsername = null)
        => EnsureNotCompromisedAsync(KeyCodec.PublicKey(subjectPublicKeyInfo), path, ct, certificateAuthorityId, spaceId, actorUserId, actorUsername);

    /// <summary>The refusal every path answers: 400, <see cref="ErrorCodes.KeyRevokedForCompromise"/>, <see cref="RefusalMessage"/>.</summary>
    public static InvalidRequestException Refusal() => new(RefusalMessage, ErrorCodes.KeyRevokedForCompromise);

    /// <summary>A certificate row a key lookup found: what the guard and the flags judge it by.</summary>
    /// <param name="CertificateId">The certificate.</param>
    /// <param name="SerialNumber">Its serial.</param>
    /// <param name="IsCA">Whether it is a CA certificate.</param>
    /// <param name="Revoked">Whether it is revoked (on hold included).</param>
    /// <param name="RevocationReason">Its stored revocation reason.</param>
    /// <param name="NotAfter">When it expires.</param>
    /// <param name="IssuerCertificateId">The CA certificate that issued it.</param>
    /// <param name="SigningProfileId">The signing profile it was issued under.</param>
    public sealed record KeyHolder(Guid CertificateId, string SerialNumber, bool IsCA, bool Revoked, string? RevocationReason, DateTime NotAfter,
        Guid? IssuerCertificateId, Guid? SigningProfileId);

    /// <summary>
    /// The fingerprints a key is looked up by: its own and, for a composite key, each component's.
    /// </summary>
    /// <param name="key">A public key.</param>
    public static List<byte[]> Wanted(AsymmetricKeyParameter key) => [KeyFingerprint.Of(key), .. KeyFingerprint.ComponentsOf(key)];

    /// <summary>
    /// The certificates whose stored key matches any of <paramref name="wanted"/>: by their own
    /// fingerprint, or by a component of their composite key. Indexed lookups, one per fingerprint;
    /// rows not yet backfilled are not among them.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="wanted">The fingerprints (<see cref="Wanted"/>).</param>
    /// <param name="revokedOnly">Only revoked certificates (on hold included).</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<List<KeyHolder>> CertificatesOfKeyAsync(ModularCADbContext db, IReadOnlyList<byte[]> wanted, bool revokedOnly, CancellationToken ct = default)
    {
        var found = new List<KeyHolder>();
        foreach (var fingerprint in wanted.DistinctBy(Convert.ToHexString))
        {
            var byKey = db.Certificates.AsNoTracking().Where(c => c.SubjectPublicKeySha256 == fingerprint);
            if (revokedOnly)
                byKey = byKey.Where(c => c.Revoked);
            found.AddRange(await byKey
                .Select(c => new KeyHolder(c.CertificateId, c.SerialNumber, c.IsCA, c.Revoked, c.RevocationReason, c.NotAfter, c.IssuerCertificateId, c.SigningProfileId))
                .ToListAsync(ct));

            var byComponent = from k in db.CertificateKeyComponents.AsNoTracking()
                              join c in db.Certificates.AsNoTracking() on k.CertificateId equals c.CertificateId
                              where k.KeySha256 == fingerprint && (!revokedOnly || c.Revoked)
                              select new KeyHolder(c.CertificateId, c.SerialNumber, c.IsCA, c.Revoked, c.RevocationReason, c.NotAfter, c.IssuerCertificateId, c.SigningProfileId);
            found.AddRange(await byComponent.ToListAsync(ct));
        }
        return found.DistinctBy(f => f.CertificateId).ToList();
    }

    /// <summary>Which of <paramref name="certificateIds"/> are cross-certificates (<c>CaCertificates.Kind</c> = cross).</summary>
    /// <param name="db">The database.</param>
    /// <param name="certificateIds">The certificates.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<HashSet<Guid>> CrossCertificateIdsAsync(ModularCADbContext db, IReadOnlyCollection<Guid> certificateIds, CancellationToken ct = default)
    {
        if (certificateIds.Count == 0 || !CaKeyRing.KindIsMapped(db))
            return [];
        var ids = certificateIds.ToList();
        return (await db.CaCertificates.AsNoTracking()
                .Where(h => ids.Contains(h.CertificateId) && h.Kind == CaCertificateEntity.KindCross)
                .Select(h => h.CertificateId)
                .ToListAsync(ct))
            .ToHashSet();
    }

    /// <summary>
    /// The CA a certificate belongs to, with its space: for a CA certificate the CA it is of, for
    /// any other the CA that issued it (by its issuer certificate, else its signing profile's).
    /// Null when no CA can be named.
    /// </summary>
    public static async Task<IssuerChainResolver.CaOwner?> ScopeOfAsync(ModularCADbContext db, Guid certificateId, bool isCa,
        Guid? issuerCertificateId, Guid? signingProfileId, CancellationToken ct = default)
    {
        if (isCa && IssuerChainResolver.OwnerOf(db, certificateId) is { } own)
            return own;
        var issuer = issuerCertificateId;
        if (issuer == null && signingProfileId != null)
            issuer = await db.SigningProfiles.AsNoTracking().Where(p => p.Id == signingProfileId).Select(p => p.IssuerId).FirstOrDefaultAsync(ct);
        return issuer is Guid issuerId ? IssuerChainResolver.OwnerOf(db, issuerId) : null;
    }

    /// <summary>
    /// The revoked certificates not yet backfilled whose key matches <paramref name="wanted"/> and
    /// whose reason could make it compromised. The reason is filtered in the query, so it returns
    /// only those rows; each is parsed once per process, and one that cannot be read is remembered
    /// and warned about once. When none is left (other than unreadable ones), that is remembered
    /// until a revoked row with no fingerprint is saved in this process
    /// (<see cref="ModularCADbContext.UnfilledRevokedVersion"/>) or <see cref="NoneUnfilledFor"/>
    /// passes, which bounds how long a row revoked by another node unfilled goes unseen.
    /// </summary>
    private async Task<List<KeyHolder>> UnfilledRevokedMatchesAsync(IReadOnlyList<byte[]> wanted, CancellationToken ct)
    {
        var version = ModularCADbContext.UnfilledRevokedVersion;
        var store = StoreKey(_db);
        if (NoneUnfilled.TryGetValue(store, out var mark) && mark.Version == version && mark.Until > DateTime.UtcNow)
            return [];

        var unfilled = await _db.Certificates.AsNoTracking()
            .Where(c => c.SubjectPublicKeySha256 == null && c.Revoked && c.RevocationReason != null
                && CompromiseReasonNames.Contains(c.RevocationReason.Trim().ToLower()))
            .Select(c => new KeyHolder(c.CertificateId, c.SerialNumber, c.IsCA, c.Revoked, c.RevocationReason, c.NotAfter, c.IssuerCertificateId, c.SigningProfileId))
            .ToListAsync(ct);
        var relevant = unfilled
            .Where(c => IsCompromiseFor(c.RevocationReason, c.IsCA) && !UnreadableUnfilled.ContainsKey(c.CertificateId))
            .ToList();
        if (relevant.Count == 0)
        {
            NoneUnfilled[store] = new NoneUnfilledMark(version, DateTime.UtcNow + NoneUnfilledFor);
            return [];
        }

        var unknown = relevant.Where(c => !ParsedFingerprints.ContainsKey(c.CertificateId)).Select(c => c.CertificateId).ToList();
        foreach (var chunk in unknown.Chunk(200))
        {
            var rows = await _db.Certificates.AsNoTracking()
                .Where(c => chunk.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.RawCertificate, c.Pem })
                .ToListAsync(ct);
            foreach (var row in rows)
            {
                if (KeyFingerprint.TryOfStored(row.RawCertificate, row.Pem) is { } parsed)
                    ParsedFingerprints[row.CertificateId] = parsed;
                else if (UnreadableUnfilled.TryAdd(row.CertificateId, 0))
                    _logger?.LogWarning("Certificate {CertificateId} is revoked as compromised but cannot be read; its key is not checked against requests.", row.CertificateId);
            }
        }

        return relevant.Where(c => ParsedFingerprints.TryGetValue(c.CertificateId, out var stored) && Matches(stored, wanted)).ToList();
    }

    /// <summary>
    /// Which database <paramref name="db"/> opens, as a key: a hash of its connection string, or of
    /// its provider options for a store with none.
    /// </summary>
    internal static string StoreKey(ModularCADbContext db)
    {
        var identity = db.Database.IsRelational()
            ? db.Database.GetConnectionString() ?? string.Empty
            : string.Concat(db.GetService<IDbContextOptions>().Extensions.Select(e => e.GetType().Name + ":" + e.Info.LogFragment));
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(identity)));
    }

    /// <summary>Whether a stored key, or a component of it, is one of <paramref name="wanted"/>.</summary>
    private static bool Matches((byte[] Key, IReadOnlyList<byte[]> Components) stored, IReadOnlyList<byte[]> wanted)
        => wanted.Any(w => w.AsSpan().SequenceEqual(stored.Key) || stored.Components.Any(c => c.AsSpan().SequenceEqual(w)));

    /// <summary>Whether a stored reason names <paramref name="reason"/>, in any case.</summary>
    private static bool IsReason(string? stored, RevocationReason reason)
        => stored != null && string.Equals(stored.Trim(), reason.ToString(), StringComparison.OrdinalIgnoreCase);
}
