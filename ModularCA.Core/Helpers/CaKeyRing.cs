using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Helpers;

/// <summary>
/// The one place that answers which keys a CA has (<see cref="CaKeyGenerationEntity"/>), which of
/// them is active, which are still in service, and which certificates belong to which key
/// (<c>docs/plans/ca-rekey-design.md</c>, sections 1 and 4).
/// <para>
/// The CA row is authoritative for the <see cref="CaKeyGenerationEntity.StateActive"/>
/// generation: its head is the CA row's <c>CertificateId</c> and its helper certificates are the
/// CA row's, whatever the generation row's copy says, so every answer about the active key is the
/// answer the CA row gave before generations existed. A generation row is read for what the CA
/// row cannot say: a key that is no longer active, and the number of the active one. A CA with no
/// generation row yet (an install the start-time pass has not reached) has one key, the CA row's.
/// A context whose model does not map <see cref="CaKeyGenerationEntity"/> (one built for a schema
/// from before the table) has no generations either.
/// </para>
/// </summary>
public static partial class CaKeyRing
{
    /// <summary>Whether <paramref name="db"/>'s model maps the key generations; false only for a context built for an older schema.</summary>
    public static bool IsMapped(ModularCADbContext db)
        => db.Model.FindEntityType(typeof(CaKeyGenerationEntity)) != null;

    /// <summary>Whether <paramref name="db"/>'s model maps <see cref="CaCertificateEntity.Kind"/>; false only for a context built for an older schema.</summary>
    public static bool KindIsMapped(ModularCADbContext db)
        => db.Model.FindEntityType(typeof(CaCertificateEntity))?.FindProperty(nameof(CaCertificateEntity.Kind)) != null;

    /// <summary>
    /// Whether <paramref name="db"/>'s model maps what a root re-key's link certificates need
    /// (<see cref="CaCertificateEntity.WithdrawnAt"/>, <see cref="CaCertificateEntity.SignerKeyId"/>,
    /// <see cref="CaKeyGenerationEntity.LinkInChains"/>); false only for a context built for an older schema.
    /// </summary>
    public static bool LinksAreMapped(ModularCADbContext db)
        => db.Model.FindEntityType(typeof(CaCertificateEntity))?.FindProperty(nameof(CaCertificateEntity.WithdrawnAt)) != null;

    /// <summary>
    /// The certificate rows of <paramref name="db"/>'s <c>CaCertificates</c> that the CA signs
    /// under (<see cref="CaCertificateEntity.KindPrimary"/>), or every row when the model has no
    /// <see cref="CaCertificateEntity.Kind"/>, where every row is one.
    /// </summary>
    public static IQueryable<CaCertificateEntity> PrimaryCertificates(ModularCADbContext db)
        => KindIsMapped(db)
            ? db.CaCertificates.AsNoTracking().Where(h => h.Kind == CaCertificateEntity.KindPrimary)
            : db.CaCertificates.AsNoTracking();

    /// <summary>The id of a certificate's key: SHA-256 of its SubjectPublicKeyInfo, lower-case hex, as <see cref="CaCertificateHistory.KeyIdOf"/> computes it. Null when the key cannot be read.</summary>
    public static string? KeyIdOf(X509Certificate certificate)
    {
        try
        {
            return Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate)).GetDerEncoded()));
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Every generation row of CA <paramref name="caId"/>, by number. Empty for a CA the pass has not reached yet.</summary>
    public static async Task<List<CaKeyGenerationEntity>> GenerationsAsync(ModularCADbContext db, Guid caId, CancellationToken ct = default)
        => IsMapped(db)
            ? await db.CaKeyGenerations.AsNoTracking().Where(g => g.CertificateAuthorityId == caId).OrderBy(g => g.Generation).ToListAsync(ct)
            : [];

    /// <summary>The active generation row of CA <paramref name="caId"/>; null when none is recorded.</summary>
    public static async Task<CaKeyGenerationEntity?> ActiveAsync(ModularCADbContext db, Guid caId, CancellationToken ct = default)
        => IsMapped(db)
            ? await db.CaKeyGenerations.AsNoTracking()
                .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.State == CaKeyGenerationEntity.StateActive, ct)
            : null;

    /// <summary>
    /// The certificates CA <paramref name="caId"/> anchors "issued by this CA" with
    /// (<c>docs/plans/ca-rekey-design.md</c>, section 4): its current certificate first, the head of
    /// its active key, then the head of every generation in <see cref="CaKeyGenerationEntity.StateRevocationOnly"/>,
    /// newest first. With one key it is the current certificate alone, as before generations
    /// existed. Empty for an unknown CA or one without a certificate.
    /// </summary>
    public static async Task<List<Guid>> InServiceHeadsAsync(ModularCADbContext db, Guid caId, CancellationToken ct = default)
    {
        var current = await db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.Id == caId)
            .Select(ca => ca.CertificateId)
            .FirstOrDefaultAsync(ct);
        var heads = current is Guid id ? new List<Guid> { id } : [];
        foreach (var head in await RetainedHeadsOfAsync(db, caId, ct))
            if (!heads.Contains(head))
                heads.Add(head);
        return heads;
    }

    /// <summary>
    /// <paramref name="certificateId"/> first, then the head of every other in-service generation
    /// of the CA it is the head of (by the CA row, or by a generation row), newest first: what an
    /// anchor named by certificate (a signing profile's issuer) widens to. With one key it is
    /// <paramref name="certificateId"/> alone.
    /// </summary>
    public static async Task<List<Guid>> InServiceHeadsWithAsync(ModularCADbContext db, Guid certificateId, CancellationToken ct = default)
    {
        var heads = new List<Guid> { certificateId };
        if (!IsMapped(db))
            return heads;
        var caId = await db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.CertificateId == certificateId)
            .Select(ca => (Guid?)ca.Id)
            .FirstOrDefaultAsync(ct)
            ?? await db.CaKeyGenerations.AsNoTracking()
                .Where(g => g.HeadCertificateId == certificateId)
                .Select(g => (Guid?)g.CertificateAuthorityId)
                .FirstOrDefaultAsync(ct);
        if (caId is not Guid owner)
            return heads;
        foreach (var head in await RetainedHeadsOfAsync(db, owner, ct))
            if (!heads.Contains(head))
                heads.Add(head);
        return heads;
    }

    /// <summary>The heads of CA <paramref name="caId"/>'s generations in <see cref="CaKeyGenerationEntity.StateRevocationOnly"/>, newest first.</summary>
    private static async Task<List<Guid>> RetainedHeadsOfAsync(ModularCADbContext db, Guid caId, CancellationToken ct)
        => IsMapped(db)
            ? await db.CaKeyGenerations.AsNoTracking()
                .Where(g => g.CertificateAuthorityId == caId && g.State == CaKeyGenerationEntity.StateRevocationOnly)
                .OrderByDescending(g => g.Generation)
                .Select(g => g.HeadCertificateId)
                .ToListAsync(ct)
            : [];

    /// <summary>
    /// The heads of every generation in <see cref="CaKeyGenerationEntity.StateRevocationOnly"/> of
    /// the CAs <paramref name="caIds"/> names (every CA when null), with their CA: the in-service
    /// certificates a list of CA certificates read from the CA rows leaves out. With
    /// <paramref name="includeRetired"/>, the heads of <see cref="CaKeyGenerationEntity.StateRetired"/>
    /// generations too, whose OCSP responder still answers; never as a trust anchor. Synchronous, for
    /// the loaders that read at start or off the request path. Empty while no CA has been re-keyed.
    /// </summary>
    public static List<(Guid CaId, Guid HeadCertificateId)> RetainedHeads(ModularCADbContext db, IReadOnlyCollection<Guid>? caIds = null, bool includeRetired = false)
    {
        if (!IsMapped(db))
            return [];
        var query = db.CaKeyGenerations.AsNoTracking()
            .Where(g => g.State == CaKeyGenerationEntity.StateRevocationOnly || (includeRetired && g.State == CaKeyGenerationEntity.StateRetired));
        if (caIds != null)
            query = query.Where(g => caIds.Contains(g.CertificateAuthorityId));
        return query.OrderBy(g => g.CertificateAuthorityId).ThenByDescending(g => g.Generation)
            .Select(g => new { g.CertificateAuthorityId, g.HeadCertificateId })
            .AsEnumerable()
            .Select(g => (g.CertificateAuthorityId, g.HeadCertificateId))
            .ToList();
    }

    /// <summary>The generation of CA <paramref name="caId"/> whose key is <paramref name="keyId"/>, in any state; null when none is recorded.</summary>
    public static async Task<CaKeyGenerationEntity?> GenerationOfKeyAsync(ModularCADbContext db, Guid caId, string keyId, CancellationToken ct = default)
        => IsMapped(db)
            ? await db.CaKeyGenerations.AsNoTracking()
                .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.KeyId == keyId, ct)
            : null;

    /// <summary>
    /// The generation of CA <paramref name="caId"/> that holds <paramref name="certificate"/>'s
    /// key when it is not the active one; null for the active key (the CA row answers for it), for
    /// a key no generation records, and for a CA with no generation row.
    /// </summary>
    public static async Task<CaKeyGenerationEntity?> NonActiveGenerationOfAsync(ModularCADbContext db, Guid caId, X509Certificate certificate, CancellationToken ct = default)
    {
        if (!IsMapped(db) || KeyIdOf(certificate) is not { } keyId)
            return null;
        var generation = await GenerationOfKeyAsync(db, caId, keyId, ct);
        return generation is { State: not CaKeyGenerationEntity.StateActive } ? generation : null;
    }

    /// <summary>
    /// The generation that holds the key of CA certificate <paramref name="certificateId"/>: the
    /// one its <c>CaCertificates</c> row's key names, else, for the certificate a CA row names,
    /// that CA's active generation. Null when neither is recorded.
    /// </summary>
    public static async Task<CaKeyGenerationEntity?> GenerationOfCertificateAsync(ModularCADbContext db, Guid certificateId, CancellationToken ct = default)
    {
        if (!IsMapped(db))
            return null;
        var recorded = await db.CaCertificates.AsNoTracking()
            .Where(h => h.CertificateId == certificateId)
            .Select(h => new { h.CertificateAuthorityId, h.KeyId })
            .FirstOrDefaultAsync(ct);
        if (recorded != null && await GenerationOfKeyAsync(db, recorded.CertificateAuthorityId, recorded.KeyId, ct) is { } byKey)
            return byKey;
        var caId = await db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.CertificateId == certificateId)
            .Select(ca => (Guid?)ca.Id)
            .FirstOrDefaultAsync(ct);
        return caId is Guid id ? await ActiveAsync(db, id, ct) : null;
    }

    /// <summary>
    /// The certificates of <paramref name="generation"/>: the CA's <c>CaCertificates</c> rows over
    /// its key that the CA signs under, oldest first, and, for the active generation, the CA row's
    /// current certificate when no row records it yet.
    /// </summary>
    public static async Task<List<Guid>> CertificateIdsAsync(ModularCADbContext db, CaKeyGenerationEntity generation, CancellationToken ct = default)
    {
        var ids = await PrimaryCertificates(db)
            .Where(h => h.CertificateAuthorityId == generation.CertificateAuthorityId && h.KeyId == generation.KeyId)
            .OrderBy(h => h.ActivatedAt)
            .Select(h => h.CertificateId)
            .ToListAsync(ct);
        if (generation.State == CaKeyGenerationEntity.StateActive)
        {
            var current = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
                .Where(ca => ca.Id == generation.CertificateAuthorityId)
                .Select(ca => ca.CertificateId)
                .FirstOrDefaultAsync(ct);
            if (current is Guid id && !ids.Contains(id))
                ids.Add(id);
        }
        return ids;
    }

    /// <summary>A CA certificate that is the head of one of its CA's keys, with the CA's label and the key's generation number.</summary>
    /// <param name="CaId">The CA.</param>
    /// <param name="SpaceId">The CA's space; null for an instance CA.</param>
    /// <param name="Label">The CA's label.</param>
    /// <param name="Generation">The key's generation number: 1 for a CA with no generation row.</param>
    /// <param name="Active">Whether it is the active key, whose head the CA row names.</param>
    public sealed record HeadOf(Guid CaId, Guid? SpaceId, string? Label, int Generation, bool Active);

    /// <summary>
    /// What <paramref name="certificateId"/> is the head of: the active key of the CA whose row
    /// names it (numbered by its active generation row, else 1), or a key of a CA that is not
    /// active (by the generation row whose head it is). Null for any other certificate. Deleted
    /// CAs are left out, as the CA rows' query filter leaves them out everywhere.
    /// </summary>
    public static async Task<HeadOf?> HeadAsync(ModularCADbContext db, Guid certificateId, CancellationToken ct = default)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.CertificateId == certificateId)
            .Select(c => new { c.Id, c.SpaceId, c.Label })
            .FirstOrDefaultAsync(ct);
        if (ca != null)
            return new HeadOf(ca.Id, ca.SpaceId, ca.Label, (await ActiveAsync(db, ca.Id, ct))?.Generation ?? 1, true);
        if (!IsMapped(db))
            return null;
        var retained = await (from g in db.CaKeyGenerations.AsNoTracking()
                              join c in db.CertificateAuthorities.AsNoTracking() on g.CertificateAuthorityId equals c.Id
                              where g.HeadCertificateId == certificateId && g.State != CaKeyGenerationEntity.StateActive
                              orderby g.Generation descending
                              select new { c.Id, c.SpaceId, c.Label, g.Generation }).FirstOrDefaultAsync(ct);
        return retained == null ? null : new HeadOf(retained.Id, retained.SpaceId, retained.Label, retained.Generation, false);
    }

    /// <summary>
    /// The path segment the URLs of a key's certificates name it by: the CA's label for
    /// generation 1, which every certificate issued before a re-key carries, and
    /// <c>{label}.g{n}</c> for generation n. A dot occurs in neither a label nor a serial, so the
    /// two forms cannot be confused with either.
    /// </summary>
    public static string PathSegment(string label, int generation)
        => generation <= 1 ? label : $"{label}.g{generation}";

    [GeneratedRegex("^(?<label>[^.]+)\\.g(?<n>[0-9]{1,9})$", RegexOptions.CultureInvariant)]
    private static partial Regex GenerationSegment();

    /// <summary>
    /// The CA certificate a path segment names by label (<see cref="PathSegment"/>): a plain label
    /// is the head of the CA's generation 1, which is its current certificate while generation 1
    /// is active; <c>{label}.g{n}</c> (n of 2 or more) is the head of generation n, while that key
    /// is staged, active, revocation-only or retired. Null when the label names no CA with a
    /// certificate, or the generation does not exist or is pending or abandoned.
    /// </summary>
    public static async Task<Guid?> ResolveLabelAsync(ModularCADbContext db, string segment, CancellationToken ct = default)
    {
        // The segment as a label first, so a label stored before the alphabet was enforced keeps
        // resolving as it did even if it reads like a generation name.
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Label == segment && c.CertificateId != null)
            .Select(c => new { c.Id, c.CertificateId })
            .FirstOrDefaultAsync(ct);
        var match = ca == null ? GenerationSegment().Match(segment) : Match.Empty;
        if (match.Success)
        {
            var label = match.Groups["label"].Value;
            ca = await db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.Label == label && c.CertificateId != null)
                .Select(c => new { c.Id, c.CertificateId })
                .FirstOrDefaultAsync(ct);
        }
        if (ca == null)
            return null;

        if (!match.Success)
        {
            if (!IsMapped(db))
                return ca.CertificateId;
            var first = await db.CaKeyGenerations.AsNoTracking()
                .FirstOrDefaultAsync(g => g.CertificateAuthorityId == ca.Id && g.Generation == 1, ct);
            return first == null || first.State == CaKeyGenerationEntity.StateActive ? ca.CertificateId : first.HeadCertificateId;
        }

        if (!int.TryParse(match.Groups["n"].Value, out var number) || number < 2 || !IsMapped(db))
            return null;
        var generation = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.CertificateAuthorityId == ca.Id && g.Generation == number, ct);
        return generation?.State switch
        {
            CaKeyGenerationEntity.StateActive => ca.CertificateId,
            CaKeyGenerationEntity.StateStaged or CaKeyGenerationEntity.StateRevocationOnly or CaKeyGenerationEntity.StateRetired => generation.HeadCertificateId,
            _ => null,
        };
    }

    /// <summary>
    /// The generation-1 row of a CA being created, active, over <paramref name="certificate"/>'s
    /// key, with the CA row's helper certificates and key storage; added in the transaction that
    /// creates the CA. Null when the certificate's key cannot be read: the start-time pass then
    /// writes it (<see cref="CaCertificateHistory.EnsureGenerationRowsAsync"/>).
    /// </summary>
    public static CaKeyGenerationEntity? InitialGeneration(CertificateAuthorityEntity ca, CertificateEntity certificate, DateTime activatedAt, string? actor = null)
    {
        if (CaCertificateHistory.KeyIdOf(certificate) is not { } keyId)
            return null;
        return new CaKeyGenerationEntity
        {
            CertificateAuthorityId = ca.Id,
            Generation = 1,
            KeyId = keyId,
            KeyAlgorithm = KeyAlgorithmOf(certificate),
            State = CaKeyGenerationEntity.StateActive,
            HeadCertificateId = certificate.CertificateId,
            OcspResponderCertificateId = ca.OcspResponderCertificateId,
            TsaCertificateId = ca.TsaCertificateId,
            CmpSigningCertificateId = ca.CmpSigningCertificateId,
            KeyStorageType = ca.KeyStorageType,
            HsmKeyLabel = ca.HsmKeyLabel,
            ActivatedAt = activatedAt,
            Actor = actor,
        };
    }

    /// <summary>A certificate's key as the product names it (<see cref="AlgorithmFamily.Describe"/>), at most 64 characters; empty when it cannot be read.</summary>
    internal static string KeyAlgorithmOf(CertificateEntity certificate)
    {
        try
        {
            var parsed = certificate.RawCertificate is { Length: > 0 } ? new X509Certificate(certificate.RawCertificate) : CertificateUtil.ParseFromPem(certificate.Pem);
            var name = AlgorithmFamily.Describe(KeyCodec.PublicKeyOf(parsed));
            return name.Length <= 64 ? name : name[..64];
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }

    /// <summary>
    /// Copies the CA row's helper certificates and key storage onto its active generation row,
    /// which mirrors them, in the change set of <paramref name="db"/>: the caller's save writes
    /// it. Nothing when the CA has no active generation row yet.
    /// </summary>
    public static async Task MirrorActiveAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
    {
        if (IsMapped(db) && await TrackedActiveAsync(db, ca.Id, ct) is { } active)
            CopyFromCa(active, ca);
    }

    /// <summary>As <see cref="MirrorActiveAsync"/>, for a caller that works synchronously (bootstrap).</summary>
    public static void MirrorActive(ModularCADbContext db, CertificateAuthorityEntity ca)
    {
        if (!IsMapped(db))
            return;
        var active = db.CaKeyGenerations.Local.FirstOrDefault(g => g.CertificateAuthorityId == ca.Id && g.State == CaKeyGenerationEntity.StateActive)
                     ?? db.CaKeyGenerations.FirstOrDefault(g => g.CertificateAuthorityId == ca.Id && g.State == CaKeyGenerationEntity.StateActive);
        if (active != null)
            CopyFromCa(active, ca);
    }

    /// <summary>Copies what the CA row holds for its active key onto <paramref name="active"/>.</summary>
    private static void CopyFromCa(CaKeyGenerationEntity active, CertificateAuthorityEntity ca)
    {
        active.OcspResponderCertificateId = ca.OcspResponderCertificateId;
        active.TsaCertificateId = ca.TsaCertificateId;
        active.CmpSigningCertificateId = ca.CmpSigningCertificateId;
        active.KeyStorageType = ca.KeyStorageType;
        active.HsmKeyLabel = ca.HsmKeyLabel;
    }

    /// <summary>
    /// A renewal over the same key: the CA's active generation keeps its key and takes
    /// <paramref name="renewed"/> as its head, in the change set of <paramref name="db"/> (the
    /// renewal's transaction saves it). A CA the start-time pass has not reached yet gets its
    /// generation-1 row here, with the renewed certificate as its head, active since
    /// <paramref name="keyActivatedAt"/> (when the key's first certificate became the CA's).
    /// </summary>
    public static async Task MoveActiveHeadAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CertificateEntity renewed, DateTime keyActivatedAt, CancellationToken ct = default)
    {
        if (!IsMapped(db))
            return;
        if (await TrackedActiveAsync(db, ca.Id, ct) is { } active)
        {
            active.HeadCertificateId = renewed.CertificateId;
            return;
        }
        if (await db.CaKeyGenerations.AnyAsync(g => g.CertificateAuthorityId == ca.Id, ct))
            return;
        if (InitialGeneration(ca, renewed, keyActivatedAt) is { } first)
            db.CaKeyGenerations.Add(first);
    }

    /// <summary>The active generation row of CA <paramref name="caId"/>, tracked: from the change tracker when it was just added, else from the database.</summary>
    private static async Task<CaKeyGenerationEntity?> TrackedActiveAsync(ModularCADbContext db, Guid caId, CancellationToken ct)
        => db.CaKeyGenerations.Local.FirstOrDefault(g => g.CertificateAuthorityId == caId && g.State == CaKeyGenerationEntity.StateActive)
           ?? await db.CaKeyGenerations.FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.State == CaKeyGenerationEntity.StateActive, ct);
}
