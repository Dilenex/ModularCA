using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Helpers;

/// <summary>
/// The issuer chain a PKCS#12 carries beside an end-entity certificate, and the CA the
/// certificate belongs to. Shared by the stored-key export and the held-key delivery so both
/// files carry the same chain for the same certificate.
/// </summary>
/// <param name="Chain">DER-encoded issuer certificates, nearest issuer first.</param>
/// <param name="CaId">The issuing CA, when one can be resolved.</param>
/// <param name="SpaceId">The issuing CA's space.</param>
public sealed record IssuerChain(List<byte[]> Chain, Guid? CaId, Guid? SpaceId);

/// <summary>
/// The single implementation of "walk up the issuers" for a stored certificate. Each hop follows
/// the certificate's own <see cref="CertificateEntity.IssuerCertificateId"/>, falling back to its
/// signing profile's issuer and, for a CA certificate, its CA row's parent.
/// </summary>
public static class IssuerChainResolver
{
    private sealed record CaRef(Guid Id, Guid? SpaceId, Guid? ParentCertificateId);

    private sealed record Hop(CertificateEntity Cert, Guid? ProfileIssuerId, CaRef? Ca);

    /// <summary>
    /// Resolves the chain for <paramref name="certEntity"/> as DER, plus the issuing CA and its
    /// space. The direct issuer is always included, and the root only when it is the direct
    /// issuer, so a PKCS#12 carries what a client needs to present and not the trust anchor it
    /// should already hold. With <paramref name="includeChain"/> false only the CA and space are resolved.
    /// </summary>
    public static async Task<IssuerChain> ResolveAsync(ModularCADbContext db, CertificateEntity certEntity, bool includeChain)
    {
        var chain = new List<byte[]>();
        Hop? self = null;
        var selfLoaded = false;
        async Task<Hop?> SelfAsync()
        {
            if (!selfLoaded)
            {
                self = await LoadHopAsync(db, certEntity.CertificateId);
                selfLoaded = true;
            }
            return self;
        }
        async Task<Guid?> ProfileIssuerAsync() => await ProfileIssuerIdAsync(db, certEntity,
            certEntity.SigningProfile == null && certEntity.SigningProfileId != null ? await SelfAsync() : null);

        var issuerId = certEntity.IssuerCertificateId is Guid linked
            ? (linked == certEntity.CertificateId ? null : linked)
            : NextIssuerId(certEntity, await ProfileIssuerAsync(), certEntity.IsCA ? (await SelfAsync())?.Ca : null);
        if (issuerId is not Guid firstId)
            return new IssuerChain(chain, null, null);

        var issuerHop = await LoadHopAsync(db, firstId);
        var owner = issuerHop?.Ca;
        if (owner == null && issuerHop != null)
            owner = SupersededOwner(db, issuerHop.Cert);
        if (owner == null)
        {
            var fallbackId = await ProfileIssuerAsync();
            if (fallbackId != null && fallbackId != firstId)
                owner = await db.CertificateAuthorities.AsNoTracking()
                    .Where(ca => ca.CertificateId == fallbackId)
                    .Select(ca => new CaRef(ca.Id, ca.SpaceId, null))
                    .FirstOrDefaultAsync();
        }
        if (!includeChain || issuerHop == null)
            return new IssuerChain(chain, owner?.Id, owner?.SpaceId);

        foreach (var issuer in await WalkAsync(db, certEntity, issuerHop))
            chain.Add(CertificateUtil.ParseFromPem(issuer.Pem).GetEncoded());
        return new IssuerChain(chain, owner?.Id, owner?.SpaceId);
    }

    /// <summary>
    /// Returns the issuer certificates above <paramref name="cert"/>, nearest first. A self-signed
    /// root is included only when it is the direct issuer; an unresolvable parent or a cycle ends the walk.
    /// </summary>
    public static Task<List<CertificateEntity>> ResolveIssuerCertificatesAsync(ModularCADbContext db, CertificateEntity cert)
        => ResolveAboveAsync(db, cert, includeRoot: false);

    /// <summary>
    /// Returns every CA certificate above <paramref name="cert"/>, nearest first, up to and
    /// including the self-signed root however far up it is: the certification path whose name
    /// constraints bind a certificate <paramref name="cert"/> issues. An unresolvable parent or a
    /// cycle ends the walk.
    /// </summary>
    public static Task<List<CertificateEntity>> ResolveIssuerPathAsync(ModularCADbContext db, CertificateEntity cert)
        => ResolveAboveAsync(db, cert, includeRoot: true);

    /// <summary>
    /// The chain an enrollment answer and an EST <c>cacerts</c> carry for issuer certificate
    /// <paramref name="issuerCertificateId"/>: it, then every certificate above it up to the root
    /// (each hop by the certificate's own issuer link first, so a CA not yet re-certified after its
    /// parent's re-key chains to the parent's earlier certificate), then, when the root is the
    /// active head of a root, its one bridge (<see cref="CaKeyRing.ChainBridgeAsync"/>): the
    /// <c>NewWithOld</c> link of a re-keyed root, or the cross-certificate the operator put in
    /// chains. Empty when the issuer is not stored.
    /// </summary>
    public static async Task<List<CertificateEntity>> ServedChainAsync(ModularCADbContext db, Guid issuerCertificateId, CancellationToken ct = default)
    {
        var issuer = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == issuerCertificateId, ct);
        if (issuer == null)
            return [];
        var chain = new List<CertificateEntity> { issuer };
        chain.AddRange(await ResolveIssuerPathAsync(db, issuer));
        if (await CaKeyRing.ChainBridgeAsync(db, chain[^1].CertificateId, DateTime.UtcNow, ct) is { } bridge)
            chain.Add(bridge);
        return chain;
    }

    /// <summary>
    /// The issuer certificates above <paramref name="cert"/>, nearest first; the root is included
    /// when it is the direct issuer, or always with <paramref name="includeRoot"/>.
    /// </summary>
    private static async Task<List<CertificateEntity>> ResolveAboveAsync(ModularCADbContext db, CertificateEntity cert, bool includeRoot)
    {
        Guid? firstId;
        if (cert.IssuerCertificateId is Guid linked)
            firstId = linked == cert.CertificateId ? null : linked;
        else
        {
            var self = await LoadHopAsync(db, cert.CertificateId);
            firstId = NextIssuerId(cert, await ProfileIssuerIdAsync(db, cert, self), self?.Ca);
        }
        if (firstId is not Guid id)
            return [];
        var first = await LoadHopAsync(db, id);
        return first == null ? [] : await WalkAsync(db, cert, first, includeRoot);
    }

    /// <summary>
    /// Walks up from <paramref name="first"/>, nearest first. A root ends the walk and is kept when
    /// it is the first hop or <paramref name="includeRoot"/> is set.
    /// </summary>
    private static async Task<List<CertificateEntity>> WalkAsync(ModularCADbContext db, CertificateEntity cert, Hop first, bool includeRoot = false)
    {
        var chain = new List<CertificateEntity>();
        var visited = new HashSet<Guid> { cert.CertificateId };
        Hop? hop = first;

        while (hop != null && visited.Add(hop.Cert.CertificateId))
        {
            var issuer = hop.Cert;
            if (IsRoot(issuer))
            {
                if (chain.Count == 0 || includeRoot)
                    chain.Add(issuer);
                break;
            }

            chain.Add(issuer);
            if (NextIssuerId(issuer, hop.ProfileIssuerId, hop.Ca) is not Guid nextId)
                break;
            hop = await LoadHopAsync(db, nextId);
        }
        return chain;
    }

    /// <summary>Whether <paramref name="cert"/> is a root: its issuer link points at itself, or, with no link, its subject and issuer DNs match.</summary>
    private static bool IsRoot(CertificateEntity cert) =>
        cert.IssuerCertificateId is Guid issuerId
            ? issuerId == cert.CertificateId
            : !string.IsNullOrEmpty(cert.Issuer) && string.Equals(cert.SubjectDN, cert.Issuer, StringComparison.OrdinalIgnoreCase);

    /// <summary>The certificate id of <paramref name="cert"/>'s issuer, or null when it is self-signed or cannot be resolved.</summary>
    private static Guid? NextIssuerId(CertificateEntity cert, Guid? profileIssuerId, CaRef? ownCa)
    {
        if (cert.IssuerCertificateId is Guid issuerCertId)
            return issuerCertId == cert.CertificateId ? null : issuerCertId;
        if (profileIssuerId != null && profileIssuerId != cert.CertificateId)
            return profileIssuerId;
        return cert.IsCA ? ownCa?.ParentCertificateId : null;
    }

    /// <summary>The issuer named by <paramref name="cert"/>'s signing profile, preferring a loaded navigation, then <paramref name="self"/>.</summary>
    private static async Task<Guid?> ProfileIssuerIdAsync(ModularCADbContext db, CertificateEntity cert, Hop? self)
    {
        if (cert.SigningProfile != null)
            return cert.SigningProfile.IssuerId;
        if (cert.SigningProfileId == null)
            return null;
        if (self != null)
            return self.ProfileIssuerId;
        return await db.SigningProfiles.AsNoTracking()
            .Where(sp => sp.Id == cert.SigningProfileId)
            .Select(sp => sp.IssuerId)
            .FirstOrDefaultAsync();
    }

    /// <summary>
    /// Loads a certificate with its signing profile's issuer and the CA row it is the certificate
    /// of, in one query that projects each CA row whole, so the CA id, space and parent can never
    /// come from different rows. More than one CA row naming the certificate is ambiguous and
    /// yields no CA rather than a guess.
    /// </summary>
    private static async Task<Hop?> LoadHopAsync(ModularCADbContext db, Guid certificateId)
    {
        var row = await db.Certificates.AsNoTracking()
            .Where(c => c.CertificateId == certificateId)
            .Select(c => new
            {
                Cert = c,
                ProfileIssuerId = db.SigningProfiles.Where(sp => sp.Id == c.SigningProfileId).Select(sp => sp.IssuerId).FirstOrDefault(),
                Cas = db.CertificateAuthorities
                    .Where(ca => ca.CertificateId == c.CertificateId)
                    .Select(ca => new CaRef(ca.Id, ca.SpaceId, ca.ParentCa == null ? null : ca.ParentCa.CertificateId))
                    .Take(2)
                    .ToList(),
            })
            .FirstOrDefaultAsync();
        if (row == null)
            return null;
        return new Hop(row.Cert, row.ProfileIssuerId, row.Cas.Count == 1 ? row.Cas[0] : null);
    }

    /// <summary>A CA certificate's owning CA and that CA's space.</summary>
    /// <param name="CaId">The owning CA.</param>
    /// <param name="SpaceId">The owning CA's space; null for an instance CA.</param>
    public sealed record CaOwner(Guid CaId, Guid? SpaceId);

    private sealed record OwnerCandidate(Guid Id, Guid? SpaceId, string SubjectDn, string? Issuer, string Pem);

    /// <summary>
    /// The CA that owns <paramref name="certificateId"/> as a CA certificate: the CA whose current
    /// certificate it is, or, for a superseded CA certificate, the CA it was superseded within:
    /// the one <c>CaCertificates</c> records for it (every certificate a renewal superseded has a
    /// row), else the one <see cref="PickSupersededOwner"/> works out for a row older than that
    /// table. Null for a certificate no CA owns. This is the
    /// single definition of "a certificate belonging to a CA" that certificate access scoping and
    /// the console's scope filters share.
    /// </summary>
    public static CaOwner? OwnerOf(ModularCADbContext db, Guid certificateId)
        => OwnerOf(db, certificateId, null);

    /// <summary>
    /// As <see cref="OwnerOf(ModularCADbContext, Guid)"/>, for a certificate row already loaded.
    /// </summary>
    public static CaOwner? OwnerOf(ModularCADbContext db, CertificateEntity cert)
        => OwnerOf(db, cert.CertificateId, cert);

    private static CaOwner? OwnerOf(ModularCADbContext db, Guid certificateId, CertificateEntity? loaded)
    {
        var current = db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.CertificateId == certificateId)
            .Select(ca => new CaOwner(ca.Id, ca.SpaceId))
            .Take(2).ToList();
        if (current.Count > 0)
            return current.Count == 1 ? current[0] : null;

        // A certificate the CA's history names is that CA's, with no guessing.
        if (RecordedOwner(db, certificateId) is { } recorded)
            return recorded;

        var cert = loaded ?? db.Certificates.AsNoTracking().FirstOrDefault(c => c.CertificateId == certificateId);
        if (cert == null || !cert.IsCA || string.IsNullOrEmpty(cert.SubjectDN))
            return null;

        var candidates = db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.Certificate != null && ca.Certificate.SubjectDN == cert.SubjectDN)
            .Select(ca => new OwnerCandidate(ca.Id, ca.SpaceId, ca.Certificate!.SubjectDN, ca.Certificate.Issuer, ca.Certificate.Pem))
            .ToList();
        if (candidates.Count == 0)
            return null;

        var profileIssuer = cert.SigningProfileId == null ? null
            : db.SigningProfiles.AsNoTracking().Where(sp => sp.Id == cert.SigningProfileId).Select(sp => sp.IssuerId).FirstOrDefault();
        var hintIds = SpaceHintCertificateIds(cert, profileIssuer);
        var hintRow = hintIds.Count == 0 ? null
            : db.CertificateAuthorities.AsNoTracking()
                .Where(ca => ca.CertificateId != null && hintIds.Contains(ca.CertificateId.Value))
                .Select(ca => new { ca.SpaceId }).FirstOrDefault();
        return PickSupersededOwner(cert, candidates, hintRow != null, hintRow?.SpaceId);
    }

    /// <summary>
    /// The CA that <c>CaCertificates</c> records <paramref name="certificateId"/> under: a
    /// certificate a renewal superseded, or the first certificate of a CA created since that
    /// table exists. Null when no row names it, or the CA is deleted.
    /// </summary>
    private static CaOwner? RecordedOwner(ModularCADbContext db, Guid certificateId)
        => (from history in db.CaCertificates.AsNoTracking()
            join ca in db.CertificateAuthorities.AsNoTracking() on history.CertificateAuthorityId equals ca.Id
            where history.CertificateId == certificateId
            select new CaOwner(ca.Id, ca.SpaceId)).FirstOrDefault();

    /// <summary>
    /// The certificate id under which the CA that owns <paramref name="caCertificateId"/> keeps
    /// what belongs to the key of <paramref name="caCertificateId"/>: its CRL schedule and CRLs,
    /// its service URLs, and for the active key its signing profiles. That is the head of the
    /// key generation holding that key (<see cref="CaKeyRing"/>): the CA's current certificate
    /// when <paramref name="caCertificateId"/> is that certificate or an earlier one over the same
    /// key, and the head of a key that is no longer active when it is one of that key's
    /// certificates. A renewal moves those rows to the new certificate, and a caller that still
    /// holds the earlier id (a leaf's <c>IssuerCertificateId</c>, a serial in an old URL) is
    /// brought to it here. Any other id is returned as it is: a certificate no CA owns, or one
    /// over a key no generation of its CA records, has its own.
    /// </summary>
    public static async Task<Guid> CurrentSameKeyCertificateIdAsync(ModularCADbContext db, Guid caCertificateId, CancellationToken ct = default)
    {
        if (await db.CertificateAuthorities.AsNoTracking().AnyAsync(ca => ca.CertificateId == caCertificateId, ct))
            return caCertificateId;
        if (OwnerOf(db, caCertificateId) is not { } owner)
            return caCertificateId;

        var currentId = await db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.Id == owner.CaId)
            .Select(ca => ca.CertificateId)
            .FirstOrDefaultAsync(ct);
        var pems = await db.Certificates.AsNoTracking()
            .Where(c => c.CertificateId == currentId || c.CertificateId == caCertificateId)
            .Select(c => new { c.CertificateId, c.Pem })
            .ToListAsync(ct);
        var mine = pems.FirstOrDefault(p => p.CertificateId == caCertificateId)?.Pem;
        var theirs = currentId is Guid id ? pems.FirstOrDefault(p => p.CertificateId == id)?.Pem : null;
        if (mine != null && theirs != null && PublicKey(mine) is { } a && PublicKey(theirs) is { } b && a.AsSpan().SequenceEqual(b))
            return currentId!.Value;

        // A certificate over a key the CA no longer issues with belongs to that key's generation.
        if (mine != null && CaKeyRing.IsMapped(db) && Parse(mine) is { } parsed
            && await CaKeyRing.NonActiveGenerationOfAsync(db, owner.CaId, parsed, ct) is { } generation)
            return generation.HeadCertificateId;
        return caCertificateId;
    }

    /// <summary>A certificate from its PEM, or null when it cannot be read.</summary>
    private static Org.BouncyCastle.X509.X509Certificate? Parse(string pem)
    {
        try { return CertificateUtil.ParseFromPem(pem); }
        catch { return null; }
    }

    /// <summary>
    /// Whether CA <paramref name="caId"/> has issued any certificate: a row whose
    /// <c>IssuerCertificateId</c> is one of the CA's own certificates, its current one or a
    /// superseded one (per <see cref="OwnerOf(ModularCADbContext, Guid)"/>), or a legacy row with no
    /// <c>IssuerCertificateId</c> whose issuer DN is the CA's subject DN, other than those
    /// certificates themselves. The DN match over-counts rather than misses, which only blocks a
    /// relabel. A CA without an X.509 certificate has issued none.
    /// </summary>
    public static async Task<bool> HasIssuedAsync(ModularCADbContext db, Guid caId)
    {
        var owned = await CaCertificateIdsAsync(db, caId);
        if (owned.Count == 0)
            return false;

        var subject = await db.Certificates.AsNoTracking()
            .Where(c => c.CertificateId == owned[0])
            .Select(c => c.SubjectDN)
            .FirstOrDefaultAsync();
        if (string.IsNullOrEmpty(subject))
            subject = null;
        return await db.Certificates.AsNoTracking()
            .AnyAsync(c => !owned.Contains(c.CertificateId)
                && ((c.IssuerCertificateId != null && owned.Contains(c.IssuerCertificateId.Value))
                    || (c.IssuerCertificateId == null && subject != null && c.Issuer == subject)));
    }

    /// <summary>
    /// The CA certificates CA <paramref name="caId"/> signs under, over every key it has had: its
    /// current certificate first, then every superseded CA certificate with the same subject that
    /// <see cref="OwnerOf(ModularCADbContext, Guid)"/> assigns to it, and every certificate
    /// <c>CaCertificates</c> records for it, leaving out the link and cross-certificates it
    /// records (any kind but <see cref="CaCertificateEntity.KindPrimary"/>), which certify its key
    /// under another and sign nothing. Empty for an unknown CA or one without an X.509 certificate.
    /// </summary>
    public static async Task<List<Guid>> CaCertificateIdsAsync(ModularCADbContext db, Guid caId, CancellationToken ct = default)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId)
            .Select(c => new { c.CertificateId, Subject = c.Certificate == null ? null : c.Certificate.SubjectDN })
            .FirstOrDefaultAsync(ct);
        if (ca?.CertificateId is not Guid currentId)
            return [];

        var owned = new List<Guid> { currentId };
        if (!string.IsNullOrEmpty(ca.Subject))
        {
            var siblings = await db.Certificates.AsNoTracking()
                .Where(c => c.IsCA && c.SubjectDN == ca.Subject && c.CertificateId != currentId)
                .Select(c => c.CertificateId)
                .ToListAsync(ct);
            var notPrimary = await NotPrimaryAsync(db, siblings, ct);
            owned.AddRange(siblings.Where(id => !notPrimary.Contains(id) && OwnerOf(db, id)?.CaId == caId));
        }
        var recorded = await CaKeyRing.PrimaryCertificates(db)
            .Where(h => h.CertificateAuthorityId == caId)
            .Select(h => h.CertificateId)
            .ToListAsync(ct);
        owned.AddRange(recorded.Where(id => !owned.Contains(id)));
        return owned;
    }

    /// <summary>
    /// Those of <paramref name="certificateIds"/> that <c>CaCertificates</c> records as a kind
    /// other than <see cref="CaCertificateEntity.KindPrimary"/>: certificates over a CA's key that
    /// the CA does not sign under. Empty while every row is primary, and for a model without the column.
    /// </summary>
    private static async Task<HashSet<Guid>> NotPrimaryAsync(ModularCADbContext db, List<Guid> certificateIds, CancellationToken ct)
    {
        if (certificateIds.Count == 0 || !CaKeyRing.KindIsMapped(db))
            return [];
        return (await db.CaCertificates.AsNoTracking()
            .Where(h => certificateIds.Contains(h.CertificateId) && h.Kind != CaCertificateEntity.KindPrimary)
            .Select(h => h.CertificateId)
            .ToListAsync(ct)).ToHashSet();
    }

    /// <summary>
    /// The issuer DN by which a legacy certificate row (one with no <c>IssuerCertificateId</c>)
    /// may be taken as issued under CA certificate <paramref name="caCertificateId"/>: its subject
    /// DN, when every other CA certificate carrying that subject belongs to the same CA. Null when
    /// one belongs to another CA or to none, since the DN alone cannot tell them apart, and for an
    /// unknown certificate or an empty subject. Null as well for a certificate over a key of
    /// generation 2 or later (<see cref="CaKeyRing"/>): a legacy row predates every re-key, so the
    /// DN names generation 1 only (<c>docs/plans/ca-rekey-design.md</c>, section 1.4).
    /// </summary>
    public static async Task<string?> UnambiguousIssuerDnAsync(ModularCADbContext db, Guid caCertificateId, CancellationToken ct = default)
    {
        var subject = await db.Certificates.AsNoTracking()
            .Where(c => c.CertificateId == caCertificateId)
            .Select(c => c.SubjectDN)
            .FirstOrDefaultAsync(ct);
        if (string.IsNullOrEmpty(subject))
            return null;
        if (await CaKeyRing.GenerationOfCertificateAsync(db, caCertificateId, ct) is { Generation: > 1 })
            return null;

        var others = await db.Certificates.AsNoTracking()
            .Where(c => c.IsCA && c.SubjectDN == subject && c.CertificateId != caCertificateId)
            .Select(c => c.CertificateId)
            .ToListAsync(ct);
        if (others.Count == 0)
            return subject;
        var owner = OwnerOf(db, caCertificateId);
        return owner != null && others.All(id => OwnerOf(db, id)?.CaId == owner.CaId) ? subject : null;
    }

    /// <summary>
    /// Every certificate a CA owns, current and superseded, mapped to its owner — computed once
    /// for a request so a scope filter can match on a plain id list.
    /// </summary>
    public static async Task<Dictionary<Guid, CaOwner>> ResolveCaCertificateOwnersAsync(ModularCADbContext db)
    {
        var current = await db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.Certificate != null)
            .Select(ca => new OwnerCandidate(ca.Id, ca.SpaceId, ca.Certificate!.SubjectDN, ca.Certificate.Issuer, ca.Certificate.Pem))
            .ToListAsync();
        var currentIds = await db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.CertificateId != null)
            .Select(ca => new { CertificateId = ca.CertificateId!.Value, ca.Id, ca.SpaceId })
            .ToListAsync();

        var owners = new Dictionary<Guid, CaOwner>();
        foreach (var group in currentIds.GroupBy(r => r.CertificateId))
        {
            var distinct = group.DistinctBy(r => r.Id).ToList();
            if (distinct.Count == 1)
                owners[group.Key] = new CaOwner(distinct[0].Id, distinct[0].SpaceId);
        }
        var currentCertIds = currentIds.Select(r => r.CertificateId).Distinct().ToList();

        var orphans = await db.Certificates.AsNoTracking()
            .Where(c => c.IsCA && !currentCertIds.Contains(c.CertificateId))
            .ToListAsync();
        if (orphans.Count == 0)
            return owners;

        // What the CA's history records comes first; the rest is worked out below.
        var recorded = await (from history in db.CaCertificates.AsNoTracking()
                              join ca in db.CertificateAuthorities.AsNoTracking() on history.CertificateAuthorityId equals ca.Id
                              select new { history.CertificateId, ca.Id, ca.SpaceId }).ToListAsync();
        foreach (var row in recorded)
            owners.TryAdd(row.CertificateId, new CaOwner(row.Id, row.SpaceId));
        orphans = orphans.Where(o => !owners.ContainsKey(o.CertificateId)).ToList();

        var profileIds = orphans.Where(c => c.SigningProfileId != null).Select(c => c.SigningProfileId!.Value).Distinct().ToList();
        var profileIssuers = await db.SigningProfiles.AsNoTracking()
            .Where(sp => profileIds.Contains(sp.Id))
            .ToDictionaryAsync(sp => sp.Id, sp => sp.IssuerId);

        foreach (var orphan in orphans)
        {
            if (string.IsNullOrEmpty(orphan.SubjectDN))
                continue;
            var candidates = current.Where(c => c.SubjectDn == orphan.SubjectDN).ToList();
            if (candidates.Count == 0)
                continue;
            var profileIssuer = orphan.SigningProfileId is Guid spId ? profileIssuers.GetValueOrDefault(spId) : null;
            Guid? hint = null;
            var hintKnown = false;
            foreach (var id in SpaceHintCertificateIds(orphan, profileIssuer))
                if (owners.TryGetValue(id, out var o)) { hint = o.SpaceId; hintKnown = true; break; }
            if (PickSupersededOwner(orphan, candidates, hintKnown, hint) is { } owner)
                owners[orphan.CertificateId] = owner;
        }
        return owners;
    }

    /// <summary>
    /// The revocation scope of a CA certificate: <paramref name="caCertificateId"/> itself plus every
    /// other CA certificate owned by the same CA (per <see cref="OwnerOf(ModularCADbContext, Guid)"/>)
    /// that carries the same subject and the same public key as <paramref name="signingCertificate"/>.
    /// A certificate issued under any of these was signed by the key that signs the CRL or OCSP
    /// response, so it is in that response's scope. A superseded CA certificate with a different key
    /// is left out: a CRL signed by the new key does not cover certificates issued by the old one.
    /// So is a certificate over the same key that <c>CaCertificates</c> records as a link or
    /// cross-certificate (any kind but <see cref="CaCertificateEntity.KindPrimary"/>): no
    /// certificate names one as its issuer.
    /// </summary>
    /// <param name="db">The context to resolve through.</param>
    /// <param name="caCertificateId">The CA certificate whose scope is wanted.</param>
    /// <param name="signingCertificate">The CA certificate of the key that signs the CRL or response.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<List<Guid>> SameKeyCaCertificateIdsAsync(
        ModularCADbContext db, Guid caCertificateId, Org.BouncyCastle.X509.X509Certificate signingCertificate,
        CancellationToken ct = default)
    {
        var ids = new List<Guid> { caCertificateId };
        var key = signingCertificate.CertificateStructure.SubjectPublicKeyInfo.GetEncoded();
        var owner = OwnerOf(db, caCertificateId);
        if (owner == null)
            return ids;

        var subject = await db.Certificates.AsNoTracking()
            .Where(c => c.CertificateId == caCertificateId)
            .Select(c => c.SubjectDN)
            .FirstOrDefaultAsync(ct);
        if (string.IsNullOrEmpty(subject))
            return ids;

        var siblings = await db.Certificates.AsNoTracking()
            .Where(c => c.IsCA && c.SubjectDN == subject && c.CertificateId != caCertificateId)
            .Select(c => new { c.CertificateId, c.Pem })
            .ToListAsync(ct);
        var notPrimary = await NotPrimaryAsync(db, siblings.Select(s => s.CertificateId).ToList(), ct);
        foreach (var sibling in siblings)
        {
            if (notPrimary.Contains(sibling.CertificateId))
                continue;
            if (string.IsNullOrWhiteSpace(sibling.Pem) || PublicKey(sibling.Pem) is not { } k || !k.AsSpan().SequenceEqual(key))
                continue;
            if (OwnerOf(db, sibling.CertificateId)?.CaId == owner.CaId)
                ids.Add(sibling.CertificateId);
        }
        return ids;
    }

    /// <summary>
    /// <see cref="SameKeyCaCertificateIdsAsync(ModularCADbContext, Guid, Org.BouncyCastle.X509.X509Certificate, CancellationToken)"/>
    /// for a caller that holds only the id: the certificate is read from its row. This is the set
    /// to compare a certificate's <c>IssuerCertificateId</c> with wherever "issued by this CA" is
    /// asked: after a renewal the CA has issued under more than one certificate of the same key.
    /// An unknown or unreadable certificate is a scope of itself alone.
    /// </summary>
    public static async Task<List<Guid>> SameKeyScopeAsync(ModularCADbContext db, Guid caCertificateId, CancellationToken ct = default)
    {
        var pem = await db.Certificates.AsNoTracking()
            .Where(c => c.CertificateId == caCertificateId)
            .Select(c => c.Pem)
            .FirstOrDefaultAsync(ct);
        if (string.IsNullOrWhiteSpace(pem))
            return [caCertificateId];
        Org.BouncyCastle.X509.X509Certificate parsed;
        try { parsed = CertificateUtil.ParseFromPem(pem); }
        catch { return [caCertificateId]; }
        return await SameKeyCaCertificateIdsAsync(db, caCertificateId, parsed, ct);
    }

    /// <summary>
    /// The CA a superseded CA certificate belonged to, as a <see cref="CaRef"/> for the chain walk.
    /// </summary>
    private static CaRef? SupersededOwner(ModularCADbContext db, CertificateEntity superseded)
    {
        if (!superseded.IsCA || string.IsNullOrEmpty(superseded.SubjectDN))
            return null;
        var owner = OwnerOf(db, superseded);
        return owner == null ? null : new CaRef(owner.CaId, owner.SpaceId, null);
    }

    /// <summary>
    /// The certificates whose CA's space is taken as the superseded certificate's own: its issuer
    /// and its signing profile's issuer, excluding itself.
    /// </summary>
    private static List<Guid> SpaceHintCertificateIds(CertificateEntity cert, Guid? profileIssuerId)
    {
        var ids = new List<Guid>(2);
        if (cert.IssuerCertificateId is Guid issuer && issuer != cert.CertificateId)
            ids.Add(issuer);
        if (profileIssuerId is Guid p && p != cert.CertificateId && !ids.Contains(p))
            ids.Add(p);
        return ids;
    }

    /// <summary>
    /// Picks the owner of a superseded CA certificate among CAs whose current certificate has the
    /// same subject. A public key or subject key identifier match ranks first; failing that, the
    /// same issuer DN, which is only trusted within the certificate's own space because a
    /// same-named CA in another space is exactly what it cannot tell apart. Either tier is
    /// restricted to <paramref name="spaceHint"/> when <paramref name="hintKnown"/> (a null hint
    /// then means the instance), and more than one match in a tier is refused rather than guessed.
    /// </summary>
    private static CaOwner? PickSupersededOwner(CertificateEntity superseded, IReadOnlyList<OwnerCandidate> candidates, bool hintKnown, Guid? spaceHint)
    {
        var scoped = hintKnown ? candidates.Where(c => c.SpaceId == spaceHint).ToList() : candidates.ToList();

        var key = PublicKey(superseded.Pem);
        var ski = SubjectKeyIdentifier(superseded.Pem);
        var keyMatches = scoped
            .Where(c => (key != null && PublicKey(c.Pem) is { } k && k.AsSpan().SequenceEqual(key))
                        || (ski != null && SubjectKeyIdentifier(c.Pem) is { } s && s.AsSpan().SequenceEqual(ski)))
            .DistinctBy(c => c.Id)
            .ToList();
        if (keyMatches.Count == 1)
            return new CaOwner(keyMatches[0].Id, keyMatches[0].SpaceId);
        if (keyMatches.Count > 1 || !hintKnown)
            return null;

        var dnMatches = scoped
            .Where(c => string.Equals(c.Issuer, superseded.Issuer, StringComparison.OrdinalIgnoreCase))
            .DistinctBy(c => c.Id)
            .ToList();
        return dnMatches.Count == 1 ? new CaOwner(dnMatches[0].Id, dnMatches[0].SpaceId) : null;
    }

    private static byte[]? PublicKey(string pem)
    {
        try { return CertificateUtil.ParseFromPem(pem).CertificateStructure.SubjectPublicKeyInfo.GetEncoded(); }
        catch { return null; }
    }

    private static byte[]? SubjectKeyIdentifier(string pem)
    {
        try
        {
            var ext = CertificateUtil.ParseFromPem(pem).GetExtensionValue(Org.BouncyCastle.Asn1.X509.X509Extensions.SubjectKeyIdentifier);
            return ext == null ? null
                : Org.BouncyCastle.Asn1.X509.SubjectKeyIdentifier.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(ext.GetOctets())).GetKeyIdentifier();
        }
        catch { return null; }
    }
}
