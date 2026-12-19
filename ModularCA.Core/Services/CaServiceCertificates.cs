using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// Which CA, if any, names a certificate as its OCSP responder, timestamp (TSA) signer or CMP
/// signer. The ordinary reissue of such a certificate revokes it and issues a replacement the
/// CA never points at, so OCSP, timestamps or CMP stop working for the CA; it is refused, and
/// the certificate is reissued from the CA's page instead.
/// </summary>
public static class CaServiceCertificates
{
    /// <summary>Key generation states whose service certificates are still in use.</summary>
    private static readonly string[] LiveGenerationStates =
        [CaKeyGenerationEntity.StateStaged, CaKeyGenerationEntity.StateActive, CaKeyGenerationEntity.StateRevocationOnly];

    /// <summary>
    /// The CA that names <paramref name="certificateId"/> as a service certificate, or null
    /// (<see cref="UsesOfAsync"/> for one certificate).
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="certificateId">The certificate.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<CaServiceCertificateUse?> UseOfAsync(ModularCADbContext db, Guid certificateId, CancellationToken ct = default)
        => (await UsesOfAsync(db, [certificateId], ct)).GetValueOrDefault(certificateId);

    /// <summary>
    /// For each of <paramref name="certificateIds"/> that a CA names as a service certificate,
    /// what it is to that CA, in two queries whatever the number of certificates. The CA rows
    /// (their current keys) are looked at first, then the CAs' other keys that still serve: a
    /// staged key and a replaced key that answers for what it issued. Where several name one
    /// certificate, the CA first by name wins, and among keys the latest generation. A deleted
    /// CA names nothing. Only the certificates asked about are in the answer, so a list keyed on
    /// the rows a caller may see tells nothing about any other certificate.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="certificateIds">The certificates, for example the rows of one list page.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<Dictionary<Guid, CaServiceCertificateUse>> UsesOfAsync(
        ModularCADbContext db, IReadOnlyCollection<Guid> certificateIds, CancellationToken ct = default)
    {
        var uses = new Dictionary<Guid, CaServiceCertificateUse>();
        if (certificateIds.Count == 0)
            return uses;
        var ids = certificateIds.Distinct().ToList();

        var cas = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => (c.OcspResponderCertificateId != null && ids.Contains(c.OcspResponderCertificateId.Value))
                        || (c.TsaCertificateId != null && ids.Contains(c.TsaCertificateId.Value))
                        || (c.CmpSigningCertificateId != null && ids.Contains(c.CmpSigningCertificateId.Value)))
            .Select(c => new { c.Id, c.Name, c.OcspResponderCertificateId, c.TsaCertificateId, c.CmpSigningCertificateId })
            .ToListAsync(ct);
        foreach (var ca in cas.OrderBy(c => c.Name, StringComparer.Ordinal))
            foreach (var (id, role) in Named(ca.OcspResponderCertificateId, ca.TsaCertificateId, ca.CmpSigningCertificateId))
                if (ids.Contains(id))
                    uses.TryAdd(id, new CaServiceCertificateUse { CaId = ca.Id, CaName = ca.Name, Role = role, CurrentKey = true });

        var rest = ids.Where(id => !uses.ContainsKey(id)).ToList();
        if (rest.Count == 0)
            return uses;
        var generations = await db.CaKeyGenerations.AsNoTracking()
            .Where(g => LiveGenerationStates.Contains(g.State)
                        && ((g.OcspResponderCertificateId != null && rest.Contains(g.OcspResponderCertificateId.Value))
                            || (g.TsaCertificateId != null && rest.Contains(g.TsaCertificateId.Value))
                            || (g.CmpSigningCertificateId != null && rest.Contains(g.CmpSigningCertificateId.Value))))
            .Join(db.CertificateAuthorities.AsNoTracking(), g => g.CertificateAuthorityId, c => c.Id,
                (g, c) => new { c.Id, c.Name, g.Generation, g.OcspResponderCertificateId, g.TsaCertificateId, g.CmpSigningCertificateId })
            .ToListAsync(ct);
        foreach (var g in generations.OrderBy(x => x.Name, StringComparer.Ordinal).ThenByDescending(x => x.Generation))
            foreach (var (id, role) in Named(g.OcspResponderCertificateId, g.TsaCertificateId, g.CmpSigningCertificateId))
                if (rest.Contains(id))
                    uses.TryAdd(id, new CaServiceCertificateUse { CaId = g.Id, CaName = g.Name, Role = role, CurrentKey = false, Generation = g.Generation });
        return uses;
    }

    /// <summary>
    /// Which of <paramref name="certificates"/> were issued as a CA's service certificate, whether
    /// or not a CA still names them: the request that issued it is an infrastructure request, or
    /// it was issued under a seeded service profile (<see cref="InfrastructureCertificates"/>), and
    /// its certificate profile is one the system keeps for a CA's OCSP responder, TSA or CMP signer
    /// (<see cref="InfrastructureCertProfiles.InfrastructureIdsAsync"/>). The Web TLS certificate is
    /// an infrastructure request too, but its profile is its own, so it is not one of them.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="certificates">The certificates to judge.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<HashSet<Guid>> IssuedAsServiceCertificatesAsync(
        ModularCADbContext db, IReadOnlyCollection<CertificateEntity> certificates, CancellationToken ct = default)
    {
        var found = new HashSet<Guid>();
        var candidates = certificates.Where(c => !c.IsCA).ToList();
        if (candidates.Count == 0)
            return found;
        var ids = candidates.Select(c => c.CertificateId).ToList();
        var infrastructure = await InfrastructureCertificates.LoadAsync(db, ids, ct);
        var infrastructureCandidates = candidates.Where(infrastructure.Contains).ToList();
        if (infrastructureCandidates.Count == 0)
            return found;

        var profileOf = infrastructureCandidates.Where(c => c.CertProfileId != null).ToDictionary(c => c.CertificateId, c => c.CertProfileId!.Value);
        var unnamed = infrastructureCandidates.Where(c => c.CertProfileId == null).Select(c => c.CertificateId).ToList();
        if (unnamed.Count > 0)
        {
            var fromRequests = await db.CertificateRequests.IgnoreQueryFilters().AsNoTracking()
                .Where(r => r.IssuedCertificateId != null && unnamed.Contains(r.IssuedCertificateId.Value) && r.CertProfileId != null)
                .Select(r => new { CertificateId = r.IssuedCertificateId!.Value, ProfileId = r.CertProfileId!.Value })
                .ToListAsync(ct);
            foreach (var r in fromRequests)
                profileOf.TryAdd(r.CertificateId, r.ProfileId);
        }
        var profileIds = profileOf.Values.Distinct().ToList();
        var profiles = await db.CertProfiles.IgnoreQueryFilters().AsNoTracking()
            .Where(p => profileIds.Contains(p.Id) && !p.IsCaProfile && p.Name != SystemCertProfiles.WebTls)
            .ToListAsync(ct);
        var serviceProfiles = await InfrastructureCertProfiles.InfrastructureIdsAsync(db, profiles, ct);
        foreach (var (certificateId, profileId) in profileOf)
            if (serviceProfiles.Contains(profileId))
                found.Add(certificateId);
        return found;
    }

    /// <summary>The role's words in a sentence: "OCSP responder", "timestamp (TSA) signer" or "CMP signer".</summary>
    /// <param name="role">An infrastructure role key (<see cref="InfrastructureCertRole.Key"/>).</param>
    public static string RoleWords(string role) => role switch
    {
        "ocspResponder" => "OCSP responder",
        "tsa" => "timestamp (TSA) signer",
        _ => "CMP signer",
    };

    /// <summary>
    /// The refusal of the ordinary reissue of a service certificate (409,
    /// <see cref="ErrorCodes.CaServiceCertificateReissue"/>), naming the CA and where the
    /// certificate is reissued instead.
    /// </summary>
    /// <param name="use">What the certificate is to the CA.</param>
    public static ResourceConflictException ReissueRefusal(CaServiceCertificateUse use)
    {
        var role = RoleWords(use.Role);
        return use.CurrentKey
            ? new ResourceConflictException(
                $"This certificate is the {role} certificate of the CA '{use.CaName}'. Reissuing it here would revoke it and leave the CA "
                + "pointing at a revoked certificate, so nothing was issued or revoked.",
                ErrorCodes.CaServiceCertificateReissue,
                $"Reissue it on the CA's page: Authorities, {use.CaName}, Services tab, Reissue on the {role} row. That reissue points the CA at the new certificate.")
            : new ResourceConflictException(
                $"This certificate is the {role} certificate of key generation {use.Generation} of the CA '{use.CaName}', which still uses it. "
                + "Reissuing it here would revoke it, so nothing was issued or revoked.",
                ErrorCodes.CaServiceCertificateReissue,
                $"It is replaced with that key: see Keys & Renewal on the page of {use.CaName}.");
    }

    /// <summary>
    /// The refusal of a person's approval, issuance, rejection or cancellation of a request the
    /// system wrote for one of its own certificates (<see cref="CertRequestEntity.IsInfrastructureCert"/>):
    /// 409, <see cref="ErrorCodes.CaServiceCertificateReissue"/>. Such a request is issued by the
    /// path that wrote it (a CA's page, Web TLS, CA creation), which may still be trying it; one a
    /// failed attempt left behind is removed by the protocol cleanup.
    /// </summary>
    public static ResourceConflictException ServiceRequestRefusal()
        => new("This request was written by the system for one of its own certificates, so it is not approved, issued, rejected or canceled from here; nothing was changed.",
            ErrorCodes.CaServiceCertificateReissue,
            "Service certificates are issued on the CA's page: Authorities, the CA, Services tab. The console's own certificate is reissued under Web TLS Certificate.");

    /// <summary>The certificates an OCSP responder, TSA and CMP signer id name, each with its role, in that order.</summary>
    private static IEnumerable<(Guid Id, string Role)> Named(Guid? ocspResponder, Guid? tsa, Guid? cmpSigner)
    {
        if (ocspResponder is Guid ocsp) yield return (ocsp, InfrastructureCertProfiles.OcspResponder.Key);
        if (tsa is Guid t) yield return (t, InfrastructureCertProfiles.Tsa.Key);
        if (cmpSigner is Guid cmp) yield return (cmp, InfrastructureCertProfiles.CmpSigner.Key);
    }
}
