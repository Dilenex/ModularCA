using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Models;

namespace ModularCA.Core.Services;

/// <summary>
/// The existing CAs a CA ceremony acts on, for its approval by a holder of <c>ca.approve</c>
/// scoped to that CA (the owner's decision, 2026-12-18): such a holder approves a ceremony only
/// when it holds <c>ca.approve</c> on every one. Read from the ceremony's stored parameters, which
/// are written once when it is opened and never changed. By operation type:
/// <list type="table">
/// <listheader><term>Operation</term><description>Subject CA</description></listheader>
/// <item><term>CreateIntermediateCA</term><description>the parent (issuing) CA, <c>ParentCaId</c>; a stored target is ignored, since a CA being created has none and the generic endpoint lets the initiator name one</description></item>
/// <item><term>RenewCaCertificate (renew or re-certify)</term><description>the CA renewed, <c>CaId</c></description></item>
/// <item><term>RekeyCa</term><description>the CA re-keyed, <c>CaId</c></description></item>
/// <item><term>RetireCaKey</term><description>the CA whose key is retired, <c>CaId</c></description></item>
/// <item><term>RevokeCa</term><description>the CA whose current certificate is <c>CertificateId</c></description></item>
/// <item><term>CreateRootCA, CrossCertifyCa, CreateSshCa, DeleteSshCa, policy and privileged-account changes</term><description>none: not approved by a CA-scoped grant</description></item>
/// </list>
/// None either, so the ceremony keeps its own scope's approvers only, when the ceremony has no
/// space (an instance ceremony), when a subject is not an X.509 CA of that same space (unknown,
/// deleted, an SSH CA, an instance CA, or a CA of another space: a subordinate CA for space B under
/// a parent in space A is B's to approve), when the parameters cannot be read, or, for a type whose
/// target is the CA, when the stored target is not that CA.
/// </summary>
public static class CeremonySubjectCas
{
    /// <summary>A subject CA and the space it belongs to.</summary>
    public readonly record struct Subject(Guid CaId, Guid SpaceId);

    /// <summary>
    /// The subject CAs of a ceremony, or null when no CA-scoped grant approves it (see the class
    /// remarks). The quorum guard and the approve endpoint call it with the same arguments, so
    /// they never disagree on who may approve.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="operationType">The ceremony's operation type.</param>
    /// <param name="ceremonySpaceId">The ceremony's own space; null for an instance ceremony.</param>
    /// <param name="parametersJson">Its stored parameters.</param>
    /// <param name="targetEntityId">Its target, as stored or about to be stored.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<IReadOnlyList<Subject>?> ResolveAsync(ModularCADbContext db, string operationType, Guid? ceremonySpaceId,
        string? parametersJson, string? targetEntityId, CancellationToken ct = default)
    {
        if (ceremonySpaceId is not Guid space || string.IsNullOrEmpty(parametersJson))
            return null;
        Guid? subject;
        try
        {
            subject = operationType switch
            {
                "CreateIntermediateCA" => CeremonyParametersJson.Read<KeyCeremonyParameters>(parametersJson)?.ParentCaId,
                RenewCaCertificateCeremonyParameters.OperationType => CeremonyParametersJson.Read<RenewCaCertificateCeremonyParameters>(parametersJson)?.CaId,
                RekeyCaCeremonyParameters.OperationType => CeremonyParametersJson.Read<RekeyCaCeremonyParameters>(parametersJson)?.CaId,
                RetireCaKeyCeremonyParameters.OperationType => CeremonyParametersJson.Read<RetireCaKeyCeremonyParameters>(parametersJson)?.CaId,
                "RevokeCa" => await RevokedCaAsync(db, CeremonyParametersJson.Read<RevokeCaCeremonyParameters>(parametersJson)?.CertificateId, ct),
                _ => null,
            };
        }
        catch (JsonException)
        {
            return null;
        }
        if (subject is not Guid ca || ca == Guid.Empty)
            return null;
        if (operationType != "CreateIntermediateCA" && (!Guid.TryParse(targetEntityId, out var target) || target != ca))
            return null;

        var inSpace = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .AnyAsync(c => c.Id == ca && c.SpaceId == space && !c.IsDeleted && !c.IsSshCa, ct);
        return inSpace ? [new Subject(ca, space)] : null;
    }

    private static async Task<Guid?> RevokedCaAsync(ModularCADbContext db, Guid? certificateId, CancellationToken ct)
    {
        if (certificateId is not Guid certId || certId == Guid.Empty)
            return null;
        var owners = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .Where(c => c.CertificateId == certId)
            .Select(c => c.Id)
            .Take(2)
            .ToListAsync(ct);
        return owners.Count == 1 ? owners[0] : null;
    }
}
