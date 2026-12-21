using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Which CAs serve ACME, and which CA an account's records belong to. The directory, new-account
/// and new-order ask the same question, so a CA whose directory is refused cannot be reached by
/// posting to its endpoints directly.
/// </summary>
public static class AcmeCaPolicy
{
    /// <summary>The label prefix reserved for the CAs bootstrap creates, which never serve enrollment.</summary>
    public const string SystemLabelPrefix = "system-";

    /// <summary>
    /// Why <paramref name="ca"/> does not serve ACME issuance, or null when it does. Refused: a CA out
    /// of service, disabled, in a disabled space or beneath such a CA (<see cref="CaServiceRule"/>), a deleted CA, an SSH CA, a CA with a reserved <c>system-</c> label, and a CA without an
    /// enabled ACME configuration (a missing row counts as not enabled).
    /// </summary>
    public static async Task<string?> RefusalAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
        => await CaServiceRule.OutOfServiceAsync(db, ca, ct) ? $"CA '{ca.Label ?? ca.Name}' is not issuing: it, the space that holds it, or a CA above it is disabled." : await ServiceRefusalAsync(db, ca, ct);

    /// <summary>
    /// Why <paramref name="ca"/> answers no ACME request at all, or null when it answers those a CA
    /// out of service still answers (<see cref="CaServiceRule"/>: revocation and reads of what
    /// exists). As <see cref="RefusalAsync"/>, without the enabled state: a deleted CA, an SSH CA,
    /// a reserved <c>system-</c> label, or ACME not switched on for the CA.
    /// </summary>
    public static async Task<string?> ServiceRefusalAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
    {
        var name = ca.Label ?? ca.Name;
        if (ca.IsDeleted)
            return $"CA '{name}' is disabled.";
        if (ca.IsSshCa)
            return $"CA '{name}' is an SSH CA and does not serve ACME.";
        if (ca.Label != null && ca.Label.StartsWith(SystemLabelPrefix, StringComparison.OrdinalIgnoreCase))
            return $"CA '{name}' is reserved for the system and does not serve ACME.";

        var enabled = await db.CaProtocolConfigs.AsNoTracking()
            .Where(c => c.CaId == ca.Id && c.Protocol == "ACME")
            .Select(c => (bool?)c.IsEnabled)
            .FirstOrDefaultAsync(ct);
        return enabled == true ? null : $"ACME is not enabled for CA '{name}'.";
    }

    /// <summary>
    /// Whether an ACME account under CA <paramref name="caId"/> must be registered with an
    /// external account binding (RFC 8555 section 7.3.4): when the instance requires it of every
    /// CA (<paramref name="requiredInstanceWide"/>, the <c>Acme.ExternalAccountRequired</c>
    /// setting), or when the CA's own ACME configuration does
    /// (<see cref="CaProtocolConfigEntity.AcmeRequireEab"/>; a CA with no ACME row requires
    /// nothing of its own). This is the one rule: new-account enforces it, the CA's directory
    /// announces it (<c>meta.externalAccountRequired</c>), and <c>GET /api/v1/user/acme</c> and
    /// <c>GET /api/v1/admin/acme/directories</c> report it, so what a person or a client is told
    /// cannot differ from what the client meets.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="requiredInstanceWide">The instance-wide setting, which requires a binding at every CA when true.</param>
    /// <param name="caId">The CA the account is, or would be, registered under.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<bool> EabRequiredAsync(ModularCADbContext db, bool requiredInstanceWide, Guid caId, CancellationToken ct = default)
    {
        if (requiredInstanceWide)
            return true;

        return await db.CaProtocolConfigs.AsNoTracking()
            .Where(c => c.CaId == caId && c.Protocol == "ACME")
            .Select(c => c.AcmeRequireEab)
            .FirstOrDefaultAsync(ct);
    }

    /// <summary>
    /// Whether EAB key <paramref name="eabKey"/> is accepted at CA <paramref name="caId"/>: a key
    /// bound to no CA (every key created before keys were bound) is accepted at every CA, a bound
    /// key only at its own. New-account answers a key presented at another CA as an unknown key.
    /// </summary>
    public static bool EabKeyAccepted(AcmeEabKeyEntity eabKey, Guid caId)
        => eabKey.CertificateAuthorityId == null || eabKey.CertificateAuthorityId == caId;

    /// <summary>
    /// The path, after the public base URL, under which the resources of an order placed at the
    /// CA labelled <paramref name="caLabel"/> are served: <c>/acme/{label}</c>, or the label-less
    /// <c>/api/v1/acme</c> for a CA without a label. Either addresses the CA the account is bound
    /// to, so the URLs stay valid when the default CA changes.
    /// </summary>
    public static string PathPrefix(string? caLabel)
        => string.IsNullOrWhiteSpace(caLabel) ? "/api/v1/acme" : $"/acme/{caLabel}";

    /// <summary>
    /// The CA ACME account <paramref name="accountId"/> is bound to, whatever its state (a deleted
    /// CA included), for stamping the account's audit records; null when the account is unbound.
    /// </summary>
    public static async Task<CertificateAuthorityEntity?> BoundCaAsync(ModularCADbContext db, Guid accountId, CancellationToken ct = default)
    {
        var caId = await db.AcmeAccounts.AsNoTracking()
            .Where(a => a.Id == accountId)
            .Select(a => a.CertificateAuthorityId)
            .FirstOrDefaultAsync(ct);
        if (caId == null)
            return null;
        return await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == caId, ct);
    }
}
