using ModularCA.Core;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// The administrators' view of ACME: whether each CA's directory answers and where clients are
/// pointed, and the ACME accounts, which an administrator can deactivate. Everything is fenced by
/// CA: a caller sees and acts on the CAs, and the accounts of the CAs, on which they hold
/// ca.manage (<see cref="ICaGroupAuthorizationService.GetAccessibleCaIdsAsync(Guid, string)"/>);
/// an account bound to no CA, which only an upgrade leaves, needs ca.manage at system scope.
/// </summary>
[ApiController]
[Route("api/v1/admin/acme")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminAcmeController(
    ModularCADbContext db,
    SystemConfig config,
    IFeatureFlagService featureFlags,
    ICurrentUserService currentUser,
    ICaGroupAuthorizationService authService,
    IAcmeAccountService accounts,
    IAuditService audit,
    IProtocolAuditService protocolAudit) : ControllerBase
{
    /// <summary>The capability the page and its endpoints are fenced on.</summary>
    private const string Capability = Capabilities.CaManage;

    /// <summary>
    /// Lists the ACME directory of each CA the caller manages, with whether it answers and where
    /// ACME clients are pointed.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Lists the CAs on which the caller holds <c>ca.manage</c> that could serve ACME (not an SSH
    /// CA, not one of the system's own CAs with a <c>system-</c> label), ordered by name. The
    /// answer has <c>protocolEnabledInstanceWide</c>, whether the ACME feature flag is on;
    /// <c>externalAccountRequiredInstanceWide</c>, whether ACME Policies requires an external
    /// account binding at every CA; and <c>directories</c>.
    /// </para>
    /// <para>
    /// Each directory carries <c>caId</c>, <c>caName</c>, <c>caLabel</c>, <c>spaceId</c>,
    /// <c>spaceName</c>; <c>clientAddress</c>, the absolute directory URL to give an ACME client
    /// (null for a CA without a label); <c>state</c>, with <c>reasons</c>, the sentences that say
    /// why: <c>answering</c>; <c>offInstanceWide</c>, the ACME feature flag is off;
    /// <c>offForCa</c>, the CA is disabled or ACME is not switched on for it; or
    /// <c>cannotRun</c>, the directory answers but every order is refused (for example the CA's
    /// certificate is revoked or expired, its ACME configuration lacks a signing or certificate
    /// profile, or PQC Only is on and the CA's key or chain is classical). With <c>cannotRun</c>,
    /// <c>notIssuing</c> is true when all that stops orders is a CA that is not issuing: revocation
    /// and reads still work there.
    /// </para>
    /// <para>
    /// <c>eabRequired</c> says whether a new account there needs an external account binding, by
    /// the rule new-account enforces and the directory announces, and <c>eabRequiredByCa</c>
    /// whether the CA's own ACME configuration asks for it. <c>stockClientsRefused</c> says why
    /// certbot, acme.sh, Caddy and Traefik, which make RSA or ECDSA keys, would be refused every
    /// order there (PQC Only, the algorithm policy, or the key list of the certificate profile
    /// ACME issues under), and is null when they can be issued for. Reading changes nothing.
    /// </para>
    /// </remarks>
    /// <returns>The directories.</returns>
    [HttpGet("directories")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(AcmeDirectoryOverview), 200)]
    public async Task<IActionResult> ListDirectories()
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var visible = (await authService.GetAccessibleCaIdsAsync(currentUser.User.Id, Capability)).ToHashSet();

        var cas = (await db.CertificateAuthorities.AsNoTracking()
                .Include(ca => ca.Certificate)
                .Include(ca => ca.Space)
                .Where(ca => !ca.IsSshCa && visible.Contains(ca.Id))
                .ToListAsync())
            .Where(ca => ca.Label == null || !ca.Label.StartsWith(AcmeCaPolicy.SystemLabelPrefix, StringComparison.OrdinalIgnoreCase))
            .OrderBy(ca => ca.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var caIds = cas.Select(ca => ca.Id).ToList();
        var rows = await db.CaProtocolConfigs.AsNoTracking()
            .Include(c => c.SigningProfile)
            .Where(c => caIds.Contains(c.CaId) && c.Protocol == "ACME")
            .ToListAsync();

        var servedInstanceWide = featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName("ACME"));
        var https = ProtocolClientAddress.HttpsBase(config, Request.IsHttps, Request.Host.ToString(), Request.Host.Host);
        var now = DateTime.UtcNow;
        var policy = new CertPolicyService(config, Microsoft.Extensions.Logging.Abstractions.NullLogger<CertPolicyService>.Instance);
        var pqcOnly = new ModularCA.Core.Services.PqcOnly.PqcOnlyGuard(db);
        var profiles = new ProfileResolutionService(db, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProfileResolutionService>.Instance);
        var requestProfiles = new RequestProfileValidationService(db, profiles);
        var validation = new IssuanceValidationService(db, Microsoft.Extensions.Logging.Abstractions.NullLogger<IssuanceValidationService>.Instance);
        // The CAs share few scopes: the mode is read once for each.
        var scopeModes = new Dictionary<Guid, string?>();
        async Task<string?> PqcOnlyScopeAsync(Guid? spaceId)
        {
            var key = spaceId ?? Guid.Empty;
            if (!scopeModes.TryGetValue(key, out var scope))
            {
                var mode = await pqcOnly.InModeAsync([spaceId], HttpContext.RequestAborted);
                scopeModes[key] = scope = mode is { Found: true } ? mode.Describe() : null;
            }
            return scope;
        }
        var directories = new List<object>();
        foreach (var ca in cas)
        {
            var row = rows.FirstOrDefault(r => r.CaId == ca.Id);
            var pqcOnlyScope = await PqcOnlyScopeAsync(ca.SpaceId);
            var pqcOnlyCaStops = pqcOnlyScope != null
                && (ca.Certificate == null || await pqcOnly.ChainFindingAsync(ca.Certificate, HttpContext.RequestAborted) is not null);
            // Finalize refuses every order while the request profile does not allow the certificate profile.
            var certProfileNotAllowed = row is { RequestProfileId: Guid pairRequest, CertProfileId: Guid pairCert }
                && (await ModularCA.Core.Helpers.RequestProfileCertProfiles.CheckAsync(db, pairRequest, pairCert, ct: HttpContext.RequestAborted)).Refusal != null;
            string state;
            IReadOnlyList<string> reasons;
            var notIssuing = false;
            if (!servedInstanceWide)
            {
                state = "offInstanceWide";
                reasons = ["ACME is switched off instance-wide under Settings, Features, so no CA's directory answers."];
            }
            else if (await AcmeCaPolicy.RefusalAsync(db, ca, HttpContext.RequestAborted) is { } refusal)
            {
                state = "offForCa";
                reasons = [refusal];
            }
            else if (row != null && ProtocolRunnability.Blockers(
                         ProtocolRunFacts.Of(ca, row, row.SigningProfile?.IssuerId, servedInstanceWide, ProtocolCompatibility.KeyAlgorithmOf(ca.Certificate),
                             ProtocolRunnability.ValidityOf(ca.Certificate), null) with { PqcOnlyScope = pqcOnlyScope, PqcOnlyCaStops = pqcOnlyCaStops, CertProfileNotAllowed = certProfileNotAllowed }, now)
                         is { Count: > 0 } blockers)
            {
                state = "cannotRun";
                reasons = blockers.Select(b => b.Message).ToList();
                notIssuing = blockers.All(b => b.Reason == ProtocolRunnability.CaDisabled);
            }
            else
            {
                state = "answering";
                reasons = [];
            }

            directories.Add(new
            {
                caId = ca.Id,
                caName = ca.Name,
                caLabel = ca.Label,
                spaceId = ca.SpaceId,
                spaceName = ca.Space?.Name,
                clientAddress = ProtocolClientAddress.For("ACME", ca.Label, https, null, false, null),
                state,
                reasons,
                notIssuing,
                eabRequired = await AcmeCaPolicy.EabRequiredAsync(db, config.Acme.ExternalAccountRequired, ca.Id, HttpContext.RequestAborted),
                eabRequiredByCa = row?.AcmeRequireEab == true,
                stockClientsRefused = AcmeStockClientKeys.Refusal(policy, pqcOnlyScope,
                    state == "answering" ? await AcmeProfileAsync(row, requestProfiles, profiles) : null, validation),
            });
        }

        return Ok(new
        {
            protocolEnabledInstanceWide = servedInstanceWide,
            externalAccountRequiredInstanceWide = config.Acme.ExternalAccountRequired,
            directories,
        });
    }

    /// <summary>
    /// The effective certificate profile ACME issues under at a CA, resolved as finalize resolves
    /// it (<c>EnrollmentPipeline</c>: the configuration's certificate profile when its request
    /// profile allows it, then merged with its parents); null when the configuration names none,
    /// its request profile does not allow it (finalize refuses, as the directory's state says),
    /// or it cannot be resolved.
    /// </summary>
    private static async Task<ModularCA.Core.Models.EffectiveCertProfile?> AcmeProfileAsync(CaProtocolConfigEntity? row,
        RequestProfileValidationService requestProfiles, ProfileResolutionService profiles)
    {
        if (row?.CertProfileId is not Guid configured)
            return null;
        try
        {
            var (certProfileId, _, _) = await requestProfiles.ResolveCertProfileIdAsync(null, configured, row.RequestProfileId);
            return certProfileId is Guid id ? await profiles.ResolveCertProfileAsync(id) : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>
    /// One page of the ACME accounts of the CAs the caller manages, newest first, as
    /// <c>{ items, totalCount, page, pageSize, totalPages }</c>; new-account is open to anyone who
    /// can reach a directory, so the list is paged and counted in the database. Narrowed by
    /// <paramref name="caId"/>, <paramref name="spaceId"/> (the accounts of that space's CAs),
    /// <paramref name="status"/> and <paramref name="search"/>. Each item carries <c>id</c>,
    /// <c>status</c> (<c>valid</c>, <c>deactivated</c> by its client, or <c>revoked</c>,
    /// deactivated by an administrator), <c>contact</c>, <c>createdAt</c>, the CA it is bound to
    /// (<c>certificateAuthorityId</c>, <c>caName</c>, <c>caLabel</c>, null for an account an
    /// upgrade left unbound), the key thumbprint, <c>eabKeyId</c> (the key ID of the external
    /// account binding key it registered with, null for none), <c>orders</c> and
    /// <c>lastOrderAt</c>. Nothing of a key's material.
    /// </summary>
    /// <param name="caId">Optional: only the accounts bound to this CA.</param>
    /// <param name="spaceId">Optional: only the accounts bound to a CA of this space.</param>
    /// <param name="status">Optional: <c>valid</c>, <c>deactivated</c> or <c>revoked</c>.</param>
    /// <param name="search">Optional: part of a contact, of the key thumbprint, of the CA label, or the account id.</param>
    /// <param name="page">The 1-based page. Defaults to 1.</param>
    /// <param name="pageSize">Accounts per page. Defaults to 25, clamped to 1-100.</param>
    [HttpGet("accounts")]
    [Authorize(Policy = "CaOperator")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AcmeAccountPage), 200)]
    public async Task<IActionResult> ListAccounts([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null,
        [FromQuery] string? status = null, [FromQuery] string? search = null, [FromQuery] int page = 1, [FromQuery] int pageSize = 25)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var window = ListPage.Of(page, pageSize);
        page = window.Page;
        pageSize = window.PageSize;
        var visible = await authService.GetAccessibleCaIdsAsync(currentUser.User.Id, Capability);
        var unbound = await authService.HasScopeCapabilityAsync(currentUser.User.Id, null, Capability);

        var query = db.AcmeAccounts.AsNoTracking()
            .Where(a => a.CertificateAuthorityId == null ? unbound : visible.Contains(a.CertificateAuthorityId.Value));
        if (caId != null)
            query = query.Where(a => a.CertificateAuthorityId == caId);
        if (spaceId != null)
        {
            var spaceCas = db.CertificateAuthorities.IgnoreQueryFilters().Where(c => c.SpaceId == spaceId).Select(c => c.Id);
            query = query.Where(a => a.CertificateAuthorityId != null && spaceCas.Contains(a.CertificateAuthorityId.Value));
        }
        if (!string.IsNullOrWhiteSpace(status))
        {
            var stored = Enum.GetNames<AcmeAccountStatus>().FirstOrDefault(n => string.Equals(n, status.Trim(), StringComparison.OrdinalIgnoreCase));
            query = stored == null ? query.Where(a => false) : query.Where(a => a.Status == stored);
        }
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().ToLowerInvariant();
            var asId = Guid.TryParse(term, out var parsed) ? parsed : (Guid?)null;
            query = query.Where(a => (asId != null && a.Id == asId)
                || a.ContactsJson.ToLower().Contains(term)
                || a.JwkThumbprint.ToLower().Contains(term)
                || (a.CaLabel != null && a.CaLabel.ToLower().Contains(term)));
        }

        var total = await query.CountAsync();
        var list = await window.Apply(query.OrderByDescending(a => a.CreatedAt).ThenBy(a => a.Id)).ToListAsync();

        var ids = list.Select(a => a.Id).ToList();
        var caIdsOfList = list.Where(a => a.CertificateAuthorityId != null).Select(a => a.CertificateAuthorityId!.Value).Distinct().ToList();
        var cas = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(c => caIdsOfList.Contains(c.Id))
            .Select(c => new { c.Id, c.Name, c.Label })
            .ToDictionaryAsync(c => c.Id);
        var keys = (await db.AcmeEabKeys.AsNoTracking()
                .Where(k => k.UsedByAccountId != null && ids.Contains(k.UsedByAccountId.Value))
                .Select(k => new { AccountId = k.UsedByAccountId!.Value, k.KeyId })
                .ToListAsync())
            .GroupBy(k => k.AccountId)
            .ToDictionary(g => g.Key, g => g.First().KeyId);
        var orders = await db.AcmeOrders.AsNoTracking()
            .Where(o => ids.Contains(o.AccountId))
            .GroupBy(o => o.AccountId)
            .Select(g => new { AccountId = g.Key, Count = g.Count(), Last = g.Max(o => o.CreatedAt) })
            .ToDictionaryAsync(g => g.AccountId);

        var items = list.Select(a =>
        {
            var ca = a.CertificateAuthorityId is Guid bound && cas.TryGetValue(bound, out var c) ? c : null;
            var placed = orders.TryGetValue(a.Id, out var o) ? o : null;
            return new
            {
                id = a.Id,
                status = a.Status.ToLowerInvariant(),
                contact = Contacts(a.ContactsJson),
                createdAt = a.CreatedAt,
                certificateAuthorityId = a.CertificateAuthorityId,
                caName = ca?.Name,
                caLabel = ca?.Label ?? a.CaLabel,
                jwkThumbprint = a.JwkThumbprint,
                eabKeyId = keys.TryGetValue(a.Id, out var keyId) ? keyId : null,
                orders = placed?.Count ?? 0,
                lastOrderAt = placed?.Last,
            };
        }).ToList();

        return Ok(new
        {
            items,
            totalCount = total,
            page,
            pageSize,
            totalPages = window.TotalPages(total),
        });
    }

    /// <summary>
    /// Deactivates an ACME account as an administrator.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The same deactivation the account's client can ask for (RFC 8555 section 7.3.6): every
    /// request signed by its key is refused from then on, and its pending and ready orders become
    /// invalid with their pending authorizations and challenges. Its certificates are not
    /// revoked. The account's status becomes <c>revoked</c>, the status RFC 8555 gives an account
    /// the server deactivated. Answers 200 with <c>{ id, status }</c>.
    /// </para>
    /// <para>
    /// Needs <c>ca.manage</c> on the CA the account is bound to (at system scope for an account
    /// bound to no CA), and a step-up token for <c>deactivate-acme-account</c> issued for the
    /// account's id. 403 for a caller without <c>ca.manage</c> on any CA. 404 (<c>MCA-RES-000</c>) for an account that
    /// does not exist and for one of a CA the caller does not manage, with the same answer. 409
    /// (<c>MCA-RES-021</c>) for an account already deactivated, by its client or by another call
    /// that came first; only the call that deactivated it is audited. Written to the audit log
    /// (<c>AcmeAccountDeactivated</c>, with the administrator as actor) and to the ACME audit tab
    /// (<c>AccountDeactivatedByAdministrator</c>). Refused with 503 in DR mode.
    /// </para>
    /// </remarks>
    /// <param name="id">The account's id.</param>
    /// <returns>The account's id and its new status.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("accounts/{id:guid}/deactivate")]
    [RequireCaCapability(Capability, CaTarget.AnyCa)]
    [RequireStepUp(StepUpOps.DeactivateAcmeAccount, "id")]
    [ProducesResponseType(typeof(AcmeAccountDeactivation), 200)]
    public async Task<IActionResult> DeactivateAccount(Guid id)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();

        var account = await db.AcmeAccounts.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id);
        var allowed = account != null && (account.CertificateAuthorityId is Guid boundCa
            ? await authService.HasCaCapabilityAsync(currentUser.User.Id, boundCa, Capability)
            : await authService.HasScopeCapabilityAsync(currentUser.User.Id, null, Capability));
        if (account == null || !allowed)
            return NotFound(new { error = "ACME account not found.", code = ErrorCodes.ResourceNotFound });
        if (!string.Equals(account.Status, nameof(AcmeAccountStatus.Valid), StringComparison.Ordinal))
            return Conflict(new { error = "The ACME account is already deactivated.", code = ErrorCodes.AcmeAccountNotActive });

        // The check above can race the client's own deactivation; only the call that changed the
        // account audits, and the other is answered as an account already deactivated.
        var deactivated = await accounts.DeactivateAsync(id, byAdministrator: true);
        if (deactivated == null)
            return Conflict(new { error = "The ACME account is already deactivated.", code = ErrorCodes.AcmeAccountNotActive });

        var ca = await AcmeCaPolicy.BoundCaAsync(db, id, HttpContext.RequestAborted);
        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        await audit.LogAsync(
            AuditActionType.AcmeAccountDeactivated,
            actorUserId: currentUser.User.Id,
            actorUsername: currentUser.User.Username,
            targetEntityType: "AcmeAccount",
            targetEntityId: id.ToString(),
            sourceIp: sourceIp,
            details: new
            {
                AccountId = id,
                account.JwkThumbprint,
                CaLabel = ca?.Label,
                Status = deactivated.Status,
                ByAdministrator = true,
            },
            certificateAuthorityId: ca?.Id,
            spaceId: ca?.SpaceId);
        await protocolAudit.LogAcmeAsync("AccountDeactivatedByAdministrator", id, null,
            subjectDN: null, certSerial: null, identifiers: null, revocationReason: null,
            sourceIp: sourceIp,
            caLabel: ca?.Label, certificateAuthorityId: ca?.Id, spaceId: ca?.SpaceId);

        return Ok(new { id, status = deactivated.Status });
    }

    /// <summary>The contacts an account lists, or none when what is stored cannot be read.</summary>
    private static List<string> Contacts(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<string>>(json) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}

/// <summary>The ACME directories of the CAs the caller manages, from <c>GET /api/v1/admin/acme/directories</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="ProtocolEnabledInstanceWide">Whether the ACME feature flag is on.</param>
/// <param name="ExternalAccountRequiredInstanceWide">Whether ACME Policies requires an external account binding at every CA.</param>
/// <param name="Directories">One entry per CA that could serve ACME, ordered by name.</param>
public sealed record AcmeDirectoryOverview(
    bool ProtocolEnabledInstanceWide,
    bool ExternalAccountRequiredInstanceWide,
    IReadOnlyList<AcmeDirectoryOverviewItem> Directories);

/// <summary>One CA's ACME directory in <c>GET /api/v1/admin/acme/directories</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CaId">The CA's id.</param>
/// <param name="CaName">The CA's name.</param>
/// <param name="CaLabel">The CA's label; null for a CA without one.</param>
/// <param name="SpaceId">The CA's space; null for an instance CA.</param>
/// <param name="SpaceName">The space's name; null for an instance CA.</param>
/// <param name="ClientAddress">The absolute directory URL to give an ACME client; null for a CA without a label.</param>
/// <param name="State"><c>answering</c>, <c>offInstanceWide</c>, <c>offForCa</c> or <c>cannotRun</c>.</param>
/// <param name="Reasons">The sentences that say why the directory is in its state; empty when it answers.</param>
/// <param name="NotIssuing">With <c>cannotRun</c>: all that stops orders is a CA that is not issuing, so revocation and reads still work there.</param>
/// <param name="EabRequired">Whether a new account there needs an external account binding.</param>
/// <param name="EabRequiredByCa">Whether the CA's own ACME configuration asks for an external account binding.</param>
/// <param name="StockClientsRefused">Why clients that make RSA or ECDSA keys would be refused every order there; null when they can be issued for.</param>
public sealed record AcmeDirectoryOverviewItem(
    Guid CaId,
    string CaName,
    string? CaLabel,
    Guid? SpaceId,
    string? SpaceName,
    string? ClientAddress,
    string State,
    IReadOnlyList<string> Reasons,
    bool NotIssuing,
    bool EabRequired,
    bool EabRequiredByCa,
    string? StockClientsRefused);

/// <summary>One page of ACME accounts, from <c>GET /api/v1/admin/acme/accounts</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record AcmeAccountPage(
    IReadOnlyList<AcmeAccountListItem> Items,
    int TotalCount,
    int Page,
    int PageSize,
    int TotalPages);

/// <summary>One ACME account in the administrators' account list.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The account's id, the last segment of its account URL.</param>
/// <param name="Status"><c>valid</c>, <c>deactivated</c> (by its client) or <c>revoked</c> (deactivated by an administrator).</param>
/// <param name="Contact">The contact URLs the account lists.</param>
/// <param name="CreatedAt">When the account was registered.</param>
/// <param name="CertificateAuthorityId">The CA the account is bound to; null for an account an upgrade left unbound.</param>
/// <param name="CaName">That CA's name; null for an unbound account.</param>
/// <param name="CaLabel">That CA's label, or the label the account was registered under.</param>
/// <param name="JwkThumbprint">The thumbprint of the account key.</param>
/// <param name="EabKeyId">The key ID of the external account binding key it registered with; null for none.</param>
/// <param name="Orders">How many orders the account has placed.</param>
/// <param name="LastOrderAt">When it placed its last order; null for none.</param>
public sealed record AcmeAccountListItem(
    Guid Id,
    string Status,
    IReadOnlyList<string> Contact,
    DateTime CreatedAt,
    Guid? CertificateAuthorityId,
    string? CaName,
    string? CaLabel,
    string JwkThumbprint,
    string? EabKeyId,
    int Orders,
    DateTime? LastOrderAt);

/// <summary>An ACME account an administrator deactivated: its id and new status.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record AcmeAccountDeactivation(Guid Id, string Status);
