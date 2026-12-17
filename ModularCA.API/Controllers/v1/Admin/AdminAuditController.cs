using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models;
using ModularCA.API.Filters;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for querying audit logs across the main and protocol audit databases.
/// Supports CA-scoped filtering and group-based access control.
/// </summary>
[ApiController]
[Route("api/v1/admin/audit")]
[Authorize(Policy = "CaAuditor")]
[NodeRole(ProcessRole.Control)]
public class AdminAuditController : ControllerBase
{
    private const string SpaceTarget = "Space";
    private const string RetiredSpaceTarget = "Tenant";

    private readonly AuditDbContext? _auditDb;
    private readonly ModularCADbContext _mainDb;
    private readonly ICaGroupAuthorizationService _authService;
    private readonly ICurrentUserService _currentUser;
    private readonly AuditHashChainService? _hashChain;

    /// <summary>
    /// Initializes the audit controller with both audit and main DB contexts plus authorization services.
    /// </summary>
    public AdminAuditController(
        ModularCADbContext mainDb,
        ICaGroupAuthorizationService authService,
        ICurrentUserService currentUser,
        AuditDbContext? auditDb = null,
        AuditHashChainService? hashChain = null)
    {
        _mainDb = mainDb;
        _authService = authService;
        _currentUser = currentUser;
        _auditDb = auditDb;
        _hashChain = hashChain;
    }

    /// <summary>
    /// Every action name an audit record can carry, sorted, for the console's Action filter.
    /// An action whose name was only respelled is listed once, under its current name:
    /// <c>KeyCeremonyCanceled</c> is listed and <c>KeyCeremonyCancelled</c>, which records from
    /// before 0.4.6 carry, is not. The <c>actionType</c> filter takes both.
    /// </summary>
    [HttpGet("action-types")]
    public IActionResult GetActionTypes() => Ok(AuditActionType.All);

    /// <summary>
    /// The rules that make a row routine, as the list's <c>excludeRoutine</c> filter applies them
    /// (<see cref="AuditRoutine.Rules"/>): each names an action and, where only some of its rows
    /// are routine, the actor and target id. A row is routine when it succeeded and matches a
    /// rule; a failed row never is.
    /// </summary>
    [HttpGet("routine")]
    public IActionResult GetRoutineRules() => Ok(AuditRoutine.Rules);

    /// <summary>
    /// The texts a <c>targetEntityId</c> filter matches: the value as given, and, when it is
    /// hex of at most twenty octets (colons and spaces between the digits allowed, as a serial
    /// is pasted from <c>openssl</c> or a certificate viewer) and so may be a certificate serial,
    /// the serial's stored form (whole octets) and its minimal form. Anything else (a GUID, a
    /// name) is matched as given only.
    /// </summary>
    /// <param name="targetEntityId">The filter value.</param>
    private static IReadOnlyList<string> TargetIdForms(string targetEntityId)
    {
        var digits = new string(targetEntityId.Where(c => c != ':' && !char.IsWhiteSpace(c)).ToArray());
        if (digits.Length == 0 || digits.Length > 41 || !digits.All(Uri.IsHexDigit))
            return [targetEntityId];
        return ModularCA.Shared.Utils.CertificateUtil.SerialForms(digits).Append(targetEntityId).Distinct(StringComparer.Ordinal).ToList();
    }

    /// <summary>The actions whose records carry revoked serials in their details, for the <c>revokedSerial</c> filter.</summary>
    private static readonly string[] RevokedSerialActions =
    [
        AuditActionType.RevocationMergedFromJournal, AuditActionType.RevocationsMergedFromJournalBatch,
        AuditActionType.RevokedSerialRecorded, AuditActionType.RevokedSerialsRecordedBatch,
    ];

    /// <summary>
    /// Returns paginated general audit log entries, optionally filtered by date range, action type, actor, CA, outcome,
    /// target, and space (records stamped with the space, its CAs, the space itself and its groups, or
    /// records of its retired chain from before 0.4.0). Each entry carries its <c>SpaceId</c>.
    /// System admins/auditors see all logs. CA-scoped auditors only see logs for their assigned CAs.
    /// The pre-0.4.0 <c>tenantId</c> query key is refused (400) rather than ignored.
    /// <c>actionType</c> matches an action under its current name and under the retired name its
    /// older records carry, whichever of the two is asked for (<see cref="AuditActionType.Synonyms"/>);
    /// each entry carries the name it was recorded with.
    /// <c>revokedSerial</c> finds the records that name one serial among those that restored
    /// revocations from the signer's journal or recorded serials with no certificate, whether
    /// the record is for that serial alone or for a batch that carries it in its details.
    /// <c>actorContains</c> and <c>targetContains</c> match part of the actor's username, or of the
    /// target's id or type, ignoring case; the text is matched literally (see
    /// <see cref="AuditTextSearch"/>), and over 255 characters it is refused (400). Neither column
    /// has an index a partial match can use, so the scan is bounded only by the other filters,
    /// the date range above all.
    /// <c>excludeRoutine</c> leaves out the rows <see cref="AuditRoutine"/> calls routine, and the
    /// answer's <c>routineHidden</c> says how many of the matching rows that was (null when the
    /// filter is off). Paging and <c>total</c> count the rows returned.
    /// </summary>
    [HttpGet]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> GetAuditLogs(
        [FromQuery] DateTime? from,
        [FromQuery] DateTime? to,
        [FromQuery] string? actionType,
        [FromQuery] string? actorUsername,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null,
        [FromQuery] string? sort = null,
        [FromQuery] string? targetEntityType = null,
        [FromQuery] string? targetEntityId = null,
        [FromQuery] bool? success = null,
        [FromQuery] string? revokedSerial = null,
        [FromQuery] string? actorContains = null,
        [FromQuery] string? targetContains = null,
        [FromQuery] bool excludeRoutine = false)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        if (actorContains?.Length > AuditTextSearch.MaxLength)
            return BadRequest(new { error = $"actorContains must be {AuditTextSearch.MaxLength} characters or fewer." });
        if (targetContains?.Length > AuditTextSearch.MaxLength)
            return BadRequest(new { error = $"targetContains must be {AuditTextSearch.MaxLength} characters or fewer." });

        var query = _auditDb.AuditLogs.AsQueryable();

        // One serial among the records that carry serials in their details: the records of the
        // merge from the signer's journal and of serials recorded with no certificate, each in
        // its single form and in its batch form. A batch record's target is the CA, so the
        // serial is looked for in the details text, among those action types only.
        if (!string.IsNullOrWhiteSpace(revokedSerial))
        {
            var serial = ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup(revokedSerial);
            if (serial.Length == 0 || serial.Length > 40 || !serial.All(Uri.IsHexDigit))
                return BadRequest(new { error = "revokedSerial must be a serial number in hexadecimal." });
            // Audit records are not rewritten: one written by 0.4.5 or earlier carries the serial
            // in the minimal form (no leading zero), a later one in whole octets. Both are looked for.
            var quoted = "\"" + serial + "\"";
            var quotedMinimal = "\"" + ModularCA.Shared.Utils.CertificateUtil.MinimalSerial(serial) + "\"";
            query = query.Where(a => RevokedSerialActions.Contains(a.ActionType) && a.DetailsJson != null
                && (a.DetailsJson.Contains(quoted) || a.DetailsJson.Contains(quotedMinimal)));
        }
        if (success.HasValue)
            query = query.Where(a => a.Success == success.Value);

        // One entity's activity: the record drawers' Audit tab asks by target.
        if (!string.IsNullOrWhiteSpace(targetEntityType))
        {
            var targetTypes = TargetTypeSynonyms(targetEntityType);
            query = query.Where(a => targetTypes.Contains(a.TargetEntityType));
        }
        if (!string.IsNullOrWhiteSpace(targetEntityId))
        {
            // A target that is a certificate serial is matched in both forms: audit records are
            // not rewritten, so one written by 0.4.5 or earlier names the serial in the minimal
            // form (no leading zero) and a later one in whole octets.
            var targetIds = TargetIdForms(targetEntityId);
            query = targetIds.Count == 1
                ? query.Where(a => a.TargetEntityId == targetEntityId)
                : query.Where(a => a.TargetEntityId != null && targetIds.Contains(a.TargetEntityId));
        }

        // The console's space scope: rows stamped with that space, rows of its retired chain
        // (records before 0.4.0), or rows about one of its CAs, the space itself, or one of its
        // groups. A group deleted outright is no longer known to be the space's.
        if (spaceId.HasValue)
        {
            var spaceCaIds = await _mainDb.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
                .Where(ca => ca.SpaceId == spaceId.Value)
                .Select(ca => ca.Id)
                .ToListAsync();
            var spaceGroupIds = (await _mainDb.CaGroups.AsNoTracking()
                    .Where(g => g.SpaceId == spaceId.Value)
                    .Select(g => g.Id)
                    .ToListAsync())
                .Select(id => id.ToString()).ToList();
            var spaceKey = spaceId.Value.ToString();
            query = query.Where(a => a.SpaceId == spaceId.Value
                || a.TenantId == spaceId.Value
                || (a.CertificateAuthorityId != null && spaceCaIds.Contains(a.CertificateAuthorityId.Value))
                || ((a.TargetEntityType == SpaceTarget || a.TargetEntityType == RetiredSpaceTarget) && a.TargetEntityId == spaceKey)
                || (a.TargetEntityType == "CaGroup" && a.TargetEntityId != null && spaceGroupIds.Contains(a.TargetEntityId)));
        }

        if (from.HasValue)
            query = query.Where(a => a.Timestamp >= from.Value);
        if (to.HasValue)
            query = query.Where(a => a.Timestamp <= to.Value);
        if (!string.IsNullOrWhiteSpace(actionType))
        {
            var actionTypes = AuditActionType.Synonyms(actionType);
            query = query.Where(a => actionTypes.Contains(a.ActionType));
        }
        if (!string.IsNullOrWhiteSpace(actorUsername))
            query = query.Where(a => a.ActorUsername == actorUsername);
        if (!string.IsNullOrWhiteSpace(actorContains))
            query = query.WhereActorContains(actorContains);
        if (!string.IsNullOrWhiteSpace(targetContains))
            query = query.WhereTargetContains(targetContains);

        // Filter by specific CA if requested
        if (caId.HasValue)
            query = query.Where(a => a.CertificateAuthorityId == caId.Value);

        // Apply group-based access filtering. A request with no caller is refused: the filter
        // below is what keeps a CA-scoped auditor to their CAs, and skipping it shows every row.
        var userId = _currentUser.UserId;
        if (!userId.HasValue)
            return Unauthorized();

        var isSystemLevel = await _authService.HasSystemCapabilityAsync(userId.Value, Capabilities.AuditView);
        if (!isSystemLevel)
        {
            var accessibleCaIds = await _authService.GetAccessibleCaIdsAsync(userId.Value, Capabilities.AuditView);
            query = query.Where(a => a.CertificateAuthorityId != null && accessibleCaIds.Contains(a.CertificateAuthorityId.Value));
        }

        int? routineHidden = null;
        if (excludeRoutine)
        {
            routineHidden = await query.Where(AuditRoutine.IsRoutine).CountAsync();
            query = query.Where(AuditRoutine.IsNotRoutine);
        }

        var total = await query.CountAsync();
        // sort: timestamp (default, newest first), actionType, actorUsername, success.
        var parsedSort = ModularCA.Core.ListSort.Parse(sort, "timestamp", "actionType", "actorUsername", "success");
        IOrderedQueryable<Shared.Entities.AuditLogEntity> ordered = parsedSort switch
        {
            ("actionType", false) => query.OrderBy(a => a.ActionType).ThenByDescending(a => a.Timestamp),
            ("actionType", true) => query.OrderByDescending(a => a.ActionType).ThenByDescending(a => a.Timestamp),
            ("actorUsername", false) => query.OrderBy(a => a.ActorUsername).ThenByDescending(a => a.Timestamp),
            ("actorUsername", true) => query.OrderByDescending(a => a.ActorUsername).ThenByDescending(a => a.Timestamp),
            ("success", false) => query.OrderBy(a => a.Success).ThenByDescending(a => a.Timestamp),
            ("success", true) => query.OrderByDescending(a => a.Success).ThenByDescending(a => a.Timestamp),
            ("timestamp", false) => query.OrderBy(a => a.Timestamp),
            _ => query.OrderByDescending(a => a.Timestamp),
        };
        // The id breaks ties, so that rows sharing a timestamp page without repeats or gaps.
        var items = await ordered.ThenBy(a => a.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(a => new
            {
                a.Id,
                a.Timestamp,
                a.ActorUserId,
                a.ActorUsername,
                a.ActionType,
                a.TargetEntityType,
                a.TargetEntityId,
                a.Success,
                a.ErrorMessage,
                a.SourceIp,
                a.DetailsJson,
                a.SpaceId,
            })
            .ToListAsync();

        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, routineHidden, items });
    }

    /// <summary>
    /// Returns a single audit log entry by ID. Applies the same
    /// CA-scope filter as <see cref="GetAuditLogs"/>. A CA-scoped auditor can only see
    /// entries whose <c>CertificateAuthorityId</c> is in their accessible CA set;
    /// system-wide entries (null <c>CertificateAuthorityId</c>) are rejected with 404.
    /// Returning 404 on mismatch (instead of 403) avoids leaking row existence to
    /// callers enumerating GUIDs.
    /// </summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetAuditLogById(Guid id)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var entry = await _auditDb.AuditLogs.FindAsync(id);
        if (entry == null)
            return NotFound();

        // CA-scope check. System-level auditors see everything; CA-
        // scoped auditors only see rows for their accessible CAs, and never system-wide
        // rows (null CertificateAuthorityId). Mismatches return 404 so audit GUIDs can
        // not be used as an existence oracle. A request with no caller is refused.
        var userId = _currentUser.UserId;
        if (!userId.HasValue)
            return Unauthorized();

        var isSystemLevel = await _authService.HasSystemCapabilityAsync(userId.Value, Capabilities.AuditView);
        if (!isSystemLevel)
        {
            if (entry.CertificateAuthorityId == null)
                return NotFound();

            var accessibleCaIds = await _authService.GetAccessibleCaIdsAsync(userId.Value, Capabilities.AuditView);
            if (!accessibleCaIds.Contains(entry.CertificateAuthorityId.Value))
                return NotFound();
        }

        return Ok(Present(entry, "chainId"));
    }

    /// <summary>
    /// An audit row as the API names it. The audit database keeps its pre-0.4.0 <c>TenantId</c>
    /// column: on a protocol or network row it is the CA's space (<c>spaceId</c>, the default
    /// <paramref name="name"/>), on an <c>AuditLogs</c> row the retired chain the record belongs to
    /// (<c>chainId</c>), beside which the row's own <c>spaceId</c> is kept. Serialized with the
    /// API's own JSON options.
    /// </summary>
    private System.Text.Json.Nodes.JsonObject Present<T>(T row, string name = "spaceId")
    {
        var mvc = HttpContext?.RequestServices?.GetService(typeof(Microsoft.Extensions.Options.IOptions<JsonOptions>)) as Microsoft.Extensions.Options.IOptions<JsonOptions>;
        var options = mvc?.Value?.JsonSerializerOptions ?? System.Text.Json.JsonSerializerOptions.Web;
        var node = System.Text.Json.JsonSerializer.SerializeToNode(row, options)!.AsObject();
        if (node.Remove("tenantId", out var value))
            node[name] = value;
        return node;
    }

    /// <summary>
    /// Shared by-id lookup for the protocol/network audit tables. Mirrors the CA access scoping
    /// used by the list endpoints: system-level auditors see everything; CA-scoped auditors only
    /// see entries whose CA id is in their accessible set (a legacy row with no CA id, by its
    /// <c>CaLabel</c>), and never system-wide rows. Mismatches return 404 so audit ids can't be
    /// used as an existence oracle.
    /// </summary>
    private async Task<IActionResult> GetProtocolAuditByIdAsync<T>(
        DbSet<T>? set, Guid id, Func<T, Guid?> caIdOf, Func<T, string?> caLabel) where T : class
    {
        if (_auditDb == null || set == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var entry = await set.FindAsync(id);
        if (entry == null)
            return NotFound();

        // A request with no caller is refused, never answered unscoped.
        var userId = _currentUser.UserId;
        if (!userId.HasValue)
            return Unauthorized();

        var isSystemLevel = await _authService.HasSystemCapabilityAsync(userId.Value, Capabilities.AuditView);
        if (!isSystemLevel)
        {
            var accessibleCaIds = await _authService.GetAccessibleCaIdsAsync(userId.Value, Capabilities.AuditView);
            if (caIdOf(entry) is Guid entryCaId)
                return accessibleCaIds.Contains(entryCaId) ? Ok(Present(entry)) : NotFound();

            var label = caLabel(entry);
            if (label == null)
                return NotFound();

            var accessibleLabels = await _mainDb.CertificateAuthorities
                .Where(ca => accessibleCaIds.Contains(ca.Id))
                .Select(ca => ca.Label)
                .ToListAsync();
            if (!accessibleLabels.Contains(label))
                return NotFound();
        }

        return Ok(Present(entry));
    }

    /// <summary>Returns a single EST audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("est/{id:guid}")]
    public Task<IActionResult> GetEstAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditEst, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single SCEP audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("scep/{id:guid}")]
    public Task<IActionResult> GetScepAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditScep, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single CMP audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("cmp/{id:guid}")]
    public Task<IActionResult> GetCmpAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditCmp, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single ACME audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("acme/{id:guid}")]
    public Task<IActionResult> GetAcmeAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditAcme, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single MSAE audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("msae/{id:guid}")]
    public Task<IActionResult> GetMsaeAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditMsae, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single network audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("network/{id:guid}")]
    public Task<IActionResult> GetNetworkAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditNetwork, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>
    /// Returns paginated EST audit entries, optionally filtered by date range and CA, and space
    /// (<see cref="WhereSpace{T}"/>). Non-system users only see logs for CAs they have
    /// auditor-level access to; the space narrows within that and never widens it.
    /// The pre-0.4.0 <c>tenantId</c> query key is refused (400).
    /// </summary>
    [HttpGet("est")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> GetEstAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var query = _auditDb.AuditEst.AsQueryable();
        if (from.HasValue) query = query.Where(a => a.Timestamp >= from.Value);
        if (to.HasValue) query = query.Where(a => a.Timestamp <= to.Value);

        if (caId.HasValue)
            query = WhereCa(query, a => a.CertificateAuthorityId, a => a.CaLabel, [caId.Value], [await ResolveCaLabelAsync(caId)]);
        if (spaceId.HasValue)
            query = WhereSpace(query, await ResolveSpaceCasAsync(spaceId.Value), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel);

        query = await ApplyCaAccessFilterAsync(query, a => a.CertificateAuthorityId, a => a.CaLabel);

        var total = await query.CountAsync();
        var items = (await query.OrderByDescending(a => a.Timestamp).ThenBy(a => a.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Returns paginated MSAE (Windows autoenrollment) audit entries, optionally filtered by date
    /// range, CA and space (<see cref="WhereSpace{T}"/>). Non-system users only see logs for CAs
    /// they have auditor-level access to; the space narrows within that and never widens it.
    /// The pre-0.4.0 <c>tenantId</c> query key is refused (400).
    /// </summary>
    [HttpGet("msae")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> GetMsaeAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var query = _auditDb.AuditMsae.AsQueryable();
        if (from.HasValue) query = query.Where(a => a.Timestamp >= from.Value);
        if (to.HasValue) query = query.Where(a => a.Timestamp <= to.Value);

        if (caId.HasValue)
            query = WhereCa(query, a => a.CertificateAuthorityId, a => a.CaLabel, [caId.Value], [await ResolveCaLabelAsync(caId)]);
        if (spaceId.HasValue)
            query = WhereSpace(query, await ResolveSpaceCasAsync(spaceId.Value), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel);

        query = await ApplyCaAccessFilterAsync(query, a => a.CertificateAuthorityId, a => a.CaLabel);

        var total = await query.CountAsync();
        var items = (await query.OrderByDescending(a => a.Timestamp).ThenBy(a => a.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Returns paginated SCEP audit entries, optionally filtered by date range and CA, and space
    /// (<see cref="WhereSpace{T}"/>). Non-system users only see logs for CAs they have
    /// auditor-level access to; the space narrows within that and never widens it.
    /// The pre-0.4.0 <c>tenantId</c> query key is refused (400).
    /// </summary>
    [HttpGet("scep")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> GetScepAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var query = _auditDb.AuditScep.AsQueryable();
        if (from.HasValue) query = query.Where(a => a.Timestamp >= from.Value);
        if (to.HasValue) query = query.Where(a => a.Timestamp <= to.Value);

        if (caId.HasValue)
            query = WhereCa(query, a => a.CertificateAuthorityId, a => a.CaLabel, [caId.Value], [await ResolveCaLabelAsync(caId)]);
        if (spaceId.HasValue)
            query = WhereSpace(query, await ResolveSpaceCasAsync(spaceId.Value), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel);

        query = await ApplyCaAccessFilterAsync(query, a => a.CertificateAuthorityId, a => a.CaLabel);

        var total = await query.CountAsync();
        var items = (await query.OrderByDescending(a => a.Timestamp).ThenBy(a => a.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Returns paginated CMP audit entries, optionally filtered by date range and CA, and space
    /// (<see cref="WhereSpace{T}"/>). Non-system users only see logs for CAs they have
    /// auditor-level access to; the space narrows within that and never widens it.
    /// The pre-0.4.0 <c>tenantId</c> query key is refused (400).
    /// </summary>
    [HttpGet("cmp")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> GetCmpAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var query = _auditDb.AuditCmp.AsQueryable();
        if (from.HasValue) query = query.Where(a => a.Timestamp >= from.Value);
        if (to.HasValue) query = query.Where(a => a.Timestamp <= to.Value);

        if (caId.HasValue)
            query = WhereCa(query, a => a.CertificateAuthorityId, a => a.CaLabel, [caId.Value], [await ResolveCaLabelAsync(caId)]);
        if (spaceId.HasValue)
            query = WhereSpace(query, await ResolveSpaceCasAsync(spaceId.Value), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel);

        query = await ApplyCaAccessFilterAsync(query, a => a.CertificateAuthorityId, a => a.CaLabel);

        var total = await query.CountAsync();
        var items = (await query.OrderByDescending(a => a.Timestamp).ThenBy(a => a.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Returns paginated ACME audit entries, optionally filtered by date range and CA, and space
    /// (<see cref="WhereSpace{T}"/>). Non-system users only see logs for CAs they have
    /// auditor-level access to; the space narrows within that and never widens it.
    /// The pre-0.4.0 <c>tenantId</c> query key is refused (400).
    /// </summary>
    [HttpGet("acme")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> GetAcmeAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var query = _auditDb.AuditAcme.AsQueryable();
        if (from.HasValue) query = query.Where(a => a.Timestamp >= from.Value);
        if (to.HasValue) query = query.Where(a => a.Timestamp <= to.Value);

        if (caId.HasValue)
            query = WhereCa(query, a => a.CertificateAuthorityId, a => a.CaLabel, [caId.Value], [await ResolveCaLabelAsync(caId)]);
        if (spaceId.HasValue)
            query = WhereSpace(query, await ResolveSpaceCasAsync(spaceId.Value), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel);

        query = await ApplyCaAccessFilterAsync(query, a => a.CertificateAuthorityId, a => a.CaLabel);

        var total = await query.CountAsync();
        var items = (await query.OrderByDescending(a => a.Timestamp).ThenBy(a => a.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Returns paginated network audit entries (IP whitelist 403 rejections), optionally filtered by date range, source IP, CA
    /// and space (<see cref="WhereSpace{T}"/>). Non-system users only see logs for CAs they have auditor-level access to;
    /// the space narrows within that and never widens it. The pre-0.4.0 <c>tenantId</c> query key is refused (400).
    /// </summary>
    [HttpGet("network")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> GetNetworkAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] string? sourceIp,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var query = _auditDb.AuditNetwork.AsQueryable();
        if (from.HasValue) query = query.Where(a => a.Timestamp >= from.Value);
        if (to.HasValue) query = query.Where(a => a.Timestamp <= to.Value);
        if (!string.IsNullOrWhiteSpace(sourceIp)) query = query.Where(a => a.SourceIp == sourceIp);

        if (caId.HasValue)
            query = WhereCa(query, a => a.CertificateAuthorityId, a => a.CaLabel, [caId.Value], [await ResolveCaLabelAsync(caId)]);
        if (spaceId.HasValue)
            query = WhereSpace(query, await ResolveSpaceCasAsync(spaceId.Value), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel);

        query = await ApplyCaAccessFilterAsync(query, a => a.CertificateAuthorityId, a => a.CaLabel);

        var total = await query.CountAsync();
        var items = (await query.OrderByDescending(a => a.Timestamp).ThenBy(a => a.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Resolves a CA ID (GUID) to its label string from the main database.
    /// Returns null if caId is null or the CA is not found.
    /// </summary>
    private async Task<string?> ResolveCaLabelAsync(Guid? caId)
    {
        if (!caId.HasValue)
            return null;
        var ca = await _mainDb.CertificateAuthorities.FindAsync(caId.Value);
        return ca?.Label;
    }

    /// <summary>
    /// Counts the enrollment protocol audit records (EST, SCEP, CMP, ACME, MSAE) written in the
    /// last <paramref name="hours"/> hours, per protocol, for System Health. Each count is fenced
    /// as the protocol's list endpoint is (<see cref="ResolveProtocolAuditFenceAsync"/>), so a
    /// CA-scoped auditor counts only the records of their CAs and a request with no caller counts
    /// nothing. With <paramref name="spaceId"/> only the records of that space are counted
    /// (<see cref="WhereSpace{T}"/>), within the same fence. Returns 400 when
    /// <paramref name="hours"/> is outside 1 to 720, and 503 when no audit database is configured.
    /// The pre-0.4.0 <c>tenantId</c> query key is refused (400).
    /// </summary>
    /// <param name="hours">The period counted, in hours back from now: 1 to 720, default 24.</param>
    /// <param name="spaceId">The space whose records are counted; none counts every space the caller may see.</param>
    [HttpGet("protocol-activity")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> GetProtocolActivity([FromQuery] int hours = 24, [FromQuery] Guid? spaceId = null)
    {
        if (hours is < 1 or > 720)
            return BadRequest(new { error = "hours must be a whole number from 1 to 720." });
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var since = DateTime.UtcNow.AddHours(-hours);
        var fence = await ResolveProtocolAuditFenceAsync();
        var space = spaceId.HasValue ? await ResolveSpaceCasAsync(spaceId.Value) : null;
        IQueryable<T> Scoped<T>(IQueryable<T> query,
            System.Linq.Expressions.Expression<Func<T, Guid?>> stamp,
            System.Linq.Expressions.Expression<Func<T, Guid?>> caIdSelector,
            System.Linq.Expressions.Expression<Func<T, string?>> caLabelSelector)
            => Fence(space == null ? query : WhereSpace(query, space, stamp, caIdSelector, caLabelSelector), fence, caIdSelector, caLabelSelector);
        return Ok(new ProtocolActivityModel
        {
            Since = since,
            Hours = hours,
            Est = await Scoped(_auditDb.AuditEst.Where(a => a.Timestamp >= since), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel).CountAsync(),
            Scep = await Scoped(_auditDb.AuditScep.Where(a => a.Timestamp >= since), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel).CountAsync(),
            Cmp = await Scoped(_auditDb.AuditCmp.Where(a => a.Timestamp >= since), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel).CountAsync(),
            Acme = await Scoped(_auditDb.AuditAcme.Where(a => a.Timestamp >= since), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel).CountAsync(),
            Msae = await Scoped(_auditDb.AuditMsae.Where(a => a.Timestamp >= since), a => a.TenantId, a => a.CertificateAuthorityId, a => a.CaLabel).CountAsync(),
        });
    }

    /// <summary>The CAs of one space, by id and label, for <see cref="WhereSpace{T}"/>.</summary>
    private sealed record SpaceCas(Guid SpaceId, List<Guid> CaIds, List<string?> Labels);

    /// <summary>
    /// The CAs of the space <paramref name="spaceId"/>, deleted ones included (as the general
    /// list's space filter reads them). A space with no CAs, or one that does not exist, has none,
    /// so the filter matches only rows stamped with its id.
    /// </summary>
    private async Task<SpaceCas> ResolveSpaceCasAsync(Guid spaceId)
    {
        var cas = await _mainDb.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(ca => ca.SpaceId == spaceId)
            .Select(ca => new { ca.Id, ca.Label })
            .ToListAsync();
        return new SpaceCas(spaceId, cas.Select(c => c.Id).ToList(), cas.Select(c => (string?)c.Label).ToList());
    }

    /// <summary>
    /// Narrows protocol or request audit rows to one space: rows stamped with the space (the CA's
    /// space when written), rows of one of its CAs, and legacy rows written without a CA id that
    /// carry one of its CAs' labels. It is a filter only: the caller's fence
    /// (<see cref="ResolveProtocolAuditFenceAsync"/>) still applies after it, so a space the caller
    /// may not see answers with no rows, as the general list's space filter does.
    /// </summary>
    private static IQueryable<T> WhereSpace<T>(IQueryable<T> query, SpaceCas space,
        System.Linq.Expressions.Expression<Func<T, Guid?>> stampSelector,
        System.Linq.Expressions.Expression<Func<T, Guid?>> caIdSelector,
        System.Linq.Expressions.Expression<Func<T, string?>> caLabelSelector)
    {
        var spaceId = space.SpaceId;
        var caIds = space.CaIds;
        var known = space.Labels.Where(l => l != null).ToList();
        System.Linq.Expressions.Expression<Func<Guid?, Guid?, string?, bool>> rule = (stamped, id, label) =>
            stamped == spaceId || (id != null && caIds.Contains(id.Value)) || (id == null && label != null && known.Contains(label));
        var parameter = caIdSelector.Parameters[0];
        var stampBody = new ReplaceParameter(stampSelector.Parameters[0], parameter).Visit(stampSelector.Body)!;
        var labelBody = new ReplaceParameter(caLabelSelector.Parameters[0], parameter).Visit(caLabelSelector.Body)!;
        var body = new ReplaceParameter(rule.Parameters[0], stampBody).Visit(rule.Body)!;
        body = new ReplaceParameter(rule.Parameters[1], caIdSelector.Body).Visit(body)!;
        body = new ReplaceParameter(rule.Parameters[2], labelBody).Visit(body)!;
        return query.Where(System.Linq.Expressions.Expression.Lambda<Func<T, bool>>(body, parameter));
    }

    /// <summary>
    /// Which protocol audit rows the caller may read: none (no caller), all (audit.view on the
    /// instance), or the rows of the CAs where the caller holds audit.view, matched by CA id or,
    /// for a legacy row written without one, by the CA's label.
    /// </summary>
    private sealed record ProtocolAuditFence(bool None, bool All, List<Guid> CaIds, List<string?> Labels);

    /// <summary>Works out the caller's <see cref="ProtocolAuditFence"/> once, for one or more protocol audit queries.</summary>
    private async Task<ProtocolAuditFence> ResolveProtocolAuditFenceAsync()
    {
        var userId = _currentUser.UserId;
        if (!userId.HasValue)
            return new ProtocolAuditFence(true, false, [], []);

        if (await _authService.HasSystemCapabilityAsync(userId.Value, Capabilities.AuditView))
            return new ProtocolAuditFence(false, true, [], []);

        var accessibleCaIds = await _authService.GetAccessibleCaIdsAsync(userId.Value, Capabilities.AuditView);
        var accessibleLabels = await _mainDb.CertificateAuthorities
            .Where(ca => accessibleCaIds.Contains(ca.Id))
            .Select(ca => ca.Label)
            .ToListAsync();
        return new ProtocolAuditFence(false, false, accessibleCaIds, accessibleLabels);
    }

    /// <summary>Narrows a protocol audit query to the rows <paramref name="fence"/> lets the caller read.</summary>
    private static IQueryable<T> Fence<T>(
        IQueryable<T> query,
        ProtocolAuditFence fence,
        System.Linq.Expressions.Expression<Func<T, Guid?>> caIdSelector,
        System.Linq.Expressions.Expression<Func<T, string?>> caLabelSelector)
    {
        if (fence.None)
            return query.Where(_ => false);
        return fence.All ? query : WhereCa(query, caIdSelector, caLabelSelector, fence.CaIds, fence.Labels);
    }

    /// <summary>
    /// Applies group-based access filtering to a protocol audit query. System-level auditors see
    /// all logs. CA-scoped auditors only see logs of CAs they can access, matched by the row's CA
    /// id, or by its <c>CaLabel</c> for a legacy row written without one (<see cref="WhereCa{T}"/>).
    /// System-wide logs (neither) are only visible to system-level users. With no caller the
    /// query matches nothing. The same fence as <see cref="GetProtocolActivity"/> counts with.
    /// </summary>
    private async Task<IQueryable<T>> ApplyCaAccessFilterAsync<T>(
        IQueryable<T> query,
        System.Linq.Expressions.Expression<Func<T, Guid?>> caIdSelector,
        System.Linq.Expressions.Expression<Func<T, string?>> caLabelSelector)
        => Fence(query, await ResolveProtocolAuditFenceAsync(), caIdSelector, caLabelSelector);

    /// <summary>
    /// Narrows audit rows with a translatable predicate: a row with a CA id matches when it is in
    /// <paramref name="caIds"/>; a legacy row with none matches when its label is in
    /// <paramref name="labels"/>. A null label never matches.
    /// </summary>
    private static IQueryable<T> WhereCa<T>(IQueryable<T> query,
        System.Linq.Expressions.Expression<Func<T, Guid?>> caIdSelector,
        System.Linq.Expressions.Expression<Func<T, string?>> caLabelSelector,
        List<Guid> caIds, List<string?> labels)
    {
        var known = labels.Where(l => l != null).ToList();
        System.Linq.Expressions.Expression<Func<Guid?, string?, bool>> rule = (id, label) =>
            (id != null && caIds.Contains(id.Value)) || (id == null && label != null && known.Contains(label));
        var parameter = caIdSelector.Parameters[0];
        var labelBody = new ReplaceParameter(caLabelSelector.Parameters[0], parameter).Visit(caLabelSelector.Body)!;
        var body = new ReplaceParameter(rule.Parameters[0], caIdSelector.Body).Visit(rule.Body)!;
        body = new ReplaceParameter(rule.Parameters[1], labelBody).Visit(body)!;
        return query.Where(System.Linq.Expressions.Expression.Lambda<Func<T, bool>>(body, parameter));
    }

    private sealed class ReplaceParameter(System.Linq.Expressions.ParameterExpression from, System.Linq.Expressions.Expression to)
        : System.Linq.Expressions.ExpressionVisitor
    {
        protected override System.Linq.Expressions.Expression VisitParameter(System.Linq.Expressions.ParameterExpression node)
            => node == from ? to : base.VisitParameter(node);
    }

    /// <summary>
    /// Verifies the integrity of one audit hash chain: the instance chain with no
    /// <paramref name="chainId"/>, else that retired chain (keyed by the id its space had), whose
    /// sealed tail is also checked against the instance chain's succession record.
    /// Reads the whole chain in batches, up to the record that was its last when the request
    /// began, recomputes hashes, and reports any broken links. With <paramref name="limit"/> the
    /// walk reads at most that many records; one that stopped before the end of the chain reports
    /// <c>PartiallyChecked</c> and the count it did not examine, never <c>Valid</c>. A limit below
    /// 1 is refused (400). The walk stops when the request is aborted.
    /// The pre-0.4.0 <c>tenantId</c> query key is refused (400) rather than read as the instance chain.
    /// A <paramref name="chainId"/> naming no chain that ever existed (no record of it, and no
    /// succession record naming it) is 404, never an empty chain reported <c>Valid</c>.
    /// </summary>
    [HttpGet("verify")]
    [Authorize(Policy = "SystemAdmin")]
    [RefuseQueryKey("tenantId", "chainId")]
    public async Task<IActionResult> VerifyHashChain(
        [FromQuery] Guid? chainId,
        [FromQuery] int? limit,
        CancellationToken ct)
    {
        if (_auditDb == null)
            return BadRequest(new { error = "Audit database is not configured." });
        if (_hashChain == null)
            return BadRequest(new { error = "Hash chain service is not available." });
        if (limit is < 1)
            return BadRequest(new { error = "limit must be at least 1; leave it out to verify the whole chain." });
        if (chainId is Guid retired && !(await _hashChain.ListRetiredChainsAsync(_auditDb, ct)).Contains(retired))
            return NotFound(new { error = $"No audit chain {retired} exists: it has no records and no succession record names it." });

        return Ok(await VerifyChainAsync(chainId, limit, ct, listedAsRetired: chainId != null));
    }

    /// <summary>
    /// Lists every audit chain with its verification: the live instance chain, then each retired
    /// per-space chain (sealed in 0.4.0) with the state of its tail. The retired chains are those
    /// with records and those a succession record names, so one deleted outright still reports.
    /// Each chain is read whole unless <paramref name="limit"/> bounds the records read per chain
    /// (at least 1, else 400). The work stops when the request is aborted.
    /// </summary>
    [HttpGet("verify/chains")]
    [Authorize(Policy = "SystemAdmin")]
    public async Task<IActionResult> VerifyAllChains([FromQuery] int? limit, CancellationToken ct)
    {
        if (_auditDb == null)
            return BadRequest(new { error = "Audit database is not configured." });
        if (_hashChain == null)
            return BadRequest(new { error = "Hash chain service is not available." });
        if (limit is < 1)
            return BadRequest(new { error = "limit must be at least 1; leave it out to verify every chain whole." });

        var retired = await _hashChain.ListRetiredChainsAsync(_auditDb, ct);
        var names = await _mainDb.Spaces.IgnoreQueryFilters().AsNoTracking()
            .Where(t => retired.Contains(t.Id))
            .ToDictionaryAsync(t => t.Id, t => t.Name, ct);

        var chains = new List<object> { await VerifyChainAsync(null, limit, ct) };
        foreach (var t in retired.OrderBy(t => names.GetValueOrDefault(t) ?? t.ToString()))
            chains.Add(await VerifyChainAsync(t, limit, ct, names.GetValueOrDefault(t), listedAsRetired: true));
        return Ok(chains);
    }

    /// <summary>
    /// The target types a search for <paramref name="targetEntityType"/> matches: a space's
    /// records were written with the target type <c>Tenant</c> before 0.4.0 and <c>Space</c> since.
    /// </summary>
    private static string[] TargetTypeSynonyms(string targetEntityType) =>
        targetEntityType is SpaceTarget or RetiredSpaceTarget ? [SpaceTarget, RetiredSpaceTarget] : [targetEntityType];

    /// <summary>
    /// The verification report for one chain, with <c>Chain</c> ("instance" or "retired"), its
    /// <c>chainId</c> and the name of the space that had that id, and for a retired chain the state
    /// of its sealed tail. A chain <paramref name="listedAsRetired"/> with no records left is broken:
    /// retention always leaves its prune marker behind. <c>Breaks</c> lists the first
    /// <see cref="AuditHashChainService.DefaultMaxBreaksReported"/> breaks and <c>BreakCount</c>
    /// counts them all. <paramref name="limit"/> null reads the whole chain.
    /// </summary>
    private async Task<object> VerifyChainAsync(Guid? chainId, int? limit, CancellationToken ct, string? spaceName = null, bool listedAsRetired = false)
    {
        var result = await _hashChain!.VerifyAsync(_auditDb!, chainId, limit, ct: ct);
        var tail = chainId is Guid t ? await _hashChain.CheckRetiredChainAsync(_auditDb!, t, ct) : null;
        if (listedAsRetired && tail != null && result.TotalRecords == 0 && tail.State is not (RetiredChainState.TailMissing or RetiredChainState.TailAltered))
            tail = tail with { State = RetiredChainState.TailMissing, Issue = "The instance chain names this chain as retired, but none of its records remain." };
        var tailBroken = tail is { State: RetiredChainState.TailMissing or RetiredChainState.TailAltered };

        // Unverifiable is its own answer, and conflating it with tampered is what made this
        // endpoint useless: records written before the canonical form was versioned hashed a
        // timestamp at a precision the column does not keep, so they cannot be recomputed. Calling
        // that TAMPERED puts every deployment permanently in the alarm state, which is exactly how
        // a real tamper goes unnoticed.
        var integrity = result.BreakCount > 0 || tailBroken
            ? "TAMPERED"
            : result.Truncated ? "PartiallyChecked"
            : result.UnverifiableRecords > 0 ? "PartiallyVerifiable" : "Valid";

        return new
        {
            Chain = chainId == null ? "instance" : "retired",
            SpaceName = spaceName,
            result.Sealed,
            TailState = tail?.State.ToString(),
            TailIssue = tail?.Issue,
            result.ChainId,
            result.RecordsVerified,
            result.UnverifiableRecords,
            result.TotalRecords,
            result.Truncated,
            RecordsNotExamined = Math.Max(0, result.TotalRecords - result.RecordsVerified - result.UnverifiableRecords),
            result.Epochs,
            result.Pruned,
            result.VerifiableSince,
            result.BreakCount,
            result.Breaks,
            result.FirstRecord,
            result.LastRecord,
            Integrity = integrity,
            UnverifiableReason = result.UnverifiableRecords > 0
                ? "Written before the audit hash was versioned; the timestamp they were hashed from "
                  + "carried more precision than the column stores, so the hash cannot be reproduced. "
                  + "Their chain links are still checked."
                : null
        };
    }

    /// <summary>
    /// Begins a new epoch of the instance audit chain. A space's chain is retired and sealed from
    /// 0.4.0 on, so restarting one is refused (409): a record after its seal is a break. The
    /// pre-0.4.0 <c>tenantId</c> query key is refused (400), so a stale call naming a retired chain
    /// never restarts the instance chain.
    /// <para>
    /// Every record after the marker verifies fully and the report says so from one moment. The
    /// marker is itself an audited record naming the caller and the reason, hashed and chained
    /// forward, and the verify report counts restarts — so this is a visible act, not a way to
    /// make something disappear. Records before it keep their link checks.
    /// </para>
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("verify/restart")]
    [Authorize(Policy = "SystemAdmin")]
    [RefuseQueryKey("tenantId", "chainId")]
    [RequireStepUp(StepUpOps.RestartAuditChain)]
    public async Task<IActionResult> RestartHashChain(
        [FromQuery] Guid? chainId,
        [FromBody] RestartChainRequest? request)
    {
        if (_auditDb == null)
            return BadRequest(new { error = "Audit database is not configured." });
        if (_hashChain == null)
            return BadRequest(new { error = "Hash chain service is not available." });
        if (chainId != null)
            return Conflict(new { error = "The per-space audit chains are retired and sealed; only the instance chain (no chainId) can be restarted." });

        var reason = string.IsNullOrWhiteSpace(request?.Reason) ? "Restarted by an administrator." : request!.Reason.Trim();
        if (reason.Length > 500)
            return BadRequest(new { error = "Reason must be 500 characters or fewer." });

        var sub = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
            ?? User.FindFirst("sub")?.Value;
        var actorId = Guid.TryParse(sub, out var parsed) ? parsed : (Guid?)null;
        var actorName = User.Identity?.Name ?? sub ?? "unknown";

        var marker = await _hashChain.RestartChainAsync(_auditDb, chainId, actorId, actorName, reason);
        return Ok(new
        {
            marker.Id,
            marker.Timestamp,
            ChainId = marker.TenantId,
            Message = "A new chain epoch begins at this record. Everything after it verifies fully.",
        });
    }

    /// <summary>Body of a chain restart request.</summary>
    public sealed class RestartChainRequest
    {
        /// <summary>Why the chain is being restarted; recorded in the marker.</summary>
        public string? Reason { get; set; }
    }
}
