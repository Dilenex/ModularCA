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
    private const string GroupTarget = "CaGroup";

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
    /// Lists every action name an audit record can carry, sorted, for the console's Action filter.
    /// </summary>
    /// <remarks>
    /// An action whose name was only respelled is listed once, under its current name:
    /// <c>KeyCeremonyCanceled</c> is listed and <c>KeyCeremonyCancelled</c>, which older records
    /// carry, is not. The <c>actionType</c> filter of the audit list takes both.
    /// </remarks>
    [HttpGet("action-types")]
    [ProducesResponseType(typeof(IReadOnlyList<string>), 200)]
    public IActionResult GetActionTypes() => Ok(AuditActionType.All);

    /// <summary>
    /// Lists the rules that make an audit record routine, as the list's <c>excludeRoutine</c>
    /// filter applies them.
    /// </summary>
    /// <remarks>
    /// Routine records are frequent ones written by a machine or by a read; the console's Hide
    /// routine view leaves them out. Each rule has <c>actionType</c>, <c>actorUsername</c> and
    /// <c>targetEntityId</c> (null when any actor or target matches) and <c>description</c>. A
    /// record is routine when it succeeded and matches a rule; a failed record never is. Hiding
    /// them changes only what a list returns: nothing is deleted, and nothing stops being
    /// recorded.
    /// </remarks>
    [HttpGet("routine")]
    [ProducesResponseType(typeof(IReadOnlyList<AuditRoutineRule>), 200)]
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

    /// <summary>The most records an audit list returns in one page; the console's export reads pages of this size.</summary>
    internal const int MaxPageSize = 500;

    /// <summary>
    /// The page and page size an audit list serves, held as the other lists hold theirs: a page
    /// below 1 reads as 1 and a page size outside 1 to <see cref="MaxPageSize"/> as the nearer
    /// bound. <c>Skip</c> is the number of records before the page, capped so a page far past the
    /// end cannot overflow; such a page is empty.
    /// </summary>
    internal static (int Page, int PageSize, int Skip) Paging(int page, int pageSize)
    {
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, MaxPageSize);
        return (page, pageSize, (int)Math.Min(int.MaxValue, (page - 1L) * pageSize));
    }

    /// <summary>
    /// Lists the audit log, one page at a time, with filters.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer is <c>{ total, totalPages, page, pageSize, routineHidden, items }</c>. Each item
    /// has <c>id</c>, <c>timestamp</c>, <c>actorUserId</c>, <c>actorUsername</c>,
    /// <c>actionType</c> (the name the record was written with), <c>targetEntityType</c>,
    /// <c>targetEntityId</c>, <c>success</c>, <c>errorMessage</c>, <c>sourceIp</c>,
    /// <c>detailsJson</c> and <c>spaceId</c>. Paging and <c>total</c> count the records returned.
    /// </para>
    /// <para>
    /// A holder of <c>audit.view</c> at system scope sees every record. Anyone else sees the
    /// records of the CAs where they hold it and, where they hold it for a whole space, the records
    /// about that space itself and its groups; no other record that belongs to no CA. The filters
    /// narrow this and never widen it.
    /// </para>
    /// <para>
    /// <c>actorContains</c> and <c>targetContains</c> match part of the actor's username, or of
    /// the target's id or type, ignoring case; the text is matched literally (<c>%</c> and
    /// <c>_</c> match only themselves), and over 255 characters it is 400. Neither column has an
    /// index a partial match can use, so the search is bounded only by the other filters, the
    /// date range above all.
    /// </para>
    /// <para>
    /// 503 when no audit database is configured; 401 when the caller cannot be identified. A
    /// <c>tenantId</c> query key is refused with 400.
    /// </para>
    /// </remarks>
    /// <param name="from">Optional: the earliest record time, inclusive.</param>
    /// <param name="to">Optional: the latest record time, inclusive.</param>
    /// <param name="actionType">Optional: one action. An action that was renamed matches under
    /// either name, whichever is asked for.</param>
    /// <param name="actorUsername">Optional: the actor's username, exactly.</param>
    /// <param name="caId">Optional: the records of this CA.</param>
    /// <param name="page">The 1-based page. Defaults to 1; below 1 reads as 1.</param>
    /// <param name="pageSize">Records per page. Defaults to 50, held between 1 and 500.</param>
    /// <param name="spaceId">Optional: the records of this space: those stamped with it, those of
    /// one of its CAs (deleted ones included), those about the space itself or one of its groups,
    /// and those of the audit chain the space kept in older releases.</param>
    /// <param name="sort">Optional: <c>timestamp</c> (the default, newest first),
    /// <c>actionType</c>, <c>actorUsername</c> or <c>success</c>, with a leading <c>-</c> for
    /// descending.</param>
    /// <param name="targetEntityType">Optional: the target's type, such as <c>Certificate</c> or
    /// <c>Space</c>.</param>
    /// <param name="targetEntityId">Optional: the target's id. A value that may be a certificate
    /// serial (hex of at most 20 octets, colons and spaces allowed) also matches the serial in
    /// whole octets and without leading zeros.</param>
    /// <param name="success">Optional: only the records that succeeded, or only those that
    /// failed.</param>
    /// <param name="revokedSerial">Optional: a serial in hex. Finds the records that restored
    /// revocations from the signer's journal or recorded a revoked serial with no certificate,
    /// whether for that serial alone or for a batch that names it. Anything but hex of at most 40
    /// digits is 400.</param>
    /// <param name="actorContains">Optional: part of the actor's username.</param>
    /// <param name="targetContains">Optional: part of the target's id or type.</param>
    /// <param name="excludeRoutine">Leaves out the routine records (see
    /// <c>GET /api/v1/admin/audit/routine</c>); <c>routineHidden</c> then says how many matching
    /// records that was, and is null otherwise.</param>
    [HttpGet]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AuditLogPage), 200)]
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
        int skip;
        (page, pageSize, skip) = Paging(page, pageSize);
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
        // groups. A deleted group's records are the space's by their stamp, where they carry one.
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
                || (a.TargetEntityType == GroupTarget && a.TargetEntityId != null && spaceGroupIds.Contains(a.TargetEntityId)));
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
            query = query.Where(await ReadableAsync(userId.Value));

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
            .Skip(skip)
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
    /// Returns one audit log record.
    /// </summary>
    /// <remarks>
    /// The record has every field the audit log keeps, with <c>chainId</c>, the audit chain an
    /// older record belongs to, and <c>spaceId</c>. A holder of <c>audit.view</c> at system scope
    /// may read any record; anyone else a record of a CA where they hold it, or one about a space,
    /// or a group of a space, where they hold it space-wide. 404 for a record
    /// that does not exist and for one the caller may not read, with the same answer, so ids
    /// cannot be probed. 503 when no audit database is configured.
    /// </remarks>
    /// <param name="id">The record's id.</param>
    [HttpGet("{id:guid}")]
    [ProducesResponseType(typeof(AuditLogRecord), 200)]
    public async Task<IActionResult> GetAuditLogById(Guid id)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });

        var entry = await _auditDb.AuditLogs.FindAsync(id);
        if (entry == null)
            return NotFound();

        // The list's own filter decides. Mismatches return 404 so audit GUIDs can
        // not be used as an existence oracle. A request with no caller is refused.
        var userId = _currentUser.UserId;
        if (!userId.HasValue)
            return Unauthorized();

        var isSystemLevel = await _authService.HasSystemCapabilityAsync(userId.Value, Capabilities.AuditView);
        if (!isSystemLevel && !await _auditDb.AuditLogs.Where(a => a.Id == id).AnyAsync(await ReadableAsync(userId.Value)))
            return NotFound();

        return Ok(Present(entry, "chainId"));
    }

    /// <summary>
    /// The general audit records a caller without <c>audit.view</c> at system scope may read. A
    /// record of a CA is decided by the CA alone: the caller must hold <c>audit.view</c> on it. One
    /// of no CA is readable only when its target is a space where the caller holds <c>audit.view</c>
    /// space-wide, or a group of such a space (a deleted one by the space its record carries).
    /// Everything else, the instance's records above all, is not, whatever space it carries.
    /// </summary>
    private async Task<System.Linq.Expressions.Expression<Func<Shared.Entities.AuditLogEntity, bool>>> ReadableAsync(Guid userId)
    {
        var caIds = await _authService.GetAccessibleCaIdsAsync(userId, Capabilities.AuditView);
        var spaceIds = await _authService.GetSpaceIdsWithCapabilityAsync(userId, Capabilities.AuditView);
        var spaceKeys = spaceIds.Select(id => id.ToString()).ToList();
        var groupKeys = spaceIds.Count == 0 ? [] : (await _mainDb.CaGroups.AsNoTracking()
                .Where(g => !g.IsSystemGroup && g.SpaceId != null && spaceIds.Contains(g.SpaceId.Value))
                .Select(g => g.Id)
                .ToListAsync())
            .Select(id => id.ToString()).ToList();
        return a => (a.CertificateAuthorityId != null && caIds.Contains(a.CertificateAuthorityId.Value))
            || (a.CertificateAuthorityId == null && a.TargetEntityId != null
                && (((a.TargetEntityType == SpaceTarget || a.TargetEntityType == RetiredSpaceTarget) && spaceKeys.Contains(a.TargetEntityId))
                    || (a.TargetEntityType == GroupTarget
                        && (groupKeys.Contains(a.TargetEntityId) || (a.SpaceId != null && spaceIds.Contains(a.SpaceId.Value))))));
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
    [ProducesResponseType(typeof(AuditEstRecord), 200)]
    public Task<IActionResult> GetEstAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditEst, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single SCEP audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("scep/{id:guid}")]
    [ProducesResponseType(typeof(AuditScepRecord), 200)]
    public Task<IActionResult> GetScepAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditScep, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single CMP audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("cmp/{id:guid}")]
    [ProducesResponseType(typeof(AuditCmpRecord), 200)]
    public Task<IActionResult> GetCmpAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditCmp, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single ACME audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("acme/{id:guid}")]
    [ProducesResponseType(typeof(AuditAcmeRecord), 200)]
    public Task<IActionResult> GetAcmeAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditAcme, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single MSAE audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("msae/{id:guid}")]
    [ProducesResponseType(typeof(AuditMsaeRecord), 200)]
    public Task<IActionResult> GetMsaeAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditMsae, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>Returns a single network audit entry by ID, CA-scope filtered like the list endpoint.</summary>
    [HttpGet("network/{id:guid}")]
    [ProducesResponseType(typeof(AuditNetworkRecord), 200)]
    public Task<IActionResult> GetNetworkAuditById(Guid id) =>
        GetProtocolAuditByIdAsync(_auditDb?.AuditNetwork, id, a => a.CertificateAuthorityId, a => a.CaLabel);

    /// <summary>
    /// Lists the EST audit records, newest first, one page at a time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each record carries the fields the EST log keeps (among them <c>id</c>, <c>timestamp</c>,
    /// <c>caLabel</c>, <c>certificateAuthorityId</c>, <c>sourceIp</c>, <c>success</c> and
    /// <c>errorMessage</c>), and <c>spaceId</c>, the CA's space when the record was written. The
    /// answer is <c>{ total, totalPages, page, pageSize, items }</c>.
    /// </para>
    /// <para>
    /// A holder of <c>audit.view</c> at system scope sees every record; anyone else sees only the
    /// records of the CAs where they hold it, matched by CA id or, for an older record written
    /// without one, by the CA's label. Records of no CA are for system scope only. The filters
    /// narrow this and never widen it: a space or CA the caller may not see answers with no
    /// records.
    /// </para>
    /// <para>
    /// 503 when no audit database is configured. A <c>tenantId</c> query key is refused with 400.
    /// </para>
    /// </remarks>
    /// <param name="from">Optional: the earliest record time, inclusive.</param>
    /// <param name="to">Optional: the latest record time, inclusive.</param>
    /// <param name="caId">Optional: the records of this CA only.</param>
    /// <param name="page">The 1-based page. Defaults to 1; below 1 reads as 1.</param>
    /// <param name="pageSize">Records per page. Defaults to 50, held between 1 and 500.</param>
    /// <param name="spaceId">Optional: the records of this space: those stamped with it, those of
    /// one of its CAs (deleted ones included), and older records without a CA id that carry one
    /// of its CAs' labels.</param>
    [HttpGet("est")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AuditPage<AuditEstRecord>), 200)]
    public async Task<IActionResult> GetEstAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        int skip;
        (page, pageSize, skip) = Paging(page, pageSize);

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
            .Skip(skip).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Lists the Windows autoenrollment (MSAE) audit records, newest first, one page at a time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each record carries the fields the MSAE log keeps (among them <c>id</c>, <c>timestamp</c>,
    /// <c>caLabel</c>, <c>certificateAuthorityId</c>, <c>sourceIp</c>, <c>success</c> and
    /// <c>errorMessage</c>), and <c>spaceId</c>, the CA's space when the record was written. The
    /// answer is <c>{ total, totalPages, page, pageSize, items }</c>.
    /// </para>
    /// <para>
    /// A holder of <c>audit.view</c> at system scope sees every record; anyone else sees only the
    /// records of the CAs where they hold it, matched by CA id or, for an older record written
    /// without one, by the CA's label. Records of no CA are for system scope only. The filters
    /// narrow this and never widen it: a space or CA the caller may not see answers with no
    /// records.
    /// </para>
    /// <para>
    /// 503 when no audit database is configured. A <c>tenantId</c> query key is refused with 400.
    /// </para>
    /// </remarks>
    /// <param name="from">Optional: the earliest record time, inclusive.</param>
    /// <param name="to">Optional: the latest record time, inclusive.</param>
    /// <param name="caId">Optional: the records of this CA only.</param>
    /// <param name="page">The 1-based page. Defaults to 1; below 1 reads as 1.</param>
    /// <param name="pageSize">Records per page. Defaults to 50, held between 1 and 500.</param>
    /// <param name="spaceId">Optional: the records of this space: those stamped with it, those of
    /// one of its CAs (deleted ones included), and older records without a CA id that carry one
    /// of its CAs' labels.</param>
    [HttpGet("msae")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AuditPage<AuditMsaeRecord>), 200)]
    public async Task<IActionResult> GetMsaeAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        int skip;
        (page, pageSize, skip) = Paging(page, pageSize);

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
            .Skip(skip).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Lists the SCEP audit records, newest first, one page at a time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each record carries the fields the SCEP log keeps (among them <c>id</c>, <c>timestamp</c>,
    /// <c>caLabel</c>, <c>certificateAuthorityId</c>, <c>sourceIp</c>, <c>success</c> and
    /// <c>errorMessage</c>), and <c>spaceId</c>, the CA's space when the record was written. The
    /// answer is <c>{ total, totalPages, page, pageSize, items }</c>.
    /// </para>
    /// <para>
    /// A holder of <c>audit.view</c> at system scope sees every record; anyone else sees only the
    /// records of the CAs where they hold it, matched by CA id or, for an older record written
    /// without one, by the CA's label. Records of no CA are for system scope only. The filters
    /// narrow this and never widen it: a space or CA the caller may not see answers with no
    /// records.
    /// </para>
    /// <para>
    /// 503 when no audit database is configured. A <c>tenantId</c> query key is refused with 400.
    /// </para>
    /// </remarks>
    /// <param name="from">Optional: the earliest record time, inclusive.</param>
    /// <param name="to">Optional: the latest record time, inclusive.</param>
    /// <param name="caId">Optional: the records of this CA only.</param>
    /// <param name="page">The 1-based page. Defaults to 1; below 1 reads as 1.</param>
    /// <param name="pageSize">Records per page. Defaults to 50, held between 1 and 500.</param>
    /// <param name="spaceId">Optional: the records of this space: those stamped with it, those of
    /// one of its CAs (deleted ones included), and older records without a CA id that carry one
    /// of its CAs' labels.</param>
    [HttpGet("scep")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AuditPage<AuditScepRecord>), 200)]
    public async Task<IActionResult> GetScepAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        int skip;
        (page, pageSize, skip) = Paging(page, pageSize);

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
            .Skip(skip).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Lists the CMP audit records, newest first, one page at a time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each record carries the fields the CMP log keeps (among them <c>id</c>, <c>timestamp</c>,
    /// <c>caLabel</c>, <c>certificateAuthorityId</c>, <c>sourceIp</c>, <c>success</c> and
    /// <c>errorMessage</c>), and <c>spaceId</c>, the CA's space when the record was written. The
    /// answer is <c>{ total, totalPages, page, pageSize, items }</c>.
    /// </para>
    /// <para>
    /// A holder of <c>audit.view</c> at system scope sees every record; anyone else sees only the
    /// records of the CAs where they hold it, matched by CA id or, for an older record written
    /// without one, by the CA's label. Records of no CA are for system scope only. The filters
    /// narrow this and never widen it: a space or CA the caller may not see answers with no
    /// records.
    /// </para>
    /// <para>
    /// 503 when no audit database is configured. A <c>tenantId</c> query key is refused with 400.
    /// </para>
    /// </remarks>
    /// <param name="from">Optional: the earliest record time, inclusive.</param>
    /// <param name="to">Optional: the latest record time, inclusive.</param>
    /// <param name="caId">Optional: the records of this CA only.</param>
    /// <param name="page">The 1-based page. Defaults to 1; below 1 reads as 1.</param>
    /// <param name="pageSize">Records per page. Defaults to 50, held between 1 and 500.</param>
    /// <param name="spaceId">Optional: the records of this space: those stamped with it, those of
    /// one of its CAs (deleted ones included), and older records without a CA id that carry one
    /// of its CAs' labels.</param>
    [HttpGet("cmp")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AuditPage<AuditCmpRecord>), 200)]
    public async Task<IActionResult> GetCmpAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        int skip;
        (page, pageSize, skip) = Paging(page, pageSize);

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
            .Skip(skip).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Lists the ACME audit records, newest first, one page at a time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each record carries the fields the ACME log keeps (among them <c>id</c>, <c>timestamp</c>,
    /// <c>caLabel</c>, <c>certificateAuthorityId</c>, <c>sourceIp</c>, <c>success</c> and
    /// <c>errorMessage</c>), and <c>spaceId</c>, the CA's space when the record was written. The
    /// answer is <c>{ total, totalPages, page, pageSize, items }</c>.
    /// </para>
    /// <para>
    /// A holder of <c>audit.view</c> at system scope sees every record; anyone else sees only the
    /// records of the CAs where they hold it, matched by CA id or, for an older record written
    /// without one, by the CA's label. Records of no CA are for system scope only. The filters
    /// narrow this and never widen it: a space or CA the caller may not see answers with no
    /// records.
    /// </para>
    /// <para>
    /// 503 when no audit database is configured. A <c>tenantId</c> query key is refused with 400.
    /// </para>
    /// </remarks>
    /// <param name="from">Optional: the earliest record time, inclusive.</param>
    /// <param name="to">Optional: the latest record time, inclusive.</param>
    /// <param name="caId">Optional: the records of this CA only.</param>
    /// <param name="page">The 1-based page. Defaults to 1; below 1 reads as 1.</param>
    /// <param name="pageSize">Records per page. Defaults to 50, held between 1 and 500.</param>
    /// <param name="spaceId">Optional: the records of this space: those stamped with it, those of
    /// one of its CAs (deleted ones included), and older records without a CA id that carry one
    /// of its CAs' labels.</param>
    [HttpGet("acme")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AuditPage<AuditAcmeRecord>), 200)]
    public async Task<IActionResult> GetAcmeAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        int skip;
        (page, pageSize, skip) = Paging(page, pageSize);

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
            .Skip(skip).Take(pageSize).ToListAsync()).Select(a => Present(a));
        var totalPages = (int)Math.Ceiling((double)total / pageSize);
        return Ok(new { total, totalPages, page, pageSize, items });
    }

    /// <summary>
    /// Lists the network audit records, the requests the IP access lists refused with 403, newest
    /// first.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each record carries <c>id</c>, <c>timestamp</c>, <c>sourceIp</c>, <c>httpMethod</c>,
    /// <c>requestPath</c>, <c>protocol</c>, <c>caLabel</c>, <c>certificateAuthorityId</c>,
    /// <c>reason</c>, <c>userAgent</c>, <c>statusCode</c>, <c>responseTimeMs</c>, <c>blocked</c>,
    /// and <c>spaceId</c>, the CA's space when the record was written. The
    /// answer is <c>{ total, totalPages, page, pageSize, items }</c>.
    /// </para>
    /// <para>
    /// A holder of <c>audit.view</c> at system scope sees every record; anyone else sees only the
    /// records of the CAs where they hold it, matched by CA id or, for an older record written
    /// without one, by the CA's label. Records of no CA are for system scope only. The filters
    /// narrow this and never widen it: a space or CA the caller may not see answers with no
    /// records.
    /// </para>
    /// <para>
    /// 503 when no audit database is configured. A <c>tenantId</c> query key is refused with 400.
    /// </para>
    /// </remarks>
    /// <param name="from">Optional: the earliest record time, inclusive.</param>
    /// <param name="to">Optional: the latest record time, inclusive.</param>
    /// <param name="sourceIp">Optional: the records of this source address, exactly.</param>
    /// <param name="caId">Optional: the records of this CA only.</param>
    /// <param name="page">The 1-based page. Defaults to 1; below 1 reads as 1.</param>
    /// <param name="pageSize">Records per page. Defaults to 50, held between 1 and 500.</param>
    /// <param name="spaceId">Optional: the records of this space: those stamped with it, those of
    /// one of its CAs (deleted ones included), and older records without a CA id that carry one
    /// of its CAs' labels.</param>
    [HttpGet("network")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(AuditPage<AuditNetworkRecord>), 200)]
    public async Task<IActionResult> GetNetworkAudit(
        [FromQuery] DateTime? from, [FromQuery] DateTime? to,
        [FromQuery] string? sourceIp,
        [FromQuery] Guid? caId,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50,
        [FromQuery] Guid? spaceId = null)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        int skip;
        (page, pageSize, skip) = Paging(page, pageSize);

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
            .Skip(skip).Take(pageSize).ToListAsync()).Select(a => Present(a));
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
    /// Counts the enrollment protocol audit records of a recent period, per protocol, for System
    /// Health.
    /// </summary>
    /// <remarks>
    /// The answer has <c>since</c> (the start of the period, UTC), <c>hours</c>, and the counts
    /// <c>est</c>, <c>scep</c>, <c>cmp</c>, <c>acme</c> and <c>msae</c>. Each count covers what
    /// the protocol's list would show the caller: every record for a holder of
    /// <c>audit.view</c> at system scope, else the records of the CAs where they hold it, and
    /// nothing when the caller cannot be identified. 400 when <c>hours</c> is outside 1 to 720;
    /// 503 when no audit database is configured. A <c>tenantId</c> query key is refused with 400.
    /// </remarks>
    /// <param name="hours">The period counted, in hours back from now: 1 to 720, default 24.</param>
    /// <param name="spaceId">Optional: count only the records of this space, as the protocol lists' space filter reads it; none counts every space the caller may see.</param>
    [HttpGet("protocol-activity")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(ProtocolActivityModel), 200)]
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
    /// A <c>tenantId</c> query key is refused (400) rather than read as the instance chain.
    /// A <paramref name="chainId"/> naming no chain that ever existed (no record of it, and no
    /// succession record naming it) is 404, never an empty chain reported <c>Valid</c>. 503 when no
    /// audit database is configured, as for the other audit reads.
    /// </summary>
    [HttpGet("verify")]
    [Authorize(Policy = "SystemAdmin")]
    [RefuseQueryKey("tenantId", "chainId")]
    [ProducesResponseType(typeof(AuditChainVerification), 200)]
    public async Task<IActionResult> VerifyHashChain(
        [FromQuery] Guid? chainId,
        [FromQuery] int? limit,
        CancellationToken ct)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        if (_hashChain == null)
            return StatusCode(503, new { error = "Hash chain service is not available." });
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
    /// (at least 1, else 400). The work stops when the request is aborted. 503 when no audit
    /// database is configured, as for the other audit reads.
    /// </summary>
    [HttpGet("verify/chains")]
    [Authorize(Policy = "SystemAdmin")]
    [ProducesResponseType(typeof(IReadOnlyList<AuditChainVerification>), 200)]
    public async Task<IActionResult> VerifyAllChains([FromQuery] int? limit, CancellationToken ct)
    {
        if (_auditDb == null)
            return StatusCode(503, new { error = "Audit database is not configured" });
        if (_hashChain == null)
            return StatusCode(503, new { error = "Hash chain service is not available." });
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
    /// Begins a new epoch of the instance audit chain. A space's chain is retired and sealed, so
    /// restarting one is refused (409): a record after its seal is a break. A <c>tenantId</c>
    /// query key is refused (400), so a stale call naming a retired chain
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
    [ProducesResponseType(typeof(AuditChainRestartResult), 200)]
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

/// <summary>One page of the audit log, as <c>GET /api/v1/admin/audit</c> returns it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Total">The records that match, over every page.</param>
/// <param name="TotalPages">The pages at this page size.</param>
/// <param name="Page">The 1-based page returned.</param>
/// <param name="PageSize">Records per page, as applied.</param>
/// <param name="RoutineHidden">With <c>excludeRoutine</c>, how many matching routine records were left out; null otherwise.</param>
/// <param name="Items">The records of the page.</param>
public sealed record AuditLogPage(
    int Total,
    int TotalPages,
    int Page,
    int PageSize,
    int? RoutineHidden,
    IReadOnlyList<AuditLogListItem> Items);

/// <summary>One audit record in the audit log list.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Timestamp"/>
/// <param name="ActorUserId"/>
/// <param name="ActorUsername"/>
/// <param name="ActionType">The action name the record was written with.</param>
/// <param name="TargetEntityType"/>
/// <param name="TargetEntityId"/>
/// <param name="Success"/>
/// <param name="ErrorMessage"/>
/// <param name="SourceIp"/>
/// <param name="DetailsJson">The record's details, as a JSON text.</param>
/// <param name="SpaceId">The space the event belongs to, or null for the instance or no space.</param>
public sealed record AuditLogListItem(
    Guid Id,
    DateTime Timestamp,
    Guid? ActorUserId,
    string? ActorUsername,
    string ActionType,
    string? TargetEntityType,
    string? TargetEntityId,
    bool Success,
    string? ErrorMessage,
    string? SourceIp,
    string? DetailsJson,
    Guid? SpaceId);

/// <summary>One audit record with every field the audit log keeps, as <c>GET /api/v1/admin/audit/{id}</c> returns it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Timestamp"/>
/// <param name="ActorUserId"/>
/// <param name="ActorUsername"/>
/// <param name="ActionType">The action name the record was written with.</param>
/// <param name="TargetEntityType"/>
/// <param name="TargetEntityId"/>
/// <param name="DetailsJson">The record's details, as a JSON text.</param>
/// <param name="SourceIp"/>
/// <param name="Success"/>
/// <param name="ErrorMessage"/>
/// <param name="CertificateAuthorityId">The CA the event applies to; null for a system-wide event.</param>
/// <param name="ChainId">The retired per-space audit chain an older record belongs to; null for the instance chain.</param>
/// <param name="SpaceId">The space the event belongs to, or null for the instance or no space.</param>
/// <param name="AccessBadgeId">The access badge the actor wore, if any.</param>
/// <param name="AccessBadgeName">The worn badge's name at the time.</param>
/// <param name="RecordHash">SHA-256 hex hash of the record's canonical form.</param>
/// <param name="HashVersion">The canonical form the hash was computed with; null for a record written before the form was versioned.</param>
/// <param name="PreviousRecordHash">The hash of the record before it in its chain; null for the first record.</param>
public sealed record AuditLogRecord(
    Guid Id,
    DateTime Timestamp,
    Guid? ActorUserId,
    string? ActorUsername,
    string ActionType,
    string? TargetEntityType,
    string? TargetEntityId,
    string? DetailsJson,
    string? SourceIp,
    bool Success,
    string? ErrorMessage,
    Guid? CertificateAuthorityId,
    Guid? ChainId,
    Guid? SpaceId,
    Guid? AccessBadgeId,
    string? AccessBadgeName,
    string? RecordHash,
    int? HashVersion,
    string? PreviousRecordHash);

/// <summary>One page of a protocol or network audit list.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <typeparam name="T">The record type of the list.</typeparam>
/// <param name="Total">The records that match, over every page.</param>
/// <param name="TotalPages">The pages at this page size.</param>
/// <param name="Page">The 1-based page returned.</param>
/// <param name="PageSize">Records per page, as applied.</param>
/// <param name="Items">The records of the page, newest first.</param>
public sealed record AuditPage<T>(int Total, int TotalPages, int Page, int PageSize, IReadOnlyList<T> Items);

/// <summary>One EST audit record.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Timestamp"/>
/// <param name="Operation"/>
/// <param name="SubjectDN"/>
/// <param name="CertificateSerial"/>
/// <param name="KeyAlgorithm"/>
/// <param name="KeySize"/>
/// <param name="CaLabel"/>
/// <param name="SourceIp"/>
/// <param name="Success"/>
/// <param name="ErrorMessage"/>
/// <param name="CertificateAuthorityId">The CA the record belongs to; null for an older record written without one, matched by <c>caLabel</c>.</param>
/// <param name="SpaceId">The CA's space when the record was written.</param>
/// <param name="CallerPrincipal">The authenticated caller: the client certificate serial (mTLS) or the HTTP Basic username.</param>
public sealed record AuditEstRecord(
    Guid Id,
    DateTime Timestamp,
    string Operation,
    string? SubjectDN,
    string? CertificateSerial,
    string? KeyAlgorithm,
    string? KeySize,
    string? CaLabel,
    string? SourceIp,
    bool Success,
    string? ErrorMessage,
    Guid? CertificateAuthorityId,
    Guid? SpaceId,
    string? CallerPrincipal);

/// <summary>One SCEP audit record.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Timestamp"/>
/// <param name="Operation"/>
/// <param name="SubjectDN"/>
/// <param name="CertificateSerial"/>
/// <param name="KeyAlgorithm"/>
/// <param name="KeySize"/>
/// <param name="CaLabel"/>
/// <param name="TransactionId"/>
/// <param name="SourceIp"/>
/// <param name="Success"/>
/// <param name="ErrorMessage"/>
/// <param name="CertificateAuthorityId">The CA the record belongs to; null for an older record written without one, matched by <c>caLabel</c>.</param>
/// <param name="SpaceId">The CA's space when the record was written.</param>
/// <param name="CallerPrincipal">The authenticated caller: the challenge-password token id or the CMS signer certificate serial.</param>
public sealed record AuditScepRecord(
    Guid Id,
    DateTime Timestamp,
    string Operation,
    string? SubjectDN,
    string? CertificateSerial,
    string? KeyAlgorithm,
    string? KeySize,
    string? CaLabel,
    string? TransactionId,
    string? SourceIp,
    bool Success,
    string? ErrorMessage,
    Guid? CertificateAuthorityId,
    Guid? SpaceId,
    string? CallerPrincipal);

/// <summary>One CMP audit record.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Timestamp"/>
/// <param name="MessageType"/>
/// <param name="SubjectDN"/>
/// <param name="CertificateSerial"/>
/// <param name="KeyAlgorithm"/>
/// <param name="KeySize"/>
/// <param name="CaLabel"/>
/// <param name="TransactionId"/>
/// <param name="RevocationReason"/>
/// <param name="SourceIp"/>
/// <param name="Success"/>
/// <param name="ErrorMessage"/>
/// <param name="CertificateAuthorityId">The CA the record belongs to; null for an older record written without one, matched by <c>caLabel</c>.</param>
/// <param name="SpaceId">The CA's space when the record was written.</param>
/// <param name="CallerPrincipal">The authenticated caller: the CMP <c>senderKID</c> (PBMAC) or the signing certificate serial.</param>
public sealed record AuditCmpRecord(
    Guid Id,
    DateTime Timestamp,
    string MessageType,
    string? SubjectDN,
    string? CertificateSerial,
    string? KeyAlgorithm,
    string? KeySize,
    string? CaLabel,
    string? TransactionId,
    string? RevocationReason,
    string? SourceIp,
    bool Success,
    string? ErrorMessage,
    Guid? CertificateAuthorityId,
    Guid? SpaceId,
    string? CallerPrincipal);

/// <summary>One ACME audit record.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Timestamp"/>
/// <param name="Operation"/>
/// <param name="AccountId"/>
/// <param name="OrderId"/>
/// <param name="SubjectDN"/>
/// <param name="CertificateSerial"/>
/// <param name="Identifiers"/>
/// <param name="RevocationReason"/>
/// <param name="CaLabel"/>
/// <param name="SourceIp"/>
/// <param name="Success"/>
/// <param name="ErrorMessage"/>
/// <param name="CertificateAuthorityId">The CA the record belongs to; null for an older record written without one, matched by <c>caLabel</c>.</param>
/// <param name="SpaceId">The CA's space when the record was written.</param>
/// <param name="SigningProfileId">The signing profile the issued certificate was signed under.</param>
/// <param name="CertProfileId">The certificate profile applied to the issued certificate.</param>
public sealed record AuditAcmeRecord(
    Guid Id,
    DateTime Timestamp,
    string Operation,
    Guid? AccountId,
    Guid? OrderId,
    string? SubjectDN,
    string? CertificateSerial,
    string? Identifiers,
    string? RevocationReason,
    string? CaLabel,
    string? SourceIp,
    bool Success,
    string? ErrorMessage,
    Guid? CertificateAuthorityId,
    Guid? SpaceId,
    Guid? SigningProfileId,
    Guid? CertProfileId);

/// <summary>One Windows autoenrollment (MSAE) audit record.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Timestamp"/>
/// <param name="Operation"><c>Enroll</c> for an issued certificate, <c>EnrollRejected</c> for a refusal.</param>
/// <param name="SubjectDN"/>
/// <param name="CertificateSerial"/>
/// <param name="KeyAlgorithm"/>
/// <param name="KeySize"/>
/// <param name="TemplateName">The certificate template the client named in its CSR, or null.</param>
/// <param name="CaLabel"/>
/// <param name="SourceIp"/>
/// <param name="Success"/>
/// <param name="ErrorMessage"/>
/// <param name="CertificateAuthorityId">The CA the record belongs to; null for an older record written without one, matched by <c>caLabel</c>.</param>
/// <param name="SpaceId">The CA's space when the record was written.</param>
/// <param name="CallerPrincipal">The authenticated caller, as <c>user:{username}</c>.</param>
/// <param name="Realm">The Kerberos realm of the caller's ticket; null for credential callers.</param>
/// <param name="AuthMethod">How the caller authenticated: <c>UsernameToken</c>, <c>Basic</c> or <c>Kerberos</c>.</param>
public sealed record AuditMsaeRecord(
    Guid Id,
    DateTime Timestamp,
    string Operation,
    string? SubjectDN,
    string? CertificateSerial,
    string? KeyAlgorithm,
    string? KeySize,
    string? TemplateName,
    string? CaLabel,
    string? SourceIp,
    bool Success,
    string? ErrorMessage,
    Guid? CertificateAuthorityId,
    Guid? SpaceId,
    string? CallerPrincipal,
    string? Realm,
    string? AuthMethod);

/// <summary>One network audit record: a request the IP access lists refused.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Timestamp"/>
/// <param name="SourceIp"/>
/// <param name="RequestPath"/>
/// <param name="Protocol">The detected protocol (EST, SCEP, CMP, ACME, OCSP, TSA, CRL, CA, ADMIN), or null.</param>
/// <param name="CaLabel">The CA label taken from the request path, if any.</param>
/// <param name="Reason">Why the request was blocked; empty for an allowed request.</param>
/// <param name="UserAgent"/>
/// <param name="HttpMethod"/>
/// <param name="StatusCode">The HTTP status the request was answered with.</param>
/// <param name="ResponseTimeMs">The request's duration in milliseconds, or null when not measured.</param>
/// <param name="Blocked">Whether the IP access lists blocked the request.</param>
/// <param name="CertificateAuthorityId">The CA the record belongs to, if any.</param>
/// <param name="SpaceId">The CA's space when the record was written.</param>
public sealed record AuditNetworkRecord(
    Guid Id,
    DateTime Timestamp,
    string SourceIp,
    string RequestPath,
    string? Protocol,
    string? CaLabel,
    string Reason,
    string? UserAgent,
    string HttpMethod,
    int StatusCode,
    long? ResponseTimeMs,
    bool Blocked,
    Guid? CertificateAuthorityId,
    Guid? SpaceId);

/// <summary>The verification report of one audit hash chain.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Chain"><c>instance</c> for the live instance chain, <c>retired</c> for a per-space chain sealed in 0.4.0.</param>
/// <param name="SpaceName">The name of the space that had the retired chain's id; null for the instance chain or a space no longer known.</param>
/// <param name="Sealed">Whether the walk met the chain's seal.</param>
/// <param name="TailState">For a retired chain, the state of its sealed tail: <c>Unsealed</c>, <c>Sealed</c>, <c>TailMissing</c> or <c>TailAltered</c>; null for the instance chain.</param>
/// <param name="TailIssue">A description of a tail finding, else null.</param>
/// <param name="ChainId">The chain verified; null for the instance chain.</param>
/// <param name="RecordsVerified">Records whose hash was recomputed.</param>
/// <param name="UnverifiableRecords">Records written before the hash was versioned, whose hash cannot be reproduced; their links are still checked.</param>
/// <param name="TotalRecords">The hashed records of the chain up to its last record when the run began.</param>
/// <param name="Truncated">Whether the run stopped at <c>limit</c> before the end of the chain.</param>
/// <param name="RecordsNotExamined">Records the run did not reach.</param>
/// <param name="Epochs">How many times the chain was restarted or pruned.</param>
/// <param name="Pruned">Whether the walk began at the oldest record left by audit retention.</param>
/// <param name="VerifiableSince">The moment from which every record recomputes and links; null when nothing is verifiable yet.</param>
/// <param name="BreakCount">Every break found.</param>
/// <param name="Breaks">The first breaks found, oldest record first.</param>
/// <param name="FirstRecord">The timestamp of the oldest record read.</param>
/// <param name="LastRecord">The timestamp of the newest record read.</param>
/// <param name="Integrity"><c>Valid</c>, <c>PartiallyVerifiable</c>, <c>PartiallyChecked</c> or <c>TAMPERED</c>.</param>
/// <param name="UnverifiableReason">Why some records cannot be recomputed; null when every record can.</param>
public sealed record AuditChainVerification(
    string Chain,
    string? SpaceName,
    bool Sealed,
    string? TailState,
    string? TailIssue,
    Guid? ChainId,
    int RecordsVerified,
    int UnverifiableRecords,
    int TotalRecords,
    bool Truncated,
    int RecordsNotExamined,
    int Epochs,
    bool Pruned,
    DateTime? VerifiableSince,
    int BreakCount,
    IReadOnlyList<HashChainBreak> Breaks,
    DateTime? FirstRecord,
    DateTime? LastRecord,
    string Integrity,
    string? UnverifiableReason);

/// <summary>The marker record that begins a new epoch of the instance audit chain.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The marker record's id.</param>
/// <param name="Timestamp">When the new epoch begins.</param>
/// <param name="ChainId">The chain restarted; null for the instance chain.</param>
/// <param name="Message"/>
public sealed record AuditChainRestartResult(Guid Id, DateTime Timestamp, Guid? ChainId, string Message);
