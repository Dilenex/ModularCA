using ModularCA.Core;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.API.Startup;
using ModularCA.API.Filters;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for certificate compliance: generating/exporting compliance reports and
/// viewing, summarizing, accepting and reopening the individual compliance findings produced by
/// the Compliance scan job. Requires the SystemAuditor authorization policy; accepting and
/// reopening also require SystemOperator.
/// </summary>
[ApiController]
[Route("api/v1/admin/compliance")]
[Authorize(Policy = "SystemAuditor")]
[NodeRole(ProcessRole.Control)]
public class AdminComplianceController : ControllerBase
{
    /// <summary>The longest acceptance reason a finding holds.</summary>
    internal const int AcceptReasonMaxLength = 500;

    private readonly IComplianceReportService _reportService;
    private readonly ICurrentUserService _currentUser;
    private readonly ModularCADbContext _db;
    private readonly IAuditService _audit;
    private readonly SystemConfig _config;
    private readonly TimeProvider _time;

    /// <summary>
    /// Initializes a new instance of the <see cref="AdminComplianceController"/> class.
    /// </summary>
    /// <param name="reportService">Service for generating compliance reports.</param>
    /// <param name="currentUser">Service for resolving the authenticated user.</param>
    /// <param name="db">Database context for querying and updating compliance findings.</param>
    /// <param name="audit">Audit trail for recording who accepted or reopened a finding.</param>
    /// <param name="config">Live system configuration: whether the compliance scan is switched on.</param>
    /// <param name="timeProvider">Clock for acceptance end dates; the system clock when omitted.</param>
    public AdminComplianceController(
        IComplianceReportService reportService,
        ICurrentUserService currentUser,
        ModularCADbContext db,
        IAuditService audit,
        SystemConfig config,
        TimeProvider? timeProvider = null)
    {
        _reportService = reportService;
        _currentUser = currentUser;
        _db = db;
        _audit = audit;
        _config = config;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Generates a compliance report as JSON covering certificate inventory, algorithm distribution,
    /// compliance findings summary, policy violations, expiry forecast, revocation and issuance history,
    /// and CA hierarchy. Accepts an optional CA or space scope and a date range for history sections.
    /// The inventory, algorithm distribution and expiry forecast count end-entity certificates;
    /// CA certificates are counted in <c>caCertificates</c>.
    /// </summary>
    /// <param name="request">Report parameters including date range and optional CA or space scope.</param>
    /// <returns>A JSON compliance report.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("report")]
    [ProducesResponseType(typeof(ComplianceReport), 200)]
    public async Task<IActionResult> GenerateReport([FromBody] ComplianceReportRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (request.FromDate > request.ToDate)
            return BadRequest(new { error = "fromDate must be before or equal to toDate." });

        var report = await _reportService.GenerateReportAsync(request);
        return Ok(report);
    }

    /// <summary>
    /// Generates a compliance report and exports it as a CSV file download.
    /// Each row represents a single certificate in scope, CA certificates included, with serial,
    /// subject, issuer, algorithm, key size, validity dates, status, health score, findings count
    /// and type. The date range does not narrow the rows.
    /// </summary>
    /// <param name="request">Report parameters including date range and optional CA or space scope.</param>
    /// <returns>A CSV file download containing the certificate inventory.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("export/csv")]
    [ProducesResponseType(typeof(FileResult), 200, "text/csv")]
    public async Task<IActionResult> ExportCsv([FromBody] ComplianceReportRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        if (request.FromDate > request.ToDate)
            return BadRequest(new { error = "fromDate must be before or equal to toDate." });

        var report = await _reportService.GenerateReportAsync(request);
        var csvBytes = await _reportService.ExportCsvAsync(report);

        var fileName = $"compliance-report-{request.FromDate:yyyyMMdd}-{request.ToDate:yyyyMMdd}.csv";
        return File(csvBytes, "text/csv", fileName);
    }

    /// <summary>
    /// Lists one page of the compliance findings in one state.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The states: <c>open</c> (the default: unresolved and not accepted, or accepted until a date
    /// that has passed), <c>accepted</c> (unresolved and accepted with no end date or one still
    /// ahead) and <c>closed</c> (the scan found the problem gone). An unknown state is 400. The
    /// default order is severity (Critical, Warning, Info), then newest.
    /// </para>
    /// <para>
    /// The answer is <c>{ items, totalCount, page, pageSize, totalPages }</c>. Each item has
    /// <c>id</c>, <c>certificateId</c>, <c>certificateSerial</c> (null when the certificate is
    /// gone), <c>severity</c>, <c>type</c>, <c>description</c>, <c>sourceCertificateId</c> and
    /// <c>sourceCertificateSerial</c> (the revoked certificate behind a flag a revocation raised;
    /// null for a finding the scan raised; every reader of this list holds a system-scope role),
    /// <c>detectedAt</c>,
    /// <c>resolvedAt</c>, the acceptance (<c>acceptedAt</c>, <c>acceptedByUsername</c>,
    /// <c>acceptReason</c>, <c>acceptedUntil</c>) and <c>state</c>. A page below 1 reads as 1, and
    /// the page size is held to 1 to 200. A <c>tenantId</c> query key is refused with 400.
    /// </para>
    /// </remarks>
    /// <param name="state">open, accepted or closed; open when omitted.</param>
    /// <param name="severity">Optional filter by severity: <c>Critical</c>, <c>Warning</c> or <c>Info</c>.</param>
    /// <param name="type">Optional filter by finding type: <c>WeakKey</c>, <c>DeprecatedAlgorithm</c>, <c>OutlivesAlgorithmSunset</c>, <c>OverLongValidity</c>, <c>MissingSANs</c>, <c>WildcardCert</c>, <c>ExpiringWithoutRenewal</c>, <c>RenewedFromRevoked</c> (renewed from a certificate since revoked) or <c>SharesCompromisedKey</c> (over a key another certificate was revoked for as compromised); the last two are raised by the revocation, not the scan.</param>
    /// <param name="page">Page number (1-based). Default 1.</param>
    /// <param name="pageSize">Number of items per page. Default 50, max 200.</param>
    /// <param name="sort">
    /// Order: <c>severity</c> (the default, most severe first), <c>detectedAt</c> (oldest first) or
    /// <c>type</c>, with a leading <c>-</c> to reverse. Ties fall to the newest, then the id.
    /// </param>
    /// <param name="caId">Optional: only findings on certificates this CA issued.</param>
    /// <param name="spaceId">Optional: only findings on certificates the CAs of this space issued.</param>
    [HttpGet]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(ComplianceFindingPage), 200)]
    public async Task<IActionResult> GetFindings(
        [FromQuery] string? state,
        [FromQuery] string? severity,
        [FromQuery] string? type,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50,
        [FromQuery] string? sort = null,
        [FromQuery] Guid? caId = null,
        [FromQuery] Guid? spaceId = null)
    {
        var window = ListPage.Of(page, pageSize, maxPageSize: 200);
        page = window.Page;
        pageSize = window.PageSize;

        var now = _time.GetUtcNow().UtcDateTime;
        var query = await ScopedFindingsAsync(caId, spaceId);
        switch ((state ?? "open").Trim().ToLowerInvariant())
        {
            case "open": query = query.Where(CertComplianceFindingEntity.IsOpenAt(now)); break;
            case "accepted": query = query.Where(CertComplianceFindingEntity.IsAcceptedAt(now)); break;
            case "closed": query = query.Where(v => v.IsResolved); break;
            default: return BadRequest(new { error = "state must be open, accepted or closed." });
        }

        if (!string.IsNullOrWhiteSpace(severity))
            query = query.Where(v => v.Severity == severity);

        if (!string.IsNullOrWhiteSpace(type))
            query = query.Where(v => v.Type == type);

        var totalCount = await query.CountAsync();

        var items = await window.Apply(Ordered(query, sort))
            .Select(v => new
            {
                v.Id,
                v.CertificateId,
                // Correlated lookup acts as a left join: null if the certificate row
                // was purged. The page shows the serial (matching audit-log references)
                // and falls back to the GUID when absent.
                CertificateSerial = _db.Certificates
                    .Where(c => c.CertificateId == v.CertificateId)
                    .Select(c => c.SerialNumber)
                    .FirstOrDefault(),
                v.Severity,
                v.Type,
                v.Description,
                // The revoked certificate behind a flag a revocation raised. Every reader of this
                // list holds a system-scope role, so may see every certificate; the console's
                // certificate pages name it only to a reader who may see it.
                v.SourceCertificateId,
                SourceCertificateSerial = v.SourceCertificateId == null ? null : _db.Certificates
                    .Where(c => c.CertificateId == v.SourceCertificateId)
                    .Select(c => c.SerialNumber)
                    .FirstOrDefault(),
                v.DetectedAt,
                v.ResolvedAt,
                v.AcceptedAt,
                v.AcceptedByUsername,
                v.AcceptReason,
                v.AcceptedUntil,
                // The row's state at this moment, as the filter above decides it.
                State = v.IsResolved ? "closed"
                    : v.AcceptedAt != null && (v.AcceptedUntil == null || v.AcceptedUntil > now) ? "accepted"
                    : "open",
            })
            .ToListAsync();

        return Ok(new
        {
            items,
            totalCount,
            page,
            pageSize,
            totalPages = window.TotalPages(totalCount)
        });
    }

    /// <summary>
    /// The order of the findings list. Severity ranks Critical, Warning, Info, then anything else,
    /// as a real order and not alphabetically; every order falls back to the newest, then the id,
    /// so pages neither repeat nor skip a row (one scan detects many findings at once).
    /// </summary>
    /// <param name="query">The filtered findings.</param>
    /// <param name="sort">The <c>sort</c> query parameter.</param>
    internal static IOrderedQueryable<CertComplianceFindingEntity> Ordered(IQueryable<CertComplianceFindingEntity> query, string? sort)
    {
        var parsedSort = ModularCA.Core.ListSort.Parse(sort, "severity", "detectedAt", "type");
        IOrderedQueryable<CertComplianceFindingEntity> ordered = parsedSort switch
        {
            ("severity", true) => query.OrderByDescending(v => v.Severity == "Critical" ? 0 : v.Severity == "Warning" ? 1 : v.Severity == "Info" ? 2 : 3)
                .ThenByDescending(v => v.DetectedAt),
            ("type", false) => query.OrderBy(v => v.Type).ThenByDescending(v => v.DetectedAt),
            ("type", true) => query.OrderByDescending(v => v.Type).ThenByDescending(v => v.DetectedAt),
            ("detectedAt", false) => query.OrderBy(v => v.DetectedAt),
            ("detectedAt", true) => query.OrderByDescending(v => v.DetectedAt),
            _ => query.OrderBy(v => v.Severity == "Critical" ? 0 : v.Severity == "Warning" ? 1 : v.Severity == "Info" ? 2 : 3)
                .ThenByDescending(v => v.DetectedAt),
        };
        return ordered.ThenBy(v => v.Id);
    }

    /// <summary>
    /// Returns the counts the Compliance page shows, for the whole instance or one CA or space.
    /// </summary>
    /// <remarks>
    /// The answer has the open findings by severity (<c>critical</c>, <c>warning</c>,
    /// <c>info</c>), the <c>accepted</c> and <c>closed</c> counts; <c>scan</c>, with
    /// <c>enabled</c> (whether the compliance scan is switched on), <c>lastRunAt</c> and
    /// <c>lastResult</c> (null when it has never run), as Post-Quantum Readiness reports it; and
    /// the certificates in scope, end-entity (<c>inventory</c>) and CA (<c>caCertificates</c>)
    /// apart, counted as the compliance report counts them. A <c>tenantId</c> query key is refused
    /// with 400.
    /// </remarks>
    /// <param name="caId">Optional: only findings on certificates this CA issued.</param>
    /// <param name="spaceId">Optional: only findings on certificates the CAs of this space issued.</param>
    [HttpGet("summary")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(ComplianceFindingSummary), 200)]
    public async Task<IActionResult> GetSummary([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        var findings = await ScopedFindingsAsync(caId, spaceId);
        var open = findings.Where(CertComplianceFindingEntity.IsOpenAt(now));

        var bySeverity = await open
            .GroupBy(v => v.Severity)
            .Select(g => new { Severity = g.Key, Count = g.Count() })
            .ToListAsync();
        int OpenOf(string level) => bySeverity.Where(s => s.Severity == level).Sum(s => s.Count);
        var accepted = await findings.CountAsync(CertComplianceFindingEntity.IsAcceptedAt(now));
        var closed = await findings.CountAsync(v => v.IsResolved);

        var scan = await ComplianceScanStatus.ReadAsync(_db, _config, HttpContext?.RequestAborted ?? default);
        var (endEntity, caCertificates) = await ComplianceReportService.InventoryCountsAsync(
            await ComplianceReportService.ScopedCertificatesAsync(_db, caId, spaceId), now);

        return Ok(new
        {
            critical = OpenOf(AlertSeverity.Critical),
            warning = OpenOf(AlertSeverity.Warning),
            info = OpenOf(AlertSeverity.Info),
            accepted,
            closed,
            scan = new { scan.Enabled, scan.LastRunAt, scan.LastResult },
            inventory = endEntity,
            caCertificates,
        });
    }

    /// <summary>
    /// The compliance findings on the certificates of <see cref="ComplianceReportService.ScopedCertificatesAsync"/>:
    /// every finding when neither <paramref name="caId"/> nor <paramref name="spaceId"/> is given.
    /// </summary>
    private async Task<IQueryable<CertComplianceFindingEntity>> ScopedFindingsAsync(Guid? caId, Guid? spaceId)
    {
        var query = _db.CertComplianceFindings.AsQueryable();
        if (!caId.HasValue && !spaceId.HasValue)
            return query;
        var certIds = (await ComplianceReportService.ScopedCertificatesAsync(_db, caId, spaceId)).Select(c => c.CertificateId);
        return query.Where(v => certIds.Contains(v.CertificateId));
    }

    /// <summary>
    /// Accepts a compliance finding: someone has weighed it and keeps the certificate as it is.
    /// </summary>
    /// <remarks>
    /// The acceptance has a reason and, optionally, an end date. The finding stays the same and
    /// stays unresolved: the scan still judges it, but neither raises it again nor alerts for it,
    /// and closes it when the problem is gone. When <c>until</c> passes, the next scan opens it
    /// again and alerts again for a critical one. Accepting an accepted finding replaces its reason
    /// and end date. The health score still counts it. Audited as
    /// <c>ComplianceFindingAccepted</c>, with the acceptance it replaced, if any. The answer has
    /// <c>message</c>, <c>id</c>, <c>acceptedAt</c>, <c>acceptedByUsername</c>,
    /// <c>acceptReason</c> and <c>acceptedUntil</c>.
    /// </remarks>
    /// <param name="id">The finding.</param>
    /// <param name="request">The reason (required, at most 500 characters) and the optional end date, which must be ahead.</param>
    /// <returns>200 with the finding's acceptance; 400 for a missing or long reason or an end date not ahead; 404; 409 for a closed finding.</returns>
    // Every finding is listable under the class policy (SystemAuditor, system scope), and this
    // action adds SystemOperator, so no caller can act on a finding they cannot list.
    [Authorize(Policy = "SystemOperator")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id}/accept")]
    [ProducesResponseType(typeof(ComplianceFindingAcceptResult), 200)]
    public async Task<IActionResult> Accept(Guid id, [FromBody] ComplianceFindingAcceptRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var reason = request?.Reason?.Trim();
        if (string.IsNullOrEmpty(reason))
            return BadRequest(new { error = "A reason is required to accept a finding." });
        if (reason.Length > AcceptReasonMaxLength)
            return BadRequest(new { error = $"The reason must be at most {AcceptReasonMaxLength} characters." });

        var now = _time.GetUtcNow().UtcDateTime;
        DateTime? until = request!.Until?.UtcDateTime;
        if (until != null && until <= now)
            return BadRequest(new { error = "The end date must be in the future." });

        var finding = await _db.CertComplianceFindings.FindAsync(id);
        if (finding == null)
            return NotFound(new { error = "Compliance finding not found" });
        if (finding.IsResolved)
            return Conflict(new { error = "The finding is closed: the scan found its problem gone. A closed finding cannot be accepted." });

        var previous = finding.AcceptedAt == null ? null : new { finding.AcceptedByUsername, finding.AcceptReason, finding.AcceptedUntil };
        finding.AcceptedAt = now;
        finding.AcceptedByUserId = _currentUser.User.Id;
        finding.AcceptedByUsername = _currentUser.User.Username;
        finding.AcceptReason = reason;
        finding.AcceptedUntil = until;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(
            AuditActionType.ComplianceFindingAccepted,
            _currentUser.User.Id,
            _currentUser.User.Username,
            "ComplianceFinding", finding.Id.ToString(),
            new { finding.Severity, finding.Type, finding.CertificateId, finding.Description, Reason = reason, Until = until, Previous = previous },
            HttpContext?.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "Finding accepted", finding.Id, finding.AcceptedAt, finding.AcceptedByUsername, finding.AcceptReason, finding.AcceptedUntil });
    }

    /// <summary>
    /// Undoes the acceptance of a compliance finding, so that it is open again.
    /// </summary>
    /// <remarks>
    /// The scan then treats it as any open finding, with no new alert for a problem already
    /// reported. A finding that is not accepted is answered 200 with nothing changed; a closed one
    /// is 409. Audited as <c>ComplianceFindingReopened</c>, with the acceptance it ended. The
    /// answer is <c>message</c> and <c>id</c>.
    /// </remarks>
    /// <param name="id">The finding.</param>
    /// <returns>200; 404; 409 for a closed finding.</returns>
    [Authorize(Policy = "SystemOperator")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("{id}/reopen")]
    [ProducesResponseType(typeof(ComplianceFindingReopenResult), 200)]
    public async Task<IActionResult> Reopen(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var finding = await _db.CertComplianceFindings.FindAsync(id);
        if (finding == null)
            return NotFound(new { error = "Compliance finding not found" });
        if (finding.IsResolved)
            return Conflict(new { error = "The finding is closed: the scan found its problem gone. A closed finding cannot be reopened." });
        if (finding.AcceptedAt == null)
            return Ok(new { message = "Finding is not accepted", finding.Id });

        var ended = new { finding.AcceptedAt, finding.AcceptedByUsername, finding.AcceptReason, finding.AcceptedUntil };
        finding.AcceptedAt = null;
        finding.AcceptedByUserId = null;
        finding.AcceptedByUsername = null;
        finding.AcceptReason = null;
        finding.AcceptedUntil = null;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(
            AuditActionType.ComplianceFindingReopened,
            _currentUser.User.Id,
            _currentUser.User.Username,
            "ComplianceFinding", finding.Id.ToString(),
            new { finding.Severity, finding.Type, finding.CertificateId, finding.Description, Ended = ended },
            HttpContext?.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "Finding reopened", finding.Id });
    }
}

/// <summary>Request body for accepting a compliance finding.</summary>
public class ComplianceFindingAcceptRequest
{
    /// <summary>Why the finding is accepted; required, at most 500 characters.</summary>
    public string? Reason { get; set; }

    /// <summary>When the acceptance ends; omit for no end. Must be in the future.</summary>
    public DateTimeOffset? Until { get; set; }
}

/// <summary>One page of compliance findings, as <c>GET /api/v1/admin/compliance</c> returns it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Items">The findings of the page.</param>
/// <param name="TotalCount">The findings that match, over every page.</param>
/// <param name="Page">The 1-based page returned.</param>
/// <param name="PageSize">Findings per page, as applied (1 to 200).</param>
/// <param name="TotalPages">The pages at this page size.</param>
public sealed record ComplianceFindingPage(
    IReadOnlyList<ComplianceFindingListItem> Items,
    int TotalCount,
    int Page,
    int PageSize,
    int TotalPages);

/// <summary>One compliance finding in the findings list.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="CertificateId"/>
/// <param name="CertificateSerial">The certificate's serial; null when the certificate is gone.</param>
/// <param name="Severity"><c>Critical</c>, <c>Warning</c> or <c>Info</c>.</param>
/// <param name="Type">The finding type, such as <c>WeakKey</c> or <c>RenewedFromRevoked</c>.</param>
/// <param name="Description"/>
/// <param name="SourceCertificateId">The revoked certificate behind a flag a revocation raised; null for a finding the scan raised.</param>
/// <param name="SourceCertificateSerial">That revoked certificate's serial; null for a finding the scan raised.</param>
/// <param name="DetectedAt"/>
/// <param name="ResolvedAt">When the scan closed the finding, or null.</param>
/// <param name="AcceptedAt">When a person accepted the finding, or null.</param>
/// <param name="AcceptedByUsername"/>
/// <param name="AcceptReason"/>
/// <param name="AcceptedUntil">When the acceptance ends; null for no end.</param>
/// <param name="State">The finding's state now: <c>open</c>, <c>accepted</c> or <c>closed</c>.</param>
public sealed record ComplianceFindingListItem(
    Guid Id,
    Guid CertificateId,
    string? CertificateSerial,
    string Severity,
    string Type,
    string Description,
    Guid? SourceCertificateId,
    string? SourceCertificateSerial,
    DateTime DetectedAt,
    DateTime? ResolvedAt,
    DateTime? AcceptedAt,
    string? AcceptedByUsername,
    string? AcceptReason,
    DateTime? AcceptedUntil,
    string State);

/// <summary>The counts the Compliance page shows, as <c>GET /api/v1/admin/compliance/summary</c> returns them.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Critical">Open critical findings.</param>
/// <param name="Warning">Open warning findings.</param>
/// <param name="Info">Open informational findings.</param>
/// <param name="Accepted">Findings accepted now.</param>
/// <param name="Closed">Findings the scan closed.</param>
/// <param name="Scan">Whether the compliance scan is switched on, and its last run.</param>
/// <param name="Inventory">The end-entity certificates in scope, as the compliance report counts them.</param>
/// <param name="CaCertificates">The CA certificates in scope, as the compliance report counts them.</param>
public sealed record ComplianceFindingSummary(
    int Critical,
    int Warning,
    int Info,
    int Accepted,
    int Closed,
    ComplianceScanStatus Scan,
    CertificateInventory Inventory,
    CertificateInventory CaCertificates);

/// <summary>A compliance finding's acceptance, as the accept call returns it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="Id">The finding.</param>
/// <param name="AcceptedAt"/>
/// <param name="AcceptedByUsername"/>
/// <param name="AcceptReason"/>
/// <param name="AcceptedUntil">When the acceptance ends; null for no end.</param>
public sealed record ComplianceFindingAcceptResult(
    string Message,
    Guid Id,
    DateTime? AcceptedAt,
    string? AcceptedByUsername,
    string? AcceptReason,
    DateTime? AcceptedUntil);

/// <summary>The answer of the reopen call: a message and the finding's id.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"><c>Finding reopened</c>, or <c>Finding is not accepted</c> when nothing changed.</param>
/// <param name="Id">The finding.</param>
public sealed record ComplianceFindingReopenResult(string Message, Guid Id);
