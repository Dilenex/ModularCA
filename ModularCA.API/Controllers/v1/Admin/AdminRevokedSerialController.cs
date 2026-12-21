using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Revocation;
using ModularCA.Shared.Utils;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Revocation of what a CA's database does not hold
/// (<c>docs/architecture/rollback-continuity.md</c>, section 5): recording a serial as revoked
/// with no certificate row (a tombstone), and adopting a certificate supplied from outside.
/// Every action needs <c>cert.revoke</c> on the CA in the route, checked on that CA and no
/// other; the two mutations also need step-up for that CA and are audited, like any revocation.
/// </summary>
[ApiController]
[Route("api/v1/admin/authorities/{caId:guid}")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminRevokedSerialController(
    RevokedSerialService revokedSerials,
    ModularCADbContext db,
    ICurrentUserService currentUser,
    IAuditService audit,
    ISecurityAlertService alerts,
    ModularCA.Shared.Signing.ISigningService signer) : ControllerBase
{
    /// <summary>
    /// Lists every serial the signer found missing from the last full CRL it was offered for the
    /// CA and therefore refused to sign: serials that the newest CRL in the signer's journal
    /// lists as revoked, that the database now leaves out, and that nothing excuses (the serial
    /// was not on hold, and it is not shown to be expired). That is what a database taken back
    /// in time leaves: the revocations made in the lost time. Each entry is in the form
    /// <c>POST revoked-serials</c> takes (<c>serialNumber</c>, <c>reason</c>), with the date the
    /// journaled CRL gives; recording them there, or revoking the certificates where the
    /// database still has them, lets the next CRL be signed.
    /// </summary>
    /// <remarks>
    /// The list is the signer's, as of the last CRL it refused (<c>refusedAtUtc</c>). It is
    /// empty, with <c>refused</c> false, when no refusal stands: the signer has signed a full
    /// CRL for the CA since, never refused one, or has restarted since it did, in which case
    /// the CA's next CRL generation brings the list back if it still holds.
    /// </remarks>
    [HttpGet("revoked-serials/missing-from-crl")]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(RevokedSerialMissingAnswer), 200)]
    public async Task<IActionResult> MissingFromCrl(Guid caId)
    {
        var missing = await signer.JournalMissingRevocationsAsync(caId, HttpContext.RequestAborted);
        // Which of them the CA still has the certificate for: those are revoked on the certificate's own page.
        IReadOnlySet<string> held = new HashSet<string>();
        if (missing is { Serials.Count: > 0 } && revokedSerials != null)
            held = await revokedSerials.HeldAsync(caId, missing.Serials.Select(s => s.Serial).ToList(), HttpContext.RequestAborted);
        return Ok(new
        {
            caId,
            refused = missing != null,
            refusedAtUtc = missing?.RefusedAtUtc,
            journaledCrlNumber = missing?.JournaledCrlNumber,
            count = missing?.Serials.Count ?? 0,
            consolePath = MissingFromCrlConsolePath(caId),
            serials = (missing?.Serials ?? []).Select(s => new
            {
                serialNumber = s.Serial,
                reason = Enum.IsDefined(typeof(RevocationReason), s.Reason) ? ((RevocationReason)s.Reason).ToString() : RevocationReason.Unspecified.ToString(),
                reasonCode = s.Reason,
                revocationDate = s.RevokedAtUtc,
                certificateHeld = held.Contains(s.Serial),
            }),
        });
    }

    /// <summary>
    /// The page of the console that lists the serials missing from a refused CRL of CA
    /// <paramref name="caId"/> and offers to revoke them: the CA's own page, at the section
    /// "Certificates This CA Does Not Hold". A path on this instance, for a link from elsewhere.
    /// </summary>
    public static string MissingFromCrlConsolePath(Guid caId) => $"/admin/authorities/manage/{caId:D}#missing-from-crl";

    /// <summary>
    /// Records several serial numbers as revoked for a CA that holds no certificate for them,
    /// under one note and one step-up.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The console uses it for the serials selected from those a refused CRL left out. The body
    /// gives <c>serials</c>, each with a <c>serialNumber</c> in hex and a <c>reason</c> (an RFC
    /// 5280 reason; <c>CertificateHold</c> is refused), at most 5,000, and a <c>note</c> saying
    /// why (400 without one). Each serial is recorded, audited and alerted as recording one
    /// serial does, and the CA's CRL is regenerated once, after the last. A serial the CA holds a
    /// certificate for, one already recorded, and one that is not a serial are answered in
    /// <c>refused</c> with the reason and do not stop the others. A serial the signer's journal
    /// does not record stops the request: it and the serials after it are refused with
    /// <c>journalRefused</c> true, <c>journalRefusal</c> gives the refusal and
    /// <c>journalRefusalCode</c> its code (<c>MCA-SGN-001</c>); what was recorded before it
    /// stays.
    /// </para>
    /// <para>
    /// A request that names every missing serial the CA has no certificate for, when there are
    /// more than one, is refused with 409: revoking all of them is the separate revoke-all call,
    /// with its own confirmation and step-up.
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the CA and a step-up token for <c>revoke-serial</c>, issued
    /// for the CA's id, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c>
    /// without one). Refused with 503 in DR mode. The answer gives a <c>message</c>,
    /// <c>recorded</c> (each with <c>serialNumber</c>, <c>reason</c>, <c>listedUntil</c>),
    /// <c>refused</c> and <c>crlNumber</c>. Each serial gets a <c>RevokedSerialRecorded</c> audit
    /// entry, a refused one marked as failed and named as stored, or as typed when it is not a
    /// serial.
    /// </para>
    /// </remarks>
    /// <param name="caId">The CA.</param>
    /// <param name="request">The serials with their reasons, and the note.</param>
    [HttpPost("revoked-serials/bulk")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Ca, "caId")]
    [RequireStepUp(StepUpOps.RevokeSerial, "caId")]
    [ProducesResponseType(typeof(RevokedSerialBulkAnswer), 200)]
    public async Task<IActionResult> RecordMany(Guid caId, [FromBody] RecordRevokedSerialsRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var spaceId = await SpaceOfAsync(caId);

        // Every serial a refused CRL left out is not "the ones selected": that is the act of
        // revoke-all, with its own confirmation and its own step-up.
        var (_, open) = await MissingWithoutCertificateAsync(caId);
        if (open.Count > 1)
        {
            var named = request.Serials.Select(s => PlainSerial(s.SerialNumber)).ToHashSet(StringComparer.Ordinal);
            if (open.All(s => named.Contains(s.Serial)))
            {
                var refusal = new ModularCA.Shared.Errors.ResourceConflictException(
                    $"The request names all {open.Count} serials that are missing from this CA's CRL and have no certificate here. Revoking all of them is a separate action.",
                    remediation: "Use \"Revoke all\" on the CA's page (POST revoked-serials/missing-from-crl/revoke-all), or select fewer serials.");
                await TryAuditFailureAsync(AuditActionType.RevokedSerialRecorded, "RevokedSerial", null, new { Count = request.Serials.Count, Bulk = true }, refusal, caId, spaceId);
                throw refusal;
            }
        }

        IReadOnlyList<RevokedSerialService.TombstoneOutcome> outcomes;
        long? crlNumber;
        try
        {
            (outcomes, crlNumber) = await revokedSerials.RecordTombstonesAsync(caId,
                request.Serials.Select(s => (s.SerialNumber, s.Reason)).ToList(), request.Note,
                currentUser.User.Id, currentUser.User.Username, HttpContext.RequestAborted);
        }
        catch (Exception ex)
        {
            await TryAuditFailureAsync(AuditActionType.RevokedSerialRecorded, "RevokedSerial", null, new { Count = request.Serials.Count }, ex, caId, spaceId);
            throw;
        }

        foreach (var outcome in outcomes)
        {
            if (outcome.Tombstone is { } t)
                await audit.LogAsync(AuditActionType.RevokedSerialRecorded, currentUser.User.Id, currentUser.User.Username,
                    "RevokedSerial", t.SerialNumber,
                    new { t.SerialNumber, t.IssuerDN, Reason = t.RevocationReason, t.InvalidityDate, t.ListedUntil, t.Note, CrlNumber = crlNumber, Bulk = true },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: caId, spaceId: spaceId);
            else
                await audit.LogAsync(AuditActionType.RevokedSerialRecorded, currentUser.User.Id, currentUser.User.Username,
                    "RevokedSerial", CertificateUtil.SerialForAudit(outcome.SerialNumber),
                    new { SerialNumber = CertificateUtil.SerialForAudit(outcome.SerialNumber), Bulk = true },
                    HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: outcome.Refusal,
                    certificateAuthorityId: caId, spaceId: spaceId);
        }
        var recorded = outcomes.Where(o => o.Tombstone != null).ToList();
        if (recorded.Count > 0)
            _ = alerts.RaiseAlertAsync("CertificateRevoked", AlertSeverity.Critical,
                $"{recorded.Count} serial(s) recorded as revoked without a certificate by {currentUser.User.Username}",
                new { CertificateAuthorityId = caId, Count = recorded.Count }, caId);

        var journalRefusal = outcomes.FirstOrDefault(o => o.JournalRefused)?.Refusal;
        return Ok(new
        {
            message = $"{recorded.Count} serial(s) recorded as revoked.",
            recorded = recorded.Select(o => new { serialNumber = o.Tombstone!.SerialNumber, reason = o.Tombstone.RevocationReason, listedUntil = o.Tombstone.ListedUntil }),
            refused = outcomes.Where(o => o.Tombstone == null).Select(o => new { serialNumber = o.SerialNumber, reason = o.Refusal, journalRefused = o.JournalRefused }),
            crlNumber,
            journalRefusal,
            journalRefusalCode = journalRefusal == null ? null : ModularCA.Shared.Errors.ErrorCodes.RevocationNotJournaled,
        });
    }

    /// <summary>
    /// Up to and including this many serials, a revoke-all audits each with a record of its own
    /// (<c>RevokedSerialRecorded</c>); above it, each saved set with one
    /// <c>RevokedSerialsRecordedBatch</c> record that carries its
    /// serials. The same limit and the same reason as the merge's
    /// (<see cref="ModularCA.Core.Services.Journal.JournalRevocationMerge.DefaultIndividualAuditLimit"/>).
    /// </summary>
    public const int IndividualAuditLimit = ModularCA.Core.Services.Journal.JournalRevocationMerge.DefaultIndividualAuditLimit;

    /// <summary>
    /// Revokes, in one act, every serial missing from the CA's refused CRL that the CA holds no
    /// certificate for.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each such serial is recorded as revoked with no certificate, with the reason the journaled
    /// CRL gives (unspecified for a hold), and the CA's CRL is regenerated once. The request
    /// names no serial: it carries what the administrator was shown and confirmed
    /// (<c>confirmedCount</c>, the number of serials; <c>journaledCrlNumber</c>, from the
    /// missing-from-CRL list) and a <c>note</c> (400 without one). The server works the list out
    /// again and refuses with 409 when either figure differs from it now, saying both, so nobody
    /// revokes a list that changed after they read it. 409 also when no refused CRL stands, and
    /// when the CA holds a certificate for every missing serial.
    /// </para>
    /// <para>
    /// The serials are recorded 500 at a time. A set the signer's journal does not record is not
    /// saved, and it and the sets after it are refused with <c>journalRefused</c> true and the
    /// refusal in <c>journalRefusal</c> (<c>MCA-SGN-001</c>); the sets before it stay recorded.
    /// </para>
    /// <para>
    /// It has its own step-up operation, <c>revoke-all-missing-serials</c>, issued for the CA's
    /// id, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c> without one): a
    /// token for revoking one serial or the selected ones does not reach it. Needs
    /// <c>cert.revoke</c> on the CA. Refused with 503 in DR mode.
    /// </para>
    /// <para>
    /// The answer gives a <c>message</c>, <c>recorded</c> (the count), <c>refused</c> (at most
    /// 200, each with <c>serialNumber</c>, <c>reason</c>, <c>journalRefused</c>),
    /// <c>refusedCount</c>, <c>crlNumber</c>, <c>auditForm</c> (<c>individual</c> or
    /// <c>batch</c>), <c>journalRefusal</c> and <c>journalRefusalCode</c>. Audited as one act
    /// (<c>AllMissingSerialsRevoked</c>), and each serial beside it: with a
    /// <c>RevokedSerialRecorded</c> entry of its own up to 1,000 serials, above that with one
    /// <c>RevokedSerialsRecordedBatch</c> entry for each set of 500.
    /// </para>
    /// </remarks>
    /// <param name="caId">The CA.</param>
    /// <param name="request">The confirmed count and CRL number, and the note.</param>
    [HttpPost("revoked-serials/missing-from-crl/revoke-all")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Ca, "caId")]
    [RequireStepUp(StepUpOps.RevokeAllMissingSerials, "caId")]
    [ProducesResponseType(typeof(RevokedSerialRevokeAllAnswer), 200)]
    public async Task<IActionResult> RevokeAllMissing(Guid caId, [FromBody] RevokeAllMissingSerialsRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var spaceId = await SpaceOfAsync(caId);
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var confirmed = new { request.ConfirmedCount, request.JournaledCrlNumber };

        int recorded;
        IReadOnlyList<RevokedSerialService.TombstoneOutcome> refused;
        long? crlNumber;
        var batched = false;
        var batchRecords = 0;
        try
        {
            if (string.IsNullOrWhiteSpace(request.Note))
                throw new ModularCA.Shared.Errors.InvalidRequestException("Say why the serials are revoked without their certificates.");
            var (missing, open) = await MissingWithoutCertificateAsync(caId);
            if (missing == null)
                throw new ModularCA.Shared.Errors.ResourceConflictException(
                    "The signer reports no serial as missing from this CA's CRL: there is nothing to revoke.",
                    remediation: "Read revoked-serials/missing-from-crl again.");
            if (open.Count == 0)
                throw new ModularCA.Shared.Errors.ResourceConflictException(
                    "This CA holds a certificate for every serial that is missing from its CRL. Revoke each on its own page.");
            if (request.ConfirmedCount != open.Count || request.JournaledCrlNumber != missing.JournaledCrlNumber)
                throw new ModularCA.Shared.Errors.ResourceConflictException(
                    $"The list has changed since it was confirmed: {request.ConfirmedCount} serial(s) from CRL number {request.JournaledCrlNumber} were confirmed, "
                    + $"and {open.Count} serial(s) from CRL number {missing.JournaledCrlNumber} are missing now. Nothing was revoked.",
                    remediation: "Read the list again and confirm what it shows now.");

            batched = open.Count > IndividualAuditLimit;
            (recorded, refused, crlNumber) = await revokedSerials.RecordTombstonesInSetsAsync(caId,
                open.Select(s => (s.Serial, ReasonToRecord(s.Reason))).ToList(), request.Note,
                currentUser.User.Id, currentUser.User.Username,
                async set =>
                {
                    if (batched)
                    {
                        batchRecords++;
                        await audit.LogAsync(AuditActionType.RevokedSerialsRecordedBatch, currentUser.User.Id, currentUser.User.Username,
                            "CertificateAuthority", caId.ToString(),
                            new
                            {
                                CertificateAuthorityId = caId,
                                Batch = batchRecords,
                                Count = set.Count,
                                missing.JournaledCrlNumber,
                                set[0].IssuerDN,
                                set[0].ListedUntil,
                                set[0].Note,
                                Serials = set.Select(t => new { Serial = t.SerialNumber, Reason = t.RevocationReason }).ToList(),
                            }, ip, certificateAuthorityId: caId, spaceId: spaceId);
                    }
                    else
                    {
                        foreach (var t in set)
                            await audit.LogAsync(AuditActionType.RevokedSerialRecorded, currentUser.User.Id, currentUser.User.Username,
                                "RevokedSerial", t.SerialNumber,
                                new { t.SerialNumber, t.IssuerDN, Reason = t.RevocationReason, t.InvalidityDate, t.ListedUntil, t.Note, Bulk = true, All = true },
                                ip, certificateAuthorityId: caId, spaceId: spaceId);
                    }
                }, HttpContext.RequestAborted);
        }
        catch (Exception ex)
        {
            await TryAuditFailureAsync(AuditActionType.AllMissingSerialsRevoked, "CertificateAuthority", caId.ToString(), confirmed, ex, caId, spaceId);
            throw;
        }

        await audit.LogAsync(AuditActionType.AllMissingSerialsRevoked, currentUser.User.Id, currentUser.User.Username,
            "CertificateAuthority", caId.ToString(),
            new
            {
                CertificateAuthorityId = caId,
                request.ConfirmedCount,
                request.JournaledCrlNumber,
                Recorded = recorded,
                Refused = refused.Count,
                RefusedFirst = refused.Take(50).Select(o => new { Serial = o.SerialNumber, Why = o.Refusal }).ToList(),
                request.Note,
                AuditForm = batched ? "batch" : "individual",
                AuditAction = batched ? AuditActionType.RevokedSerialsRecordedBatch : AuditActionType.RevokedSerialRecorded,
                BatchRecords = batchRecords,
                CrlNumber = crlNumber,
            }, ip, certificateAuthorityId: caId, spaceId: spaceId);
        if (recorded > 0)
            _ = alerts.RaiseAlertAsync("CertificateRevoked", AlertSeverity.Critical,
                $"All {recorded} serial(s) missing from the CRL recorded as revoked without a certificate by {currentUser.User.Username}",
                new { CertificateAuthorityId = caId, Count = recorded, All = true }, caId);

        var journalRefusal = refused.FirstOrDefault(o => o.JournalRefused)?.Refusal;
        return Ok(new
        {
            message = $"{recorded} serial(s) recorded as revoked.",
            recorded,
            refused = refused.Take(200).Select(o => new { serialNumber = o.SerialNumber, reason = o.Refusal, journalRefused = o.JournalRefused }),
            refusedCount = refused.Count,
            crlNumber,
            auditForm = batched ? "batch" : "individual",
            journalRefusal,
            journalRefusalCode = journalRefusal == null ? null : ModularCA.Shared.Errors.ErrorCodes.RevocationNotJournaled,
        });
    }

    /// <summary>
    /// The signer's list of serials missing from the CA's refused CRL (null when no refusal
    /// stands), and those of them the CA holds no certificate for: the ones that are revoked
    /// by recording the serial alone.
    /// </summary>
    private async Task<(ModularCA.Shared.Signing.SignerJournalMissingRevocations? Missing, IReadOnlyList<ModularCA.Shared.Signing.SignerJournalMissingSerial> Open)> MissingWithoutCertificateAsync(Guid caId)
    {
        var missing = await signer.JournalMissingRevocationsAsync(caId, HttpContext.RequestAborted);
        if (missing is not { Serials.Count: > 0 })
            return (missing, []);
        var held = await revokedSerials.HeldAsync(caId, missing.Serials.Select(s => s.Serial).ToList(), HttpContext.RequestAborted);
        return (missing, missing.Serials.Where(s => !held.Contains(s.Serial)).ToList());
    }

    /// <summary>The reason a missing serial is recorded with: the journaled CRL's, and unspecified for a hold or a code that is not a reason, since a serial alone cannot be held.</summary>
    private static RevocationReason ReasonToRecord(int code)
        => Enum.IsDefined(typeof(RevocationReason), code) && code != (int)RevocationReason.CertificateHold ? (RevocationReason)code : RevocationReason.Unspecified;

    /// <summary>A serial from a request in the stored form (whole octets), which is how the signer's list names it, so the two compare.</summary>
    private static string PlainSerial(string? serial) => ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup(serial);

    /// <summary>
    /// Lists the serials recorded as revoked for the CA with no certificate row, newest first,
    /// each with its reason, dates, note, who recorded it and until when the CRL lists it.
    /// </summary>
    [HttpGet("revoked-serials")]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Ca, "caId")]
    [ProducesResponseType(typeof(List<RevokedSerialListItem>), 200)]
    public async Task<IActionResult> List(Guid caId)
    {
        var now = DateTime.UtcNow;
        var rows = await revokedSerials.ListAsync(caId, HttpContext.RequestAborted);
        return Ok(rows.Select(t => new
        {
            t.Id,
            t.SerialNumber,
            t.IssuerDN,
            Reason = t.RevocationReason,
            t.RevocationDate,
            t.InvalidityDate,
            t.ListedUntil,
            OnCrl = t.ListedUntil > now,
            t.Note,
            RecordedBy = t.CreatedByUsername,
        }));
    }

    /// <summary>
    /// Records a serial number as revoked for a CA that holds no certificate for it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// For a certificate known only from outside, such as one issued in time a database restore
    /// took away. The body gives <c>serialNumber</c> (hex; separators and leading zeros are
    /// ignored), <c>reason</c> (an RFC 5280 reason), optionally <c>invalidityDate</c>, and a
    /// <c>note</c> saying why. The revocation date is now. The CA's CRL is regenerated to list
    /// the serial, and OCSP answers for it with the recorded date and reason. The entry stays on
    /// the CRL until the longest validity the CA's profiles allow has passed.
    /// </para>
    /// <para>
    /// 409 when the CA holds a certificate with that serial, under its current or an earlier key
    /// (revoke the certificate instead; <c>MCA-RES-015</c> when that key is retired), and when the
    /// serial is already recorded; 400 for a serial that is not hexadecimal,
    /// <c>CertificateHold</c> (an entry like this cannot be released), or a missing note; 404 for
    /// a CA that does not exist or has no certificate; 503 with <c>MCA-SGN-001</c> when the
    /// signer's journal does not record the revocation.
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the CA and a step-up token for <c>revoke-serial</c>, issued
    /// for the CA's id, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c>
    /// without one). Refused with 503 in DR mode. The answer gives a <c>message</c>, <c>id</c>,
    /// <c>serialNumber</c>, <c>reason</c>, <c>revocationDate</c>, <c>listedUntil</c> and
    /// <c>crlNumber</c>. Writes a <c>RevokedSerialRecorded</c> audit entry and raises an alert; a
    /// refusal is audited as failed, naming the serial as stored, or as typed when it is not a
    /// serial.
    /// </para>
    /// </remarks>
    /// <param name="caId">The CA.</param>
    /// <param name="request">The serial, its reason, an optional invalidity date and the note.</param>
    [HttpPost("revoked-serials")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Ca, "caId")]
    [RequireStepUp(StepUpOps.RevokeSerial, "caId")]
    [ProducesResponseType(typeof(RevokedSerialRecordAnswer), 200)]
    public async Task<IActionResult> Record(Guid caId, [FromBody] RecordRevokedSerialRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var spaceId = await SpaceOfAsync(caId);

        TombstoneResult result;
        try
        {
            result = await revokedSerials.RecordTombstoneAsync(caId, request.SerialNumber, request.Reason, request.InvalidityDate,
                request.Note, currentUser.User.Id, currentUser.User.Username, HttpContext.RequestAborted);
        }
        catch (Exception ex)
        {
            var asRecorded = CertificateUtil.SerialForAudit(request.SerialNumber);
            await TryAuditFailureAsync(AuditActionType.RevokedSerialRecorded, "RevokedSerial", asRecorded,
                new { SerialNumber = asRecorded, request.Reason }, ex, caId, spaceId);
            throw;
        }

        var t = result.Tombstone;
        await audit.LogAsync(AuditActionType.RevokedSerialRecorded, currentUser.User.Id, currentUser.User.Username,
            "RevokedSerial", t.SerialNumber,
            new { t.SerialNumber, t.IssuerDN, Reason = t.RevocationReason, t.InvalidityDate, t.ListedUntil, t.Note, result.CrlNumber },
            HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: caId, spaceId: spaceId);
        _ = alerts.RaiseAlertAsync("CertificateRevoked", AlertSeverity.Critical,
            $"Serial {t.SerialNumber} recorded as revoked without a certificate by {currentUser.User.Username}",
            new { t.SerialNumber, CertificateAuthorityId = caId, Reason = t.RevocationReason }, caId);

        return Ok(new
        {
            message = "Serial recorded as revoked.",
            id = t.Id,
            serialNumber = t.SerialNumber,
            reason = t.RevocationReason,
            revocationDate = t.RevocationDate,
            listedUntil = t.ListedUntil,
            crlNumber = result.CrlNumber,
        });
    }

    /// <summary>
    /// Adopts a certificate supplied from outside as a certificate row of the CA, once its issuer
    /// name is the CA's and its signature verifies under the key of one of the CA's certificates:
    /// the current one, or one of its history, such as an earlier key generation after a re-key.
    /// The row names that certificate as its issuer (<c>issuerCertificateId</c>), so the CRL and
    /// OCSP of the key that signed it answer for it. The row is marked as adopted, with no profile
    /// and no known requester, and can be revoked like any other; <c>revokeReason</c> revokes it in
    /// the same step. A tombstone recorded for its serial becomes the row's revocation and is
    /// removed. 400 for a certificate that cannot be read, names another issuer, verifies under no
    /// key of the CA, or is a CA certificate; 409 when the CA already holds that serial, or with
    /// MCA-RES-015 when it is to be revoked and the key that signed it is retired. A refusal is
    /// audited with <c>success=false</c>.
    /// </summary>
    [HttpPost("adopted-certificates")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [RequireCaCapability(Capabilities.CertRevoke, CaTarget.Ca, "caId")]
    [RequireStepUp(StepUpOps.AdoptCertificate, "caId")]
    [ProducesResponseType(typeof(RevokedSerialAdoptionAnswer), 200)]
    public async Task<IActionResult> Adopt(Guid caId, [FromBody] AdoptCertificateRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var spaceId = await SpaceOfAsync(caId);

        AdoptionResult result;
        try
        {
            result = await revokedSerials.AdoptCertificateAsync(caId, request.Certificate, request.Note, request.RevokeReason,
                request.InvalidityDate, currentUser.User.Username, HttpContext.RequestAborted);
        }
        catch (Exception ex)
        {
            await TryAuditFailureAsync(AuditActionType.CertificateAdopted, "Certificate", null,
                new { request.RevokeReason }, ex, caId, spaceId);
            throw;
        }

        var c = result.Certificate;
        await audit.LogAsync(AuditActionType.CertificateAdopted, currentUser.User.Id, currentUser.User.Username,
            "Certificate", c.CertificateId.ToString(),
            new { c.SerialNumber, c.SubjectDN, c.NotBefore, c.NotAfter, c.IssuerCertificateId, Note = c.AdoptionNote, result.Revoked, result.FromTombstone },
            HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: caId, spaceId: spaceId);
        if (result.Revoked)
        {
            await audit.LogAsync(AuditActionType.CertificateRevoked, currentUser.User.Id, currentUser.User.Username,
                "Certificate", c.CertificateId.ToString(),
                new { Reason = c.RevocationReason, Adopted = true, result.FromTombstone },
                HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: caId, spaceId: spaceId);
            _ = alerts.RaiseAlertAsync("CertificateRevoked", AlertSeverity.Critical,
                $"Certificate {c.CertificateId} adopted and revoked by {currentUser.User.Username}",
                new { c.CertificateId, Reason = c.RevocationReason }, caId);
        }

        return Ok(new
        {
            message = result.Revoked ? "Certificate adopted and revoked." : "Certificate adopted.",
            certificateId = c.CertificateId,
            serialNumber = c.SerialNumber,
            subjectDN = c.SubjectDN,
            notAfter = c.NotAfter,
            issuerCertificateId = c.IssuerCertificateId,
            revoked = result.Revoked,
            reason = c.RevocationReason,
            fromTombstone = result.FromTombstone,
            crlNumber = result.CrlNumber,
        });
    }

    private Task<Guid?> SpaceOfAsync(Guid caId)
        => db.CertificateAuthorities.AsNoTracking().Where(c => c.Id == caId).Select(c => c.SpaceId).FirstOrDefaultAsync();

    /// <summary>
    /// Audits a refused or failed attempt under the action it would have been, with
    /// <c>success=false</c>. A failure to write it is swallowed so it cannot hide the refusal
    /// the caller is about to get.
    /// </summary>
    private async Task TryAuditFailureAsync(string action, string targetType, string? targetId, object details, Exception ex, Guid caId, Guid? spaceId)
    {
        try
        {
            await audit.LogAsync(action, currentUser.User?.Id, currentUser.User?.Username, targetType, targetId, details,
                HttpContext.Connection.RemoteIpAddress?.ToString(), success: false, errorMessage: ex.Message,
                certificateAuthorityId: caId, spaceId: spaceId);
        }
        catch
        {
            // The refusal itself reaches the caller.
        }
    }
}

/// <summary>The serials the signer found missing from the last full CRL it refused to sign for a CA.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CaId"/>
/// <param name="Refused">Whether a refusal stands; when false the list is empty.</param>
/// <param name="RefusedAtUtc">When the signer refused the CRL; null when no refusal stands.</param>
/// <param name="JournaledCrlNumber">The number of the newest CRL in the signer's journal; null when no refusal stands.</param>
/// <param name="Count">How many serials are missing.</param>
/// <param name="ConsolePath">The console page that lists the serials and offers to revoke them.</param>
/// <param name="Serials"/>
public sealed record RevokedSerialMissingAnswer(
    Guid CaId,
    bool Refused,
    DateTime? RefusedAtUtc,
    long? JournaledCrlNumber,
    int Count,
    string ConsolePath,
    IReadOnlyList<RevokedSerialMissingItem> Serials);

/// <summary>One serial a refused CRL left out.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="SerialNumber"/>
/// <param name="Reason">The RFC 5280 reason by name; <c>Unspecified</c> for a code that is not a reason.</param>
/// <param name="ReasonCode">The reason code the journaled CRL gives.</param>
/// <param name="RevocationDate">The revocation date the journaled CRL gives.</param>
/// <param name="CertificateHeld">Whether the CA still has the certificate; such a serial is revoked on the certificate's own page.</param>
public sealed record RevokedSerialMissingItem(string SerialNumber, string Reason, int ReasonCode, DateTime RevocationDate, bool CertificateHeld);

/// <summary>The result of recording several serials as revoked without their certificates.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="Recorded"/>
/// <param name="Refused"/>
/// <param name="CrlNumber">The CRL regenerated after the last serial; null when none was signed.</param>
/// <param name="JournalRefusal">The signer journal's refusal that stopped the request; null when there was none.</param>
/// <param name="JournalRefusalCode"><c>MCA-SGN-001</c> with a journal refusal; null otherwise.</param>
public sealed record RevokedSerialBulkAnswer(
    string Message,
    IReadOnlyList<RevokedSerialRecordedItem> Recorded,
    IReadOnlyList<RevokedSerialRefusedItem> Refused,
    long? CrlNumber,
    string? JournalRefusal,
    string? JournalRefusalCode);

/// <summary>A serial recorded as revoked without its certificate.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="SerialNumber"/>
/// <param name="Reason">The RFC 5280 reason recorded.</param>
/// <param name="ListedUntil">Until when the CRL lists the serial.</param>
public sealed record RevokedSerialRecordedItem(string SerialNumber, string Reason, DateTime ListedUntil);

/// <summary>A serial that was not recorded, with the reason.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="SerialNumber"/>
/// <param name="Reason">Why it was refused.</param>
/// <param name="JournalRefused">Whether it was refused because the signer's journal did not record it, or one before it.</param>
public sealed record RevokedSerialRefusedItem(string SerialNumber, string? Reason, bool JournalRefused);

/// <summary>The result of revoking every serial missing from a CA's refused CRL that it holds no certificate for.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="Recorded">How many serials were recorded.</param>
/// <param name="Refused">The refused serials, at most 200.</param>
/// <param name="RefusedCount">How many serials were refused in all.</param>
/// <param name="CrlNumber">The CRL regenerated after the last set; null when none was signed.</param>
/// <param name="AuditForm"><c>individual</c> (one audit entry per serial) or <c>batch</c> (one per set of 500).</param>
/// <param name="JournalRefusal">The signer journal's refusal that stopped the request; null when there was none.</param>
/// <param name="JournalRefusalCode"><c>MCA-SGN-001</c> with a journal refusal; null otherwise.</param>
public sealed record RevokedSerialRevokeAllAnswer(
    string Message,
    int Recorded,
    IReadOnlyList<RevokedSerialRefusedItem> Refused,
    int RefusedCount,
    long? CrlNumber,
    string AuditForm,
    string? JournalRefusal,
    string? JournalRefusalCode);

/// <summary>A serial recorded as revoked for a CA with no certificate row.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="SerialNumber"/>
/// <param name="IssuerDN"/>
/// <param name="Reason">The RFC 5280 reason recorded.</param>
/// <param name="RevocationDate"/>
/// <param name="InvalidityDate"/>
/// <param name="ListedUntil">Until when the CRL lists the serial.</param>
/// <param name="OnCrl">Whether the CRL still lists it.</param>
/// <param name="Note"/>
/// <param name="RecordedBy">Who recorded it.</param>
public sealed record RevokedSerialListItem(
    Guid Id,
    string SerialNumber,
    string IssuerDN,
    string Reason,
    DateTime RevocationDate,
    DateTime? InvalidityDate,
    DateTime ListedUntil,
    bool OnCrl,
    string Note,
    string RecordedBy);

/// <summary>The result of recording one serial as revoked without its certificate.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="Id"/>
/// <param name="SerialNumber"/>
/// <param name="Reason">The RFC 5280 reason recorded.</param>
/// <param name="RevocationDate"/>
/// <param name="ListedUntil">Until when the CRL lists the serial.</param>
/// <param name="CrlNumber">The CRL regenerated to list the serial; null when none was signed.</param>
public sealed record RevokedSerialRecordAnswer(
    string Message,
    Guid Id,
    string SerialNumber,
    string Reason,
    DateTime RevocationDate,
    DateTime ListedUntil,
    long? CrlNumber);

/// <summary>The result of adopting a certificate supplied from outside.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message"/>
/// <param name="CertificateId"/>
/// <param name="SerialNumber"/>
/// <param name="SubjectDN"/>
/// <param name="NotAfter"/>
/// <param name="IssuerCertificateId">The CA certificate whose key the adopted certificate verified under.</param>
/// <param name="Revoked">Whether it was revoked in the same step.</param>
/// <param name="Reason">The revocation reason; null when it is not revoked.</param>
/// <param name="FromTombstone">Whether a serial recorded as revoked became the certificate's revocation.</param>
/// <param name="CrlNumber">The CRL signed for the change; null when none was.</param>
public sealed record RevokedSerialAdoptionAnswer(
    string Message,
    Guid CertificateId,
    string SerialNumber,
    string SubjectDN,
    DateTime NotAfter,
    Guid? IssuerCertificateId,
    bool Revoked,
    string? Reason,
    bool FromTombstone,
    long? CrlNumber);
