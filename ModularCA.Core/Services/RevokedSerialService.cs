using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.Journal;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Core.Services;

/// <summary>What recording a tombstone left.</summary>
/// <param name="Tombstone">The row written.</param>
/// <param name="CrlNumber">The number of the CRL regenerated to carry it, or null when the regeneration did not run or failed.</param>
public sealed record TombstoneResult(RevokedSerialTombstoneEntity Tombstone, long? CrlNumber);

/// <summary>What adopting a supplied certificate left.</summary>
/// <param name="Certificate">The certificate row written.</param>
/// <param name="Revoked">Whether the row was written revoked.</param>
/// <param name="FromTombstone">Whether the revocation came from a tombstone recorded earlier for the serial, which the adoption removed.</param>
/// <param name="CrlNumber">The number of the CRL regenerated after a revoked adoption, or null.</param>
public sealed record AdoptionResult(CertificateEntity Certificate, bool Revoked, bool FromTombstone, long? CrlNumber);

/// <summary>
/// Revocation of what the database does not hold (<c>docs/architecture/rollback-continuity.md</c>,
/// section 5). A certificate issued in time a rollback took away is real and unknown here: this
/// service records its serial as revoked with no certificate row (a tombstone), or takes the
/// certificate itself, verifies it under the CA's key and adopts it as an ordinary row.
/// <para>
/// A tombstone is scoped to one CA and to the key its current certificate carries, the scope its
/// CRL already covers (<see cref="IssuerChainResolver.SameKeyCaCertificateIdsAsync"/>). An
/// adopted certificate is placed under whichever key of the CA verifies it, so a certificate of
/// an earlier key generation goes on that key's CRL. Authorization, step-up and auditing belong
/// to the caller, as with <see cref="CertificateRevocationService"/>.
/// </para>
/// <para>
/// A tombstone, and an adoption written revoked, takes effect only once the signer's journal has
/// recorded it (<see cref="JournaledRevocation"/>), when a <c>signer</c> is given: otherwise
/// nothing is changed and <see cref="RevocationNotJournaledException"/> (503) is thrown. Without
/// a signer (tests and tools) the facts stay on the queue.
/// </para>
/// </summary>
public sealed partial class RevokedSerialService(ModularCADbContext db, ICrlService crls, ILogger<RevokedSerialService> logger, ISigningService? signer = null)
{
    /// <summary>The longest serial accepted, in hex digits: RFC 5280 §4.1.2.2 allows twenty octets.</summary>
    public const int MaxSerialHexLength = 40;

    /// <summary>The validity assumed for a CA none of whose profiles states a maximum, as issuance assumes it.</summary>
    private const string DefaultMaxValidity = "P1Y";

    [GeneratedRegex("^[0-9A-F]+$")]
    private static partial Regex HexPattern();

    /// <summary>
    /// Records <paramref name="serialNumber"/> as revoked under CA <paramref name="caId"/> with no
    /// certificate row, and regenerates the CA's CRL so the entry is published at once. The
    /// revocation date is now. The entry stays on the CRL until <see cref="ListedUntilAsync"/>.
    /// </summary>
    /// <param name="caId">The certificate authority (<c>CertificateAuthorities.Id</c>).</param>
    /// <param name="serialNumber">The serial in hex; separators and leading zeros are ignored.</param>
    /// <param name="reason">The RFC 5280 reason. A hold is refused: a tombstone cannot be released.</param>
    /// <param name="invalidityDate">When the key or certificate is believed to have become invalid, if known.</param>
    /// <param name="note">Why the serial is revoked without its certificate. Required.</param>
    /// <param name="actorUserId">The administrator recording it.</param>
    /// <param name="actorUsername">That administrator's user name.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="InvalidRequestException">The serial, the reason or the note is not acceptable (400).</exception>
    /// <exception cref="ResourceNotFoundException">The CA does not exist or has no certificate (404).</exception>
    /// <exception cref="ResourceConflictException">
    /// A certificate with that serial exists under the CA (revoke the certificate instead), also
    /// under an earlier key of the CA, or the serial already has a tombstone (409). One issued by
    /// a retired key of the CA, or by one whose retirement has issued its last CRL, is refused
    /// with <see cref="ErrorCodes.CaKeyRetired"/>.
    /// </exception>
    public async Task<TombstoneResult> RecordTombstoneAsync(Guid caId, string? serialNumber, RevocationReason reason,
        DateTime? invalidityDate, string? note, Guid? actorUserId, string? actorUsername, CancellationToken cancellationToken = default)
    {
        var (tombstone, caCertificateId) = await AddTombstoneAsync(caId, serialNumber, reason, invalidityDate, note, actorUserId, actorUsername, cancellationToken);
        return new TombstoneResult(tombstone, await TryRegenerateCrlAsync(caCertificateId));
    }

    /// <summary>What <see cref="RecordTombstonesAsync"/> did with one serial.</summary>
    /// <param name="SerialNumber">The serial as it was given.</param>
    /// <param name="Tombstone">The entry recorded; null when it was not.</param>
    /// <param name="Refusal">Why it was not recorded: the CA holds a certificate with that serial, it is already recorded, it is not a serial, or the signer's journal did not record it.</param>
    /// <param name="JournalRefused">Whether it was not recorded because the signer's journal did not record it, or did not record one before it, so it was not tried.</param>
    public sealed record TombstoneOutcome(string SerialNumber, RevokedSerialTombstoneEntity? Tombstone, string? Refusal, bool JournalRefused = false);

    /// <summary>The refusal of a serial not tried because the signer's journal refused one before it.</summary>
    private static string NotTried(RevocationNotJournaledException refusal)
        => "Not tried: the signer's journal refused an earlier serial of this request. " + refusal.Message;

    /// <summary>
    /// Records several serials as revoked under CA <paramref name="caId"/> with no certificate
    /// row, each as <see cref="RecordTombstoneAsync"/> records one, and regenerates the CA's CRL
    /// once, after the last. A serial that cannot be recorded (the CA holds its certificate under
    /// any of its keys, it is already recorded, it is not a serial, or its reason is a hold) is reported with the
    /// reason and does not stop the others. One the signer's journal does not record does: it and
    /// every serial after it are reported <see cref="TombstoneOutcome.JournalRefused"/>, and what
    /// was recorded before it stays recorded.
    /// </summary>
    /// <param name="caId">The certificate authority.</param>
    /// <param name="serials">The serials with their reasons.</param>
    /// <param name="note">Why they are revoked without their certificates. Required.</param>
    /// <param name="actorUserId">The administrator recording them.</param>
    /// <param name="actorUsername">That administrator's user name.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>What was done with each serial, in the order given, and the number of the CRL generated afterwards.</returns>
    /// <exception cref="InvalidRequestException">The note is missing or too long (400).</exception>
    /// <exception cref="ResourceNotFoundException">The CA does not exist or has no certificate (404).</exception>
    public async Task<(IReadOnlyList<TombstoneOutcome> Outcomes, long? CrlNumber)> RecordTombstonesAsync(Guid caId,
        IReadOnlyList<(string SerialNumber, RevocationReason Reason)> serials, string? note, Guid? actorUserId, string? actorUsername,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(serials);
        RequireNote(note, "Say why the serials are revoked without their certificates.");
        var ca = await LoadCaAsync(caId, cancellationToken);
        var outcomes = new List<TombstoneOutcome>(serials.Count);
        RevocationNotJournaledException? journalRefusal = null;
        foreach (var (serialNumber, reason) in serials)
        {
            if (journalRefusal != null)
            {
                outcomes.Add(new TombstoneOutcome(serialNumber, null, NotTried(journalRefusal), JournalRefused: true));
                continue;
            }
            try
            {
                var (tombstone, _) = await AddTombstoneAsync(caId, serialNumber, reason, null, note, actorUserId, actorUsername, cancellationToken);
                outcomes.Add(new TombstoneOutcome(serialNumber, tombstone, null));
            }
            catch (Exception ex) when (ex is InvalidRequestException or ResourceConflictException)
            {
                outcomes.Add(new TombstoneOutcome(serialNumber, null, ex.Message));
            }
            catch (RevocationNotJournaledException ex)
            {
                journalRefusal = ex;
                outcomes.Add(new TombstoneOutcome(serialNumber, null, ex.Message, JournalRefused: true));
            }
        }
        var crlNumber = outcomes.Any(o => o.Tombstone != null) ? await TryRegenerateCrlAsync(ca.CertificateId) : null;
        return (outcomes, crlNumber);
    }

    /// <summary>How many serials <see cref="RecordTombstonesInSetsAsync"/> checks and saves together.</summary>
    public const int SetSize = 500;

    /// <summary>
    /// Records any number of serials as revoked under CA <paramref name="caId"/> with no
    /// certificate row, <see cref="SetSize"/> at a time: each set is checked against the
    /// certificates the CA holds among them (under its current key, then under its earlier keys,
    /// a retired key's refused as such) and the serials already recorded, and saved in
    /// one transaction, and the CA's CRL is regenerated once, after the last. What
    /// <see cref="RecordTombstonesAsync"/> does one serial at a time, for a list of any length.
    /// A set commits only once the signer's journal has recorded it; a set the journal does not
    /// record is not saved, and it and every set after it are refused
    /// (<see cref="TombstoneOutcome.JournalRefused"/>). The sets before it stay recorded.
    /// </summary>
    /// <param name="caId">The certificate authority.</param>
    /// <param name="serials">The serials with their reasons.</param>
    /// <param name="note">Why they are revoked without their certificates. Required.</param>
    /// <param name="actorUserId">The administrator recording them.</param>
    /// <param name="actorUsername">That administrator's user name.</param>
    /// <param name="saved">Called after each set is saved, with what it recorded, so the caller can audit it.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>How many were recorded, each one that was not with the reason, and the number of the CRL generated afterwards.</returns>
    /// <exception cref="InvalidRequestException">The note is missing or too long (400).</exception>
    /// <exception cref="ResourceNotFoundException">The CA does not exist or has no certificate (404).</exception>
    public async Task<(int Recorded, IReadOnlyList<TombstoneOutcome> Refused, long? CrlNumber)> RecordTombstonesInSetsAsync(Guid caId,
        IReadOnlyList<(string SerialNumber, RevocationReason Reason)> serials, string? note, Guid? actorUserId, string? actorUsername,
        Func<IReadOnlyList<RevokedSerialTombstoneEntity>, Task>? saved = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(serials);
        var why = RequireNote(note, "Say why the serials are revoked without their certificates.");
        var ca = await LoadCaAsync(caId, cancellationToken);
        var scope = await IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, ca.CertificateId, ca.Certificate, cancellationToken);
        var refused = new List<TombstoneOutcome>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var recorded = 0;
        DateTime? listedUntil = null;
        RevocationNotJournaledException? journalRefusal = null;

        foreach (var set in serials.Chunk(SetSize))
        {
            if (journalRefusal != null)
            {
                refused.AddRange(set.Select(s => new TombstoneOutcome(s.SerialNumber, null, NotTried(journalRefusal), JournalRefused: true)));
                continue;
            }
            cancellationToken.ThrowIfCancellationRequested();
            var wanted = new List<(string Serial, RevocationReason Reason)>(set.Length);
            foreach (var (given, reason) in set)
            {
                string serial;
                try
                {
                    serial = NormalizeSerial(given);
                }
                catch (InvalidRequestException ex)
                {
                    refused.Add(new TombstoneOutcome(given, null, ex.Message));
                    continue;
                }
                if (reason == RevocationReason.CertificateHold)
                    refused.Add(new TombstoneOutcome(given, null, "A serial without a certificate cannot be put on hold: the revocation is permanent."));
                else if (!seen.Add(serial))
                    refused.Add(new TombstoneOutcome(given, null, $"Serial {serial} is named twice."));
                else
                    wanted.Add((serial, reason));
            }
            if (wanted.Count == 0)
                continue;

            // The serials as the tables store them (whole octets), and in the two forms a row an
            // older build wrote may still have: minimal, and with a zero octet in front.
            var forms = wanted.SelectMany(w => CertificateUtil.SerialForms(w.Serial).Append("00" + w.Serial)).Distinct().ToList();
            var held = (await db.Certificates.AsNoTracking()
                    .Where(c => EF.Parameter(forms).Contains(c.SerialNumber))
                    .Where(c => (c.IssuerCertificateId != null && scope.Contains(c.IssuerCertificateId.Value))
                             || (c.IssuerCertificateId == null && c.Issuer == ca.IssuerDn))
                    .Select(c => c.SerialNumber)
                    .ToListAsync(cancellationToken))
                .Select(CertificateUtil.NormalizeSerialForLookup)
                .ToHashSet(StringComparer.Ordinal);
            var already = (await db.RevokedSerialTombstones.AsNoTracking()
                    .Where(t => scope.Contains(t.CaCertificateId) && EF.Parameter(forms).Contains(t.SerialNumber))
                    .Select(t => t.SerialNumber)
                    .ToListAsync(cancellationToken))
                .Select(CertificateUtil.NormalizeSerialForLookup)
                .ToHashSet(StringComparer.Ordinal);
            var earlier = await EarlierKeyHoldersAsync(ca, scope, wanted.Select(w => w.Serial).Where(s => !held.Contains(s)).ToList(), cancellationToken);

            var now = DateTime.UtcNow;
            listedUntil ??= await ListedUntilAsync(ca.Id, now, cancellationToken);
            var added = new List<RevokedSerialTombstoneEntity>(wanted.Count);
            foreach (var (serial, reason) in wanted)
            {
                if (held.Contains(serial))
                    refused.Add(new TombstoneOutcome(serial, null, $"Serial {serial} belongs to a certificate this CA holds. Revoke the certificate instead."));
                else if (earlier.TryGetValue(serial, out var heldEarlier))
                    refused.Add(new TombstoneOutcome(serial, null, heldEarlier.Message));
                else if (already.Contains(serial))
                    refused.Add(new TombstoneOutcome(serial, null, $"Serial {serial} is already recorded as revoked for this CA."));
                else
                    added.Add(new RevokedSerialTombstoneEntity
                    {
                        CaCertificateId = ca.CertificateId,
                        CertificateAuthorityId = ca.Id,
                        IssuerDN = ca.IssuerDn,
                        SerialNumber = serial,
                        RevocationDate = now,
                        RevocationReason = reason.ToString(),
                        ListedUntil = listedUntil.Value,
                        Note = why,
                        CreatedByUserId = actorUserId,
                        CreatedByUsername = actorUsername ?? string.Empty,
                        CreatedAt = now,
                    });
            }
            if (added.Count == 0)
                continue;

            await using (var transaction = await JournaledRevocation.BeginAsync(db, cancellationToken))
            {
                db.RevokedSerialTombstones.AddRange(added);
                try
                {
                    await JournaledRevocation.SaveAndCommitAsync(db, transaction, signer, SerialRevocation, logger, cancellationToken);
                }
                catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
                {
                    // Someone recorded one of these serials at the same moment: nothing of this set was saved.
                    foreach (var tombstone in added)
                        db.Entry(tombstone).State = EntityState.Detached;
                    refused.AddRange(added.Select(t => new TombstoneOutcome(t.SerialNumber, null,
                        "Not recorded: another request recorded one of the same serials at the same moment. Run the action again.")));
                    continue;
                }
                catch (RevocationNotJournaledException ex)
                {
                    // Nothing of this set was saved; the sets after it are not tried.
                    journalRefusal = ex;
                    refused.AddRange(added.Select(t => new TombstoneOutcome(t.SerialNumber, null, ex.Message, JournalRefused: true)));
                    continue;
                }
            }
            foreach (var tombstone in added)
            {
                db.Entry(tombstone).State = EntityState.Detached;
                MetricsService.CertsRevoked.WithLabels(ca.IssuerDn, tombstone.RevocationReason).Inc();
            }
            recorded += added.Count;
            if (saved != null)
                await saved(added);
        }

        var crlNumber = recorded > 0 ? await TryRegenerateCrlAsync(ca.CertificateId) : null;
        return (recorded, refused, crlNumber);
    }

    /// <summary>The change named in a refusal when the signer's journal does not record a tombstone.</summary>
    private const string SerialRevocation = "revocation of the serial";

    /// <summary>
    /// Checks and saves one tombstone, without regenerating the CRL, once the signer's journal has
    /// recorded it (<see cref="JournaledRevocation"/>). Returns it with the CA's certificate id.
    /// </summary>
    private async Task<(RevokedSerialTombstoneEntity Tombstone, Guid CaCertificateId)> AddTombstoneAsync(Guid caId, string? serialNumber, RevocationReason reason,
        DateTime? invalidityDate, string? note, Guid? actorUserId, string? actorUsername, CancellationToken cancellationToken)
    {
        var serial = NormalizeSerial(serialNumber);
        if (reason == RevocationReason.CertificateHold)
            throw new InvalidRequestException("A serial without a certificate cannot be put on hold: the revocation is permanent. Choose another reason.");
        var why = RequireNote(note, "Say why the serial is revoked without its certificate.");

        var ca = await LoadCaAsync(caId, cancellationToken);
        var scope = await IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, ca.CertificateId, ca.Certificate, cancellationToken);

        var existing = await FindCertificateAsync(serial, ca, scope, cancellationToken);
        if (existing != null)
            throw new ResourceConflictException(
                $"Serial {serial} belongs to a certificate this CA holds ({existing.SubjectDN}). Revoke the certificate instead.",
                remediation: $"Revoke certificate {existing.CertificateId}.");
        if ((await EarlierKeyHoldersAsync(ca, scope, [serial], cancellationToken)).TryGetValue(serial, out var earlier))
            throw new ResourceConflictException(earlier.Message, earlier.Code);
        if (await db.RevokedSerialTombstones.AnyAsync(t => t.SerialNumber == serial && scope.Contains(t.CaCertificateId), cancellationToken))
            throw new ResourceConflictException($"Serial {serial} is already recorded as revoked for this CA.");

        var now = DateTime.UtcNow;
        var tombstone = new RevokedSerialTombstoneEntity
        {
            CaCertificateId = ca.CertificateId,
            CertificateAuthorityId = ca.Id,
            IssuerDN = ca.IssuerDn,
            SerialNumber = serial,
            RevocationDate = now,
            RevocationReason = reason.ToString(),
            InvalidityDate = invalidityDate?.ToUniversalTime(),
            ListedUntil = await ListedUntilAsync(ca.Id, now, cancellationToken),
            Note = why,
            CreatedByUserId = actorUserId,
            CreatedByUsername = actorUsername ?? string.Empty,
            CreatedAt = now,
        };
        await using var transaction = await JournaledRevocation.BeginAsync(db, cancellationToken);
        db.RevokedSerialTombstones.Add(tombstone);
        try
        {
            await JournaledRevocation.SaveAndCommitAsync(db, transaction, signer, SerialRevocation, logger, cancellationToken);
        }
        catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
        {
            // Two administrators recorded the same serial at once; the index let one through.
            db.Entry(tombstone).State = EntityState.Detached;
            throw new ResourceConflictException($"Serial {serial} is already recorded as revoked for this CA.");
        }

        MetricsService.CertsRevoked.WithLabels(ca.IssuerDn, reason.ToString()).Inc();
        return (tombstone, ca.CertificateId);
    }

    /// <summary>
    /// Of <paramref name="serials"/>, those for which CA <paramref name="caId"/> holds a
    /// certificate row under any of its keys (<see cref="IssuerChainResolver.CaCertificateIdsAsync"/>):
    /// such a serial is revoked by revoking the certificate, not by recording the serial alone,
    /// and a certificate of an earlier key is listed by that key's CRL. Serials are compared as
    /// numbers: either form (minimal or whole octets) and either case names the same serial. The
    /// answer names each in the stored form (<see cref="CertificateUtil.NormalizeSerialForLookup"/>).
    /// </summary>
    public async Task<IReadOnlySet<string>> HeldAsync(Guid caId, IReadOnlyCollection<string> serials, CancellationToken cancellationToken = default)
    {
        var held = new HashSet<string>(StringComparer.Ordinal);
        if (serials.Count == 0)
            return held;
        var ca = await LoadCaAsync(caId, cancellationToken);
        var scope = await AllKeysScopeAsync(ca, cancellationToken);
        foreach (var chunk in serials.Select(Plain).Distinct(StringComparer.Ordinal).Chunk(500))
        {
            var forms = chunk.SelectMany(x => CertificateUtil.SerialForms(x).Append("00" + x)).Distinct().ToList();
            var found = await db.Certificates.AsNoTracking()
                .Where(c => forms.Contains(c.SerialNumber))
                .Where(c => (c.IssuerCertificateId != null && scope.Contains(c.IssuerCertificateId.Value))
                         || (c.IssuerCertificateId == null && c.Issuer == ca.IssuerDn))
                .Select(c => c.SerialNumber)
                .ToListAsync(cancellationToken);
            foreach (var serial in found)
                held.Add(Plain(serial));
        }
        return held;

        static string Plain(string serial) => CertificateUtil.NormalizeSerialForLookup(serial);
    }

    /// <summary>
    /// Adopts a certificate supplied from outside as an ordinary row of CA <paramref name="caId"/>:
    /// its issuer name must be the CA's and its signature must verify under the key of one of the
    /// CA's certificates, the current one or one of its history (an earlier key generation, or a
    /// renewal; <see cref="CaKeyRing.VerifyingIssuer"/>). The row names that certificate as its
    /// issuer, so the CRL and OCSP of the key that signed it answer for it. The row is marked as
    /// adopted, with no profile and no known requester. A tombstone recorded earlier for its serial
    /// under any key of the CA becomes the row's revocation and is removed, unless the key that
    /// signed the certificate has issued its last CRL, when nothing is adopted; otherwise the row is
    /// written revoked only when <paramref name="revokeReason"/> is given. A row written revoked
    /// is committed only once the signer's journal has recorded its revocation
    /// (<see cref="RevocationNotJournaledException"/> otherwise, with nothing adopted). A row
    /// adopted revoked then flags for review what its revocation casts doubt on, as a revocation
    /// does (<see cref="RenewalFlags"/>).
    /// </summary>
    /// <param name="caId">The certificate authority.</param>
    /// <param name="certificate">The certificate, as PEM or as base64 of its DER.</param>
    /// <param name="note">Where the certificate came from and why it is adopted. Required.</param>
    /// <param name="revokeReason">Revoke it in the same step with this reason; null adopts it as good.</param>
    /// <param name="invalidityDate">The invalidity date of that revocation, if known.</param>
    /// <param name="actorUsername">The administrator adopting it.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="InvalidRequestException">
    /// The certificate cannot be read, names another issuer, is signed by no key of this CA, or is
    /// a CA certificate (400).
    /// </exception>
    /// <exception cref="ResourceNotFoundException">The CA does not exist or has no certificate (404).</exception>
    /// <exception cref="ResourceConflictException">
    /// The CA already holds a certificate with that serial (409); or it is to be revoked, or its
    /// serial is recorded as revoked with no certificate, and the key that signed it is retired or
    /// has issued its last CRL in a retirement (<see cref="ErrorCodes.CaKeyRetired"/>), since no
    /// CRL of that key can list it any more.
    /// </exception>
    public async Task<AdoptionResult> AdoptCertificateAsync(Guid caId, string? certificate, string? note,
        RevocationReason? revokeReason, DateTime? invalidityDate, string? actorUsername, CancellationToken cancellationToken = default)
    {
        var why = RequireNote(note, "Say where the certificate came from.");
        if (revokeReason == RevocationReason.CertificateHold)
            throw new InvalidRequestException("Adopt the certificate first, then place it on hold: a hold is not given at adoption.");
        var supplied = ParseSupplied(certificate);
        var ca = await LoadCaAsync(caId, cancellationToken);

        if (!supplied.IssuerDN.Equivalent(ca.Certificate.SubjectDN, inOrder: true))
            throw new InvalidRequestException(
                $"The certificate names another issuer ({supplied.IssuerDN}). This CA is {ca.Certificate.SubjectDN}.");
        var issuer = CaKeyRing.VerifyingIssuer(await CaKeyRing.IssuersAsync(db, ca.Id, ca.CertificateId, cancellationToken), supplied);
        if (issuer == null)
        {
            logger.LogInformation("Adoption refused for CA {CaId}: the supplied certificate does not verify under any key of the CA.", caId);
            throw new InvalidRequestException(
                "The certificate is not signed by the key of this CA's current certificate or of any certificate in its history, so it is not adopted.",
                remediation: "Check that the certificate was issued by this CA and that it is the certificate as issued: a certificate changed after signing verifies under no key.");
        }
        if (IsCaCertificate(supplied))
            throw new InvalidRequestException(
                "The certificate is a CA certificate. A subordinate CA is not adopted this way; record its serial as revoked instead.");
        var generation = issuer.Current ? null : await CaKeyRing.GenerationOfCertificateAsync(db, issuer.Id, cancellationToken);
        if (revokeReason != null && LastCrlIssued(generation))
            throw new ResourceConflictException(
                $"The certificate was signed by key generation {generation!.Generation} of this CA, {KeyWithoutCrls(generation)}. That key signs no CRL ever again, so the revocation could not be published.",
                ErrorCodes.CaKeyRetired,
                remediation: "Adopt it without a revocation; its status under that key no longer changes.");

        var serial = CertificateUtil.FormatSerialNumber(supplied.SerialNumber);
        var scope = await AllKeysScopeAsync(ca, cancellationToken);
        var existing = await FindCertificateAsync(serial, ca, scope, cancellationToken);
        if (existing != null)
            throw new ResourceConflictException(
                $"This CA already holds a certificate with serial {serial} ({existing.SubjectDN}).",
                remediation: $"Open certificate {existing.CertificateId}.");

        var tombstone = await db.RevokedSerialTombstones
            .FirstOrDefaultAsync(t => t.SerialNumber == serial && scope.Contains(t.CaCertificateId), cancellationToken);
        // The serial's revocation would move from the CRL that lists it to a key that signs no CRL again.
        if (tombstone != null && LastCrlIssued(generation))
            throw new ResourceConflictException(
                $"Serial {serial} is recorded as revoked with no certificate, and the certificate was signed by key generation {generation!.Generation} of this CA, {KeyWithoutCrls(generation)}. "
                + "Adopting it would move the revocation to that key, which signs no CRL ever again, so no CRL would list the serial any more.",
                ErrorCodes.CaKeyRetired,
                remediation: "Leave the serial recorded as revoked without its certificate; the CRL that lists it now goes on listing it.");

        var now = DateTime.UtcNow;
        var info = CertificateUtil.ParseCertificate(supplied);
        var der = supplied.GetEncoded();
        var row = new CertificateEntity
        {
            CertificateId = Guid.CreateVersion7(),
            SerialNumber = serial,
            SubjectDN = info.SubjectDN,
            Issuer = issuer.Certificate.SubjectDN.ToString(),
            IssuerCertificateId = issuer.Id,
            Pem = CertificateUtil.ConvertDerToPem(der, "CERTIFICATE"),
            RawCertificate = der,
            NotBefore = supplied.NotBefore.ToUniversalTime(),
            NotAfter = supplied.NotAfter.ToUniversalTime(),
            Thumbprints = info.Thumbprints,
            IsCA = false,
            SubjectAlternativeNamesJson = JsonSerializer.Serialize(info.SubjectAlternativeNames),
            KeyUsagesJson = JsonSerializer.Serialize(info.KeyUsages),
            ExtendedKeyUsagesJson = JsonSerializer.Serialize(info.ExtendedKeyUsages),
            AdoptedAt = now,
            AdoptedBy = actorUsername ?? string.Empty,
            AdoptionNote = why,
            CreatedAt = now,
        };
        if (row.SubjectDN.Length > CertificateEntity.SubjectDnMaxLength)
            throw new InvalidRequestException($"The certificate's subject is longer than the {CertificateEntity.SubjectDnMaxLength} characters a certificate row holds.");

        if (tombstone != null)
        {
            row.Revoked = true;
            row.RevocationReason = tombstone.RevocationReason;
            row.RevocationDate = tombstone.RevocationDate;
            row.InvalidityDate = tombstone.InvalidityDate;
            db.RevokedSerialTombstones.Remove(tombstone);
        }
        else if (revokeReason is { } reason)
        {
            row.Revoked = true;
            row.RevocationReason = reason.ToString();
            row.RevocationDate = now;
            row.InvalidityDate = invalidityDate?.ToUniversalTime();
        }

        // Adopted revoked, the row's revocation is the request's own and waits for the journal; adopted good, there is nothing to record.
        await using var transaction = row.Revoked ? await JournaledRevocation.BeginAsync(db, cancellationToken) : null;
        db.Certificates.Add(row);
        try
        {
            await JournaledRevocation.SaveAndCommitAsync(db, transaction, row.Revoked ? signer : null, "revocation of the adopted certificate", logger, cancellationToken);
        }
        catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
        {
            db.ChangeTracker.Clear();
            throw new ResourceConflictException($"This CA already holds a certificate with serial {serial}.");
        }

        long? crlNumber = null;
        if (row.Revoked && tombstone == null)
        {
            MetricsService.CertsRevoked.WithLabels(ca.IssuerDn, row.RevocationReason!).Inc();
            crlNumber = await TryRegenerateCrlAsync(issuer.Current ? ca.CertificateId : await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(db, issuer.Id, cancellationToken));
        }
        if (row.Revoked)
            await FlagFromAdoptedAsync(row, now, cancellationToken);
        return new AdoptionResult(row, row.Revoked, tombstone != null, crlNumber);
    }

    /// <summary>
    /// Flags what a certificate adopted already revoked casts doubt on
    /// (<see cref="RenewalFlags.FlagAsync(ModularCADbContext, CertificateEntity, string, DateTime, DateTime?, CancellationToken)"/>),
    /// as a revocation does, judged live now. After the adoption has committed and best effort: a
    /// failure is logged, and the compliance scan's reconciliation, which looks at certificates
    /// adopted in its window, raises the flags later.
    /// </summary>
    private async Task FlagFromAdoptedAsync(CertificateEntity row, DateTime now, CancellationToken cancellationToken)
    {
        try
        {
            var result = await RenewalFlags.FlagAsync(db, row, row.RevocationReason ?? string.Empty, row.RevocationDate ?? now, now, cancellationToken);
            if (result.Flagged.Count > 0)
                logger.LogWarning("Adopting revoked certificate {Serial} ({Reason}) flagged {Count} certificate(s) for review.",
                    row.SerialNumber, row.RevocationReason, result.Flagged.Count);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            foreach (var entry in db.ChangeTracker.Entries<CertComplianceFindingEntity>().Where(e => e.State == EntityState.Added).ToList())
                entry.State = EntityState.Detached;
            logger.LogError(ex, "The certificates adopting revoked certificate {Serial} casts doubt on could not be flagged; the compliance scan flags them later.", row.SerialNumber);
        }
    }

    /// <summary>The tombstones recorded for CA <paramref name="caId"/>, newest first.</summary>
    public Task<List<RevokedSerialTombstoneEntity>> ListAsync(Guid caId, CancellationToken cancellationToken = default)
        => db.RevokedSerialTombstones.AsNoTracking()
            .Where(t => t.CertificateAuthorityId == caId)
            .OrderByDescending(t => t.RevocationDate)
            .ToListAsync(cancellationToken);

    /// <summary>
    /// When a tombstone recorded at <paramref name="from"/> leaves the CRL of CA <paramref name="caId"/>:
    /// <paramref name="from"/> plus the longest maximum validity among the certificate profiles
    /// the CA can issue with (its own, its space's and the instance-wide ones; one year for a
    /// profile that states none, as issuance assumes), and never past the end of the CA's own
    /// certificate. A certificate with that serial cannot still be valid after it.
    /// </summary>
    public async Task<DateTime> ListedUntilAsync(Guid caId, DateTime from, CancellationToken cancellationToken = default)
    {
        var caEndOf = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId)
            .Select(c => c.Certificate == null ? (DateTime?)null : c.Certificate.NotAfter)
            .FirstOrDefaultAsync(cancellationToken);
        var until = from.Add(await LongestValidityAsync(db, caId, cancellationToken));
        return caEndOf is { } caEnd && caEnd > from && caEnd < until ? caEnd : until;
    }

    /// <summary>
    /// The longest maximum validity among the certificate profiles CA <paramref name="caId"/> can
    /// issue with (its own, its space's and the instance-wide ones; one year for a profile that
    /// states none): how long after its revocation a serial with no certificate stays listed.
    /// </summary>
    public static async Task<TimeSpan> LongestValidityAsync(ModularCADbContext db, Guid caId, CancellationToken cancellationToken = default)
    {
        var spaceId = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId)
            .Select(c => c.SpaceId)
            .FirstOrDefaultAsync(cancellationToken);
        var maxima = await db.CertProfiles.AsNoTracking()
            .Where(p => p.CertificateAuthorityId == caId
                || (p.CertificateAuthorityId == null && (p.SpaceId == null || p.SpaceId == spaceId)))
            .Select(p => p.ValidityPeriodMax)
            .ToListAsync(cancellationToken);

        var longest = Iso8601ParserUtil.ParseIso8601(DefaultMaxValidity);
        foreach (var maximum in maxima)
        {
            try
            {
                var span = Iso8601ParserUtil.ParseIso8601(string.IsNullOrWhiteSpace(maximum) ? DefaultMaxValidity : maximum);
                if (span > longest)
                    longest = span;
            }
            catch (FormatException)
            {
                // A profile whose maximum cannot be read issues nothing; it does not lengthen the stay.
            }
        }

        return longest;
    }

    /// <summary>
    /// The serial in stored form (upper-case hex in whole octets), or a 400 when it is not a
    /// positive hex number of at most twenty octets. The minimal form of 0.4.5 and earlier,
    /// lower case and separators are all accepted.
    /// </summary>
    internal static string NormalizeSerial(string? serialNumber)
    {
        var serial = CertificateUtil.NormalizeSerialForLookup(serialNumber);
        if (serial.Length == 0)
            throw new InvalidRequestException("A serial number is required.");
        if (!HexPattern().IsMatch(serial))
            throw new InvalidRequestException("The serial number must be hexadecimal, as the certificate shows it.");
        if (serial == "00")
            throw new InvalidRequestException("A serial number is a positive number; zero is not one.");
        if (serial.Length > MaxSerialHexLength)
            throw new InvalidRequestException("The serial number is longer than the twenty octets a certificate serial can have.");
        return serial;
    }

    private static string RequireNote(string? note, string whenMissing)
    {
        var trimmed = note?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
            throw new InvalidRequestException(whenMissing);
        if (trimmed.Length > RevokedSerialTombstoneEntity.NoteMaxLength)
            throw new InvalidRequestException($"The note is longer than {RevokedSerialTombstoneEntity.NoteMaxLength} characters.");
        return trimmed;
    }

    /// <summary>Reads the supplied certificate from PEM or from base64 of its DER; a 400 when it is neither.</summary>
    private static X509Certificate ParseSupplied(string? certificate)
    {
        if (string.IsNullOrWhiteSpace(certificate))
            throw new InvalidRequestException("Supply the certificate, as PEM or as base64 of its DER encoding.");
        try
        {
            var text = certificate.Trim();
            if (text.Contains("-----BEGIN", StringComparison.Ordinal))
                return CertificateUtil.ParseFromPem(text);
            return new X509CertificateParser().ReadCertificate(Convert.FromBase64String(text))
                ?? throw new FormatException("No certificate in the data.");
        }
        catch (Exception)
        {
            throw new InvalidRequestException("The certificate could not be read. Supply one X.509 certificate, as PEM or as base64 of its DER encoding.");
        }
    }

    private static bool IsCaCertificate(X509Certificate certificate)
    {
        var value = certificate.GetExtensionValue(X509Extensions.BasicConstraints);
        return value != null && BasicConstraints.GetInstance(X509ExtensionUtilities.FromExtensionValue(value)).IsCA();
    }

    private sealed record CaContext(Guid Id, Guid CertificateId, X509Certificate Certificate, string IssuerDn);

    /// <summary>The CA with its current certificate parsed; 404 when there is no such CA or it has no X.509 certificate.</summary>
    private async Task<CaContext> LoadCaAsync(Guid caId, CancellationToken cancellationToken)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId)
            .Select(c => new { c.Id, c.CertificateId, Row = c.Certificate })
            .FirstOrDefaultAsync(cancellationToken)
            ?? throw new ResourceNotFoundException("Certificate authority", "Certificate authority not found.", caId.ToString());
        if (ca.CertificateId is not Guid certificateId || ca.Row == null)
            throw new ResourceNotFoundException("Certificate authority", "This certificate authority has no X.509 certificate.", caId.ToString());

        X509Certificate parsed;
        try
        {
            parsed = ca.Row.RawCertificate is { Length: > 0 } raw
                ? new X509CertificateParser().ReadCertificate(raw)
                : CertificateUtil.ParseFromPem(ca.Row.Pem);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"The certificate of CA {caId} could not be read.", ex);
        }
        return new CaContext(ca.Id, certificateId, parsed, parsed.SubjectDN.ToString());
    }

    /// <summary>
    /// The CA certificates CA <paramref name="ca"/> issued under, over every key it has had: its
    /// current key's scope and every certificate <see cref="IssuerChainResolver.CaCertificateIdsAsync"/>
    /// lists for it.
    /// </summary>
    private async Task<List<Guid>> AllKeysScopeAsync(CaContext ca, CancellationToken cancellationToken)
        => (await IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, ca.CertificateId, ca.Certificate, cancellationToken))
            .Union(await IssuerChainResolver.CaCertificateIdsAsync(db, ca.Id, cancellationToken))
            .ToList();

    /// <summary>The certificate row with <paramref name="serial"/> that a CRL or OCSP responder of this CA answers for, if there is one: issued under a certificate in <paramref name="scope"/>, or a legacy row under the CA's name.</summary>
    private Task<CertificateEntity?> FindCertificateAsync(string serial, CaContext ca, List<Guid> scope, CancellationToken cancellationToken)
        => db.Certificates.AsNoTracking()
            .Where(c => c.SerialNumber == serial)
            .Where(c => (c.IssuerCertificateId != null && scope.Contains(c.IssuerCertificateId.Value))
                     || (c.IssuerCertificateId == null && c.Issuer == ca.IssuerDn))
            .FirstOrDefaultAsync(cancellationToken);

    /// <summary>
    /// Of <paramref name="serials"/> (stored form), those whose certificate CA <paramref name="ca"/>
    /// holds under one of its keys other than the current one (issued under a CA certificate of
    /// the CA outside <paramref name="scope"/>; <c>docs/plans/ca-rekey-design.md</c>), each with
    /// why no tombstone is recorded for it: the current key's CRL is not where a relying party
    /// looks for it. Under a retired key, or one whose retirement has issued its last CRL, with
    /// <see cref="ErrorCodes.CaKeyRetired"/>: that key signs no CRL ever again, so the serial can
    /// no longer be listed. Under a key that still
    /// signs CRLs, with no code: the certificate is revoked instead.
    /// </summary>
    private async Task<Dictionary<string, (string Message, string? Code)>> EarlierKeyHoldersAsync(CaContext ca, List<Guid> scope,
        IReadOnlyCollection<string> serials, CancellationToken cancellationToken)
    {
        var result = new Dictionary<string, (string Message, string? Code)>(StringComparer.Ordinal);
        if (serials.Count == 0)
            return result;
        var earlierIssuers = (await IssuerChainResolver.CaCertificateIdsAsync(db, ca.Id, cancellationToken)).Where(id => !scope.Contains(id)).ToList();
        if (earlierIssuers.Count == 0)
            return result;
        var forms = serials.SelectMany(s => CertificateUtil.SerialForms(s).Append("00" + s)).Distinct().ToList();
        var rows = await db.Certificates.AsNoTracking()
            .Where(c => EF.Parameter(forms).Contains(c.SerialNumber) && c.IssuerCertificateId != null && earlierIssuers.Contains(c.IssuerCertificateId.Value))
            .Select(c => new { c.CertificateId, c.SerialNumber, c.SubjectDN, Issuer = c.IssuerCertificateId!.Value })
            .ToListAsync(cancellationToken);
        foreach (var row in rows)
        {
            var serial = CertificateUtil.NormalizeSerialForLookup(row.SerialNumber);
            if (result.ContainsKey(serial))
                continue;
            var generation = await CaKeyRing.GenerationOfCertificateAsync(db, row.Issuer, cancellationToken);
            result[serial] = LastCrlIssued(generation)
                ? ($"Serial {serial} belongs to a certificate ({row.SubjectDN}) issued by key generation {generation!.Generation} of this CA, {KeyWithoutCrls(generation)}. "
                   + "That key signs no CRL ever again, so no CRL can list the serial and its revocation status can no longer change.", ErrorCodes.CaKeyRetired)
                : ($"Serial {serial} belongs to a certificate ({row.SubjectDN}) issued by an earlier key of this CA. "
                   + $"Revoke the certificate instead (certificate {row.CertificateId}), so the CRL of the key that issued it lists it.", null);
        }
        return result;
    }

    /// <summary>
    /// Whether <paramref name="generation"/> has signed its last CRL: it was retired, or its
    /// retirement has recorded the number of its last CRL
    /// (<see cref="CaKeyGenerationEntity.FinalCrlNumber"/>). No CRL of that key carries a change
    /// made after it.
    /// </summary>
    private static bool LastCrlIssued(CaKeyGenerationEntity? generation)
        => generation is { State: CaKeyGenerationEntity.StateRetired } || generation?.FinalCrlNumber != null;

    /// <summary>How a refusal names a key that has signed its last CRL: retired, or being retired after its last CRL.</summary>
    private static string KeyWithoutCrls(CaKeyGenerationEntity generation)
        => generation.State == CaKeyGenerationEntity.StateRetired
            ? "which was retired"
            : $"which is being retired and has issued its last CRL (number {generation.FinalCrlNumber})";

    /// <summary>
    /// Regenerates the CA's full CRL, and its delta when one is configured, as a revocation does.
    /// Best effort: the row is already committed, and the scheduled run publishes it otherwise.
    /// Null when no full CRL was signed, which includes a full CRL schedule that is turned off.
    /// </summary>
    private async Task<long?> TryRegenerateCrlAsync(Guid caCertificateId)
    {
        try
        {
            var off = await CrlScheduleOrder.IsOffAsync(db, caCertificateId);
            if (off)
            {
                logger.LogWarning("No full CRL was signed after a change to CA certificate {CaCertificateId}: its CRL schedule is turned off.", caCertificateId);
            }
            else
            {
                await crls.GenerateCrlAsync(caCertificateId);
            }
            if (await db.CrlConfigurations.AnyAsync(c => c.CaCertificateId == caCertificateId && c.IsDelta && c.Enabled))
            {
                try { await crls.GenerateDeltaCrlAsync(caCertificateId); }
                catch (Exception dex) { logger.LogWarning(dex, "Delta CRL regeneration failed for CA certificate {CaCertificateId}", caCertificateId); }
            }
            if (off)
                return null;
            return await db.Crls.AsNoTracking()
                .Where(c => !c.IsDelta && c.Task != null && c.Task.CaCertificateId == caCertificateId)
                .OrderByDescending(c => c.CrlNumber)
                .Select(c => (long?)c.CrlNumber)
                .FirstOrDefaultAsync();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "CRL regeneration after a change to CA certificate {CaCertificateId} failed; the next scheduled run publishes it.", caCertificateId);
            return null;
        }
    }
}
