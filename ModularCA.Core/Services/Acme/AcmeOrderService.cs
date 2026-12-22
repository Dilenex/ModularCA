using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Manages ACME order lifecycle including creation, finalization, and certificate issuance.
/// </summary>
/// <remarks>
/// <para>
/// Only finalization runs on the shared enrollment middle. ACME is accounts, orders,
/// authorizations, challenges and nonces — a state machine the other protocols do not have — and
/// generalising that would describe nothing. What the pipeline owns here is the middle between
/// "this order is ready and here is its CSR" and "here is the issued certificate": the CA, the
/// protocol's enablement on it, the profiles, the name validation, the request row and the
/// issuance. Everything either side of that stays ACME's, including the order state machine that
/// reads the outcome.
/// </para>
/// <para>
/// The checks ACME makes for itself still run before the pipeline, in the order they always have:
/// the CSR must carry only identifiers the order authorized, and CAA must permit this CA to issue
/// for each of them. Neither is a question about the CA's policy, and both refuse in ACME's own
/// rendering.
/// </para>
/// </remarks>
public class AcmeOrderService(
    ModularCADbContext db,
    IProtocolAuditService protocolAudit,
    IEnrollmentPipeline pipeline,
    ICaaCheckService caaCheckService) : IAcmeOrderService, IEnrollmentProtocol
{
    /// <summary>The protocol name as per-CA protocol configuration and audit rows record it.</summary>
    public const string Protocol = "ACME";

    /// <inheritdoc />
    string IEnrollmentProtocol.Name => Protocol;

    /// <summary>
    /// What ACME offers here: issuance through an order, and revocation (RFC 8555 §7.6).
    /// </summary>
    /// <remarks>
    /// Not <see cref="EnrollmentCapabilities.ReEnroll"/> or
    /// <see cref="EnrollmentCapabilities.Renew"/>: an ACME client renews by placing another order
    /// and validating the identifiers again, so a renewal is not a distinct operation carrying
    /// evidence of the certificate it replaces. Not <see cref="EnrollmentCapabilities.Poll"/> or
    /// <see cref="EnrollmentCapabilities.Collect"/> either — the order resource is polled, but no
    /// request taken under submission can be asked after, which is what those two name. No
    /// server-side key generation; ACME has none.
    /// </remarks>
    EnrollmentCapabilities IEnrollmentProtocol.Capabilities =>
        EnrollmentCapabilities.Enroll | EnrollmentCapabilities.Revoke;

    private readonly ModularCADbContext _db = db;
    private readonly IProtocolAuditService _protocolAudit = protocolAudit;
    private readonly IEnrollmentPipeline _pipeline = pipeline;
    private readonly ICaaCheckService _caaCheckService = caaCheckService;

    /// <summary>
    /// The most distinct identifiers one order may carry, as Let's Encrypt allows. Each one is an
    /// authorization with its challenges and, at validation, outbound fetches; the controller
    /// refuses a larger order with <c>malformed</c> before anything is written.
    /// </summary>
    public const int MaxIdentifiersPerOrder = 100;

    /// <summary>
    /// The identifiers of an order with repeats removed. ACME clients may repeat a name (the same
    /// domain passed twice, or a CN that is also a SAN), and one authorization per entry left the
    /// duplicate's authorization pending forever, so the order never reached ready. Matches on
    /// type and case- and trailing-dot-insensitive value, keeping the first occurrence's form;
    /// a wildcard (<c>*.x</c>) and its apex (<c>x</c>) stay distinct.
    /// </summary>
    /// <param name="identifiers">The identifiers as the client sent them.</param>
    public static List<AcmeIdentifier> DistinctIdentifiers(IEnumerable<AcmeIdentifier> identifiers) =>
        identifiers
            .GroupBy(i => (Type: (i.Type ?? string.Empty).ToLowerInvariant(),
                           Value: (i.Value ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant()))
            .Select(g => g.First())
            .ToList();

    /// <summary>
    /// Creates a new ACME order at <paramref name="ca"/>, the CA the account is bound to. The
    /// CA's label is persisted on the order row, so finalize issues from the same CA, and the
    /// order's challenges follow that CA's challenge-type policy. Repeated identifiers are
    /// merged (<see cref="DistinctIdentifiers"/>); more than <see cref="MaxIdentifiersPerOrder"/>
    /// distinct ones are refused with <see cref="InvalidOperationException"/>.
    /// </summary>
    public async Task<AcmeOrderDto> CreateAsync(Guid accountId, CreateAcmeOrderRequest request, string baseUrl, CertificateAuthorityEntity ca)
    {
        var identifiers = DistinctIdentifiers(request.Identifiers);
        if (identifiers.Count > MaxIdentifiersPerOrder)
            throw new InvalidOperationException(
                $"An order may carry at most {MaxIdentifiersPerOrder} identifiers; this one carries {identifiers.Count}.");

        var asSubmitted = new EnrollmentSubmission
        {
            Protocol = Protocol,
            CaLabel = string.IsNullOrWhiteSpace(ca.Label) ? null : ca.Label,
            RequestedNotBefore = request.NotBefore,
            RequestedNotAfter = request.NotAfter,
            Caller = new EnrollmentCaller(
                Principal: $"acme-account:{accountId}",
                AuthMethod: EnrollmentAuthMethod.MessageSignature,
                IsVerified: true),
            Request = new EnrollmentRequestMaterial(),
        };

        // ACME set to a certificate profile its request profile does not allow refuses every
        // finalize, so the order is refused now, before any challenge is worked. Nothing is written.
        if (await _pipeline.ProfilePairRefusalAsync(asSubmitted) is string pairRefusal)
            throw new ModularCA.Shared.Errors.ConfigurationValidationException(pairRefusal, ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused);

        // The dates the order asks for are put to the checks finalize will put them to, by the same
        // code, so an order issuance would refuse for its dates is refused now rather than at
        // finalize. Nothing is written for a refused order.
        if (request.NotBefore != null || request.NotAfter != null)
        {
            var refusal = await _pipeline.ValidityRefusalAsync(asSubmitted);
            if (refusal != null)
                throw refusal;
        }

        var order = new AcmeOrderEntity
        {
            AccountId = accountId,
            Status = nameof(AcmeOrderStatus.Pending),
            IdentifiersJson = JsonSerializer.Serialize(identifiers),
            NotBefore = request.NotBefore,
            NotAfter = request.NotAfter,
            ExpiresAt = DateTime.UtcNow.AddHours(24),
            CreatedAt = DateTime.UtcNow,
            CaLabel = string.IsNullOrWhiteSpace(ca.Label) ? null : ca.Label
        };

        _db.AcmeOrders.Add(order);
        await _db.SaveChangesAsync();

        // The per-CA AcmeAllowedChallengeTypes setting was stored and never read; every
        // authorization offered http-01 and dns-01 regardless. Resolved once per order.
        var allowedChallengeTypes = await GetAllowedChallengeTypesAsync(ca.Id);

        // Previously this loop called SaveChangesAsync twice per identifier,
        // producing 2N round-trips on ACME order creation with N SANs. Now we stage every
        // authorization + its challenges in the change tracker and commit once after the loop.
        // AcmeAuthorizationEntity.Id is Guid-generated in the entity default, so challenges
        // can reference authz.Id without a flush.
        foreach (var identifier in identifiers)
        {
            var authz = AcmeAuthorizationService.CreateAuthorizationWithChallenges(order.Id, identifier);
            _db.AcmeAuthorizations.Add(authz);

            var challenges = AcmeAuthorizationService.CreateChallengesForAuthorization(authz.Id, authz.IsWildcard, allowedChallengeTypes);
            _db.AcmeChallenges.AddRange(challenges);
        }

        await _db.SaveChangesAsync();
        return await BuildOrderDto(order, baseUrl);
    }

    public async Task<AcmeOrderDto?> GetByIdAsync(Guid orderId, string baseUrl)
    {
        var order = await _db.AcmeOrders.FindAsync(orderId);
        if (order == null) return null;
        return await BuildOrderDto(order, baseUrl);
    }

    public async Task<List<AcmeOrderDto>> GetByAccountAsync(Guid accountId, string baseUrl)
    {
        var orders = await _db.AcmeOrders
            .Where(o => o.AccountId == accountId)
            .OrderByDescending(o => o.CreatedAt)
            .ToListAsync();

        var result = new List<AcmeOrderDto>();
        foreach (var order in orders)
            result.Add(await BuildOrderDto(order, baseUrl));
        return result;
    }

    /// <summary>
    /// Finalizes an ACME order: refuses an order that, or whose authorizations, have expired,
    /// moves it from ready to processing in one conditional write
    /// (<see cref="TryBeginProcessingAsync"/>) so concurrent finalizes issue once, decodes the
    /// CSR, holds its subject to at most one common name (<see cref="AcmeSubjectCommonName"/>),
    /// its names to the identifiers the order authorized and its key to the system key policy,
    /// checks CAA, runs the shared enrollment middle, and moves the order to valid or invalid on
    /// what came back. Every refusal leaves one <c>FinalizeRefused</c> row on the ACME audit tab.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <paramref name="addressedCa"/> is the CA the request addresses, which is the CA the
    /// account is bound to. An order placed at any other CA is refused, on every route,
    /// label-less ones included. The CA's label is handed to the pipeline, which resolves the CA,
    /// refuses a CA that is gone or has ACME switched off, and reads that CA's ACME profiles;
    /// a label that would resolve to a different CA (a CA without a label that is not the
    /// default) is refused rather than issued from elsewhere.
    /// </para>
    /// <para>
    /// Every refusal reaches the client as the RFC 8555 problem document <see cref="AcmeProblems.ForFinalize"/>
    /// gives it, with a fixed detail; the sentence a refusal carries is for the log and the ACME
    /// audit tab. The order service's own refusals are <see cref="AcmeFinalizeRefusalException"/>s
    /// saying which kind they are.
    /// </para>
    /// <para>
    /// A refusal after the order moved to processing leaves it ready again when a corrected CSR
    /// may succeed (an unreadable CSR, a name or key the order or the policy does not take) and
    /// invalid when nothing the client sends can (the order's validity dates, the CA's state or
    /// configuration, CAA, an approval gate), as the same table says.
    /// </para>
    /// </remarks>
    public async Task<AcmeOrderDto> FinalizeAsync(Guid orderId, string csrBase64Url, string baseUrl, CertificateAuthorityEntity addressedCa)
    {
        ArgumentNullException.ThrowIfNull(addressedCa);
        var order = await _db.AcmeOrders.FindAsync(orderId)
            ?? throw new InvalidOperationException("Order not found.");

        // The cleanup sweep moves expired orders to invalid, but only when it next runs; an order
        // past its expiry, or one whose authorizations are, is refused here whatever the sweep has
        // done (RFC 8555 section 7.1.3: an expired order is invalid).
        var now = DateTime.UtcNow;
        var expiry = await ExpiryRefusalAsync(order, now);
        if (expiry != null)
        {
            if (order.Status is nameof(AcmeOrderStatus.Pending) or nameof(AcmeOrderStatus.Ready))
            {
                order.Status = nameof(AcmeOrderStatus.Invalid);
                await _db.SaveChangesAsync();
            }
            await AuditFinalizeRefusalAsync(order, addressedCa, expiry);
            throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.OrderExpired, expiry);
        }

        // Ready to processing is one conditional write, so of several finalizes of one order only
        // one goes on to issue; the rest find it no longer ready.
        if (order.Status != nameof(AcmeOrderStatus.Ready) || !await TryBeginProcessingAsync(_db, order))
        {
            var notReady = $"Order is not ready for finalization. Current status: {order.Status}";
            await AuditFinalizeRefusalAsync(order, addressedCa, notReady);
            throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.OrderNotReady, notReady);
        }

        // Set once the pipeline has written its own row, so a refusal is audited exactly once.
        var pipelineAudited = false;
        try
        {
            var (csrPem, parsedCsr) = ReadFinalizeCsr(csrBase64Url);

            // The order must have been placed at the CA that finalizes it, so an authorization
            // validated under one CA's policy (say a lab CA allowing private addresses) is never
            // signed by another. This used to be skipped on the label-less routes.
            if (!string.Equals(order.CaLabel, addressedCa.Label, StringComparison.OrdinalIgnoreCase))
            {
                throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.OrderAtAnotherCa,
                    $"Order belongs to CA '{order.CaLabel ?? "(no label)"}' and cannot be finalized at CA '{addressedCa.Label ?? addressedCa.Name}'.");
            }
            if ((await CaResolverService.FindAddressedCaAsync(_db, addressedCa.Label))?.Id != addressedCa.Id)
            {
                throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CaNotAddressable,
                    $"CA '{addressedCa.Label ?? addressedCa.Name}' cannot be addressed by its label, so its orders cannot be finalized.");
            }

            var effectiveCaLabel = addressedCa.Label;

            // The subject carries at most one common name, and the names must be the order's.
            var commonName = AcmeSubjectCommonName(Base64UrlDecode(csrBase64Url));
            var orderIdentifiers = JsonSerializer.Deserialize<List<AcmeIdentifier>>(order.IdentifiersJson) ?? [];
            ValidateCsrAgainstOrder(parsedCsr, commonName, orderIdentifiers);

            // The system key policy, before CAA and the pipeline; issuance checks it again.
            KeyAlgorithmPolicy.EnsureSubjectKeyAllowed(
                ModularCA.Shared.Signing.KeyCodec.PublicKey(parsedCsr.PublicKeyDer
                    ?? throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CsrNotForOrder, "The CSR carries no public key.")));

            // CAA record check (RFC 8659 / RFC 8555 §7.4.2)
            foreach (var identifier in orderIdentifiers)
            {
                var isWildcard = identifier.Value.StartsWith("*.");
                var baseDomain = isWildcard ? identifier.Value[2..] : identifier.Value;
                var allowed = await _caaCheckService.IsIssuanceAllowedAsync(baseDomain, isWildcard);
                if (!allowed)
                    throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CaaForbids,
                        $"CAA record for '{identifier.Value}' does not authorize this CA to issue certificates.");
            }

            // The middle: the CA, its ACME configuration, the profiles, the names, the request row
            // and the issuance. ACME resolves no CA of its own - the order carries a label and
            // nothing more - so the pipeline resolves it, and the refusals it can make for a CA
            // that is gone or has ACME switched off are the refusals ResolveAsync used to throw.
            var submission = new EnrollmentSubmission
            {
                Protocol = Protocol,
                CaLabel = effectiveCaLabel,
                Correlation = order.Id.ToString(),
                RequestedNotBefore = order.NotBefore,
                RequestedNotAfter = order.NotAfter,
                Caller = new EnrollmentCaller(
                    Principal: $"acme-account:{order.AccountId}",
                    AuthMethod: EnrollmentAuthMethod.MessageSignature,
                    IsVerified: true),
                Request = new EnrollmentRequestMaterial
                {
                    CsrPem = csrPem,
                    Subject = parsedCsr.SubjectName,
                    SubjectAlternativeNames = parsedCsr.SubjectAlternativeNames,
                    KeyAlgorithm = parsedCsr.KeyAlgorithm,
                    KeySize = parsedCsr.KeySize,
                    SignatureAlgorithm = parsedCsr.SignatureAlgorithm,
                },
                CommonNameIfProfileRequiresOne = CommonNameFromSans(parsedCsr.SubjectAlternativeNames),
                Audit = record =>
                {
                    pipelineAudited = true;
                    return WriteAcmeAuditAsync(record, order, addressedCa);
                },
            };

            var outcome = await _pipeline.SubmitAsync(submission);
            switch (outcome)
            {
                case EnrollmentOutcome.Issued issued:
                    order.FinalizedCsrId = issued.RequestId;
                    var issuedCertificateId = await _db.CertificateRequests
                        .Where(c => c.Id == issued.RequestId)
                        .Select(c => c.IssuedCertificateId)
                        .FirstOrDefaultAsync();
                    if (issuedCertificateId != null)
                        order.CertificateId = issuedCertificateId;
                    break;

                // An ACME order has no state for "waiting for a human". RFC 8555 lets finalize
                // leave the order processing and have the client poll, but nothing links an
                // approval made days later back to the order, so the client would poll an order
                // that never moves and an approver would issue a certificate nobody can fetch.
                // The finalize is refused instead, and the row the middle wrote is closed so the
                // approval queue does not fill with ACME requests that can never be collected.
                //
                // This is the one place where migrating changes what a CA does: an approval-gated
                // request profile on an ACME-enabled CA used to be ignored here and the
                // certificate issued without an approver. Refusing is the direction that fails
                // closed, and it is what the gate was configured to mean.
                case EnrollmentOutcome.Pending pending:
                    await CloseUncollectableRequestAsync(pending.RequestId);
                    throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.ApprovalRequired,
                        "The request profile for this CA requires approval, which ACME cannot wait for.");

                // Already audited, by the writer above and in the shape the ACME tab has. The
                // controller renders every one of these as the same RFC 8555 problem document, so
                // the sentence reaches the log and never the client.
                case EnrollmentOutcome.Refused refused:
                    throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.Refused, refused.Message, refused.Reason);

                case EnrollmentOutcome.Failed failed:
                    throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.ConfigurationFault, failed.Message);

                default:
                    throw new InvalidOperationException("Unrecognized enrollment outcome.");
            }

            order.Status = nameof(AcmeOrderStatus.Valid);
            await _db.SaveChangesAsync();
        }
        catch (Exception ex)
        {
            // Ready again where a corrected CSR may succeed, invalid where nothing the client
            // sends can (AcmeProblems, which the controller answers by too).
            var problem = AcmeProblems.ForFinalize(ex);
            order.Status = problem.OrderStaysReady
                ? nameof(AcmeOrderStatus.Ready)
                : nameof(AcmeOrderStatus.Invalid);
            await _db.SaveChangesAsync();
            // A refusal before the pipeline ran (wrong CA, a CSR naming identifiers the order does
            // not carry, CAA, an unreadable CSR) was audited nowhere. One the table does not know is
            // recorded as a failure, not as a refusal.
            if (!pipelineAudited)
                await AuditFinalizeRefusalAsync(order, addressedCa, ex.Message, failure: problem.Unclassified);
            throw;
        }

        return await BuildOrderDto(order, baseUrl);
    }

    /// <summary>
    /// Moves <paramref name="order"/> from ready to processing if, and only if, it is still ready
    /// in the database, and returns whether this call moved it. On a relational database that is
    /// one conditional UPDATE, so of concurrent finalizes of one order exactly one wins; the
    /// tracked entity is then set to processing without being marked modified. When the call
    /// loses, the tracked entity is reloaded so its status is the one stored. The in-memory
    /// provider, which cannot execute ExecuteUpdate, gets a tracked check-and-set with no such
    /// guarantee; it serves the unit tests only.
    /// </summary>
    /// <param name="db">The main database, which tracks <paramref name="order"/>.</param>
    /// <param name="order">The order being finalized, read as ready.</param>
    internal static async Task<bool> TryBeginProcessingAsync(ModularCADbContext db, AcmeOrderEntity order)
    {
        var ready = nameof(AcmeOrderStatus.Ready);
        var processing = nameof(AcmeOrderStatus.Processing);
        var entry = db.Entry(order);

        if (!db.Database.IsRelational())
        {
            await entry.ReloadAsync();
            if (order.Status != ready)
                return false;
            order.Status = processing;
            await db.SaveChangesAsync();
            return true;
        }

        var orderId = order.Id;
        var claimed = await db.AcmeOrders
            .Where(o => o.Id == orderId && o.Status == ready)
            .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, processing)) == 1;
        if (!claimed)
        {
            await entry.ReloadAsync();
            return false;
        }

        var status = entry.Property(o => o.Status);
        status.CurrentValue = processing;
        status.OriginalValue = processing;
        status.IsModified = false;
        return true;
    }

    /// <summary>
    /// Why an order can no longer be finalized because it, or one of its authorizations, has
    /// passed its expiry; null when neither has.
    /// </summary>
    /// <param name="order">The order being finalized.</param>
    /// <param name="now">The current time, UTC.</param>
    private async Task<string?> ExpiryRefusalAsync(AcmeOrderEntity order, DateTime now)
    {
        if (order.ExpiresAt <= now)
            return $"Order expired at {order.ExpiresAt:u}.";
        var authzExpired = await _db.AcmeAuthorizations.AsNoTracking()
            .AnyAsync(a => a.OrderId == order.Id && a.ExpiresAt <= now);
        return authzExpired ? "An authorization of this order has expired." : null;
    }

    /// <summary>
    /// Writes the ACME tab's <c>FinalizeRefused</c> row for a refusal the shared middle did not
    /// make (and so did not audit), under the CA the finalize addressed; <c>FinalizeFailed</c> with
    /// <paramref name="failure"/>, for an exception that is no known refusal.
    /// </summary>
    /// <param name="order">The order being finalized.</param>
    /// <param name="ca">The CA the finalize addressed.</param>
    /// <param name="reason">The refusal, for the operator; the client sees a fixed detail.</param>
    /// <param name="failure">True for an exception that is not a known refusal.</param>
    private Task AuditFinalizeRefusalAsync(AcmeOrderEntity order, CertificateAuthorityEntity ca, string reason, bool failure = false)
        => _protocolAudit.LogAcmeAsync(failure ? "FinalizeFailed" : "FinalizeRefused", order.AccountId, order.Id,
            null, null, order.IdentifiersJson, null, null,
            success: false, errorMessage: reason,
            caLabel: ca.Label, certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);

    /// <summary>
    /// Writes the shared audit fields the pipeline supplies as an ACME row, against the order the
    /// request finalizes.
    /// </summary>
    /// <remarks>
    /// An issued certificate keeps the row it has always had, down to the signing and certificate
    /// profile ids that let post-incident forensics trace a certificate back to the policy that
    /// issued it; those are read off the request row the middle wrote, so they are the profiles it
    /// actually used rather than the ones a second resolution would pick. A refusal is a new row:
    /// finalize refusals were audited nowhere before, so an operator saw a client failing and had
    /// only the application log to read.
    /// </remarks>
    /// <param name="record">The shared fields; see <see cref="EnrollmentAuditRecord"/>.</param>
    /// <param name="order">The order being finalized, which names the account and the identifiers.</param>
    /// <param name="ca">The CA the order is finalized at, the account's bound CA, whose label, id and space the row carries.</param>
    private async Task WriteAcmeAuditAsync(EnrollmentAuditRecord record, AcmeOrderEntity order, CertificateAuthorityEntity ca)
    {
        if (record.Event == EnrollmentAuditEvent.Issued)
        {
            var profiles = record.RequestId == null ? null : await _db.CertificateRequests
                .AsNoTracking()
                .Where(c => c.Id == record.RequestId.Value)
                .Select(c => new { c.SigningProfileId, c.CertProfileId })
                .FirstOrDefaultAsync();

            await _protocolAudit.LogAcmeAsync("CertificateIssued", order.AccountId, order.Id,
                record.Subject, record.SerialNumber,
                order.IdentifiersJson, null, null,
                caLabel: ca.Label, certificateAuthorityId: ca.Id, spaceId: ca.SpaceId,
                signingProfileId: profiles?.SigningProfileId,
                certProfileId: profiles?.CertProfileId);
            return;
        }

        // Pending arrives here too, and is recorded as the refusal it becomes: the finalize is
        // turned down below rather than left waiting, so a row saying otherwise would describe an
        // order that does not exist.
        var reason = record.Event == EnrollmentAuditEvent.Pending
            ? "The request profile for this CA requires approval, which ACME cannot wait for."
            : record.Message ?? "Finalization refused.";

        await _protocolAudit.LogAcmeAsync("FinalizeRefused", order.AccountId, order.Id,
            record.Subject, null, order.IdentifiersJson, null, null,
            success: false, errorMessage: reason,
            caLabel: ca.Label, certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
    }

    /// <summary>
    /// Closes a request row the middle took under submission for an order that cannot wait for an
    /// approver, so the approval queue does not accumulate ACME requests whose certificate nobody
    /// could ever collect.
    /// </summary>
    /// <param name="requestId">The row the pipeline wrote.</param>
    private async Task CloseUncollectableRequestAsync(Guid requestId)
    {
        var request = await _db.CertificateRequests.FirstOrDefaultAsync(c => c.Id == requestId);
        if (request == null) return;
        request.Status = "Rejected";
        await _db.SaveChangesAsync();
    }

    /// <summary>
    /// Retrieves the account ID that owns the specified order.
    /// </summary>
    public async Task<Guid?> GetAccountIdForOrderAsync(Guid orderId)
    {
        var order = await _db.AcmeOrders.FindAsync(orderId);
        return order?.AccountId;
    }

    /// <summary>
    /// Retrieves the account ID that owns the ACME order associated with the given certificate
    /// serial number. Returns null if no ACME order is linked to that serial, or if the serial
    /// is linked to more than one order. The serial is compared in the stored form (whole
    /// octets), whatever form it is given in.
    /// <para>
    /// This is the ownership gate for ACME revocation, so an ambiguous serial must not resolve to
    /// an arbitrary order. A serial is unique only within an issuer, and picking either candidate
    /// would mean authorizing the revocation against a different certificate than the caller
    /// presented. Returning null denies, which is the correct answer when ownership cannot be
    /// established.
    /// </para>
    /// </summary>
    public async Task<Guid?> GetAccountIdForCertificateSerialAsync(string serialNumber, byte[]? presentedDer = null)
    {
        // Compared in the stored form (whole octets), whatever form the caller holds.
        serialNumber = ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup(serialNumber);
        var orders = await _db.AcmeOrders
            .Include(o => o.Certificate)
            .Where(o => o.CertificateId != null
                && o.Certificate != null
                && o.Certificate.SerialNumber == serialNumber)
            .Take(2)
            .ToListAsync();

        if (orders.Count != 1) return null;

        // Bind the decision to the exact certificate the caller presented.
        //
        // RFC 8555 §7.6 has the client send the whole certificate, but matching only its serial
        // means the check answers "some certificate with this serial belongs to you" rather than
        // "this certificate belongs to you". A serial is unique only within an issuer, so those
        // are not the same question. Comparing the DER closes the gap for free — a legitimate
        // client is presenting the very bytes we issued.
        if (presentedDer is { Length: > 0 })
        {
            var stored = orders[0].Certificate?.RawCertificate;
            if (stored == null || !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(stored, presentedDer))
                return null;
        }

        return orders[0].AccountId;
    }

    /// <summary>
    /// Audit findings #28: returns the issued certificate serial associated with the ACME
    /// order, or null if none has been issued yet. Used by the controller to populate the
    /// <c>AcmeOrderFinalized</c> audit detail without coupling controllers to the DbContext.
    /// </summary>
    public async Task<string?> GetIssuedCertificateSerialForOrderAsync(Guid orderId)
    {
        var order = await _db.AcmeOrders
            .Include(o => o.Certificate)
            .AsNoTracking()
            .FirstOrDefaultAsync(o => o.Id == orderId);
        return order?.Certificate?.SerialNumber;
    }

    /// <summary>
    /// Builds the PEM chain for an ACME order's issued certificate.
    /// Previously walked the CA hierarchy with one query per hop — replaced with a single
    /// materialisation of CA certificates into a Dictionary and an in-memory walk keyed on
    /// CertificateId. One DB round-trip regardless of chain depth.
    /// </summary>
    public async Task<string?> DownloadCertificateAsync(Guid orderId)
    {
        var order = await _db.AcmeOrders.FindAsync(orderId);
        if (order == null || order.Status != nameof(AcmeOrderStatus.Valid) || order.CertificateId == null)
            return null;

        var leafCert = await _db.Certificates
            .AsNoTracking()
            .Include(c => c.SigningProfile)
            .FirstOrDefaultAsync(c => c.CertificateId == order.CertificateId.Value);
        if (leafCert == null)
            return null;

        var chain = new StringBuilder();
        chain.AppendLine(leafCert.Pem.Trim());

        // Single-shot fetch of every CA-bearing certificate + its signing profile, keyed by id
        // for an O(1) parent lookup. This is small (number of CAs in the system, not number
        // of leaf certs), so the memory cost is negligible.
        var caCerts = await _db.Certificates
            .AsNoTracking()
            .Where(c => c.IsCA)
            .Include(c => c.SigningProfile)
            .ToDictionaryAsync(c => c.CertificateId);

        var issuerId = leafCert.SigningProfile?.IssuerId;
        var visited = new HashSet<Guid>();
        while (issuerId.HasValue && visited.Add(issuerId.Value))
        {
            if (!caCerts.TryGetValue(issuerId.Value, out var issuer))
                break;
            chain.AppendLine(issuer.Pem.Trim());
            issuerId = issuer.SigningProfile?.IssuerId;
        }

        return chain.ToString();
    }

    /// <summary>
    /// Expires stale ACME orders and authorizations. Set-based
    /// ExecuteUpdateAsync instead of materialising every stale row into memory. Each call
    /// now issues exactly two UPDATE round-trips regardless of backlog size.
    /// </summary>
    public async Task ExpireStaleOrdersAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTime.UtcNow;
        var invalid = nameof(AcmeOrderStatus.Invalid);
        var pending = nameof(AcmeOrderStatus.Pending);
        var ready = nameof(AcmeOrderStatus.Ready);

        await _db.AcmeOrders
            .Where(o => o.ExpiresAt <= now &&
                        (o.Status == pending || o.Status == ready))
            .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, _ => invalid), cancellationToken);

        var authzPending = nameof(AcmeAuthorizationStatus.Pending);
        var authzExpired = nameof(AcmeAuthorizationStatus.Expired);

        await _db.AcmeAuthorizations
            .Where(a => a.ExpiresAt <= now && a.Status == authzPending)
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, _ => authzExpired), cancellationToken);
    }

    public async Task<bool> HasStaleOrdersAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTime.UtcNow;
        return await _db.AcmeOrders.AnyAsync(o => o.ExpiresAt <= now &&
            (o.Status == nameof(AcmeOrderStatus.Pending) || o.Status == nameof(AcmeOrderStatus.Ready)), cancellationToken)
            || await _db.AcmeAuthorizations.AnyAsync(a => a.ExpiresAt <= now && a.Status == nameof(AcmeAuthorizationStatus.Pending), cancellationToken);
    }

    /// <summary>
    /// The first DNS name of a certification request, when it can stand as a common name: 64
    /// characters or fewer (the limit on a common name) and made only of the characters a
    /// hostname or wildcard uses. Null otherwise. It is the first name and no other because that
    /// is the name issuance gives a certificate whose request has no subject
    /// (<c>CertificateBuilderService.ResolveSubjectDn</c>), so what the request profile is asked
    /// about is what the certificate will carry. The names have already been checked against
    /// the order (<see cref="ValidateCsrAgainstOrder"/>).
    /// </summary>
    internal static string? CommonNameFromSans(IEnumerable<string> subjectAlternativeNames)
    {
        var first = subjectAlternativeNames.FirstOrDefault(s => s.StartsWith("dns:", StringComparison.OrdinalIgnoreCase));
        if (first == null) return null;
        var value = first[4..].Trim();
        return value.Length is > 0 and <= 64 && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '*')
            ? value
            : null;
    }

    /// <summary>
    /// The rule name a refusal of the CSR's subject carries, as the first element of its
    /// <see cref="ModularCA.Shared.Errors.CertificatePolicyViolationException.Violations"/>; the
    /// controller answers it <c>badCSR</c>.
    /// </summary>
    public const string CsrSubjectRuleName = "AcmeCsrSubject";

    /// <summary>
    /// The common name of an ACME finalize CSR's subject, or null when the subject is empty. An
    /// ACME order authorizes DNS names and nothing else, and the subject of the CSR becomes the
    /// subject of the certificate unless a request profile filters it, so the subject may be
    /// empty or a single RDN holding a single common name; anything else (a second common name,
    /// an organization, a multi-valued RDN, an e-mail address) is refused with a
    /// <see cref="ModularCA.Shared.Errors.CertificatePolicyViolationException"/> naming
    /// <see cref="CsrSubjectRuleName"/>. The name is read from the DER, not from a rendered
    /// string, so a comma or plus sign inside a value cannot pass for a separator.
    /// </summary>
    /// <param name="csrDer">The PKCS#10 request, already read by <see cref="ReadFinalizeCsr"/>.</param>
    internal static string? AcmeSubjectCommonName(byte[] csrDer)
    {
        X500DistinguishedName subject;
        try
        {
            var request = new AsnReader(csrDer, AsnEncodingRules.BER).ReadSequence();
            var info = request.ReadSequence();
            info.ReadInteger();
            subject = new X500DistinguishedName(info.ReadEncodedValue().Span);
        }
        catch (Exception ex) when (ex is AsnContentException or System.Security.Cryptography.CryptographicException)
        {
            throw new ModularCA.Shared.Errors.InvalidRequestException(
                "The CSR's subject could not be read.", ModularCA.Shared.Errors.ErrorCodes.CsrUnreadable);
        }

        var rdns = subject.EnumerateRelativeDistinguishedNames().ToList();
        if (rdns.Count == 0)
            return null;

        static ModularCA.Shared.Errors.CertificatePolicyViolationException Refuse(string why) =>
            new([$"[{CsrSubjectRuleName}] {why} An ACME CSR's subject is empty or a single common name."]);

        if (rdns.Count > 1)
            throw Refuse($"The CSR's subject has {rdns.Count} components.");
        if (rdns[0].HasMultipleElements)
            throw Refuse("The CSR's subject is a multi-valued component.");
        var type = rdns[0].GetSingleElementType();
        if (type.Value != CommonNameOid)
            throw Refuse($"The CSR's subject is {type.FriendlyName ?? type.Value}, not a common name.");
        return rdns[0].GetSingleElementValue()
            ?? throw Refuse("The CSR's common name is not a string.");
    }

    /// <summary>The X.520 common name attribute type, id-at-commonName.</summary>
    private const string CommonNameOid = "2.5.4.3";

    /// <summary>
    /// Exact wildcard-aware CSR identifier comparison. The
    /// previous implementation called <c>TrimStart('*', '.')</c> on both sides,
    /// which collapsed <c>*.example.com</c> to <c>example.com</c> and let a
    /// non-wildcard SAN pass through an order that only authorized the wildcard
    /// (and vice versa). We now normalize by lower-casing + IDN-to-ASCII and
    /// compare verbatim so <c>*.example.com</c> must appear in the order
    /// exactly, and a bare <c>example.com</c> in the CSR requires <c>example.com</c>
    /// in the order. Also enforces that <paramref name="commonName"/>, the subject's one common
    /// name (<see cref="AcmeSubjectCommonName"/>), if present, equals one of the SAN values per
    /// BR 7.1.4 and is in the order.
    /// </summary>
    private static void ValidateCsrAgainstOrder(CertificateUtil.ParsedCsrInfo parsedCsr, string? commonName, List<AcmeIdentifier> orderIdentifiers)
    {
        var idn = new IdnMapping();

        string NormalizeDomain(string raw)
        {
            var trimmed = raw.Trim().TrimEnd('.').ToLowerInvariant();
            if (trimmed.StartsWith("*.", StringComparison.Ordinal))
            {
                var rest = trimmed[2..];
                if (rest.Length == 0) return trimmed;
                try { rest = idn.GetAscii(rest); } catch (ArgumentException) { /* leave as-is */ }
                return "*." + rest;
            }
            try { return idn.GetAscii(trimmed); } catch (ArgumentException) { return trimmed; }
        }

        var orderDomains = new HashSet<string>(StringComparer.Ordinal);
        foreach (var id in orderIdentifiers.Where(i => i.Type == "dns"))
            orderDomains.Add(NormalizeDomain(id.Value));

        // Collect CSR SAN dNSName values with wildcards preserved.
        var csrSans = new HashSet<string>(StringComparer.Ordinal);
        foreach (var san in parsedCsr.SubjectAlternativeNames)
        {
            if (!san.StartsWith("dns:", StringComparison.OrdinalIgnoreCase))
            {
                // Non-DNS SANs are not permitted in ACME DNS-identifier orders.
                var type = san.Contains(':') ? san[..san.IndexOf(':')] : "<raw>";
                throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CsrNotForOrder, $"CSR contains non-DNS SAN of type '{type}', which is not permitted for ACME orders.");
            }
            var value = san[(san.IndexOf(':') + 1)..];
            if (!string.IsNullOrWhiteSpace(value))
                csrSans.Add(NormalizeDomain(value));
        }

        // Every CSR SAN must appear verbatim in the order identifier set.
        foreach (var sanDomain in csrSans)
        {
            if (!orderDomains.Contains(sanDomain))
                throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CsrNotForOrder, $"CSR SAN '{sanDomain}' is not present in the order identifier list.");
        }

        // BR 7.1.4.2: if a CN is present, it must equal one of the SANs exactly
        // (after the same normalization).
        var cn = commonName;
        if (!string.IsNullOrEmpty(cn))
        {
            var cnNormalized = NormalizeDomain(cn);
            if (csrSans.Count > 0 && !csrSans.Contains(cnNormalized))
                throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CsrNotForOrder, $"CSR CN '{cnNormalized}' does not match any SAN.");
            if (!orderDomains.Contains(cnNormalized))
                throw new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CsrNotForOrder, $"CSR CN '{cnNormalized}' is not present in the order identifier list.");
        }
    }

    /// <summary>
    /// The order object (RFC 8555 §7.1.3). Its authorization, finalize and certificate URLs are
    /// under the path of the CA the order was placed at (<see cref="AcmeCaPolicy.PathPrefix"/>),
    /// which is the account's bound CA, so they keep working whichever route the client used and
    /// whatever the default CA becomes.
    /// </summary>
    private async Task<AcmeOrderDto> BuildOrderDto(AcmeOrderEntity order, string baseUrl)
    {
        var identifiers = JsonSerializer.Deserialize<List<AcmeIdentifier>>(order.IdentifiersJson) ?? [];

        var authzIds = await _db.AcmeAuthorizations
            .Where(a => a.OrderId == order.Id)
            .Select(a => a.Id)
            .ToListAsync();

        var acmeBase = baseUrl + AcmeCaPolicy.PathPrefix(order.CaLabel);
        var dto = new AcmeOrderDto
        {
            Id = order.Id,
            Status = order.Status.ToLowerInvariant(),
            Identifiers = identifiers,
            NotBefore = order.NotBefore,
            NotAfter = order.NotAfter,
            ExpiresAt = order.ExpiresAt,
            Authorizations = authzIds.Select(id => $"{acmeBase}/authz/{id}").ToList(),
            Finalize = $"{acmeBase}/order/{order.Id}/finalize"
        };

        if (order.Status == nameof(AcmeOrderStatus.Valid) && order.CertificateId != null)
            dto.Certificate = $"{acmeBase}/cert/{order.Id}";

        return dto;
    }

    /// <summary>
    /// Reads the base64url PKCS#10 of a finalize and checks that it is signed by the key it asks
    /// to have certified; a request over a Composite ML-DSA key is signed only when both halves
    /// of its signature verify. A CSR that cannot be read, a key that does not decode included,
    /// or whose signature does not verify is refused with <see cref="ModularCA.Shared.Errors.InvalidRequestException"/>,
    /// which the controller answers 400 <c>badCSR</c> (RFC 8555 section 7.4). Nothing has been
    /// written for the request when it is refused here.
    /// </summary>
    /// <param name="csrBase64Url">The <c>csr</c> member of the finalize payload.</param>
    /// <returns>The request as PEM and what it asks for.</returns>
    internal static (string CsrPem, CertificateUtil.ParsedCsrInfo Parsed) ReadFinalizeCsr(string csrBase64Url)
    {
        string csrPem;
        try
        {
            csrPem = CertificateUtil.ConvertDerToPem(Base64UrlDecode(csrBase64Url), "CERTIFICATE REQUEST");
        }
        catch (FormatException)
        {
            throw new ModularCA.Shared.Errors.InvalidRequestException(
                "The CSR is not base64url.", ModularCA.Shared.Errors.ErrorCodes.CsrUnreadable);
        }
        return (csrPem, CertificateUtil.ParseSignedCsr(csrPem));
    }

    /// <summary>
    /// Whether a refusal is of the CSR itself: one that cannot be read, whose signature does not
    /// verify under the key it asks to have certified (both halves, for a Composite ML-DSA key),
    /// or that asks to certify a key that cannot sign (ML-KEM). RFC 8555 section 7.4 answers those
    /// with <c>badCSR</c>.
    /// </summary>
    /// <param name="refusal">The refusal a finalize threw.</param>
    public static bool RefusesTheCsr(ModularCA.Shared.Errors.InvalidRequestException refusal)
        => refusal.Code is ModularCA.Shared.Errors.ErrorCodes.CsrSignatureInvalid or ModularCA.Shared.Errors.ErrorCodes.CsrUnreadable
            or ModularCA.Shared.Errors.ErrorCodes.CsrKeyCannotSign;

    private static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }

    /// <summary>
    /// Reads the challenge types CA <paramref name="caId"/>, the order's CA, permits, or null for
    /// no restriction.
    /// </summary>
    private async Task<IReadOnlyCollection<string>?> GetAllowedChallengeTypesAsync(Guid caId)
    {
        var raw = await _db.CaProtocolConfigs.AsNoTracking()
            .Where(c => c.CaId == caId && c.Protocol == "ACME")
            .Select(c => c.AcmeAllowedChallengeTypes)
            .FirstOrDefaultAsync();
        return AcmeChallengeTypePolicy.Parse(raw);
    }
}
