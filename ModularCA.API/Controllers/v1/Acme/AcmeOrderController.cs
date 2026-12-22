using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using ModularCA.API.Filters;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Acme;

/// <summary>
/// ACME order endpoints for certificate issuance, finalization, and revocation (RFC 8555).
/// </summary>
[ApiController]
[Route("api/v1/acme")]
[Route("api/v1/acme/{caLabel}")]
[Route("acme/{caLabel}")]
[AllowAnonymous]
[RequireUnlockedSigner]
[NodeRole(ProcessRole.Enrollment)]
public class AcmeOrderController(
    IAcmeOrderService orderService,
    IAcmeAuthorizationService authzService,
    ICertificateRevocationService revocationService,
    IProtocolAuditService protocolAudit,
    IAcmeAccountRateLimiter acmeAccountLimiter,
    IAuditService audit,
    ILogger<AcmeOrderController> logger,
    SystemConfig config,
    ModularCADbContext db) : ControllerBase
{
    private readonly ModularCADbContext _db = db;
    private readonly IAcmeOrderService _orderService = orderService;
    private readonly IAcmeAuthorizationService _authzService = authzService;
    private readonly ICertificateRevocationService _revocationService = revocationService;
    private readonly IProtocolAuditService _protocolAudit = protocolAudit;
    private readonly IAcmeAccountRateLimiter _acmeAccountLimiter = acmeAccountLimiter;
    private readonly IAuditService _audit = audit;
    private readonly ILogger<AcmeOrderController> _logger = logger;
    private readonly SystemConfig _config = config;

    /// <summary>
    /// Canonical base URL is derived from
    /// <c>SystemConfig.Https.PublicDomain</c>, not the proxy-rewritable
    /// request Host header.
    /// </summary>
    private string GetBaseUrl() => _config.Https.GetPublicHttpsBaseUrl();

    /// <summary>
    /// Places a certificate order for a set of DNS names at the CA the account is bound to (ACME
    /// newOrder, RFC 8555 section 7.4).
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in: the request is a JWS signed with the account's key, identified by its account
    /// URL as <c>kid</c>. The payload carries <c>identifiers</c>, each <c>{ type: "dns", value }</c>,
    /// and may carry <c>notBefore</c> and <c>notAfter</c>. Repeated names are merged, ignoring case
    /// and a trailing dot; a wildcard and its base name stay apart. The order is placed at the CA
    /// the account is bound to, on the label-less routes too, and its URLs are under that CA's
    /// path. The answer is 201 with the order (<c>status</c> set to <c>pending</c>, <c>identifiers</c>,
    /// <c>authorizations</c>, <c>finalize</c>; it expires after 24 hours) and its URL in
    /// <c>Location</c>. Each name gets an authorization with the challenge types the CA's ACME
    /// configuration allows, of <c>http-01</c> and <c>dns-01</c>; a wildcard name is offered
    /// <c>dns-01</c> only, so none where the CA does not allow it. The order is written to the ACME audit tab as <c>OrderCreated</c>.
    /// </para>
    /// <para>
    /// 400 <c>malformed</c> for no identifiers and for more than 100 distinct ones, checked
    /// before any one is examined; 400 <c>unsupportedIdentifier</c> for an identifier that is
    /// not <c>dns</c> or is empty; 400 <c>rejectedIdentifier</c> for a name no DNS name can be
    /// (longer than 253 characters, or with a label empty or longer than 63). 400
    /// <c>malformed</c> for a <c>notBefore</c> or <c>notAfter</c> the CA would refuse at finalize:
    /// past its certificate profile's maximum validity, under its minimum, an expiry already past,
    /// or one the issuing CA ends too soon for, checked by the code finalize runs. 429
    /// <c>rateLimited</c>, with <c>Retry-After</c>, past 20 new orders an hour for the account.
    /// Nothing is created when a request is refused.
    /// </para>
    /// <para>
    /// 403 <c>unauthorized</c>, with the reason, when the account's CA does not serve ACME, when it
    /// is out of service: disabled, in a disabled space or beneath a disabled CA (saying the CA is not issuing), for a request from a deactivated account, and at a
    /// route whose label names another CA than the account's; a JWS that cannot be verified is 400, and another content type 415.
    /// 503 in maintenance and DR mode, while ACME is switched off for the instance, and while the
    /// signer is locked or unreachable.
    /// </para>
    /// </remarks>
    /// <returns>The new order.</returns>
    [AcmeJws]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("new-order")]
    [ProducesResponseType(typeof(AcmeOrderDto), 201)]
    public async Task<IActionResult> NewOrder()
    {
        var jws = GetJws();
        if (jws.AccountId == null)
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Account not identified.");

        if (AddressedCa() is not { } ca)
            return AcmeError(404, "urn:ietf:params:acme:error:malformed", "No enabled CA serves this ACME directory.");
        if (await AcmeCaPolicy.RefusalAsync(_db, ca) is { } notServed)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", notServed);

        var request = JsonSerializer.Deserialize<CreateAcmeOrderRequest>(jws.Payload, JsonOpts);
        if (request == null || request.Identifiers.Count == 0)
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Identifiers are required.");

        var distinct = AcmeOrderService.DistinctIdentifiers(request.Identifiers).Count;
        if (distinct > AcmeOrderService.MaxIdentifiersPerOrder)
            return AcmeError(400, "urn:ietf:params:acme:error:malformed",
                $"An order may carry at most {AcmeOrderService.MaxIdentifiersPerOrder} identifiers; this one carries {distinct}.");

        // Validate all identifiers are dns type
        foreach (var id in request.Identifiers)
        {
            if (id.Type != "dns" || string.IsNullOrWhiteSpace(id.Value))
                return AcmeError(400, "urn:ietf:params:acme:error:unsupportedIdentifier",
                    $"Unsupported identifier type: {id.Type}");
            if (DnsIdentifierLengthProblem(id.Value) is { } tooLong)
                return AcmeError(400, "urn:ietf:params:acme:error:rejectedIdentifier", tooLong);
        }

        // Per-account new-order budget (default 20/hour).
        if (!await _acmeAccountLimiter.TryRecordNewOrderAsync(jws.AccountId.Value))
            return RateLimited(await _acmeAccountLimiter.NewOrderRetryAfterAsync(jws.AccountId.Value),
                "Account has exceeded the new-order rate limit. Try again later.");

        var baseUrl = GetBaseUrl();
        // The filter addressed the account's bound CA, on the label-less routes too, so the order
        // records that CA's label and is finalized there whatever the default becomes.
        AcmeOrderDto order;
        try
        {
            order = await _orderService.CreateAsync(jws.AccountId.Value, request, baseUrl, ca);
        }
        catch (RequestValidationException ex) when (ErrorCodes.IsValidityRefusal(ex.Code))
        {
            // The order's notBefore or notAfter is one finalize would refuse; checked by the same
            // code finalize runs, so an order placed here does not fail finalize on its dates.
            _logger.LogWarning(ex, "ACME new-order refused its validity period: {Reason}", ex.Message);
            return AcmeError(AcmeProblems.Validity.Status, AcmeProblems.Validity.Type, AcmeProblems.Validity.Detail);
        }
        catch (ConfigurationValidationException ex) when (ex.Code == ErrorCodes.RequestProfileRefused)
        {
            // ACME on this CA is set to a certificate profile its request profile does not allow,
            // which finalize refuses; answered as finalize answers it, the profiles left to the log.
            _logger.LogWarning("ACME new-order refused: {Reason}", ex.Message);
            var problem = AcmeProblems.ForFinalize(ex);
            return AcmeError(problem.Status, problem.Type, problem.Detail);
        }

        // Record order creation on the ACME audit tab. Previously only finalize/issue/revoke
        // were logged, so the tab gave no visibility into orders that never completed.
        await _protocolAudit.LogAcmeAsync("OrderCreated", jws.AccountId, order.Id,
            subjectDN: null, certSerial: null,
            identifiers: JsonSerializer.Serialize(order.Identifiers), revocationReason: null,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            caLabel: ca.Label, certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);

        Response.Headers["Location"] = $"{baseUrl}{AcmeCaPolicy.PathPrefix(ca.Label)}/order/{order.Id}";
        return StatusCode(201, order);
    }

    /// <summary>
    /// Get order status (RFC 8555 §7.4 POST-as-GET). Verifies account ownership.
    /// </summary>
    [AcmeJws]
    // Reads only (POST-as-GET): answered in every mode.
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("order/{id:guid}")]
    [AcmeServedOutOfService]
    [ProducesResponseType(typeof(AcmeOrderDto), 200)]
    public async Task<IActionResult> GetOrder(Guid id)
    {
        var jws = GetJws();
        var orderAccountId = await _orderService.GetAccountIdForOrderAsync(id);
        if (orderAccountId == null)
            return NotFound();
        if (orderAccountId != jws.AccountId)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", "Account does not own this resource.");

        var baseUrl = GetBaseUrl();
        var order = await _orderService.GetByIdAsync(id, baseUrl);
        if (order == null)
            return NotFound();
        return Ok(order);
    }

    /// <summary>
    /// Finalize an order by submitting a CSR (RFC 8555 §7.4). Verifies account ownership, and
    /// finalizes at the CA the account is bound to, refusing an order placed at another CA.
    /// An issued certificate is audited as an ACME order finalized, under that CA. A refusal is
    /// answered with an RFC 8555 problem document and a fixed detail, not the server's own reason,
    /// which is logged and audited as <c>FinalizeRefused</c>. Refusals a corrected CSR can get
    /// past answer 400 and leave the order <c>ready</c>: <c>badCSR</c> (unreadable, not signed by
    /// its key, names outside the order, a subject that is not one common name, a forbidden or
    /// sunset algorithm, missing SANs),
    /// <c>badPublicKey</c> (a key the key policy or the profile refuses, PQC Only's key refusal),
    /// <c>badSignatureAlgorithm</c>, and <c>rejectedIdentifier</c> (a name outside the CA's name
    /// constraints or its request profile). Refusals no CSR can get past leave it <c>invalid</c>:
    /// 400 <c>malformed</c> for a validity period outside what the CA issues, 400
    /// <c>rejectedIdentifier</c> for CAA, 403 <c>unauthorized</c> for an order placed at another
    /// CA, an approval gate, PQC Only's chain refusal, a policy refusal of the profile's own (key
    /// usages), a used-up quota or a CA that cannot issue,
    /// and 500 <c>serverInternal</c> for a fault of the CA's configuration. 403
    /// <c>orderNotReady</c> for an order that is not ready or has expired, and for any other
    /// refusal, which is logged as an error and audited as <c>FinalizeFailed</c>. 429
    /// <c>rateLimited</c>, with <c>Retry-After</c>, past 10 finalizes an hour for the account.
    /// At a CA that is disabled, in a disabled space or beneath a disabled CA, finalize is refused with 403
    /// <c>unauthorized</c> saying the CA is not issuing.
    /// </summary>
    [AcmeJws]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("order/{id:guid}/finalize")]
    [ProducesResponseType(typeof(AcmeOrderDto), 200)]
    public async Task<IActionResult> FinalizeOrder(Guid id)
    {
        var jws = GetJws();
        var orderAccountId = await _orderService.GetAccountIdForOrderAsync(id);
        if (orderAccountId == null)
            return NotFound();
        if (orderAccountId != jws.AccountId)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", "Account does not own this resource.");

        var request = JsonSerializer.Deserialize<FinalizeAcmeOrderRequest>(jws.Payload, JsonOpts);
        if (request == null || string.IsNullOrEmpty(request.Csr))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "CSR is required.");

        // Per-account finalize budget (default 10/hour).
        if (!await _acmeAccountLimiter.TryRecordFinalizeAsync(jws.AccountId!.Value))
            return RateLimited(await _acmeAccountLimiter.FinalizeRetryAfterAsync(jws.AccountId.Value),
                "Account has exceeded the finalize rate limit. Try again later.");

        if (AddressedCa() is not { } ca)
            return AcmeError(404, "urn:ietf:params:acme:error:malformed", "No enabled CA serves this ACME directory.");

        try
        {
            var baseUrl = GetBaseUrl();
            var order = await _orderService.FinalizeAsync(id, request.Csr, baseUrl, ca);

            var identifiersJson = System.Text.Json.JsonSerializer.Serialize(order.Identifiers);
            await _protocolAudit.LogAcmeAsync("OrderFinalized", jws.AccountId, id,
                null, null, identifiersJson, null,
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                caLabel: ca.Label, certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);

            // Emit a structured AcmeOrderFinalized audit
            // record with the order id, joined SAN list, and the issued certificate's
            // serial number. Wrapped so an audit failure can't shadow a successful finalize.
            try
            {
                var serial = await _orderService.GetIssuedCertificateSerialForOrderAsync(id);
                var identifiersCsv = string.Join(",", order.Identifiers.Select(i => i.Value));
                await _audit.LogAsync(
                    AuditActionType.AcmeOrderFinalized,
                    actorUserId: null,
                    actorUsername: "acme-client",
                    targetEntityType: "AcmeOrder",
                    targetEntityId: id.ToString(),
                    details: new
                    {
                        OrderId = id,
                        CertificateSerial = serial,
                        IdentifiersCsv = identifiersCsv,
                        CaLabel = ca.Label,
                    },
                    sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                    certificateAuthorityId: ca.Id,
                    spaceId: ca.SpaceId);
            }
            catch (Exception auditEx)
            {
                _logger.LogWarning(auditEx, "Audit emission for AcmeOrderFinalized failed for order {OrderId}.", id);
            }

            Response.Headers["Location"] = $"{baseUrl}{AcmeCaPolicy.PathPrefix(ca.Label)}/order/{order.Id}";
            return Ok(order);
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            // Audit findings #23: the service's own message names states, profiles and CAs and
            // must not flow to anonymous clients. Each refusal is answered with the problem type
            // and fixed detail AcmeProblems gives it, which also decided the order's state.
            var problem = AcmeProblems.ForFinalize(ex);
            if (problem.Unclassified)
                _logger.LogError(ex, "ACME finalize of order {OrderId} failed with an exception that is no known refusal.", id);
            else
                _logger.LogWarning(ex, "ACME finalize refused for order {OrderId} ({Type}): {Reason}", id, problem.Type, ex.Message);
            return AcmeError(problem.Status, problem.Type, problem.Detail);
        }
    }

    /// <summary>
    /// Download the issued certificate (RFC 8555 §7.4.2). Verifies account ownership.
    /// </summary>
    [AcmeJws]
    // Reads only (POST-as-GET): a certificate already issued is handed out in every mode.
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("cert/{id:guid}")]
    [AcmeServedOutOfService]
    [ProducesResponseType(typeof(string), 200, "application/pem-certificate-chain")]
    public async Task<IActionResult> DownloadCertificate(Guid id)
    {
        var jws = GetJws();
        var orderAccountId = await _orderService.GetAccountIdForOrderAsync(id);
        if (orderAccountId == null)
            return NotFound();
        if (orderAccountId != jws.AccountId)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", "Account does not own this resource.");

        var certPem = await _orderService.DownloadCertificateAsync(id);
        if (certPem == null)
            return NotFound();

        return Content(certPem, "application/pem-certificate-chain");
    }

    /// <summary>
    /// Revoke a certificate (RFC 8555 §7.6). Verifies that the requesting account
    /// originally issued the certificate via ACME before allowing revocation.
    /// A refusal is answered with a fixed RFC 7807 detail, not the server's own reason, which is
    /// logged. The <c>CertificateRevoked</c> protocol audit row names the CA by label and id;
    /// every refusal writes a <c>RevokeRefused</c> row. A revocation
    /// the signer's journal does not record changes nothing and is answered 503
    /// <c>urn:ietf:params:acme:error:serverInternal</c> (RFC 8555 §6.7) with a Retry-After.
    /// </summary>
    // RFC 8555 §6.2 lets revokeCert be signed with an inline jwk. Here that jwk must be an
    // account key: the filter looks the account up by its thumbprint and refuses an unknown key,
    // so revocation by the certificate's own key (§7.6) is not supported.
    [AcmeJws(AllowJwk = true)]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("revoke-cert")]
    [AcmeServedOutOfService]
    public async Task<IActionResult> RevokeCert()
    {
        var jws = GetJws();
        var request = JsonSerializer.Deserialize<AcmeRevokeCertRequest>(jws.Payload, JsonOpts);
        if (request == null || string.IsNullOrEmpty(request.Certificate))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Certificate is required.");

        string? serial = null;
        string? subject = null;
        try
        {
            // Decode the base64url DER certificate to find the serial
            var certDer = Base64UrlDecode(request.Certificate);
            var parser = new Org.BouncyCastle.X509.X509CertificateParser();
            var cert = parser.ReadCertificate(certDer)
                ?? throw new InvalidOperationException("The certificate could not be read.");
            serial = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(cert.SerialNumber);
            subject = cert.SubjectDN.ToString();

            // Ownership verification: the revoking account must have issued this certificate
            var ownerAccountId = await _orderService.GetAccountIdForCertificateSerialAsync(serial, certDer);
            if (ownerAccountId == null)
            {
                await AuditRevokeRefusedAsync(jws, subject, serial, request.Reason, "Certificate was not issued via ACME.");
                return AcmeError(403, "urn:ietf:params:acme:error:unauthorized",
                    "Certificate was not issued via ACME.");
            }
            if (ownerAccountId != jws.AccountId)
            {
                await AuditRevokeRefusedAsync(jws, subject, serial, request.Reason, "Account did not issue this certificate.");
                return AcmeError(403, "urn:ietf:params:acme:error:unauthorized",
                    "Account did not issue this certificate.");
            }

            // Full RFC 5280 reason code coverage and
            // per-account policy. Reason 2 (cACompromise) and 10 (aACompromise)
            // are reserved for CA operators and are rejected from ACME
            // account-holder revocation with badRevocationReason. Reason 7 is
            // reserved by the RFC.
            ModularCA.Shared.Enums.RevocationReason reason;
            switch (request.Reason)
            {
                case 0: reason = ModularCA.Shared.Enums.RevocationReason.Unspecified; break;
                case 1: reason = ModularCA.Shared.Enums.RevocationReason.KeyCompromise; break;
                case 3: reason = ModularCA.Shared.Enums.RevocationReason.AffiliationChanged; break;
                case 4: reason = ModularCA.Shared.Enums.RevocationReason.Superseded; break;
                case 5: reason = ModularCA.Shared.Enums.RevocationReason.CessationOfOperation; break;
                case 6: reason = ModularCA.Shared.Enums.RevocationReason.CertificateHold; break;
                case 9: reason = ModularCA.Shared.Enums.RevocationReason.PrivilegeWithdrawn; break;
                case 2:
                case 10:
                    await AuditRevokeRefusedAsync(jws, subject, serial, request.Reason, "Revocation reason reserved for CA operators.");
                    return AcmeError(403, "urn:ietf:params:acme:error:badRevocationReason",
                        $"Revocation reason {request.Reason} is reserved for CA operators and cannot be set by ACME account holders.");
                case 8:
                    await AuditRevokeRefusedAsync(jws, subject, serial, request.Reason, "Revocation reason 8 (removeFromCRL) is not supported.");
                    return AcmeError(400, "urn:ietf:params:acme:error:badRevocationReason",
                        "Revocation reason 8 (removeFromCRL) is only valid when reversing a certificate hold via delta CRL and is not supported on the revoke-cert endpoint.");
                default:
                    await AuditRevokeRefusedAsync(jws, subject, serial, request.Reason, "Revocation reason not supported.");
                    return AcmeError(400, "urn:ietf:params:acme:error:badRevocationReason",
                        $"Revocation reason '{request.Reason}' is not supported.");
            }

            await _revocationService.RevokeCertificateAsync(null, serial, reason);

            var ca = AddressedCa();
            await _protocolAudit.LogAcmeAsync("CertificateRevoked", jws.AccountId, null,
                cert.SubjectDN.ToString(), serial, null, reason.ToString(),
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                caLabel: ca?.Label, certificateAuthorityId: ca?.Id, spaceId: ca?.SpaceId);

            return Ok();
        }
        catch (RevocationNotJournaledException ex)
        {
            // Nothing changed. RFC 8555 §6.7: a server-side failure the client may retry.
            _logger.LogWarning("ACME revoke-cert refused: {Reason}", ex.Message);
            await AuditRevokeRefusedAsync(jws, subject, serial, request.Reason, ex.Message);
            Response.Headers.RetryAfter = "30";
            return AcmeError(503, "urn:ietf:params:acme:error:serverInternal", ex.Message);
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException or FormatException)
        {
            // Audit findings #23: do not leak service-layer exception messages to anonymous
            // ACME clients (could include internal state hints, DB lookup failures, or
            // ownership-check details). Log for diagnostics, return a fixed string.
            _logger.LogWarning(ex, "ACME revoke-cert rejected: {Reason}", ex.Message);
            await AuditRevokeRefusedAsync(jws, subject, serial, request.Reason, ex.Message);
            return AcmeError(400, "urn:ietf:params:acme:error:malformed",
                "Certificate revocation request rejected.");
        }
    }

    /// <summary>
    /// Writes a <c>RevokeRefused</c> row on the ACME audit tab under the addressed CA. Revocation
    /// refusals (not issued over ACME, another account's certificate, a reason the account may not
    /// set, an unreadable request) were answered and recorded nowhere. An audit failure is logged
    /// and does not change the answer.
    /// </summary>
    /// <param name="jws">The verified request, which names the account.</param>
    /// <param name="subject">The certificate's subject, when it could be read.</param>
    /// <param name="serial">The certificate's serial, when it could be read.</param>
    /// <param name="reasonCode">The revocation reason the client asked for.</param>
    /// <param name="refusal">Why the revocation was refused, for the operator.</param>
    private async Task AuditRevokeRefusedAsync(AcmeJwsPayload jws, string? subject, string? serial, int? reasonCode, string refusal)
    {
        try
        {
            var ca = AddressedCa();
            await _protocolAudit.LogAcmeAsync("RevokeRefused", jws.AccountId, null,
                subject, serial, null, reasonCode?.ToString(),
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false, errorMessage: refusal,
                caLabel: ca?.Label, certificateAuthorityId: ca?.Id, spaceId: ca?.SpaceId);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Audit emission for a refused ACME revocation failed.");
        }
    }

    private AcmeJwsPayload GetJws() =>
        HttpContext.Items["AcmeJws"] as AcmeJwsPayload
        ?? throw new InvalidOperationException("JWS not parsed.");

    /// <summary>
    /// The CA this request addresses, which <see cref="AcmeJwsActionFilter"/> resolved and held
    /// the signing account to.
    /// </summary>
    private ModularCA.Shared.Entities.CertificateAuthorityEntity? AddressedCa() =>
        HttpContext.Items[AcmeJwsActionFilter.AddressedCaItem] as ModularCA.Shared.Entities.CertificateAuthorityEntity;

    /// <summary>
    /// The ACME problem a certificate-policy refusal at finalize is answered with
    /// (<see cref="AcmeProblems.ForPolicyRefusal"/>), as status, type and detail.
    /// </summary>
    /// <param name="refusal">The refusal.</param>
    internal static (int Status, string Type, string Detail) AnswerForPolicyRefusal(CertificatePolicyViolationException refusal)
    {
        var problem = AcmeProblems.ForPolicyRefusal(refusal);
        return (problem.Status, problem.Type, problem.Detail);
    }

    /// <summary>
    /// Why <paramref name="value"/> cannot be a DNS name by length, or null when its length is
    /// fine: RFC 1035 §2.3.4 allows 253 characters in all (255 octets on the wire) and 1 to 63 in
    /// each label. One trailing dot, the root, is not counted, as the order service ignores it; a
    /// wildcard's <c>*</c> is a label like any other. The message quotes at most the start of the
    /// value, which can be arbitrarily long.
    /// </summary>
    /// <param name="value">The identifier's value, as the client sent it.</param>
    /// <returns>The refusal's detail, or null.</returns>
    internal static string? DnsIdentifierLengthProblem(string value)
    {
        const int maxName = 253, maxLabel = 63, quoted = 40;
        var name = value.Trim();
        if (name.EndsWith('.'))
            name = name[..^1];
        var shown = name.Length > quoted ? name[..quoted] + "..." : name;

        if (name.Length > maxName)
            return $"DNS identifier '{shown}' is {name.Length} characters long; a DNS name is at most {maxName}.";
        foreach (var label in name.Split('.'))
        {
            if (label.Length == 0)
                return $"DNS identifier '{shown}' has an empty label.";
            if (label.Length > maxLabel)
                return $"DNS identifier '{shown}' has a label of {label.Length} characters; a DNS label is at most {maxLabel}.";
        }
        return null;
    }

    /// <summary>
    /// A 429 <c>rateLimited</c> problem with a <c>Retry-After</c> header: the time until the
    /// account's budget has room again, or the limiter's whole window when it cannot say.
    /// </summary>
    /// <param name="retryAfter">What the limiter says of the wait, or null.</param>
    /// <param name="detail">The fixed detail.</param>
    private ObjectResult RateLimited(TimeSpan? retryAfter, string detail)
    {
        var wait = retryAfter ?? AcmeAccountRateLimiter.Window;
        Response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return AcmeError(429, "urn:ietf:params:acme:error:rateLimited", detail);
    }

    private ObjectResult AcmeError(int status, string type, string detail)
    {
        var error = new AcmeErrorResponse { Type = type, Detail = detail, Status = status };
        return new ObjectResult(error) { StatusCode = status, ContentTypes = { "application/problem+json" } };
    }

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

    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true };
}
