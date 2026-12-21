using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Shared.Errors;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Acme;

/// <summary>
/// ACME account endpoints (RFC 8555 §7.3): registration, account update and deactivation, and key
/// rollover. Open to anonymous callers; each request is a JWS verified by
/// <see cref="AcmeJwsAttribute"/>, so the account key is the credential. Served for the default CA
/// on <c>/api/v1/acme</c> and per CA label, and refused with 503 while the signer is locked.
/// </summary>
[ApiController]
[Route("api/v1/acme")]
[Route("api/v1/acme/{caLabel}")]
[Route("acme/{caLabel}")]
[AllowAnonymous]
[RequireUnlockedSigner]
[NodeRole(ProcessRole.Enrollment)]
public class AcmeAccountController(
    IAcmeAccountService accountService,
    IAcmeJwsService jwsService,
    ModularCADbContext db,
    SystemConfig config,
    IAuditService audit,
    IProtocolAuditService protocolAudit) : ControllerBase
{
    private readonly IAcmeAccountService _accountService = accountService;
    private readonly IAcmeJwsService _jwsService = jwsService;
    private readonly ModularCADbContext _db = db;
    private readonly SystemConfig _config = config;
    private readonly IAuditService _audit = audit;
    private readonly IProtocolAuditService _protocolAudit = protocolAudit;

    /// <summary>
    /// Canonical base URL sourced from
    /// <c>SystemConfig.Https.PublicDomain</c>.
    /// </summary>
    private string GetBaseUrl() => _config.Https.GetPublicHttpsBaseUrl();

    /// <summary>
    /// When the client posted to <c>/acme/{label}/new-account</c>,
    /// echo the label on the <c>Location</c> header so the client stores a kid
    /// that routes subsequent requests through the labeled subtree.
    /// </summary>
    private string LabelPrefix()
    {
        var caLabel = HttpContext.Request.RouteValues["caLabel"] as string;
        return !string.IsNullOrWhiteSpace(caLabel) ? $"/acme/{caLabel}" : "/api/v1/acme";
    }

    /// <summary>
    /// Registers an ACME account for the key that signs the request, or returns the account that
    /// key already has (ACME newAccount, RFC 8555 section 7.3).
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in: the request is a JWS (<c>application/jose+json</c>) signed by the account key
    /// and carrying it as <c>jwk</c>, with a fresh nonce. The payload may hold <c>contact</c>,
    /// <c>termsOfServiceAgreed</c>, <c>onlyReturnExisting</c> and
    /// <c>externalAccountBinding</c>. A new account is bound to the CA the route addresses (the
    /// default CA on <c>/api/v1/acme/new-account</c>) and is used at that CA only; an account
    /// for another CA needs its own key. The answer is the account (<c>id</c>, <c>status</c>,
    /// <c>contact</c>, <c>termsOfServiceAgreed</c>, <c>createdAt</c>) with its URL in
    /// <c>Location</c>: 201 for a new account, written to the ACME audit tab as
    /// <c>AccountRegistered</c>.
    /// </para>
    /// <para>
    /// A key that already has an account gets that account with 200, whether or not
    /// <c>onlyReturnExisting</c> is set, and nothing is created or spent; a deactivated one is
    /// refused (403 <c>unauthorized</c>). At a route whose label names another CA than the one the
    /// account is bound to, the key is refused (403 <c>unauthorized</c>); the label-less route
    /// addresses the account's own CA. An account bound to no CA, which an upgrade can leave, is
    /// bound here to the route's CA, under that CA's binding rule as a new
    /// account would be (<c>AccountBound</c> on the ACME audit tab). With
    /// <c>onlyReturnExisting</c> and no account for the key: 400 <c>accountDoesNotExist</c>.
    /// </para>
    /// <para>
    /// When the instance publishes a Terms of Service URL (ACME Policies), a new account must set
    /// <c>termsOfServiceAgreed</c> (400 <c>malformed</c> otherwise). When ACME Policies or the CA's
    /// own ACME configuration requires an external account binding, the payload must carry one
    /// (RFC 8555 section 7.3.4): a JWS signed with HS256 by an EAB key an administrator created,
    /// <c>kid</c> its key ID, over the account key. 400 <c>externalAccountRequired</c> without
    /// one, 400 <c>malformed</c> for one that cannot be read or covers another key, and 403
    /// <c>unauthorized</c> for an unknown key ID, a key bound to another CA (answered as unknown),
    /// a key that has expired or is already used, and a signature that does not verify; 500
    /// <c>serverInternal</c> when the signer cannot open the key. An EAB key binds one account:
    /// of two requests with the same key, one succeeds and the other is refused as already used,
    /// and creates nothing.
    /// </para>
    /// <para>
    /// 404 <c>malformed</c> when no enabled CA answers the route, and 403 <c>unauthorized</c>,
    /// with the reason, for a CA that does not serve ACME (an SSH CA, one of the system's own CAs,
    /// or ACME not switched on for it). At a CA that is disabled, in a disabled space or beneath a disabled CA, a
    /// registration is refused with 403 <c>unauthorized</c> saying the CA is not issuing, while
    /// <c>onlyReturnExisting</c> still returns an account already registered at that CA and creates
    /// or binds nothing. A JWS that cannot be verified is 400
    /// (<c>badNonce</c>, <c>badSignatureAlgorithm</c>, <c>badPublicKey</c> or <c>malformed</c>),
    /// and another content type 415. Each answer from the JWS check on, refusals included, carries
    /// a fresh <c>Replay-Nonce</c>. 503 in DR
    /// mode, while ACME is switched off for the instance, and while the signer is locked or
    /// unreachable.
    /// </para>
    /// </remarks>
    /// <returns>The account.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("new-account")]
    [AcmeJws(AllowNewAccount = true)]
    [AcmeServedOutOfService(OnlyReturnExisting = true)]
    [ProducesResponseType(typeof(AcmeAccountDto), 200)]
    [ProducesResponseType(typeof(AcmeAccountDto), 201)]
    public async Task<IActionResult> NewAccount()
    {
        var jws = GetJws();
        var payload = string.IsNullOrEmpty(jws.Payload)
            ? new CreateAcmeAccountRequest()
            : JsonSerializer.Deserialize<CreateAcmeAccountRequest>(jws.Payload, JsonOpts)
              ?? new CreateAcmeAccountRequest();

        var baseUrl = GetBaseUrl();
        var labelPrefix = LabelPrefix();

        if (HttpContext.Items[AcmeJwsActionFilter.AddressedCaItem] is not CertificateAuthorityEntity addressedCa)
            return AcmeError(404, "urn:ietf:params:acme:error:malformed", "No enabled CA serves this ACME directory.");
        // A CA out of service answers onlyReturnExisting, a lookup that creates and binds nothing
        // (CaServiceRule); a registration there is refused.
        var outOfService = await CaServiceRule.OutOfServiceAsync(_db, addressedCa);
        if (outOfService && !payload.OnlyReturnExisting)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", CaServiceRule.NotIssuing);
        if (await (outOfService ? AcmeCaPolicy.ServiceRefusalAsync(_db, addressedCa) : AcmeCaPolicy.RefusalAsync(_db, addressedCa)) is { } notServed)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", notServed);

        // Global setting OR the addressed CA's own AcmeRequireEab. The per-CA flag was stored
        // and shown and read by nothing, so an operator who required EAB on one CA and left the
        // global switch off got anonymous account creation anyway.
        var eabRequired = await EabRequiredAsync(addressedCa.Id);

        // Check if account exists AND verify its status before
        // returning the fast path body. Deactivated accounts must be rejected
        // with unauthorized regardless of whether the client asked for
        // onlyReturnExisting.
        if (jws.JwkThumbprint != null)
        {
            var existing = await _accountService.GetByThumbprintAsync(jws.JwkThumbprint);
            if (existing != null)
            {
                // An account registered at this CA is returned as it is: it was registered under
                // this CA's policy, and its key signed this request. One the upgrade left unbound,
                // or one of another CA, still needs a valid, unused binding where this CA requires
                // one; binding the unbound one spends it.
                var boundCaId = await _accountService.GetBoundCaIdAsync(existing.Id);
                if (outOfService && boundCaId != addressedCa.Id)
                    return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", CaServiceRule.NotIssuing);
                Guid? existingEabKeyId = null;
                if (eabRequired && boundCaId != addressedCa.Id)
                {
                    // Pull the stored JWK for the existing account so EAB's
                    // thumbprint check compares against the canonical value,
                    // not whatever raw JWK the caller happens to resend.
                    var storedJwk = jws.Jwk?.GetRawText()
                        ?? await _accountService.GetJwkByIdAsync(existing.Id)
                        ?? "{}";
                    var (eabExistingResult, eabKeyId) = await ValidateExternalAccountBindingAsync(payload, storedJwk, addressedCa);
                    if (eabExistingResult != null)
                        return eabExistingResult;
                    existingEabKeyId = eabKeyId;
                }

                var status = await _accountService.GetStatusByThumbprintAsync(jws.JwkThumbprint);
                if (!string.Equals(status, "Valid", StringComparison.Ordinal))
                {
                    return AcmeError(403, "urn:ietf:params:acme:error:unauthorized",
                        "Account is deactivated.");
                }

                if (boundCaId == null)
                {
                    // Binding spends the EAB key, as creating an account does: claimed first, in
                    // the same transaction as the binding, so of two requests with one key only
                    // one binds (AcmeEabKeyClaim).
                    await using var tx = existingEabKeyId != null ? await _db.Database.BeginTransactionAsync() : null;
                    if (existingEabKeyId is Guid claimKey && !await AcmeEabKeyClaim.TryClaimAsync(_db, claimKey, DateTime.UtcNow))
                        return EabKeyAlreadyUsed();
                    if (await _accountService.BindAsync(existing.Id, addressedCa.Id, addressedCa.Label))
                    {
                        if (existingEabKeyId is Guid usedKey)
                            await AcmeEabKeyClaim.RecordAccountAsync(_db, usedKey, existing.Id);
                        if (tx != null)
                            await tx.CommitAsync();
                        await _protocolAudit.LogAcmeAsync("AccountBound", existing.Id, null,
                            subjectDN: null, certSerial: null, identifiers: null, revocationReason: null,
                            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                            caLabel: addressedCa.Label, certificateAuthorityId: addressedCa.Id, spaceId: addressedCa.SpaceId);
                    }
                }

                Response.Headers["Location"] = $"{baseUrl}{labelPrefix}/account/{existing.Id}";
                return StatusCode(200, existing);
            }
        }

        if (payload.OnlyReturnExisting)
        {
            // Return the same shape whether or not EAB would
            // have been required, so an unauthenticated caller can't use this
            // endpoint as an existence oracle for account keys.
            return AcmeError(400, "urn:ietf:params:acme:error:accountDoesNotExist",
                "Account does not exist and onlyReturnExisting was set.");
        }

        // Only demand agreement to terms this server actually publishes. RFC 8555 §7.3.3 makes
        // the requirement conditional on advertising meta.termsOfService in the directory, and
        // conforming clients set termsOfServiceAgreed only when they saw a URL to agree to.
        // Rejecting unconditionally (as this did) locked every client out of registration with
        // no way to comply.
        var termsUrl = _config.Acme.PublishedTermsOfServiceUrl;
        if (termsUrl != null && !payload.TermsOfServiceAgreed)
        {
            return AcmeError(400, "urn:ietf:params:acme:error:malformed",
                $"Must agree to the terms of service at {termsUrl}.");
        }

        var jwkJson = jws.Jwk?.GetRawText()
            ?? throw new InvalidOperationException("JWK required for new account.");
        var thumbprint = _jwsService.ComputeThumbprint(jwkJson);

        // Validate External Account Binding if required (RFC 8555 section 7.3.4)
        Guid? newEabKeyId = null;
        if (eabRequired)
        {
            var (eabResult, eabKeyId) = await ValidateExternalAccountBindingAsync(payload, jwkJson, addressedCa);
            if (eabResult != null)
                return eabResult;
            newEabKeyId = eabKeyId;
        }

        // The check above read the key as unused, as can a concurrent request presenting the same
        // key. The key used to be marked used after the account was created, unconditionally and
        // best-effort, so both requests got an account. It is claimed first now, in the same
        // transaction as the account, and the request that loses the claim creates nothing.
        AcmeAccountDto account;
        await using (var tx = newEabKeyId != null ? await _db.Database.BeginTransactionAsync() : null)
        {
            if (newEabKeyId is Guid claimKey && !await AcmeEabKeyClaim.TryClaimAsync(_db, claimKey, DateTime.UtcNow))
                return EabKeyAlreadyUsed();

            // Persist the CA label the account was created under.
            var caLabel = HttpContext.Request.RouteValues["caLabel"] as string;
            account = await _accountService.CreateAsync(jwkJson, thumbprint, payload.Contact, payload.TermsOfServiceAgreed, addressedCa.Id, caLabel);

            if (newEabKeyId is Guid usedKey)
                await AcmeEabKeyClaim.RecordAccountAsync(_db, usedKey, account.Id);
            if (tx != null)
                await tx.CommitAsync();
        }

        // Surface account registration on the ACME audit tab so operators can see new
        // enrollments, not just issuance/revocation.
        await _protocolAudit.LogAcmeAsync("AccountRegistered", account.Id, null,
            subjectDN: null, certSerial: null, identifiers: null, revocationReason: null,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            caLabel: addressedCa.Label, certificateAuthorityId: addressedCa.Id, spaceId: addressedCa.SpaceId);

        var accountUrl = $"{baseUrl}{labelPrefix}/account/{account.Id}";
        Response.Headers["Location"] = accountUrl;
        return StatusCode(201, account);
    }

    /// <summary>
    /// Reads, updates or deactivates an ACME account (ACME account update and deactivation, RFC
    /// 8555 sections 7.3.2 and 7.3.6).
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in: the request is a JWS signed with the account's own key, identified by its
    /// account URL as <c>kid</c>, and it must be the account in the path (403 <c>unauthorized</c>
    /// otherwise). An empty payload (POST-as-GET) reads the account; it is answered in every
    /// instance mode. A payload with <c>status</c> set to <c>deactivated</c> deactivates it; any other
    /// payload replaces its <c>contact</c> list when it carries one. Each answers 200 with the
    /// account (<c>id</c>,
    /// <c>status</c>, <c>contact</c>, <c>termsOfServiceAgreed</c>, <c>createdAt</c>).
    /// </para>
    /// <para>
    /// A deactivation is final: every later request signed by the key is refused, the account's
    /// pending and ready orders become invalid with their pending authorizations and challenges,
    /// and its certificates are not revoked. It is written to the audit log
    /// (<c>AcmeAccountDeactivated</c>) and to the ACME audit tab (<c>AccountDeactivated</c>), under
    /// the CA the account is bound to. Of two deactivations at once, the second is refused as a
    /// request from a deactivated account (403 <c>unauthorized</c>). A change of contact is
    /// written to the ACME audit tab as <c>AccountUpdated</c>, without the addresses.
    /// </para>
    /// <para>
    /// 400 <c>malformed</c> for a payload that cannot be read and for a <c>kid</c> that names no
    /// account. A request from a deactivated account, or one bound to another CA than the route
    /// names, is 403 <c>unauthorized</c>; a JWS that cannot be verified is 400, and another
    /// content type 415. A change (not a read) is refused with 503 in DR mode; 503 also while ACME
    /// is switched off for the instance, and while the signer is locked or unreachable.
    /// </para>
    /// </remarks>
    /// <param name="id">The account's id, the last segment of its account URL.</param>
    /// <returns>The account as it now is.</returns>
    // An empty payload (POST-as-GET) reads the account and is answered in every mode. A change
    // to the account asks the gate itself.
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact, AnsweredByAction = true)]
    [HttpPost("account/{id:guid}")]
    [AcmeServedOutOfService]
    [AcmeJws]
    [ProducesResponseType(typeof(AcmeAccountDto), 200)]
    public async Task<IActionResult> UpdateAccount(Guid id)
    {
        var jws = GetJws();
        if (jws.AccountId != id)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", "Account ID mismatch.");

        // POST-as-GET (empty payload) = retrieve
        if (string.IsNullOrEmpty(jws.Payload))
        {
            var account = await _accountService.GetByIdAsync(id);
            if (account == null)
                return NotFound();
            return Ok(account);
        }

        if (await ModularCA.Auth.Authorization.ModeGateFilter.RequireAsync(
                HttpContext, ModularCA.Shared.Modes.ModeOperation.Fact, "Changing an ACME account") is { } modeRefusal)
            return modeRefusal;

        var request = JsonSerializer.Deserialize<UpdateAcmeAccountRequest>(jws.Payload, JsonOpts);
        if (request == null)
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Invalid request body.");

        // Deactivation
        if (request.Status == "deactivated")
        {
            // Of two deactivations at once only one changes the account; the other is answered
            // as a request signed by a deactivated account is, and writes no audit row.
            var deactivated = await _accountService.DeactivateAsync(id);
            if (deactivated == null)
                return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", AcmeJwsActionFilter.AccountNotValid);

            // RFC 8555 §7.3.6 account deactivation is an
            // auth-impacting event — a deactivated account can no longer request certs,
            // and an attacker who deactivates a victim's account causes silent DoS.
            // Capture the account key thumbprint, CA label, and source IP so responders
            // can correlate the deactivation with later new-account attempts reusing the
            // same key material.
            var ca = HttpContext.Items[AcmeJwsActionFilter.AddressedCaItem] as CertificateAuthorityEntity;
            await _audit.LogAsync(
                AuditActionType.AcmeAccountDeactivated,
                actorUserId: null,
                actorUsername: "acme-client",
                targetEntityType: "AcmeAccount",
                targetEntityId: id.ToString(),
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                details: new
                {
                    AccountId = id,
                    JwkThumbprint = jws.JwkThumbprint,
                    CaLabel = ca?.Label,
                    Status = deactivated.Status,
                },
                certificateAuthorityId: ca?.Id,
                spaceId: ca?.SpaceId);

            // The ACME tab showed an account being registered and never its end, so a reader of
            // that tab alone saw an account that simply stopped ordering.
            await _protocolAudit.LogAcmeAsync("AccountDeactivated", id, null,
                subjectDN: null, certSerial: null, identifiers: null, revocationReason: null,
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                caLabel: ca?.Label, certificateAuthorityId: ca?.Id, spaceId: ca?.SpaceId);

            return Ok(deactivated);
        }

        var updated = await _accountService.UpdateAsync(id, request);

        // A change of contact is where expiry and problem notices go from now on. It left no
        // trace; the addresses themselves are not copied into the audit row.
        var addressed = HttpContext.Items[AcmeJwsActionFilter.AddressedCaItem] as CertificateAuthorityEntity;
        await _protocolAudit.LogAcmeAsync("AccountUpdated", id, null,
            subjectDN: null, certSerial: null, identifiers: null, revocationReason: null,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            caLabel: addressed?.Label, certificateAuthorityId: addressed?.Id, spaceId: addressed?.SpaceId);
        return Ok(updated);
    }

    /// <summary>
    /// Replaces an ACME account's key with a new one (ACME keyChange, RFC 8555 section 7.3.5).
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in: the outer JWS is signed with the account's current key, identified by its
    /// account URL as <c>kid</c>. Its payload is an inner JWS signed with the new key, which its
    /// protected header carries as <c>jwk</c> (not <c>kid</c>), with <c>url</c> the URL this
    /// request is posted to. The inner payload carries <c>account</c>, the account URL, and
    /// <c>oldKey</c>, the current key; a <c>newKey</c> member is optional and must match the
    /// header's key. Answers 200 with no body; from then on only the new key signs for the account.
    /// </para>
    /// <para>
    /// 400 <c>malformed</c> when the inner JWS or its payload is missing a member, cannot be read,
    /// or names another URL or account, and when the new key is the current one; 400
    /// <c>badPublicKey</c> for a new key that is not a valid JWK of a supported type in canonical
    /// form. 403 <c>unauthorized</c> when <c>oldKey</c> is not the account's current key, and when
    /// the inner signature does not verify with the new key. 409 when the new key already belongs
    /// to another account, with
    /// that account's URL in <c>Location</c>, including when another request took the key a
    /// moment before.
    /// </para>
    /// <para>
    /// A rollover is written to the audit log (<c>AcmeAccountKeyChanged</c>, with the old and new
    /// key thumbprints) and to the ACME audit tab (<c>AccountKeyChanged</c>); one refused for a
    /// reason above is a failed <c>KeyChangeRefused</c> row on the ACME audit tab with the reason the client was
    /// given. A request from a deactivated account is 403 <c>unauthorized</c>; an outer JWS that
    /// cannot be verified is 400, and another content type 415. 503 in DR mode, while ACME is
    /// switched off for the instance, and while the signer is locked or unreachable.
    /// </para>
    /// </remarks>
    /// <returns>An empty 200 when the key is replaced.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("key-change")]
    [AcmeServedOutOfService]
    [AcmeJws]
    public async Task<IActionResult> KeyChange()
    {
        var jws = GetJws();
        var trace = new KeyChangeTrace();
        var result = await KeyChangeCoreAsync(jws, trace);
        if (jws.AccountId is not Guid accountId)
            return result;

        var ca = HttpContext.Items[AcmeJwsActionFilter.AddressedCaItem] as CertificateAuthorityEntity;
        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        if (result is ObjectResult { Value: AcmeErrorResponse refusal })
        {
            await _protocolAudit.LogAcmeAsync("KeyChangeRefused", accountId, null,
                subjectDN: null, certSerial: null, identifiers: null, revocationReason: null,
                sourceIp: sourceIp, success: false, errorMessage: refusal.Detail,
                caLabel: ca?.Label, certificateAuthorityId: ca?.Id, spaceId: ca?.SpaceId);
            return result;
        }

        await _audit.LogAsync(
            AuditActionType.AcmeAccountKeyChanged,
            actorUserId: null,
            actorUsername: "acme-client",
            targetEntityType: "AcmeAccount",
            targetEntityId: accountId.ToString(),
            sourceIp: sourceIp,
            details: new
            {
                AccountId = accountId,
                OldJwkThumbprint = trace.OldThumbprint,
                NewJwkThumbprint = trace.NewThumbprint,
                CaLabel = ca?.Label,
            },
            certificateAuthorityId: ca?.Id,
            spaceId: ca?.SpaceId);
        await _protocolAudit.LogAcmeAsync("AccountKeyChanged", accountId, null,
            subjectDN: null, certSerial: null, identifiers: null, revocationReason: null,
            sourceIp: sourceIp,
            caLabel: ca?.Label, certificateAuthorityId: ca?.Id, spaceId: ca?.SpaceId);
        return result;
    }

    /// <summary>The key thumbprints of a rollover that was carried out, for its audit entry.</summary>
    private sealed class KeyChangeTrace
    {
        /// <summary>Thumbprint of the key the account had.</summary>
        public string? OldThumbprint { get; set; }

        /// <summary>Thumbprint of the key the account has now.</summary>
        public string? NewThumbprint { get; set; }
    }

    /// <summary>
    /// Checks a key rollover request and carries it out. Every refusal is returned as an
    /// <see cref="AcmeErrorResponse"/>, which <see cref="KeyChange"/> audits.
    /// </summary>
    /// <param name="jws">The outer JWS, already verified against the account's current key.</param>
    /// <param name="trace">Filled with the thumbprints when the rollover is carried out.</param>
    private async Task<IActionResult> KeyChangeCoreAsync(AcmeJwsPayload jws, KeyChangeTrace trace)
    {
        if (jws.AccountId == null)
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Account not identified.");

        if (string.IsNullOrEmpty(jws.Payload))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Key change requires inner JWS payload.");

        // The payload is an inner JWS containing the new key
        JsonElement innerJws;
        try
        {
            innerJws = JsonSerializer.Deserialize<JsonElement>(jws.Payload);
        }
        catch
        {
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Key change payload is not valid JSON.");
        }

        if (!innerJws.TryGetProperty("protected", out var innerProtectedProp) ||
            !innerJws.TryGetProperty("payload", out var innerPayloadProp))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Key change payload must be a valid inner JWS with protected and payload fields.");

        // Verify inner JWS signature field is present
        if (!innerJws.TryGetProperty("signature", out var innerSignatureProp) ||
            string.IsNullOrEmpty(innerSignatureProp.GetString()))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Key change inner JWS must contain a signature field.");

        var innerProtectedB64 = innerProtectedProp.GetString()!;
        var innerPayloadB64 = innerPayloadProp.GetString()!;
        var innerSignatureB64 = innerSignatureProp.GetString()!;

        // Derive expected url from SystemConfig, not the
        // proxy-rewritable request Host header.
        var basePublic = GetBaseUrl();
        if (string.IsNullOrEmpty(basePublic))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed",
                "Server misconfigured: Https.PublicDomain is not set.");

        // Verify inner JWS header and payload fully. RFC 8555
        // §7.3.5 requires inner `url` match the canonical URL, inner `jwk` field
        // to be set to the new key, and the inner payload to include
        // `{ account, oldKey }`. We additionally reject a no-op rollover where
        // the new key equals the current key.
        JsonElement innerHeader;
        try
        {
            var innerHeaderJson = System.Text.Encoding.UTF8.GetString(Base64UrlDecode(innerProtectedB64));
            innerHeader = JsonSerializer.Deserialize<JsonElement>(innerHeaderJson);
        }
        catch (FormatException)
        {
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS protected header is not valid base64url-encoded JSON.");
        }
        catch (JsonException)
        {
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS protected header is not valid JSON.");
        }

        if (!innerHeader.TryGetProperty("url", out var innerUrlProp) ||
            string.IsNullOrEmpty(innerUrlProp.GetString()))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS protected header must contain a url field.");

        var requestUrl = $"{basePublic}{Request.Path}";
        if (innerUrlProp.GetString() != requestUrl)
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS url does not match the request URL.");

        // Inner JWS must carry the new key as `jwk`, not `kid`.
        if (!innerHeader.TryGetProperty("jwk", out var innerHeaderJwkProp) ||
            innerHeaderJwkProp.ValueKind != JsonValueKind.Object)
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS protected header must contain a jwk field.");
        if (innerHeader.TryGetProperty("kid", out _))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS protected header must not contain a kid field.");

        string innerPayloadJson;
        JsonElement innerPayload;
        try
        {
            innerPayloadJson = System.Text.Encoding.UTF8.GetString(Base64UrlDecode(innerPayloadB64));
            innerPayload = JsonSerializer.Deserialize<JsonElement>(innerPayloadJson);
        }
        catch
        {
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS payload is not valid.");
        }

        // Require `account` to match outer account URL.
        if (!innerPayload.TryGetProperty("account", out var innerAccountProp) ||
            string.IsNullOrEmpty(innerAccountProp.GetString()))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS payload must contain account.");

        var labelPrefix = LabelPrefix();
        var outerAccountUrl = $"{basePublic}{labelPrefix}/account/{jws.AccountId.Value}";
        var altAccountUrl = $"{basePublic}/api/v1/acme/account/{jws.AccountId.Value}";
        var claimedAccount = innerAccountProp.GetString()!;
        if (!string.Equals(claimedAccount, outerAccountUrl, StringComparison.Ordinal) &&
            !string.Equals(claimedAccount, altAccountUrl, StringComparison.Ordinal))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS payload account does not match outer account URL.");

        // Require oldKey in payload — it must canonicalize to the current
        // account JWK (RFC 8555 §7.3.5).
        if (!innerPayload.TryGetProperty("oldKey", out var oldKeyProp) ||
            oldKeyProp.ValueKind != JsonValueKind.Object)
            return AcmeError(400, "urn:ietf:params:acme:error:malformed", "Inner JWS payload must contain oldKey.");

        // The new key is the inner header's jwk (RFC 8555 §7.3.5): the keyChange object has only
        // "account" and "oldKey". A "newKey" member was required here, which no standard client
        // sends, so every real key rollover was refused. One that is sent is still held to the
        // header's key, so a client written against the old behaviour keeps working.
        // The new key is held to the canonical form a new account's key is; a key that is not in
        // it is refused as badPublicKey rather than escaping as a server error.
        var newJwkJson = innerHeaderJwkProp.GetRawText();
        string payloadNewKeyThumbprint;
        try
        {
            payloadNewKeyThumbprint = _jwsService.ComputeThumbprint(newJwkJson);
        }
        catch (InvalidOperationException ex)
        {
            return AcmeError(400, "urn:ietf:params:acme:error:badPublicKey",
                ex.Message.StartsWith("badPublicKey: ", StringComparison.Ordinal) ? ex.Message["badPublicKey: ".Length..] : "The new key is not a valid JWK.");
        }
        if (innerPayload.TryGetProperty("newKey", out var newKeyProp))
        {
            if (newKeyProp.ValueKind != JsonValueKind.Object ||
                !string.Equals(ThumbprintOrNull(newKeyProp.GetRawText(), stored: false), payloadNewKeyThumbprint, StringComparison.Ordinal))
                return AcmeError(400, "urn:ietf:params:acme:error:malformed",
                    "Inner JWS protected header jwk does not match payload newKey.");
        }

        // Fetch current account JWK to compare thumbprints. Both are read as stored, so an account
        // registered before keys were held to their canonical form can still roll over.
        var currentJwkJson = await _accountService.GetJwkByIdAsync(jws.AccountId.Value)
            ?? throw new InvalidOperationException("Account JWK not found.");
        var currentThumbprint = _jwsService.ComputeStoredThumbprint(currentJwkJson);
        var claimedOldThumbprint = ThumbprintOrNull(oldKeyProp.GetRawText(), stored: true);
        if (!string.Equals(currentThumbprint, claimedOldThumbprint, StringComparison.Ordinal))
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized",
                "oldKey in inner JWS payload does not match the account's current key.");

        // Reject no-op rollover.
        if (string.Equals(currentThumbprint, payloadNewKeyThumbprint, StringComparison.Ordinal))
            return AcmeError(400, "urn:ietf:params:acme:error:malformed",
                "New key is identical to the current account key.");

        // Verify inner JWS signature using the new key
        try
        {
            _jwsService.VerifySignature(innerProtectedB64, innerPayloadB64, innerSignatureB64, newJwkJson);
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", "Inner JWS signature verification failed.");
        }

        try
        {
            await _accountService.KeyChangeAsync(jws.AccountId.Value, newJwkJson, payloadNewKeyThumbprint);
        }
        catch (AcmeAccountKeyConflictException conflict)
        {
            // RFC 8555 §7.3.5: 409 with the URL of the account the key belongs to.
            var holderCa = await _accountService.GetBoundCaAsync(conflict.ExistingAccountId);
            Response.Headers["Location"] = $"{basePublic}{AcmeCaPolicy.PathPrefix(holderCa?.Label)}/account/{conflict.ExistingAccountId}";
            return AcmeError(409, "urn:ietf:params:acme:error:malformed",
                "The new key is already in use by another account.");
        }
        trace.OldThumbprint = currentThumbprint;
        trace.NewThumbprint = payloadNewKeyThumbprint;
        return Ok();
    }

    /// <summary>
    /// The thumbprint of a JWK a key-change payload carries, or null when it is not a key the
    /// thumbprint can be taken of, so a malformed member reads as a mismatch rather than an
    /// error. <paramref name="stored"/> reads it as an account key already stored
    /// (<see cref="IAcmeJwsService.ComputeStoredThumbprint"/>).
    /// </summary>
    private string? ThumbprintOrNull(string jwkJson, bool stored)
    {
        try
        {
            return stored ? _jwsService.ComputeStoredThumbprint(jwkJson) : _jwsService.ComputeThumbprint(jwkJson);
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>
    /// Validates the externalAccountBinding JWS per RFC 8555 section 7.3.4.
    /// Returns the refusal if validation fails, or no refusal and the id of the EAB key row if the
    /// binding is valid. The key was unused when read; spending it is
    /// <see cref="AcmeEabKeyClaim.TryClaimAsync"/>, which a concurrent request may win. A key
    /// bound to another CA than <paramref name="ca"/> is refused exactly as a key ID that does
    /// not exist is (<see cref="AcmeCaPolicy.EabKeyAccepted"/>). The HMAC key is opened by the
    /// signer (<see cref="AcmeEabKeyMaterial.OpenAsync"/>) and zeroed after the MAC; a key the
    /// signer will not open is answered <c>serverInternal</c>.
    /// </summary>
    /// <param name="payload">The new-account payload carrying the binding.</param>
    /// <param name="accountJwkJson">The account key the binding must contain.</param>
    /// <param name="ca">The CA the request addresses, which a bound key must be bound to.</param>
    private async Task<(IActionResult? Refusal, Guid? EabKeyId)> ValidateExternalAccountBindingAsync(CreateAcmeAccountRequest payload, string accountJwkJson, CertificateAuthorityEntity ca)
    {
        if (!payload.ExternalAccountBinding.HasValue ||
            payload.ExternalAccountBinding.Value.ValueKind == JsonValueKind.Null)
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:externalAccountRequired",
                "This server requires external account binding for new accounts.");
        }

        var eab = payload.ExternalAccountBinding.Value;

        // The shape of the binding is checked in full, every member and every base64url part,
        // before any key is looked up or opened, so a malformed request costs no unwrap and no
        // signer audit row, and none of it ends as a server error.
        // The EAB is a JWS with { "protected", "payload", "signature" }
        if (eab.ValueKind != JsonValueKind.Object ||
            !eab.TryGetProperty("protected", out var eabProtectedProp) ||
            !eab.TryGetProperty("payload", out var eabPayloadProp) ||
            !eab.TryGetProperty("signature", out var eabSignatureProp))
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding must be a JWS with protected, payload, and signature fields.");
        }

        if (eabProtectedProp.ValueKind != JsonValueKind.String || eabPayloadProp.ValueKind != JsonValueKind.String
            || eabSignatureProp.ValueKind != JsonValueKind.String)
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding JWS fields must be strings.");
        }

        var eabProtectedB64 = eabProtectedProp.GetString();
        var eabPayloadB64 = eabPayloadProp.GetString();
        var eabSignatureB64 = eabSignatureProp.GetString();

        if (string.IsNullOrEmpty(eabProtectedB64) || string.IsNullOrEmpty(eabPayloadB64) || string.IsNullOrEmpty(eabSignatureB64))
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding JWS fields must not be empty.");
        }

        byte[] actualSignature;
        try
        {
            actualSignature = Base64UrlDecode(eabSignatureB64);
        }
        catch (FormatException)
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding signature is not valid base64url.");
        }

        // Decode the protected header to get the key ID and algorithm
        JsonElement eabHeader;
        try
        {
            var headerJson = System.Text.Encoding.UTF8.GetString(Base64UrlDecode(eabProtectedB64));
            eabHeader = JsonSerializer.Deserialize<JsonElement>(headerJson);
        }
        catch
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding protected header is not valid base64url-encoded JSON.");
        }

        if (eabHeader.ValueKind != JsonValueKind.Object)
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding protected header must be a JSON object.");
        }

        if (!eabHeader.TryGetProperty("kid", out var kidProp) || kidProp.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(kidProp.GetString()))
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding protected header must contain a 'kid' field.");
        }

        if (!eabHeader.TryGetProperty("alg", out var algProp) || algProp.ValueKind != JsonValueKind.String || algProp.GetString() != "HS256")
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding must use HS256 algorithm.");
        }

        var keyId = kidProp.GetString()!;

        // Look up the EAB key in the database
        var eabKey = await _db.AcmeEabKeys.FirstOrDefaultAsync(k => k.KeyId == keyId);
        if (eabKey == null || !AcmeCaPolicy.EabKeyAccepted(eabKey, ca.Id))
        {
            return EabRefusal(403, "urn:ietf:params:acme:error:unauthorized",
                "Unknown external account binding key ID.");
        }

        if (eabKey.IsUsed)
        {
            return EabRefusal(403, "urn:ietf:params:acme:error:unauthorized",
                "External account binding key has already been used.");
        }

        if (eabKey.ExpiresAt.HasValue && eabKey.ExpiresAt.Value < DateTime.UtcNow)
        {
            return EabRefusal(403, "urn:ietf:params:acme:error:unauthorized",
                "External account binding key has expired.");
        }

        // Compare RFC 7638 JWK thumbprints rather than
        // raw JSON text. The previous byte-equality check was brittle against
        // whitespace and property ordering and also could accept non-canonical
        // JWK forms if both sides happened to match verbatim.
        try
        {
            var innerPayloadJson = System.Text.Encoding.UTF8.GetString(Base64UrlDecode(eabPayloadB64));
            // The payload of the EAB JWS should be the account key (JWK)
            var innerPayloadJwkRaw = JsonSerializer.Deserialize<JsonElement>(innerPayloadJson).GetRawText();

            var innerThumbprint = _jwsService.ComputeThumbprint(innerPayloadJwkRaw);
            var accountThumbprint = _jwsService.ComputeThumbprint(accountJwkJson);

            if (!string.Equals(innerThumbprint, accountThumbprint, StringComparison.Ordinal))
            {
                return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                    "externalAccountBinding payload must contain the account public key.");
            }
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding payload JWK is not valid.");
        }
        catch
        {
            return EabRefusal(400, "urn:ietf:params:acme:error:malformed",
                "externalAccountBinding payload is not valid.");
        }

        // Verify the HMAC-SHA256 signature
        byte[]? hmacKeyBytes;
        try
        {
            hmacKeyBytes = await AcmeEabKeyMaterial.OpenAsync(
                HttpContext.RequestServices?.GetService(typeof(ModularCA.Shared.Signing.ISigningService)) as ModularCA.Shared.Signing.ISigningService,
                eabKey, ca.SpaceId, HttpContext.RequestAborted);
        }
        catch (Exception ex) when (ex is ModularCA.Shared.Signing.SigningRefusedException or FormatException)
        {
            return EabRefusal(500, "urn:ietf:params:acme:error:serverInternal",
                "The external account binding key could not be read. Ask the administrator for a new key.");
        }
        if (hmacKeyBytes == null)
        {
            return EabRefusal(403, "urn:ietf:params:acme:error:unauthorized",
                "External account binding key has already been used.");
        }

        bool matches;
        try
        {
            var signingInput = System.Text.Encoding.ASCII.GetBytes($"{eabProtectedB64}.{eabPayloadB64}");
            var expectedSignature = HMACSHA256.HashData(hmacKeyBytes, signingInput);
            matches = CryptographicOperations.FixedTimeEquals(expectedSignature, actualSignature);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hmacKeyBytes);
        }

        if (!matches)
        {
            return EabRefusal(403, "urn:ietf:params:acme:error:unauthorized",
                "External account binding signature verification failed.");
        }

        return (null, eabKey.Id); // Validation passed
    }

    /// <summary>A refusal from <see cref="ValidateExternalAccountBindingAsync"/>: the problem document and no key.</summary>
    private (IActionResult? Refusal, Guid? EabKeyId) EabRefusal(int status, string type, string detail)
        => (AcmeError(status, type, detail), null);

    /// <summary>
    /// The refusal of a request whose EAB key was spent between its validation and its claim, by a
    /// concurrent request presenting the same key; the same answer as for a key already used.
    /// </summary>
    private ObjectResult EabKeyAlreadyUsed()
        => AcmeError(403, "urn:ietf:params:acme:error:unauthorized", "External account binding key has already been used.");

    private AcmeJwsPayload GetJws() =>
        HttpContext.Items["AcmeJws"] as AcmeJwsPayload
        ?? throw new InvalidOperationException("JWS not parsed.");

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

    /// <summary>
    /// Whether external account binding is required for accounts under CA <paramref name="caId"/>,
    /// the CA the request addresses as <see cref="ICaResolverService.ResolveCaEntityAsync"/>
    /// resolves it, so the policy checked is that of the CA that issues. The rule itself is
    /// <see cref="AcmeCaPolicy.EabRequiredAsync"/>, which <c>GET /api/v1/user/acme</c> reports
    /// from as well.
    /// </summary>
    private Task<bool> EabRequiredAsync(Guid caId)
        => AcmeCaPolicy.EabRequiredAsync(_db, _config.Acme.ExternalAccountRequired, caId);
}
