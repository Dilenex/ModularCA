using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.Enrollment;

/// <summary>
/// The one implementation of the shared enrollment middle; see <see cref="IEnrollmentPipeline"/>.
/// </summary>
/// <remarks>
/// <para>
/// The order of the steps is the contract, not an implementation detail: the CA is resolved before
/// anything is decided about it, the protocol's enablement is checked before the caller is
/// authorized, the caller is authorized before any profile is read, and the names are validated
/// before a row exists. Each step reuses the service that already owns it —
/// <see cref="ICaResolverService"/>, <see cref="IEnrollmentAuthorizationService"/>,
/// <see cref="RequestProfileValidationService"/>, <see cref="IProfileResolutionService"/>,
/// <see cref="ICertificateIssuanceService"/> — so this is a sequence, not a reimplementation.
/// </para>
/// <para>
/// The CA lookup and the protocol-enablement check are made here as well as inside
/// <see cref="IEnrollmentAuthorizationService"/>, which makes them too. That is deliberate: the
/// pipeline must be able to tell a missing CA from a disabled protocol from an unauthorized
/// caller, and a boolean-and-a-sentence cannot say which it was without reading the sentence. The
/// refusal text is the same text the authorization service would have produced, so nothing a
/// client sees changes.
/// </para>
/// </remarks>
public class EnrollmentPipeline : IEnrollmentPipeline
{
    private readonly ModularCADbContext _db;
    private readonly ICaResolverService _caResolver;
    private readonly IEnrollmentAuthorizationService _enrollmentAuth;
    private readonly RequestProfileValidationService _requestProfileValidation;
    private readonly IProfileResolutionService _profileResolution;
    private readonly ICertificateIssuanceService _issuance;
    private readonly INotificationService _notifications;
    private readonly ILogger<EnrollmentPipeline> _logger;
    private readonly IAuditService? _audit;

    /// <summary>
    /// Constructs the pipeline over the services that own each step. With <paramref name="audit"/>,
    /// a key refused as compromised before issuance is audited as issuance audits it.
    /// </summary>
    public EnrollmentPipeline(
        ModularCADbContext db,
        ICaResolverService caResolver,
        IEnrollmentAuthorizationService enrollmentAuth,
        RequestProfileValidationService requestProfileValidation,
        IProfileResolutionService profileResolution,
        ICertificateIssuanceService issuance,
        INotificationService notifications,
        ILogger<EnrollmentPipeline> logger,
        IAuditService? audit = null)
    {
        _audit = audit;
        _db = db;
        _caResolver = caResolver;
        _enrollmentAuth = enrollmentAuth;
        _requestProfileValidation = requestProfileValidation;
        _profileResolution = profileResolution;
        _issuance = issuance;
        _notifications = notifications;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<EnrollmentOutcome> SubmitAsync(
        EnrollmentSubmission submission, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(submission);
        var protocol = submission.Protocol.ToUpperInvariant();
        var resolved = submission.ResolvedContext;

        // 1. The CA the request addresses. Everything below is decided about this CA and no other.
        //    A protocol whose wire format chooses the CA - MSAE, through the template a client
        //    named - has resolved it already and supplies it; see
        //    EnrollmentSubmission.ResolvedContext.
        var ca = resolved?.Ca ?? await _caResolver.ResolveCaEntityAsync(submission.CaLabel);
        if (ca == null)
        {
            return await RefuseAsync(submission, submission.Request, null, EnrollmentRefusalReason.CaNotFound,
                submission.CaLabel != null
                    ? $"CA '{submission.CaLabel}' not found or disabled."
                    : "No enabled Certificate Authority found.");
        }

        // 2. Is this protocol offered here at all.
        var protocolConfig = await _db.CaProtocolConfigs
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CaId == ca.Id && c.Protocol == protocol, cancellationToken);
        if (protocolConfig == null || !protocolConfig.IsEnabled)
        {
            return await RefuseAsync(submission, submission.Request, ca, EnrollmentRefusalReason.ProtocolDisabledOnCa,
                $"{protocol} is not enabled for CA '{ca.Label}'.");
        }

        // 3. May this caller enroll here. The protocol has already proven who they are. The CA
        //    asked about is the one that will issue, which for a protocol that resolved its own is
        //    not necessarily the label in the route.
        var (allowed, authError) = await _enrollmentAuth.ValidateAsync(
            protocol, resolved != null ? ca.Label : submission.CaLabel, submission.Request.CsrPem,
            submission.Caller.ClientCertificate, submission.Caller.IsVerified, submission.Caller.Username);
        if (!allowed)
        {
            return await RefuseAsync(submission, submission.Request, ca, EnrollmentRefusalReason.CallerNotAuthorized,
                authError ?? "Enrollment not authorized");
        }

        // 4. The protocol's own check, in the place it already ran it, and what it settled: the
        //    names the request will carry, and the renewal it proved.
        var request = submission.Request;
        var renewal = submission.Renewal;
        if (submission.AfterAuthorization != null)
        {
            var settled = await submission.AfterAuthorization(new EnrollmentAuthorizedRequest(request, renewal));
            request = settled.Request;
            renewal = settled.Renewal;
        }
        if (renewal != null && await _db.Certificates.AsNoTracking()
                .AnyAsync(c => c.CertificateId == renewal.RenewedCertificateId && c.RetiredAt != null, cancellationToken))
        {
            return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.CertificateRetired,
                $"Certificate {renewal.SerialNumber ?? renewal.RenewedCertificateId.ToString()} was retired and is not renewed; enroll a new certificate.");
        }
        // Read again here, not only where the protocol proved the renewal: a certificate revoked or
        // put on hold since is not renewed.
        if (renewal != null && await _db.Certificates.AsNoTracking()
                .AnyAsync(c => c.CertificateId == renewal.RenewedCertificateId && c.Revoked, cancellationToken))
        {
            return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.CertificateRevoked,
                $"Certificate {renewal.SerialNumber ?? renewal.RenewedCertificateId.ToString()} is revoked or on hold and is not renewed.");
        }

        // A key revoked as compromised under any CA of the instance is refused before a row is
        // written; only an authorized caller that proved possession of the key gets this far, so
        // it is no oracle for anyone else. Issuance checks again, for a revocation made in between.
        if (await CompromisedKeyOfAsync(request, ca, protocol, submission.Caller.Username, cancellationToken))
        {
            return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.KeyCompromised,
                "The request's key was revoked as compromised under a certificate of this instance.",
                clientMessage: CompromisedKeyGuard.RefusalMessage);
        }

        // 5. The effective profiles: the CA's protocol configuration chooses them, or the protocol
        //    supplied them along with the CA; the request profile bounds the certificate profile,
        //    and one it does not allow is refused.
        var (context, signingProfile, certProfile, profileFailure, notAllowed) = await ResolveProfilesAsync(submission, protocol, cancellationToken);
        if (profileFailure != null)
            return profileFailure;
        // A protocol set to a certificate profile its request profile does not allow is refused
        // here, before any row is written: nothing else is chosen in its place.
        if (notAllowed != null)
            return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.IssuanceRefusedByProfile,
                await PairRefusalSentenceAsync(submission, protocol, notAllowed, cancellationToken),
                clientMessage: CertProfileNotAllowedClientMessage(protocol));

        // A profile the system keeps for its own certificates is refused before any row is
        // written, whatever chose it: a configuration or template saved before the profile became
        // one, or a profile the client asked for. Issuance refuses it too, as the backstop.
        if (await InfrastructureCertProfiles.RequestRefusalAsync(_db, certProfile.Id, cancellationToken) is string serviceProfile)
            return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.IssuanceRefusedByProfile, serviceProfile,
                clientMessage: ConfigurationRefusedClientMessage(protocol));

        // Under no request profile nothing holds the request for an approver, so a certificate
        // profile that a request profile requiring approval designates is refused before any row
        // is written, rather than issued unattended or left waiting.
        if (context.RequestProfileId == null
            && await new RequestProfileEnforcement(_db, _profileResolution).UnattendedIssuanceNeedsApprovalAsync(null, certProfile.Id, cancellationToken, caId: ca.Id))
        {
            return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.IssuanceRefusedByProfile,
                $"The certificate profile '{certProfile.Name}' is one a request profile that requires approval uses, and {protocol} names no request profile on this CA, so nothing would hold the request for an approver. Name a request profile for {protocol} on the CA.",
                clientMessage: ConfigurationRefusedClientMessage(protocol));
        }

        // 6. The names, against the request profile. A fixed value in the profile can rewrite the
        //    subject, which is why the row below is written from the result and not from the CSR.
        var subject = request.Subject ?? string.Empty;

        // See EnrollmentSubmission.CommonNameIfProfileRequiresOne.
        if (context.RequestProfileId != null
            && !string.IsNullOrEmpty(submission.CommonNameIfProfileRequiresOne)
            && !RequestProfileValidationService.ParseSubjectDn(subject).ContainsKey("CN")
            && await _requestProfileValidation.RequiresSubjectFieldAsync(context.RequestProfileId.Value, "CN"))
        {
            var commonName = $"CN={SubjectDnText.EscapeValue(submission.CommonNameIfProfileRequiresOne)}";
            subject = string.IsNullOrWhiteSpace(subject) ? commonName : $"{commonName}, {subject}";
        }

        // Every component within the limits the certificate will be held to, before the name
        // reaches the ASN.1 library. Since BouncyCastle 2.7.0 an over-long common name is refused
        // when the name is constructed, deep inside issuance, where the exception is a server
        // error rather than something a client can act on. Checked here, it is a refusal like any
        // other, and every protocol inherits it.
        if (!string.IsNullOrWhiteSpace(subject))
        {
            try { DnComponentSanitizer.SanitizeDistinguishedName(subject); }
            catch (InvalidOperationException ex)
            {
                return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.NameRejectedByProfile, ex.Message);
            }
        }

        var sanJson = JsonSerializer.Serialize(request.SubjectAlternativeNames);
        var requireApproval = false;
        string? subjectOverrides = null;
        if (context.RequestProfileId != null)
        {
            var (isValid, error, modifiedSubject) = await _requestProfileValidation
                .ValidateAsync(context.RequestProfileId.Value, subject, sanJson);
            if (!isValid)
            {
                return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.NameRejectedByProfile,
                    error ?? "Request profile validation failed");
            }
            if (modifiedSubject != null)
                subject = modifiedSubject;

            // Read from the RESOLVED profile, not the raw row: a CA-scoped child can otherwise set
            // RequireApproval=false against a parent that requires it, and the inheritance clamp
            // never runs.
            var effective = await _profileResolution.ResolveRequestProfileAsync(context.RequestProfileId.Value);
            requireApproval = effective.RequireApproval;

            // The certificate is built from the CSR's own subject, so what the profile settled
            // above (a fixed value, a default, the common name added for it) reaches it only as
            // an override. Without this the row said one subject and the certificate another.
            subjectOverrides = RequestProfileEnforcement.ProtocolSubjectOverrides(
                effective, request.CsrPem, sanJson, subject);
        }

        // A protocol that settled the subject itself (MSAE: a Kerberos identity, or the
        // certificate being renewed) wants exactly that subject in the certificate. Overrides on
        // top of the CSR's subject only add or change components, so the CSR's other components
        // used to survive: a caller with alice's ticket could send CN=Administrator,O=Corp and
        // have it signed, while the row said CN=alice.
        if (request.SubjectReplacesCsr && !string.IsNullOrWhiteSpace(request.CsrPem))
            subjectOverrides = RequestProfileEnforcement.ReplacingSubjectOverrides(subject);

        // 7. The protocol's own check, now that the profile is known.
        if (submission.AfterProfileValidation != null)
        {
            await submission.AfterProfileValidation(new EnrollmentPolicyContext(
                ca.Id, ca.Label, context.RequestProfileId, certProfile.Id,
                subject, request.SubjectAlternativeNames, requireApproval));
        }

        // 8. The request row, with whatever extensions the protocol asked to be echoed.
        var csrEntity = new CertRequestEntity
        {
            Subject = subject,
            SubjectAlternativeNames = sanJson,
            AdditionalExtensions = RequestedExtension.ToJson(submission.RequestedExtensions),
            RenewalOfCertificateId = renewal?.RenewedCertificateId,
            RequestorUserId = submission.RequestorUserId,
            CSR = request.CsrPem ?? string.Empty,
            KeyAlgorithm = request.KeyAlgorithm ?? string.Empty,
            KeySize = request.KeySize ?? string.Empty,
            SignatureAlgorithm = request.SignatureAlgorithm ?? string.Empty,
            SubmittedAt = DateTime.UtcNow,
            Status = requireApproval ? PendingApprovalStatus : "Pending",
            CertProfileId = certProfile.Id,
            CertProfile = certProfile,
            SigningProfileId = signingProfile.Id,
            SigningProfile = signingProfile,
            RequestProfileId = context.RequestProfileId,
            SubjectOverrides = subjectOverrides,
            EnrollmentTokenId = ModularCA.Core.Services.Journal.IssuanceNotes.TakeUsedEnrollmentTokenId(_db),
        };
        _db.CertificateRequests.Add(csrEntity);
        await _db.SaveChangesAsync(cancellationToken);

        // 9a. Taken under submission: an approver owns the row now and the client is told to come
        //     back for it.
        if (requireApproval)
        {
            _logger.LogInformation(
                "{Protocol} request {RequestId} at CA {CaLabel} awaits approval.", protocol, csrEntity.Id, ca.Label);
            await AuditAsync(submission, new EnrollmentAuditRecord(
                protocol, EnrollmentAuditEvent.Pending, null, null,
                subject, null, request.KeyAlgorithm, request.KeySize,
                ca.Label, ca.Id, ca.SpaceId, submission.SourceIp, csrEntity.Id, submission.Correlation));
            _ = _notifications.NotifyCsrPendingApprovalAsync(subject, protocol);
            return new EnrollmentOutcome.Pending(csrEntity.Id);
        }

        // 9b. Issued. The window the client asked for, each end defaulted separately: a start of
        //     now less the skew allowance, and, when the client named no expiry, the one
        //     UnnamedExpiry gives (none when the profile has a default validity, which issuance then
        //     applies). The floor on the start is applied here rather than left to the protocol,
        //     because a backdated notBefore is a certificate whose signatures can be made to look
        //     older than a revocation. Everything below this only shortens.
        var (notBefore, notAfter) = await RequestedWindowAsync(submission, certProfile, cancellationToken);

        // For the signer's journal record of the certificate: the protocol, what the protocol's
        // own identifier answers, and the template the client named. A request that waits for
        // approval is issued later from its row alone and carries none of these.
        ModularCA.Core.Services.Journal.IssuanceNotes.NoteRequest(_db, csrEntity.Id, protocol,
            ModularCA.Core.Services.Journal.IssuanceNotes.AnswersFor(protocol, submission.Correlation), submission.TemplateId?.ToString("D"));

        IssuanceResult issuanceResult;
        try
        {
            issuanceResult = await _issuance.IssueCertificateAsync(csrEntity.Id, notBefore, notAfter,
                cancellationToken: cancellationToken);
        }
        catch (RequestValidationException ex) when (csrEntity.IssuedCertificateId == null && ex.Code == ModularCA.Shared.Errors.ErrorCodes.KeyRevokedForCompromise)
        {
            // Revoked as compromised since the check above: a refusal for every protocol, and the
            // row is closed. Issuance audited which certificate it was.
            csrEntity.Status = RejectedStatus;
            await _db.SaveChangesAsync(cancellationToken);
            return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.KeyCompromised, ex.Message,
                clientMessage: CompromisedKeyGuard.RefusalMessage);
        }
        catch (ResourceConflictException ex) when (ex.Code != ModularCA.Shared.Errors.ErrorCodes.QuotaExceeded && csrEntity.IssuedCertificateId == null)
        {
            // A state that changed under the request once its row was written (the certificate it
            // renews was revoked, retired or replaced meanwhile): a refusal for every protocol, the
            // row closed and audited, so no open row is left for a request nothing will issue and
            // a client's retry does not add another. Caught ahead of the refusals below, which a
            // conflict also is, so MSAE's is a state conflict too.
            csrEntity.Status = RejectedStatus;
            await _db.SaveChangesAsync(cancellationToken);
            return await RefuseAsync(submission, request, ca, EnrollmentRefusalReason.StateConflict, ex.Message,
                clientMessage: StateChangedClientMessage);
        }
        catch (RequestValidationException ex) when (csrEntity.IssuedCertificateId == null && (submission.IssuanceRefusalIsRefusal
            || ex.Code == ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault
            || ex.Code == ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused))
        {
            // Issuance refused the request on the profile's own rules. For a protocol that says so
            // - see EnrollmentSubmission.IssuanceRefusalIsRefusal - that is a refusal the client
            // should read, and the row it already wrote is closed rather than left for an approver.
            // A profile kept for the system's own certificates is that refusal for every protocol,
            // and so is a request profile switched to require approval since the status was chosen:
            // a protocol's row is never left for an approver it did not ask for.
            // A validity refusal names the profile's limits and how to change the profile, and the
            // two configuration refusals name a profile: the audit row keeps that, and the client
            // is given a fixed sentence.
            csrEntity.Status = RejectedStatus;
            await _db.SaveChangesAsync(cancellationToken);
            var clientMessage = ModularCA.Shared.Errors.ErrorCodes.IsValidityRefusal(ex.Code) ? ValidityRefusedMessage
                : ex.Code is ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault or ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused
                    ? ConfigurationRefusedClientMessage(protocol)
                    : null;
            return await RefuseAsync(submission, request, ca,
                EnrollmentRefusalReason.IssuanceRefusedByProfile, ex.Message, clientMessage: clientMessage);
        }
        catch (RequestValidationException ex) when (csrEntity.IssuedCertificateId == null && ModularCA.Shared.Errors.ErrorCodes.IsValidityRefusal(ex.Code))
        {
            // Nothing will ever issue from this row, so it is closed as a refused one is; the
            // protocol answers the refusal in its own terms.
            csrEntity.Status = RejectedStatus;
            await _db.SaveChangesAsync(cancellationToken);
            throw;
        }
        catch (RequestValidationException ex) when (csrEntity.IssuedCertificateId == null)
        {
            // Any other refusal of issuance's own (a policy the key or a name breaks, a quota):
            // the row is closed and the refusal audited for every protocol, then passed on, for the
            // protocol to answer in its own terms as it always has.
            csrEntity.Status = RejectedStatus;
            await _db.SaveChangesAsync(cancellationToken);
            await AuditAsync(submission, new EnrollmentAuditRecord(
                protocol, EnrollmentAuditEvent.Refused, EnrollmentRefusalReason.IssuanceRefusedByProfile, ex.Message,
                request.Subject, null, request.KeyAlgorithm, request.KeySize,
                ca.Label ?? submission.CaLabel, ca.Id, ca.SpaceId, submission.SourceIp, null, submission.Correlation));
            throw;
        }

        var serial = await _db.CertificateRequests
            .Where(c => c.Id == csrEntity.Id)
            .Select(c => c.IssuedCertificate!.SerialNumber)
            .FirstOrDefaultAsync(cancellationToken);

        // 10. The audit row, before the protocol renders anything.
        await AuditAsync(submission, new EnrollmentAuditRecord(
            protocol, EnrollmentAuditEvent.Issued, null, null,
            subject, serial, request.KeyAlgorithm, request.KeySize,
            ca.Label, ca.Id, ca.SpaceId, submission.SourceIp, csrEntity.Id, submission.Correlation));

        return new EnrollmentOutcome.Issued(
            csrEntity.Id, issuanceResult.Pem, await ChainAsync(signingProfile, cancellationToken), serial);
    }

    /// <inheritdoc />
    public async Task<RequestValidationException?> ValidityRefusalAsync(
        EnrollmentSubmission submission, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(submission);
        var protocol = submission.Protocol.ToUpperInvariant();
        var ca = submission.ResolvedContext?.Ca ?? await _caResolver.ResolveCaEntityAsync(submission.CaLabel);
        if (ca == null)
            return null;
        var protocolConfig = await _db.CaProtocolConfigs.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CaId == ca.Id && c.Protocol == protocol, cancellationToken);
        if (protocolConfig == null || !protocolConfig.IsEnabled)
            return null;

        var (_, signingProfile, certProfile, failure, notAllowed) = await ResolveProfilesAsync(submission, protocol, cancellationToken);
        if (failure != null || notAllowed != null || _issuance is not IIssuanceValidityCheck check)
            return null;

        var (notBefore, notAfter) = await RequestedWindowAsync(submission, certProfile, cancellationToken);
        return await check.ValidityRefusalAsync(signingProfile.Id, certProfile.Id, notBefore, notAfter,
            ModularCA.Shared.Enums.ValidityCeilingEnforcement.AlwaysShorten, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<string?> ProfilePairRefusalAsync(EnrollmentSubmission submission, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(submission);
        var protocol = submission.Protocol.ToUpperInvariant();
        var ca = submission.ResolvedContext?.Ca ?? await _caResolver.ResolveCaEntityAsync(submission.CaLabel);
        if (ca == null)
            return null;
        var protocolConfig = await _db.CaProtocolConfigs.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CaId == ca.Id && c.Protocol == protocol, cancellationToken);
        if (protocolConfig == null || !protocolConfig.IsEnabled)
            return null;
        string? notAllowed;
        try
        {
            (_, _, _, _, notAllowed) = await ResolveProfilesAsync(submission, protocol, cancellationToken);
        }
        catch (InvalidOperationException)
        {
            // A configuration the resolver cannot use is SubmitAsync's to report.
            return null;
        }
        return notAllowed == null ? null : await PairRefusalSentenceAsync(submission, protocol, notAllowed, cancellationToken);
    }

    /// <summary>The audit sentence for a disallowed pair: what is set wrong (<see cref="PairAtFaultAsync"/>) and the MCA-CFG-022 sentence <paramref name="notAllowed"/>.</summary>
    /// <param name="submission">The submission refused.</param>
    /// <param name="protocol">The protocol, upper case.</param>
    /// <param name="notAllowed">The MCA-CFG-022 sentence.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    private async Task<string> PairRefusalSentenceAsync(EnrollmentSubmission submission, string protocol, string notAllowed, CancellationToken cancellationToken)
        => $"{await PairAtFaultAsync(submission, protocol, cancellationToken)} is set to a certificate profile its request profile does not allow, so enrollment is refused until an administrator chooses an allowed one. {notAllowed}";

    /// <summary>
    /// What a refusal for a disallowed pair names as set wrong: the Windows template the request
    /// was made under, when the pair is the template's (the client asked for no certificate
    /// profile of its own), else the protocol on the CA.
    /// </summary>
    /// <param name="submission">The submission refused.</param>
    /// <param name="protocol">The protocol, upper case.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    private async Task<string> PairAtFaultAsync(EnrollmentSubmission submission, string protocol, CancellationToken cancellationToken)
    {
        if (submission.TemplateId is Guid templateId && submission.RequestedCertProfileId == null
            && await _db.CertificateTemplates.AsNoTracking().Where(t => t.Id == templateId)
                .Select(t => t.Name).FirstOrDefaultAsync(cancellationToken) is string template)
            return $"Windows template '{template}' on this CA";
        return $"{protocol} on this CA";
    }

    /// <summary>
    /// What a client is told when issuance found, after the request was recorded, that what it
    /// renews or replaces changed meanwhile; the audit row says what changed.
    /// </summary>
    internal const string StateChangedClientMessage =
        "The certificate this request renews or replaces was revoked, retired or replaced while the request was being issued, so it is not issued. Enroll again, or renew the certificate that replaced it.";

    /// <summary>
    /// What a client is told when the certificate profile its protocol issues under on the CA
    /// cannot be used (one the system keeps for its own certificates, or one behind an approval
    /// with no request profile to hold the request); the audit row carries the profile's name.
    /// </summary>
    /// <param name="protocol">The protocol, upper case.</param>
    internal static string ConfigurationRefusedClientMessage(string protocol)
        => $"{protocol} on this CA is set to a certificate profile that cannot be used for enrollment, so enrollment is refused until an administrator corrects the configuration.";

    /// <summary>What a client is told when its protocol is set to a certificate profile its request profile does not allow; the audit carries the names.</summary>
    /// <param name="protocol">The protocol, upper case.</param>
    internal static string CertProfileNotAllowedClientMessage(string protocol)
        => $"{protocol} on this CA is set to a certificate profile its request profile does not allow, so enrollment is refused until an administrator corrects the configuration.";

    /// <summary>
    /// Step 5 of <see cref="SubmitAsync"/>: the CA's resolved context for the protocol, and the
    /// signing and certificate profiles a request is issued under, or the configuration fault
    /// that leaves it none. The certificate profile is the protocol's own (or the requester's),
    /// held to the request profile by the save-time rule
    /// (<see cref="RequestProfileValidationService.ResolveCertProfileIdAsync"/>); one the request
    /// profile does not allow comes back as <c>NotAllowed</c>, the MCA-CFG-022 sentence, for the
    /// caller to refuse. <see cref="ValidityRefusalAsync"/> resolves them through the same code.
    /// </summary>
    private async Task<(ResolvedCaContext Context, SigningProfileEntity SigningProfile, CertProfileEntity CertProfile, EnrollmentOutcome.Failed? Failure, string? NotAllowed)>
        ResolveProfilesAsync(EnrollmentSubmission submission, string protocol, CancellationToken cancellationToken)
    {
        var context = submission.ResolvedContext ?? await _caResolver.ResolveAsync(submission.CaLabel, protocol);
        var (resolvedCertProfileId, certProfileError, notAllowed) = await _requestProfileValidation
            .ResolveCertProfileIdAsync(submission.RequestedCertProfileId, context.CertProfileId, context.RequestProfileId,
                context.Ca is { } scope ? (scope.Id, scope.SpaceId) : null);
        if (notAllowed)
            return (context, null!, null!, null, certProfileError);
        if (resolvedCertProfileId == null)
        {
            // Not a refusal: nothing about the request is wrong, the CA has no profile to issue
            // from. The protocol reports it as the configuration fault it is.
            return (context, null!, null!, new EnrollmentOutcome.Failed(
                certProfileError ?? $"No certificate profile available for {protocol}",
                Reason: EnrollmentFailureReason.NoCertificateProfileAvailable), null);
        }

        var signingProfile = await _db.SigningProfiles.FindAsync([context.SigningProfileId], cancellationToken);
        if (signingProfile == null)
            return (context, null!, null!, new EnrollmentOutcome.Failed($"Configured {protocol} signing profile not found.",
                Reason: EnrollmentFailureReason.ConfiguredProfileMissing), null);
        var certProfile = await _db.CertProfiles.FindAsync([resolvedCertProfileId.Value], cancellationToken);
        if (certProfile == null)
            return (context, signingProfile, null!, new EnrollmentOutcome.Failed($"Configured {protocol} certificate profile not found.",
                Reason: EnrollmentFailureReason.ConfiguredProfileMissing), null);
        return (context, signingProfile, certProfile, null, null);
    }

    /// <summary>
    /// The window issuance is asked for (step 9b of <see cref="SubmitAsync"/>): the client's start,
    /// floored to now less the skew allowance, and its expiry, or the one
    /// <see cref="UnnamedExpiry"/> gives when it names none; shortened to the profile's maximum for
    /// a protocol that asks for it (<see cref="EnrollmentSubmission.ClampRequestedNotAfterToProfileMax"/>).
    /// <see cref="ValidityRefusalAsync"/> computes it through the same code.
    /// </summary>
    private async Task<(DateTime NotBefore, DateTime? NotAfter)> RequestedWindowAsync(
        EnrollmentSubmission submission, CertProfileEntity certProfile, CancellationToken cancellationToken)
    {
        var notBefore = CertificateValidityUtil.ClampRequestedNotBefore(submission.RequestedNotBefore, out _);
        var notAfter = submission.RequestedNotAfter
            ?? await UnnamedExpiry.NotAfterAsync(_db, certProfile, notBefore, cancellationToken);

        // A protocol that has always shortened an over-long request rather than refusing it says
        // so; see EnrollmentSubmission.ClampRequestedNotAfterToProfileMax. Issuance refuses one,
        // and refusing where a client used to be issued is a wire change.
        if (submission.ClampRequestedNotAfterToProfileMax && submission.RequestedNotAfter is DateTime requested)
        {
            var profileMaximum = notBefore.Add(Iso8601ParserUtil.ParseIso8601(certProfile.ValidityPeriodMax ?? "P1Y"));
            if (requested > profileMaximum)
                notAfter = profileMaximum;
        }
        return (notBefore, notAfter);
    }

    /// <summary>
    /// Whether the key of <paramref name="request"/> was revoked as compromised
    /// (<see cref="CompromisedKeyGuard"/>), audited as the guard audits a refusal when it was. Only
    /// a key whose possession is proved here is looked up: a PKCS#10 whose signature verifies under
    /// its own key, or a CMP key, whose proof the CMP service verified before the pipeline. Any
    /// other request, or one whose key cannot be read or whose signature does not verify, is left
    /// to issuance, which checks possession first and the key after.
    /// </summary>
    private async Task<bool> CompromisedKeyOfAsync(EnrollmentRequestMaterial request, CertificateAuthorityEntity ca, string protocol,
        string? principal, CancellationToken cancellationToken)
    {
        Org.BouncyCastle.Crypto.AsymmetricKeyParameter key;
        try
        {
            var read = CertificateRequestKey.Read(new CertRequestEntity { CSR = request.CsrPem ?? string.Empty });
            if (read.Kind == CertificateRequestKeyKind.LegacyCmp)
                key = read.PublicKey();
            else if (read.Kind == CertificateRequestKeyKind.Pkcs10)
            {
                var csr = read.Pkcs10();
                if (SignatureVerification.AsksToCertifyKeyThatCannotSign(csr) || !SignatureVerification.VerifyRequest(csr))
                    return false;
                key = KeyCodec.PublicKeyOf(csr);
            }
            else
                return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
        var guard = new CompromisedKeyGuard(_db, _audit, _logger);
        if (await guard.FindAsync(key, cancellationToken) is not { } match)
            return false;
        await guard.AuditRefusalAsync(match, key, protocol, ca.Id, ca.SpaceId, null, principal);
        return true;
    }

    /// <summary>Request status while an approver owns the row; the cleanup job never touches it.</summary>
    private const string PendingApprovalStatus = "PendingApproval";

    /// <summary>What a client is told when issuance refuses the certificate's validity period.</summary>
    internal const string ValidityRefusedMessage =
        "The certificate's validity period is outside what this certificate authority issues for this request.";

    /// <summary>Request status for a row issuance refused, so the approval queue reads it as closed.</summary>
    private const string RejectedStatus = "Rejected";

    /// <summary>
    /// Audits a refusal and returns it. Every refusal goes through here, so none can be added
    /// without an audit row — which is the failure mode that made refused enrollments invisible on
    /// the protocol tabs in the first place. The audit row records <paramref name="message"/>; the
    /// refusal returned carries <paramref name="clientMessage"/> instead when one is given.
    /// </summary>
    /// <param name="request">
    /// The request as it stands at the point of the refusal: what the protocol submitted before its
    /// own check has run, and what that check settled afterwards.
    /// </param>
    private async Task<EnrollmentOutcome> RefuseAsync(
        EnrollmentSubmission submission, EnrollmentRequestMaterial request, CertificateAuthorityEntity? ca,
        EnrollmentRefusalReason reason, string message, string? clientMessage = null)
    {
        await AuditAsync(submission, new EnrollmentAuditRecord(
            submission.Protocol.ToUpperInvariant(), EnrollmentAuditEvent.Refused, reason, message,
            request.Subject, null, request.KeyAlgorithm, request.KeySize,
            ca?.Label ?? submission.CaLabel, ca?.Id, ca?.SpaceId, submission.SourceIp, null, submission.Correlation));
        return new EnrollmentOutcome.Refused(reason, clientMessage ?? message);
    }

    /// <summary>
    /// Hands the shared audit fields to the protocol's own writer. A protocol that supplies none
    /// is not audited by the pipeline; that is a hole worth seeing in the log rather than a silent
    /// one.
    /// </summary>
    private async Task AuditAsync(EnrollmentSubmission submission, EnrollmentAuditRecord record)
    {
        if (submission.Audit == null)
        {
            _logger.LogWarning(
                "{Protocol} submitted an enrollment with no audit writer; {Event} was not recorded on a protocol tab.",
                record.Protocol, record.Event);
            return;
        }
        await submission.Audit(record);
    }

    /// <summary>
    /// The issuer chain above the leaf, nearest issuer first, from the signing profile's issuer up
    /// to the root (<see cref="ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync"/>):
    /// each hop by the certificate's own issuer link, and after a root re-key the root's
    /// <c>NewWithOld</c> link last, so a relying party that trusts only the earlier root
    /// certificate still builds a path.
    /// </summary>
    private async Task<IReadOnlyList<string>> ChainAsync(
        SigningProfileEntity signingProfile, CancellationToken cancellationToken)
        => signingProfile.IssuerId is Guid issuerId
            ? (await ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync(_db, issuerId, cancellationToken)).Select(c => c.Pem).ToList()
            : [];
}
