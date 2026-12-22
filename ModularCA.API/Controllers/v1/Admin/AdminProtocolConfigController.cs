using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing per-CA protocol configurations (ACME, EST, SCEP, CMP, MSAE and
/// OCSP): whether each is on, the signing, certificate and request profiles it uses, and its own
/// settings. Reads need <c>cert.revoke</c> (the <c>CaOperator</c> policy), since the request and
/// Enrollment pages read them; a change needs <c>ca.manage</c> on the CA (the <c>CaAdmin</c> policy).
/// </summary>
[ApiController]
[Route("api/v1/admin/protocol-configs")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminProtocolConfigController(
    ModularCADbContext db,
    IAuditService audit,
    ICurrentUserService currentUser,
    IDistributedCache cache,
    IEnumerable<IEnrollmentProtocol> protocols,
    IFeatureFlagService featureFlags,
    ModularCA.Core.Services.Ocsp.IOcspResponderReadiness ocspReadiness) : ControllerBase
{
    private readonly IReadOnlyList<IEnrollmentProtocol> _protocols = protocols.ToList();
    private readonly IFeatureFlagService _featureFlags = featureFlags;

    /// <summary>
    /// What a protocol says it can do, as the names of the flags it declares, or null for a
    /// protocol that does not declare itself yet.
    /// </summary>
    /// <remarks>
    /// Read from the implementation through <see cref="IEnrollmentProtocol.Capabilities"/> rather
    /// than from a table kept beside it, which is the point of the declaration: a protocol that
    /// gains renewal or loses server-side key generation says so where the change is made. Only the
    /// protocols migrated onto the shared middle declare it so far, and the rest report null rather
    /// than an empty list, which would read as a protocol that can do nothing.
    /// </remarks>
    private string[]? CapabilitiesOf(string protocol)
    {
        var declared = _protocols.FirstOrDefault(
            p => string.Equals(p.Name, protocol, StringComparison.OrdinalIgnoreCase));
        if (declared == null) return null;
        return Enum.GetValues<EnrollmentCapabilities>()
            .Where(c => c != EnrollmentCapabilities.None && declared.Capabilities.HasFlag(c))
            .Select(c => c.ToString())
            .ToArray();
    }

    private readonly ModularCADbContext _db = db;
    private readonly IDistributedCache _cache = cache;

    /// <summary>
    /// Reserved CA labels that may not have protocol configurations exposed via this
    /// admin API. The System Signing CA is for internal use only and must never serve
    /// any enrollment protocol — its protocols are hardcoded off and editing is rejected.
    /// </summary>
    private static readonly HashSet<string> ReservedSystemLabels = new(StringComparer.OrdinalIgnoreCase)
    {
        "system-signing-ca",
    };

    /// <summary>The protocols that have a per-CA configuration, in the order the console lists them.</summary>
    private static readonly string[] ConfigurableProtocols = ["EST", "SCEP", "CMP", "ACME", "OCSP", "MSAE"];

    /// <summary>
    /// Lists the protocols with a per-CA configuration that are switched on for the instance.
    /// </summary>
    /// <remarks>
    /// The answer is <c>{ enabledProtocols }</c>, upper-case names of EST, SCEP, CMP, ACME, OCSP
    /// and MSAE, each listed when its feature flag is on. The protocol configuration page reads it
    /// to leave out a protocol the instance does not serve. Needs <c>cert.revoke</c> at system
    /// scope, in a space or on a CA.
    /// </remarks>
    /// <returns>The protocols switched on.</returns>
    [HttpGet("system-protocols")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(ProtocolConfigEnabledProtocols), 200)]
    public IActionResult GetSystemProtocols()
        => Ok(new
        {
            enabledProtocols = ConfigurableProtocols
                .Where(p => _featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName(p)))
                .ToArray(),
        });

    /// <summary>
    /// Lists one CA's protocol configurations, with every reason each cannot serve a request.
    /// </summary>
    /// <remarks>
    /// <para>
    /// One row per protocol the CA has a configuration for. A protocol switched off for the
    /// instance (its feature flag) is left out, since every request for it is refused before it
    /// reaches the CA; its configuration is kept, and shows again once the flag is back on.
    /// </para>
    /// <para>
    /// Each row has <c>id</c>, <c>caId</c>, <c>protocol</c>, <c>enabled</c>, the signing,
    /// certificate and request profiles with their names (<c>signingProfileId</c>,
    /// <c>signingProfileName</c>, <c>certProfileId</c>, <c>certProfileName</c>,
    /// <c>requestProfileId</c>, <c>requestProfileName</c>; null for none), and the protocol's own
    /// settings: <c>estRequireClientCert</c>, <c>estHttpAuthEnabled</c>,
    /// <c>scepChallengeRequired</c>, <c>cmpRequireSignature</c>, <c>cmpSignerConfigured</c>
    /// (whether the CA has its own CMP message signer), <c>acmeRequireEab</c>,
    /// <c>acmeAllowedChallengeTypes</c>, <c>acmeAllowPrivateAddressValidation</c>,
    /// <c>msaeAllowUsernameToken</c> and <c>msaeAllowKerberos</c>.
    /// </para>
    /// <para>
    /// It also has <c>advisories</c>, the sentences naming every reason the protocol cannot serve
    /// a request on this CA (for example SCEP on a CA whose key is not RSA, a CA that is disabled,
    /// in a disabled space or beneath a disabled CA, a revoked or expired CA certificate, a missing profile, a certificate profile the request profile does not allow, EST or MSAE with no authentication method on, PQC Only),
    /// empty when nothing is known to stop it; <c>certProfileInfrastructure</c>, true when the
    /// certificate profile is one the system keeps for its own certificates;
    /// <c>certProfileNotAllowed</c>, for ACME, EST, SCEP and CMP, the <c>MCA-CFG-022</c> sentence
    /// when the request profile does not allow the certificate profile, naming the allowed ones
    /// this CA can use, null otherwise. Every enrollment under such a pair is refused, and
    /// <c>advisories</c> carries <c>CertProfileNotAllowedByRequestProfile</c> for it, as MSAE's
    /// does when every enabled Windows template's request profile does not allow its certificate
    /// profile. With it comes
    /// <c>allowedCertProfileNames</c>, the allowed ones this CA can use, default first; null
    /// otherwise;
    /// <c>clientAddress</c>, the absolute address to give clients, null when there is none; and
    /// <c>capabilities</c>, what the protocol declares it can do (such as <c>Enroll</c>,
    /// <c>ReEnroll</c>, <c>Poll</c>), null for a protocol that declares nothing.
    /// </para>
    /// <para>
    /// Needs <c>cert.revoke</c> on the CA. 404 for a CA that does not exist and for the System
    /// Signing CA, which serves no protocol; 400 for an SSH CA, which has no X.509 protocols.
    /// </para>
    /// </remarks>
    /// <param name="caId">The CA's id.</param>
    /// <returns>The CA's protocol configurations.</returns>
    [HttpGet("{caId:guid}")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(List<ProtocolConfigListItem>), 200)]
    public async Task<IActionResult> GetByCa(Guid caId)
    {
        // SSH CAs don't use X.509 protocols
        var ca = await _db.CertificateAuthorities.AsNoTracking()
            .Include(c => c.Certificate)
            .FirstOrDefaultAsync(c => c.Id == caId);
        if (ca == null) return NotFound(new { error = "CA not found." });
        if (ca.IsSshCa) return BadRequest(new { error = "SSH CAs do not support X.509 protocol configuration." });
        if (ca.Label != null && ReservedSystemLabels.Contains(ca.Label))
            return NotFound(new { error = "Protocol configuration is not available for the system signing CA." });

        // Protocols the system does not serve are dropped entirely rather than listed as configured.
        var rows = (await _db.CaProtocolConfigs
                .Include(c => c.SigningProfile)
                .Include(c => c.CertProfile)
                .Include(c => c.RequestProfile)
                .Where(c => c.CaId == caId)
                .AsNoTracking()
                .ToListAsync())
            .Where(c => _featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName(c.Protocol)))
            .ToList();

        // The CA's key algorithm, read from its certificate; see ProtocolCompatibility.
        var keyAlgorithm = ProtocolCompatibility.KeyAlgorithmOf(ca.Certificate);
        string? ocspProblem = null;
        if (rows.Any(c => c.Protocol == "OCSP")
            && (await ocspReadiness.AssessAsync([caId], HttpContext?.RequestAborted ?? default)).TryGetValue(caId, out var ocsp))
            ocspProblem = ocsp.Problem;
        var infrastructure = await ModularCA.Core.Services.InfrastructureCertProfiles.InfrastructureIdsAsync(
            _db, rows.Where(c => c.CertProfile != null).Select(c => c.CertProfile!).DistinctBy(p => p.Id).ToList());
        var caValidity = ProtocolRunnability.ValidityOf(ca.Certificate);
        var now = DateTime.UtcNow;
        var (pqcOnlyScope, pqcOnlyCaStops) = await PqcOnlyFactsAsync(ca);
        // Out of service by its space or a CA above it; the CA above is named where the caller may see it.
        var fence = ModularCA.Auth.Authorization.SpaceFence.From(HttpContext ?? new DefaultHttpContext(), ModularCA.Shared.Authorization.Capabilities.CertView);
        var notIssuing = (await ModularCA.Core.Services.CaServiceMap.LoadAsync(_db)).SentenceFor(ca, fence.Allows);
        var addresses = await AddressBasesAsync(ca);
        var notAllowed = new Dictionary<Guid, ModularCA.Core.Helpers.ProtocolPairAdvice>();
        var leading = rows.Where(c => ModularCA.Core.Services.ProtocolDefaults.RequestProfileLeads(c.Protocol)
            && c.CertProfileId != null && c.RequestProfileId != null).ToList();
        if (leading.Count > 0)
        {
            var usable = await ModularCA.Core.Helpers.RequestProfileCertProfiles.UsableIdsAsync(_db, ca.Id, ca.SpaceId);
            foreach (var row in leading)
                if (await ModularCA.Core.Helpers.RequestProfileCertProfiles.AdviceAsync(_db, row.RequestProfileId!.Value, row.CertProfileId!.Value, usable) is { } advice)
                    notAllowed[row.Id] = advice;
        }
        // MSAE issues under its templates' pairs, not the row's: it cannot run when every enabled template's is refused.
        var templatesRefused = rows.Any(c => c.Protocol == "MSAE")
            && (await ModularCA.Core.Helpers.RequestProfileCertProfiles.TemplatesNotAllowedAsync(_db, [ca.Id])).TryGetValue(ca.Id, out var templates)
            && templates.Refused.Count == templates.Enabled;

        // What each protocol can do, from the protocol itself; see CapabilitiesOf.
        return Ok(rows.Select(c => new
            {
                c.Id,
                c.CaId,
                c.Protocol,
                Enabled = c.IsEnabled,
                c.SigningProfileId,
                SigningProfileName = c.SigningProfile?.Name,
                c.CertProfileId,
                CertProfileName = c.CertProfile?.Name,
                CertProfileInfrastructure = c.CertProfileId is Guid profileId && infrastructure.Contains(profileId),
                c.RequestProfileId,
                RequestProfileName = c.RequestProfile?.Name,
                CertProfileNotAllowed = notAllowed.GetValueOrDefault(c.Id)?.Refusal,
                AllowedCertProfileNames = notAllowed.GetValueOrDefault(c.Id)?.AllowedCertProfileNames,
                ClientAddress = addresses is { } bases
                    ? ModularCA.Core.Services.ProtocolClientAddress.For(c.Protocol, ca.Label, bases.Https, bases.EstHost, c.EstRequireClientCert, bases.CaPublic)
                    : null,
                // EST
                c.EstRequireClientCert,
                c.EstHttpAuthEnabled,
                // SCEP
                c.ScepChallengeRequired,
                c.CmpRequireSignature,
                // Whether the CA has a dedicated CMP message signer. Without one, signature-protected
                // responses are signed with the CA certificate, which OpenSSL-based clients reject; the
                // UI shows that beside the CMP toggle rather than leaving it to be found by a client.
                CmpSignerConfigured = ca.CmpSigningCertificateId != null,
                // ACME
                c.AcmeRequireEab,
                c.AcmeAllowedChallengeTypes,
                c.AcmeAllowPrivateAddressValidation,
                c.MsaeAllowUsernameToken,
                c.MsaeAllowKerberos,
                Capabilities = CapabilitiesOf(c.Protocol),
                Advisories = ProtocolRunnability.Blockers(
                    ProtocolRunFacts.Of(ca, c, c.SigningProfile?.IssuerId, servedInstanceWide: true, keyAlgorithm, caValidity,
                        c.Protocol == "OCSP" ? ocspProblem : null, notIssuing) with
                    {
                        PqcOnlyScope = pqcOnlyScope, PqcOnlyCaStops = pqcOnlyCaStops, CertProfileNotAllowed = notAllowed.ContainsKey(c.Id),
                        EveryTemplateNotAllowed = templatesRefused,
                    }, now),
            }));
    }

    /// <summary>
    /// Creates or updates one protocol's configuration on a CA.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The protocol is one of ACME, EST, SCEP, CMP, OCSP and MSAE, in any case (400,
    /// <c>MCA-REQ-000</c>, for another, before the step-up token is read). Each field left out or
    /// null keeps its stored value. <c>enabled</c> left out keeps the switch as it is, and a
    /// protocol with no configuration yet starts off; an explicit <c>false</c> turns it off.
    /// <c>requestProfileId</c> set to the all-zero id sets none; OCSP ignores it.
    /// <c>isPublicVisible</c> is accepted and ignored. The answer has <c>id</c>, <c>caId</c>,
    /// <c>protocol</c>, <c>enabled</c>, <c>signingProfileId</c>, <c>certProfileId</c>,
    /// <c>requestProfileId</c> and <c>advisories</c>, each a <c>reason</c> code and a
    /// <c>message</c> as in the list. The change is written to the audit log
    /// (<c>ProtocolConfigUpdated</c>).
    /// </para>
    /// <para>
    /// Refused with 400: turning on a protocol that cannot work with the CA's key (SCEP on a CA
    /// whose key is not RSA); turning SCEP on while the CA's scope is in PQC Only mode
    /// (<c>MCA-POL-004</c>), since it enrolls RSA keys only; a signing profile that does not
    /// exist or does not issue from this CA's current certificate; a certificate profile that does
    /// not exist, belongs to another scope than the CA's (<c>MCA-CFG-019</c>), or is one the
    /// system keeps for its own certificates (<c>MCA-CFG-025</c>, unless the configuration
    /// already names it and the request switches the protocol off); a request profile that does
    /// not exist or is bound to another CA (<c>MCA-CFG-039</c>, worded alike for both); Kerberos
    /// for MSAE without an enabled realm binding on the CA's space; and an MSAE configuration left
    /// with no authentication method.
    /// </para>
    /// <para>
    /// For ACME, EST, SCEP and CMP, a new configuration, or one whose certificate or request
    /// profile changes, must pair them as the request profile allows (400, <c>MCA-CFG-022</c>,
    /// naming the allowed profiles this CA can use); a configuration saved with its stored pair
    /// unchanged still saves. Turning MSAE on in PQC Only mode is allowed, and
    /// <c>advisories</c> says that Windows clients' classical keys are refused there.
    /// </para>
    /// <para>
    /// Needs <c>ca.manage</c> on the CA and a step-up token for <c>update-protocol-config</c>
    /// issued for the CA's id (403 with <c>requiresStepUp</c> without one). 404 for a CA that does
    /// not exist and for the System Signing CA; 400 for an SSH CA. Refused unless the instance is
    /// in full mode.
    /// </para>
    /// </remarks>
    /// <param name="caId">The CA's id.</param>
    /// <param name="protocol">The protocol: ACME, EST, SCEP, CMP, OCSP or MSAE.</param>
    /// <param name="request">The fields to change.</param>
    /// <param name="mfaToken">The step-up token, sent as the <c>X-MFA-Token</c> header.</param>
    /// <returns>The saved configuration and any advisories.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{caId:guid}/{protocol}")]
    [Authorize(Policy = "CaAdmin")]
    [ProducesResponseType(typeof(ProtocolConfigSaved), 200)]
    public async Task<IActionResult> Upsert(Guid caId, string protocol, [FromBody] ProtocolConfigUpdateRequest request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null)
            return Unauthorized();

        // SSH CAs don't use X.509 protocols
        var ca = await _db.CertificateAuthorities.AsNoTracking()
            .Include(c => c.Certificate)
            .FirstOrDefaultAsync(c => c.Id == caId);
        if (ca == null) return NotFound(new { error = "CA not found." });
        if (ca.IsSshCa) return BadRequest(new { error = "SSH CAs do not support X.509 protocol configuration." });
        if (ca.Label != null && ReservedSystemLabels.Contains(ca.Label))
            return NotFound(new { error = "Protocol configuration is not available for the system signing CA." });

        // The admin UI mints the step-up token scoped to this CA id (targetId), so the
        // validation must look it up under the same scope. Omitting caId here built a
        // target-less cache key that never matched the issued token — every save 403'd
        // even after a successful TOTP/WebAuthn step-up.
        var normalizedProtocol = protocol.Trim().ToUpperInvariant();
        if (!ConfigurableProtocols.Contains(normalizedProtocol))
            return BadRequest(new
            {
                error = $"'{protocol}' is not a protocol with a per-CA configuration. Use one of: {string.Join(", ", ConfigurableProtocols)}.",
                code = ModularCA.Shared.Errors.ErrorCodes.RequestInvalid,
            });

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UpdateProtocolConfig, caId.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        // Refuse a combination the protocol itself cannot express — today, SCEP on a non-RSA
        // authority. Only when the request turns the protocol ON: an already-stored row is left
        // as it is, so this cannot strand a configuration that was saved before the check existed.
        if (request.Enabled == true)
        {
            var refusal = ProtocolCompatibility.RefusalForEnabling(
                normalizedProtocol, ProtocolCompatibility.KeyAlgorithmOf(ca.Certificate));
            if (refusal != null)
                return BadRequest(new { error = refusal });
        }

        var advisories = new List<ProtocolAdvisory>();
        if (request.Enabled == true && normalizedProtocol is "SCEP" or "MSAE"
            && await new ModularCA.Core.Services.PqcOnly.PqcOnlyGuard(_db).InModeAsync([ca.SpaceId]) is { Found: true } mode)
        {
            if (normalizedProtocol == "SCEP")
                return BadRequest(new
                {
                    error = $"SCEP was not turned on for CA '{ca.Label ?? ca.Name}': PQC Only is on for {mode.Describe()}, and SCEP enrolls RSA keys only, "
                        + "so every request would be refused. Enroll with ACME, EST or CMP and a post-quantum key instead.",
                    code = ModularCA.Shared.Errors.ErrorCodes.PqcOnlyProtocolUnavailable,
                });
            advisories.Add(new(ProtocolRunnability.PqcOnlyMsaeClassicalKeys, ProtocolRunnability.PqcOnlyMsaeAdvisory(mode.Describe())));
        }

        if (request.SigningProfileId is Guid signingProfileId)
        {
            var signing = await _db.SigningProfiles.AsNoTracking()
                .Where(sp => sp.Id == signingProfileId)
                .Select(sp => new { sp.Name, sp.IssuerId })
                .FirstOrDefaultAsync();
            if (signing == null)
                return BadRequest(new { error = "Signing profile not found." });
            if (!ProtocolRunnability.SigningProfileIssuesFrom(signing.IssuerId, ca.CertificateId))
            {
                var stored = await _db.CaProtocolConfigs.AsNoTracking()
                    .AnyAsync(c => c.CaId == caId && c.Protocol == normalizedProtocol && c.SigningProfileId == signingProfileId);
                return BadRequest(new { error = ForeignSigningProfileMessage(ca, normalizedProtocol, signing.Name, signing.IssuerId, stored) });
            }
        }

        if (request.CertProfileId is Guid certProfileId)
        {
            var profile = await _db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == certProfileId);
            if (profile == null)
                return BadRequest(new { error = "Certificate profile not found." });
            if (!ModularCA.Core.Authorization.CertProfileScope.Admits(profile.SpaceId, profile.CertificateAuthorityId, ca.Id, ca.SpaceId))
                return BadRequest(new { error = "The certificate profile belongs to another scope than this CA.", code = ModularCA.Shared.Errors.ErrorCodes.CertProfileOutOfScope });

            // A protocol issues end-entity certificates, never under a profile the system keeps for
            // its own. A stored row that names one already may still be switched off unchanged.
            var stored = await _db.CaProtocolConfigs.AsNoTracking()
                .AnyAsync(c => c.CaId == caId && c.Protocol == normalizedProtocol && c.CertProfileId == certProfileId);
            if ((request.Enabled != false || !stored)
                && await ModularCA.Core.Services.InfrastructureCertProfiles.WhyInfrastructureAsync(_db, profile) is string infrastructure)
                return BadRequest(new
                {
                    error = $"{infrastructure} {normalizedProtocol} on CA '{ca.Label ?? ca.Name}' cannot issue under it: choose a certificate profile for end-entity certificates, then save.",
                    code = ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault,
                });
        }

        var takesProfiles = ProtocolRunnability.TakesProfiles(normalizedProtocol);
        if (takesProfiles && request.RequestProfileId is Guid requestProfileId && requestProfileId != Guid.Empty)
        {
            var bound = await _db.RequestProfiles.AsNoTracking()
                .Where(p => p.Id == requestProfileId)
                .Select(p => new { p.CertificateAuthorityId })
                .FirstOrDefaultAsync();
            if (bound == null || !ModularCA.Core.Services.RequestProfileEnforcement.BindingAdmits(bound.CertificateAuthorityId, ca.Id))
                return BadRequest(new
                {
                    error = $"Request profile not found among those {normalizedProtocol} on CA '{ca.Label ?? ca.Name}' can use. Choose an unbound request profile, one bound to this CA, or none.",
                    code = ModularCA.Shared.Errors.ErrorCodes.ProtocolRequestProfileNotUsable,
                });
        }

        var config = await _db.CaProtocolConfigs
            .FirstOrDefaultAsync(c => c.CaId == caId && c.Protocol == normalizedProtocol);

        if (ModularCA.Core.Services.ProtocolDefaults.RequestProfileLeads(normalizedProtocol))
        {
            var pairCert = request.CertProfileId ?? config?.CertProfileId;
            var pairRequest = request.RequestProfileId is Guid chosen ? (chosen == Guid.Empty ? null : chosen) : config?.RequestProfileId;
            var pairChanged = config == null || pairCert != config.CertProfileId || pairRequest != config.RequestProfileId;
            if (pairChanged && pairCert is Guid cert && pairRequest is Guid rp)
            {
                var usable = await ModularCA.Core.Helpers.RequestProfileCertProfiles.UsableIdsAsync(_db, ca.Id, ca.SpaceId);
                var check = await ModularCA.Core.Helpers.RequestProfileCertProfiles.CheckAsync(_db, rp, cert, usable);
                if (!check.RequestProfileFound)
                    return BadRequest(new
                    {
                        error = $"Request profile not found among those {normalizedProtocol} on CA '{ca.Label ?? ca.Name}' can use. Choose an unbound request profile, one bound to this CA, or none.",
                        code = ModularCA.Shared.Errors.ErrorCodes.ProtocolRequestProfileNotUsable,
                    });
                if (check.Refusal is string notAllowed)
                    return BadRequest(new
                    {
                        error = $"{notAllowed} {normalizedProtocol} on CA '{ca.Label ?? ca.Name}' was not saved: choose a certificate profile it allows, or another request profile, then save.",
                        code = ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused,
                    });
            }
        }

        if (config == null)
        {
            config = new ModularCA.Shared.Entities.CaProtocolConfigEntity
            {
                CaId = caId,
                Protocol = normalizedProtocol,
                IsEnabled = false,
            };
            _db.CaProtocolConfigs.Add(config);
        }

        if (request.Enabled is { } enabled) config.IsEnabled = enabled;
        config.SigningProfileId = request.SigningProfileId ?? config.SigningProfileId;
        config.CertProfileId = request.CertProfileId ?? config.CertProfileId;
        if (takesProfiles && request.RequestProfileId is Guid chosenRequestProfile)
            config.RequestProfileId = chosenRequestProfile == Guid.Empty ? null : chosenRequestProfile;

        // Protocol-specific fields
        // Capture the prior EST auth state so we can detect when an admin is turning OFF the
        // last remaining enabled auth method (both becoming false after save).
        var priorEstRequireClientCert = config.EstRequireClientCert;
        var priorEstHttpAuthEnabled = config.EstHttpAuthEnabled;
        if (request.EstRequireClientCert.HasValue) config.EstRequireClientCert = request.EstRequireClientCert.Value;
        if (request.EstHttpAuthEnabled.HasValue) config.EstHttpAuthEnabled = request.EstHttpAuthEnabled.Value;

        // SECURITY AUDIT: warn when an admin stages an EST config with NO authentication at all.
        // We don't block the save (staged config is a legitimate admin workflow), but the attempt
        // must be auditable. Fire only when at least one of the EST auth flags actually changed
        // in this request to avoid spamming on unrelated updates (e.g. profile-only changes).
        var estAuthChanged = request.EstRequireClientCert.HasValue || request.EstHttpAuthEnabled.HasValue;
        var bothNowDisabled = !config.EstRequireClientCert && !config.EstHttpAuthEnabled;
        var atLeastOneWasEnabled = priorEstRequireClientCert || priorEstHttpAuthEnabled;
        if (normalizedProtocol == "EST" && estAuthChanged && bothNowDisabled && atLeastOneWasEnabled)
        {
            Serilog.Log.Warning(
                "EST auth DISABLED: CA {CaId} protocol config saved with both EstRequireClientCert=false AND EstHttpAuthEnabled=false. Admin {AdminUser} from {RemoteIp}. Enrollment endpoint will refuse (403) until an auth method is re-enabled.",
                caId,
                currentUser.User?.Username ?? "(unknown)",
                HttpContext.Connection.RemoteIpAddress?.ToString() ?? "(unknown)");
        }
        if (request.ScepChallengeRequired.HasValue)
        {
            // Loud-log when an admin disables the SCEP challenge password.
            // Default remains true; disabling makes the SCEP endpoint accept any PKCSReq with
            // no authentication whatsoever.
            if (!request.ScepChallengeRequired.Value && config.ScepChallengeRequired)
                Serilog.Log.Warning(
                    "SCEP challenge password DISABLED for CA {CaId}. Endpoint will accept any PKCSReq without authentication.",
                    caId);
            config.ScepChallengeRequired = request.ScepChallengeRequired.Value;
        }
        if (request.CmpRequireSignature.HasValue) config.CmpRequireSignature = request.CmpRequireSignature.Value;
        if (request.AcmeRequireEab.HasValue) config.AcmeRequireEab = request.AcmeRequireEab.Value;
        if (request.AcmeAllowedChallengeTypes != null) config.AcmeAllowedChallengeTypes = request.AcmeAllowedChallengeTypes;
        if (request.AcmeAllowPrivateAddressValidation.HasValue) config.AcmeAllowPrivateAddressValidation = request.AcmeAllowPrivateAddressValidation.Value;
        if (request.MsaeAllowUsernameToken.HasValue) config.MsaeAllowUsernameToken = request.MsaeAllowUsernameToken.Value;
        if (request.MsaeAllowKerberos.HasValue)
        {
            // Kerberos is only meaningful with a forest to accept tickets from; refusing here keeps
            // the switch from silently producing 401 challenges no client can answer.
            if (request.MsaeAllowKerberos.Value && !await _db.KerberosRealms.AnyAsync(r => r.SpaceId == ca.SpaceId && r.IsEnabled))
                return BadRequest(new { error = "Kerberos needs an enabled realm binding on this space. Add one on the space page first." });
            config.MsaeAllowKerberos = request.MsaeAllowKerberos.Value;
        }
        if (string.Equals(normalizedProtocol, "MSAE", StringComparison.OrdinalIgnoreCase) && !ProtocolRunnability.MsaeHasAuthentication(config.MsaeAllowUsernameToken, config.MsaeAllowKerberos))
            return BadRequest(new { error = "At least one MSAE authentication method must stay enabled." });

        await _db.SaveChangesAsync();

        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(AuditActionType.ProtocolConfigUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "ProtocolConfig", $"{caId}/{normalizedProtocol}", new { config.Protocol, config.IsEnabled, config.RequestProfileId },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new
        {
            config.Id,
            config.CaId,
            config.Protocol,
            Enabled = config.IsEnabled,
            config.SigningProfileId,
            config.CertProfileId,
            config.RequestProfileId,
            Advisories = advisories,
        });
    }

    /// <summary>The bases one CA's <see cref="ModularCA.Core.Services.ProtocolClientAddress"/> values are built on.</summary>
    private sealed record AddressBases(string Https, string? EstHost, string? CaPublic);

    /// <summary>
    /// The bases the client addresses of <paramref name="ca"/> are built on: the public HTTPS base
    /// URL (the configured public name, or while none is set the request's own HTTPS origin, as
    /// <c>/api/v1/public/info</c> reports it), the EST host name's, and the CA's public base URL.
    /// Null when the configuration cannot be read here, so no address is given rather than a
    /// wrong one.
    /// </summary>
    private async Task<AddressBases?> AddressBasesAsync(ModularCA.Shared.Entities.CertificateAuthorityEntity ca)
    {
        if (HttpContext?.RequestServices?.GetService(typeof(ModularCA.Shared.Models.Config.SystemConfig)) is not ModularCA.Shared.Models.Config.SystemConfig config)
            return null;
        var https = ModularCA.Core.Services.ProtocolClientAddress.HttpsBase(config, Request.IsHttps, Request.Host.ToString(), Request.Host.Host);
        var estHost = ModularCA.Shared.Utils.SubdomainUtil.ResolveFqdn(config.Est.AuthSubdomain, config.Https.PublicDomain);
        var caPublic = ca.CertificateId is Guid certificateId
            ? await _db.CaServiceUrls.AsNoTracking().Where(u => u.CaCertificateId == certificateId).Select(u => u.PublicBaseUrl).FirstOrDefaultAsync()
            : null;
        return new AddressBases(https.TrimEnd('/'), estHost == null ? null : config.Https.GetHttpsBaseUrlFor(estHost), caPublic);
    }

    /// <summary>
    /// The PQC Only facts of <paramref name="ca"/> for <see cref="ProtocolRunFacts"/>: where the mode
    /// is set when the CA's scope is in it (<see cref="ModularCA.Core.Services.PqcOnly.PqcOnlyWhereSet"/>:
    /// the instance when the instance set it, null when the scope is not in the mode), and whether
    /// its key or a CA above it is classical. A CA whose space no longer exists is not described as
    /// in the mode here; issuance from it still fails closed.
    /// </summary>
    private async Task<(string? Scope, bool CaStops)> PqcOnlyFactsAsync(ModularCA.Shared.Entities.CertificateAuthorityEntity ca)
    {
        var guard = new ModularCA.Core.Services.PqcOnly.PqcOnlyGuard(_db);
        if (await guard.InModeAsync([ca.SpaceId]) is not { Found: true } mode)
            return (null, false);
        var stops = ca.Certificate == null || await guard.ChainFindingAsync(ca.Certificate) is not null;
        return (ModularCA.Core.Services.PqcOnly.PqcOnlyWhereSet.Describe(mode), stops);
    }

    /// <summary>
    /// The 400 for a signing profile that does not issue from <paramref name="ca"/>'s current
    /// certificate: where it issues from instead (no CA, another CA, or a superseded certificate
    /// of this CA), and what to change. <paramref name="stored"/> says the configuration already
    /// names it, as one saved before 0.4.0 can, so re-saving it unchanged is refused too.
    /// </summary>
    private string ForeignSigningProfileMessage(
        ModularCA.Shared.Entities.CertificateAuthorityEntity ca, string protocol, string profileName, Guid? issuerId, bool stored)
    {
        string source;
        if (issuerId is not Guid issuer)
            source = "issues from no CA";
        else if (ModularCA.Core.Helpers.IssuerChainResolver.OwnerOf(_db, issuer) is not { } owner)
            source = "issues from a certificate no CA owns";
        else if (owner.CaId == ca.Id)
            source = "issues from a superseded certificate of this CA";
        else
            source = $"issues from CA '{_db.CertificateAuthorities.AsNoTracking().Where(c => c.Id == owner.CaId).Select(c => c.Label ?? c.Name).FirstOrDefault() ?? owner.CaId.ToString()}'";

        var lead = stored
            ? $"{protocol} on CA '{ca.Label ?? ca.Name}' still names signing profile '{profileName}', which {source}; it cannot be saved as it is."
            : $"Signing profile '{profileName}' {source}, so {protocol} on CA '{ca.Label ?? ca.Name}' cannot use it.";
        return lead + " Under Signing Profile, choose one of this CA's own signing profiles (one that issues from its current certificate), then save.";
    }
}

/// <summary>
/// Request body for creating or updating one protocol's configuration on a CA. The
/// protocol-specific fields apply only to their protocol; each field left out or null keeps its
/// stored value.
/// </summary>
public class ProtocolConfigUpdateRequest
{
    /// <summary>
    /// Whether the protocol serves this CA. Turning it on is refused when the protocol cannot work
    /// with the CA's key, e.g. SCEP on a non-RSA CA. Null or left out keeps the stored value (off
    /// for a protocol with no configuration yet); an explicit <c>false</c> turns it off.
    /// </summary>
    public bool? Enabled { get; set; }
    /// <summary>Signing profile for certificates the protocol issues; must issue from this CA's current certificate. Null keeps the stored one.</summary>
    public Guid? SigningProfileId { get; set; }
    /// <summary>Certificate profile for certificates the protocol issues; must be within the CA's scope and not an infrastructure profile. Null keeps the stored one.</summary>
    public Guid? CertProfileId { get; set; }

    /// <summary>
    /// Request profile that holds the protocol's requests to its name rules and approval: one
    /// unbound or bound to this CA. Null keeps the stored one; the all-zero id sets none, so the
    /// protocol takes the names its clients ask for without approval. Ignored for OCSP.
    /// </summary>
    public Guid? RequestProfileId { get; set; }

    /// <summary>
    /// Accepted and ignored: the public pages list no enrollment endpoint, so there is nothing to
    /// show or hide. Its value is not stored.
    /// </summary>
    public bool? IsPublicVisible { get; set; }
    // EST
    /// <summary>EST: require a client certificate (mTLS) for enrollment. Only reachable through the configured EST host name.</summary>
    public bool? EstRequireClientCert { get; set; }
    /// <summary>EST: accept HTTP authentication (Basic or bearer) for enrollment. With neither EST method on, enrollment is refused.</summary>
    public bool? EstHttpAuthEnabled { get; set; }
    // SCEP
    /// <summary>SCEP: require a challenge password in the CSR. Turning it off lets any PKCSReq enroll without authentication.</summary>
    public bool? ScepChallengeRequired { get; set; }
    // CMP
    /// <summary>CMP: accept only signature-protected messages; when false, PBMAC (shared secret) protection is accepted too.</summary>
    public bool? CmpRequireSignature { get; set; }
    // ACME
    /// <summary>ACME: require an external account binding when an account registers (RFC 8555 §7.3.4).</summary>
    public bool? AcmeRequireEab { get; set; }
    /// <summary>
    /// ACME: comma-separated challenge types offered, of the two that are served: <c>http-01</c>
    /// and <c>dns-01</c> (e.g. <c>dns-01</c>). Empty allows both, and clears a restriction; null
    /// leaves the stored value. Any other name is ignored when the value is read.
    /// </summary>
    public string? AcmeAllowedChallengeTypes { get; set; }
    /// <summary>ACME: let the http-01 validator connect to private, loopback and link-local addresses, for private PKI.</summary>
    public bool? AcmeAllowPrivateAddressValidation { get; set; }
    // OCSP has no settings here: responses are always signed (RFC 6960). The old
    // OcspSignResponses field is no longer read, and a body that still sends it is accepted.

    /// <summary>MSAE: accept UsernameToken and Basic credentials. Null leaves the setting unchanged.</summary>
    public bool? MsaeAllowUsernameToken { get; set; }
    /// <summary>MSAE: accept Kerberos tickets from the space's bound forests. Needs an enabled realm binding.</summary>
    public bool? MsaeAllowKerberos { get; set; }
}

/// <summary>The protocols with a per-CA configuration that are switched on for the instance.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="EnabledProtocols">Upper-case protocol names (of EST, SCEP, CMP, ACME, OCSP and MSAE) whose feature flag is on.</param>
public sealed record ProtocolConfigEnabledProtocols(IReadOnlyList<string> EnabledProtocols);

/// <summary>One protocol configuration of a CA, with every reason it cannot serve a request.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The configuration's id.</param>
/// <param name="CaId">The CA's id.</param>
/// <param name="Protocol">The protocol: ACME, EST, SCEP, CMP, OCSP or MSAE.</param>
/// <param name="Enabled">Whether the protocol serves this CA.</param>
/// <param name="SigningProfileId">The signing profile the protocol issues with; null for none.</param>
/// <param name="SigningProfileName">That signing profile's name; null for none.</param>
/// <param name="CertProfileId">The certificate profile the protocol issues under; null for none.</param>
/// <param name="CertProfileName">That certificate profile's name; null for none.</param>
/// <param name="CertProfileInfrastructure">True when the certificate profile is one the system keeps for its own certificates.</param>
/// <param name="RequestProfileId">The request profile that holds the protocol's requests to its rules; null for none.</param>
/// <param name="RequestProfileName">That request profile's name; null for none.</param>
/// <param name="CertProfileNotAllowed">For ACME, EST, SCEP and CMP, the sentence saying the request profile does not allow the certificate profile; null otherwise.</param>
/// <param name="AllowedCertProfileNames">With <paramref name="CertProfileNotAllowed"/>: the profiles the request profile allows that this CA can use, default first; null otherwise.</param>
/// <param name="ClientAddress">The absolute address to give clients; null when there is none.</param>
/// <param name="EstRequireClientCert">EST: whether a client certificate (mTLS) is required.</param>
/// <param name="EstHttpAuthEnabled">EST: whether HTTP authentication is accepted.</param>
/// <param name="ScepChallengeRequired">SCEP: whether a challenge password is required.</param>
/// <param name="CmpRequireSignature">CMP: whether only signature-protected messages are accepted.</param>
/// <param name="CmpSignerConfigured">Whether the CA has its own CMP message signer.</param>
/// <param name="AcmeRequireEab">ACME: whether the CA's configuration requires an external account binding.</param>
/// <param name="AcmeAllowedChallengeTypes">Comma-separated ACME challenge types offered; null or empty allows both.</param>
/// <param name="AcmeAllowPrivateAddressValidation">ACME: whether http-01 validation may connect to private addresses.</param>
/// <param name="MsaeAllowUsernameToken">MSAE: whether UsernameToken and Basic credentials are accepted.</param>
/// <param name="MsaeAllowKerberos">MSAE: whether Kerberos tickets are accepted.</param>
/// <param name="Capabilities">What the protocol declares it can do (such as <c>Enroll</c>, <c>ReEnroll</c>, <c>Poll</c>); null for a protocol that declares nothing.</param>
/// <param name="Advisories">Every known reason the protocol cannot serve a request on this CA, each a reason code and a sentence; empty when nothing is known to stop it.</param>
public sealed record ProtocolConfigListItem(
    Guid Id,
    Guid CaId,
    string Protocol,
    bool Enabled,
    Guid? SigningProfileId,
    string? SigningProfileName,
    Guid? CertProfileId,
    string? CertProfileName,
    bool CertProfileInfrastructure,
    Guid? RequestProfileId,
    string? RequestProfileName,
    string? CertProfileNotAllowed,
    IReadOnlyList<string>? AllowedCertProfileNames,
    string? ClientAddress,
    bool EstRequireClientCert,
    bool EstHttpAuthEnabled,
    bool ScepChallengeRequired,
    bool CmpRequireSignature,
    bool CmpSignerConfigured,
    bool AcmeRequireEab,
    string? AcmeAllowedChallengeTypes,
    bool AcmeAllowPrivateAddressValidation,
    bool MsaeAllowUsernameToken,
    bool MsaeAllowKerberos,
    IReadOnlyList<string>? Capabilities,
    IReadOnlyList<ProtocolAdvisory> Advisories);

/// <summary>A protocol configuration as saved, with any advisories.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The configuration's id.</param>
/// <param name="CaId">The CA's id.</param>
/// <param name="Protocol">The protocol, upper case.</param>
/// <param name="Enabled">Whether the protocol serves this CA.</param>
/// <param name="SigningProfileId">The signing profile the protocol issues with; null for none.</param>
/// <param name="CertProfileId">The certificate profile the protocol issues under; null for none.</param>
/// <param name="RequestProfileId">The request profile that holds the protocol's requests to its rules; null for none.</param>
/// <param name="Advisories">What to know about the saved configuration, each a reason code and a sentence, as the list's <c>advisories</c> are: Windows clients' classical keys being refused for MSAE in PQC Only mode (<c>PqcOnlyMsaeClassicalKeys</c>); usually empty.</param>
public sealed record ProtocolConfigSaved(
    Guid Id,
    Guid CaId,
    string Protocol,
    bool Enabled,
    Guid? SigningProfileId,
    Guid? CertProfileId,
    Guid? RequestProfileId,
    IReadOnlyList<ProtocolAdvisory> Advisories);
