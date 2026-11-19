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
/// Admin endpoints for managing per-CA protocol configurations (ACME, EST, SCEP, CMP signing/cert profiles).
/// </summary>
[ApiController]
[Route("api/v1/admin/protocol-configs")]
[Authorize(Policy = "CaOperator")]
[NodeRole(ProcessRole.Control)]
public class AdminProtocolConfigController(
    ModularCADbContext db,
    IAuditService audit,
    ICurrentUserService currentUser,
    IDistributedCache cache,
    IEnumerable<IEnrollmentProtocol> protocols,
    IFeatureFlagService featureFlags) : ControllerBase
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
    /// The protocols switched on instance-wide, as upper-case names
    /// (<c>{ enabledProtocols: ["ACME", "EST", ...] }</c>): each protocol this page configures
    /// whose system feature flag is on. The protocol configuration page reads it to leave out a
    /// protocol the instance does not serve; it replaces the list the anonymous
    /// <c>/api/v1/public/info</c> used to carry. A read under the controller's policy.
    /// </summary>
    [HttpGet("system-protocols")]
    public IActionResult GetSystemProtocols()
        => Ok(new
        {
            enabledProtocols = ConfigurableProtocols
                .Where(p => _featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName(p)))
                .ToArray(),
        });

    /// <summary>
    /// Get the protocol configs for a given CA that this system can actually run: a protocol
    /// turned off by its system feature flag is left out of the listing, and each remaining row
    /// carries any advisory about a configuration that cannot work on this CA.
    /// </summary>
    /// <remarks>
    /// A protocol disabled system-wide is refused at the edge by <c>ProtocolFeatureGateMiddleware</c>,
    /// so listing its configuration here showed an operator settings for something that cannot
    /// run. The row is filtered out of the response, never deleted — turning the flag back on
    /// restores the configuration exactly as it was.
    /// </remarks>
    [HttpGet("{caId:guid}")]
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

        var configs = await _db.CaProtocolConfigs
            .Include(c => c.SigningProfile)
            .Include(c => c.CertProfile)
            .Where(c => c.CaId == caId)
            .AsNoTracking()
            .Select(c => new
            {
                c.Id,
                c.CaId,
                c.Protocol,
                Enabled = c.IsEnabled,
                c.SigningProfileId,
                SigningProfileName = c.SigningProfile != null ? c.SigningProfile.Name : null,
                c.CertProfileId,
                CertProfileName = c.CertProfile != null ? c.CertProfile.Name : null,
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
            })
            .ToListAsync();

        // The CA's key algorithm, read from its certificate; see ProtocolCompatibility.
        var keyAlgorithm = ProtocolCompatibility.KeyAlgorithmOf(ca.Certificate);

        // What each protocol can do, from the protocol itself; see CapabilitiesOf. Protocols the
        // system does not serve are dropped entirely rather than listed as configured.
        return Ok(configs
            .Where(c => _featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName(c.Protocol)))
            .Select(c => new
            {
                Config = c,
                Capabilities = CapabilitiesOf(c.Protocol),
                Advisories = ProtocolCompatibility.Advisories(c.Protocol, keyAlgorithm),
            })
            .Select(x => new
            {
                x.Config.Id, x.Config.CaId, x.Config.Protocol, x.Config.Enabled,
                x.Config.SigningProfileId, x.Config.SigningProfileName,
                x.Config.CertProfileId, x.Config.CertProfileName,
                x.Config.EstRequireClientCert, x.Config.EstHttpAuthEnabled,
                x.Config.ScepChallengeRequired, x.Config.CmpRequireSignature, x.Config.CmpSignerConfigured,
                x.Config.AcmeRequireEab, x.Config.AcmeAllowedChallengeTypes, x.Config.AcmeAllowPrivateAddressValidation,
                x.Config.MsaeAllowUsernameToken, x.Config.MsaeAllowKerberos,
                x.Capabilities,
                x.Advisories,
            }));
    }

    /// <summary>
    /// Create or update a protocol config for a CA. A body that still sends
    /// <c>isPublicVisible</c> is accepted and the field ignored. A certificate profile outside the CA's scope
    /// (<see cref="ModularCA.Core.Authorization.CertProfileScope"/>) is refused (400), and so is a
    /// signing profile that does not issue from this CA's certificate.
    /// Requires step-up MFA verification via the X-MFA-Token header.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{caId:guid}/{protocol}")]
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
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UpdateProtocolConfig, caId.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

        var normalizedProtocol = protocol.ToUpperInvariant();

        // Refuse a combination the protocol itself cannot express — today, SCEP on a non-RSA
        // authority. Only when the request turns the protocol ON: an already-stored row is left
        // as it is, so this cannot strand a configuration that was saved before the check existed.
        if (request.Enabled)
        {
            var refusal = ProtocolCompatibility.RefusalForEnabling(
                normalizedProtocol, ProtocolCompatibility.KeyAlgorithmOf(ca.Certificate));
            if (refusal != null)
                return BadRequest(new { error = refusal });
        }

        if (request.SigningProfileId is Guid signingProfileId)
        {
            var signing = await _db.SigningProfiles.AsNoTracking()
                .Where(sp => sp.Id == signingProfileId)
                .Select(sp => new { sp.Name, sp.IssuerId })
                .FirstOrDefaultAsync();
            if (signing == null)
                return BadRequest(new { error = "Signing profile not found." });
            if (signing.IssuerId == null || signing.IssuerId != ca.CertificateId)
            {
                var stored = await _db.CaProtocolConfigs.AsNoTracking()
                    .AnyAsync(c => c.CaId == caId && c.Protocol == normalizedProtocol && c.SigningProfileId == signingProfileId);
                return BadRequest(new { error = ForeignSigningProfileMessage(ca, normalizedProtocol, signing.Name, signing.IssuerId, stored) });
            }
        }

        if (request.CertProfileId is Guid certProfileId)
        {
            var profile = await _db.CertProfiles.AsNoTracking()
                .Where(p => p.Id == certProfileId)
                .Select(p => new { p.SpaceId, p.CertificateAuthorityId })
                .FirstOrDefaultAsync();
            if (profile == null)
                return BadRequest(new { error = "Certificate profile not found." });
            if (!ModularCA.Core.Authorization.CertProfileScope.Admits(profile.SpaceId, profile.CertificateAuthorityId, ca.Id, ca.SpaceId))
                return BadRequest(new { error = "The certificate profile belongs to another scope than this CA.", code = ModularCA.Shared.Errors.ErrorCodes.CertProfileOutOfScope });
        }

        var config = await _db.CaProtocolConfigs
            .FirstOrDefaultAsync(c => c.CaId == caId && c.Protocol == normalizedProtocol);

        if (config == null)
        {
            config = new ModularCA.Shared.Entities.CaProtocolConfigEntity
            {
                CaId = caId,
                Protocol = normalizedProtocol,
            };
            _db.CaProtocolConfigs.Add(config);
        }

        config.IsEnabled = request.Enabled;
        config.SigningProfileId = request.SigningProfileId ?? config.SigningProfileId;
        config.CertProfileId = request.CertProfileId ?? config.CertProfileId;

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
        if (string.Equals(normalizedProtocol, "MSAE", StringComparison.OrdinalIgnoreCase) && !config.MsaeAllowUsernameToken && !config.MsaeAllowKerberos)
            return BadRequest(new { error = "At least one MSAE authentication method must stay enabled." });

        await _db.SaveChangesAsync();

        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(AuditActionType.ProtocolConfigUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "ProtocolConfig", $"{caId}/{normalizedProtocol}", new { config.Protocol, config.IsEnabled },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new
        {
            config.Id,
            config.CaId,
            config.Protocol,
            Enabled = config.IsEnabled,
            config.SigningProfileId,
            config.CertProfileId,
        });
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
/// protocol-specific fields apply only to their protocol; each nullable field left null keeps its
/// stored value.
/// </summary>
public class ProtocolConfigUpdateRequest
{
    /// <summary>Whether the protocol serves this CA. Turning it on is refused when the protocol cannot work with the CA's key, e.g. SCEP on a non-RSA CA.</summary>
    public bool Enabled { get; set; }
    /// <summary>Signing profile for certificates the protocol issues; must issue from this CA's current certificate. Null keeps the stored one.</summary>
    public Guid? SigningProfileId { get; set; }
    /// <summary>Certificate profile for certificates the protocol issues; must be within the CA's scope. Null keeps the stored one.</summary>
    public Guid? CertProfileId { get; set; }

    /// <summary>
    /// No longer read. The public pages list no enrollment endpoint, so there is nothing to show
    /// or hide; the field is still accepted so a client that sends it is not refused, and its
    /// value is not stored.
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
