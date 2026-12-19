using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Services;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Utils;
using ModularCA.Auth.Models;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Auth;

/// <summary>
/// mTLS client certificate endpoints for enrolling, listing, revoking, and verifying
/// mTLS credentials. A client certificate is one sign-in factor (<see cref="SignInFactors"/>): it
/// follows a password, or comes first when an authenticator app or security key follows it. It
/// never opens a session on its own and never satisfies step-up.
/// Certificates are signed by a CA configured per-group via <see cref="CaGroupEntity.MtlsSigningCaId"/>.
/// </summary>
[ApiController]
[Route("api/v1/auth/mtls")]
[Route("auth/mtls")]
[NodeRole(ProcessRole.Control)]
public class MtlsController : ControllerBase
{
    /// <summary>The caller identity mTLS enrollment signs under at the signer.</summary>
    private const string SignerCaller = "mtls-enrollment";

    private readonly ModularCADbContext _db;
    private readonly IDistributedCache _cache;
    private readonly IJwtTokenService _jwt;
    private readonly ICurrentUserService _currentUser;
    private readonly IAuditService _audit;
    private readonly ISigningService _signer;
    private readonly SystemConfig _config;
    private readonly ISecurityPolicyService _securityPolicy;
    private readonly ICertificateRevocationService _revocation;
    private readonly ModularCA.Auth.Services.IReplayGuard _replayGuard;
    private readonly ModularCA.Core.Services.INotificationService _notifications;

    /// <summary>
    /// Initializes a new instance of the <see cref="MtlsController"/> class.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="cache">Distributed cache for step-up tokens, pending MFA tokens and security stamps.</param>
    /// <param name="jwt">Issues the session tokens a certificate sign-in opens.</param>
    /// <param name="currentUser">The signed-in caller.</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="signer">Signs enrolled mTLS certificates.</param>
    /// <param name="config">System configuration.</param>
    /// <param name="securityPolicy">Security policy (lockout, OCSP requirement).</param>
    /// <param name="revocation">
    /// Revokes the certificate behind a credential its holder revokes, as every other revocation
    /// path does, so the CRL is regenerated and the revocation notified.
    /// </param>
    /// <param name="replayGuard">
    /// The atomic single-use claim that makes a pending-MFA token consumable once, across nodes
    /// (<see cref="PendingMfaToken.ConsumeAsync"/>).
    /// </param>
    /// <param name="notifications">Sends the account-locked notification when a failed certificate locks the account.</param>
    public MtlsController(
        ModularCADbContext db,
        IDistributedCache cache,
        IJwtTokenService jwt,
        ICurrentUserService currentUser,
        IAuditService audit,
        ISigningService signer,
        SystemConfig config,
        ISecurityPolicyService securityPolicy,
        ICertificateRevocationService revocation,
        ModularCA.Auth.Services.IReplayGuard replayGuard,
        ModularCA.Core.Services.INotificationService notifications)
    {
        _db = db;
        _cache = cache;
        _jwt = jwt;
        _currentUser = currentUser;
        _audit = audit;
        _signer = signer;
        _config = config;
        _securityPolicy = securityPolicy;
        _revocation = revocation;
        _replayGuard = replayGuard;
        _notifications = notifications;
    }

    /// <summary>
    /// Returns the current mTLS authentication configuration — whether the auth
    /// subdomain is enabled and the full URL the login UI should redirect to for
    /// the browser certificate picker. mTLS login is now SNI-gated on the main
    /// HTTPS listener; there is no longer a separate port.
    /// </summary>
    [HttpGet("auth-info")]
    [AllowAnonymous]
    public IActionResult GetAuthInfo()
    {
        var hasSubdomain = !string.IsNullOrWhiteSpace(_config.Mtls.AuthSubdomain);

        // Build the full subdomain URL. If AuthSubdomain is a short prefix (e.g. "mtls")
        // rather than an FQDN (e.g. "mtls.ca.example.com"), prepend it to PublicDomain.
        string? subdomainUrl = null;
        if (hasSubdomain)
        {
            var raw = _config.Mtls.AuthSubdomain.Trim();
            var fqdn = raw.Contains('.')
                ? raw  // Already an FQDN like "mtls.ca.example.com"
                : !string.IsNullOrWhiteSpace(_config.Https.PublicDomain)
                    ? $"{raw}.{_config.Https.PublicDomain}"  // Build "mtls" + "ca.example.com"
                    : raw;  // No PublicDomain configured, use as-is
            subdomainUrl = $"https://{fqdn}";
        }

        return Ok(new
        {
            enabled = hasSubdomain,
            subdomain = subdomainUrl,
        });
    }

    /// <summary>
    /// Returns the list of CAs the authenticated user is allowed to obtain mTLS certificates from,
    /// based on group memberships where <see cref="CaGroupEntity.MtlsSigningCaId"/> is configured.
    /// </summary>
    [Authorize]
    [HttpGet("allowed-cas")]
    public async Task<IActionResult> GetAllowedCas()
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        var allowedCas = await GetUserAllowedMtlsCasAsync(userId.Value);

        return Ok(allowedCas.Select(ca => new
        {
            caId = ca.Id,
            caName = ca.Name,
            caLabel = ca.Label
        }));
    }

    /// <summary>
    /// Enrolls a new mTLS client certificate for the authenticated user.
    /// Generates an RSA-2048 keypair, issues a client certificate signed by the specified CA,
    /// and returns a PKCS#12 file containing the certificate and private key.
    /// The PKCS#12 password is returned in the X-Pkcs12-Password response header.
    /// Returns 401 when unauthenticated, 403 on MFA step-up or CA authorization failures,
    /// 404 when the user or the CA certificate does not exist, and 409 when the CA
    /// exists but its signing key is currently unavailable (keystore state prevents signing).
    /// A CA in a PQC Only scope issues no sign-in certificate, whose key is always RSA 2048: 400
    /// <c>MCA-POL-002</c> before any key is generated (<see cref="PqcOnlyGuard.EnsureSignInCredentialAsync"/>).
    /// Step-up with an authenticator app or security key is always required; an account with
    /// neither is refused with 403 and told to set one up first, since a certificate is never a
    /// first or only factor to enroll.
    /// </summary>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("enroll")]
    public async Task<IActionResult> Enroll([FromBody] MtlsEnrollRequest request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        var hasTotpPrecheck = await _db.TotpSecrets.AnyAsync(t => t.UserId == userId.Value && t.IsVerified);
        var hasWebAuthnPrecheck = await _db.Fido2Credentials.AnyAsync(c => c.UserId == userId.Value);
        if (!hasTotpPrecheck && !hasWebAuthnPrecheck)
            return StatusCode(403, new { error = "Set up an authenticator app or security key first. Enrolling a client certificate needs step-up verification with one of them." });
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.MtlsEnroll))
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

        var user = await _db.Users.FindAsync(userId.Value);
        if (user == null)
            return NotFound(new { error = "User not found" });

        // Validate that the requested CA is in the user's allowed set
        var allowedCas = await GetUserAllowedMtlsCasAsync(userId.Value);
        var targetCa = allowedCas.FirstOrDefault(ca => ca.Id == request.CaId);
        if (targetCa == null)
            return StatusCode(403, new { error = "You are not authorized to enroll mTLS certificates from this CA" });

        // Load the CA certificate from the Certificates table
        var caCertEntity = await _db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == targetCa.CertificateId);
        if (caCertEntity == null || caCertEntity.RawCertificate == null)
            return NotFound(new { error = "CA certificate not found in certificate store" });

        await new PqcOnlyGuard(_db).EnsureSignInCredentialAsync(targetCa, HttpContext?.RequestAborted ?? CancellationToken.None);

        var caCertParser = new X509CertificateParser();
        var caCert = caCertParser.ReadCertificate(caCertEntity.RawCertificate);

        // The CA key is the signer's. The controller holds a reference and a context; the
        // signer judges whether this CA's key signs a certificate for this CA and space, and
        // records the decision, before any bytes are signed.
        var caKey = new KeyRef(caCertEntity.CertificateId);
        var signingContext = SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, targetCa.Id, targetCa.SpaceId) with
        {
            // For the signer's journal record: a sign-in certificate the account asked for itself.
            Issuance = new IssuanceOrigin(
                Answers: new IssuanceAnswers(ModularCA.Journal.AnswersKind.None, null),
                Belongs: new IssuanceBelongs(Space: targetCa.SpaceId?.ToString("D"),
                    OwnerKind: ModularCA.Journal.OwnerKind.User, Owner: userId.Value.ToString("D")),
                Protocol: "MtlsCredential",
                Requester: userId.Value.ToString("D")),
        };

        // Generate RSA-2048 keypair for the client cert
        var keyGenParams = new Org.BouncyCastle.Crypto.Parameters.RsaKeyGenerationParameters(
            BigInteger.ValueOf(65537), new SecureRandom(), 2048, 100);
        var rsaKeyGen = new RsaKeyPairGenerator();
        rsaKeyGen.Init(keyGenParams);
        var clientKeyPair = rsaKeyGen.GenerateKeyPair();

        // Build the client certificate
        var now = DateTime.UtcNow;
        var validTo = now.AddYears(1);
        // Generate 128-bit random serial number (CA/BF BR §7.1 requires ≥64 bits from CSPRNG)
        var serialBytes = new byte[16];
        System.Security.Cryptography.RandomNumberGenerator.Fill(serialBytes);
        serialBytes[0] &= 0x7F; // Ensure positive (MSB = 0)
        var serialNumber = new BigInteger(1, serialBytes);
        var subjectDn = new X509Name(SubjectDnText.Write(("CN", user.Username), ("O", "ModularCA mTLS")));

        var certGen = new X509V3CertificateGenerator();
        certGen.SetSerialNumber(serialNumber);
        certGen.SetIssuerDN(caCert.SubjectDN);
        certGen.SetSubjectDN(subjectDn);
        certGen.SetNotBefore(now);
        certGen.SetNotAfter(validTo);
        certGen.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(clientKeyPair.Public));

        // BasicConstraints - leaf
        certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));

        // Subject Key Identifier
        var leafPubKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(clientKeyPair.Public);
        certGen.AddExtension(X509Extensions.SubjectKeyIdentifier, false,
            X509ExtensionUtilities.CreateSubjectKeyIdentifier(leafPubKeyInfo));

        // Authority Key Identifier
        var caPubKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(caCert));
        certGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
            X509ExtensionUtilities.CreateAuthorityKeyIdentifier(caPubKeyInfo));

        // Key Usage: Digital Signature
        certGen.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.DigitalSignature));

        // Extended Key Usage: Client Authentication (1.3.6.1.5.5.7.3.2)
        certGen.AddExtension(X509Extensions.ExtendedKeyUsage, false,
            new ExtendedKeyUsage(new[] { new DerObjectIdentifier("1.3.6.1.5.5.7.3.2") }));

        // Sign the certificate through the signer. A refusal (the CA's key is not held, or
        // policy will not sign for this CA) surfaces as a conflict the user can report, not as
        // a certificate signed by something else.
        var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(caCert));
        X509Certificate clientCert;
        try
        {
            clientCert = certGen.Generate(new SigningServiceSignatureFactory(_signer, caKey, algorithm, signingContext));
        }
        catch (SigningRefusedException ex)
        {
            Serilog.Log.Warning(ex, "mTLS enrollment: the signer refused to sign with CA {CaId} ({Reason})", targetCa.Id, ex.Reason);
            return Conflict(new { error = "CA private key is not currently available for signing" });
        }

        // Compute thumbprint
        var sha256Hash = SHA256.HashData(clientCert.GetEncoded());
        var thumbprint = BitConverter.ToString(sha256Hash).Replace("-", "").ToUpperInvariant();
        var formattedSerial = CertificateUtil.FormatSerialNumber(clientCert.SerialNumber);

        // Save the certificate to the Certificates table
        var sha1Hash = SHA1.HashData(clientCert.GetEncoded());
        var sha1Thumbprint = BitConverter.ToString(sha1Hash).Replace("-", "").ToUpperInvariant();
        var thumbprintDict = new Dictionary<string, string>
        {
            { "SHA 1", sha1Thumbprint },
            { "SHA 256", thumbprint }
        };

        var certPem = CertificateUtil.ExportCertificateToPem(clientCert);

        var certInfoModel = new CertificateInfoModel
        {
            Pem = certPem,
            SubjectDN = clientCert.SubjectDN.ToString(),
            Issuer = clientCert.IssuerDN.ToString(),
            SerialNumber = formattedSerial,
            NotBefore = clientCert.NotBefore,
            NotAfter = clientCert.NotAfter,
            IsCA = false,
            Revoked = false,
            RevocationReason = string.Empty,
            Thumbprints = JsonSerializer.Serialize(thumbprintDict),
            KeyUsages = new List<string> { "DigitalSignature" },
            ExtendedKeyUsages = new List<string> { "1.3.6.1.5.5.7.3.2" },
            SubjectAlternativeNames = new List<string>()
        };

        var certEntity = new CertificateEntity
        {
            SerialNumber = certInfoModel.SerialNumber,
            SubjectDN = certInfoModel.SubjectDN,
            Pem = certInfoModel.Pem,
            Issuer = certInfoModel.Issuer,
            NotBefore = certInfoModel.NotBefore,
            NotAfter = certInfoModel.NotAfter,
            Thumbprints = certInfoModel.Thumbprints,
            IsCA = false,


            Revoked = false,
            RevocationReason = string.Empty,
            RawCertificate = clientCert.GetEncoded(),
            SubjectAlternativeNamesJson = "[]",
            KeyUsagesJson = JsonSerializer.Serialize(certInfoModel.KeyUsages),
            ExtendedKeyUsagesJson = JsonSerializer.Serialize(certInfoModel.ExtendedKeyUsages),
            // mTLS client cert is signed by caCertEntity (targetCa's cert).
            IssuerCertificateId = caCertEntity.CertificateId,
        };

        _db.Certificates.Add(certEntity);
        await _db.SaveChangesAsync();

        // Create the mTLS credential record
        var mtlsCredential = new MtlsCredentialEntity
        {
            UserId = userId.Value,
            CertificateId = certEntity.CertificateId,
            SigningCaId = targetCa.Id,
            Thumbprint = thumbprint,
            SerialNumber = formattedSerial,
            DeviceName = request.DeviceName,
            IssuedAt = now,
            ExpiresAt = validTo,
            IsRevoked = false
        };

        _db.MtlsCredentials.Add(mtlsCredential);

        // Mark MFA enrollment if this is the user's first MFA method
        if (user.MfaEnrolledAt == null)
        {
            user.MfaEnrolledAt = DateTime.UtcNow;
            _db.Users.Update(user);
        }

        await _db.SaveChangesAsync();

        await _audit.LogAsync(
            Shared.Enums.AuditActionType.UserUpdated,
            userId.Value,
            user.Username,
            details: new { Action = "MtlsEnrolled", DeviceName = request.DeviceName, CaId = request.CaId, SerialNumber = formattedSerial },
            sourceIp: HttpContext?.Connection.RemoteIpAddress?.ToString());

        // Build PKCS#12
        var pkcs12Password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        var pkcs12Bytes = Pkcs12Codec.Write("mtls-client", clientKeyPair.Private, [clientCert, caCert], pkcs12Password);

        Response.Headers.Append("X-Pkcs12-Password", pkcs12Password);
        Response.Headers.Append("Access-Control-Expose-Headers", "X-Pkcs12-Password");

        return File(pkcs12Bytes, "application/x-pkcs12", $"mtls-{user.Username}.p12");
    }

    /// <summary>
    /// Lists all mTLS credentials for the authenticated user, including device name,
    /// serial number, issuance and expiration dates, revocation status, and signing CA name.
    /// </summary>
    [Authorize]
    [HttpGet("credentials")]
    public async Task<IActionResult> ListCredentials()
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        var credentials = await _db.MtlsCredentials
            .Where(c => c.UserId == userId.Value)
            .Include(c => c.SigningCa)
            .OrderByDescending(c => c.IssuedAt)
            .Select(c => new
            {
                id = c.Id,
                deviceName = c.DeviceName,
                serialNumber = c.SerialNumber,
                issuedAt = c.IssuedAt,
                expiresAt = c.ExpiresAt,
                isRevoked = c.IsRevoked,
                signingCaName = c.SigningCa.Name
            })
            .ToListAsync();

        return Ok(credentials);
    }

    /// <summary>
    /// Revokes an mTLS credential by ID. Requires step-up MFA verification via X-MFA-Token header.
    /// Cannot revoke the user's last remaining MFA method. Revokes the credential and ends every
    /// session of the account (the current one included) in one save, since a session does not
    /// record which credential opened it; then revokes the underlying certificate through the
    /// revocation service (<see cref="RevokeCredentialCertificateAsync"/>).
    /// </summary>
    /// <param name="id">The credential to revoke; it must belong to the caller.</param>
    /// <param name="mfaToken">The step-up token for <see cref="StepUpOps.MtlsDelete"/> on this credential.</param>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpDelete("credentials/{id}")]
    public async Task<IActionResult> RevokeCredential(Guid id, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        // Require step-up MFA verification
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.MtlsDelete, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

        var credential = await _db.MtlsCredentials.FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId.Value);
        if (credential == null)
            return NotFound(new { error = "mTLS credential not found" });

        if (credential.IsRevoked)
            return Conflict(new { error = "Credential is already revoked" });

        // Prevent removal of last MFA method
        var hasTotp = await _db.TotpSecrets.AnyAsync(t => t.UserId == userId.Value && t.IsVerified);
        var hasWebAuthn = await _db.Fido2Credentials.AnyAsync(c => c.UserId == userId.Value);
        var otherActiveMtls = await _db.MtlsCredentials.Where(await ModularCA.Core.Helpers.MtlsCredentialStatus.UsableAsync(_db, DateTime.UtcNow)).AnyAsync(c =>
            c.UserId == userId.Value && c.Id != id);

        if (!hasTotp && !hasWebAuthn && !otherActiveMtls)
            return StatusCode(409, new { error = "Cannot revoke your only MFA method. Set up another MFA method first." });

        var now = DateTime.UtcNow;
        credential.IsRevoked = true;
        credential.RevokedAt = now;

        // Refresh tokens do not record the credential that opened them, so every session ends.
        var ended = await UserSessionTermination.EndAllSessionsAsync(_db, [userId.Value], now);
        await _db.SaveChangesAsync();
        await UserSessionTermination.InvalidateStampCacheAsync(_cache, [userId.Value]);

        // Emit the dedicated MfaMtlsRemoved action type instead of
        // the generic UserUpdated, and capture the source IP. Keeps MFA revocation
        // detection queries consistent across TOTP/WebAuthn/mTLS.
        await _currentUser.EnsureLoadedAsync();
        await _audit.LogAsync(
            Shared.Enums.AuditActionType.MfaMtlsRemoved,
            userId.Value,
            _currentUser.User?.Username,
            targetEntityType: "MtlsCredential",
            targetEntityId: id.ToString(),
            details: new { Action = "MtlsRevoked", CredentialId = id, SerialNumber = credential.SerialNumber },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        foreach (var e in ended)
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserSessionsEnded,
                userId.Value,
                _currentUser.User?.Username,
                targetEntityType: "User",
                targetEntityId: e.UserId.ToString(),
                details: new { reason = "mtls_credential_revoked", credentialId = id, certificateId = credential.CertificateId, refreshTokensRevoked = e.RefreshTokensRevoked },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        }

        if (credential.CertificateId is Guid certificateId)
            await RevokeCredentialCertificateAsync(certificateId, id, userId.Value);

        return Ok(new { message = "mTLS credential revoked. Every session of this account has been signed out; sign in again." });
    }

    /// <summary>
    /// Revokes the certificate behind a credential its holder has just revoked, through the
    /// revocation service as every other revocation path does, so the issuing CA's CRL is
    /// regenerated and the revocation notified, and audits it as <c>CertificateRevoked</c>. This
    /// used to set the certificate row's revocation fields directly, which did none of that. The
    /// credential is already revoked and its holder's sessions ended, so the service finds no
    /// holder left to sign out. A certificate already revoked or on hold is left as it is, as
    /// before; one revoked by another path between the check and the call is not an error, and
    /// neither is one deleted in between: there is nothing left to revoke, and the credential
    /// itself is already revoked. The certificate's revocation follows from the credential's,
    /// which is already committed, so its fact takes the queue
    /// (<see cref="RevocationJournaling.Queued"/>) rather than refusing after the fact.
    /// </summary>
    /// <param name="certificateId">The credential's certificate.</param>
    /// <param name="credentialId">The credential that was revoked.</param>
    /// <param name="userId">The holder, who revoked it.</param>
    private async Task RevokeCredentialCertificateAsync(Guid certificateId, Guid credentialId, Guid userId)
    {
        if (!await _db.Certificates.AsNoTracking().AnyAsync(c => c.CertificateId == certificateId && !c.Revoked))
            return;

        try
        {
            await _revocation.RevokeCertificateAsync(certificateId, null, RevocationReason.Superseded, null,
                new RevocationActor(null, "system"), RevocationJournaling.Queued);
        }
        catch (ModularCA.Shared.Errors.ResourceNotFoundException)
        {
            return;
        }
        catch (ModularCA.Shared.Errors.CertificateRevocationStateException)
        {
            if (await _db.Certificates.AsNoTracking().AnyAsync(c => c.CertificateId == certificateId && c.Revoked))
                return;
            throw;
        }

        await _audit.LogAsync(
            Shared.Enums.AuditActionType.CertificateRevoked,
            userId,
            _currentUser.User?.Username,
            targetEntityType: "Certificate",
            targetEntityId: certificateId.ToString(),
            details: new { Reason = nameof(RevocationReason.Superseded), SelfService = true, CredentialId = credentialId },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
    }

    /// <summary>
    /// Verifies mTLS during the login MFA flow. Reads the client certificate from the TLS connection,
    /// validates it against the user's stored mTLS credentials, and issues the session on success,
    /// recorded as opened by a password and a certificate. Where
    /// <see cref="SignInFactors.CertificateMayFollowPassword"/> does not allow the certificate (an
    /// enforced group, or a system-group member with an authenticator app or security key) it is
    /// refused with 403. <c>mfa_setup_required</c> comes from <see cref="SignInFactors.SetupRequired"/>,
    /// as at every sign-in and refresh, so a system-group member without an authenticator app or
    /// security key gets a session confined to enrolling one.
    /// Accepts the temporary MFA token from the login endpoint (no JWT required), consumed once,
    /// also against concurrent requests on other nodes (<see cref="PendingMfaToken.ConsumeAsync"/>);
    /// a token minted by a certificate login is refused, since one certificate is not two factors.
    /// A credential whose certificate is revoked or on hold is refused and audited, and a valid
    /// DPoP proof binds the new session's refresh token to the proving key. A certificate that
    /// fails chain validation counts as a failed attempt, and one that locks the account sends the
    /// account-locked notification, as at password sign-in. The session wears the
    /// user's default access badge when they have one.
    /// </summary>
    /// <remarks>
    /// <c>[AllowAnonymous]</c> is required, not optional. <c>StartModularCA</c> sets a
    /// <c>FallbackPolicy</c> of <c>RequireAuthenticatedUser</c>, so without it this endpoint
    /// answered 401 before the body ever ran — while its own summary promised "no JWT required",
    /// which is the whole point of an MFA-completion step. mTLS as a second factor was therefore
    /// unreachable. <c>TotpController.Verify</c> carries the identical summary AND the attribute;
    /// this is the sibling that was missed.
    /// </remarks>
    [AllowAnonymous]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("verify")]
    public async Task<IActionResult> Verify([FromBody] MtlsMfaVerifyRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.MfaToken))
            return BadRequest(new { error = "MFA token is required" });

        var pending = await PendingMfaToken.ConsumeAsync(_cache, _replayGuard, request.MfaToken);
        if (pending is not { } pendingEntry)
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        var userId = pendingEntry.UserId;
        if (pendingEntry.IsCertificateFirst)
        {
            await AuditCertificateAsBothFactorsAsync(userId, "mtls-verify");
            return Unauthorized(new { error = "A client certificate cannot complete a sign-in that began with a client certificate. Use your authenticator app or security key." });
        }

        var user = await _db.Users.FindAsync(userId);
        if (user == null)
            return Unauthorized(new { error = "User not found" });

        // Read client certificate from the TLS connection
        var clientCert = await HttpContext.Connection.GetClientCertificateAsync();
        if (clientCert == null)
            return Unauthorized(new { error = "No client certificate presented. Ensure your browser or client is configured with the mTLS certificate." });

        // Compute SHA-256 thumbprint of the presented certificate
        var thumbprint = clientCert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256);

        // Look up the credential for this user and thumbprint
        var match = await MtlsCredentialStatus.FindForAuthenticationAsync(_db, thumbprint, userId, DateTime.UtcNow);
        var credential = match.Credential;

        if (credential == null)
            return Unauthorized(new { error = "Client certificate does not match any active mTLS credential for this user" });
        if (!match.Authenticates)
        {
            await AuditRefusedCredentialAsync(user.Id, user.Username, match, thumbprint, "mtls-verify");
            return Unauthorized(new { error = "This client certificate has been revoked and can no longer be used to sign in" });
        }

        // Validate the presented cert chains to the enrolled signing CA.
        // Thumbprint equality alone does not prove issuer binding.
        var chainOk = await MtlsChainValidator.ValidateAgainstCredentialCaAsync(
            _db, credential.SigningCaId, clientCert,
            requireRevocationCheck: (await _securityPolicy.GetAsync()).RequireMtlsOcspCheck);
        if (!chainOk)
        {
            var failedFrom = HttpContext.Connection.RemoteIpAddress?.ToString();
            await SignInFailures.CountAsync(_db, user, _securityPolicy, _notifications, "client certificate", failedFrom);
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: failedFrom, success: false,
                details: new { reason = "cert_chain_validation_failed", thumbprint, signingCaId = credential.SigningCaId },
                errorMessage: "LoginFailed");
            return Unauthorized(new { error = "Client certificate failed chain validation" });
        }

        MetricsService.AuthMfaVerificationsTotal.WithLabels("mtls").Inc();

        // Emit the dedicated MfaMtlsVerified action
        // symmetric with MfaTotpVerified / MfaWebAuthnVerified so SIEM rules can
        // filter on a stable enum string instead of parsing the TwoFactor detail
        // out of UserLogin rows. UserLogin is still emitted further below so the
        // login-event stream stays intact for session-tracking queries.
        await _audit.LogAsync(
            Shared.Enums.AuditActionType.MfaMtlsVerified,
            user.Id, user.Username,
            targetEntityType: "MtlsCredential",
            targetEntityId: credential.Id.ToString(),
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            details: new { Thumbprint = thumbprint, SigningCaId = credential.SigningCaId, SerialNumber = credential.SerialNumber });

        // MFA is complete; issue the JWT.
        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        // Re-check account state at issuance. The gate ran when the MFA token was minted, but
        // that was up to MfaSessionTtlSeconds ago (clamped to 900s) — long enough for an
        // administrator to disable or lock the account while its owner is part-way through MFA.
        if (AccountStateGate.IsBlocked(user, out var blockedAtIssue))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = blockedAtIssue, Flow = "mtls-verify" },
                success: false);
            return StatusCode(403, new { error = AccountStateGate.ClientMessage });
        }

        var standing = await CertificateAfterPasswordAsync(user.Id);
        if (!standing.Allowed)
        {
            await AuditCertificateNotAcceptedAsync(user, "mtls-verify");
            return StatusCode(403, new { error = CertificateNotAcceptedMessage });
        }
        var factors = SignInFactors.Of(SignInFactors.Password, SignInFactors.Certificate);
        var defaultBadge = await GetDefaultBadgeAsync(user.Id);
        var (Token, ExpiresAt) = _jwt.GenerateToken(user, standing.Groups, sourceIp, mfaSetupRequired: standing.SetupRequired, badge: defaultBadge, factors: factors);
        var userAgentHash = ModularCA.Auth.Utils.FingerprintUtil.ComputeUserAgentHash(Request.Headers.UserAgent.ToString());
        var refreshToken = _jwt.GenerateRefreshToken(user.Id, sourceIp, (await _securityPolicy.GetAsync()).MaxSessionLifetimeHours, userAgentHash, await GetDpopJktAsync(), factors: factors);
        refreshToken.AccessBadgeId = defaultBadge?.Id;
        // Plaintext is returned to the client; DB stores the hash.
        var refreshPlaintext = refreshToken.PlaintextTokenForClient ?? refreshToken.Token;

        user.LastLoginAt = DateTime.UtcNow;
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;

        _db.RefreshTokens.Add(refreshToken);
        _db.Users.Update(user);
        await _db.SaveChangesAsync();

        // Enforce concurrent session limit
        if ((await _securityPolicy.GetAsync()).MaxConcurrentSessions > 0)
        {
            var activeTokens = await _db.RefreshTokens
                .Where(t => t.UserId == user.Id && !t.IsRevoked && t.ExpiresAt > DateTime.UtcNow)
                .OrderByDescending(t => t.CreatedAt)
                .ToListAsync();

            if (activeTokens.Count > (await _securityPolicy.GetAsync()).MaxConcurrentSessions)
            {
                var tokensToRevoke = activeTokens.Skip((await _securityPolicy.GetAsync()).MaxConcurrentSessions);
                foreach (var old in tokensToRevoke)
                {
                    old.IsRevoked = true;
                    old.RevokedAt = DateTime.UtcNow;
                }
                await _db.SaveChangesAsync();
            }
        }

        await _audit.LogAsync(
            Shared.Enums.AuditActionType.UserLogin,
            user.Id,
            user.Username,
            sourceIp: sourceIp,
            details: new { TwoFactor = "mTLS", Thumbprint = thumbprint });

        return Ok(new LoginResponse
        {
            Token = Token,
            ExpiresAt = ExpiresAt,
            RefreshToken = refreshPlaintext,
            MfaSetupRequired = standing.SetupRequired ? true : null,
            IdleTimeoutMinutes = SessionIdle.Effective((await _securityPolicy.GetAsync()).SessionIdleTimeoutMinutes)
        });
    }

    /// <summary>
    /// Cookie name for the cross-subdomain mTLS handoff cookie. Set by
    /// <see cref="PrepareRedirect"/> on the main origin with <c>Domain=</c> scoped to the
    /// shared parent of the main and mTLS hosts so the browser sends it to the auth
    /// subdomain on the subsequent navigation. Replaces the prior <c>?mfaToken=</c> query
    /// parameter, which leaked the token to referer headers, server logs, and browser
    /// history.
    /// </summary>
    private const string MfaHandoffCookie = "MfaMtlsHandoff";

    /// <summary>
    /// Audits a client certificate refused because its certificate is revoked, on hold or no longer
    /// on record (<see cref="MtlsCredentialMatch.AuditReason"/>), as a failed sign-in of its owner.
    /// </summary>
    private Task AuditRefusedCredentialAsync(Guid userId, string? username, MtlsCredentialMatch match, string thumbprint, string flow)
        => _audit.LogAsync(
            Shared.Enums.AuditActionType.UserLoginFailed,
            userId, username,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), success: false,
            details: new { reason = match.AuditReason, Flow = flow, thumbprint, credentialId = match.Credential?.Id, certificateId = match.Credential?.CertificateId },
            errorMessage: "LoginFailed");

    /// <summary>Audits a refused attempt to complete a certificate-first sign-in with a client certificate.</summary>
    private async Task AuditCertificateAsBothFactorsAsync(Guid userId, string flow)
    {
        var username = (await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId))?.Username;
        await _audit.LogAsync(
            Shared.Enums.AuditActionType.UserLoginFailed,
            userId, username,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), success: false,
            details: new { reason = "certificate_as_second_factor_after_certificate", Flow = flow },
            errorMessage: "LoginFailed");
    }

    /// <summary>
    /// Cookie that ties a redirect sign-in's one-time code to the browser that started the flow
    /// (<see cref="SetFlowBinding"/>). HttpOnly, Secure and SameSite=Strict like the other auth
    /// cookies, scoped like <see cref="MfaHandoffCookie"/> so both hosts read it.
    /// </summary>
    private const string FlowBindingCookie = "MtlsFlowBinding";

    /// <summary>How long a redirect sign-in may take from its start to the code exchange.</summary>
    private static readonly TimeSpan FlowBindingLifetime = TimeSpan.FromMinutes(5);

    /// <summary>How long an exchanged code's claim is remembered; longer than the code lives.</summary>
    private static readonly TimeSpan ExchangeClaimLifetime = TimeSpan.FromMinutes(2);

    /// <summary>The answer when a certificate may not follow the password (<see cref="SignInFactors.CertificateMayFollowPassword"/>).</summary>
    private const string CertificateNotAcceptedMessage =
        "A client certificate cannot finish this sign-in. Use your authenticator app or security key.";

    /// <summary>
    /// What a certificate after a password means for <paramref name="userId"/>: whether it is
    /// allowed (<see cref="SignInFactors.CertificateMayFollowPassword"/>), the groups for the token,
    /// and whether the session is confined to enrollment (<see cref="SignInFactors.SetupRequired"/>).
    /// A security key counts only while WebAuthn is on.
    /// </summary>
    private async Task<(bool Allowed, bool SetupRequired, List<CaGroupEntity> Groups)> CertificateAfterPasswordAsync(Guid userId)
    {
        var groups = await _db.CaGroupMembers
            .Where(gm => gm.UserId == userId)
            .Include(gm => gm.Group)
            .Select(gm => gm.Group)
            .ToListAsync();
        var hasTotp = await _db.TotpSecrets.AnyAsync(t => t.UserId == userId && t.IsVerified);
        var hasWebAuthn = _config.WebAuthn.Enabled && await _db.Fido2Credentials.AnyAsync(c => c.UserId == userId);
        var systemGroupMember = groups.Any(g => g.IsSystemGroup);
        var allowed = SignInFactors.CertificateMayFollowPassword(
            systemGroupMember, SignInFactors.IsMfaEnforced(_config.WebAuthn.EnforceForGroups, groups), hasTotp, hasWebAuthn);
        return (allowed, SignInFactors.SetupRequired(systemGroupMember, hasTotp, hasWebAuthn, hasCertificate: true), groups);
    }

    /// <summary>Audits a certificate refused as the second factor after a password.</summary>
    private Task AuditCertificateNotAcceptedAsync(UserEntity user, string flow)
        => _audit.LogAsync(
            Shared.Enums.AuditActionType.UserLoginFailed,
            user.Id, user.Username,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), success: false,
            details: new { reason = "certificate_not_accepted_as_second_factor", Flow = flow },
            errorMessage: "LoginFailed");

    /// <summary>The cookie options for <see cref="FlowBindingCookie"/>, for setting and deleting it.</summary>
    private Microsoft.AspNetCore.Http.CookieOptions FlowBindingCookieOptions() => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Strict,
        Domain = ComputeHandoffCookieDomain(),
        Path = "/",
        MaxAge = FlowBindingLifetime,
    };

    /// <summary>
    /// Sets a new <see cref="FlowBindingCookie"/> on this response and returns the hash of its
    /// value, which the one-time code is stored with. Only the browser that receives the cookie can
    /// exchange the code (<see cref="ExchangeCode"/>), so a code handed to another browser in a
    /// link signs nobody in there.
    /// </summary>
    private string SetFlowBinding()
    {
        var value = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        Response.Cookies.Append(FlowBindingCookie, value, FlowBindingCookieOptions());
        return HashFlowBinding(value);
    }

    /// <summary>The stored form of a flow-binding value.</summary>
    private static string HashFlowBinding(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    /// <summary>Stores a one-time code's payload for 30 seconds, with the hash of the flow binding it belongs to.</summary>
    private Task StoreCodeAsync(string code, string bindingHash, object payload)
        => _cache.SetStringAsync($"mtls-code:{code}",
            JsonSerializer.Serialize(new { Binding = bindingHash, Payload = payload }),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(30) });

    /// <summary>
    /// Sets a short-lived, HttpOnly, Secure cookie carrying the MFA token, scoped to the
    /// shared parent of the main and mTLS subdomains so the subsequent navigation to the
    /// mTLS subdomain's <see cref="VerifyRedirect"/> can read it. Operators call this from
    /// the main origin BEFORE navigating to the mTLS subdomain — the response sets the
    /// cookie and returns 200; the UI then does <c>window.location.href = subdomain URL</c>
    /// without any query parameter. Validates the MFA token exists in cache (without
    /// consuming it — <see cref="VerifyRedirect"/> does the consume), and refuses one minted by a
    /// certificate login. This is where the flow starts, so it also sets the
    /// <see cref="FlowBindingCookie"/> the one-time code will be bound to.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("prepare-redirect")]
    [AllowAnonymous]
    public async Task<IActionResult> PrepareRedirect([FromBody] MtlsPrepareRedirectRequest request)
    {
        if (string.IsNullOrWhiteSpace(request?.MfaToken))
            return BadRequest(new { error = "mfaToken is required" });

        // Validate (don't consume) — the actual consume happens in VerifyRedirect under the
        // mTLS-authenticated TLS handshake. This pre-check just rejects obviously stale
        // tokens early so the operator gets a clean error before the cert picker pops up.
        var pending = await PendingMfaToken.PeekAsync(_cache, request.MfaToken);
        if (pending == null)
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        if (pending.Value.IsCertificateFirst)
            return Unauthorized(new { error = "A client certificate cannot complete a sign-in that began with a client certificate. Use your authenticator app or security key." });

        var cookieDomain = ComputeHandoffCookieDomain();
        var cookieMaxAge = TimeSpan.FromSeconds(60); // generous for the user to click through the cert picker

        Response.Cookies.Append(MfaHandoffCookie, request.MfaToken, new Microsoft.AspNetCore.Http.CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = Microsoft.AspNetCore.Http.SameSiteMode.None, // cross-subdomain GET navigation
            Domain = cookieDomain,
            Path = "/",
            MaxAge = cookieMaxAge,
        });
        SetFlowBinding();

        return Ok(new { ok = true });
    }

    /// <summary>
    /// Browser-navigation mTLS verification endpoint. Unlike the POST /verify endpoint (which
    /// uses fetch and can't trigger TLS renegotiation), this GET endpoint forces the browser
    /// to navigate here directly, triggering a fresh TLS handshake and the certificate picker.
    /// On success, redirects back to the admin UI with a one-time auth code in the query; the
    /// session is bound to a DPoP key when that code is exchanged (<see cref="ExchangeCode"/>).
    /// The code is bound to the <see cref="FlowBindingCookie"/> <see cref="PrepareRedirect"/> set,
    /// and a request without that cookie is sent back with <c>error=browser_mismatch</c>.
    /// A credential whose certificate is revoked or on hold is refused and audited; a certificate
    /// that fails chain validation counts as a failed attempt and can lock the account, as at
    /// <see cref="Verify"/>. The certificate must be allowed after a password
    /// (<see cref="SignInFactors.CertificateMayFollowPassword"/>, else <c>error=certificate_not_accepted</c>),
    /// and the session carries <c>mfa_setup_required</c> as <see cref="Verify"/> computes it.
    /// <para>
    /// Reads the MFA token only from the <see cref="MfaHandoffCookie"/> cookie set by
    /// <see cref="PrepareRedirect"/>; there is no query-string form. The cookie keeps the token
    /// out of referer headers, server logs, and browser history.
    /// </para>
    /// The token is consumed once, also against concurrent requests on other nodes
    /// (<see cref="PendingMfaToken.ConsumeAsync"/>), and one minted by a certificate login is refused. The session
    /// wears the user's default access badge when they have one.
    /// </summary>
    /// <remarks>
    /// <c>[AllowAnonymous]</c> for the same reason as <see cref="Verify"/>: the caller is
    /// part-way through login and holds only a temporary MFA token, so the global
    /// <c>RequireAuthenticatedUser</c> fallback made this endpoint answer 401 unconditionally.
    /// </remarks>
    [AllowAnonymous]
    [HttpGet("verify-redirect")]
    public async Task<IActionResult> VerifyRedirect()
    {
        var mainOrigin = ResolveMainOrigin();

        // Cookie only. A query-string fallback survived the introduction of the cookie handoff
        // and undid it: the SPA never sent the query form, but anyone holding a token from a
        // log line could.
        var mfaToken = Request.Cookies[MfaHandoffCookie];
        var binding = Request.Cookies[FlowBindingCookie];

        // Always clear the handoff cookie on the way through so a refresh of this URL
        // doesn't accidentally re-attempt with a stale token.
        if (Request.Cookies.ContainsKey(MfaHandoffCookie))
        {
            var clearDomain = ComputeHandoffCookieDomain();
            Response.Cookies.Delete(MfaHandoffCookie, new Microsoft.AspNetCore.Http.CookieOptions
            {
                Domain = clearDomain,
                Path = "/",
                Secure = true,
                SameSite = Microsoft.AspNetCore.Http.SameSiteMode.None,
            });
        }

        // Try to read the client cert
        var clientCert = await HttpContext.Connection.GetClientCertificateAsync();
        if (clientCert == null)
        {
            // No client cert presented — browser didn't have one or issuing CA isn't trusted.
            return Redirect($"{mainOrigin}/login?error=no_certificate");
        }

        if (string.IsNullOrWhiteSpace(mfaToken))
            return Redirect($"{mainOrigin}/login?error=mfa_token_missing");
        if (string.IsNullOrWhiteSpace(binding))
            return Redirect($"{mainOrigin}/login?error=browser_mismatch");

        var pending = await PendingMfaToken.ConsumeAsync(_cache, _replayGuard, mfaToken);
        if (pending is not { } pendingEntry)
            return Redirect($"{mainOrigin}/login?error=mfa_expired");
        var userId = pendingEntry.UserId;
        if (pendingEntry.IsCertificateFirst)
        {
            await AuditCertificateAsBothFactorsAsync(userId, "mtls-verify-redirect");
            return Redirect($"{mainOrigin}/login?error=mfa_method_not_allowed");
        }

        var user = await _db.Users.FindAsync(userId);
        if (user == null)
            return Redirect($"{mainOrigin}/login?error=user_not_found");

        // clientCert was already obtained above (non-null if we reached here)
        var thumbprint = clientCert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256);

        var match = await MtlsCredentialStatus.FindForAuthenticationAsync(_db, thumbprint, userId, DateTime.UtcNow);
        var credential = match.Credential;

        if (credential == null)
            return Redirect($"{mainOrigin}/login?error=cert_not_matched");
        if (!match.Authenticates)
        {
            await AuditRefusedCredentialAsync(user.Id, user.Username, match, thumbprint, "mtls-verify-redirect");
            return Redirect($"{mainOrigin}/login?error=cert_revoked");
        }

        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

        // Full chain validation against the enrolled signing CA.
        var chainOkRedirect = await MtlsChainValidator.ValidateAgainstCredentialCaAsync(
            _db, credential.SigningCaId, clientCert,
            requireRevocationCheck: (await _securityPolicy.GetAsync()).RequireMtlsOcspCheck);
        if (!chainOkRedirect)
        {
            await SignInFailures.CountAsync(_db, user, _securityPolicy, _notifications, "client certificate", sourceIp);
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp, success: false,
                details: new { reason = "cert_chain_validation_failed", Flow = "mtls-verify-redirect", thumbprint, signingCaId = credential.SigningCaId },
                errorMessage: "LoginFailed");
            return Redirect($"{mainOrigin}/login?error=cert_chain_invalid");
        }

        // Dedicated MfaMtlsVerified emission (see /verify).
        await _audit.LogAsync(
            Shared.Enums.AuditActionType.MfaMtlsVerified,
            user.Id, user.Username,
            targetEntityType: "MtlsCredential",
            targetEntityId: credential.Id.ToString(),
            sourceIp: sourceIp,
            details: new { Thumbprint = thumbprint, SigningCaId = credential.SigningCaId, SerialNumber = credential.SerialNumber, Flow = "verify-redirect" });

        // Re-check account state at issuance. The gate ran when the MFA token was minted, but
        // that was up to MfaSessionTtlSeconds ago (clamped to 900s) — long enough for an
        // administrator to disable or lock the account while its owner is part-way through MFA.
        if (AccountStateGate.IsBlocked(user, out var blockedAtIssue))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = blockedAtIssue, Flow = "mtls-verify-redirect" },
                success: false);
            return Redirect($"{mainOrigin}/login?error=account_locked");
        }

        var standing = await CertificateAfterPasswordAsync(user.Id);
        if (!standing.Allowed)
        {
            await AuditCertificateNotAcceptedAsync(user, "mtls-verify-redirect");
            return Redirect($"{mainOrigin}/login?error=certificate_not_accepted");
        }
        var factors = SignInFactors.Of(SignInFactors.Password, SignInFactors.Certificate);
        var defaultBadge = await GetDefaultBadgeAsync(user.Id);
        var (Token, ExpiresAt) = _jwt.GenerateToken(user, standing.Groups, sourceIp, mfaSetupRequired: standing.SetupRequired, badge: defaultBadge, factors: factors);
        var userAgentHash = ModularCA.Auth.Utils.FingerprintUtil.ComputeUserAgentHash(Request.Headers.UserAgent.ToString());
        var refreshToken = _jwt.GenerateRefreshToken(user.Id, sourceIp, (await _securityPolicy.GetAsync()).MaxSessionLifetimeHours, userAgentHash, factors: factors);
        refreshToken.AccessBadgeId = defaultBadge?.Id;
        var refreshPlaintext = refreshToken.PlaintextTokenForClient ?? refreshToken.Token;

        user.LastLoginAt = DateTime.UtcNow;
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;

        _db.RefreshTokens.Add(refreshToken);
        _db.Users.Update(user);
        await _db.SaveChangesAsync();

        // Enforce concurrent session limit
        if ((await _securityPolicy.GetAsync()).MaxConcurrentSessions > 0)
        {
            var activeTokens = await _db.RefreshTokens
                .Where(t => t.UserId == user.Id && !t.IsRevoked && t.ExpiresAt > DateTime.UtcNow)
                .OrderByDescending(t => t.CreatedAt)
                .ToListAsync();

            if (activeTokens.Count > (await _securityPolicy.GetAsync()).MaxConcurrentSessions)
            {
                var tokensToRevoke = activeTokens.Skip((await _securityPolicy.GetAsync()).MaxConcurrentSessions);
                foreach (var old in tokensToRevoke)
                {
                    old.IsRevoked = true;
                    old.RevokedAt = DateTime.UtcNow;
                }
                await _db.SaveChangesAsync();
            }
        }

        await _audit.LogAsync(
            Shared.Enums.AuditActionType.UserLogin,
            user.Id,
            user.Username,
            sourceIp: sourceIp,
            details: new { TwoFactor = "mTLS", Thumbprint = thumbprint });

        // Generate one-time authorization code instead of putting tokens in URL fragment
        var authCode = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await StoreCodeAsync(authCode, HashFlowBinding(binding),
            new { Token, ExpiresAt = ExpiresAt.ToString("O"), RefreshToken = refreshPlaintext, MfaSetupRequired = standing.SetupRequired });
        return Redirect($"{mainOrigin}/mfa-callback?code={authCode}");
    }

    /// <summary>
    /// Certificate-first login by browser navigation. Reads the client certificate from the TLS
    /// connection and looks up the thumbprint in MtlsCredentials. A certificate never signs in on
    /// its own (<see cref="SignInFactors"/>): when the account has an authenticator app or security
    /// key, the browser is sent back with a one-time code for a pending-MFA token recorded as
    /// certificate-first; otherwise it is sent to <c>/login?error=certificate_needs_second_factor</c>
    /// and the refusal is audited. The code is bound to a <see cref="FlowBindingCookie"/> set on this
    /// response (<see cref="ExchangeCode"/>). A credential whose certificate is revoked or on hold is
    /// refused and audited; a certificate that fails chain validation counts as a failed attempt and
    /// can lock the account, which sends the account-locked notification.
    /// </summary>
    [HttpGet("login-redirect")]
    [AllowAnonymous]
    public async Task<IActionResult> LoginRedirect()
    {
        var mainOrigin = ResolveMainOrigin();

        // Try to read the client cert
        var clientCert = await HttpContext.Connection.GetClientCertificateAsync();
        if (clientCert == null)
            return Redirect($"{mainOrigin}/login?error=no_certificate");

        // Compute SHA-256 thumbprint of the presented certificate
        var thumbprint = clientCert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256);

        // Look up the credential by thumbprint (any user)
        var match = await MtlsCredentialStatus.FindForAuthenticationAsync(_db, thumbprint, null, DateTime.UtcNow);
        var credential = match.Credential;

        var user = credential?.User;
        if (credential == null || user == null)
            return Redirect($"{mainOrigin}/login?error=auth_failed");
        if (!match.Authenticates)
        {
            await AuditRefusedCredentialAsync(user.Id, user.Username, match, thumbprint, "login-redirect");
            return Redirect($"{mainOrigin}/login?error=cert_revoked");
        }

        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

        // Validate chain against the enrolled signing CA.
        var chainOkLogin = await MtlsChainValidator.ValidateAgainstCredentialCaAsync(
            _db, credential.SigningCaId, clientCert,
            requireRevocationCheck: (await _securityPolicy.GetAsync()).RequireMtlsOcspCheck);
        if (!chainOkLogin)
        {
            await SignInFailures.CountAsync(_db, user, _securityPolicy, _notifications, "client certificate", sourceIp);
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp, success: false,
                details: new { reason = "cert_chain_validation_failed", Flow = "login-redirect", thumbprint, signingCaId = credential.SigningCaId },
                errorMessage: "LoginFailed");
            return Redirect($"{mainOrigin}/login?error=cert_chain_invalid");
        }

        // Account-state gate. This is a PRIMARY login path — nothing ran AuthController.Login
        // first — so without this a disabled or locked user holding a valid mTLS credential
        // logged in normally.
        //
        // Placed AFTER chain validation so the outcome cannot be used to enumerate account
        // state: a caller who cannot present a certificate chaining to the enrolled CA is turned
        // away before reaching this point.
        if (AccountStateGate.IsBlocked(user, out var blockedReason))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = blockedReason, Flow = "login-redirect", Thumbprint = thumbprint },
                success: false);
            return Redirect($"{mainOrigin}/login?error=account_locked");
        }

        var hasTotp = await _db.TotpSecrets.AnyAsync(t => t.UserId == user.Id && t.IsVerified);
        var hasWebAuthn = _config.WebAuthn.Enabled && await _db.Fido2Credentials.AnyAsync(c => c.UserId == user.Id);
        if (!hasTotp && !hasWebAuthn)
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp, success: false,
                details: new { reason = "certificate_without_second_factor", Flow = "login-redirect", thumbprint },
                errorMessage: "LoginFailed");
            return Redirect($"{mainOrigin}/login?error=certificate_needs_second_factor");
        }

        // TTL driven by SecurityPolicyEntity.MfaSessionTtlSeconds (DB-backed).
        var mfaToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var mfaSessionTtl = Math.Clamp((await _securityPolicy.GetAsync()).MfaSessionTtlSeconds, 60, 900);
        await PendingMfaToken.StoreAsync(_cache, mfaToken, user.Id,
            PendingMfaToken.Certificate, TimeSpan.FromSeconds(mfaSessionTtl));

        // Handed back through a one-time code, never in the URL: a query parameter put the MFA
        // session secret in browser history, proxy logs and same-origin referers.
        var mfaMethods = new List<string>();
        if (hasTotp) mfaMethods.Add("totp");
        if (hasWebAuthn) mfaMethods.Add("webauthn");
        var mfaAuthCode = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await StoreCodeAsync(mfaAuthCode, SetFlowBinding(),
            new { RequiresMfa = true, MfaToken = mfaToken, AvailableMethods = mfaMethods });
        return Redirect($"{mainOrigin}/mfa-callback?code={mfaAuthCode}");
    }

    /// <summary>
    /// Exchanges a one-time authorization code (issued by verify-redirect or login-redirect)
    /// for what it carries: the session tokens of a password-and-certificate sign-in (with
    /// <c>mfaSetupRequired</c> when the session is confined to enrollment, and the idle timeout in
    /// force as <c>idleTimeoutMinutes</c>, read at the exchange), or the pending-MFA
    /// token of a certificate-first one. The code expires after 30 seconds and is claimed through
    /// <see cref="ModularCA.Auth.Services.IReplayGuard"/>, so of concurrent exchanges exactly one
    /// gets it. It must come from the browser that holds the <see cref="FlowBindingCookie"/> it was
    /// bound to; any other request is refused with 401 and the code is spent. A valid DPoP proof on
    /// this request binds the session's refresh token to the proving key.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("exchange")]
    [AllowAnonymous]
    public async Task<IActionResult> ExchangeCode([FromBody] MtlsCodeExchangeRequest request)
    {
        // Validate code format before any cache lookup (Finding 5: code format validation)
        if (string.IsNullOrWhiteSpace(request.Code) || request.Code.Length != 64)
            return Unauthorized(new { error = "Invalid or expired authorization code" });

        var key = $"mtls-code:{request.Code}";
        var cached = await _cache.GetStringAsync(key);
        if (string.IsNullOrEmpty(cached))
            return Unauthorized(new { error = "Invalid or expired authorization code" });
        if (!await _replayGuard.TryClaimAsync($"mtls-code:used:{request.Code}", ExchangeClaimLifetime, HttpContext.RequestAborted))
            return Unauthorized(new { error = "Invalid or expired authorization code" });
        await _cache.RemoveAsync(key);

        var binding = Request.Cookies[FlowBindingCookie];
        if (binding != null)
            Response.Cookies.Delete(FlowBindingCookie, FlowBindingCookieOptions());

        try
        {
            var envelope = JsonSerializer.Deserialize<JsonElement>(cached);
            var boundTo = envelope.TryGetProperty("Binding", out var b) ? b.GetString() : null;
            if (string.IsNullOrEmpty(binding) || string.IsNullOrEmpty(boundTo)
                || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(HashFlowBinding(binding)), Encoding.ASCII.GetBytes(boundTo)))
            {
                await _audit.LogAsync(
                    Shared.Enums.AuditActionType.UserLoginFailed,
                    null, null,
                    sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), success: false,
                    details: new { reason = "mtls_code_from_another_browser" },
                    errorMessage: "LoginFailed");
                return Unauthorized(new { error = "Invalid or expired authorization code" });
            }
            var data = envelope.GetProperty("Payload");

            // A certificate-first sign-in does not get tokens here; it gets the MFA session to
            // finish on the main origin.
            if (data.TryGetProperty("RequiresMfa", out var requiresMfa) && requiresMfa.GetBoolean())
            {
                var methods = data.GetProperty("AvailableMethods").EnumerateArray()
                    .Select(m => m.GetString() ?? string.Empty)
                    .Where(m => m.Length > 0)
                    .ToList();
                return Ok(new
                {
                    requiresMfa = true,
                    mfaToken = data.GetProperty("MfaToken").GetString(),
                    method = methods.Count == 1 ? methods[0] : null,
                    availableMethods = methods
                });
            }

            var refreshPlaintext = data.GetProperty("RefreshToken").GetString();
            await BindRefreshTokenToProofAsync(refreshPlaintext);
            var setupRequired = data.TryGetProperty("MfaSetupRequired", out var setup) && setup.ValueKind == JsonValueKind.True;

            return Ok(new
            {
                token = data.GetProperty("Token").GetString(),
                expiresAt = data.GetProperty("ExpiresAt").GetString(),
                refreshToken = refreshPlaintext,
                mfaSetupRequired = setupRequired ? true : (bool?)null,
                idleTimeoutMinutes = SessionIdle.Effective((await _securityPolicy.GetAsync()).SessionIdleTimeoutMinutes)
            });
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return Unauthorized(new { error = "Invalid or expired authorization code" });
        }
    }

    /// <summary>
    /// Binds the refresh token a redirect sign-in minted to the key that proved possession on this
    /// exchange. The redirect itself is a browser navigation and cannot carry a DPoP proof, so the
    /// token is stored unbound; it is first handed to the client here, which makes this the point
    /// to bind it. Without a valid proof the token stays unbound.
    /// </summary>
    private async Task BindRefreshTokenToProofAsync(string? refreshPlaintext)
    {
        if (string.IsNullOrEmpty(refreshPlaintext))
            return;
        var jkt = await GetDpopJktAsync();
        if (jkt == null)
            return;
        var hash = ModularCA.Auth.Services.JwtTokenService.HashRefreshToken(refreshPlaintext);
        var stored = await _db.RefreshTokens.FirstOrDefaultAsync(t => t.Token == hash && t.CnfJkt == null);
        if (stored == null)
            return;
        stored.CnfJkt = jkt;
        await _db.SaveChangesAsync();
    }

    /// <summary>The JWK thumbprint of a valid DPoP proof on this request, or null when there is none.</summary>
    private Task<string?> GetDpopJktAsync()
        => HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Services.IDpopProofService>()
            .GetValidatedJktAsync(HttpContext, HttpContext.RequestAborted);

    /// <summary>
    /// The default access badge a new session of <paramref name="userId"/> starts wearing, or null.
    /// Every session this controller issues carries it, as every other sign-in path does.
    /// </summary>
    /// <param name="userId">The user signing in.</param>
    private Task<ModularCA.Auth.Interfaces.AccessBadgeClaim?> GetDefaultBadgeAsync(Guid userId)
        => HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Authorization.AccessBadgeService>()
            .GetDefaultClaimAsync(userId);

    /// <summary>
    /// Resolves the main application origin URL for redirect purposes.
    /// Handles PublicDomain, auth subdomain, and auth port scenarios to always
    /// redirect back to the primary origin rather than the mTLS auth origin.
    /// </summary>
    private string ResolveMainOrigin()
    {
        // If PublicDomain is configured, use it
        if (!string.IsNullOrWhiteSpace(_config.Https.PublicDomain))
            return _config.Https.GetPublicHttpsBaseUrl();

        var host = Request.Host.Host;
        var localPort = HttpContext.Connection.LocalPort;

        // If on the auth subdomain, strip the mtls prefix to get the main host.
        // AuthSubdomain may be a short prefix ("mtls") or FQDN ("mtls.ca.example.com").
        if (!string.IsNullOrWhiteSpace(_config.Mtls.AuthSubdomain))
        {
            var raw = _config.Mtls.AuthSubdomain.Trim();
            var authFqdn = raw.Contains('.')
                ? raw
                : !string.IsNullOrWhiteSpace(_config.Https.PublicDomain)
                    ? $"{raw}.{_config.Https.PublicDomain}"
                    : raw;

            if (string.Equals(host, authFqdn, StringComparison.OrdinalIgnoreCase))
            {
                // "mtls.ca.example.com" → "ca.example.com"
                var idx = host.IndexOf('.');
                if (idx >= 0)
                    host = host[(idx + 1)..];
            }
        }

        // mTLS login is now SNI-gated on the main HTTPS listener, so the local
        // port is always the main port. No separate auth-port remapping needed.
        return localPort == 443 ? $"https://{host}" : $"https://{host}:{localPort}";
    }

    /// <summary>
    /// Computes the cookie <c>Domain</c> attribute for <see cref="MfaHandoffCookie"/>: the
    /// longest dot-aligned suffix shared between <c>Https.PublicDomain</c> and the resolved
    /// mTLS auth FQDN. For the typical setup where <c>AuthSubdomain</c> is a short prefix
    /// (e.g. <c>"mtls"</c>) joined to <c>PublicDomain</c> (e.g. <c>"ca.example.com"</c>),
    /// this returns <c>"ca.example.com"</c> so the cookie is sent to both
    /// <c>ca.example.com</c> and <c>mtls.ca.example.com</c>. Returns <c>null</c> when no
    /// safe shared suffix exists (e.g. raw IP, single-label host, or unconfigured
    /// PublicDomain) — caller should not set the Domain attribute in that case, which
    /// scopes the cookie to the request host only and effectively disables cross-subdomain
    /// handoff in that environment. There is no other route for the token, so
    /// <see cref="VerifyRedirect"/> then answers <c>mfa_token_missing</c> unless the browser
    /// reaches it on the same host.
    /// </summary>
    private string? ComputeHandoffCookieDomain()
    {
        var publicDomain = _config.Https.PublicDomain;
        if (string.IsNullOrWhiteSpace(publicDomain))
            return null;

        var rawSubdomain = _config.Mtls.AuthSubdomain?.Trim();
        if (string.IsNullOrWhiteSpace(rawSubdomain))
            return null;

        var mtlsFqdn = rawSubdomain.Contains('.')
            ? rawSubdomain
            : $"{rawSubdomain}.{publicDomain}";

        var publicParts = publicDomain.Split('.');
        var mtlsParts = mtlsFqdn.Split('.');
        var sharedLen = 0;
        for (int i = 1; i <= Math.Min(publicParts.Length, mtlsParts.Length); i++)
        {
            if (string.Equals(publicParts[publicParts.Length - i], mtlsParts[mtlsParts.Length - i],
                    StringComparison.OrdinalIgnoreCase))
            {
                sharedLen = i;
            }
            else break;
        }

        // Refuse to scope a cookie to a TLD or a single-label host — that would be
        // overbroad. Two labels is the practical floor (e.g. "example.com").
        if (sharedLen < 2)
            return null;

        return string.Join(".", publicParts.TakeLast(sharedLen));
    }

    /// <summary>
    /// Queries the user's group memberships and returns the distinct set of CAs that are configured
    /// for mTLS signing across those groups.
    /// </summary>
    private async Task<List<CertificateAuthorityEntity>> GetUserAllowedMtlsCasAsync(Guid userId)
    {
        var cas = await _db.CaGroupMembers
            .Where(gm => gm.UserId == userId)
            .Include(gm => gm.Group)
                .ThenInclude(g => g.MtlsSigningCa)
            .Where(gm => gm.Group.MtlsSigningCaId != null)
            .Select(gm => gm.Group.MtlsSigningCa!)
            .Distinct()
            .ToListAsync();

        return cas;
    }
}

/// <summary>
/// Request body for mTLS enrollment.
/// </summary>
public class MtlsEnrollRequest
{
    /// <summary>The CA to use for signing the mTLS client certificate.</summary>
    public Guid CaId { get; set; }

    /// <summary>Optional friendly name for the credential (e.g. "Work Laptop").</summary>
    public string? DeviceName { get; set; }
}

/// <summary>
/// Request body for mTLS MFA verification during the login flow (uses MFA token, no JWT required).
/// </summary>
public class MtlsMfaVerifyRequest
{
    /// <summary>The temporary MFA token issued by the login endpoint after successful password verification.</summary>
    public string MfaToken { get; set; } = string.Empty;
}

/// <summary>
/// Request body for exchanging a one-time mTLS authorization code for JWT tokens.
/// </summary>
public class MtlsCodeExchangeRequest
{
    /// <summary>The one-time authorization code received from the mTLS redirect.</summary>
    public string Code { get; set; } = string.Empty;
}

/// <summary>
/// Request body for setting the cross-subdomain MFA handoff cookie before redirecting the
/// browser to the mTLS auth subdomain.
/// </summary>
public class MtlsPrepareRedirectRequest
{
    /// <summary>The temporary MFA token issued by the login endpoint.</summary>
    public string MfaToken { get; set; } = string.Empty;
}
