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
    /// Returns whether client certificate sign-in is offered and the address of the host that asks for the certificate.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in needed. The answer is <c>enabled</c>, true when the mTLS Auth Subdomain setting
    /// and the instance's public domain are both set, and <c>subdomain</c>, the <c>https://</c>
    /// address of that certificate host (null when certificate sign-in is not available). A short
    /// name such as <c>mtls</c> is joined to the public domain; a name with a dot in it is used as
    /// it is. Without a public domain the certificate host has no address to send the browser
    /// back to, so certificate sign-in is reported as not available.
    /// </para>
    /// <para>
    /// The certificate host shares the instance's HTTPS port: the server asks for a client
    /// certificate only on a connection made to that host name. A browser therefore signs in with
    /// a certificate by navigating to <c>/auth/mtls/login-redirect</c> (certificate first) or
    /// <c>/auth/mtls/verify-redirect</c> (certificate after a password) on that host.
    /// </para>
    /// </remarks>
    [HttpGet("auth-info")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(MtlsAuthInfo), 200)]
    public IActionResult GetAuthInfo()
    {
        var available = !string.IsNullOrWhiteSpace(_config.Mtls.AuthSubdomain) && ResolveMainOrigin() != null;

        // A short prefix (e.g. "mtls") is joined to PublicDomain; a name with a dot is used as it is.
        string? subdomainUrl = null;
        if (available)
        {
            var raw = _config.Mtls.AuthSubdomain.Trim();
            var fqdn = raw.Contains('.') ? raw : $"{raw}.{_config.Https.PublicDomain.Trim()}";
            subdomainUrl = $"https://{fqdn}";
        }

        return Ok(new
        {
            enabled = available,
            subdomain = subdomainUrl,
        });
    }

    /// <summary>
    /// Lists the CAs the caller may get a sign-in client certificate from.
    /// </summary>
    /// <remarks>
    /// A group can name an mTLS signing CA, which signs its members' client certificates; the
    /// list holds each such CA of the caller's groups once, as <c>caId</c>, <c>caName</c> and
    /// <c>caLabel</c>. It is empty when none of the caller's groups names one. Pass a <c>caId</c>
    /// from it to <c>enroll</c>.
    /// </remarks>
    [Authorize]
    [HttpGet("allowed-cas")]
    [ProducesResponseType(typeof(List<MtlsAllowedCa>), 200)]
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
    /// Issues a sign-in client certificate to the caller and returns it with its private key as a PKCS#12 file.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send <c>caId</c>, one of the CAs <c>allowed-cas</c> lists, and optionally
    /// <c>deviceName</c>, a name to tell the credential apart. The server generates an RSA 2048
    /// key and a one-year client certificate for it (subject <c>CN</c> the username, extended key
    /// usage client authentication) signed by that CA, and answers with a PKCS#12 file
    /// (<c>application/x-pkcs12</c>) holding the certificate, its key and the CA's certificate.
    /// The file's password is in the <c>X-Pkcs12-Password</c> response header; neither the key nor
    /// the password is kept by the server. The certificate becomes a client certificate credential
    /// of the account, a second factor; the enrollment is audited.
    /// </para>
    /// <para>
    /// Needs step-up with an authenticator app or a security key for <c>mtls-enroll</c>, in the
    /// <c>X-MFA-Token</c> header: 403 with <c>requiresStepUp</c> without it, and 403 when the
    /// account has neither, since a certificate is never the first second factor to set up. Also
    /// 403 when the CA is not one of <c>allowed-cas</c>; 404 when the CA's certificate is not on
    /// record; 400 <c>MCA-POL-002</c>, before any key is generated, when PQC Only mode covers the
    /// CA's space or the instance, since the certificate's key is RSA; 409 when the CA's key is
    /// not available for signing. Refused with 503 in maintenance and DR mode.
    /// </para>
    /// </remarks>
    /// <param name="request">The CA to sign with and the device name.</param>
    /// <param name="mfaToken">The step-up token for <c>mtls-enroll</c>.</param>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("enroll")]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pkcs12")]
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
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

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
    [ProducesResponseType(typeof(List<MtlsOwnCredential>), 200)]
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
    /// Revokes one of the caller's client certificate credentials and signs out every session of the account.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs step-up for <c>mtls-delete</c> on this credential, in the <c>X-MFA-Token</c> header
    /// (403 with <c>requiresStepUp</c> without it). The credential stops signing in at once, and
    /// every session of the account ends, this one included, since a session does not record
    /// which credential opened it: the caller signs in again. The certificate behind it is then
    /// revoked with the reason superseded, as any revocation is: its CA's CRL is regenerated and
    /// the revocation notified. A certificate already revoked or on hold is left as it is. Audited as
    /// <c>MfaMtlsRemoved</c>, <c>UserSessionsEnded</c> and <c>CertificateRevoked</c>.
    /// </para>
    /// <para>
    /// 404 when the credential does not exist or is not the caller's; 409 when it is already
    /// revoked, or when it is the account's last second factor (no authenticator app, no security
    /// key and no other usable client certificate): set up another first. Refused with 503 in DR
    /// mode.
    /// </para>
    /// </remarks>
    /// <param name="id">The credential to revoke; it must belong to the caller.</param>
    /// <param name="mfaToken">The step-up token for <c>mtls-delete</c> on this credential.</param>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpDelete("credentials/{id}")]
    [ProducesResponseType(typeof(AuthMessage), 200)]
    public async Task<IActionResult> RevokeCredential(Guid id, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        // Require step-up MFA verification
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.MtlsDelete, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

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
    /// Completes a password sign-in with the client certificate of the TLS connection and returns the session's tokens.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No access token is needed. Send the <c>mfaToken</c> the password sign-in returned. The
    /// certificate is read from the TLS connection, so the request must reach the server on the
    /// certificate host (<c>auth-info</c>), the only name that asks for one; a browser uses
    /// <c>prepare-redirect</c> and <c>verify-redirect</c> instead. The certificate must be one of
    /// the account's client certificate credentials and chain to the CA that issued it, with a
    /// revocation check when the security policy's Require mTLS OCSP Check is on. A valid
    /// <c>DPoP</c> proof header binds the session's refresh token to the proving key.
    /// </para>
    /// <para>
    /// The answer is <c>token</c>, <c>expiresAt</c>, <c>refreshToken</c>,
    /// <c>idleTimeoutMinutes</c>, <c>dpopBound</c> (true when the proof bound the session) and,
    /// when the account must set up an authenticator app or a
    /// security key before anything else, <c>mfaSetupRequired</c>, as at password sign-in. The
    /// session is recorded as opened by a password and a certificate, starts with the account's
    /// default badge when it has one, and the oldest sessions beyond the security policy's
    /// concurrent-session limit end. A certificate is accepted after a password only outside the
    /// groups the WebAuthn settings enforce a second factor for, and for a member of a system
    /// group only when they have neither an authenticator app nor a security key; otherwise 403.
    /// </para>
    /// <para>
    /// The <c>mfaToken</c> is spent by the first request that presents it, whatever follows. 400
    /// without one; 401 when it is unknown, expired or spent, or the account's sessions were ended
    /// after the sign-in began or while it completes (the user signs in again), when the sign-in began with a
    /// certificate (one certificate is not two factors), when no certificate was presented, or
    /// when it matches none of the account's usable credentials; 401 when its credential's
    /// certificate is revoked or on hold, and when it fails chain validation, which counts as a
    /// failed sign-in and can lock the account; 403 when the account is disabled or locked.
    /// Limited to 25 requests in 5 minutes per address (429).
    /// </para>
    /// </remarks>
    /// <param name="request">The pending sign-in's <c>mfaToken</c>.</param>
    [AllowAnonymous]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("verify")]
    [ProducesResponseType(typeof(LoginResponse), 200)]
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

        // A first factor passed before the account's sessions were ended (its stamp has rotated
        // since) does not open a session after it: the user starts again.
        if (ModularCA.Auth.Utils.PendingMfaToken.EndedSinceIssued(pendingEntry, ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore), user.SessionsNotValidBefore, DateTime.UtcNow))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                details: new { Reason = "sessions_ended_since_first_factor", Flow = "mtls-verify" },
                success: false);
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        }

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
            return Unauthorized(new { error = match.HolderMessage });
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
        var refreshToken = _jwt.GenerateRefreshToken(user.Id, sourceIp, (await _securityPolicy.GetAsync()).MaxSessionLifetimeHours, userAgentHash, await GetDpopJktAsync(), factors: factors,
            sessionEndTag: ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore));
        refreshToken.AccessBadgeId = defaultBadge?.Id;
        // Plaintext is returned to the client; DB stores the hash.
        var refreshPlaintext = refreshToken.PlaintextTokenForClient ?? refreshToken.Token;

        user.LastLoginAt = DateTime.UtcNow;
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;

        _db.RefreshTokens.Add(refreshToken);
        _db.Users.Update(user);
        try
        {
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateConcurrencyException)
        {
            // The account was written while the sign-in completed (its sessions ended, it was
            // locked): nothing was saved, so no session exists, and the user starts again.
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = "account_changed_during_sign_in", Flow = "mtls-verify" },
                success: false);
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        }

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
            IdleTimeoutMinutes = SessionIdle.Effective((await _securityPolicy.GetAsync()).SessionIdleTimeoutMinutes),
            DpopBound = LoginResponse.BoundTo(refreshToken.CnfJkt)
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
    /// Starts a browser's certificate sign-in after a password by handing the pending sign-in to the certificate host in cookies.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The first of three steps. The browser calls this on the main address with the
    /// <c>mfaToken</c> the password sign-in returned, then navigates to
    /// <c>/auth/mtls/verify-redirect</c> on the certificate host (<c>auth-info</c>), with nothing
    /// in the query, and finally exchanges the one-time code it comes back with at
    /// <c>exchange</c>. No access token is needed.
    /// </para>
    /// <para>
    /// The answer is <c>{ ok: true }</c> with two HttpOnly, Secure cookies scoped to the domain
    /// the main and certificate hosts share, so the certificate host receives them:
    /// <c>MfaMtlsHandoff</c>, carrying the token for 60 seconds (SameSite=None, since it travels
    /// on a navigation to another host), and <c>MtlsFlowBinding</c>, which ties the flow to this
    /// browser for 5 minutes (SameSite=Strict). The token stays out of the address, the logs and
    /// the browser history. When the two hosts share no domain of at least two labels (for
    /// example an address given by IP), the cookies stay on the main host and
    /// <c>verify-redirect</c> on the certificate host finds no token; with no public domain set,
    /// <c>verify-redirect</c> refuses the sign-in outright.
    /// </para>
    /// <para>
    /// The token is checked but not spent here. 400 without <c>mfaToken</c>; 401 when it is
    /// unknown or expired, or when the sign-in began with a certificate. Limited to 20 requests in
    /// 5 minutes per address (429).
    /// </para>
    /// </remarks>
    /// <param name="request">The pending sign-in's <c>mfaToken</c>.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("prepare-redirect")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(MtlsPrepareRedirectResult), 200)]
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
    /// Completes a browser's password sign-in with a client certificate and sends the browser back with a one-time code.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The second of three steps, after <c>prepare-redirect</c>. The browser navigates here on the
    /// certificate host (<c>auth-info</c>); the TLS handshake asks for a client certificate, which
    /// a request made from a page's script could not prompt for. The pending sign-in is read only
    /// from the <c>MfaMtlsHandoff</c> cookie, which is cleared on the way through, and the
    /// <c>MtlsFlowBinding</c> cookie must come with it.
    /// </para>
    /// <para>
    /// The certificate is checked as at <c>verify</c>: one of the account's usable credentials,
    /// chaining to the CA that issued it, and accepted after a password for this account. On
    /// success the session is opened as there and the browser is redirected to
    /// <c>/mfa-callback?code=</c> on the main address with a one-time code, good for 30 seconds
    /// and only for the browser holding the <c>MtlsFlowBinding</c> cookie; the page trades it at
    /// <c>exchange</c>. No token ever appears in an address.
    /// </para>
    /// <para>
    /// Every failure is a redirect to <c>/login?error=</c> on the main address, with:
    /// <c>no_certificate</c>, <c>mfa_token_missing</c>, <c>browser_mismatch</c> (no
    /// <c>MtlsFlowBinding</c> cookie), <c>mfa_expired</c> (also when the account's sessions were
    /// ended after the sign-in began or while it completes), <c>mfa_method_not_allowed</c> (the
    /// sign-in began with a certificate), <c>user_not_found</c>, <c>cert_not_matched</c>,
    /// <c>cert_revoked</c> (revoked or on hold), <c>cert_unusable</c> (its record is gone, or a CA
    /// above it is revoked, disabled, deleted or in a disabled space), <c>cert_chain_invalid</c> (counts as a failed
    /// sign-in and can lock the account), <c>account_locked</c> (disabled or locked) or
    /// <c>certificate_not_accepted</c>. Every error after <c>mfa_expired</c> comes after the
    /// pending sign-in was spent, so the user signs in again. Limited to 25 requests in 5 minutes per address (429).
    /// </para>
    /// <para>
    /// The main address is the instance's public domain, never the request's <c>Host</c> header.
    /// Without a public domain set, certificate sign-in is not available (<c>auth-info</c> says so):
    /// every request gets 503 with the plain-text message "Certificate sign-in is not available on
    /// this server.", and nothing is read or spent.
    /// </para>
    /// </remarks>
    [AllowAnonymous]
    [HttpGet("verify-redirect")]
    public async Task<IActionResult> VerifyRedirect()
    {
        if (ResolveMainOrigin() is not { } mainOrigin)
            return NoMainOrigin();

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

        // A first factor passed before the account's sessions were ended (its stamp has rotated
        // since) does not open a session after it: the user starts again.
        if (ModularCA.Auth.Utils.PendingMfaToken.EndedSinceIssued(pendingEntry, ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore), user.SessionsNotValidBefore, DateTime.UtcNow))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                details: new { Reason = "sessions_ended_since_first_factor", Flow = "mtls-verify-redirect" },
                success: false);
            return Redirect($"{mainOrigin}/login?error=mfa_expired");
        }

        // clientCert was already obtained above (non-null if we reached here)
        var thumbprint = clientCert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256);

        var match = await MtlsCredentialStatus.FindForAuthenticationAsync(_db, thumbprint, userId, DateTime.UtcNow);
        var credential = match.Credential;

        if (credential == null)
            return Redirect($"{mainOrigin}/login?error=cert_not_matched");
        if (!match.Authenticates)
        {
            await AuditRefusedCredentialAsync(user.Id, user.Username, match, thumbprint, "mtls-verify-redirect");
            return Redirect($"{mainOrigin}/login?error={match.RedirectCode}");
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
        var refreshToken = _jwt.GenerateRefreshToken(user.Id, sourceIp, (await _securityPolicy.GetAsync()).MaxSessionLifetimeHours, userAgentHash, factors: factors,
            sessionEndTag: ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore));
        refreshToken.AccessBadgeId = defaultBadge?.Id;
        var refreshPlaintext = refreshToken.PlaintextTokenForClient ?? refreshToken.Token;

        user.LastLoginAt = DateTime.UtcNow;
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;

        _db.RefreshTokens.Add(refreshToken);
        _db.Users.Update(user);
        try
        {
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateConcurrencyException)
        {
            // The account was written while the sign-in completed (its sessions ended, it was
            // locked): nothing was saved, so no session exists, and the user starts again.
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = "account_changed_during_sign_in", Flow = "mtls-verify-redirect" },
                success: false);
            return Redirect($"{mainOrigin}/login?error=mfa_expired");
        }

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
    /// Starts a browser sign-in with a client certificate as the first factor and sends the browser back with a one-time code.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in and no username needed: the browser navigates here on the certificate host
    /// (<c>auth-info</c>), the TLS handshake asks for a client certificate, and the account is the
    /// one whose client certificate credential it is. The certificate must chain to the CA that
    /// issued the credential, with a revocation check when the security policy's Require mTLS
    /// OCSP Check is on.
    /// </para>
    /// <para>
    /// A certificate never signs in on its own. When the account has an authenticator app, or a
    /// security key while WebAuthn is on, the browser is redirected to <c>/mfa-callback?code=</c>
    /// on the main address with a one-time code, good for 30 seconds and only for this browser:
    /// the response sets the <c>MtlsFlowBinding</c> cookie (HttpOnly, Secure, SameSite=Strict, 5
    /// minutes) the code is bound to. <c>exchange</c> trades the code for a pending sign-in to
    /// finish with that factor; it lasts the security policy's MFA session lifetime (60 to 900
    /// seconds).
    /// </para>
    /// <para>
    /// Every failure is a redirect to <c>/login?error=</c> on the main address, with:
    /// <c>no_certificate</c>, <c>auth_failed</c> (no credential matches), <c>cert_revoked</c>
    /// (revoked or on hold), <c>cert_unusable</c> (its record is gone, or a CA above it is revoked,
    /// disabled, deleted or in a disabled space), <c>cert_chain_invalid</c> (counts as a failed sign-in and can lock
    /// the account, which sends the account-locked notification), <c>account_locked</c> (disabled
    /// or locked) or <c>certificate_needs_second_factor</c> (the account has neither factor).
    /// Refusals of a known certificate are audited. Limited to 10 requests in 5 minutes per
    /// address (429).
    /// </para>
    /// <para>
    /// The main address is the instance's public domain, never the request's <c>Host</c> header.
    /// Without a public domain set, certificate sign-in is not available (<c>auth-info</c> says so):
    /// every request gets 503 with the plain-text message "Certificate sign-in is not available on
    /// this server.", and nothing is read.
    /// </para>
    /// </remarks>
    [HttpGet("login-redirect")]
    [AllowAnonymous]
    public async Task<IActionResult> LoginRedirect()
    {
        if (ResolveMainOrigin() is not { } mainOrigin)
            return NoMainOrigin();
        // Read before the certificate is checked, so an end of every session made meanwhile refuses the second factor.
        var firstFactorAt = DateTime.UtcNow;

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
            return Redirect($"{mainOrigin}/login?error={match.RedirectCode}");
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
        var mfaToken = PendingMfaToken.NewToken();
        var mfaSessionTtl = Math.Clamp((await _securityPolicy.GetAsync()).MfaSessionTtlSeconds, 60, 900);
        await PendingMfaToken.StoreAsync(_cache, mfaToken, user.Id,
            PendingMfaToken.Certificate, TimeSpan.FromSeconds(mfaSessionTtl), ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore), credential.Id, firstFactorAt);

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
    /// Trades the one-time code of a browser certificate sign-in for the session's tokens or for the pending sign-in.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The last step of a redirect sign-in. Send <c>code</c>, the value <c>verify-redirect</c> or
    /// <c>login-redirect</c> put in the <c>/mfa-callback</c> address, from the browser that holds
    /// the <c>MtlsFlowBinding</c> cookie the flow set; the cookie is cleared. No access token is
    /// needed.
    /// </para>
    /// <para>
    /// After <c>verify-redirect</c> the answer is the session: <c>token</c>, <c>expiresAt</c>,
    /// <c>refreshToken</c>, <c>idleTimeoutMinutes</c> (the security policy's idle timeout now),
    /// <c>dpopBound</c> and, when the account must set up an authenticator app or a security key
    /// before anything else, <c>mfaSetupRequired</c>. A valid <c>DPoP</c> proof header on this
    /// request binds the session's refresh token to the proving key, and <c>dpopBound</c> says
    /// whether it did; a navigation cannot carry one, so this is where the binding happens. After <c>login-redirect</c> the answer is <c>requiresMfa</c>,
    /// <c>mfaToken</c> and <c>availableMethods</c> (<c>totp</c>, <c>webauthn</c>), with
    /// <c>method</c> naming it when there is only one; finish with the authenticator app or security key as after
    /// a password.
    /// </para>
    /// <para>
    /// A code is good for 30 seconds and once: of concurrent exchanges exactly one gets it. 401
    /// "Invalid or expired authorization code" for an unknown, expired or spent code, and for a
    /// request without the matching cookie, which spends the code and is audited. Limited to 20
    /// requests in 5 minutes per address (429).
    /// </para>
    /// </remarks>
    /// <param name="request">The one-time <c>code</c>.</param>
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
            var bound = await BindRefreshTokenToProofAsync(refreshPlaintext);
            var setupRequired = data.TryGetProperty("MfaSetupRequired", out var setup) && setup.ValueKind == JsonValueKind.True;

            return Ok(new
            {
                token = data.GetProperty("Token").GetString(),
                expiresAt = data.GetProperty("ExpiresAt").GetString(),
                refreshToken = refreshPlaintext,
                mfaSetupRequired = setupRequired ? true : (bool?)null,
                idleTimeoutMinutes = SessionIdle.Effective((await _securityPolicy.GetAsync()).SessionIdleTimeoutMinutes),
                dpopBound = bound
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
    /// to bind it. Without a valid proof the token stays unbound. Returns whether the token is
    /// bound to that key now.
    /// </summary>
    private async Task<bool> BindRefreshTokenToProofAsync(string? refreshPlaintext)
    {
        if (string.IsNullOrEmpty(refreshPlaintext))
            return false;
        var jkt = await GetDpopJktAsync();
        if (jkt == null)
            return false;
        var hash = ModularCA.Auth.Services.JwtTokenService.HashRefreshToken(refreshPlaintext);
        var stored = await _db.RefreshTokens.FirstOrDefaultAsync(t => t.Token == hash && t.CnfJkt == null);
        if (stored == null)
            return false;
        stored.CnfJkt = jkt;
        await _db.SaveChangesAsync();
        return true;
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
    /// The main address the certificate host sends the browser back to: the instance's public
    /// HTTPS address (<see cref="HttpsConfig.GetPublicHttpsBaseUrl"/>), or null when no public
    /// domain is set. Taken from configuration only, never from the request's <c>Host</c> header.
    /// A relative redirect does not serve: these routes run on the certificate host, which asks
    /// every connection for a client certificate, so the browser must leave it for another host.
    /// Without a public domain the flow could not finish on another host anyway, since the
    /// handoff and flow-binding cookies are then scoped to the host that set them
    /// (<see cref="ComputeHandoffCookieDomain"/>).
    /// </summary>
    private string? ResolveMainOrigin()
        => string.IsNullOrWhiteSpace(_config.Https.PublicDomain) ? null : _config.Https.GetPublicHttpsBaseUrl();

    /// <summary>The text of the refusal a redirect sign-in gets when no public domain is set (<see cref="NoMainOrigin"/>); it names no setting, since the caller is anonymous.</summary>
    internal const string NoPublicDomainMessage = "Certificate sign-in is not available on this server.";

    /// <summary>
    /// Refuses a redirect sign-in that cannot be sent back because no public domain is set
    /// (<see cref="ResolveMainOrigin"/>): 503 with <see cref="NoPublicDomainMessage"/> as plain
    /// text, for the browser to show. The administrator is told at startup, not per request.
    /// </summary>
    private static ContentResult NoMainOrigin()
    {
        return new ContentResult
        {
            StatusCode = StatusCodes.Status503ServiceUnavailable,
            ContentType = "text/plain; charset=utf-8",
            Content = NoPublicDomainMessage,
        };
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
/// Request body for issuing a sign-in client certificate.
/// </summary>
public class MtlsEnrollRequest
{
    /// <summary>The CA that signs the certificate: one of those <c>allowed-cas</c> lists.</summary>
    public Guid CaId { get; set; }

    /// <summary>Optional name to tell the credential apart, such as "Work laptop".</summary>
    public string? DeviceName { get; set; }
}

/// <summary>
/// Request body for completing a password sign-in with a client certificate.
/// </summary>
public class MtlsMfaVerifyRequest
{
    /// <summary>The <c>mfaToken</c> the password sign-in returned.</summary>
    public string MfaToken { get; set; } = string.Empty;
}

/// <summary>
/// Request body for trading the one-time code of a browser certificate sign-in.
/// </summary>
public class MtlsCodeExchangeRequest
{
    /// <summary>The <c>code</c> of the <c>/mfa-callback</c> address the sign-in redirected to.</summary>
    public string Code { get; set; } = string.Empty;
}

/// <summary>
/// Request body for handing a pending sign-in to the certificate host before the browser
/// navigates there.
/// </summary>
public class MtlsPrepareRedirectRequest
{
    /// <summary>The <c>mfaToken</c> the password sign-in returned.</summary>
    public string MfaToken { get; set; } = string.Empty;
}

/// <summary>Whether client certificate sign-in is offered, and the certificate host's address.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Enabled">True when the mTLS Auth Subdomain setting and the instance's public domain are both set.</param>
/// <param name="Subdomain">The <c>https://</c> address of the certificate host; null when certificate sign-in is not available.</param>
public sealed record MtlsAuthInfo(bool Enabled, string? Subdomain);

/// <summary>A CA the caller may get a sign-in client certificate from.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CaId">The CA's id, to pass to <c>enroll</c>.</param>
/// <param name="CaName">The CA's name.</param>
/// <param name="CaLabel">The CA's label; null when it has none.</param>
public sealed record MtlsAllowedCa(Guid CaId, string CaName, string? CaLabel);

/// <summary>One client certificate credential of the caller's account.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The credential's id, as revocation uses it.</param>
/// <param name="DeviceName">The name given at enrollment; null when none was given.</param>
/// <param name="SerialNumber">The certificate's serial number.</param>
/// <param name="IssuedAt">When the certificate was issued (UTC).</param>
/// <param name="ExpiresAt">When the certificate expires (UTC).</param>
/// <param name="IsRevoked">Whether the credential has been revoked.</param>
/// <param name="SigningCaName">The name of the CA that signed the certificate.</param>
public sealed record MtlsOwnCredential(Guid Id, string? DeviceName, string SerialNumber, DateTime IssuedAt, DateTime ExpiresAt, bool IsRevoked, string SigningCaName);

/// <summary>The answer when the pending sign-in has been handed to the certificate host in cookies.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Ok">Always true; the cookies carry the rest.</param>
public sealed record MtlsPrepareRedirectResult(bool Ok);
