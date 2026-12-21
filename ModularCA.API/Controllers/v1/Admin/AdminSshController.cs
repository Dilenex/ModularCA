using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using System.Text.Json;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing SSH CA keys and issuing SSH certificates. The audit entries of
/// creating, signing, revoking and disabling are written by <see cref="ISshCaService"/>, not here.
/// The CA writes the key id of every certificate, and a user certificate is for a named user,
/// carrying only login names that user holds, or for a service identity.
/// </summary>
[ApiController]
[Route("api/v1/admin/ssh")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminSshController(ISshCaService sshCaService, ICurrentUserService currentUser, ModularCADbContext db, ModularCA.Shared.Models.Config.SystemConfig config, IKeyCeremonyService ceremonySvc, IDistributedCache cache,
    ModularCA.Shared.Signing.ISigningService signer, SshKeyImportState sshImports, ISshLoginNameService loginNames) : ControllerBase
{
    /// <summary>The sentence for a key id sent with a sign request.</summary>
    private const string KeyIdRefused = "The CA writes the key id of an SSH certificate: the username of the user it is for, svc: and the label of a "
        + "service identity, or the first hostname of a host certificate. Leave keyId out.";

    /// <summary>Who is asking, as the SSH service records it in the audit and on a certificate row.</summary>
    private SshCaActor Actor() => new(currentUser.User?.Id, currentUser.User?.Username, HttpContext.Connection.RemoteIpAddress?.ToString());

    /// <summary>
    /// Lists the SSH CA keys with their settings, where each private key is held and the state of each key's KRL.
    /// </summary>
    /// <remarks>
    /// <para>
    /// SSH CAs belong to the instance, not to a space, so the list holds keys only for a caller
    /// who holds <c>cert.revoke</c> at system scope or on an instance CA; otherwise it is empty.
    /// Each key has <c>id</c>, <c>name</c>, <c>certificateAuthorityId</c> (the CA that rights on
    /// the key are held on), <c>keyType</c>, <c>keySize</c>, <c>publicKey</c>, <c>isUserCa</c>,
    /// <c>isHostCa</c>, <c>maxValidityHours</c>, <c>isEnabled</c>, <c>createdAt</c>,
    /// <c>reviewBy</c> (an advisory review date, UTC, that changes nothing about what the key
    /// signs), <c>keyAdvisories</c> (an RSA key under 3072 bits keeps signing and is marked for
    /// replacement), and <c>krlUrl</c> and <c>publicKeyUrl</c>, the public addresses hosts fetch
    /// them from.
    /// </para>
    /// <para>
    /// <c>keyStorage</c> says where the private key is held: <c>signer</c>, <c>pkcs11</c>, or
    /// <c>legacyFile</c> for a key file on the node that awaits its import into the signer.
    /// <c>signerState</c> says what the signer reports: <c>held</c>, <c>awaitingImport</c>,
    /// <c>notHeld</c> (the key should be in the signer, which does not list it) or
    /// <c>unknown</c> (the signer is locked or did not answer). For a key that is not held,
    /// <c>signerStateCode</c> gives the reason as a code and <c>signerStateReason</c> in words,
    /// with the path looked at and what the signer answered, and <c>keyFile</c> where the key file
    /// is expected. <c>importedAt</c> is set on a key that was a plaintext file on the node and
    /// has been imported.
    /// </para>
    /// <para>
    /// The KRL as it stands: <c>krlVersion</c>, <c>krlRevokedCertificates</c> and
    /// <c>krlLastRevokedAt</c>, the time of the newest revocation, null when nothing is revoked
    /// or the time was not recorded.
    /// </para>
    /// </remarks>
    [HttpGet("ca-keys")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(List<SshCaKeyListItem>), 200)]
    public async Task<IActionResult> GetCaKeys()
    {
        var baseUrl = !string.IsNullOrWhiteSpace(config.Https.PublicDomain)
            ? config.Https.GetPublicHttpsBaseUrl()
            : $"{Request.Scheme}://{Request.Host}";

        var fence = SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRevoke);
        var keys = await sshCaService.GetCaKeysAsync();
        var caIds = keys.Select(k => k.CertificateAuthorityId).Distinct().ToList();
        var caSpaces = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => caIds.Contains(c.Id))
            .Select(c => new { c.Id, c.SpaceId })
            .ToDictionaryAsync(c => c.Id, c => c.SpaceId);
        keys = keys.Where(k => caSpaces.TryGetValue(k.CertificateAuthorityId, out var t) && fence.Allows(t)).ToList();
        var custody = keys.Count == 0
            ? new Dictionary<Guid, SshKeyCustodyEntry>()
            : (await SshKeyCustody.ReadAsync(db, signer, sshImports, HttpContext.RequestAborted)).Keys.ToDictionary(c => c.Id);
        var krls = await sshCaService.GetKrlStatesAsync(keys.Select(k => k.Id).ToList());
        return Ok(keys.Select(k =>
        {
            var held = custody.GetValueOrDefault(k.Id);
            var krl = krls.GetValueOrDefault(k.Id);
            return new
            {
                k.Id, k.Name, k.CertificateAuthorityId, k.KeyType, k.KeySize, k.PublicKey, k.IsUserCa, k.IsHostCa,
                k.MaxValidityHours, k.IsEnabled, k.CreatedAt, k.ReviewBy,
                // An existing RSA key under 3072 bits keeps signing and says it should be replaced.
                KeyAdvisories = string.Equals(k.KeyType, "rsa", StringComparison.OrdinalIgnoreCase) && k.KeySize is int rsaBits
                    ? ModularCA.Shared.Utils.CaKeyPolicy.AdvisoriesForRsa(rsaBits)
                    : [],
                KeyStorage = JsonNamingPolicy.CamelCase.ConvertName(k.KeyStorage),
                SignerState = held?.State ?? SshKeyCustody.Unknown,
                SignerStateCode = held?.ReasonCode,
                SignerStateReason = held?.Detail,
                held?.KeyFile,
                held?.ImportedAt,
                KrlUrl = $"{baseUrl}/ssh/ca-keys/{k.Id}/krl",
                KrlVersion = krl?.Version,
                KrlRevokedCertificates = krl?.RevokedCertificates,
                KrlLastRevokedAt = krl?.LastRevokedAt,
                PublicKeyUrl = $"{baseUrl}/ssh/ca-keys/{k.Id}/public-key",
            };
        }));
    }

    /// <summary>
    /// The notice that this install kept SSH CA keys in plaintext before the signer held them:
    /// whether it applies, which keys were imported and when, where each file was and whether
    /// it has been removed, how many keys still await import, the backup archives and
    /// pre-restore snapshots in the backup directory written before the last import, and the
    /// text for the operator. SSH CAs are instance CAs, so a caller without instance scope
    /// gets 404.
    /// </summary>
    [HttpGet("plaintext-notice")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(SshPlaintextNoticeView), 200)]
    public async Task<IActionResult> GetPlaintextNotice()
    {
        if (!SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRevoke).Allows(null))
            return NotFound();
        var backupDirectory = ModularCA.Bootstrap.BackupRestore.ResolveBackupDirectory(AppContext.BaseDirectory, config.Backup?.OutputPath);
        var notice = await SshPlaintextNotices.ReadAsync(db, backupDirectory, HttpContext.RequestAborted);
        return Ok(new
        {
            notice.Applies,
            notice.AwaitingImport,
            notice.FirstImportedAt,
            notice.LastImportedAt,
            notice.Message,
            Keys = notice.Imported.Select(k => new { k.Id, k.Name, k.Fingerprint, k.ImportedAt, KeyFile = k.File, KeyFileRemoved = k.FileRemoved }),
            EarlierArchives = notice.EarlierArchives.Select(a => new { a.Name, a.WrittenAt }),
        });
    }

    /// <summary>
    /// Creates an SSH CA whose key the signer generates and holds, or opens the key ceremony that creates it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send <c>name</c> and optionally <c>keyType</c> (<c>ed25519</c> by default, <c>ecdsa</c>
    /// or <c>rsa</c>), <c>keySize</c>, <c>isUserCa</c> (true when left out), <c>isHostCa</c>
    /// (false when left out; a key may sign both kinds) and <c>maxValidityHours</c>, the longest
    /// certificate the key signs: 24 hours by default for a key that signs user certificates,
    /// 8760 for a host-only key. The name, lower-cased with spaces turned into hyphens, becomes
    /// the CA's label. SSH CAs belong to the instance: a <c>spaceId</c> is refused with 400.
    /// Needs step-up for <c>create-ssh-ca</c> in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp</c> without it).
    /// </para>
    /// <para>
    /// When the instance requires key ceremonies, the answer is <c>requiresCeremony</c>,
    /// <c>ceremonyId</c>, <c>status</c>, <c>requiredApprovals</c> and a <c>message</c>, and the CA
    /// is created when the ceremony is executed. Otherwise the answer is the new key's
    /// <c>id</c>, <c>name</c>, <c>keyType</c>, <c>keySize</c>, <c>publicKey</c>,
    /// <c>createdAt</c>, <c>maxValidityHours</c> and <c>reviewBy</c>; the creation is audited.
    /// </para>
    /// <para>
    /// Checked before any ceremony is opened: 400 for a control character in the name or key
    /// type, an RSA key under 3072 bits, an invalid or reserved label, and while the instance is
    /// in PQC Only mode (<c>MCA-POL-005</c>); 409 when another CA has the label or the name. Also
    /// 400 for a key type or size that is not supported; 503 with the reason when the signer is
    /// locked or cannot hold SSH CA keys. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="request">The new SSH CA.</param>
    /// <param name="mfaToken">The step-up token for <c>create-ssh-ca</c>.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("ca-keys")]
    [Authorize(Policy = "SystemOperator")]
    public async Task<IActionResult> GenerateCaKey(
        [FromBody] GenerateSshCaKeyRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.CreateSshCa))
            return StatusCode(403, new { error = "MFA re-verification required.", requiresStepUp = true });

        if (request.SpaceId != null)
            return BadRequest(new { error = "SSH CAs are instance CAs and cannot belong to a space. Omit spaceId." });

        if (ModularCA.Shared.Utils.DnComponentSanitizer.HasControlCharacter(request.Name)
            || ModularCA.Shared.Utils.DnComponentSanitizer.HasControlCharacter(request.KeyType))
            return BadRequest(new { error = "Name and KeyType must not contain control characters." });

        // A new SSH CA's RSA key is at least 3072 bits, as an X.509 CA's is; refused here so no
        // ceremony is opened for a key the service would refuse when the ceremony is executed.
        if (string.Equals(request.KeyType?.Trim(), "rsa", StringComparison.OrdinalIgnoreCase)
            && ModularCA.Shared.Utils.CaKeyPolicy.RefusalForNewCa("RSA", request.KeySize ?? ModularCA.Shared.Utils.CaKeyPolicy.MinRsaBitsForNewCa) is { } keyRefusal)
            return BadRequest(new { error = keyRefusal });

        var sshLabel = request.Name.ToLowerInvariant().Replace(" ", "-");
        try
        {
            CaLabelRules.Validate(sshLabel, paramName: nameof(request.Name));
            await CaLabelRules.EnsureUniqueAsync(db, sshLabel, request.Name);
            // PQC Only for the whole instance (decision D7): refused before a ceremony is opened.
            await new ModularCA.Core.Services.PqcOnly.PqcOnlyGuard(db).EnsureSshAsync("No SSH CA was created");
        }
        catch (ModularCA.Shared.Errors.CertificatePolicyViolationException ex)
        {
            return BadRequest(new { error = ex.Message, code = ex.Code });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
        catch (ModularCA.Shared.Errors.ResourceConflictException ex)
        {
            return Conflict(new { error = ex.Message, code = ex.Code });
        }

        // SSH CA keys are ALWAYS instance CAs (see SshCaService.GenerateKeyPairAsync), so the
        // ceremony requirement is the instance's. Keying the gate off request.SpaceId once allowed
        // an SSH CA to be created directly, bypassing the ceremony, whenever the request omitted a
        // ceremony-requiring space.
        var isUserCa = request.IsUserCa ?? true;
        var isHostCa = request.IsHostCa ?? false;
        var maxValidityHours = request.MaxValidityHours ?? SshCaKeyDefaults.MaxValidityHours(isUserCa, isHostCa);

        var sshPolicy = await new EffectivePolicyResolver(db).ResolveAsync(null);
        if (sshPolicy.RequireKeyCeremony)
        {
            var sshParams = new SshKeyCeremonyParameters
            {
                Name = request.Name,
                KeyType = request.KeyType ?? "ed25519",
                KeySize = request.KeySize,
                IsUserCa = isUserCa,
                IsHostCa = isHostCa,
                MaxValidityHours = maxValidityHours,
                SpaceId = null
            };
            var ceremony = await ceremonySvc.InitiateAsync(
                "CreateSshCa",
                $"Create SSH CA '{request.Name}'",
                string.Empty,
                currentUser.User.Id,
                currentUser.User.Username ?? string.Empty,
                JsonSerializer.Serialize(sshParams));
            return Ok(new { requiresCeremony = true, ceremonyId = ceremony.Id, ceremony.Status, ceremony.RequiredApprovals,
                message = $"Key ceremony required. {ceremony.RequiredApprovals} approval(s) needed." });
        }

        try
        {
            var key = await sshCaService.GenerateKeyPairAsync(
                request.Name, request.KeyType ?? "ed25519",
                isUserCa, isHostCa,
                maxValidityHours, request.KeySize, actor: Actor());
            return Ok(new { key.Id, key.Name, key.KeyType, key.KeySize, key.PublicKey, key.CreatedAt, key.MaxValidityHours, key.ReviewBy });
        }
        catch (ModularCA.Shared.Errors.ResourceConflictException ex)
        {
            return Conflict(new { error = ex.Message, code = ex.Code });
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            // As X.509 CA creation answers these three (AdminCaController.DescribeCreationFailure):
            // an unsupported key type or size, or a signer that cannot write the key, is the
            // operator's to act on. A refusal from the signer is not one of them.
            return BadRequest(new { error = ex.Message });
        }
        catch (ModularCA.Shared.Errors.SshCaKeyUnavailableException ex)
        {
            return RequireUnlockedSignerAttribute.Unavailable(HttpContext, ex.Message, ex.RetryMayHelp);
        }
    }

    /// <summary>
    /// Moves the advisory review date of an SSH CA key. The date must be in the future and at
    /// most ten years ahead, otherwise 400. Needs ca.manage on the key's CA; a key that does not
    /// exist or lies outside the caller's space fence is 404. Answers the key's id
    /// and the new <c>reviewBy</c>, and the service writes the audit entry.
    /// </summary>
    /// <remarks>
    /// No step-up MFA: the date reminds an administrator and decides nothing. No certificate is
    /// signed, refused or revoked because of it, and no limit of the key changes
    /// (<c>StepUpGuardTests</c> names this route with that reason).
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("ca-keys/{caKeyId:guid}/review-by")]
    [Authorize(Policy = "CaAdmin")]
    [ProducesResponseType(typeof(SshCaKeyReviewByResult), 200)]
    public async Task<IActionResult> SetReviewBy(Guid caKeyId, [FromBody] SetSshCaKeyReviewByRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (request.ReviewBy is not { } reviewBy)
            return BadRequest(new { error = "Say when the key is to be reviewed: { \"reviewBy\": \"2028-10-08T00:00:00Z\" }." });
        if (SshCaKeyDefaults.ReviewByError(reviewBy, DateTime.UtcNow) is { } problem)
            return BadRequest(new { error = problem });

        var caSpace = await db.SshCaKeys.AsNoTracking()
            .Where(k => k.Id == caKeyId)
            .Select(k => new { k.CertificateAuthority.SpaceId })
            .FirstOrDefaultAsync();
        if (caSpace == null || !SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CaManage).Allows(caSpace.SpaceId))
            return NotFound();

        var key = await sshCaService.SetReviewByAsync(caKeyId, reviewBy, Actor());
        return key == null ? NotFound() : Ok(new { key.Id, key.ReviewBy });
    }

    /// <summary>
    /// Returns the public key text for a specific SSH CA key.
    /// </summary>
    [HttpGet("ca-keys/{id:guid}/public-key")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(string), 200, "text/plain")]
    public async Task<IActionResult> GetCaPublicKey(Guid id)
    {
        // The service throws for an id that names no key; that is a 404 here, not a server error.
        if (!await db.SshCaKeys.AsNoTracking().AnyAsync(k => k.Id == id))
            return NotFound(new { error = "SSH CA key not found." });
        var pubKey = await sshCaService.GetPublicKeyAsync(id);
        return Content(pubKey, "text/plain");
    }

    /// <summary>
    /// Signs an SSH user certificate for a user of this console or for a service identity.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send <c>publicKey</c>, <c>principals</c> (at least one), <c>sshSigningProfileId</c>,
    /// <c>sshCertProfileId</c>, exactly one of <c>subjectUserId</c> (a user of this console) and
    /// <c>serviceLabel</c> (a service identity with no account; 400 for neither or both), and
    /// optionally <c>validityHours</c> and <c>extensions</c>. For a user, who must exist, be
    /// active, be someone the SSH CA may refer to and hold <c>cert.request</c> on it, every
    /// principal must be a login name that user holds on this key (400 naming the one that is
    /// not): grant the name first. For a service identity the principals are checked against the
    /// certificate profile only. The CA writes the key id (the username, or <c>svc:</c> and the
    /// label); a <c>keyId</c> in the body is refused with 400 unless it is exactly that.
    /// </para>
    /// <para>
    /// The signing profile must allow user certificates and point at the key in the route; a
    /// certificate profile whose certificate type is <c>host</c> is refused, and one with none
    /// serves either kind. With no extensions asked the signing profile's defaults apply, and its
    /// force command and source-address restrictions are added. The certificate profile then
    /// limits the number of principals, their patterns (a pattern that does not compile or takes
    /// too long counts as not matching) and, when it lists allowed extensions, the extensions so
    /// far; its required extensions are added last. A validity over either profile's maximum, or over
    /// what a login name allows, is 400; with none asked the certificate lasts as long as the
    /// profiles, the key and the login names allow.
    /// </para>
    /// <para>
    /// The answer is <c>id</c>, <c>keyId</c>, <c>serialNumber</c>, <c>signedCertificate</c> (the
    /// certificate in OpenSSH form), <c>validAfter</c> and <c>validBefore</c>; the issuance is
    /// audited. Needs step-up for <c>sign-ssh-cert</c> on this key: whoever signs here decides
    /// whose name a public key is certified under. 400 for an unknown profile, a disabled key or
    /// CA, a key that does not sign user certificates, a certificate the signer's rules refuse,
    /// and while the instance is in PQC Only mode (<c>MCA-POL-005</c>); 503 with the reason when
    /// the signer is locked, cannot serve the key, or the key awaits its import into the signer.
    /// Refused with 503 in maintenance and DR mode.
    /// </para>
    /// </remarks>
    /// <param name="caKeyId">The SSH CA key that signs.</param>
    /// <param name="request">The public key, its subject, principals and profiles.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("ca-keys/{caKeyId:guid}/certificates/sign-user")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.SignSshCert, "caKeyId")]
    [RequireUnlockedSigner]
    [ProducesResponseType(typeof(SshSignedCertificateResult), 200)]
    public async Task<IActionResult> SignUserKey(Guid caKeyId, [FromBody] SignSshUserKeyRequest request)
    {
        await currentUser.EnsureLoadedAsync();

        if (request.SubjectUserId.HasValue == !string.IsNullOrEmpty(request.ServiceLabel))
            return BadRequest(new { error = "Name exactly one of subjectUserId, a user of this console, or serviceLabel, a service identity with no account." });
        request.Principals ??= new();
        if (request.Principals.Count == 0)
            return BadRequest(new { error = "At least one principal is required: name the login names the certificate is for." });

        var subject = request.SubjectUserId is Guid subjectUserId
            ? SshCertificateSubject.ForUser(subjectUserId)
            : SshCertificateSubject.ForService(request.ServiceLabel!);
        if (request.KeyId != null && request.KeyId != await sshCaService.KeyIdOfAsync(subject))
            return BadRequest(new { error = KeyIdRefused });

        var extensions = request.Extensions;
        var validityHours = request.ValidityHours;

        // Validate against signing profile (required)
        var signingProfile = await db.SshSigningProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == request.SshSigningProfileId);
        if (signingProfile == null)
            return BadRequest(new { error = "SSH signing profile not found" });
        if (!signingProfile.AllowUserCerts)
            return BadRequest(new { error = "Signing profile does not allow user certificates" });
        if (validityHours.HasValue && validityHours.Value > signingProfile.MaxValidityHours)
            return BadRequest(new { error = $"Validity exceeds signing profile maximum of {signingProfile.MaxValidityHours} hours" });
        if (signingProfile.SshCaKeyId == null)
            return BadRequest(new { error = "Signing profile has no SSH CA key assigned. Generate an SSH CA key and assign it to this profile first." });
        if (signingProfile.SshCaKeyId.Value != caKeyId)
            return BadRequest(new { error = "Signing profile's SSH CA key does not match the route CA key" });

        // Apply default extensions from signing profile when none specified
        if (extensions == null || extensions.Count == 0)
            extensions = JsonSerializer.Deserialize<List<string>>(signingProfile.DefaultExtensions) ?? new();

        // Apply force command if set
        if (!string.IsNullOrEmpty(signingProfile.ForceCommand))
            extensions = ApplyForceCommand(extensions ?? new(), signingProfile.ForceCommand);

        // Apply source address restrictions
        var sourceRestrictions = JsonSerializer.Deserialize<List<string>>(signingProfile.SourceAddressRestrictions) ?? new();
        if (sourceRestrictions.Count > 0)
            extensions = ApplySourceAddressRestrictions(extensions ?? new(), sourceRestrictions);

        // Validate against cert profile (required)
        var certProfile = await db.SshCertProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == request.SshCertProfileId);
        if (certProfile == null)
            return BadRequest(new { error = "SSH cert profile not found" });
        if (SshProfileCertificateType.Refusal("certificate profile", certProfile.Name, certProfile.CertificateType, SshProfileCertificateType.User) is { } typeRefusal)
            return BadRequest(new { error = typeRefusal });

        var validationError = ValidateCertProfile(certProfile, request.Principals, extensions, validityHours);
        if (validationError != null)
            return BadRequest(new { error = validationError });

        // Ensure required extensions are present
        var required = JsonSerializer.Deserialize<List<string>>(certProfile.RequiredExtensions) ?? new();
        if (required.Count > 0)
        {
            extensions ??= new();
            foreach (var ext in required.Where(e => !extensions.Contains(e)))
                extensions.Add(ext);
        }

        Shared.Entities.SshCertificateEntity cert;
        try
        {
            cert = await sshCaService.SignUserKeyAsync(
                caKeyId, request.PublicKey, subject, request.Principals,
                validityHours, extensions, Actor(), Math.Min(signingProfile.MaxValidityHours, certProfile.MaxValidityHours));
        }
        catch (ModularCA.Shared.Errors.SshCaKeyUnavailableException ex)
        {
            return RequireUnlockedSignerAttribute.Unavailable(HttpContext, ex.Message, ex.RetryMayHelp);
        }

        return Ok(new { cert.Id, cert.KeyId, cert.SerialNumber, cert.SignedCertificate, cert.ValidAfter, cert.ValidBefore });
    }

    /// <summary>
    /// Signs an SSH host certificate for one or more hostnames.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send <c>publicKey</c>, <c>hostnames</c> (the certificate's principals),
    /// <c>sshSigningProfileId</c>, <c>sshCertProfileId</c> and optionally <c>validityHours</c>.
    /// The CA writes the key id, the first hostname; a <c>keyId</c> in the body is refused with
    /// 400 unless it is exactly that. The signing profile must allow host certificates and point
    /// at the key in the route; a certificate profile whose certificate type is <c>user</c> is
    /// refused, and one with none serves either kind. The certificate profile limits the number
    /// of hostnames and their patterns (a pattern that does not compile or takes too long counts
    /// as not matching). A validity over either profile's maximum is 400; with none asked the
    /// certificate lasts as long as the profiles and the key allow. A host certificate carries no
    /// options.
    /// </para>
    /// <para>
    /// The answer is <c>id</c>, <c>keyId</c>, <c>serialNumber</c>, <c>signedCertificate</c> (the
    /// certificate in OpenSSH form), <c>validAfter</c> and <c>validBefore</c>; the issuance is
    /// audited. A host certificate lets its holder answer as that host, so this needs step-up for
    /// <c>sign-ssh-cert</c> on this key, as signing a user key does. 400 for an unknown profile, a
    /// disabled key or CA, a key that does not sign host certificates, a certificate the signer's
    /// rules refuse, and while the instance is in PQC Only mode (<c>MCA-POL-005</c>); 503 with
    /// the reason when the signer is locked, cannot serve the key, or the key awaits its import
    /// into the signer. Refused with 503 in maintenance and DR mode.
    /// </para>
    /// </remarks>
    /// <param name="caKeyId">The SSH CA key that signs.</param>
    /// <param name="request">The public key, hostnames and profiles.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("ca-keys/{caKeyId:guid}/certificates/sign-host")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.SignSshCert, "caKeyId")]
    [RequireUnlockedSigner]
    [ProducesResponseType(typeof(SshSignedCertificateResult), 200)]
    public async Task<IActionResult> SignHostKey(Guid caKeyId, [FromBody] SignSshHostKeyRequest request)
    {
        await currentUser.EnsureLoadedAsync();

        request.Hostnames ??= new();
        if (request.KeyId != null && request.KeyId != SshKeyIds.ForHost(request.Hostnames))
            return BadRequest(new { error = KeyIdRefused });

        var validityHours = request.ValidityHours;

        // Validate against signing profile (required)
        var signingProfile = await db.SshSigningProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == request.SshSigningProfileId);
        if (signingProfile == null)
            return BadRequest(new { error = "SSH signing profile not found" });
        if (!signingProfile.AllowHostCerts)
            return BadRequest(new { error = "Signing profile does not allow host certificates" });
        if (validityHours.HasValue && validityHours.Value > signingProfile.MaxValidityHours)
            return BadRequest(new { error = $"Validity exceeds signing profile maximum of {signingProfile.MaxValidityHours} hours" });
        if (signingProfile.SshCaKeyId == null)
            return BadRequest(new { error = "Signing profile has no SSH CA key assigned. Generate an SSH CA key and assign it to this profile first." });
        if (signingProfile.SshCaKeyId.Value != caKeyId)
            return BadRequest(new { error = "Signing profile's SSH CA key does not match the route CA key" });

        // Validate against cert profile (required)
        var certProfile = await db.SshCertProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == request.SshCertProfileId);
        if (certProfile == null)
            return BadRequest(new { error = "SSH cert profile not found" });
        if (SshProfileCertificateType.Refusal("certificate profile", certProfile.Name, certProfile.CertificateType, SshProfileCertificateType.Host) is { } typeRefusal)
            return BadRequest(new { error = typeRefusal });

        var validationError = ValidateCertProfile(certProfile, request.Hostnames, null, validityHours);
        if (validationError != null)
            return BadRequest(new { error = validationError });

        Shared.Entities.SshCertificateEntity cert;
        try
        {
            cert = await sshCaService.SignHostKeyAsync(
                caKeyId, request.PublicKey, request.Hostnames,
                validityHours, Actor(), Math.Min(signingProfile.MaxValidityHours, certProfile.MaxValidityHours));
        }
        catch (ModularCA.Shared.Errors.SshCaKeyUnavailableException ex)
        {
            return RequireUnlockedSignerAttribute.Unavailable(HttpContext, ex.Message, ex.RetryMayHelp);
        }

        return Ok(new { cert.Id, cert.KeyId, cert.SerialNumber, cert.SignedCertificate, cert.ValidAfter, cert.ValidBefore });
    }

    /// <summary>
    /// Validates principals, extensions, and validity against an SSH cert profile.
    /// Returns an error message string if validation fails, or null if valid.
    /// AllowedPrincipalPatterns are operator-authored regexes matched against caller-supplied
    /// principals, so they run through <see cref="ProfileRegex"/>: the match is time-boxed (a
    /// backtracking-prone pattern plus a crafted principal would otherwise pin a CPU core) and a
    /// pattern that times out or fails to compile counts as "did not match", so a broken pattern
    /// narrows what can be issued rather than widening it.
    /// </summary>
    private static string? ValidateCertProfile(Shared.Entities.SshCertProfileEntity certProfile,
        List<string> principals, List<string>? extensions, int? validityHours)
    {
        // Check principal count
        if (principals.Count > certProfile.MaxPrincipals)
            return $"Too many principals ({principals.Count}); cert profile allows max {certProfile.MaxPrincipals}";

        // Check validity
        if (validityHours.HasValue && validityHours.Value > certProfile.MaxValidityHours)
            return $"Validity exceeds cert profile maximum of {certProfile.MaxValidityHours} hours";

        // Check principal patterns
        var patterns = JsonSerializer.Deserialize<List<string>>(certProfile.AllowedPrincipalPatterns) ?? new();
        if (patterns.Count > 0)
        {
            foreach (var principal in principals)
            {
                if (!patterns.Any(p => ProfileRegex.IsMatch(principal, p)))
                    return $"Principal '{principal}' does not match any allowed pattern";
            }
        }

        // Check extensions are allowed. Shared with the self-service controller so the rule
        // cannot drift between the two paths.
        var extensionError = ModularCA.Core.Services.SshExtensionPolicy.Validate(extensions, certProfile.AllowedExtensions);
        if (extensionError != null)
            return extensionError;

        return null;
    }

    /// <summary>
    /// Adds a force-command extension to the extensions list.
    /// </summary>
    private static List<string> ApplyForceCommand(List<string> extensions, string forceCommand)
    {
        extensions.RemoveAll(e => e.StartsWith("force-command="));
        extensions.Add($"force-command={forceCommand}");
        return extensions;
    }

    /// <summary>
    /// Adds source-address restriction extensions to the extensions list.
    /// </summary>
    private static List<string> ApplySourceAddressRestrictions(List<string> extensions, List<string> restrictions)
    {
        extensions.RemoveAll(e => e.StartsWith("source-address="));
        var addresses = string.Join(",", restrictions);
        extensions.Add($"source-address={addresses}");
        return extensions;
    }

    /// <summary>
    /// Lists issued SSH certificates for a specific CA key with pagination. Each carries, besides
    /// its row, who it is for (a user, a service identity, a host, or unknown for a user
    /// certificate from before login names), who issued it and whether that was the subject, and
    /// why the subject held each login name.
    /// </summary>
    /// <param name="caKeyId">The SSH CA key whose certificates are listed.</param>
    /// <param name="page">The 1-based page; below 1 is read as 1, and a page past the end is empty.</param>
    /// <param name="pageSize">Certificates per page, 50 by default, held between 1 and 200.</param>
    /// <param name="sort"><c>createdAt</c>, <c>keyId</c> or <c>validBefore</c>, descending with a leading <c>-</c>; <c>-createdAt</c> by default.</param>
    [HttpGet("ca-keys/{caKeyId:guid}/certificates")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(IReadOnlyList<SshCertificateView>), 200)]
    public async Task<IActionResult> GetCertificates(Guid caKeyId, [FromQuery] int page = 1, [FromQuery] int pageSize = 50, [FromQuery] string? sort = null)
    {
        var certs = await sshCaService.GetCertificatesAsync(page, pageSize, caKeyId, sort);
        return Ok(await loginNames.DescribeAsync(certs, HttpContext.RequestAborted));
    }

    /// <summary>
    /// Downloads the signed SSH certificate content as a text file, when its SSH CA is inside the
    /// caller's space fence.
    /// </summary>
    [HttpGet("certificates/{id:guid}/download")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(FileResult), 200, "text/plain")]
    public async Task<IActionResult> DownloadCertificate(Guid id)
    {
        var cert = await sshCaService.GetCertificateByIdAsync(id);
        if (cert == null) return NotFound();
        var caSpace = await db.SshCaKeys.AsNoTracking()
            .Where(k => k.Id == cert.SshCaKeyId)
            .Select(k => new { k.CertificateAuthority.SpaceId })
            .FirstOrDefaultAsync();
        if (caSpace == null || !SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRevoke).Allows(caSpace.SpaceId))
            return NotFound();
        return File(
            System.Text.Encoding.UTF8.GetBytes(cert.SignedCertificate),
            "text/plain",
            $"{cert.KeyId}-cert.pub");
    }

    /// <summary>
    /// Downloads the key revocation list (KRL) of an SSH CA key.
    /// </summary>
    /// <remarks>
    /// The same file as the public <c>/ssh/ca-keys/{id}/krl</c>: an OpenSSH binary KRL
    /// (<c>application/octet-stream</c>, named <c>revoked_keys.krl</c>) listing the serials of
    /// the key's revoked certificates, a list with no entries when nothing is revoked. The bytes
    /// stay the same until a certificate of the key is revoked. The answer carries a strong
    /// <c>ETag</c> and <c>Cache-Control: no-cache</c>, and a request whose <c>If-None-Match</c>
    /// names the current ETag is answered 304. 400 when the key does not exist or its public key
    /// cannot be read.
    /// </remarks>
    /// <param name="id">The SSH CA key.</param>
    [HttpGet("ca-keys/{id:guid}/krl")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(FileResult), 200, "application/octet-stream")]
    [ProducesResponseType(304)]
    public async Task<IActionResult> DownloadKrl(Guid id)
    {
        try
        {
            return await ModularCA.API.Controllers.v1.Public.SshKrlHttp.ServeAsync(this, sshCaService, id,
                () => Ok(new { message = "No revoked certificates; KRL is empty." }));
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>
    /// Revokes an SSH certificate by its identifier, scoped to a specific CA key.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpPost("ca-keys/{caKeyId:guid}/certificates/{id:guid}/revoke")]
    [Authorize(Policy = "CaOperator")]
    [RequireStepUp(StepUpOps.RevokeSshCert, "id")]
    [ProducesResponseType(typeof(SshMessageResult), 200)]
    public async Task<IActionResult> RevokeCertificate(Guid caKeyId, Guid id)
    {
        await currentUser.EnsureLoadedAsync();
        // Constrain the target to the CA key in the route: that is the CA the policy handler
        // authorized against, and without this the {id} was free to name any SSH certificate
        // in the deployment.
        if (await sshCaService.RevokeCertificateAsync(id, requiredCaKeyId: caKeyId, actor: Actor()))
            return Ok(new { message = "SSH certificate revoked" });
        return NotFound();
    }

    /// <summary>
    /// Disables an SSH CA key and revokes all active certificates issued by it.
    /// If the CA's scope (the instance, for an SSH CA) requires key ceremonies, initiates a
    /// ceremony instead. Needs <c>ca.manage</c> on the SSH CA (the <c>CaAdmin</c> policy).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpDelete("ca-keys/{id:guid}")]
    [Authorize(Policy = "CaAdmin")]
    public async Task<IActionResult> DisableSshCaKey(
        Guid id,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();

        if (!await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.DisableSshCa, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required.", requiresStepUp = true });

        var key = await db.SshCaKeys.Include(k => k.CertificateAuthority).FirstOrDefaultAsync(k => k.Id == id);
        if (key == null) return NotFound(new { error = "SSH CA key not found." });

        // Check the ceremony requirement of the CA's scope: its space, or the instance for an
        // instance SSH CA (every SSH CA). A null space is never read as "no ceremony".
        {
            var policy = await new EffectivePolicyResolver(db).ResolveAsync(key.CertificateAuthority?.SpaceId);
            if (policy.RequireKeyCeremony)
            {
                // Disabling is a restriction, but here it needs a ceremony, and ceremonies wait for full mode.
                if (await ModularCA.Auth.Authorization.ModeGateFilter.RequireAsync(
                        HttpContext, ModularCA.Shared.Modes.ModeOperation.Frozen, "Starting the key ceremony this SSH CA needs to be disabled") is { } modeRefusal)
                    return modeRefusal;
                var sshParams = new SshKeyCeremonyParameters
                {
                    SshCaKeyId = id,
                    Name = key.Name,
                    SpaceId = policy.SpaceId
                };
                var ceremony = await ceremonySvc.InitiateAsync(
                    "DeleteSshCa",
                    $"Disable SSH CA '{key.Name}'",
                    id.ToString(),
                    currentUser.User.Id,
                    currentUser.User.Username ?? string.Empty,
                    JsonSerializer.Serialize(sshParams));
                return Ok(new { requiresCeremony = true, ceremonyId = ceremony.Id, message = "Key ceremony required to disable this SSH CA." });
            }
        }

        await sshCaService.DisableAsync(id, Actor());
        return Ok(new { message = $"SSH CA '{key.Name}' disabled. All active certificates revoked." });
    }
}

/// <summary>
/// Request model for generating an SSH CA key. An unknown member (such as <c>tenantId</c>) is
/// refused with 400, never read as no space.
/// </summary>
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
public class GenerateSshCaKeyRequest
{
    /// <summary>Name of the SSH CA. Lower-cased with spaces turned into hyphens it becomes the CA's label, so it must satisfy the CA label rules; name and label must be unique.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary><c>ed25519</c> (the default), <c>ecdsa</c> or <c>rsa</c>.</summary>
    public string? KeyType { get; set; }
    /// <summary>
    /// Key size in bits. RSA: 3072/4096/7680/8192 (default 3072; 2048 is refused for a new CA key).
    /// ECDSA: 256/384/521 (default 256). Ignored for ed25519 (fixed size).
    /// </summary>
    public int? KeySize { get; set; }
    /// <summary>Whether the key signs user certificates; null means true.</summary>
    public bool? IsUserCa { get; set; }
    /// <summary>Whether the key signs host certificates; null means false.</summary>
    public bool? IsHostCa { get; set; }
    /// <summary>Longest certificate the key may sign, in hours; null means 24 for a key that signs user certificates and 8760 for a host-only key.</summary>
    public int? MaxValidityHours { get; set; }
    /// <summary>
    /// Must be null or omitted: SSH CAs are instance CAs, and a space id is refused with 400. The
    /// instance's key-ceremony requirement decides whether a ceremony is initiated.
    /// </summary>
    public Guid? SpaceId { get; set; }
}

/// <summary>Request model for moving the advisory review date of an SSH CA key.</summary>
public class SetSshCaKeyReviewByRequest
{
    /// <summary>When the key is to be reviewed, UTC: in the future and at most ten years ahead.</summary>
    public DateTime? ReviewBy { get; set; }
}

/// <summary>
/// Request model for signing a user SSH public key via the admin endpoint. It names exactly one
/// of <c>subjectUserId</c> and <c>serviceLabel</c>.
/// </summary>
public class SignSshUserKeyRequest
{
    /// <summary>The user's SSH public key to be signed.</summary>
    public string PublicKey { get; set; } = string.Empty;
    /// <summary>The user of this console the certificate is for; its principals must be login names that user holds.</summary>
    public Guid? SubjectUserId { get; set; }
    /// <summary>The label of the service identity the certificate is for: 1 to 64 letters, digits and <c>. _ -</c>. Hosts log it as <c>svc:label</c>.</summary>
    public string? ServiceLabel { get; set; }
    /// <summary>The login names the certificate is for.</summary>
    public List<string> Principals { get; set; } = new();
    /// <summary>Optional validity duration in hours; omitted, the most allowed.</summary>
    public int? ValidityHours { get; set; }
    /// <summary>The CA writes the key id. Leave this out: a value is refused unless it is exactly what the CA would write.</summary>
    public string? KeyId { get; set; }
    /// <summary>Optional SSH extensions to include.</summary>
    public List<string>? Extensions { get; set; }
    /// <summary>Required SSH signing profile ID; determines the CA key, extensions, and restrictions.</summary>
    public Guid SshSigningProfileId { get; set; }
    /// <summary>Required SSH cert profile ID; validates principals, extensions, and validity.</summary>
    public Guid SshCertProfileId { get; set; }
}

/// <summary>Request model for signing a host SSH public key via the admin endpoint.</summary>
public class SignSshHostKeyRequest
{
    /// <summary>The host's SSH public key to be signed.</summary>
    public string PublicKey { get; set; } = string.Empty;
    /// <summary>List of hostnames to include in the certificate.</summary>
    public List<string> Hostnames { get; set; } = new();
    /// <summary>Optional validity duration in hours; omitted, the most allowed.</summary>
    public int? ValidityHours { get; set; }
    /// <summary>The CA writes the key id, the first hostname. Leave this out: a value is refused unless it is exactly that.</summary>
    public string? KeyId { get; set; }
    /// <summary>Required SSH signing profile ID; determines the CA key and restrictions.</summary>
    public Guid SshSigningProfileId { get; set; }
    /// <summary>Required SSH cert profile ID; validates principals and validity.</summary>
    public Guid SshCertProfileId { get; set; }
}

/// <summary>One SSH CA key in the list of <c>GET /api/v1/admin/ssh/ca-keys</c>, with where its private key is held and the state of its KRL.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The SSH CA key.</param>
/// <param name="Name">Its name.</param>
/// <param name="CertificateAuthorityId">The CA that rights on the key are held on.</param>
/// <param name="KeyType"><c>ed25519</c>, <c>ecdsa</c> or <c>rsa</c>.</param>
/// <param name="KeySize">The key size in bits; null for a fixed-size key type such as ed25519.</param>
/// <param name="PublicKey">The public key, in OpenSSH form.</param>
/// <param name="IsUserCa">Whether the key signs user certificates.</param>
/// <param name="IsHostCa">Whether the key signs host certificates.</param>
/// <param name="MaxValidityHours">The longest certificate the key signs, in hours.</param>
/// <param name="IsEnabled">Whether the key is enabled.</param>
/// <param name="CreatedAt">When the key was created, UTC.</param>
/// <param name="ReviewBy">An advisory review date, UTC, that changes nothing about what the key signs.</param>
/// <param name="KeyAdvisories">Advisories on the key: an RSA key under 3072 bits keeps signing and is marked for replacement.</param>
/// <param name="KeyStorage">Where the private key is held: <c>signer</c>, <c>pkcs11</c> or <c>legacyFile</c>.</param>
/// <param name="SignerState">What the signer reports: <c>held</c>, <c>awaitingImport</c>, <c>notHeld</c> or <c>unknown</c>.</param>
/// <param name="SignerStateCode">For a key that is not held, the reason as a code.</param>
/// <param name="SignerStateReason">For a key that is not held, the reason in words, with the path looked at and what the signer answered.</param>
/// <param name="KeyFile">Where the key file is expected, for a key awaiting import.</param>
/// <param name="ImportedAt">When a key that was a plaintext file on the node was imported.</param>
/// <param name="KrlUrl">The public address hosts fetch the KRL from.</param>
/// <param name="KrlVersion">The KRL's version.</param>
/// <param name="KrlRevokedCertificates">How many certificates the KRL lists.</param>
/// <param name="KrlLastRevokedAt">The time of the newest revocation; null when nothing is revoked or the time was not recorded.</param>
/// <param name="PublicKeyUrl">The public address hosts fetch the public key from.</param>
public sealed record SshCaKeyListItem(
    Guid Id,
    string Name,
    Guid CertificateAuthorityId,
    string KeyType,
    int? KeySize,
    string PublicKey,
    bool IsUserCa,
    bool IsHostCa,
    int MaxValidityHours,
    bool IsEnabled,
    DateTime CreatedAt,
    DateTime? ReviewBy,
    IReadOnlyList<CaKeyAdvisory> KeyAdvisories,
    string KeyStorage,
    string SignerState,
    string? SignerStateCode,
    string? SignerStateReason,
    string? KeyFile,
    DateTime? ImportedAt,
    string KrlUrl,
    ulong? KrlVersion,
    int? KrlRevokedCertificates,
    DateTime? KrlLastRevokedAt,
    string PublicKeyUrl);

/// <summary>The notice that this install kept SSH CA keys in plaintext before the signer held them, from <c>GET /api/v1/admin/ssh/plaintext-notice</c>.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Applies">Whether any key was, or still is, a plaintext file on the node.</param>
/// <param name="AwaitingImport">How many keys are still files on the node.</param>
/// <param name="FirstImportedAt">When the first key was imported; null when none has been.</param>
/// <param name="LastImportedAt">When the last key was imported; null when none has been.</param>
/// <param name="Message">The notice, for the operator.</param>
/// <param name="Keys">The keys that were imported, oldest import first.</param>
/// <param name="EarlierArchives">The backup archives and pre-restore snapshots in the backup directory written before the last import, which may still hold the keys.</param>
public sealed record SshPlaintextNoticeView(
    bool Applies,
    int AwaitingImport,
    DateTime? FirstImportedAt,
    DateTime? LastImportedAt,
    string Message,
    IReadOnlyList<SshPlaintextNoticeKeyItem> Keys,
    IReadOnlyList<SshPlaintextNoticeArchive> EarlierArchives);

/// <summary>One SSH CA key that was a plaintext file on the node and has been imported into the signer.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The SSH CA key.</param>
/// <param name="Name">The key's name when it was imported.</param>
/// <param name="Fingerprint">The SHA-256 fingerprint of its public key.</param>
/// <param name="ImportedAt">When it was imported, UTC.</param>
/// <param name="KeyFile">The file it was read from, on the host that imported it.</param>
/// <param name="KeyFileRemoved">Whether that file has been overwritten and deleted.</param>
public sealed record SshPlaintextNoticeKeyItem(Guid Id, string Name, string Fingerprint, DateTime ImportedAt, string KeyFile, bool KeyFileRemoved);

/// <summary>An SSH CA key's id and its new advisory review date.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The SSH CA key.</param>
/// <param name="ReviewBy">When the key is to be reviewed, UTC.</param>
public sealed record SshCaKeyReviewByResult(Guid Id, DateTime? ReviewBy);

/// <summary>A newly signed SSH certificate.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The certificate row.</param>
/// <param name="KeyId">The key id the CA wrote: the name hosts log.</param>
/// <param name="SerialNumber">The certificate's serial number.</param>
/// <param name="SignedCertificate">The certificate in OpenSSH form.</param>
/// <param name="ValidAfter">The start of validity, UTC.</param>
/// <param name="ValidBefore">The end of validity, UTC.</param>
public sealed record SshSignedCertificateResult(Guid Id, string KeyId, long SerialNumber, string SignedCertificate, DateTime ValidAfter, DateTime ValidBefore);

/// <summary>A sentence saying what was done.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">The sentence.</param>
public sealed record SshMessageResult(string Message);
