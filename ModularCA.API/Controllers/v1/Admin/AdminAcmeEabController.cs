using ModularCA.Shared.Authorization;
using ModularCA.Auth.Authorization;
using System.Security.Cryptography;
using ModularCA.Core.Services.Acme;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing ACME External Account Binding (EAB) keys.
/// EAB keys are pre-shared HMAC keys that ACME clients must present when
/// creating new accounts if the server requires external account binding
/// (RFC 8555 section 7.3.4). A key is bound to one CA when it is created, or, as every key
/// created before keys were bound, accepted at every CA's ACME endpoint. Keys are managed as
/// instance credentials either way: listing keys needs a space fence instance-wide
/// for cert.revoke, and creating or deleting one needs ca.manage at system scope. The HMAC key
/// is sealed by the signer (<see cref="AcmeEabKeyMaterial"/>) and returned once, in the answer
/// to the call that created it; nothing here returns it again, and it is erased once the key has
/// bound an account.
/// </summary>
[ApiController]
[Route("api/v1/admin/acme/eab-keys")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminAcmeEabController(
    ModularCADbContext db,
    ICurrentUserService currentUser,
    IAuditService audit,
    ICaGroupAuthorizationService authService,
    ISigningService signer) : ControllerBase
{
    private readonly ModularCADbContext _db = db;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IAuditService _audit = audit;

    /// <summary>
    /// Lists all EAB keys, including used and expired ones, to a caller whose cert.revoke fence
    /// is instance-wide; anyone else gets an empty list. Each key carries the CA it is bound to
    /// (<c>certificateAuthorityId</c>, <c>caName</c>, <c>caLabel</c>; null for a key accepted at
    /// every CA) and never any of its material.
    /// </summary>
    [HttpGet]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(List<AcmeEabKeyListItem>), 200)]
    public async Task<IActionResult> ListEabKeys()
    {
        if (!SpaceFence.From(HttpContext, Capabilities.CertRevoke).InstanceWide)
            return Ok(Array.Empty<object>());
        var keys = await _db.AcmeEabKeys.AsNoTracking()
            .OrderByDescending(k => k.CreatedAt)
            .Select(k => new
            {
                k.Id,
                k.KeyId,
                k.Description,
                k.IsUsed,
                k.UsedAt,
                k.UsedByAccountId,
                k.CreatedAt,
                k.ExpiresAt,
                k.CertificateAuthorityId,
            })
            .ToListAsync();
        var caIds = keys.Where(k => k.CertificateAuthorityId != null).Select(k => k.CertificateAuthorityId!.Value).Distinct().ToList();
        var cas = await _db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(c => caIds.Contains(c.Id))
            .Select(c => new { c.Id, c.Name, c.Label })
            .ToDictionaryAsync(c => c.Id);

        return Ok(keys.Select(k =>
        {
            var ca = k.CertificateAuthorityId is Guid bound && cas.TryGetValue(bound, out var c) ? c : null;
            return new
            {
                k.Id,
                k.KeyId,
                k.Description,
                k.IsUsed,
                k.UsedAt,
                k.UsedByAccountId,
                k.CreatedAt,
                k.ExpiresAt,
                k.CertificateAuthorityId,
                CaName = ca?.Name,
                CaLabel = ca?.Label,
            };
        }).ToList());
    }

    /// <summary>
    /// Creates an external account binding (EAB) key, which an ACME client presents to register
    /// an account where a binding is required.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The key has a random key ID and a random HMAC key (RFC 8555 section 7.3.4). The body is
    /// optional: <c>description</c>; <c>certificateAuthorityId</c>, the one CA that accepts the
    /// key (left out, every CA accepts it); and <c>expiresAt</c>, after which it is refused (left
    /// out, it has no end; a time without a zone is UTC). A key binds one account and is then
    /// used up.
    /// </para>
    /// <para>
    /// The answer has <c>id</c>, <c>keyId</c>, <c>hmacKey</c> (base64url), <c>description</c>,
    /// <c>createdAt</c>, <c>expiresAt</c>, <c>certificateAuthorityId</c>, <c>caName</c> and
    /// <c>caLabel</c>. The HMAC key is sealed by the signer before it is stored and is returned
    /// only here, so give it to the ACME client's operator over a secure channel. The creation is
    /// written to the audit log (<c>AcmeEabKeyCreated</c>).
    /// </para>
    /// <para>
    /// Needs <c>ca.manage</c> at system scope, since EAB keys are instance credentials, and a
    /// step-up token for <c>create-eab-key</c>; 403 otherwise. 400 (<c>MCA-REQ-000</c>) for an
    /// expiry that has passed; 404 (<c>MCA-RES-000</c>) for a CA that does not exist; 400
    /// (<c>MCA-CFG-040</c>) for an SSH CA or one of the system's own CAs (a <c>system-</c>
    /// label), which never serve ACME; 503 (<c>MCA-SGN-000</c>) when the signer cannot seal the
    /// key, and nothing is stored. Refused unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="request">The optional description, CA and expiry.</param>
    /// <returns>The new key, with its HMAC key this once.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.AnyCa)]
    [RequireStepUp(StepUpOps.CreateEabKey)]
    [ProducesResponseType(typeof(AcmeEabKeyCreation), 200)]
    public async Task<IActionResult> CreateEabKey([FromBody] CreateEabKeyRequest? request)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        if (!await MayManageAsync(_currentUser.User.Id))
            return StatusCode(403, new { error = "Account keys are managed as instance credentials, so creating one needs ca.manage at system scope." });

        var expiresAt = request?.ExpiresAt is DateTime requested
            ? requested.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(requested, DateTimeKind.Utc) : requested.ToUniversalTime()
            : (DateTime?)null;
        if (expiresAt != null && expiresAt <= DateTime.UtcNow)
            return BadRequest(new { error = "The expiry has already passed. Choose a time in the future, or leave it empty for a key with no end.", code = ErrorCodes.RequestInvalid });

        CertificateAuthorityEntity? ca = null;
        if (request?.CertificateAuthorityId is Guid caId)
        {
            ca = await _db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId);
            if (ca == null)
                return NotFound(new { error = "CA not found.", code = ErrorCodes.ResourceNotFound });
            if (ca.IsSshCa || (ca.Label != null && ca.Label.StartsWith(AcmeCaPolicy.SystemLabelPrefix, StringComparison.OrdinalIgnoreCase)))
                return BadRequest(new { error = $"CA '{ca.Label ?? ca.Name}' never serves ACME, so a key cannot be bound to it.", code = ErrorCodes.AcmeEabKeyCaUnusable });
        }

        var rowId = Guid.NewGuid();
        var keyId = $"eab-{Guid.NewGuid():N}"[..32];
        var hmacKeyBytes = RandomNumberGenerator.GetBytes(AcmeEabKeyMaterial.KeyLength);
        var hmacKeyB64Url = AcmeEabKeyMaterial.Base64UrlEncode(hmacKeyBytes);
        string wrapped;
        try
        {
            wrapped = await AcmeEabKeyMaterial.SealAsync(signer, hmacKeyBytes, rowId, ca?.Id, ca?.SpaceId, HttpContext.RequestAborted);
        }
        catch (SigningRefusedException)
        {
            return StatusCode(503, new { error = "The key was not created: the signer could not seal it. Try again once the signer is unlocked and reachable.", code = ErrorCodes.SignerCannotNow });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hmacKeyBytes);
        }

        var entity = new AcmeEabKeyEntity
        {
            Id = rowId,
            KeyId = keyId,
            HmacKeyWrapped = wrapped,
            Description = request?.Description,
            ExpiresAt = expiresAt,
            CertificateAuthorityId = ca?.Id,
        };

        _db.AcmeEabKeys.Add(entity);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(
            AuditActionType.AcmeEabKeyCreated,
            _currentUser.User.Id,
            _currentUser.User.Username,
            "AcmeEabKey",
            entity.Id.ToString(),
            new { entity.KeyId, entity.Description, entity.ExpiresAt, entity.CertificateAuthorityId, CaLabel = ca?.Label },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: ca?.Id,
            spaceId: ca?.SpaceId);

        return Ok(new
        {
            entity.Id,
            entity.KeyId,
            HmacKey = hmacKeyB64Url,
            entity.Description,
            entity.CreatedAt,
            entity.ExpiresAt,
            entity.CertificateAuthorityId,
            CaName = ca?.Name,
            CaLabel = ca?.Label,
        });
    }

    /// <summary>
    /// Deletes an EAB key by its database ID. Used keys can also be deleted. A caller without
    /// ca.manage at system scope gets 404. The audit row carries the CA the key was bound to and
    /// its space, as the row of its creation does.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
    [HttpDelete("{id:guid}")]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.AnyCa)]
    [RequireStepUp(StepUpOps.DeleteEabKey, "id")]
    [ProducesResponseType(typeof(AcmeEabKeyDeletion), 200)]
    public async Task<IActionResult> DeleteEabKey(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();
        var key = await MayManageAsync(_currentUser.User.Id) ? await _db.AcmeEabKeys.FindAsync(id) : null;
        if (key == null)
            return NotFound(new { error = "EAB key not found." });

        var ca = key.CertificateAuthorityId is Guid caId
            ? await _db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId)
            : null;

        _db.AcmeEabKeys.Remove(key);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(
            AuditActionType.AcmeEabKeyDeleted,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            "AcmeEabKey",
            id.ToString(),
            new { key.KeyId, key.CertificateAuthorityId, CaLabel = ca?.Label },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: key.CertificateAuthorityId,
            spaceId: ca?.SpaceId);

        return Ok(new { message = "EAB key deleted." });
    }

    /// <summary>Whether the user holds ca.manage at system scope, or is a system admin.</summary>
    private Task<bool> MayManageAsync(Guid userId) => authService.HasScopeCapabilityAsync(userId, null, Capabilities.CaManage);

}

/// <summary>
/// Optional request body when creating a new EAB key.
/// </summary>
public class CreateEabKeyRequest
{
    /// <summary>
    /// Optional human-readable description for the EAB key.
    /// </summary>
    public string? Description { get; set; }

    /// <summary>
    /// Optional expiration date for the EAB key; a time without a zone is taken as UTC. Left out,
    /// the key has no end.
    /// </summary>
    public DateTime? ExpiresAt { get; set; }

    /// <summary>
    /// Optional: the CA the key is bound to, the only one that accepts it. Left out, the key is
    /// accepted at every CA.
    /// </summary>
    public Guid? CertificateAuthorityId { get; set; }
}

/// <summary>One external account binding key in <c>GET /api/v1/admin/acme/eab-keys</c>; never any of its material.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The key's database id.</param>
/// <param name="KeyId">The key identifier given to ACME clients.</param>
/// <param name="Description">The administrator's description; null for none.</param>
/// <param name="IsUsed">Whether the key has bound an account.</param>
/// <param name="UsedAt">When the key bound an account; null while unused.</param>
/// <param name="UsedByAccountId">The ACME account the key bound; null while unused.</param>
/// <param name="CreatedAt">When the key was created.</param>
/// <param name="ExpiresAt">When the key stops being accepted; null for no end.</param>
/// <param name="CertificateAuthorityId">The one CA that accepts the key; null for a key accepted at every CA.</param>
/// <param name="CaName">That CA's name; null for a key accepted at every CA.</param>
/// <param name="CaLabel">That CA's label; null for a key accepted at every CA or a CA without a label.</param>
public sealed record AcmeEabKeyListItem(
    Guid Id,
    string KeyId,
    string? Description,
    bool IsUsed,
    DateTime? UsedAt,
    Guid? UsedByAccountId,
    DateTime CreatedAt,
    DateTime? ExpiresAt,
    Guid? CertificateAuthorityId,
    string? CaName,
    string? CaLabel);

/// <summary>A new external account binding key, with its HMAC key this once.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The key's database id.</param>
/// <param name="KeyId">The key identifier given to ACME clients.</param>
/// <param name="HmacKey">The HMAC key, base64url; returned only in this answer.</param>
/// <param name="Description">The administrator's description; null for none.</param>
/// <param name="CreatedAt">When the key was created.</param>
/// <param name="ExpiresAt">When the key stops being accepted; null for no end.</param>
/// <param name="CertificateAuthorityId">The one CA that accepts the key; null for a key accepted at every CA.</param>
/// <param name="CaName">That CA's name; null for a key accepted at every CA.</param>
/// <param name="CaLabel">That CA's label; null for a key accepted at every CA or a CA without a label.</param>
public sealed record AcmeEabKeyCreation(
    Guid Id,
    string KeyId,
    string HmacKey,
    string? Description,
    DateTime CreatedAt,
    DateTime? ExpiresAt,
    Guid? CertificateAuthorityId,
    string? CaName,
    string? CaLabel);

/// <summary>The confirmation that an external account binding key was deleted.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record AcmeEabKeyDeletion(string Message);
