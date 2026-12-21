using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services.Hostnames;
using ModularCA.Core.Services.Msae.Kerberos;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// A space's Kerberos realm bindings for Windows autoenrollment: which forests may present
/// tickets, whose capabilities their principals act with, and the service keys that seal the
/// tickets. Keys go in and are never read back; the only export is the setup script for the
/// forest.
/// </summary>
/// <remarks>
/// Space-scoped: the caller needs <c>ca.manage</c> space-wide for the space in the route,
/// checked explicitly because the target is a space rather than a CA. The instance's realms
/// (no space; they serve instance CAs) are under <c>admin/instance/kerberos-realms</c> and need
/// <c>ca.manage</c> at system scope. Every mutation needs step-up under
/// <c>manage-kerberos-realm</c>.
/// </remarks>
[ApiController]
[Route("api/v1/admin/spaces/{spaceId:guid}/kerberos-realms")]
[Route("api/v1/admin/instance/kerberos-realms")]
[Authorize]
[NodeRole(ProcessRole.Control)]
[AccessRule("ca.manage in the scope", "A system administrator, or a holder of ca.manage space-wide in the space in the route, or at system scope for the instance's realms. 403 otherwise.")]
public class AdminKerberosRealmController(
    KerberosRealmService realms,
    ICaGroupAuthorizationService groupAuth,
    ICurrentUserService currentUser,
    IAuditService audit,
    ModularCADbContext db,
    IPublicNameResolver names) : ControllerBase
{
    /// <summary>Lists the space's bindings with key versions and encryption types. Never key bytes.</summary>
    [HttpGet]
    [ProducesResponseType(typeof(List<KerberosRealmItem>), 200)]
    public async Task<IActionResult> List([FromRoute] Guid? spaceId)
    {
        if (await DenyAsync(spaceId) is { } denied) return denied;
        var list = await realms.ListAsync(spaceId);
        return Ok(list.Select(Project));
    }

    /// <summary>One binding.</summary>
    [HttpGet("{id:guid}")]
    [ProducesResponseType(typeof(KerberosRealmItem), 200)]
    public async Task<IActionResult> Get([FromRoute] Guid? spaceId, Guid id)
    {
        if (await DenyAsync(spaceId) is { } denied) return denied;
        var realm = await realms.GetAsync(id);
        if (realm == null || realm.SpaceId != spaceId) return NotFound();
        return Ok(Project(realm));
    }

    /// <summary>
    /// Creates a binding. Keys are added separately. 400 unless the enrollment identity is a service
    /// identity scoped to the binding's space (any service identity for the instance).
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [RequireStepUp(StepUpOps.ManageKerberosRealm)]
    [ProducesResponseType(typeof(KerberosRealmItem), 200)]
    public async Task<IActionResult> Create([FromRoute] Guid? spaceId, [FromBody] KerberosRealmRequest request)
    {
        if (await DenyAsync(spaceId) is { } denied) return denied;
        try
        {
            var realm = await realms.CreateAsync(spaceId, request.ToSpec(allowMachines: true, allowUsers: true, isEnabled: true));
            await LogAsync(AuditActionType.KerberosRealmCreated, realm, new { realm.Realm, realm.ServicePrincipal, realm.EnrollmentUserId });
            return Ok(Project(realm));
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>
    /// Changes a Kerberos realm binding's fields other than its keys, including switching it on
    /// or off.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body is the whole binding: <c>realm</c>, <c>dnsDomain</c>, <c>servicePrincipal</c>,
    /// <c>enrollmentUserId</c> and <c>notes</c> are written as sent. <c>isEnabled</c>,
    /// <c>allowMachines</c> and <c>allowUsers</c> left out, or null, keep their values.
    /// </para>
    /// <para>
    /// Each of these is 400: a realm that is not a DNS-style name, a new realm name while the
    /// binding has keys or one another binding has, a service principal not shaped like
    /// <c>HTTP/host.example.net</c>, and an enrollment user that does not exist. A new enrollment
    /// identity, or switching the binding back on, also needs a service identity scoped to the
    /// binding's space (any service identity for an instance realm), else 400.
    /// </para>
    /// <para>
    /// The caller needs <c>ca.manage</c> across the space in the route, or at system scope for the
    /// instance's realms (403 otherwise). A binding that does not exist, or belongs to another
    /// space, is 404. Audited as <c>KerberosRealmDisabled</c> when the binding is switched off,
    /// else <c>KerberosRealmUpdated</c>. The answer is the binding as the list shows it, with its
    /// key versions and encryption types and never key material.
    /// </para>
    /// </remarks>
    /// <param name="spaceId">The space, on the space route; absent on the instance route.</param>
    /// <param name="id">The binding's id.</param>
    /// <param name="request">The binding's fields.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}")]
    [RequireStepUp(StepUpOps.ManageKerberosRealm, "id")]
    [ProducesResponseType(typeof(KerberosRealmItem), 200)]
    public async Task<IActionResult> Update([FromRoute] Guid? spaceId, Guid id, [FromBody] KerberosRealmRequest request)
    {
        if (await DenyAsync(spaceId) is { } denied) return denied;
        if (await OwnedAsync(spaceId, id) is not { } existing) return NotFound();
        try
        {
            var realm = await realms.UpdateAsync(id, request.ToSpec(existing.AllowMachines, existing.AllowUsers, existing.IsEnabled));
            await LogAsync(existing.IsEnabled && !realm.IsEnabled ? AuditActionType.KerberosRealmDisabled : AuditActionType.KerberosRealmUpdated,
                realm, new { realm.Realm, realm.ServicePrincipal, realm.EnrollmentUserId, realm.IsEnabled });
            return Ok(Project(realm));
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>Deletes a binding and its keys.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}")]
    [RequireStepUp(StepUpOps.ManageKerberosRealm, "id")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> Delete([FromRoute] Guid? spaceId, Guid id)
    {
        if (await DenyAsync(spaceId) is { } denied) return denied;
        if (await OwnedAsync(spaceId, id) is not { } existing) return NotFound();
        try
        {
            await realms.DeleteAsync(id);
            await LogAsync(AuditActionType.KerberosRealmDeleted, existing, new { existing.Realm });
            return NoContent();
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>
    /// Adds key material: a keytab (base64), a password to derive from, or a request to generate
    /// one. Returns what was accepted, and the generated password once.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("{id:guid}/keys")]
    [RequireStepUp(StepUpOps.ManageKerberosRealm, "id")]
    [ProducesResponseType(typeof(KerberosRealmKeyAddedResult), 200)]
    public async Task<IActionResult> AddKey([FromRoute] Guid? spaceId, Guid id, [FromBody] KerberosKeyRequest request)
    {
        if (await DenyAsync(spaceId) is { } denied) return denied;
        if (await OwnedAsync(spaceId, id) is not { } existing) return NotFound();
        try
        {
            KerberosKeyImportResult result;
            string? password = null;
            switch (request.Source)
            {
                case KerberosKeySource.Keytab:
                    if (string.IsNullOrWhiteSpace(request.Keytab)) return BadRequest(new { error = "keytab is required." });
                    result = await realms.ImportKeytabAsync(id, Convert.FromBase64String(request.Keytab));
                    break;
                case KerberosKeySource.Password:
                    if (string.IsNullOrWhiteSpace(request.AccountName) || string.IsNullOrWhiteSpace(request.Password))
                        return BadRequest(new { error = "accountName and password are required." });
                    result = await realms.ImportPasswordAsync(id, request.AccountName, request.AccountKind, request.Password, request.Kvno ?? 1);
                    break;
                case KerberosKeySource.Generated:
                    if (string.IsNullOrWhiteSpace(request.AccountName)) return BadRequest(new { error = "accountName is required." });
                    (result, password) = await realms.GeneratePasswordAsync(id, request.AccountName, request.AccountKind, request.Kvno ?? 1);
                    break;
                default:
                    return BadRequest(new { error = "Unknown key source." });
            }
            await LogAsync(AuditActionType.KerberosRealmKeyAdded, existing, new { existing.Realm, request.Source, result.Kvno, result.EncryptionTypes, result.Retired });
            return Ok(new { result.Kvno, result.EncryptionTypes, result.Dropped, result.Retired, password });
        }
        catch (FormatException)
        {
            return BadRequest(new { error = "keytab must be base64." });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>Refuses a key version from now on.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("{id:guid}/keys/{kvno:int}/retire")]
    [RequireStepUp(StepUpOps.ManageKerberosRealm, "id")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> RetireKey([FromRoute] Guid? spaceId, Guid id, int kvno)
    {
        if (await DenyAsync(spaceId) is { } denied) return denied;
        if (await OwnedAsync(spaceId, id) is not { } existing) return NotFound();
        try
        {
            await realms.RetireKeyAsync(id, kvno);
            await LogAsync(AuditActionType.KerberosRealmKeyRetired, existing, new { existing.Realm, kvno });
            return NoContent();
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new { error = ex.Message });
        }
    }

    /// <summary>
    /// The PowerShell and Group Policy text for the forest. Contains no secret. The policy URL
    /// names the host in the binding's service principal when that is a name this service is
    /// known by, else the public domain, as the setup kit does.
    /// </summary>
    [HttpGet("{id:guid}/setup-script")]
    [ProducesResponseType(typeof(KerberosRealmSetupScriptResult), 200)]
    public async Task<IActionResult> SetupScript([FromRoute] Guid? spaceId, Guid id, [FromQuery] string? caLabel = null, [FromQuery] string? accountName = null)
    {
        if (await DenyAsync(spaceId) is { } denied) return denied;
        if (await OwnedAsync(spaceId, id) is not { } realm) return NotFound();
        var spaceName = spaceId == null
            ? "Instance"
            : await db.Spaces.Where(t => t.Id == spaceId).Select(t => t.Name).FirstOrDefaultAsync() ?? spaceId.ToString()!;
        var host = names.BaseUrlForServicePrincipal(realm.ServicePrincipal);
        var policyUrl = caLabel != null ? $"{host}/msae/{caLabel}/cep" : null;
        return Ok(new { script = KerberosRealmService.SetupScript(realm, spaceName, policyUrl, accountName, null) });
    }

    // ── Helpers ──

    /// <summary>
    /// Refuses a caller without <c>ca.manage</c> across the scope: space-wide for a space, at
    /// system scope for the instance (the route without a space).
    /// </summary>
    private async Task<IActionResult?> DenyAsync(Guid? spaceId)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        if (!await groupAuth.HasScopeCapabilityAsync(currentUser.User.Id, spaceId, Capabilities.CaManage))
            return StatusCode(403, new { error = spaceId == null ? "You need ca.manage at system scope for the instance's realms." : "You need ca.manage for this space." });
        return null;
    }

    private async Task<KerberosRealmEntity?> OwnedAsync(Guid? spaceId, Guid id)
    {
        var realm = await realms.GetAsync(id);
        return realm != null && realm.SpaceId == spaceId ? realm : null;
    }

    private Task LogAsync(string action, KerberosRealmEntity realm, object details)
        => audit.LogAsync(action, currentUser.User?.Id, currentUser.User?.Username, "KerberosRealm", realm.Id.ToString(), details,
            HttpContext.Connection.RemoteIpAddress?.ToString(), spaceId: realm.SpaceId);

    private static object Project(KerberosRealmEntity r) => new
    {
        r.Id,
        r.SpaceId,
        r.Realm,
        r.DnsDomain,
        r.ServicePrincipal,
        r.EnrollmentUserId,
        EnrollmentUsername = r.EnrollmentUser?.Username,
        r.AllowMachines,
        r.AllowUsers,
        r.IsEnabled,
        r.Notes,
        r.CreatedAt,
        r.LastUsedAt,
        Keys = r.Keys.OrderByDescending(k => k.Kvno).ThenBy(k => k.EncryptionType)
            .Select(k => new { k.Kvno, k.EncryptionType, k.Source, k.CreatedAt, k.RetireAfter }),
    };
}

/// <summary>Body for creating or updating a realm binding.</summary>
public class KerberosRealmRequest
{
    /// <summary>Kerberos realm, a DNS-style name such as <c>CORP.EXAMPLE.LOCAL</c>; stored upper-case. Unique across spaces, and fixed once the binding has keys.</summary>
    public string Realm { get; set; } = string.Empty;
    /// <summary>DNS domain used to build machine names and UPNs, stored lower-case; null or blank uses the realm name.</summary>
    public string? DnsDomain { get; set; }
    /// <summary>SPN registered on the forest's service account, <c>service/host</c> with no realm, e.g. <c>HTTP/ca.example.net</c>.</summary>
    public string ServicePrincipal { get; set; } = string.Empty;
    /// <summary>The ModularCA user, a service identity of the realm's scope, whose capabilities the forest's principals act with.</summary>
    public Guid EnrollmentUserId { get; set; }
    /// <summary>Whether computer accounts (<c>name$</c>) may enroll. Null, or left out: true on create, unchanged on update.</summary>
    public bool? AllowMachines { get; set; }
    /// <summary>Whether user accounts may enroll. Null, or left out: true on create, unchanged on update.</summary>
    public bool? AllowUsers { get; set; }
    /// <summary>
    /// Whether tickets from this realm are accepted. Null, or left out: true on create, unchanged
    /// on update.
    /// </summary>
    public bool? IsEnabled { get; set; }
    /// <summary>Free-text operator notes, at most 1000 characters.</summary>
    public string? Notes { get; set; }

    /// <summary>The binding this body asks for; each flag it leaves out takes the value given here.</summary>
    internal KerberosRealmSpec ToSpec(bool allowMachines, bool allowUsers, bool isEnabled) =>
        new(Realm, DnsDomain, ServicePrincipal, EnrollmentUserId, AllowMachines ?? allowMachines, AllowUsers ?? allowUsers, IsEnabled ?? isEnabled, Notes);
}

/// <summary>Body for adding key material. Exactly one path is used, chosen by <c>source</c>.</summary>
public class KerberosKeyRequest
{
    /// <summary>How the key is supplied: an uploaded keytab, the service account's password, or a password ModularCA generates and shows once.</summary>
    public KerberosKeySource Source { get; set; }
    /// <summary>Base64 keytab file, for source <c>Keytab</c>.</summary>
    public string? Keytab { get; set; }
    /// <summary>The account holding the SPN, for password and generated keys.</summary>
    public string? AccountName { get; set; }
    /// <summary>Whether the account holding the SPN is a user or a computer account; decides the salt for password-derived keys.</summary>
    public KerberosAccountKind AccountKind { get; set; } = KerberosAccountKind.User;
    /// <summary>The account's password, for source <c>Password</c>. Used once.</summary>
    public string? Password { get; set; }
    /// <summary>Key version; defaults to 1 for a new account.</summary>
    public int? Kvno { get; set; }
}

/// <summary>A Kerberos realm binding, with its key versions and encryption types and never key material.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The binding.</param>
/// <param name="SpaceId">The space it belongs to; null for an instance realm.</param>
/// <param name="Realm">The Kerberos realm, upper-case.</param>
/// <param name="DnsDomain">The DNS domain used to build machine names and UPNs, lower-case.</param>
/// <param name="ServicePrincipal">The SPN registered on the forest's service account, such as <c>HTTP/ca.example.net</c>.</param>
/// <param name="EnrollmentUserId">The user whose capabilities the forest's principals act with.</param>
/// <param name="EnrollmentUsername">That user's username; null when it cannot be read.</param>
/// <param name="AllowMachines">Whether computer accounts may enroll.</param>
/// <param name="AllowUsers">Whether user accounts may enroll.</param>
/// <param name="IsEnabled">Whether tickets from this realm are accepted.</param>
/// <param name="Notes">Operator notes, or null.</param>
/// <param name="CreatedAt">When the binding was created, UTC.</param>
/// <param name="LastUsedAt">When a ticket from this realm was last accepted; null when never.</param>
/// <param name="Keys">The service key versions, newest first.</param>
public sealed record KerberosRealmItem(
    Guid Id,
    Guid? SpaceId,
    string Realm,
    string DnsDomain,
    string ServicePrincipal,
    Guid EnrollmentUserId,
    string? EnrollmentUsername,
    bool AllowMachines,
    bool AllowUsers,
    bool IsEnabled,
    string? Notes,
    DateTime CreatedAt,
    DateTime? LastUsedAt,
    IReadOnlyList<KerberosRealmKeyItem> Keys);

/// <summary>One version and encryption type of a realm's service key. The key itself is never returned.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Kvno">The key version number.</param>
/// <param name="EncryptionType">The encryption type name, such as <c>AES256_CTS_HMAC_SHA1_96</c>.</param>
/// <param name="Source">How the key arrived.</param>
/// <param name="CreatedAt">When it was added, UTC.</param>
/// <param name="RetireAfter">When it stops being accepted; null while it is the current version.</param>
public sealed record KerberosRealmKeyItem(int Kvno, string EncryptionType, KerberosKeySource Source, DateTime CreatedAt, DateTime? RetireAfter);

/// <summary>What adding key material to a realm binding accepted.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Kvno">The key version the accepted keys carry.</param>
/// <param name="EncryptionTypes">The accepted encryption type names.</param>
/// <param name="Dropped">Entries ignored: other realms, other principals, non-AES types.</param>
/// <param name="Retired">Older key versions given a retirement time by this addition.</param>
/// <param name="Password">The generated password, shown once, for a generated key; null otherwise.</param>
public sealed record KerberosRealmKeyAddedResult(int Kvno, IReadOnlyList<string> EncryptionTypes, int Dropped, int Retired, string? Password);

/// <summary>The PowerShell and Group Policy text for a forest. It contains no secret.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Script">The setup text.</param>
public sealed record KerberosRealmSetupScriptResult(string Script);
