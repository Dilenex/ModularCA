using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Interfaces;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// The LDAP publishers of every CA the caller may manage, in one list, for the one table on the
/// Distribution page. Each CA's own publishers, and every change to one, stay under
/// <see cref="AdminLdapPublishersController"/>.
/// </summary>
[ApiController]
[Route("api/v1/admin/ldap-publishers")]
[Authorize(Policy = "CaAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminLdapPublisherListController(
    ModularCADbContext dbContext,
    ICurrentUserService currentUser,
    ICaGroupAuthorizationService authorization) : ControllerBase
{
    /// <summary>
    /// Lists the LDAP publishers of every CA the caller holds <c>ca.manage</c> on, each with its
    /// CA's id and name; by CA and not by space, as each CA's own list is refused to a caller who
    /// manages only a neighbor in its space. The password is never sent.
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<LdapPublisherListItem>), 200)]
    public async Task<IActionResult> List()
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.UserId is not Guid userId)
            return Ok(Array.Empty<object>());
        var cas = dbContext.CertificateAuthorities.AsNoTracking().Where(ca => !ca.IsDeleted);
        if (!await authorization.IsSystemAdminAsync(userId) && !await authorization.HasSystemCapabilityAsync(userId, Capabilities.CaManage))
        {
            var managed = await authorization.GetAccessibleCaIdsAsync(userId, Capabilities.CaManage);
            cas = cas.Where(ca => managed.Contains(ca.Id));
        }

        var publishers = await (
            from c in dbContext.LdapConfigurations.AsNoTracking()
            join ca in cas on c.CertificateAuthorityId equals ca.Id
            orderby ca.Name, c.Name
            select new
            {
                c.Id,
                CaId = ca.Id,
                CaName = ca.Name,
                c.Name,
                c.Enabled,
                c.Host,
                c.Port,
                c.UseSsl,
                c.Username,
                c.BaseDn,
                c.PublishCACert,
                c.PublishCRL,
                c.PublishDelta,
                c.PublishUserCerts,
                c.UserDnTemplate,
                c.UpdateInterval,
                c.LastUpdatedUtc,
                c.NextUpdateUtc,
            })
            .ToListAsync();

        return Ok(publishers);
    }
}

/// <summary>One LDAP publisher in the list of every CA the caller manages, with its CA. The password is never sent.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="CaId">The CA the publisher belongs to.</param>
/// <param name="CaName">That CA's name.</param>
/// <param name="Name"/>
/// <param name="Enabled"/>
/// <param name="Host"/>
/// <param name="Port"/>
/// <param name="UseSsl">Whether the publisher connects over LDAPS.</param>
/// <param name="Username">The bind identity.</param>
/// <param name="BaseDn">The entry whose CA certificate and CRL attributes are replaced.</param>
/// <param name="PublishCACert"/>
/// <param name="PublishCRL"/>
/// <param name="PublishDelta">Whether delta CRLs are published alongside the full CRL.</param>
/// <param name="PublishUserCerts">Whether recently issued end-entity certificates are published to user entries.</param>
/// <param name="UserDnTemplate">The DN template for a user certificate's entry, with <c>{email}</c> and <c>{cn}</c>.</param>
/// <param name="UpdateInterval">The cron expression for publisher runs; empty means hourly.</param>
/// <param name="LastUpdatedUtc"/>
/// <param name="NextUpdateUtc">When the publisher runs next.</param>
public sealed record LdapPublisherListItem(
    Guid Id,
    Guid CaId,
    string CaName,
    string? Name,
    bool Enabled,
    string Host,
    int Port,
    bool UseSsl,
    string Username,
    string BaseDn,
    bool PublishCACert,
    bool PublishCRL,
    bool PublishDelta,
    bool PublishUserCerts,
    string? UserDnTemplate,
    string UpdateInterval,
    DateTime LastUpdatedUtc,
    DateTime NextUpdateUtc);
