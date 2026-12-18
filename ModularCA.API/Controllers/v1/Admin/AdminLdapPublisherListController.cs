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
