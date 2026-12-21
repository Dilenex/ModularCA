using ModularCA.Core;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.User;

/// <summary>
/// User endpoints for viewing the authenticated user's group memberships and associated CAs.
/// </summary>
[ApiController]
[Route("api/v1/user/groups")]
[Authorize(Policy = "CaUser")]
[NodeRole(ProcessRole.Control)]
public class UserGroupController(
    ModularCADbContext db,
    ICurrentUserService currentUser
) : ControllerBase
{
    private readonly ModularCADbContext _db = db;
    private readonly ICurrentUserService _currentUser = currentUser;

    /// <summary>
    /// Returns group memberships for the authenticated user with pagination, including group details and associated CA info,
    /// ordered by group name and then id.
    /// </summary>
    /// <param name="page">Page number (1-based). Defaults to 1.</param>
    /// <param name="pageSize">Number of items per page. Defaults to 25, clamped to 1-100.</param>
    /// <returns>A paginated result containing group memberships and total count metadata.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(UserGroupMembershipPage), 200)]
    public async Task<IActionResult> GetMyGroups(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25)
    {
        await _currentUser.EnsureLoadedAsync();
        if (!_currentUser.IsAuthenticated || _currentUser.User == null)
            return Unauthorized();

        var window = ListPage.Of(page, pageSize);
        page = window.Page;
        pageSize = window.PageSize;

        var userId = _currentUser.User.Id;

        var query = _db.CaGroupMembers
            .Where(gm => gm.UserId == userId)
            .Include(gm => gm.Group)
            .ThenInclude(g => g.CertificateAuthority)
            .Select(gm => new
            {
                gm.Group.Id,
                gm.Group.Name,
                gm.Group.DisplayName,
                gm.Group.TemplateName,
                gm.Group.IsSystemGroup,
                CaId = gm.Group.CertificateAuthorityId,
                CaName = gm.Group.CertificateAuthority != null ? gm.Group.CertificateAuthority.Name : null,
                CaLabel = gm.Group.CertificateAuthority != null ? gm.Group.CertificateAuthority.Label : null,
            });

        var total = await query.CountAsync();

        // Ordered by name, the id breaking ties, so pages neither repeat nor skip a group.
        var pagedItems = await window.Apply(query
            .OrderBy(g => g.Name)
            .ThenBy(g => g.Id))
            .ToListAsync();

        return Ok(new
        {
            total,
            page,
            pageSize,
            totalPages = window.TotalPages(total),
            items = pagedItems
        });
    }
}

/// <summary>One page of the signed-in user's group memberships.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Total">How many groups the user belongs to in all.</param>
/// <param name="Page">The page returned, 1-based.</param>
/// <param name="PageSize">Groups per page.</param>
/// <param name="TotalPages">How many pages there are at this page size.</param>
/// <param name="Items">The groups on this page, ordered by name and then id.</param>
public sealed record UserGroupMembershipPage(
    int Total,
    int Page,
    int PageSize,
    int TotalPages,
    IReadOnlyList<UserGroupMembershipItem> Items);

/// <summary>One group the signed-in user belongs to, with the CA it is scoped to.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="DisplayName"/>
/// <param name="TemplateName"/>
/// <param name="IsSystemGroup"/>
/// <param name="CaId">The CA the group is scoped to; null for a group that is not CA-scoped.</param>
/// <param name="CaName">That CA's name; null when the group has no CA.</param>
/// <param name="CaLabel">That CA's display label; null when the group has no CA or the CA has no label.</param>
public sealed record UserGroupMembershipItem(
    Guid Id,
    string Name,
    string DisplayName,
    string? TemplateName,
    bool IsSystemGroup,
    Guid? CaId,
    string? CaName,
    string? CaLabel);
