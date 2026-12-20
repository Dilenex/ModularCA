using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.User;

/// <summary>
/// User endpoints for listing signing profiles available for certificate requests.
/// Returns basic signing profile information needed to submit CSR upload requests.
/// The list holds the profiles the caller could submit a request against
/// (<see cref="SubmittableProfiles"/>), neither more nor fewer.
/// </summary>
[ApiController]
[Route("api/v1/user/signing-profiles")]
[Authorize(Policy = "CaUser")]
[NodeRole(ProcessRole.Control)]
public class UserSigningProfileController(
    ModularCADbContext db,
    ICurrentUserService currentUser,
    ICaGroupAuthorizationService authService
) : ControllerBase
{
    private readonly ICaGroupAuthorizationService _authService = authService;

    /// <summary>
    /// Lists the signing profiles the caller could submit a certificate request against.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The profiles of the CAs where the caller holds <c>cert.request</c>: the same check a
    /// submission makes, so a
    /// requester sees the profiles of their CA and no other CA's. A <c>profile.*</c> capability
    /// neither adds a profile nor is needed for one. A profile with no issuing CA is listed only
    /// for a caller who holds <c>cert.request</c> at system scope, and one whose issuing CA is
    /// gone for nobody: a submission naming either is refused for everyone else.
    /// </para>
    /// <para>
    /// Each item has <c>id</c>, <c>name</c>, <c>description</c>, <c>isDefault</c>,
    /// <c>createdAt</c>, and the CA the profile issues from, as submission reads it:
    /// <c>caId</c>, <c>caName</c> and <c>caSpaceId</c> (the CA's space, null for an instance CA),
    /// all three null for a profile with no issuing CA, and <c>caIsDefault</c>, true when that CA
    /// is the default CA for new certificates and enabled. The request form builds its CA picker
    /// from them, starts on the default CA, and offers the signing profiles of the chosen CA.
    /// </para>
    /// </remarks>
    [HttpGet]
    public async Task<IActionResult> GetSigningProfiles()
    {
        await currentUser.EnsureLoadedAsync();
        if (!currentUser.IsAuthenticated || currentUser.User == null)
            return Unauthorized();

        var fence = ModularCA.Auth.Authorization.SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRequest);
        var submittable = await SubmittableProfiles.ForAsync(_authService, db, fence, currentUser.User.Id);
        var issuing = submittable.SigningProfiles.ToDictionary(s => s.Id);
        var ids = issuing.Keys.ToList();
        var profiles = await db.SigningProfiles
            .AsNoTracking()
            .Where(sp => ids.Contains(sp.Id))
            .Select(sp => new
            {
                sp.Id,
                sp.Name,
                sp.Description,
                sp.IsDefault,
                sp.CreatedAt,
            })
            .ToListAsync();

        return Ok(profiles.Select(sp => new
        {
            sp.Id,
            sp.Name,
            sp.Description,
            sp.IsDefault,
            sp.CreatedAt,
            issuing[sp.Id].CaId,
            issuing[sp.Id].CaName,
            issuing[sp.Id].CaSpaceId,
            issuing[sp.Id].CaIsDefault,
        }));
    }
}
