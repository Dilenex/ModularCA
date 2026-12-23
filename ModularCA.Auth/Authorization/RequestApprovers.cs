using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;

namespace ModularCA.Auth.Authorization;

/// <summary>
/// Who could approve a certificate request: the active accounts that pass the Approve endpoint's
/// checks on the request's CA (<see cref="Capabilities.CertApprove"/>, or a system administrator
/// for a request that names no CA) and on its certificate and
/// signing profiles (<see cref="Capabilities.ProfileUse"/>), other than the requester and anyone
/// who has already approved it.
/// </summary>
/// <param name="RequiredCount">The approvals the request needs (<see cref="RequestApprovals.RequiredCountAsync"/>).</param>
/// <param name="ApprovalCount">The approvals it has.</param>
/// <param name="OthersWhoCanApprove">The accounts, other than the requester, that could still add one.</param>
/// <param name="RequesterMaySelfApprove">Whether the requester's own approval would complete it (<see cref="RequestApprovals.MaySelfApproveAsync"/>).</param>
public sealed record ApprovalOutlook(int RequiredCount, int ApprovalCount, int OthersWhoCanApprove, bool RequesterMaySelfApprove)
{
    /// <summary>Whether the people who can approve it are enough to complete it.</summary>
    public bool CanComplete => RequesterMaySelfApprove || ApprovalCount + OthersWhoCanApprove >= RequiredCount;
}

/// <summary>Works out an <see cref="ApprovalOutlook"/>.</summary>
public static class RequestApprovers
{
    /// <summary>
    /// The outlook of a request routed through <paramref name="signingProfileId"/> under
    /// <paramref name="certProfileId"/>, made by <paramref name="requesterId"/>.
    /// </summary>
    /// <remarks>
    /// Each candidate is evaluated on their own grants, with the capability checks the Approve
    /// endpoint makes, through <see cref="CaGroupAuthorizationService.ForAnotherAccount"/> and never
    /// through the request's resolver: the caller's worn badge would filter other accounts down to
    /// nothing and lower the count, and the request's audit context would record a
    /// <c>SystemAdminElevatedAccess</c> row for each administrator merely considered. The requester
    /// is evaluated the same way, on what they hold rather than on the badge of the session asking.
    /// </remarks>
    /// <param name="db">The application database.</param>
    /// <param name="policy">The security policy, for self-approval.</param>
    /// <param name="requiredCount">The approvals the request needs.</param>
    /// <param name="signingProfileId">The signing profile the request names.</param>
    /// <param name="certProfileId">The certificate profile the request names.</param>
    /// <param name="requesterId">The requester, or null for a request no account made.</param>
    /// <param name="approvedBy">The accounts that have approved it already.</param>
    public static async Task<ApprovalOutlook> OutlookAsync(
        ModularCADbContext db, SecurityPolicyEntity policy, int requiredCount,
        Guid? signingProfileId, Guid? certProfileId, Guid? requesterId, IReadOnlyCollection<Guid> approvedBy)
    {
        var auth = CaGroupAuthorizationService.ForAnotherAccount(db);
        var ca = await CaOfAsync(db, signingProfileId);
        var others = 0;
        var requesterCanAct = false;
        if (ca.CaId != null || ca.Unscoped)
        {
            var candidates = await db.Users.AsNoTracking()
                .Where(u => u.IsActive && !u.IsDeleted && !u.IsServiceIdentity)
                .Where(u => db.CaGroupMembers.Any(m => m.UserId == u.Id) || db.UserCapabilityGrants.Any(g => g.UserId == u.Id))
                .Select(u => u.Id)
                .ToListAsync();
            foreach (var userId in candidates)
            {
                if (userId != requesterId && approvedBy.Contains(userId))
                    continue;
                if (!await CanApproveAsync(auth, userId, ca.CaId, signingProfileId, certProfileId))
                    continue;
                if (userId == requesterId)
                    requesterCanAct = true;
                else
                    others++;
            }
        }
        var selfApproves = requesterCanAct && requesterId is Guid requester
            && !approvedBy.Contains(requester)
            && await RequestApprovals.MaySelfApproveAsync(db, policy, requester);
        return new ApprovalOutlook(requiredCount, approvedBy.Count, others, selfApproves);
    }

    /// <summary>
    /// The Approve endpoint's checks for <paramref name="userId"/>: <c>cert.approve</c> on the
    /// request's CA, or, for a request that names no CA (<paramref name="caId"/> null), a system
    /// administrator; and <c>profile.use</c> on its profiles.
    /// </summary>
    private static async Task<bool> CanApproveAsync(ICaGroupAuthorizationService auth, Guid userId, Guid? caId, Guid? signingProfileId, Guid? certProfileId)
        => (caId is Guid ca ? await auth.HasCaCapabilityAsync(userId, ca, Capabilities.CertApprove) : await auth.IsSystemAdminAsync(userId))
            && (certProfileId is not Guid cp || await auth.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, "CertProfile", cp))
            && (signingProfileId is not Guid sp || await auth.HasResourceCapabilityAsync(userId, Capabilities.ProfileUse, "SigningProfile", sp));

    /// <summary>
    /// The CA a request routed through <paramref name="signingProfileId"/> belongs to, as the
    /// Approve endpoint's capability check reads it (<see cref="CaTargetResolver"/>): the CA whose
    /// certificate the profile's issuer is, a deleted CA included. <c>Unscoped</c> when the request
    /// names no CA (no signing profile, or one with no issuer); both empty when the profile or its
    /// issuer's CA does not exist, which nobody may approve.
    /// </summary>
    public static async Task<(Guid? CaId, bool Unscoped)> CaOfAsync(ModularCADbContext db, Guid? signingProfileId)
    {
        var resolution = await new CaTargetResolver(db).ResolveAsync(CaTarget.SigningProfile, signingProfileId);
        return resolution.NotFound
            ? (null, false)
            : resolution.Unscoped ? (null, true) : (resolution.CaIds[0], false);
    }

    /// <summary>
    /// The CA a request routed through <paramref name="signingProfileId"/> belongs to
    /// (<see cref="CaOfAsync"/>) and that CA's space, for the scope of an audit entry about the
    /// request: who may read the entry follows from them. Both null when the request names no CA.
    /// </summary>
    public static async Task<(Guid? CaId, Guid? SpaceId)> AuditScopeAsync(ModularCADbContext db, Guid? signingProfileId)
    {
        if ((await CaOfAsync(db, signingProfileId)).CaId is not Guid caId)
            return (null, null);
        var spaceId = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .Where(c => c.Id == caId).Select(c => c.SpaceId).FirstOrDefaultAsync();
        return (caId, spaceId);
    }
}
