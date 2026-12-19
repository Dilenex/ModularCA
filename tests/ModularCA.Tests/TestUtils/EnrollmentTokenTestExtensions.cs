using ModularCA.Core.Services;
using ModularCA.Shared.Entities;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// Makes a token for tests of the token service itself: a SCEP challenge password bound to no CA
/// and no space, accepted at the instance's CAs. Production code makes a token only through
/// <see cref="IEnrollmentTokenService.IssueTokenAsync"/> with everything it names.
/// </summary>
internal static class EnrollmentTokenTestExtensions
{
    public static Task<string> GenerateTokenAsync(this EnrollmentTokenService service, Guid userId, TimeSpan expiresIn, int maxUses = 1)
        => service.IssueTokenAsync(new EnrollmentTokenEntity
        {
            CreatedByUserId = userId,
            ExpiresAt = DateTime.UtcNow.Add(expiresIn),
            MaxUses = maxUses,
            UsesRemaining = maxUses,
            Protocol = EnrollmentTokenService.ScepProtocol,
        });
}
