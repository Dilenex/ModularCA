using ModularCA.Shared.Entities;

namespace ModularCA.Shared.Interfaces;

/// <summary>
/// Manages key ceremony workflows for catastrophic CA operations requiring multi-party approval.
/// Ceremonies enforce quorum-based authorization, self-approval prevention, a 24-hour approval
/// window, and an execution deadline once approved.
/// </summary>
public interface IKeyCeremonyService
{
    /// <summary>
    /// Initiates a new key ceremony. If the resolved quorum is 1, the ceremony is auto-executed immediately.
    /// Throws <see cref="ModularCA.Shared.Errors.CeremonyQuorumUnreachableException"/>, creating
    /// nothing, when too few accounts other than the initiator could approve it.
    /// </summary>
    /// <param name="operationType">The operation type (e.g., CreateRootCA, RevokeCA).</param>
    /// <param name="description">Human-readable description of the operation.</param>
    /// <param name="targetEntityId">The ID of the target entity (e.g., CA ID).</param>
    /// <param name="initiatorUserId">The user ID of the initiator.</param>
    /// <param name="initiatorUsername">The username of the initiator.</param>
    /// <param name="parametersJson">
    /// Serialized JSON of the operation parameters. Its top-level <c>SpaceId</c> stamps the
    /// ceremony's space; a pre-0.4.0 <c>TenantId</c> key throws <see cref="System.Text.Json.JsonException"/>.
    /// </param>
    /// <param name="quorumOverride">Optional explicit quorum. If null, resolved from the CA admin group.</param>
    /// <returns>The created ceremony entity.</returns>
    Task<KeyCeremonyEntity> InitiateAsync(
        string operationType,
        string description,
        string targetEntityId,
        Guid initiatorUserId,
        string initiatorUsername,
        string parametersJson,
        int? quorumOverride = null);

    /// <summary>
    /// Records an approval for a pending ceremony. Prevents self-approval by the initiator.
    /// When approvals reach the quorum threshold, the ceremony status transitions to Approved.
    /// </summary>
    /// <returns>The updated ceremony entity.</returns>
    Task<KeyCeremonyEntity> ApproveAsync(Guid ceremonyId, Guid approverId, string approverUsername);

    /// <summary>
    /// Rejects a pending ceremony, setting its status to Rejected.
    /// </summary>
    /// <returns>The updated ceremony entity.</returns>
    Task<KeyCeremonyEntity> RejectAsync(Guid ceremonyId, Guid rejectorId, string rejectorUsername);

    /// <summary>
    /// Cancels a pending ceremony. Only the original initiator may cancel. Audited as
    /// <c>KeyCeremonyCanceled</c> (<c>KeyCeremonyCancelled</c> before 0.4.6).
    /// </summary>
    /// <returns>The updated ceremony entity.</returns>
    Task<KeyCeremonyEntity> CancelAsync(Guid ceremonyId, Guid requestorId);

    /// <summary>
    /// Marks a ceremony as executed after the operation has been carried out. Throws
    /// <see cref="CeremonyNotExecutableException"/> when it is no longer Approved.
    /// </summary>
    Task MarkExecutedAsync(Guid ceremonyId);

    /// <summary>
    /// Takes the execution lock for <paramref name="ceremonyId"/> without waiting, so two executes of
    /// one ceremony cannot run side by side. Returns a handle that releases the lock on dispose, or
    /// null when another execution holds it. Callers re-read the ceremony's status once they hold it.
    /// </summary>
    Task<IAsyncDisposable?> TryAcquireExecutionLockAsync(Guid ceremonyId);

    /// <summary>
    /// Retrieves a ceremony by its ID.
    /// </summary>
    Task<KeyCeremonyEntity?> GetByIdAsync(Guid ceremonyId);

    /// <summary>
    /// Lists all ceremonies, optionally filtered by status.
    /// </summary>
    Task<List<KeyCeremonyEntity>> ListAsync(string? statusFilter = null);

    /// <summary>
    /// Lists ceremonies filtered to specific space IDs, plus the instance's (no space) when
    /// <paramref name="includeInstance"/>, optionally filtered by status.
    /// </summary>
    Task<List<KeyCeremonyEntity>> ListBySpacesAsync(IEnumerable<Guid> spaceIds, string? statusFilter = null, bool includeInstance = false);

    /// <summary>
    /// Expires every pending ceremony whose approval window, and every approved ceremony whose
    /// execution deadline, has passed (<see cref="KeyCeremonyEntity.ExpiresAt"/>), auditing each.
    /// </summary>
    Task<int> ExpireStaleCeremoniesAsync();

    /// <summary>
    /// Expires the ceremony and audits it when it is pending or approved and its
    /// <see cref="KeyCeremonyEntity.ExpiresAt"/> has passed; returns whether it did. Execute calls
    /// this before running an approved ceremony and refuses when it returns true.
    /// <paramref name="actorUserId"/> and <paramref name="actorUsername"/> name who attempted it.
    /// </summary>
    Task<bool> ExpireIfPastDeadlineAsync(Guid ceremonyId, Guid? actorUserId = null, string? actorUsername = null);
}

/// <summary>
/// A ceremony that is no longer Approved when an execute reaches it, typically because a concurrent
/// execute already ran it. Maps to 409 Conflict.
/// </summary>
public sealed class CeremonyNotExecutableException(Guid ceremonyId, string status)
    : InvalidOperationException($"Ceremony {ceremonyId} is '{status}', not 'Approved'; it cannot be executed.")
{
    /// <summary>The ceremony's status when the execute reached it.</summary>
    public string Status { get; } = status;
}
