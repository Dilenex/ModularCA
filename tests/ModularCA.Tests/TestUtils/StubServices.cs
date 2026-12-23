using ModularCA.Core.Services;
using ModularCA.Shared.Entities;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// Records every <see cref="ISecurityAlertService.RaiseAlertAsync"/> call so tests can assert
/// what alerts fired without standing up the real alert pipeline.
/// </summary>
internal sealed class RecordingAlertService : ISecurityAlertService
{
    public List<(string EventType, string Severity, string Message)> Raised { get; } = new();

    public Task RaiseAlertAsync(string eventType, string severity, string message, object? details = null, Guid? caId = null)
    {
        Raised.Add((eventType, severity, message));
        return Task.CompletedTask;
    }
}

/// <summary>
/// No-op <see cref="INotificationService"/>. Tests that need to assert what notifications fired
/// can subclass this and override the relevant method; tests that only care about side effects
/// elsewhere (DB writes, alert state) can use the no-op shape directly.
/// </summary>
internal class NoopNotificationService : INotificationService
{
    public virtual Task NotifyCertExpiringAsync(CertificateEntity cert, int daysRemaining) => Task.CompletedTask;
    public virtual Task NotifyCertExpiryStageAsync(CertificateEntity cert, string stage, DateTime now) => Task.CompletedTask;
    public virtual Task NotifyCertRevokedAsync(string subjectDN, string serial, string reason) => Task.CompletedTask;
    public virtual Task NotifyCertIssuedAsync(string subjectDN, string serial, string protocol) => Task.CompletedTask;
    public virtual Task NotifyAccountLockedAsync(string username, string reason) => Task.CompletedTask;
    public virtual Task NotifyPasswordResetAsync(string username, string email) => Task.CompletedTask;
    public virtual Task NotifyPasswordExpiringAsync(string username, string email, DateTime expiresAtUtc, DateTime nowUtc) => Task.CompletedTask;
    public virtual Task NotifyCrlGenerationFailedAsync(string caName, string error) => Task.CompletedTask;
    public virtual Task NotifyTlsCertRenewedAsync(string newSerial, DateTime newExpiry) => Task.CompletedTask;
    public virtual Task NotifyAsync(string eventType, string message) => Task.CompletedTask;
    public virtual Task NotifyCsrPendingApprovalAsync(string subject, string protocol) => Task.CompletedTask;
    /// <summary>Says a channel takes every event, so a job that asks first goes on to send.</summary>
    public virtual Task<bool> TakesEventAsync(string eventType, CancellationToken cancellationToken = default) => Task.FromResult(true);
}

/// <summary>
/// Inert <see cref="IEnrollmentTokenService"/> for tests that exercise a protocol branch which
/// never reaches token validation — CMP protection checks, for instance. Every member throws or
/// returns a refusal rather than a success, so a test that accidentally routes through here fails
/// loudly instead of silently passing on a stubbed "yes".
/// </summary>
internal sealed class EnrollmentTokenServiceStub : IEnrollmentTokenService
{
    public Task<string> IssueTokenAsync(EnrollmentTokenEntity row)
        => throw new NotSupportedException("Test stub: token generation not expected on this path.");

    public Task<(bool IsValid, string? Error)> ValidateAndConsumeAsync(string token, string? subject, string? protocol,
        CertificateAuthorityEntity ca, IEnumerable<string>? sans = null)
        => Task.FromResult((false, (string?)"Test stub: no enrollment tokens configured."));

    public Task<EnrollmentTokenEntity?> GetByTokenAsync(string token) => Task.FromResult<EnrollmentTokenEntity?>(null);
    public Task<bool> RevokeTokenAsync(Guid id) => Task.FromResult(false);
    public Task<EnrollmentTokenEntity?> GetByIdAsync(Guid id) => Task.FromResult<EnrollmentTokenEntity?>(null);

    public Task<(EnrollmentTokenEntity Entity, string PlaintextSecret)> GenerateCmpSharedSecretAsync(
        Guid userId, string referenceValue, TimeSpan expiresIn, int maxUses,
        Guid? certificateAuthorityId, Guid? spaceId, string? name = null)
        => throw new NotSupportedException("Test stub: CMP secret generation not expected on this path.");

    public Task<EnrollmentTokenEntity?> ValidateAndConsumeCmpSecretAsync(string referenceValue, byte[] sharedSecret)
        => Task.FromResult<EnrollmentTokenEntity?>(null);
}

/// <summary>
/// An <see cref="ICeremonyQuorumGuard"/> that finds every ceremony approvable, for tests of
/// something else that open a ceremony without seeding a second administrator. Tests of the guard
/// leave <see cref="KeyCeremonyService"/> its default.
/// </summary>
internal sealed class OpenQuorumGuard : ICeremonyQuorumGuard
{
    public Task<IReadOnlySet<Guid>> EligibleApproversAsync(string operationType, Guid? spaceId, string? parametersJson, Guid initiatorUserId, string? targetEntityId = null)
        => Task.FromResult<IReadOnlySet<Guid>>(new HashSet<Guid>());

    public Task EnsureReachableAsync(string operationType, Guid? spaceId, string? parametersJson, Guid initiatorUserId, int requiredApprovals, string? targetEntityId = null)
        => Task.CompletedTask;

    public Task<CeremonyReach> AssessPendingAsync(KeyCeremonyEntity ceremony)
        => Task.FromResult(new CeremonyReach(ceremony.RequiredApprovals, ceremony.RequiredApprovals));
}

/// <summary>
/// Records every audit row a service under test writes, as (action, target id, details), so a
/// test can assert what was audited without the real audit chain.
/// </summary>
internal sealed class RecordingAuditService : ModularCA.Shared.Interfaces.IAuditService
{
    public List<(string Action, string? TargetId, object? Details)> Entries { get; } = new();

    /// <summary>The same rows with whether each records a success, and its error message.</summary>
    public List<(string Action, string? TargetId, bool Success, string? Error)> Outcomes { get; } = new();
    /// <summary>The entries written as failed, by action, with their error message.</summary>
    public List<(string Action, string? ErrorMessage, object? Details)> Failed { get; } = new();
    /// <summary>The same rows with their actor and the CA they are scoped to.</summary>
    public List<(string Action, Guid? ActorUserId, string? ActorUsername, string? TargetId, Guid? CaId, object? Details)> Scoped { get; } = new();

    /// <summary>The same rows with the CA and the space each is stamped with.</summary>
    public List<(string Action, string? TargetId, Guid? CaId, Guid? SpaceId)> Stamps { get; } = new();

    public Task LogAsync(string actionType, Guid? actorUserId, string? actorUsername, string? targetEntityType = null,
        string? targetEntityId = null, object? details = null, string? sourceIp = null, bool success = true,
        string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null)
    {
        Stamps.Add((actionType, targetEntityId, certificateAuthorityId, spaceId));
        Entries.Add((actionType, targetEntityId, details));
        Scoped.Add((actionType, actorUserId, actorUsername, targetEntityId, certificateAuthorityId, details));
        Outcomes.Add((actionType, targetEntityId, success, errorMessage));
        if (!success)
            Failed.Add((actionType, errorMessage, details));
        return Task.CompletedTask;
    }
}
