namespace ModularCA.Shared.Interfaces;

/// <summary>
/// Per-ACME-account rate limiter. Each method returns
/// <c>true</c> when the operation may proceed and <c>false</c> when the
/// account-scoped budget is exhausted. The call increments the counter as a
/// side effect so callers don't need to separately record successes.
/// </summary>
public interface IAcmeAccountRateLimiter
{
    /// <summary>Counter for <c>new-order</c> calls (default 20/hour/account).</summary>
    Task<bool> TryRecordNewOrderAsync(Guid accountId);

    /// <summary>Counter for <c>order/{id}/finalize</c> calls (default 10/hour/account).</summary>
    Task<bool> TryRecordFinalizeAsync(Guid accountId);

    /// <summary>
    /// Counter incremented on every failed challenge validation for this
    /// account. Default 5/hour/account; once the budget is spent, challenge responses from the
    /// account are refused with <c>rateLimited</c> (see <see cref="FailedValidationRetryAfterAsync"/>).
    /// </summary>
    Task<bool> TryRecordFailedValidationAsync(Guid accountId);

    /// <summary>
    /// Reads the failed-validation budget without recording anything: null while the account
    /// may still start a validation, otherwise how long until the oldest failure in the window
    /// leaves it.
    /// </summary>
    Task<TimeSpan?> FailedValidationRetryAfterAsync(Guid accountId);

    /// <summary>
    /// Reads the new-order budget without recording anything: null while the account may place an
    /// order, otherwise how long until the oldest order in the window leaves it.
    /// </summary>
    Task<TimeSpan?> NewOrderRetryAfterAsync(Guid accountId);

    /// <summary>
    /// Reads the finalize budget without recording anything: null while the account may finalize,
    /// otherwise how long until the oldest finalize in the window leaves it.
    /// </summary>
    Task<TimeSpan?> FinalizeRetryAfterAsync(Guid accountId);
}
