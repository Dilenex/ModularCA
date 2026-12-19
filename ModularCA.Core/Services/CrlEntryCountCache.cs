using System.Collections.Concurrent;

namespace ModularCA.Core.Services;

/// <summary>
/// How many revoked certificates each stored CRL lists, by CRL row and number, counted once from
/// the CRL's DER (<see cref="CrlConfigurationService.CountEntries"/>). Concurrent requests that miss
/// the same CRL share one read: the first to miss loads it, the others wait for that load. A CRL's
/// number rises with each new CRL, so an entry is never stale; the cache is emptied past its limit.
/// </summary>
public sealed class CrlEntryCountCache(int limit = 4096)
{
    /// <summary>The cache the anonymous CA list uses, one per process.</summary>
    public static CrlEntryCountCache Shared { get; } = new();

    private readonly ConcurrentDictionary<(Guid Id, long Number), Task<int?>> _counts = new();

    /// <summary>How many CRLs the cache holds or is loading.</summary>
    public int Count => _counts.Count;

    /// <summary>
    /// The entry count of each CRL in <paramref name="wanted"/>. Those neither cached nor being
    /// loaded by another caller are read with one call to <paramref name="load"/>, given their row
    /// ids, which answers each row's current number and DER. A row that is gone or now holds another
    /// number counts as null and is not remembered; a failed load is not remembered either, and the
    /// callers waiting on it get null.
    /// </summary>
    public async Task<Dictionary<(Guid Id, long Number), int?>> GetAsync(
        IReadOnlyCollection<(Guid Id, long Number)> wanted,
        Func<IReadOnlyList<Guid>, Task<IReadOnlyList<(Guid Id, long Number, byte[]? Der)>>> load)
    {
        if (_counts.Count > limit)
            _counts.Clear();

        var mine = new Dictionary<(Guid Id, long Number), TaskCompletionSource<int?>>();
        var pending = new Dictionary<(Guid Id, long Number), Task<int?>>();
        foreach (var key in wanted.Distinct())
        {
            if (_counts.TryGetValue(key, out var existing))
            {
                pending[key] = existing;
                continue;
            }
            var source = new TaskCompletionSource<int?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var task = _counts.GetOrAdd(key, source.Task);
            if (task == source.Task)
                mine[key] = source;
            pending[key] = task;
        }

        if (mine.Count > 0)
        {
            try
            {
                var rows = await load(mine.Keys.Select(k => k.Id).Distinct().ToList());
                foreach (var (key, source) in mine)
                {
                    var found = rows.Where(r => r.Id == key.Id && r.Number == key.Number).ToList();
                    if (found.Count == 0)
                    {
                        _counts.TryRemove(new KeyValuePair<(Guid, long), Task<int?>>(key, source.Task));
                        source.SetResult(null);
                    }
                    else
                        source.SetResult(CrlConfigurationService.CountEntries(found[0].Der));
                }
            }
            catch
            {
                foreach (var (key, source) in mine)
                {
                    _counts.TryRemove(new KeyValuePair<(Guid, long), Task<int?>>(key, source.Task));
                    source.TrySetResult(null);
                }
                throw;
            }
        }

        var result = new Dictionary<(Guid Id, long Number), int?>();
        foreach (var (key, task) in pending)
            result[key] = await task;
        return result;
    }
}
