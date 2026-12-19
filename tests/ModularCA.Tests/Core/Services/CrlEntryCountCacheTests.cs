using ModularCA.Core.Services;
using ModularCA.Tests.Api;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The entry-count cache behind the anonymous CA list: concurrent misses for a CRL share one read,
/// and nothing it could not read is remembered.
/// </summary>
public sealed class CrlEntryCountCacheTests
{
    private static Func<IReadOnlyList<Guid>, Task<IReadOnlyList<(Guid Id, long Number, byte[]? Der)>>> Loader(
        Dictionary<Guid, (long Number, byte[] Der)> rows, List<Guid> reads, Task? gate = null)
        => async ids =>
        {
            lock (reads)
                reads.AddRange(ids);
            if (gate != null)
                await gate;
            return ids.Where(rows.ContainsKey).Select(id => (id, rows[id].Number, (byte[]?)rows[id].Der)).ToList();
        };

    [Fact]
    public async Task Concurrent_first_requests_read_each_crl_once()
    {
        var cache = new CrlEntryCountCache();
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        var rows = new Dictionary<Guid, (long, byte[])> { [a] = (5, PublicDisclosureEndpointTests.SignedCrl(2)), [b] = (9, PublicDisclosureEndpointTests.SignedCrl(0)) };
        var reads = new List<Guid>();
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var wanted = new[] { (a, 5L), (b, 9L) };

        var requests = Enumerable.Range(0, 16)
            .Select(_ => Task.Run(() => cache.GetAsync(wanted, Loader(rows, reads, gate.Task))))
            .ToList();
        await Task.Delay(100);
        gate.SetResult();
        var answers = await Task.WhenAll(requests);

        Assert.Equal(new[] { a, b }.Order(), reads.Order());
        Assert.All(answers, r => Assert.Equal((2, 0), (r[(a, 5)]!.Value, r[(b, 9)]!.Value)));
        // Remembered: a later request reads nothing.
        await cache.GetAsync(wanted, Loader(rows, reads));
        Assert.Equal(2, reads.Count);
    }

    [Fact]
    public async Task A_crl_that_is_gone_or_renumbered_or_whose_read_fails_counts_as_null_and_is_read_again()
    {
        var cache = new CrlEntryCountCache();
        var gone = Guid.NewGuid();
        var renumbered = Guid.NewGuid();
        var rows = new Dictionary<Guid, (long, byte[])> { [renumbered] = (8, PublicDisclosureEndpointTests.SignedCrl(1)) };
        var reads = new List<Guid>();

        var first = await cache.GetAsync([(gone, 1L), (renumbered, 7L)], Loader(rows, reads));
        Assert.Null(first[(gone, 1)]);
        Assert.Null(first[(renumbered, 7)]);
        Assert.Equal(0, cache.Count);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            cache.GetAsync([(renumbered, 8L)], _ => throw new InvalidOperationException("database down")));
        Assert.Equal(0, cache.Count);
        Assert.Equal(1, (await cache.GetAsync([(renumbered, 8L)], Loader(rows, reads)))[(renumbered, 8)]);
    }

    [Fact]
    public async Task The_cache_is_emptied_past_its_limit()
    {
        var cache = new CrlEntryCountCache(limit: 2);
        var rows = Enumerable.Range(0, 3).ToDictionary(_ => Guid.NewGuid(), _ => (1L, PublicDisclosureEndpointTests.SignedCrl(1)));
        var reads = new List<Guid>();
        await cache.GetAsync(rows.Keys.Select(id => (id, 1L)).ToList(), Loader(rows, reads));
        Assert.Equal(3, cache.Count);

        var next = Guid.NewGuid();
        rows[next] = (1L, PublicDisclosureEndpointTests.SignedCrl(4));
        Assert.Equal(4, (await cache.GetAsync([(next, 1L)], Loader(rows, reads)))[(next, 1)]);
        Assert.Equal(1, cache.Count);
    }
}
