using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;

namespace ModularCA.Core.Services;

/// <summary>
/// The protocol names a rate-limit row can carry, as the process that enforces the limits knows
/// them, and the note that the stored rows were reported once. One instance per process: the
/// API registers it with the rate-limit middleware's names, so the reader in Core can tell a row
/// that limits nothing without depending on the middleware.
/// </summary>
/// <param name="canonicalName">
/// Returns the known spelling of a protocol name compared without case, or null for a name
/// nothing enforces.
/// </param>
public sealed class ProtocolRateLimitNames(Func<string, string?> canonicalName)
{
    private int _reported;

    /// <summary>The known spelling of <paramref name="protocol"/>, or null when nothing enforces it.</summary>
    public string? Canonical(string protocol) => canonicalName(protocol);

    /// <summary>True for the first caller in this process and false for every later one.</summary>
    public bool TryBeginReport() => Interlocked.Exchange(ref _reported, 1) == 0;
}

/// <summary>
/// What the stored rate-limit rows come to: the one row that applies for each known protocol,
/// and the rows that apply to nothing.
/// </summary>
/// <param name="Effective">One row per known protocol, with the name in its known spelling.</param>
/// <param name="Unknown">Rows whose name nothing enforces. They are stored and limit nothing.</param>
/// <param name="Shadowed">
/// Rows whose name equals an effective row's without case and that lost to it. They are stored
/// and limit nothing.
/// </param>
public sealed record ProtocolRateLimitResolution(
    IReadOnlyList<(string Protocol, ProtocolRateLimitEntity Row)> Effective,
    IReadOnlyList<ProtocolRateLimitEntity> Unknown,
    IReadOnlyList<ProtocolRateLimitEntity> Shadowed);

/// <summary>
/// Database-backed protocol rate-limit reader with per-scope in-memory caching.
/// Matches the <see cref="FeatureFlagService"/> pattern — one read per request scope,
/// re-queried on the next scope or after <see cref="InvalidateCache"/>.
/// </summary>
/// <remarks>
/// Rows written before the policy endpoint checked names can carry a name nothing enforces, or
/// two spellings of one name that differ only in case. Neither disables the other rows: the
/// reader goes through <see cref="Resolve"/>, and the first load in a process logs one warning
/// naming such rows when <see cref="ProtocolRateLimitNames"/> is registered.
/// </remarks>
public class ProtocolRateLimitService : IProtocolRateLimitService
{
    private readonly ModularCADbContext _db;
    private readonly ProtocolRateLimitNames? _names;
    private readonly ILogger<ProtocolRateLimitService>? _logger;
    private IReadOnlyDictionary<string, (int MaxRequests, int WindowMinutes)>? _cache;
    private readonly object _lock = new();

    /// <summary>
    /// Creates the reader. Without <paramref name="names"/> every stored name is taken as known
    /// and nothing is reported.
    /// </summary>
    public ProtocolRateLimitService(ModularCADbContext db, ProtocolRateLimitNames? names = null, ILogger<ProtocolRateLimitService>? logger = null)
    {
        _db = db;
        _names = names;
        _logger = logger;
    }

    /// <summary>
    /// Sorts stored rows into the ones that apply and the ones that do not. Names are compared
    /// without case. Of several rows for one name the most recently updated applies, and of rows
    /// updated at the same instant the one with the lowest id; the others are
    /// <see cref="ProtocolRateLimitResolution.Shadowed"/>. With <paramref name="canonicalName"/>,
    /// a row whose name it returns null for is <see cref="ProtocolRateLimitResolution.Unknown"/>
    /// and an effective row is named as it spells the name; without it every name is known and
    /// keeps the spelling of the row that applies. Effective rows are ordered by name.
    /// </summary>
    /// <param name="rows">The stored rows.</param>
    /// <param name="canonicalName">The known spelling of a name, or null for an unknown one.</param>
    public static ProtocolRateLimitResolution Resolve(IEnumerable<ProtocolRateLimitEntity> rows, Func<string, string?>? canonicalName = null)
    {
        ArgumentNullException.ThrowIfNull(rows);
        var effective = new List<(string Protocol, ProtocolRateLimitEntity Row)>();
        var unknown = new List<ProtocolRateLimitEntity>();
        var shadowed = new List<ProtocolRateLimitEntity>();
        foreach (var group in rows
            .GroupBy(r => r.Protocol ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var ordered = group
                .OrderByDescending(r => r.UpdatedAt)
                .ThenBy(r => r.Id)
                .ToList();
            var name = canonicalName == null ? ordered[0].Protocol : canonicalName(group.Key);
            if (string.IsNullOrEmpty(name))
            {
                unknown.AddRange(ordered.OrderBy(r => r.Protocol, StringComparer.Ordinal));
                continue;
            }
            effective.Add((name, ordered[0]));
            shadowed.AddRange(ordered.Skip(1));
        }
        return new ProtocolRateLimitResolution(effective, unknown, shadowed);
    }

    /// <summary>
    /// The limits that apply, by protocol name without case: one entry per stored name, the row
    /// <see cref="Resolve"/> picks. Rows that apply to nothing are left out and, on the first
    /// load in this process, named in one warning. An empty map when the database cannot be
    /// read, so the middleware falls back to its defaults.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, (int MaxRequests, int WindowMinutes)>> GetAllAsync()
    {
        if (_cache != null)
            return _cache;

        IReadOnlyDictionary<string, (int MaxRequests, int WindowMinutes)> map;
        try
        {
            var rows = await _db.ProtocolRateLimits
                .AsNoTracking()
                .ToListAsync();

            var resolution = Resolve(rows, _names == null ? null : _names.Canonical);
            map = resolution.Effective.ToDictionary(
                e => e.Protocol,
                e => (e.Row.MaxRequests, e.Row.WindowMinutes),
                StringComparer.OrdinalIgnoreCase);
            ReportOnce(resolution);
        }
        catch
        {
            // DB unavailable (setup mode, pending migrations, connection refused,
            // table missing). Return an empty map so the middleware falls back to
            // its built-in DefaultLimits. Caching the empty map avoids re-hitting
            // a bad DB on every request in this scope.
            map = new Dictionary<string, (int MaxRequests, int WindowMinutes)>(StringComparer.OrdinalIgnoreCase);
        }

        lock (_lock)
        {
            _cache ??= map;
            return _cache;
        }
    }

    /// <summary>
    /// Logs one warning naming the stored rows that limit nothing, the first time the rows are
    /// read in this process and never again. Nothing is logged when there is no such row.
    /// </summary>
    private void ReportOnce(ProtocolRateLimitResolution resolution)
    {
        if (_names == null || !_names.TryBeginReport())
            return;
        if (resolution.Unknown.Count == 0 && resolution.Shadowed.Count == 0)
            return;
        _logger?.LogWarning(
            "Stored rate-limit rows that limit nothing: unknown protocol names [{Unknown}]; rows that repeat a protocol in another case and are not the one in effect [{Shadowed}]. "
            + "The other rows apply as stored. Remove each with DELETE /api/v1/admin/rate-limit-policy/<name>, the name spelled as it is here.",
            string.Join(", ", resolution.Unknown.Select(r => r.Protocol)),
            string.Join(", ", resolution.Shadowed.Select(r => r.Protocol)));
    }

    /// <inheritdoc />
    public void InvalidateCache()
    {
        lock (_lock)
        {
            _cache = null;
        }
    }
}
