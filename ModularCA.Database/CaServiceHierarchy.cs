using Microsoft.EntityFrameworkCore;
using ModularCA.Shared.Entities;

namespace ModularCA.Database;

/// <summary>
/// The walk behind the rule for a CA taken out of service ("A disabled CA stops issuing, but
/// continues responding and revoking through the protocols it has enabled."): a CA is out of
/// service when it is disabled or deleted, when its space is disabled or deleted, or when a CA
/// above it is any of those. Every CA's place in the hierarchy and the spaces that are off are
/// read in two queries and walked in memory. It lives here so the main service
/// (<c>CaServiceMap</c>, which adds the sentences and counts) and the signer, which cannot
/// reference the main service, decide with the same walk.
/// </summary>
public sealed class CaServiceHierarchy
{
    /// <summary>One CA's place in the hierarchy.</summary>
    /// <param name="Id">The CA.</param>
    /// <param name="ParentCaId">The CA above it, or null for a root.</param>
    /// <param name="Name">Its name, for the sentences that name a cause.</param>
    /// <param name="IsEnabled">Whether it is enabled itself.</param>
    /// <param name="IsDeleted">Whether it was deleted.</param>
    /// <param name="SpaceId">Its space, or null for an instance CA.</param>
    public sealed record Node(Guid Id, Guid? ParentCaId, string Name, bool IsEnabled, bool IsDeleted, Guid? SpaceId);

    /// <summary>A space that takes its CAs out of service.</summary>
    /// <param name="Name">Its name.</param>
    /// <param name="Deleted">Whether it was deleted rather than disabled.</param>
    public sealed record OffSpace(string Name, bool Deleted);

    /// <summary>What stops a CA, nearest first.</summary>
    public enum StopKind
    {
        /// <summary>Nothing: it issues.</summary>
        InService,
        /// <summary>The CA itself is disabled, or deleted.</summary>
        Self,
        /// <summary>Its own space is off.</summary>
        OwnSpace,
        /// <summary>A CA above it was deleted.</summary>
        ParentDeleted,
        /// <summary>A CA above it is disabled.</summary>
        ParentDisabled,
        /// <summary>A CA above it is in a space that is off.</summary>
        ParentSpace,
    }

    /// <summary>What stops a CA and where.</summary>
    /// <param name="Kind">What stops it.</param>
    /// <param name="SelfDeleted">For <see cref="StopKind.Self"/>, whether it was deleted.</param>
    /// <param name="Cause">For a cause above it, the CA that stops it.</param>
    /// <param name="Space">For a space cause, the space.</param>
    /// <param name="Direct">For a cause above it, whether that CA is the direct parent.</param>
    public readonly record struct Stop(StopKind Kind, bool SelfDeleted = false, Node? Cause = null, OffSpace? Space = null, bool Direct = false)
    {
        /// <summary>Whether the CA is out of service.</summary>
        public bool OutOfService => Kind != StopKind.InService;
    }

    /// <summary>Every CA, deleted ones included, by id.</summary>
    public IReadOnlyDictionary<Guid, Node> Nodes { get; }

    /// <summary>The spaces that are off, by id.</summary>
    public IReadOnlyDictionary<Guid, OffSpace> OffSpaces { get; }

    /// <summary>A hierarchy over <paramref name="nodes"/> and <paramref name="offSpaces"/>.</summary>
    public CaServiceHierarchy(IEnumerable<Node> nodes, IReadOnlyDictionary<Guid, OffSpace> offSpaces)
    {
        Nodes = nodes.ToDictionary(n => n.Id);
        OffSpaces = offSpaces;
    }

    /// <summary>The spaces that take their CAs out of service: disabled or deleted.</summary>
    public static IQueryable<SpaceEntity> OffSpacesQuery(ModularCADbContext db)
        => db.Spaces.IgnoreQueryFilters().AsNoTracking().Where(s => !s.IsEnabled || s.IsDeleted);

    private static IQueryable<Node> NodesQuery(ModularCADbContext db)
        => db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Select(c => new Node(c.Id, c.ParentCaId, c.Name, c.IsEnabled, c.IsDeleted, c.SpaceId));

    /// <summary>Reads the hierarchy, afresh: two queries.</summary>
    public static async Task<CaServiceHierarchy> LoadAsync(ModularCADbContext db, CancellationToken ct = default)
        => new(await NodesQuery(db).ToListAsync(ct),
            await OffSpacesQuery(db).Select(s => new { s.Id, s.Name, s.IsDeleted }).ToDictionaryAsync(s => s.Id, s => new OffSpace(s.Name, s.IsDeleted), ct));

    /// <summary>Reads the hierarchy, for callers that cannot wait.</summary>
    public static CaServiceHierarchy Load(ModularCADbContext db)
        => new(NodesQuery(db).ToList(),
            OffSpacesQuery(db).Select(s => new { s.Id, s.Name, s.IsDeleted }).ToDictionary(s => s.Id, s => new OffSpace(s.Name, s.IsDeleted)));

    /// <summary>
    /// This hierarchy as it would be with the CA <paramref name="disabledCaId"/> disabled, or the
    /// space <paramref name="disabledSpaceId"/> disabled, or both. This one is unchanged.
    /// </summary>
    public CaServiceHierarchy Assuming(Guid? disabledCaId = null, Guid? disabledSpaceId = null)
    {
        var offSpaces = new Dictionary<Guid, OffSpace>(OffSpaces);
        if (disabledSpaceId is Guid space && !offSpaces.ContainsKey(space))
            offSpaces[space] = new OffSpace(string.Empty, false);
        return new CaServiceHierarchy(Nodes.Values.Select(n => n.Id == disabledCaId ? n with { IsEnabled = false } : n), offSpaces);
    }

    /// <summary>What stops the CA with id <paramref name="caId"/>; in service for an id this hierarchy does not hold.</summary>
    public Stop StopOf(Guid caId)
        => Nodes.TryGetValue(caId, out var node) ? StopOf(node.Id, node.ParentCaId, node.IsEnabled, node.IsDeleted, node.SpaceId) : new Stop(StopKind.InService);

    /// <summary>The rule, for a CA with these flags: itself, its space, then each CA above it, nearest first.</summary>
    public Stop StopOf(Guid id, Guid? parentCaId, bool isEnabled, bool isDeleted, Guid? spaceId)
    {
        if (isDeleted || !isEnabled)
            return new Stop(StopKind.Self, SelfDeleted: isDeleted);
        if (spaceId is Guid own && OffSpaces.TryGetValue(own, out var ownSpace))
            return new Stop(StopKind.OwnSpace, Space: ownSpace);

        var seen = new HashSet<Guid> { id };
        var direct = true;
        for (var parentId = parentCaId; parentId is Guid p && seen.Add(p) && Nodes.TryGetValue(p, out var parent); parentId = parent.ParentCaId, direct = false)
        {
            if (parent.IsDeleted)
                return new Stop(StopKind.ParentDeleted, Cause: parent, Direct: direct);
            if (!parent.IsEnabled)
                return new Stop(StopKind.ParentDisabled, Cause: parent, Direct: direct);
            if (parent.SpaceId is Guid space && OffSpaces.TryGetValue(space, out var parentSpace))
                return new Stop(StopKind.ParentSpace, Cause: parent, Space: parentSpace, Direct: direct);
        }
        return new Stop(StopKind.InService);
    }
}
