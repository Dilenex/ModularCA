using Microsoft.Extensions.Primitives;
using ModularCA.Core.Services.Ingress;
using ModularCA.Shared.Models.Config;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Health;

namespace ModularCA.API.Ingress;

/// <summary>
/// Hands the route table to YARP: one route and one cluster per host that has an upstream, and
/// for the long reads (<see cref="LongReadPaths"/>) a second pair whose cluster waits longer for
/// the node to answer (<see cref="LongReadActivityTimeout"/>).
/// The table is fixed for the life of the process, so the configuration never changes. A host
/// with no upstream has no route here, so a request for it is never proxied and falls through
/// to the local roles. The translation is a pure function (<see cref="Build"/>) so the shape
/// can be asserted without a host.
/// </summary>
public sealed class IngressProxyConfigProvider : IProxyConfigProvider, IDisposable
{
    /// <summary>The destination requests from the HTTPS listener go to: the route's <c>Upstream</c>.</summary>
    public const string HttpsDestination = "https";

    /// <summary>The destination requests from the plain-HTTP listener go to, when the route names a <c>PlainHttpUpstream</c>.</summary>
    public const string PlainDestination = "plain";

    /// <summary>Cluster metadata: the host the cluster serves.</summary>
    public const string HostMetadata = "modularca.host";

    /// <summary>Cluster metadata: the route's SPKI pin in canonical form, when it has one.</summary>
    public const string PinMetadata = "modularca.pinnedSpki";

    /// <summary>Cluster metadata: <c>true</c> when every <c>https://</c> destination of the cluster is loopback.</summary>
    public const string LoopbackMetadata = "modularca.httpsLoopback";

    /// <summary>Cluster metadata: <c>true</c> on the cluster that serves only the long reads of a host, which the health report leaves out.</summary>
    public const string LongReadsMetadata = "modularca.longReads";

    /// <summary>
    /// The reads that send nothing until they end and can run for many minutes: the audit chain
    /// verification of one chain and of every chain. Matched exactly, for GET only.
    /// </summary>
    public static readonly IReadOnlyList<string> LongReadPaths = ["/api/v1/admin/audit/verify", "/api/v1/admin/audit/verify/chains"];

    /// <summary>
    /// How long the long reads may go without a byte from the node before the ingress gives up
    /// (504). Every other route keeps YARP's default of 100 seconds.
    /// </summary>
    public static readonly TimeSpan LongReadActivityTimeout = TimeSpan.FromMinutes(30);

    private const string IdPrefix = "ingress:";
    private const string LongIdPrefix = "ingress-long:";

    private readonly Snapshot _current;

    /// <summary>Creates the provider over the route table.</summary>
    public IngressProxyConfigProvider(IngressRouteTableService table, IngressConfig config)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(config);
        _current = Snapshot.From(Build(table.Routes, config));
    }

    /// <inheritdoc />
    public IProxyConfig GetConfig() => _current;

    /// <summary>The route id and cluster id for a host.</summary>
    public static string IdFor(string host) => IdPrefix + host;

    /// <summary>The cluster id of a host's long reads, and the start of their route ids.</summary>
    public static string LongIdFor(string host) => LongIdPrefix + host;

    /// <summary>
    /// One route and one cluster per table entry. The route matches the host and every path;
    /// the cluster holds the HTTPS destination and, when the entry names one, the plain-HTTP
    /// destination, each probed actively at the configured path so a node that stops
    /// answering is marked down and the request for its host is refused rather than sent.
    /// Each entry also gets a route per long read (<see cref="LongReadPaths"/>, GET, ahead of
    /// the host's catch-all) to a twin cluster: the same destinations, probes and metadata, marked
    /// <see cref="LongReadsMetadata"/>, with <see cref="LongReadActivityTimeout"/> as its activity
    /// timeout. Every other request keeps the default.
    /// </summary>
    public static (IReadOnlyList<RouteConfig> Routes, IReadOnlyList<ClusterConfig> Clusters) Build(IReadOnlyList<IngressRoute> routes, IngressConfig config)
    {
        ArgumentNullException.ThrowIfNull(routes);
        ArgumentNullException.ThrowIfNull(config);
        var routeConfigs = new List<RouteConfig>(routes.Count);
        var clusterConfigs = new List<ClusterConfig>(routes.Count);
        foreach (var route in routes)
        {
            var id = IdFor(route.Host);
            routeConfigs.Add(new RouteConfig
            {
                RouteId = id,
                ClusterId = id,
                Match = new RouteMatch { Hosts = new[] { route.Host } },
            });

            var destinations = new Dictionary<string, DestinationConfig>(StringComparer.Ordinal)
            {
                [HttpsDestination] = new DestinationConfig { Address = route.Upstream.ToString() },
            };
            if (route.PlainHttpUpstream != null)
                destinations[PlainDestination] = new DestinationConfig { Address = route.PlainHttpUpstream.ToString() };

            var httpsLoopback = destinations.Values
                .Select(d => new Uri(d.Address, UriKind.Absolute))
                .Where(IngressConfig.IsHttps)
                .All(u => u.IsLoopback);

            var metadata = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                [HostMetadata] = route.Host,
                [LoopbackMetadata] = httpsLoopback ? "true" : "false",
            };
            if (route.PinnedSpki != null)
                metadata[PinMetadata] = route.PinnedSpki;

            var cluster = new ClusterConfig
            {
                ClusterId = id,
                Destinations = destinations,
                Metadata = metadata,
                HealthCheck = new HealthCheckConfig
                {
                    // Unhealthy destinations are withheld; with none left the request is refused
                    // with a clear body rather than sent to a node known to be down.
                    AvailableDestinationsPolicy = HealthCheckConstants.AvailableDestinations.HealthyAndUnknown,
                    Active = new ActiveHealthCheckConfig
                    {
                        Enabled = true,
                        Interval = TimeSpan.FromSeconds(Math.Max(IngressConfig.MinimumHealthCheckIntervalSeconds, config.HealthCheckIntervalSeconds)),
                        Timeout = TimeSpan.FromSeconds(Math.Max(1, config.HealthCheckTimeoutSeconds)),
                        Policy = HealthCheckConstants.ActivePolicy.ConsecutiveFailures,
                        Path = config.HealthCheckPath,
                    },
                },
                HttpClient = new HttpClientConfig
                {
                    // The trust decision is the client factory's (pin, shared CA, loopback under
                    // the dangerous flag, else the system store); this flag alone would accept
                    // anything, so it is never set here.
                    DangerousAcceptAnyServerCertificate = false,
                },
            };
            clusterConfigs.Add(cluster);

            // The long reads: their own routes, ahead of the catch-all, to a twin cluster that
            // waits longer. YARP sets the activity timeout per cluster, not per route.
            var longId = LongIdFor(route.Host);
            for (var i = 0; i < LongReadPaths.Count; i++)
            {
                routeConfigs.Add(new RouteConfig
                {
                    RouteId = $"{longId}:{i}",
                    ClusterId = longId,
                    Order = -1,
                    Match = new RouteMatch { Hosts = new[] { route.Host }, Path = LongReadPaths[i], Methods = new[] { "GET" } },
                });
            }
            clusterConfigs.Add(cluster with
            {
                ClusterId = longId,
                Metadata = new Dictionary<string, string>(metadata, StringComparer.Ordinal) { [LongReadsMetadata] = "true" },
                HttpRequest = new ForwarderRequestConfig { ActivityTimeout = LongReadActivityTimeout },
            });
        }
        return (routeConfigs, clusterConfigs);
    }

    /// <summary>Whether <paramref name="metadata"/> marks a cluster that serves only a host's long reads.</summary>
    public static bool IsLongReadCluster(IReadOnlyDictionary<string, string>? metadata) =>
        metadata != null && metadata.TryGetValue(LongReadsMetadata, out var value) && string.Equals(value, "true", StringComparison.Ordinal);

    /// <inheritdoc />
    public void Dispose() => _current.Dispose();

    /// <summary>The one immutable configuration, with a change token that never fires.</summary>
    private sealed class Snapshot : IProxyConfig, IDisposable
    {
        private readonly CancellationTokenSource _cts = new();

        private Snapshot(IReadOnlyList<RouteConfig> routes, IReadOnlyList<ClusterConfig> clusters)
        {
            Routes = routes;
            Clusters = clusters;
            ChangeToken = new CancellationChangeToken(_cts.Token);
        }

        public static Snapshot From((IReadOnlyList<RouteConfig> Routes, IReadOnlyList<ClusterConfig> Clusters) built)
            => new(built.Routes, built.Clusters);

        public IReadOnlyList<RouteConfig> Routes { get; }
        public IReadOnlyList<ClusterConfig> Clusters { get; }
        public IChangeToken ChangeToken { get; }

        public void Dispose() => _cts.Dispose();
    }
}
