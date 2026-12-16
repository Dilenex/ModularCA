using Microsoft.AspNetCore.Http.Features;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Ingress;
using ModularCA.Core.Services.Updates;
using ModularCA.Shared.Models.Config;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;

namespace ModularCA.API.Ingress;

/// <summary>
/// Wires the ingress role into a host: YARP over <see cref="IngressProxyConfigProvider"/>
/// with the upstream trust policy, and the branch of the request pipeline that proxies a
/// request whose host has an upstream and lets every other request fall through to the
/// local roles. The branch sits right after the forwarded-headers step and before every
/// local middleware, so a proxied request meets no local redirect, security header, rate
/// limit or authentication: the node it reaches applies its own. Public and static so a
/// test can host the same wiring in front of a stub node.
/// </summary>
public static class IngressHosting
{
    /// <summary>
    /// A proxied path whose body may pass the listener's 10 MB cap: the console's software
    /// update upload, which the node itself caps at <see cref="SoftwareUpdateService.MaxUploadRequestBytes"/>.
    /// </summary>
    public const string UpdateUploadPath = "/api/v1/admin/update/upload";

    /// <summary>
    /// The other proxied path whose body may pass the listener's cap: the console's backup archive
    /// upload, which the node itself caps at <see cref="BackupArchiveFiles.MaxUploadRequestBytes"/>.
    /// </summary>
    public const string BackupUploadPath = "/api/v1/admin/backup/upload";

    /// <summary>
    /// Registers the route table, the provider, the trust policy and YARP.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <param name="config">The ingress section, already validated.</param>
    /// <param name="table">The route table built from the configured routes.</param>
    /// <param name="trust">The upstream trust policy.</param>
    public static IServiceCollection AddIngress(this IServiceCollection services, IngressConfig config, IngressRouteTableService table, UpstreamTrustPolicy trust)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(trust);
        services.AddSingleton(table);
        services.AddSingleton(trust);
        services.AddReverseProxy();
        services.AddSingleton<IProxyConfigProvider>(sp => new IngressProxyConfigProvider(table, config));
        services.AddSingleton<IForwarderHttpClientFactory>(sp =>
            new IngressUpstreamHttpClientFactory(trust, sp.GetRequiredService<ILogger<ForwarderHttpClientFactory>>()));
        return services;
    }

    /// <summary>
    /// Adds the proxy branch: a request whose host the table routes is proxied here and
    /// goes no further; any other request continues down the local pipeline.
    /// </summary>
    /// <param name="app">The host's pipeline, positioned after the forwarded-headers step.</param>
    /// <param name="table">The route table.</param>
    /// <param name="plainHttpPort"><c>Http.Port</c>, so the branch can tell a plain-HTTP arrival from an HTTPS one; 0 when off.</param>
    public static IApplicationBuilder UseIngress(this IApplicationBuilder app, IngressRouteTableService table, int plainHttpPort)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(table);
        return app.MapWhen(
            context => table.HasUpstream(context.Request.Host.Host),
            branch =>
            {
                branch.Use((context, next) =>
                {
                    RaiseUploadLimit(context, plainHttpPort);
                    return next(context);
                });
                branch.UseRouting();
                branch.UseEndpoints(endpoints => endpoints.MapReverseProxy(proxy =>
                {
                    proxy.UseMiddleware<IngressListenerMiddleware>(plainHttpPort);
                    proxy.UseLoadBalancing();
                    proxy.UsePassiveHealthChecks();
                }));
            });
    }

    /// <summary>
    /// Raises the body cap of a proxied upload, a POST to <see cref="UpdateUploadPath"/> or
    /// <see cref="BackupUploadPath"/> that did not arrive on the plain-HTTP listener, to the
    /// node's own cap for that path, so the node and not the ingress decides. Every other request
    /// keeps the listener's cap; the node still authenticates the upload before it reads the body.
    /// </summary>
    /// <param name="context">The request, before its body is read.</param>
    /// <param name="plainHttpPort"><c>Http.Port</c>; 0 when off.</param>
    public static void RaiseUploadLimit(HttpContext context, int plainHttpPort)
    {
        if (!HttpMethods.IsPost(context.Request.Method)
            || IngressListenerMiddleware.ArrivedOnPlainHttp(context, plainHttpPort))
            return;
        long? cap = string.Equals(context.Request.Path.Value, UpdateUploadPath, StringComparison.OrdinalIgnoreCase) ? SoftwareUpdateService.MaxUploadRequestBytes
            : string.Equals(context.Request.Path.Value, BackupUploadPath, StringComparison.OrdinalIgnoreCase) ? BackupArchiveFiles.MaxUploadRequestBytes
            : null;
        if (cap == null)
            return;
        var feature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (feature is { IsReadOnly: false })
            feature.MaxRequestBodySize = cap;
    }
}
