using ModularCA.API.Startup;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Models.Config;
using System.Security.Cryptography.X509Certificates;

namespace ModularCA.API.Middleware;

/// <summary>
/// Enforces mutual TLS (client certificate) authentication on configured paths.
/// When enabled, requests to admin API paths must present a valid client certificate
/// issued by one of the trusted CAs (<see cref="MtlsTrustAnchors"/>, shared with the handshake).
/// Whether mTLS is on is fixed at start, as the listener's handshake is. The trusted CAs are the
/// anchors' current set (<see cref="MtlsTrustAnchors.Current"/>), read on every request, so a
/// refresh after a re-key or re-certification applies to the next one; the required paths are
/// read on every request too, so a saved change to them applies to the next one.
/// <para>
/// A certificate issued by one of this instance's CAs must also be in good standing by this
/// instance's records (<see cref="MtlsCredentialStatus.PresentedCertificateRefusalAsync"/>): not
/// revoked or on hold, on record, and under CAs that are themselves good. A certificate from an
/// external anchor, which this instance keeps no record of, passes on its chain alone.
/// </para>
/// </summary>
public class MtlsMiddleware
{
    private readonly RequestDelegate _next;
    private readonly SystemConfig _config;
    private readonly bool _enabled;
    private readonly MtlsTrustAnchors _anchors;

    /// <summary>
    /// Initializes a new instance of the <see cref="MtlsMiddleware"/> class with the trust
    /// anchors the TLS handshake on the mTLS auth subdomain validates against: the configured
    /// paths resolved against the application base directory, or the enrolled mTLS signing CAs
    /// from the database when none loads, as they stand at each request.
    /// </summary>
    /// <param name="next">The next middleware in the pipeline.</param>
    /// <param name="config">System configuration containing mTLS settings.</param>
    /// <param name="anchors">The trust anchors, shared with the handshake.</param>
    [ActivatorUtilitiesConstructor]
    public MtlsMiddleware(RequestDelegate next, SystemConfig config, MtlsTrustAnchors anchors)
    {
        _next = next;
        _config = config;
        _enabled = config.Mtls.Enabled;
        _anchors = anchors;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="MtlsMiddleware"/> class with the anchors in
    /// the configured paths only (<see cref="MtlsTrustAnchors.Load"/> without a database), for a
    /// host that registered no <see cref="MtlsTrustAnchors"/>.
    /// </summary>
    /// <param name="next">The next middleware in the pipeline.</param>
    /// <param name="config">System configuration containing mTLS settings.</param>
    public MtlsMiddleware(RequestDelegate next, SystemConfig config)
        : this(next, config, MtlsTrustAnchors.Load(config, appConnStr: null, isSetupMode: false))
    {
    }

    /// <summary>
    /// Evaluates the incoming request against mTLS policy. If mTLS was enabled at start and
    /// the request path matches a required path as configured now, a valid client certificate
    /// must be presented. Returns 403 if no certificate is provided, if the certificate
    /// is not trusted (or its chain cannot be built on this host at all, which is logged with
    /// the reason: <see cref="ModularCA.Shared.Utils.PlatformChainBuild"/>; a post-quantum chain is
    /// decided by <see cref="ModularCA.Shared.Signing.ManagedChainValidator"/> instead, and its
    /// refusal is logged with the reason too), or if it was issued
    /// by one of this instance's CAs and is revoked, on hold, not on record, or under a CA that is revoked, on hold, disabled, deleted or in a disabled or deleted space, itself or one above it. Returns 403
    /// too when no database is available to check that against, rather than letting the
    /// certificate through unchecked.
    /// </summary>
    /// <param name="context">The HTTP context for the current request.</param>
    public async Task InvokeAsync(HttpContext context)
    {
        if (!_enabled)
        {
            await _next(context);
            return;
        }

        var path = context.Request.Path.Value ?? "";
        var trustedCas = _anchors.Current;

        // Only check configured paths
        if (!_config.Mtls.RequiredPaths.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
        {
            await _next(context);
            return;
        }

        // Get client certificate
        var clientCert = await context.Connection.GetClientCertificateAsync();
        if (clientCert == null)
        {
            context.Response.StatusCode = 403;
            context.Response.ContentType = "text/plain";
            await context.Response.WriteAsync("Client certificate required for admin API access");
            return;
        }

        // A post-quantum chain is decided in managed code on every platform; the certificate's
        // issuer in the validated path then goes to the same record check as below.
        if (ModularCA.Shared.Utils.PlatformChainBuild.IsPostQuantumChain(clientCert, trustedCas))
        {
            var managed = ModularCA.Shared.Signing.ManagedChainValidator.Validate(clientCert, trustedCas, intermediates: null, DateTime.UtcNow);
            if (!managed.IsValid)
            {
                context.RequestServices?.GetService<ILogger<MtlsMiddleware>>()?.LogWarning(
                    "mTLS: client certificate {Subject} issued by {Issuer} was refused. {Reason}",
                    clientCert.Subject, clientCert.Issuer, managed.Reason);
                context.Response.StatusCode = 403;
                context.Response.ContentType = "text/plain";
                await context.Response.WriteAsync("Client certificate not trusted");
                return;
            }
            await ContinueWithRecordCheckAsync(context, clientCert, managed.Path.Count > 1 ? managed.Anchor : null);
            return;
        }

        // Validate client cert against trusted CAs.
        //
        // `using` because X509Chain holds unmanaged certificate-context handles; this runs on every
        // request to a configured mTLS path, and both failure branches below return early, so an
        // undisposed chain leaked a handle per request.
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Offline;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        // Offline revocation consults only the local CRL cache. On a cold cache the chain reports
        // RevocationStatusUnknown and Build() returns false, which would 403 every client for a
        // reason unrelated to its standing. These flags suppress "could not determine" only — an
        // explicitly Revoked certificate still fails the build.
        chain.ChainPolicy.VerificationFlags =
            X509VerificationFlags.IgnoreEndRevocationUnknown
            | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown
            | X509VerificationFlags.IgnoreRootRevocationUnknown;
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        // The certificate comes from whoever is connecting, and it names where its issuer can be
        // fetched (CA Issuers). Left to itself the chain engine follows that address: this host would
        // make a request to a place of a stranger's choosing during a handshake, and a fetched root
        // can complete the chain past the CAs trusted here and fail a good certificate. The chain
        // is built from the certificates this instance holds, and nothing is fetched.
        chain.ChainPolicy.DisableCertificateDownloads = true;
        foreach (var ca in trustedCas)
            chain.ChainPolicy.CustomTrustStore.Add(ca);

        if (!ModularCA.Shared.Utils.PlatformChainBuild.TryBuild(chain, clientCert, out var engineFailure))
        {
            // The client is told the same either way; the log says when the chain engine could
            // not build the chain at all, which on Windows is every certificate of an Ed25519 or
            // Ed448 CA.
            if (engineFailure != null)
                context.RequestServices?.GetService<ILogger<MtlsMiddleware>>()?.LogWarning(
                    "mTLS: client certificate {Subject} issued by {Issuer} was refused. {Reason}",
                    clientCert.Subject, clientCert.Issuer, engineFailure);
            context.Response.StatusCode = 403;
            context.Response.ContentType = "text/plain";
            await context.Response.WriteAsync("Client certificate not trusted");
            return;
        }

        await ContinueWithRecordCheckAsync(context, clientCert, chain.ChainElements.Count > 1 ? chain.ChainElements[1].Certificate : null);
    }

    /// <summary>
    /// The second half of the gate, for a certificate whose chain is good: refuses with 403 a
    /// certificate of one of this instance's CAs that the records show revoked, on hold, not on
    /// record or under a CA not in good standing, and otherwise calls the next middleware.
    /// </summary>
    /// <param name="context">The HTTP context for the current request.</param>
    /// <param name="clientCert">The client certificate, already chained to a trust anchor.</param>
    /// <param name="issuer">The certificate that issued it in the validated chain, or null when the chain has only the certificate.</param>
    private async Task ContinueWithRecordCheckAsync(HttpContext context, X509Certificate2 clientCert, X509Certificate2? issuer)
    {
        // The chain check sees at most the local CRL cache, which holds nothing this
        // instance revoked, so revocation and holds are read from the certificate records, the
        // source of truth sign-in uses.
        var db = context.RequestServices?.GetService<ModularCADbContext>();
        var refusal = db == null
            ? MtlsCredentialRefusal.CertificateRecordMissing
            : await MtlsCredentialStatus.PresentedCertificateRefusalAsync(db, clientCert, issuer, context.RequestAborted);
        if (refusal is { } r && r != MtlsCredentialRefusal.None)
        {
            context.Response.StatusCode = 403;
            context.Response.ContentType = "text/plain";
            await context.Response.WriteAsync(r == MtlsCredentialRefusal.CertificateRecordMissing
                ? "Client certificate status could not be confirmed"
                : "Client certificate has been revoked, or a CA above it is no longer in good standing");
            return;
        }

        await _next(context);
    }
}
