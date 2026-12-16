using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Shared.Models.Config;
using ModularCA.Signer.Identity;

namespace ModularCA.API.Ingress;

/// <summary>How an upstream's TLS certificate is judged.</summary>
public enum UpstreamTrustMode
{
    /// <summary>The route pins the node's SPKI; that key and no other.</summary>
    Pinned,

    /// <summary>The certificate must chain to the configured upstream CA; the name is not checked, the pin is for that.</summary>
    SharedCa,

    /// <summary>Anything is accepted: the dangerous flag, and every https destination is loopback.</summary>
    AcceptAnyLoopback,

    /// <summary>The system trust store and the name, as any HTTPS client.</summary>
    System,
}

/// <summary>
/// The trust decision for upstream TLS, per cluster: a pinned key, the shared upstream CA,
/// anything on loopback under the dangerous flag, else the system store. The order is fixed
/// (a pin beats the CA, the CA beats the flag) so a stricter setting on one route is never
/// loosened by a looser global one. The dangerous flag never applies to a non-loopback
/// destination: configuration validation refuses such a route, and a destination that is not
/// loopback gets the system store instead, whatever the flag says.
/// </summary>
public sealed class UpstreamTrustPolicy
{
    private readonly X509Certificate2Collection? _sharedCa;
    private readonly bool _dangerousAcceptAnyOnLoopback;

    /// <summary>Creates the policy; <paramref name="sharedCa"/> is null when no upstream CA is configured.</summary>
    public UpstreamTrustPolicy(X509Certificate2Collection? sharedCa, bool dangerousAcceptAnyOnLoopback)
    {
        _sharedCa = sharedCa is { Count: > 0 } ? sharedCa : null;
        _dangerousAcceptAnyOnLoopback = dangerousAcceptAnyOnLoopback;
    }

    /// <summary>Whether a shared upstream CA is configured.</summary>
    public bool HasSharedCa => _sharedCa != null;

    /// <summary>
    /// Builds the policy from the ingress section, reading the upstream CA PEM file when one
    /// is named, relative paths against <paramref name="baseDirectory"/>. Throws
    /// <see cref="FileNotFoundException"/> or a <see cref="System.Security.Cryptography.CryptographicException"/>
    /// for a file that is missing or holds no certificate.
    /// </summary>
    public static UpstreamTrustPolicy Load(IngressConfig config, string baseDirectory)
    {
        ArgumentNullException.ThrowIfNull(config);
        X509Certificate2Collection? ca = null;
        if (!string.IsNullOrWhiteSpace(config.UpstreamCaCertificatePath))
        {
            var path = SignerConfig.ResolvePath(config.UpstreamCaCertificatePath, baseDirectory);
            if (!File.Exists(path))
                throw new FileNotFoundException($"Ingress.UpstreamCaCertificatePath '{config.UpstreamCaCertificatePath}' does not exist.", path);
            ca = new X509Certificate2Collection();
            ca.ImportFromPemFile(path);
            if (ca.Count == 0)
                throw new System.Security.Cryptography.CryptographicException($"Ingress.UpstreamCaCertificatePath '{config.UpstreamCaCertificatePath}' holds no certificate.");
        }
        return new UpstreamTrustPolicy(ca, config.DangerousAcceptAnyUpstreamCertificate);
    }

    /// <summary>The mode for a cluster, from the pin and the loopback fact its metadata carries.</summary>
    public UpstreamTrustMode ModeFor(string? pinnedSpki, bool httpsLoopback)
    {
        if (IngressRouteConfig.NormalizePin(pinnedSpki) != null) return UpstreamTrustMode.Pinned;
        if (_sharedCa != null) return UpstreamTrustMode.SharedCa;
        if (_dangerousAcceptAnyOnLoopback && httpsLoopback) return UpstreamTrustMode.AcceptAnyLoopback;
        return UpstreamTrustMode.System;
    }

    /// <summary>The mode for a cluster from its metadata, as <see cref="IngressProxyConfigProvider"/> writes it.</summary>
    public UpstreamTrustMode ModeFor(IReadOnlyDictionary<string, string>? metadata)
    {
        string? pin = null;
        var loopback = false;
        if (metadata != null)
        {
            metadata.TryGetValue(IngressProxyConfigProvider.PinMetadata, out pin);
            loopback = metadata.TryGetValue(IngressProxyConfigProvider.LoopbackMetadata, out var l) && string.Equals(l, "true", StringComparison.OrdinalIgnoreCase);
        }
        return ModeFor(pin, loopback);
    }

    /// <summary>
    /// The validation callback for a cluster, or null for <see cref="UpstreamTrustMode.System"/>,
    /// which leaves the handler's default validation in place.
    /// </summary>
    public RemoteCertificateValidationCallback? CallbackFor(IReadOnlyDictionary<string, string>? metadata)
    {
        string? pin = null;
        metadata?.TryGetValue(IngressProxyConfigProvider.PinMetadata, out pin);
        var mode = ModeFor(metadata);
        return mode == UpstreamTrustMode.System
            ? null
            : (_, certificate, chain, errors) => Accept(mode, certificate as X509Certificate2, errors, pin, chain?.ChainPolicy.ExtraStore);
    }

    /// <summary>
    /// Judges one certificate under <paramref name="mode"/>: the pinned key, a chain to the
    /// shared CA (name mismatch tolerated, since a node is reached by address), anything under
    /// the loopback exception, and under <see cref="UpstreamTrustMode.System"/> only a
    /// certificate the handler found no fault with. A chain to the shared CA that the chain
    /// engine cannot build at all is refused and logged with the reason
    /// (<see cref="ModularCA.Shared.Utils.PlatformChainBuild"/>): on Windows, a node certificate
    /// issued by an Ed25519 or Ed448 CA.
    /// </summary>
    public bool Accept(UpstreamTrustMode mode, X509Certificate2? certificate, SslPolicyErrors errors, string? pinnedSpki)
        => Accept(mode, certificate, errors, pinnedSpki, sentByUpstream: null);

    /// <summary>
    /// <see cref="Accept(UpstreamTrustMode, X509Certificate2?, SslPolicyErrors, string?)"/> with
    /// the certificates the upstream sent in the handshake. Each certificate of the shared CA
    /// file is a trust anchor, and what the upstream sent is only where intermediates are looked
    /// for, never a trust anchor: a root it sends is not trusted. A post-quantum chain
    /// (<see cref="ModularCA.Shared.Utils.PlatformChainBuild.IsPostQuantumChain"/>) is decided by
    /// <see cref="ModularCA.Shared.Signing.ManagedChainValidator"/> on every platform, and a
    /// refusal there is logged with its reason. The upstream's own certificate and the shared CA
    /// file choose the engine; what else the upstream sent leads to the managed validator only
    /// when the path that validates runs through a post-quantum certificate, and every other
    /// path is the platform engine's to judge, with what the upstream sent in its extra store.
    /// </summary>
    public bool Accept(UpstreamTrustMode mode, X509Certificate2? certificate, SslPolicyErrors errors, string? pinnedSpki,
        X509Certificate2Collection? sentByUpstream)
    {
        switch (mode)
        {
            case UpstreamTrustMode.Pinned:
                return SpkiPin.Matches(certificate, pinnedSpki);
            case UpstreamTrustMode.SharedCa:
                if (certificate == null || _sharedCa == null) return false;
                if (ModularCA.Shared.Utils.PlatformChainBuild.IsPostQuantumChain(certificate, _sharedCa))
                {
                    var managed = ModularCA.Shared.Signing.ManagedChainValidator.Validate(certificate, _sharedCa, sentByUpstream, DateTime.UtcNow);
                    if (!managed.IsValid)
                        Serilog.Log.Warning(
                            "Ingress: the upstream certificate {Subject} issued by {Issuer} was refused. {Reason}",
                            certificate.Subject, certificate.Issuer, managed.Reason);
                    return managed.IsValid;
                }
                // What the upstream sent does not choose the engine: it counts only when the
                // path that validates runs through a post-quantum certificate.
                if (ModularCA.Shared.Utils.PlatformChainBuild.IsPostQuantumChain(certificate, null, sentByUpstream))
                {
                    var managed = ModularCA.Shared.Signing.ManagedChainValidator.Validate(certificate, _sharedCa, sentByUpstream, DateTime.UtcNow);
                    if (managed.IsValid && managed.Path.Any(ModularCA.Shared.Utils.PlatformChainBuild.IsPostQuantum))
                        return true;
                }
                using (var chain = new X509Chain())
                {
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.AddRange(_sharedCa);
                    // Where intermediates are looked for, never what is trusted: a node whose
                    // certificate an intermediate under the shared CA issued sends it.
                    if (sentByUpstream != null)
                        chain.ChainPolicy.ExtraStore.AddRange(sentByUpstream);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                    var built = ModularCA.Shared.Utils.PlatformChainBuild.TryBuild(chain, certificate, out var engineFailure);
                    if (engineFailure != null)
                        Serilog.Log.Warning(
                            "Ingress: the upstream certificate {Subject} issued by {Issuer} was refused. {Reason}",
                            certificate.Subject, certificate.Issuer, engineFailure);
                    return built;
                }
            case UpstreamTrustMode.AcceptAnyLoopback:
                return true;
            default:
                return errors == SslPolicyErrors.None;
        }
    }
}
