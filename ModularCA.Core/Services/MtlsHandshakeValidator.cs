using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// Decides, inside the TLS handshake on the mTLS auth subdomain, whether a client certificate
/// chains to one of the trusted CAs and may be used for client authentication. The listener's
/// validation callback calls this and nothing else, so the rules can be tested without a listener.
/// </summary>
public static class MtlsHandshakeValidator
{
    /// <summary>
    /// Whether <paramref name="clientCert"/> is trusted for the handshake.
    /// <para>
    /// A chain in which the certificate, a trusted CA or a certificate the client sent is
    /// post-quantum (<see cref="PlatformChainBuild.IsPostQuantumChain"/>) is decided by
    /// <see cref="ManagedChainValidator"/> on every platform: a path to a trusted CA through the
    /// certificates the client sent, each trusted CA an anchor on its own. No cached CRL is read
    /// for it; the layer above reads revocation from this instance's records. Every other chain
    /// is the operating system's engine's, as before. A certificate over an ML-KEM key is refused
    /// before any chain is built (<see cref="KeyAlgorithmPolicy.ClientCertificateKeyRefusal"/>).
    /// </para>
    /// </summary>
    /// <param name="clientCert">The certificate the client presented.</param>
    /// <param name="trustedCas">The mTLS trust anchors loaded at start.</param>
    /// <param name="sentByClient">The other certificates the client sent in the handshake; null for none.</param>
    /// <param name="refusal">
    /// For the log: why the chain engine could not build the chain at all
    /// (<see cref="PlatformChainBuild.TryBuild"/>), or why the managed validator refused a
    /// post-quantum chain. Null when the certificate is trusted, and for an ordinary refusal by
    /// the engine.
    /// </param>
    public static bool IsTrusted(
        X509Certificate2 clientCert, IReadOnlyList<X509Certificate2> trustedCas, X509Certificate2Collection? sentByClient, out string? refusal)
    {
        ArgumentNullException.ThrowIfNull(clientCert);
        ArgumentNullException.ThrowIfNull(trustedCas);
        refusal = null;

        // Fail CLOSED on an empty trust store. Nothing presented here can have been validated
        // against zero anchors, so returning true would mean "any self-signed certificate
        // completes the mTLS handshake": the transport gate would be decorative and the whole
        // burden would silently fall on the login controllers. Startup already refuses to come
        // up in this state; this is for an anchor list that is somehow emptied at runtime.
        if (trustedCas.Count == 0)
            return false;

        refusal = KeyAlgorithmPolicy.ClientCertificateKeyRefusal(clientCert);
        if (refusal != null)
            return false;

        if (PlatformChainBuild.IsPostQuantumChain(clientCert, trustedCas))
        {
            var managed = ManagedChainValidator.Validate(
                clientCert, trustedCas, sentByClient, DateTime.UtcNow, EstClientCertValidator.ClientAuthEkuOid, leafWithoutEkuIsUnrestricted: true);
            refusal = managed.Reason;
            return managed.IsValid;
        }

        // What the client sent does not choose the engine. A post-quantum certificate among it
        // counts only when the path that validates runs through one; any other path is the
        // platform engine's to judge, with its look at the cached CRLs.
        if (PlatformChainBuild.IsPostQuantumChain(clientCert, null, sentByClient))
        {
            var managed = ManagedChainValidator.Validate(
                clientCert, trustedCas, sentByClient, DateTime.UtcNow, EstClientCertValidator.ClientAuthEkuOid, leafWithoutEkuIsUnrestricted: true);
            if (managed.IsValid && managed.Path.Any(PlatformChainBuild.IsPostQuantum))
                return true;
        }

        using var buildChain = new X509Chain();
        buildChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        foreach (var ca in trustedCas)
            buildChain.ChainPolicy.CustomTrustStore.Add(ca);

        // Only certificates usable for client authentication. The login CAs may also issue other
        // kinds; a TLS server certificate must not double as a login credential. Absence of the
        // EKU extension still passes (RFC 5280 section 4.2.1.12: absent means unrestricted), so
        // existing login certificates are unaffected.
        buildChain.ChainPolicy.ApplicationPolicy.Add(new Oid(EstClientCertValidator.ClientAuthEkuOid));

        // Revocation: Offline, matching MtlsMiddleware's chain policy. A revoked client
        // certificate must not survive the handshake just because the authoritative revocation
        // decision happens a layer up (MtlsController.Verify -> MtlsChainValidator, which does an
        // Online check when SecurityPolicy.RequireMtlsOcspCheck is set). Offline consults the
        // locally cached/published CRL only, with no OCSP or CDP fetch on the connection path, so
        // this costs no network round trip inside the 10s handshake budget.
        //
        // The Ignore*RevocationUnknown flags are deliberate: with a cold CRL cache Offline mode
        // reports RevocationStatusUnknown and Build() would fail every handshake, taking mTLS
        // login down for a reason that has nothing to do with the client's standing. So an
        // explicit Revoked status is fatal here, while "can't tell" defers to the application
        // layer, which is the tier that can fetch OCSP and is policy-configurable about failing
        // closed.
        buildChain.ChainPolicy.RevocationMode = X509RevocationMode.Offline;
        buildChain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        buildChain.ChainPolicy.VerificationFlags =
            X509VerificationFlags.IgnoreEndRevocationUnknown
            | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown
            | X509VerificationFlags.IgnoreRootRevocationUnknown;

        // A chain the engine cannot build at all (Windows, for a certificate of an Ed25519 or
        // Ed448 CA) is a refused handshake with the cause for the log, not an exception inside it.
        return PlatformChainBuild.TryBuild(buildChain, clientCert, out refusal);
    }
}
