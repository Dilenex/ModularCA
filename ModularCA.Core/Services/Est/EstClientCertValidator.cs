using System.Security.Cryptography.X509Certificates;

namespace ModularCA.Core.Services.Est;

/// <summary>
/// Decides whether a client certificate presented on the EST subdomain was issued under a CA that
/// currently has EST enabled.
/// </summary>
/// <remarks>
/// <para>
/// This is the only place an EST client certificate's chain is checked. <c>EstService</c> reads the
/// certificate's CN and SANs and binds the CSR to them, but never validates that the certificate
/// was issued by anything — it trusts the transport to have done that. So if this returns true for
/// an unvalidated certificate, a self-signed <c>CN=root-admin</c> enrolls as <c>CN=root-admin</c>,
/// and every binding check downstream confirms the forgery against itself.
/// </para>
/// <para>
/// Written as a static over an explicit anchor set rather than reading configuration or a database
/// so the rules below can be tested directly. The caller supplies the anchors.
/// </para>
/// </remarks>
public static class EstClientCertValidator
{
    /// <summary>id-kp-clientAuth, RFC 5280 section 4.2.1.12.</summary>
    public const string ClientAuthEkuOid = "1.3.6.1.5.5.7.3.2";

    /// <summary>
    /// Validates a presented client certificate against the EST trust anchors.
    /// </summary>
    /// <param name="clientCert">The certificate presented in the TLS handshake.</param>
    /// <param name="estCaCerts">
    /// Certificates of the CAs that currently have EST enabled. A chain that does not pass through
    /// one of these is rejected even if it is otherwise valid.
    /// </param>
    /// <param name="intermediates">
    /// Additional certificates needed to complete a chain — the issuers above an EST-enabled
    /// intermediate. These help a chain terminate; they do not by themselves authorise anything.
    /// </param>
    /// <returns><c>true</c> when the certificate chains to an EST-enabled CA.</returns>
    public static bool IsIssuedByEstCa(
        X509Certificate2? clientCert,
        IReadOnlyList<X509Certificate2> estCaCerts,
        IReadOnlyList<X509Certificate2>? intermediates = null)
        => IsIssuedByEstCa(clientCert, estCaCerts, intermediates, out _);

    /// <summary>
    /// <see cref="IsIssuedByEstCa(X509Certificate2?, IReadOnlyList{X509Certificate2}, IReadOnlyList{X509Certificate2}?)"/>,
    /// also saying when the answer is a refusal because the chain engine could not build the
    /// chain at all. On Windows that is every certificate of an Ed25519 or Ed448 CA, which used
    /// to leave this method as an exception inside the TLS handshake.
    /// </summary>
    /// <param name="clientCert">The certificate presented in the TLS handshake.</param>
    /// <param name="estCaCerts">Certificates of the CAs that currently have EST enabled.</param>
    /// <param name="intermediates">Additional certificates needed to complete a chain.</param>
    /// <param name="engineFailure">
    /// Why the chain engine could not answer (<see cref="ModularCA.Shared.Utils.PlatformChainBuild.TryBuild"/>),
    /// for the caller's log; null when the engine answered, whatever the answer. For a
    /// post-quantum chain, which the managed validator decides, it is that validator's reason
    /// for a refusal.
    /// </param>
    /// <returns><c>true</c> when the certificate chains to an EST-enabled CA.</returns>
    /// <remarks>
    /// A chain in which the certificate, an EST CA certificate or one of
    /// <paramref name="intermediates"/> is post-quantum
    /// (<see cref="ModularCA.Shared.Utils.PlatformChainBuild.IsPostQuantumChain"/>) is decided by
    /// <see cref="ModularCA.Shared.Signing.ManagedChainValidator"/> on every platform, to the
    /// same rule: an EST-enabled CA is the certificate's direct issuer (or the certificate
    /// itself), and the certificate is usable for client authentication. Nothing above the EST CA
    /// is consulted there, and no cached CRL is read: <c>EstService</c> reads the certificate's
    /// revocation from this instance's records before it enrolls anything. A certificate over an
    /// ML-KEM key is refused before any chain is built, with the reason in
    /// <paramref name="engineFailure"/> (<see cref="ModularCA.Shared.Utils.KeyAlgorithmPolicy.ClientCertificateKeyRefusal"/>).
    /// </remarks>
    public static bool IsIssuedByEstCa(
        X509Certificate2? clientCert,
        IReadOnlyList<X509Certificate2> estCaCerts,
        IReadOnlyList<X509Certificate2>? intermediates,
        out string? engineFailure)
    {
        engineFailure = null;
        if (clientCert == null)
            return false;

        // Fail closed on an empty anchor set. Nothing can be validated against zero anchors, so
        // returning true here would mean any self-signed certificate completes the handshake and
        // the transport gate becomes decorative — with EstService's identity binding then
        // validating the certificate against its own forged contents.
        if (estCaCerts.Count == 0)
            return false;

        engineFailure = ModularCA.Shared.Utils.KeyAlgorithmPolicy.ClientCertificateKeyRefusal(clientCert);
        if (engineFailure != null)
            return false;

        if (ModularCA.Shared.Utils.PlatformChainBuild.IsPostQuantumChain(clientCert, estCaCerts))
        {
            var managed = ModularCA.Shared.Signing.ManagedChainValidator.Validate(
                clientCert, estCaCerts, intermediates: null, DateTime.UtcNow, ClientAuthEkuOid, leafWithoutEkuIsUnrestricted: true);
            engineFailure = managed.Reason;
            return managed.IsValid;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        // The certificate comes from whoever is connecting, and it names where its issuer can be
        // fetched (CA Issuers). Left to itself the chain engine follows that address: this host would
        // make a request to a place of a stranger's choosing during a handshake, and a fetched root
        // can complete the chain past the CAs trusted here and fail a good certificate. The chain
        // is built from the certificates this instance holds, and nothing is fetched.
        chain.ChainPolicy.DisableCertificateDownloads = true;

        foreach (var ca in estCaCerts)
            chain.ChainPolicy.CustomTrustStore.Add(ca);

        // An EST-enabled CA is frequently an intermediate. CustomRootTrust wants the chain to
        // terminate at something in the custom store, so the issuers above it go in as well —
        // otherwise a perfectly good device certificate fails with PartialChain. Admitting the
        // root as a terminator does not widen what is authorised: the thumbprint check below still
        // requires the chain to pass through an EST-enabled CA, so a sibling intermediate under the
        // same root is not accepted.
        if (intermediates != null)
        {
            foreach (var issuer in intermediates)
            {
                chain.ChainPolicy.CustomTrustStore.Add(issuer);
                chain.ChainPolicy.ExtraStore.Add(issuer);
            }
        }

        // Only certificates usable for client authentication. Without this, any certificate the
        // EST CA has issued is a client identity, including TLS server certificates obtained via
        // ACME: a space holding DNS:host.example presents that certificate and enrolls an
        // EST-profile certificate for the same name. A certificate with no EKU extension still
        // passes, as RFC 5280 section 4.2.1.12 makes absence mean unrestricted.
        chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid(ClientAuthEkuOid));

        // Revocation matches the mTLS handshake policy: Offline consults the locally cached CRL
        // only, so no network fetch happens inside the handshake budget. The Ignore*Unknown flags
        // are deliberate — with a cold CRL cache Offline reports RevocationStatusUnknown and every
        // handshake would fail for a reason unrelated to the client's standing. An explicit Revoked
        // status is still fatal.
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Offline;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags =
            X509VerificationFlags.IgnoreEndRevocationUnknown
            | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown
            | X509VerificationFlags.IgnoreRootRevocationUnknown;

        if (!ModularCA.Shared.Utils.PlatformChainBuild.TryBuild(chain, clientCert, out engineFailure))
            return false;

        // The chain is valid, but valid under what? With a shared root, every certificate the
        // organisation has ever issued builds a valid chain, including ones from CAs that have EST
        // turned off and ones issued for entirely different purposes. Requiring the EST-enabled CA
        // to be the DIRECT issuer is what makes "EST enabled on this CA" mean something at the
        // transport layer. An earlier version accepted the EST CA anywhere in the chain, which
        // meant enabling EST on a root admitted every subordinate CA's certificates, login and
        // web-TLS intermediates included. RFC 7030 section 4.2.2 says re-enrollment authenticates
        // with a certificate "previously issued by this CA", and "by" is the direct issuer.
        var anchorThumbprints = new HashSet<string>(
            estCaCerts.Select(c => c.Thumbprint), StringComparer.OrdinalIgnoreCase);

        var elements = chain.ChainElements;
        if (elements.Count == 0)
            return false;

        // The leaf may itself be an EST CA certificate (a CA re-enrolling), which has no issuer
        // element above it to check.
        if (anchorThumbprints.Contains(elements[0].Certificate.Thumbprint))
            return true;

        return elements.Count >= 2
            && anchorThumbprints.Contains(elements[1].Certificate.Thumbprint);
    }
}
