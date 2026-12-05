using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// A TLS peer that is not the operating system's: BouncyCastle's TLS 1.2 and 1.3, presenting an
/// ECDSA P-256 certificate and whatever other certificates the test gives it, without asking any
/// chain engine about them. It stands in for a client or a server on another TLS stack, so that
/// what the product's side does with a certificate under a post-quantum CA can be measured even
/// where the platform's own TLS stack will not present one.
/// </summary>
internal static class BouncyCastleTls
{
    private static Certificate Chain(TlsContext context, BcTlsCrypto crypto, byte[]? requestContext, IEnumerable<BcCertificate> certificates)
    {
        TlsCertificate[] list = [.. certificates.Select(c => crypto.CreateCertificate(c.GetEncoded()))];
        return TlsUtilities.IsTlsV13(context)
            ? new Certificate(requestContext ?? TlsUtilities.EmptyBytes, [.. list.Select(c => new CertificateEntry(c, null))])
            : new Certificate(list);
    }

    private static BcDefaultTlsCredentialedSigner Signer(TlsContext context, BcTlsCrypto crypto, AsymmetricKeyParameter key, Certificate chain)
        => new(new TlsCryptoParameters(context), crypto, key, chain, SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa));

    /// <summary>A client that presents <paramref name="certificates"/> (the leaf first) when asked, signing with <paramref name="key"/>; nothing when there are none.</summary>
    public sealed class Client(IReadOnlyList<BcCertificate> certificates, AsymmetricKeyParameter? key, ProtocolVersion version)
        : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
    {
        /// <summary>The certificates the server sent, as DER, the leaf first.</summary>
        public List<byte[]> ServerCertificates { get; } = [];

        /// <summary>Whether the server asked for a client certificate.</summary>
        public bool Asked { get; private set; }

        protected override ProtocolVersion[] GetSupportedVersions() => [version];

        public override TlsAuthentication GetAuthentication() => new Authentication(this, certificates, key);

        private sealed class Authentication(Client client, IReadOnlyList<BcCertificate> certificates, AsymmetricKeyParameter? key) : TlsAuthentication
        {
            public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
            {
                foreach (var certificate in serverCertificate.Certificate.GetCertificateList())
                    client.ServerCertificates.Add(certificate.GetEncoded());
            }

            public TlsCredentials? GetClientCredentials(CertificateRequest certificateRequest)
            {
                client.Asked = true;
                if (certificates.Count == 0 || key == null)
                    return null;
                var crypto = (BcTlsCrypto)client.Crypto;
                return Signer(client.m_context, crypto, key, Chain(client.m_context, crypto, certificateRequest.GetCertificateRequestContext(), certificates));
            }
        }
    }

    /// <summary>
    /// A server that presents <paramref name="certificates"/> (the leaf first), signing with
    /// <paramref name="key"/>. Set up for TLS 1.3, which is what the tests use it with.
    /// </summary>
    public sealed class Server(IReadOnlyList<BcCertificate> certificates, AsymmetricKeyParameter key, ProtocolVersion version)
        : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
    {
        protected override ProtocolVersion[] GetSupportedVersions() => [version];

        public override TlsCredentials GetCredentials()
            => TlsUtilities.IsTlsV13(m_context) ? GetECDsaSignerCredentials() : base.GetCredentials();

        protected override TlsCredentialedSigner GetECDsaSignerCredentials()
        {
            var crypto = (BcTlsCrypto)Crypto;
            return Signer(m_context, crypto, key, Chain(m_context, crypto, null, certificates));
        }
    }

    /// <summary>
    /// A TLS 1.3 server that presents <paramref name="certificates"/> (the leaf first) and signs
    /// the handshake with the ML-DSA <paramref name="key"/> under <paramref name="scheme"/>
    /// (<see cref="SignatureAndHashAlgorithm.mldsa65"/> for an ML-DSA-65 key). It stands in for a
    /// server whose TLS stack can present an ML-DSA certificate, which the platform's is not on
    /// every host.
    /// </summary>
    public sealed class MlDsaServer(IReadOnlyList<BcCertificate> certificates, AsymmetricKeyParameter key, SignatureAndHashAlgorithm scheme)
        : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
    {
        protected override ProtocolVersion[] GetSupportedVersions() => [ProtocolVersion.TLSv13];

        public override TlsCredentials GetCredentials()
        {
            var crypto = (BcTlsCrypto)Crypto;
            return new BcDefaultTlsCredentialedSigner(new TlsCryptoParameters(m_context), crypto, key,
                Chain(m_context, crypto, null, certificates), scheme);
        }
    }
}
