using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// BouncyCastle CA material for tests that have to exercise a real protocol responder rather
/// than a helper in isolation.
/// <para>
/// The OCSP responder resolves its signer from <see cref="IKeystoreCertificates"/>, matches the
/// request's issuer key and name hashes against that signer's certificate, and signs the response
/// with its private key — so nothing about it can be tested without genuine key material. This
/// type produces it, and <see cref="TestKeystore"/> serves it.
/// </para>
/// <para>
/// Keys are deliberately 2048-bit RSA: large enough to be real, small enough that a suite of
/// these does not become the slowest thing in the build.
/// </para>
/// </summary>
internal sealed class TestCaMaterial
{
    public X509Certificate Certificate { get; }
    public AsymmetricCipherKeyPair KeyPair { get; }

    /// <summary>
    /// The subject DN as BouncyCastle renders it, NOT as it was typed. The responder matches its
    /// CertificateAuthorities row with
    /// <c>ca.Certificate.SubjectDN == caCert.SubjectDN.ToString()</c>, and BC normalises spacing
    /// ("CN=x, O=y" becomes "CN=x,O=y"), so seeding the typed form makes CA resolution miss and
    /// every request comes back "unauthorized".
    /// </summary>
    public string SubjectDn => Certificate.SubjectDN.ToString();

    private TestCaMaterial(X509Certificate certificate, AsymmetricCipherKeyPair keyPair)
    {
        Certificate = certificate;
        KeyPair = keyPair;
    }

    private static readonly DateTime NotBefore = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime NotAfter = new(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static AsymmetricCipherKeyPair GenerateRsa()
    {
        var gen = new RsaKeyPairGenerator();
        gen.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
        return gen.GenerateKeyPair();
    }

    /// <summary>Creates a self-signed CA with keyCertSign + cRLSign, as a real root would carry.</summary>
    public static TestCaMaterial CreateCa(string subjectDn = "CN=Test OCSP CA, O=ModularCA")
        => CreateCa(subjectDn, GenerateRsa());

    /// <summary>
    /// The algorithm a test CA signs with: PKCS#1 v1.5 with SHA-256 for the RSA keys these CAs
    /// have always had, and otherwise the one the key type signs with in the product.
    /// </summary>
    private static string SignatureAlgorithmFor(AsymmetricKeyParameter key)
        => key is RsaKeyParameters ? "SHA256WITHRSA" : ModularCA.Shared.Utils.KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(key);

    /// <summary>
    /// The factory a test CA signs with: the composite signer of the post-quantum lane for a
    /// Composite ML-DSA key, which BouncyCastle cannot sign with, and BouncyCastle's own for every other key.
    /// </summary>
    private static ISignatureFactory SignatureFactoryFor(AsymmetricKeyParameter key)
        => key is ModularCA.Shared.Signing.Composite.CompositeMlDsaPrivateKey
            ? ModularCA.Tests.PostQuantum.CompositeLane.SignatureFactory(key)
            : new Asn1SignatureFactory(SignatureAlgorithmFor(key), key, new SecureRandom());

    /// <summary>
    /// <see cref="CreateCa(string)"/> with serial <paramref name="serial"/>, for a test that stores
    /// two CA certificates of one subject: the certificate rows are unique by serial and issuer.
    /// </summary>
    public static TestCaMaterial CreateCa(string subjectDn, long serial)
        => CreateCa(subjectDn, GenerateRsa(), serial);

    /// <summary>
    /// Creates a self-signed CA over <paramref name="keyPair"/>, for the tests of a CA whose key is
    /// not RSA, with serial <paramref name="serial"/>.
    /// </summary>
    public static TestCaMaterial CreateCa(string subjectDn, AsymmetricCipherKeyPair keyPair, long serial = 1)
    {
        var dn = new X509Name(subjectDn);

        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(serial));
        gen.SetIssuerDN(dn);
        gen.SetSubjectDN(dn);
        gen.SetNotBefore(NotBefore);
        gen.SetNotAfter(NotAfter);
        gen.SetSubjectPublicKeyInfo(ModularCA.Shared.Signing.KeyCodec.SubjectPublicKeyInfoOf(keyPair.Public));
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
        gen.AddExtension(X509Extensions.KeyUsage, true,
            new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign | KeyUsage.DigitalSignature));

        var spki = ModularCA.Shared.Signing.KeyCodec.SubjectPublicKeyInfoOf(keyPair.Public);
        gen.AddExtension(X509Extensions.SubjectKeyIdentifier, false,
            X509ExtensionUtilities.CreateSubjectKeyIdentifier(spki));

        var cert = gen.Generate(SignatureFactoryFor(keyPair.Private));
        return new TestCaMaterial(cert, keyPair);
    }

    /// <summary>
    /// Issues a certificate from this CA. <paramref name="isCa"/> produces an intermediate —
    /// the case OCSP status answers used to get wrong.
    /// </summary>
    public X509Certificate Issue(BigInteger serial, string subjectDn, bool isCa = false)
        => Issue(serial, subjectDn, GenerateRsa().Public, isCa);

    /// <summary>
    /// Issues a certificate from this CA over <paramref name="subjectPublicKey"/>, for tests
    /// that hold the matching private key themselves, such as the held-key delivery.
    /// </summary>
    public X509Certificate Issue(BigInteger serial, string subjectDn, AsymmetricKeyParameter subjectPublicKey, bool isCa = false)
    {
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(serial);
        gen.SetIssuerDN(new X509Name(SubjectDn));
        gen.SetSubjectDN(new X509Name(subjectDn));
        gen.SetNotBefore(NotBefore);
        gen.SetNotAfter(NotAfter);
        gen.SetSubjectPublicKeyInfo(ModularCA.Shared.Signing.KeyCodec.SubjectPublicKeyInfoOf(subjectPublicKey));
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(isCa));

        return gen.Generate(SignatureFactoryFor(KeyPair.Private));
    }

    /// <summary>Wraps this CA as the signer the responder will find in the keystore.</summary>
    public (Org.BouncyCastle.X509.X509Certificate Certificate, ModularCA.Keystore.IPrivateKeyHandle Handle) AsSigner() =>
        (Certificate, new ModularCA.Keystore.Adapters.SoftwarePrivateKeyHandle(KeyPair.Private));

    /// <summary>
    /// Builds a DER-encoded OCSPRequest asking this CA about <paramref name="serial"/>.
    /// </summary>
    /// <summary>
    /// Builds an OCSP request carrying an RFC 6960 §4.4.1 nonce, and hands back the exact
    /// extension value so a test can assert the response echoes it byte for byte.
    /// </summary>
    public byte[] BuildOcspRequestWithNonce(BigInteger serial, byte[] nonce, out Asn1OctetString requestNonceExtValue)
    {
#pragma warning disable CS0618
        var certId = new CertificateID(CertificateID.HashSha1, Certificate, serial);
#pragma warning restore CS0618
        var gen = new OcspReqGenerator();
        gen.AddRequest(certId);

        // The extension value is an OCTET STRING wrapping the DER encoding of another OCTET
        // STRING — the shape a real client sends, and the layering the responder got wrong.
        var inner = new DerOctetString(nonce);
        var extValue = new DerOctetString(inner.GetEncoded());
        gen.SetRequestExtensions(new X509Extensions(new Dictionary<DerObjectIdentifier, X509Extension>
        {
            [Org.BouncyCastle.Asn1.Ocsp.OcspObjectIdentifiers.PkixOcspNonce] = new X509Extension(false, extValue),
        }));

        requestNonceExtValue = extValue;
        return gen.Generate().GetEncoded();
    }

    public byte[] BuildOcspRequest(BigInteger serial)
    {
#pragma warning disable CS0618 // No non-deprecated CertificateID overload exists; the responder uses the same one.
        var certId = new CertificateID(CertificateID.HashSha1, Certificate, serial);
#pragma warning restore CS0618
        var gen = new OcspReqGenerator();
        gen.AddRequest(certId);
        return gen.Generate().GetEncoded();
    }
}
