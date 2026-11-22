using ModularCA.Bootstrap;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The certificates the first-start bootstrap makes for an instance whose root CA key is
/// Ed25519 or Ed448: the self-signed root, the system signing CA (which takes the root's
/// algorithm), and the ECDSA P-256 TSA and OCSP responder the root signs. And what a restart
/// makes of the keystore they are written to: each certificate with its own key.
/// </summary>
public sealed class EdDsaBootstrapCertificateTests
{
    // These tests are of a CA that has an Ed448 key. From 0.4.6 no new one is made, so each is
    // made here as it could be up to 0.4.5.
    private readonly bool _madeBefore046 = MadeBefore046();
    private static bool MadeBefore046() { ModularCA.Shared.Utils.CaKeyPolicy.AsACaMadeBefore046(); return true; }

    public static TheoryData<string> Curves() => EdDsa.Curves();

    private static CertificateRequestModel RootRequest(string commonName, string curve) => new()
    {
        CommonName = commonName,
        Organization = "Acme",
        Country = "US",
        KeyAlgorithm = SetupKeySizeParser.ResolveAlgorithm(curve, null),
        KeySize = SetupKeySizeParser.ParseToInt(curve, null),
        NotBefore = DateTime.UtcNow.AddMinutes(-5),
        NotAfter = DateTime.UtcNow.AddYears(10),
        IsCA = true,
        KeyUsages = ["Digital Signature", "Key Certificate Signing", "CRL Signing"],
        ExtendedKeyUsages = [],
    };

    [Theory]
    [MemberData(nameof(Curves))]
    public void The_bootstrap_root_its_system_signer_and_its_infrastructure_certificates_are_made(string curve)
    {
        BootstrapCertCreator.EnsureRootKeyAcceptable(curve, SetupKeySizeParser.ParseToInt(curve, null));
        var (root, rootKey, _) = BootstrapCertCreator.CreateSelfSignedCertificate(RootRequest("Acme Root CA", curve));
        var (system, systemKey, _) = BootstrapCertCreator.CreateSelfSignedCertificate(RootRequest("ModularCA System Signing CA", curve));

        foreach (var ca in new[] { root, system })
        {
            EdDsa.AssertKeyType(curve, ca.GetPublicKey());
            Assert.Equal(EdDsa.Oid(curve), ca.SigAlgOid);
            ca.Verify(ca.GetPublicKey());
            Assert.True(ca.GetBasicConstraints() >= 0);
            var usage = ca.GetKeyUsage();
            Assert.True(usage[5] && usage[6]);
            Assert.False(usage[2] || usage[3] || usage[4]);
            Assert.Null(ca.GetExtendedKeyUsage());
        }

        var tsaKeys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var tsa = BootstrapCertCreator.SignTsaCertificate(tsaKeys, root, rootKey);
        var ocspKeys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var ocsp = BootstrapCertCreator.SignOcspResponderCertificate(ocspKeys, root, rootKey);
        foreach (var leaf in new[] { tsa, ocsp })
        {
            Assert.Equal(EdDsa.Oid(curve), leaf.SigAlgOid);
            leaf.Verify(root.GetPublicKey());
        }
        Assert.Contains(X509Extensions.ExtendedKeyUsage.Id, tsa.GetCriticalExtensionOids());

        // The keystore as bootstrap fills it, read back as a restart reads it: the system signing
        // CA has the root's algorithm, and took the root's key while keys were compared with
        // BouncyCastle's Equals.
        var keys = new[] { rootKey, systemKey, tsaKeys.Private, ocspKeys.Private }.Select(k => new KeystoreService.CertKey(k)).ToList();
        var pairs = KeystoreService.MatchCertsWithKeys(keys, new List<X509Certificate> { root, system, tsa, ocsp });

        Assert.Equal(4, pairs.Count);
        Assert.Same(rootKey, pairs.Single(p => ReferenceEquals(p.Cert, root)).PrivateKey);
        Assert.Same(systemKey, pairs.Single(p => ReferenceEquals(p.Cert, system)).PrivateKey);
        Assert.Same(tsaKeys.Private, pairs.Single(p => ReferenceEquals(p.Cert, tsa)).PrivateKey);
        Assert.Same(ocspKeys.Private, pairs.Single(p => ReferenceEquals(p.Cert, ocsp)).PrivateKey);
    }
}
