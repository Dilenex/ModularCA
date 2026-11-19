using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services.SchedulerJobs;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// Tests for <see cref="TlsRenewalJob.ResolveRenewalKey"/>: a scheduled Web TLS renewal keeps
/// the key algorithm and size of the certificate it replaces. It used to generate ECDSA P-256
/// whatever the administrator had chosen.
/// </summary>
public class TlsRenewalKeyTests
{
    private static X509Certificate2 RsaCert(int bits)
    {
        using var rsa = RSA.Create(bits);
        var request = new CertificateRequest("CN=web-tls-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static X509Certificate2 EcCert(ECCurve curve)
    {
        using var ec = ECDsa.Create(curve);
        var request = new CertificateRequest("CN=web-tls-test", ec, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    /// <summary>The request row's choice is used, with an ECDSA curve name read back as its bit size.</summary>
    [Theory]
    [InlineData("RSA", "2048", "RSA", 2048)]
    [InlineData("RSA", "4096", "RSA", 4096)]
    [InlineData("ECDSA", "P-256", "ECDSA", 256)]
    [InlineData("ECDSA", "P-384", "ECDSA", 384)]
    [InlineData("ecdsa", "p-521", "ecdsa", 521)]
    [InlineData("ECDSA", "secp384r1", "ECDSA", 384)]
    [InlineData("ECDSA", "384", "ECDSA", 384)]
    public void Stored_Request_Choice_Is_Kept(string storedAlgorithm, string storedSize, string algorithm, int size)
    {
        var key = TlsRenewalJob.ResolveRenewalKey(storedAlgorithm, storedSize, currentCert: null);

        Assert.Equal((algorithm, size, TlsRenewalJob.RenewalKeySource.StoredRequest), key);
    }

    /// <summary>The stored choice wins over the certificate, which is only the fallback.</summary>
    [Fact]
    public void Stored_Request_Choice_Comes_Before_The_Certificate()
    {
        using var cert = EcCert(ECCurve.NamedCurves.nistP256);

        var key = TlsRenewalJob.ResolveRenewalKey("RSA", "3072", cert);

        Assert.Equal(("RSA", 3072, TlsRenewalJob.RenewalKeySource.StoredRequest), key);
    }

    /// <summary>With no request row, an RSA certificate renews as RSA of the same length.</summary>
    [Fact]
    public void Rsa_Certificate_Without_A_Request_Row_Renews_As_Rsa_Of_The_Same_Size()
    {
        using var cert = RsaCert(3072);

        var key = TlsRenewalJob.ResolveRenewalKey(null, null, cert);

        Assert.Equal(("RSA", 3072, TlsRenewalJob.RenewalKeySource.Certificate), key);
    }

    /// <summary>With no request row, an ECDSA certificate renews on its own curve.</summary>
    [Fact]
    public void Ecdsa_Certificate_Without_A_Request_Row_Renews_On_The_Same_Curve()
    {
        using var p384 = EcCert(ECCurve.NamedCurves.nistP384);
        using var p521 = EcCert(ECCurve.NamedCurves.nistP521);

        Assert.Equal(("ECDSA", 384, TlsRenewalJob.RenewalKeySource.Certificate), TlsRenewalJob.ResolveRenewalKey("", "", p384));
        Assert.Equal(("ECDSA", 521, TlsRenewalJob.RenewalKeySource.Certificate), TlsRenewalJob.ResolveRenewalKey(null, null, p521));
    }

    /// <summary>A stored size that does not parse, or is not allowed, is not guessed at: the certificate decides.</summary>
    [Theory]
    [InlineData("RSA", "not-a-number")]
    [InlineData("RSA", "")]
    [InlineData("RSA", "1024")]
    [InlineData("ECDSA", "P-224")]
    [InlineData("ECDSA", "")]
    [InlineData("NoSuchAlgorithm", "256")]
    public void Unusable_Stored_Choice_Falls_Back_To_The_Certificate(string storedAlgorithm, string storedSize)
    {
        using var cert = EcCert(ECCurve.NamedCurves.nistP384);

        var key = TlsRenewalJob.ResolveRenewalKey(storedAlgorithm, storedSize, cert);

        Assert.Equal(("ECDSA", 384, TlsRenewalJob.RenewalKeySource.Certificate), key);
    }

    /// <summary>A certificate whose key the policy does not allow (RSA 1024) is not renewed in kind.</summary>
    [Fact]
    public void Certificate_Key_Outside_The_Policy_Gives_The_Default()
    {
        using var cert = RsaCert(1024);

        var key = TlsRenewalJob.ResolveRenewalKey(null, null, cert);

        Assert.Equal((TlsRenewalJob.DefaultKeyAlgorithm, TlsRenewalJob.DefaultKeySize, TlsRenewalJob.RenewalKeySource.Default), key);
    }

    /// <summary>
    /// A post-quantum key is never chosen, however the row names it: no browser accepts a
    /// post-quantum server certificate, so the renewal would lock every administrator out. Nor is
    /// Ed25519 or Ed448. The default is used, which the job logs as a warning.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA", "65")]
    [InlineData("ML-DSA", "")]
    [InlineData("ML-DSA-44", "")]
    [InlineData("ML-DSA-65", "0")]
    [InlineData("ml-dsa-87", "")]
    [InlineData("SLH-DSA", "128")]
    [InlineData("SLH-DSA-SHA2-128F", "")]
    [InlineData("SLH-DSA-SHA2-256S", "0")]
    [InlineData("SLH-DSA-SHAKE-192F", "")]
    [InlineData("Dilithium", "")]
    [InlineData("SphincsPlus", "")]
    [InlineData("Ed25519", "0")]
    [InlineData("Ed25519", "")]
    [InlineData("Ed448", "")]
    public void A_Stored_Post_Quantum_Or_EdDSA_Choice_Is_Never_Kept(string storedAlgorithm, string storedSize)
    {
        var key = TlsRenewalJob.ResolveRenewalKey(storedAlgorithm, storedSize, currentCert: null);

        Assert.Equal(("ECDSA", 256, TlsRenewalJob.RenewalKeySource.Default), key);
    }

    /// <summary>The same when the certificate in service itself carries such a key, with or without a row that says so.</summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    [InlineData("SLH-DSA-SHA2-128F")]
    [InlineData("SLH-DSA-SHAKE-128F")]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    public void A_Certificate_With_A_Post_Quantum_Or_EdDSA_Key_Gives_The_Default(string algorithm)
    {
        using var cert = BouncyCastleCert(algorithm);

        Assert.Equal(("ECDSA", 256, TlsRenewalJob.RenewalKeySource.Default), TlsRenewalJob.ResolveRenewalKey(null, null, cert));
        Assert.Equal(("ECDSA", 256, TlsRenewalJob.RenewalKeySource.Default), TlsRenewalJob.ResolveRenewalKey(algorithm, "", cert));
        Assert.Equal(("ECDSA", 256, TlsRenewalJob.RenewalKeySource.Default), TlsRenewalJob.ResolveRenewalKey(algorithm, "0", cert));
    }

    /// <summary>A row that names a post-quantum key beside an RSA or ECDSA certificate: the certificate decides.</summary>
    [Fact]
    public void A_Stored_Post_Quantum_Choice_Falls_Back_To_An_Rsa_Or_Ecdsa_Certificate()
    {
        using var cert = EcCert(ECCurve.NamedCurves.nistP384);

        Assert.Equal(("ECDSA", 384, TlsRenewalJob.RenewalKeySource.Certificate), TlsRenewalJob.ResolveRenewalKey("ML-DSA-65", "", cert));
    }

    /// <summary>Every RSA size and ECDSA curve the reissue form offers is still kept.</summary>
    [Theory]
    [InlineData("RSA", "2048", 2048)]
    [InlineData("RSA", "3072", 3072)]
    [InlineData("RSA", "4096", 4096)]
    [InlineData("RSA", "7680", 7680)]
    [InlineData("RSA", "8192", 8192)]
    [InlineData("ECDSA", "P-256", 256)]
    [InlineData("ECDSA", "P-384", 384)]
    [InlineData("ECDSA", "P-521", 521)]
    public void Every_Key_The_Reissue_Form_Offers_Is_Kept(string storedAlgorithm, string storedSize, int size)
    {
        Assert.Equal((storedAlgorithm, size, TlsRenewalJob.RenewalKeySource.StoredRequest),
            TlsRenewalJob.ResolveRenewalKey(storedAlgorithm, storedSize, currentCert: null));
        Assert.True(ModularCA.Core.Services.WebTlsKeyPolicy.IsAllowed(storedAlgorithm, size));
        Assert.Null(ModularCA.Core.Services.WebTlsKeyPolicy.Refusal(storedAlgorithm, size));
    }

    /// <summary>A self-signed certificate over a key of <paramref name="algorithm"/>, read as the runtime holds the one in service.</summary>
    private static X509Certificate2 BouncyCastleCert(string algorithm)
    {
        var keys = ModularCA.Shared.Utils.KeyAlgorithmPolicy.GenerateKeyPair(algorithm, 0);
        var name = new Org.BouncyCastle.Asn1.X509.X509Name("CN=web-tls-test");
        var generator = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
        generator.SetSerialNumber(Org.BouncyCastle.Math.BigInteger.One);
        generator.SetIssuerDN(name);
        generator.SetSubjectDN(name);
        generator.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
        generator.SetPublicKey(keys.Public);
        var signature = ModularCA.Shared.Utils.KeyAlgorithmPolicy.ResolveSignatureAlgorithm(algorithm, 0);
        var certificate = generator.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory(signature, keys.Private));
        return X509CertificateLoader.LoadCertificate(certificate.GetEncoded());
    }

    /// <summary>Only with neither a usable row nor a certificate is the default used, and it is ECDSA P-256.</summary>
    [Fact]
    public void Nothing_Readable_Gives_Ecdsa_P256()
    {
        var key = TlsRenewalJob.ResolveRenewalKey(null, null, null);

        Assert.Equal(("ECDSA", 256, TlsRenewalJob.RenewalKeySource.Default), key);
    }
}
