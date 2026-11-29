using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;
using CmsContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;

namespace ModularCA.Tests.Signer;

/// <summary>
/// Decryption is typed: the signer returns the content of an envelope only when it is a signed
/// PKCS#10 request. Before 0.4.6 it returned any content, and two stored key wraps have exactly
/// the shape of a CMS EnvelopedData addressed to a CA's RSA key, so a node could have the signer
/// open them: the copy of a CA's own key that bootstrap wrote to its certificate row (AES-256-CBC
/// content), and an end-entity key stored before re-download ended (AES-256-GCM content). Both
/// came back as the private key, in process and over gRPC; both are now refused.
/// </summary>
public abstract partial class SigningServiceContractTests
{
    [Fact]
    public async Task The_bootstrap_copy_of_an_rsa_ca_key_does_not_open_through_decrypt()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var ca = world["ca-rsa"];
        var (wrappedKey, iv, ciphertext) = LegacyBootstrapCopy(ca.Certificate, ca.PrivateKeyPkcs8);

        var enveloped = Envelope(ca.Certificate, wrappedKey, NistObjectIdentifiers.IdAes256Cbc, new DerOctetString(iv), ciphertext);

        await AssertRefusedLikeAnUnopenedEnvelopeAsync(world, signer, enveloped);
    }

    [Fact]
    public async Task A_stored_end_entity_key_does_not_open_through_decrypt()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        CertificateEntity leaf;
        using (var db = world.OpenDb())
            leaf = db.Certificates.Single(c => c.CertificateId == world["leaf"].Ref.CertificateId);

        var enveloped = Envelope(world["ca-rsa"].Certificate, leaf.EncryptedAesForPrivateKey!, NistObjectIdentifiers.IdAes256Gcm,
            new GcmParameters(leaf.AesKeyEncryptionIv!, 16), leaf.EncryptedPrivateKey!);

        await AssertRefusedLikeAnUnopenedEnvelopeAsync(world, signer, enveloped);
    }

    [Fact]
    public async Task A_request_whose_signature_algorithm_carries_unsigned_parameters_is_refused()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var request = CertificationRequest.GetInstance(Asn1Object.FromByteArray(SignedRequest("CN=padded")));
        var padded = new CertificationRequest(request.GetCertificationRequestInfo(),
            new AlgorithmIdentifier(request.SignatureAlgorithm.Algorithm, new DerOctetString(new byte[48])),
            request.Signature).GetEncoded(Asn1Encodable.Der);

        var enveloped = EnvelopeTo(world["ca-rsa"].Certificate, padded);

        await AssertRefusedLikeAnUnopenedEnvelopeAsync(world, signer, enveloped);
    }

    /// <summary>
    /// The envelope is refused as <see cref="SigningRefusalReason.UntypedData"/> with the message
    /// an envelope the key cannot open gets, so the refusal tells the caller nothing.
    /// </summary>
    private async Task AssertRefusedLikeAnUnopenedEnvelopeAsync(SignerTestWorld world, ISigningService signer, byte[] enveloped)
    {
        var context = ContextFor(world, "ca-rsa", SigningPurpose.Scep);
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.DecryptAsync(world["ca-rsa"].Ref, enveloped, context));
        var unopened = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.DecryptAsync(world["ca-rsa"].Ref, EnvelopeTo(world["keyless"].Certificate, Secret), context));

        Assert.Equal(SigningRefusalReason.UntypedData, refused.Reason);
        Assert.Equal(unopened.Message, refused.Message);
        Assert.All(await ReadAuditAsync(world), r => Assert.Equal(SignerAuditEntity.RefusedOutcome, r.Outcome));
    }

    /// <summary>
    /// The copy of a CA key that bootstrap wrote to the CA's certificate row before 0.4.6, for an
    /// RSA CA: the PKCS#8 key under AES-256-CBC with a 16-byte IV, the AES key under
    /// RSA-OAEP-SHA256/MGF1-SHA256 to the CA's own public key.
    /// </summary>
    private static (byte[] WrappedKey, byte[] Iv, byte[] Ciphertext) LegacyBootstrapCopy(X509Certificate ca, byte[] pkcs8)
    {
        var random = new SecureRandom();
        var aesKey = new byte[32];
        var iv = new byte[16];
        random.NextBytes(aesKey);
        random.NextBytes(iv);
        var cipher = CipherUtilities.GetCipher("AES/CBC/PKCS7Padding");
        cipher.Init(true, new ParametersWithIV(ParameterUtilities.CreateKeyParameter("AES", aesKey), iv));
        var ciphertext = cipher.DoFinal(pkcs8);
        var oaep = new OaepEncoding(new RsaEngine(), new Sha256Digest(), new Sha256Digest(), null);
        oaep.Init(true, (RsaKeyParameters)ca.GetPublicKey());
        return (oaep.ProcessBlock(aesKey, 0, aesKey.Length), iv, ciphertext);
    }

    /// <summary>
    /// A CMS EnvelopedData with one KeyTrans recipient (RSAES-OAEP, SHA-256 and MGF1-SHA-256)
    /// holding <paramref name="wrappedKey"/>, and <paramref name="ciphertext"/> as its content
    /// under <paramref name="contentAlgorithm"/>.
    /// </summary>
    private static byte[] Envelope(X509Certificate recipient, byte[] wrappedKey, DerObjectIdentifier contentAlgorithm, Asn1Encodable contentParameters, byte[] ciphertext)
    {
        var sha256 = new AlgorithmIdentifier(NistObjectIdentifiers.IdSha256, DerNull.Instance);
        var oaep = new RsaesOaepParameters(sha256, new AlgorithmIdentifier(PkcsObjectIdentifiers.IdMgf1, sha256), RsaesOaepParameters.DefaultPSourceAlgorithm);
        var rid = new RecipientIdentifier(new Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber(recipient.IssuerDN, recipient.SerialNumber));
        var recipientInfo = new KeyTransRecipientInfo(rid, new AlgorithmIdentifier(PkcsObjectIdentifiers.IdRsaesOaep, oaep), new DerOctetString(wrappedKey));
        var content = new EncryptedContentInfo(CmsObjectIdentifiers.Data, new AlgorithmIdentifier(contentAlgorithm, contentParameters), new BerOctetString(ciphertext));
        var enveloped = new EnvelopedData(null, new DerSet(new RecipientInfo(recipientInfo)), content, (Asn1Set?)null);
        return new CmsContentInfo(CmsObjectIdentifiers.EnvelopedData, enveloped).GetEncoded(Asn1Encodable.Der);
    }
}
