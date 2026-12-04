using ModularCA.Core.Services;
using ModularCA.Core.Services.Cmp;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// CMP in the composite lane (roadmap Q3.7), through the real <see cref="CmpService"/>, the
/// enrollment pipeline and issuance. A device enrolls with an ir under a shared secret, asks for
/// a second certificate with a cr it signs with the first, and updates that one with a kur. Where
/// the device's key is composite, the proof of possession and the message protection are
/// composite signatures, verified both halves; where the CA's key is composite, the CA protects
/// its responses with a composite signature made by the signer, unless it has a CMP signing
/// certificate, whose key is ML-DSA of the composite's level.
/// </summary>
public sealed class CompositeCmpEnrollmentTests(ITestOutputHelper output)
{
    private static readonly AlgorithmIdentifier Sha256 = new(NistObjectIdentifiers.IdSha256, DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacSha256 = new(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);
    private const string Reference = "device-ref";

    /// <summary>PKIFailureInfo bit 1, badMessageCheck, and bit 9, badPOP (RFC 4210 section 5.2.3).</summary>
    private const int BadMessageCheck = 1, BadPop = 9;

    private static byte[] RandomBytes(int n)
    {
        var bytes = new byte[n];
        new SecureRandom().NextBytes(bytes);
        return bytes;
    }

    /// <summary>The CMP service over a lane, its shared secret for an ir, and what it logs as an error.</summary>
    private sealed record Cmp(CmpService Service, byte[] Secret, ErrorLog<CmpService> Log)
    {
        public static async Task<Cmp> OverAsync(CompositeProtocolLane lane)
        {
            var tokens = new EnrollmentTokenService(lane.W.Db, lane.W.Signer);
            var log = new ErrorLog<CmpService>();
            var service = new CmpService(lane.W.Db, lane.W.World.Keystore,
                InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(), lane.Resolver, PostQuantumWorld.NoAudit(),
                lane.Pipeline, tokens, log, lane.W.Signer);
            // Uses without limit: a test sends more than one ir under the secret.
            var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(Guid.NewGuid(), Reference, TimeSpan.FromHours(1), 0, lane.Ca.Id, lane.Ca.SpaceId);
            return new Cmp(service, System.Text.Encoding.UTF8.GetBytes(secret), log);
        }

        public async Task<PkiMessage> SendAsync(byte[] request, CompositeProtocolLane lane)
            => PkiMessage.GetInstance(Asn1Object.FromByteArray(await Service.ProcessRequestAsync(request, lane.Ca.Label, "10.0.0.5")));
    }

    /// <summary>
    /// A request body for one certificate over <paramref name="keys"/>, with proof of possession
    /// signed by that key: the whole composite signature, under the composite identifier with no
    /// parameters, for a composite key. <paramref name="spoil"/> changes the signature before it is sent.
    /// </summary>
    private static PkiBody CertificateRequestBody(int type, AsymmetricCipherKeyPair keys, string subject,
        Func<byte[], byte[]>? spoil = null, SubjectPublicKeyInfo? publicKey = null)
    {
        var template = new CertTemplateBuilder()
            .SetSubject(new X509Name(subject))
            .SetSubjectPublicKeyInfo(publicKey ?? KeyCodec.SubjectPublicKeyInfoOf(keys.Public))
            .Build();
        var certRequest = new CertRequest(DerInteger.ValueOf(0), template, null);
        var signature = CompositeProtocols.Sign(keys.Private, certRequest.GetDerEncoded());
        var popo = new ProofOfPossession(new PopoSigningKey(null, CompositeProtocols.SignatureIdentifierOf(keys.Public),
            new DerBitString(spoil?.Invoke(signature) ?? signature)));
        return new PkiBody(type, new CertReqMessages(new CertReqMsg(certRequest, popo, null)));
    }

    private static PkiHeaderBuilder Header(string subject, string caSubject)
        => new PkiHeaderBuilder(PkiHeader.CMP_2000, new GeneralName(new X509Name(subject)), new GeneralName(new X509Name(caSubject)))
            .SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow))
            .SetTransactionID(new DerOctetString(RandomBytes(16)))
            .SetSenderNonce(new DerOctetString(RandomBytes(16)));

    /// <summary>A message protected by a MAC from the shared secret, as a device that has no certificate yet sends it.</summary>
    private static byte[] MacProtected(PkiBody body, string subject, string caSubject, byte[] secret)
    {
        var salt = RandomBytes(16);
        const int iterations = 1000;
        var header = Header(subject, caSubject)
            .SetSenderKID(new DerOctetString(System.Text.Encoding.UTF8.GetBytes(Reference)))
            .SetProtectionAlg(new AlgorithmIdentifier(new DerObjectIdentifier("1.2.840.113533.7.66.13"),
                new PbmParameter(salt, Sha256, iterations, HmacSha256)))
            .Build();
        var mac = MacUtilities.GetMac(HmacSha256.Algorithm);
        mac.Init(new KeyParameter(CmpService.DerivePbmKey(secret, salt, Sha256, iterations)));
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        mac.BlockUpdate(protectedPart, 0, protectedPart.Length);
        var tag = new byte[mac.GetMacSize()];
        mac.DoFinal(tag, 0);
        return new PkiMessage(header, body, new DerBitString(tag)).GetDerEncoded();
    }

    /// <summary>
    /// A message protected by a signature with the key of the certificate the device already
    /// holds, which travels in extraCerts: a composite signature when that key is composite.
    /// <paramref name="spoil"/> changes the signature before it is sent, and
    /// <paramref name="protectionAlgorithm"/> replaces the identifier the header names.
    /// </summary>
    private static byte[] SignatureProtected(PkiBody body, X509Certificate held, AsymmetricKeyParameter heldKey, string caSubject,
        Func<byte[], byte[]>? spoil = null, AlgorithmIdentifier? protectionAlgorithm = null)
    {
        var header = Header(held.SubjectDN.ToString(), caSubject)
            .SetProtectionAlg(protectionAlgorithm ?? CompositeProtocols.SignatureIdentifierOf(KeyCodec.PublicKeyOf(held)))
            .Build();
        var signature = CompositeProtocols.Sign(heldKey, new DerSequence(header, body).GetDerEncoded());
        return new PkiMessage(header, body, new DerBitString(spoil?.Invoke(signature) ?? signature),
            [new CmpCertificate(held.CertificateStructure)]).GetDerEncoded();
    }

    private static CertResponse SingleReply(PkiMessage response, int expectedType, ErrorLog<CmpService> log)
    {
        Assert.True(response.Body.Type == expectedType, response.Body.Type == PkiBody.TYPE_ERROR
            ? $"error: {ErrorMsgContent.GetInstance(response.Body.Content).PkiStatusInfo.StatusString?[0].GetString()} {log}"
            : $"body type {response.Body.Type}");
        return Assert.Single(CertRepMessage.GetInstance(response.Body.Content).GetResponse());
    }

    private static X509Certificate IssuedIn(PkiMessage response, int expectedType, ErrorLog<CmpService> log)
    {
        var reply = SingleReply(response, expectedType, log);
        Assert.True(reply.Status.Status.IntValueExact == 0, $"{reply.Status.StatusString?[0].GetString()} {log}");
        return new X509Certificate(reply.CertifiedKeyPair.CertOrEncCert.Certificate.X509v3PKCert);
    }

    private static void AssertFailure(int bit, PkiStatusInfo status)
    {
        Assert.Equal(2, status.Status.IntValueExact);
        Assert.Equal(CmpService.FailureInfo(bit).GetBytes(), status.FailInfo.GetBytes());
    }

    /// <summary>The certificates a response carries in extraCerts.</summary>
    private static List<X509Certificate> ExtraCertificates(PkiMessage response)
        => [.. response.GetExtraCerts().Select(c => new X509Certificate(c.X509v3PKCert))];

    /// <summary>
    /// Asserts that <paramref name="response"/> is protected by a signature that verifies under
    /// the first certificate in extraCerts, and that this certificate is the CA's own, or the
    /// CA's CMP signing certificate when it has one, which chains to the CA. A composite CA that
    /// protects the response itself does so with its composite key: the identifier is the
    /// composite one with no parameters, and the signature fails once either half is changed.
    /// </summary>
    private static void AssertProtectedByTheCa(CompositeProtocolLane lane, PkiMessage response, bool dedicatedSigner)
    {
        var signerCertificate = ExtraCertificates(response)[0];
        var signerKey = KeyCodec.PublicKeyOf(signerCertificate);
        var protectedPart = new DerSequence(response.Header, response.Body).GetDerEncoded();
        var protection = response.Protection.GetBytes();
        Assert.True(SignatureVerification.VerifyRaw(response.Header.ProtectionAlg, signerKey, protectedPart, protection));

        if (dedicatedSigner)
        {
            Assert.Equal(lane.CertificateOf(lane.ReloadCa().CmpSigningCertificateId), signerCertificate);
            lane.AssertChains(signerCertificate);
            Assert.True(signerCertificate.GetKeyUsage()[0], "digitalSignature");
            Assert.Contains(lane.CaCertificate, ExtraCertificates(response));
            if (lane.CaIsComposite)
            {
                // Not a composite key: ML-DSA of the composite's own level, as the CA's other infrastructure certificates.
                var level = CaCreationService.InfrastructureKeyFor(lane.CaCertificate);
                Assert.Equal(level, Assert.IsType<MLDsaPublicKeyParameters>(signerKey).Parameters.Name, ignoreCase: true);
            }
            return;
        }

        Assert.Equal(lane.CaCertificate, signerCertificate);
        if (!lane.CaIsComposite)
            return;
        var algorithm = CompositeLane.Algorithm(lane.CaAlgorithm);
        CompositeLane.AssertIdentifier(lane.CaAlgorithm, response.Header.ProtectionAlg);
        Assert.True(protection.Length > algorithm.MlDsaSignatureLength);
        var compositeKey = Assert.IsType<CompositeMlDsaPublicKey>(signerKey);
        Assert.True(CompositeMlDsaSigner.Verify(compositeKey, protectedPart, null, protection));
        foreach (var mlDsaHalf in new[] { true, false })
            Assert.False(CompositeMlDsaSigner.Verify(compositeKey, protectedPart, null, CompositeProtocols.WithHalfChanged(protection, mlDsaHalf)));
    }

    public static TheoryData<string, string, bool> CasSubjectKeysAndSigners() => new()
    {
        { CompositeLane.MlDsa65EcdsaP384, CompositeLane.EcdsaP256, false },
        { CompositeLane.MlDsa65EcdsaP384, CompositeLane.EcdsaP256, true },
        { CompositeLane.MlDsa65EcdsaP384, CompositeProtocolLane.Rsa2048, false },
        { CompositeLane.MlDsa65EcdsaP384, Pq.MlDsa65, false },
        { CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384, false },
        { CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384, true },
        { CompositeLane.MlDsa65Rsa3072Pss, CompositeLane.EcdsaP256, false },
        { CompositeLane.MlDsa65Rsa3072Pss, CompositeProtocolLane.MlDsa44Rsa2048Pss, false },
        { CompositeLane.MlDsa87EcdsaP384, CompositeLane.EcdsaP256, false },
        { CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Ed25519, false },
        { CompositeLane.MlDsa65Ed25519, CompositeLane.EcdsaP256, true },
        { Pq.MlDsa65, CompositeLane.MlDsa65EcdsaP384, false },
        { CompositeProtocolLane.ClassicalCa, CompositeLane.MlDsa65EcdsaP384, false },
        { CompositeProtocolLane.ClassicalCa, CompositeLane.MlDsa44EcdsaP256, false },
    };

    /// <summary>
    /// ir under a shared secret, then cr signed with the certificate the ir gave, then kur signed
    /// with the certificate the cr gave. Each request carries proof of possession by the new key;
    /// the cr and the kur are protected by a signature with the device's key. The kur is recorded
    /// as the renewal of the certificate that signed it.
    /// </summary>
    [Theory]
    [MemberData(nameof(CasSubjectKeysAndSigners))]
    public async Task Cmp_answers_an_initialization_a_certification_and_a_key_update_request(string caAlgorithm, string deviceAlgorithm, bool dedicatedSigner)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [deviceAlgorithm], "CMP");
        if (dedicatedSigner)
            await lane.W.Creation.ReissueInfrastructureCertsAsync(lane.Ca.Id, reissueOcsp: false, reissueTsa: false, reissueCmpSigner: true);
        var cmp = await Cmp.OverAsync(lane);
        var caSubject = lane.CaCertificate.SubjectDN.ToString();
        const string subject = "CN=plc-01.example.test";

        var firstKeys = CompositeProtocols.Keys(deviceAlgorithm);
        var ir = MacProtected(CertificateRequestBody(PkiBody.TYPE_INIT_REQ, firstKeys, subject), subject, caSubject, cmp.Secret);
        var first = IssuedIn(await cmp.SendAsync(ir, lane), PkiBody.TYPE_INIT_REP, cmp.Log);
        lane.AssertIssued(first, firstKeys, deviceAlgorithm);

        var secondKeys = CompositeProtocols.Keys(deviceAlgorithm);
        var cr = SignatureProtected(CertificateRequestBody(PkiBody.TYPE_CERT_REQ, secondKeys, first.SubjectDN.ToString()), first, firstKeys.Private, caSubject);
        var crAnswer = await cmp.SendAsync(cr, lane);
        var second = IssuedIn(crAnswer, PkiBody.TYPE_CERT_REP, cmp.Log);
        lane.AssertIssued(second, secondKeys, deviceAlgorithm);
        AssertProtectedByTheCa(lane, crAnswer, dedicatedSigner);

        var thirdKeys = CompositeProtocols.Keys(deviceAlgorithm);
        var kur = SignatureProtected(CertificateRequestBody(PkiBody.TYPE_KEY_UPDATE_REQ, thirdKeys, second.SubjectDN.ToString()), second, secondKeys.Private, caSubject);
        var kurAnswer = await cmp.SendAsync(kur, lane);
        var third = IssuedIn(kurAnswer, PkiBody.TYPE_KEY_UPDATE_REP, cmp.Log);
        lane.AssertIssued(third, thirdKeys, deviceAlgorithm);
        AssertProtectedByTheCa(lane, kurAnswer, dedicatedSigner);

        // The key update names what it renews, and each request row names the key by its algorithm.
        var thirdSerial = CertificateUtil.FormatSerialNumber(third.SerialNumber);
        var secondSerial = CertificateUtil.FormatSerialNumber(second.SerialNumber);
        var thirdRow = lane.W.Db.Certificates.Single(c => c.SerialNumber == thirdSerial);
        var renewal = lane.W.Db.CertificateRequests.Single(r => r.IssuedCertificateId == thirdRow.CertificateId);
        Assert.Equal(lane.W.Db.Certificates.Single(c => c.SerialNumber == secondSerial).CertificateId, renewal.RenewalOfCertificateId);
        if (CompositeMlDsaAlgorithm.FindByName(deviceAlgorithm) is not null)
        {
            Assert.Equal(deviceAlgorithm, renewal.KeyAlgorithm);
            Assert.Equal(deviceAlgorithm, renewal.SignatureAlgorithm);
            Assert.Equal(deviceAlgorithm, CmpService.MapKeyAlgorithm(CompositeLane.Algorithm(deviceAlgorithm).Oid, KeyCodec.SubjectPublicKeyInfoOf(thirdKeys.Public)).algorithm);
        }
        output.WriteLine($"Q3.7: CMP ir, cr and kur under {caAlgorithm} for a {deviceAlgorithm} key ({(dedicatedSigner ? "dedicated CMP signer" : "CA key protects")}): cr {cr.Length} bytes, kur answer {kurAnswer.GetDerEncoded().Length} bytes");
    }

    /// <summary>
    /// A proof of possession by a composite key with one half of the signature spoiled is refused
    /// with badPOP, for an ir, and nothing is issued. The same request with the signature whole is
    /// accepted, so what refused the first was the signature and nothing else.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeProtocols.CasAndCompositeSubjectKeysAndHalves), MemberType = typeof(CompositeProtocols))]
    public async Task Cmp_refuses_a_proof_of_possession_with_either_half_of_its_signature_changed(string caAlgorithm, string deviceAlgorithm, bool mlDsaHalf)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [deviceAlgorithm], "CMP");
        var cmp = await Cmp.OverAsync(lane);
        var caSubject = lane.CaCertificate.SubjectDN.ToString();
        const string subject = "CN=plc-02.example.test";
        var keys = CompositeProtocols.Keys(deviceAlgorithm);
        var certificatesBefore = lane.W.Db.Certificates.Count();
        var requestsBefore = lane.W.Db.CertificateRequests.Count();

        var spoiled = MacProtected(
            CertificateRequestBody(PkiBody.TYPE_INIT_REQ, keys, subject, signature => CompositeProtocols.WithHalfChanged(signature, mlDsaHalf)),
            subject, caSubject, cmp.Secret);
        var reply = SingleReply(await cmp.SendAsync(spoiled, lane), PkiBody.TYPE_INIT_REP, cmp.Log);

        AssertFailure(BadPop, reply.Status);
        Assert.Equal("POP signature verification failed.", reply.Status.StatusString[0].GetString());
        Assert.Null(reply.CertifiedKeyPair);
        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
        Assert.Equal(requestsBefore, lane.W.Db.CertificateRequests.Count());

        var whole = MacProtected(CertificateRequestBody(PkiBody.TYPE_INIT_REQ, keys, subject), subject, caSubject, cmp.Secret);
        lane.AssertIssued(IssuedIn(await cmp.SendAsync(whole, lane), PkiBody.TYPE_INIT_REP, cmp.Log), keys, deviceAlgorithm);
    }

    /// <summary>
    /// A cr protected by a composite signature with one half spoiled is refused with
    /// badMessageCheck before its body is looked at, and so is one whose header names the
    /// composite algorithm with NULL parameters, which RFC 10073 section 5 does not allow.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeProtocolLane.MlDsa44Rsa2048Pss)]
    [InlineData(Pq.MlDsa65, CompositeLane.MlDsa65Ed25519)]
    [InlineData(CompositeProtocolLane.ClassicalCa, CompositeLane.MlDsa65EcdsaP384)]
    public async Task Cmp_refuses_a_request_whose_composite_protection_does_not_verify(string caAlgorithm, string deviceAlgorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [deviceAlgorithm], "CMP");
        var cmp = await Cmp.OverAsync(lane);
        var caSubject = lane.CaCertificate.SubjectDN.ToString();
        const string subject = "CN=plc-03.example.test";
        var heldKeys = CompositeProtocols.Keys(deviceAlgorithm);
        var held = IssuedIn(await cmp.SendAsync(
            MacProtected(CertificateRequestBody(PkiBody.TYPE_INIT_REQ, heldKeys, subject), subject, caSubject, cmp.Secret), lane), PkiBody.TYPE_INIT_REP, cmp.Log);
        CompositeLane.AssertSubjectKey(deviceAlgorithm, held);
        var certificatesBefore = lane.W.Db.Certificates.Count();
        PkiBody NewRequest() => CertificateRequestBody(PkiBody.TYPE_CERT_REQ, CompositeProtocols.Keys(CompositeLane.EcdsaP256), held.SubjectDN.ToString());

        foreach (var mlDsaHalf in new[] { true, false })
        {
            var answer = await cmp.SendAsync(SignatureProtected(NewRequest(), held, heldKeys.Private, caSubject,
                signature => CompositeProtocols.WithHalfChanged(signature, mlDsaHalf)), lane);
            Assert.Equal(PkiBody.TYPE_ERROR, answer.Body.Type);
            var status = ErrorMsgContent.GetInstance(answer.Body.Content).PkiStatusInfo;
            AssertFailure(BadMessageCheck, status);
            Assert.Equal("Protected-part signature did not verify.", status.StatusString[0].GetString());
        }

        var withNull = await cmp.SendAsync(SignatureProtected(NewRequest(), held, heldKeys.Private, caSubject,
            protectionAlgorithm: new AlgorithmIdentifier(new DerObjectIdentifier(CompositeLane.Algorithm(deviceAlgorithm).Oid), DerNull.Instance)), lane);
        Assert.Equal(PkiBody.TYPE_ERROR, withNull.Body.Type);
        var nullStatus = ErrorMsgContent.GetInstance(withNull.Body.Content).PkiStatusInfo;
        AssertFailure(BadMessageCheck, nullStatus);
        Assert.Equal("Protected-part signature could not be verified.", nullStatus.StatusString[0].GetString());

        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());

        // The same device, with its signature whole, is answered.
        var newKeys = CompositeProtocols.Keys(CompositeLane.EcdsaP256);
        var accepted = await cmp.SendAsync(SignatureProtected(
            CertificateRequestBody(PkiBody.TYPE_CERT_REQ, newKeys, held.SubjectDN.ToString()), held, heldKeys.Private, caSubject), lane);
        lane.AssertIssued(IssuedIn(accepted, PkiBody.TYPE_CERT_REP, cmp.Log), newKeys, CompositeLane.EcdsaP256);
    }

    /// <summary>
    /// A CertTemplate that names a composite algorithm over a key one byte short is refused with
    /// badPOP: the key does not decode, so nothing can have been proved with it.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeProtocolLane.MlDsa44Rsa2048Pss)]
    public async Task Cmp_refuses_a_composite_key_that_does_not_decode(string deviceAlgorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(CompositeLane.MlDsa65EcdsaP384, [deviceAlgorithm], "CMP");
        var cmp = await Cmp.OverAsync(lane);
        const string subject = "CN=plc-04.example.test";
        var certificatesBefore = lane.W.Db.Certificates.Count();

        var request = MacProtected(
            CertificateRequestBody(PkiBody.TYPE_INIT_REQ, CompositeProtocols.Keys(deviceAlgorithm), subject, publicKey: CompositeProtocols.TruncatedKey(deviceAlgorithm)),
            subject, lane.CaCertificate.SubjectDN.ToString(), cmp.Secret);
        var reply = SingleReply(await cmp.SendAsync(request, lane), PkiBody.TYPE_INIT_REP, cmp.Log);

        AssertFailure(BadPop, reply.Status);
        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
        Assert.Throws<InvalidOperationException>(() => CmpService.MapKeyAlgorithm(
            CompositeLane.Algorithm(deviceAlgorithm).Oid, CompositeProtocols.TruncatedKey(deviceAlgorithm)));
    }
}
