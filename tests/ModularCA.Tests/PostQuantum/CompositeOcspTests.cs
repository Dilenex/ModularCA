using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Ocsp;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The OCSP rows of the Composite ML-DSA lane (roadmap Q3.6): the responder of a CA whose key is
/// composite (RFC 10073). Its delegated responder holds an ML-DSA key of the composite's level
/// and a certificate the composite CA signed; where the security policy allows it the composite
/// CA key signs the response itself, with the composite identifier (parameters absent) and the
/// empty context; and a request signed by a requester who holds a composite certificate is
/// verified, both halves. <see cref="CompositeRemoteOcspTests"/> runs the same tests with the
/// responder's key and the CA's key behind the gRPC signer.
/// </summary>
public class CompositeOcspTests
{
    /// <summary>The hierarchy a test runs under: over the in-process signer here, over the gRPC signer in the remote lane.</summary>
    internal virtual Task<CompositeWorld> WorldAsync(string rootAlgorithm, ModularCA.Keystore.Signing.SignerJournal? journal = null)
        => CompositeWorld.CreateAsync(rootAlgorithm, journal: journal);

    /// <summary>Feature flags under which OCSP is served.</summary>
    private sealed class OcspServed : IFeatureFlagService
    {
        public bool IsEnabled(string flagName) => flagName == "OCSP.Enabled";
        public string? GetValue(string flagName) => null;
        public (bool Enabled, string? Value)? Get(string flagName) => (IsEnabled(flagName), null);
        public void InvalidateCache() { }
    }

    private static OcspReqGenerator RequestFor(X509Certificate issuer, X509Certificate leaf)
    {
        var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
        requests.AddRequest(new CertificateID(CertificateID.HashSha1, issuer, leaf.SerialNumber));
#pragma warning restore CS0618
        return requests;
    }

    private static OcspResponderService Responder(CompositeWorld world, ModularCA.Database.ModularCADbContext db, SecurityPolicyEntity policy)
        => new(db, world.W.World.Keystore, NullLogger<OcspResponderService>.Instance, new StubSecurityPolicyService(policy), world.W.Signer);

    /// <summary>Issues a P-256 leaf under the issuing CA and marks it revoked in the database when asked.</summary>
    private static async Task<X509Certificate> LeafAsync(CompositeWorld world, string name, bool revoked = false)
    {
        var (leaf, _) = await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(CompositeLane.EcdsaP256), name)));
        if (revoked)
        {
            world.W.Db.ChangeTracker.Clear();
            var serial = CertificateUtil.FormatSerialNumber(leaf.SerialNumber);
            var row = world.W.Db.Certificates.Single(c => c.SerialNumber == serial);
            row.Revoked = true;
            row.RevocationReason = "KeyCompromise";
            row.RevocationDate = DateTime.UtcNow;
            world.W.Db.SaveChanges();
        }
        return leaf;
    }

    /// <summary>Asks the responder about a good and a revoked leaf of the issuing CA and returns each basic response.</summary>
    private static async Task<List<BasicOcspResp>> AskAsync(CompositeWorld world, SecurityPolicyEntity policy)
    {
        var caCert = world.IssuingCertificate;
        var good = await LeafAsync(world, "good.example.test");
        var revoked = await LeafAsync(world, "revoked.example.test", revoked: true);

        using var db = world.W.World.OpenDb();
        var responder = Responder(world, db, policy);
        var answers = new List<BasicOcspResp>();
        foreach (var (leaf, expectRevoked) in new[] { (good, false), (revoked, true) })
        {
            var der = await responder.ProcessOcspRequestAsync(RequestFor(caCert, leaf).Generate().GetEncoded(), world.Issuing.Label, new OcspProcessingResult());
            var response = new OcspResp(der);
            Assert.Equal(OcspRespStatus.Successful, response.Status);
            var basic = (BasicOcspResp)response.GetResponseObject();
            var status = Assert.Single(basic.Responses).GetCertStatus();
            Assert.True(expectRevoked ? status is RevokedStatus : status == null, $"{leaf.SubjectDN}: {status}");
            answers.Add(basic);
        }
        return answers;
    }

    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task The_delegated_responder_of_a_composite_ca_answers_good_and_revoked(string algorithm)
    {
        var world = await WorldAsync(algorithm);
        var caCert = world.IssuingCertificate;
        var responderCert = world.CertificateOf(world.Reload(world.Issuing).OcspResponderCertificateId);
        var responderKey = Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(responderCert));

        // The readiness check accepts the responder certificate under the composite CA key, and under no other.
        Assert.Null(OcspResponderRules.IssuerProblem(responderCert, caCert));
        Assert.Null(OcspResponderRules.Problem(responderCert, requireNoCheck: false, DateTime.UtcNow));
        Assert.NotNull(OcspResponderRules.IssuerProblem(responderCert, world.RootCertificate));
        using (var db = world.W.World.OpenDb())
        {
            var states = await new OcspResponderReadiness(db, new StubSecurityPolicyService(), new OcspServed()).AssessAsync();
            foreach (var ca in new[] { world.Root, world.Issuing })
            {
                Assert.Equal("delegated", states[ca.Id].Mode);
                Assert.Null(states[ca.Id].Problem);
            }
        }

        foreach (var basic in await AskAsync(world, new SecurityPolicyEntity()))
        {
            Pq.AssertIdentifier(Pq.MlDsa65, basic.SignatureAlgorithm);
            Assert.True(basic.Verify(responderKey));
            Assert.True(SignatureVerification.VerifyRaw(basic.SignatureAlgorithm, responderKey, basic.GetTbsResponseData(), basic.GetSignature()));
            var included = Assert.Single(basic.GetCerts(), c => c.GetBasicConstraints() < 0);
            Assert.Equal(responderCert, included);
            CompositeLane.AssertSignedWith(algorithm, included);
            SignatureVerification.VerifyCertificate(included, KeyCodec.PublicKeyOf(caCert));
            Assert.Contains(basic.GetCerts(), c => c.Equals(caCert));
        }
    }

    /// <summary>
    /// A composite CA with no delegated responder, under a security policy that allows the CA key
    /// to sign OCSP responses itself. BouncyCastle cannot check such a response, so the test
    /// verifies the signature over the <c>tbsResponseData</c> bytes with the product's helper.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task The_composite_ca_key_answers_directly_when_the_policy_allows_it(string algorithm)
    {
        var world = await WorldAsync(algorithm);
        var caCert = world.IssuingCertificate;
        var caKey = Assert.IsType<CompositeMlDsaPublicKey>(KeyCodec.PublicKeyOf(caCert));
        world.W.Db.ChangeTracker.Clear();
        world.W.Db.CertificateAuthorities.Single(c => c.Id == world.Issuing.Id).OcspResponderCertificateId = null;
        world.W.Db.SaveChanges();

        foreach (var basic in await AskAsync(world, new SecurityPolicyEntity { AllowCaDirectSigning = true }))
        {
            CompositeLane.AssertIdentifier(algorithm, basic.SignatureAlgorithm);
            var tbs = basic.GetTbsResponseData();
            var signature = basic.GetSignature();
            Assert.True(signature.Length > CompositeLane.Algorithm(algorithm).MlDsaSignatureLength);
            Assert.True(SignatureVerification.VerifyRaw(basic.SignatureAlgorithm, caKey, tbs, signature));

            // The responder id is the SHA-1 hash of the composite key, as the CertID's issuer key hash is.
            var responderId = basic.ResponderId.ToAsn1Object();
            Assert.Equal(System.Security.Cryptography.SHA1.HashData(caCert.CertificateStructure.SubjectPublicKeyInfo.PublicKey.GetBytes()), responderId.GetKeyHash());
            Assert.Equal(caCert, Assert.Single(basic.GetCerts()));

            // Either half changed, or the signed bytes changed, and it does not verify; nor under another key.
            var mlDsaLength = CompositeLane.Algorithm(algorithm).MlDsaSignatureLength;
            Assert.False(SignatureVerification.VerifyRaw(basic.SignatureAlgorithm, caKey, tbs, CompositeLane.WithBitFlipped(signature, 0)));
            Assert.False(SignatureVerification.VerifyRaw(basic.SignatureAlgorithm, caKey, tbs, CompositeLane.WithBitFlipped(signature, signature.Length - 1)));
            Assert.False(SignatureVerification.VerifyRaw(basic.SignatureAlgorithm, caKey, tbs, CompositeLane.WithBitFlipped(signature, mlDsaLength + 3)));
            Assert.False(SignatureVerification.VerifyRaw(basic.SignatureAlgorithm, caKey, CompositeLane.WithBitFlipped(tbs, tbs.Length - 1), signature));
            Assert.False(SignatureVerification.VerifyRaw(basic.SignatureAlgorithm, KeyCodec.PublicKeyOf(world.RootCertificate), tbs, signature));
            Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(basic.SignatureAlgorithm, CompositeLane.Keys(Pq.MlDsa65).Public, tbs, signature));
        }
    }

    /// <summary>
    /// A relying party that signs its OCSP requests with a composite certificate: under a policy
    /// that requires signed requests the responder verifies both halves of the request's
    /// signature and answers; a request with either half changed is refused as unauthorized.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task The_responder_verifies_a_request_signed_with_a_composite_certificate(string algorithm)
    {
        var world = await WorldAsync(algorithm);
        var caCert = world.IssuingCertificate;
        var good = await LeafAsync(world, "good.example.test");
        var requesterKeys = CompositeLane.Keys(algorithm);
        var (requester, _) = await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(requesterKeys, "relying-party-01.example.test")));
        CompositeLane.AssertSubjectKey(algorithm, requester);

        var requests = RequestFor(caCert, good);
        requests.SetRequestorName(requester.SubjectDN);
        var signedRequest = requests.Generate(CompositeLane.SignatureFactory(requesterKeys.Private), [requester]);
        CompositeLane.AssertIdentifier(algorithm, signedRequest.SignatureAlgorithm);
        Assert.True(SignatureVerification.VerifyOcspRequest(signedRequest, requesterKeys.Public));
        var signed = signedRequest.GetEncoded();
        var unsigned = RequestFor(caCert, good).Generate().GetEncoded();

        // The signature is the last BIT STRING before the certificates; find it to change each half.
        var signatureBytes = signedRequest.GetSignature();
        var signatureStart = signed.AsSpan().IndexOf(signatureBytes);
        Assert.True(signatureStart > 0);
        var mlDsaHalfChanged = CompositeLane.WithBitFlipped(signed, signatureStart);
        var classicalHalfChanged = CompositeLane.WithBitFlipped(signed, signatureStart + signatureBytes.Length - 1);

        using var db = world.W.World.OpenDb();
        var responder = Responder(world, db, new SecurityPolicyEntity { RequireSignedRequests = true });
        async Task<OcspResp> Ask(byte[] request) => new(await responder.ProcessOcspRequestAsync(request, world.Issuing.Label, new OcspProcessingResult()));

        Assert.Equal(OcspRespStatus.SigRequired, (await Ask(unsigned)).Status);
        var answered = await Ask(signed);
        Assert.Equal(OcspRespStatus.Successful, answered.Status);
        Assert.Null(Assert.Single(((BasicOcspResp)answered.GetResponseObject()).Responses).GetCertStatus());
        Assert.Equal(OcspRespStatus.Unauthorized, (await Ask(mlDsaHalfChanged)).Status);
        Assert.Equal(OcspRespStatus.Unauthorized, (await Ask(classicalHalfChanged)).Status);
        Assert.True(signed.Length <= OcspRequestLimits.MaxPostBytes);
    }

    /// <summary>
    /// A request that names a composite algorithm with NULL parameters, or that is signed with a
    /// composite algorithm and presented with a key that is not composite, is not verified.
    /// </summary>
    [Fact]
    public async Task A_composite_request_signature_with_parameters_or_under_another_key_is_refused()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var world = await WorldAsync(algorithm);
        var good = await LeafAsync(world, "good.example.test");
        var keys = CompositeLane.Keys(algorithm);
        var requestor = new Org.BouncyCastle.Asn1.X509.X509Name("CN=relying-party-02.example.test");
        var generator = RequestFor(world.IssuingCertificate, good);
        generator.SetRequestorName(requestor);
        var signedRequest = generator.Generate(CompositeLane.SignatureFactory(keys.Private), null);
        var tbs = signedRequest.GetTbsRequest();
        var signature = signedRequest.GetSignature();

        Assert.True(SignatureVerification.VerifyOcspRequest(signedRequest, keys.Public));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyOcspRequest(signedRequest, CompositeLane.Keys(Pq.MlDsa65).Public));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyOcspRequest(signedRequest, CompositeLane.Keys(CompositeLane.MlDsa65Ed25519).Public));
        Assert.False(SignatureVerification.VerifyOcspRequest(signedRequest, CompositeLane.Keys(algorithm).Public));

        var withNull = new Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier(new DerObjectIdentifier(CompositeLane.Algorithm(algorithm).Oid), DerNull.Instance);
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw(withNull, keys.Public, tbs, signature));
        var rebuilt = new OcspReq(new OcspRequest(TbsRequest.GetInstance(Asn1Object.FromByteArray(tbs)), new Signature(withNull, new DerBitString(signature))));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyOcspRequest(rebuilt, keys.Public));

        // A classical request is verified as BouncyCastle verifies it.
        var classical = CompositeLane.Keys(CompositeLane.EcdsaP256);
        generator = RequestFor(world.IssuingCertificate, good);
        generator.SetRequestorName(requestor);
        var classicalRequest = generator.Generate("SHA256withECDSA", classical.Private, null);
        Assert.True(SignatureVerification.VerifyOcspRequest(classicalRequest, classical.Public));
        Assert.False(SignatureVerification.VerifyOcspRequest(classicalRequest, CompositeLane.Keys(CompositeLane.EcdsaP256).Public));
    }
}
