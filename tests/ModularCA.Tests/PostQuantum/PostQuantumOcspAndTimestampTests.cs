using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.Tsp;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Areas 3 and 4 of the post-quantum lane: the OCSP responder and the timestamp authority of
/// each issuing CA, over the CA as <see cref="CaCreationService"/> made it. An OCSP response is
/// signed by the delegated responder certificate and, where the security policy allows it, by
/// the CA key itself; a timestamp token is signed by the CA's timestamp authority.
/// </summary>
public sealed class PostQuantumOcspAndTimestampTests(ITestOutputHelper output)
{
    private static byte[] OcspRequestFor(X509Certificate issuer, X509Certificate leaf)
    {
        var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
        requests.AddRequest(new CertificateID(CertificateID.HashSha1, issuer, leaf.SerialNumber));
#pragma warning restore CS0618
        return requests.Generate().GetEncoded();
    }

    /// <summary>Asks the responder about a good and a revoked leaf and returns each basic response with its encoded length.</summary>
    private static async Task<List<(BasicOcspResp Basic, bool Revoked, int Length)>> AskAsync(
        PostQuantumWorld world, string algorithm, SecurityPolicyEntity policy)
    {
        var ca = world.Issuing(algorithm);
        var caCert = world.IssuingCertificate(algorithm);
        var good = await world.IssueLeafAsync(algorithm, "CN=good");
        var revoked = await world.IssueLeafAsync(algorithm, "CN=revoked", revoked: true);

        using var db = world.W.World.OpenDb();
        var responder = new OcspResponderService(db, world.W.World.Keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(policy), world.W.Signer);
        var answers = new List<(BasicOcspResp, bool, int)>();
        foreach (var (leaf, expectRevoked) in new[] { (good, false), (revoked, true) })
        {
            var der = await responder.ProcessOcspRequestAsync(OcspRequestFor(caCert, leaf), ca.Label, new OcspProcessingResult());
            var response = new OcspResp(der);
            Assert.Equal(OcspRespStatus.Successful, response.Status);
            var basic = (BasicOcspResp)response.GetResponseObject();
            var status = Assert.Single(basic.Responses).GetCertStatus();
            Assert.True(expectRevoked ? status is RevokedStatus : status == null, $"{leaf.SubjectDN}: {status}");
            answers.Add((basic, expectRevoked, der.Length));
        }
        return answers;
    }

    /// <summary>
    /// Both routes that take an OCSP request over POST accept a body of
    /// <see cref="OcspRequestLimits.MaxPostBytes"/>. They were capped at 8 kB, under which a
    /// request signed with a post-quantum certificate does not fit.
    /// </summary>
    [Theory]
    [InlineData("ModularCA.API.Controllers.v1.Public.OcspController", "Post")]
    [InlineData("ModularCA.API.Controllers.v1.Public.PublicShortUrlController", "OcspPost")]
    public void The_post_routes_accept_a_request_of_the_shared_limit(string controller, string action)
    {
        var method = ModularCA.Tests.Roles.ApiAssembly.TypeNamed(controller).GetMethod(action)!;
        var limit = method.GetCustomAttributes(inherit: false)
            .OfType<Microsoft.AspNetCore.Http.Metadata.IRequestSizeLimitMetadata>().Single();

        Assert.Equal(OcspRequestLimits.MaxPostBytes, limit.MaxRequestBodySize);
    }

    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task The_delegated_responder_answers_good_and_revoked(string algorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var caCert = world.IssuingCertificate(algorithm);
        var responderCert = world.CertificateOf(world.Reload(world.Issuing(algorithm)).OcspResponderCertificateId);

        foreach (var (basic, _, length) in await AskAsync(world, algorithm, new SecurityPolicyEntity()))
        {
            Pq.AssertIdentifier(algorithm, basic.SignatureAlgorithm);
            Assert.Equal(Pq.SignatureLength(algorithm), basic.GetSignature().Length);
            Assert.True(basic.Verify(responderCert.GetPublicKey()));
            var included = Assert.Single(basic.GetCerts(), c => c.GetBasicConstraints() < 0);
            Assert.Equal(responderCert, included);
            included.Verify(caCert.GetPublicKey());
            output.WriteLine($"Q0.4: delegated OCSP response under {algorithm}: {length} bytes");
        }
    }

    /// <summary>
    /// A disabled CA answers through its delegated responder as an enabled one does, good and
    /// revoked alike: it stops issuing, but continues responding through the protocols it has enabled.
    /// </summary>
    [Fact]
    public async Task A_disabled_cas_delegated_responder_answers_good_and_revoked()
    {
        const string algorithm = Pq.MlDsa65;
        var world = await PostQuantumWorld.CreateAsync();
        var ca = world.Issuing(algorithm);
        var caCert = world.IssuingCertificate(algorithm);
        var responderCert = world.CertificateOf(world.Reload(ca).OcspResponderCertificateId);
        var good = await world.IssueLeafAsync(algorithm, "CN=good");
        var revoked = await world.IssueLeafAsync(algorithm, "CN=revoked", revoked: true);
        world.W.Db.ChangeTracker.Clear();
        world.W.Db.CertificateAuthorities.Single(c => c.Id == ca.Id).IsEnabled = false;
        world.W.Db.SaveChanges();

        using var db = world.W.World.OpenDb();
        var responder = new OcspResponderService(db, world.W.World.Keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), world.W.Signer);
        foreach (var (leaf, expectRevoked) in new[] { (good, false), (revoked, true) })
        {
            var response = new OcspResp(await responder.ProcessOcspRequestAsync(OcspRequestFor(caCert, leaf), ca.Label, new OcspProcessingResult()));
            Assert.Equal(OcspRespStatus.Successful, response.Status);
            var basic = (BasicOcspResp)response.GetResponseObject();
            var status = Assert.Single(basic.Responses).GetCertStatus();
            Assert.True(expectRevoked ? status is RevokedStatus : status == null, $"{leaf.SubjectDN}: {status}");
            Assert.True(basic.Verify(responderCert.GetPublicKey()));
        }
    }

    /// <summary>
    /// A CA with no delegated responder, under a security policy that allows the CA key to sign
    /// OCSP responses itself: the response verifies under the CA certificate.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task The_ca_key_answers_directly_when_the_policy_allows_it(string algorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var caCert = world.IssuingCertificate(algorithm);
        world.W.Db.ChangeTracker.Clear();
        world.W.Db.CertificateAuthorities.Single(c => c.Id == world.Issuing(algorithm).Id).OcspResponderCertificateId = null;
        world.W.Db.SaveChanges();

        foreach (var (basic, _, length) in await AskAsync(world, algorithm, new SecurityPolicyEntity { AllowCaDirectSigning = true }))
        {
            Pq.AssertIdentifier(algorithm, basic.SignatureAlgorithm);
            Assert.Equal(Pq.SignatureLength(algorithm), basic.GetSignature().Length);
            Assert.True(basic.Verify(caCert.GetPublicKey()));
            output.WriteLine($"Q0.4: direct OCSP response under {algorithm}: {length} bytes");
        }
    }

    /// <summary>
    /// A relying party that signs its OCSP requests with an ML-DSA-65 certificate: the responder
    /// verifies the request's signature and answers, under a policy that requires signed requests.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task The_responder_verifies_a_request_signed_with_an_ml_dsa_65_certificate(string algorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var ca = world.Issuing(algorithm);
        var caCert = world.IssuingCertificate(algorithm);
        var good = await world.IssueLeafAsync(algorithm, "CN=good");
        var requesterKeys = Pq.Keys(Pq.MlDsa65);
        var requester = ModularCA.Shared.Utils.CertificateUtil.ParseFromPem((await world.W.IssueLeafAsync(ca, "CN=relying-party-01", [],
            keys: requesterKeys, csrSignatureAlgorithm: Pq.MlDsa65)).Pem);
        var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
        requests.AddRequest(new CertificateID(CertificateID.HashSha1, caCert, good.SerialNumber));
#pragma warning restore CS0618
        requests.SetRequestorName(requester.SubjectDN);
        var signed = requests.Generate(Pq.MlDsa65, requesterKeys.Private, [requester]).GetEncoded();
        var unsigned = OcspRequestFor(caCert, good);

        using var db = world.W.World.OpenDb();
        var responder = new OcspResponderService(db, world.W.World.Keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(new SecurityPolicyEntity { RequireSignedRequests = true }), world.W.Signer);
        var refused = new OcspResp(await responder.ProcessOcspRequestAsync(unsigned, ca.Label, new OcspProcessingResult()));
        var answered = new OcspResp(await responder.ProcessOcspRequestAsync(signed, ca.Label, new OcspProcessingResult()));

        Assert.Equal(OcspRespStatus.SigRequired, refused.Status);
        Assert.Equal(OcspRespStatus.Successful, answered.Status);
        Assert.Null(Assert.Single(((BasicOcspResp)answered.GetResponseObject()).Responses).GetCertStatus());
        Assert.True(signed.Length > 8 * 1024, "The signed request no longer exceeds the old 8 kB limit.");
        Assert.True(signed.Length <= OcspRequestLimits.MaxPostBytes);
        output.WriteLine($"Q0.4: OCSP request for one certificate: unsigned {unsigned.Length} bytes "
            + $"({Convert.ToBase64String(unsigned).Length} characters in a GET path), signed with an ML-DSA-65 certificate under {algorithm} {signed.Length} bytes");
    }

    /// <summary>
    /// The timestamp authority of the CA signs an RFC 3161 token over a SHA-256 imprint; the
    /// response matches the request and the token validates under the TSA certificate, which
    /// chains to the CA.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task The_timestamp_authority_signs_a_token_that_validates(string algorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var ca = world.Issuing(algorithm);
        var tsaCert = world.CertificateOf(world.Reload(ca).TsaCertificateId);
        Pq.AssertKeyType(algorithm, tsaCert.GetPublicKey());
        var log = new ErrorLog<TimestampService>();
        var service = new TimestampService(world.W.Db, log, world.W.Signer, new SystemConfig());
        var generator = new TimeStampRequestGenerator();
        generator.SetCertReq(true);
        var imprint = new byte[32];
        Random.Shared.NextBytes(imprint);
        var request = generator.Generate(TspAlgorithms.Sha256, imprint, BigInteger.ValueOf(4242));

        var der = await service.ProcessTimestampRequestAsync(request.GetEncoded(), ca.Label);
        var response = new TimeStampResponse(der);

        Assert.True(response.Status == 0, $"refused: {response.GetStatusString()} {log}");
        response.Validate(request);
        var token = response.TimeStampToken;
        Assert.NotNull(token);
        token.Validate(tsaCert);
        Assert.Equal(imprint, token.TimeStampInfo.GetMessageImprintDigest());
        var signerInfo = token.ToCmsSignedData().GetSignerInfos().GetSigners().Single();
        Pq.AssertIdentifier(algorithm, signerInfo.SignatureAlgorithm);
        Assert.Equal(Pq.SignatureLength(algorithm), signerInfo.GetSignature().Length);
        world.AssertChains(tsaCert, algorithm);

        // RFC 3161 §2.4.1: asked for with certReq, the TSA certificate is in the token and no
        // other; not asked for, the token carries none. It used to carry none either way.
        var carried = token.ToCmsSignedData().GetCertificates().EnumerateMatches(null).ToList();
        Assert.Equal(tsaCert.GetEncoded(), Assert.Single(carried).GetEncoded());
        generator.SetCertReq(false);
        var bare = generator.Generate(TspAlgorithms.Sha256, imprint, BigInteger.ValueOf(4243));
        var bareToken = new TimeStampResponse(await service.ProcessTimestampRequestAsync(bare.GetEncoded(), ca.Label)).TimeStampToken;
        bareToken.Validate(tsaCert);
        Assert.Empty(bareToken.ToCmsSignedData().GetCertificates().EnumerateMatches(null));
        output.WriteLine($"Q0.4: timestamp response under {algorithm}: {der.Length} bytes, SignerInfo digest {signerInfo.DigestAlgorithmID.Algorithm.Id}, "
            + $"{token.ToCmsSignedData().GetCertificates().EnumerateMatches(null).Count()} certificate(s) in the token, TSA certificate {tsaCert.GetEncoded().Length} bytes");
    }
}
