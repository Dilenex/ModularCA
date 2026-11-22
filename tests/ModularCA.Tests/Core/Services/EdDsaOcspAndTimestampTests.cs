using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.Tsp;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The OCSP responder and the timestamp authority of a CA whose key is Ed25519 or Ed448, over
/// the CA as <see cref="CaCreationService"/> makes it: the delegated responder and the TSA carry
/// the CA's curve, and the response and the token they sign verify with BouncyCastle.
/// </summary>
public sealed class EdDsaOcspAndTimestampTests
{
    // These tests are of a CA that has an Ed448 key. From 0.4.6 no new one is made, so each is
    // made here as it could be up to 0.4.5.
    private readonly bool _madeBefore046 = MadeBefore046();
    private static bool MadeBefore046() { ModularCA.Shared.Utils.CaKeyPolicy.AsACaMadeBefore046(); return true; }

    public static TheoryData<string> Curves() => EdDsa.Curves();

    [Theory]
    [MemberData(nameof(Curves))]
    public async Task The_delegated_responder_of_an_eddsa_ca_answers_good_and_revoked(string curve)
    {
        var w = EdDsa.SeededWorld();
        var root = await EdDsa.RootAsync(w, curve);
        var caCert = EdDsa.CertificateOf(w, root.CertificateId);
        var good = CertificateUtil.ParseFromPem((await w.IssueLeafAsync(root, "CN=good", [])).Pem);
        var revoked = CertificateUtil.ParseFromPem((await w.IssueLeafAsync(root, "CN=revoked", [])).Pem);
        w.Db.ChangeTracker.Clear();
        var revokedSerial = CertificateUtil.FormatSerialNumber(revoked.SerialNumber);
        var row = w.Db.Certificates.Single(c => c.SerialNumber == revokedSerial);
        row.Revoked = true;
        row.RevocationReason = "KeyCompromise";
        row.RevocationDate = DateTime.UtcNow;
        w.Db.SaveChanges();

        using var db = w.World.OpenDb();
        var responder = new OcspResponderService(db, w.World.Keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), w.Signer);
        var responderCert = EdDsa.CertificateOf(w, w.Db.CertificateAuthorities.Single(c => c.Id == root.Id).OcspResponderCertificateId);

        foreach (var (leaf, expectRevoked) in new[] { (good, false), (revoked, true) })
        {
            var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
            requests.AddRequest(new CertificateID(CertificateID.HashSha1, caCert, leaf.SerialNumber));
#pragma warning restore CS0618
            var response = new OcspResp(await responder.ProcessOcspRequestAsync(requests.Generate().GetEncoded(), root.Label, new OcspProcessingResult()));

            Assert.Equal(OcspRespStatus.Successful, response.Status);
            var basic = (BasicOcspResp)response.GetResponseObject();
            var status = Assert.Single(basic.Responses).GetCertStatus();
            Assert.True(expectRevoked ? status is RevokedStatus : status == null, $"{leaf.SubjectDN}: {status}");

            // Signed by the delegated responder, with the curve's own algorithm, and the
            // responder's certificate rides in the response and chains to the CA.
            Assert.Equal(EdDsa.Oid(curve), basic.SignatureAlgorithm.Algorithm.Id);
            Assert.True(basic.Verify(responderCert.GetPublicKey()));
            var included = Assert.Single(basic.GetCerts(), c => c.GetBasicConstraints() < 0);
            Assert.Equal(responderCert, included);
            included.Verify(caCert.GetPublicKey());
        }
    }

    private static (TimeStampRequest Request, byte[] Imprint) Sha256Request()
    {
        var reqGen = new TimeStampRequestGenerator();
        reqGen.SetCertReq(true);
        var imprint = new byte[32];
        Random.Shared.NextBytes(imprint);
        return (reqGen.Generate(TspAlgorithms.Sha256, imprint, BigInteger.ValueOf(4242)), imprint);
    }

    /// <summary>
    /// The TSA certificate a CA issues itself at creation carries id-kp-timeStamping alone in a
    /// critical extension (RFC 3161 section 2.3), whatever the CA's key. It was written
    /// non-critical, and the token generator refused it, so the TSA of every CA created at run
    /// time answered "Internal TSA error".
    /// </summary>
    [Theory]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    [InlineData("ECDSA")]
    public async Task The_tsa_certificate_of_a_created_ca_has_a_critical_time_stamping_usage(string algorithm)
    {
        var w = EdDsa.SeededWorld();
        var root = await EdDsa.RootAsync(w, algorithm);
        var tsaCert = EdDsa.CertificateOf(w, w.Db.CertificateAuthorities.Single(c => c.Id == root.Id).TsaCertificateId);

        Assert.Contains(Org.BouncyCastle.Asn1.X509.X509Extensions.ExtendedKeyUsage.Id, tsaCert.GetCriticalExtensionOids());
        Assert.Equal(["1.3.6.1.5.5.7.3.8"], tsaCert.GetExtendedKeyUsage().Select(o => o.Id));
        // The OCSP responder's usage stays as the signing profile says: not critical.
        var ocspCert = EdDsa.CertificateOf(w, w.Db.CertificateAuthorities.Single(c => c.Id == root.Id).OcspResponderCertificateId);
        Assert.DoesNotContain(Org.BouncyCastle.Asn1.X509.X509Extensions.ExtendedKeyUsage.Id, ocspCert.GetCriticalExtensionOids());
    }

    /// <summary>
    /// The timestamp authority of an Ed25519 CA, and of an ECDSA CA beside it, signs a token that
    /// validates under the TSA certificate. An Ed25519 SignerInfo uses SHA-512, the digest RFC
    /// 8419 section 3.1 names for the curve.
    /// </summary>
    [Theory]
    [InlineData("Ed25519")]
    [InlineData("ECDSA")]
    public async Task The_timestamp_authority_of_a_created_ca_signs_a_token_that_validates(string algorithm)
    {
        var w = EdDsa.SeededWorld();
        var root = await EdDsa.RootAsync(w, algorithm);
        var tsaCert = EdDsa.CertificateOf(w, w.Db.CertificateAuthorities.Single(c => c.Id == root.Id).TsaCertificateId);
        var log = new Errors();
        var service = new TimestampService(w.Db, log, w.Signer, new SystemConfig());
        var (request, imprint) = Sha256Request();

        var response = new TimeStampResponse(await service.ProcessTimestampRequestAsync(request.GetEncoded(), root.Label));

        Assert.True(response.Status == 0, $"refused: {response.GetStatusString()} {string.Join(" | ", log.Lines)}");
        response.Validate(request);
        var token = response.TimeStampToken;
        Assert.NotNull(token);
        token.Validate(tsaCert);
        Assert.Equal(imprint, token.TimeStampInfo.GetMessageImprintDigest());

        if (algorithm == "Ed25519")
        {
            var signerInfo = token.ToCmsSignedData().GetSignerInfos().GetSigners().Single();
            Assert.Equal(EdDsa.Ed25519Oid, signerInfo.SignatureAlgorithm.Algorithm.Id);
            Assert.Equal(NistObjectIdentifiers.IdSha512.Id, signerInfo.DigestAlgorithmID.Algorithm.Id);
        }
    }

    /// <summary>Keeps what the service logs as an error, so a refusal's cause is in the failure message.</summary>
    internal sealed class Errors : Microsoft.Extensions.Logging.ILogger<TimestampService>
    {
        public List<string> Lines { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel >= Microsoft.Extensions.Logging.LogLevel.Error)
                Lines.Add($"{formatter(state, exception)}: {exception}");
        }
    }
}
