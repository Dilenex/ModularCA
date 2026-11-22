using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Tsp;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// What an Ed448 key cannot do in this build: sign a CMS SignedData, and so a timestamp token.
/// The limit is BouncyCastle's and holds on every operating system.
/// </summary>
public sealed class EdDsaTimestampLimitTests
{
    // These tests are of a CA that has an Ed448 key. From 0.4.6 no new one is made, so each is
    // made here as it could be up to 0.4.5.
    private readonly bool _madeBefore046 = MadeBefore046();
    private static bool MadeBefore046() { ModularCA.Shared.Utils.CaKeyPolicy.AsACaMadeBefore046(); return true; }

    /// <summary>
    /// A library limit, not a platform one: BouncyCastle's CMS generator cannot compute the
    /// digest RFC 8419 requires for an Ed448 SignerInfo (SHAKE256, 512-bit output), so no
    /// timestamp token can be signed with an Ed448 key. The TSA of an Ed448 CA refuses every
    /// request, naming the reason, without asking the signer for anything.
    /// </summary>
    [Fact]
    public async Task The_timestamp_authority_of_an_ed448_ca_refuses_with_the_reason_library_limit()
    {
        var w = EdDsa.SeededWorld();
        var root = await EdDsa.RootAsync(w, "Ed448");
        var log = new EdDsaOcspAndTimestampTests.Errors();
        var service = new TimestampService(w.Db, log, w.Signer, new SystemConfig());
        var reqGen = new TimeStampRequestGenerator();
        reqGen.SetCertReq(true);
        var request = reqGen.Generate(TspAlgorithms.Sha256, new byte[32], BigInteger.ValueOf(4242));
        int SignaturesAudited()
        {
            using var db = w.World.OpenDb();
            return db.SignerAudit.Count(e => e.Purpose == "Tsa");
        }
        var before = SignaturesAudited();

        var response = new TimeStampResponse(await service.ProcessTimestampRequestAsync(request.GetEncoded(), root.Label));

        Assert.Equal(2, response.Status); // rejection
        Assert.Null(response.TimeStampToken);
        Assert.Equal(TimestampService.Ed448TokenRefusal, response.GetStatusString());
        Assert.Contains(log.Lines, line => line.Contains("Ed448", StringComparison.Ordinal));
        Assert.Equal(before, SignaturesAudited());
    }

    /// <summary>
    /// The limit itself, against the library alone: a CMS SignedData with an Ed448 signer is not
    /// generated. When a BouncyCastle upgrade makes this fail, <see cref="TimestampService.Ed448TokenRefusal"/>
    /// can go.
    /// </summary>
    [Fact]
    public void BouncyCastle_does_not_generate_cms_signed_data_with_an_ed448_signer_library_limit()
    {
        var material = TestCaMaterial.CreateCa("CN=Ed448 CMS", KeyAlgorithmPolicy.GenerateKeyPair("Ed448", ""));
        var generator = new CmsSignedDataGenerator();
        generator.AddSignerInfoGenerator(new SignerInfoGeneratorBuilder().Build(
            new Asn1SignatureFactory("Ed448", material.KeyPair.Private), material.Certificate));

        var thrown = Assert.ThrowsAny<Exception>(() => generator.Generate(new CmsProcessableByteArray("x"u8.ToArray()), true));
        Assert.Contains("Digest OID not recognised", thrown.Message);

        // Ed25519 beside it is generated and verifies.
        var ed25519 = TestCaMaterial.CreateCa("CN=Ed25519 CMS", KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", ""));
        var working = new CmsSignedDataGenerator();
        working.AddSignerInfoGenerator(new SignerInfoGeneratorBuilder().Build(
            new Asn1SignatureFactory("Ed25519", ed25519.KeyPair.Private), ed25519.Certificate));
        var signed = working.Generate(new CmsProcessableByteArray("x"u8.ToArray()), true);
        Assert.True(signed.GetSignerInfos().GetSigners().Single().Verify(ed25519.Certificate));
    }
}
