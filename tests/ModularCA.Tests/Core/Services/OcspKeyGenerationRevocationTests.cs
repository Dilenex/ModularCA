using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// After a re-key the OCSP responder answers for each key generation of the CA. Whether it
/// refuses because the CA is revoked is a question about the generation the request names: that
/// generation's head certificate, not the CA's current certificate, which is the other key's.
/// </summary>
public sealed class OcspKeyGenerationRevocationTests
{
    /// <summary>The response status and, when successful, the one certificate status, for <paramref name="serial"/> asked under <paramref name="issuer"/>.</summary>
    private static async Task<(int Status, object? CertStatus)> AskAsync(RekeyWorld world, X509Certificate issuer, BigInteger serial)
    {
        using var db = world.W.World.OpenDb();
        var responder = new OcspResponderService(db, world.W.World.Keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), world.W.Signer);
        var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
        requests.AddRequest(new CertificateID(CertificateID.HashSha1, issuer, serial));
#pragma warning restore CS0618
        var response = new OcspResp(await responder.ProcessOcspRequestAsync(requests.Generate().GetEncoded(), null, new OcspProcessingResult()));
        return response.Status == OcspRespStatus.Successful
            ? (response.Status, Assert.Single(((BasicOcspResp)response.GetResponseObject()).Responses).GetCertStatus())
            : (response.Status, null);
    }

    private static void SetRevoked(RekeyWorld world, Guid certificateId, bool revoked)
    {
        using var db = world.W.World.OpenDb();
        var row = db.Certificates.Single(c => c.CertificateId == certificateId);
        row.Revoked = revoked;
        row.RevocationReason = revoked ? "KeyCompromise" : null;
        row.RevocationDate = revoked ? DateTime.UtcNow : null;
        db.SaveChanges();
    }

    [Fact]
    public async Task The_revocation_checked_is_that_of_the_key_generation_the_request_names()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var issuing = world.Issuing;
        var oldHead = issuing.CertificateId!.Value;
        var oldCertificate = world.Certificate(oldHead);
        var (_, oldLeaf) = await world.LeafAsync(issuing, "before-rekey");
        var staged = await world.StageAsync(issuing);
        var newHead = staged.Head.CertificateId;
        var newCertificate = staged.Certificate;
        Assert.Empty((await world.Rekey().ActivateAsync(issuing.Id, "tester")).Incomplete);
        var (_, newLeaf) = await world.LeafAsync(issuing, "after-rekey");

        // The current certificate (the new key's) revoked: the earlier key still answers for its own leaf.
        SetRevoked(world, newHead, true);
        Assert.Equal((OcspRespStatus.Successful, (object?)null), await AskAsync(world, oldCertificate, oldLeaf.SerialNumber));
        Assert.Equal(OcspRespStatus.TryLater, (await AskAsync(world, newCertificate, newLeaf.SerialNumber)).Status);

        // The earlier key's head revoked: that key no longer answers, and the current key does.
        SetRevoked(world, newHead, false);
        SetRevoked(world, oldHead, true);
        Assert.Equal(OcspRespStatus.TryLater, (await AskAsync(world, oldCertificate, oldLeaf.SerialNumber)).Status);
        Assert.Equal((OcspRespStatus.Successful, (object?)null), await AskAsync(world, newCertificate, newLeaf.SerialNumber));
    }
}
