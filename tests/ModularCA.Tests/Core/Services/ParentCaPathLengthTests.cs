using Xunit;
using ModularCA.Core.Services;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// A CA is created only under a parent whose certificate permits a sub-CA. An intermediate this
/// product creates carries path length 0. The signer always refused the certificate of a CA
/// under one, but as a signing refusal, after a key had been generated; the creation service
/// refuses first, with the reason, and an executed ceremony reaches the same check.
/// </summary>
public sealed class ParentCaPathLengthTests
{
    [Fact]
    public async Task A_root_may_sign_a_ca_and_an_intermediate_may_not()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.Creation.CreateRootAsync("Depth Root", "Acme", null, null, null, "US", "ECDSA", 384, 5, null, w.SpaceId);
        var rootRow = w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId);
        var issuing = await w.Creation.CreateIntermediateAsync(
            root, rootRow, "Depth Issuing", "Acme", null, null, null, "US", "ECDSA", 384, 2, null, w.SpaceId);
        var issuingRow = w.Db.Certificates.Single(c => c.CertificateId == issuing.CertificateId);

        Assert.True(CaCreationService.MaySignSubordinateCa(CertificateUtil.ParseFromPem(rootRow.Pem)));
        Assert.False(CaCreationService.MaySignSubordinateCa(CertificateUtil.ParseFromPem(issuingRow.Pem)));
    }

    [Fact]
    public async Task Creating_a_ca_under_an_intermediate_is_refused_and_creates_nothing()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.Creation.CreateRootAsync("Deep Root", "Acme", null, null, null, "US", "ECDSA", 384, 5, null, w.SpaceId);
        var issuing = await w.Creation.CreateIntermediateAsync(
            root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
            "Deep Issuing", "Acme", null, null, null, "US", "ECDSA", 384, 2, null, w.SpaceId);

        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Creation.CreateIntermediateAsync(
            issuing, w.Db.Certificates.Single(c => c.CertificateId == issuing.CertificateId),
            "Deep Third Level", "Acme", null, null, null, "US", "ECDSA", 384, 1, null, w.SpaceId));

        Assert.Equal(ErrorCodes.ParentCaCannotSignCa, refused.Code);
        Assert.Contains("cannot sign another CA", refused.Message);
        Assert.Contains("Deep Issuing", refused.Message);
        Assert.DoesNotContain(w.Db.CertificateAuthorities.Select(c => c.Name).ToList(), name => name == "Deep Third Level");
    }
}
