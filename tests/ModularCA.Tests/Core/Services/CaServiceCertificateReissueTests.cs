using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The ordinary reissue refuses a certificate a CA names as its OCSP responder, TSA or CMP signer
/// (<see cref="ErrorCodes.CaServiceCertificateReissue"/>), by certificate id, serial or request
/// id and in a dry run, before anything is issued or revoked: it would revoke the certificate and
/// leave the CA pointing at it. The CA's page reissues it instead.
/// </summary>
public sealed class CaServiceCertificateReissueTests
{
    [Fact]
    public async Task A_cas_ocsp_responder_is_refused_by_id_serial_and_request_and_nothing_changes()
    {
        var (w, ca) = await RootAsync();
        var responderId = ca.OcspResponderCertificateId
            ?? throw new InvalidOperationException("the test CA was created without an OCSP responder");
        var responder = await w.Db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == responderId);
        var requestId = (await w.Db.CertificateRequests.AsNoTracking().FirstAsync(r => r.IssuedCertificateId == responderId)).Id;
        var before = await w.Db.Certificates.AsNoTracking().CountAsync();

        foreach (var attempt in new Func<Task>[]
        {
            () => w.Issuance.ReissueCertificateAsync(responderId, null, null, null, null),
            () => w.Issuance.ReissueCertificateAsync(null, responder.SerialNumber, null, null, null),
            () => w.Issuance.ReissueCertificateAsync(null, null, requestId, null, null),
            () => w.Issuance.ReissueAsync(responderId, new ReissueOptions { DryRun = true }),
            () => w.Issuance.ReissueAsync(responderId, new ReissueOptions()),
        })
        {
            var ex = await Assert.ThrowsAsync<ResourceConflictException>(attempt);
            Assert.Equal(ErrorCodes.CaServiceCertificateReissue, ex.Code);
            Assert.Contains("OCSP responder", ex.Message);
            Assert.Contains(ca.Name, ex.Message);
            Assert.Contains("Services tab", ex.Remediation!);
        }

        var after = await w.Db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == responderId);
        Assert.False(after.Revoked);
        Assert.False(after.IsReissued);
        Assert.Equal(before, await w.Db.Certificates.AsNoTracking().CountAsync());
        Assert.Equal(responderId, (await w.Db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == ca.Id)).OcspResponderCertificateId);
    }

    [Fact]
    public async Task Each_role_is_named_and_an_ordinary_leaf_is_not_one()
    {
        var (w, ca) = await RootAsync();
        await w.IssueLeafAsync(ca, "CN=leaf", ["DNS:host.acme.test"]);
        var leafId = (await w.Db.CertificateRequests.AsNoTracking().SingleAsync(r => r.CertProfileId == w.LeafProfileId)).IssuedCertificateId!.Value;

        Assert.Null(await CaServiceCertificates.UseOfAsync(w.Db, leafId));

        await PointAsync(w, ca.Id, c => c.TsaCertificateId = leafId);
        var tsa = await CaServiceCertificates.UseOfAsync(w.Db, leafId);
        Assert.Equal(("tsa", ca.Id, true), (tsa!.Role, tsa.CaId, tsa.CurrentKey));

        await PointAsync(w, ca.Id, c => { c.TsaCertificateId = null; c.CmpSigningCertificateId = leafId; });
        Assert.Equal("cmpSigner", (await CaServiceCertificates.UseOfAsync(w.Db, leafId))!.Role);

        var ex = await Assert.ThrowsAsync<ResourceConflictException>(() => w.Issuance.ReissueCertificateAsync(leafId, null, null, null, null));
        Assert.Equal(ErrorCodes.CaServiceCertificateReissue, ex.Code);
        Assert.Contains("CMP signer", ex.Message);
        Assert.False((await w.Db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == leafId)).Revoked);
    }

    [Fact]
    public async Task A_replaced_key_that_still_answers_names_its_certificate_and_a_retired_or_deleted_one_does_not()
    {
        var (w, ca) = await RootAsync();
        await w.IssueLeafAsync(ca, "CN=old responder", ["DNS:old.acme.test"]);
        var oldId = (await w.Db.CertificateRequests.AsNoTracking().SingleAsync(r => r.CertProfileId == w.LeafProfileId)).IssuedCertificateId!.Value;
        var generation = new CaKeyGenerationEntity
        {
            CertificateAuthorityId = ca.Id, Generation = 7, KeyId = new string('a', 64), KeyAlgorithm = "RSA 3072",
            State = CaKeyGenerationEntity.StateRevocationOnly, HeadCertificateId = ca.CertificateId!.Value, OcspResponderCertificateId = oldId,
        };
        w.Db.CaKeyGenerations.Add(generation);
        await w.Db.SaveChangesAsync();

        var use = await CaServiceCertificates.UseOfAsync(w.Db, oldId);
        Assert.Equal(("ocspResponder", false, (int?)7), (use!.Role, use.CurrentKey, use.Generation));
        var ex = await Assert.ThrowsAsync<ResourceConflictException>(() => w.Issuance.ReissueCertificateAsync(oldId, null, null, null, null));
        Assert.Contains("key generation 7", ex.Message);
        Assert.Contains("Keys & Renewal", ex.Remediation!);

        generation.State = CaKeyGenerationEntity.StateRetired;
        await w.Db.SaveChangesAsync();
        Assert.Null(await CaServiceCertificates.UseOfAsync(w.Db, oldId));

        var responderId = ca.OcspResponderCertificateId!.Value;
        await PointAsync(w, ca.Id, c => c.IsDeleted = true);
        Assert.Null(await CaServiceCertificates.UseOfAsync(w.Db, responderId));
    }

    /// <summary>
    /// A disabled CA keeps answering OCSP while OCSP is on for the instance and for it, so its
    /// OCSP responder is still reissued, the one certificate a CA that is not issuing signs; its
    /// timestamp signer is not.
    /// </summary>
    [Fact]
    public async Task A_disabled_cas_ocsp_responder_is_reissued_and_nothing_else()
    {
        var (w, ca) = await RootAsync();
        CaServiceCascadeTests.InstanceOcsp(w.Db, true);
        var responderId = ca.OcspResponderCertificateId;
        await PointAsync(w, ca.Id, c => c.IsEnabled = false);

        var refusal = await Assert.ThrowsAnyAsync<Exception>(() => w.Creation.ReissueInfrastructureCertsAsync(ca.Id, reissueOcsp: true, reissueTsa: true));
        Assert.Contains("not issuing", refusal.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(responderId, (await w.Db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == ca.Id)).OcspResponderCertificateId);

        var result = await w.Creation.ReissueInfrastructureCertsAsync(ca.Id, reissueOcsp: true, reissueTsa: false);

        Assert.Contains(ModularCA.Core.Services.CaServiceRule.OwnOcspResponderException, result.OutOfServiceException);
        Assert.NotEqual(responderId, (await w.Db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == ca.Id)).OcspResponderCertificateId);
    }

    private static async Task<(NameConstraintIssuanceTests.IssuanceWorld World, CertificateAuthorityEntity Ca)> RootAsync()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var created = await w.CreateRootAsync("Service Root", null, null);
        var ca = await w.Db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == created.Id);
        return (w, ca);
    }

    private static async Task PointAsync(NameConstraintIssuanceTests.IssuanceWorld w, Guid caId, Action<CertificateAuthorityEntity> change)
    {
        var ca = await w.Db.CertificateAuthorities.IgnoreQueryFilters().SingleAsync(c => c.Id == caId);
        change(ca);
        await w.Db.SaveChangesAsync();
    }
}
