using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Issuance itself refuses a request the system did not flag under a profile it keeps for its own
/// certificates, whatever path wrote the row: the gates in front of each path are the first line,
/// this is the backstop. A flagged request under the same profile, as a CA's own service
/// certificate is made, is issued; an ordinary leaf is unaffected. The rule reads a profile's
/// extended key usages through the same catalog issuance does, aliases included.
/// </summary>
public sealed class ServiceProfileIssuanceBackstopTests
{
    private const string OcspSigning = "1.3.6.1.5.5.7.3.9";
    private const string TimeStamping = "1.3.6.1.5.5.7.3.8";

    private static CsrService Requests(NameConstraintIssuanceTests.IssuanceWorld w)
        => new(w.Db, new HeldKeyService(w.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService()));

    [Fact]
    public async Task Issuance_issues_a_service_profile_only_for_a_request_the_system_flagged()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        // Creating the CA issues its OCSP responder and TSA certificates, flagged, under the seeded profiles.
        var ca = await w.CreateRootAsync("Backstop Root", null, null);
        Assert.NotNull(ca.OcspResponderCertificateId);
        Assert.NotNull(ca.TsaCertificateId);
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).Id;
        var byName = w.Db.CertProfiles.Single(p => p.Name == SystemCertProfiles.OcspResponder).Id;
        var byKind = new CertProfileEntity
        {
            Name = "Lab TSA", KeyUsages = "[\"Digital Signature\"]", ExtendedKeyUsages = $"[\"{TimeStamping}\"]",
            AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]", ValidityPeriodMax = "P1Y",
        };
        w.Db.CertProfiles.Add(byKind);
        await w.Db.SaveChangesAsync();

        foreach (var profile in new[] { byName, byKind.Id })
        {
            var (unflagged, _) = await Requests(w).GenerateInfrastructureCsrAsync("CN=not.a.service.example.test", "ECDSA", 256, profile, signing, isInfrastructure: false);
            var certificates = await w.Db.Certificates.CountAsync();

            var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Issuance.IssueCertificateAsync(unflagged, null, DateTime.UtcNow.AddDays(30)));

            Assert.Equal(ErrorCodes.InfrastructureProfileAsDefault, refused.Code);
            Assert.Contains(InfrastructureCertProfiles.NotByRequest, refused.Message);
            Assert.Equal(certificates, await w.Db.Certificates.CountAsync());
            var row = await w.Db.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == unflagged);
            Assert.Null(row.IssuedCertificateId);

        }

        // A flagged request under the time-stamping profile is issued. (The OCSP responder's own
        // flagged issuance is the CA creation above: the signer signs an OCSP-signing certificate
        // only for a delegated key it generated itself.)
        var (flagged, _) = await Requests(w).GenerateInfrastructureCsrAsync("CN=Backstop Root TSA", "ECDSA", 256, byKind.Id, signing);
        await w.Issuance.IssueCertificateAsync(flagged, null, DateTime.UtcNow.AddDays(30));
        Assert.NotNull((await w.Db.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == flagged)).IssuedCertificateId);

        await w.IssueLeafAsync(ca, "CN=leaf.backstop.example.test", []);
    }

    [Fact]
    public async Task A_certificate_whose_profile_became_a_service_profile_is_not_reissued_and_its_predecessor_stays()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var ca = await w.CreateRootAsync("Reissue Root", null, null);
        var later = new CertProfileEntity
        {
            Name = "Later Responder", KeyUsages = "[\"Digital Signature\"]", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.2\"]",
            AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]", ValidityPeriodMax = "P1Y",
        };
        w.Db.CertProfiles.Add(later);
        await w.Db.SaveChangesAsync();
        await w.IssueLeafAsync(ca, "CN=later.example.test", []);
        var request = await w.Db.CertificateRequests.SingleAsync(r => r.Subject == "CN=later.example.test");
        var certificateId = request.IssuedCertificateId!.Value;
        request.CertProfileId = later.Id;
        (await w.Db.Certificates.SingleAsync(c => c.CertificateId == certificateId)).CertProfileId = later.Id;
        later.ExtendedKeyUsages = $"[\"{OcspSigning}\"]";
        await w.Db.SaveChangesAsync();
        var certificates = await w.Db.Certificates.CountAsync();

        var dryRun = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Issuance.ReissueAsync(certificateId, new ReissueOptions { DryRun = true }));
        var reissue = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Issuance.ReissueCertificateAsync(certificateId, null, null, null, null));

        Assert.Equal(ErrorCodes.InfrastructureProfileAsDefault, dryRun.Code);
        Assert.Equal(ErrorCodes.InfrastructureProfileAsDefault, reissue.Code);
        Assert.Equal(certificates, await w.Db.Certificates.CountAsync());
        var predecessor = await w.Db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == certificateId);
        Assert.False(predecessor.Revoked);
        Assert.False(predecessor.IsReissued);
    }

    /// <summary>
    /// Issuance resolves a profile's extended key usages through the usage catalog, so a catalog
    /// row that gives OCSP signing's OID another name puts OCSP signing in the certificate of a
    /// profile that lists that name. The rule reads the same catalog: such a profile is kept for
    /// the system's own certificates once the row names it so, and suits a CA's OCSP responder.
    /// </summary>
    [Fact]
    public async Task A_catalog_alias_of_ocsp_signing_counts_as_ocsp_signing_as_it_does_at_issuance()
    {
        using var db = InMemoryDbContextFactory.Create();
        var profile = new CertProfileEntity { Name = "Responder by alias", KeyUsages = "[\"Digital Signature\"]", ExtendedKeyUsages = "[\"Responder Signing\"]" };
        db.CertProfiles.Add(profile);
        await db.SaveChangesAsync();

        Assert.Null(await InfrastructureCertProfiles.WhyInfrastructureAsync(db, profile));
        Assert.NotNull(InfrastructureCertProfiles.WhyUnsuitable(profile, InfrastructureCertProfiles.OcspResponder, null, db));

        db.OIDOptions.Add(new OIDOptionEntity { OID = OcspSigning, FriendlyName = "Responder Signing", KeyUsage = "Extended" });
        await db.SaveChangesAsync();

        var why = await InfrastructureCertProfiles.WhyInfrastructureAsync(db, profile);
        Assert.NotNull(why);
        Assert.Contains("OCSP signing", why);
        Assert.Null(InfrastructureCertProfiles.WhyUnsuitable(profile, InfrastructureCertProfiles.OcspResponder, null, db));
        Assert.Contains(profile.Id, await InfrastructureCertProfiles.InfrastructureIdsAsync(db, [profile]));
        Assert.NotNull(await InfrastructureCertProfiles.RequestRefusalAsync(db, profile.Id));
    }
}
