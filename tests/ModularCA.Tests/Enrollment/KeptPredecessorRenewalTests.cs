using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// A certificate a reissue replaced while the operator kept it valid (a bulk reissue that keeps
/// predecessors, a held reissue issued with "revoke the replaced certificate" unticked) stays
/// renewable over the enrollment protocols: a device that still holds only it renews it, through
/// the real pipeline and the real issuance. One the reissue was to revoke is not renewed, even
/// while its revocation has not landed or after it failed.
/// </summary>
public sealed class KeptPredecessorRenewalTests
{
    private sealed class AlwaysMember : IEnrollmentPrincipalAuthorizer
    {
        public Task<bool> MayEnrollAsync(string username, Guid caId) => Task.FromResult(true);
    }

    /// <summary>An ECDSA root with EST and CMP enabled over the leaf profile, and the real pipeline over the real issuance.</summary>
    private static async Task<(NameConstraintIssuanceTests.IssuanceWorld W, CertificateAuthorityEntity Ca, EnrollmentPipeline Pipeline)> WorldAsync()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld(issuanceAudit: new RecordingAuditService());
        var ca = await w.CreateRootAsync("Renewal Root", null, null);
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
        foreach (var protocol in new[] { "EST", "CMP" })
        {
            var config = w.Db.CaProtocolConfigs.SingleOrDefault(p => p.CaId == ca.Id && p.Protocol == protocol);
            if (config == null)
            {
                config = new CaProtocolConfigEntity { Id = Guid.NewGuid(), CaId = ca.Id, Protocol = protocol };
                w.Db.CaProtocolConfigs.Add(config);
            }
            config.IsEnabled = true;
            config.SigningProfileId = signing.Id;
            config.CertProfileId = w.LeafProfileId;
            config.RequestProfileId = null;
            config.EstHttpAuthEnabled = true;
        }
        w.Db.SaveChanges();

        var resolver = new CaResolverService(w.Db);
        var profiles = new ProfileResolutionService(w.Db, NullLogger<ProfileResolutionService>.Instance);
        var pipeline = new EnrollmentPipeline(w.Db, resolver,
            new EnrollmentAuthorizationService(w.Db, new EnrollmentTokenService(w.Db, w.Signer), resolver, new AlwaysMember(),
                NullLogger<EnrollmentAuthorizationService>.Instance),
            new RequestProfileValidationService(w.Db, profiles), profiles,
            w.Issuance, new NoopNotificationService(), NullLogger<EnrollmentPipeline>.Instance);
        return (w, ca, pipeline);
    }

    private static Pkcs10CertificationRequest Csr(AsymmetricCipherKeyPair keys, string dnsName)
    {
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, dnsName)));
        var attributes = new DerSet(new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions.Generate())));
        return new Pkcs10CertificationRequest(
            new Asn1SignatureFactory(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public), keys.Private, new SecureRandom()),
            new X509Name($"CN={dnsName}"), keys.Public, attributes);
    }

    private static string Pem(Pkcs10CertificationRequest csr)
    {
        using var sw = new StringWriter();
        new Org.BouncyCastle.OpenSsl.PemWriter(sw).WriteObject(csr);
        return sw.ToString();
    }

    /// <summary>
    /// The kept certificate renews over each protocol: a certificate is issued, the request row
    /// links the renewal, and nothing is left open.
    /// </summary>
    [Theory]
    [InlineData("EST")]
    [InlineData("CMP")]
    public async Task A_certificate_a_reissue_replaced_but_kept_valid_renews(string protocol)
    {
        var (w, ca, pipeline) = await WorldAsync();
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        await w.IssueLeafAsync(ca, "CN=sensor-01.acme.test", ["DNS:sensor-01.acme.test"], keys: keys);
        var kept = w.Db.Certificates.Single(c => c.SubjectDN.Contains("sensor-01.acme.test"));
        kept.IsReissued = true;
        kept.KeptValidAfterReissue = true;
        w.Db.SaveChanges();
        var audited = new List<EnrollmentAuditRecord>();

        var outcome = await pipeline.SubmitAsync(new EnrollmentSubmission
        {
            Protocol = protocol,
            CaLabel = ca.Label,
            Caller = new EnrollmentCaller(Principal: "basic:sensor", AuthMethod: EnrollmentAuthMethod.HttpCredential, IsVerified: true, Username: "sensor-01.acme.test"),
            Renewal = new EnrollmentRenewal(kept.CertificateId, kept.SerialNumber),
            Request = new EnrollmentRequestMaterial
            {
                CsrPem = Pem(Csr(keys, "sensor-01.acme.test")), Subject = "CN=sensor-01.acme.test",
                SubjectAlternativeNames = ["DNS:sensor-01.acme.test"], KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            },
            Audit = record => { audited.Add(record); return Task.CompletedTask; },
        });

        var issued = Assert.IsType<EnrollmentOutcome.Issued>(outcome);
        var row = await w.Db.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == issued.RequestId);
        Assert.Equal(kept.CertificateId, row.RenewalOfCertificateId);
        Assert.NotNull(row.IssuedCertificateId);
        Assert.Equal(EnrollmentAuditEvent.Issued, Assert.Single(audited).Event);
    }

    /// <summary>
    /// A certificate a reissue replaced without the operator keeping it (its revocation as
    /// superseded still to land, or failed) is not renewed over either protocol: the request is
    /// refused as a state conflict, its row closed, and nothing is issued.
    /// </summary>
    [Theory]
    [InlineData("EST")]
    [InlineData("CMP")]
    public async Task A_certificate_a_reissue_replaced_and_was_to_revoke_is_not_renewed(string protocol)
    {
        var (w, ca, pipeline) = await WorldAsync();
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        await w.IssueLeafAsync(ca, "CN=sensor-02.acme.test", ["DNS:sensor-02.acme.test"], keys: keys);
        var replaced = w.Db.Certificates.Single(c => c.SubjectDN.Contains("sensor-02.acme.test"));
        replaced.IsReissued = true;
        w.Db.SaveChanges();
        var before = w.Db.Certificates.Count();
        var audited = new List<EnrollmentAuditRecord>();

        var outcome = await pipeline.SubmitAsync(new EnrollmentSubmission
        {
            Protocol = protocol,
            CaLabel = ca.Label,
            Caller = new EnrollmentCaller(Principal: "basic:sensor", AuthMethod: EnrollmentAuthMethod.HttpCredential, IsVerified: true, Username: "sensor-02.acme.test"),
            Renewal = new EnrollmentRenewal(replaced.CertificateId, replaced.SerialNumber),
            Request = new EnrollmentRequestMaterial
            {
                CsrPem = Pem(Csr(keys, "sensor-02.acme.test")), Subject = "CN=sensor-02.acme.test",
                SubjectAlternativeNames = ["DNS:sensor-02.acme.test"], KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            },
            Audit = record => { audited.Add(record); return Task.CompletedTask; },
        });

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(outcome);
        Assert.Equal(EnrollmentRefusalReason.StateConflict, refused.Reason);
        Assert.Equal(before, w.Db.Certificates.Count());
        var row = await w.Db.CertificateRequests.AsNoTracking().SingleAsync(r => r.RenewalOfCertificateId == replaced.CertificateId);
        Assert.Equal("Rejected", row.Status);
        Assert.Null(row.IssuedCertificateId);
        Assert.Equal(EnrollmentAuditEvent.Refused, Assert.Single(audited).Event);
    }
}
