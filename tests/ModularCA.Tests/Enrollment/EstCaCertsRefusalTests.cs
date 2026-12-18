using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// EST <c>/cacerts</c> answers with the issuing CA's own chain or not at all. It used to fall back
/// to every trusted authority, every CA of the instance and every imported anchor, which told a
/// client to trust CAs that do not issue to it.
/// </summary>
public sealed class EstCaCertsRefusalTests
{
    /// <summary>Resolves every request to one CA and signing profile, as a resolver could if a row changed under it.</summary>
    private sealed class FixedResolver(CertificateAuthorityEntity ca, Guid signingProfileId) : ICaResolverService
    {
        public Task<ResolvedCaContext> ResolveAsync(string? caLabel, string protocol)
            => Task.FromResult(new ResolvedCaContext { Ca = ca, SigningProfileId = signingProfileId });

        public Task<ResolvedCaContext> ResolveByTemplateAsync(string templateName) => throw new NotSupportedException();

        public Task<CertificateAuthorityEntity?> ResolveCaEntityAsync(string? caLabel) => throw new NotSupportedException();
    }

    /// <summary>Keeps the EST rows; every other protocol is not expected here.</summary>
    private sealed class EstAudit : IProtocolAuditService
    {
        public List<(string Operation, string? CaLabel, string? SourceIp, bool Success, string? Error, Guid? CaId)> Rows { get; } = [];

        public Task LogEstAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
        {
            Rows.Add((operation, caLabel, sourceIp, success, errorMessage, certificateAuthorityId));
            return Task.CompletedTask;
        }

        public Task LogScepAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null) => throw new NotSupportedException();
        public Task LogCmpAsync(string messageType, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? revocationReason, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null) => throw new NotSupportedException();
        public Task LogMsaeAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm,
            string? keySize, string? templateName, string? caLabel, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            string? callerPrincipal = null, string? realm = null, string? authMethod = null) => throw new NotSupportedException();
        public Task LogAcmeAsync(string operation, Guid? accountId, Guid? orderId, string? subjectDN, string? certSerial,
            string? identifiers, string? revocationReason, string? sourceIp, bool success = true, string? errorMessage = null,
            string? caLabel = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            Guid? signingProfileId = null, Guid? certProfileId = null) => throw new NotSupportedException();
        public Task LogNetworkRequestAsync(string sourceIp, string requestPath, string httpMethod, int statusCode,
            long? responseTimeMs, string? protocol, string? caLabel, bool blocked, string? reason, string? userAgent,
            Guid? certificateAuthorityId = null, Guid? spaceId = null) => throw new NotSupportedException();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task With_no_issuing_ca_certificate_it_is_refused_and_audited_not_answered_with_every_ca(bool issuerMissing)
    {
        using var db = InMemoryDbContextFactory.Create();
        var other = TestCaMaterial.CreateCa("CN=Unrelated CA, O=Elsewhere");
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Lab CA", Label = "lab", IsEnabled = true, SpaceId = Guid.NewGuid() };
        // Either the profile names no issuer, or it names a certificate that is not stored.
        var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "lab-signing", IssuerId = issuerMissing ? Guid.NewGuid() : null };
        db.CertificateAuthorities.Add(ca);
        db.SigningProfiles.Add(signing);
        db.SaveChanges();
        var audit = new EstAudit();
        var service = new EstService(db, new TestKeystore(other.AsSigner()), new FixedResolver(ca, signing.Id), audit, null!,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), null!, NullLogger<EstService>.Instance);

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(() => service.GetCaCertsAsync("lab", "192.0.2.10"));

        Assert.Contains("Lab CA", refusal.Message);
        var row = Assert.Single(audit.Rows);
        Assert.Equal(("EstCaCertsRejected", "lab", "192.0.2.10", false, refusal.Message, (Guid?)ca.Id), row);
    }
}
