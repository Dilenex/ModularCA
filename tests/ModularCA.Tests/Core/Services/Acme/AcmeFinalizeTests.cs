using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Acme;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// Pins what ACME's finalize decides now that its middle runs on the shared enrollment pipeline:
/// which CA issues, what an approval-gated profile does to an order, and what the ACME audit tab
/// records either way.
/// </summary>
/// <remarks>
/// Finalize had no behavioural test at all before this. That was demonstrated rather than assumed:
/// sending every finalize to the default CA regardless of the label the order carries — the exact
/// cross-CA escalation the guard inside <see cref="AcmeOrderService.FinalizeAsync"/> was written
/// to close — passed the whole suite. The CA a finalize issues from is the first thing asserted
/// here for that reason.
/// </remarks>
public class AcmeFinalizeTests
{
    /// <summary>Captures ACME protocol audit rows; no other protocol's method belongs here.</summary>
    private sealed class RecordingAudit : IProtocolAuditService
    {
        public List<(string Operation, bool Success, string? Error, string? CaLabel, Guid? SigningProfileId, Guid? CertProfileId, string? Serial, Guid? CaId, Guid? SpaceId)> Entries { get; } = [];

        public Task LogAcmeAsync(string operation, Guid? accountId, Guid? orderId, string? subjectDN, string? certSerial,
            string? identifiers, string? revocationReason, string? sourceIp, bool success = true, string? errorMessage = null,
            string? caLabel = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            Guid? signingProfileId = null, Guid? certProfileId = null)
        {
            Entries.Add((operation, success, errorMessage, caLabel, signingProfileId, certProfileId, certSerial, certificateAuthorityId, spaceId));
            return Task.CompletedTask;
        }

        public Task LogMsaeAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm,
            string? keySize, string? templateName, string? caLabel, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            string? callerPrincipal = null, string? realm = null, string? authMethod = null)
            => throw new NotSupportedException();
        public Task LogEstAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogScepAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogCmpAsync(string messageType, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? revocationReason, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogNetworkRequestAsync(string sourceIp, string requestPath, string httpMethod, int statusCode,
            long? responseTimeMs, string? protocol, string? caLabel, bool blocked, string? reason, string? userAgent,
            Guid? certificateAuthorityId = null, Guid? spaceId = null)
            => throw new NotSupportedException();
    }

    /// <summary>CAA that authorizes everything, so these tests move only the CA and the profile.</summary>
    private sealed class PermissiveCaa : ICaaCheckService
    {
        public Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard) => Task.FromResult(true);
    }

    /// <summary>Issues a real leaf from the test CA and links it to the request row, as issuance does.</summary>
    private sealed class FakeIssuance(ModularCADbContext db, X509Certificate2 caCert) : ICertificateIssuanceService
    {
        public List<Guid> IssuedCsrIds { get; } = [];

        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten,
            CancellationToken cancellationToken = default)
        {
            var csr = db.CertificateRequests.Single(c => c.Id == csrId);
            IssuedCsrIds.Add(csrId);

            using var leaf = TestCertificates.IssueLeaf(caCert, csr.Subject);
            var entity = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(),
                SerialNumber = leaf.SerialNumber,
                Pem = leaf.ExportCertificatePem(),
                SubjectDN = csr.Subject,
                Issuer = caCert.Subject,
                NotBefore = leaf.NotBefore,
                NotAfter = leaf.NotAfter,
                SigningProfileId = csr.SigningProfileId,
                CertProfileId = csr.CertProfileId,
            };
            db.Certificates.Add(entity);
            csr.IssuedCertificateId = entity.CertificateId;
            csr.Status = "Issued";
            db.SaveChanges();
            return Task.FromResult(new IssuanceResult(entity.Pem));
        }

        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            Org.BouncyCastle.X509.X509Certificate caCertificate, ModularCA.Shared.Signing.KeyRef caKey,
            ModularCA.Shared.Signing.SigningContext caSigningContext, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<IssuanceResult> IssueCaCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<IssuanceResult> ReissueCertificateAsync(Guid? certId, string? certSN, Guid? csrId,
            DateTime? notBefore, DateTime? notAfter, string? newSubjectDn = null, List<string>? newSans = null,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten)
            => throw new NotSupportedException();
    }

    private sealed class Harness
    {
        public required ModularCADbContext Db { get; init; }
        /// <summary>The in-memory store's name, for a second context over it.</summary>
        public required string DbName { get; init; }
        public required AcmeOrderService Service { get; init; }
        public required RecordingAudit Audit { get; init; }
        public required FakeIssuance Issuance { get; init; }
        /// <summary>The default CA, which a finalize must not reach when the order names another.</summary>
        public required SigningProfileEntity DefaultSigning { get; init; }
        /// <summary>The labelled CA the order in these tests belongs to.</summary>
        public required SigningProfileEntity ProdSigning { get; init; }
        /// <summary>The default CA, "lab".</summary>
        public required CertificateAuthorityEntity LabCa { get; init; }
        /// <summary>The labelled CA, "prod", the one the account in these tests is bound to.</summary>
        public required CertificateAuthorityEntity ProdCa { get; init; }
    }

    /// <summary>
    /// Two ACME-enabled CAs: a default one and a labelled "prod" one, so "which CA issued" is a
    /// question with a wrong answer available.
    /// </summary>
    private static Harness Build(RequestProfileEntity? prodRequestProfile = null)
    {
        var dbName = $"test-{Guid.NewGuid():N}";
        var db = InMemoryDbContextFactory.Create(dbName);
        var caCert = TestCertificates.CreateCa("CN=Lab Issuing CA, O=ModularCA");

        SigningProfileEntity AddCa(string label, bool isDefault, RequestProfileEntity? requestProfile)
        {
            var certEntity = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N"),
                Pem = caCert.ExportCertificatePem(), SubjectDN = caCert.Subject, Issuer = caCert.Issuer,
                IsCA = true, NotBefore = caCert.NotBefore, NotAfter = caCert.NotAfter,
            };
            var ca = new CertificateAuthorityEntity
            {
                Id = Guid.NewGuid(), Name = label, Label = label, IsDefault = isDefault, IsEnabled = true,
                CertificateId = certEntity.CertificateId, SpaceId = Guid.NewGuid(),
            };
            var signing = new SigningProfileEntity
            {
                Id = Guid.NewGuid(), Name = $"{label}-signing", IssuerId = certEntity.CertificateId,
            };
            var certProfile = new CertProfileEntity
            {
                Id = Guid.NewGuid(), Name = $"{label}-device", ValidityPeriodMax = "P90D",
            };
            db.Certificates.Add(certEntity);
            db.CertificateAuthorities.Add(ca);
            db.SigningProfiles.Add(signing);
            db.CertProfiles.Add(certProfile);
            if (requestProfile != null) db.RequestProfiles.Add(requestProfile);
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
            {
                Id = Guid.NewGuid(), CaId = ca.Id, Protocol = "ACME", IsEnabled = true,
                SigningProfileId = signing.Id, CertProfileId = certProfile.Id,
                RequestProfileId = requestProfile?.Id,
            });
            return signing;
        }

        var defaultSigning = AddCa("lab", isDefault: true, requestProfile: null);
        var prodSigning = AddCa("prod", isDefault: false, prodRequestProfile);
        db.SaveChanges();

        var resolver = new CaResolverService(db);
        var profiles = new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance);
        var requestProfiles = new RequestProfileValidationService(db, profiles);
        var enrollmentAuth = new EnrollmentAuthorizationService(
            db, new EnrollmentTokenServiceStub(), resolver, new AlwaysEnrollable(),
            NullLogger<EnrollmentAuthorizationService>.Instance);
        var issuance = new FakeIssuance(db, caCert);
        var audit = new RecordingAudit();
        var pipeline = new EnrollmentPipeline(db, resolver, enrollmentAuth, requestProfiles, profiles,
            issuance, new NoopNotificationService(), NullLogger<EnrollmentPipeline>.Instance);

        return new Harness
        {
            Db = db,
            DbName = dbName,
            Audit = audit,
            Issuance = issuance,
            DefaultSigning = defaultSigning,
            ProdSigning = prodSigning,
            LabCa = db.CertificateAuthorities.Single(c => c.Label == "lab"),
            ProdCa = db.CertificateAuthorities.Single(c => c.Label == "prod"),
            Service = new AcmeOrderService(db, audit, pipeline, new PermissiveCaa()),
        };
    }

    /// <summary>ACME authorizes through its challenges, so CA membership never answers no here.</summary>
    private sealed class AlwaysEnrollable : IEnrollmentPrincipalAuthorizer
    {
        public Task<bool> MayEnrollAsync(string username, Guid caId) => Task.FromResult(true);
    }

    /// <summary>A ready order for one DNS identifier, belonging to the labelled CA.</summary>
    private static AcmeOrderEntity ReadyOrder(Harness h, string identifier = "device-01.example.com", string? caLabel = "prod")
    {
        var order = new AcmeOrderEntity
        {
            AccountId = Guid.NewGuid(),
            Status = nameof(AcmeOrderStatus.Ready),
            IdentifiersJson = JsonSerializer.Serialize(new List<AcmeIdentifier>
            {
                new() { Type = "dns", Value = identifier },
            }),
            ExpiresAt = DateTime.UtcNow.AddHours(24),
            CreatedAt = DateTime.UtcNow,
            CaLabel = caLabel,
        };
        h.Db.AcmeOrders.Add(order);
        h.Db.SaveChanges();
        return order;
    }

    /// <summary>A CSR whose CN and only SAN are <paramref name="identifier"/>, base64url DER.</summary>
    private static string CsrFor(string identifier)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={identifier}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sans = new SubjectAlternativeNameBuilder();
        sans.AddDnsName(identifier);
        request.CertificateExtensions.Add(sans.Build());
        return Convert.ToBase64String(request.CreateSigningRequest())
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    /// <summary>A CSR with an empty subject and <paramref name="identifier"/> as its only SAN, as certbot and Caddy send.</summary>
    private static string CsrWithoutSubjectFor(string identifier)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(new X500DistinguishedName(""), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sans = new SubjectAlternativeNameBuilder();
        sans.AddDnsName(identifier);
        request.CertificateExtensions.Add(sans.Build());
        return Convert.ToBase64String(request.CreateSigningRequest())
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    private static RequestProfileEntity ProfileWithCommonName(string requirement) => new()
    {
        Id = Guid.NewGuid(), Name = $"cn-{requirement}",
        SubjectDnRules = JsonSerializer.Serialize(new[] { new { Field = "CN", Requirement = requirement } }),
    };

    /// <summary>
    /// The ACME client matrix: certbot and Caddy send no subject, the seeded request profile
    /// requires a common name, and every finalize from them was refused. The common name is
    /// taken from the request's own DNS name.
    /// </summary>
    [Fact]
    public async Task A_csr_without_a_subject_is_issued_with_its_dns_name_as_common_name_where_the_profile_requires_one()
    {
        var h = Build(prodRequestProfile: ProfileWithCommonName("Required"));
        var order = ReadyOrder(h);

        var dto = await h.Service.FinalizeAsync(order.Id, CsrWithoutSubjectFor("device-01.example.com"), "https://ca.example.com", h.ProdCa);

        Assert.Equal("valid", dto.Status);
        var row = Assert.Single(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal("CN=device-01.example.com", row.Subject);
    }

    [Theory]
    [InlineData("Optional")]
    [InlineData("Forbidden")]
    public async Task A_csr_without_a_subject_is_recorded_as_sent_where_the_profile_does_not_require_a_common_name(string requirement)
    {
        var h = Build(prodRequestProfile: ProfileWithCommonName(requirement));
        var order = ReadyOrder(h);

        var dto = await h.Service.FinalizeAsync(order.Id, CsrWithoutSubjectFor("device-01.example.com"), "https://ca.example.com", h.ProdCa);

        Assert.Equal("valid", dto.Status);
        var row = Assert.Single(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal("", row.Subject);
    }

    /// <summary>
    /// The first name and no other: it is the one issuance puts on a certificate whose request
    /// has no subject, so the profile is asked about the subject that will be issued.
    /// </summary>
    [Fact]
    public void The_common_name_is_the_first_dns_name_when_it_fits()
    {
        var tooLong = string.Join(".", Enumerable.Repeat("a23456789", 7)) + ".example.com";
        Assert.True(tooLong.Length > 64);

        Assert.Equal("b.example.com", AcmeOrderService.CommonNameFromSans(["dns:b.example.com", "dns:c.example.com"]));
        Assert.Equal("*.example.com", AcmeOrderService.CommonNameFromSans(["DNS:*.example.com"]));
        Assert.Null(AcmeOrderService.CommonNameFromSans(["dns:" + tooLong, "dns:b.example.com"]));
        Assert.Null(AcmeOrderService.CommonNameFromSans(["dns:a,O=Evil"]));
        Assert.Null(AcmeOrderService.CommonNameFromSans([]));
    }

    [Fact]
    public async Task A_finalize_issues_from_the_ca_the_order_belongs_to_and_not_the_default_one()
    {
        var h = Build();
        var order = ReadyOrder(h);

        var dto = await h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa);

        Assert.Equal("valid", dto.Status);
        var row = Assert.Single(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(h.ProdSigning.Id, row.SigningProfileId);
        Assert.NotEqual(h.DefaultSigning.Id, row.SigningProfileId);
        Assert.Equal([row.Id], h.Issuance.IssuedCsrIds);

        // The order now points at what was issued, which is what makes the certificate fetchable.
        var stored = await h.Db.AcmeOrders.FindAsync(order.Id);
        Assert.Equal(nameof(AcmeOrderStatus.Valid), stored!.Status);
        Assert.Equal(row.Id, stored.FinalizedCsrId);
        Assert.Equal(row.IssuedCertificateId, stored.CertificateId);

        // The audit row keeps the profile ids that let a certificate be traced back to the policy
        // that issued it, and they are the profiles the middle actually used.
        var audited = Assert.Single(h.Audit.Entries);
        Assert.Equal("CertificateIssued", audited.Operation);
        Assert.True(audited.Success);
        Assert.Equal("prod", audited.CaLabel);
        Assert.Equal(h.ProdCa.Id, audited.CaId);
        Assert.Equal(h.ProdCa.SpaceId, audited.SpaceId);
        Assert.Equal(h.ProdSigning.Id, audited.SigningProfileId);
        Assert.NotNull(audited.Serial);
    }

    /// <summary>
    /// The finding: on the label-less routes finalize skipped the order-to-CA check and issued
    /// from the order's label. An order placed at the default CA ("lab") by an account now bound
    /// to "prod" is refused, so a finalize cannot reach a CA other than the account's own.
    /// </summary>
    [Fact]
    public async Task A_finalize_of_an_order_placed_at_another_ca_than_the_accounts_is_refused()
    {
        var h = Build();
        var order = ReadyOrder(h, caLabel: "lab");

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        Assert.Equal(nameof(AcmeOrderStatus.Invalid), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);
        Assert.Empty(h.Issuance.IssuedCsrIds);
    }

    /// <summary>
    /// An order that names no CA (placed before 0.4.0) is not finalized at a labelled CA, and a
    /// CA without a label is not finalized when the label-less resolution would pick another CA.
    /// </summary>
    [Fact]
    public async Task An_order_or_ca_without_a_label_is_finalized_only_where_it_resolves()
    {
        var h = Build();
        var legacy = ReadyOrder(h, caLabel: null);
        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(legacy.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        var unlabelled = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Unlabelled", IsEnabled = true };
        h.Db.CertificateAuthorities.Add(unlabelled);
        h.Db.SaveChanges();
        var order = ReadyOrder(h, caLabel: null);
        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", unlabelled));
        Assert.Empty(h.Issuance.IssuedCsrIds);
    }

    /// <summary>
    /// The URLs an order hands out are under its CA's path, so they address the account's CA
    /// whichever route the client used. They were label-less, which then meant the default CA.
    /// </summary>
    [Fact]
    public async Task An_orders_urls_are_under_its_cas_path()
    {
        var h = Build();

        var dto = await h.Service.CreateAsync(Guid.NewGuid(),
            new CreateAcmeOrderRequest { Identifiers = [new AcmeIdentifier { Type = "dns", Value = "device-01.example.com" }] },
            "https://ca.example.com", h.ProdCa);

        Assert.Equal($"https://ca.example.com/acme/prod/order/{dto.Id}/finalize", dto.Finalize);
        var authz = Assert.Single(dto.Authorizations);
        Assert.StartsWith("https://ca.example.com/acme/prod/authz/", authz);
        Assert.Equal("prod", (await h.Db.AcmeOrders.FindAsync(dto.Id))!.CaLabel);

        var authzId = Guid.Parse(authz[(authz.LastIndexOf('/') + 1)..]);
        var authzDto = await new AcmeAuthorizationService(h.Db).GetByIdAsync(authzId, "https://ca.example.com");
        Assert.All(authzDto!.Challenges, c => Assert.StartsWith("https://ca.example.com/acme/prod/challenge/", c.Url));
    }

    /// <summary>The finalize refusal row carries the CA's id and space, as the issued row does.</summary>
    [Fact]
    public async Task A_finalize_refusal_is_audited_under_the_ca()
    {
        var h = Build(prodRequestProfile: new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "approval-required", SubjectDnRules = "[]", RequireApproval = true,
        });
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        var audited = Assert.Single(h.Audit.Entries);
        Assert.Equal("FinalizeRefused", audited.Operation);
        Assert.Equal(h.ProdCa.Id, audited.CaId);
        Assert.Equal(h.ProdCa.SpaceId, audited.SpaceId);
    }

    [Fact]
    public async Task A_finalize_against_a_different_ca_than_the_order_is_refused_and_the_order_goes_invalid()
    {
        var h = Build();
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.LabCa));

        Assert.Equal(nameof(AcmeOrderStatus.Invalid), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Empty(h.Issuance.IssuedCsrIds);
    }

    /// <summary>
    /// A refusal a corrected CSR can get past leaves the order ready, and the client finalizes it
    /// again with the corrected CSR: the order is issued once, then valid.
    /// </summary>
    [Fact]
    public async Task A_ready_order_is_finalized_again_with_a_corrected_csr()
    {
        var h = Build();
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("elsewhere.example.com"), "https://ca.example.com", h.ProdCa));
        Assert.Equal(nameof(AcmeOrderStatus.Ready), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);

        var dto = await h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa);

        Assert.Equal("valid", dto.Status);
        Assert.Single(h.Issuance.IssuedCsrIds);
        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));
        Assert.Single(h.Issuance.IssuedCsrIds);
    }

    [Fact]
    public async Task A_csr_naming_an_identifier_the_order_does_not_carry_is_refused_before_anything_is_written()
    {
        var h = Build();
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("elsewhere.example.com"), "https://ca.example.com", h.ProdCa));

        Assert.Equal(nameof(AcmeOrderStatus.Ready), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
    }

    /// <summary>
    /// An approval-gated request profile refuses the finalize rather than issuing, and closes the
    /// row the middle wrote.
    /// </summary>
    /// <remarks>
    /// Before the migration this gate was ignored: ACME wrote its own request row and issued from
    /// it without ever reading <c>RequireApproval</c>, so a CA configured to require an approver
    /// issued to ACME clients anyway. ACME has no state for waiting on a human — nothing links an
    /// approval made later back to the order — so the finalize fails closed, and the row is closed
    /// with it so the approval queue does not fill with certificates nobody can collect.
    /// </remarks>
    [Fact]
    public async Task An_approval_gated_profile_refuses_the_finalize_instead_of_issuing_without_an_approver()
    {
        var h = Build(prodRequestProfile: new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "approval-required", SubjectDnRules = "[]", RequireApproval = true,
        });
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Equal(nameof(AcmeOrderStatus.Invalid), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);
        Assert.Equal("Rejected", Assert.Single(await h.Db.CertificateRequests.ToListAsync()).Status);

        var audited = Assert.Single(h.Audit.Entries);
        Assert.Equal("FinalizeRefused", audited.Operation);
        Assert.False(audited.Success);
        Assert.Contains("requires approval", audited.Error);
    }

    /// <summary>
    /// A CA with ACME switched off refuses the finalize, and the refusal reaches the ACME audit
    /// tab, which recorded nothing for a failed finalize before.
    /// </summary>
    [Fact]
    public async Task A_ca_with_acme_disabled_refuses_the_finalize_and_the_refusal_is_audited()
    {
        var h = Build();
        var prodConfig = await h.Db.CaProtocolConfigs
            .FirstAsync(c => c.SigningProfileId == h.ProdSigning.Id);
        prodConfig.IsEnabled = false;
        await h.Db.SaveChangesAsync();
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        var audited = Assert.Single(h.Audit.Entries);
        Assert.Equal("FinalizeRefused", audited.Operation);
        Assert.False(audited.Success);
        Assert.Equal("ACME is not enabled for CA 'prod'.", audited.Error);
    }

    /// <summary>
    /// An order past its expiry is refused at finalize and goes invalid, whether or not the
    /// cleanup sweep has reached it; it used to be issued if the sweep had not run yet.
    /// </summary>
    [Fact]
    public async Task An_expired_order_is_refused_at_finalize_and_goes_invalid()
    {
        var h = Build();
        var order = ReadyOrder(h);
        order.ExpiresAt = DateTime.UtcNow.AddMinutes(-1);
        await h.Db.SaveChangesAsync();

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(nameof(AcmeOrderStatus.Invalid), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);
        var audited = Assert.Single(h.Audit.Entries);
        Assert.Equal("FinalizeRefused", audited.Operation);
        Assert.Contains("expired", audited.Error);
    }

    /// <summary>An authorization that has expired since it was validated refuses the finalize too.</summary>
    [Fact]
    public async Task An_order_with_an_expired_authorization_is_refused_at_finalize()
    {
        var h = Build();
        var order = ReadyOrder(h);
        h.Db.AcmeAuthorizations.Add(new AcmeAuthorizationEntity
        {
            OrderId = order.Id, IdentifierValue = "device-01.example.com",
            Status = nameof(AcmeAuthorizationStatus.Valid), ExpiresAt = DateTime.UtcNow.AddMinutes(-1),
        });
        await h.Db.SaveChangesAsync();

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Contains("authorization", Assert.Single(h.Audit.Entries).Error);
    }

    /// <summary>
    /// A refusal made before the shared middle runs (here a CSR naming an identifier the order
    /// does not carry) writes one FinalizeRefused row; such refusals were audited nowhere.
    /// </summary>
    [Fact]
    public async Task A_refusal_before_the_pipeline_is_audited_once()
    {
        var h = Build();
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("elsewhere.example.com"), "https://ca.example.com", h.ProdCa));

        var audited = Assert.Single(h.Audit.Entries);
        Assert.Equal("FinalizeRefused", audited.Operation);
        Assert.False(audited.Success);
        Assert.Equal(h.ProdCa.Id, audited.CaId);
    }

    /// <summary>
    /// A key outside the system key policy is refused before CAA and the pipeline, as a
    /// certificate-policy refusal the controller answers badPublicKey; the order goes invalid as
    /// after any other finalize refusal, and one FinalizeRefused row names the rule.
    /// </summary>
    [Fact]
    public async Task A_key_outside_the_system_policy_is_refused_before_the_pipeline_and_the_order_stays_ready()
    {
        var h = Build();
        var order = ReadyOrder(h);
        using var key = RSA.Create(1024);
        var request = new CertificateRequest("CN=device-01.example.com", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sans = new SubjectAlternativeNameBuilder();
        sans.AddDnsName("device-01.example.com");
        request.CertificateExtensions.Add(sans.Build());
        var csr = Convert.ToBase64String(request.CreateSigningRequest()).Replace('+', '-').Replace('/', '_').TrimEnd('=');

        var refusal = await Assert.ThrowsAsync<ModularCA.Shared.Errors.CertificatePolicyViolationException>(
            () => h.Service.FinalizeAsync(order.Id, csr, "https://ca.example.com", h.ProdCa));

        Assert.StartsWith("[KeyAlgorithmPolicy] The subject key (RSA 1024)", Assert.Single(refusal.Violations));
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Equal(nameof(AcmeOrderStatus.Ready), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);
        var audited = Assert.Single(h.Audit.Entries);
        Assert.Equal("FinalizeRefused", audited.Operation);
        Assert.Contains("KeyAlgorithmPolicy", audited.Error);
    }

    /// <summary>A finalize of an order that is not ready is refused and audited.</summary>
    [Fact]
    public async Task A_finalize_of_an_order_that_is_not_ready_is_audited()
    {
        var h = Build();
        var order = ReadyOrder(h);
        order.Status = nameof(AcmeOrderStatus.Pending);
        await h.Db.SaveChangesAsync();

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        Assert.Contains("not ready", Assert.Single(h.Audit.Entries).Error);
    }

    /// <summary>
    /// A challenge whose authorization has expired is not validated, whether or not the sweep has
    /// reached it, and the authorization is marked expired.
    /// </summary>
    [Fact]
    public async Task A_challenge_of_an_expired_authorization_is_refused()
    {
        var h = Build();
        var order = ReadyOrder(h);
        var authz = new AcmeAuthorizationEntity
        {
            OrderId = order.Id, IdentifierValue = "device-01.example.com",
            Status = nameof(AcmeAuthorizationStatus.Pending), ExpiresAt = DateTime.UtcNow.AddMinutes(-1),
        };
        var challenge = new AcmeChallengeEntity
        {
            AuthorizationId = authz.Id, Type = "http-01", Token = "tok",
            Status = nameof(AcmeChallengeStatus.Pending),
        };
        h.Db.AcmeAuthorizations.Add(authz);
        h.Db.AcmeChallenges.Add(challenge);
        await h.Db.SaveChangesAsync();

        var service = new AcmeChallengeService(h.Db,
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<IHttpClientFactory>.Create(),
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<Microsoft.Extensions.DependencyInjection.IServiceScopeFactory>.Create(),
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<IAcmeAccountRateLimiter>.Create(),
            h.Audit, new ModularCA.Shared.Models.Config.SystemConfig());

        await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => service.RespondAsync(challenge.Id, "thumbprint", "https://ca.example.com"));

        Assert.Equal(nameof(AcmeChallengeStatus.Pending), (await h.Db.AcmeChallenges.FindAsync(challenge.Id))!.Status);
        Assert.Equal(nameof(AcmeAuthorizationStatus.Expired), (await h.Db.AcmeAuthorizations.FindAsync(authz.Id))!.Status);
    }

    /// <summary>
    /// A CSR for <paramref name="identifier"/> as its only DNS name whose subject is
    /// <paramref name="subjectDer"/>, base64url DER.
    /// </summary>
    private static string CsrWithSubject(byte[] subjectDer, string identifier = "device-01.example.com")
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(new X500DistinguishedName(subjectDer), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sans = new SubjectAlternativeNameBuilder();
        sans.AddDnsName(identifier);
        request.CertificateExtensions.Add(sans.Build());
        return Convert.ToBase64String(request.CreateSigningRequest())
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    private const string CommonName = "2.5.4.3";
    private const string Organization = "2.5.4.10";
    private const string OrganizationalUnit = "2.5.4.11";
    private const string Country = "2.5.4.6";
    private const string EmailAddress = "1.2.840.113549.1.9.1";

    /// <summary>
    /// An X.500 name, DER, written component by component so that multi-valued components can be
    /// made: each inner array is one RDN, a SET of its attributes. The e-mail address is an
    /// IA5String and the country a PrintableString, as X.520 and PKCS #9 have them.
    /// </summary>
    private static byte[] Name(params (string Oid, string Value)[][] rdns)
    {
        var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var rdn in rdns)
            {
                using (writer.PushSetOf())
                {
                    foreach (var (oid, value) in rdn)
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(oid);
                            var type = oid switch
                            {
                                EmailAddress => System.Formats.Asn1.UniversalTagNumber.IA5String,
                                Country => System.Formats.Asn1.UniversalTagNumber.PrintableString,
                                _ => System.Formats.Asn1.UniversalTagNumber.UTF8String,
                            };
                            writer.WriteCharacterString(type, value);
                        }
                    }
                }
            }
        }
        return writer.Encode();
    }

    public static TheoryData<string, bool> SubjectsBeyondOneCommonName => new()
    {
        { "cn+o", false }, { "cn+o", true },
        { "two-cns", false }, { "two-cns", true },
        { "multi-valued", false }, { "multi-valued", true },
        { "email", false }, { "email", true },
        { "country", false }, { "country", true },
        { "ou-only", false }, { "ou-only", true },
    };

    private static byte[] SubjectNamed(string shape) => shape switch
    {
        "cn+o" => Name([(CommonName, "device-01.example.com")], [(Organization, "Evil Corp")]),
        "two-cns" => Name([(CommonName, "device-01.example.com")], [(CommonName, "evil.example.net")]),
        "multi-valued" => Name([(CommonName, "device-01.example.com"), (Organization, "Evil Corp")]),
        "email" => Name([(CommonName, "device-01.example.com")], [(EmailAddress, "ceo@example.net")]),
        "country" => Name([(Country, "US")], [(CommonName, "device-01.example.com")]),
        "ou-only" => Name([(OrganizationalUnit, "Payments")]),
        _ => throw new ArgumentOutOfRangeException(nameof(shape)),
    };

    /// <summary>
    /// The finding: finalize checked only the first <c>CN=</c> of the subject, read by splitting
    /// the rendered name on commas, and the subject reached the certificate unless a request
    /// profile filtered it. Without a profile every other component was issued as sent; the
    /// seeded ACME profile forbids only O and OU, so a second common name, a country or an e-mail
    /// address went through even with it. A subject that is anything but empty or one common name
    /// is refused now, badCSR, with or without a profile, and nothing is issued.
    /// </summary>
    [Theory]
    [MemberData(nameof(SubjectsBeyondOneCommonName))]
    public async Task A_csr_subject_beyond_one_common_name_is_refused(string shape, bool withSeededProfile)
    {
        var h = Build(prodRequestProfile: withSeededProfile ? SeededAcmeProfile() : null);
        var order = ReadyOrder(h);

        var refusal = await Assert.ThrowsAsync<ModularCA.Shared.Errors.CertificatePolicyViolationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrWithSubject(SubjectNamed(shape)), "https://ca.example.com", h.ProdCa));

        Assert.StartsWith($"[{AcmeOrderService.CsrSubjectRuleName}]", Assert.Single(refusal.Violations));
        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Empty(await h.Db.CertificateRequests.ToListAsync());
        Assert.Equal(nameof(AcmeOrderStatus.Ready), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);
        Assert.Equal("FinalizeRefused", Assert.Single(h.Audit.Entries).Operation);
    }

    /// <summary>The seeded "Web TLS" request profile's subject rules: CN required, O and OU forbidden.</summary>
    private static RequestProfileEntity SeededAcmeProfile() => new()
    {
        Id = Guid.NewGuid(), Name = "Web TLS",
        SubjectDnRules = JsonSerializer.Serialize(new object[]
        {
            new { Field = "CN", Requirement = "Required" },
            new { Field = "O", Requirement = "Forbidden" },
            new { Field = "OU", Requirement = "Forbidden" },
        }),
    };

    /// <summary>
    /// A comma inside the common name is part of the value, not a separator: the name is read
    /// from the DER, so "device-01.example.com,O=Evil" is one common name that is not a DNS name
    /// of the order, and the finalize is refused without issuing.
    /// </summary>
    [Fact]
    public async Task A_comma_inside_the_common_name_is_part_of_the_value()
    {
        var h = Build();
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => h.Service.FinalizeAsync(order.Id,
            CsrWithSubject(Name([(CommonName, "device-01.example.com,O=Evil")])), "https://ca.example.com", h.ProdCa));

        Assert.Empty(h.Issuance.IssuedCsrIds);
        Assert.Contains("does not match any SAN", Assert.Single(h.Audit.Entries).Error);
    }

    /// <summary>A comma that hides a second name behind the first common name was the string-splitting reading's blind spot.</summary>
    [Fact]
    public async Task A_common_name_that_is_not_the_orders_is_refused_even_after_a_comma()
    {
        var h = Build();
        var order = ReadyOrder(h);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => h.Service.FinalizeAsync(order.Id,
            CsrWithSubject(Name([(CommonName, "evil.example.net, CN=device-01.example.com")])), "https://ca.example.com", h.ProdCa));

        Assert.Empty(h.Issuance.IssuedCsrIds);
    }

    /// <summary>One common name that is the order's, as acme.sh and Traefik (lego) send, and an empty subject, as certbot and Caddy send, are issued.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task One_common_name_or_an_empty_subject_is_issued(bool withCommonName)
    {
        var h = Build();
        var order = ReadyOrder(h);
        var subject = withCommonName ? Name([(CommonName, "device-01.example.com")]) : Name();

        var dto = await h.Service.FinalizeAsync(order.Id, CsrWithSubject(subject), "https://ca.example.com", h.ProdCa);

        Assert.Equal("valid", dto.Status);
        Assert.Single(h.Issuance.IssuedCsrIds);
    }

    /// <summary>The controller answers the subject refusal 400 badCSR with a detail a client can act on.</summary>
    [Fact]
    public void The_subject_refusal_is_answered_bad_csr()
    {
        var answer = ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeOrderController")
            .GetMethod("AnswerForPolicyRefusal", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        var refusal = new ModularCA.Shared.Errors.CertificatePolicyViolationException([$"[{AcmeOrderService.CsrSubjectRuleName}] The CSR's subject has 2 components."]);

        var (status, type, detail) = ((int, string, string))answer.Invoke(null, [refusal])!;

        Assert.Equal((400, "urn:ietf:params:acme:error:badCSR"), (status, type));
        Assert.Contains("single common name", detail);
    }

    /// <summary>
    /// The finding: finalize read the order as ready and then saved it as processing, a
    /// read-modify-write with nothing to stop two finalizes that both read ready from both issuing.
    /// Here the second finalize holds the order as it read it, ready, while the first has already
    /// moved it on; the move is conditional on the stored status now, so the second is refused
    /// orderNotReady and nothing more is issued.
    /// </summary>
    [Fact]
    public async Task A_finalize_that_read_the_order_ready_after_another_took_it_is_refused()
    {
        var h = Build();
        var order = ReadyOrder(h);
        Assert.Equal(nameof(AcmeOrderStatus.Ready), (await h.Db.AcmeOrders.FindAsync(order.Id))!.Status);

        await using (var first = InMemoryDbContextFactory.Create(h.DbName))
        {
            (await first.AcmeOrders.SingleAsync(o => o.Id == order.Id)).Status = nameof(AcmeOrderStatus.Processing);
            await first.SaveChangesAsync();
        }

        var refusal = await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => h.Service.FinalizeAsync(order.Id, CsrFor("device-01.example.com"), "https://ca.example.com", h.ProdCa));

        Assert.Contains("not ready", refusal.Message);
        Assert.Empty(h.Issuance.IssuedCsrIds);
        await using var read = InMemoryDbContextFactory.Create(h.DbName);
        Assert.Equal(nameof(AcmeOrderStatus.Processing), (await read.AcmeOrders.SingleAsync(o => o.Id == order.Id)).Status);
    }

    /// <summary>
    /// The conditional move on a relational database (SQLite here; concurrently on PostgreSQL in
    /// <c>PostgresAcmeFinalizeRaceTests</c>): two contexts that both read the order ready, and only
    /// the first one's move changes the row. The winner's tracked order is processing and not
    /// marked modified; the loser's is reloaded to the stored status.
    /// </summary>
    [Fact]
    public async Task Only_one_of_two_contexts_that_read_the_order_ready_moves_it_to_processing()
    {
        using var connection = new Microsoft.Data.Sqlite.SqliteConnection("DataSource=:memory:");
        connection.Open();
        ModularCADbContext Open() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(connection).Options);
        var orderId = Guid.NewGuid();
        await using (var setup = Open())
        {
            setup.Database.EnsureCreated();
            var account = new AcmeAccountEntity { JwkJson = "{}", JwkThumbprint = "t" };
            setup.AcmeAccounts.Add(account);
            setup.AcmeOrders.Add(new AcmeOrderEntity
            {
                Id = orderId, AccountId = account.Id, Status = nameof(AcmeOrderStatus.Ready),
                IdentifiersJson = "[]", ExpiresAt = DateTime.UtcNow.AddHours(1), CreatedAt = DateTime.UtcNow,
            });
            await setup.SaveChangesAsync();
        }

        await using var a = Open();
        await using var b = Open();
        var seenByA = await a.AcmeOrders.SingleAsync(o => o.Id == orderId);
        var seenByB = await b.AcmeOrders.SingleAsync(o => o.Id == orderId);

        Assert.True(await AcmeOrderService.TryBeginProcessingAsync(a, seenByA));
        Assert.False(await AcmeOrderService.TryBeginProcessingAsync(b, seenByB));

        Assert.Equal(nameof(AcmeOrderStatus.Processing), seenByA.Status);
        Assert.Equal(EntityState.Unchanged, a.Entry(seenByA).State);
        Assert.Equal(nameof(AcmeOrderStatus.Processing), seenByB.Status);

        // The winner's later write of the outcome goes through the tracked entity as before.
        seenByA.Status = nameof(AcmeOrderStatus.Valid);
        await a.SaveChangesAsync();
        await using var read = Open();
        Assert.Equal(nameof(AcmeOrderStatus.Valid), (await read.AcmeOrders.SingleAsync(o => o.Id == orderId)).Status);
    }

    /// <summary>
    /// ACME set to a certificate profile its request profile does not allow refuses every
    /// finalize, so new-order refuses the order before any challenge is worked, answered with the
    /// problem finalize answers that refusal with; nothing is written. Allowed, the order is placed.
    /// </summary>
    [Fact]
    public async Task New_order_is_refused_for_a_pair_finalize_would_refuse_with_the_same_problem()
    {
        var allowedId = Guid.NewGuid();
        var rule = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Web TLS", SubjectDnRules = "[]", SanRules = "{}",
            DefaultCertProfileId = allowedId, AllowedCertProfileIds = $"[\"{allowedId}\"]",
        };
        var h = Build(prodRequestProfile: rule);
        h.Db.CertProfiles.Add(new CertProfileEntity { Id = allowedId, Name = "TLS Server" });
        await h.Db.SaveChangesAsync();
        var request = new CreateAcmeOrderRequest { Identifiers = [new AcmeIdentifier { Type = "dns", Value = "device-01.example.com" }] };

        var refused = await Assert.ThrowsAsync<ModularCA.Shared.Errors.ConfigurationValidationException>(
            () => h.Service.CreateAsync(Guid.NewGuid(), request, "https://ca.example.com", h.ProdCa));

        Assert.Equal(ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused, refused.Code);
        Assert.Empty(await h.Db.AcmeOrders.ToListAsync());
        Assert.Empty(await h.Db.AcmeAuthorizations.ToListAsync());
        var atNewOrder = AcmeProblems.ForFinalize(refused);
        var atFinalize = AcmeProblems.ForFinalize(new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.Refused,
            "refused", ModularCA.Shared.Enrollment.EnrollmentRefusalReason.IssuanceRefusedByProfile));
        Assert.Equal((atFinalize.Status, atFinalize.Type, atFinalize.Detail), (atNewOrder.Status, atNewOrder.Type, atNewOrder.Detail));

        rule.AllowedCertProfileIds = $"[\"{allowedId}\",\"{h.Db.CaProtocolConfigs.Single(c => c.CaId == h.ProdCa.Id).CertProfileId}\"]";
        await h.Db.SaveChangesAsync();
        Assert.NotNull(await h.Service.CreateAsync(Guid.NewGuid(), request, "https://ca.example.com", h.ProdCa));
    }
}
