using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Cmp;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// A validity period outside the certificate profile's maximum or minimum was refused with a bare
/// <see cref="Exception"/>: a 500 in the admin API and at EST, a CMP <c>systemFailure</c>, a 500
/// at ACME finalize. It is now a <see cref="ConfigurationValidationException"/> with
/// <see cref="ErrorCodes.ValidityExceedsProfileMaximum"/> or
/// <see cref="ErrorCodes.ValidityBelowProfileMinimum"/>, which the admin API answers 400 and each
/// protocol with its own failure. What is refused is unchanged.
/// </summary>
public sealed class IssuanceValidityRefusalTests
{
    private sealed class AlwaysMember : IEnrollmentPrincipalAuthorizer
    {
        public Task<bool> MayEnrollAsync(string username, Guid caId) => Task.FromResult(true);
    }

    /// <summary>An ECDSA root with EST and CMP enabled on it over the leaf profile, and the real pipeline over the real issuance.</summary>
    private sealed class World
    {
        public required NameConstraintIssuanceTests.IssuanceWorld W { get; init; }
        public required CertificateAuthorityEntity Ca { get; init; }
        public required X509Certificate CaCertificate { get; init; }
        public required EnrollmentPipeline Pipeline { get; init; }
        public required CaResolverService Resolver { get; init; }

        public static async Task<World> CreateAsync()
        {
            var w = EdDsa.SeededWorld();
            var ca = await EdDsa.RootAsync(w, "ECDSA", "Validity Root");
            var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
            foreach (var protocol in new[] { "EST", "CMP", "ACME" })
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
            return new World { W = w, Ca = ca, CaCertificate = EdDsa.CertificateOf(w, ca.CertificateId), Pipeline = pipeline, Resolver = resolver };
        }

        /// <summary>Gives the leaf profile a minimum validity longer than the ten-year maximum every request without an expiry is issued.</summary>
        public void RequireMoreThanTheDefault()
        {
            var leaf = W.Db.CertProfiles.Single(p => p.Id == W.LeafProfileId);
            leaf.ValidityPeriodMin = "P20Y";
            W.Db.SaveChanges();
        }
    }

    private static async Task<(NameConstraintIssuanceTests.IssuanceWorld World, CertificateAuthorityEntity Ca)> IssuanceWorldAsync()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        return (w, await w.CreateRootAsync("Validity Root", null, null));
    }

    /// <summary>An approved request under the leaf profile at <paramref name="ca"/>, not yet issued.</summary>
    private static Guid ApprovedRequest(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var csr = new Pkcs10CertificationRequest(new Asn1SignatureFactory("SHA256WITHECDSA", keys.Private, new SecureRandom()),
            new X509Name("CN=validity"), keys.Public, null);
        using var sw = new StringWriter();
        new Org.BouncyCastle.OpenSsl.PemWriter(sw).WriteObject(csr);
        var request = new CertRequestEntity
        {
            Id = Guid.NewGuid(), CSR = sw.ToString(), Subject = "CN=validity",
            SubjectAlternativeNames = JsonSerializer.Serialize(new[] { "DNS:validity.acme.test" }),
            Status = "Approved", KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            CertProfileId = w.LeafProfileId, SigningProfileId = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).Id,
        };
        w.Db.CertificateRequests.Add(request);
        w.Db.SaveChanges();
        return request.Id;
    }

    // ── issuance and reissue: the refusal the admin API answers 400 ─────────────────────────────

    [Fact]
    public async Task A_validity_past_the_profiles_maximum_is_refused_as_the_callers_error_and_nothing_is_issued()
    {
        var (w, ca) = await IssuanceWorldAsync();
        var csrId = ApprovedRequest(w, ca);
        var before = w.Db.Certificates.Count();

        var ex = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => w.Issuance.IssueCertificateAsync(csrId, null, DateTime.UtcNow.AddYears(11)));

        Assert.Equal(ErrorCodes.ValidityExceedsProfileMaximum, ex.Code);
        Assert.Equal(400, ex.Status);
        Assert.Equal(before, w.Db.Certificates.AsNoTracking().Count());
    }

    [Fact]
    public async Task A_validity_under_the_profiles_minimum_is_refused_as_the_callers_error()
    {
        var (w, ca) = await IssuanceWorldAsync();
        w.Db.CertProfiles.Single(p => p.Id == w.LeafProfileId).ValidityPeriodMin = "P60D";
        w.Db.SaveChanges();
        var csrId = ApprovedRequest(w, ca);

        var ex = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => w.Issuance.IssueCertificateAsync(csrId, null, DateTime.UtcNow.AddDays(30)));

        Assert.Equal(ErrorCodes.ValidityBelowProfileMinimum, ex.Code);
        Assert.Equal(400, ex.Status);
    }

    [Fact]
    public async Task A_reissue_past_the_profiles_maximum_is_refused_and_the_original_stays_in_service()
    {
        var (w, ca) = await IssuanceWorldAsync();
        var csrId = ApprovedRequest(w, ca);
        await w.Issuance.IssueCertificateAsync(csrId, null, DateTime.UtcNow.AddDays(30));
        var issuedId = w.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == csrId).IssuedCertificateId!.Value;

        var ex = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => w.Issuance.ReissueCertificateAsync(null, null, csrId, null, DateTime.UtcNow.AddYears(11)));

        Assert.Equal(ErrorCodes.ValidityExceedsProfileMaximum, ex.Code);
        var original = w.Db.Certificates.AsNoTracking().Single(c => c.CertificateId == issuedId);
        Assert.False(original.Revoked);
        Assert.False(original.IsReissued);
    }

    /// <summary>
    /// A renewal of a certificate revoked or put on hold after the renewal was requested (one an
    /// approver held) is not issued when the approver acts.
    /// </summary>
    [Fact]
    public async Task A_renewal_of_a_certificate_revoked_since_it_was_requested_is_not_issued_at_approval()
    {
        var (w, ca) = await IssuanceWorldAsync();
        var firstId = ApprovedRequest(w, ca);
        await w.Issuance.IssueCertificateAsync(firstId, null, DateTime.UtcNow.AddDays(30));
        var renewedId = w.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == firstId).IssuedCertificateId!.Value;
        var renewalId = ApprovedRequest(w, ca);
        w.Db.CertificateRequests.Single(r => r.Id == renewalId).RenewalOfCertificateId = renewedId;
        var renewed = w.Db.Certificates.Single(c => c.CertificateId == renewedId);
        renewed.Revoked = true;
        renewed.RevocationReason = "KeyCompromise";
        renewed.RevocationDate = DateTime.UtcNow;
        w.Db.SaveChanges();
        var before = w.Db.Certificates.Count();

        var ex = await Assert.ThrowsAsync<ResourceConflictException>(
            () => w.Issuance.IssueCertificateAsync(renewalId, null, DateTime.UtcNow.AddDays(30)));

        Assert.Equal(ErrorCodes.RenewedCertificateRevoked, ex.Code);
        Assert.Equal(before, w.Db.Certificates.AsNoTracking().Count());
    }

    [Fact]
    public void The_validity_refusals_are_the_four_codes_the_protocols_render_as_their_own()
    {
        Assert.True(ErrorCodes.IsValidityRefusal(ErrorCodes.ValidityExceedsProfileMaximum));
        Assert.True(ErrorCodes.IsValidityRefusal(ErrorCodes.ValidityBelowProfileMinimum));
        Assert.True(ErrorCodes.IsValidityRefusal(ErrorCodes.ValidityExceedsSpaceCeiling));
        Assert.True(ErrorCodes.IsValidityRefusal(ErrorCodes.IssuingCaExpiresTooSoon));
        Assert.False(ErrorCodes.IsValidityRefusal(ErrorCodes.ConfigurationRefused));
        Assert.False(ErrorCodes.IsValidityRefusal(null));
    }

    // ── EST: the refusal reaches the controller as one it answers 400 ──────────────────────────

    [Fact]
    public async Task Est_refuses_a_validity_under_the_profiles_minimum_as_a_request_refusal_not_a_fault()
    {
        var world = await World.CreateAsync();
        world.RequireMoreThanTheDefault();
        var profiles = new ProfileResolutionService(world.W.Db, NullLogger<ProfileResolutionService>.Instance);
        var est = new EstService(world.W.Db, world.W.World.Keystore, world.Resolver, InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(),
            new RequestProfileValidationService(world.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            world.Pipeline, NullLogger<EstService>.Instance);
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");

        var ex = await Assert.ThrowsAsync<ConfigurationValidationException>(() => est.SimpleEnrollAsync(
            Convert.ToBase64String(Csr(keys, "sensor-01.acme.test").GetDerEncoded()), world.Ca.Label, "10.0.0.5",
            clientCert: null, isAuthenticated: true, callerUsername: "sensor-01.acme.test"));

        Assert.Equal(ErrorCodes.ValidityBelowProfileMinimum, ex.Code);
    }

    /// <summary>EST enrollment at a CA beneath a disabled CA is refused, and nothing is issued.</summary>
    [Fact]
    public async Task Est_refuses_enrollment_at_a_ca_beneath_a_disabled_ca()
    {
        var world = await World.CreateAsync();
        var stopped = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Stopped Above", Label = "stopped-above", IsEnabled = false };
        world.W.Db.CertificateAuthorities.Add(stopped);
        world.W.Db.CertificateAuthorities.Single(c => c.Id == world.Ca.Id).ParentCaId = stopped.Id;
        world.W.Db.SaveChanges();
        var certificates = world.W.Db.Certificates.Count();
        var profiles = new ProfileResolutionService(world.W.Db, NullLogger<ProfileResolutionService>.Instance);
        var est = new EstService(world.W.Db, world.W.World.Keystore, world.Resolver, InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(),
            new RequestProfileValidationService(world.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            world.Pipeline, NullLogger<EstService>.Instance);
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");

        await Assert.ThrowsAnyAsync<Exception>(() => est.SimpleEnrollAsync(
            Convert.ToBase64String(Csr(keys, "sensor-02.acme.test").GetDerEncoded()), world.Ca.Label, "10.0.0.5",
            clientCert: null, isAuthenticated: true, callerUsername: "sensor-02.acme.test"));

        Assert.Equal(certificates, world.W.Db.Certificates.Count());
        Assert.DoesNotContain("Stopped Above", string.Join(" ", world.W.Db.CertificateRequests.Select(r => r.RejectionReason ?? "")));
    }

    // ── CMP: rejection with badCertTemplate, not systemFailure ─────────────────────────────────

    private static readonly AlgorithmIdentifier Sha256 = new(NistObjectIdentifiers.IdSha256, DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacSha256 = new(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);

    /// <summary>Records the CMP rows written: operation, whether a success, and the error.</summary>
    public class RecordingCmpAudit : DispatchProxy
    {
        public List<(string Operation, bool Success, string? Error)> Rows { get; } = [];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(IProtocolAuditService.LogCmpAsync))
            {
                var names = targetMethod.GetParameters().Select(p => p.Name).ToList();
                Rows.Add(((string)args![0]!, (bool)args[names.IndexOf("success")]!, (string?)args[names.IndexOf("errorMessage")]));
            }
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task Cmp_rejects_a_validity_under_the_profiles_minimum_with_bad_cert_template()
    {
        var world = await World.CreateAsync();
        world.RequireMoreThanTheDefault();
        var tokens = new EnrollmentTokenService(world.W.Db, world.W.Signer);
        var audit = DispatchProxy.Create<IProtocolAuditService, RecordingCmpAudit>();
        var cmp = new CmpService(world.W.Db,
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(), world.Resolver,
            audit, world.Pipeline, tokens, NullLogger<CmpService>.Instance, world.W.Signer);
        var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "device-ref", TimeSpan.FromHours(1), 0, world.Ca.Id, world.Ca.SpaceId);
        var before = world.W.Db.Certificates.Count();

        var answer = PkiMessage.GetInstance(Asn1Object.FromByteArray(await cmp.ProcessRequestAsync(
            InitializationRequest(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"), "CN=plc-01.acme.test",
                world.CaCertificate.SubjectDN.ToString(), System.Text.Encoding.UTF8.GetBytes(secret), "device-ref"),
            world.Ca.Label, "10.0.0.5")));

        Assert.Equal(PkiBody.TYPE_INIT_REP, answer.Body.Type);
        var reply = Assert.Single(CertRepMessage.GetInstance(answer.Body.Content).GetResponse());
        Assert.Equal(2, reply.Status.Status.IntValueExact);
        var bits = reply.Status.FailInfo.GetBytes();
        Assert.True(bits.Length > 2 && (bits[2] & 0x10) != 0, "badCertTemplate (19) is set");
        Assert.False(bits.Length > 3 && (bits[3] & 0x40) != 0, "systemFailure (25) is not set");
        Assert.Null(reply.CertifiedKeyPair);
        Assert.Equal(before, world.W.Db.Certificates.AsNoTracking().Count());

        // Written on the CMP tab as the rejection it is, and the request row closed.
        var row = Assert.Single(((RecordingCmpAudit)(object)audit).Rows, r => !r.Success);
        Assert.Equal("IRRejected", row.Operation);
        Assert.Contains("minimum", row.Error);
        Assert.Equal("Rejected", world.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Subject.Contains("plc-01")).Status);
    }

    /// <summary>
    /// A CMP subject is encoded again from its text, so a country the template holds as a
    /// UTF8String outside ASCII would be issued as '?'. With no request profile and no overrides it
    /// is rejected, the row closed and the refusal audited once.
    /// </summary>
    [Fact]
    public async Task Cmp_rejects_a_subject_its_certificate_would_not_carry_and_closes_the_row()
    {
        var world = await World.CreateAsync();
        var tokens = new EnrollmentTokenService(world.W.Db, world.W.Signer);
        var audit = DispatchProxy.Create<IProtocolAuditService, RecordingCmpAudit>();
        var cmp = new CmpService(world.W.Db,
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(), world.Resolver,
            audit, world.Pipeline, tokens, NullLogger<CmpService>.Instance, world.W.Signer);
        var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "device-ref", TimeSpan.FromHours(1), 0, world.Ca.Id, world.Ca.SpaceId);
        var before = world.W.Db.Certificates.Count();

        async Task<CertResponse> SendAsync(string country)
        {
            var answer = PkiMessage.GetInstance(Asn1Object.FromByteArray(await cmp.ProcessRequestAsync(
                InitializationRequest(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"), "CN=plc-02.acme.test",
                    world.CaCertificate.SubjectDN.ToString(), System.Text.Encoding.UTF8.GetBytes(secret), "device-ref",
                    Utf8Name("plc-02.acme.test", country)),
                world.Ca.Label, "10.0.0.5")));
            return Assert.Single(CertRepMessage.GetInstance(answer.Body.Content).GetResponse());
        }

        var reply = await SendAsync("\u00C9U");
        Assert.Equal(2, reply.Status.Status.IntValueExact);
        Assert.Null(reply.CertifiedKeyPair);
        Assert.Equal(before, world.W.Db.Certificates.AsNoTracking().Count());
        var row = Assert.Single(((RecordingCmpAudit)(object)audit).Rows, r => !r.Success);
        Assert.Contains("'C'", row.Error);
        Assert.Equal("Rejected", world.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Subject.Contains("plc-02")).Status);

        // The same subject with an ASCII country is issued.
        Assert.NotNull((await SendAsync("US")).CertifiedKeyPair);
    }

    /// <summary>EST builds the subject from the CSR's own encoding, so a UTF8String country outside ASCII is issued as it is.</summary>
    [Fact]
    public async Task Est_issues_a_csrs_utf8_country_as_the_csr_holds_it()
    {
        var world = await World.CreateAsync();
        var profiles = new ProfileResolutionService(world.W.Db, NullLogger<ProfileResolutionService>.Instance);
        var est = new EstService(world.W.Db, world.W.World.Keystore, world.Resolver, InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(),
            new RequestProfileValidationService(world.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            world.Pipeline, NullLogger<EstService>.Instance);
        var csr = Csr(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"), "sensor-03.acme.test", Utf8Name("sensor-03.acme.test", "\u00C9U"));

        await est.SimpleEnrollAsync(Convert.ToBase64String(csr.GetDerEncoded()), world.Ca.Label, "10.0.0.5",
            clientCert: null, isAuthenticated: true, callerUsername: "sensor-03.acme.test");

        var issued = world.W.Db.CertificateRequests.AsNoTracking().Include(r => r.IssuedCertificate).Single(r => r.Subject.Contains("sensor-03"));
        Assert.Contains(SubjectDnText.EncodedValues(CertificateUtil.ParseFromPem(issued.IssuedCertificate!.Pem).SubjectDN),
            a => a.Key.Equals(X509Name.C) && a.Value == "\u00C9U");
    }

    /// <summary>A common name and a country, each a UTF8String.</summary>
    private static X509Name Utf8Name(string commonName, string country) => X509Name.GetInstance(new DerSequence(
        new DerSet(new DerSequence(X509Name.CN, new DerUtf8String(commonName))),
        new DerSet(new DerSequence(X509Name.C, new DerUtf8String(country)))));

    private static byte[] Random(int n)
    {
        var bytes = new byte[n];
        new SecureRandom().NextBytes(bytes);
        return bytes;
    }

    /// <summary>An ir for one certificate over <paramref name="keys"/>, protected by a MAC from the shared secret.</summary>
    private static byte[] InitializationRequest(AsymmetricCipherKeyPair keys, string subject, string caSubject, byte[] secret, string reference, X509Name? templateSubject = null)
    {
        var template = new CertTemplateBuilder()
            .SetSubject(templateSubject ?? new X509Name(subject))
            .SetSubjectPublicKeyInfo(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keys.Public))
            .Build();
        var certRequest = new CertRequest(DerInteger.ValueOf(0), template, null);
        var algorithm = KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public);
        var popSigner = SignerUtilities.GetSigner(algorithm);
        popSigner.Init(true, keys.Private);
        var toSign = certRequest.GetDerEncoded();
        popSigner.BlockUpdate(toSign, 0, toSign.Length);
        var popo = new ProofOfPossession(new PopoSigningKey(null,
            Org.BouncyCastle.Operators.Utilities.DefaultSignatureAlgorithmFinder.Instance.Find(algorithm),
            new DerBitString(popSigner.GenerateSignature())));
        var body = new PkiBody(PkiBody.TYPE_INIT_REQ, new CertReqMessages(new CertReqMsg(certRequest, popo, null)));

        var salt = Random(16);
        const int iterations = 1000;
        var header = new PkiHeaderBuilder(PkiHeader.CMP_2000, new GeneralName(new X509Name(subject)), new GeneralName(new X509Name(caSubject)))
            .SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow))
            .SetTransactionID(new DerOctetString(Random(16)))
            .SetSenderNonce(new DerOctetString(Random(16)))
            .SetSenderKID(new DerOctetString(System.Text.Encoding.UTF8.GetBytes(reference)))
            .SetProtectionAlg(new AlgorithmIdentifier(new DerObjectIdentifier("1.2.840.113533.7.66.13"),
                new PbmParameter(salt, Sha256, iterations, HmacSha256)))
            .Build();
        var mac = MacUtilities.GetMac(HmacSha256.Algorithm);
        mac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(CmpService.DerivePbmKey(secret, salt, Sha256, iterations)));
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        mac.BlockUpdate(protectedPart, 0, protectedPart.Length);
        var tag = new byte[mac.GetMacSize()];
        mac.DoFinal(tag, 0);
        return new PkiMessage(header, body, new DerBitString(tag)).GetDerEncoded();
    }

    private static Pkcs10CertificationRequest Csr(AsymmetricCipherKeyPair keys, string dnsName, X509Name? subject = null)
    {
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, dnsName)));
        var attributes = new DerSet(new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions.Generate())));
        return new Pkcs10CertificationRequest(
            new Asn1SignatureFactory(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public), keys.Private, new SecureRandom()),
            subject ?? new X509Name($"CN={dnsName}"), keys.Public, attributes);
    }

    // ── ACME: finalize answers 400 malformed ───────────────────────────────────────────────────

    /// <summary>An order service that owns every order for one account and refuses every finalize with <see cref="Refusal"/>.</summary>
    // ── ACME newOrder: the order's dates are checked when it is placed, by finalize's code ──────

    private sealed class PermissiveCaa : ICaaCheckService
    {
        public Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard) => Task.FromResult(true);
    }

    private static ModularCA.Core.Services.Acme.AcmeOrderService AcmeOrders(World world)
        => new(world.W.Db, InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(), world.Pipeline, new PermissiveCaa());

    private static CreateAcmeOrderRequest OrderFor(string name, DateTime? notBefore, DateTime? notAfter) => new()
    {
        Identifiers = [new AcmeIdentifier { Type = "dns", Value = name }],
        NotBefore = notBefore,
        NotAfter = notAfter,
    };

    /// <summary>
    /// An order whose notAfter is past the profile's maximum, or already past, is refused when it
    /// is placed, with the refusal finalize would make, and nothing is written.
    /// </summary>
    [Theory]
    [InlineData(11 * 365, ErrorCodes.ValidityExceedsProfileMaximum)]
    [InlineData(-1, ErrorCodes.ValidityBelowProfileMinimum)]
    public async Task Acme_new_order_refuses_dates_finalize_would_refuse(int days, string code)
    {
        var world = await World.CreateAsync();

        var refusal = await Assert.ThrowsAnyAsync<RequestValidationException>(() => AcmeOrders(world).CreateAsync(
            Guid.NewGuid(), OrderFor("device.acme.test", null, DateTime.UtcNow.AddDays(days)), "https://ca.example", world.Ca));

        Assert.Equal(code, refusal.Code);
        Assert.Empty(world.W.Db.AcmeOrders);
        Assert.Empty(world.W.Db.AcmeAuthorizations);
    }

    /// <summary>
    /// An order whose dates pass newOrder is issued at finalize for those dates: the two checks are
    /// one. An order naming no dates is not checked at newOrder at all.
    /// </summary>
    [Fact]
    public async Task Acme_an_order_that_passes_new_order_is_issued_for_its_dates_at_finalize()
    {
        var world = await World.CreateAsync();
        var acme = AcmeOrders(world);
        var notAfter = DateTime.UtcNow.AddDays(30);

        var dto = await acme.CreateAsync(Guid.NewGuid(), OrderFor("device.acme.test", null, notAfter), "https://ca.example", world.Ca);
        var order = world.W.Db.AcmeOrders.Single(o => o.Id == dto.Id);
        order.Status = "Ready";
        foreach (var authz in world.W.Db.AcmeAuthorizations.Where(a => a.OrderId == order.Id))
            authz.Status = "Valid";
        world.W.Db.SaveChanges();

        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var csr = Convert.ToBase64String(Csr(keys, "device.acme.test").GetDerEncoded()).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var finalized = await acme.FinalizeAsync(order.Id, csr, "https://ca.example", world.Ca);

        Assert.Equal("valid", finalized.Status);
        var issued = world.W.Db.Certificates.AsNoTracking().Single(c => c.CertificateId == world.W.Db.AcmeOrders.AsNoTracking().Single(o => o.Id == order.Id).CertificateId);
        Assert.InRange((issued.NotAfter - notAfter).Duration().TotalSeconds, 0, 2);

        await acme.CreateAsync(Guid.NewGuid(), OrderFor("other.acme.test", null, null), "https://ca.example", world.Ca);
        Assert.Equal(2, world.W.Db.AcmeOrders.Count());
    }

    /// <summary>The controller answers a newOrder refused for its dates 400 malformed, naming no limit.</summary>
    [Fact]
    public async Task Acme_new_order_answers_a_date_refusal_400_malformed()
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeOrderController");
        var account = Guid.NewGuid();
        var orders = DispatchProxy.Create<IAcmeOrderService, RefusingOrders>();
        ((RefusingOrders)(object)orders).Account = account;
        ((RefusingOrders)(object)orders).Refusal = new ConfigurationValidationException("Max allowed: P90D (profile Secret-Profile)", ErrorCodes.ValidityExceedsProfileMaximum);
        var db = InMemoryDbContextFactory.Create();
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "prod", Label = "prod", IsEnabled = true, SpaceId = Guid.NewGuid() };
        db.CertificateAuthorities.Add(ca);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { Id = Guid.NewGuid(), CaId = ca.Id, Protocol = "ACME", IsEnabled = true });
        db.SaveChanges();
        var controller = (ControllerBase)Activator.CreateInstance(type,
            orders,
            InstanceCeremonyEndpointTests.Fake<IAcmeAuthorizationService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(),
            InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(),
            InstanceCeremonyEndpointTests.Fake<IAcmeAccountRateLimiter>.Create(),
            new RecordingAuditService(),
            typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null)!,
            new SystemConfig(),
            db)!;
        var http = new DefaultHttpContext();
        http.Items["AcmeJws"] = new AcmeJwsPayload
        {
            AccountId = account,
            Payload = JsonSerializer.Serialize(new { identifiers = new[] { new { type = "dns", value = "device.acme.test" } }, notAfter = DateTime.UtcNow.AddYears(11) }),
        };
        http.Items["AcmeCa"] = ca;
        controller.ControllerContext = new ControllerContext { HttpContext = http };

        var result = Assert.IsAssignableFrom<ObjectResult>(await (Task<IActionResult>)type.GetMethod("NewOrder")!.Invoke(controller, [])!);

        Assert.Equal(400, result.StatusCode);
        var problem = Assert.IsType<AcmeErrorResponse>(result.Value);
        Assert.Equal("urn:ietf:params:acme:error:malformed", problem.Type);
        Assert.DoesNotContain("Secret-Profile", problem.Detail);
        Assert.DoesNotContain("P90D", problem.Detail);
    }

    /// <summary>A rate limiter whose new-order and finalize budgets are spent for the next 30 minutes.</summary>
    public class SpentLimiter : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod!.Name switch
        {
            nameof(IAcmeAccountRateLimiter.TryRecordNewOrderAsync) or nameof(IAcmeAccountRateLimiter.TryRecordFinalizeAsync) => Task.FromResult(false),
            nameof(IAcmeAccountRateLimiter.NewOrderRetryAfterAsync) or nameof(IAcmeAccountRateLimiter.FinalizeRetryAfterAsync) => Task.FromResult<TimeSpan?>(TimeSpan.FromMinutes(30)),
            _ => Task.FromResult(true),
        };
    }

    /// <summary>Every 429 from new-order and finalize carries a Retry-After from the limiter's window.</summary>
    [Theory]
    [InlineData("NewOrder")]
    [InlineData("FinalizeOrder")]
    public async Task Acme_rate_limit_refusals_say_when_to_retry(string action)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeOrderController");
        var account = Guid.NewGuid();
        var orders = DispatchProxy.Create<IAcmeOrderService, RefusingOrders>();
        ((RefusingOrders)(object)orders).Account = account;
        ((RefusingOrders)(object)orders).Refusal = new InvalidOperationException("not reached");
        var db = InMemoryDbContextFactory.Create();
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "prod", Label = "prod", IsEnabled = true, SpaceId = Guid.NewGuid() };
        db.CertificateAuthorities.Add(ca);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { Id = Guid.NewGuid(), CaId = ca.Id, Protocol = "ACME", IsEnabled = true });
        db.SaveChanges();
        var controller = (ControllerBase)Activator.CreateInstance(type,
            orders,
            InstanceCeremonyEndpointTests.Fake<IAcmeAuthorizationService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(),
            InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(),
            DispatchProxy.Create<IAcmeAccountRateLimiter, SpentLimiter>(),
            new RecordingAuditService(),
            typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null)!,
            new SystemConfig(),
            db)!;
        var http = new DefaultHttpContext();
        http.Items["AcmeJws"] = new AcmeJwsPayload
        {
            AccountId = account,
            Payload = action == "NewOrder"
                ? JsonSerializer.Serialize(new { identifiers = new[] { new { type = "dns", value = "device.acme.test" } } })
                : JsonSerializer.Serialize(new { csr = "AAAA" }),
        };
        http.Items["AcmeCa"] = ca;
        controller.ControllerContext = new ControllerContext { HttpContext = http };
        object?[] args = action == "NewOrder" ? [] : [Guid.NewGuid()];

        var result = Assert.IsAssignableFrom<ObjectResult>(await (Task<IActionResult>)type.GetMethod(action)!.Invoke(controller, args)!);

        Assert.Equal(429, result.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:rateLimited", Assert.IsType<AcmeErrorResponse>(result.Value).Type);
        Assert.Equal("1800", http.Response.Headers.RetryAfter.ToString());
    }

    public class RefusingOrders : DispatchProxy
    {
        public Guid Account { get; set; }
        public Exception Refusal { get; set; } = null!;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod!.Name switch
        {
            nameof(IAcmeOrderService.GetAccountIdForOrderAsync) => Task.FromResult<Guid?>(Account),
            nameof(IAcmeOrderService.FinalizeAsync) => Task.FromException<AcmeOrderDto>(Refusal),
            nameof(IAcmeOrderService.CreateAsync) => Task.FromException<AcmeOrderDto>(Refusal),
            _ => throw new NotSupportedException(targetMethod.Name),
        };
    }

    private static async Task<ObjectResult> FinalizeRefusedWith(Exception refusal)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeOrderController");
        var account = Guid.NewGuid();
        var orders = DispatchProxy.Create<IAcmeOrderService, RefusingOrders>();
        ((RefusingOrders)(object)orders).Account = account;
        ((RefusingOrders)(object)orders).Refusal = refusal;
        var controller = (ControllerBase)Activator.CreateInstance(type,
            orders,
            InstanceCeremonyEndpointTests.Fake<IAcmeAuthorizationService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(),
            InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(),
            InstanceCeremonyEndpointTests.Fake<IAcmeAccountRateLimiter>.Create(),
            new RecordingAuditService(),
            typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null)!,
            new SystemConfig(),
            InMemoryDbContextFactory.Create())!;
        var http = new DefaultHttpContext();
        http.Items["AcmeJws"] = new AcmeJwsPayload { Payload = JsonSerializer.Serialize(new { csr = "AAAA" }), AccountId = account };
        http.Items["AcmeCa"] = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "prod", Label = "prod", SpaceId = Guid.NewGuid() };
        controller.ControllerContext = new ControllerContext { HttpContext = http };
        var result = await (Task<IActionResult>)type.GetMethod("FinalizeOrder")!.Invoke(controller, [Guid.NewGuid()])!;
        return Assert.IsAssignableFrom<ObjectResult>(result);
    }

    [Theory]
    [InlineData(ErrorCodes.ValidityExceedsProfileMaximum)]
    [InlineData(ErrorCodes.ValidityBelowProfileMinimum)]
    [InlineData(ErrorCodes.IssuingCaExpiresTooSoon)]
    public async Task Acme_finalize_answers_a_validity_refusal_400_malformed_without_the_servers_reason(string code)
    {
        var result = await FinalizeRefusedWith(new ConfigurationValidationException("profile Secret-Profile allows P90D", code));

        Assert.Equal(400, result.StatusCode);
        var error = Assert.IsType<AcmeErrorResponse>(result.Value);
        Assert.Equal("urn:ietf:params:acme:error:malformed", error.Type);
        Assert.DoesNotContain("Secret-Profile", error.Detail);
    }

    [Fact]
    public async Task Acme_finalize_answers_a_ca_that_cannot_issue_403_unauthorized()
    {
        var result = await FinalizeRefusedWith(new ConfigurationValidationException("space 'Secret' disabled", ErrorCodes.SpaceDisabled));

        Assert.Equal(403, result.StatusCode);
        var problem = Assert.IsType<AcmeErrorResponse>(result.Value);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", problem.Type);
        Assert.DoesNotContain("Secret", problem.Detail);
    }
}
