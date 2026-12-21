using System.Reflection;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.AspNetCore.DataProtection;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Cmp;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.BulkReissue;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// A public key that a certificate of the instance was revoked for as compromised (key compromise,
/// or CA or AA compromise of a CA certificate) is not certified again, under any CA, by any path:
/// issuance itself, a reissue (its dry run included), a console CSR upload, and the enrollment
/// protocols through the pipeline, each answering in its own terms. A hold, a superseded or other
/// revocation, a released hold, and CA or AA compromise of an end-entity certificate do not count.
/// The refusal names no certificate; the audit row under the requesting CA names the revoked
/// certificate only when it is that CA's, and a second row under its own CA names it.
/// </summary>
public sealed class CompromisedKeyRefusalTests
{
    private sealed class AlwaysMember : IEnrollmentPrincipalAuthorizer
    {
        public Task<bool> MayEnrollAsync(string username, Guid caId) => Task.FromResult(true);
    }

    /// <summary>Two ECDSA roots, the first with EST, CMP and ACME enabled over the leaf profile, and the real pipeline over the real issuance.</summary>
    private sealed class World
    {
        public required NameConstraintIssuanceTests.IssuanceWorld W { get; init; }
        public required CertificateAuthorityEntity Ca { get; init; }
        public required CertificateAuthorityEntity OtherCa { get; init; }
        public required X509Certificate CaCertificate { get; init; }
        public required EnrollmentPipeline Pipeline { get; init; }
        public required CaResolverService Resolver { get; init; }
        public required RecordingAuditService Audit { get; init; }

        public static async Task<World> CreateAsync()
        {
            var audit = new RecordingAuditService();
            var w = new NameConstraintIssuanceTests.IssuanceWorld(issuanceAudit: audit);
            var ca = await w.CreateRootAsync("Compromise Root", null, null);
            var other = await w.CreateRootAsync("Other Root", null, null);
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
            return new World
            {
                W = w, Ca = ca, OtherCa = other, CaCertificate = EdDsa.CertificateOf(w, ca.CertificateId),
                Pipeline = pipeline, Resolver = resolver, Audit = audit,
            };
        }

        /// <summary>Issues a leaf over <paramref name="keys"/> at <paramref name="ca"/> and revokes it for <paramref name="reason"/>; returns its row.</summary>
        public async Task<CertificateEntity> IssueAndRevokeAsync(CertificateAuthorityEntity ca, AsymmetricCipherKeyPair keys, string reason, string subject = "CN=first")
        {
            await W.IssueLeafAsync(ca, subject, ["DNS:first.acme.test"], keys: keys);
            var id = W.Db.CertificateRequests.AsNoTracking().Where(r => r.Subject == subject).OrderByDescending(r => r.SubmittedAt)
                .Select(r => r.IssuedCertificateId).First()!.Value;
            var row = W.Db.Certificates.Single(c => c.CertificateId == id);
            row.Revoked = true;
            row.RevocationReason = reason;
            row.RevocationDate = DateTime.UtcNow;
            W.Db.SaveChanges();
            return row;
        }
    }

    private static AsymmetricCipherKeyPair NewKey() => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");

    // ── the guard itself ───────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("KeyCompromise", true)]
    [InlineData("keyCompromise", true)]
    [InlineData("CACompromise", true)]
    [InlineData("AaCompromise", true)]
    [InlineData("CertificateHold", false)]
    [InlineData("Superseded", false)]
    [InlineData("AffiliationChanged", false)]
    [InlineData(null, false)]
    public void Only_key_CA_and_AA_compromise_make_a_key_compromised(string? reason, bool compromised)
        => Assert.Equal(compromised, CompromisedKeyGuard.IsCompromiseReason(reason));

    /// <summary>A key is matched on what it is: a compressed EC point is the same key as the uncompressed one.</summary>
    [Fact]
    public void An_ec_key_has_one_fingerprint_however_its_point_is_encoded()
    {
        var key = (ECPublicKeyParameters)NewKey().Public;
        var compressed = new ECPublicKeyParameters(key.AlgorithmName, key.Parameters.Curve.DecodePoint(key.Q.GetEncoded(true)), key.PublicKeyParamSet);

        Assert.Equal(CompromisedKeyGuard.Fingerprint(key), CompromisedKeyGuard.Fingerprint(compressed));
        Assert.NotEqual(CompromisedKeyGuard.Fingerprint(key), CompromisedKeyGuard.Fingerprint(NewKey().Public));
    }

    // ── issuance: every path ends here ─────────────────────────────────────────────────────────

    [Theory]
    [InlineData("KeyCompromise")]
    [InlineData("keyCompromise")]
    public async Task Issuance_refuses_a_key_revoked_as_compromised_under_another_CA_and_names_no_certificate(string reason)
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        var compromised = await world.IssueAndRevokeAsync(world.OtherCa, keys, reason);
        var before = world.W.Db.Certificates.Count();

        var ex = await Assert.ThrowsAsync<InvalidRequestException>(() => world.W.IssueLeafAsync(world.Ca, "CN=again", ["DNS:again.acme.test"], keys: keys));

        Assert.Equal(ErrorCodes.KeyRevokedForCompromise, ex.Code);
        Assert.Equal(400, ex.Status);
        Assert.Equal(CompromisedKeyGuard.RefusalMessage, ex.Message);
        Assert.DoesNotContain(compromised.SerialNumber, ex.Message);
        Assert.Equal(before, world.W.Db.Certificates.AsNoTracking().Count());
        var rows = world.Audit.Scoped.Where(r => r.Action == AuditActionType.CompromisedKeyRefused).ToList();
        Assert.Equal(2, rows.Count);
        var requester = Assert.Single(rows, r => r.CaId == world.Ca.Id);
        Assert.DoesNotContain(compromised.CertificateId.ToString(), JsonSerializer.Serialize(requester.Details));
        Assert.DoesNotContain(compromised.SerialNumber, JsonSerializer.Serialize(requester.Details) + requester.TargetId);
        var owner = Assert.Single(rows, r => r.CaId == world.OtherCa.Id);
        Assert.Contains(compromised.CertificateId.ToString(), JsonSerializer.Serialize(owner.Details));
        Assert.Null(owner.ActorUserId);
    }

    /// <summary>Under the same CA one row says it all, naming the revoked certificate.</summary>
    [Fact]
    public async Task A_refusal_under_the_compromised_certificates_own_CA_is_one_row_that_names_it()
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        var compromised = await world.IssueAndRevokeAsync(world.Ca, keys, "KeyCompromise");

        await Assert.ThrowsAsync<InvalidRequestException>(() => world.W.IssueLeafAsync(world.Ca, "CN=again", ["DNS:again.acme.test"], keys: keys));

        var row = Assert.Single(world.Audit.Scoped, r => r.Action == AuditActionType.CompromisedKeyRefused);
        Assert.Equal(world.Ca.Id, row.CaId);
        Assert.Contains(compromised.CertificateId.ToString(), JsonSerializer.Serialize(row.Details));
    }

    /// <summary>
    /// CA or AA compromise of an end-entity certificate says its issuer was compromised, not its
    /// key: the key may be certified again under another CA, and a live certificate over it is
    /// reissued with it, which is how the leaves of a compromised CA are moved in bulk.
    /// </summary>
    [Theory]
    [InlineData("CACompromise")]
    [InlineData("AaCompromise")]
    public async Task CA_or_AA_compromise_of_an_end_entity_certificate_does_not_make_its_key_compromised(string reason)
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        await world.W.IssueLeafAsync(world.Ca, "CN=keeper", ["DNS:keeper.acme.test"], keys: keys);
        var keeperRequest = world.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Subject == "CN=keeper");
        await world.IssueAndRevokeAsync(world.Ca, keys, reason);

        var again = await world.W.IssueLeafAsync(world.OtherCa, "CN=again", ["DNS:again.acme.test"], keys: keys);
        var reissued = await world.W.Issuance.ReissueCertificateAsync(null, null, keeperRequest.Id, null, null);

        Assert.Contains("BEGIN CERTIFICATE", again.Pem);
        Assert.NotNull(reissued);
        Assert.Null(await new CompromisedKeyGuard(world.W.Db).FindAsync(keys.Public));
        Assert.DoesNotContain(world.Audit.Scoped, r => r.Action == AuditActionType.CompromisedKeyRefused);
    }

    /// <summary>A CA certificate revoked for CA compromise makes the CA's key compromised.</summary>
    [Fact]
    public async Task CA_compromise_of_a_CA_certificate_makes_its_key_compromised()
    {
        var world = await World.CreateAsync();
        var row = world.W.Db.Certificates.Single(c => c.CertificateId == world.OtherCa.CertificateId);
        row.Revoked = true;
        row.RevocationReason = "CACompromise";
        row.RevocationDate = DateTime.UtcNow;
        world.W.Db.SaveChanges();

        var match = await new CompromisedKeyGuard(world.W.Db).FindAsync(EdDsa.CertificateOf(world.W, world.OtherCa.CertificateId).GetPublicKey());

        Assert.NotNull(match);
        Assert.Equal(world.OtherCa.Id, match!.CaId);
    }

    [Theory]
    [InlineData("CertificateHold")]
    [InlineData("Superseded")]
    [InlineData("AffiliationChanged")]
    [InlineData("CACompromise")]
    [InlineData(null)]
    public async Task Issuance_certifies_a_key_whose_certificate_is_on_hold_released_or_revoked_for_another_reason(string? reason)
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        var first = await world.IssueAndRevokeAsync(world.OtherCa, keys, reason ?? "CertificateHold");
        if (reason == null)
        {
            // Released from hold: no longer revoked, no reason.
            first.Revoked = false;
            first.RevocationReason = null;
            world.W.Db.SaveChanges();
        }

        var issued = await world.W.IssueLeafAsync(world.Ca, "CN=again", ["DNS:again.acme.test"], keys: keys);

        Assert.Contains("BEGIN CERTIFICATE", issued.Pem);
    }

    // ── reissue, and the bulk reissue's dry run ────────────────────────────────────────────────

    [Fact]
    public async Task A_reissue_of_a_certificate_whose_key_was_revoked_as_compromised_under_another_is_refused_before_anything_changes()
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        await world.W.IssueLeafAsync(world.Ca, "CN=keeper", ["DNS:keeper.acme.test"], keys: keys);
        var keeperRequest = world.W.Db.CertificateRequests.AsNoTracking().Single(r => r.Subject == "CN=keeper");
        await world.IssueAndRevokeAsync(world.OtherCa, keys, "KeyCompromise");
        var before = world.W.Db.Certificates.Count();

        var ex = await Assert.ThrowsAsync<InvalidRequestException>(() => world.W.Issuance.ReissueCertificateAsync(null, null, keeperRequest.Id, null, null));
        var dryRun = await Assert.ThrowsAsync<InvalidRequestException>(() => world.W.Issuance.ReissueAsync(
            keeperRequest.IssuedCertificateId!.Value, new ReissueOptions { DryRun = true }));

        Assert.Equal(ErrorCodes.KeyRevokedForCompromise, ex.Code);
        Assert.Equal(ErrorCodes.KeyRevokedForCompromise, dryRun.Code);
        var keeper = world.W.Db.Certificates.AsNoTracking().Single(c => c.CertificateId == keeperRequest.IssuedCertificateId);
        Assert.False(keeper.Revoked);
        Assert.False(keeper.IsReissued);
        Assert.Equal(before, world.W.Db.Certificates.AsNoTracking().Count());
        // The live reissue audits the refusal (under the keeper's CA, and under the compromised
        // certificate's own CA naming it); the dry run, a plan, does not.
        Assert.Equal(2, world.Audit.Failed.Count(r => r.Action == AuditActionType.CompromisedKeyRefused));
    }

    [Fact]
    public void The_bulk_reissue_names_the_refusal_as_a_compromised_key()
        => Assert.Contains(BulkReissueReasons.KeyCompromised, BulkReissueReasons.All);

    // ── a console CSR upload ───────────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_console_csr_upload_for_a_compromised_key_is_refused_before_a_row_is_written()
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        await world.IssueAndRevokeAsync(world.OtherCa, keys, "KeyCompromise");
        var audit = new RecordingAuditService();
        var csrs = new CsrService(world.W.Db, new HeldKeyService(world.W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService()), audit);
        var user = new UserEntity { Id = Guid.NewGuid(), Username = "uploader", Email = "uploader@acme.test" };
        world.W.Db.Users.Add(user);
        world.W.Db.SaveChanges();
        var signing = world.W.Db.SigningProfiles.Single(p => p.IssuerId == world.Ca.CertificateId);
        var rows = world.W.Db.CertificateRequests.Count();

        var ex = await Assert.ThrowsAsync<InvalidRequestException>(() => csrs.UploadCsrAsync(Pem(Csr(keys, "upload.acme.test")), world.W.LeafProfileId, signing.Id, user.Id));

        Assert.Equal(ErrorCodes.KeyRevokedForCompromise, ex.Code);
        Assert.Equal(rows, world.W.Db.CertificateRequests.AsNoTracking().Count());
        var requester = Assert.Single(audit.Scoped, r => r.Action == AuditActionType.CompromisedKeyRefused && r.CaId == world.Ca.Id);
        Assert.Equal((user.Id, "uploader"), (requester.ActorUserId, requester.ActorUsername));
        Assert.Single(audit.Scoped, r => r.Action == AuditActionType.CompromisedKeyRefused && r.CaId == world.OtherCa.Id);
    }

    // ── EST: 400 with the code, before a row is written ────────────────────────────────────────

    [Fact]
    public async Task Est_refuses_a_compromised_key_with_its_code_and_writes_no_request()
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        await world.IssueAndRevokeAsync(world.OtherCa, keys, "KeyCompromise");
        var profiles = new ProfileResolutionService(world.W.Db, NullLogger<ProfileResolutionService>.Instance);
        var est = new EstService(world.W.Db, world.W.World.Keystore, world.Resolver, InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(),
            new RequestProfileValidationService(world.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            world.Pipeline, NullLogger<EstService>.Instance);
        var rows = world.W.Db.CertificateRequests.Count();

        var ex = await Assert.ThrowsAsync<InvalidRequestException>(() => est.SimpleEnrollAsync(
            Convert.ToBase64String(Csr(keys, "sensor-01.acme.test").GetDerEncoded()), world.Ca.Label, "10.0.0.5",
            clientCert: null, isAuthenticated: true, callerUsername: "sensor-01.acme.test"));

        Assert.Equal(ErrorCodes.KeyRevokedForCompromise, ex.Code);
        Assert.Equal(CompromisedKeyGuard.RefusalMessage, ex.Message);
        Assert.Equal(rows, world.W.Db.CertificateRequests.AsNoTracking().Count());
    }

    /// <summary>
    /// The pipeline's refusal is what SCEP and MSAE answer too: SCEP as <c>badRequest</c>, MSAE as
    /// its enrollment fault, each with the client message, which names no certificate.
    /// </summary>
    [Fact]
    public async Task The_pipeline_refuses_a_compromised_key_after_authorization_with_its_own_reason()
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        var compromised = await world.IssueAndRevokeAsync(world.OtherCa, keys, "KeyCompromise");
        var audited = new List<EnrollmentAuditRecord>();

        var outcome = await world.Pipeline.SubmitAsync(new EnrollmentSubmission
        {
            Protocol = "EST",
            CaLabel = world.Ca.Label,
            Caller = new EnrollmentCaller(Principal: "basic:sensor", AuthMethod: EnrollmentAuthMethod.HttpCredential, IsVerified: true, Username: "sensor-01.acme.test"),
            Request = new EnrollmentRequestMaterial
            {
                CsrPem = Pem(Csr(keys, "sensor-01.acme.test")), Subject = "CN=sensor-01.acme.test",
                SubjectAlternativeNames = ["DNS:sensor-01.acme.test"], KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            },
            Audit = record => { audited.Add(record); return Task.CompletedTask; },
        });

        var refused = Assert.IsType<EnrollmentOutcome.Refused>(outcome);
        Assert.Equal(EnrollmentRefusalReason.KeyCompromised, refused.Reason);
        Assert.Equal(CompromisedKeyGuard.RefusalMessage, refused.Message);
        var row = Assert.Single(audited);
        Assert.Equal(EnrollmentRefusalReason.KeyCompromised, row.Reason);
        Assert.DoesNotContain(compromised.SerialNumber, row.Message);
    }

    /// <summary>
    /// The pipeline checks the key only once the request proves possession of it: a CSR whose
    /// signature does not verify is not answered as a compromised key, so it cannot be used to
    /// learn which keys are compromised.
    /// </summary>
    [Fact]
    public async Task The_pipeline_does_not_answer_a_compromised_key_for_a_csr_whose_signature_does_not_verify()
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        await world.IssueAndRevokeAsync(world.OtherCa, keys, "KeyCompromise");
        var forged = new Pkcs10CertificationRequest(new Asn1SignatureFactory("SHA256WITHECDSA", NewKey().Private, new SecureRandom()),
            new X509Name("CN=sensor-01.acme.test"), keys.Public, null);
        var audited = new List<EnrollmentAuditRecord>();

        EnrollmentOutcome? outcome = null;
        try
        {
            outcome = await world.Pipeline.SubmitAsync(new EnrollmentSubmission
            {
                Protocol = "EST",
                CaLabel = world.Ca.Label,
                Caller = new EnrollmentCaller(Principal: "basic:sensor", AuthMethod: EnrollmentAuthMethod.HttpCredential, IsVerified: true, Username: "sensor-01.acme.test"),
                Request = new EnrollmentRequestMaterial
                {
                    CsrPem = Pem(forged), Subject = "CN=sensor-01.acme.test",
                    SubjectAlternativeNames = ["DNS:sensor-01.acme.test"], KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
                },
                Audit = record => { audited.Add(record); return Task.CompletedTask; },
            });
        }
        catch (InvalidRequestException ex)
        {
            // Issuance refuses the bad signature before its own compromised-key check.
            Assert.NotEqual(ErrorCodes.KeyRevokedForCompromise, ex.Code);
        }

        Assert.False(outcome is EnrollmentOutcome.Refused { Reason: EnrollmentRefusalReason.KeyCompromised });
        Assert.DoesNotContain(audited, r => r.Reason == EnrollmentRefusalReason.KeyCompromised);
        Assert.DoesNotContain(world.Audit.Scoped, r => r.Action == AuditActionType.CompromisedKeyRefused);
    }

    // ── CMP: rejection with badCertTemplate ────────────────────────────────────────────────────

    [Fact]
    public async Task Cmp_rejects_a_compromised_key_with_bad_cert_template_and_the_fixed_text()
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        await world.IssueAndRevokeAsync(world.OtherCa, keys, "KeyCompromise");
        var tokens = new EnrollmentTokenService(world.W.Db, world.W.Signer);
        var audit = DispatchProxy.Create<IProtocolAuditService, IssuanceValidityRefusalTests.RecordingCmpAudit>();
        var cmp = new CmpService(world.W.Db,
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(), world.Resolver,
            audit, world.Pipeline, tokens, NullLogger<CmpService>.Instance, world.W.Signer);
        var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "device-ref", TimeSpan.FromHours(1), 0, world.Ca.Id, world.Ca.SpaceId);
        var before = world.W.Db.Certificates.Count();

        var answer = PkiMessage.GetInstance(Asn1Object.FromByteArray(await cmp.ProcessRequestAsync(
            InitializationRequest(keys, "CN=plc-01.acme.test", world.CaCertificate.SubjectDN.ToString(), System.Text.Encoding.UTF8.GetBytes(secret), "device-ref"),
            world.Ca.Label, "10.0.0.5")));

        var reply = Assert.Single(CertRepMessage.GetInstance(answer.Body.Content).GetResponse());
        Assert.Equal(2, reply.Status.Status.IntValueExact);
        var bits = reply.Status.FailInfo.GetBytes();
        Assert.True(bits.Length > 2 && (bits[2] & 0x10) != 0, "badCertTemplate (19) is set");
        Assert.False(bits.Length > 3 && (bits[3] & 0x40) != 0, "systemFailure (25) is not set");
        Assert.Equal(CompromisedKeyGuard.RefusalMessage, reply.Status.StatusString[0].GetString());
        Assert.Equal(before, world.W.Db.Certificates.AsNoTracking().Count());
    }

    // ── ACME: badPublicKey, and the order stays ready ──────────────────────────────────────────

    private sealed class PermissiveCaa : ICaaCheckService
    {
        public Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard) => Task.FromResult(true);
    }

    [Fact]
    public async Task Acme_finalize_answers_a_compromised_key_bad_public_key_and_leaves_the_order_ready()
    {
        var world = await World.CreateAsync();
        var keys = NewKey();
        await world.IssueAndRevokeAsync(world.OtherCa, keys, "KeyCompromise");
        var acme = new AcmeOrderService(world.W.Db, InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(), world.Pipeline, new PermissiveCaa());
        var dto = await acme.CreateAsync(Guid.NewGuid(), new CreateAcmeOrderRequest { Identifiers = [new AcmeIdentifier { Type = "dns", Value = "device.acme.test" }] },
            "https://ca.example", world.Ca);
        var order = world.W.Db.AcmeOrders.Single(o => o.Id == dto.Id);
        order.Status = "Ready";
        foreach (var authz in world.W.Db.AcmeAuthorizations.Where(a => a.OrderId == order.Id))
            authz.Status = "Valid";
        world.W.Db.SaveChanges();
        var csr = Convert.ToBase64String(Csr(keys, "device.acme.test").GetDerEncoded()).Replace('+', '-').Replace('/', '_').TrimEnd('=');

        var ex = await Assert.ThrowsAnyAsync<Exception>(() => acme.FinalizeAsync(order.Id, csr, "https://ca.example", world.Ca));

        var problem = AcmeProblems.ForFinalize(ex);
        Assert.Equal(AcmeProblems.BadPublicKey, problem.Type);
        Assert.Equal(400, problem.Status);
        Assert.True(problem.OrderStaysReady);
        Assert.Equal("ready", world.W.Db.AcmeOrders.AsNoTracking().Single(o => o.Id == order.Id).Status.ToLowerInvariant());
    }

    [Fact]
    public void Acme_answers_the_refusal_issuance_throws_bad_public_key_too()
    {
        var problem = AcmeProblems.ForFinalize(CompromisedKeyGuard.Refusal());

        Assert.Equal(AcmeProblems.BadPublicKey, problem.Type);
        Assert.True(problem.OrderStaysReady);
        Assert.DoesNotContain("serial", problem.Detail, StringComparison.OrdinalIgnoreCase);
    }

    // ── helpers ────────────────────────────────────────────────────────────────────────────────

    private static readonly AlgorithmIdentifier Sha256 = new(NistObjectIdentifiers.IdSha256, DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacSha256 = new(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);

    private static byte[] Random(int n)
    {
        var bytes = new byte[n];
        new SecureRandom().NextBytes(bytes);
        return bytes;
    }

    /// <summary>An ir for one certificate over <paramref name="keys"/>, protected by a MAC from the shared secret.</summary>
    private static byte[] InitializationRequest(AsymmetricCipherKeyPair keys, string subject, string caSubject, byte[] secret, string reference)
    {
        var template = new CertTemplateBuilder()
            .SetSubject(new X509Name(subject))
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
        mac.Init(new KeyParameter(CmpService.DerivePbmKey(secret, salt, Sha256, iterations)));
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        mac.BlockUpdate(protectedPart, 0, protectedPart.Length);
        var tag = new byte[mac.GetMacSize()];
        mac.DoFinal(tag, 0);
        return new PkiMessage(header, body, new DerBitString(tag)).GetDerEncoded();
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
}
