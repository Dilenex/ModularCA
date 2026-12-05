using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

/// <summary>
/// Slice 3 of <c>docs/plans/ml-kem-design.md</c> (roadmap Q2.3): a key the CA generated is
/// delivered once, either as the PKCS#12 it always was or encrypted to the requester's own ML-KEM
/// certificate as CMS, never both. Only a holder-made, challenge-proven ML-KEM-768 or ML-KEM-1024
/// certificate of the caller's, live by this instance's records, is a recipient.
/// </summary>
public sealed class KemKeyDeliveryTests
{
    private const string Password = "correct horse battery";

    /// <summary>A desk, a holder certificate of its user, and a server-generated key held for one of the user's requests.</summary>
    private sealed class Delivery
    {
        public required MlKemServerKeyTests.Desk Desk { get; init; }
        public required EphemeralDataProtectionProvider Protection { get; init; }
        public required HeldKeyService HeldKeys { get; init; }
        public required RecordingAuditService Audit { get; init; }
        public required Guid RequestId { get; init; }
        public required Org.BouncyCastle.X509.X509Certificate Issued { get; init; }
        public required string RecipientSerial { get; init; }
        public required MlKemChallengeTests.Holder Holder { get; init; }

        public HeldKeyRequester Requester => new(Desk.User.Id, Desk.User.Username, "192.0.2.10", MustOwnRequest: true);

        public static async Task<Delivery> CreateAsync(string recipientSet = "ML-KEM-768", string heldSet = "ML-KEM-1024")
        {
            var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
            var (recipientRow, _, holder) = await MlKemChallengeTests.RequestAndIssueAsync(desk, "recipient-01", recipientSet);
            var protection = new EphemeralDataProtectionProvider();
            var audit = new RecordingAuditService();
            var heldKeys = new HeldKeyService(desk.W.Db, protection, audit);
            var id = await new CsrService(desk.W.Db, heldKeys).GenerateKeyEstablishmentRequestAsync(desk.RequestFor("held-01", heldSet), desk.User.Id);
            var row = desk.W.Db.CertificateRequests.Single(r => r.Id == id);
            row.Status = "Approved";
            desk.W.Db.SaveChanges();
            var issued = CertificateUtil.ParseFromPem((await desk.W.Issuance.IssueCertificateAsync(id, null, DateTime.UtcNow.AddDays(30))).Pem);
            var serial = desk.W.Db.Certificates.Single(c => c.CertificateId == recipientRow.IssuedCertificateId).SerialNumber;
            return new Delivery { Desk = desk, Protection = protection, HeldKeys = heldKeys, Audit = audit, RequestId = id, Issued = issued, RecipientSerial = serial, Holder = holder };
        }

        public CertRequestEntity Row()
        {
            using var db = Desk.W.World.OpenDb();
            return db.CertificateRequests.AsNoTracking().Single(r => r.Id == RequestId);
        }
    }

    // ---- The delivery itself -------------------------------------------------------------------

    [Theory]
    [InlineData("ML-KEM-768", "ML-KEM-1024")]
    [InlineData("ML-KEM-1024", "ML-KEM-512")]
    public async Task The_held_key_is_delivered_once_encrypted_to_the_holder_s_certificate_and_opens_to_the_issued_key(string recipientSet, string heldSet)
    {
        var d = await Delivery.CreateAsync(recipientSet, heldSet);

        var delivery = await d.HeldKeys.DeliverToRecipientAsync(d.RequestId, d.RecipientSerial, d.Requester);

        Assert.Equal(HeldKeyDeliveryOutcome.Delivered, delivery.Outcome);
        Assert.Null(delivery.Pkcs12);
        Assert.Equal("held-01-key.p7m", delivery.FileName);
        var opened = CmsKemEnvelope.Open(d.Holder.Private, delivery.Cms!);
        Assert.Equal(CmsKemEnvelope.AsymmetricKeyPackageOid, opened.ContentType);
        var key = Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(CmsKemEnvelope.ReadAsymmetricKeyPackage(opened.Content)));
        Assert.Equal(((MLKemPublicKeyParameters)KeyCodec.PublicKeyOf(d.Issued)).GetEncoded(), key.GetPublicKeyEncoded());

        // Once: the held key is gone and neither form delivers it again.
        var row = d.Row();
        Assert.Null(row.HeldPrivateKey);
        Assert.NotNull(row.HeldKeyDeliveredAt);
        Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, (await d.HeldKeys.DeliverToRecipientAsync(d.RequestId, d.RecipientSerial, d.Requester)).Outcome);
        Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, (await d.HeldKeys.DeliverAsync(d.RequestId, Password, d.Requester)).Outcome);

        // The audit record: the same action as PKCS#12, the form and the recipient, nothing secret.
        var entry = Assert.Single(d.Audit.Entries, e => e.Action == AuditActionType.HeldKeyDelivered);
        Assert.Equal(d.RequestId.ToString(), entry.TargetId);
        var details = JsonSerializer.Serialize(entry.Details);
        Assert.Contains($"\"DeliveryForm\":\"{HeldKeyService.CmsKemDeliveryForm}\"", details);
        Assert.Contains($"\"RecipientSerial\":\"{d.RecipientSerial}\"", details);
        Assert.Contains($"\"Algorithm\":\"{heldSet}\"", details);
        Assert.DoesNotContain(Convert.ToBase64String(key.GetEncoded())[..32], details);
        Assert.DoesNotContain(Convert.ToBase64String(delivery.Cms!)[..32], details);
    }

    [Fact]
    public async Task After_a_pkcs12_delivery_the_cms_delivery_is_refused_and_the_pkcs12_is_unchanged()
    {
        var d = await Delivery.CreateAsync();

        var pkcs12 = await d.HeldKeys.DeliverAsync(d.RequestId, Password, d.Requester);
        Assert.Equal(HeldKeyDeliveryOutcome.Delivered, pkcs12.Outcome);
        Assert.Null(pkcs12.Cms);
        Assert.EndsWith(".pfx", pkcs12.FileName);
        Assert.IsType<MLKemPrivateKeyParameters>(Pkcs12Codec.Read(pkcs12.Pkcs12!, Password).PrivateKey);

        var cms = await d.HeldKeys.DeliverToRecipientAsync(d.RequestId, d.RecipientSerial, d.Requester);
        Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, cms.Outcome);
        Assert.Null(cms.Cms);
        var entry = Assert.Single(d.Audit.Entries, e => e.Action == AuditActionType.HeldKeyDelivered);
        Assert.DoesNotContain("DeliveryForm", JsonSerializer.Serialize(entry.Details));
    }

    [Fact]
    public async Task The_refusals_of_pkcs12_delivery_come_first_in_the_same_order()
    {
        var d = await Delivery.CreateAsync();
        var stranger = new HeldKeyRequester(Guid.NewGuid(), "stranger", null, MustOwnRequest: true);

        Assert.Equal(HeldKeyDeliveryOutcome.NotFound, (await d.HeldKeys.DeliverToRecipientAsync(Guid.NewGuid(), d.RecipientSerial, d.Requester)).Outcome);
        Assert.Equal(HeldKeyDeliveryOutcome.NotFound, (await d.HeldKeys.DeliverToRecipientAsync(d.RequestId, d.RecipientSerial, stranger)).Outcome);

        // A request made from a key the requester supplied: nothing held.
        var recipientRequest = d.Desk.W.Db.CertificateRequests.Single(r => r.ProofOfPossession == RequestKeyProof.KemChallenge);
        var noKey = await d.HeldKeys.DeliverToRecipientAsync(recipientRequest.Id, d.RecipientSerial, d.Requester);
        Assert.Equal((HeldKeyDeliveryOutcome.NoKeyHeld, HeldKeyService.NoKeyHeldDetail), (noKey.Outcome, noKey.Detail));

        // A request whose certificate is not issued yet.
        var pending = await new CsrService(d.Desk.W.Db, d.HeldKeys).GenerateKeyEstablishmentRequestAsync(d.Desk.RequestFor("pending-01"), d.Desk.User.Id);
        Assert.Equal(HeldKeyDeliveryOutcome.NotIssued, (await d.HeldKeys.DeliverToRecipientAsync(pending, d.RecipientSerial, d.Requester)).Outcome);

        // A refused recipient leaves the key held, and says why.
        var refused = await d.HeldKeys.DeliverToRecipientAsync(d.RequestId, "01", d.Requester);
        Assert.Equal((HeldKeyDeliveryOutcome.RecipientRefused, KemRecipientResolver.NotHeldRefusal), (refused.Outcome, refused.Detail));
        Assert.NotNull(d.Row().HeldPrivateKey);
        Assert.DoesNotContain(d.Audit.Entries, e => e.Action == AuditActionType.HeldKeyDelivered);
    }

    /// <summary>The save that would delete the key loses a race: the delivery answers "already delivered", writes no audit, and hands out nothing.</summary>
    private sealed class LoseTheRace : SaveChangesInterceptor
    {
        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
            => throw new DbUpdateConcurrencyException("Another delivery saved first.");
    }

    [Fact]
    public async Task A_delivery_that_loses_the_save_to_another_answers_already_delivered_and_hands_out_nothing()
    {
        var d = await Delivery.CreateAsync();
        var options = new DbContextOptionsBuilder<ModularCADbContext>()
            .UseInMemoryDatabase(d.Desk.W.World.DatabaseName)
            .ConfigureWarnings(w => w.Ignore(InMemoryEventId.TransactionIgnoredWarning))
            .AddInterceptors(new LoseTheRace())
            .Options;
        await using var db = new ModularCADbContext(options);
        var audit = new RecordingAuditService();
        var loser = new HeldKeyService(db, d.Protection, audit);

        var cms = await loser.DeliverToRecipientAsync(d.RequestId, d.RecipientSerial, d.Requester);
        Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, cms.Outcome);
        Assert.Null(cms.Cms);
        var pkcs12 = await loser.DeliverAsync(d.RequestId, Password, d.Requester);
        Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, pkcs12.Outcome);
        Assert.Null(pkcs12.Pkcs12);
        Assert.Empty(audit.Entries);
    }

    // ---- Who may be a recipient ----------------------------------------------------------------

    [Fact]
    public async Task Every_recipient_refusal_and_an_unknown_serial_answers_as_another_account_s_does()
    {
        var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
        var clock = new FixedTimeProvider(DateTimeOffset.UtcNow);
        var resolver = new KemRecipientResolver(desk.W.Db, clock);
        string SerialOf(CertRequestEntity row) => desk.W.Db.Certificates.Single(c => c.CertificateId == row.IssuedCertificateId).SerialNumber;

        var (good768, _, _) = await MlKemChallengeTests.RequestAndIssueAsync(desk, "good-768", "ML-KEM-768");
        var (good1024, _, _) = await MlKemChallengeTests.RequestAndIssueAsync(desk, "good-1024", "ML-KEM-1024");
        var (kem512, _, _) = await MlKemChallengeTests.RequestAndIssueAsync(desk, "small-512", "ML-KEM-512");
        var (serverGenerated, _) = await desk.RequestAndIssueAsync("server-768", "ML-KEM-768");
        var other = new UserEntity { Id = Guid.NewGuid(), Username = "someone-else", Email = "else@example.test" };
        desk.W.Db.Users.Add(other);
        desk.W.Db.SaveChanges();
        var (othersCert, _, _) = await MlKemChallengeTests.RequestAndIssueAsync(desk, "others-768", "ML-KEM-768", other.Id);

        // Accepted.
        Assert.Equal("ML-KEM-768", (await resolver.ResolveAsync(desk.User.Id, SerialOf(good768))).Recipient!.Algorithm);
        Assert.Equal("ML-KEM-1024", (await resolver.ResolveAsync(desk.User.Id, SerialOf(good1024))).Recipient!.Algorithm);
        Assert.Equal("ML-KEM-768", (await resolver.ResolveAsync(other.Id, SerialOf(othersCert))).Recipient!.Algorithm);

        async Task Refused(Guid account, string? serial, string refusal)
        {
            var answer = await resolver.ResolveAsync(account, serial);
            Assert.Null(answer.Recipient);
            Assert.Equal(refusal, answer.Refusal);
        }

        // Unknown, another account's, and nothing: one answer, so serials cannot be probed.
        var unknown = await resolver.ResolveAsync(desk.User.Id, "7FFFFFFFFFFFFFFF0123");
        var othersAnswer = await resolver.ResolveAsync(desk.User.Id, SerialOf(othersCert));
        Assert.Equal(unknown, othersAnswer);
        Assert.Equal(KemRecipientResolver.NotHeldRefusal, unknown.Refusal);
        await Refused(desk.User.Id, "", KemRecipientResolver.NotHeldRefusal);

        await Refused(desk.User.Id, SerialOf(kem512), KemRecipientResolver.MlKem512Refusal);
        await Refused(desk.User.Id, SerialOf(serverGenerated), KemRecipientResolver.NotHolderKeyRefusal);

        // A certificate this instance did not issue (adopted) answers as an unknown one.
        var adopted = desk.W.Db.Certificates.Single(c => c.CertificateId == good1024.IssuedCertificateId);
        adopted.AdoptedAt = DateTime.UtcNow;
        desk.W.Db.SaveChanges();
        await Refused(desk.User.Id, adopted.SerialNumber, KemRecipientResolver.NotHeldRefusal);

        // Not an ML-KEM certificate: the CA's own, made the user's request for the test.
        var caCert = desk.W.Db.Certificates.Single(c => c.CertificateId == desk.Ca.CertificateId);
        desk.W.Db.CertificateRequests.Add(new CertRequestEntity
        {
            Subject = caCert.SubjectDN, CSR = "", Status = "Issued", RequestorUserId = desk.User.Id, IssuedCertificateId = caCert.CertificateId,
            ProofOfPossession = RequestKeyProof.KemChallenge, CertProfileId = desk.EncryptionProfileId, SigningProfileId = desk.Signing.Id,
        });
        desk.W.Db.SaveChanges();
        await Refused(desk.User.Id, caCert.SerialNumber, KemRecipientResolver.NotKemRefusal);

        // An ML-KEM certificate without keyEncipherment, recorded as the user's challenge-proven request.
        var noEncipherment = CmsKemEnvelopeTests.KemCertificate(MlKem.GenerateKeyPair("ML-KEM-768").Public, keyEncipherment: false);
        var noEncipheringRow = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = noEncipherment.SerialNumber.ToString(16).ToUpperInvariant(),
            Pem = CertificateUtil.ExportCertificateToPem(noEncipherment), SubjectDN = noEncipherment.SubjectDN.ToString(), Issuer = noEncipherment.IssuerDN.ToString(),
            NotBefore = noEncipherment.NotBefore, NotAfter = noEncipherment.NotAfter,
        };
        desk.W.Db.Certificates.Add(noEncipheringRow);
        desk.W.Db.CertificateRequests.Add(new CertRequestEntity
        {
            Subject = noEncipheringRow.SubjectDN, CSR = "", Status = "Issued", RequestorUserId = desk.User.Id, IssuedCertificateId = noEncipheringRow.CertificateId,
            ProofOfPossession = RequestKeyProof.KemChallenge, CertProfileId = desk.EncryptionProfileId, SigningProfileId = desk.Signing.Id,
        });
        desk.W.Db.SaveChanges();
        await Refused(desk.User.Id, noEncipheringRow.SerialNumber, KemRecipientResolver.NoKeyEnciphermentRefusal);

        // Revoked, and expired by this instance's clock.
        var revoked = desk.W.Db.Certificates.Single(c => c.CertificateId == good768.IssuedCertificateId);
        revoked.Revoked = true;
        revoked.RevocationReason = "CertificateHold";
        desk.W.Db.SaveChanges();
        await Refused(desk.User.Id, revoked.SerialNumber, KemRecipientResolver.RevokedRefusal);
        clock.Now = DateTimeOffset.UtcNow.AddYears(3);
        await Refused(other.Id, SerialOf(othersCert), KemRecipientResolver.ValidityRefusal);
    }

    [Fact]
    public async Task The_eligible_list_holds_exactly_the_certificates_the_resolver_accepts()
    {
        var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
        var (good768, _, _) = await MlKemChallengeTests.RequestAndIssueAsync(desk, "list-768", "ML-KEM-768");
        var (good1024, _, _) = await MlKemChallengeTests.RequestAndIssueAsync(desk, "list-1024", "ML-KEM-1024");
        await MlKemChallengeTests.RequestAndIssueAsync(desk, "list-512", "ML-KEM-512");
        await desk.RequestAndIssueAsync("list-server", "ML-KEM-768");
        var (revoked, _, _) = await MlKemChallengeTests.RequestAndIssueAsync(desk, "list-revoked", "ML-KEM-768");
        desk.W.Db.Certificates.Single(c => c.CertificateId == revoked.IssuedCertificateId).Revoked = true;
        desk.W.Db.SaveChanges();

        var list = await new KemRecipientResolver(desk.W.Db).EligibleAsync(desk.User.Id);

        var serials = new[] { good768, good1024 }.Select(r => desk.W.Db.Certificates.Single(c => c.CertificateId == r.IssuedCertificateId).SerialNumber);
        Assert.Equal(serials.OrderBy(s => s), list.Select(c => c.SerialNumber).OrderBy(s => s));
        Assert.Equal(["ML-KEM-1024", "ML-KEM-768"], list.Select(c => c.Algorithm).OrderBy(a => a));
        Assert.Empty(await new KemRecipientResolver(desk.W.Db).EligibleAsync(Guid.NewGuid()));
    }

    // ---- The routes ----------------------------------------------------------------------------

    /// <summary>
    /// <c>key-cms</c> sits beside <c>pkcs12</c> on both sides with the same rights (the policy, the
    /// step-up for export-cert on the request id, the mode class), and the recipient lists are own
    /// rows; the CMS goes out as <c>application/cms</c> and a refused recipient as 400.
    /// </summary>
    [Fact]
    public void The_routes_carry_the_rights_of_the_pkcs12_routes()
    {
        foreach (var controller in new[] { "ModularCA.API.Controllers.v1.User.UserCertSignRequestController", "ModularCA.API.Controllers.v1.Admin.AdminCertSignRequestController" })
        {
            var type = ApiAssembly.TypeNamed(controller);
            var (pkcs12, cms) = (Rights(type.GetMethod("DownloadPkcs12")!), Rights(type.GetMethod("DownloadKeyCms")!));
            Assert.Equal("{id:guid}/pkcs12", pkcs12.Template);
            Assert.Equal("{id:guid}/key-cms", cms.Template);
            Assert.Equal(pkcs12 with { Template = "" }, cms with { Template = "" });
            Assert.Equal("export-cert", cms.StepUp);

            var list = Rights(type.GetMethod("GetKemRecipients")!);
            Assert.Equal(("GET", "kem-recipients", pkcs12.Policy), (list.Verb, list.Template, list.Policy));
        }

        var results = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.HeldKeyDeliveryResults");
        var toResult = results.GetMethod("ToResult")!;
        var controllerInstance = new StubController();
        var file = Assert.IsType<FileContentResult>(toResult.Invoke(null, [controllerInstance, new HeldKeyDelivery(HeldKeyDeliveryOutcome.Delivered, FileName: "a.p7m", Cms: [1, 2])]));
        Assert.Equal(("application/cms", "a.p7m"), (file.ContentType, file.FileDownloadName));
        var p12 = Assert.IsType<FileContentResult>(toResult.Invoke(null, [controllerInstance, new HeldKeyDelivery(HeldKeyDeliveryOutcome.Delivered, [3], "a.pfx")]));
        Assert.Equal("application/x-pkcs12", p12.ContentType);
        Assert.IsType<BadRequestObjectResult>(toResult.Invoke(null, [controllerInstance, new HeldKeyDelivery(HeldKeyDeliveryOutcome.RecipientRefused, Detail: "no")]));
        Assert.IsType<ConflictObjectResult>(toResult.Invoke(null, [controllerInstance, new HeldKeyDelivery(HeldKeyDeliveryOutcome.AlreadyDelivered, Detail: "no")]));
    }

    private sealed class StubController : ControllerBase;

    private sealed record RouteRights(string? Policy, string? StepUp, string? StepUpTarget, string Verb, string Template, string? Mode);

    private static RouteRights Rights(System.Reflection.MethodInfo method)
    {
        var attributes = method.GetCustomAttributes(inherit: true);
        string? Field(string attribute, string field) => attributes.Where(a => a.GetType().Name == attribute)
            .Select(a => a.GetType().GetField(field, System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)?.GetValue(a)?.ToString()).FirstOrDefault();
        var http = attributes.OfType<Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute>().Single();
        return new RouteRights(
            attributes.OfType<Microsoft.AspNetCore.Authorization.IAuthorizeData>().Select(a => a.Policy).FirstOrDefault(p => p != null),
            Field("RequireStepUpAttribute", "_operation"), Field("RequireStepUpAttribute", "_targetRouteParam"),
            http.HttpMethods.Single(), http.Template ?? string.Empty,
            attributes.OfType<ModularCA.Shared.Modes.ModeGateAttribute>().SingleOrDefault()?.Operation.ToString());
    }
}
