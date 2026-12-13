using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Services;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

// MLKem.ImportPkcs8PrivateKey is experimental in .NET 10; used here to answer a challenge with a second implementation.
#pragma warning disable SYSLIB5006

/// <summary>
/// Slice 2 of <c>docs/plans/ml-kem-design.md</c>: a holder's own ML-KEM key, proven by the
/// product's decapsulation challenge and certified through the same service path as a key the CA
/// generates. The challenge binds the shared secret, the key, the account and an expiry into a
/// Data Protection token; the proof is an HMAC under the secret over the token; the token is spent
/// once through the replay guard, after every other check.
/// </summary>
public sealed class MlKemChallengeTests
{
    private const string Kem = "ML-KEM-768";

    /// <summary>A holder's key pair, with the public key as the PEM the endpoint takes.</summary>
    internal sealed record Holder(MLKemPrivateKeyParameters Private, MLKemPublicKeyParameters Public, string Pem, byte[] Der)
    {
        public static Holder Make(string algorithm = Kem)
        {
            var pair = MlKem.GenerateKeyPair(algorithm);
            var der = KeyCodec.SubjectPublicKeyInfoOf(pair.Public).GetDerEncoded();
            return new Holder((MLKemPrivateKeyParameters)pair.Private, (MLKemPublicKeyParameters)pair.Public, PemOf("PUBLIC KEY", der), der);
        }
    }

    internal static string PemOf(string label, byte[] der)
        => $"-----BEGIN {label}-----\n{Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks)}\n-----END {label}-----\n";

    /// <summary>What a holder does with a challenge: decapsulate, then HMAC the token under the secret.</summary>
    internal static string Answer(Holder holder, KemChallengeIssued issued)
        => KemPossessionChallenge.ProofOf(MlKem.Decapsulate(holder.Private, issued.Ciphertext), issued.Token);

    private static KemPossessionChallenge Challenges(TimeProvider? time = null, ILogger<KemPossessionChallenge>? logger = null)
        => new(new EphemeralDataProtectionProvider(), logger, time);

    /// <summary>The second step as the controller runs it, minus the HTTP: check, then submit with the spend.</summary>
    internal static Task<Guid> SubmitAsync(MlKemServerKeyTests.Desk desk, KemPossessionChallenge challenges, IReplayGuard guard,
        Holder holder, string token, string proof, Guid userId, string commonName = "holder-01", Guid? profileId = null)
    {
        var (_, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var accepted = challenges.Check(token, der, userId, proof);
        return desk.Requests.SubmitKeyEstablishmentRequestAsync(desk.RequestFor(commonName, "ignored", profileId), der, userId,
            () => guard.TryClaimAsync(KemPossessionChallenge.ClaimKey(accepted.ChallengeId), KemPossessionChallenge.ClaimLifetime));
    }

    /// <summary>A holder's key requested by challenge, approved and issued.</summary>
    internal static async Task<(CertRequestEntity Row, Org.BouncyCastle.X509.X509Certificate Certificate, Holder Holder)> RequestAndIssueAsync(
        MlKemServerKeyTests.Desk desk, string commonName, string algorithm = Kem, Guid? userId = null)
    {
        var challenges = Challenges();
        var holder = Holder.Make(algorithm);
        var user = userId ?? desk.User.Id;
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, user);
        var id = await SubmitAsync(desk, challenges, new InProcessReplayGuard(), holder, issued.Token, Answer(holder, issued), user, commonName);
        var row = desk.W.Db.CertificateRequests.Single(r => r.Id == id);
        row.Status = "Approved";
        desk.W.Db.SaveChanges();
        var certificate = await desk.W.Issuance.IssueCertificateAsync(id, null, DateTime.UtcNow.AddDays(30));
        return (desk.W.Db.CertificateRequests.Single(r => r.Id == id), CertificateUtil.ParseFromPem(certificate.Pem), holder);
    }

    // ---- The good path, for every parameter set ---------------------------------------------

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public async Task A_good_proof_stores_a_kem_challenge_row_with_no_held_key_and_the_certificate_issues(string algorithm)
    {
        var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
        var challenges = Challenges();
        var holder = Holder.Make(algorithm);

        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, desk.User.Id);
        Assert.Equal(algorithm, issued.Algorithm);
        Assert.Equal(new[] { 768, 1088, 1568 }[MlKem.Names.ToList().IndexOf(algorithm)], issued.Ciphertext.Length);

        var id = await SubmitAsync(desk, challenges, new InProcessReplayGuard(), holder, issued.Token, Answer(holder, issued), desk.User.Id);

        var row = desk.W.Db.CertificateRequests.Single(r => r.Id == id);
        Assert.Equal((string.Empty, RequestKeyProof.KemChallenge, algorithm), (row.CSR, row.ProofOfPossession, row.KeyAlgorithm));
        Assert.Equal(holder.Der, row.SubjectPublicKeyInfo);
        Assert.Null(row.HeldPrivateKey);
        Assert.Null(row.HeldPrivateKeyAlgorithm);
        Assert.Equal("CN=holder-01,O=Example Lab", row.Subject);

        row.Status = "Approved";
        desk.W.Db.SaveChanges();
        var leaf = CertificateUtil.ParseFromPem((await desk.W.Issuance.IssueCertificateAsync(id, null, DateTime.UtcNow.AddDays(30))).Pem);
        MlKemServerKeyTests.AssertEncryptionCertificate(leaf, algorithm, holder.Der);

        // The CA never held the key: the PKCS#12 route answers with its existing "no key held".
        var delivery = await desk.HeldKeys.DeliverAsync(id, "correct horse battery", desk.Requester);
        Assert.Equal(HeldKeyDeliveryOutcome.NoKeyHeld, delivery.Outcome);
        Assert.Equal(HeldKeyService.NoKeyHeldDetail, delivery.Detail);
    }

    /// <summary>A second ML-KEM implementation (the .NET runtime's) answers the challenge, and .NET's HMAC computes the proof.</summary>
    [Fact]
    public void The_dotnet_runtime_s_ml_kem_answers_the_challenge_with_the_proof_the_server_expects()
    {
        if (!MLKem.IsSupported)
            return;
        var challenges = Challenges();
        var holder = Holder.Make("ML-KEM-1024");
        var user = Guid.NewGuid();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, user);

        using var dotNet = MLKem.ImportPkcs8PrivateKey(KeyCodec.PrivateKeyInfoOf(holder.Private).GetDerEncoded());
        var secret = dotNet.Decapsulate(issued.Ciphertext);
        var proof = Convert.ToHexString(HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(issued.Token)));

        var accepted = challenges.Check(issued.Token, der, user, proof);
        Assert.Equal(issued.ExpiresAt, accepted.ExpiresAt);
        // And as base64, which the endpoint also reads.
        challenges.Check(issued.Token, der, user, Convert.ToBase64String(Convert.FromHexString(proof)));
    }

    // ---- Every way a token or proof is refused ----------------------------------------------

    private static void AssertRefused(Action check, string reason)
    {
        var refusal = Assert.Throws<InvalidRequestException>(check);
        Assert.Equal(ErrorCodes.KemChallengeFailed, refusal.Code);
        Assert.StartsWith(KemPossessionChallenge.RefusalPrefix, refusal.Message);
        Assert.Contains(reason, refusal.Message);
    }

    [Fact]
    public void A_wrong_proof_is_refused()
    {
        var challenges = Challenges();
        var holder = Holder.Make();
        var user = Guid.NewGuid();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, user);
        var right = Answer(holder, issued);

        AssertRefused(() => challenges.Check(issued.Token, der, user, Convert.ToHexString(RandomNumberGenerator.GetBytes(32))), "the proof does not match");
        // One bit off.
        var bytes = Convert.FromHexString(right);
        bytes[^1] ^= 1;
        AssertRefused(() => challenges.Check(issued.Token, der, user, Convert.ToHexString(bytes)), "the proof does not match");
        // The HMAC of the shared secret over something else: a decapsulation with another key.
        var other = Holder.Make();
        AssertRefused(() => challenges.Check(issued.Token, der, user, Answer(other, issued)), "the proof does not match");
        // Not a proof at all.
        AssertRefused(() => challenges.Check(issued.Token, der, user, "abc"), "64 hexadecimal characters");
        AssertRefused(() => challenges.Check(issued.Token, der, user, null), "64 hexadecimal characters");
        challenges.Check(issued.Token, der, user, right);
    }

    [Fact]
    public void An_expired_token_is_refused()
    {
        var clock = new FixedTimeProvider(new DateTimeOffset(2026, 12, 4, 12, 0, 0, TimeSpan.Zero));
        var challenges = Challenges(clock);
        var holder = Holder.Make();
        var user = Guid.NewGuid();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, user);
        Assert.Equal(clock.Now + TimeSpan.FromMinutes(10), issued.ExpiresAt);
        var proof = Answer(holder, issued);

        clock.Now += TimeSpan.FromMinutes(10) - TimeSpan.FromSeconds(1);
        challenges.Check(issued.Token, der, user, proof);
        clock.Now += TimeSpan.FromSeconds(1);
        AssertRefused(() => challenges.Check(issued.Token, der, user, proof), "the token expired at 2026-12-04 12:10:00 UTC");
        Assert.True(KemPossessionChallenge.ClaimLifetime > KemPossessionChallenge.Lifetime);
    }

    [Fact]
    public void A_token_for_another_key_is_refused()
    {
        var challenges = Challenges();
        var holder = Holder.Make();
        var other = Holder.Make();
        var user = Guid.NewGuid();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, user);

        AssertRefused(() => challenges.Check(issued.Token, other.Der, user, Answer(holder, issued)), "a different public key");
    }

    [Fact]
    public void A_token_for_another_account_is_refused()
    {
        var challenges = Challenges();
        var holder = Holder.Make();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, Guid.NewGuid());

        AssertRefused(() => challenges.Check(issued.Token, der, Guid.NewGuid(), Answer(holder, issued)), "issued to another account");
    }

    [Fact]
    public void A_tampered_token_or_one_from_another_ring_is_refused()
    {
        var challenges = Challenges();
        var holder = Holder.Make();
        var user = Guid.NewGuid();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, user);
        var proof = Answer(holder, issued);

        for (var i = 0; i < issued.Token.Length; i += 37)
        {
            var chars = issued.Token.ToCharArray();
            chars[i] = chars[i] == 'A' ? 'B' : 'A';
            AssertRefused(() => challenges.Check(new string(chars), der, user, proof), "not one this instance issued");
        }
        AssertRefused(() => challenges.Check(issued.Token[..^4], der, user, proof), "not one this instance issued");
        AssertRefused(() => challenges.Check("not a token!", der, user, proof), "not one this instance issued");
        AssertRefused(() => challenges.Check("", der, user, proof), "token is missing");
        // Another node's ring (or another instance) did not issue it.
        AssertRefused(() => Challenges().Check(issued.Token, der, user, proof), "not one this instance issued");
    }

    [Fact]
    public async Task A_replayed_token_is_refused_and_only_one_request_is_stored()
    {
        var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
        var challenges = Challenges();
        var guard = new InProcessReplayGuard();
        var holder = Holder.Make();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, desk.User.Id);
        var proof = Answer(holder, issued);

        await SubmitAsync(desk, challenges, guard, holder, issued.Token, proof, desk.User.Id, "replay-01");
        var replay = await Assert.ThrowsAsync<InvalidRequestException>(
            () => SubmitAsync(desk, challenges, guard, holder, issued.Token, proof, desk.User.Id, "replay-02"));
        Assert.Equal(ErrorCodes.KemChallengeFailed, replay.Code);
        Assert.Contains("already used", replay.Message);
        Assert.Single(desk.W.Db.CertificateRequests.Where(r => r.ProofOfPossession == RequestKeyProof.KemChallenge));

        // Concurrent replays: exactly one claim wins.
        var second = challenges.Issue(key, der, desk.User.Id);
        var accepted = challenges.Check(second.Token, der, desk.User.Id, Answer(holder, second));
        var claims = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ =>
            Task.Run(() => guard.TryClaimAsync(KemPossessionChallenge.ClaimKey(accepted.ChallengeId), KemPossessionChallenge.ClaimLifetime))));
        Assert.Equal(1, claims.Count(c => c));
    }

    // ---- The key itself ---------------------------------------------------------------------

    [Fact]
    public void A_key_that_is_not_ml_kem_is_refused_at_the_challenge()
    {
        var ecdsa = KeyCodec.SubjectPublicKeyInfoOf(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public).GetDerEncoded();
        var mlDsa = KeyCodec.SubjectPublicKeyInfoOf(KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", string.Empty).Public).GetDerEncoded();

        foreach (var der in new[] { ecdsa, mlDsa })
        {
            var refusal = Assert.Throws<InvalidRequestException>(() => KemPossessionChallenge.ReadKey(PemOf("PUBLIC KEY", der)));
            Assert.Equal(ErrorCodes.RequestInvalid, refusal.Code);
            Assert.StartsWith("Only an ML-KEM public key (ML-KEM-512, ML-KEM-768 or ML-KEM-1024) is proven with this challenge", refusal.Message);
        }
    }

    /// <summary>
    /// An encapsulation key whose first coefficient is 4095, at or above q = 3329: FIPS 203's
    /// modulus check refuses it through <see cref="KeyCodec"/>, as BouncyCastle decodes it.
    /// </summary>
    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void A_key_with_a_coefficient_out_of_range_is_refused_with_a_clear_sentence(string algorithm)
    {
        var good = Holder.Make(algorithm);
        var encoded = good.Public.GetEncoded();
        encoded[0] = 0xFF;
        encoded[1] |= 0x0F;
        var bad = new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(MlKem.OidOf(algorithm))), encoded).GetDerEncoded();

        var refusal = Assert.Throws<InvalidRequestException>(() => KemPossessionChallenge.ReadKey(Convert.ToBase64String(bad)));
        Assert.Equal(ErrorCodes.CsrUnreadable, refusal.Code);
        Assert.Equal($"The {algorithm} public key fails the FIPS 203 input check: it has the wrong length or a coefficient that is not below q (3329).", refusal.Message);

        // A key of the wrong length too.
        var shortKey = new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(MlKem.OidOf(algorithm))), encoded[..^1]).GetDerEncoded();
        Assert.Equal(ErrorCodes.CsrUnreadable, Assert.Throws<InvalidRequestException>(() => KemPossessionChallenge.ReadKey(Convert.ToBase64String(shortKey))).Code);
    }

    [Theory]
    [InlineData("")]
    [InlineData("-----BEGIN PUBLIC KEY-----\nnot base64\n-----END PUBLIC KEY-----")]
    [InlineData("AAAA")]
    public void Something_that_is_not_a_subject_public_key_info_is_refused(string encoded)
    {
        var refusal = Assert.Throws<InvalidRequestException>(() => KemPossessionChallenge.ReadKey(encoded));
        Assert.Equal(ErrorCodes.CsrUnreadable, refusal.Code);
    }

    [Fact]
    public void The_key_is_read_from_pem_or_base64_der_and_bound_by_its_canonical_encoding()
    {
        var holder = Holder.Make();
        var (fromPem, pemDer) = KemPossessionChallenge.ReadKey(holder.Pem);
        var (_, b64Der) = KemPossessionChallenge.ReadKey(Convert.ToBase64String(holder.Der));
        var (_, crlfDer) = KemPossessionChallenge.ReadKey(holder.Pem.Replace("\n", "\r\n"));
        Assert.Equal(holder.Der, pemDer);
        Assert.Equal(holder.Der, b64Der);
        Assert.Equal(holder.Der, crlfDer);
        Assert.Equal(holder.Public.GetEncoded(), fromPem.GetEncoded());

        // Parameters present on the algorithm identifier are refused (RFC 9935: absent).
        var withNull = new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(MlKem.OidOf(Kem)), DerNull.Instance), holder.Public.GetEncoded()).GetDerEncoded();
        Assert.Equal(ErrorCodes.CsrUnreadable, Assert.Throws<InvalidRequestException>(() => KemPossessionChallenge.ReadKey(Convert.ToBase64String(withNull))).Code);
    }

    // ---- The profile rules, at the second step ----------------------------------------------

    /// <summary>
    /// A profile that does not list the set, or whose usages do not fit, refuses at the second
    /// step with the remediation of slice 1; the challenge is not spent, so the corrected request
    /// goes through with the same token.
    /// </summary>
    [Fact]
    public async Task A_profile_that_does_not_fit_refuses_with_the_slice_1_remediation_and_leaves_the_challenge_unspent()
    {
        var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
        var notListed = desk.AddProfile("Not listed", "[\"keyEncipherment\"]", "[\"1.3.6.1.5.5.7.3.4\"]", ["ML-KEM-1024"]);
        var serverAuth = desk.AddProfile("Server auth", "[\"keyEncipherment\"]", "[\"1.3.6.1.5.5.7.3.1\"]", [Kem]);
        var noEncipherment = desk.AddProfile("Signature", "[\"digitalSignature\"]", "[\"1.3.6.1.5.5.7.3.4\"]", [Kem]);
        var challenges = Challenges();
        var guard = new InProcessReplayGuard();
        var holder = Holder.Make();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, desk.User.Id);
        var proof = Answer(holder, issued);

        var listed = await Assert.ThrowsAsync<ProfileValidationException>(
            () => SubmitAsync(desk, challenges, guard, holder, issued.Token, proof, desk.User.Id, "refused", notListed));
        Assert.Contains("lists it by name", listed.Remediation);
        var eku = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => SubmitAsync(desk, challenges, guard, holder, issued.Token, proof, desk.User.Id, "refused", serverAuth));
        Assert.Equal(ErrorCodes.KeyUsageUnusableForKey, eku.Code);
        Assert.StartsWith("Remove serverAuth (1.3.6.1.5.5.7.3.1) from the certificate profile's extended key usages.", eku.Remediation);
        var ku = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => SubmitAsync(desk, challenges, guard, holder, issued.Token, proof, desk.User.Id, "refused", noEncipherment));
        Assert.StartsWith("Add keyEncipherment to the certificate profile's key usages.", ku.Remediation);
        Assert.DoesNotContain(desk.W.Db.CertificateRequests, r => r.Subject.StartsWith("CN=refused"));

        await SubmitAsync(desk, challenges, guard, holder, issued.Token, proof, desk.User.Id, "accepted");
        Assert.Single(desk.W.Db.CertificateRequests.Where(r => r.Subject.StartsWith("CN=accepted")));
    }

    // ---- Issuance, reissue, renewal and bulk reissue of such a certificate -----------------

    [Fact]
    public async Task A_single_reissue_certifies_the_holder_s_key_again_and_the_link_row_carries_the_proof()
    {
        var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
        var (row, leaf, holder) = await RequestAndIssueAsync(desk, "reissue-01");
        var certificateId = row.IssuedCertificateId!.Value;

        var reissued = CertificateUtil.ParseFromPem((await desk.W.Issuance.ReissueCertificateAsync(certificateId, null, null, null, null)).Pem);

        MlKemServerKeyTests.AssertEncryptionCertificate(reissued, Kem, holder.Der);
        Assert.NotEqual(leaf.SerialNumber, reissued.SerialNumber);
        using var db = desk.W.World.OpenDb();
        var link = Assert.Single(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == certificateId));
        Assert.Equal((string.Empty, RequestKeyProof.KemChallenge), (link.CSR, link.ProofOfPossession));
        Assert.Equal(holder.Der, link.SubjectPublicKeyInfo);
        Assert.Null(link.HeldPrivateKey);
    }

    [Fact]
    public async Task A_renewal_with_the_same_key_certifies_the_holder_s_key_again()
    {
        var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
        var (row, _, holder) = await RequestAndIssueAsync(desk, "renew-01");
        var audit = new RecordingAuditService();

        await Renewal(desk, audit).RunAsync(CancellationToken.None);

        using var db = desk.W.World.OpenDb();
        var renewal = Assert.Single(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == row.IssuedCertificateId));
        Assert.Equal((string.Empty, RequestKeyProof.KemChallenge, "Issued"), (renewal.CSR, renewal.ProofOfPossession, renewal.Status));
        var renewed = CertificateUtil.ParseFromPem(db.Certificates.Single(c => c.CertificateId == renewal.IssuedCertificateId).Pem);
        MlKemServerKeyTests.AssertEncryptionCertificate(renewed, Kem, holder.Der);
        Assert.Contains(audit.Entries, e => e.Action == "AutoRenewal.RenewedSameKey");
    }

    [Fact]
    public async Task A_bulk_reissue_runs_a_holder_key_certificate_to_another_ca_over_the_same_key()
    {
        var lane = await BulkReissueTests.Lane.CreateAsync();
        var desk = MlKemServerKeyTests.Desk.Over(lane.W, lane.Source);
        var target = await lane.CreateHierarchyAsync("KEM target", Pq.MlDsa65);
        desk.AllowOn(target);
        var (row, _, holder) = await RequestAndIssueAsync(desk, "bulk-01", Kem, lane.Holder.Id);
        var leafId = row.IssuedCertificateId!.Value;

        var plan = await lane.PlanAsync(lane.Source, new ModularCA.Shared.Models.BulkReissue.BulkReissuePlanRequest { TargetCaId = target.Id });
        Assert.Equal(BulkReissuePlanOutcomes.WouldReissue, lane.Rows(plan.Id)[leafId].Plan);
        var run = await lane.RunAsync(plan.Id);

        var item = lane.Rows(plan.Id)[leafId];
        Assert.Equal(BulkReissueRunOutcomes.Reissued, item.Outcome);
        var replacement = CertificateUtil.ParseFromPem(lane.Row(item.NewCertificateId!.Value).Pem);
        MlKemServerKeyTests.AssertEncryptionCertificate(replacement, Kem, holder.Der);
        Assert.Equal(BulkReissueStates.Completed, run.State);
    }

    private static AutoRenewalJob Renewal(MlKemServerKeyTests.Desk desk, RecordingAuditService audit)
    {
        var config = new SystemConfig();
        config.AutoRenewal.Enabled = true;
        config.AutoRenewal.AutoApprove = true;
        config.AutoRenewal.RenewDaysBeforeExpiry = 60;
        config.AutoRenewal.RequireKeyRotation = false;
        var services = new ServiceCollection().BuildServiceProvider();
        return new AutoRenewalJob(desk.W.Db, desk.W.Issuance, desk.Requests, audit, new RecordingAlertService(), new NoopNotificationService(),
            config, NullLogger<AutoRenewalJob>.Instance, services,
            new SchedulerJobRunner(services, NullLogger<SchedulerJobRunner>.Instance, config, "kem-challenge-tests"));
    }

    // ---- Nothing secret in logs or audit ----------------------------------------------------

    internal sealed class CapturingLogger<T> : ILogger<T>
    {
        private readonly List<string> _lines = [];
        public string Text { get { lock (_lines) return string.Join("\n", _lines); } }
        public int Count { get { lock (_lines) return _lines.Count; } }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (_lines) _lines.Add(formatter(state, exception) + (exception == null ? string.Empty : " " + exception));
        }
    }

    /// <summary>The token, proof, ciphertext and secret of a challenge, as text a log or audit row could carry.</summary>
    private static IEnumerable<string> SecretsOf(KemChallengeIssued issued, Holder holder)
    {
        var secret = MlKem.Decapsulate(holder.Private, issued.Ciphertext);
        yield return issued.Token;
        yield return issued.Token[..40];
        yield return Answer(holder, issued);
        yield return Answer(holder, issued).ToUpperInvariant();
        yield return Convert.ToBase64String(issued.Ciphertext)[..40];
        yield return Convert.ToHexString(secret);
        yield return Convert.ToHexStringLower(secret);
        yield return Convert.ToBase64String(secret);
    }

    [Fact]
    public void Refusals_are_logged_with_the_account_and_a_reason_and_nothing_secret()
    {
        var logger = new CapturingLogger<KemPossessionChallenge>();
        var challenges = Challenges(logger: logger);
        var holder = Holder.Make();
        var user = Guid.NewGuid();
        var (key, der) = KemPossessionChallenge.ReadKey(holder.Pem);
        var issued = challenges.Issue(key, der, user);
        var proof = Answer(holder, issued);

        Assert.ThrowsAny<Exception>(() => challenges.Check(issued.Token, der, user, Convert.ToHexString(RandomNumberGenerator.GetBytes(32))));
        Assert.ThrowsAny<Exception>(() => challenges.Check(issued.Token, der, Guid.NewGuid(), proof));
        Assert.ThrowsAny<Exception>(() => challenges.Check(issued.Token, Holder.Make().Der, user, proof));
        Assert.ThrowsAny<Exception>(() => challenges.Check(issued.Token + "x", der, user, proof));
        var refusalMessages = new List<string>();
        foreach (var bad in new[] { "00", proof[..^2] + (proof.EndsWith("00", StringComparison.Ordinal) ? "01" : "00") })
            refusalMessages.Add(Assert.ThrowsAny<Exception>(() => challenges.Check(issued.Token, der, user, bad)).Message);
        challenges.Check(issued.Token, der, user, proof);

        Assert.True(logger.Count >= 6);
        Assert.Contains("wrong_proof", logger.Text);
        Assert.Contains(user.ToString(), logger.Text);
        foreach (var secret in SecretsOf(issued, holder))
        {
            Assert.DoesNotContain(secret, logger.Text);
            Assert.All(refusalMessages, m => Assert.DoesNotContain(secret, m));
        }
    }

    // ---- The endpoints ----------------------------------------------------------------------

    private const string UserController = "ModularCA.API.Controllers.v1.User.UserCertSignRequestController";

    /// <summary>The two endpoints, called as the API calls them, with a request profile and the replay guard.</summary>
    private sealed class Endpoints
    {
        public required MlKemServerKeyTests.Desk Desk { get; init; }
        public required RequestProfileEntity Profile { get; init; }
        public required KemPossessionChallenge Challenges { get; init; }
        public required RecordingAuditService Audit { get; init; }
        public required CapturingLogger<KemPossessionChallenge> Log { get; init; }
        public IReplayGuard Guard { get; } = new InProcessReplayGuard();

        public static async Task<Endpoints> CreateAsync()
        {
            var desk = await MlKemServerKeyTests.Desk.CreateAsync(Pq.MlDsa65);
            var profile = new RequestProfileEntity
            {
                Name = "Encryption",
                DefaultCertProfileId = desk.EncryptionProfileId,
                SubjectDnRules = JsonSerializer.Serialize(new[] { new SubjectDnFieldRule { Field = "CN", Requirement = "Required" } }),
                SanRules = "{\"allowedTypes\":[\"Email\"],\"required\":false,\"rules\":{}}",
            };
            desk.W.Db.RequestProfiles.Add(profile);
            desk.W.Db.SaveChanges();
            var log = new CapturingLogger<KemPossessionChallenge>();
            return new Endpoints { Desk = desk, Profile = profile, Challenges = new(new EphemeralDataProtectionProvider(), log), Audit = new(), Log = log };
        }

        public async Task<IActionResult> InvokeAsync(string action, params object[] arguments)
        {
            var services = new SpaceIsolationMatrixTests.Resolver(Desk.W.Db);
            services.Add(typeof(ModularCA.Auth.Interfaces.ICurrentUserService), new CurrentUser(Desk.User));
            services.Add(typeof(ICsrService), Desk.Requests);
            services.Add(typeof(IHeldKeyService), Desk.HeldKeys);
            var type = ApiAssembly.TypeNamed(UserController);
            var instance = ActivatorUtilities.CreateInstance(services, type);
            var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", Desk.User.Id.ToString())], "test")), RequestServices = services };
            type.GetProperty("ControllerContext")!.SetValue(instance, new ControllerContext { HttpContext = http });
            try
            {
                return await (Task<IActionResult>)type.GetMethod(action)!.Invoke(instance, arguments)!;
            }
            catch (System.Reflection.TargetInvocationException e) when (e.InnerException != null)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(e.InnerException).Throw();
                throw;
            }
        }

        public async Task<(string Token, byte[] Ciphertext, string Algorithm)> ChallengeAsync(Holder holder)
        {
            var ok = Assert.IsType<OkObjectResult>(await InvokeAsync("KemChallenge", new KemChallengeRequest { SubjectPublicKeyInfo = holder.Pem }, Challenges));
            using var json = JsonDocument.Parse(JsonSerializer.Serialize(ok.Value));
            var root = json.RootElement;
            Assert.True(root.GetProperty("expiresAt").GetDateTimeOffset() > DateTimeOffset.UtcNow.AddMinutes(9));
            return (root.GetProperty("token").GetString()!, Convert.FromBase64String(root.GetProperty("ciphertext").GetString()!), root.GetProperty("algorithm").GetString()!);
        }

        public KemRequestSubmission Body(Holder holder, string token, string proof, string commonName) => new()
        {
            Token = token, SubjectPublicKeyInfo = holder.Pem, Proof = proof,
            CertificateProfileId = Desk.EncryptionProfileId, SigningProfileId = Desk.Signing.Id, RequestProfileId = Profile.Id,
            SubjectOverrides = new() { ["CN"] = commonName },
            SanOverrides = [new SanOverride { Type = "Email", Value = $"{commonName}@example.test" }],
        };

        public Task<IActionResult> SubmitAsync(KemRequestSubmission body) => InvokeAsync("SubmitKemRequest", body, Challenges, Guard, Audit);
    }

    private sealed class CurrentUser(UserEntity user) : ModularCA.Auth.Interfaces.ICurrentUserService
    {
        public Guid? UserId => user.Id;
        public UserEntity? User => user;
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    [Fact]
    public async Task The_two_endpoints_store_the_request_audit_it_without_secrets_and_refuse_the_replay()
    {
        var api = await Endpoints.CreateAsync();
        var holder = Holder.Make();

        var (token, ciphertext, algorithm) = await api.ChallengeAsync(holder);
        Assert.Equal(Kem, algorithm);
        var proof = KemPossessionChallenge.ProofOf(MlKem.Decapsulate(holder.Private, ciphertext), token);

        var ok = Assert.IsType<OkObjectResult>(await api.SubmitAsync(api.Body(holder, token, proof, "endpoint-01")));
        using var answer = JsonDocument.Parse(JsonSerializer.Serialize(ok.Value));
        var requestId = answer.RootElement.GetProperty("requestId").GetGuid();
        Assert.False(answer.RootElement.GetProperty("keyHeld").GetBoolean());
        var row = api.Desk.W.Db.CertificateRequests.Single(r => r.Id == requestId);
        Assert.Equal((RequestKeyProof.KemChallenge, api.Profile.Id, "CN=endpoint-01"), (row.ProofOfPossession, row.RequestProfileId, row.Subject));
        Assert.Contains("endpoint-01@example.test", row.SubjectAlternativeNames);
        Assert.Null(row.HeldPrivateKey);

        var audit = Assert.Single(api.Audit.Entries, e => e.Action == AuditActionType.CsrSubmitted);
        Assert.Equal(requestId.ToString(), audit.TargetId);
        var details = JsonSerializer.Serialize(audit.Details);
        Assert.Contains("KemChallenge", details);
        var issued = new KemChallengeIssued(token, ciphertext, algorithm, DateTimeOffset.UtcNow);
        foreach (var secret in SecretsOf(issued, holder))
        {
            Assert.DoesNotContain(secret, details);
            Assert.DoesNotContain(secret, api.Log.Text);
        }

        // The same token and proof again: refused, nothing more stored.
        var replay = await Assert.ThrowsAsync<InvalidRequestException>(() => api.SubmitAsync(api.Body(holder, token, proof, "endpoint-02")));
        Assert.Equal(ErrorCodes.KemChallengeFailed, replay.Code);
        Assert.DoesNotContain(api.Desk.W.Db.CertificateRequests, r => r.Subject == "CN=endpoint-02");
    }

    [Fact]
    public async Task The_endpoints_refuse_a_request_without_a_request_profile_and_a_key_that_is_not_ml_kem()
    {
        var api = await Endpoints.CreateAsync();
        var holder = Holder.Make();
        var (token, ciphertext, _) = await api.ChallengeAsync(holder);
        var body = api.Body(holder, token, KemPossessionChallenge.ProofOf(MlKem.Decapsulate(holder.Private, ciphertext), token), "no-profile");
        body.RequestProfileId = null;
        Assert.IsType<BadRequestObjectResult>(await api.SubmitAsync(body));

        var ecdsa = PemOf("PUBLIC KEY", KeyCodec.SubjectPublicKeyInfoOf(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public).GetDerEncoded());
        await Assert.ThrowsAsync<InvalidRequestException>(() => api.InvokeAsync("KemChallenge", new KemChallengeRequest { SubjectPublicKeyInfo = ecdsa }, api.Challenges));
        Assert.Empty(api.Desk.W.Db.CertificateRequests.Where(r => r.ProofOfPossession != null));
    }

    /// <summary>
    /// The two endpoints sit beside the request endpoints with their rights: signed in, the
    /// <c>cert.request</c> capability (on any CA for the challenge, on the signing profile's CA for
    /// the request), the issuing mode class, no instance-rank policy; and both draw from one
    /// per-address rate bucket.
    /// </summary>
    [Fact]
    public void The_endpoints_declare_the_rights_mode_and_rate_bucket_of_their_neighbors()
    {
        var type = ApiAssembly.TypeNamed(UserController);
        foreach (var (action, template, target, path) in new[]
        {
            ("KemChallenge", "kem/challenge", "AnyCa", (string?)null),
            ("SubmitKemRequest", "kem", "SigningProfile", "request.SigningProfileId"),
            ("UploadCsrRequest", "upload", "SigningProfile", "request.SigningProfileId"),
        })
        {
            var method = type.GetMethod(action)!;
            var attributes = method.GetCustomAttributes(inherit: true);
            var http = Assert.Single(attributes.OfType<Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute>());
            Assert.Equal(("POST", template), (http.HttpMethods.Single(), http.Template));
            Assert.Contains(attributes.OfType<IAuthorizeData>(), a => a.Policy == null);
            var capability = Assert.Single(attributes, a => a.GetType().Name == "RequireCaCapabilityAttribute");
            string? Field(string name) => capability.GetType().GetField(name, System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.GetValue(capability)?.ToString();
            Assert.Equal((ModularCA.Shared.Authorization.Capabilities.CertRequest, target, path), (Field("_capability"), Field("_target"), Field("_argumentPath")));
            var mode = Assert.Single(attributes.OfType<ModularCA.Shared.Modes.ModeGateAttribute>());
            Assert.Equal(ModularCA.Shared.Modes.ModeOperation.Issue, mode.Operation);
        }

        var bucket = ApiAssembly.TypeNamed("ModularCA.API.Middleware.LoginRateLimitMiddleware")
            .GetMethod("FindBucket", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public)!;
        var challenge = bucket.Invoke(null, ["POST", "/api/v1/user/requests/kem/challenge"]);
        var submit = bucket.Invoke(null, ["POST", "/api/v1/user/requests/kem"]);
        Assert.Equal(("/api/v1/user/requests/kem", 30, 5), ((string, int, int)?)challenge);
        Assert.Equal(challenge, submit);
        Assert.Null(bucket.Invoke(null, ["POST", "/api/v1/user/requests/upload"]));
    }
}

#pragma warning restore SYSLIB5006
