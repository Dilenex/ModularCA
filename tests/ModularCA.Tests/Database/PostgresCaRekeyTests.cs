using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Journal;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The re-key of an intermediate on PostgreSQL (<c>docs/plans/ca-rekey-design.md</c>, slice 2),
/// over the real re-key, CRL, service-URL and OCSP services, the in-process signer with a journal
/// and the public endpoints: each key's CRL at its own address with its own issuing distribution
/// point, numbers from one sequence, two journal streams, OCSP for a leaf of each key signed by
/// that key, a revocation under each key after activation; and the two filtered unique indexes of
/// <c>CaKeyGenerations</c>, directly and under two re-keys begun at once; and the retirement of
/// the replaced key (slice 4): its last CRL, and the CRL address serving it after a restart.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Three)]
public class PostgresCaRekeyTests
{
    private const string BaseUrl = "http://pki.example.test";

    /// <summary>The seeded hierarchy and the services over it.</summary>
    private sealed class Hierarchy : IAsyncDisposable
    {
        public required string Connection { get; init; }
        public required PostgresCaFixture.SeededCa Root { get; init; }
        public required TestCaMaterial Child { get; init; }
        public required Guid ChildCaId { get; init; }
        public required Guid SpaceId { get; init; }
        public required Guid ChildCertificateId { get; init; }
        public required string Label { get; init; }
        public required TestKeystore Keystore { get; init; }
        public required InProcessSigningService Signer { get; init; }
        public required JournalSandbox Sandbox { get; init; }
        public required SignerJournal Journal { get; init; }
        public RecordingAuditService Audit { get; } = new();

        public CrlService Crls(ModularCADbContext db) => new(db, Keystore, NullLogger<CrlService>.Instance, Audit,
            new CaServiceUrlService(db), InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), Signer);

        /// <summary>The re-key service over <paramref name="db"/>; the creation service it holds issues no helper here, which an activation reports as incomplete.</summary>
        public CaRekeyService Rekey(ModularCADbContext db) => new(db, Signer, Keystore, new CaServiceUrlService(db), Crls(db),
            new CaCreationService(db, InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), new CaServiceUrlService(db),
                InstanceCeremonyEndpointTests.Fake<ICsrService>.Create(), InstanceCeremonyEndpointTests.Fake<ICertificateIssuanceService>.Create(),
                new SystemConfig(), NullLogger<CaCreationService>.Instance, Signer),
            NullLogger<CaRekeyService>.Instance);

        public async ValueTask DisposeAsync()
        {
            await Journal.DisposeAsync();
            Sandbox.Dispose();
        }
    }

    /// <summary>A root, an intermediate (RSA) beneath it with a public base URL and a CRL schedule, and a signer with a journal over both keys.</summary>
    private static async Task<Hierarchy> SeedAsync(string connection, string label)
    {
        PostgresCaFixture.SeededCa root;
        Guid spaceId;
        var child = TestCaMaterial.CreateCa($"CN={label}, O=ModularCA");
        var childCaId = Guid.NewGuid();
        var childCertificateId = Guid.NewGuid();
        X509Certificate childCertificate;
        await using (var seed = PostgresCaFixture.Open(connection))
        {
            root = await PostgresCaFixture.SeedCaAsync(seed, $"{label}-root");
            var space = await seed.Spaces.SingleAsync();
            space.RequireKeyCeremony = false;
            spaceId = space.Id;
            childCertificate = root.Material.Issue(BigInteger.ValueOf(500), child.SubjectDn, KeyCodec.PublicKeyOf(child.Certificate), isCa: true);
            seed.Certificates.Add(new CertificateEntity
            {
                CertificateId = childCertificateId, SerialNumber = CertificateUtil.FormatSerialNumber(childCertificate.SerialNumber),
                SubjectDN = childCertificate.SubjectDN.ToString(), Issuer = childCertificate.IssuerDN.ToString(), IsCA = true,
                Pem = CertificateUtil.ConvertDerToPem(childCertificate.GetEncoded(), "CERTIFICATE"), RawCertificate = childCertificate.GetEncoded(),
                NotBefore = childCertificate.NotBefore, NotAfter = childCertificate.NotAfter, IssuerCertificateId = root.CaCertificateId,
            });
            await seed.SaveChangesAsync();
            seed.CertificateAuthorities.Add(new CertificateAuthorityEntity
            {
                Id = childCaId, Name = label, Label = label, SpaceId = space.Id, CertificateId = childCertificateId,
                ParentCaId = root.CaId, Type = "Intermediate", IsEnabled = true,
            });
            seed.SigningProfiles.Add(new SigningProfileEntity { Name = $"{label}-root-signing", IssuerId = root.CaCertificateId });
            seed.SigningProfiles.Add(new SigningProfileEntity { Name = $"{label}-signing", IssuerId = childCertificateId });
            seed.CrlConfigurations.Add(new CrlConfigurationEntity
            {
                Name = label, CaCertificateId = childCertificateId, IssuerDN = child.SubjectDn, UpdateInterval = "0 */6 * * *",
            });
            seed.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = childCertificateId, PublicBaseUrl = BaseUrl });
            await seed.SaveChangesAsync();
        }

        var services = new ServiceCollection();
        services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
        services.AddSingleton<IAuditService>(new RecordingAuditService());
        var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        var keystore = new TestKeystore(root.Material.AsSigner(), (childCertificate, child.AsSigner().Handle));
        var sandbox = new JournalSandbox();
        var journal = new SignerJournal(() => sandbox.Options(), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
        var signer = new InProcessSigningService(keystore, scopes, new DatabaseSignerAuditSink(scopes),
            new InMemorySignerKeyPersistence(), NullLogger<InProcessSigningService>.Instance, journal: journal);
        return new Hierarchy
        {
            Connection = connection, Root = root, Child = child, ChildCaId = childCaId, SpaceId = spaceId, ChildCertificateId = childCertificateId, Label = label,
            Keystore = keystore, Signer = signer, Sandbox = sandbox, Journal = journal,
        };
    }

    /// <summary>
    /// A root's certificate row is saved before the transaction that registers the CA. When that
    /// transaction fails, here because no time-stamp signer profile is seeded, the row stayed
    /// behind with no CA and no key. It goes with the rest.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_root_whose_registration_fails_leaves_no_certificate_row()
        => PostgresCaFixture.WithDatabaseAsync("modularca_orphanroot", async connection =>
        {
            await using var h = await SeedAsync(connection, "orphan-ca");
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var creation = new CaCreationService(db, InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), new CaServiceUrlService(db),
                    InstanceCeremonyEndpointTests.Fake<ICsrService>.Create(), InstanceCeremonyEndpointTests.Fake<ICertificateIssuanceService>.Create(),
                    new SystemConfig(), NullLogger<CaCreationService>.Instance, h.Signer);
                await Assert.ThrowsAnyAsync<Exception>(() => creation.CreateRootAsync(
                    "Orphan Root", "Example Lab", null, null, null, "US", "ECDSA", 384, 5, null, h.SpaceId));
            }

            await using var check = PostgresCaFixture.Open(connection);
            Assert.False(await check.CertificateAuthorities.AnyAsync(c => c.Name == "Orphan Root"));
            Assert.False(await check.Certificates.AnyAsync(c => c.SubjectDN.Contains("Orphan Root")));
        });

    /// <summary>A leaf row for <paramref name="certificate"/>, issued under <paramref name="issuerCertificateId"/>.</summary>
    private static async Task<Guid> StoreLeafAsync(string connection, X509Certificate certificate, Guid issuerCertificateId)
    {
        await using var db = PostgresCaFixture.Open(connection);
        var row = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(),
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = certificate.GetEncoded(),
            NotBefore = certificate.NotBefore, NotAfter = certificate.NotAfter, IssuerCertificateId = issuerCertificateId,
        };
        db.Certificates.Add(row);
        await db.SaveChangesAsync();
        return row.CertificateId;
    }

    private static async Task RevokeAsync(string connection, Guid certificateId)
    {
        await using var db = PostgresCaFixture.Open(connection);
        var row = await db.Certificates.SingleAsync(c => c.CertificateId == certificateId);
        row.Revoked = true;
        row.RevocationReason = "KeyCompromise";
        row.RevocationDate = DateTime.UtcNow;
        await db.SaveChangesAsync();
    }

    /// <summary>The URI the CRL's issuing distribution point names.</summary>
    private static string IdpName(X509Crl crl)
    {
        var idp = IssuingDistributionPoint.GetInstance(X509ExtensionUtilities.FromExtensionValue(crl.GetExtensionValue(X509Extensions.IssuingDistributionPoint)));
        return ((Org.BouncyCastle.Asn1.IAsn1String)GeneralNames.GetInstance(idp.DistributionPoint.Name).GetNames()[0].Name).GetString();
    }

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task An_intermediate_is_rekeyed_and_each_key_has_its_own_crl_ocsp_and_journal_stream()
        => PostgresCaFixture.WithDatabaseAsync("modularca_carekey", async connection =>
        {
            await using var h = await SeedAsync(connection, "rekeyed-ca");
            var oldHead = h.ChildCertificateId;
            var oldCertificate = h.Child.Certificate;

            // Before: a revoked and a good leaf of the earlier key, and its CRL.
            var revokedOld = h.Child.Issue(BigInteger.ValueOf(1001), "CN=old-revoked");
            var goodOld = h.Child.Issue(BigInteger.ValueOf(1002), "CN=old-good");
            var revokedOldId = await StoreLeafAsync(connection, revokedOld, oldHead);
            await StoreLeafAsync(connection, goodOld, oldHead);
            await RevokeAsync(connection, revokedOldId);
            X509Crl before;
            await using (var db = PostgresCaFixture.Open(connection))
                before = PostgresCaFixture.ParseCrl(await h.Crls(db).GenerateCrlAsync(oldHead));

            // The re-key, to ECDSA P-384, staged then activated.
            CaRekeyStageResult staged;
            CaRekeyActivationResult activated;
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var plan = await h.Rekey(db).PlanAsync(h.ChildCaId, "ECDSA", 384, 3, DateTime.UtcNow);
                staged = await h.Rekey(db).StageAsync(h.ChildCaId, plan.ToParameters(false, null), null, "tester");
            }
            await using (var db = PostgresCaFixture.Open(connection))
                activated = await h.Rekey(db).ActivateAsync(h.ChildCaId, "tester");
            var newHead = staged.Head.CertificateId;
            var newCertificate = staged.Certificate;
            // The helpers are not issued by this bench (no profiles); the CRLs are.
            Assert.All(activated.Incomplete, i => Assert.Contains("OCSP responder", i));

            // After: a leaf of the new key, signed through the signer; one revocation under each key.
            var newKeyLeaf = new X509V3CertificateGenerator();
            newKeyLeaf.SetSerialNumber(BigInteger.ValueOf(2001));
            newKeyLeaf.SetIssuerDN(newCertificate.SubjectDN);
            newKeyLeaf.SetSubjectDN(new X509Name("CN=new-revoked"));
            newKeyLeaf.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
            newKeyLeaf.SetNotAfter(DateTime.UtcNow.AddDays(30));
            newKeyLeaf.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public));
            newKeyLeaf.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
            var revokedNew = newKeyLeaf.Generate(new SigningServiceSignatureFactory(h.Signer, new KeyRef(newHead),
                SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(newCertificate)),
                SigningContext.ForCa("pg-rekey", SigningPurpose.Certificate, h.ChildCaId, h.SpaceId)));
            var revokedNewId = await StoreLeafAsync(connection, revokedNew, newHead);
            await RevokeAsync(connection, revokedNewId);
            var revokedOldLate = h.Child.Issue(BigInteger.ValueOf(1003), "CN=old-revoked-late");
            await RevokeAsync(connection, await StoreLeafAsync(connection, revokedOldLate, oldHead));

            X509Crl oldCrl, newCrl;
            await using (var db = PostgresCaFixture.Open(connection))
            {
                oldCrl = PostgresCaFixture.ParseCrl(await h.Crls(db).GenerateCrlAsync(oldHead));
                newCrl = PostgresCaFixture.ParseCrl(await h.Crls(db).GenerateCrlAsync(newHead));
            }

            // Each CRL is its key's: signed by it, naming its own distribution point, listing what it issued.
            oldCrl.Verify(KeyCodec.PublicKeyOf(oldCertificate));
            SignatureVerification.VerifyCrl(newCrl, KeyCodec.PublicKeyOf(newCertificate));
            Assert.Equal($"{BaseUrl}/crl/{h.Label}", IdpName(oldCrl));
            Assert.Equal($"{BaseUrl}/crl/{h.Label}.g2", IdpName(newCrl));
            Assert.NotNull(oldCrl.GetRevokedCertificate(revokedOld.SerialNumber));
            Assert.NotNull(oldCrl.GetRevokedCertificate(revokedOldLate.SerialNumber));
            Assert.Null(oldCrl.GetRevokedCertificate(revokedNew.SerialNumber));
            Assert.Null(oldCrl.GetRevokedCertificate(goodOld.SerialNumber));
            Assert.NotNull(newCrl.GetRevokedCertificate(revokedNew.SerialNumber));
            Assert.Null(newCrl.GetRevokedCertificate(revokedOld.SerialNumber));
            Assert.Equal(oldCertificate.SubjectDN.GetEncoded(), newCrl.IssuerDN.GetEncoded());
            // One sequence of numbers for the issuer name, rising across both keys.
            var numbers = new[] { PostgresCaFixture.CrlNumberOf(before), PostgresCaFixture.CrlNumberOf(oldCrl), PostgresCaFixture.CrlNumberOf(newCrl) };
            Assert.True(numbers[0] < numbers[1] && numbers[1] < numbers[2], string.Join(", ", numbers));

            // The public addresses: the label serves the earlier key's CRL, label.g2 the new key's.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.PublicShortUrlController"),
                    new CertificateStore(db), h.Crls(db), db)!;
                controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
                async Task<byte[]> GetAsync(string action, string id)
                    => Assert.IsType<FileContentResult>(await (Task<IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, [id])!).FileContents;
                Assert.Equal(oldCrl.GetEncoded(), await GetAsync("GetCrl", h.Label));
                Assert.Equal(newCrl.GetEncoded(), await GetAsync("GetCrl", $"{h.Label}.g2"));
                var storedOld = (await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == oldHead)).RawCertificate;
                Assert.Equal(storedOld, await GetAsync("GetCaCert", h.Label));
                Assert.Equal(newCertificate.GetEncoded(), await GetAsync("GetCaCert", $"{h.Label}.g2"));

                // OCSP, answered by each key for what it issued (the CA signs directly here).
                var responder = new OcspResponderService(db, h.Keystore, NullLogger<OcspResponderService>.Instance,
                    new StubSecurityPolicyService(new SecurityPolicyEntity { AllowCaDirectSigning = true }), h.Signer);
                async Task<BasicOcspResp> AskAsync(X509Certificate issuer, BigInteger serial)
                {
                    var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
                    requests.AddRequest(new CertificateID(CertificateID.HashSha1, issuer, serial));
#pragma warning restore CS0618
                    var response = new OcspResp(await responder.ProcessOcspRequestAsync(requests.Generate().GetEncoded(), null, new OcspProcessingResult()));
                    Assert.Equal(OcspRespStatus.Successful, response.Status);
                    return (BasicOcspResp)response.GetResponseObject();
                }
                var oldAnswer = await AskAsync(oldCertificate, revokedOld.SerialNumber);
                Assert.IsType<RevokedStatus>(Assert.Single(oldAnswer.Responses).GetCertStatus());
                // The earlier key is RSA and signs RSASSA-PSS, whose parameters the response's own check reads.
                Assert.True(oldAnswer.Verify(KeyCodec.PublicKeyOf(oldCertificate)));
                Assert.Null(Assert.Single((await AskAsync(oldCertificate, goodOld.SerialNumber)).Responses).GetCertStatus());
                var newAnswer = await AskAsync(newCertificate, revokedNew.SerialNumber);
                Assert.IsType<RevokedStatus>(Assert.Single(newAnswer.Responses).GetCertStatus());
                Assert.True(SignatureVerification.VerifyRaw(newAnswer.SignatureAlgorithm, KeyCodec.PublicKeyOf(newCertificate), newAnswer.GetTbsResponseData(), newAnswer.GetSignature()));

                // The rows.
                var generations = await db.CaKeyGenerations.AsNoTracking().Where(g => g.CertificateAuthorityId == h.ChildCaId).OrderBy(g => g.Generation).ToListAsync();
                Assert.Equal(new[] { CaKeyGenerationEntity.StateRevocationOnly, CaKeyGenerationEntity.StateActive }, generations.Select(g => g.State).ToArray());
                Assert.Equal(newHead, (await db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == h.ChildCaId)).CertificateId);
                Assert.Equal(2, await db.CrlConfigurations.CountAsync(c => c.CaCertificateId == oldHead || c.CaCertificateId == newHead));
            }

            // The journal: a CRL stream for each key, and the key operations.
            var oldKey = SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(oldCertificate)).GetDerEncoded());
            var newKey = SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(newCertificate)).GetDerEncoded());
            var crlRecords = h.Sandbox.Records().Where(r => r.Record.Type == RecordType.Crl).Select(r => CrlPayload.Decode(r.Record.Payload)).ToList();
            Assert.Contains(crlRecords, c => c.CaKey.AsSpan().SequenceEqual(oldKey) && c.CrlNumber == (ulong)PostgresCaFixture.CrlNumberOf(oldCrl));
            Assert.Contains(crlRecords, c => c.CaKey.AsSpan().SequenceEqual(newKey) && c.CrlNumber == (ulong)PostgresCaFixture.CrlNumberOf(newCrl));
            var operations = h.Sandbox.Records().Where(r => r.Record.Type == RecordType.KeyOperation).Select(r => KeyOperationPayload.Decode(r.Record.Payload)).ToList();
            Assert.Equal(new[] { KeyOperationKind.Committed, KeyOperationKind.RevocationOnly, KeyOperationKind.Activated }, operations.Select(o => o.KeyOp).ToArray());
            Assert.Null(h.Sandbox.Verify().Fault);
        });

    /// <summary>A leaf of <paramref name="certificate"/>'s key, signed through <paramref name="h"/>'s signer with the key of <paramref name="head"/>.</summary>
    private static X509Certificate SignedLeaf(Hierarchy h, Guid head, X509Certificate certificate, long serial, string name)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(serial));
        generator.SetIssuerDN(certificate.SubjectDN);
        generator.SetSubjectDN(new X509Name($"CN={name}"));
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
        generator.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public));
        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
        return generator.Generate(new SigningServiceSignatureFactory(h.Signer, new KeyRef(head),
            SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(certificate)),
            SigningContext.ForCa("pg-rekey", SigningPurpose.Certificate, h.ChildCaId, h.SpaceId)));
    }

    /// <summary>The merge of a node started afresh over <paramref name="connection"/>, asking <paramref name="signer"/>.</summary>
    private static ModularCA.Core.Services.Journal.JournalRevocationMerge NewMerge(string connection, ISigningService signer, RecordingAuditService audit)
    {
        var services = new ServiceCollection();
        services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
        services.AddSingleton<IAuditService>(audit);
        var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        return new(scopes, signer, new ModularCA.Core.Services.Journal.JournalMergeState(), ModularCA.Shared.Modes.FullInstanceModeGate.Instance,
            NullLogger<ModularCA.Core.Services.Journal.JournalRevocationMerge>.Instance);
    }

    /// <summary>
    /// An intermediate re-keyed on PostgreSQL; after activation a leaf of each key is revoked and
    /// another of each is issued and revoked, and each key's CRL lists its own. The database is
    /// then taken back: two revocations undone, two rows gone. A node started afresh generates the
    /// earlier key's CRL first: that waits for the merge of the whole CA, which restores the
    /// revocations of both keys (the lost serials recorded under the certificate of the key that
    /// issued them), and the signer signs each key's CRL listing what that key issued.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task After_a_rekey_and_a_database_taken_back_the_merge_restores_the_revocations_of_both_keys()
        => PostgresCaFixture.WithDatabaseAsync("modularca_rekeymerge", async connection =>
        {
            await using var h = await SeedAsync(connection, "rekey-merge");
            var oldHead = h.ChildCertificateId;
            var oldCertificate = h.Child.Certificate;
            var oldKnown = h.Child.Issue(BigInteger.ValueOf(4001), "CN=old-known");
            var oldLost = h.Child.Issue(BigInteger.ValueOf(4002), "CN=old-lost");
            var oldKnownId = await StoreLeafAsync(connection, oldKnown, oldHead);
            var oldLostId = await StoreLeafAsync(connection, oldLost, oldHead);

            CaRekeyStageResult staged;
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var plan = await h.Rekey(db).PlanAsync(h.ChildCaId, "ECDSA", 384, 3, DateTime.UtcNow);
                staged = await h.Rekey(db).StageAsync(h.ChildCaId, plan.ToParameters(false, null), null, "tester");
            }
            await using (var db = PostgresCaFixture.Open(connection))
                await h.Rekey(db).ActivateAsync(h.ChildCaId, "tester");
            var newHead = staged.Head.CertificateId;
            var newCertificate = staged.Certificate;
            var newKnown = SignedLeaf(h, newHead, newCertificate, 4101, "new-known");
            var newLost = SignedLeaf(h, newHead, newCertificate, 4102, "new-lost");
            var newKnownId = await StoreLeafAsync(connection, newKnown, newHead);
            var newLostId = await StoreLeafAsync(connection, newLost, newHead);
            foreach (var id in new[] { oldKnownId, oldLostId, newKnownId, newLostId })
                await RevokeAsync(connection, id);
            await using (var db = PostgresCaFixture.Open(connection))
            {
                await h.Crls(db).GenerateCrlAsync(oldHead);
                await h.Crls(db).GenerateCrlAsync(newHead);
            }

            // The database goes back: two revocations are undone, and two certificates issued and revoked in the lost time are gone.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                db.SuppressSignerFacts = true;
                foreach (var row in await db.Certificates.Where(c => c.CertificateId == oldKnownId || c.CertificateId == newKnownId).ToListAsync())
                {
                    row.Revoked = false;
                    row.RevocationReason = null;
                    row.RevocationDate = null;
                }
                db.Certificates.RemoveRange(await db.Certificates.Where(c => c.CertificateId == oldLostId || c.CertificateId == newLostId).ToListAsync());
                await db.SaveChangesAsync();
            }

            // A node started afresh: the earlier key's CRL first, behind the merge.
            var audit = new RecordingAuditService();
            var merge = NewMerge(connection, h.Signer, audit);
            CrlService Crls(ModularCADbContext db) => new(db, h.Keystore, NullLogger<CrlService>.Instance, h.Audit,
                new CaServiceUrlService(db), InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), h.Signer, null, merge);
            X509Crl oldCrl, newCrl;
            await using (var db = PostgresCaFixture.Open(connection))
                oldCrl = PostgresCaFixture.ParseCrl(await Crls(db).GenerateCrlAsync(oldHead));
            await using (var db = PostgresCaFixture.Open(connection))
                newCrl = PostgresCaFixture.ParseCrl(await Crls(db).GenerateCrlAsync(newHead));

            oldCrl.Verify(KeyCodec.PublicKeyOf(oldCertificate));
            SignatureVerification.VerifyCrl(newCrl, KeyCodec.PublicKeyOf(newCertificate));
            Assert.NotNull(oldCrl.GetRevokedCertificate(oldKnown.SerialNumber));
            Assert.NotNull(oldCrl.GetRevokedCertificate(oldLost.SerialNumber));
            Assert.Null(oldCrl.GetRevokedCertificate(newKnown.SerialNumber));
            Assert.NotNull(newCrl.GetRevokedCertificate(newKnown.SerialNumber));
            Assert.NotNull(newCrl.GetRevokedCertificate(newLost.SerialNumber));
            Assert.Null(newCrl.GetRevokedCertificate(oldLost.SerialNumber));
            await using (var db = PostgresCaFixture.Open(connection))
            {
                Assert.All(await db.Certificates.AsNoTracking().Where(c => c.CertificateId == oldKnownId || c.CertificateId == newKnownId).ToListAsync(),
                    c => Assert.Equal((true, "KeyCompromise"), (c.Revoked, c.RevocationReason)));
                var tombstones = await db.RevokedSerialTombstones.AsNoTracking().OrderBy(t => t.SerialNumber).ToListAsync();
                Assert.Equal(new[] { (CertificateUtil.FormatSerialNumber(oldLost.SerialNumber), oldHead), (CertificateUtil.FormatSerialNumber(newLost.SerialNumber), newHead) },
                    tombstones.Select(t => (t.SerialNumber, t.CaCertificateId)).ToArray());
            }
            Assert.Equal(4, audit.Entries.Count(e => e.Action == ModularCA.Shared.Enums.AuditActionType.RevocationMergedFromJournal));
            Assert.Empty((await h.Signer.JournalInfoAsync())!.RefusedCrls!);
            Assert.Null(h.Sandbox.Verify().Fault);
        });

    /// <summary>
    /// An intermediate's earlier key is retired on PostgreSQL: its last CRL lists the compromised
    /// leaf and, as superseded, the good one. The database is then taken back to before the
    /// retirement: the generation revocation-only again, the good leaf not revoked, the
    /// compromised one's row gone. The merge takes the retired key's last CRL from the journal,
    /// held to that key's signature: the good leaf is revoked as superseded and the compromised
    /// serial recorded under the earlier key's certificate. A second pass makes nothing.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_retired_keys_last_crl_is_merged_into_a_database_taken_back_to_before_the_retirement()
        => PostgresCaFixture.WithDatabaseAsync("modularca_retiremerge", async connection =>
        {
            await using var h = await SeedAsync(connection, "retire-merge");
            var oldHead = h.ChildCertificateId;
            var compromised = h.Child.Issue(BigInteger.ValueOf(5001), "CN=old-compromised");
            var good = h.Child.Issue(BigInteger.ValueOf(5002), "CN=old-good");
            var compromisedId = await StoreLeafAsync(connection, compromised, oldHead);
            var goodId = await StoreLeafAsync(connection, good, oldHead);
            await RevokeAsync(connection, compromisedId);
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var plan = await h.Rekey(db).PlanAsync(h.ChildCaId, "ECDSA", 384, 3, DateTime.UtcNow);
                await h.Rekey(db).StageAsync(h.ChildCaId, plan.ToParameters(false, null), null, "tester");
            }
            await using (var db = PostgresCaFixture.Open(connection))
                await h.Rekey(db).ActivateAsync(h.ChildCaId, "tester");
            await using (var db = PostgresCaFixture.Open(connection))
                Assert.Equal(CaKeyGenerationEntity.StateRetired, (await h.Rekey(db).RetireKeyAsync(h.ChildCaId, 1, null, "tester")).Generation.State);

            // The database goes back to before the retirement.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                db.SuppressSignerFacts = true;
                var generation = await db.CaKeyGenerations.SingleAsync(g => g.CertificateAuthorityId == h.ChildCaId && g.Generation == 1);
                generation.State = CaKeyGenerationEntity.StateRevocationOnly;
                generation.RetiredAt = null;
                generation.FinalCrlNumber = null;
                generation.FinalCrlNextUpdate = null;
                var row = await db.Certificates.SingleAsync(c => c.CertificateId == goodId);
                row.Revoked = false;
                row.RevocationReason = null;
                row.RevocationDate = null;
                row.InvalidityDate = null;
                db.Certificates.Remove(await db.Certificates.SingleAsync(c => c.CertificateId == compromisedId));
                await db.SaveChangesAsync();
            }

            var audit = new RecordingAuditService();
            var result = await NewMerge(connection, h.Signer, audit).MergeAsync(h.ChildCaId);

            Assert.Equal((ModularCA.Core.Services.Journal.JournalMergeState.Done, 2), (result.State, result.Merged));
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var row = await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == goodId);
                Assert.Equal((true, "Superseded"), (row.Revoked, row.RevocationReason));
                var tombstone = await db.RevokedSerialTombstones.AsNoTracking().SingleAsync();
                Assert.Equal((CertificateUtil.FormatSerialNumber(compromised.SerialNumber), oldHead, "KeyCompromise"), (tombstone.SerialNumber, tombstone.CaCertificateId, tombstone.RevocationReason));
                Assert.Contains("key generation 1", tombstone.Note, StringComparison.Ordinal);
            }
            Assert.Equal(2, audit.Entries.Count(e => e.Action == ModularCA.Shared.Enums.AuditActionType.RevocationMergedFromJournal));
            var again = await NewMerge(connection, h.Signer, audit).MergeAsync(h.ChildCaId);
            Assert.Equal((ModularCA.Core.Services.Journal.JournalMergeState.Done, 0), (again.State, again.Merged));
        });

    /// <summary>A signer over <paramref name="keystore"/> and <paramref name="journal"/> for the database at <paramref name="connection"/>, as a node started afresh has.</summary>
    private static InProcessSigningService NewSigner(string connection, TestKeystore keystore, SignerJournal journal)
    {
        var services = new ServiceCollection();
        services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
        services.AddSingleton<IAuditService>(new RecordingAuditService());
        var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        return new InProcessSigningService(keystore, scopes, new DatabaseSignerAuditSink(scopes),
            new InMemorySignerKeyPersistence(), NullLogger<InProcessSigningService>.Instance, journal: journal);
    }

    /// <summary>Has <paramref name="signer"/> sign a leaf with the key of <paramref name="key"/> for the root of <paramref name="h"/>.</summary>
    private static Task<byte[]> SignRootLeafAsync(Hierarchy h, ISigningService signer, Guid key, X509Certificate issuer)
    {
        var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(issuer));
        var tbs = ModularCA.Tests.Signer.TypedSigningData.Certificate(issuer.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, algorithm);
        return signer.SignAsync(new KeyRef(key), algorithm, tbs, SigningContext.ForCa("pg-rekey", SigningPurpose.Certificate, h.Root.CaId, h.SpaceId));
    }

    /// <summary>
    /// A classical (RSA) root re-keyed to <c>MLDSA65-ECDSA-P384-SHA512</c> on PostgreSQL, its RSA
    /// child re-certified by the new key; then the restore of section 2.4: the database brought
    /// back to before the re-key. As stored: the new self-signed certificate, both links (each
    /// over its subject key, naming its signer, verifying under it), the generations, the child's
    /// re-certified row and the chain served for it (the child, NewWithNew, the NewWithOld
    /// bridge). After the restore the earlier key signs again only for a signer that does not
    /// hold the new key and whose journal records the restore after the re-key.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_classical_root_is_rekeyed_to_composite_its_child_recertified_and_a_restore_brings_the_earlier_key_back()
        => PostgresCaFixture.WithDatabaseAsync("modularca_rootrekey", async connection =>
        {
            const string algorithm = "MLDSA65-ECDSA-P384-SHA512";
            await using var h = await SeedAsync(connection, "rekeyed-root");
            var rootCaId = h.Root.CaId;
            var oldHead = h.Root.CaCertificateId;
            var oldRoot = h.Root.Material.Certificate;
            await using (var db = PostgresCaFixture.Open(connection))
            {
                db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = oldHead, PublicBaseUrl = BaseUrl });
                (await db.Certificates.SingleAsync(c => c.CertificateId == oldHead)).IssuerCertificateId = oldHead;
                await db.SaveChangesAsync();
            }

            CaRekeyStageResult staged;
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var plan = await h.Rekey(db).PlanAsync(rootCaId, algorithm, 0, 10, DateTime.UtcNow);
                Assert.True(plan.IssueNewWithOld && plan.IssueOldWithNew);
                Assert.Contains(plan.Advisories, a => a.Reason == CaRekeyService.OldWithNewAdvisory);
                staged = await h.Rekey(db).StageAsync(rootCaId, plan.ToParameters(false, null), null, "tester");
            }
            await using (var db = PostgresCaFixture.Open(connection))
                await h.Rekey(db).ActivateAsync(rootCaId, "tester");
            var newHead = staged.Head.CertificateId;
            var newRoot = staged.Certificate;
            var oldKeyId = Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(oldRoot)).GetDerEncoded()));
            var newKeyId = Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(newRoot)).GetDerEncoded()));

            await using (var db = PostgresCaFixture.Open(connection))
            {
                var generations = await db.CaKeyGenerations.AsNoTracking().Where(g => g.CertificateAuthorityId == rootCaId).OrderBy(g => g.Generation).ToListAsync();
                Assert.Equal(new[] { (oldKeyId, CaKeyGenerationEntity.StateRevocationOnly), (newKeyId, CaKeyGenerationEntity.StateActive) },
                    generations.Select(g => (g.KeyId, g.State)).ToArray());
                Assert.All(generations, g => Assert.True(g.LinkInChains));
                Assert.Equal(newHead, (await db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == rootCaId)).CertificateId);

                var headRow = await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == newHead);
                Assert.Equal(newHead, headRow.IssuerCertificateId);
                var stored = new X509Certificate(headRow.RawCertificate);
                SignatureVerification.VerifyCertificate(stored, KeyCodec.PublicKeyOf(stored));
                Assert.Equal(oldRoot.SubjectDN.GetEncoded(), stored.SubjectDN.GetEncoded());

                var links = await (from c in db.CaCertificates.AsNoTracking()
                                   join r in db.Certificates.AsNoTracking() on c.CertificateId equals r.CertificateId
                                   where c.CertificateAuthorityId == rootCaId && c.Kind != CaCertificateEntity.KindPrimary
                                   select new { c.Kind, c.KeyId, c.SignerKeyId, c.WithdrawnAt, r.RawCertificate, r.IssuerCertificateId, r.Revoked }).ToListAsync();
                Assert.Equal(2, links.Count);
                var nwo = links.Single(l => l.Kind == CaCertificateEntity.KindLinkNewWithOld);
                var own = links.Single(l => l.Kind == CaCertificateEntity.KindLinkOldWithNew);
                Assert.Equal((newKeyId, oldKeyId, oldHead), (nwo.KeyId, nwo.SignerKeyId!, nwo.IssuerCertificateId!.Value));
                Assert.Equal((oldKeyId, newKeyId, newHead), (own.KeyId, own.SignerKeyId!, own.IssuerCertificateId!.Value));
                Assert.All(links, l => Assert.False(l.Revoked || l.WithdrawnAt != null));
                // The earlier key is RSA and signs RSASSA-PSS: the certificate's own check reads the parameters.
                new X509Certificate(nwo.RawCertificate).Verify(KeyCodec.PublicKeyOf(oldRoot));
                SignatureVerification.VerifyCertificate(new X509Certificate(own.RawCertificate), KeyCodec.PublicKeyOf(newRoot));
                Assert.Equal(4, (await ModularCA.Core.Helpers.CaKeyRing.RolloverSetAsync(db, rootCaId, DateTime.UtcNow)).Count);
            }

            // The child re-certified by the new key.
            CaRenewalResult recertified;
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var renewal = new CaCertificateRenewalService(db, h.Signer, h.Keystore, new CaServiceUrlService(db), h.Crls(db), NullLogger<CaCertificateRenewalService>.Instance);
                Assert.Contains(await renewal.ChildrenToRecertifyAsync(rootCaId), c => c.Id == h.ChildCaId);
                recertified = await renewal.RecertifyAsync(h.ChildCaId, null, null, "tester");
            }
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var row = await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == recertified.Renewed.CertificateId);
                var child = new X509Certificate(row.RawCertificate);
                SignatureVerification.VerifyCertificate(child, KeyCodec.PublicKeyOf(newRoot));
                Assert.Equal(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(h.Child.Certificate)).GetDerEncoded(),
                    KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(child)).GetDerEncoded());
                Assert.True(child.NotAfter <= h.Child.Certificate.NotAfter);
                Assert.Equal(newHead, row.IssuerCertificateId);
                var history = await db.CaCertificates.AsNoTracking().SingleAsync(c => c.CertificateId == row.CertificateId);
                Assert.Equal((CaCertificateEntity.OriginRecertification, newKeyId), (history.Origin, history.SignerKeyId!));
                Assert.False((await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == h.ChildCertificateId)).Revoked);
                var nwoId = await db.CaCertificates.AsNoTracking().Where(c => c.CertificateAuthorityId == rootCaId && c.Kind == CaCertificateEntity.KindLinkNewWithOld)
                    .Select(c => c.CertificateId).SingleAsync();
                Assert.Equal(new[] { row.CertificateId, newHead, nwoId },
                    (await ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync(db, row.CertificateId)).Select(c => c.CertificateId));
            }

            // Before any restore, the earlier key signs no leaf.
            await Assert.ThrowsAsync<SigningRefusedException>(() => SignRootLeafAsync(h, h.Signer, oldHead, oldRoot));

            // The restore: the database as it was before the re-key.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                await db.Database.ExecuteSqlRawAsync("DELETE FROM \"CaCertificates\" WHERE \"CertificateAuthorityId\" = {0} AND \"CertificateId\" <> {1}", rootCaId, oldHead);
                await db.Database.ExecuteSqlRawAsync("UPDATE \"CaCertificates\" SET \"SupersededAt\" = NULL WHERE \"CertificateId\" = {0}", oldHead);
                await db.Database.ExecuteSqlRawAsync("DELETE FROM \"CaKeyGenerations\" WHERE \"CertificateAuthorityId\" = {0} AND \"Generation\" > 1", rootCaId);
                await db.Database.ExecuteSqlRawAsync("UPDATE \"CaKeyGenerations\" SET \"State\" = 'Active', \"SupersededAt\" = NULL WHERE \"CertificateAuthorityId\" = {0}", rootCaId);
                await db.Database.ExecuteSqlRawAsync("UPDATE \"CertificateAuthorities\" SET \"CertificateId\" = {0} WHERE \"Id\" = {1}", oldHead, rootCaId);
                await db.Database.ExecuteSqlRawAsync("UPDATE \"SigningProfiles\" SET \"IssuerId\" = {0} WHERE \"IssuerId\" = {1}", oldHead, newHead);
            }
            var restoredKeystore = new TestKeystore(h.Root.Material.AsSigner(), (h.Child.Certificate, h.Child.AsSigner().Handle));
            var restored = NewSigner(connection, restoredKeystore, h.Journal);
            await Assert.ThrowsAsync<SigningRefusedException>(() => SignRootLeafAsync(h, restored, oldHead, oldRoot));
            await h.Journal.RecordFactAsync(ModularCA.Journal.RecordType.RestoreMarker,
                new ModularCA.Journal.RestoreMarkerPayload("archive.enc", "inst", 1, null, 2).Encode());
            Assert.NotEmpty(await SignRootLeafAsync(h, restored, oldHead, oldRoot));
            // A signer that holds the new key is not a restore from before the re-key: the earlier key stays revocation-only.
            await Assert.ThrowsAsync<SigningRefusedException>(() => SignRootLeafAsync(h, NewSigner(connection, h.Keystore, h.Journal), oldHead, oldRoot));
            Assert.Null(h.Sandbox.Verify().Fault);
        });

    /// <summary>
    /// The earlier (RSA) key of a re-keyed intermediate is retired on PostgreSQL, over the product's
    /// CRL service. Its last CRL is signed by it (its own Verify, RSASSA-PSS), numbered above the
    /// CRLs before it, at its own distribution point, a full CRL listing every unexpired revoked
    /// certificate the key issued (the valid and held leaves now superseded, the compromised one as
    /// it was, no hold), with a nextUpdate at the latest notAfter among them, as the generation
    /// records it; its schedule is stopped and it has no delta CRL. After a restart (a new signer
    /// over the same journal and a new context), the signer still refuses the key for a leaf and
    /// a CRL, and <c>/crl/{label}</c> serves the last CRL as stored and <c>/ca/{label}</c> the
    /// earlier certificate. Where the CA signs OCSP itself (no responder here), OCSP for the
    /// earlier key's certificates stops: the key signs no response.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_retired_key_signs_its_last_crl_and_after_a_restart_its_crl_address_still_serves_it()
        => PostgresCaFixture.WithDatabaseAsync("modularca_caretire", async connection =>
        {
            await using var h = await SeedAsync(connection, "retired-ca");
            var oldHead = h.ChildCertificateId;
            var oldCertificate = h.Child.Certificate;
            var compromised = h.Child.Issue(BigInteger.ValueOf(3001), "CN=old-compromised");
            var good = h.Child.Issue(BigInteger.ValueOf(3002), "CN=old-good");
            var held = h.Child.Issue(BigInteger.ValueOf(3003), "CN=old-held");
            var compromisedId = await StoreLeafAsync(connection, compromised, oldHead);
            var goodId = await StoreLeafAsync(connection, good, oldHead);
            var heldId = await StoreLeafAsync(connection, held, oldHead);
            await RevokeAsync(connection, compromisedId);
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var row = await db.Certificates.SingleAsync(c => c.CertificateId == heldId);
                row.Revoked = true;
                row.RevocationReason = "CertificateHold";
                row.RevocationDate = DateTime.UtcNow.AddMinutes(-5);
                await db.SaveChangesAsync();
            }
            X509Crl before;
            await using (var db = PostgresCaFixture.Open(connection))
                before = PostgresCaFixture.ParseCrl(await h.Crls(db).GenerateCrlAsync(oldHead));

            await using (var db = PostgresCaFixture.Open(connection))
            {
                var plan = await h.Rekey(db).PlanAsync(h.ChildCaId, "ECDSA", 384, 3, DateTime.UtcNow);
                await h.Rekey(db).StageAsync(h.ChildCaId, plan.ToParameters(false, null), null, "tester");
            }
            await using (var db = PostgresCaFixture.Open(connection))
                await h.Rekey(db).ActivateAsync(h.ChildCaId, "tester");

            CaKeyRetirementPlan retirementPlan;
            await using (var db = PostgresCaFixture.Open(connection))
                retirementPlan = await h.Rekey(db).PlanRetirementAsync(h.ChildCaId, 1, DateTime.UtcNow);
            Assert.Equal(new[] { goodId, heldId }.OrderBy(i => i), retirementPlan.StillValid.Select(c => c.CertificateId).OrderBy(i => i));
            Assert.Empty(retirementPlan.Blocking);
            CaKeyRetirementResult retired;
            await using (var db = PostgresCaFixture.Open(connection))
                retired = await h.Rekey(db).RetireKeyAsync(h.ChildCaId, 1, null, "tester");
            Assert.Equal(CaKeyGenerationEntity.StateRetired, retired.Generation.State);
            Assert.Equal(3, retired.Revoked);
            Assert.Empty(retired.Incomplete);

            byte[] finalDer;
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var ownOld = await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == oldHead);
                Assert.Equal(("CessationOfOperation", true), (ownOld.RevocationReason, ownOld.Revoked));
                var parentCrl = PostgresCaFixture.ParseCrl((await h.Crls(db).GetLatestCrlAsync(h.Root.CaCertificateId))!);
                Assert.NotNull(parentCrl.GetRevokedCertificate(new X509Certificate(ownOld.RawCertificate).SerialNumber));
                var generation = await db.CaKeyGenerations.AsNoTracking().SingleAsync(g => g.CertificateAuthorityId == h.ChildCaId && g.Generation == 1);
                var blob = await h.Crls(db).GetLatestCrlRawAsync(oldHead);
                finalDer = blob!.Der;
                var crl = new X509CrlParser().ReadCrl(finalDer);
                crl.Verify(KeyCodec.PublicKeyOf(oldCertificate));
                Assert.Equal(generation.FinalCrlNumber, PostgresCaFixture.CrlNumberOf(crl));
                Assert.True(PostgresCaFixture.CrlNumberOf(crl) > PostgresCaFixture.CrlNumberOf(before));
                Assert.Equal($"{BaseUrl}/crl/{h.Label}", IdpName(crl));
                Assert.Null(crl.GetExtensionValue(X509Extensions.DeltaCrlIndicator));
                int? Reason(X509Certificate c)
                {
                    var value = crl.GetRevokedCertificate(c.SerialNumber)?.GetExtensionValue(X509Extensions.ReasonCode);
                    return value == null ? null : Org.BouncyCastle.Asn1.DerEnumerated.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(value.GetOctets())).IntValueExact;
                }
                Assert.Equal((1, 4, 4), (Reason(compromised)!.Value, Reason(good)!.Value, Reason(held)!.Value));
                Assert.DoesNotContain(crl.GetRevokedCertificates(), e => e.GetExtensionValue(X509Extensions.ReasonCode) is { } v
                    && Org.BouncyCastle.Asn1.DerEnumerated.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(v.GetOctets())).IntValueExact == 6);
                var latest = new[] { compromised, good, held }.Max(c => c.NotAfter.ToUniversalTime());
                Assert.Equal(latest, crl.NextUpdate!.Value.ToUniversalTime(), TimeSpan.FromSeconds(1));
                Assert.Equal(generation.FinalCrlNextUpdate!.Value, crl.NextUpdate!.Value.ToUniversalTime(), TimeSpan.FromSeconds(1));
                Assert.All(await db.CrlConfigurations.AsNoTracking().Where(c => c.CaCertificateId == oldHead).ToListAsync(), c => Assert.False(c.Enabled));
                Assert.Null(await h.Crls(db).GetLatestDeltaCrlRawAsync(oldHead));
                var stored = await db.Certificates.AsNoTracking().Where(c => c.CertificateId == goodId || c.CertificateId == heldId).ToListAsync();
                Assert.All(stored, c => Assert.Equal(("Superseded", true), (c.RevocationReason, c.Revoked)));
                Assert.NotNull(stored.Single(c => c.CertificateId == heldId).InvalidityDate);
            }
            var operations = h.Sandbox.Records().Where(r => r.Record.Type == RecordType.KeyOperation).Select(r => KeyOperationPayload.Decode(r.Record.Payload)).ToList();
            Assert.Equal(KeyOperationKind.Retired, operations[^1].KeyOp);

            // A restart: a new signer over the same journal, a new context.
            await h.Journal.DisposeAsync();
            await using var journal = new SignerJournal(() => h.Sandbox.Options(), new SignerJournalSettings(h.Sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
            var restarted = NewSigner(connection, h.Keystore, journal);
            var leafAlgorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(oldCertificate));
            await Assert.ThrowsAsync<SigningRefusedException>(() => restarted.SignAsync(new KeyRef(oldHead), leafAlgorithm,
                ModularCA.Tests.Signer.TypedSigningData.Certificate(oldCertificate.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, leafAlgorithm),
                SigningContext.ForCa("pg-retire", SigningPurpose.Certificate, h.ChildCaId, h.SpaceId)));
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var crls = new CrlService(db, h.Keystore, NullLogger<CrlService>.Instance, h.Audit, new CaServiceUrlService(db),
                    InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), restarted);
                await Assert.ThrowsAsync<SigningRefusedException>(() => crls.GenerateFinalCrlAsync(oldHead));

                var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.PublicShortUrlController"),
                    new CertificateStore(db), crls, db)!;
                controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
                async Task<byte[]> GetAsync(string action, string id)
                    => Assert.IsType<FileContentResult>(await (Task<IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, [id])!).FileContents;
                Assert.Equal(finalDer, await GetAsync("GetCrl", h.Label));
                Assert.Equal((await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == oldHead)).RawCertificate, await GetAsync("GetCaCert", h.Label));

                var responder = new OcspResponderService(db, h.Keystore, NullLogger<OcspResponderService>.Instance,
                    new StubSecurityPolicyService(new SecurityPolicyEntity { AllowCaDirectSigning = true }), restarted);
                var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
                requests.AddRequest(new CertificateID(CertificateID.HashSha1, oldCertificate, good.SerialNumber));
#pragma warning restore CS0618
                var answer = new OcspResp(await responder.ProcessOcspRequestAsync(requests.Generate().GetEncoded(), null, new OcspProcessingResult()));
                Assert.NotEqual(OcspRespStatus.Successful, answer.Status);
            }
            Assert.Null(h.Sandbox.Verify().Fault);
        });

    /// <summary>
    /// A retirement racing a key-compromise revocation of one of the certificates it revokes:
    /// another writer holds the leaf's row and revokes it for key compromise while the retirement
    /// runs. The retirement waits for that row, judges it again once the writer commits, and
    /// leaves it as the writer wrote it (reason and date), revoking the others as superseded; the
    /// last CRL lists it as a key compromise. Before the row lock it overwrote the compromise
    /// with superseded.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_retirement_racing_a_key_compromise_revocation_keeps_the_compromise_reason_and_date()
        => PostgresCaFixture.WithDatabaseAsync("modularca_caretire_race", async connection =>
        {
            await using var h = await SeedAsync(connection, "retire-race-ca");
            var oldHead = h.ChildCertificateId;
            var raced = h.Child.Issue(BigInteger.ValueOf(4001), "CN=old-raced");
            var other = h.Child.Issue(BigInteger.ValueOf(4002), "CN=old-other");
            var racedId = await StoreLeafAsync(connection, raced, oldHead);
            var otherId = await StoreLeafAsync(connection, other, oldHead);
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var plan = await h.Rekey(db).PlanAsync(h.ChildCaId, "ECDSA", 384, 3, DateTime.UtcNow);
                await h.Rekey(db).StageAsync(h.ChildCaId, plan.ToParameters(false, null), null, "tester");
            }
            await using (var db = PostgresCaFixture.Open(connection))
                await h.Rekey(db).ActivateAsync(h.ChildCaId, "tester");
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var plan = await h.Rekey(db).PlanRetirementAsync(h.ChildCaId, 1, DateTime.UtcNow);
                Assert.Contains(plan.StillValid, c => c.CertificateId == racedId);
                Assert.Empty(plan.Blocking);
            }

            // The writer holds the row and revokes it for key compromise, not yet committed.
            var compromisedAt = DateTime.UtcNow.AddMinutes(-3);
            await using var writer = PostgresCaFixture.Open(connection);
            await using var transaction = await writer.Database.BeginTransactionAsync();
            var row = await writer.Certificates
                .FromSqlRaw("""SELECT * FROM "Certificates" WHERE "CertificateId" = {0} FOR UPDATE""", racedId)
                .SingleAsync();
            row.Revoked = true;
            row.RevocationReason = "KeyCompromise";
            row.RevocationDate = compromisedAt;
            await writer.SaveChangesAsync();

            var retiring = Task.Run(async () =>
            {
                await using var db = PostgresCaFixture.Open(connection);
                return await h.Rekey(db).RetireKeyAsync(h.ChildCaId, 1, null, "tester");
            });
            await Task.Delay(TimeSpan.FromSeconds(1));
            Assert.False(retiring.IsCompleted, "The retirement revoked the leaf without waiting for the row the other writer holds.");
            await transaction.CommitAsync();

            var retired = await retiring;
            Assert.Equal(CaKeyGenerationEntity.StateRetired, retired.Generation.State);
            // The other leaf and the CA's own earlier certificate; the raced leaf was not revoked again.
            Assert.Equal(2, retired.Revoked);
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var stored = await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == racedId);
                Assert.Equal((true, "KeyCompromise"), (stored.Revoked, stored.RevocationReason));
                Assert.Equal(compromisedAt, stored.RevocationDate!.Value, TimeSpan.FromMilliseconds(1));
                Assert.Equal("Superseded", (await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == otherId)).RevocationReason);
                var crl = new X509CrlParser().ReadCrl((await h.Crls(db).GetLatestCrlRawAsync(oldHead))!.Der);
                var entry = crl.GetRevokedCertificate(raced.SerialNumber);
                Assert.NotNull(entry);
                Assert.Equal(1, Org.BouncyCastle.Asn1.DerEnumerated.GetInstance(
                    Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(entry!.GetExtensionValue(X509Extensions.ReasonCode).GetOctets())).IntValueExact);
            }
        });

    /// <summary>
    /// The database holds a CA to one active key and one re-key in progress: a second pending or
    /// staged generation, and a second active one, are refused by the filtered unique indexes; and
    /// of two re-keys begun at once, one is staged and the other is refused with nothing left behind.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task One_active_key_and_one_rekey_in_progress_hold_under_a_race()
        => PostgresCaFixture.WithDatabaseAsync("modularca_carekeyrace", async connection =>
        {
            await using var h = await SeedAsync(connection, "raced-ca");

            // Two re-keys begun at once, each over its own context.
            RekeyCaCeremonyParameters parameters;
            await using (var db = PostgresCaFixture.Open(connection))
                parameters = (await h.Rekey(db).PlanAsync(h.ChildCaId, "ECDSA", 384, 3, DateTime.UtcNow)).ToParameters(false, null);
            async Task<Exception?> StageAsync()
            {
                await using var db = PostgresCaFixture.Open(connection);
                try
                {
                    await h.Rekey(db).StageAsync(h.ChildCaId, parameters, null, "tester");
                    return null;
                }
                catch (Exception ex)
                {
                    return ex;
                }
            }
            var outcomes = await Task.WhenAll(StageAsync(), StageAsync());
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var generations = await db.CaKeyGenerations.AsNoTracking().Where(g => g.CertificateAuthorityId == h.ChildCaId).ToListAsync();
                Assert.Single(generations, g => g.State == CaKeyGenerationEntity.StateActive);
                Assert.Single(generations, g => g.State is CaKeyGenerationEntity.StateStaged);
                Assert.DoesNotContain(generations, g => g.State == CaKeyGenerationEntity.StatePending);
            }
            // Either both ran one after the other (the second answered with the first's staged key),
            // or one lost the race and was refused as a re-key already in progress.
            var refused = outcomes.OfType<ResourceConflictException>().ToList();
            Assert.All(outcomes.Where(o => o != null), o => Assert.IsType<ResourceConflictException>(o));
            Assert.All(refused, r => Assert.Equal(ErrorCodes.CaRekeyInProgress, r.Code));

            // The indexes themselves.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var keyId = new string('e', 64);
                db.CaKeyGenerations.Add(new CaKeyGenerationEntity
                {
                    CertificateAuthorityId = h.ChildCaId, Generation = 9, KeyId = keyId, KeyAlgorithm = "ECDSA", State = CaKeyGenerationEntity.StatePending,
                    HeadCertificateId = Guid.NewGuid(),
                });
                var inFlight = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
                Assert.Contains("IX_CaKeyGenerations_OneRekeyInFlightPerCa", inFlight.InnerException!.Message);
            }
            await using (var db = PostgresCaFixture.Open(connection))
            {
                db.CaKeyGenerations.Add(new CaKeyGenerationEntity
                {
                    CertificateAuthorityId = h.ChildCaId, Generation = 10, KeyId = new string('d', 64), KeyAlgorithm = "ECDSA", State = CaKeyGenerationEntity.StateActive,
                    HeadCertificateId = Guid.NewGuid(),
                });
                var active = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
                Assert.Contains("IX_CaKeyGenerations_OneActivePerCa", active.InnerException!.Message);
            }
        });
}
