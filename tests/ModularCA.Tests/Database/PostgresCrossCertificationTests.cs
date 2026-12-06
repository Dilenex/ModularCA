using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Journal;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// Cross-certification between an ECDSA root and an ML-DSA-65 root on PostgreSQL
/// (<c>docs/plans/ca-rekey-design.md</c>, section 8, slice 6), over the real cross-certification,
/// CRL, service-URL and EST services, the in-process signer with a journal and the public CA
/// address: both directions as stored, path building from either anchor, EST <c>cacerts</c>, the
/// served chain (what ACME, SCEP, CMP and EST enrollment answers carry), <c>/ca/{serial}</c>, and
/// one cross-certificate withdrawn, listed on the signing root's CRL and served nowhere.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Three)]
public class PostgresCrossCertificationTests
{
    private const string BaseUrl = "http://pki.example.test";

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task An_ecdsa_root_and_an_ml_dsa_root_cross_certify_and_a_withdrawn_one_is_listed_on_the_crl_and_served_nowhere()
        => PostgresCaFixture.WithDatabaseAsync("modularca_cross", async connection =>
        {
            var aMaterial = TestCaMaterial.CreateCa("CN=cross-a, O=ModularCA", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"));
            var bMaterial = TestCaMaterial.CreateCa("CN=cross-b, O=ModularCA", KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", string.Empty));
            var child = TestCaMaterial.CreateCa("CN=cross-b-issuing, O=ModularCA", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"));
            PostgresCaFixture.SeededCa a, b;
            var childCaId = Guid.NewGuid();
            var childHead = Guid.NewGuid();
            var childCertificate = bMaterial.Issue(BigInteger.ValueOf(700), child.SubjectDn, KeyCodec.PublicKeyOf(child.Certificate), isCa: true);
            await using (var seed = PostgresCaFixture.Open(connection))
            {
                a = await PostgresCaFixture.SeedCaAsync(seed, "cross-a", aMaterial);
                b = await PostgresCaFixture.SeedCaAsync(seed, "cross-b", bMaterial);
                foreach (var space in await seed.Spaces.ToListAsync())
                    space.RequireKeyCeremony = false;
                var bSpace = (await seed.CertificateAuthorities.SingleAsync(c => c.Id == b.CaId)).SpaceId;
                seed.Certificates.Add(new CertificateEntity
                {
                    CertificateId = childHead, SerialNumber = CertificateUtil.FormatSerialNumber(childCertificate.SerialNumber),
                    SubjectDN = childCertificate.SubjectDN.ToString(), Issuer = childCertificate.IssuerDN.ToString(), IsCA = true,
                    Pem = CertificateUtil.ConvertDerToPem(childCertificate.GetEncoded(), "CERTIFICATE"), RawCertificate = childCertificate.GetEncoded(),
                    NotBefore = childCertificate.NotBefore, NotAfter = childCertificate.NotAfter, IssuerCertificateId = b.CaCertificateId,
                });
                await seed.SaveChangesAsync();
                seed.CertificateAuthorities.Add(new CertificateAuthorityEntity
                {
                    Id = childCaId, Name = "cross-b-issuing", Label = "cross-b-issuing", SpaceId = bSpace, CertificateId = childHead,
                    ParentCaId = b.CaId, Type = "Intermediate", IsEnabled = true,
                });
                // EST answers cacerts only for a CA whose EST has both profiles.
                var leafProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "cross-est-leaf", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
                seed.CertProfiles.Add(leafProfile);
                foreach (var root in new[] { a, b })
                {
                    var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = $"cross-est-{root.CaId:N}", IssuerId = root.CaCertificateId };
                    seed.SigningProfiles.Add(signing);
                    seed.CaProtocolConfigs.Add(new CaProtocolConfigEntity
                    {
                        CaId = root.CaId, Protocol = "EST", IsEnabled = true, SigningProfileId = signing.Id, CertProfileId = leafProfile.Id,
                    });
                }
                seed.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = a.CaCertificateId, PublicBaseUrl = BaseUrl });
                seed.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = b.CaCertificateId, PublicBaseUrl = BaseUrl });
                await seed.SaveChangesAsync();
            }

            var services = new ServiceCollection();
            services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
            services.AddSingleton<IAuditService>(new RecordingAuditService());
            var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
            var keystore = new TestKeystore(aMaterial.AsSigner(), bMaterial.AsSigner());
            using var sandbox = new JournalSandbox();
            await using var journal = new SignerJournal(() => sandbox.Options(), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
            var signer = new InProcessSigningService(keystore, scopes, new DatabaseSignerAuditSink(scopes),
                new InMemorySignerKeyPersistence(), NullLogger<InProcessSigningService>.Instance, journal: journal);
            CrlService Crls(ModularCADbContext db) => new(db, keystore, NullLogger<CrlService>.Instance, new RecordingAuditService(),
                new CaServiceUrlService(db), InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), signer);
            CaCrossCertificationService Cross(ModularCADbContext db) => new(db, signer, new CaServiceUrlService(db), Crls(db), NullLogger<CaCrossCertificationService>.Instance);
            async Task<List<byte[]>> CaCertsAsync(string label)
            {
                await using var db = PostgresCaFixture.Open(connection);
                var est = new EstService(db, keystore, new CaResolverService(db), null!, null!, new StubSecurityPolicyService(new SecurityPolicyEntity()), null!, NullLogger<EstService>.Instance);
                return new CmsSignedData(await est.GetCaCertsAsync(label)).GetCertificates().EnumerateMatches(null).Select(c => c.GetEncoded()).ToList();
            }
            async Task<List<Guid>> ChainAsync(Guid head)
            {
                await using var db = PostgresCaFixture.Open(connection);
                return (await IssuerChainResolver.ServedChainAsync(db, head)).Select(c => c.CertificateId).ToList();
            }
            async Task<IActionResult> CaAddressAsync(string serial)
            {
                await using var db = PostgresCaFixture.Open(connection);
                var controller = (ControllerBase)Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public.PublicShortUrlController"),
                    new CertificateStore(db), Crls(db), db)!;
                controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
                return await (Task<IActionResult>)controller.GetType().GetMethod("GetCaCert")!.Invoke(controller, [serial])!;
            }

            // Issue both directions.
            IReadOnlyList<CaCrossCertificate> issued;
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var plan = await Cross(db).PlanAsync(b.CaId, a.CaId, true, 3, null, null, DateTime.UtcNow);
                Assert.Contains(plan.Advisories, x => x.Reason == CaCrossCertificationService.MixedFamiliesAdvisory);
                Assert.Equal((1, 0), (plan.SubjectPathLength, plan.IssuerPathLength!.Value));
                issued = await Cross(db).IssueAsync(plan.ToParameters([CaCrossCertificationService.MixedFamiliesAdvisory]), null, "tester");
            }
            var bByA = new X509Certificate(issued[0].Row.RawCertificate);
            var aByB = new X509Certificate(issued[1].Row.RawCertificate);
            SignatureVerification.VerifyCertificate(bByA, KeyCodec.PublicKeyOf(aMaterial.Certificate));
            SignatureVerification.VerifyCertificate(aByB, KeyCodec.PublicKeyOf(bMaterial.Certificate));

            // As stored.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var rows = await db.CaCertificates.AsNoTracking().Where(h => h.Kind == CaCertificateEntity.KindCross).ToListAsync();
                Assert.Equal(2, rows.Count);
                Assert.Contains(rows, h => h.CertificateAuthorityId == b.CaId && h.IssuerCertificateAuthorityId == a.CaId && !h.InChains
                    && h.KeyId == CaKeyRing.KeyIdOf(bMaterial.Certificate) && h.SignerKeyId == CaKeyRing.KeyIdOf(aMaterial.Certificate));
                Assert.Contains(rows, h => h.CertificateAuthorityId == a.CaId && h.IssuerCertificateAuthorityId == b.CaId);
                var certificateRows = await db.Certificates.AsNoTracking().Where(c => rows.Select(r => r.CertificateId).Contains(c.CertificateId)).ToListAsync();
                Assert.All(certificateRows, c => Assert.True(c.IsCA));
                Assert.Contains(certificateRows, c => c.CertificateId == issued[0].Row.CertificateId && c.IssuerCertificateId == a.CaCertificateId);
            }

            // Path building from either anchor.
            var bLeaf = child.Issue(BigInteger.ValueOf(7001), "CN=b-leaf", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
            var aLeaf = aMaterial.Issue(BigInteger.ValueOf(7002), "CN=a-leaf", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
            Assert.True(ManagedChainValidator.Validate(bLeaf, aMaterial.Certificate, [childCertificate, bByA], DateTime.UtcNow).IsValid);
            Assert.True(ManagedChainValidator.Validate(aLeaf, bMaterial.Certificate, [aByB], DateTime.UtcNow).IsValid);
            Assert.False(ManagedChainValidator.Validate(bLeaf, aMaterial.Certificate, [childCertificate], DateTime.UtcNow).IsValid);

            // Served: EST cacerts at once, the chain once turned on, the CA address by serial.
            Assert.Contains(await CaCertsAsync("cross-b"), c => c.AsSpan().SequenceEqual(bByA.GetEncoded()));
            Assert.Contains(await CaCertsAsync("cross-a"), c => c.AsSpan().SequenceEqual(aByB.GetEncoded()));
            Assert.Equal(new[] { childHead, b.CaCertificateId }, await ChainAsync(childHead));
            await using (var db = PostgresCaFixture.Open(connection))
                await Cross(db).SetInChainsAsync(b.CaId, issued[0].Row.CertificateId, true);
            Assert.Equal(new[] { childHead, b.CaCertificateId, issued[0].Row.CertificateId }, await ChainAsync(childHead));
            Assert.Equal(bByA.GetEncoded(), Assert.IsType<FileContentResult>(await CaAddressAsync(issued[0].Row.SerialNumber)).FileContents);

            // Withdrawn: revoked, on A's CRL, and served nowhere; the other direction stays.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var (withdrawn, incomplete) = await Cross(db).WithdrawAsync(b.CaId, issued[0].Row.CertificateId, "tester");
                Assert.Empty(incomplete);
                Assert.True(withdrawn.Row.Revoked);
            }
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var crl = PostgresCaFixture.ParseCrl((await Crls(db).GetLatestCrlAsync(a.CaCertificateId))!);
                crl.Verify(KeyCodec.PublicKeyOf(aMaterial.Certificate));
                Assert.NotNull(crl.GetRevokedCertificate(bByA.SerialNumber));
                Assert.Null(crl.GetRevokedCertificate(aByB.SerialNumber));
            }
            Assert.DoesNotContain(await CaCertsAsync("cross-b"), c => c.AsSpan().SequenceEqual(bByA.GetEncoded()));
            Assert.Equal(new[] { childHead, b.CaCertificateId }, await ChainAsync(childHead));
            Assert.IsType<NotFoundResult>(await CaAddressAsync(issued[0].Row.SerialNumber));
            Assert.Contains(await CaCertsAsync("cross-a"), c => c.AsSpan().SequenceEqual(aByB.GetEncoded()));
            Assert.IsType<FileContentResult>(await CaAddressAsync(issued[1].Row.SerialNumber));

            // The journal holds both under the new purpose.
            var records = sandbox.Records().Where(r => r.Record.Type == RecordType.Certificate).Select(r => CertificatePayload.Decode(r.Record.Payload))
                .Where(c => c.Context?.Purpose == nameof(SigningPurpose.CaCrossCertification)).ToList();
            Assert.Equal(2, records.Count);
        });
}
