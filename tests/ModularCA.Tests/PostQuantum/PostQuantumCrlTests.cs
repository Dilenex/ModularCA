using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Database;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Area 2 of the post-quantum lane, the part that runs without PostgreSQL: a full CRL and a
/// delta CRL of each issuing CA, built as <see cref="CrlService"/> builds them and signed by the
/// CA key through the in-process signer under the CRL purpose, then parsed and verified. The
/// CRL service itself locks its configuration row with raw SQL and so runs on PostgreSQL only;
/// <see cref="PostQuantumCrlPostgresTests"/> drives it there.
/// </summary>
public sealed class PostQuantumCrlTests(ITestOutputHelper output)
{
    /// <summary>Signs a CRL of <paramref name="ca"/> through the signer, with the signature factory the CRL service uses.</summary>
    internal static X509Crl Sign(PostQuantumWorld world, CertificateAuthorityEntity ca, X509Certificate caCert, long number, long? baseNumber, params BigInteger[] revoked)
    {
        var now = DateTime.UtcNow;
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(caCert.SubjectDN);
        generator.SetThisUpdate(now);
        generator.SetNextUpdate(now.AddHours(6));
        foreach (var serial in revoked)
            generator.AddCrlEntry(serial, now, CrlReason.KeyCompromise);
        generator.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.ValueOf(number)));
        generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
            X509ExtensionUtilities.CreateAuthorityKeyIdentifier(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(caCert.GetPublicKey())));
        if (baseNumber is long indicator)
            generator.AddExtension(X509Extensions.DeltaCrlIndicator, true, new DerInteger(BigInteger.ValueOf(indicator)));

        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(caCert.GetPublicKey()));
        var context = SigningContext.ForCa(nameof(PostQuantumCrlTests), SigningPurpose.Crl, ca.Id, ca.SpaceId);
        var crl = generator.Generate(new SigningServiceSignatureFactory(world.W.Signer, new KeyRef(ca.CertificateId!.Value), algorithm, context));
        return new X509CrlParser().ReadCrl(crl.GetEncoded());
    }

    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task A_full_and_a_delta_crl_signed_by_the_ca_key_parse_and_verify(string algorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var ca = world.Issuing(algorithm);
        var caCert = world.IssuingCertificate(algorithm);
        var first = await world.IssueLeafAsync(algorithm, "CN=revoked-first", revoked: true);
        var second = await world.IssueLeafAsync(algorithm, "CN=revoked-second", revoked: true);

        var full = Sign(world, ca, caCert, number: 1, baseNumber: null, first.SerialNumber);

        Pq.AssertIdentifier(algorithm, full.CertificateList.SignatureAlgorithm);
        Pq.AssertIdentifier(algorithm, full.CertificateList.TbsCertList.Signature);
        Assert.Equal(Pq.SignatureLength(algorithm), full.GetSignature().Length);
        full.Verify(caCert.GetPublicKey());
        Assert.NotNull(full.GetRevokedCertificate(first.SerialNumber));
        Assert.Null(full.GetExtensionValue(X509Extensions.DeltaCrlIndicator));

        var delta = Sign(world, ca, caCert, number: 2, baseNumber: 1, second.SerialNumber);

        Pq.AssertIdentifier(algorithm, delta.CertificateList.SignatureAlgorithm);
        delta.Verify(caCert.GetPublicKey());
        Assert.NotNull(delta.GetRevokedCertificate(second.SerialNumber));
        Assert.Null(delta.GetRevokedCertificate(first.SerialNumber));
        var indicator = DerInteger.GetInstance(X509ExtensionUtilities.FromExtensionValue(delta.GetExtensionValue(X509Extensions.DeltaCrlIndicator)));
        Assert.Equal(1, indicator.LongValueExact);

        // A CRL is not signed by a key that is not the CA's: the root's key does not verify it.
        Assert.ThrowsAny<Exception>(() => full.Verify(world.RootCertificate.GetPublicKey()));
        output.WriteLine($"Q0.4: CRL with one entry under {algorithm}: {full.GetEncoded().Length} bytes");
    }

    /// <summary>
    /// The CRL service over the lane's in-memory world. It is the test that should hold; it is
    /// skipped because the service needs a relational database, which is a limit of the harness
    /// and not of the product.
    /// </summary>
    [Theory]
    [InlineData(Pq.MlDsa65, Skip = HarnessFinding)]
    [InlineData(Pq.SlhDsa128F, Skip = HarnessFinding)]
    public async Task The_crl_service_generates_a_full_crl_in_the_lanes_world(string algorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var ca = world.Issuing(algorithm);
        var caCert = world.IssuingCertificate(algorithm);
        if (!world.W.Db.CrlConfigurations.Any(c => c.CaCertificateId == ca.CertificateId))
        {
            world.W.Db.CrlConfigurations.Add(new CrlConfigurationEntity
            {
                Name = ca.Label!, CaCertificateId = ca.CertificateId!.Value, IssuerDN = caCert.SubjectDN.ToString(),
                UpdateInterval = "0 */6 * * *", DeltaInterval = "0 * * * *",
            });
            world.W.Db.SaveChanges();
        }
        var crls = new CrlService(world.W.Db, world.W.World.Keystore, NullLogger<CrlService>.Instance, new RecordingAuditService(),
            InstanceCeremonyEndpointTests.Fake<ICaServiceUrlService>.Create(), InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), world.W.Signer);

        var full = PostgresCaFixture.ParseCrl(await crls.GenerateCrlAsync(ca.CertificateId!.Value));

        Pq.AssertIdentifier(algorithm, full.CertificateList.SignatureAlgorithm);
        full.Verify(caCert.GetPublicKey());
    }

    /// <summary>Why the CRL service is not run over the in-memory world.</summary>
    private const string HarnessFinding =
        "Q0.1 (harness): CrlService needs a relational database (SetCommandTimeout, ModularCA.Core/Services/CrlService.cs:203; SELECT ... FOR UPDATE, :253), "
        + "so no in-memory world runs it; PostQuantumCrlPostgresTests runs it when MODULARCA_TEST_PG is set.";
}

/// <summary>
/// Area 2 of the post-quantum lane on PostgreSQL: the full and the delta CRL of a CA whose key
/// is ML-DSA-65 or SLH-DSA-SHA2-128F, generated by the real <see cref="CrlService"/> through the
/// in-process signer. Each is signed with the CA's own algorithm and verifies under the CA's key.
/// Opt-in, as every PostgreSQL test is.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Six)]
public class PostQuantumCrlPostgresTests
{
    private static async Task<BigInteger> RevokedLeafAsync(string connection, PostgresCaFixture.SeededCa ca, long serial)
    {
        var certificate = ca.Material.Issue(BigInteger.ValueOf(serial), $"CN=leaf-{serial}");
        await using var db = PostgresCaFixture.Open(connection);
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(),
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = certificate.GetEncoded(),
            NotBefore = certificate.NotBefore, NotAfter = certificate.NotAfter,
            IssuerCertificateId = ca.CaCertificateId,
            Revoked = true, RevocationReason = "KeyCompromise", RevocationDate = DateTime.UtcNow,
        });
        await db.SaveChangesAsync();
        return certificate.SerialNumber;
    }

    private static Task A_full_and_a_delta_crl_are_signed_with(string algorithm)
        => PostgresCaFixture.WithDatabaseAsync("modularca_pqcrl", async connection =>
        {
            var label = $"crl-{algorithm.ToLowerInvariant()}";
            var material = TestCaMaterial.CreateCa($"CN={label}, O=ModularCA", Pq.Keys(algorithm));
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, label, material);
            var caKey = material.Certificate.GetPublicKey();

            var first = await RevokedLeafAsync(connection, ca, 1001);
            X509Crl full;
            await using (var db = PostgresCaFixture.Open(connection))
                full = PostgresCaFixture.ParseCrl(await PostgresCaFixture.Crls(db, connection, material).GenerateCrlAsync(ca.CaCertificateId));

            Pq.AssertIdentifier(algorithm, full.CertificateList.SignatureAlgorithm);
            Assert.Equal(Pq.SignatureLength(algorithm), full.GetSignature().Length);
            full.Verify(caKey);
            Assert.NotNull(full.GetRevokedCertificate(first));
            Assert.Null(full.GetExtensionValue(X509Extensions.DeltaCrlIndicator));

            await Task.Delay(50);
            var second = await RevokedLeafAsync(connection, ca, 1002);
            X509Crl delta;
            await using (var db = PostgresCaFixture.Open(connection))
                delta = PostgresCaFixture.ParseCrl(await PostgresCaFixture.Crls(db, connection, material).GenerateDeltaCrlAsync(ca.CaCertificateId));

            Pq.AssertIdentifier(algorithm, delta.CertificateList.SignatureAlgorithm);
            delta.Verify(caKey);
            Assert.NotNull(delta.GetRevokedCertificate(second));
            Assert.Null(delta.GetRevokedCertificate(first));
            var indicator = DerInteger.GetInstance(X509ExtensionUtilities.FromExtensionValue(delta.GetExtensionValue(X509Extensions.DeltaCrlIndicator)));
            Assert.Equal(PostgresCaFixture.CrlNumberOf(full), indicator.LongValueExact);
            Assert.True(PostgresCaFixture.CrlNumberOf(delta) > PostgresCaFixture.CrlNumberOf(full));
        });

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task An_ml_dsa_65_ca_signs_its_full_and_delta_crl() => A_full_and_a_delta_crl_are_signed_with(Pq.MlDsa65);

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task An_slh_dsa_sha2_128f_ca_signs_its_full_and_delta_crl() => A_full_and_a_delta_crl_are_signed_with(Pq.SlhDsa128F);
}
