using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Continuity;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Database;
using ModularCA.Tests.Journal;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The CRL rows of the Composite ML-DSA lane (roadmap Q3.6) that run without PostgreSQL: a full
/// and a delta CRL of a composite CA, built as <see cref="ModularCA.Core.Services.CrlService"/>
/// builds them and signed by the CA key through the in-process signer under the CRL purpose;
/// the published-CRL check of a start; and what the signer's journal keeps and judges of such a
/// CRL. The CRL service itself runs on PostgreSQL only: <see cref="CompositeCrlPostgresTests"/>.
/// <see cref="CompositeRemoteCrlTests"/> runs the same tests with the CA keys behind the gRPC signer.
/// </summary>
public class CompositeCrlTests
{
    /// <summary>The hierarchy a test runs under: over the in-process signer here, over the gRPC signer in the remote lane.</summary>
    internal virtual Task<CompositeWorld> WorldAsync(string rootAlgorithm, ModularCA.Keystore.Signing.SignerJournal? journal = null)
        => CompositeWorld.CreateAsync(rootAlgorithm, journal: journal);

    /// <summary>Signs a CRL of <paramref name="ca"/> through the signer, with the signature factory the CRL service uses.</summary>
    internal static X509Crl Sign(ISigningService signer, CertificateAuthorityEntity ca, X509Certificate caCert, long number, long? baseNumber, params BigInteger[] revoked)
    {
        var now = DateTime.UtcNow;
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(caCert.SubjectDN);
        generator.SetThisUpdate(now);
        generator.SetNextUpdate(now.AddHours(6));
        foreach (var serial in revoked)
            generator.AddCrlEntry(serial, now.AddMinutes(-1), CrlReason.KeyCompromise);
        generator.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.ValueOf(number)));
        generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
            X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(caCert))));
        if (baseNumber is long indicator)
            generator.AddExtension(X509Extensions.DeltaCrlIndicator, true, new DerInteger(BigInteger.ValueOf(indicator)));

        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(KeyCodec.PublicKeyOf(caCert)));
        var context = SigningContext.ForCa(nameof(CompositeCrlTests), SigningPurpose.Crl, ca.Id, ca.SpaceId);
        var crl = generator.Generate(new SigningServiceSignatureFactory(signer, new KeyRef(ca.CertificateId!.Value), algorithm, context));
        return new X509CrlParser().ReadCrl(crl.GetEncoded());
    }

    /// <summary>Whether <paramref name="crl"/> verifies under <paramref name="issuerKey"/> through the product's helper.</summary>
    internal static bool Verifies(X509Crl crl, AsymmetricKeyParameter issuerKey)
    {
        try
        {
            SignatureVerification.VerifyCrl(crl, issuerKey);
            return true;
        }
        catch (GeneralSecurityException)
        {
            return false;
        }
    }

    /// <summary>Asserts that <paramref name="crl"/> names the composite algorithm outside and inside, parameters absent.</summary>
    internal static void AssertSignedWith(string algorithm, X509Crl crl)
    {
        CompositeLane.AssertIdentifier(algorithm, crl.CertificateList.SignatureAlgorithm);
        CompositeLane.AssertIdentifier(algorithm, crl.CertificateList.TbsCertList.Signature);
        Assert.True(crl.GetSignature().Length > CompositeLane.Algorithm(algorithm).MlDsaSignatureLength);
    }

    private static async Task<X509Certificate> LeafAsync(CompositeWorld world, string name)
        => (await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(CompositeLane.EcdsaP256), name)))).Certificate;

    [Theory]
    [MemberData(nameof(CompositeLane.CaAlgorithms), MemberType = typeof(CompositeLane))]
    public async Task A_full_and_a_delta_crl_signed_by_the_composite_ca_key_parse_and_verify(string algorithm)
    {
        var world = await WorldAsync(algorithm);
        var caCert = world.IssuingCertificate;
        var caKey = KeyCodec.PublicKeyOf(caCert);
        var first = await LeafAsync(world, "revoked-first.example.test");
        var second = await LeafAsync(world, "revoked-second.example.test");

        var full = Sign(world.W.Signer, world.Issuing, caCert, number: 1, baseNumber: null, first.SerialNumber);

        AssertSignedWith(algorithm, full);
        SignatureVerification.VerifyCrl(full, caKey);
        Assert.NotNull(full.GetRevokedCertificate(first.SerialNumber));
        Assert.Null(full.GetExtensionValue(X509Extensions.DeltaCrlIndicator));

        var delta = Sign(world.W.Signer, world.Issuing, caCert, number: 2, baseNumber: 1, second.SerialNumber);

        AssertSignedWith(algorithm, delta);
        SignatureVerification.VerifyCrl(delta, caKey);
        Assert.NotNull(delta.GetRevokedCertificate(second.SerialNumber));
        Assert.Null(delta.GetRevokedCertificate(first.SerialNumber));
        var indicator = DerInteger.GetInstance(X509ExtensionUtilities.FromExtensionValue(delta.GetExtensionValue(X509Extensions.DeltaCrlIndicator)));
        Assert.Equal(1, indicator.LongValueExact);

        // Either half of the signature changed, or the list changed, and the CRL does not verify.
        var der = full.GetEncoded();
        var signatureLength = full.GetSignature().Length;
        var signatureStart = der.Length - signatureLength;
        var mlDsaLength = CompositeLane.Algorithm(algorithm).MlDsaSignatureLength;
        X509Crl Changed(int index) => new X509CrlParser().ReadCrl(CompositeLane.WithBitFlipped(der, index));
        Assert.True(Verifies(new X509CrlParser().ReadCrl(der), caKey));
        Assert.False(Verifies(Changed(signatureStart), caKey));
        Assert.False(Verifies(Changed(signatureStart + mlDsaLength - 1), caKey));
        Assert.False(Verifies(Changed(der.Length - 1), caKey));
        var serial = first.SerialNumber.ToByteArrayUnsigned();
        Assert.False(Verifies(Changed(der.AsSpan().IndexOf(serial) + serial.Length - 1), caKey));

        // A CRL is not signed by a key that is not the CA's: not the root's, not another of the algorithm, not a key that is not composite.
        Assert.False(Verifies(full, KeyCodec.PublicKeyOf(world.RootCertificate)));
        Assert.False(Verifies(full, CompositeLane.Keys(algorithm).Public));
        Assert.False(Verifies(full, CompositeLane.Keys(Pq.MlDsa65).Public));
        Assert.False(Verifies(full, CompositeLane.Keys(CompositeLane.EcdsaP256).Public));
    }

    /// <summary>
    /// The published-CRL check of a start reads a CRL back from where it was published and counts
    /// it only when the CA signed it. A CRL a composite CA signed counts; one with a bit changed
    /// in either half of its signature, or signed by another key under the CA's name, does not.
    /// </summary>
    [Fact]
    public async Task The_published_crl_check_counts_a_crl_only_when_the_composite_ca_signed_it()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var world = await WorldAsync(algorithm);
        var caCert = world.IssuingCertificate;
        var caCertificateId = world.Issuing.CertificateId!.Value;
        var genuine = Sign(world.W.Signer, world.Issuing, caCert, number: 9, baseNumber: null).GetEncoded();
        var mlDsaLength = CompositeLane.Algorithm(algorithm).MlDsaSignatureLength;
        var signatureStart = genuine.Length - new X509CrlParser().ReadCrl(genuine).GetSignature().Length;

        // Signed under the CA's name by a composite key that is not the CA's.
        var other = TestCaMaterial.CreateCa(caCert.SubjectDN.ToString(), CompositeLane.Keys(algorithm));
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(caCert.SubjectDN);
        generator.SetThisUpdate(DateTime.UtcNow.AddHours(-1));
        generator.SetNextUpdate(DateTime.UtcNow.AddHours(5));
        generator.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.ValueOf(50)));
        var forged = generator.Generate(CompositeLane.SignatureFactory(other.KeyPair.Private)).GetEncoded();

        using var db = world.W.World.OpenDb();
        Task<List<PublishedCrlAhead>> Check(params byte[][] published)
            => InstanceContinuity.FindPublishedAheadAsync(db, published.Select(der => new PublishedCrl(caCertificateId, "test publisher", der)).ToList(), NullLogger.Instance);

        var ahead = Assert.Single(await Check(genuine));
        Assert.Equal(9, ahead.PublishedNumber);
        Assert.Equal(caCertificateId, ahead.CaCertificateId);
        Assert.Empty(await Check(CompositeLane.WithBitFlipped(genuine, signatureStart)));
        Assert.Empty(await Check(CompositeLane.WithBitFlipped(genuine, signatureStart + mlDsaLength + 2)));
        Assert.Empty(await Check(forged));
        Assert.Equal(9, Assert.Single(await Check(forged, genuine)).PublishedNumber);
    }

    /// <summary>
    /// The signer's journal behind a composite CA: each CRL the CA key signs is recorded under
    /// the hash of the composite key, a full CRL that leaves out a serial the journaled one lists
    /// is refused, and the list the signer gives back is trusted only because the journaled CRL's
    /// composite signature verifies under the CA's key.
    /// </summary>
    [Fact]
    public async Task The_journal_records_and_judges_the_crls_of_a_composite_ca()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        using var sandbox = new JournalSandbox();
        await using var journal = new SignerJournal(() => sandbox.Options(), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
        var world = await WorldAsync(algorithm, journal);
        var caCert = world.IssuingCertificate;
        var caSpki = caCert.CertificateStructure.SubjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der);
        var listed = await LeafAsync(world, "listed.example.test");
        var signer = world.W.Signer;

        var full = Sign(signer, world.Issuing, caCert, number: 1, baseNumber: null, listed.SerialNumber);
        var delta = Sign(signer, world.Issuing, caCert, number: 2, baseNumber: 1);

        // A full CRL that drops the serial of a certificate that has not expired is refused.
        var refused = Assert.Throws<SigningRefusedException>(() => Sign(signer, world.Issuing, caCert, number: 3, baseNumber: null));
        Assert.Contains("leaves out 1 serial(s)", refused.Message, StringComparison.Ordinal);
        var missing = (await signer.JournalMissingRevocationsAsync(world.Issuing.Id))!;
        Assert.Equal(CertificateUtil.FormatSerialNumber(listed.SerialNumber), Assert.Single(missing.Serials).Serial, ignoreCase: true);

        // The list the signer gives back comes from the journaled CRL, whose composite signature it verified.
        var journaled = (await signer.JournaledRevocationsAsync(world.Issuing.Id, 0, 10))!;
        Assert.True(journaled.Trusted, journaled.NotTrustedReason);
        Assert.Equal(1, journaled.CrlNumber);
        Assert.Equal(CertificateUtil.FormatSerialNumber(listed.SerialNumber), Assert.Single(journaled.Entries).Serial, ignoreCase: true);

        // The same CRL signed again with the serial is accepted, and nothing stands.
        Sign(signer, world.Issuing, caCert, number: 3, baseNumber: null, listed.SerialNumber);
        Assert.Null(await signer.JournalMissingRevocationsAsync(world.Issuing.Id));

        var records = sandbox.Records().Where(r => r.Record.Type == RecordType.Crl).Select(r => CrlPayload.Decode(r.Record.Payload)).ToList();
        Assert.Equal(new ulong[] { 1, 2, 3 }, records.Select(r => r.CrlNumber));
        Assert.Equal(new[] { false, true, false }, records.Select(r => r.Delta));
        Assert.All(records, r => Assert.Equal(System.Security.Cryptography.SHA256.HashData(caSpki), r.CaKey));
        Assert.Equal(full.GetSignature(), records[0].Signature);
        Assert.Equal(delta.GetSignature(), records[1].Signature);

        // Each record that carries its to-be-signed bytes rebuilds a CRL that verifies under the composite key, and under no other.
        // (A CRL that lists what an earlier one lists refers to that one and keeps a hash of its own bytes.)
        Assert.NotNull(records[0].Tbs);
        foreach (var record in records.Where(r => r.Tbs != null))
        {
            var tbs = TbsCertificateList.GetInstance(Asn1Object.FromByteArray(record.Tbs!));
            var rebuilt = new X509Crl(CertificateList.GetInstance(new DerSequence(tbs, tbs.Signature, new DerBitString(record.Signature))));
            AssertSignedWith(algorithm, rebuilt);
            SignatureVerification.VerifyCrl(rebuilt, KeyCodec.PublicKeyOf(caCert));
            Assert.False(Verifies(rebuilt, KeyCodec.PublicKeyOf(world.RootCertificate)));
        }
    }
}

/// <summary>
/// The CRL service under a composite CA, on PostgreSQL: the full and the delta CRL of a CA whose
/// key is Composite ML-DSA, generated by the real <see cref="ModularCA.Core.Services.CrlService"/>
/// through the in-process signer. Each is signed with the CA's own composite algorithm and
/// verifies under the CA's key through <see cref="SignatureVerification.VerifyCrl"/>. Opt-in, as
/// every PostgreSQL test is.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Five)]
public class CompositeCrlPostgresTests
{
    private static async Task<BigInteger> RevokedLeafAsync(string connection, PostgresCaFixture.SeededCa ca, long serial)
    {
        var certificate = ca.Material.Issue(BigInteger.ValueOf(serial), $"CN=leaf-{serial}.example.test");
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
        => PostgresCaFixture.WithDatabaseAsync("modularca_compcrl", async connection =>
        {
            var label = $"crl-{algorithm.ToLowerInvariant()}";
            var material = TestCaMaterial.CreateCa($"CN={label}, O=Example Lab", CompositeLane.Keys(algorithm));
            CompositeLane.AssertSubjectKey(algorithm, material.Certificate);
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, label, material);
            var caKey = KeyCodec.PublicKeyOf(material.Certificate);

            var first = await RevokedLeafAsync(connection, ca, 1001);
            X509Crl full;
            await using (var db = PostgresCaFixture.Open(connection))
                full = PostgresCaFixture.ParseCrl(await PostgresCaFixture.Crls(db, connection, material).GenerateCrlAsync(ca.CaCertificateId));

            CompositeCrlTests.AssertSignedWith(algorithm, full);
            SignatureVerification.VerifyCrl(full, caKey);
            Assert.NotNull(full.GetRevokedCertificate(first));
            Assert.Null(full.GetExtensionValue(X509Extensions.DeltaCrlIndicator));
            Assert.False(CompositeCrlTests.Verifies(full, CompositeLane.Keys(algorithm).Public));

            await Task.Delay(50);
            var second = await RevokedLeafAsync(connection, ca, 1002);
            X509Crl delta;
            await using (var db = PostgresCaFixture.Open(connection))
                delta = PostgresCaFixture.ParseCrl(await PostgresCaFixture.Crls(db, connection, material).GenerateDeltaCrlAsync(ca.CaCertificateId));

            CompositeCrlTests.AssertSignedWith(algorithm, delta);
            SignatureVerification.VerifyCrl(delta, caKey);
            Assert.NotNull(delta.GetRevokedCertificate(second));
            Assert.Null(delta.GetRevokedCertificate(first));
            var indicator = DerInteger.GetInstance(X509ExtensionUtilities.FromExtensionValue(delta.GetExtensionValue(X509Extensions.DeltaCrlIndicator)));
            Assert.Equal(PostgresCaFixture.CrlNumberOf(full), indicator.LongValueExact);
            Assert.True(PostgresCaFixture.CrlNumberOf(delta) > PostgresCaFixture.CrlNumberOf(full));

            // Every CRL the service stored verifies under the CA's composite key.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var stored = db.Crls.OrderBy(c => c.CrlNumber).ToList();
                Assert.NotEmpty(stored);
                Assert.All(stored, row => SignatureVerification.VerifyCrl(new X509CrlParser().ReadCrl(row.RawData), caKey));
            }
        });

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task An_mldsa65_ecdsa_p384_ca_signs_its_full_and_delta_crl() => A_full_and_a_delta_crl_are_signed_with(CompositeLane.MlDsa65EcdsaP384);

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task An_mldsa65_ed25519_ca_signs_its_full_and_delta_crl() => A_full_and_a_delta_crl_are_signed_with(CompositeLane.MlDsa65Ed25519);

    /// <summary>
    /// Revocation of what the database does not hold, under a composite CA: a serial recorded as
    /// revoked with no certificate row is on the CRL the service regenerates, and a certificate
    /// adopted as revoked, once it verified under the composite key, is on the next one.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_tombstone_and_an_adopted_certificate_of_a_composite_ca_are_on_its_crl()
        => PostgresCaFixture.WithDatabaseAsync("modularca_comptomb", async connection =>
        {
            const string algorithm = CompositeLane.MlDsa65EcdsaP384;
            var material = TestCaMaterial.CreateCa("CN=composite-tombstone, O=Example Lab", CompositeLane.Keys(algorithm));
            var caKey = KeyCodec.PublicKeyOf(material.Certificate);
            await using var db = PostgresCaFixture.Open(connection);
            var ca = await PostgresCaFixture.SeedCaAsync(db, "composite-tombstone", material);
            var crls = PostgresCaFixture.Crls(db, connection, material);
            var service = new ModularCA.Core.Services.RevokedSerialService(db, crls, NullLogger<ModularCA.Core.Services.RevokedSerialService>.Instance);
            var lostSerial = new BigInteger("0A1B2C", 16);

            var baseCrl = PostgresCaFixture.ParseCrl(await crls.GenerateCrlAsync(ca.CaCertificateId));
            Assert.Null(baseCrl.GetRevokedCertificate(lostSerial));

            var recorded = await service.RecordTombstoneAsync(ca.CaId, "0A1B2C", ModularCA.Shared.Enums.RevocationReason.KeyCompromise,
                null, "Issued after the snapshot that was restored.", Guid.NewGuid(), "admin");
            Assert.Equal(PostgresCaFixture.CrlNumberOf(baseCrl) + 1, recorded.CrlNumber);
            var withTombstone = PostgresCaFixture.ParseCrl((await crls.GetLatestCrlAsync(ca.CaCertificateId))!);
            CompositeCrlTests.AssertSignedWith(algorithm, withTombstone);
            SignatureVerification.VerifyCrl(withTombstone, caKey);
            Assert.NotNull(withTombstone.GetRevokedCertificate(lostSerial));

            var found = material.Issue(BigInteger.ValueOf(0x5001), "CN=found.example.test");
            var adopted = await service.AdoptCertificateAsync(ca.CaId, CertificateUtil.ConvertDerToPem(found.GetEncoded(), "CERTIFICATE"),
                "Found on the device it was issued to.", ModularCA.Shared.Enums.RevocationReason.Superseded, null, "admin");
            Assert.True(adopted.Revoked);
            var withAdopted = PostgresCaFixture.ParseCrl(await crls.GenerateCrlAsync(ca.CaCertificateId));
            SignatureVerification.VerifyCrl(withAdopted, caKey);
            Assert.NotNull(withAdopted.GetRevokedCertificate(found.SerialNumber));
            Assert.NotNull(withAdopted.GetRevokedCertificate(lostSerial));
        });
}
