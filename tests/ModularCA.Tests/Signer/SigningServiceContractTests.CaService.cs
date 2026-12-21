using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The signer holds the rule for a CA taken out of service itself ("A disabled CA stops issuing,
/// but continues responding and revoking through the protocols it has enabled."), reading the CA
/// rows and spaces from the database, not from the context: a CA that is disabled, in a disabled
/// space, or beneath a CA that is either signs no certificate and no timestamp, except its own
/// OCSP responder certificate, and still signs CRLs, OCSP answers and CMP protection.
/// </summary>
public abstract partial class SigningServiceContractTests
{
    /// <summary>Takes <c>ca-rsa</c> out of service as <paramref name="how"/> says, in the database.</summary>
    private static void TakeOutOfService(SignerTestWorld world, string how)
    {
        using var db = world.OpenDb();
        var ca = db.CertificateAuthorities.Single(c => c.Id == world.CaRsaId);
        switch (how)
        {
            case "disabled":
                ca.IsEnabled = false;
                break;
            case "space disabled":
                db.Spaces.Single(s => s.Id == world.SpaceA).IsEnabled = false;
                break;
            case "space deleted":
                db.Spaces.Single(s => s.Id == world.SpaceA).IsDeleted = true;
                break;
            case "parent disabled":
            case "parent in a disabled space":
                var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "signer-test-off", Slug = "signer-test-off", IsEnabled = how == "parent disabled" };
                db.Spaces.Add(space);
                var parent = new CertificateAuthorityEntity
                {
                    Id = Guid.NewGuid(), Name = "signer-test-parent", Label = "signer-test-parent", SpaceId = space.Id,
                    IsEnabled = how != "parent disabled",
                };
                db.CertificateAuthorities.Add(parent);
                ca.ParentCaId = parent.Id;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(how));
        }
        db.SaveChanges();
    }

    private static void SetEnabled(SignerTestWorld world, bool enabled)
    {
        using var db = world.OpenDb();
        db.CertificateAuthorities.Single(c => c.Id == world.CaRsaId).IsEnabled = enabled;
        db.SaveChanges();
    }

    private static void InstanceOcsp(SignerTestWorld world, bool on)
    {
        using var db = world.OpenDb();
        var name = ModularCA.Shared.Enrollment.ProtocolCompatibility.FeatureFlagName("OCSP");
        if (db.FeatureFlags.SingleOrDefault(f => f.Name == name) is { } flag)
            flag.Enabled = on;
        else
            db.FeatureFlags.Add(new FeatureFlagEntity { Name = name, Enabled = on });
        db.SaveChanges();
    }

    private static void AssertNotIssuing(SigningRefusedException refused)
    {
        Assert.Equal(SigningRefusalReason.OperationUnsupported, refused.Reason);
        Assert.True(CaNotIssuingRefusal.Is(refused), refused.Message);
    }

    /// <summary>The subject the node gives <c>ca-rsa</c>'s OCSP responder: its common name and "OCSP Responder".</summary>
    private static readonly X509Name ResponderSubject = new("CN=Signer Test RSA CA OCSP Responder");

    /// <summary>A leaf TBSCertificate with <paramref name="subject"/> and these extended key usages, issued by <c>ca-rsa</c>.</summary>
    private static byte[] ServiceCertificate(SignerTestWorld world, Org.BouncyCastle.Crypto.AsymmetricKeyParameter subjectKey, X509Name subject,
        KeyPurposeID[] usages, bool withSan = false)
        => TypedSigningData.Certificate(world["ca-rsa"].Certificate.SubjectDN, subjectKey, AlgorithmFor(world, "ca-rsa"), gen =>
        {
            gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
            gen.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.DigitalSignature));
            gen.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(usages));
            if (withSan)
                gen.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, "ocsp.example.test")));
        }, subject);

    [Theory]
    [InlineData("disabled")]
    [InlineData("space disabled")]
    [InlineData("space deleted")]
    [InlineData("parent disabled")]
    [InlineData("parent in a disabled space")]
    public async Task A_ca_out_of_service_signs_no_certificate_and_no_timestamp_and_the_refusal_is_audited(string how)
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        TakeOutOfService(world, how);

        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(() => signer.SignAsync(world["ca-rsa"].Ref, AlgorithmFor(world, "ca-rsa"),
            Typed(world, "ca-rsa", SigningPurpose.Certificate), ContextFor(world, "ca-rsa", SigningPurpose.Certificate))));
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(() => signer.SignAsync(world["tsa"].Ref, AlgorithmFor(world, "tsa"),
            Typed(world, "tsa", SigningPurpose.Tsa), ContextFor(world, "tsa", SigningPurpose.Tsa))));

        var audit = await ReadAuditAsync(world);
        Assert.Equal(2, audit.Count(r => r.Operation == "Sign" && r.Outcome == SignerAuditEntity.RefusedOutcome && r.Reason!.StartsWith(CaNotIssuingRefusal.Prefix, StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("space disabled")]
    [InlineData("parent disabled")]
    public async Task A_ca_out_of_service_still_signs_crls_ocsp_answers_and_cmp_protection(string how)
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        TakeOutOfService(world, how);

        foreach (var (key, purpose) in new[] { ("ca-rsa", SigningPurpose.Crl), ("ca-rsa", SigningPurpose.Ocsp), ("ocsp", SigningPurpose.Ocsp), ("cmp", SigningPurpose.Cmp) })
        {
            var data = Typed(world, key, purpose);
            var signature = await signer.SignAsync(world[key].Ref, AlgorithmFor(world, key), data, ContextFor(world, key, purpose));
            Assert.True(Verify(world, key, signature, data: data), $"{key} for {purpose}");
        }
    }

    [Fact]
    public async Task Enabling_the_ca_again_lets_it_sign_certificates_again()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var data = Typed(world, "ca-rsa", SigningPurpose.Certificate);
        TakeOutOfService(world, "disabled");
        await Assert.ThrowsAsync<SigningRefusedException>(() => signer.SignAsync(world["ca-rsa"].Ref, AlgorithmFor(world, "ca-rsa"), data, ContextFor(world, "ca-rsa", SigningPurpose.Certificate)));

        SetEnabled(world, true);

        Assert.True(Verify(world, "ca-rsa", await signer.SignAsync(world["ca-rsa"].Ref, AlgorithmFor(world, "ca-rsa"), data, ContextFor(world, "ca-rsa", SigningPurpose.Certificate)), data: data));
        // The other CA, never stopped, signs throughout.
        Assert.NotNull(await signer.SignAsync(world["ca-ec"].Ref, AlgorithmFor(world, "ca-ec"), Typed(world, "ca-ec", SigningPurpose.Certificate), ContextFor(world, "ca-ec", SigningPurpose.Certificate)));
    }

    [Fact]
    public async Task A_ca_out_of_service_signs_its_own_ocsp_responder_certificate_and_nothing_like_it()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        InstanceOcsp(world, true);
        TakeOutOfService(world, "disabled");
        var context = ContextFor(world, "ca-rsa", SigningPurpose.Certificate);
        var rsa = AlgorithmFor(world, "ca-rsa");
        async Task<Org.BouncyCastle.Crypto.AsymmetricKeyParameter> DelegatedKeyAsync()
            => PublicKeyFactory.CreateKey((await signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"), ContextFor(world, "ca-rsa", SigningPurpose.Infrastructure))).PublicKeyDer);
        Task<byte[]> Sign(byte[] tbs) => signer.SignAsync(world["ca-rsa"].Ref, rsa, tbs, context);

        var responder = ServiceCertificate(world, await DelegatedKeyAsync(), ResponderSubject, [KeyPurposeID.id_kp_OCSPSigning]);
        Assert.True(Verify(world, "ca-rsa", await Sign(responder), data: responder));

        // A TSA certificate, an OCSP certificate with another usage beside it, another subject, alternative names: refused.
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(async () => await Sign(
            ServiceCertificate(world, await DelegatedKeyAsync(), new X509Name("CN=Signer Test RSA CA TSA"), [KeyPurposeID.id_kp_timeStamping]))));
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(async () => await Sign(
            ServiceCertificate(world, await DelegatedKeyAsync(), ResponderSubject, [KeyPurposeID.id_kp_OCSPSigning, KeyPurposeID.id_kp_clientAuth]))));
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(async () => await Sign(
            ServiceCertificate(world, await DelegatedKeyAsync(), new X509Name("CN=typed.signer.test"), [KeyPurposeID.id_kp_OCSPSigning]))));
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(async () => await Sign(
            ServiceCertificate(world, await DelegatedKeyAsync(), ResponderSubject, [KeyPurposeID.id_kp_OCSPSigning], withSan: true))));
        // A key from outside the signer, even with the responder's subject and usage only.
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(() => Sign(
            ServiceCertificate(world, LeafKey.Public, ResponderSubject, [KeyPurposeID.id_kp_OCSPSigning]))));
    }

    [Fact]
    public async Task The_ocsp_responder_exception_needs_ocsp_on_for_the_instance_and_the_ca()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        TakeOutOfService(world, "disabled");
        var rsa = AlgorithmFor(world, "ca-rsa");
        async Task<byte[]> ResponderAsync()
            => ServiceCertificate(world, PublicKeyFactory.CreateKey((await signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"),
                ContextFor(world, "ca-rsa", SigningPurpose.Infrastructure))).PublicKeyDer), ResponderSubject, [KeyPurposeID.id_kp_OCSPSigning]);

        InstanceOcsp(world, false);
        var offForInstance = await ResponderAsync();
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(() => signer.SignAsync(world["ca-rsa"].Ref, rsa, offForInstance, ContextFor(world, "ca-rsa", SigningPurpose.Certificate))));

        InstanceOcsp(world, true);
        using (var db = world.OpenDb())
        {
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = world.CaRsaId, Protocol = "OCSP", IsEnabled = false });
            db.SaveChanges();
        }
        var offForCa = await ResponderAsync();
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(() => signer.SignAsync(world["ca-rsa"].Ref, rsa, offForCa, ContextFor(world, "ca-rsa", SigningPurpose.Certificate))));
    }

    [Fact]
    public async Task No_ca_certificate_is_signed_for_a_new_ca_in_a_space_that_is_off()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var generated = await signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"), Context(SigningPurpose.Ceremony, null, world.SpaceA));
        using (var db = world.OpenDb())
        {
            db.Spaces.Single(s => s.Id == world.SpaceA).IsEnabled = false;
            db.SaveChanges();
        }

        var tbs = TypedSigningData.CaCertificate(world["ca-ec"].Certificate.SubjectDN, PublicKeyFactory.CreateKey(generated.PublicKeyDer),
            AlgorithmFor(world, "ca-ec"), new X509Name("CN=Signer Test New CA"), pathLength: 0);
        AssertNotIssuing(await Assert.ThrowsAsync<SigningRefusedException>(() => signer.SignAsync(world["ca-ec"].Ref, AlgorithmFor(world, "ca-ec"), tbs,
            ContextFor(world, "ca-ec", SigningPurpose.Certificate))));
    }

    [Fact]
    public async Task A_ca_whose_row_the_signer_cannot_read_signs_no_certificate()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var data = Typed(world, "ca-rsa", SigningPurpose.Certificate);
        // Classified while its row is there, then the row is gone.
        Assert.NotNull(await signer.SignAsync(world["ca-rsa"].Ref, AlgorithmFor(world, "ca-rsa"), data, ContextFor(world, "ca-rsa", SigningPurpose.Certificate)));
        using (var db = world.OpenDb())
        {
            db.CertificateAuthorities.Remove(db.CertificateAuthorities.Single(c => c.Id == world.CaRsaId));
            db.SaveChanges();
        }

        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.SignAsync(world["ca-rsa"].Ref, AlgorithmFor(world, "ca-rsa"),
            Typed(world, "ca-rsa", SigningPurpose.Certificate), ContextFor(world, "ca-rsa", SigningPurpose.Certificate)));
        // The classification is still cached; the service rule finds no row and refuses.
        Assert.True(CaNotIssuingRefusal.Is(refused), refused.Message);
    }
}
