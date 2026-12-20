using ModularCA.Core.Services.Ocsp;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services.Ocsp;

/// <summary>
/// A CA whose responder certificate cannot be used answers every OCSP request "unauthorized",
/// and nothing said so: two CAs on a staging host had refused OCSP for three weeks behind a
/// green System Health page, because their responder certificates were issued from a profile
/// that listed no OCSP signing usage. These hold the report to what the responder actually does.
/// </summary>
public class OcspResponderReadinessTests
{
    private static readonly DateTime Now = new(2027, 6, 1, 0, 0, 0, DateTimeKind.Utc);
    private static readonly DerObjectIdentifier NoCheck = new("1.3.6.1.5.5.7.48.1.5");

    private static X509Certificate Responder(TestCaMaterial ca, bool ocspSigning = true, bool noCheck = true,
        DateTime? notBefore = null, DateTime? notAfter = null)
    {
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(Random.Shared.NextInt64(2, long.MaxValue)));
        gen.SetIssuerDN(new X509Name(ca.SubjectDn));
        gen.SetSubjectDN(new X509Name("CN=Test OCSP Responder"));
        gen.SetNotBefore(notBefore ?? new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        gen.SetNotAfter(notAfter ?? new DateTime(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        gen.SetPublicKey(ca.KeyPair.Public);
        if (ocspSigning)
            gen.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeID.id_kp_OCSPSigning));
        if (noCheck)
            gen.AddExtension(NoCheck, false, DerNull.Instance);
        return gen.Generate(new Asn1SignatureFactory("SHA256WITHRSA", ca.KeyPair.Private, new SecureRandom()));
    }

    [Fact]
    public void A_responder_with_the_usage_inside_its_window_has_no_problem()
    {
        var ca = TestCaMaterial.CreateCa();
        Assert.Null(OcspResponderRules.Problem(Responder(ca), requireNoCheck: true, Now));
    }

    [Fact]
    public void A_responder_without_the_ocsp_signing_usage_is_named_as_the_problem()
    {
        var ca = TestCaMaterial.CreateCa();
        var problem = OcspResponderRules.Problem(Responder(ca, ocspSigning: false), requireNoCheck: false, Now);
        Assert.Contains("OCSP signing extended key usage", problem);
    }

    [Fact]
    public void A_missing_no_check_extension_is_a_problem_only_when_the_policy_requires_it()
    {
        var ca = TestCaMaterial.CreateCa();
        var responder = Responder(ca, noCheck: false);
        Assert.Null(OcspResponderRules.Problem(responder, requireNoCheck: false, Now));
        Assert.Contains("no-check", OcspResponderRules.Problem(responder, requireNoCheck: true, Now));
    }

    [Fact]
    public void An_expired_or_not_yet_valid_responder_says_when()
    {
        var ca = TestCaMaterial.CreateCa();
        var expired = Responder(ca, notAfter: new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        var early = Responder(ca, notBefore: new DateTime(2028, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        Assert.Contains("expired on 2027-01-01", OcspResponderRules.Problem(expired, false, Now));
        Assert.Contains("not valid until 2028-01-01", OcspResponderRules.Problem(early, false, Now));
    }

    // ---- per-CA assessment ---------------------------------------------------------------

    private sealed class Flags(bool ocsp) : IFeatureFlagService
    {
        public bool IsEnabled(string flagName) => ocsp && flagName == "OCSP.Enabled";
        public string? GetValue(string flagName) => null;
        public (bool Enabled, string? Value)? Get(string flagName) => (IsEnabled(flagName), null);
        public void InvalidateCache() { }
    }

    private static CertificateEntity Row(X509Certificate cert, bool isCa, bool revoked = false) => new()
    {
        CertificateId = Guid.NewGuid(),
        SerialNumber = CertificateUtil.FormatSerialNumber(cert.SerialNumber),
        SubjectDN = cert.SubjectDN.ToString(),
        Issuer = cert.IssuerDN.ToString(),
        IsCA = isCa,
        Revoked = revoked,
        Pem = CertificateUtil.ConvertDerToPem(cert.GetEncoded(), "CERTIFICATE"),
        RawCertificate = cert.GetEncoded(),
        NotBefore = cert.NotBefore.ToUniversalTime(),
        NotAfter = cert.NotAfter.ToUniversalTime(),
    };

    /// <summary>Seeds one CA; <paramref name="responder"/> builds its responder row, or null for none.</summary>
    private static Guid SeedCa(ModularCADbContext db, TestCaMaterial ca, string name,
        Func<CertificateEntity?>? responder = null, bool enabled = true, bool ocspSwitchedOff = false, Guid? danglingResponderId = null)
    {
        var caRow = Row(ca.Certificate, isCa: true);
        db.Certificates.Add(caRow);
        var responderRow = responder?.Invoke();
        if (responderRow != null)
            db.Certificates.Add(responderRow);

        var id = Guid.NewGuid();
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = id,
            Name = name,
            Label = name,
            IsEnabled = enabled,
            CertificateId = caRow.CertificateId,
            OcspResponderCertificateId = responderRow?.CertificateId ?? danglingResponderId,
        });
        if (ocspSwitchedOff)
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { Id = Guid.NewGuid(), CaId = id, Protocol = "OCSP", IsEnabled = false });
        db.SaveChanges();
        return id;
    }

    private static OcspResponderReadiness Readiness(ModularCADbContext db, SecurityPolicyEntity? policy = null, bool ocspServed = true)
        => new(db, new StubSecurityPolicyService(policy ?? new SecurityPolicyEntity()), new Flags(ocspServed));

    [Fact]
    public async Task Each_ca_is_reported_as_the_responder_would_treat_it()
    {
        var db = InMemoryDbContextFactory.Create($"ocsp-ready-{Guid.NewGuid():N}");
        var ca = TestCaMaterial.CreateCa();

        var good = SeedCa(db, ca, "good", () => Row(Responder(ca), isCa: false));
        var noUsage = SeedCa(db, ca, "no-usage", () => Row(Responder(ca, ocspSigning: false), isCa: false));
        var revoked = SeedCa(db, ca, "revoked", () => Row(Responder(ca), isCa: false, revoked: true));
        var none = SeedCa(db, ca, "none");
        var gone = SeedCa(db, ca, "gone", danglingResponderId: Guid.NewGuid());

        var states = await Readiness(db).AssessAsync();

        Assert.Equal(("delegated", null), (states[good].Mode, states[good].Problem));
        Assert.Equal("CN=Test OCSP Responder", states[good].ResponderSubject);
        Assert.False(string.IsNullOrEmpty(states[good].ResponderSerial));
        Assert.Equal(new DateTime(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc), states[good].ResponderNotAfter);
        Assert.Null(states[none].ResponderSerial);
        Assert.Null(states[gone].ResponderSerial);
        Assert.Contains("OCSP signing extended key usage", states[noUsage].Problem);
        Assert.Contains("revoked", states[revoked].Problem);
        Assert.Equal("none", states[none].Mode);
        Assert.Contains("no OCSP responder certificate", states[none].Problem);
        Assert.Contains("no longer exists", states[gone].Problem);
    }

    [Fact]
    public async Task A_ca_without_a_responder_is_fine_when_the_policy_lets_the_ca_key_sign()
    {
        var db = InMemoryDbContextFactory.Create($"ocsp-ready-{Guid.NewGuid():N}");
        var id = SeedCa(db, TestCaMaterial.CreateCa(), "direct");

        var states = await Readiness(db, new SecurityPolicyEntity { AllowCaDirectSigning = true }).AssessAsync();

        Assert.Equal(("direct", null), (states[id].Mode, states[id].Problem));
    }

    [Fact]
    public async Task Nothing_is_expected_of_a_ca_that_does_not_serve_ocsp()
    {
        var db = InMemoryDbContextFactory.Create($"ocsp-ready-{Guid.NewGuid():N}");
        var ca = TestCaMaterial.CreateCa();
        var switchedOff = SeedCa(db, ca, "switched-off", () => Row(Responder(ca, ocspSigning: false), isCa: false), ocspSwitchedOff: true);
        var disabledOff = SeedCa(db, ca, "disabled-off", () => Row(Responder(ca, ocspSigning: false), isCa: false), enabled: false, ocspSwitchedOff: true);

        var states = await Readiness(db).AssessAsync();
        Assert.Equal(("off", null), (states[switchedOff].Mode, states[switchedOff].Problem));
        // A disabled CA whose OCSP is off answers nothing, so nothing is reported for it.
        Assert.Equal(("off", null, false), (states[disabledOff].Mode, states[disabledOff].Problem, states[disabledOff].CaEnabled));

        var whenOcspIsOff = await Readiness(db, ocspServed: false).AssessAsync();
        Assert.All(whenOcspIsOff.Values, s => Assert.Equal("off", s.Mode));
    }

    /// <summary>
    /// A disabled CA still answers OCSP while its OCSP is on, so its responder is reported like any
    /// other: an expired one is a problem, a missing one is a problem without direct signing, and a
    /// good one answers. The state says the CA is disabled, for the text that says the responder
    /// cannot be reissued until the CA is enabled.
    /// </summary>
    [Fact]
    public async Task A_disabled_ca_with_ocsp_on_is_reported_like_any_other()
    {
        var db = InMemoryDbContextFactory.Create($"ocsp-ready-{Guid.NewGuid():N}");
        var ca = TestCaMaterial.CreateCa();
        var fine = SeedCa(db, ca, "disabled-fine", () => Row(Responder(ca), isCa: false), enabled: false);
        var expired = SeedCa(db, ca, "disabled-expired",
            () => Row(Responder(ca, notBefore: new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), notAfter: new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc)), isCa: false),
            enabled: false);
        var missing = SeedCa(db, ca, "disabled-missing", enabled: false);

        var states = await Readiness(db).AssessAsync();

        Assert.Equal(("delegated", (string?)null, false), (states[fine].Mode, states[fine].Problem, states[fine].CaEnabled));
        Assert.Equal("delegated", states[expired].Mode);
        Assert.NotNull(states[expired].Problem);
        Assert.False(states[expired].CaEnabled);
        Assert.Equal(("none", false), (states[missing].Mode, states[missing].CaEnabled));
        Assert.NotNull(states[missing].Problem);
    }

    [Fact]
    public async Task Only_the_named_cas_are_assessed_when_a_list_is_given()
    {
        var db = InMemoryDbContextFactory.Create($"ocsp-ready-{Guid.NewGuid():N}");
        var ca = TestCaMaterial.CreateCa();
        var wanted = SeedCa(db, ca, "wanted");
        SeedCa(db, ca, "other");

        var states = await Readiness(db).AssessAsync(new[] { wanted });

        Assert.Equal(new[] { wanted }, states.Keys);
    }

    /// <summary>
    /// A responder certificate carrying the CA's name as issuer but signed by another key: every
    /// other rule passes it, and the responder used to sign with it. RFC 6960 section 4.2.2.2
    /// authorizes only a responder the CA issued.
    /// </summary>
    private static X509Certificate ForgedResponder(TestCaMaterial ca)
    {
        var other = TestCaMaterial.CreateCa("CN=Somebody Else, O=Elsewhere");
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(Random.Shared.NextInt64(2, long.MaxValue)));
        gen.SetIssuerDN(new X509Name(ca.SubjectDn));
        gen.SetSubjectDN(new X509Name("CN=Test OCSP Responder"));
        gen.SetNotBefore(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        gen.SetNotAfter(new DateTime(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        gen.SetPublicKey(other.KeyPair.Public);
        gen.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeID.id_kp_OCSPSigning));
        gen.AddExtension(NoCheck, false, DerNull.Instance);
        return gen.Generate(new Asn1SignatureFactory("SHA256WITHRSA", other.KeyPair.Private, new SecureRandom()));
    }

    [Fact]
    public void A_responder_the_ca_did_not_sign_is_named_as_the_problem()
    {
        var ca = TestCaMaterial.CreateCa();
        var forged = ForgedResponder(ca);

        Assert.Null(OcspResponderRules.Problem(forged, requireNoCheck: true, Now));
        Assert.Contains("does not verify", OcspResponderRules.IssuerProblem(forged, ca.Certificate));
        Assert.Null(OcspResponderRules.IssuerProblem(Responder(ca), ca.Certificate));
        Assert.Contains("not issued by this CA",
            OcspResponderRules.IssuerProblem(Responder(TestCaMaterial.CreateCa("CN=Other CA")), ca.Certificate));
    }

    [Fact]
    public async Task A_ca_pointing_at_a_responder_it_did_not_sign_is_reported()
    {
        var db = InMemoryDbContextFactory.Create($"ocsp-ready-{Guid.NewGuid():N}");
        var ca = TestCaMaterial.CreateCa();
        var id = SeedCa(db, ca, "forged", () => Row(ForgedResponder(ca), isCa: false));

        var states = await Readiness(db).AssessAsync();

        Assert.Contains("does not verify", states[id].Problem);
    }
}
