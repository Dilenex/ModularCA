using ModularCA.Shared.Enrollment;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// Whether a protocol switched on for a CA can serve a request there (<see cref="ProtocolRunnability"/>),
/// one reason at a time: the protocol map, System Health and the endpoint refusals read the same answer.
/// </summary>
public sealed class ProtocolRunnabilityTests
{
    private static readonly DateTime Now = new(2026, 11, 27, 12, 0, 0, DateTimeKind.Utc);
    private static readonly Guid CaCert = Guid.NewGuid();

    /// <summary>A protocol with everything it needs on a healthy RSA CA.</summary>
    private static ProtocolRunFacts Ready(string protocol) => new()
    {
        Protocol = protocol,
        KeyAlgorithm = "RSA",
        CaValidity = (Now.AddYears(-1), Now.AddYears(1)),
        CaCertificateId = CaCert,
        SigningProfileId = Guid.NewGuid(),
        SigningProfileIssuerId = CaCert,
        CertProfileId = Guid.NewGuid(),
        EstHttpAuthEnabled = true,
    };

    private static string[] Reasons(ProtocolRunFacts facts) => ProtocolRunnability.Blockers(facts, Now).Select(a => a.Reason).ToArray();

    [Theory]
    [InlineData("EST")]
    [InlineData("SCEP")]
    [InlineData("CMP")]
    [InlineData("ACME")]
    [InlineData("MSAE")]
    [InlineData("OCSP")]
    public void A_fully_configured_protocol_has_nothing_stopping_it(string protocol)
        => Assert.Empty(Reasons(Ready(protocol)));

    [Fact]
    public void Each_missing_piece_is_its_own_reason()
    {
        Assert.Equal([ProtocolRunnability.SwitchedOffInstanceWide], Reasons(Ready("ACME") with { ServedInstanceWide = false }));
        Assert.Equal([ProtocolRunnability.CaDisabled], Reasons(Ready("ACME") with { CaEnabled = false }));
        Assert.Empty(Reasons(Ready("OCSP") with { CaEnabled = false }));
        Assert.Empty(Reasons(Ready("OCSP") with { CaNotIssuing = "The CA above it is disabled." }));
        Assert.Equal([ProtocolRunnability.CaCertificateRevoked], Reasons(Ready("ACME") with { CaCertificateRevoked = true }));
        Assert.Equal([ProtocolRunnability.CaCertificateOutsideValidity], Reasons(Ready("ACME") with { CaValidity = (Now.AddYears(-2), Now.AddDays(-1)) }));
        Assert.Equal([ProtocolRunnability.CaCertificateOutsideValidity], Reasons(Ready("ACME") with { CaValidity = (Now.AddDays(1), Now.AddYears(1)) }));
        Assert.Equal([ProtocolRunnability.ProfilesNotAssigned], Reasons(Ready("CMP") with { CertProfileId = null }));
        Assert.Equal([ProtocolRunnability.ProfilesNotAssigned], Reasons(Ready("CMP") with { SigningProfileId = null }));
        Assert.Equal([ProtocolRunnability.SigningProfileNotThisCa], Reasons(Ready("CMP") with { SigningProfileIssuerId = Guid.NewGuid() }));
        Assert.Equal([ProtocolRunnability.SigningProfileNotThisCa], Reasons(Ready("CMP") with { SigningProfileIssuerId = null }));
        Assert.Equal([ProtocolRunnability.CertProfileNotAllowedByRequestProfile], Reasons(Ready("EST") with { CertProfileNotAllowed = true }));
        Assert.Equal([ProtocolRunnability.CertProfileNotAllowedByRequestProfile], Reasons(Ready("ACME") with { CertProfileNotAllowed = true }));
        Assert.Equal([ProtocolRunnability.EstNoAuthentication], Reasons(Ready("EST") with { EstHttpAuthEnabled = false }));
        Assert.Empty(Reasons(Ready("EST") with { EstHttpAuthEnabled = false, EstRequireClientCert = true }));
        Assert.Equal([ProtocolRunnability.MsaeNoAuthentication], Reasons(Ready("MSAE") with { MsaeAllowUsernameToken = false }));
        Assert.Equal([ProtocolRunnability.OcspResponderUnusable], Reasons(Ready("OCSP") with { OcspProblem = "This CA has no OCSP responder certificate." }));
        Assert.Equal([ProtocolCompatibility.ScepRequiresRsaKey], Reasons(Ready("SCEP") with { KeyAlgorithm = "ECDSA" }));
    }

    [Fact]
    public void OCSP_takes_no_profiles_and_the_rules_of_one_protocol_leave_the_others_alone()
    {
        Assert.Empty(Reasons(Ready("OCSP") with { SigningProfileId = null, CertProfileId = null }));
        Assert.Empty(Reasons(Ready("ACME") with { EstHttpAuthEnabled = false, MsaeAllowUsernameToken = false, OcspProblem = "x" }));
        Assert.Empty(Reasons(Ready("EST") with { KeyAlgorithm = "ECDSA" }));
    }

    [Fact]
    public void An_unreadable_certificate_or_unknown_key_refuses_nothing_on_a_guess()
        => Assert.Empty(Reasons(Ready("SCEP") with { CaValidity = null, KeyAlgorithm = null }));

    [Fact]
    public void Several_reasons_are_all_reported_the_key_reason_first()
    {
        var reasons = Reasons(Ready("SCEP") with { KeyAlgorithm = "Ed25519", CaEnabled = false, CertProfileId = null });
        Assert.Equal([ProtocolCompatibility.ScepRequiresRsaKey, ProtocolRunnability.CaDisabled, ProtocolRunnability.ProfilesNotAssigned], reasons);
    }

    [Fact]
    public void Every_message_names_the_problem_in_one_short_line()
    {
        var all = ProtocolRunnability.Blockers(new ProtocolRunFacts
        {
            Protocol = "EST", ServedInstanceWide = false, CaEnabled = false, CaCertificateRevoked = true,
            MsaeAllowUsernameToken = false,
        }, Now);
        Assert.Equal(5, all.Count);
        // The console's notice length: 20 to 40 words.
        Assert.All(all, a => Assert.InRange(a.Message.Split(' ').Length, 20, 40));
        Assert.Contains("has no signing profile or certificate profile assigned", all.Single(a => a.Reason == ProtocolRunnability.ProfilesNotAssigned).Message);
    }
}
