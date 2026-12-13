using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Services;
using ModularCA.Auth.Utils;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// The sign-in rule (<see cref="SignInFactors"/>): which factors a session may be opened with, how
/// they are recorded and carried through refresh, the enrollment gate that keeps a session not opened
/// with a password from enrolling a first authenticator, and the step-up tokens a certificate could
/// once mint, which no longer authorize the operations they covered.
/// </summary>
public sealed class SignInFactorRuleTests
{
    private const string StepUpControllerName = "ModularCA.API.Controllers.v1.Auth.MfaStepUpController";
    private const string EnrollmentGateName = "ModularCA.API.Controllers.v1.Auth.EnrollmentGate";

    [Theory]
    // system group, enforced, TOTP, WebAuthn => certificate may follow the password
    [InlineData(false, false, false, false, true)]
    [InlineData(false, false, true, false, true)]
    [InlineData(false, true, false, false, false)]
    [InlineData(true, false, false, false, true)]
    [InlineData(true, false, true, false, false)]
    [InlineData(true, false, false, true, false)]
    [InlineData(true, true, false, false, false)]
    public void A_certificate_follows_a_password_only_where_the_rule_allows(bool system, bool enforced, bool totp, bool webAuthn, bool allowed)
        => Assert.Equal(allowed, SignInFactors.CertificateMayFollowPassword(system, enforced, totp, webAuthn));

    [Theory]
    // system group, TOTP, WebAuthn, certificate => confined to enrollment
    [InlineData(true, false, false, true, true)]
    [InlineData(true, true, false, true, false)]
    [InlineData(true, false, true, false, false)]
    [InlineData(false, false, false, true, false)]
    [InlineData(false, false, false, false, true)]
    public void Setup_is_required_by_one_rule(bool system, bool totp, bool webAuthn, bool certificate, bool required)
        => Assert.Equal(required, SignInFactors.SetupRequired(system, totp, webAuthn, certificate));

    [Theory]
    [InlineData("Signers", null, true)]
    [InlineData("signers", null, true)]
    [InlineData("Team A", "Signers", true)]
    [InlineData("Team A", null, false)]
    [InlineData("Team A", "Operators", false)]
    public void An_enforced_group_is_matched_by_name_or_template(string name, string? template, bool enforced)
    {
        var group = new CaGroupEntity { Name = name, TemplateName = template };
        Assert.Equal(enforced, SignInFactors.IsEnforcedGroup(["Signers"], group));
        Assert.Equal(enforced, SignInFactors.IsMfaEnforced(["Signers"], [group]));
        Assert.False(SignInFactors.IsMfaEnforced([], [group]));
    }

    [Fact]
    public void The_factors_ride_on_the_refresh_token_and_nothing_else_is_read_as_factors()
    {
        var factors = SignInFactors.Of(SignInFactors.Certificate, SignInFactors.Totp);
        var token = SignInFactors.TagRefreshToken("cmFuZG9tK3Rva2VuLw==", factors);

        Assert.Equal("certificate+totp", SignInFactors.FromRefreshToken(token));
        Assert.Equal(SignInFactors.Certificate, SignInFactors.FirstOf(factors));
        Assert.Null(SignInFactors.FromRefreshToken("cmFuZG9tK3Rva2VuLw=="));
        Assert.Null(SignInFactors.FromRefreshToken("abc.admin"));
        Assert.Null(SignInFactors.FromRefreshToken("abc.password+totp+webauthn"));
        Assert.Equal("abc", SignInFactors.TagRefreshToken("abc", "not-a-factor"));
    }

    [Theory]
    [InlineData("password+totp", true)]
    [InlineData("password", true)]
    [InlineData("password+certificate", true)]
    [InlineData("certificate+totp", false)]
    [InlineData(null, false)]
    [InlineData("password+bogus", false)]
    public void Only_a_session_opened_with_a_password_counts_as_opened_with_a_password(string? factors, bool expected)
        => Assert.Equal(expected, SignInFactors.OpenedWithPassword(Principal(factors)));

    private static ClaimsPrincipal Principal(string? factors)
    {
        var claims = new List<Claim> { new("sub", Guid.NewGuid().ToString()) };
        if (factors != null) claims.Add(new Claim(SignInFactors.ClaimType, factors));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
    }

    /// <summary>
    /// A first enrollment, with no factor to step up with, needs a session opened with a password: a
    /// certificate-first session, or one that records no factors, is refused with
    /// <c>requiresPasswordSignIn</c>. With a factor to step up with, a step-up token is needed
    /// whatever opened the session.
    /// </summary>
    [Theory]
    [InlineData("password", false, null)]
    [InlineData("password+certificate", false, null)]
    [InlineData("certificate+totp", false, "requiresPasswordSignIn")]
    [InlineData(null, false, "requiresPasswordSignIn")]
    [InlineData("password+totp", true, "requiresStepUp")]
    public async Task A_first_enrollment_needs_a_session_opened_with_a_password(string? factors, bool hasStepUpFactor, string? refusal)
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var http = new DefaultHttpContext { User = Principal(factors) };
        var gate = ApiAssembly.TypeNamed(EnrollmentGateName).GetMethod("RefusalAsync", BindingFlags.Public | BindingFlags.Static)!;

        var result = await (Task<IActionResult?>)gate.Invoke(null, [cache, http, hasStepUpFactor, null, StepUpOps.TotpSetup])!;

        if (refusal == null)
        {
            Assert.Null(result);
            return;
        }
        var refused = Assert.IsType<ObjectResult>(result);
        Assert.Equal(403, refused.StatusCode);
        Assert.Contains(refusal, System.Text.Json.JsonSerializer.Serialize(refused.Value));
    }

    private static Task<bool> ValidateAsync(IDistributedCache cache, Guid userId, string token, string operation)
    {
        var validate = ApiAssembly.TypeNamed(StepUpControllerName).GetMethods(BindingFlags.Public | BindingFlags.Static)
            .Single(m => m.Name == "ValidateStepUpTokenAsync" && m.GetParameters().Length == 7);
        return (Task<bool>)validate.Invoke(null, [cache, new InProcessReplayGuard(), userId, null, token, operation, null])!;
    }

    /// <summary>
    /// A step-up token stored before the verifying method was recorded may have come from a client
    /// certificate, which once covered the enrollment and credential operations: for those it is
    /// refused. For any other operation it was minted by an authenticator, and is still good until it
    /// expires. A recorded method must be an authenticator app or a security key.
    /// </summary>
    [Theory]
    [InlineData(StepUpOps.TotpSetup, "", false)]
    [InlineData(StepUpOps.WebAuthnRegister, "", false)]
    [InlineData(StepUpOps.MtlsEnroll, "", false)]
    [InlineData(StepUpOps.MtlsDelete, "", false)]
    [InlineData(StepUpOps.ResetMfa, "", true)]
    [InlineData(StepUpOps.TotpSetup, "totp:", true)]
    [InlineData(StepUpOps.MtlsEnroll, "webauthn:", true)]
    [InlineData(StepUpOps.ResetMfa, "mtls:", false)]
    [InlineData(StepUpOps.TotpSetup, "mtls:", false)]
    public async Task A_step_up_token_is_accepted_only_from_an_authenticator(string operation, string storedPrefix, bool accepted)
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var userId = Guid.NewGuid();
        var token = Guid.NewGuid().ToString("N");
        await cache.SetStringAsync($"mfa-stepup:{userId}:{operation}", storedPrefix + token);

        Assert.Equal(accepted, await ValidateAsync(cache, userId, token, operation));
    }
}
