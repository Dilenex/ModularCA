using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Hostnames;
using ModularCA.Core.Services.Msae;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Msae;
using ModularCA.Tests.TestUtils;
using ModularCA.Shared.Signing;
using Xunit;

namespace ModularCA.Tests.Core.Services.Msae;

/// <summary>
/// The readiness checklist tells the truth about each precondition of Windows autoenrollment and
/// points at the page that fixes it. Every state here is one an operator hit in the lab.
/// </summary>
public class MsaeReadinessServiceTests
{
    private sealed class Principals : IEnrollmentPrincipalAuthorizer
    {
        public HashSet<string> MayEnroll { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Task<bool> MayEnrollAsync(string username, Guid caId) => Task.FromResult(MayEnroll.Contains(username));
    }

    private sealed class Profiles : IProfileResolutionService
    {
        public HashSet<Guid> Gated { get; } = [];
        public Task<EffectiveRequestProfile> ResolveRequestProfileAsync(Guid requestProfileId)
            => Task.FromResult(new EffectiveRequestProfile { SourceProfileId = requestProfileId, RequireApproval = Gated.Contains(requestProfileId) });
        public string KeyAlgorithms { get; set; } = "[]";
        public Task<EffectiveCertProfile> ResolveCertProfileAsync(Guid certProfileId)
            => Task.FromResult(new EffectiveCertProfile { SourceProfileId = certProfileId, AllowedKeyAlgorithms = KeyAlgorithms, KeyUsages = "[]", ExtendedKeyUsages = "[]" });
        public Task<List<string>> ValidateCertProfileInheritanceAsync(Guid childProfileId) => throw new NotSupportedException();
        public Task<List<string>> ValidateRequestProfileInheritanceAsync(Guid childProfileId) => throw new NotSupportedException();
    }

    private sealed class Names : IHostNameProbe
    {
        public Dictionary<string, string?> Canonical { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Task<string?> CanonicalNameAsync(string host, CancellationToken cancellation = default)
            => Task.FromResult(Canonical.TryGetValue(host, out var c) ? c : null);
    }

    /// <summary>Feature flags: every flag on unless a test switches one off.</summary>
    private sealed class Flags : IFeatureFlagService
    {
        public HashSet<string> Off { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool IsEnabled(string flagName) => !Off.Contains(flagName);
        public string? GetValue(string flagName) => null;
        public (bool Enabled, string? Value)? Get(string flagName) => (IsEnabled(flagName), null);
        public void InvalidateCache() { }
    }

    /// <summary>A signer that answers only for its health: unlocked with two keys unless a test locks it.</summary>
    private sealed class StubSigner : ISigningService
    {
        public bool Unlocked { get; set; } = true;
        public Task<SignerHealth> HealthAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new SignerHealth(Unlocked, Unlocked ? 2 : 0, SignerHealth.SoftwareBackend));
        public Task<byte[]> SignAsync(KeyRef key, SignatureAlgorithm algorithm, byte[] data, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> SignSshCertificateAsync(SshCertificateRequest request, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> DecryptAsync(KeyRef key, byte[] enveloped, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<GeneratedKey> GenerateKeyAsync(KeySpec spec, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<KeyRef> ImportKeyAsync(KeyMaterial material, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task CommitKeyAsync(KeyRef key, Guid certificateId, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> ExportKeyAsync(KeyRef key, ExportWrap wrap, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<KeyInfo>> ListKeysAsync(SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task RetireKeyAsync(KeyRef key, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> WrapSecretAsync(SecretKind kind, byte[] secret, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> UnwrapSecretAsync(byte[] wrapped, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> WrapBoundSecretAsync(SecretKind kind, string binding, byte[] secret, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> UnwrapBoundSecretAsync(byte[] wrapped, string binding, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class Harness
    {
        public ModularCADbContext Db { get; } = InMemoryDbContextFactory.Create();
        public Principals Principals { get; } = new();
        public Profiles Profiles { get; } = new();
        public Names Names { get; } = new();
        public SystemConfig Config { get; } = new SystemConfig { Https = { PublicDomain = "ca4.example.test", PublicPort = 443 } };
        public Guid SpaceId { get; } = Guid.NewGuid();
        public CertificateAuthorityEntity Ca { get; }
        public SigningProfileEntity Signing { get; }
        public CertProfileEntity Device { get; } = new() { Id = Guid.NewGuid(), Name = "device", KeyUsages = "[]", ExtendedKeyUsages = "[]" };

        public Harness()
        {
            Db.Spaces.Add(new SpaceEntity { Id = SpaceId, Name = "Customer A", Slug = "customer-a" });
            Ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Staging", Label = "staging", SpaceId = SpaceId, IsEnabled = true, CertificateId = Guid.NewGuid() };
            Db.CertificateAuthorities.Add(Ca);
            Signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "staging-signing", IssuerId = Ca.CertificateId };
            Db.SigningProfiles.Add(Signing);
            Db.CertProfiles.Add(Device);
            Db.SaveChanges();
            Names.Canonical["ca4.example.test"] = "ca4.example.test";
        }

        public StubSigner Signer { get; } = new();
        public Flags Flags { get; } = new();

        public MsaeReadinessService Service => new(Db, Config, Principals, Profiles, Names, new PublicNameResolver(Config), Signer, Flags,
            new IssuanceValidationService(Db, Microsoft.Extensions.Logging.Abstractions.NullLogger<IssuanceValidationService>.Instance));

        public CaProtocolConfigEntity EnableMsae(bool kerberos = true, bool profiles = true)
        {
            var row = new CaProtocolConfigEntity
            {
                CaId = Ca.Id, Protocol = "MSAE", IsEnabled = true,
                SigningProfileId = profiles ? Signing.Id : null, CertProfileId = profiles ? Device.Id : null,
                MsaeAllowUsernameToken = true, MsaeAllowKerberos = kerberos,
            };
            Db.CaProtocolConfigs.Add(row); Db.SaveChanges();
            return row;
        }

        public KerberosRealmEntity BindRealm(string realm = "LAB.MSAE.TEST", string spn = "HTTP/ca4.example.test", bool liveKey = true, bool mayEnroll = true, bool active = true)
        {
            var user = new UserEntity { Id = Guid.NewGuid(), Username = $"svc-{realm.ToLowerInvariant()}", Email = "x@y", PasswordHash = "x", IsActive = active, IsServiceIdentity = true };
            Db.Users.Add(user);
            var entity = new KerberosRealmEntity { Id = Guid.NewGuid(), SpaceId = SpaceId, Realm = realm, DnsDomain = realm.ToLowerInvariant(), ServicePrincipal = spn, EnrollmentUserId = user.Id, IsEnabled = true };
            entity.Keys.Add(new KerberosRealmKeyEntity { Id = Guid.NewGuid(), RealmId = entity.Id, Kvno = 4, EncryptionType = "AES256", ProtectedKey = "x", Source = KerberosKeySource.Password, RetireAfter = liveKey ? null : DateTime.UtcNow.AddHours(-1) });
            Db.KerberosRealms.Add(entity); Db.SaveChanges();
            if (mayEnroll) Principals.MayEnroll.Add(user.Username);
            return entity;
        }

        public CertificateTemplateEntity OfferTemplate(string name, string oid, Guid? requestProfileId = null)
        {
            var t = new CertificateTemplateEntity { Id = Guid.NewGuid(), Name = name, CaId = Ca.Id, IsEnabled = true, MsaeTemplateOid = oid, RequestProfileId = requestProfileId, CertProfileId = Device.Id, SigningProfileId = Signing.Id };
            Db.CertificateTemplates.Add(t); Db.SaveChanges();
            return t;
        }
    }

    private static MsaeReadinessStep Step(MsaeReadiness r, string key) => Assert.Single(r.Steps, s => s.Key == key);

    [Fact]
    public async Task A_locked_signer_fails_the_signer_step_and_an_unlocked_one_passes_it()
    {
        var h = new Harness();
        Assert.Equal(MsaeReadinessState.Pass, Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "signer").State);

        h.Signer.Unlocked = false;
        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;
        var s = Step(r, "signer");
        Assert.Equal(MsaeReadinessState.Fail, s.State);
        Assert.Contains("503", s.Detail);
        Assert.False(r.Ready);
    }

    [Fact]
    public async Task A_bare_ca_fails_every_precondition_and_each_failure_points_somewhere()
    {
        var h = new Harness();
        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;

        Assert.False(r.Ready);
        Assert.Equal("https://ca4.example.test/msae/staging/cep", r.CepUrl);
        Assert.Equal($"{{{h.Ca.Id.ToString().ToUpperInvariant()}}}", r.PolicyId);
        foreach (var key in new[] { "msae-enabled", "profiles", "realms", "templates" })
        {
            var s = Step(r, key);
            Assert.Equal(MsaeReadinessState.Fail, s.State);
            Assert.NotNull(s.Fix);
            Assert.StartsWith("/", s.Fix!.Path);
        }
        // Dependent checks are skipped rather than failed when there is nothing to check.
        Assert.Equal(MsaeReadinessState.Skip, Step(r, "realm-keys").State);
        Assert.Equal(MsaeReadinessState.Skip, Step(r, "enrollment-identity").State);
        // Username-only is the default: a failure, since Group Policy cannot supply a username.
        Assert.Equal(MsaeReadinessState.Fail, Step(r, "auth-modes").State);
        Assert.Null(await h.Service.EvaluateAsync(Guid.NewGuid()));
    }

    [Fact]
    public async Task A_fully_configured_ca_is_ready_and_says_what_the_client_needs()
    {
        var h = new Harness();
        h.EnableMsae(); h.BindRealm(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;

        Assert.True(r.Ready, string.Join(" | ", r.Steps.Where(s => s.State == MsaeReadinessState.Fail).Select(s => $"{s.Key}: {s.Detail} {string.Join("; ", s.Items)}")));
        Assert.All(r.Steps.Where(s => s.Key != "client-policy"), s => Assert.Equal(MsaeReadinessState.Pass, s.State));
        Assert.Equal("Staging", r.CaName);
        var client = Step(r, "client-policy");
        Assert.Equal(MsaeReadinessState.Info, client.State);
        Assert.Contains(client.Items, i => i.Contains(r.CepUrl));
        Assert.Contains(client.Items, i => i.Contains(r.PolicyId));
        Assert.Contains("acts as svc-lab.msae.test (service identity)", Step(r, "enrollment-identity").Items[0]);
    }

    [Fact]
    public async Task An_alias_hostname_or_a_mismatched_service_principal_fails_the_name_check_and_names_the_ntlm_fallback()
    {
        var h = new Harness();
        h.EnableMsae(); h.BindRealm(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        h.Names.Canonical["ca4.example.test"] = "host-01.example.test";   // a CNAME, or an alias in a hosts file
        var alias = Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "hostname");
        Assert.Equal(MsaeReadinessState.Fail, alias.State);
        Assert.Contains(alias.Items, i => i.Contains("HTTP/host-01.example.test") && i.Contains("NTLM"));

        h.Names.Canonical["ca4.example.test"] = "ca4.example.test";
        var realm = await h.Db.KerberosRealms.SingleAsync();
        realm.ServicePrincipal = "HTTP/ca.lab.msae.test";
        await h.Db.SaveChangesAsync();
        var mismatch = Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "hostname");
        Assert.Equal(MsaeReadinessState.Fail, mismatch.State);
        Assert.Contains(mismatch.Items, i => i.Contains("ca.lab.msae.test") && i.Contains("ca4.example.test"));

        // Unresolvable from the CA host is a warning, not a failure: the forest's clients resolve on their own.
        realm.ServicePrincipal = "HTTP/ca4.example.test";
        await h.Db.SaveChangesAsync();
        h.Names.Canonical.Remove("ca4.example.test");
        Assert.Equal(MsaeReadinessState.Warn, Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "hostname").State);

        h.Config.Https.PublicDomain = "";
        var none = Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "hostname");
        Assert.Equal(MsaeReadinessState.Fail, none.State);
        Assert.Equal("/settings?tab=General", none.Fix!.Path);
    }

    [Fact]
    public async Task Only_the_public_domain_satisfies_the_name_check_and_every_url_is_on_it()
    {
        var h = new Harness();
        h.EnableMsae(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        h.Names.Canonical["ca.customer-a.example"] = "ca.customer-a.example";
        h.BindRealm(spn: "HTTP/ca.customer-a.example");
        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;

        var host = Step(r, "hostname");
        Assert.Equal(MsaeReadinessState.Fail, host.State);
        Assert.Contains(host.Items, i => i.Contains("ca.customer-a.example") && i.Contains("is not the public hostname ca4.example.test"));
        Assert.Equal($"/spaces/{h.SpaceId}?tab=kerberos", host.Fix!.Path);
        Assert.Equal("https://ca4.example.test/msae/staging/cep", r.CepUrl);
        Assert.False(r.Ready);

        var realm = await h.Db.KerberosRealms.SingleAsync();
        realm.ServicePrincipal = "HTTP/CA4.Example.Test@LAB.MSAE.TEST";
        await h.Db.SaveChangesAsync();
        h.BindRealm("B.TEST", spn: "HTTP/ca4.example.test:443");
        var two = (await h.Service.EvaluateAsync(h.Ca.Id))!;

        Assert.True(two.Ready, string.Join(" | ", two.Steps.Where(s => s.State == MsaeReadinessState.Fail).Select(s => $"{s.Key}: {string.Join("; ", s.Items)}")));
        Assert.Equal(MsaeReadinessState.Pass, Step(two, "hostname").State);
        Assert.Equal("https://ca4.example.test/msae/staging/cep", two.CepUrl);
        Assert.DoesNotContain(Step(two, "client-policy").Items, i => i.StartsWith("Policy server URL for "));
    }

    [Fact]
    public async Task Keys_and_identities_are_checked_per_forest()
    {
        var h = new Harness();
        h.EnableMsae(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        h.BindRealm("A.TEST");
        h.BindRealm("B.TEST", liveKey: false);
        h.BindRealm("C.TEST", mayEnroll: false);
        h.BindRealm("D.TEST", active: false);
        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;

        var keys = Step(r, "realm-keys");
        Assert.Equal(MsaeReadinessState.Fail, keys.State);
        Assert.Contains(keys.Items, i => i.StartsWith("A.TEST: key version 4"));
        Assert.Contains(keys.Items, i => i.StartsWith("B.TEST: no live key"));

        var ids = Step(r, "enrollment-identity");
        Assert.Equal(MsaeReadinessState.Fail, ids.State);
        Assert.Contains(ids.Items, i => i.StartsWith("C.TEST:") && i.Contains("holds no enrollment right"));
        Assert.Contains(ids.Items, i => i.StartsWith("D.TEST:") && i.Contains("is disabled"));
        Assert.Contains(ids.Items, i => i.StartsWith("A.TEST:") && i.Contains("may enroll"));
        Assert.Equal("/users?tab=service-identities&space=customer-a", ids.Fix!.Path);
        Assert.False(r.Ready);
    }

    [Fact]
    public async Task A_template_windows_cannot_read_warns_beside_a_good_one_and_fails_alone_and_approval_gated_ones_warn()
    {
        var h = new Harness();
        h.EnableMsae(); h.BindRealm();
        var gated = Guid.NewGuid(); h.Profiles.Gated.Add(gated);
        var good = h.OfferTemplate("LabReq", "2.25.1.2.3.4", gated);
        var warned = Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "templates");
        Assert.Equal(MsaeReadinessState.Warn, warned.State);
        Assert.Contains(warned.Items, i => i.StartsWith("LabReq") && i.Contains("approval"));

        h.OfferTemplate("LabDevice2", "2.25.245003695776623753622119796933289142842");   // an arc above 2^63-1
        var beside = Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "templates");
        Assert.Equal(MsaeReadinessState.Warn, beside.State);
        Assert.Contains("1 of 2", beside.Detail);

        good.IsEnabled = false;
        h.Db.SaveChanges();
        var failed = Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "templates");
        Assert.Equal(MsaeReadinessState.Fail, failed.State);
        Assert.Contains(failed.Items, i => i.StartsWith("LabDevice2") && i.Contains("unreadable"));
        Assert.Equal($"/authorities/windows/{h.Ca.Id}/templates?space=customer-a&ca=staging", failed.Fix!.Path);
    }

    [Fact]
    public async Task Disabled_msae_or_missing_profiles_or_no_kerberos_are_reported_against_the_protocol_card()
    {
        var h = new Harness();
        var row = h.EnableMsae(kerberos: false, profiles: false);
        h.BindRealm(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;
        Assert.Equal(MsaeReadinessState.Pass, Step(r, "msae-enabled").State);
        var profiles = Step(r, "profiles");
        Assert.Equal(MsaeReadinessState.Fail, profiles.State);
        Assert.Contains("no signing profile and no certificate profile", profiles.Detail);
        Assert.Equal(MsaeReadinessState.Fail, Step(r, "auth-modes").State);
        Assert.False(r.Ready);
        Assert.Equal("/authorities/protocols?space=customer-a&ca=staging", profiles.Fix!.Path);

        row.IsEnabled = false; row.MsaeAllowUsernameToken = false;
        await h.Db.SaveChangesAsync();
        var off = (await h.Service.EvaluateAsync(h.Ca.Id))!;
        Assert.Equal(MsaeReadinessState.Fail, Step(off, "msae-enabled").State);
        Assert.Equal(MsaeReadinessState.Fail, Step(off, "auth-modes").State);
    }

    [Fact]
    public async Task The_instance_switch_is_the_first_step_and_points_at_settings()
    {
        var h = new Harness();
        h.EnableMsae(); h.BindRealm(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        var on = (await h.Service.EvaluateAsync(h.Ca.Id))!;
        Assert.Equal("instance-enabled", on.Steps[0].Key);
        Assert.Equal(MsaeReadinessState.Pass, on.Steps[0].State);
        Assert.True(on.Ready);

        h.Flags.Off.Add("MSAE.Enabled");
        var off = (await h.Service.EvaluateAsync(h.Ca.Id))!;
        var step = Step(off, "instance-enabled");
        Assert.Equal(MsaeReadinessState.Fail, step.State);
        Assert.Equal("/settings?tab=Features", step.Fix!.Path);
        Assert.False(off.Ready);
    }

    [Fact]
    public async Task Kerberos_off_is_not_ready_even_with_username_authentication_on()
    {
        var h = new Harness();
        h.EnableMsae(kerberos: false); h.BindRealm(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;

        var auth = Step(r, "auth-modes");
        Assert.Equal(MsaeReadinessState.Fail, auth.State);
        Assert.Contains("cannot supply a username", auth.Detail);
        Assert.Equal("/authorities/protocols?space=customer-a&ca=staging", auth.Fix!.Path);
        Assert.False(r.Ready);
        // The steps Kerberos depends on come first.
        var keys = r.Steps.Select(s => s.Key).ToList();
        Assert.True(keys.IndexOf("realms") < keys.IndexOf("auth-modes"));
        Assert.Equal("client-policy", keys[^1]);
    }

    [Fact]
    public async Task Pqc_only_on_the_space_blocks_enrollment_as_a_condition_of_its_own()
    {
        var h = new Harness();
        h.EnableMsae(); h.BindRealm(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        Assert.Equal(MsaeReadinessState.Pass, Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "pqc-only").State);

        var space = await h.Db.Spaces.SingleAsync();
        space.PqcOnlySince = DateTime.UtcNow.AddDays(-1);
        await h.Db.SaveChangesAsync();
        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;
        var pqc = Step(r, "pqc-only");
        Assert.Equal(MsaeReadinessState.Blocked, pqc.State);
        Assert.False(r.Ready);
        // The CA here has no certificate to show a post-quantum chain, so it is said to issue nothing.
        Assert.Contains("issues nothing", pqc.Detail);
        // Where it is set: the space's page, as the space alone puts the CA in the mode.
        Assert.Equal($"/spaces/{space.Id}", pqc.Fix!.Path);
        Assert.Contains($"space '{space.Name}'", pqc.Detail);
        // The title says what is wrong, and where it is set is said once.
        Assert.Equal("PQC Only stops this CA from issuing", pqc.Title);
        Assert.DoesNotContain("It is set", pqc.Detail);
    }

    /// <summary>
    /// PQC Only set for the instance puts a space CA in the mode: the step names the instance, not
    /// the space, and opens Settings; with the space in the mode as well it names both.
    /// </summary>
    [Fact]
    public async Task Pqc_only_set_for_the_instance_names_the_instance_once_and_opens_settings()
    {
        var h = new Harness();
        h.EnableMsae(); h.BindRealm(); h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        h.Db.SecurityPolicies.Add(new SecurityPolicyEntity { PqcOnlySince = DateTime.UtcNow.AddDays(-1) });
        await h.Db.SaveChangesAsync();

        var pqc = Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "pqc-only");
        Assert.Equal(MsaeReadinessState.Blocked, pqc.State);
        Assert.Contains("PQC Only is on for the instance,", pqc.Detail);
        Assert.DoesNotContain("space '", pqc.Detail);
        Assert.Equal("/settings?tab=Certificates", pqc.Fix!.Path);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(pqc.Detail, "the instance"));

        var space = await h.Db.Spaces.SingleAsync();
        space.PqcOnlySince = DateTime.UtcNow.AddDays(-2);
        await h.Db.SaveChangesAsync();
        pqc = Step((await h.Service.EvaluateAsync(h.Ca.Id))!, "pqc-only");
        Assert.Contains($"PQC Only is on for the instance and space '{space.Name}',", pqc.Detail);
        Assert.Equal("/settings?tab=Certificates", pqc.Fix!.Path);
    }

    /// <summary>
    /// What used to read as ready though every Windows request is refused, or no template is
    /// offered: a disabled CA, a signing profile of another CA certificate, and templates the
    /// policy service leaves out.
    /// </summary>
    [Theory]
    [InlineData("ca", "msae-enabled")]
    [InlineData("signing", "profiles")]
    [InlineData("template-signing", "templates")]
    [InlineData("no-rsa", "templates")]
    [InlineData("no-oid", "templates")]
    [InlineData("infrastructure", "templates")]
    public async Task Nothing_that_refuses_windows_clients_passes(string fault, string step)
    {
        var h = new Harness();
        h.EnableMsae(); h.BindRealm();
        var template = h.OfferTemplate("LabDevice", "2.25.1.2.3.4");
        Assert.Equal(MsaeReadinessState.Pass, Step((await h.Service.EvaluateAsync(h.Ca.Id))!, step).State);

        var foreign = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "foreign", IssuerId = Guid.NewGuid() };
        h.Db.SigningProfiles.Add(foreign);
        switch (fault)
        {
            case "ca": h.Ca.IsEnabled = false; break;
            case "signing": h.Db.CaProtocolConfigs.Single().SigningProfileId = foreign.Id; break;
            case "template-signing": template.SigningProfileId = foreign.Id; break;
            case "no-rsa": h.Profiles.KeyAlgorithms = "[\"ML-DSA\"]"; break;
            case "no-oid": template.MsaeTemplateOid = null; break;
            case "infrastructure": h.Ca.OcspResponderCertProfileId = h.Device.Id; break;
        }
        h.Db.SaveChanges();

        var r = (await h.Service.EvaluateAsync(h.Ca.Id))!;
        Assert.Equal(MsaeReadinessState.Fail, Step(r, step).State);
        Assert.False(r.Ready);
    }
}
