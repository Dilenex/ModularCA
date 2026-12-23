using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.CertProfiles;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// A certificate profile's default validity (<c>ValidityPeriodDefault</c>): the validity a request
/// that names none gets. Empty on an end-entity profile means 365 days held to the maximum, so a
/// profile an upgrade left without one issues as a new install's built-in profile does; a default
/// never makes a certificate longer than the maximum; CA certificates and the system's own
/// certificates take the maximum; a child's default is bounded by its own effective limits; and a
/// default outside them is refused when saved (<see cref="ErrorCodes.ValidityDefaultInvalid"/>).
/// </summary>
public sealed class DefaultValidityTests
{
    private static IssuanceValidationService Validation()
        => new(InMemoryDbContextFactory.Create(), NullLogger<IssuanceValidationService>.Instance);

    private static readonly DateTime Start = new(2026, 3, 1, 0, 0, 0, DateTimeKind.Utc);

    // ── The default expiry ──────────────────────────────────────────────────────────────────

    /// <summary>
    /// An end-entity profile with no default gives 365 days when its maximum allows it, the maximum
    /// when that is shorter, and the maximum for a profile the system keeps for its own certificates.
    /// </summary>
    [Fact]
    public void A_profile_with_no_default_gives_365_days_held_to_its_maximum()
    {
        var profile = new EffectiveCertProfile { Name = "TLS Server", ValidityPeriodMax = "P397D" };

        Assert.Equal(Start.AddDays(365), Validation().DefaultNotAfter(Start, profile));
        // No maximum either: a year, which allows 365 days.
        Assert.Equal(Start.AddDays(365), Validation().DefaultNotAfter(Start, new EffectiveCertProfile()));
        // A shorter maximum: the maximum.
        Assert.Equal(Start.AddDays(90), Validation().DefaultNotAfter(Start, new EffectiveCertProfile { ValidityPeriodMax = "P90D" }));
        // A minimum past 365 days raises it.
        Assert.Equal(Start.AddDays(400), Validation().DefaultNotAfter(Start, new EffectiveCertProfile { ValidityPeriodMin = "P400D", ValidityPeriodMax = "P2Y" }));
        // The system's own certificates and a CA take the maximum.
        Assert.Equal(Start.AddDays(397), Validation().DefaultNotAfter(Start, new EffectiveCertProfile { Name = SystemCertProfiles.WebTls, ValidityPeriodMax = "P397D" }));
        Assert.Equal(Start.AddYears(10), Validation().DefaultNotAfter(Start, new EffectiveCertProfile { IsCaProfile = true, ValidityPeriodMax = "P10Y" }));
    }

    /// <summary>Setup asks for the console's own certificate for 365 days, in the wizard's request and in <c>bootstrap.yaml</c>.</summary>
    [Fact]
    public void Setup_asks_for_the_web_tls_certificate_for_365_days()
    {
        Assert.Equal(365, new ModularCA.Shared.Models.Setup.SetupWebTlsCertificate().ValidityDays);
        Assert.Equal(365, new YamlBootstrapLoader.HttpsApiConfig().ValidityDays);
    }

    /// <summary>The default in force is what the request form and the pre-flight are told.</summary>
    [Theory]
    [InlineData(null, "TLS Server", false, "P397D", "P365D")]
    [InlineData("", "TLS Server", false, null, "P365D")]
    [InlineData("P90D", "TLS Server", false, "P397D", "P90D")]
    [InlineData(null, "TLS Server", false, "P90D", null)]
    [InlineData(null, "Main CA Certificate Profile", true, "P25Y", null)]
    [InlineData("P30D", "Main CA Certificate Profile", true, "P25Y", null)]
    [InlineData(null, "not a duration", false, "ninety days", null)]
    public void The_default_in_force_is_the_profiles_own_or_365_days_where_the_maximum_allows(string? stored, string name, bool isCa, string? max, string? expected)
        => Assert.Equal(expected, ValidityDefaultRule.InForce(stored, name, isCa, max));

    [Fact]
    public void A_default_is_measured_from_the_start()
    {
        var profile = new EffectiveCertProfile { ValidityPeriodMax = "P397D", ValidityPeriodDefault = "P90D" };

        Assert.Equal(Start.AddDays(90), Validation().DefaultNotAfter(Start, profile));
        var now = DateTime.UtcNow;
        var fromNow = Validation().DefaultNotAfter(null, profile);
        Assert.InRange(fromNow, now.AddDays(90).AddSeconds(-5), now.AddDays(90).AddSeconds(5));
    }

    [Fact]
    public void A_default_never_lengthens_a_certificate_past_the_maximum()
    {
        // Stored past the maximum (an older row, or a parent's maximum lowered later).
        var profile = new EffectiveCertProfile { ValidityPeriodMax = "P30D", ValidityPeriodDefault = "P2Y" };

        Assert.Equal(Start.AddDays(30), Validation().DefaultNotAfter(Start, profile));
        Assert.True(Validation().NotBeyondMaximumDate(Start, Validation().DefaultNotAfter(Start, profile), profile));
    }

    [Fact]
    public void A_default_under_the_minimum_is_raised_to_it_so_the_request_is_not_refused()
    {
        var profile = new EffectiveCertProfile { ValidityPeriodMin = "P47D", ValidityPeriodMax = "P397D", ValidityPeriodDefault = "P7D" };

        Assert.Equal(Start.AddDays(47), Validation().DefaultNotAfter(Start, profile));
        Assert.True(Validation().ValidityDurationMeetsMinimum(Start, null, profile));
    }

    [Fact]
    public void A_CA_profile_takes_its_maximum_whatever_default_it_carries()
    {
        var profile = new EffectiveCertProfile { IsCaProfile = true, ValidityPeriodMax = "P10Y", ValidityPeriodDefault = "P1Y" };

        Assert.Equal(Start.AddYears(10), Validation().DefaultNotAfter(Start, profile));
    }

    [Fact]
    public void The_minimum_check_without_an_expiry_judges_the_default()
    {
        var profile = new EffectiveCertProfile { ValidityPeriodMin = "P30D", ValidityPeriodMax = "P397D", ValidityPeriodDefault = "P90D" };

        Assert.True(Validation().ValidityDurationMeetsMinimum(Start, null, profile));
        Assert.False(Validation().ValidityDurationMeetsMinimum(Start, Start.AddDays(10), profile));
    }

    // ── The save rule ───────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(null, "P1D", "P397D", null)]
    [InlineData("", "P1D", "P397D", null)]
    [InlineData("P365D", "P1D", "P397D", null)]
    [InlineData("P397D", "P1D", "P397D", null)]
    [InlineData("P1D", "P1D", "P397D", null)]
    [InlineData("P365D", null, null, null)]
    [InlineData("P398D", "P1D", "P397D", "longer than the profile's longest validity, P397D")]
    [InlineData("P400D", null, null, "longer than the profile's longest validity, P1Y")]
    [InlineData("P7D", "P30D", "P397D", "shorter than the profile's shortest validity, P30D")]
    [InlineData("P0D", null, "P397D", "not an ISO 8601 duration longer than zero")]
    [InlineData("90 days", null, "P397D", "not an ISO 8601 duration longer than zero")]
    [InlineData("PT0.5H", null, "P397D", "not an ISO 8601 duration longer than zero")]
    public void The_rule_holds_a_default_within_the_profiles_limits(string? value, string? min, string? max, string? problem)
    {
        var found = ValidityDefaultRule.Problem(value, "Leaf", isCaProfile: false, min, max);
        if (problem == null)
            Assert.Null(found);
        else
            Assert.Contains(problem, found);
    }

    [Fact]
    public void The_rule_refuses_a_default_on_a_CA_profile_or_a_system_profile()
    {
        Assert.Contains("CA profile", ValidityDefaultRule.Problem("P365D", "Main CA Certificate Profile", isCaProfile: true, null, "P25Y"));
        foreach (var name in SystemCertProfiles.Names.Where(n => n != SystemCertProfiles.MainCa))
            Assert.Contains("always takes the longest validity", ValidityDefaultRule.Problem("P30D", name, isCaProfile: false, null, "P10Y"));
        // An empty default is fine on both: they take the maximum.
        Assert.Null(ValidityDefaultRule.Problem(null, SystemCertProfiles.WebTls, isCaProfile: false, null, "P397D"));
        Assert.Null(ValidityDefaultRule.Problem("", "CA", isCaProfile: true, null, "P25Y"));
    }

    // ── Inheritance ─────────────────────────────────────────────────────────────────────────

    private static ProfileResolutionService Resolver(ModularCADbContext db) => new(db, NullLogger<ProfileResolutionService>.Instance);

    [Fact]
    public async Task A_child_takes_its_parents_default_and_may_set_its_own_within_its_own_limits()
    {
        using var db = InMemoryDbContextFactory.Create();
        var parent = new CertProfileEntity { Name = "parent", ValidityPeriodMin = "P1D", ValidityPeriodMax = "P397D", ValidityPeriodDefault = "P90D" };
        var inherits = new CertProfileEntity { Name = "inherits", InheritanceEnabled = true, InheritsFromId = parent.Id };
        // Owner's answer 5: bounded by its own effective maximum, not by the parent's default.
        var longer = new CertProfileEntity { Name = "longer", InheritanceEnabled = true, InheritsFromId = parent.Id, ValidityPeriodDefault = "P300D" };
        var shortMax = new CertProfileEntity { Name = "short max", InheritanceEnabled = true, InheritsFromId = parent.Id, ValidityPeriodMax = "P30D" };
        var raisedMin = new CertProfileEntity { Name = "raised min", InheritanceEnabled = true, InheritsFromId = parent.Id, ValidityPeriodMin = "P120D" };
        db.CertProfiles.AddRange(parent, inherits, longer, shortMax, raisedMin);
        db.SaveChanges();
        var resolver = Resolver(db);

        var inherited = await resolver.ResolveCertProfileAsync(inherits.Id);
        Assert.Equal("P90D", inherited.ValidityPeriodDefault);
        Assert.Equal("inherited", inherited.FieldSources[nameof(EffectiveCertProfile.ValidityPeriodDefault)]);

        var own = await resolver.ResolveCertProfileAsync(longer.Id);
        Assert.Equal("P300D", own.ValidityPeriodDefault);
        Assert.Equal("overridden", own.FieldSources[nameof(EffectiveCertProfile.ValidityPeriodDefault)]);
        Assert.Empty(await resolver.ValidateCertProfileInheritanceAsync(longer.Id));

        // The parent's default is held to the child's own lower maximum, and raised to its higher minimum.
        Assert.Equal("P30D", (await resolver.ResolveCertProfileAsync(shortMax.Id)).ValidityPeriodDefault);
        Assert.Equal("P120D", (await resolver.ResolveCertProfileAsync(raisedMin.Id)).ValidityPeriodDefault);

        // A standalone profile carries its own.
        Assert.Equal("P90D", (await resolver.ResolveCertProfileAsync(parent.Id)).ValidityPeriodDefault);
    }

    [Fact]
    public async Task Validating_the_inheritance_reports_a_default_past_the_childs_effective_maximum()
    {
        using var db = InMemoryDbContextFactory.Create();
        var parent = new CertProfileEntity { Name = "parent", ValidityPeriodMax = "P90D" };
        var child = new CertProfileEntity { Name = "child", InheritanceEnabled = true, InheritsFromId = parent.Id, ValidityPeriodDefault = "P365D" };
        db.CertProfiles.AddRange(parent, child);
        db.SaveChanges();

        var errors = await Resolver(db).ValidateCertProfileInheritanceAsync(child.Id);

        Assert.Contains(errors, e => e.StartsWith("ValidityPeriodDefault:") && e.Contains("P90D"));
        // Issuance holds it to the maximum all the same.
        Assert.Equal("P90D", (await Resolver(db).ResolveCertProfileAsync(child.Id)).ValidityPeriodDefault);
    }

    // ── Saving through the profile service ──────────────────────────────────────────────────

    private static CreateCertProfileRequest Create(string name, string? min = "P1D", string? max = "P397D", string? validityDefault = null, bool isCa = false) => new()
    {
        Name = name, Description = "", IsCaProfile = isCa, KeyUsages = "", ExtendedKeyUsages = "",
        ValidityPeriodMin = min, ValidityPeriodMax = max, ValidityPeriodDefault = validityDefault,
        AllowedKeyAlgorithms = "[]", AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]",
    };

    private static UpdateCertProfileRequest Update(CertProfileEntity p, string? validityDefault) => new()
    {
        Name = p.Name, Description = p.Description, IsCaProfile = p.IsCaProfile, KeyUsages = p.KeyUsages, ExtendedKeyUsages = p.ExtendedKeyUsages,
        ValidityPeriodMin = p.ValidityPeriodMin, ValidityPeriodMax = p.ValidityPeriodMax, ValidityPeriodDefault = validityDefault,
        AllowedKeyAlgorithms = p.AllowedKeyAlgorithms, AllowedKeySizes = p.AllowedKeySizes, AllowedSignatureAlgorithms = p.AllowedSignatureAlgorithms,
        CertificateAuthorityId = p.CertificateAuthorityId, InheritsFromId = p.InheritsFromId, InheritanceEnabled = p.InheritanceEnabled,
    };

    [Fact]
    public async Task A_default_within_the_limits_is_saved_and_returned_and_a_blank_one_is_stored_as_none()
    {
        using var db = InMemoryDbContextFactory.Create();
        var service = new CertProfileService(db);

        var dto = await service.CreateAsync(Create("Leaf", validityDefault: " P365D "));
        Assert.Equal("P365D", dto.ValidityPeriodDefault);
        var stored = db.CertProfiles.Single(p => p.Name == "Leaf");
        Assert.Equal("P365D", stored.ValidityPeriodDefault);
        Assert.Equal("P365D", (await service.GetByIdAsync(stored.Id))!.ValidityPeriodDefault);

        await service.UpdateAsync(stored.Id, Update(stored, "  "));
        Assert.Null(db.CertProfiles.AsNoTracking().Single(p => p.Id == stored.Id).ValidityPeriodDefault);
    }

    [Theory]
    [InlineData("P398D", "P1D", "P397D", false, "Leaf")]
    [InlineData("P10D", "P30D", "P397D", false, "Leaf")]
    [InlineData("P0D", "P1D", "P397D", false, "Leaf")]
    [InlineData("soon", "P1D", "P397D", false, "Leaf")]
    [InlineData("P1Y", "P5Y", "P25Y", true, "A CA profile")]
    public async Task A_default_the_rule_refuses_is_refused_on_create_with_its_code(string value, string min, string max, bool isCa, string name)
    {
        using var db = InMemoryDbContextFactory.Create();

        var ex = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => new CertProfileService(db).CreateAsync(Create(name, min, max, value, isCa)));

        Assert.Equal(ErrorCodes.ValidityDefaultInvalid, ex.Code);
        Assert.Empty(db.CertProfiles);
    }

    [Fact]
    public async Task An_update_is_judged_against_the_limits_it_leaves_and_the_parents()
    {
        using var db = InMemoryDbContextFactory.Create();
        var parent = new CertProfileEntity { Name = "parent", ValidityPeriodMax = "P90D", KeyUsages = "", ExtendedKeyUsages = "" };
        var child = new CertProfileEntity { Name = "child", InheritanceEnabled = true, InheritsFromId = parent.Id, KeyUsages = "", ExtendedKeyUsages = "" };
        var web = new CertProfileEntity { Name = SystemCertProfiles.WebTls, ValidityPeriodMax = "P397D", KeyUsages = "", ExtendedKeyUsages = "" };
        db.CertProfiles.AddRange(parent, child, web);
        db.SaveChanges();
        var service = new CertProfileService(db);

        // Past the maximum the child inherits.
        var ex = await Assert.ThrowsAsync<ConfigurationValidationException>(() => service.UpdateAsync(child.Id, Update(child, "P365D")));
        Assert.Equal(ErrorCodes.ValidityDefaultInvalid, ex.Code);
        await service.UpdateAsync(child.Id, Update(child, "P60D"));
        Assert.Equal("P60D", db.CertProfiles.AsNoTracking().Single(p => p.Id == child.Id).ValidityPeriodDefault);

        // Lowering the maximum under the stored default is refused too: the default goes with it.
        var lower = Update(child, "P60D");
        lower.ValidityPeriodMax = "P30D";
        Assert.Equal(ErrorCodes.ValidityDefaultInvalid,
            (await Assert.ThrowsAsync<ConfigurationValidationException>(() => service.UpdateAsync(child.Id, lower))).Code);

        // A profile the application finds by name takes no default.
        Assert.Equal(ErrorCodes.ValidityDefaultInvalid,
            (await Assert.ThrowsAsync<ConfigurationValidationException>(() => service.UpdateAsync(web.Id, Update(web, "P90D")))).Code);
        Assert.Null(db.CertProfiles.AsNoTracking().Single(p => p.Id == web.Id).ValidityPeriodDefault);
    }

    /// <summary>
    /// A PUT body without the key keeps the stored default (a client that predates it must not return
    /// a profile to its maximum); an explicit null clears it.
    /// </summary>
    [Fact]
    public async Task An_update_without_the_key_keeps_the_default_and_an_explicit_null_clears_it()
    {
        using var db = InMemoryDbContextFactory.Create();
        var service = new CertProfileService(db);
        await service.CreateAsync(Create("Leaf", validityDefault: "P90D"));
        var stored = db.CertProfiles.AsNoTracking().Single(p => p.Name == "Leaf");
        var web = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        string Body(string extra) =>
            $"{{\"name\":\"Leaf\",\"description\":\"\",\"isCaProfile\":false,\"keyUsages\":\"\",\"extendedKeyUsages\":\"\","
            + $"\"validityPeriodMin\":\"P1D\",\"validityPeriodMax\":\"P397D\",\"allowedKeyAlgorithms\":\"[]\",\"allowedKeySizes\":\"[]\",\"allowedSignatureAlgorithms\":\"[]\"{extra}}}";

        var absent = System.Text.Json.JsonSerializer.Deserialize<UpdateCertProfileRequest>(Body(""), web)!;
        Assert.False(absent.ValidityPeriodDefaultGiven);
        await service.UpdateAsync(stored.Id, absent);
        Assert.Equal("P90D", db.CertProfiles.AsNoTracking().Single(p => p.Id == stored.Id).ValidityPeriodDefault);

        var cleared = System.Text.Json.JsonSerializer.Deserialize<UpdateCertProfileRequest>(Body(",\"validityPeriodDefault\":null"), web)!;
        Assert.True(cleared.ValidityPeriodDefaultGiven);
        await service.UpdateAsync(stored.Id, cleared);
        Assert.Null(db.CertProfiles.AsNoTracking().Single(p => p.Id == stored.Id).ValidityPeriodDefault);
    }

    // ── Policy sync ─────────────────────────────────────────────────────────────────────────

    private static Task<PolicySyncResult> SyncAsync(ModularCADbContext db, string entry) =>
        new PolicySyncService(db, NullLogger<PolicySyncService>.Instance).SyncFromYamlAsync($"""
            profiles:
              - name: Synced
                extendedKeyUsages: '[]'
                validityPeriodMax: P397D
            {entry}
            """, "cert");

    [Fact]
    public async Task Policy_sync_sets_keeps_clears_and_refuses_the_default_as_the_console_does()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.CertProfiles.Add(new CertProfileEntity { Name = "Synced", ExtendedKeyUsages = "[]", ValidityPeriodMax = "P397D" });
        await db.SaveChangesAsync();
        string? Stored() => db.CertProfiles.AsNoTracking().Single(p => p.Name == "Synced").ValidityPeriodDefault;

        var result = await SyncAsync(db, "    validityPeriodDefault: P90D");
        Assert.Empty(result.Errors);
        Assert.Equal("P90D", Stored());

        // A file without the key keeps it.
        result = await SyncAsync(db, "");
        Assert.Equal((0, 1), (result.Updated, result.Unchanged));
        Assert.Equal("P90D", Stored());

        result = await SyncAsync(db, "    validityPeriodDefault: P2Y");
        Assert.Contains(result.Errors, e => e.Contains("was not synced") && e.Contains(ErrorCodes.ValidityDefaultInvalid));
        Assert.Equal("P90D", Stored());

        result = await SyncAsync(db, "    validityPeriodDefault: ''");
        Assert.Empty(result.Errors);
        Assert.Null(Stored());
    }

    // ── Issuance ────────────────────────────────────────────────────────────────────────────

    /// <summary>The issuance entry point a test issues through.</summary>
    private enum EntryPoint { Leaf, Ca, WebTls }

    /// <summary>
    /// Issues an approved request under the world's leaf profile (or <paramref name="profileId"/>)
    /// with no window, flagged as the system's own when <paramref name="infrastructure"/>, through
    /// <paramref name="entry"/>.
    /// </summary>
    private static async Task<Org.BouncyCastle.X509.X509Certificate> IssueWithNoWindowAsync(
        NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, bool infrastructure = false,
        EntryPoint entry = EntryPoint.Leaf, Guid? profileId = null)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var csr = new Pkcs10CertificationRequest(new Asn1SignatureFactory("SHA256WITHECDSA", keys.Private, new SecureRandom()),
            new X509Name("CN=device-1"), keys.Public, null);
        using var sw = new StringWriter();
        new PemWriter(sw).WriteObject(csr);
        var request = new CertRequestEntity
        {
            Id = Guid.NewGuid(), CSR = sw.ToString(), Subject = "CN=device-1", SubjectAlternativeNames = "[]", Status = "Approved",
            KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            CertProfileId = profileId ?? w.LeafProfileId, SigningProfileId = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).Id,
            IsInfrastructureCert = infrastructure,
        };
        w.Db.CertificateRequests.Add(request);
        w.Db.SaveChanges();
        var result = entry switch
        {
            EntryPoint.Ca => await w.Issuance.IssueCaCertificateAsync(request.Id, null, null),
            EntryPoint.WebTls => await w.Issuance.IssueWebTlsCertificateAsync(request.Id, null, null),
            _ => await w.Issuance.IssueCertificateAsync(request.Id, null, null),
        };
        return CertificateUtil.ParseFromPem(result.Pem);
    }

    private static async Task<(NameConstraintIssuanceTests.IssuanceWorld World, CertificateAuthorityEntity Root)> WorldAsync(string? validityDefault, string max = "P397D")
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var leaf = w.Db.CertProfiles.Single(p => p.Id == w.LeafProfileId);
        leaf.ValidityPeriodMax = max;
        leaf.ValidityPeriodDefault = validityDefault;
        w.Db.SaveChanges();
        return (w, await w.CreateRootAsync($"Validity Root {Guid.NewGuid():N}", null, null));
    }

    /// <summary>The certificate's lifetime measured from now, in whole days.</summary>
    private static int DaysFromNow(Org.BouncyCastle.X509.X509Certificate cert)
        => (int)Math.Round((cert.NotAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays);

    [Fact]
    public async Task A_request_that_names_no_validity_is_issued_for_the_default()
    {
        var (w, root) = await WorldAsync("P90D");

        Assert.Equal(90, DaysFromNow(await IssueWithNoWindowAsync(w, root)));
    }

    /// <summary>
    /// A built-in profile an upgrade left without a default (the column arrived empty) issues a
    /// request that names no validity for 365 days, as a new install's does, not its 397-day maximum.
    /// </summary>
    [Fact]
    public async Task A_profile_an_upgrade_left_without_a_default_issues_365_days()
    {
        var (w, root) = await WorldAsync(null);

        Assert.Equal(365, DaysFromNow(await IssueWithNoWindowAsync(w, root)));
    }

    /// <summary>A profile left without a default whose maximum is shorter than 365 days issues for its maximum.</summary>
    [Fact]
    public async Task A_profile_without_a_default_and_a_shorter_maximum_issues_its_maximum()
    {
        var (w, root) = await WorldAsync(null, max: "P90D");

        Assert.Equal(90, DaysFromNow(await IssueWithNoWindowAsync(w, root)));
    }

    [Fact]
    public async Task A_default_stored_past_the_maximum_still_issues_no_longer_than_the_maximum()
    {
        var (w, root) = await WorldAsync("P2Y");

        Assert.Equal(397, DaysFromNow(await IssueWithNoWindowAsync(w, root)));
    }

    [Fact]
    public async Task A_service_certificate_takes_the_maximum_whatever_the_default()
    {
        var (w, root) = await WorldAsync("P90D");

        Assert.Equal(397, DaysFromNow(await IssueWithNoWindowAsync(w, root, infrastructure: true)));
    }

    [Fact]
    public async Task A_reissue_that_names_no_validity_takes_the_default_not_its_predecessors_length()
    {
        var (w, root) = await WorldAsync(null);
        var first = await IssueWithNoWindowAsync(w, root);
        Assert.Equal(365, DaysFromNow(first));
        var leaf = w.Db.CertProfiles.Single(p => p.Id == w.LeafProfileId);
        leaf.ValidityPeriodDefault = "P30D";
        w.Db.SaveChanges();
        var serial = CertificateUtil.FormatSerialNumber(first.SerialNumber);
        var predecessor = w.Db.Certificates.Single(c => c.SerialNumber == serial);

        var replacement = CertificateUtil.ParseFromPem(
            (await w.Issuance.ReissueCertificateAsync(predecessor.CertificateId, null, null, null, null)).Pem);

        Assert.Equal(30, DaysFromNow(replacement));
    }

    [Fact]
    public async Task A_requested_expiry_still_wins_over_the_default()
    {
        var (w, root) = await WorldAsync("P90D");
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var result = await w.IssueLeafAsync(root, "CN=asked", [], keys: keys);

        Assert.Equal(30, DaysFromNow(CertificateUtil.ParseFromPem(result.Pem)));
    }

    /// <summary>The CA entry point takes the maximum, a default on the profile notwithstanding.</summary>
    [Fact]
    public async Task The_CA_entry_point_takes_the_maximum_whatever_the_default()
    {
        var (w, root) = await WorldAsync("P90D");

        Assert.Equal(397, DaysFromNow(await IssueWithNoWindowAsync(w, root, entry: EntryPoint.Ca)));
    }

    /// <summary>
    /// A CA profile carrying a default written straight to the database does not shorten a CA: an
    /// intermediate created for two years under it is issued for two years.
    /// </summary>
    [Fact]
    public async Task A_CA_profile_with_a_stored_default_does_not_shorten_a_new_CA()
    {
        var (w, root) = await WorldAsync(null);
        var caProfile = w.Db.CertProfiles.Single(p => p.Name == "Main CA Certificate Profile");
        caProfile.ValidityPeriodDefault = "P30D";
        w.Db.SaveChanges();

        var intermediate = await w.CreateIntermediateAsync(root, $"Validity Issuing {Guid.NewGuid():N}", null, null);

        var cert = CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == intermediate.CertificateId).Pem);
        Assert.InRange(DaysFromNow(cert), 729, 731);
    }

    /// <summary>The Web TLS entry point, for a request the system flagged, takes the maximum.</summary>
    [Fact]
    public async Task The_Web_TLS_entry_point_takes_the_maximum_for_a_flagged_request()
    {
        var (w, root) = await WorldAsync("P90D");

        Assert.Equal(397, DaysFromNow(await IssueWithNoWindowAsync(w, root, infrastructure: true, entry: EntryPoint.WebTls)));
    }

    /// <summary>A default longer than the issuing CA has left is cut to the CA's end, as a maximum is.</summary>
    [Fact]
    public async Task The_issuing_CAs_end_still_cuts_a_default()
    {
        var (w, root) = await WorldAsync("P9Y", max: "P10Y");
        var rootEnd = CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId).Pem).NotAfter.ToUniversalTime();

        var cert = await IssueWithNoWindowAsync(w, root);

        Assert.InRange(cert.NotAfter.ToUniversalTime(), rootEnd.AddMinutes(-6), rootEnd);
    }

    /// <summary>The space's validity ceiling still shortens a default, as it shortens a maximum.</summary>
    [Fact]
    public async Task The_space_validity_ceiling_still_shortens_a_default()
    {
        var (w, root) = await WorldAsync("P90D");
        w.Db.Spaces.Single(s => s.Id == w.SpaceId).MaxValidityDays = 30;
        w.Db.SaveChanges();

        Assert.Equal(30, DaysFromNow(await IssueWithNoWindowAsync(w, root)));
    }

    /// <summary>The renewal job over the world, auto-approving certificates that end within 60 days.</summary>
    private static ModularCA.Core.Services.SchedulerJobs.AutoRenewalJob Renewal(NameConstraintIssuanceTests.IssuanceWorld w)
    {
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.AutoRenewal.Enabled = true;
        config.AutoRenewal.AutoApprove = true;
        config.AutoRenewal.RenewDaysBeforeExpiry = 60;
        config.AutoRenewal.RequireKeyRotation = false;
        var services = new ServiceCollection().BuildServiceProvider();
        var heldKeys = new HeldKeyService(w.Db, new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider(), new RecordingAuditService());
        return new ModularCA.Core.Services.SchedulerJobs.AutoRenewalJob(w.Db, w.Issuance, new CsrService(w.Db, heldKeys), new RecordingAuditService(),
            new RecordingAlertService(), new NoopNotificationService(), config, NullLogger<ModularCA.Core.Services.SchedulerJobs.AutoRenewalJob>.Instance, services,
            new ModularCA.Core.Services.SchedulerJobRunner(services, NullLogger<ModularCA.Core.Services.SchedulerJobRunner>.Instance, config, "validity-tests"));
    }

    /// <summary>
    /// An automatic renewal names no validity: it takes the profile's default, and a default stored
    /// past the maximum still gives no more than the maximum.
    /// </summary>
    [Theory]
    [InlineData("P90D", 90)]
    [InlineData("P2Y", 397)]
    public async Task An_automatic_renewal_takes_the_default_and_never_passes_the_maximum(string validityDefault, int days)
    {
        var (w, root) = await WorldAsync(validityDefault);
        var first = CertificateUtil.ParseFromPem((await w.IssueLeafAsync(root, "CN=renewed", [])).Pem);
        var firstId = w.Db.Certificates.Single(c => c.SerialNumber == CertificateUtil.FormatSerialNumber(first.SerialNumber)).CertificateId;

        await Renewal(w).RunAsync(CancellationToken.None);

        using var db = w.World.OpenDb();
        var renewal = Assert.Single(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == firstId));
        var renewed = CertificateUtil.ParseFromPem(db.Certificates.Single(c => c.CertificateId == renewal.IssuedCertificateId).Pem);
        Assert.Equal(days, DaysFromNow(renewed));
    }
}
