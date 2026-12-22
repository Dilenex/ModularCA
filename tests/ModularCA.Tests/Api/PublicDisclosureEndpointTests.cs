using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// What the instance tells an anonymous visitor, and where the ACME directory went. The two
/// anonymous JSON endpoints behind the public pages name no protocol; the CA list carries the
/// SHA-256 fingerprint a visitor compares a download against; and the list of CAs that serve
/// ACME, with their directory URLs, is a signed-in read under <c>/api/v1/user/acme</c>.
/// </summary>
public sealed class PublicDisclosureEndpointTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.";

    private static readonly JsonSerializerOptions Camel = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private static JsonElement Json(object? value) => JsonDocument.Parse(JsonSerializer.Serialize(value, Camel)).RootElement;

    private sealed class FlagStub(params string[] enabled) : IFeatureFlagService
    {
        private readonly HashSet<string> _enabled = new(enabled, StringComparer.OrdinalIgnoreCase);
        public bool IsEnabled(string flagName) => _enabled.Contains(flagName);
        public string? GetValue(string flagName) => null;
        public (bool Enabled, string? Value)? Get(string flagName) => (IsEnabled(flagName), null);
        public void InvalidateCache() { }
    }

    private static X509Certificate2 SelfSignedCa(string cn)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(cn, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    /// <summary>Seeds an enabled CA with its certificate, and an ACME row when <paramref name="acme"/> is set.</summary>
    internal static (CertificateAuthorityEntity Ca, X509Certificate2 Cert) SeedCa(
        ModularCADbContext db, string name, string? label, Guid? space, bool? acme, bool enabled = true, bool ssh = false)
    {
        var cert = SelfSignedCa($"CN={name}");
        var entity = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = cert.SerialNumber,
            Pem = cert.ExportCertificatePem(),
            RawCertificate = cert.RawData,
            SubjectDN = cert.Subject,
            Issuer = cert.Issuer,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
            IsCA = true,
        };
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(),
            Name = name,
            Label = label,
            Type = "Root",
            SpaceId = space,
            IsEnabled = enabled,
            IsSshCa = ssh,
            CertificateId = entity.CertificateId,
            Certificate = entity,
        };
        db.Certificates.Add(entity);
        db.CertificateAuthorities.Add(ca);
        if (acme is bool on)
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "ACME", IsEnabled = on });
        // Another protocol on every CA, so a response that still listed protocols would show it.
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "EST", IsEnabled = true });
        db.SaveChanges();
        return (ca, cert);
    }

    // ---- /api/v1/public/info ---------------------------------------------------------------

    [Fact]
    public void The_anonymous_info_response_names_no_protocol_and_keeps_the_source_offer()
    {
        var type = ApiAssembly.TypeNamed(Ns + "Public.PublicInfoController");
        var config = new SystemConfig();
        config.Https.PublicDomain = "pki.example.test";
        var controller = (ControllerBase)Activator.CreateInstance(type, config)!;
        var http = new DefaultHttpContext();
        http.Request.Scheme = "https";
        http.Request.Host = new HostString("pki.example.test");
        controller.ControllerContext = new ControllerContext { HttpContext = http };

        var body = Json(Assert.IsType<OkObjectResult>(type.GetMethod("GetInfo")!.Invoke(controller, [])).Value);

        Assert.Equal(
            ["license", "publicDomain", "publicHttpsBaseUrl", "sourceCodeUrl"],
            body.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal(config.SourceCode.EffectiveUrl, body.GetProperty("sourceCodeUrl").GetString());
        Assert.Equal(config.SourceCode.License, body.GetProperty("license").GetString());
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("sourceCodeUrl").GetString()));
    }

    // ---- /api/v1/public/ca -----------------------------------------------------------------

    internal static async Task<JsonElement> PublicCaListAsync(ModularCADbContext db, IFeatureFlagService? flags = null)
    {
        var type = ApiAssembly.TypeNamed(Ns + "Public.PublicCaCertController");
        var controller = (ControllerBase)Activator.CreateInstance(type, new CertificateStore(db), db, new CaServiceUrlService(db), flags ?? new FlagStub("OCSP.Enabled"))!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        var result = await (Task<IActionResult>)type.GetMethod("ListCAs")!.Invoke(controller, null)!;
        return Json(Assert.IsType<OkObjectResult>(result).Value);
    }

    [Fact]
    public async Task The_anonymous_ca_list_carries_no_protocol_list()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "Issuing", "issuing", space: null, acme: true);

        var row = Assert.Single((await PublicCaListAsync(db)).EnumerateArray().ToList());

        Assert.Equal(
            [
                "caIssuerUrls", "cdpUrls", "crlEntryCount", "crlIntervalMinutes", "crlNextUpdate", "crlNumber", "crlStale", "crlThisUpdate",
                "deltaCrlAvailable", "isDefault", "isRoot", "issuer", "keyAlgorithm", "keySize", "label",
                "lastCrlGenerated", "name", "notAfter", "notBefore", "ocspUrls", "serialNumber",
                "sha256Fingerprint", "signatureAlgorithm", "subjectDN", "type",
            ],
            row.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        var text = row.GetRawText();
        Assert.DoesNotContain("/acme/", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/est/", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_anonymous_ca_list_carries_the_sha256_fingerprint_of_each_certificate()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "Issuing", "issuing", space: null, acme: null);

        var row = Assert.Single((await PublicCaListAsync(db)).EnumerateArray().ToList());

        var expected = Convert.ToHexString(SHA256.HashData(cert.RawData));
        Assert.Equal(expected, row.GetProperty("sha256Fingerprint").GetString());
        Assert.Equal(cert.GetCertHashString(HashAlgorithmName.SHA256), row.GetProperty("sha256Fingerprint").GetString());
        Assert.Matches("^[0-9A-F]{64}$", expected);
    }

    /// <summary>Gives <paramref name="ca"/> a full CRL schedule and, when <paramref name="deltaNextUpdate"/> is set, a delta CRL.</summary>
    internal static void SeedCrls(ModularCADbContext db, CertificateAuthorityEntity ca, long number, DateTime thisUpdate, DateTime nextUpdate, DateTime? deltaNextUpdate = null)
    {
        var full = new CrlConfigurationEntity { Name = $"{ca.Name} full", CaCertificateId = ca.CertificateId!.Value, IssuerDN = ca.Certificate!.SubjectDN };
        db.CrlConfigurations.Add(full);
        // An older full CRL, which the list must not report.
        db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = full.TaskId, IssuerName = ca.Certificate.SubjectDN!, CrlNumber = number - 1, ThisUpdate = thisUpdate.AddHours(-1), NextUpdate = nextUpdate.AddHours(-1), RawData = [1] });
        db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = full.TaskId, IssuerName = ca.Certificate.SubjectDN!, CrlNumber = number, ThisUpdate = thisUpdate, NextUpdate = nextUpdate, GeneratedAt = thisUpdate, RawData = [1] });
        if (deltaNextUpdate is DateTime dn)
        {
            var delta = new CrlConfigurationEntity { Name = $"{ca.Name} delta", CaCertificateId = ca.CertificateId!.Value, IssuerDN = ca.Certificate.SubjectDN, IsDelta = true };
            db.CrlConfigurations.Add(delta);
            db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), TaskId = delta.TaskId, IssuerName = ca.Certificate.SubjectDN!, CrlNumber = number + 1, IsDelta = true, BaseCrlNumber = number, ThisUpdate = dn.AddMinutes(-30), NextUpdate = dn, RawData = [1] });
        }
        db.SaveChanges();
    }

    internal static JsonElement Row(JsonElement list, string name)
        => list.EnumerateArray().Single(r => r.GetProperty("name").GetString() == name);

    [Fact]
    public async Task The_anonymous_ca_list_gives_the_latest_full_crl_number_and_dates_and_flags_one_past_its_next_update()
    {
        using var db = InMemoryDbContextFactory.Create();
        var now = DateTime.UtcNow;
        var (fresh, _) = SeedCa(db, "Fresh", "fresh", space: null, acme: null);
        var (stale, _) = SeedCa(db, "Stale", "stale", space: null, acme: null);
        SeedCa(db, "None", "none", space: null, acme: null);
        SeedCrls(db, fresh, 42, now.AddMinutes(-10), now.AddMinutes(50));
        SeedCrls(db, stale, 7, now.AddDays(-2), now.AddDays(-1));

        var list = await PublicCaListAsync(db);

        var f = Row(list, "Fresh");
        Assert.Equal(42, f.GetProperty("crlNumber").GetInt64());
        Assert.Equal(now.AddMinutes(-10), f.GetProperty("crlThisUpdate").GetDateTime().ToUniversalTime(), TimeSpan.FromSeconds(1));
        Assert.Equal(now.AddMinutes(50), f.GetProperty("crlNextUpdate").GetDateTime().ToUniversalTime(), TimeSpan.FromSeconds(1));
        Assert.EndsWith("Z", f.GetProperty("crlNextUpdate").GetString());
        Assert.False(f.GetProperty("crlStale").GetBoolean());

        var s = Row(list, "Stale");
        Assert.Equal(7, s.GetProperty("crlNumber").GetInt64());
        Assert.True(s.GetProperty("crlStale").GetBoolean());

        var n = Row(list, "None");
        Assert.Equal(JsonValueKind.Null, n.GetProperty("crlNumber").ValueKind);
        Assert.Equal(JsonValueKind.Null, n.GetProperty("crlNextUpdate").ValueKind);
        Assert.False(n.GetProperty("crlStale").GetBoolean());
    }

    [Fact]
    public async Task The_anonymous_ca_list_offers_a_delta_crl_only_when_a_current_one_exists()
    {
        using var db = InMemoryDbContextFactory.Create();
        var now = DateTime.UtcNow;
        var (current, _) = SeedCa(db, "Current Delta", "current", space: null, acme: null);
        var (expired, _) = SeedCa(db, "Expired Delta", "expired", space: null, acme: null);
        var (noDelta, _) = SeedCa(db, "No Delta", "no-delta", space: null, acme: null);
        var (retired, _) = SeedCa(db, "Retired Key", "retired", space: null, acme: null);
        SeedCrls(db, current, 10, now.AddMinutes(-10), now.AddHours(1), deltaNextUpdate: now.AddMinutes(20));
        SeedCrls(db, expired, 10, now.AddMinutes(-10), now.AddHours(1), deltaNextUpdate: now.AddMinutes(-5));
        SeedCrls(db, noDelta, 10, now.AddMinutes(-10), now.AddHours(1));
        SeedCrls(db, retired, 10, now.AddMinutes(-10), now.AddHours(1), deltaNextUpdate: now.AddMinutes(20));
        db.CaKeyGenerations.Add(new CaKeyGenerationEntity { CertificateAuthorityId = retired.Id, HeadCertificateId = retired.CertificateId!.Value, Generation = 1, State = CaKeyGenerationEntity.StateRetired });
        db.SaveChanges();

        var list = await PublicCaListAsync(db);

        Assert.True(Row(list, "Current Delta").GetProperty("deltaCrlAvailable").GetBoolean());
        Assert.False(Row(list, "Expired Delta").GetProperty("deltaCrlAvailable").GetBoolean());
        Assert.False(Row(list, "No Delta").GetProperty("deltaCrlAvailable").GetBoolean());
        Assert.False(Row(list, "Retired Key").GetProperty("deltaCrlAvailable").GetBoolean());
        // The delta's own number is not the CRL number the list reports.
        Assert.Equal(10, Row(list, "Current Delta").GetProperty("crlNumber").GetInt64());
    }

    [Fact]
    public async Task The_anonymous_ca_list_gives_the_distribution_point_and_ocsp_addresses_certificates_carry_and_no_ocsp_where_none_answers()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (on, _) = SeedCa(db, "Ocsp On", "ocsp-on", space: null, acme: null);
        var (off, _) = SeedCa(db, "Ocsp Off", "ocsp-off", space: null, acme: null);
        var (bare, _) = SeedCa(db, "No Base", "no-base", space: null, acme: null);
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = on.CertificateId!.Value, PublicBaseUrl = "http://pki.example.test" });
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = off.CertificateId!.Value, PublicBaseUrl = "http://pki.example.test" });
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = off.Id, Protocol = "OCSP", IsEnabled = false });
        db.SaveChanges();

        var list = await PublicCaListAsync(db);

        var o = Row(list, "Ocsp On");
        Assert.Equal(["http://pki.example.test/crl/ocsp-on"], o.GetProperty("cdpUrls").EnumerateArray().Select(e => e.GetString()!).ToArray());
        Assert.Equal(["http://pki.example.test/ocsp"], o.GetProperty("ocspUrls").EnumerateArray().Select(e => e.GetString()!).ToArray());
        var f = Row(list, "Ocsp Off");
        Assert.Equal(["http://pki.example.test/crl/ocsp-off"], f.GetProperty("cdpUrls").EnumerateArray().Select(e => e.GetString()!).ToArray());
        Assert.Empty(f.GetProperty("ocspUrls").EnumerateArray());
        Assert.Empty(Row(list, "No Base").GetProperty("cdpUrls").EnumerateArray());
        Assert.Empty(Row(list, "No Base").GetProperty("ocspUrls").EnumerateArray());

        // With the OCSP feature off, no CA gives an OCSP address.
        var flagOff = await PublicCaListAsync(db, new FlagStub());
        Assert.Empty(Row(flagOff, "Ocsp On").GetProperty("ocspUrls").EnumerateArray());
    }

    /// <summary>
    /// The system signing CA is the one CA the list leaves out, and nothing of it shows. A disabled
    /// CA is listed like any other, with its own CRL figures and nothing that says it is disabled.
    /// </summary>
    [Fact]
    public async Task The_anonymous_ca_list_says_nothing_of_a_ca_it_does_not_list()
    {
        using var db = InMemoryDbContextFactory.Create();
        var now = DateTime.UtcNow;
        var (listed, _) = SeedCa(db, "Listed", "listed", space: Guid.NewGuid(), acme: null);
        var (disabled, _) = SeedCa(db, "Hidden Disabled", "hidden-disabled", space: null, acme: null, enabled: false);
        var (signing, _) = SeedCa(db, "System Signing CA", "system-signing-ca", space: null, acme: null);
        SeedCrls(db, listed, 5, now.AddMinutes(-10), now.AddHours(1));
        SeedCrls(db, disabled, 900, now.AddMinutes(-10), now.AddHours(1), deltaNextUpdate: now.AddMinutes(20));
        SeedCrls(db, signing, 901, now.AddMinutes(-10), now.AddHours(1), deltaNextUpdate: now.AddMinutes(20));
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = disabled.CertificateId!.Value, PublicBaseUrl = "http://hidden.example.test" });
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = signing.CertificateId!.Value, PublicBaseUrl = "http://signing.example.test" });
        db.SaveChanges();

        var list = await PublicCaListAsync(db);

        var rows = list.EnumerateArray().ToList();
        Assert.Equal(["Hidden Disabled", "Listed"], rows.Select(r => r.GetProperty("name").GetString()!).Order(StringComparer.Ordinal).ToArray());
        var row = rows.Single(r => r.GetProperty("name").GetString() == "Listed");
        Assert.Equal(5, row.GetProperty("crlNumber").GetInt64());
        Assert.False(row.GetProperty("deltaCrlAvailable").GetBoolean());
        var off = rows.Single(r => r.GetProperty("name").GetString() == "Hidden Disabled");
        Assert.Equal(900, off.GetProperty("crlNumber").GetInt64());
        var text = list.GetRawText();
        foreach (var unseen in new[] { "Signing", "signing.example.test", "isEnabled", "issuing", listed.SpaceId!.Value.ToString(), listed.Id.ToString(), disabled.Id.ToString() })
            Assert.DoesNotContain(unseen, text, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A DER full CRL signed by a throwaway CA, listing <paramref name="entries"/> revoked serials.</summary>
    internal static byte[] SignedCrl(int entries)
    {
        var issuer = TestCaMaterial.CreateCa("CN=Counted CA, O=Example");
        var gen = new Org.BouncyCastle.X509.X509V2CrlGenerator();
        gen.SetIssuerDN(issuer.Certificate.SubjectDN);
        gen.SetThisUpdate(DateTime.UtcNow);
        gen.SetNextUpdate(DateTime.UtcNow.AddHours(6));
        for (var i = 1; i <= entries; i++)
            gen.AddCrlEntry(Org.BouncyCastle.Math.BigInteger.ValueOf(1000 + i), DateTime.UtcNow, Org.BouncyCastle.Asn1.X509.CrlReason.KeyCompromise);
        return gen.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("SHA256WITHRSA", issuer.KeyPair.Private)).GetEncoded();
    }

    [Fact]
    public async Task The_anonymous_ca_list_gives_the_entry_count_of_the_latest_full_crl()
    {
        using var db = InMemoryDbContextFactory.Create();
        var now = DateTime.UtcNow;
        var (counted, _) = SeedCa(db, "Counted", "counted", space: null, acme: null);
        var (empty, _) = SeedCa(db, "Empty", "empty", space: null, acme: null);
        var (unreadable, _) = SeedCa(db, "Unreadable", "unreadable", space: null, acme: null);
        SeedCa(db, "Unpublished", "unpublished", space: null, acme: null);
        SeedCrls(db, counted, 12, now.AddMinutes(-10), now.AddHours(1), deltaNextUpdate: now.AddMinutes(20));
        SeedCrls(db, empty, 3, now.AddMinutes(-10), now.AddHours(1));
        SeedCrls(db, unreadable, 4, now.AddMinutes(-10), now.AddHours(1));
        // The latest full CRL lists two; the older one five and the delta seven, neither of which counts.
        foreach (var crl in db.Crls.Where(c => c.Task!.CaCertificateId == counted.CertificateId))
            crl.RawData = crl.IsDelta ? SignedCrl(7) : crl.CrlNumber == 12 ? SignedCrl(2) : SignedCrl(5);
        foreach (var crl in db.Crls.Where(c => c.Task!.CaCertificateId == empty.CertificateId))
            crl.RawData = SignedCrl(0);
        db.SaveChanges();

        var list = await PublicCaListAsync(db);

        Assert.Equal(2, Row(list, "Counted").GetProperty("crlEntryCount").GetInt32());
        Assert.Equal(0, Row(list, "Empty").GetProperty("crlEntryCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, Row(list, "Unreadable").GetProperty("crlEntryCount").ValueKind);
        Assert.Equal(JsonValueKind.Null, Row(list, "Unpublished").GetProperty("crlEntryCount").ValueKind);
        // A second read answers the same from the remembered count.
        Assert.Equal(2, Row(await PublicCaListAsync(db), "Counted").GetProperty("crlEntryCount").GetInt32());
    }

    [Fact]
    public async Task The_anonymous_ca_list_gives_the_fixed_interval_of_an_enabled_full_crl_schedule_only()
    {
        using var db = InMemoryDbContextFactory.Create();
        var cases = new (string Name, string Cron, bool Enabled, int? Expected)[]
        {
            ("Half Hourly", "*/30 * * * *", true, 30),
            ("Six Hourly", "0 */6 * * *", true, 360),
            ("Daily", "0 5 * * *", true, 1440),
            ("Weekly", "0 5 * * 1", true, 10080),
            ("Weekdays", "0 5 * * 1-5", true, null),
            ("Monthly", "0 5 1 * *", true, null),
            ("Uneven", "*/7 * * * *", true, null),
            ("Switched Off", "*/30 * * * *", false, null),
            ("Not Cron", "every hour", true, null),
        };
        foreach (var (name, cron, enabled, _) in cases)
        {
            var (ca, _) = SeedCa(db, name, name.ToLowerInvariant().Replace(' ', '-'), space: null, acme: null);
            db.CrlConfigurations.Add(new CrlConfigurationEntity { Name = name, CaCertificateId = ca.CertificateId!.Value, UpdateInterval = cron, Enabled = enabled });
        }
        // A delta schedule is not the full schedule, and a CA with none has no interval.
        var (deltaOnly, _) = SeedCa(db, "Delta Only", "delta-only", space: null, acme: null);
        db.CrlConfigurations.Add(new CrlConfigurationEntity { Name = "delta", CaCertificateId = deltaOnly.CertificateId!.Value, UpdateInterval = "*/30 * * * *", IsDelta = true });
        SeedCa(db, "Unscheduled", "unscheduled", space: null, acme: null);
        db.SaveChanges();

        var list = await PublicCaListAsync(db);

        foreach (var (name, _, _, expected) in cases.Append(("Delta Only", "", true, null)).Append(("Unscheduled", "", true, null)))
        {
            var value = Row(list, name).GetProperty("crlIntervalMinutes");
            if (expected is int minutes)
                Assert.Equal(minutes, value.GetInt32());
            else
                Assert.True(value.ValueKind == JsonValueKind.Null, $"{name} gave an interval: {value}");
        }
    }

    [Fact]
    public async Task The_anonymous_ca_list_ignores_a_stale_per_ca_crl_row()
    {
        using var db = InMemoryDbContextFactory.Create();
        var now = DateTime.UtcNow;
        var (served, _) = SeedCa(db, "Served", "served", space: null, acme: null);
        var (staleRow, _) = SeedCa(db, "Stale Row", "stale-row", space: null, acme: null);
        foreach (var ca in new[] { served, staleRow })
        {
            SeedCrls(db, ca, 20, now.AddMinutes(-10), now.AddHours(1), deltaNextUpdate: now.AddMinutes(20));
            db.CrlConfigurations.First(c => c.CaCertificateId == ca.CertificateId && !c.IsDelta).UpdateInterval = "*/30 * * * *";
            db.Crls.First(c => c.Task!.CaCertificateId == ca.CertificateId && !c.IsDelta && c.CrlNumber == 20).RawData = SignedCrl(3);
        }
        // No console page or API call sets this row any more, and nothing reads it.
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = staleRow.Id, Protocol = "CRL", IsEnabled = false });
        db.SaveChanges();

        var list = await PublicCaListAsync(db);

        foreach (var name in new[] { "Served", "Stale Row" })
        {
            var on = Row(list, name);
            Assert.Equal(20, on.GetProperty("crlNumber").GetInt64());
            Assert.Equal(3, on.GetProperty("crlEntryCount").GetInt32());
            Assert.Equal(30, on.GetProperty("crlIntervalMinutes").GetInt32());
            Assert.True(on.GetProperty("deltaCrlAvailable").GetBoolean());
        }
    }

    /// <summary>
    /// Providing certificate information counts as answering: a CA that is disabled, in a disabled
    /// space or beneath a disabled CA is listed like any other, and no row says which CAs issue.
    /// </summary>
    [Fact]
    public async Task The_anonymous_ca_list_holds_cas_out_of_service_and_does_not_say_which()
    {
        using var db = InMemoryDbContextFactory.Create();
        var off = new SpaceEntity { Id = Guid.NewGuid(), Name = "Off", Slug = "off", IsEnabled = false };
        var on = new SpaceEntity { Id = Guid.NewGuid(), Name = "On", Slug = "on", IsEnabled = true };
        db.Spaces.AddRange(off, on);
        db.SaveChanges();
        SeedCa(db, "In Off Space", "in-off", space: off.Id, acme: null);
        SeedCa(db, "In On Space", "in-on", space: on.Id, acme: null);
        SeedCa(db, "Disabled", "disabled", space: null, acme: null);
        db.CertificateAuthorities.Single(c => c.Label == "disabled").IsEnabled = false;
        db.SaveChanges();

        var rows = (await PublicCaListAsync(db)).EnumerateArray().ToList();
        var names = rows.Select(r => r.GetProperty("name").GetString()!).Order(StringComparer.Ordinal).ToArray();

        Assert.Equal(["Disabled", "In Off Space", "In On Space"], names);
        foreach (var row in rows)
            foreach (var hidden in new[] { "isEnabled", "issuing", "notIssuing", "spaceEnabled", "spaceName" })
                Assert.False(row.TryGetProperty(hidden, out _), $"{hidden} is exposed");
    }

    // ---- /api/v1/user/acme -----------------------------------------------------------------

    /// <summary>
    /// Calls <c>GET /api/v1/user/acme</c> for a caller with <paramref name="fence"/>.
    /// <paramref name="eabRequiredInstanceWide"/> is the instance-wide
    /// <c>Acme.ExternalAccountRequired</c> setting the controller is given.
    /// </summary>
    private static async Task<List<JsonElement>> UserAcmeAsync(
        ModularCADbContext db, SpaceFence fence, IFeatureFlagService flags, bool eabRequiredInstanceWide = false)
    {
        var type = ApiAssembly.TypeNamed(Ns + "User.UserAcmeController");
        var config = new SystemConfig();
        config.Https.PublicDomain = "pki.example.test";
        config.Https.PublicPort = 443;
        config.Acme.ExternalAccountRequired = eabRequiredInstanceWide;
        var controller = (ControllerBase)Activator.CreateInstance(type, db, config, flags)!;
        var http = new DefaultHttpContext();
        SpaceFence.Store(http, fence);
        controller.ControllerContext = new ControllerContext { HttpContext = http };
        var result = await (Task<IActionResult>)type.GetMethod("List")!.Invoke(controller, null)!;
        return Json(Assert.IsType<OkObjectResult>(result).Value).EnumerateArray().ToList();
    }

    private static SpaceFence InstanceWide() => SpaceFence.Of([], instanceScope: true, isSystemAdmin: true);

    [Fact]
    public async Task The_user_acme_list_holds_only_cas_with_acme_on_and_gives_their_directory_urls()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "Web", "web", space: null, acme: true);
        SeedCa(db, "Acme Off", "acme-off", space: null, acme: false);
        SeedCa(db, "No Row", "no-row", space: null, acme: null);
        SeedCa(db, "Disabled", "disabled", space: null, acme: true, enabled: false);
        SeedCa(db, "Ssh", "ssh", space: null, acme: true, ssh: true);
        SeedCa(db, "System Signing CA", "system-signing-ca", space: null, acme: true);
        SeedCa(db, "Unlabelled", null, space: null, acme: true);

        var rows = await UserAcmeAsync(db, InstanceWide(), new FlagStub("ACME.Enabled"));

        var row = Assert.Single(rows);
        Assert.Equal("Web", row.GetProperty("name").GetString());
        Assert.Equal("web", row.GetProperty("label").GetString());
        Assert.Equal("https://pki.example.test/acme/web/directory", row.GetProperty("directoryUrl").GetString());
        Assert.Equal(
            ["directoryUrl", "eabRequired", "isDefault", "label", "name", "pqcOnly"],
            row.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.False(row.GetProperty("eabRequired").GetBoolean());
    }

    /// <summary>
    /// A CA in a space in PQC Only mode is marked, so the page warns that clients making RSA or
    /// ECDSA keys are refused there; a CA in a space outside the mode is not.
    /// </summary>
    [Fact]
    public async Task The_user_acme_list_marks_a_ca_whose_space_is_in_pqc_only_mode()
    {
        using var db = InMemoryDbContextFactory.Create();
        var strict = new SpaceEntity { Id = Guid.NewGuid(), Name = "Strict", Slug = "strict", PqcOnlySince = DateTime.UtcNow.AddDays(-1) };
        var plain = new SpaceEntity { Id = Guid.NewGuid(), Name = "Plain", Slug = "plain" };
        db.Spaces.AddRange(strict, plain);
        db.SaveChanges();
        SeedCa(db, "Pq", "pq", space: strict.Id, acme: true);
        SeedCa(db, "Classic", "classic", space: plain.Id, acme: true);

        var rows = await UserAcmeAsync(db, InstanceWide(), new FlagStub("ACME.Enabled"));

        Assert.True(rows.Single(r => r.GetProperty("label").GetString() == "pq").GetProperty("pqcOnly").GetBoolean());
        Assert.False(rows.Single(r => r.GetProperty("label").GetString() == "classic").GetProperty("pqcOnly").GetBoolean());
    }

    /// <summary>
    /// A CA whose own ACME configuration requires external account binding says so on its row,
    /// and a CA beside it that does not is not marked: the page's notice is per CA.
    /// </summary>
    [Fact]
    public async Task The_user_acme_list_marks_the_ca_whose_own_setting_requires_external_account_binding()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (strict, _) = SeedCa(db, "Strict", "strict", space: null, acme: true);
        SeedCa(db, "Open", "open", space: null, acme: true);
        var strictAcme = db.CaProtocolConfigs.Single(c => c.CaId == strict.Id && c.Protocol == "ACME");
        strictAcme.AcmeRequireEab = true;
        db.SaveChanges();

        var rows = await UserAcmeAsync(db, InstanceWide(), new FlagStub("ACME.Enabled"));

        Assert.Equal(2, rows.Count);
        Assert.True(rows.Single(r => r.GetProperty("label").GetString() == "strict").GetProperty("eabRequired").GetBoolean());
        Assert.False(rows.Single(r => r.GetProperty("label").GetString() == "open").GetProperty("eabRequired").GetBoolean());
    }

    /// <summary>
    /// The instance-wide setting requires a binding at every CA, as new-account enforces it, so
    /// every row says so whatever the CA's own setting.
    /// </summary>
    [Fact]
    public async Task The_user_acme_list_marks_every_ca_when_the_instance_requires_external_account_binding()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "Web", "web", space: null, acme: true);
        SeedCa(db, "Mail", "mail", space: null, acme: true);

        var rows = await UserAcmeAsync(db, InstanceWide(), new FlagStub("ACME.Enabled"), eabRequiredInstanceWide: true);

        Assert.Equal(2, rows.Count);
        Assert.All(rows, r => Assert.True(r.GetProperty("eabRequired").GetBoolean()));
    }

    [Fact]
    public async Task The_user_acme_list_is_empty_while_acme_is_switched_off_instance_wide()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "Web", "web", space: null, acme: true);

        Assert.Empty(await UserAcmeAsync(db, InstanceWide(), new FlagStub("EST.Enabled")));
    }

    [Fact]
    public async Task The_user_acme_list_shows_a_space_caller_only_the_cas_of_their_spaces()
    {
        using var db = InMemoryDbContextFactory.Create();
        var mine = Guid.NewGuid();
        SeedCa(db, "Mine", "mine", space: mine, acme: true);
        SeedCa(db, "Theirs", "theirs", space: Guid.NewGuid(), acme: true);
        SeedCa(db, "Instance", "instance", space: null, acme: true);

        var rows = await UserAcmeAsync(db, SpaceFence.Of([mine], instanceScope: false), new FlagStub("ACME.Enabled"));

        Assert.Equal("mine", Assert.Single(rows).GetProperty("label").GetString());
    }

    /// <summary>
    /// The list is not for anonymous callers: the controller carries the <c>CaUser</c> policy and
    /// no anonymous exemption, and that policy, evaluated through the real policy set and
    /// handler, refuses a caller who is not signed in.
    /// </summary>
    [Fact]
    public async Task The_user_acme_list_refuses_an_anonymous_caller()
    {
        var type = ApiAssembly.TypeNamed(Ns + "User.UserAcmeController");
        var action = type.GetMethod("List")!;
        var attributes = type.GetCustomAttributes(true).Concat(action.GetCustomAttributes(true)).ToList();
        Assert.Empty(attributes.OfType<IAllowAnonymous>());
        var authorize = Assert.Single(attributes.OfType<AuthorizeAttribute>());
        Assert.Equal("CaUser", authorize.Policy);

        using var db = InMemoryDbContextFactory.Create();
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity()) };
        http.Request.Method = "GET";
        http.Request.Path = "/api/v1/user/acme";
        var accessor = new HttpContextAccessor { HttpContext = http };
        var groupAuth = new CaGroupAuthorizationService(db, NullLogger<CaGroupAuthorizationService>.Instance, null, accessor);
        var services = new ServiceCollection().AddLogging().AddAuthorizationCore(PolicyDefinitions.AddTo);
        services.AddSingleton<IAuthorizationHandler>(
            new CaGroupAuthorizationHandler(groupAuth, accessor, db, NullLogger<CaGroupAuthorizationHandler>.Instance));
        var authorization = services.BuildServiceProvider().GetRequiredService<IAuthorizationService>();

        var outcome = await authorization.AuthorizeAsync(http.User, http, authorize.Policy!);

        Assert.False(outcome.Succeeded);
    }

    /// <summary>Reads only: nothing on the controller changes state, so nothing needs a mode gate.</summary>
    [Fact]
    public void The_user_acme_controller_only_reads()
    {
        var type = ApiAssembly.TypeNamed(Ns + "User.UserAcmeController");
        var verbs = type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .SelectMany(m => m.GetCustomAttributes(true).OfType<Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute>())
            .SelectMany(a => a.HttpMethods)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        Assert.Equal(["GET"], verbs);
    }
}
