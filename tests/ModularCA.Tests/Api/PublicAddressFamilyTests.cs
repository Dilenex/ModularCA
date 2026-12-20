using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The two address families of the public distribution endpoints make the same decisions: the
/// long <c>/api/v1/public/ca|crl|ocsp</c> and the short <c>/ca</c>, <c>/crl</c> and <c>/ocsp</c> a
/// CA writes into the certificates it issues. The long CA address served a withdrawn certificate
/// the short one refused, and the short OCSP address had an eighth of the long one's request limit
/// and ignored an operator's OCSP row. A stale per-CA "CRL" row, which nothing can set, is read by
/// neither family. A disabled CA, or a CA in a disabled space, answers 503 at both families' CA
/// certificate addresses and keeps serving its CRLs at both, since a CA taken out of service must
/// keep publishing revocations.
/// </summary>
public sealed class PublicAddressFamilyTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Public.";

    /// <summary>A CRL service that has a CRL, full and delta, for every CA certificate.</summary>
    private sealed class EveryCaHasCrls : ICrlService
    {
        private static CrlBlob Blob() => new([0x30, 0x00], DateTime.UtcNow.AddHours(-1), DateTime.UtcNow.AddDays(1), 7);
        public Task<string> GenerateCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<string> GenerateDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<string?> GetLatestCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>("-----BEGIN X509 CRL-----");
        public Task<string?> GetLatestDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>("-----BEGIN X509 CRL-----");
        public Task<CrlBlob?> GetLatestCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(Blob());
        public Task<CrlBlob?> GetLatestDeltaCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(Blob());
    }

    /// <summary>An OCSP service that answers every request good, cacheable for five minutes.</summary>
    private sealed class GoodOcsp : IOcspService
    {
        public Task<byte[]> ProcessOcspRequestAsync(byte[] derRequest, string? caLabel, OcspProcessingResult result, CancellationToken cancellationToken = default)
        {
            result.Status = "ok";
            result.CacheMaxAgeSeconds = 300;
            return Task.FromResult(new byte[] { 0x30, 0x03, 0x0A, 0x01, 0x00 });
        }
    }

    /// <summary>Feature flags, none on; the routes' instance-wide switches are middleware, not read here.</summary>
    private sealed class NoFlags : IFeatureFlagService
    {
        public bool IsEnabled(string flagName) => false;
        public string? GetValue(string flagName) => null;
        public (bool Enabled, string? Value)? Get(string flagName) => null;
        public void InvalidateCache() { }
    }

    /// <summary>A CA certificate row, not yet saved.</summary>
    private static CertificateEntity CaCertificate(string cn)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return CaCertificate(cn, key);
    }

    /// <summary>A CA certificate row over <paramref name="key"/>, not yet saved.</summary>
    private static CertificateEntity CaCertificate(string cn, ECDsa key)
    {
        var req = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return new CertificateEntity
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
    }

    /// <summary>
    /// Seeds a CA labelled <paramref name="label"/>, enabled or not, in <paramref name="space"/> when
    /// one is given; with <paramref name="crlEnabled"/> set, a stale per-CA CRL row.
    /// </summary>
    private static (CertificateAuthorityEntity Ca, CertificateEntity Cert) SeedCa(ModularCADbContext db, string label, bool? crlEnabled = null, Guid? space = null, bool enabled = true)
    {
        var cert = CaCertificate(label);
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = label, Label = label, Type = "Root", IsEnabled = enabled, SpaceId = space,
            CertificateId = cert.CertificateId, Certificate = cert,
        };
        db.Certificates.Add(cert);
        db.CertificateAuthorities.Add(ca);
        if (crlEnabled is bool on)
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "CRL", IsEnabled = on });
        db.SaveChanges();
        return (ca, cert);
    }

    /// <summary>Records <paramref name="cert"/> in <paramref name="ca"/>'s history, withdrawn when <paramref name="withdrawn"/> is set.</summary>
    private static CertificateEntity SeedHistory(ModularCADbContext db, CertificateAuthorityEntity ca, string cn, bool withdrawn, string kind = CaCertificateEntity.KindPrimary)
    {
        var cert = CaCertificate(cn);
        db.Certificates.Add(cert);
        db.CaCertificates.Add(new CaCertificateEntity
        {
            CertificateAuthorityId = ca.Id,
            CertificateId = cert.CertificateId,
            KeyId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)),
            Kind = kind,
            ActivatedAt = DateTime.UtcNow.AddDays(-1),
            WithdrawnAt = withdrawn ? DateTime.UtcNow : null,
        });
        db.SaveChanges();
        return cert;
    }

    /// <summary>Builds public controller <paramref name="name"/> over <paramref name="db"/>, matching constructor parameters by type.</summary>
    private static (ControllerBase Controller, Type Type) Controller(string name, ModularCADbContext db)
    {
        var type = ApiAssembly.TypeNamed(Ns + name);
        var available = new object[] { db, new CertificateStore(db), new EveryCaHasCrls(), new GoodOcsp(), new CaServiceUrlService(db), new NoFlags() };
        var ctor = type.GetConstructors().Single();
        var controller = (ControllerBase)ctor.Invoke(ctor.GetParameters()
            .Select(p => available.First(a => p.ParameterType.IsInstanceOfType(a)))
            .ToArray());
        var services = new ServiceCollection().AddSingleton<IOcspService>(new GoodOcsp()).BuildServiceProvider();
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = services } };
        return (controller, type);
    }

    private static Task<IActionResult> CallAsync(string controller, string action, ModularCADbContext db, params object?[] args)
        => CallWithAcceptAsync(null, controller, action, db, args);

    /// <summary>Calls <paramref name="action"/> with an <c>Accept</c> header of <paramref name="accept"/> when one is given.</summary>
    private static Task<IActionResult> CallWithAcceptAsync(string? accept, string controller, string action, ModularCADbContext db, params object?[] args)
        => CallWithHeadersAsync(accept == null ? [] : [("Accept", accept)], controller, action, db, args);

    /// <summary>Calls <paramref name="action"/> with the request headers <paramref name="headers"/>.</summary>
    private static async Task<IActionResult> CallWithHeadersAsync((string Name, string Value)[] headers, string controller, string action, ModularCADbContext db, params object?[] args)
    {
        var (instance, type) = Controller(controller, db);
        foreach (var (name, value) in headers)
            instance.HttpContext.Request.Headers[name] = value;
        var method = type.GetMethod(action, BindingFlags.Instance | BindingFlags.Public)!;
        var full = args.Concat(Enumerable.Repeat(Type.Missing, method.GetParameters().Length - args.Length)).ToArray();
        return await (Task<IActionResult>)method.Invoke(instance, BindingFlags.OptionalParamBinding, null, full, null)!;
    }

    /// <summary>Every CRL address there is for <paramref name="cert"/>, full and delta, long and short, as (address, answer).</summary>
    private static async Task<List<(string Address, IActionResult Result)>> EveryCrlAddressAsync(ModularCADbContext db, CertificateEntity cert, string? label)
    {
        var answers = new List<(string, IActionResult)>
        {
            ($"/api/v1/public/crl/{cert.SerialNumber}", await CallAsync("PublicCrlController", "GetCrl", db, cert.SerialNumber)),
            ($"/api/v1/public/crl/{cert.SerialNumber}/delta", await CallAsync("PublicCrlController", "GetDeltaCrl", db, cert.SerialNumber)),
            ($"/crl/{cert.SerialNumber}", await CallAsync("PublicShortUrlController", "GetCrl", db, cert.SerialNumber)),
            ($"/crl/{cert.SerialNumber}/delta", await CallAsync("PublicShortUrlController", "GetDeltaCrl", db, cert.SerialNumber)),
        };
        answers.Add(($"/crl/{cert.SerialNumber} as PEM", await CallWithAcceptAsync(Pem, "PublicShortUrlController", "GetCrl", db, cert.SerialNumber)));
        answers.Add(($"/crl/{cert.SerialNumber}/delta as PEM", await CallWithAcceptAsync(Pem, "PublicShortUrlController", "GetDeltaCrl", db, cert.SerialNumber)));
        if (label != null)
        {
            answers.Add(($"/crl/{label}", await CallAsync("PublicShortUrlController", "GetCrl", db, label)));
            answers.Add(($"/crl/{label}/delta", await CallAsync("PublicShortUrlController", "GetDeltaCrl", db, label)));
        }
        return answers;
    }

    private const string Pem = "application/x-pem-file";

    /// <summary>Every CA certificate address there is for <paramref name="cert"/>, DER and PEM, long and short, as (address, answer).</summary>
    private static async Task<List<(string Address, IActionResult Result)>> EveryCaAddressAsync(ModularCADbContext db, CertificateEntity cert, string? label)
    {
        var answers = new List<(string, IActionResult)>
        {
            ($"/api/v1/public/ca/{cert.SerialNumber}", await CallAsync("PublicCaCertController", "GetCaCert", db, cert.SerialNumber)),
            ($"/api/v1/public/ca/{cert.SerialNumber} as PEM", await CallWithAcceptAsync(Pem, "PublicCaCertController", "GetCaCert", db, cert.SerialNumber)),
            ($"/ca/{cert.SerialNumber}", await CallAsync("PublicShortUrlController", "GetCaCert", db, cert.SerialNumber)),
            ($"/ca/{cert.SerialNumber} as PEM", await CallWithAcceptAsync(Pem, "PublicShortUrlController", "GetCaCert", db, cert.SerialNumber)),
        };
        if (label != null)
            answers.Add(($"/ca/{label}", await CallAsync("PublicShortUrlController", "GetCaCert", db, label)));
        return answers;
    }

    /// <summary>Every CA certificate and CRL address for <paramref name="cert"/>.</summary>
    private static async Task<List<(string Address, IActionResult Result)>> EveryAddressAsync(ModularCADbContext db, CertificateEntity cert, string? label)
        => [.. await EveryCaAddressAsync(db, cert, label), .. await EveryCrlAddressAsync(db, cert, label)];

    /// <summary>Asserts that every answer is a download.</summary>
    private static void AllServed(IEnumerable<(string Address, IActionResult Result)> answers)
    {
        foreach (var (address, result) in answers)
            Assert.True(result is FileContentResult, $"{address} answered {Describe(result)}");
    }

    /// <summary>Asserts that every answer is the 503 of an endpoint switched off for the instance, body and media type included.</summary>
    private static void AllUnavailable(IEnumerable<(string Address, IActionResult Result)> answers)
    {
        var gate = ApiAssembly.TypeNamed("ModularCA.API.Middleware.ProtocolFeatureGateMiddleware");
        var body = (string)gate.GetField("UnavailableBody", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        Assert.Equal("{\"error\":\"This protocol is currently disabled by the system administrator.\"}", body);
        foreach (var (address, result) in answers)
        {
            var content = Assert.IsType<ContentResult>(result);
            Assert.True(content.StatusCode == 503, $"{address} answered {content.StatusCode}");
            Assert.Equal("application/json", content.ContentType);
            Assert.Equal(body, content.Content);
        }
    }

    /// <summary>Asserts what a CA that is disabled, or in a disabled space, answers: 503 for its certificate, its CRLs as before.</summary>
    private static async Task HeldBackAsync(ModularCADbContext db, CertificateEntity cert, string? label)
    {
        AllUnavailable(await EveryCaAddressAsync(db, cert, label));
        AllServed(await EveryCrlAddressAsync(db, cert, label));
    }

    private static string Describe(IActionResult result) => result is ContentResult c ? $"{c.StatusCode}" : result.GetType().Name;

    [Fact]
    public async Task A_stale_per_ca_crl_row_is_read_by_no_crl_address()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "issuing", crlEnabled: false);

        AllServed(await EveryCrlAddressAsync(db, cert, "issuing"));
    }

    [Fact]
    public async Task Crls_switched_on_or_never_set_are_served_at_every_crl_address()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, on) = SeedCa(db, "switched-on", crlEnabled: true);
        var (_, unset) = SeedCa(db, "never-set", crlEnabled: null);

        AllServed((await EveryCrlAddressAsync(db, on, "switched-on")).Concat(await EveryCrlAddressAsync(db, unset, "never-set")));
    }

    [Fact]
    public async Task A_disabled_ca_answers_503_for_its_certificate_keeps_its_crls_and_is_served_again_once_enabled()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, cert) = SeedCa(db, "issuing");
        AllServed(await EveryAddressAsync(db, cert, "issuing"));

        db.CertificateAuthorities.Single(c => c.Id == ca.Id).IsEnabled = false;
        db.SaveChanges();
        await HeldBackAsync(db, cert, "issuing");

        db.CertificateAuthorities.Single(c => c.Id == ca.Id).IsEnabled = true;
        db.SaveChanges();
        AllServed(await EveryAddressAsync(db, cert, "issuing"));
    }

    [Fact]
    public async Task A_ca_in_a_disabled_space_answers_503_for_its_certificate_keeps_its_crls_and_is_served_again_once_enabled()
    {
        using var db = InMemoryDbContextFactory.Create();
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Branch", Slug = "branch", IsEnabled = false };
        db.Spaces.Add(space);
        db.SaveChanges();
        var (_, cert) = SeedCa(db, "branch-ca", space: space.Id);
        var (_, instanceCa) = SeedCa(db, "instance-ca");

        await HeldBackAsync(db, cert, "branch-ca");
        AllServed(await EveryAddressAsync(db, instanceCa, "instance-ca"));

        db.Spaces.Single(s => s.Id == space.Id).IsEnabled = true;
        db.SaveChanges();
        AllServed(await EveryAddressAsync(db, cert, "branch-ca"));
    }

    [Fact]
    public async Task Every_key_generation_of_a_disabled_ca_answers_503_for_its_certificate()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, _) = SeedCa(db, "rekeyed", enabled: false);
        var recorded = SeedHistory(db, ca, "rekeyed-g1", withdrawn: false);
        var headOnly = CaCertificate("rekeyed-g2");
        db.Certificates.Add(headOnly);
        db.CaKeyGenerations.Add(new CaKeyGenerationEntity
        {
            CertificateAuthorityId = ca.Id, Generation = 2, KeyId = "k2", KeyAlgorithm = "ECDSA P-256",
            State = CaKeyGenerationEntity.StateRevocationOnly, HeadCertificateId = headOnly.CertificateId,
        });
        db.SaveChanges();

        await HeldBackAsync(db, recorded, label: null);
        await HeldBackAsync(db, headOnly, label: null);
    }

    [Fact]
    public async Task A_revoked_expired_or_retired_ca_certificate_of_an_enabled_ca_is_still_served()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, cert) = SeedCa(db, "aging");
        var stored = db.Certificates.Single(c => c.CertificateId == cert.CertificateId);
        stored.Revoked = true;
        stored.NotAfter = DateTime.UtcNow.AddDays(-1);
        var retired = SeedHistory(db, ca, "aging-g1", withdrawn: false);
        db.CaKeyGenerations.Add(new CaKeyGenerationEntity
        {
            CertificateAuthorityId = ca.Id, Generation = 1, KeyId = "k1", KeyAlgorithm = "ECDSA P-256",
            State = CaKeyGenerationEntity.StateRetired, HeadCertificateId = retired.CertificateId,
        });
        db.SaveChanges();

        AllServed(await EveryAddressAsync(db, cert, "aging"));
        AllServed(await EveryAddressAsync(db, retired, label: null));
    }

    [Fact]
    public async Task Refusals_that_were_404_stay_404_for_a_disabled_ca()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, _) = SeedCa(db, "off", enabled: false);
        var link = SeedHistory(db, ca, "off-link", withdrawn: true, kind: CaCertificateEntity.KindLinkOldWithNew);
        var leaf = CaCertificate("leaf");
        leaf.IsCA = false;
        db.Certificates.Add(leaf);
        db.SaveChanges();

        foreach (var serial in new[] { link.SerialNumber, leaf.SerialNumber, "0BADC0FFEE" })
        {
            Assert.IsType<NotFoundResult>(await CallAsync("PublicCaCertController", "GetCaCert", db, serial));
            Assert.IsType<NotFoundResult>(await CallAsync("PublicShortUrlController", "GetCaCert", db, serial));
            Assert.IsType<NotFoundResult>(await CallAsync("PublicCrlController", "GetCrl", db, serial));
            Assert.IsType<NotFoundResult>(await CallAsync("PublicShortUrlController", "GetCrl", db, serial));
        }
    }

    [Fact]
    public async Task Each_certificate_is_judged_by_its_own_ca_not_by_its_issuer()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (rootCa, root) = SeedCa(db, "root", enabled: false);
        var (childCa, child) = SeedCa(db, "child");
        var stored = db.CertificateAuthorities.Single(c => c.Id == childCa.Id);
        stored.ParentCaId = rootCa.Id;
        stored.Type = "Intermediate";
        db.Certificates.Single(c => c.CertificateId == child.CertificateId).IssuerCertificateId = root.CertificateId;
        db.SaveChanges();

        await HeldBackAsync(db, root, "root");
        AllServed(await EveryAddressAsync(db, child, "child"));
    }

    [Fact]
    public async Task A_disabled_cas_certificate_superseded_before_its_history_was_kept_answers_503()
    {
        using var db = InMemoryDbContextFactory.Create();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (ca, current) = SeedCa(db, "legacy", enabled: false);
        // The CA's current certificate and an earlier one over the same key and subject, with no
        // history row: the owner is found by subject and key, as the CRL service finds it.
        var stored = db.Certificates.Single(c => c.CertificateId == current.CertificateId);
        var fresh = CaCertificate("legacy", key);
        stored.Pem = fresh.Pem; stored.RawCertificate = fresh.RawCertificate; stored.SerialNumber = fresh.SerialNumber;
        var earlier = CaCertificate("legacy", key);
        db.Certificates.Add(earlier);
        db.SaveChanges();

        AllUnavailable(await EveryCaAddressAsync(db, earlier, label: null));
    }

    [Fact]
    public async Task A_disabled_cas_generation_label_answers_503()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, _) = SeedCa(db, "rolled", enabled: false);
        var staged = CaCertificate("rolled-g2");
        db.Certificates.Add(staged);
        db.CaKeyGenerations.Add(new CaKeyGenerationEntity
        {
            CertificateAuthorityId = ca.Id, Generation = 2, KeyId = "k2", KeyAlgorithm = "ECDSA P-256",
            State = CaKeyGenerationEntity.StateStaged, HeadCertificateId = staged.CertificateId,
        });
        db.SaveChanges();

        AllUnavailable([("/ca/rolled.g2", await CallAsync("PublicShortUrlController", "GetCaCert", db, "rolled.g2"))]);
        AllServed([("/crl/rolled.g2", await CallAsync("PublicShortUrlController", "GetCrl", db, "rolled.g2"))]);
    }

    [Fact]
    public async Task A_cross_certificate_of_a_disabled_ca_answers_503_though_its_issuer_is_enabled()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (subject, _) = SeedCa(db, "subject", enabled: false);
        var (issuer, _) = SeedCa(db, "issuer");
        var cross = SeedHistory(db, subject, "subject-cross", withdrawn: false, kind: CaCertificateEntity.KindCross);
        db.CaCertificates.Single(h => h.CertificateId == cross.CertificateId).IssuerCertificateAuthorityId = issuer.Id;
        db.SaveChanges();

        AllUnavailable(await EveryCaAddressAsync(db, cross, label: null));
    }

    [Fact]
    public async Task A_certificate_two_ca_rows_name_answers_503_when_either_is_disabled()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "first");
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = "second", Label = "second", Type = "Root", IsEnabled = false, CertificateId = cert.CertificateId,
        });
        db.SaveChanges();

        AllUnavailable(await EveryCaAddressAsync(db, cert, label: null));
    }

    /// <summary>
    /// Pins today's behavior: a CA certificate that no CA row, history row or key generation names,
    /// and whose owner cannot be told, belongs to no CA and is served.
    /// </summary>
    [Fact]
    public async Task A_ca_certificate_no_ca_owns_is_served()
    {
        using var db = InMemoryDbContextFactory.Create();
        SeedCa(db, "someone", enabled: false);
        var orphan = CaCertificate("orphan");
        db.Certificates.Add(orphan);
        db.SaveChanges();

        AllServed(await EveryCaAddressAsync(db, orphan, label: null));
    }

    [Fact]
    public async Task If_none_match_does_not_turn_a_disabled_cas_certificate_into_304()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (_, cert) = SeedCa(db, "cached", enabled: false);
        (string, string)[] conditional = [("If-None-Match", "\"crl-7\""), ("If-None-Match", "*")];

        foreach (var header in conditional)
            AllUnavailable(
            [
                ("/api/v1/public/ca", await CallWithHeadersAsync([header], "PublicCaCertController", "GetCaCert", db, cert.SerialNumber)),
                ("/ca", await CallWithHeadersAsync([header], "PublicShortUrlController", "GetCaCert", db, cert.SerialNumber)),
            ]);
        // The CRL keeps its caching: the current ETag still answers 304.
        Assert.IsType<EmptyResult>(await CallWithHeadersAsync([("If-None-Match", "\"crl-7\"")], "PublicShortUrlController", "GetCrl", db, cert.SerialNumber));
    }

    /// <summary>
    /// A request that names no CA is addressed to the default CA whatever its state: with the default
    /// disabled, revocation and status requests reach it, issuance is refused saying it is not
    /// issuing, and nothing moves to the next enabled CA. Of several defaults an enabled one comes first.
    /// </summary>
    [Fact]
    public async Task A_request_that_names_no_ca_is_answered_by_the_default_ca_whatever_its_state()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (defaultCa, _) = SeedCa(db, "a-default", enabled: false);
        db.CertificateAuthorities.Single(c => c.Id == defaultCa.Id).IsDefault = true;
        var (next, _) = SeedCa(db, "b-next");
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = defaultCa.Id, Protocol = "CMP", IsEnabled = true });
        db.SaveChanges();
        var resolver = new CaResolverService(db);

        Assert.Equal(defaultCa.Id, (await CaResolverService.FindAddressedCaInAnyStateAsync(db, null))!.Id);
        Assert.Null(await CaResolverService.FindAddressedCaAsync(db, null));
        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(() => resolver.ResolveAsync(null, "CMP"));
        Assert.Equal(CaServiceRule.NotIssuing, refusal.Message);
        Assert.Equal(next.Id, (await CaResolverService.FindAddressedCaInAnyStateAsync(db, "b-next"))!.Id);

        // A second default, enabled, is chosen before the disabled one.
        db.CertificateAuthorities.Single(c => c.Id == next.Id).IsDefault = true;
        db.SaveChanges();
        Assert.Equal(next.Id, (await CaResolverService.FindAddressedCaInAnyStateAsync(db, null))!.Id);
    }

    [Fact]
    public async Task The_protocol_resolver_finds_no_ca_in_a_disabled_space_and_does_not_fall_back_to_another()
    {
        using var db = InMemoryDbContextFactory.Create();
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Branch", Slug = "branch", IsEnabled = false };
        db.Spaces.Add(space);
        db.SaveChanges();
        var (branch, _) = SeedCa(db, "branch-ca", space: space.Id);
        db.CertificateAuthorities.Single(c => c.Id == branch.Id).IsDefault = true;
        var (other, _) = SeedCa(db, "other-ca");
        db.SaveChanges();

        Assert.Null(await CaResolverService.FindAddressedCaAsync(db, "branch-ca"));
        Assert.Null(await CaResolverService.FindAddressedCaAsync(db, null));
        Assert.Equal(other.Id, (await CaResolverService.FindAddressedCaAsync(db, "other-ca"))!.Id);

        db.Spaces.Single(s => s.Id == space.Id).IsEnabled = true;
        db.SaveChanges();
        Assert.Equal(branch.Id, (await CaResolverService.FindAddressedCaAsync(db, null))!.Id);
    }

    [Fact]
    public async Task A_withdrawn_ca_certificate_is_refused_at_every_address_that_names_it()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, _) = SeedCa(db, "root", crlEnabled: null);
        var link = SeedHistory(db, ca, "root-link", withdrawn: true, kind: CaCertificateEntity.KindLinkOldWithNew);

        Assert.IsType<NotFoundResult>(await CallAsync("PublicCaCertController", "GetCaCert", db, link.SerialNumber));
        Assert.IsType<NotFoundResult>(await CallAsync("PublicShortUrlController", "GetCaCert", db, link.SerialNumber));
        foreach (var (address, result) in await EveryCrlAddressAsync(db, link, label: null))
            Assert.True(result is NotFoundResult, $"{address} answered {result.GetType().Name}");
    }

    [Fact]
    public async Task A_ca_certificate_in_service_is_served_at_both_ca_addresses()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, cert) = SeedCa(db, "root", crlEnabled: null);
        var link = SeedHistory(db, ca, "root-link", withdrawn: false, kind: CaCertificateEntity.KindLinkOldWithNew);

        foreach (var serial in new[] { cert.SerialNumber, link.SerialNumber })
        {
            Assert.IsType<FileContentResult>(await CallAsync("PublicCaCertController", "GetCaCert", db, serial));
            Assert.IsType<FileContentResult>(await CallAsync("PublicShortUrlController", "GetCaCert", db, serial));
        }
        Assert.IsType<FileContentResult>(await CallAsync("PublicShortUrlController", "GetCaCert", db, "root"));
    }

    [Fact]
    public async Task Both_ocsp_addresses_give_the_same_answer_and_caching()
    {
        using var db = InMemoryDbContextFactory.Create();
        var encoded = Convert.ToBase64String([0x30, 0x00]);

        foreach (var (controller, action) in new[] { ("OcspController", "Get"), ("PublicShortUrlController", "OcspGet") })
        {
            var (instance, type) = Controller(controller, db);
            var method = type.GetMethod(action)!;
            var result = await (Task<IActionResult>)method.Invoke(instance, [encoded, null])!;

            var file = Assert.IsType<FileContentResult>(result);
            Assert.Equal("application/ocsp-response", file.ContentType);
            Assert.Equal("public, max-age=300", instance.HttpContext.Response.Headers.CacheControl.ToString());

            var malformed = await (Task<IActionResult>)method.Invoke(instance, ["%%%not-base64%%%", null])!;
            Assert.IsType<BadRequestResult>(malformed);
        }
    }

    [Theory]
    [InlineData("CRL")]
    [InlineData("CA")]
    [InlineData("OCSP")]
    public void The_short_form_has_the_long_forms_default_request_limit(string protocol)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Middleware.ProtocolRateLimitMiddleware");
        var defaults = (System.Collections.IDictionary)type.GetField("DefaultLimits", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;

        Assert.Equal(defaults[protocol], defaults[protocol + "_SHORT"]);
    }

    /// <summary>Operator rows, as the rate-limit policy service returns them.</summary>
    private sealed class Rows(Dictionary<string, (int, int)> rows) : IProtocolRateLimitService
    {
        public Task<IReadOnlyDictionary<string, (int MaxRequests, int WindowMinutes)>> GetAllAsync()
            => Task.FromResult<IReadOnlyDictionary<string, (int MaxRequests, int WindowMinutes)>>(rows);
        public void InvalidateCache() { }
    }

    /// <summary>The limit and window in effect for each address prefix under <paramref name="rows"/>.</summary>
    private static async Task<Dictionary<string, (int Max, TimeSpan Window)>> EffectiveLimitsAsync(Dictionary<string, (int, int)> rows)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Middleware.ProtocolRateLimitMiddleware");
        var build = type.GetMethod("BuildProtocolLimitsAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
        var task = (Task)build.Invoke(null, [new Rows(rows)])!;
        await task;
        var map = (System.Collections.IDictionary)task.GetType().GetProperty("Result")!.GetValue(task)!;
        var result = new Dictionary<string, (int, TimeSpan)>();
        foreach (System.Collections.DictionaryEntry e in map)
        {
            var value = (System.Runtime.CompilerServices.ITuple)e.Value!;
            result[(string)e.Key] = ((int)value[1]!, (TimeSpan)value[2]!);
        }
        return result;
    }

    [Fact]
    public async Task An_operator_ocsp_row_also_limits_the_short_ocsp_address()
    {
        var limits = await EffectiveLimitsAsync(new() { ["OCSP"] = (250, 2) });

        Assert.Equal((250, TimeSpan.FromMinutes(2)), limits["/api/v1/public/ocsp"]);
        Assert.Equal((250, TimeSpan.FromMinutes(2)), limits["/ocsp"]);
    }

    [Fact]
    public async Task A_short_addresss_own_row_wins_and_neither_row_means_the_default()
    {
        var limits = await EffectiveLimitsAsync(new() { ["ocsp"] = (250, 1), ["OCSP_SHORT"] = (40, 1), ["EST"] = (7, 3) });

        Assert.Equal((40, TimeSpan.FromMinutes(1)), limits["/ocsp"]);
        Assert.Equal((7, TimeSpan.FromMinutes(3)), limits["/est/"]);
        Assert.Equal((7, TimeSpan.FromMinutes(3)), limits["/.well-known/est/"]);
        Assert.Equal((60, TimeSpan.FromMinutes(1)), limits["/crl/"]);
    }
}
