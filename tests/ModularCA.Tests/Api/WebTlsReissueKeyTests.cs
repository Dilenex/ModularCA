using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.Api;

/// <summary>
/// The Web TLS certificate is the console's own server certificate, so
/// <c>POST /api/v1/admin/webtls/reissue</c> issues it with an RSA, ECDSA or ML-DSA key only.
/// ML-DSA was added after a field report of December 2026: Edge on Windows 11 opened a console
/// whose certificate had an ML-DSA-65 key, and Firefox did not. SLH-DSA and Composite ML-DSA have
/// not been tested in any browser and are refused, as are Ed25519 and Ed448.
/// <para>
/// Before the rule of 0.4.6, measured through the same controller on Windows: the form's picks
/// (the bare family name with the variant as a number, <c>ML-DSA</c> with 65) were refused with a
/// 400 by the signing profile, which lists parameter sets and not families; a request that named
/// a parameter set was not. <c>ML-DSA-44</c>, <c>ML-DSA-65</c> and <c>ML-DSA-87</c> were issued
/// and put in service. <c>SLH-DSA-SHA2-128F</c>, <c>Ed25519</c> and <c>Ed448</c> were issued and
/// written to <c>api-tls.pfx</c> with a new password, and then failed to load, which left the old
/// certificate in memory and a file on disk that the next start could not open.
/// </para>
/// </summary>
public sealed class WebTlsReissueKeyTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData("SLH-DSA", 128)]
    [InlineData("SLH-DSA", 192)]
    [InlineData("SLH-DSA", 256)]
    [InlineData("SLH-DSA-SHA2-128F", 0)]
    [InlineData("SLH-DSA-SHA2-256S", 0)]
    [InlineData("SLH-DSA-SHAKE-192F", 0)]
    [InlineData("SphincsPlus", 0)]
    public async Task An_slh_dsa_key_is_refused_with_400_as_untested_in_any_browser_and_nothing_changes(string algorithm, int size)
    {
        using var w = await WebTlsWorld.CreateAsync();
        var before = Snapshot(w);

        var (status, body) = await w.ReissueWithKeyAsync(algorithm, size);

        Assert.Equal(400, status);
        var error = body.GetProperty("error").GetString()!;
        Assert.Contains($"'{algorithm}'", error);
        Assert.Contains("an SLH-DSA server certificate has not been tested in any browser", error);
        Assert.Contains("could lock every administrator out", error);
        Assert.Contains("Allowed: " + WebTlsKeyPolicy.AllowedText, error);
        Assert.DoesNotContain("no browser", error);
        Assert.Equal(before, Snapshot(w));
    }

    [Theory]
    [InlineData("MLDSA65-ECDSA-P384-SHA512")]
    [InlineData("MLDSA87-ECDSA-P384-SHA512")]
    [InlineData("MLDSA65-Ed25519-SHA512")]
    public async Task A_composite_key_is_refused_with_400_as_experimental_and_untested_and_nothing_changes(string algorithm)
    {
        using var w = await WebTlsWorld.CreateAsync();
        var before = Snapshot(w);

        var (status, body) = await w.ReissueWithKeyAsync(algorithm, 0);

        Assert.Equal(400, status);
        var error = body.GetProperty("error").GetString()!;
        Assert.Contains("Composite ML-DSA is experimental and has not been tested in any browser", error);
        Assert.Contains("Allowed: " + WebTlsKeyPolicy.AllowedText, error);
        Assert.Equal(before, Snapshot(w));
    }

    [Theory]
    [InlineData("ML-DSA", 44)]
    [InlineData("ML-DSA", 87)]
    [InlineData("Dilithium", 44)]
    public async Task An_ml_dsa_family_name_with_another_level_is_refused_with_400_and_asked_for_the_parameter_set(string algorithm, int size)
    {
        using var w = await WebTlsWorld.CreateAsync();
        var before = Snapshot(w);

        var (status, body) = await w.ReissueWithKeyAsync(algorithm, size);

        Assert.Equal(400, status);
        Assert.Contains("name it as ML-DSA-44, ML-DSA-65 or ML-DSA-87", body.GetProperty("error").GetString());
        Assert.Equal(before, Snapshot(w));
    }

    [Theory]
    [InlineData("Ed25519", 0)]
    [InlineData("Ed448", 0)]
    [InlineData("RSA", 1024)]
    [InlineData("RSA", 2047)]
    [InlineData("ECDSA", 224)]
    [InlineData("NoSuchAlgorithm", 256)]
    [InlineData("ML-KEM-768", 0)]
    public async Task Any_other_key_that_is_not_rsa_ecdsa_or_ml_dsa_in_an_offered_size_is_refused_with_400(string algorithm, int size)
    {
        using var w = await WebTlsWorld.CreateAsync();
        var before = Snapshot(w);

        var (status, body) = await w.ReissueWithKeyAsync(algorithm, size);

        Assert.Equal(400, status);
        Assert.Contains("Allowed: " + WebTlsKeyPolicy.AllowedText, body.GetProperty("error").GetString());
        Assert.Equal(before, Snapshot(w));
    }

    [Theory]
    [InlineData("RSA", 2048, "RSA")]
    [InlineData("ECDSA", 256, "ECC")]
    [InlineData("ECDSA", 384, "ECC")]
    [InlineData("ECDSA", 521, "ECC")]
    public async Task An_rsa_or_ecdsa_key_is_issued_and_put_in_service(string algorithm, int size, string keyName)
    {
        using var w = await WebTlsWorld.CreateAsync();
        var previous = w.ServingSerial;

        var (status, body) = await w.ReissueWithKeyAsync(algorithm, size);

        Assert.Equal(200, status);
        Assert.NotEqual(previous, w.ServingSerial);
        Assert.Equal(body.GetProperty("newSerialNumber").GetString(), w.ServingSerial);
        var serving = w.Provider.GetCertificate()!;
        Assert.Equal(keyName, serving.PublicKey.Oid.FriendlyName);
        Assert.Equal(size, (serving.GetRSAPublicKey()?.KeySize ?? serving.GetECDsaPublicKey()?.KeySize));
        Assert.True(serving.HasPrivateKey);
    }

    /// <summary>
    /// An ML-DSA key is accepted: by parameter set (what the console form sends, with the level as
    /// the size), with no size, or by family name with 65. It is issued under its parameter set
    /// name, which the signing profile lists. Whether it goes into service is this server's TLS
    /// stack's to say: the certificate is presented once in a test handshake over loopback, and
    /// where that fails (as on the Windows host this was written on, where Schannel answered "do not
    /// possess a common algorithm") the answer is 500 and the certificate in service, its file and
    /// its password are as they were. The same 500 is given where the platform cannot load an
    /// ML-DSA private key at all (Linux with an OpenSSL older than 3.5). Where the handshake
    /// completes, the ML-DSA certificate is in service. Which branch ran is printed.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44", 44, "ML-DSA-44")]
    [InlineData("ML-DSA-65", 65, "ML-DSA-65")]
    [InlineData("ML-DSA-87", 87, "ML-DSA-87")]
    [InlineData("ML-DSA-65", 0, "ML-DSA-65")]
    [InlineData("ML-DSA", 65, "ML-DSA-65")]
    [InlineData("Dilithium", 0, "ML-DSA-65")]
    public async Task An_ml_dsa_key_is_accepted_and_put_in_service_only_where_this_server_can_present_it(string algorithm, int size, string parameterSet)
    {
        using var w = await WebTlsWorld.CreateAsync();
        var before = InService(w);

        var (status, body) = await w.ReissueWithKeyAsync(algorithm, size);

        var request = w.World.Db.CertificateRequests.OrderByDescending(r => r.SubmittedAt).First();
        Assert.Equal(parameterSet, request.KeyAlgorithm);
        if (status == 200)
        {
            output.WriteLine($"{algorithm} {size}: presented in the test handshake and put in service");
            Assert.Equal(body.GetProperty("newSerialNumber").GetString(), w.ServingSerial);
            Assert.True(WebTlsCertificateFile.HasPostQuantumKey(w.Provider.GetCertificate()!));
        }
        else
        {
            var error = body.GetProperty("error").GetString()!;
            output.WriteLine($"{algorithm} {size}: {status} {error}");
            Assert.Equal(500, status);
            Assert.True(error.Contains("this server's TLS stack cannot present it") || error.Contains("do not load on this server"), error);
            Assert.Contains("the current certificate stays in use", error);
            Assert.Equal(before, InService(w));
            Assert.Contains(w.Audit.Entries, e => e.Action == ModularCA.Shared.Enums.AuditActionType.CertificateReissued
                && System.Text.Json.JsonSerializer.Serialize(e.Details).Contains("\"HotReloaded\":false"));
        }
    }

    /// <summary>The rule: RSA and ECDSA in the sizes the form offers, and the three ML-DSA parameter sets; the classical part alone is what the PQC Only exemption admits.</summary>
    [Fact]
    public void The_rule_allows_rsa_and_ecdsa_in_the_sizes_the_form_offers_and_ml_dsa_by_parameter_set()
    {
        foreach (var size in new[] { 2048, 3072, 4096, 7680, 8192 })
            Assert.True(WebTlsKeyPolicy.IsAllowed("RSA", size) && WebTlsKeyPolicy.IsClassical("RSA", size));
        foreach (var size in new[] { 256, 384, 521 })
            Assert.True(WebTlsKeyPolicy.IsAllowed("ECDSA", size) && WebTlsKeyPolicy.IsClassical("ECDSA", size));
        Assert.True(WebTlsKeyPolicy.IsAllowed(" ecdsa ", 256));

        Assert.False(WebTlsKeyPolicy.IsAllowed("RSA", 256));
        Assert.False(WebTlsKeyPolicy.IsAllowed("ECDSA", 2048));
        Assert.False(WebTlsKeyPolicy.IsAllowed(null, 256));
        Assert.False(WebTlsKeyPolicy.IsAllowed("", 256));

        foreach (var (name, size, set) in new[] { ("ML-DSA-44", 0, "ML-DSA-44"), ("ml-dsa-65", 65, "ML-DSA-65"), ("ML-DSA-87", 256, "ML-DSA-87"), ("ML-DSA", 0, "ML-DSA-65"), ("ML-DSA", 65, "ML-DSA-65"), ("Dilithium", 0, "ML-DSA-65") })
        {
            Assert.Equal(set, WebTlsKeyPolicy.MlDsaParameterSet(name, size));
            Assert.True(WebTlsKeyPolicy.IsAllowed(name, size), name);
            Assert.False(WebTlsKeyPolicy.IsClassical(name, size), name);
            Assert.Null(WebTlsKeyPolicy.Refusal(name, size));
        }
        foreach (var (name, size) in new[] { ("ML-DSA", 44), ("ML-DSA", 87), ("SLH-DSA", 0), ("SLH-DSA-SHA2-128F", 0), ("SLH-DSA-SHAKE-256S", 0), ("SphincsPlus", 0),
                     ("MLDSA65-ECDSA-P384-SHA512", 0), ("Ed25519", 0), ("Ed448", 0), ("ML-KEM-768", 0) })
        {
            Assert.False(WebTlsKeyPolicy.IsAllowed(name, size), name);
            Assert.False(WebTlsKeyPolicy.IsClassical(name, size), name);
            Assert.NotNull(WebTlsKeyPolicy.Refusal(name, size));
        }
        foreach (var name in new[] { "ML-DSA", "ML-DSA-65", "SLH-DSA", "SLH-DSA-SHA2-128F", "Dilithium", "SphincsPlus" })
            Assert.True(WebTlsKeyPolicy.IsPostQuantum(name), name);
        foreach (var name in new[] { "RSA", "ECDSA", "Ed25519", "Ed448", null })
            Assert.False(WebTlsKeyPolicy.IsPostQuantum(name));
    }

    /// <summary>No refusal says that no browser accepts a post-quantum certificate: Edge was seen to open one.</summary>
    [Fact]
    public void No_refusal_claims_that_no_browser_accepts_a_post_quantum_certificate()
    {
        foreach (var name in new[] { "SLH-DSA-SHA2-128F", "MLDSA65-ECDSA-P384-SHA512", "ML-DSA", "Ed25519", "ML-KEM-768" })
            Assert.DoesNotContain("no browser", WebTlsKeyPolicy.Refusal(name, 44), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The console form offers RSA, ECDSA and ML-DSA, with the sizes and levels the rule allows, and warns before an ML-DSA reissue.</summary>
    [Fact]
    public void The_console_form_offers_rsa_ecdsa_and_ml_dsa_only()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        var source = File.ReadAllText(Path.Combine(dir!.FullName, "modularca.adminui", "src", "pages", "WebTlsManagement.tsx"));

        var options = System.Text.RegularExpressions.Regex.Matches(source, "<option value=\"([^\"]*)\"").Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(["ECDSA", "RSA", "ML-DSA", "2048", "3072", "4096", "7680", "8192", "44", "65", "87", "256", "384", "521", ""], options);
        Assert.DoesNotContain("value=\"SLH-DSA", source);
        Assert.DoesNotContain("value=\"Ed25519", source);
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Matches(source, @"\{ML_DSA_CONSOLE_KEY_WARNING\}").Count);
    }

    /// <summary>Everything a refused reissue must leave as it was: the files, the password, the certificate in service and the rows.</summary>
    private static string Snapshot(WebTlsWorld w) => string.Join("|",
        InService(w),
        w.World.Db.Certificates.Count(),
        w.World.Db.CertificateRequests.Count());

    /// <summary>What a reissue that was issued and then not put in service must leave as it was: the files, the password and the certificate in service.</summary>
    private static string InService(WebTlsWorld w) => string.Join("|",
        string.Join(",", w.ConfigFiles()),
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(w.PfxPath))),
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(w.ConfigYamlPath))),
        w.Config.Https.CertificatePassword,
        w.ServingSerial,
        w.World.Db.Certificates.Count(c => c.Revoked));
}
