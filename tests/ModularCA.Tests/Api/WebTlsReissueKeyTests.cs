using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The Web TLS certificate is the console's own server certificate, so
/// <c>POST /api/v1/admin/webtls/reissue</c> issues it with an RSA or ECDSA key only. No browser
/// accepts a post-quantum server certificate: a reissue with one that succeeded would lock every
/// administrator out.
/// <para>
/// Before this rule, measured through the same controller on Windows: the form's picks (the bare
/// family name with the variant as a number, <c>ML-DSA</c> with 65) were refused with a 400 by
/// the signing profile, which lists parameter sets and not families; a request that named a
/// parameter set was not. <c>ML-DSA-44</c>, <c>ML-DSA-65</c> and <c>ML-DSA-87</c> were issued
/// and put in service. <c>SLH-DSA-SHA2-128F</c>, <c>Ed25519</c> and <c>Ed448</c> were issued and
/// written to <c>api-tls.pfx</c> with a new password, and then failed to load, which left the old
/// certificate in memory and a file on disk that the next start could not open.
/// </para>
/// </summary>
public sealed class WebTlsReissueKeyTests
{
    [Theory]
    // What the console form used to send: the family name, with the variant as the size.
    [InlineData("ML-DSA", 44)]
    [InlineData("ML-DSA", 65)]
    [InlineData("ML-DSA", 87)]
    [InlineData("SLH-DSA", 128)]
    [InlineData("SLH-DSA", 192)]
    [InlineData("SLH-DSA", 256)]
    // What the API took: a parameter set by name.
    [InlineData("ML-DSA-44", 0)]
    [InlineData("ML-DSA-65", 0)]
    [InlineData("ml-dsa-87", 0)]
    [InlineData("SLH-DSA-SHA2-128F", 0)]
    [InlineData("SLH-DSA-SHA2-256S", 0)]
    [InlineData("SLH-DSA-SHAKE-192F", 0)]
    [InlineData("Dilithium", 0)]
    [InlineData("SphincsPlus", 0)]
    public async Task A_post_quantum_key_is_refused_with_400_and_nothing_changes(string algorithm, int size)
    {
        using var w = await WebTlsWorld.CreateAsync();
        var before = Snapshot(w);

        var (status, body) = await w.ReissueWithKeyAsync(algorithm, size);

        Assert.Equal(400, status);
        var error = body.GetProperty("error").GetString()!;
        Assert.Contains($"'{algorithm}'", error);
        Assert.Contains("no browser accepts a post-quantum one", error);
        Assert.Contains("lock every administrator out", error);
        Assert.Contains("Allowed: " + WebTlsKeyPolicy.AllowedText, error);
        Assert.Equal(before, Snapshot(w));
    }

    [Theory]
    [InlineData("Ed25519", 0)]
    [InlineData("Ed448", 0)]
    [InlineData("RSA", 1024)]
    [InlineData("RSA", 2047)]
    [InlineData("ECDSA", 224)]
    [InlineData("NoSuchAlgorithm", 256)]
    public async Task Any_other_key_that_is_not_rsa_or_ecdsa_in_an_offered_size_is_refused_with_400(string algorithm, int size)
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

    /// <summary>The sizes the form offers, and nothing else, pass the rule the three issuing paths share.</summary>
    [Fact]
    public void The_rule_allows_rsa_and_ecdsa_in_the_sizes_the_form_offers()
    {
        foreach (var size in new[] { 2048, 3072, 4096, 7680, 8192 })
            Assert.True(WebTlsKeyPolicy.IsAllowed("RSA", size));
        foreach (var size in new[] { 256, 384, 521 })
            Assert.True(WebTlsKeyPolicy.IsAllowed("ECDSA", size));
        Assert.True(WebTlsKeyPolicy.IsAllowed(" ecdsa ", 256));

        Assert.False(WebTlsKeyPolicy.IsAllowed("RSA", 256));
        Assert.False(WebTlsKeyPolicy.IsAllowed("ECDSA", 2048));
        Assert.False(WebTlsKeyPolicy.IsAllowed(null, 256));
        Assert.False(WebTlsKeyPolicy.IsAllowed("", 256));
        foreach (var name in new[] { "ML-DSA", "ML-DSA-65", "SLH-DSA", "SLH-DSA-SHA2-128F", "SLH-DSA-SHAKE-256S", "Dilithium", "SphincsPlus" })
        {
            Assert.True(WebTlsKeyPolicy.IsPostQuantum(name), name);
            Assert.False(WebTlsKeyPolicy.IsAllowed(name, 0), name);
            Assert.False(WebTlsKeyPolicy.IsAllowed(name, 65), name);
        }
        foreach (var name in new[] { "RSA", "ECDSA", "Ed25519", "Ed448", null })
            Assert.False(WebTlsKeyPolicy.IsPostQuantum(name));
    }

    /// <summary>The console form offers RSA and ECDSA alone, with the sizes the rule allows.</summary>
    [Fact]
    public void The_console_form_offers_rsa_and_ecdsa_only()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        var source = File.ReadAllText(Path.Combine(dir!.FullName, "modularca.adminui", "src", "pages", "WebTlsManagement.tsx"));

        var options = System.Text.RegularExpressions.Regex.Matches(source, "<option value=\"([^\"]*)\"").Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(["ECDSA", "RSA", "2048", "3072", "4096", "7680", "8192", "256", "384", "521", ""], options);
        Assert.DoesNotContain("ML-DSA", source);
        Assert.DoesNotContain("SLH-DSA", source);
    }

    /// <summary>Everything a refused reissue must leave as it was: the files, the password, the certificate in service and the rows.</summary>
    private static string Snapshot(WebTlsWorld w) => string.Join("|",
        string.Join(",", w.ConfigFiles()),
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(w.PfxPath))),
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(w.ConfigYamlPath))),
        w.Config.Https.CertificatePassword,
        w.ServingSerial,
        w.World.Db.Certificates.Count(),
        w.World.Db.CertificateRequests.Count(),
        w.World.Db.Certificates.Count(c => c.Revoked));
}
