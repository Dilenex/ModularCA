using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.PostQuantum;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// <see cref="WebTlsCertificateFile"/>, the one routine the reissue endpoint, the scheduled
/// renewal and the provisioning at start write <c>api-tls.pfx</c> through: the new certificate
/// is built and loaded in memory and checked before anything is written, the file is replaced by
/// a rename, and a failure at any step leaves the file, the configuration and the certificate in
/// service as they were. Every file is under a temporary directory of the test's own.
/// </summary>
public sealed class WebTlsCertificateFileTests : IDisposable
{
    private readonly string _base = Directory.CreateTempSubdirectory("modularca-webtls-file-").FullName;
    private readonly ApiCertificateProvider _provider = new();
    private static int _serial = 100;

    private string ConfigDirectory => Path.Combine(_base, "config");
    private string PfxPath => WebTlsCertificateFile.PathUnder(_base);
    private string ConfigYamlPath => Path.Combine(ConfigDirectory, "config.yaml");

    public WebTlsCertificateFileTests() => Directory.CreateDirectory(ConfigDirectory);

    public void Dispose()
    {
        try { Directory.Delete(_base, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* a temporary directory; left to the system */ }
    }

    // ── Certificates ────────────────────────────────────────────────────────────────────────

    private sealed record Issued(BcCertificate Certificate, AsymmetricCipherKeyPair Keys);

    private static Issued Make(string name, Issued? issuer, bool ca, string algorithm = "ECDSA", int size = 256)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size);
        var signingKeys = issuer?.Keys ?? keys;
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(Interlocked.Increment(ref _serial)));
        generator.SetSubjectDN(new X509Name($"CN={name}"));
        generator.SetIssuerDN(issuer?.Certificate.SubjectDN ?? new X509Name($"CN={name}"));
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
        generator.SetPublicKey(keys.Public);
        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(ca));
        generator.AddExtension(X509Extensions.KeyUsage, true,
            new KeyUsage(ca ? KeyUsage.KeyCertSign | KeyUsage.CrlSign : KeyUsage.DigitalSignature));
        var signature = KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(signingKeys.Public);
        return new Issued(generator.Generate(new Asn1SignatureFactory(signature, signingKeys.Private)), keys);
    }

    // Unique per run: a context made for a certificate under an intermediate puts the
    // intermediate in a Windows CA store, and a name seen before could match a leftover there.
    private static readonly string RunTag = Guid.NewGuid().ToString("N")[..8];
    private static readonly Issued Root = Make($"File Test Root {RunTag}", null, ca: true);
    private static readonly Issued Intermediate = Make($"File Test Issuing {RunTag}", Root, ca: true);

    /// <summary>Removes from the Windows CA stores what a test's context put there for <see cref="Root"/> and <see cref="Intermediate"/>.</summary>
    private static WindowsCaStoreGuard StoreGuard(params Issued[] more)
    {
        var own = new[] { Root, Intermediate }.Concat(more).Select(i => X509CertificateLoader.LoadCertificate(i.Certificate.GetEncoded())).ToList();
        try
        {
            return new WindowsCaStoreGuard(own);
        }
        finally
        {
            own.ForEach(c => c.Dispose());
        }
    }

    /// <summary>The certificate of <paramref name="issued"/>, without its key, as the platform loads it.</summary>
    private static X509Certificate2 Net(Issued issued) => X509CertificateLoader.LoadCertificate(issued.Certificate.GetEncoded());

    /// <summary>The certificates' encodings in hex, sorted: what a PKCS#12 file holds, in no particular order.</summary>
    private static IEnumerable<string> Hex(params BcCertificate[] certificates) => certificates.Select(c => Convert.ToHexString(c.GetEncoded())).Order();

    /// <summary>The thumbprints of <paramref name="certificates"/>, in their order.</summary>
    private static List<string> Thumbprints(IEnumerable<X509Certificate2> certificates) => certificates.Select(c => c.Thumbprint).ToList();

    private static WebTlsCertificateReplacement Prepared(string password, Issued? issuer = null, string algorithm = "ECDSA", int size = 256)
    {
        issuer ??= Root;
        var leaf = Make("console.test", issuer, ca: false, algorithm, size);
        return WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private, [issuer.Certificate], password);
    }

    /// <summary>An installed certificate file under <paramref name="password"/>, and the settings that record it.</summary>
    private (HttpsConfig Https, byte[] Bytes) Installed(string password)
    {
        var first = Prepared(password);
        File.WriteAllBytes(PfxPath, first.Pfx);
        File.WriteAllText(ConfigYamlPath, "Https:\n  CertificatePassword: " + password + "\n");
        return (new HttpsConfig { Mode = "SelfIssued", CertificatePath = WebTlsCertificateFile.ConfiguredPath, CertificatePassword = password }, first.Pfx);
    }

    private List<string> Files() => Directory.GetFileSystemEntries(ConfigDirectory).Select(Path.GetFileName).Order(StringComparer.Ordinal).ToList()!;

    private Task ReplaceAsync(WebTlsCertificateReplacement replacement, HttpsConfig https, Action? writeConfigFile, bool mustBeSaved = true,
        Action<HttpsConfig>? alsoSet = null)
        => WebTlsCertificateFile.ReplaceAsync(_base, replacement, https, alsoSet, writeConfigFile, mustBeSaved, ConfigYamlPath,
            _provider, NullLogger.Instance);

    // ── Prepare: built, loaded and checked in memory ────────────────────────────────────────

    [Theory]
    [InlineData("ECDSA", 256)]
    [InlineData("ECDSA", 384)]
    [InlineData("RSA", 2048)]
    public void A_certificate_is_loaded_from_memory_with_its_key_and_nothing_is_written(string algorithm, int size)
    {
        var replacement = Prepared("pw", algorithm: algorithm, size: size);

        Assert.True(replacement.Certificate.HasPrivateKey);
        Assert.Equal("CN=console.test", replacement.Certificate.Subject);
        using var reopened = X509CertificateLoader.LoadPkcs12(replacement.Pfx, "pw", X509KeyStorageFlags.EphemeralKeySet);
        Assert.Equal(replacement.Certificate.Thumbprint, reopened.Thumbprint);
        Assert.Empty(Files());
    }

    [Fact]
    public void A_certificate_issued_by_an_intermediate_is_checked_against_the_root_above_it()
    {
        var leaf = Make("console.test", Intermediate, ca: false);
        using var guard = StoreGuard();

        var replacement = WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private, [Intermediate.Certificate, Root.Certificate], "pw");

        Assert.True(replacement.Certificate.HasPrivateKey);
        // The file carries the certificate and its issuing CA, as it always did.
        Assert.Equal(2, X509CertificateLoader.LoadPkcs12Collection(replacement.Pfx, "pw", X509KeyStorageFlags.EphemeralKeySet).Count);
    }

    // ── What is presented: the intermediates, never the root ────────────────────────────────

    /// <summary>A certificate a root issued: the file holds it and the root, as it always did, and it gets no context of its own.</summary>
    [Fact]
    public void Under_a_root_the_file_holds_the_root_and_the_certificate_is_presented_as_before()
    {
        var leaf = Make("console.test", Root, ca: false);

        var replacement = WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private, [Root.Certificate], "pw");

        var entries = X509CertificateLoader.LoadPkcs12Collection(replacement.Pfx, "pw", X509KeyStorageFlags.EphemeralKeySet);
        Assert.Equal(Hex(leaf.Certificate, Root.Certificate), entries.Select(c => Convert.ToHexString(c.RawData)).Order());
        Assert.Null(replacement.ServerContext);
    }

    /// <summary>A certificate an intermediate issued: the file and the context hold the intermediate, and neither holds the root.</summary>
    [Fact]
    public void Under_an_intermediate_the_file_and_the_context_hold_the_intermediate_and_not_the_root()
    {
        var leaf = Make("console.test", Intermediate, ca: false);
        using var guard = StoreGuard();

        var replacement = WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private, [Intermediate.Certificate, Root.Certificate], "pw");

        var entries = X509CertificateLoader.LoadPkcs12Collection(replacement.Pfx, "pw", X509KeyStorageFlags.EphemeralKeySet);
        Assert.Equal(Hex(leaf.Certificate, Intermediate.Certificate), entries.Select(c => Convert.ToHexString(c.RawData)).Order());
        Assert.NotNull(replacement.ServerContext);
        Assert.Equal(Intermediate.Certificate.GetEncoded(), Assert.Single(replacement.ServerContext.IntermediateCertificates).RawData);
    }

    /// <summary>Under two intermediates the file holds both, the lower first, and no root; with no issuer, the certificate alone.</summary>
    [Fact]
    public void The_file_holds_every_intermediate_of_a_longer_chain_and_no_root()
    {
        var lower = Make($"File Test Lower Issuing {RunTag}", Intermediate, ca: true);
        var leaf = Make("console.test", lower, ca: false);

        var entries = WebTlsCertificateFile.FileEntries(leaf.Certificate, [lower.Certificate, Intermediate.Certificate, Root.Certificate]);

        Assert.Equal(new[] { leaf.Certificate, lower.Certificate, Intermediate.Certificate }, entries);
        Assert.Equal(new[] { leaf.Certificate }, WebTlsCertificateFile.FileEntries(leaf.Certificate, []));
    }

    /// <summary>The issuer objects are disposed right after the call, as callers do; the context still holds the intermediate and presents it.</summary>
    [Fact]
    public void The_context_keeps_none_of_the_issuer_objects_it_was_given()
    {
        var leaf = Make("console.test", Intermediate, ca: false);
        using var guard = StoreGuard();
        using var server = X509CertificateLoader.LoadPkcs12(
            Pkcs12Codec.Write("api-tls", leaf.Keys.Private, [leaf.Certificate], "pw"), "pw");
        var issuers = new[] { Net(Intermediate), Net(Root) };

        var context = WebTlsCertificateFile.ServerContextFor(server, issuers, out var failure);
        foreach (var issuer in issuers)
            issuer.Dispose();

        Assert.Null(failure);
        Assert.NotNull(context);
        Assert.Equal(Intermediate.Certificate.GetEncoded(), Assert.Single(context.IntermediateCertificates).RawData);
        Assert.Null(WebTlsCertificateFile.LoopbackHandshakeFailure(context));
    }

    /// <summary>
    /// The start loads the file <see cref="WebTlsCertificateFile.Prepare"/> wrote and gets the same
    /// context the replacement went into service with: the intermediate under an intermediate, and
    /// no context under a root.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_file_written_by_prepare_gives_the_same_context_at_start(bool underIntermediate)
    {
        var issuer = underIntermediate ? Intermediate : Root;
        var leaf = Make("console.test", issuer, ca: false);
        using var guard = StoreGuard();
        var replacement = WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private,
            underIntermediate ? [Intermediate.Certificate, Root.Certificate] : [Root.Certificate], "pw");
        File.WriteAllBytes(PfxPath, replacement.Pfx);

        // As the start loads it (StartModularCA).
        using var loaded = X509CertificateLoader.LoadPkcs12FromFile(PfxPath, "pw", X509KeyStorageFlags.EphemeralKeySet);
        var atStart = WebTlsCertificateFile.ServerContextForFile(loaded, PfxPath, "pw", out var failure);

        Assert.Null(failure);
        Assert.Equal(replacement.ServerContext == null, atStart == null);
        if (atStart != null)
            Assert.Equal(Thumbprints(replacement.ServerContext!.IntermediateCertificates), Thumbprints(atStart.IntermediateCertificates));
        Assert.Equal(underIntermediate, atStart != null);
    }

    [Fact]
    public void A_key_that_is_not_the_certificate_s_is_refused_before_anything_is_written()
    {
        var leaf = Make("console.test", Root, ca: false);
        var another = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", 256);

        var refused = Assert.Throws<WebTlsCertificateFileException>(
            () => WebTlsCertificateFile.Prepare(leaf.Certificate, another.Private, [Root.Certificate], "pw"));

        Assert.Contains("nothing was written", refused.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Files());
    }

    [Fact]
    public void A_certificate_that_does_not_chain_to_its_issuing_ca_is_refused_before_anything_is_written()
    {
        var leaf = Make("console.test", Root, ca: false);
        var stranger = Make("Another Root", null, ca: true);

        var refused = Assert.Throws<WebTlsCertificateFileException>(
            () => WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private, [stranger.Certificate], "pw"));

        Assert.Contains("does not chain to its issuing CA", refused.Message);
        Assert.Empty(Files());
    }

    [Theory]
    [InlineData("Ed25519")]
    [InlineData("SLH-DSA-SHA2-128F")]
    public void A_key_the_server_cannot_load_is_refused_before_anything_is_written(string algorithm)
    {
        // What a reissue with these keys ran into after it had replaced the file. Whether such a
        // key loads depends on the platform's cryptography (on Windows neither does); where it
        // does not, that is found here, with nothing written.
        var leaf = Make("console.test", Root, ca: false, algorithm, 0);

        try
        {
            var loaded = WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private, [Root.Certificate], "pw");
            Assert.True(loaded.Certificate.HasPrivateKey);
            Assert.False(OperatingSystem.IsWindows(), $"{algorithm} was expected not to load on Windows");
        }
        catch (WebTlsCertificateFileException refused)
        {
            Assert.Contains("nothing was written", refused.Message, StringComparison.OrdinalIgnoreCase);
        }
        Assert.Empty(Files());
    }

    /// <summary>
    /// An ML-DSA console certificate under a classical root, as a reissue, a renewal or the first
    /// provisioning prepares it: it is put in service only with a context made for it and only
    /// after this server presented it in a test handshake over loopback
    /// (<see cref="WebTlsCertificateFile.ServerContextFor"/>). Where the platform cannot load the
    /// key or the test handshake fails, Prepare refuses with nothing written; on the Windows host
    /// this was written on, the key loaded and the test handshake failed.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void An_ml_dsa_certificate_is_prepared_only_where_this_server_can_present_it(string algorithm)
    {
        var leaf = Make("console.test", Root, ca: false, algorithm, 0);

        try
        {
            var prepared = WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private, [Root.Certificate], "pw");
            Assert.True(prepared.Certificate.HasPrivateKey);
            Assert.NotNull(prepared.ServerContext);
        }
        catch (WebTlsCertificateFileException refused)
        {
            Assert.Contains("nothing was written", refused.Message, StringComparison.OrdinalIgnoreCase);
            Assert.True(refused.Message.Contains("cannot present it", StringComparison.Ordinal)
                || refused.Message.Contains("do not load on this server", StringComparison.Ordinal), refused.Message);
        }
        Assert.Empty(Files());
    }

    /// <summary>
    /// An ML-DSA console certificate under an intermediate: where the test handshake fails with
    /// the intermediate, it is tried with the certificate alone, as before intermediates were
    /// sent, and refused only when that fails too (on the Windows host this was written on, both
    /// failed and the refusal is the one an ML-DSA certificate under a root gets).
    /// </summary>
    [Fact]
    public void An_ml_dsa_certificate_under_an_intermediate_is_refused_only_as_it_would_be_without_one()
    {
        var leaf = Make("console.test", Intermediate, ca: false, "ML-DSA-65", 0);
        using var guard = StoreGuard();

        try
        {
            var prepared = WebTlsCertificateFile.Prepare(leaf.Certificate, leaf.Keys.Private, [Intermediate.Certificate, Root.Certificate], "pw");
            Assert.NotNull(prepared.ServerContext);
            Assert.DoesNotContain(prepared.ServerContext.IntermediateCertificates, c => c.RawData.AsSpan().SequenceEqual(Root.Certificate.GetEncoded()));
        }
        catch (WebTlsCertificateFileException refused)
        {
            Assert.True(refused.Message.Contains("cannot present it: a test handshake over loopback failed", StringComparison.Ordinal)
                || refused.Message.Contains("do not load on this server", StringComparison.Ordinal), refused.Message);
        }
        Assert.Empty(Files());
    }

    // ── The password ────────────────────────────────────────────────────────────────────────

    [Fact]
    public void The_password_is_kept_when_the_file_in_place_opens_with_it()
    {
        var (https, _) = Installed("kept");

        Assert.Equal("kept", WebTlsCertificateFile.PasswordFor(https, _base));
    }

    [Fact]
    public void A_new_password_is_made_when_there_is_no_file_or_it_is_not_this_password_s_or_not_this_path()
    {
        var none = new HttpsConfig { CertificatePath = WebTlsCertificateFile.ConfiguredPath, CertificatePassword = "kept" };
        Assert.NotEqual("kept", WebTlsCertificateFile.PasswordFor(none, _base));

        var (https, _) = Installed("kept");
        https.CertificatePassword = "stale";
        var made = WebTlsCertificateFile.PasswordFor(https, _base);
        Assert.NotEqual("stale", made);
        Assert.NotEqual(made, WebTlsCertificateFile.PasswordFor(https, _base));
        Assert.True(Convert.FromBase64String(made).Length >= 32);

        https.CertificatePassword = "kept";
        https.CertificatePath = "config/own.pfx";
        Assert.NotEqual("kept", WebTlsCertificateFile.PasswordFor(https, _base));
        https.CertificatePath = WebTlsCertificateFile.ConfiguredPath;
        https.CertificatePassword = "";
        Assert.NotEqual("", WebTlsCertificateFile.PasswordFor(https, _base));
    }

    // ── Replace: one rename, and nothing changed on failure ─────────────────────────────────

    [Fact]
    public async Task With_the_password_kept_only_the_certificate_file_changes_and_the_earlier_one_is_the_backup()
    {
        var (https, earlier) = Installed("kept");
        var configBefore = File.ReadAllBytes(ConfigYamlPath);
        var saves = 0;
        var replacement = Prepared(WebTlsCertificateFile.PasswordFor(https, _base));

        await ReplaceAsync(replacement, https, () => saves++);

        Assert.Equal(0, saves);
        Assert.Equal(replacement.Pfx, File.ReadAllBytes(PfxPath));
        Assert.Equal(earlier, File.ReadAllBytes(PfxPath + ".bak"));
        Assert.Equal(configBefore, File.ReadAllBytes(ConfigYamlPath));
        Assert.Equal(["api-tls.pfx", "api-tls.pfx.bak", "config.yaml"], Files());
        Assert.Same(replacement.Certificate, _provider.GetCertificate());
        Assert.Equal("kept", https.CertificatePassword);
    }

    [Fact]
    public async Task A_new_password_is_saved_once_with_the_path_and_whatever_else_the_caller_records()
    {
        var https = new HttpsConfig { Mode = "Pending", PendingSubjectDn = "CN=console.test", PendingKeyAlgorithm = "RSA" };
        var saves = 0;
        var replacement = Prepared(WebTlsCertificateFile.PasswordFor(https, _base));

        await ReplaceAsync(replacement, https, () => saves++, alsoSet: h => { h.Mode = "SelfIssued"; h.PendingSubjectDn = null; h.PendingKeyAlgorithm = null; });

        Assert.Equal(1, saves);
        Assert.Equal(replacement.Password, https.CertificatePassword);
        Assert.Equal(WebTlsCertificateFile.ConfiguredPath, https.CertificatePath);
        Assert.Equal("SelfIssued", https.Mode);
        Assert.Null(https.PendingSubjectDn);
        Assert.Equal(replacement.Pfx, File.ReadAllBytes(PfxPath));
        Assert.Equal(["api-tls.pfx"], Files());
        Assert.Same(replacement.Certificate, _provider.GetCertificate());
    }

    [Fact]
    public async Task A_password_that_cannot_be_saved_puts_the_earlier_file_back_and_changes_nothing()
    {
        var (https, earlier) = Installed("kept");
        https.CertificatePassword = "stale";
        var configBefore = File.ReadAllBytes(ConfigYamlPath);
        var replacement = Prepared(WebTlsCertificateFile.PasswordFor(https, _base));

        var refused = await Assert.ThrowsAsync<WebTlsCertificateFileException>(() => ReplaceAsync(replacement, https, () =>
        {
            // A save that failed part-way: config.yaml is rewritten in place.
            File.WriteAllText(ConfigYamlPath, "Https:\n  Cert");
            throw new IOException("disk full");
        }));

        Assert.Contains("could not be saved to config.yaml", refused.Message);
        Assert.Equal(earlier, File.ReadAllBytes(PfxPath));
        Assert.Equal(configBefore, File.ReadAllBytes(ConfigYamlPath));
        Assert.Equal(["api-tls.pfx", "config.yaml"], Files());
        Assert.Equal("stale", https.CertificatePassword);
        Assert.Null(_provider.GetCertificate());
    }

    [Fact]
    public async Task A_failure_that_is_not_a_file_s_is_thrown_as_it_is_with_the_earlier_file_back()
    {
        var (https, earlier) = Installed("kept");
        https.CertificatePassword = "stale";
        var replacement = Prepared(WebTlsCertificateFile.PasswordFor(https, _base));

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(
            () => ReplaceAsync(replacement, https, () => throw new InvalidOperationException("no settings services")));

        Assert.Equal("no settings services", thrown.Message);
        Assert.Equal(earlier, File.ReadAllBytes(PfxPath));
        Assert.Equal("stale", https.CertificatePassword);
        Assert.Null(_provider.GetCertificate());
    }

    [Fact]
    public async Task With_no_earlier_file_a_failed_save_leaves_no_file()
    {
        var https = new HttpsConfig { Mode = "Pending" };
        var replacement = Prepared(WebTlsCertificateFile.PasswordFor(https, _base));

        await Assert.ThrowsAsync<WebTlsCertificateFileException>(
            () => ReplaceAsync(replacement, https, () => throw new UnauthorizedAccessException("read-only")));

        Assert.Empty(Files());
        Assert.Equal("Pending", https.Mode);
        Assert.Equal(string.Empty, https.CertificatePassword);
        Assert.Null(_provider.GetCertificate());
    }

    [Fact]
    public async Task Where_the_save_may_fail_the_certificate_still_goes_into_service()
    {
        // The provisioning at start: a config.yaml that cannot be written is a warning.
        var https = new HttpsConfig { Mode = "Pending" };
        var replacement = Prepared(WebTlsCertificateFile.PasswordFor(https, _base));

        await ReplaceAsync(replacement, https, () => throw new UnauthorizedAccessException("read-only"), mustBeSaved: false,
            alsoSet: h => h.Mode = "SelfIssued");

        Assert.Equal(replacement.Pfx, File.ReadAllBytes(PfxPath));
        Assert.Same(replacement.Certificate, _provider.GetCertificate());
        Assert.Equal("SelfIssued", https.Mode);
        Assert.Equal(replacement.Password, https.CertificatePassword);
    }

    [Fact]
    public async Task A_certificate_file_that_cannot_be_written_changes_nothing()
    {
        var (https, earlier) = Installed("kept");
        // The temporary file's name is taken by a folder, so it cannot be created.
        Directory.CreateDirectory(PfxPath + ".new");
        var saves = 0;
        var replacement = Prepared(WebTlsCertificateFile.PasswordFor(https, _base));

        var refused = await Assert.ThrowsAsync<WebTlsCertificateFileException>(() => ReplaceAsync(replacement, https, () => saves++));

        Assert.Contains("could not be written", refused.Message);
        Assert.Equal(earlier, File.ReadAllBytes(PfxPath));
        Assert.Equal(0, saves);
        Assert.Equal(["api-tls.pfx", "api-tls.pfx.new", "config.yaml"], Files());
        Assert.Null(_provider.GetCertificate());
    }

    [Fact]
    public async Task With_no_way_to_save_the_configuration_it_is_left_alone()
    {
        // The scheduled renewal: it writes under the configured password and saves nothing.
        var (https, _) = Installed("kept");
        var replacement = Prepared("kept");

        await ReplaceAsync(replacement, https, writeConfigFile: null);

        Assert.Equal(replacement.Pfx, File.ReadAllBytes(PfxPath));
        Assert.Equal("kept", https.CertificatePassword);
        Assert.Same(replacement.Certificate, _provider.GetCertificate());
    }

    [Fact]
    public async Task Three_earlier_files_are_kept_and_the_oldest_is_dropped()
    {
        var (https, first) = Installed("kept");
        var written = new List<byte[]> { first };
        for (var i = 0; i < 4; i++)
        {
            var replacement = Prepared("kept");
            await ReplaceAsync(replacement, https, writeConfigFile: null);
            written.Add(replacement.Pfx);
        }

        Assert.Equal(written[4], File.ReadAllBytes(PfxPath));
        Assert.Equal(written[3], File.ReadAllBytes(PfxPath + ".bak"));
        Assert.Equal(written[2], File.ReadAllBytes(PfxPath + ".bak.1"));
        Assert.Equal(written[1], File.ReadAllBytes(PfxPath + ".bak.2"));
        Assert.Equal(["api-tls.pfx", "api-tls.pfx.bak", "api-tls.pfx.bak.1", "api-tls.pfx.bak.2", "config.yaml"], Files());
    }
}
