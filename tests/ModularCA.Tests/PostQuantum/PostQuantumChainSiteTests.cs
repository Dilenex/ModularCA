using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Ingress;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Xunit;
using Xunit.Abstractions;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Each place of the product that validates a certificate chain, driven as the product drives
/// it, with a classical (ECDSA P-256) certificate under an <c>MLDSA65-Ed25519-SHA512</c> CA that
/// the real creation and issuance services made: the chain the Windows chain engine throws for.
/// Each accepts the certificate, on every platform, through the managed validator, and each
/// refuses a certificate that another CA of the same name issued. Where a place reads revocation
/// from this instance's records, that is shown to be what refuses a revoked certificate.
/// </summary>
public sealed class PostQuantumChainSiteTests(ITestOutputHelper output)
{
    private const string CaAlgorithm = CompositeLane.MlDsa65Ed25519;

    /// <summary>
    /// What the managed validator says of a certificate another CA of the same name issued: its
    /// signature does not verify under this CA's key.
    /// </summary>
    private const string AnotherCasKey = "does not verify under the key of";

    private static X509Certificate2 Net(BcCertificate certificate) => X509CertificateLoader.LoadCertificate(certificate.GetEncoded());

    /// <summary>A composite hierarchy with EST enabled on its issuing CA, and a P-256 client certificate that CA issued.</summary>
    private sealed class Pki
    {
        public required CompositeProtocolLane Lane { get; init; }
        public required BcCertificate Leaf { get; init; }
        public required AsymmetricCipherKeyPair LeafKeys { get; init; }
        public BcCertificate Root => Lane.RootCertificate;
        public BcCertificate Issuing => Lane.CaCertificate;

        public static async Task<Pki> CreateAsync(string caAlgorithm = CaAlgorithm)
        {
            var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [], "EST");
            var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
            var issued = await lane.W.IssueLeafAsync(lane.Ca, "CN=client-01", [], keys: keys);
            return new Pki { Lane = lane, Leaf = CertificateUtil.ParseFromPem(issued.Pem), LeafKeys = keys };
        }

        /// <summary>Marks the leaf revoked in the instance's records, as a revocation does.</summary>
        public void RevokeLeaf()
        {
            var serial = CertificateUtil.FormatSerialNumber(Leaf.SerialNumber);
            var row = Lane.W.Db.Certificates.Single(c => c.SerialNumber == serial);
            row.Revoked = true;
            Lane.W.Db.SaveChanges();
        }
    }

    private static List<ChainEngine> Observed(Action act)
    {
        var engines = new List<ChainEngine>();
        using (PlatformChainBuild.ObserveEngines(engines.Add))
            act();
        return engines;
    }

    private static void AssertManagedAlone(List<ChainEngine> engines) => Assert.Equal(new[] { ChainEngine.Managed }, engines.Distinct());

    /// <summary>Keeps what is logged, as text.</summary>
    private sealed class Lines<T>(List<string> lines) : ILogger<T>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => lines.Add(formatter(state, exception));
    }

    // ── Certificate sign-in and step-up: MtlsChainValidator ─────────────────────────────────

    private static Task<bool> SignInChainAsync(ModularCA.Database.ModularCADbContext db, Guid caId, X509Certificate2 client, bool requireRevocationCheck)
        => (Task<bool>)ApiAssembly.TypeNamed("ModularCA.API.Services.MtlsChainValidator")
            .GetMethod("ValidateAgainstCredentialCaAsync")!.Invoke(null, [db, caId, client, requireRevocationCheck, CancellationToken.None])!;

    private static (bool Valid, string? Errors) ValidateAgainstCa(X509Certificate2 client, X509Certificate2 ca, bool requireRevocationCheck)
    {
        object?[] arguments = [client, ca, requireRevocationCheck, null];
        var valid = (bool)ApiAssembly.TypeNamed("ModularCA.API.Services.MtlsChainValidator").GetMethod("ValidateAgainstCa")!.Invoke(null, arguments)!;
        return (valid, (string?)arguments[3]);
    }

    /// <summary>
    /// The chain check of certificate sign-in, step-up and the mTLS verify endpoints. With the
    /// online revocation requirement off and on, a certificate the credential's CA issued passes:
    /// those callers have refused a revoked credential from the instance's records before they
    /// ask. A certificate of another CA of the same name fails either way, which is what counts
    /// the failed sign-in. The entry point that knows of no records refuses the online check.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Sign_in_accepts_a_certificate_of_the_credentials_composite_ca_and_refuses_another_cas(bool requireRevocationCheck)
    {
        var pki = await Pki.CreateAsync();
        var elsewhere = await Pki.CreateAsync();
        Assert.Equal(pki.Issuing.SubjectDN.ToString(), elsewhere.Issuing.SubjectDN.ToString());
        using var client = Net(pki.Leaf);
        using var stranger = Net(elsewhere.Leaf);
        using var tampered = Net(ChainForge.WithSignatureBitFlipped(pki.Leaf));
        using var db = pki.Lane.W.World.OpenDb();

        var engines = new List<ChainEngine>();
        using (PlatformChainBuild.ObserveEngines(engines.Add))
        {
            Assert.True(await SignInChainAsync(db, pki.Lane.Ca.Id, client, requireRevocationCheck));
            Assert.False(await SignInChainAsync(db, pki.Lane.Ca.Id, stranger, requireRevocationCheck));
            Assert.False(await SignInChainAsync(db, pki.Lane.Ca.Id, tampered, requireRevocationCheck));
        }
        AssertManagedAlone(engines);

        using var issuing = Net(pki.Issuing);
        var direct = ValidateAgainstCa(client, issuing, requireRevocationCheck);
        if (requireRevocationCheck)
        {
            Assert.False(direct.Valid);
            Assert.Contains(ManagedChainValidator.OnlineRevocationUnavailable, direct.Errors);
        }
        else
        {
            Assert.True(direct.Valid, direct.Errors);
        }
        var strangers = ValidateAgainstCa(stranger, issuing, requireRevocationCheck: false);
        Assert.False(strangers.Valid);
        output.WriteLine($"another CA's certificate: {strangers.Errors}");
    }

    // ── EST: the service's own check of the presented certificate ───────────────────────────

    /// <summary>EST's judgment of a presented certificate; null when it is accepted, otherwise the rejection.</summary>
    private static async Task<string?> EstRejectionAsync(Pki pki, X509Certificate2 client, bool requireOnlineRevocation, List<string> log)
    {
        var est = new EstService(pki.Lane.W.Db, pki.Lane.W.World.Keystore, pki.Lane.Resolver, null!, null!,
            new StubSecurityPolicyService(new SecurityPolicyEntity { RequireMtlsOcspCheck = requireOnlineRevocation }), null!, new Lines<EstService>(log));
        var verify = typeof(EstService).GetMethod("VerifyPresentedCertificateAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        Func<string, Task> reject = reason => throw new InvalidOperationException(reason);
        try
        {
            await (Task<Guid>)verify.Invoke(est, [client, pki.Lane.Ca.Label, reject])!;
            return null;
        }
        catch (InvalidOperationException ex)
        {
            return ex.Message;
        }
    }

    /// <summary>
    /// EST's check of the certificate a device presents, with the online revocation requirement
    /// off and on: the certificate the CA issued is accepted, another CA's is refused as not
    /// chaining (with the validator's reason in the log), and once the certificate is revoked in
    /// the instance's records it is refused as revoked, whichever way the requirement is set.
    /// The records are what decide a post-quantum chain's revocation.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Est_accepts_a_certificate_of_its_composite_ca_and_the_records_decide_revocation(bool requireOnlineRevocation)
    {
        var pki = await Pki.CreateAsync();
        var elsewhere = await Pki.CreateAsync();
        using var client = Net(pki.Leaf);
        using var stranger = Net(elsewhere.Leaf);
        var log = new List<string>();

        var engines = new List<ChainEngine>();
        using (PlatformChainBuild.ObserveEngines(engines.Add))
        {
            Assert.Null(await EstRejectionAsync(pki, client, requireOnlineRevocation, log));
            Assert.Equal("Client certificate does not chain to the CA being enrolled against.", await EstRejectionAsync(pki, stranger, requireOnlineRevocation, log));
        }
        AssertManagedAlone(engines);
        Assert.Contains(log, line => line.Contains("EST chain validation failed", StringComparison.Ordinal) && line.Contains(AnotherCasKey, StringComparison.Ordinal));

        pki.RevokeLeaf();
        Assert.Equal("Client certificate has been revoked and cannot be used for enrollment.", await EstRejectionAsync(pki, client, requireOnlineRevocation, log));
    }

    // ── The handshake validators ────────────────────────────────────────────────────────────

    [Fact]
    public async Task The_est_handshake_validator_accepts_a_certificate_its_composite_ca_issued_directly()
    {
        var pki = await Pki.CreateAsync();
        var elsewhere = await Pki.CreateAsync();
        using var client = Net(pki.Leaf);
        using var stranger = Net(elsewhere.Leaf);
        using var issuing = Net(pki.Issuing);
        using var root = Net(pki.Root);

        AssertManagedAlone(Observed(() =>
        {
            Assert.True(EstClientCertValidator.IsIssuedByEstCa(client, [issuing], [root], out var reason));
            Assert.Null(reason);
            Assert.True(EstClientCertValidator.IsIssuedByEstCa(client, [issuing]));
            // The EST CA's own certificate, presented by a CA that re-enrolls.
            Assert.True(EstClientCertValidator.IsIssuedByEstCa(issuing, [issuing], [root], out _));

            // EST on the root does not admit what the issuing CA under it issued.
            Assert.False(EstClientCertValidator.IsIssuedByEstCa(client, [root], [], out reason));
            Assert.Contains("No certificate supplied is the issuer", reason);
            Assert.False(EstClientCertValidator.IsIssuedByEstCa(stranger, [issuing], [root], out reason));
            Assert.Contains(AnotherCasKey, reason);
        }));
        Assert.False(EstClientCertValidator.IsIssuedByEstCa(client, [], [root], out _));
    }

    [Fact]
    public async Task The_mtls_handshake_validator_accepts_a_certificate_under_a_composite_ca_through_what_the_client_sent()
    {
        var pki = await Pki.CreateAsync();
        var elsewhere = await Pki.CreateAsync();
        using var client = Net(pki.Leaf);
        using var stranger = Net(elsewhere.Leaf);
        using var issuing = Net(pki.Issuing);
        using var root = Net(pki.Root);
        using var strangersIssuing = Net(elsewhere.Issuing);

        AssertManagedAlone(Observed(() =>
        {
            Assert.True(MtlsHandshakeValidator.IsTrusted(client, [issuing], null, out var refusal));
            Assert.Null(refusal);
            Assert.True(MtlsHandshakeValidator.IsTrusted(client, [root], [issuing], out refusal));
            Assert.Null(refusal);

            Assert.False(MtlsHandshakeValidator.IsTrusted(client, [root], null, out refusal));
            Assert.Contains("No certificate supplied is the issuer", refusal);
            // What a client sends is only where intermediates are looked for: its own CA is not trusted for being sent.
            Assert.False(MtlsHandshakeValidator.IsTrusted(stranger, [root], [strangersIssuing, issuing], out refusal));
            Assert.NotNull(refusal);
            Assert.False(MtlsHandshakeValidator.IsTrusted(stranger, [issuing], null, out refusal));
            Assert.Contains(AnotherCasKey, refusal);
        }));
        Assert.False(MtlsHandshakeValidator.IsTrusted(client, [], [issuing], out var none));
        Assert.Null(none);
    }

    // ── The ingress's shared upstream CA ────────────────────────────────────────────────────

    private static bool SharedCaAccepts(X509Certificate2Collection sharedCa, X509Certificate2 certificate, X509Certificate2Collection? sent, bool withSent)
    {
        var policy = Activator.CreateInstance(IngressApi.TrustPolicy, sharedCa, false)!;
        var mode = Enum.Parse(IngressApi.TrustMode, "SharedCa");
        return withSent
            ? (bool)IngressApi.Call(policy, "Accept", mode, certificate, SslPolicyErrors.RemoteCertificateChainErrors, null, sent)!
            : (bool)IngressApi.Call(policy, "Accept", mode, certificate, SslPolicyErrors.RemoteCertificateChainErrors, null)!;
    }

    [Fact]
    public async Task The_upstream_trust_policy_accepts_a_node_certificate_under_a_composite_shared_ca()
    {
        var pki = await Pki.CreateAsync();
        var elsewhere = await Pki.CreateAsync();
        using var node = Net(pki.Leaf);
        using var stranger = Net(elsewhere.Leaf);
        using var issuing = Net(pki.Issuing);
        using var root = Net(pki.Root);

        AssertManagedAlone(Observed(() =>
        {
            // The file names the root and the node sends its issuing CA; or the file names both.
            Assert.True(SharedCaAccepts([root], node, [issuing], withSent: true));
            Assert.True(SharedCaAccepts([root, issuing], node, null, withSent: false));
            Assert.True(SharedCaAccepts([issuing], node, null, withSent: false));

            Assert.False(SharedCaAccepts([root], node, null, withSent: false));
            Assert.False(SharedCaAccepts([root, issuing], stranger, null, withSent: false));
            Assert.False(SharedCaAccepts([root], stranger, [issuing], withSent: true));
        }));
    }

    // ── The mTLS middleware ─────────────────────────────────────────────────────────────────

    /// <summary>A request to a path that requires a client certificate, through the real mTLS middleware.</summary>
    private static async Task<(int Status, bool Reached, string Body, List<string> Log)> ThroughMtlsAsync(BcCertificate anchor, BcCertificate client, ModularCA.Database.ModularCADbContext db)
    {
        const string ns = "ModularCA.API.";
        var reached = false;
        Microsoft.AspNetCore.Http.RequestDelegate next = _ => { reached = true; return Task.CompletedTask; };
        var config = new ModularCA.Shared.Models.Config.SystemConfig { Mtls = { Enabled = true, RequiredPaths = ["/api/v1/admin"] } };
        var anchors = Activator.CreateInstance(ApiAssembly.TypeNamed(ns + "Startup.MtlsTrustAnchors"))!;
        ((List<X509Certificate2>)anchors.GetType().GetProperty("Certificates")!.GetValue(anchors)!).Add(Net(anchor));
        var middlewareType = ApiAssembly.TypeNamed(ns + "Middleware.MtlsMiddleware");
        var middleware = Activator.CreateInstance(middlewareType, [next, config, anchors])!;

        var lines = new List<string>();
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton(services, db);
        Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton(
            services, typeof(ILogger<>).MakeGenericType(middlewareType), Activator.CreateInstance(typeof(Lines<>).MakeGenericType(middlewareType), lines)!);
        var body = new MemoryStream();
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext
        {
            RequestServices = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(services),
        };
        context.Response.Body = body;
        context.Request.Path = "/api/v1/admin/users";
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Loopback;
        context.Connection.ClientCertificate = Net(client);
        await (Task)middleware.GetType().GetMethod("InvokeAsync")!.Invoke(middleware, [context])!;
        return (context.Response.StatusCode, reached, System.Text.Encoding.UTF8.GetString(body.ToArray()), lines);
    }

    /// <summary>
    /// The mTLS middleware lets a certificate of the trusted composite CA through, refuses another
    /// CA's with 403 and the validator's reason in the log, and, since the trusted CA is this
    /// instance's, refuses the certificate with 403 once the instance's records show it revoked.
    /// </summary>
    [Fact]
    public async Task The_mtls_middleware_admits_a_certificate_of_a_composite_ca_and_reads_revocation_from_the_records()
    {
        var pki = await Pki.CreateAsync();
        var elsewhere = await Pki.CreateAsync();

        var engines = new List<ChainEngine>();
        using (PlatformChainBuild.ObserveEngines(engines.Add))
        {
            using var db = pki.Lane.W.World.OpenDb();
            var good = await ThroughMtlsAsync(pki.Issuing, pki.Leaf, db);
            Assert.True(good.Reached, $"answered {good.Status}: {good.Body} {string.Join(" | ", good.Log)}");

            var other = await ThroughMtlsAsync(pki.Issuing, elsewhere.Leaf, db);
            Assert.False(other.Reached);
            Assert.Equal(403, other.Status);
            Assert.Equal("Client certificate not trusted", other.Body);
            Assert.Contains(other.Log, line => line.Contains("was refused", StringComparison.Ordinal) && line.Contains(AnotherCasKey, StringComparison.Ordinal));
        }
        AssertManagedAlone(engines);

        pki.RevokeLeaf();
        using var after = pki.Lane.W.World.OpenDb();
        var revoked = await ThroughMtlsAsync(pki.Issuing, pki.Leaf, after);
        Assert.False(revoked.Reached);
        Assert.Equal(403, revoked.Status);
        Assert.Contains("revoked", revoked.Body);
    }

    // ── The Web TLS certificate file ────────────────────────────────────────────────────────

    /// <summary>Whether this platform's TLS stack can present <paramref name="certificate"/>: the build SslStream makes of a server certificate, offline.</summary>
    private static bool PlatformCanPresent(BcCertificate certificate, AsymmetricKeyParameter privateKey, out string? why)
    {
        using var loaded = X509CertificateLoader.LoadPkcs12(Pkcs12Codec.Write("probe", privateKey, [certificate], "pw"), "pw");
        try
        {
            SslStreamCertificateContext.Create(loaded, additionalCertificates: null, offline: true);
            why = null;
            return true;
        }
        catch (CryptographicException ex)
        {
            why = ex.Message.Trim();
            return false;
        }
    }

    /// <summary>
    /// The chain check of the Web TLS file, on every platform: a P-256 certificate under an
    /// <c>MLDSA65-Ed25519-SHA512</c> CA chains to its root through its issuing CA, by the managed
    /// validator, where the platform's engine used to be asked and threw. A certificate that
    /// another CA of the same name issued, and one with its signature changed, do not chain.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(Pq.MlDsa65)]
    public async Task The_web_tls_chain_check_passes_a_certificate_under_a_post_quantum_ca_and_fails_a_wrong_chain(string caAlgorithm)
    {
        var pki = await Pki.CreateAsync(caAlgorithm);
        var elsewhere = caAlgorithm == CompositeLane.MlDsa65Ed25519 ? await Pki.CreateAsync(caAlgorithm) : null;
        using var loaded = X509CertificateLoader.LoadPkcs12(Pkcs12Codec.Write("api-tls", pki.LeafKeys.Private, [pki.Leaf], "pw"), "pw");

        AssertManagedAlone(Observed(() => WebTlsCertificateFile.EnsureUsable(loaded, pki.Leaf, [pki.Issuing, pki.Root])));
        WebTlsCertificateFile.EnsureUsable(loaded, pki.Leaf, [pki.Issuing]);

        // The issuing CA is missing between the certificate and the root.
        var noPath = Assert.Throws<WebTlsCertificateFileException>(() => WebTlsCertificateFile.EnsureUsable(loaded, pki.Leaf, [pki.Root]));
        Assert.Contains("does not chain to its issuing CA", noPath.Message);
        Assert.Contains("Nothing was written", noPath.Message);

        if (elsewhere != null)
        {
            var wrongCa = Assert.Throws<WebTlsCertificateFileException>(
                () => WebTlsCertificateFile.EnsureUsable(loaded, pki.Leaf, [elsewhere.Issuing, elsewhere.Root]));
            Assert.Contains("does not chain to its issuing CA", wrongCa.Message);
            Assert.Contains(AnotherCasKey, wrongCa.Message);
        }

        var tampered = ChainForge.WithSignatureBitFlipped(pki.Leaf);
        using var loadedTampered = X509CertificateLoader.LoadPkcs12(Pkcs12Codec.Write("api-tls", pki.LeafKeys.Private, [tampered], "pw"), "pw");
        var spoiled = Assert.Throws<WebTlsCertificateFileException>(() => WebTlsCertificateFile.EnsureUsable(loadedTampered, tampered, [pki.Issuing, pki.Root]));
        Assert.Contains("does not chain to its issuing CA", spoiled.Message);
    }

    /// <summary>
    /// The whole preparation of a Web TLS certificate under a post-quantum CA. The chain check
    /// passes on every platform. Whether this platform's TLS stack can present the certificate at
    /// all is measured here, and the preparation must follow it: where the stack can, the
    /// certificate is prepared with the context the listener presents it with; where it cannot
    /// (measured: Windows, for a certificate a composite CA with an Ed25519 or RSA-PSS half
    /// signed), the preparation is refused with that reason, never as a chain that does not
    /// build, so a certificate that would fail every handshake is not put in service. A context
    /// holds the Issuing CA's certificate to send with it (or nothing, where the platform could
    /// present the certificate only alone), and never the root.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(Pq.MlDsa65)]
    public async Task A_web_tls_certificate_under_a_post_quantum_ca_is_prepared_where_the_platform_can_present_it(string caAlgorithm)
    {
        var pki = await Pki.CreateAsync(caAlgorithm);
        using var guard = StoreGuard(pki);
        var canPresent = PlatformCanPresent(pki.Leaf, pki.LeafKeys.Private, out var why);
        output.WriteLine($"{caAlgorithm}: this platform's TLS stack {(canPresent ? "can present" : $"cannot present ({why})")} a P-256 certificate its CA signed");

        if (canPresent)
        {
            WebTlsCertificateReplacement? replacement = null;
            AssertManagedAlone(Observed(() => replacement = WebTlsCertificateFile.Prepare(pki.Leaf, pki.LeafKeys.Private, [pki.Issuing, pki.Root], "pw")));
            using var certificate = replacement!.Certificate;
            Assert.True(certificate.HasPrivateKey);
            Assert.NotNull(replacement.ServerContext);
            var sent = replacement.ServerContext!.IntermediateCertificates.Select(c => c.RawData).ToList();
            output.WriteLine($"{caAlgorithm}: the context holds {sent.Count} intermediate(s)");
            Assert.DoesNotContain(sent, d => d.AsSpan().SequenceEqual(pki.Root.GetEncoded()));
            if (sent.Count > 0)
                Assert.Equal(pki.Issuing.GetEncoded(), Assert.Single(sent));

            var provider = new ApiCertificateProvider();
            provider.SetCertificate(replacement.Certificate, replacement.ServerContext);
            Assert.Same(replacement.ServerContext, ModularCA.Core.Services.Hostnames.TlsServerCertificateSelector.SelectContext("ca.lab.example", provider));
            provider.SetCertificate(replacement.Certificate);
            Assert.Null(provider.GetServerContext());
        }
        else
        {
            var refused = Assert.Throws<WebTlsCertificateFileException>(
                () => WebTlsCertificateFile.Prepare(pki.Leaf, pki.LeafKeys.Private, [pki.Issuing, pki.Root], "pw"));
            Assert.Contains("this server's TLS stack cannot present it", refused.Message);
            Assert.Contains("Nothing was written", refused.Message);
            Assert.DoesNotContain("does not chain", refused.Message);
            Assert.DoesNotContain("chain could not be checked", refused.Message);
        }

        // A wrong chain is refused as a wrong chain, whatever the platform presents.
        var wrong = Assert.Throws<WebTlsCertificateFileException>(() => WebTlsCertificateFile.Prepare(pki.Leaf, pki.LeafKeys.Private, [pki.Root], "pw"));
        Assert.Contains("does not chain to its issuing CA", wrong.Message);
    }

    /// <summary>
    /// A classical Web TLS certificate under an Issuing CA: the platform's engine checks its chain
    /// as before, and its context holds the Issuing CA's certificate to send with it, not the root.
    /// </summary>
    [Fact]
    public async Task A_classical_web_tls_certificate_is_prepared_as_before()
    {
        var pki = await Pki.CreateAsync(CompositeProtocolLane.ClassicalCa);
        using var guard = StoreGuard(pki);
        WebTlsCertificateReplacement? replacement = null;
        var engines = Observed(() => replacement = WebTlsCertificateFile.Prepare(pki.Leaf, pki.LeafKeys.Private, [pki.Issuing, pki.Root], "pw"));
        using var certificate = replacement!.Certificate;
        Assert.Equal(new[] { ChainEngine.Platform }, engines.Distinct());
        Assert.NotNull(replacement.ServerContext);
        Assert.Equal(pki.Issuing.GetEncoded(), Assert.Single(replacement.ServerContext!.IntermediateCertificates).RawData);
    }

    /// <summary>Removes from the Windows CA stores what a context made under <paramref name="pki"/> put there.</summary>
    private static WindowsCaStoreGuard StoreGuard(Pki pki)
    {
        using var issuing = X509CertificateLoader.LoadCertificate(pki.Issuing.GetEncoded());
        using var root = X509CertificateLoader.LoadCertificate(pki.Root.GetEncoded());
        return new WindowsCaStoreGuard([issuing, root]);
    }
}
