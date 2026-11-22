using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Ingress;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Xunit;
using X509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// What each place that validates a certificate chain with the operating system answers for a
/// certificate that involves Ed25519 or Ed448, over CAs and certificates the real creation and
/// issuance services made: the shared chain validator (mTLS sign-in, step-up, EST re-enrollment),
/// the mTLS middleware, the EST handshake validator, the ingress's shared-CA policy and the Web
/// TLS file check.
/// <para>
/// A certificate with an EdDSA key that an ECDSA CA signed validates everywhere: the signature
/// the engine verifies is ECDSA. A certificate an EdDSA CA signed does not validate on Windows,
/// whatever its own key: the Windows chain engine cannot verify the signature, and reports that
/// by throwing. Each validator turns that into a refusal that names the cause. These tests
/// assert that limit on Windows and nothing about the outcome elsewhere: no other operating
/// system was available to measure.
/// </para>
/// </summary>
public sealed class EdDsaRelyingPartyPlatformTests
{
    // These tests are of a CA that has an Ed448 key. From 0.4.6 no new one is made, so each is
    // made here as it could be up to 0.4.5.
    private readonly bool _madeBefore046 = MadeBefore046();
    private static bool MadeBefore046() { ModularCA.Shared.Utils.CaKeyPolicy.AsACaMadeBefore046(); return true; }

    /// <summary>The CA's key and the certificate's key, for the pairings that involve an EdDSA key.</summary>
    public static TheoryData<string, string> SignedByAnEdDsaCa() => new()
    {
        { "Ed25519", "ECDSA" }, { "Ed448", "ECDSA" }, { "Ed25519", "Ed25519" }, { "Ed448", "Ed448" },
    };

    public static TheoryData<string> Curves() => EdDsa.Curves();

    private static X509Certificate2 Net(X509Certificate certificate) => X509CertificateLoader.LoadCertificate(certificate.GetEncoded());

    private static AsymmetricCipherKeyPair Keys(string algorithm)
        => algorithm == "ECDSA" ? KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256") : KeyAlgorithmPolicy.GenerateKeyPair(algorithm, "");

    /// <summary>A world with a root of <paramref name="caAlgorithm"/> and a client certificate under it over a key of <paramref name="leafAlgorithm"/>.</summary>
    private sealed class Pki
    {
        public required NameConstraintIssuanceTests.IssuanceWorld W { get; init; }
        public required CertificateAuthorityEntity Root { get; init; }
        public required X509Certificate RootCertificate { get; init; }
        public required X509Certificate Leaf { get; init; }
        public required AsymmetricCipherKeyPair LeafKeys { get; init; }

        public static async Task<Pki> CreateAsync(string caAlgorithm, string leafAlgorithm)
        {
            var w = EdDsa.SeededWorld();
            var root = await EdDsa.RootAsync(w, caAlgorithm);
            var keys = Keys(leafAlgorithm);
            var issued = await w.IssueLeafAsync(root, "CN=client", [], keys: keys,
                csrSignatureAlgorithm: KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public));
            return new Pki
            {
                W = w, Root = root, RootCertificate = EdDsa.CertificateOf(w, root.CertificateId),
                Leaf = CertificateUtil.ParseFromPem(issued.Pem), LeafKeys = keys,
            };
        }
    }

    private static bool SharedCaAccepts(X509Certificate2 anchor, X509Certificate2 certificate)
    {
        var policy = Activator.CreateInstance(IngressApi.TrustPolicy, new X509Certificate2Collection { anchor }, false)!;
        return (bool)IngressApi.Call(policy, "Accept", Enum.Parse(IngressApi.TrustMode, "SharedCa"), certificate,
            SslPolicyErrors.RemoteCertificateChainErrors, null)!;
    }

    private static Task<bool> SignInChainAsync(ModularCA.Database.ModularCADbContext db, Guid caId, X509Certificate2 client)
        => (Task<bool>)ApiAssembly.TypeNamed("ModularCA.API.Services.MtlsChainValidator")
            .GetMethod("ValidateAgainstCredentialCaAsync")!.Invoke(null, [db, caId, client, false, CancellationToken.None])!;

    /// <summary>EST's own judgment of a presented certificate; null when it is accepted, otherwise the rejection.</summary>
    private static async Task<string?> EstRejectionAsync(Pki pki, ModularCA.Database.ModularCADbContext db, X509Certificate2 client, ILogger<EstService> logger)
    {
        var est = new EstService(db, pki.W.World.Keystore, new CaResolverService(db), null!, null!,
            new StubSecurityPolicyService(new SecurityPolicyEntity { RequireMtlsOcspCheck = false }), null!, logger);
        var verify = typeof(EstService).GetMethod("VerifyPresentedCertificateAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        Func<string, Task> reject = reason => throw new InvalidOperationException(reason);
        try
        {
            await (Task<Guid>)verify.Invoke(est, [client, pki.Root.Label, reject])!;
            return null;
        }
        catch (InvalidOperationException ex)
        {
            return ex.Message;
        }
    }

    /// <summary>A request to a path that requires a client certificate, through the real mTLS middleware.</summary>
    private static async Task<(int Status, bool Reached, List<string> Log)> ThroughMtlsAsync(X509Certificate anchor, X509Certificate client, ModularCA.Database.ModularCADbContext db)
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
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext
        {
            RequestServices = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(services),
        };
        context.Request.Path = "/api/v1/admin/users";
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Loopback;
        context.Connection.ClientCertificate = Net(client);
        await (Task)middleware.GetType().GetMethod("InvokeAsync")!.Invoke(middleware, [context])!;
        return (context.Response.StatusCode, reached, lines);
    }

    /// <summary>Keeps what is logged, as text.</summary>
    private sealed class Lines<T>(List<string> lines) : ILogger<T>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => lines.Add(formatter(state, exception));
    }

    // ── A certificate with an EdDSA key, signed by an ECDSA CA ──────────────────────────────

    /// <summary>
    /// The certificate's own key plays no part in building its chain, so a certificate with an
    /// Ed25519 or Ed448 key under an ECDSA CA passes every validator, on every platform. (Whether
    /// a client can then prove possession of such a key in a TLS handshake with this server is the
    /// TLS stack's matter and is not what these validators decide.)
    /// </summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public async Task A_certificate_with_an_eddsa_key_from_an_ecdsa_ca_passes_every_validator(string curve)
    {
        var pki = await Pki.CreateAsync("ECDSA", curve);
        using var anchor = Net(pki.RootCertificate);
        using var client = Net(pki.Leaf);
        using var db = pki.W.World.OpenDb();

        Assert.True(X509ChainValidationUtil.ValidateAgainstAnchor(client, anchor, requireRevocationCheck: false, out var errors), errors);
        Assert.True(await SignInChainAsync(db, pki.Root.Id, client));
        Assert.True(EstClientCertValidator.IsIssuedByEstCa(client, [anchor], [], out var engineFailure));
        Assert.Null(engineFailure);
        Assert.Null(await EstRejectionAsync(pki, db, client, NullLogger<EstService>.Instance));
        Assert.True(SharedCaAccepts(anchor, client));
        var (status, reached, _) = await ThroughMtlsAsync(pki.RootCertificate, pki.Leaf, db);
        Assert.True(reached, $"answered {status}");
    }

    // ── A certificate signed by an EdDSA CA ─────────────────────────────────────────────────

    /// <summary>
    /// Platform limit on Windows (Linux unverified): the shared chain validator, and so mTLS
    /// sign-in, step-up and EST re-enrollment, refuses a certificate an Ed25519 or Ed448 CA
    /// signed, whether its own key is ECDSA or EdDSA. The refusal names the algorithm; it used to
    /// be a CryptographicException out of the validator.
    /// </summary>
    [Theory]
    [MemberData(nameof(SignedByAnEdDsaCa))]
    public async Task The_shared_chain_validator_refuses_a_certificate_of_an_eddsa_ca_with_the_reason_platform_limit_on_windows(string caCurve, string leafAlgorithm)
    {
        var pki = await Pki.CreateAsync(caCurve, leafAlgorithm);
        // What the platform is being asked to do is sound: BouncyCastle verifies the same chain.
        pki.Leaf.Verify(pki.RootCertificate.GetPublicKey());
        using var anchor = Net(pki.RootCertificate);
        using var client = Net(pki.Leaf);
        using var db = pki.W.World.OpenDb();

        // No exception, on any platform: the validators answer.
        var accepted = X509ChainValidationUtil.ValidateAgainstAnchor(client, anchor, requireRevocationCheck: false, out var errors);
        var signIn = await SignInChainAsync(db, pki.Root.Id, client);
        var estLog = new List<string>();
        var estRejection = await EstRejectionAsync(pki, db, client, new Lines<EstService>(estLog));
        Assert.Equal(accepted, signIn);
        Assert.Equal(accepted, estRejection == null);

        if (!OperatingSystem.IsWindows())
            return; // The outcome on other operating systems was not measured.

        Assert.False(accepted);
        Assert.Contains("could not be built on this server", errors);
        Assert.Contains($"signed with {caCurve}", errors);
        Assert.Equal("Client certificate does not chain to the CA being enrolled against.", estRejection);
        Assert.Contains(estLog, line => line.Contains($"signed with {caCurve}", StringComparison.Ordinal));
    }

    /// <summary>
    /// Platform limit on Windows (Linux unverified): the mTLS middleware answers 403 for a
    /// client certificate an EdDSA CA signed and logs why; the EST handshake validator and the
    /// ingress's shared-CA policy refuse it. Each used to throw.
    /// </summary>
    [Theory]
    [MemberData(nameof(SignedByAnEdDsaCa))]
    public async Task The_handshake_and_middleware_validators_refuse_a_certificate_of_an_eddsa_ca_platform_limit_on_windows(string caCurve, string leafAlgorithm)
    {
        var pki = await Pki.CreateAsync(caCurve, leafAlgorithm);
        using var anchor = Net(pki.RootCertificate);
        using var client = Net(pki.Leaf);
        using var db = pki.W.World.OpenDb();

        var est = EstClientCertValidator.IsIssuedByEstCa(client, [anchor], [], out var engineFailure);
        Assert.Equal(est, EstClientCertValidator.IsIssuedByEstCa(client, [anchor], []));
        var ingress = SharedCaAccepts(anchor, client);
        var (status, reached, log) = await ThroughMtlsAsync(pki.RootCertificate, pki.Leaf, db);
        Assert.Equal(est, ingress);
        Assert.Equal(est, reached);

        if (!OperatingSystem.IsWindows())
            return; // The outcome on other operating systems was not measured.

        Assert.False(est);
        Assert.Contains($"signed with {caCurve}", engineFailure);
        Assert.False(reached);
        Assert.Equal(403, status);
        Assert.Contains(log, line => line.Contains($"signed with {caCurve}", StringComparison.Ordinal));
    }

    /// <summary>
    /// The limit itself, against the platform alone, so a change in it is noticed: on Windows
    /// <see cref="X509Chain.Build(X509Certificate2)"/> throws for a certificate signed with
    /// Ed25519 or Ed448, where the same code with an ECDSA CA builds the chain.
    /// </summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public async Task X509Chain_throws_for_an_eddsa_signed_certificate_platform_limit_on_windows(string curve)
    {
        var pki = await Pki.CreateAsync(curve, "ECDSA");
        using var anchor = Net(pki.RootCertificate);
        using var client = Net(pki.Leaf);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(anchor);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;

        Assert.Equal(curve, PlatformChainBuild.EdDsaSignatureIn(chain, client));
        if (!OperatingSystem.IsWindows())
            return; // The outcome on other operating systems was not measured.

        var thrown = Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => chain.Build(client));
        Assert.Contains("unknown chain building error", thrown.Message, StringComparison.OrdinalIgnoreCase);

        var control = await Pki.CreateAsync("ECDSA", "ECDSA");
        using var controlAnchor = Net(control.RootCertificate);
        using var controlClient = Net(control.Leaf);
        using var controlChain = new X509Chain();
        controlChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        controlChain.ChainPolicy.CustomTrustStore.Add(controlAnchor);
        controlChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        Assert.Null(PlatformChainBuild.EdDsaSignatureIn(controlChain, controlClient));
        Assert.True(PlatformChainBuild.TryBuild(controlChain, controlClient, out var failure));
        Assert.Null(failure);
    }

    /// <summary>
    /// Platform limit on Windows (Linux unverified), in the Web TLS path: a server certificate
    /// with an ECDSA key that an Ed25519 or Ed448 CA issued is refused by the file check, because
    /// its chain cannot be checked. An instance whose only CA is an EdDSA root therefore cannot
    /// replace its Web TLS certificate on a Windows host, by provisioning, reissue or renewal.
    /// </summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public async Task The_web_tls_file_check_refuses_an_ecdsa_certificate_of_an_eddsa_ca_platform_limit_on_windows(string curve)
    {
        var pki = await Pki.CreateAsync(curve, "ECDSA");

        if (!OperatingSystem.IsWindows())
            return; // The outcome on other operating systems was not measured.

        var refused = Assert.Throws<WebTlsCertificateFileException>(
            () => WebTlsCertificateFile.Prepare(pki.Leaf, pki.LeafKeys.Private, [pki.RootCertificate], "pw"));
        Assert.Contains("chain could not be checked", refused.Message);
        Assert.Contains("Nothing was written", refused.Message);

        // The same certificate and key load when the chain is not asked about: it is the chain.
        using var loaded = WebTlsCertificateFile.Prepare(pki.Leaf, pki.LeafKeys.Private, [], "pw").Certificate;
        Assert.True(loaded.HasPrivateKey);
    }
}
