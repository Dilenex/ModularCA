using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Bootstrap;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.PostQuantum.Kem;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// What a PQC Only setup's seeded profiles issue, through the real services: an ML-DSA-65 root
/// whose signing profile and Web TLS profile carry the lists setup seeds in the mode, the
/// encryption profiles setup seeds, and the whole instance in the mode. The ML-KEM profile issues
/// an ML-KEM-768 and an ML-KEM-1024 certificate; the console certificate is issued with an
/// ECDSA, RSA, ML-DSA or SLH-DSA key and refused with Ed25519; an ECDSA leaf is refused although
/// the profiles list ECDSA for the console certificate; an ML-DSA leaf is issued; the breach scan
/// finds nothing. Also the signer's PQC Only refusal as the API answers it: 400, <c>MCA-POL-002</c>.
/// </summary>
public sealed class PqcOnlySetupIssuanceTests
{
    private static readonly string[] RootCaIssuableUsages = ["Server Authentication", "Client Authentication", "Code Signing", "Email Protection", "Time Stamping", "OCSP Signer"];

    /// <summary>A world whose ML-DSA-65 root has the profiles a PQC Only setup seeds, and the instance in the mode from now.</summary>
    private sealed class SetUp
    {
        public PqcOnlyWorld World { get; private init; } = null!;
        public SigningProfileEntity RootSigning { get; private init; } = null!;
        public CertProfileEntity WebTls { get; private init; } = null!;
        public CsrService Requests { get; private init; } = null!;
        public NameConstraintIssuanceTests.IssuanceWorld W => World.W;

        public static async Task<SetUp> CreateAsync()
        {
            var world = await PqcOnlyWorld.CreateAsync();
            var db = world.W.Db;
            BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());
            var lists = SetupAlgorithmLists.PqcOnly;
            var signing = world.SigningProfileOf(world.PqRoot);
            signing.AllowedAlgorithms = JsonSerializer.Serialize(lists.RootSigningKeys);
            signing.AllowedEKUs = BootstrapProfileSeeder.SetupAllowedExtendedOidsJson(RootCaIssuableUsages, db);
            var webTls = db.CertProfiles.Single(p => p.Id == world.WebTlsProfileId);
            webTls.KeyUsages = BootstrapProfileSeeder.SetupAllowedStandardOidsJson(["Digital Signature", "Key Encipherment"], db);
            webTls.ExtendedKeyUsages = BootstrapProfileSeeder.SetupAllowedExtendedOidsJson(["Server Authentication"], db);
            webTls.AllowedKeyAlgorithms = JsonSerializer.Serialize(lists.WebTlsKeys);
            webTls.AllowedKeySizes = JsonSerializer.Serialize(lists.WebTlsKeySizes);
            webTls.AllowedSignatureAlgorithms = JsonSerializer.Serialize(lists.WebTlsSignatures);
            db.SaveChanges();
            BootstrapProfileSeeder.LinkCertProfileToSigningProfile(db, webTls, signing);
            BootstrapProfileSeeder.SeedEncryptionProfiles(db, signing);
            world.SetSince(null, DateTime.UtcNow);
            return new SetUp
            {
                World = world, RootSigning = signing, WebTls = webTls,
                Requests = new CsrService(db, new HeldKeyService(db, new EphemeralDataProtectionProvider(), new RecordingAuditService())),
            };
        }

        public async Task<(CertRequestEntity Row, Org.BouncyCastle.X509.X509Certificate Certificate)> IssueEncryptionAsync(string commonName, string algorithm)
        {
            var db = W.Db;
            var id = await Requests.GenerateKeyEstablishmentRequestAsync(new KeyEstablishmentRequest
            {
                SubjectDn = $"CN={commonName},O=Example Lab",
                SubjectAlternativeNames = [$"EMAIL:{commonName}@ca.lab.example"],
                KeyAlgorithm = algorithm,
                CertProfileId = db.CertProfiles.Single(p => p.Name == BootstrapProfileSeeder.EncryptionCertProfileName).Id,
                SigningProfileId = RootSigning.Id,
                RequestProfileId = db.RequestProfiles.Single(r => r.Name == BootstrapProfileSeeder.EncryptionRequestProfileName).Id,
            }, World.Holder.Id);
            var row = db.CertificateRequests.Single(r => r.Id == id);
            row.Status = "Approved";
            db.SaveChanges();
            var issued = await W.Issuance.IssueCertificateAsync(id, null, DateTime.UtcNow.AddDays(30));
            return (db.CertificateRequests.Single(r => r.Id == id), CertificateUtil.ParseFromPem(issued.Pem));
        }

        public async Task<ModularCA.Shared.Models.IssuanceResult> IssueConsoleAsync(string algorithm, int size)
        {
            var (csrId, _) = await Requests.GenerateInfrastructureCsrAsync("CN=console.ca.lab.example", algorithm, size, WebTls.Id, RootSigning.Id,
                ["DNS:console.ca.lab.example"]);
            return await W.Issuance.IssueWebTlsCertificateAsync(csrId, null, DateTime.UtcNow.AddDays(90));
        }

        public Task<IReadOnlyList<PqcOnlyBreach>> BreachesAsync() => new PqcOnlyBreachScan(W.Db).ScanAsync();
    }

    [Theory]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public async Task The_seeded_encryption_profile_issues_an_ml_kem_certificate_under_the_ml_dsa_root(string algorithm)
    {
        var setUp = await SetUp.CreateAsync();

        var (row, leaf) = await setUp.IssueEncryptionAsync("mail-01", algorithm);

        MlKemServerKeyTests.AssertEncryptionCertificate(leaf, algorithm, row.SubjectPublicKeyInfo!);
        var root = setUp.World.CertificateRowOf(setUp.World.PqRoot);
        SignatureVerification.VerifyCertificate(leaf, KeyCodec.PublicKeyOf(CertificateUtil.ParseFromPem(root.Pem)));
        Assert.True(PqcOnlyPolicy.IsSignedPostQuantum(leaf));
        Assert.Empty(await setUp.BreachesAsync());
    }

    [Fact]
    public async Task The_seeded_encryption_profile_issues_no_other_ml_kem_set_and_lasts_at_most_a_year()
    {
        var setUp = await SetUp.CreateAsync();

        await Assert.ThrowsAnyAsync<RequestValidationException>(() => setUp.IssueEncryptionAsync("mail-512", "ML-KEM-512"));
        var encryption = setUp.W.Db.CertProfiles.Single(p => p.Name == BootstrapProfileSeeder.EncryptionCertProfileName);
        var (_, leaf) = await setUp.IssueEncryptionAsync("mail-02", "ML-KEM-768");
        Assert.Equal("P1Y", encryption.ValidityPeriodMax);
        Assert.True(leaf.NotAfter <= DateTime.UtcNow.AddYears(1).AddDays(1));
    }

    [Theory]
    [InlineData("ECDSA", 256)]
    [InlineData("RSA", 2048)]
    [InlineData("ML-DSA-65", 0)]
    [InlineData("SLH-DSA-SHA2-128F", 0)]
    public async Task The_console_certificate_is_issued_with_the_key_chosen_at_setup_and_breaks_nothing(string algorithm, int size)
    {
        var setUp = await SetUp.CreateAsync();

        var issued = CertificateUtil.ParseFromPem((await setUp.IssueConsoleAsync(algorithm, size)).Pem);

        var key = KeyCodec.PublicKeyOf(issued);
        Assert.Equal(algorithm is "ECDSA" or "RSA", PqcOnlyPolicy.IsClassicalWebTlsKey(key));
        Assert.Equal(algorithm is not ("ECDSA" or "RSA"), PqcOnlyPolicy.IsPostQuantum(key));
        Assert.True(PqcOnlyPolicy.IsSignedPostQuantum(issued));
        Assert.Empty(await setUp.BreachesAsync());
    }

    [Fact]
    public async Task An_ed25519_console_certificate_is_refused_and_by_the_mode_even_where_the_profiles_list_it()
    {
        var setUp = await SetUp.CreateAsync();

        // As setup seeds the profiles in the mode, the certificate profile lists Ed25519 and the signing profile does not.
        await Assert.ThrowsAnyAsync<Exception>(() => setUp.IssueConsoleAsync("Ed25519", 0));

        // With both listing it, the mode itself refuses it: neither post-quantum nor the exception's RSA or ECDSA.
        var db = setUp.W.Db;
        setUp.RootSigning.AllowedAlgorithms = JsonSerializer.Serialize(SetupAlgorithmLists.PqcOnly.RootSigningKeys.Append("Ed25519"));
        db.SaveChanges();
        var refusal = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => setUp.IssueConsoleAsync("Ed25519", 0));
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refusal.Code);
    }

    [Fact]
    public async Task An_ecdsa_leaf_is_refused_though_the_profiles_list_ecdsa_for_the_console_and_an_ml_dsa_leaf_is_issued()
    {
        var setUp = await SetUp.CreateAsync();
        var world = setUp.World;
        var ecdsa = CompositeLane.Pem(CompositeLane.Csr(PqcOnlyWorld.KeysOf(SubjectFamily.Classical), "leaf.ca.lab.example"));

        // Not the console's request: an ordinary one under the Web TLS profile, which lists ECDSA, is refused at intake.
        var intake = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() =>
            setUp.Requests.UploadCsrAsync(ecdsa, setUp.WebTls.Id, setUp.RootSigning.Id, world.Holder.Id));
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, intake.Code);
        // And a request row that got past intake is refused at issuance.
        var classical = world.AddApprovedRequest(world.PqRoot, SubjectFamily.Classical, "ecdsa-leaf");
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, await PqcOnlyWorld.RefusalOfAsync(() => world.IssueAsync(classical)));

        var postQuantum = world.AddApprovedRequest(world.PqRoot, SubjectFamily.MlDsa, "ml-dsa-leaf");
        var leaf = CertificateUtil.ParseFromPem((await world.IssueAsync(postQuantum)).Pem);
        Assert.True(PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(leaf)));
        Assert.Empty(await setUp.BreachesAsync());
    }

    /// <summary>
    /// A profile seeded in the mode lists classical algorithms: with the mode on, a classical
    /// request is refused at intake and at issuance and the key options offer none; with it
    /// off, the same unchanged profile accepts and issues them.
    /// </summary>
    [Theory]
    [InlineData("ECDSA", "P-256")]
    [InlineData("RSA", "2048")]
    public async Task A_seeded_profile_refuses_a_classical_key_in_the_mode_and_accepts_it_once_the_mode_is_off(string algorithm, string size)
    {
        var setUp = await SetUp.CreateAsync();
        var (world, db) = (setUp.World, setUp.W.Db);
        BootstrapProfileSeeder.SeedStandardCertProfiles(db, setUp.RootSigning, SetupAlgorithmLists.PqcOnly);
        var profile = db.CertProfiles.Single(p => p.Name == StandardCertProfiles.TlsServer);
        var stored = (profile.AllowedKeyAlgorithms, profile.AllowedSignatureAlgorithms);
        var csr = CompositeLane.Pem(CompositeLane.Csr(KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size), "seeded.ca.lab.example"));
        var row = world.AddApprovedRequest(world.PqRoot, SubjectFamily.Classical, "seeded-row");
        db.CertificateRequests.Single(r => r.Id == row).CertProfileId = profile.Id;
        db.SaveChanges();
        var options = new ServerKeyOptionsService(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance),
            new IssuanceValidationService(db, NullLogger<IssuanceValidationService>.Instance));

        var intake = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() =>
            setUp.Requests.UploadCsrAsync(csr, profile.Id, setUp.RootSigning.Id, world.Holder.Id));
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, intake.Code);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, await PqcOnlyWorld.RefusalOfAsync(() => world.IssueAsync(row)));
        var inMode = (await options.ResolveAsync(setUp.RootSigning.Id, profile.Id))!;
        Assert.All(inMode.Options, o => Assert.True(PqcOnlyPolicy.IsPostQuantum(o.Algorithm), o.Algorithm));
        Assert.Equal("ML-DSA-65", inMode.Preferred!.Algorithm);

        world.SetSince(null, null);

        await setUp.Requests.UploadCsrAsync(csr, profile.Id, setUp.RootSigning.Id, world.Holder.Id);
        var leaf = CertificateUtil.ParseFromPem((await world.IssueAsync(row)).Pem);
        Assert.False(PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(leaf)));
        Assert.Contains((await options.ResolveAsync(setUp.RootSigning.Id, profile.Id))!.Options, o => o.Algorithm == algorithm);
        Assert.Equal(stored, (profile.AllowedKeyAlgorithms, profile.AllowedSignatureAlgorithms));
    }

    /// <summary>
    /// A classical root is refused in the mode though the seeded timestamp and OCSP responder
    /// profiles list its algorithm, and is created under them, unchanged, once the mode is off.
    /// </summary>
    [Fact]
    public async Task A_classical_root_is_refused_in_the_mode_and_created_under_the_seeded_profiles_once_it_is_off()
    {
        var world = await PqcOnlyWorld.CreateAsync();
        var db = world.W.Db;
        db.CertProfiles.RemoveRange(db.CertProfiles.Where(p => p.Name == SystemCertProfiles.Tsa || p.Name == SystemCertProfiles.OcspResponder));
        db.SaveChanges();
        BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());
        BootstrapProfileSeeder.SeedInfrastructureCertProfiles(db, SetupAlgorithmLists.PqcOnly);
        world.SetSince(null, DateTime.UtcNow);

        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, await PqcOnlyWorld.RefusalOfAsync(() => world.CreateRootAsync("Later Classical Root", "RSA", 3072)));

        world.SetSince(null, null);
        var root = await world.CreateRootAsync("Later Classical Root", "RSA", 3072);
        Assert.NotNull(root.TsaCertificateId);
        Assert.NotNull(root.OcspResponderCertificateId);
    }

    // ---- The signer's PQC Only refusal at the API ------------------------------------------

    /// <summary>Runs <paramref name="refusal"/> through <c>RequestValidationMiddleware</c> and returns the status and body it answers with.</summary>
    private static async Task<(int Status, JsonElement Body)> AnsweredAsync(Exception refusal)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Middleware.RequestValidationMiddleware");
        var logger = typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null);
        RequestDelegate next = _ => throw refusal;
        var middleware = Activator.CreateInstance(type, next, logger)!;
        var http = new DefaultHttpContext();
        http.Response.Body = new MemoryStream();

        await (Task)type.GetMethod("InvokeAsync")!.Invoke(middleware, [http])!;

        http.Response.Body.Position = 0;
        using var body = await JsonDocument.ParseAsync(http.Response.Body);
        return (http.Response.StatusCode, body.RootElement.Clone());
    }

    [Fact]
    public async Task A_signer_refusal_under_pqc_only_is_answered_400_with_its_code_and_message()
    {
        var refusal = new SigningRefusedException(SigningRefusalReason.PqcOnly,
            "PQC Only: the instance is PQC Only since 2026-12-05 09:00 UTC, and the certificate's subject key (ECDSA P-256) is not post-quantum. The signer refuses it whatever the node decided.");

        var (status, body) = await AnsweredAsync(refusal);

        Assert.Equal(StatusCodes.Status400BadRequest, status);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, body.GetProperty("code").GetString());
        var violation = Assert.Single(body.GetProperty("violations").EnumerateArray()).GetString()!;
        Assert.StartsWith("[PqcOnly] The signer refused it, so nothing was signed: PQC Only: the instance is PQC Only", violation, StringComparison.Ordinal);
        Assert.Contains("is not post-quantum", body.GetProperty("detail").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Another_signer_refusal_still_propagates_to_the_exception_handler()
    {
        var locked = new SigningRefusedException(SigningRefusalReason.SignerLocked, "The signer is locked.");

        var thrown = await Assert.ThrowsAsync<SigningRefusedException>(() => AnsweredAsync(locked));

        Assert.Same(locked, thrown);
        Assert.Throws<ArgumentException>(() => PqcOnlySignerRefusal.AsPolicyViolation(locked));
        Assert.False(PqcOnlySignerRefusal.Is(locked));
    }

    [Fact]
    public async Task A_refusal_only_the_signer_makes_reaches_the_api_as_itself_and_is_answered_400()
    {
        var setUp = await SetUp.CreateAsync();
        // A console profile that also names emailProtection: the node's guard admits the RSA or ECDSA console certificate by
        // its request and profile, while the signer, which also reads the certificate's usages, admits only TLS ones.
        setUp.WebTls.ExtendedKeyUsages = BootstrapProfileSeeder.SetupAllowedExtendedOidsJson(["Server Authentication", "Email Protection"], setUp.W.Db);
        setUp.W.Db.SaveChanges();

        var refusal = await Assert.ThrowsAsync<SigningRefusedException>(() => setUp.IssueConsoleAsync("ECDSA", 256));
        var (status, body) = await AnsweredAsync(refusal);

        Assert.Equal(SigningRefusalReason.PqcOnly, refusal.Reason);
        Assert.Equal(StatusCodes.Status400BadRequest, status);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, body.GetProperty("code").GetString());
        Assert.Empty(await setUp.BreachesAsync());
    }
}
