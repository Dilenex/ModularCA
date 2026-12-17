using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using ModularCA.Bootstrap;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services.Acme;
using ModularCA.Tests.Database;
using ModularCA.Tests.DisasterRecovery;
using ModularCA.Tests.PostQuantum;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Ocsp;
using Xunit;
using Xunit.Abstractions;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;
using BcCrlParser = Org.BouncyCastle.X509.X509CrlParser;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// First-time setup with an Issuing CA, whole, on PostgreSQL: the built node, installed and run as
/// an operator runs it. Setup makes an Issuing CA under the root unless told not to; it is the
/// default CA and signs the console (Web TLS) certificate, which the server presents with the
/// Issuing CA's certificate and never the root's. Four full installs, each slow, so each test
/// checks several things:
/// <list type="number">
/// <item>a <c>bootstrap.yaml</c> with no <c>IssuingCA</c> section and the organization
/// "Example, Inc.", ACME on, then a backup restored onto a new host;</item>
/// <item>a <c>bootstrap.yaml</c> with <c>IssuingCA.Create: false</c>;</item>
/// <item>a <c>bootstrap.yaml</c> in PQC Only with an ML-DSA-65 root;</item>
/// <item>the setup wizard over HTTPS, a first request that fails midway and a second that
/// finishes, neither naming the Issuing CA.</item>
/// </list>
/// </summary>
/// <remarks>
/// Opt-in through <c>MODULARCA_TEST_PG</c>, as the restore drills, whose host and server it uses,
/// and run with them, after everything else (<see cref="RestoreDrillCollection"/>); the first test
/// also needs <c>pg_dump</c> and <c>pg_restore</c>. Build ModularCA.API first: it runs a copy of
/// its output. On Windows the node's TLS stack puts the intermediate into a CA store of the
/// account; <see cref="WindowsCaStoreGuard"/> takes the test's own CA certificates out again, and
/// the chain the server sent is verified only once they are out.
/// </remarks>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(RestoreDrillCollection.Three)]
public sealed class PostgresIssuingCaSetupTests(ITestOutputHelper output)
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const string RootLabel = "drill-root";
    private const string Organization = "Example, Inc.";
    private const string DefaultIssuingCaName = "Example Inc. Issuing CA 1";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    /// <summary>
    /// Setup from a <c>bootstrap.yaml</c> that does not mention the Issuing CA, with "Example, Inc."
    /// as the organization of the root and of the console certificate, and ACME on. The Issuing CA
    /// is made, named from the organization without its comma, under the root, in its space, and
    /// is the default; the root's enrollment rows are off and its OCSP row on. The first start
    /// issues the console certificate from the Issuing CA; the handshake the server serves holds
    /// that certificate and the Issuing CA's and not the root's, and the platform's chain engine
    /// verifies it against the root alone, downloads off, with the Issuing CA in no store. Both
    /// CAs serve their certificate and a CRL they signed, and the OCSP responders answer "good"
    /// for the console certificate and for the Issuing CA. After a restart, which loads the
    /// certificate from its file, it is served the same way. The node is then backed up and
    /// restored onto a new host with empty databases, where the console certificate is issued
    /// again by the Issuing CA and served the same way. Checked last and together, so that one
    /// does not hide another or the restore: the console certificate's O reads exactly
    /// "Example, Inc."; the root's own ACME directory refuses; the Issuing CA's answers; an
    /// account made on the label-less ACME path is bound to the Issuing CA; the label-less
    /// directory answers.
    /// </summary>
    [RequiresPostgresClientToolsTheory(ServerVariable)]
    [InlineData("ECDSA", 384)]
    public async Task Setup_with_an_issuing_ca_makes_it_the_default_and_it_signs_the_console_certificate_also_after_a_restore(string rootAlgorithm, int rootKeySize)
    {
        await using var server = await DrillServer.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!);
        var (httpsPort, httpPort) = (TestPorts.Next(), TestPorts.Next());
        var work = NewWorkDirectory("modularca-issuing");
        DrillHost? old = null, restored = null;
        WindowsCaStoreGuard? guard = null;
        try
        {
            var oldLayout = server.NewLayout();
            old = DrillHost.Create(Path.Combine(work, "old"), server, output);
            old.Incarnation = "issuing-ca-first-host";
            old.WriteInstallFiles(oldLayout, httpsPort, httpPort, rootAlgorithm, rootKeySize);
            EditBootstrapYaml(old,
                ("IssuingCA:\n  Create: false\n", ""),
                ("O: \"ModularCA Drill\"", $"O: \"{Organization}\""),
                ("\n  CN: \"localhost\"\n", $"\n  CN: \"localhost\"\n  Organization: \"{Organization}\"\n"),
                ("ACME: false", "ACME: true"));
            Assert.DoesNotContain("IssuingCA", File.ReadAllText(Path.Combine(old.ConfigDirectory, "bootstrap.yaml")));
            await old.RunAsync("install from a bootstrap.yaml that does not mention the Issuing CA", ["--bootstrap"]);
            var app = old.Databases().App;

            var installed = await InstalledAsync(app);
            var (root, rootCertificate) = (installed.Root, installed.RootCertificate);
            var issuing = Assert.IsType<CertificateAuthorityEntity>(installed.Issuing);
            var issuingCertificate = Assert.IsType<BcCertificate>(installed.IssuingCertificate);
            Assert.Equal(2, installed.Authorities);
            Assert.Equal(DefaultIssuingCaName, issuing.Name);
            Assert.Equal("Intermediate", issuing.Type);
            Assert.True(issuing.IsDefault);
            Assert.False(root.IsDefault);
            Assert.Equal(root.SpaceId, issuing.SpaceId);
            SignatureVerification.VerifyCertificate(issuingCertificate, KeyCodec.PublicKeyOf(rootCertificate));
            Assert.Equal([Organization], rootCertificate.SubjectDN.GetValueList(X509Name.O));
            Assert.Equal([Organization], issuingCertificate.SubjectDN.GetValueList(X509Name.O));
            await using (var db = Open(app))
            {
                var rows = await db.CaProtocolConfigs.AsNoTracking().Where(c => c.CaId == root.Id || c.CaId == issuing.Id).ToListAsync();
                Assert.All(rows.Where(r => r.CaId == root.Id && r.Protocol != "OCSP"), r => Assert.False(r.IsEnabled, $"the root's {r.Protocol} row is on"));
                Assert.True(Assert.Single(rows, r => r.CaId == root.Id && r.Protocol == "OCSP").IsEnabled);
                Assert.True(Assert.Single(rows, r => r.CaId == issuing.Id && r.Protocol == "ACME").IsEnabled);
                Assert.True(Assert.Single(rows, r => r.CaId == issuing.Id && r.Protocol == "OCSP").IsEnabled);
                Assert.Equal(root.CertificateId, (await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == issuing.CertificateId)).IssuerCertificateId);
                await AssertSystemSigningCaIsItsOwnIssuerAsync(db);
            }

            guard = Guard(rootCertificate, issuingCertificate);
            await old.StartAsync(httpPort);
            var console = await ConsoleCertificateAsync(old, app, installed.WebTlsProfileId);
            Assert.Equal(issuing.CertificateId, console.IssuerCertificateId);
            var consoleCertificate = CertificateUtil.ParseFromPem(console.Pem);
            SignatureVerification.VerifyCertificate(consoleCertificate, KeyCodec.PublicKeyOf(issuingCertificate));
            var crlUrls = CrlUrls(consoleCertificate);
            Assert.NotEmpty(crlUrls);
            Assert.All(crlUrls, url => Assert.EndsWith($"/crl/{issuing.Label}", url));
            var consoleOrganization = consoleCertificate.SubjectDN.GetValueList(X509Name.O).ToList();

            var sent = await old.WithNodeLogOnFailureAsync(ServedChainAsync(httpsPort, consoleCertificate));
            AssertServedWithTheIssuingCaAndVerifiedByTheRootAlone(sent, consoleCertificate, issuingCertificate, rootCertificate, guard);
            await ReportServedAfterTheStoreCopyWasRemovedAsync(httpsPort, consoleCertificate);

            foreach (var (label, certificate) in new[] { (RootLabel, rootCertificate), (issuing.Label!, issuingCertificate) })
            {
                Assert.Equal(certificate.GetEncoded(), await old.GetAsync(httpPort, $"/ca/{label}"));
                var crl = new BcCrlParser().ReadCrl(await old.GetUntilAsync(httpPort, $"/crl/{label}", TimeSpan.FromMinutes(3)));
                Assert.Equal(certificate.SubjectDN, crl.IssuerDN);
                SignatureVerification.VerifyCrl(crl, KeyCodec.PublicKeyOf(certificate));
            }
            AssertGood(await OcspAsync(httpPort, consoleCertificate, issuingCertificate), consoleCertificate, issuingCertificate);
            AssertGood(await OcspAsync(httpPort, issuingCertificate, rootCertificate), issuingCertificate, rootCertificate);

            // A restart loads the console certificate from its file, and presents it the same way.
            await old.StopAsync();
            await old.StartAsync(httpPort);
            var sentAfterRestart = await old.WithNodeLogOnFailureAsync(ServedChainAsync(httpsPort, consoleCertificate));
            AssertServedWithTheIssuingCaAndVerifiedByTheRootAlone(sentAfterRestart, consoleCertificate, issuingCertificate, rootCertificate, guard);

            var acme = await AcmeAsync(httpsPort, issuing.Label!, app);

            // The restore onto a new host with empty databases, as the restore drill does it.
            await old.StopAsync();
            await old.RunAsync("backup", ["--backup"]);
            var archive = Directory.GetFiles(Path.Combine(old.Directory, "backups"), "modularca-backup-*.enc")
                .OrderBy(File.GetLastWriteTimeUtc).Last();
            var kit = Path.Combine(work, "kit");
            Directory.CreateDirectory(kit);
            File.Copy(archive, Path.Combine(kit, Path.GetFileName(archive)));
            File.Copy(Path.Combine(old.ConfigDirectory, "backup.key"), Path.Combine(kit, "backup.key"));
            File.Copy(Path.Combine(old.ConfigDirectory, "keystore.yaml"), Path.Combine(kit, "keystore.yaml"));
            Directory.Delete(old.Directory, recursive: true);
            await server.DropAsync(oldLayout);

            var newLayout = server.NewLayout();
            restored = DrillHost.Create(Path.Combine(work, "new"), server, output);
            restored.Incarnation = "issuing-ca-second-host";
            await server.CreateEmptyDatabasesAsync(newLayout);
            restored.WriteDbYaml(newLayout);
            Directory.CreateDirectory(Path.Combine(restored.Directory, "backups"));
            var archiveOnNewHost = Path.Combine(restored.Directory, "backups", Path.GetFileName(archive));
            File.Copy(Path.Combine(kit, Path.GetFileName(archive)), archiveOnNewHost);
            File.Copy(Path.Combine(kit, "backup.key"), Path.Combine(restored.ConfigDirectory, "backup.key"), overwrite: true);
            File.Copy(Path.Combine(kit, "keystore.yaml"), Path.Combine(restored.ConfigDirectory, "keystore.yaml"), overwrite: true);
            await restored.RunAsync("restore", ["--restore", archiveOnNewHost, "--restore-audit", "--unattended", BackupRestore.AcceptKeysSetAsideFlag]);
            await restored.StartAsync(httpPort);

            var reissued = await ConsoleCertificateAsync(restored, restored.Databases().App, installed.WebTlsProfileId, notSerial: console.SerialNumber);
            Assert.Equal(issuing.CertificateId, reissued.IssuerCertificateId);
            var reissuedCertificate = CertificateUtil.ParseFromPem(reissued.Pem);
            SignatureVerification.VerifyCertificate(reissuedCertificate, KeyCodec.PublicKeyOf(issuingCertificate));
            Assert.Equal(consoleCertificate.SubjectDN.ToString(), reissuedCertificate.SubjectDN.ToString());
            var sentAfterRestore = await restored.WithNodeLogOnFailureAsync(ServedChainAsync(httpsPort, reissuedCertificate));
            AssertServedWithTheIssuingCaAndVerifiedByTheRootAlone(sentAfterRestore, reissuedCertificate, issuingCertificate, rootCertificate, guard);

            var late = new List<string>();
            if (!consoleOrganization.SequenceEqual([Organization]))
                late.Add($"The console certificate's O is [{string.Join(" | ", consoleOrganization)}], not '{Organization}' (bootstrap.yaml's HttpsApi.Organization); its subject is {consoleCertificate.SubjectDN}.");
            if (acme.RootDirectory != HttpStatusCode.NotFound)
                late.Add($"GET /acme/{RootLabel}/directory answered {(int)acme.RootDirectory}, where the root's ACME is off.");
            if (acme.IssuingDirectory != HttpStatusCode.OK)
                late.Add($"GET /acme/{issuing.Label}/directory answered {(int)acme.IssuingDirectory}.");
            if (acme.NewAccount != HttpStatusCode.Created || acme.AccountCaId != issuing.Id)
                late.Add($"POST /api/v1/acme/new-account answered {(int)acme.NewAccount} and bound the account to CA {acme.AccountCaId?.ToString() ?? "(none)"}, not the Issuing CA {issuing.Id}: {acme.NewAccountBody}");
            if (acme.UnlabeledDirectory != HttpStatusCode.OK)
                late.Add($"GET /api/v1/acme/directory, the label-less directory, answered {(int)acme.UnlabeledDirectory}: {acme.UnlabeledDirectoryBody}");
            Assert.True(late.Count == 0, string.Join(Environment.NewLine, late));
        }
        finally
        {
            if (old is not null) await old.StopAsync();
            if (restored is not null) await restored.StopAsync();
            NpgsqlConnection.ClearAllPools();
            guard?.Dispose();
            DeleteWorkDirectory(work);
        }
    }

    /// <summary>The system signing CA is self-signed for 100 years and its row names itself as issuer.</summary>
    private static async Task AssertSystemSigningCaIsItsOwnIssuerAsync(ModularCADbContext db)
    {
        var id = (await db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Label == "system-signing-ca")).CertificateId;
        var row = await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == id);
        Assert.Equal(id, row.IssuerCertificateId);
        var certificate = CertificateUtil.ParseFromPem(row.Pem);
        SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(certificate));
        Assert.Equal(100, certificate.NotAfter.Year - certificate.NotBefore.Year);
    }

    /// <summary>
    /// Setup from a <c>bootstrap.yaml</c> with <c>IssuingCA.Create: false</c> is as before the
    /// Issuing CA: the root is the only CA besides the system signing CA and the default, the Web
    /// TLS profile is linked to its signing profile alone, its ACME, EST, CMP and OCSP rows are on,
    /// the console certificate is issued and served under it, its OCSP responder answers "good"
    /// for that certificate, and with ACME on its own ACME directory answers.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Setup_without_an_issuing_ca_is_as_before()
    {
        await using var server = await DrillServer.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!);
        var (httpsPort, httpPort) = (TestPorts.Next(), TestPorts.Next());
        var work = NewWorkDirectory("modularca-noissuing");
        DrillHost? host = null;
        WindowsCaStoreGuard? guard = null;
        try
        {
            host = DrillHost.Create(Path.Combine(work, "host"), server, output);
            host.Incarnation = "no-issuing-ca";
            host.WriteInstallFiles(server.NewLayout(), httpsPort, httpPort, issuingCa: false);
            Assert.Contains("IssuingCA:\n  Create: false\n", File.ReadAllText(Path.Combine(host.ConfigDirectory, "bootstrap.yaml")).ReplaceLineEndings("\n"));
            EditBootstrapYaml(host, ("ACME: false", "ACME: true"));
            await host.RunAsync("install with IssuingCA.Create false", ["--bootstrap"]);
            var app = host.Databases().App;

            var installed = await InstalledAsync(app);
            var (root, rootCertificate) = (installed.Root, installed.RootCertificate);
            Assert.Null(installed.Issuing);
            Assert.Equal(1, installed.Authorities);
            Assert.True(root.IsDefault);
            Assert.Equal("Root", root.Type);
            await using (var db = Open(app))
            {
                var rows = await db.CaProtocolConfigs.AsNoTracking().Where(c => c.CaId == root.Id).ToListAsync();
                foreach (var protocol in new[] { "ACME", "EST", "CMP", "OCSP" })
                    Assert.True(Assert.Single(rows, r => r.Protocol == protocol).IsEnabled, $"the root's {protocol} row is off");
                var issuers = await (
                    from link in db.AllowedCertProfileSigningProfiles
                    where link.CertProfileId == installed.WebTlsProfileId
                    join profile in db.SigningProfiles on link.SigningProfileId equals profile.Id
                    select profile.IssuerId).ToListAsync();
                Assert.Equal([root.CertificateId], issuers);
                await AssertSystemSigningCaIsItsOwnIssuerAsync(db);
            }

            guard = Guard(rootCertificate);
            await host.StartAsync(httpPort);
            var console = await ConsoleCertificateAsync(host, app, installed.WebTlsProfileId);
            Assert.Equal(root.CertificateId, console.IssuerCertificateId);
            var consoleCertificate = CertificateUtil.ParseFromPem(console.Pem);
            SignatureVerification.VerifyCertificate(consoleCertificate, KeyCodec.PublicKeyOf(rootCertificate));
            var sent = await host.WithNodeLogOnFailureAsync(ServedChainAsync(httpsPort, consoleCertificate));
            Assert.All(sent.Skip(1), certificate => Assert.Equal(rootCertificate.GetEncoded(), certificate));
            output.WriteLine($"Under the root alone the server sent {sent.Count} certificate(s).");

            AssertGood(await OcspAsync(httpPort, consoleCertificate, rootCertificate), consoleCertificate, rootCertificate);
            using var http = NodeClient(httpsPort);
            using var directory = await http.GetAsync($"/acme/{RootLabel}/directory");
            Assert.True(directory.StatusCode == HttpStatusCode.OK, $"GET /acme/{RootLabel}/directory answered {(int)directory.StatusCode}");
        }
        finally
        {
            if (host is not null) await host.StopAsync();
            NpgsqlConnection.ClearAllPools();
            guard?.Dispose();
            DeleteWorkDirectory(work);
        }
    }

    /// <summary>
    /// Setup in PQC Only with an ML-DSA-65 root, an ML-DSA-65 console key and an Issuing CA. The
    /// Issuing CA's key follows the root's (ML-DSA-65); it, its timestamp signer and its OCSP
    /// responder are signed post-quantum; neither CA has a SCEP row and MSAE is off. The first
    /// start issues the console certificate, an ML-DSA-65 leaf, from the Issuing CA, and the real
    /// breach scan finds nothing. Whether the host can present that certificate is written to the
    /// output and not asserted, as in the PQC Only setup test without an Issuing CA.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Setup_in_pqc_only_with_an_issuing_ca_passes_the_breach_scan()
    {
        await using var server = await DrillServer.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!);
        var (httpsPort, httpPort) = (TestPorts.Next(), TestPorts.Next());
        var work = NewWorkDirectory("modularca-pqcissuing");
        DrillHost? host = null;
        WindowsCaStoreGuard? guard = null;
        try
        {
            host = DrillHost.Create(Path.Combine(work, "host"), server, output);
            host.Incarnation = "pqc-only-issuing-ca";
            host.WriteInstallFiles(server.NewLayout(), httpsPort, httpPort, rootAlgorithm: "ML-DSA-65", rootKeySize: 0,
                pqcOnly: true, webTlsKeyAlgorithm: "ML-DSA-65", issuingCa: true);
            await host.RunAsync("install in PQC Only with an Issuing CA", ["--bootstrap"]);
            var app = host.Databases().App;

            var installed = await InstalledAsync(app);
            var issuing = Assert.IsType<CertificateAuthorityEntity>(installed.Issuing);
            var issuingCertificate = Assert.IsType<BcCertificate>(installed.IssuingCertificate);
            Assert.True(issuing.IsDefault);
            Assert.False(installed.Root.IsDefault);
            Assert.Equal("ML-DSA-65", Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(issuingCertificate)).Parameters.Name, ignoreCase: true);
            SignatureVerification.VerifyCertificate(issuingCertificate, KeyCodec.PublicKeyOf(installed.RootCertificate));
            Assert.True(PqcOnlyPolicy.IsSignedPostQuantum(issuingCertificate));
            await using (var db = Open(app))
            {
                foreach (var id in new[] { issuing.TsaCertificateId, issuing.OcspResponderCertificateId })
                {
                    var helper = CertificateUtil.ParseFromPem((await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == id)).Pem);
                    Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(helper));
                    Assert.True(PqcOnlyPolicy.IsSignedPostQuantum(helper));
                    SignatureVerification.VerifyCertificate(helper, KeyCodec.PublicKeyOf(issuingCertificate));
                }
                var rows = await db.CaProtocolConfigs.AsNoTracking().Where(c => c.CaId == issuing.Id || c.CaId == installed.Root.Id).ToListAsync();
                Assert.DoesNotContain(rows, r => r.Protocol == "SCEP");
                Assert.All(rows.Where(r => r.Protocol == "MSAE"), r => Assert.False(r.IsEnabled));
            }

            guard = Guard(installed.RootCertificate, issuingCertificate);
            await host.StartAsync(httpPort);
            var console = await ConsoleCertificateAsync(host, app, installed.WebTlsProfileId);
            Assert.Equal(issuing.CertificateId, console.IssuerCertificateId);
            var consoleCertificate = CertificateUtil.ParseFromPem(console.Pem);
            Assert.Equal("ML-DSA-65", Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(consoleCertificate)).Parameters.Name, ignoreCase: true);
            SignatureVerification.VerifyCertificate(consoleCertificate, KeyCodec.PublicKeyOf(issuingCertificate));
            Assert.True(PqcOnlyPolicy.IsSignedPostQuantum(consoleCertificate));
            output.WriteLine("What the node logged about TLS while starting:" + Environment.NewLine
                + string.Join(Environment.NewLine, host.NodeLog.Split('\n').Where(l => l.Contains("TLS", StringComparison.OrdinalIgnoreCase)).Take(20)));

            await using (var db = Open(app))
            {
                var breaches = await new PqcOnlyBreachScan(db).ScanAsync();
                Assert.True(breaches.Count == 0, string.Join(Environment.NewLine, breaches.Select(b => $"{b.Subject}: {b.Reason} {b.Detail}")));
            }
        }
        finally
        {
            if (host is not null) await host.StopAsync();
            NpgsqlConnection.ClearAllPools();
            guard?.Dispose();
            DeleteWorkDirectory(work);
        }
    }

    /// <summary>
    /// The setup wizard, as the browser drives it: the node started without a configuration, in
    /// setup mode, and <c>POST /api/v1/setup/initialize</c> over HTTPS with the setup token it
    /// printed. Neither request names the Issuing CA, and both have "Example, Inc." as the
    /// organization, the root's O and the console certificate's O. A three-letter console country is
    /// refused with 400 before anything is made. The next request fails midway, on more DNS names
    /// than the Web TLS request profile admits, which is found after the databases, the keystores
    /// and the Issuing CA were made: answered 500, with the keystores and <c>backup.key</c> written and no <c>config.yaml</c> or <c>db.yaml</c>. The last, on the
    /// same process, finishes and names the Issuing CA. The node then starts: the Issuing CA is
    /// the default under the root, it signs the console certificate, whose O reads exactly
    /// "Example, Inc.", and the server presents it with the Issuing CA's certificate, which
    /// verifies against the root alone.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public async Task A_wizard_setup_that_failed_midway_runs_again_and_a_request_that_names_no_issuing_ca_gets_one()
    {
        await using var server = await DrillServer.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!);
        var (httpsPort, httpPort) = (TestPorts.Next(), TestPorts.Next());
        var work = NewWorkDirectory("modularca-wizard");
        DrillHost? host = null;
        WizardNode? wizard = null;
        WindowsCaStoreGuard? guard = null;
        try
        {
            host = DrillHost.Create(Path.Combine(work, "host"), server, output);
            host.Incarnation = "issuing-ca-wizard";
            host.WriteInstallFiles(server.NewLayout(), httpsPort, httpPort);
            File.Delete(Path.Combine(host.ConfigDirectory, "bootstrap.yaml"));

            wizard = WizardNode.Start(host, server, ["--setup-bind", "127.0.0.1", "--setup-loopback-only"]);
            var (setupPort, token) = await wizard.ListeningAsync(TimeSpan.FromMinutes(3));
            using (var setup = SetupClient(setupPort, token))
            {
                var status = await RestoreDrillTests.UntilAsync(TimeSpan.FromMinutes(2), async () =>
                {
                    using var response = await setup.GetAsync("/api/v1/setup/status");
                    return response.IsSuccessStatusCode ? await response.Content.ReadAsStringAsync() : null;
                }, "the setup wizard never answered its status");
                using (var document = JsonDocument.Parse(status))
                    Assert.Equal("bootstrap", Property(document.RootElement, "step").GetString());

                var (refusedStatus, refusedBody) = await InitializeAsync(setup, WizardRequest("USA", httpsPort, httpPort, server.SslMode));
                Assert.True(refusedStatus == HttpStatusCode.BadRequest, $"{(int)refusedStatus}: {refusedBody}");
                Assert.Contains("webTlsCertificate.country", refusedBody);
                Assert.False(File.Exists(Path.Combine(host.Directory, "keystores", "ca-certs.keystore")));

                var failing = WizardRequest("US", httpsPort, httpPort, server.SslMode, extraDnsNames: 100);
                Assert.DoesNotContain("issuingCa", failing, StringComparison.OrdinalIgnoreCase);
                var (failedStatus, failedBody) = await InitializeAsync(setup, failing);
                Assert.True(failedStatus == HttpStatusCode.InternalServerError, $"{(int)failedStatus}: {failedBody}");
                Assert.Contains("correlationId", failedBody);
                Assert.True(wizard.Wrote("Issuing CA certificate '"), "the failed try did not get as far as the Issuing CA");
                Assert.True(File.Exists(Path.Combine(host.Directory, "keystores", "ca-certs.keystore")));
                Assert.True(File.Exists(Path.Combine(host.ConfigDirectory, "backup.key")));
                Assert.False(File.Exists(Path.Combine(host.ConfigDirectory, "config.yaml")));
                Assert.False(File.Exists(Path.Combine(host.ConfigDirectory, "db.yaml")));
                using (var afterFailure = await setup.GetAsync("/api/v1/setup/status"))
                    output.WriteLine($"After the failed try the wizard's status answered {(int)afterFailure.StatusCode}: {await afterFailure.Content.ReadAsStringAsync()}");

                var (finishedStatus, finishedBody) = await InitializeAsync(setup, WizardRequest("US", httpsPort, httpPort, server.SslMode));
                Assert.True(finishedStatus == HttpStatusCode.OK, $"{(int)finishedStatus}: {finishedBody}");
                using var finished = JsonDocument.Parse(finishedBody);
                Assert.True(Property(finished.RootElement, "success").GetBoolean());
                Assert.Equal(RootLabel, Property(finished.RootElement, "rootCaLabel").GetString());
                Assert.Equal(DefaultIssuingCaName, Property(finished.RootElement, "issuingCaName").GetString());
            }
            if (!await wizard.ExitedAsync(TimeSpan.FromMinutes(2)))
                output.WriteLine("The node in setup mode did not stop by itself within two minutes after setup; it was ended.");
            output.WriteLine("--- setup mode" + Environment.NewLine + wizard.Output);
            wizard.Dispose();
            wizard = null;

            var app = host.Databases().App;
            var installed = await InstalledAsync(app);
            var issuing = Assert.IsType<CertificateAuthorityEntity>(installed.Issuing);
            var issuingCertificate = Assert.IsType<BcCertificate>(installed.IssuingCertificate);
            Assert.Equal(2, installed.Authorities);
            Assert.Equal(DefaultIssuingCaName, issuing.Name);
            Assert.True(issuing.IsDefault);
            Assert.False(installed.Root.IsDefault);
            Assert.Equal([Organization], installed.RootCertificate.SubjectDN.GetValueList(X509Name.O));
            Assert.Equal([Organization], issuingCertificate.SubjectDN.GetValueList(X509Name.O));

            guard = Guard(installed.RootCertificate, issuingCertificate);
            await host.StartAsync(httpPort);
            var console = await ConsoleCertificateAsync(host, app, installed.WebTlsProfileId);
            Assert.Equal(issuing.CertificateId, console.IssuerCertificateId);
            var consoleCertificate = CertificateUtil.ParseFromPem(console.Pem);
            SignatureVerification.VerifyCertificate(consoleCertificate, KeyCodec.PublicKeyOf(issuingCertificate));
            Assert.Equal([Organization], consoleCertificate.SubjectDN.GetValueList(X509Name.O));
            var sent = await host.WithNodeLogOnFailureAsync(ServedChainAsync(httpsPort, consoleCertificate));
            AssertServedWithTheIssuingCaAndVerifiedByTheRootAlone(sent, consoleCertificate, issuingCertificate, installed.RootCertificate, guard);
        }
        finally
        {
            if (wizard is not null)
            {
                output.WriteLine("--- setup mode" + Environment.NewLine + wizard.Output);
                wizard.Dispose();
            }
            if (host is not null) await host.StopAsync();
            NpgsqlConnection.ClearAllPools();
            guard?.Dispose();
            DeleteWorkDirectory(work);
        }
    }

    // ── What setup left ──────────────────────────────────────────────────────────────────────

    /// <summary>The root, the Issuing CA when there is one, how many CAs there are besides the system's, and the Web TLS profile.</summary>
    private sealed record Installed(CertificateAuthorityEntity Root, BcCertificate RootCertificate,
        CertificateAuthorityEntity? Issuing, BcCertificate? IssuingCertificate, int Authorities, Guid WebTlsProfileId);

    private static ModularCADbContext Open(DbInstance instance) => BootstrapModularCA.CreateDbContext(PostgresConnection.Build(instance));

    private static async Task<Installed> InstalledAsync(DbInstance app)
    {
        await using var db = Open(app);
        var cas = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => !c.IsSshCa && !c.IsDeleted && (c.Label == null || !c.Label.StartsWith("system-")))
            .ToListAsync();
        var root = Assert.Single(cas, c => c.Label == RootLabel);
        var issuing = cas.SingleOrDefault(c => c.ParentCaId == root.Id);
        async Task<BcCertificate?> CertificateAsync(Guid? id) => id is null ? null
            : CertificateUtil.ParseFromPem((await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == id)).Pem);
        var webTls = await db.CertProfiles.AsNoTracking().SingleAsync(p => p.Name == SystemCertProfiles.WebTls);
        return new Installed(root, (await CertificateAsync(root.CertificateId))!, issuing, await CertificateAsync(issuing?.CertificateId), cas.Count, webTls.Id);
    }

    /// <summary>Waits for the newest console certificate the node issued, other than the one numbered <paramref name="notSerial"/>.</summary>
    private static Task<CertificateEntity> ConsoleCertificateAsync(DrillHost host, DbInstance app, Guid webTlsProfileId, string? notSerial = null) =>
        host.WithNodeLogOnFailureAsync(RestoreDrillTests.UntilAsync(TimeSpan.FromMinutes(3), async () =>
        {
            await using var db = Open(app);
            return await db.Certificates.AsNoTracking()
                .Where(c => c.CertProfileId == webTlsProfileId && !c.IsCA && c.SerialNumber != notSerial)
                .OrderByDescending(c => c.NotBefore)
                .FirstOrDefaultAsync();
        }, "the node never issued the console certificate"));

    private static List<string> CrlUrls(BcCertificate certificate)
    {
        var value = certificate.GetExtensionValue(X509Extensions.CrlDistributionPoints);
        if (value is null)
            return [];
        return CrlDistPoint.GetInstance(Asn1Object.FromByteArray(value.GetOctets())).GetDistributionPoints()
            .SelectMany(point => GeneralNames.GetInstance(point.DistributionPointName.Name).GetNames())
            .Where(name => name.TagNo == GeneralName.UniformResourceIdentifier)
            .Select(name => DerIA5String.GetInstance(name.Name).GetString())
            .ToList();
    }

    // ── The handshake ────────────────────────────────────────────────────────────────────────

    /// <summary>The test's own CA certificates, for <see cref="WindowsCaStoreGuard"/> to take out of the Windows CA stores again.</summary>
    private static WindowsCaStoreGuard Guard(params BcCertificate[] certificates)
    {
        var own = certificates.Select(c => X509CertificateLoader.LoadCertificate(c.GetEncoded())).ToList();
        try
        {
            return new WindowsCaStoreGuard(own);
        }
        finally
        {
            foreach (var certificate in own)
                certificate.Dispose();
        }
    }

    /// <summary>Waits until the node's HTTPS port serves <paramref name="leaf"/>, and returns what the server sent, the leaf first.</summary>
    private static Task<List<byte[]>> ServedChainAsync(int httpsPort, BcCertificate leaf, TimeSpan? limit = null) =>
        RestoreDrillTests.UntilAsync(limit ?? TimeSpan.FromMinutes(2), () => Task.Run(() =>
        {
            var sent = Handshake(httpsPort);
            return sent.Count > 0 && sent[0].AsSpan().SequenceEqual(leaf.GetEncoded()) ? sent : null;
        }), "the node never served the console certificate");

    /// <summary>
    /// One handshake with a client on another TLS stack (<see cref="BouncyCastleTls"/>), which asks
    /// no chain engine or store: the certificates the server sent, as DER, the leaf first.
    /// </summary>
    private static List<byte[]> Handshake(int httpsPort)
    {
        Exception? last = null;
        foreach (var version in new[] { Org.BouncyCastle.Tls.ProtocolVersion.TLSv13, Org.BouncyCastle.Tls.ProtocolVersion.TLSv12 })
        {
            var client = new BouncyCastleTls.Client([], null, version);
            try
            {
                using var tcp = new TcpClient { ReceiveTimeout = 30000, SendTimeout = 30000 };
                tcp.Connect(IPAddress.Loopback, httpsPort);
                var protocol = new Org.BouncyCastle.Tls.TlsClientProtocol(tcp.GetStream());
                protocol.Connect(client);
                protocol.Close();
                return client.ServerCertificates;
            }
            catch (Exception ex) when (ex is IOException or SocketException)
            {
                last = ex;
            }
        }
        throw new IOException($"No handshake completed: {last?.Message}", last);
    }

    /// <summary>
    /// The server sent the leaf and the Issuing CA's certificate, in that order, and not the
    /// root's. Then, with the test's CA certificates taken out of the Windows CA stores (and
    /// asserted gone), the platform's chain engine builds the chain from what was sent, trusting
    /// the root alone, with downloads off and for server authentication: leaf, Issuing CA, root.
    /// </summary>
    private static void AssertServedWithTheIssuingCaAndVerifiedByTheRootAlone(List<byte[]> sent, BcCertificate leaf, BcCertificate issuing,
        BcCertificate root, WindowsCaStoreGuard guard)
    {
        Assert.Equal(new[] { leaf.GetEncoded(), issuing.GetEncoded() }, sent);
        guard.Dispose();
        var left = guard.Added();
        Assert.True(left.Count == 0, $"Still in a Windows CA store: {string.Join(", ", left)}");

        using var leafCertificate = X509CertificateLoader.LoadCertificate(sent[0]);
        using var anchor = X509CertificateLoader.LoadCertificate(root.GetEncoded());
        var sentWithIt = sent.Skip(1).Select(d => X509CertificateLoader.LoadCertificate(d)).ToList();
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(anchor);
            foreach (var certificate in sentWithIt)
                chain.ChainPolicy.ExtraStore.Add(certificate);
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuth));
            var built = chain.Build(leafCertificate);
            Assert.True(built, "The served chain does not verify against the root alone: "
                + string.Join(", ", chain.ChainStatus.Select(s => $"{s.Status} ({s.StatusInformation.Trim()})")));
            Assert.Equal(new[] { leaf.GetEncoded(), issuing.GetEncoded(), root.GetEncoded() }, chain.ChainElements.Select(e => e.Certificate.RawData));
        }
        finally
        {
            foreach (var certificate in sentWithIt)
                certificate.Dispose();
        }
    }

    /// <summary>What the server sends once the Issuing CA's certificate is in no store of this account; written to the output, not asserted.</summary>
    private async Task ReportServedAfterTheStoreCopyWasRemovedAsync(int httpsPort, BcCertificate leaf)
    {
        try
        {
            var sent = await ServedChainAsync(httpsPort, leaf, TimeSpan.FromSeconds(30));
            output.WriteLine($"After the test's CA certificates were taken out of the Windows CA stores, the server sent {sent.Count} certificate(s).");
        }
        catch (Xunit.Sdk.XunitException ex)
        {
            output.WriteLine($"After the test's CA certificates were taken out of the Windows CA stores, no handshake completed: {ex.Message}");
        }
    }

    // ── Revocation and ACME ──────────────────────────────────────────────────────────────────

    /// <summary>The node's answer at <c>POST /ocsp</c> over plain HTTP, for <paramref name="certificate"/> issued by <paramref name="issuer"/>.</summary>
    private static async Task<BasicOcspResp> OcspAsync(int httpPort, BcCertificate certificate, BcCertificate issuer)
    {
        var generator = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
        generator.AddRequest(new CertificateID(CertificateID.HashSha1, issuer, certificate.SerialNumber));
#pragma warning restore CS0618
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        using var content = new ByteArrayContent(generator.Generate().GetEncoded());
        content.Headers.ContentType = new MediaTypeHeaderValue("application/ocsp-request");
        using var response = await http.PostAsync($"http://127.0.0.1:{httpPort}/ocsp", content);
        Assert.True(response.IsSuccessStatusCode, $"POST /ocsp for {certificate.SubjectDN} answered {(int)response.StatusCode}");
        var ocsp = new OcspResp(await response.Content.ReadAsByteArrayAsync());
        Assert.Equal(OcspRespStatus.Successful, ocsp.Status);
        return (BasicOcspResp)ocsp.GetResponseObject();
    }

    /// <summary>The response says "good" for <paramref name="certificate"/> and is signed by <paramref name="ca"/> or by a responder it certified.</summary>
    private static void AssertGood(BasicOcspResp response, BcCertificate certificate, BcCertificate ca)
    {
        var single = Assert.Single(response.Responses);
        Assert.Equal(certificate.SerialNumber, single.GetCertID().SerialNumber);
        Assert.Null(single.GetCertStatus());
        var signer = response.GetCerts().FirstOrDefault() ?? ca;
        if (!ReferenceEquals(signer, ca))
            SignatureVerification.VerifyCertificate(signer, KeyCodec.PublicKeyOf(ca));
        Assert.True(response.Verify(KeyCodec.PublicKeyOf(signer)), $"the OCSP response for {certificate.SubjectDN} does not verify");
    }

    /// <summary>What the node's ACME endpoints answered.</summary>
    private sealed record AcmeSeen(HttpStatusCode RootDirectory, HttpStatusCode IssuingDirectory, HttpStatusCode UnlabeledDirectory,
        string UnlabeledDirectoryBody, HttpStatusCode NewAccount, string NewAccountBody, Guid? AccountCaId);

    /// <summary>
    /// The root's and the Issuing CA's ACME directories and the label-less one, and an account
    /// made on the label-less path (<c>POST /api/v1/acme/new-account</c>, ES256, with a nonce from
    /// the Issuing CA's own endpoint) with the CA the database binds it to.
    /// </summary>
    private static async Task<AcmeSeen> AcmeAsync(int httpsPort, string issuingLabel, DbInstance app)
    {
        using var http = NodeClient(httpsPort);
        async Task<(HttpStatusCode Status, string Body)> GetAsync(string path)
        {
            using var response = await http.GetAsync(path);
            return (response.StatusCode, await response.Content.ReadAsStringAsync());
        }
        var root = await GetAsync($"/acme/{RootLabel}/directory");
        var issuing = await GetAsync($"/acme/{issuingLabel}/directory");
        var unlabeled = await GetAsync("/api/v1/acme/directory");

        using var nonceResponse = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, $"/acme/{issuingLabel}/new-nonce"));
        if (!nonceResponse.Headers.TryGetValues("Replay-Nonce", out var nonces))
            return new AcmeSeen(root.Status, issuing.Status, unlabeled.Status, unlabeled.Body, nonceResponse.StatusCode,
                $"no nonce from /acme/{issuingLabel}/new-nonce", null);

        var client = AcmeTestClient.Es256();
        using var content = new StringContent(Jws(client, $"https://localhost:{httpsPort}/api/v1/acme/new-account", nonces.First(), new { termsOfServiceAgreed = true }));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/jose+json");
        using var created = await http.PostAsync("/api/v1/acme/new-account", content);
        Guid? caId = null;
        if (created.Headers.Location is { } location && Guid.TryParse(location.ToString().TrimEnd('/').Split('/').Last(), out var accountId))
        {
            await using var db = Open(app);
            caId = (await db.AcmeAccounts.AsNoTracking().SingleOrDefaultAsync(a => a.Id == accountId))?.CertificateAuthorityId;
        }
        return new AcmeSeen(root.Status, issuing.Status, unlabeled.Status, unlabeled.Body, created.StatusCode,
            await created.Content.ReadAsStringAsync(), caId);
    }

    /// <summary>A flattened JWS (RFC 8555 §6.2) signed with <paramref name="client"/>'s key, its JWK inline.</summary>
    private static string Jws(AcmeTestClient client, string url, string nonce, object payload)
    {
        using var jwk = JsonDocument.Parse(client.Jwk);
        var header = AcmeTestClient.B64(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["alg"] = client.Alg,
            ["nonce"] = nonce,
            ["url"] = url,
            ["jwk"] = jwk.RootElement,
        }));
        var body = AcmeTestClient.B64(JsonSerializer.Serialize(payload));
        var signature = AcmeTestClient.B64(client.Sign(Encoding.ASCII.GetBytes($"{header}.{body}")));
        return JsonSerializer.Serialize(new { @protected = header, payload = body, signature });
    }

    /// <summary>An HTTPS client for the node as <c>localhost</c>, its public name, connecting to the loopback address; the server's certificate is not judged here.</summary>
    private static HttpClient NodeClient(int httpsPort) => new(new SocketsHttpHandler
    {
        ConnectCallback = async (_, cancel) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(IPAddress.Loopback, httpsPort, cancel);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        },
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
    })
    {
        BaseAddress = new Uri($"https://localhost:{httpsPort}"),
        Timeout = TimeSpan.FromSeconds(30),
    };

    // ── The wizard ───────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A setup request as the wizard sends it, without an <c>issuingCa</c> section; the database
    /// credentials come from <c>setup-database.yaml</c>, which the wizard's database step wrote.
    /// </summary>
    private static string WizardRequest(string consoleCountry, int httpsPort, int httpPort, string sslMode, int extraDnsNames = 0) => JsonSerializer.Serialize(new
    {
        organization = new { name = Organization },
        rootCa = new { commonName = "Drill Root", organization = Organization, country = "US", keyAlgorithm = "ECDSA", keySize = "384", validityYears = 10 },
        admin = new { username = "superadmin", multipleAdministrators = false },
        features = new { enableCrl = true, enableOcsp = true },
        webTlsCertificate = new
        {
            commonName = "localhost",
            organization = Organization,
            country = consoleCountry,
            sans = new[] { "DNS:localhost", "IP:127.0.0.1" }.Concat(Enumerable.Range(1, extraDnsNames).Select(i => $"DNS:n{i}.example.test")),
            keyAlgorithm = "ECDSA",
            keySize = 256,
            validityDays = 397,
        },
        database = new { sslMode },
        network = new { publicDomain = "localhost", httpPort, httpsPort },
    });

    /// <summary>
    /// An HTTPS client for the setup listener: the setup token, and the CSRF cookie with the header
    /// that repeats it. The listener's temporary certificate is not judged here.
    /// </summary>
    private static HttpClient SetupClient(int port, string token)
    {
        var csrf = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var client = new HttpClient(new SocketsHttpHandler
        {
            UseCookies = false,
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        })
        {
            BaseAddress = new Uri($"https://127.0.0.1:{port}"),
            Timeout = TimeSpan.FromMinutes(10),
        };
        client.DefaultRequestHeaders.Add("X-Setup-Token", token);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", csrf);
        client.DefaultRequestHeaders.Add("Cookie", $"__Host-CSRF-TOKEN={csrf}");
        return client;
    }

    private static async Task<(HttpStatusCode Status, string Body)> InitializeAsync(HttpClient setup, string request)
    {
        using var content = new StringContent(request, Encoding.UTF8, "application/json");
        using var response = await setup.PostAsync("/api/v1/setup/initialize", content);
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    private static JsonElement Property(JsonElement element, string name) =>
        element.EnumerateObject().First(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Value;

    /// <summary>
    /// The node of a <see cref="DrillHost"/> started in setup mode (no <c>config.yaml</c>), as
    /// <see cref="DrillHost"/> starts it. Its output is kept with the setup token and the drill
    /// server's address and password taken out; the token is read from it and never written.
    /// </summary>
    private sealed class WizardNode : IDisposable
    {
        private static readonly Regex ListeningLine = new(@"\[SETUP MODE\] Listening on https://\S+:(\d+)");
        private static readonly Regex TokenLine = new(@"\[SETUP\] One-time setup token: (\S+)");

        private readonly Process _process;
        private readonly string[] _secrets;
        private readonly List<string> _lines = [];

        private WizardNode(Process process, string[] secrets)
        {
            (_process, _secrets) = (process, secrets);
            process.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (_lines) _lines.Add(e.Data); };
            process.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (_lines) _lines.Add(e.Data); };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            process.StandardInput.Close();
        }

        public static WizardNode Start(DrillHost host, DrillServer server, string[] arguments)
        {
            var executable = Path.Combine(host.Directory, OperatingSystem.IsWindows() ? "ModularCA.API.exe" : "ModularCA.API");
            var start = File.Exists(executable)
                ? new ProcessStartInfo(executable)
                : new ProcessStartInfo("dotnet") { ArgumentList = { Path.Combine(host.Directory, "ModularCA.API.dll") } };
            foreach (var argument in arguments)
                start.ArgumentList.Add(argument);
            start.WorkingDirectory = host.Directory;
            start.RedirectStandardInput = start.RedirectStandardOutput = start.RedirectStandardError = true;
            start.UseShellExecute = false;
            start.CreateNoWindow = true;
            start.StandardOutputEncoding = start.StandardErrorEncoding = Encoding.UTF8;
            start.Environment.Remove(TestUtils.RsaModulusCheck.Variable);
            foreach (var name in start.Environment.Keys.Where(k => k.StartsWith("MODULARCA", StringComparison.OrdinalIgnoreCase)).ToList())
                start.Environment.Remove(name);
            if (host.Incarnation is not null)
                start.Environment[ModularCA.Core.Services.Continuity.InjectedIncarnationSource.Variable] = host.Incarnation;
            return new WizardNode(Process.Start(start)!, [server.Host, server.SetupPassword]);
        }

        /// <summary>Waits until the node has printed the port it listens on and the setup token.</summary>
        public async Task<(int Port, string Token)> ListeningAsync(TimeSpan limit)
        {
            var watch = Stopwatch.StartNew();
            while (watch.Elapsed < limit && !_process.HasExited)
            {
                if (Find(ListeningLine) is { } port && Find(TokenLine) is { } token)
                    return (int.Parse(port, System.Globalization.CultureInfo.InvariantCulture), token);
                await Task.Delay(250);
            }
            throw new Xunit.Sdk.XunitException($"The node in setup mode never printed its port and setup token ({(_process.HasExited ? $"exited {_process.ExitCode}" : "still running")}):{Environment.NewLine}{Output}");
        }

        /// <summary>Whether a line it wrote contains <paramref name="text"/>.</summary>
        public bool Wrote(string text)
        {
            lock (_lines) return _lines.Any(l => l.Contains(text, StringComparison.Ordinal));
        }

        /// <summary>What it wrote, the setup token and the drill server's address and password taken out.</summary>
        public string Output
        {
            get
            {
                string text;
                lock (_lines) text = string.Join(Environment.NewLine, _lines);
                text = TokenLine.Replace(text, "[SETUP] One-time setup token: <setup-token>");
                foreach (var secret in _secrets.Where(s => !string.IsNullOrEmpty(s)))
                    text = text.Replace(secret, "<redacted>", StringComparison.OrdinalIgnoreCase);
                return text;
            }
        }

        /// <summary>Whether it exited within <paramref name="limit"/>.</summary>
        public async Task<bool> ExitedAsync(TimeSpan limit)
        {
            using var cancel = new CancellationTokenSource(limit);
            try
            {
                await _process.WaitForExitAsync(cancel.Token);
                return true;
            }
            catch (OperationCanceledException)
            {
                return false;
            }
        }

        private string? Find(Regex pattern)
        {
            lock (_lines)
                return _lines.Select(l => pattern.Match(l)).FirstOrDefault(m => m.Success)?.Groups[1].Value;
        }

        /// <summary>Ends it if it is still running.</summary>
        public void Dispose()
        {
            try
            {
                if (!_process.HasExited)
                    _process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }
            _process.Dispose();
        }
    }

    // ── Files ────────────────────────────────────────────────────────────────────────────────

    /// <summary>Replaces each text in the host's <c>bootstrap.yaml</c>, failing when one is not there.</summary>
    private static void EditBootstrapYaml(DrillHost host, params (string From, string To)[] edits)
    {
        var path = Path.Combine(host.ConfigDirectory, "bootstrap.yaml");
        var text = File.ReadAllText(path).ReplaceLineEndings("\n");
        foreach (var (from, to) in edits)
        {
            Assert.True(text.Contains(from, StringComparison.Ordinal), $"bootstrap.yaml as the drill writes it no longer holds '{from}'");
            text = text.Replace(from, to, StringComparison.Ordinal);
        }
        File.WriteAllText(path, text);
    }

    private static string NewWorkDirectory(string prefix)
    {
        var work = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}"[..40]);
        Directory.CreateDirectory(work);
        return work;
    }

    private static void DeleteWorkDirectory(string work)
    {
        try { Directory.Delete(work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
