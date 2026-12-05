using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using ModularCA.Bootstrap;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Database;
using ModularCA.Tests.DisasterRecovery;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// Setup in PQC Only mode, whole, on PostgreSQL: the built node, run as an operator runs it. One
/// host is installed unattended from a <c>bootstrap.yaml</c> with <c>CA.PqcOnly: true</c>, an
/// ML-DSA-65 root and an ML-DSA-65 console key (<c>HttpsApi.KeyAlgorithm</c>), and its database is
/// read: the instance is in the mode since setup began, the root, the system signing CA and the
/// root's timestamp signer and OCSP responder hold ML-DSA-65 keys, every seeded list is
/// post-quantum but the two the console certificate is issued under (the Web TLS profile and the
/// root's signing profile keep RSA and ECDSA, decision D4), the ML-KEM encryption profiles exist,
/// and SCEP is not set up. The node is then started on what setup left: it serves its root, and
/// its first start issues the console certificate, an ML-DSA leaf, through the issuance pipeline,
/// the PQC Only guard and the signer. Against the installed database, the product's own request
/// intake and guard refuse an ECDSA leaf (<c>MCA-POL-002</c>) and take an ML-DSA one, and the real
/// breach scan finds nothing.
/// </summary>
/// <remarks>
/// Opt-in through <c>MODULARCA_TEST_PG</c>, as the restore drills, whose host and server it uses,
/// and run with them, after everything else (<see cref="RestoreDrillCollection"/>): whole-node
/// installs must not run in parallel. Build ModularCA.API first: it runs a copy of its output.
/// Whether the host can present the ML-DSA console certificate in its test handshake is written
/// to the output and not asserted: the certificate is issued either way.
/// </remarks>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(RestoreDrillCollection.Unattended)]
public sealed class PostgresPqcOnlySetupTests(ITestOutputHelper output)
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const string RootLabel = "drill-root";

    private static ModularCADbContext Open(DbInstance instance) => BootstrapModularCA.CreateDbContext(PostgresConnection.Build(instance));

    private static List<string> List(string? json) => JsonSerializer.Deserialize<List<string>>(json ?? "[]") ?? [];

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Setup_in_pqc_only_seeds_post_quantum_lists_and_its_node_issues_only_post_quantum_certificates()
    {
        await using var server = await DrillServer.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!);
        var (httpsPort, httpPort) = (TestPorts.Next(), TestPorts.Next());
        var work = Path.Combine(Path.GetTempPath(), $"modularca-pqconly-{Guid.NewGuid():N}"[..40]);
        Directory.CreateDirectory(work);
        DrillHost? host = null;
        try
        {
            host = DrillHost.Create(Path.Combine(work, "host"), server, output);
            host.Incarnation = "pqc-only-setup";
            host.WriteInstallFiles(server.NewLayout(), httpsPort, httpPort, rootAlgorithm: "ML-DSA-65", rootKeySize: 0,
                pqcOnly: true, webTlsKeyAlgorithm: "ML-DSA-65");
            await host.RunAsync("install in PQC Only with an ML-DSA-65 root", ["--bootstrap"]);
            var app = host.Databases().App;

            Guid webTlsProfileId, rootSigningId, tlsServerProfileId, rootCertificateId;
            await using (var db = Open(app))
            {
                // The instance is in the mode, since setup began: before the root was made.
                var since = Assert.IsType<DateTime>(db.SecurityPolicies.AsNoTracking().Single().PqcOnlySince);
                var rootCa = db.CertificateAuthorities.AsNoTracking().Single(c => c.Label == RootLabel);
                var rootRow = db.Certificates.AsNoTracking().Single(c => c.CertificateId == rootCa.CertificateId);
                rootCertificateId = rootRow.CertificateId;
                Assert.True(since <= rootRow.CreatedAt, $"PqcOnlySince {since:O} is after the root's row {rootRow.CreatedAt:O}");

                // The root, the system signing CA, and the root's timestamp signer and OCSP responder: ML-DSA-65.
                var root = CertificateUtil.ParseFromPem(rootRow.Pem);
                Assert.Equal("ML-DSA-65", Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(root)).Parameters.Name, ignoreCase: true);
                var systemCa = db.CertificateAuthorities.AsNoTracking().Single(c => c.Label == "system-signing-ca");
                var helpers = new[] { systemCa.CertificateId, rootCa.TsaCertificateId, rootCa.OcspResponderCertificateId };
                foreach (var id in helpers)
                {
                    var helper = CertificateUtil.ParseFromPem(db.Certificates.AsNoTracking().Single(c => c.CertificateId == id).Pem);
                    Assert.Equal("ML-DSA-65", Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(helper)).Parameters.Name, ignoreCase: true);
                }

                // Every certificate profile lists only post-quantum algorithms, but the Web TLS one, which keeps RSA and ECDSA (D4).
                var profiles = db.CertProfiles.AsNoTracking().ToList();
                foreach (var profile in profiles.Where(p => p.Name != SystemCertProfiles.WebTls))
                {
                    Assert.True(PqcOnlyPolicy.Classical(List(profile.AllowedKeyAlgorithms)).Count == 0, $"{profile.Name}: {profile.AllowedKeyAlgorithms}");
                    Assert.True(PqcOnlyPolicy.Classical(List(profile.AllowedSignatureAlgorithms)).Count == 0, $"{profile.Name}: {profile.AllowedSignatureAlgorithms}");
                }
                var webTls = Assert.Single(profiles, p => p.Name == SystemCertProfiles.WebTls);
                webTlsProfileId = webTls.Id;
                Assert.Equal(["RSA", "ECDSA"], PqcOnlyPolicy.Classical(List(webTls.AllowedKeyAlgorithms)));
                foreach (var standard in StandardCertProfiles.All)
                    Assert.Equal(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128F"], List(Assert.Single(profiles, p => p.Name == standard.Name).AllowedKeyAlgorithms));
                tlsServerProfileId = Assert.Single(profiles, p => p.Name == StandardCertProfiles.TlsServer).Id;
                Assert.Equal(PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededKeyAlgorithms), List(Assert.Single(profiles, p => p.Name == SystemCertProfiles.MainCa).AllowedKeyAlgorithms));
                var signing = db.SigningProfiles.AsNoTracking().Single(p => p.IssuerId == rootCa.CertificateId);
                rootSigningId = signing.Id;
                Assert.Equal(["RSA", "ECDSA"], PqcOnlyPolicy.Classical(List(signing.AllowedAlgorithms)));
                Assert.Contains("ML-KEM-768", List(signing.AllowedAlgorithms));
                Assert.Contains("ML-KEM-1024", List(signing.AllowedAlgorithms));

                // The ML-KEM profiles, no SCEP profile or row, MSAE off.
                var encryption = Assert.Single(profiles, p => p.Name == BootstrapProfileSeeder.EncryptionCertProfileName);
                Assert.Equal(["ML-KEM-768", "ML-KEM-1024"], List(encryption.AllowedKeyAlgorithms));
                Assert.Equal("P1Y", encryption.ValidityPeriodMax);
                Assert.Equal(encryption.Id, db.RequestProfiles.AsNoTracking().Single(r => r.Name == BootstrapProfileSeeder.EncryptionRequestProfileName).DefaultCertProfileId);
                Assert.False(db.RequestProfiles.Any(r => r.Name == "MDM Device (SCEP)"));
                var protocols = db.CaProtocolConfigs.AsNoTracking().Where(c => c.CaId == rootCa.Id).ToList();
                Assert.DoesNotContain(protocols, c => c.Protocol == "SCEP");
                Assert.False(Assert.Single(protocols, c => c.Protocol == "MSAE").IsEnabled);
                Assert.False(db.FeatureFlags.AsNoTracking().Single(f => f.Name == "SCEP.Enabled").Enabled);
            }

            // The first start: the node serves its root, and issues the console certificate with the ML-DSA-65 key bootstrap.yaml names.
            await host.StartAsync(httpPort);
            var rootServed = new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(await host.GetAsync(httpPort, $"/ca/{RootLabel}"));
            var console = await host.WithNodeLogOnFailureAsync(RestoreDrillTests.UntilAsync(TimeSpan.FromMinutes(3), async () =>
            {
                await using var db = Open(app);
                return await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertProfileId == webTlsProfileId && !c.IsCA);
            }, "the first start never issued the console certificate"));
            var consoleCertificate = CertificateUtil.ParseFromPem(console.Pem);
            Assert.Equal("ML-DSA-65", Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(consoleCertificate)).Parameters.Name, ignoreCase: true);
            Assert.Equal((Guid?)rootCertificateId, console.IssuerCertificateId);
            SignatureVerification.VerifyCertificate(consoleCertificate, KeyCodec.PublicKeyOf(rootServed));
            Assert.True(PqcOnlyPolicy.IsSignedPostQuantum(consoleCertificate));
            output.WriteLine("What the node logged about TLS while starting:" + Environment.NewLine
                + string.Join(Environment.NewLine, host.NodeLog.Split('\n').Where(l => l.Contains("TLS", StringComparison.OrdinalIgnoreCase)).Take(20)));

            await using (var db = Open(app))
            {
                var requests = new CsrService(db, new HeldKeyService(db, new EphemeralDataProtectionProvider(), new RecordingAuditService()));
                var holder = db.Users.AsNoTracking().OrderBy(u => u.CreatedAt).First();
                var rows = db.CertificateRequests.Count();

                // An ECDSA leaf: refused by the mode at intake, under the one profile that lists ECDSA, before a request row exists.
                var ecdsa = CompositeLane.Pem(CompositeLane.Csr(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"), "leaf.ca.lab.example"));
                var refused = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => requests.UploadCsrAsync(ecdsa, webTlsProfileId, rootSigningId, holder.Id));
                Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refused.Code);
                Assert.Equal(rows, db.CertificateRequests.Count());
                // And by the guard issuance runs first, for a key under the root.
                var rootCa = db.CertificateAuthorities.AsNoTracking().Single(c => c.Label == RootLabel);
                var rootRow = db.Certificates.AsNoTracking().Single(c => c.CertificateId == rootCa.CertificateId);
                var guard = new PqcOnlyGuard(db);
                var keyRefusal = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => guard.EnsureIssuanceAsync(
                    new PqcOnlyIssuance(rootRow, rootCa.SpaceId, rootCa.Name, null, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public)));
                Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, keyRefusal.Code);

                // An ML-DSA leaf: taken at intake under the seeded TLS Server profile, and admitted by the guard.
                var mlDsa = CompositeLane.Pem(CompositeLane.Csr(KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-44", ""), "pq-leaf.ca.lab.example"));
                await requests.UploadCsrAsync(mlDsa, tlsServerProfileId, rootSigningId, holder.Id);
                Assert.Equal(rows + 1, db.CertificateRequests.Count());
                await guard.EnsureIssuanceAsync(new PqcOnlyIssuance(rootRow, rootCa.SpaceId, rootCa.Name, null, KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-44", "").Public));

                // The real scan: nothing the install or its first start issued breaks the guarantee.
                var breaches = await new PqcOnlyBreachScan(db).ScanAsync();
                Assert.True(breaches.Count == 0, string.Join(Environment.NewLine, breaches.Select(b => $"{b.Subject}: {b.Reason} {b.Detail}")));
            }
        }
        finally
        {
            if (host is not null)
                await host.StopAsync();
            try { Directory.Delete(work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
