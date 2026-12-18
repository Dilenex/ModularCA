using System.Text.Json;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Database;
using ModularCA.Tests.DisasterRecovery;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Setup, whole, with a Composite ML-DSA root (RFC 10073) on PostgreSQL: the built node, run as
/// an operator runs it. One host is installed unattended from a <c>bootstrap.yaml</c> that names
/// the composite algorithm for the root, and its database is read: the root is composite and
/// self-signed with both halves, the system signing CA and the root's timestamp signer and OCSP
/// responder hold ML-DSA keys of the composite's level, and the profiles setup seeded carry the
/// lists that name the composites for a CA's own profiles and none for an end-entity key. The
/// node is then started on what setup left, and must serve the root and a revocation list the
/// root signed with both halves, over plain HTTP.
/// </summary>
/// <remarks>
/// Opt-in through <c>MODULARCA_TEST_PG</c>, as the restore drills, whose host and server it
/// uses, and run with them, after everything else (<see cref="RestoreDrillCollection"/>). Build
/// ModularCA.API first: it runs a copy of its output. What the node does about its own web
/// certificate under a composite root is written to the test's output and not asserted: a TLS
/// stack that does not know the algorithm cannot complete a handshake on a chain under such a
/// root, and what the product should do about that is not settled.
/// </remarks>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(RestoreDrillCollection.One)]
public sealed class PostgresCompositeSetupTests(ITestOutputHelper output)
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const string RootLabel = "drill-root";

    private static async Task<List<T>> QueryAsync<T>(DbInstance instance, string sql, Func<NpgsqlDataReader, T> read)
    {
        await using var conn = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(PostgresConnection.Build(instance)) { Pooling = false }.ConnectionString);
        await conn.OpenAsync();
        await using var reader = await new NpgsqlCommand(sql, conn).ExecuteReaderAsync();
        var rows = new List<T>();
        while (await reader.ReadAsync())
            rows.Add(read(reader));
        return rows;
    }

    private static async Task<X509Certificate> CertificateAsync(DbInstance instance, string where)
    {
        var pems = await QueryAsync(instance, $"SELECT c.\"Pem\" FROM \"Certificates\" c JOIN \"CertificateAuthorities\" ca ON {where}", r => r.GetString(0));
        return CertificateUtil.ParseFromPem(Assert.Single(pems));
    }

    private static List<string> List(string json) => JsonSerializer.Deserialize<List<string>>(json)!;

    /// <summary>Setup with a composite root, and the first start on what it left.</summary>
    [RequiresEnvironmentTheory(ServerVariable)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, "ML-DSA-65")]
    public async Task Setup_with_a_composite_root_seeds_an_install_whose_node_starts_and_serves_the_root_and_its_crl(string algorithm, string mlDsa)
    {
        await using var server = await DrillServer.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!);
        var (httpsPort, httpPort) = (TestPorts.Next(), TestPorts.Next());
        var work = Path.Combine(Path.GetTempPath(), $"modularca-composite-{Guid.NewGuid():N}"[..40]);
        Directory.CreateDirectory(work);
        DrillHost? host = null;
        try
        {
            host = DrillHost.Create(Path.Combine(work, "host"), server, output);
            host.Incarnation = "composite-setup";
            host.WriteInstallFiles(server.NewLayout(), httpsPort, httpPort, rootAlgorithm: algorithm, rootKeySize: 0);
            await host.RunAsync("install with a composite root", ["--bootstrap"]);
            var db = host.Databases().App;

            // The root: a composite key, self-signed with both halves.
            var root = await CertificateAsync(db, $"ca.\"CertificateId\" = c.\"CertificateId\" WHERE ca.\"Label\" = '{RootLabel}'");
            CompositeLane.AssertSubjectKey(algorithm, root);
            CompositeLane.AssertSignedWith(algorithm, root);
            SignatureVerification.VerifyCertificate(root, KeyCodec.PublicKeyOf(root));

            // The system signing CA, and the root's timestamp signer and OCSP responder: ML-DSA of the composite's level.
            var system = await CertificateAsync(db, "ca.\"CertificateId\" = c.\"CertificateId\" WHERE ca.\"Label\" = 'system-signing-ca'");
            Assert.Equal(mlDsa, Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(system)).Parameters.Name, ignoreCase: true);
            foreach (var column in new[] { "TsaCertificateId", "OcspResponderCertificateId" })
            {
                var helper = await CertificateAsync(db, $"ca.\"{column}\" = c.\"CertificateId\" WHERE ca.\"Label\" = '{RootLabel}'");
                Assert.Equal(mlDsa, Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(helper)).Parameters.Name, ignoreCase: true);
                CompositeLane.AssertSignedWith(algorithm, helper);
                SignatureVerification.VerifyCertificate(helper, KeyCodec.PublicKeyOf(root));
            }

            // The profiles setup seeded: a CA's own profiles name the composites, an end-entity profile names none.
            var profiles = await QueryAsync(db,
                "SELECT \"Name\", \"IsCaProfile\", \"AllowedKeyAlgorithms\", \"AllowedSignatureAlgorithms\" FROM \"CertProfiles\"",
                r => (Name: r.GetString(0), IsCa: r.GetBoolean(1), Keys: List(r.GetString(2)), Signatures: List(r.GetString(3))));
            var caProfile = Assert.Single(profiles, p => p.Name == SystemCertProfiles.MainCa);
            Assert.True(caProfile.IsCa);
            Assert.Equal(KeyAlgorithmPolicy.SeededKeyAlgorithms, caProfile.Keys);
            Assert.Equal(KeyAlgorithmPolicy.SeededSignatureAlgorithms, caProfile.Signatures);
            foreach (var name in new[] { SystemCertProfiles.Tsa, SystemCertProfiles.OcspResponder, SystemCertProfiles.CmpSigner, SystemCertProfiles.WebTls })
                Assert.Equal(KeyAlgorithmPolicy.SeededKeyAlgorithms, Assert.Single(profiles, p => p.Name == name).Keys);
            foreach (var standard in StandardCertProfiles.All)
            {
                var profile = Assert.Single(profiles, p => p.Name == standard.Name);
                Assert.Equal(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms, profile.Keys);
                Assert.Equal(ModularCA.Bootstrap.SetupAlgorithmLists.Classical.EndEntitySignatures, profile.Signatures);
            }
            var signing = await QueryAsync(db,
                $"SELECT sp.\"AllowedAlgorithms\" FROM \"SigningProfiles\" sp JOIN \"CertificateAuthorities\" ca ON ca.\"CertificateId\" = sp.\"IssuerId\" WHERE ca.\"Label\" = '{RootLabel}'",
                r => List(r.GetString(0)));
            Assert.Equal(KeyAlgorithmPolicy.SeededKeyAlgorithms, Assert.Single(signing));

            // The first start: the node serves the root it was set up with, and a CRL the root signed with both halves.
            await host.StartAsync(httpPort);
            Assert.Equal(root.GetEncoded(), await host.GetAsync(httpPort, $"/ca/{RootLabel}"));
            var crl = new X509CrlParser().ReadCrl(await host.GetUntilAsync(httpPort, $"/crl/{RootLabel}", TimeSpan.FromMinutes(3)));
            Assert.Equal(root.SubjectDN, crl.IssuerDN);
            Assert.Equal(CompositeLane.Algorithm(algorithm).Oid, crl.SigAlgOid);
            SignatureVerification.VerifyCrl(crl, KeyCodec.PublicKeyOf(root));

            // Reported, not asserted: what the first start did about the node's own web certificate.
            var webCertificates = await QueryAsync(db,
                "SELECT \"SubjectDN\", \"Pem\" FROM \"Certificates\" WHERE \"IsCA\" = false AND \"SubjectDN\" ILIKE '%CN=localhost%'",
                r => (Subject: r.GetString(0), Certificate: CertificateUtil.ParseFromPem(r.GetString(1))));
            output.WriteLine($"Web certificates issued at the first start: {webCertificates.Count}");
            foreach (var (subject, certificate) in webCertificates)
                output.WriteLine($"  {subject}: key {KeyAlgorithmPolicy.DetectKeyAlgorithm(KeyCodec.PublicKeyOf(certificate))}, signed with {CertificateUtil.SignatureAlgorithmNameOf(certificate)}");
            var httpsLines = host.NodeLog.Split('\n').Where(l => l.Contains("TLS", StringComparison.OrdinalIgnoreCase)).Take(20).ToList();
            output.WriteLine("What the node logged about TLS while starting:" + Environment.NewLine + string.Join(Environment.NewLine, httpsLines));
        }
        finally
        {
            if (host is not null)
                await host.StopAsync();
            try { Directory.Delete(work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
