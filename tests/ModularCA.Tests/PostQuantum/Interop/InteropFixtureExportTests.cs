using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Database;
using ModularCA.Tests.PostQuantum.Kem;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.Tsp;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum.Interop;

/// <summary>
/// Writes what the product signs, for each algorithm a CA may hold, to the directory named by
/// <see cref="OutputVariable"/>, for the validators of <c>tests/interop-validators/</c> to check
/// with implementations other than BouncyCastle. Every certificate, OCSP response, timestamp
/// token, chain bundle and key delivery comes from the services the node runs; the CRLs are
/// assembled as <see cref="CrlService"/> assembles them and signed through the signer, because
/// the CRL service itself runs on PostgreSQL only. Skipped unless the variable is set.
/// </summary>
[Trait("Category", Category)]
[Trait(TestTier.Name, TestTier.Slow)]
public sealed class InteropFixtureExportTests(ITestOutputHelper output)
{
    /// <summary>The trait value that selects this export.</summary>
    public const string Category = "InteropExport";

    /// <summary>The environment variable naming the directory the fixtures are written to.</summary>
    public const string OutputVariable = "MODULARCA_INTEROP_OUT";

    /// <summary>The name every TLS server certificate of the export carries.</summary>
    private const string ServerName = "leaf.interop.test";

    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>The checks a signature case asks of every validator that implements its algorithms.</summary>
    private static readonly string[] SignatureChecks =
        ["parse", "chain", "chain-strict", "crl-signature", "crl-lists-revoked", "crl-check", "ocsp-good", "ocsp-revoked", "timestamp", "p7b"];

    /// <summary>The checks a key delivery case asks of every validator that implements ML-KEM.</summary>
    private static readonly string[] KemChecks = ["parse", "chain", "chain-strict", "kem-cert", "kem-key", "cms-decrypt", "delivered-key"];

    /// <summary>The check a SCEP case asks of the OpenSSL validators, the ones that read CMS.</summary>
    private static readonly string[] ScepChecks = ["scep-certrep"];

    /// <summary>The requester keys a SCEP answer is exported for: one by key transport, three by key agreement.</summary>
    private static readonly string[] ScepRequesterKeys = ["RSA-2048", "P-256", "P-384", "P-521"];

    /// <summary>One hierarchy to export: its directory, its family, and the key of each CA and of the TLS server certificate.</summary>
    private sealed record Case(string Name, string Family, string RootAlgorithm, int RootSize, string IssuingAlgorithm, int IssuingSize, string LeafAlgorithm);

    /// <summary>
    /// Every case: the two classical controls, each ML-DSA set, each SLH-DSA set, each composite
    /// the console offers, and a classical root over a post-quantum issuing CA and the reverse.
    /// </summary>
    private static IEnumerable<Case> Cases()
    {
        yield return new Case("control-rsa-3072", "classical", "RSA", 3072, "RSA", 3072, "ECDSA");
        yield return new Case("control-ecdsa-p256", "classical", "ECDSA", 256, "ECDSA", 256, "ECDSA");
        foreach (var set in new[] { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" })
            yield return new Case(set.ToLowerInvariant(), "ml-dsa", set, 0, set, 0, set);
        foreach (var set in KeyAlgorithmPolicy.SeededSlhDsaSets)
            yield return new Case(set.ToLowerInvariant(), "slh-dsa", set, 0, set, 0, "ECDSA");
        foreach (var composite in KeyAlgorithmPolicy.ConsoleCompositeAlgorithms)
            yield return new Case("composite-" + composite.ToLowerInvariant(), "composite", composite, 0, composite, 0, "ECDSA");
        yield return new Case("mixed-ecdsa-p384-root-ml-dsa-65-issuing", "mixed", "ECDSA", 384, "ML-DSA-65", 0, "ML-DSA-65");
        yield return new Case("mixed-ml-dsa-65-root-ecdsa-p384-issuing", "mixed", "ML-DSA-65", 0, "ECDSA", 384, "ECDSA");
    }

    [RequiresEnvironmentFact(OutputVariable)]
    public async Task Writes_the_fixtures_for_the_outside_validators()
    {
        var root = Path.GetFullPath(Environment.GetEnvironmentVariable(OutputVariable)!);
        Directory.CreateDirectory(root);
        // Each case is a world and a directory of its own, so they run beside each other; the
        // manifest keeps the order of Cases().
        var cases = Cases().ToList();
        var entries = new List<Dictionary<string, object?>>[cases.Count];
        await Parallel.ForAsync(0, cases.Count, async (i, _) =>
        {
            var c = cases[i];
            var started = DateTime.UtcNow;
            var (entry, w, issuing) = await ExportSignatureCaseAsync(root, c);
            entries[i] = [entry];
            if (c.Name == "ml-dsa-65")
            {
                foreach (var set in new[] { "ML-KEM-768", "ML-KEM-1024" })
                    entries[i].Add(await ExportKemCaseAsync(root, c, w, issuing, set));
            }
            output.WriteLine($"{c.Name}: {(DateTime.UtcNow - started).TotalSeconds:F1} s");
        });
        var manifest = entries.SelectMany(e => e).ToList();
        foreach (var kind in ScepRequesterKeys)
            manifest.Add(await ExportScepCaseAsync(root, kind));

        var document = new Dictionary<string, object?>
        {
            ["generator"] = nameof(InteropFixtureExportTests),
            ["generatedAt"] = DateTime.UtcNow.ToString("O"),
            ["cases"] = manifest,
        };
        File.WriteAllText(Within(root, "manifest.json"), JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = true }) + "\n");

        var tsv = new StringBuilder("# name\tfamily\tchecks\tissuing_revoked_serial\troot_revoked_serial\tsignature_oids\tdescription\n");
        foreach (var e in manifest)
        {
            var serials = (Dictionary<string, string>)e["revokedSerials"]!;
            tsv.Append(string.Join('\t',
                e["name"], e["family"], string.Join(',', (IEnumerable<string>)e["checks"]!),
                serials.GetValueOrDefault("issuing", "-"), serials.GetValueOrDefault("root", "-"),
                string.Join(',', (IEnumerable<string>)e["signatureOids"]!), e["description"])).Append('\n');
        }
        File.WriteAllText(Within(root, "manifest.tsv"), tsv.ToString());

        Assert.All(manifest, e => Assert.Empty((Dictionary<string, string>)e["notProduced"]!));
    }

    /// <summary>
    /// Builds the hierarchy of <paramref name="c"/> through <see cref="CaCreationService"/> and
    /// writes its certificates, CRLs, OCSP exchanges, timestamp and chain bundle.
    /// </summary>
    private async Task<(Dictionary<string, object?> Entry, NameConstraintIssuanceTests.IssuanceWorld World, CertificateAuthorityEntity Issuing)>
        ExportSignatureCaseAsync(string outputRoot, Case c)
    {
        var dir = CaseDirectory(outputRoot, c.Name);
        var w = CompositeWorld.IssuanceWorld(null, [.. KeyAlgorithmPolicy.ConsoleCompositeAlgorithms]);
        MlKemServerKeyTests.Desk.AddCatalog(w.Db);
        var leafProfile = w.Db.CertProfiles.Single(p => p.Id == w.LeafProfileId);
        leafProfile.KeyUsages = "[\"Digital Signature\"]";
        leafProfile.ExtendedKeyUsages = $"[\"{ServerAuthOid}\"]";
        // Bootstrap seeds the infrastructure profiles with the list a CA's own profiles take, so
        // that every CA key, each SLH-DSA set included, can certify its responder and its TSA.
        foreach (var profile in w.Db.CertProfiles.Where(p => p.Name == SystemCertProfiles.Tsa || p.Name == SystemCertProfiles.OcspResponder).ToList())
            profile.AllowedKeyAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms);
        w.Db.SaveChanges();

        // The case is named in the organizational unit: the CA's common name with " OCSP Responder"
        // appended must stay within the 64 characters of ub-common-name.
        var rootCa = await w.Creation.CreateRootAsync("Interop Root CA", "Example Lab", c.Name, null, null, "US",
            c.RootAlgorithm, c.RootSize, 10, null, w.SpaceId);
        CompositeWorld.AllowSubjectKeys(w, rootCa, [.. KeyAlgorithmPolicy.ConsoleCompositeAlgorithms]);
        var issuingCa = await w.Creation.CreateIntermediateAsync(rootCa, w.Db.Certificates.Single(x => x.CertificateId == rootCa.CertificateId),
            "Interop Issuing CA", "Example Lab", c.Name, null, null, "US", c.IssuingAlgorithm, c.IssuingSize, 5, null, w.SpaceId);
        var rootCert = CertificateOf(w, rootCa.CertificateId);
        var issuingCert = CertificateOf(w, issuingCa.CertificateId);

        var leafKeys = c.LeafAlgorithm == "ECDSA" ? KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256") : KeyAlgorithmPolicy.GenerateKeyPair(c.LeafAlgorithm, "");
        var leafCsrAlgorithm = c.LeafAlgorithm == "ECDSA" ? "SHA256WITHECDSA" : c.LeafAlgorithm;
        var leaf = await IssueAsync(w, issuingCa, $"CN={ServerName},O=Example Lab", leafKeys, leafCsrAlgorithm, revoke: false);
        var revoked = await IssueAsync(w, issuingCa, "CN=revoked.interop.test,O=Example Lab", null, null, revoke: true);
        var rootRevoked = await IssueAsync(w, rootCa, "CN=root-revoked.interop.test,O=Example Lab", null, null, revoke: true);

        var files = new Dictionary<string, string>();
        var notProduced = new Dictionary<string, string>();
        var signatureOids = new SortedSet<string>(StringComparer.Ordinal);
        void Certificate(string role, X509Certificate cert)
        {
            WriteBoth(dir, role, "CERTIFICATE", cert.GetEncoded(), files);
            signatureOids.Add(cert.CertificateStructure.SignatureAlgorithm.Algorithm.Id);
        }
        Certificate("root", rootCert);
        Certificate("issuing", issuingCert);
        Certificate("leaf", leaf);
        Certificate("revoked", revoked);
        Certificate("root-revoked", rootRevoked);

        var issuingCrl = CompositeCrlTests.Sign(w.Signer, issuingCa, issuingCert, 1, null, revoked.SerialNumber);
        var rootCrl = CompositeCrlTests.Sign(w.Signer, rootCa, rootCert, 1, null, rootRevoked.SerialNumber);
        WriteBoth(dir, "issuing.crl", "X509 CRL", issuingCrl.GetEncoded(), files);
        WriteBoth(dir, "root.crl", "X509 CRL", rootCrl.GetEncoded(), files);
        signatureOids.Add(issuingCrl.CertificateList.SignatureAlgorithm.Algorithm.Id);
        signatureOids.Add(rootCrl.CertificateList.SignatureAlgorithm.Algorithm.Id);

        await ExportOcspAsync(w, issuingCa, issuingCert, leaf, revoked, dir, files, notProduced, signatureOids, Certificate);
        await ExportTimestampAsync(w, issuingCa, c.Name, dir, files, notProduced, signatureOids, Certificate);

        Write(dir, "chain.p7b", Pkcs7Util.BuildCertsOnly([leaf, issuingCert, rootCert]), files, "p7b");

        var entry = Entry(c.Name, c.Family, SignatureChecks,
            $"{c.RootAlgorithm}{SizeSuffix(c.RootSize)} root, {c.IssuingAlgorithm}{SizeSuffix(c.IssuingSize)} issuing CA, {c.LeafAlgorithm} TLS server certificate",
            new Dictionary<string, object?>
            {
                ["root"] = Algorithm(c.RootAlgorithm, c.RootSize, rootCert),
                ["issuing"] = Algorithm(c.IssuingAlgorithm, c.IssuingSize, issuingCert),
                ["leaf"] = Algorithm(c.LeafAlgorithm, c.LeafAlgorithm == "ECDSA" ? 256 : 0, leaf),
            },
            files, notProduced, signatureOids,
            new Dictionary<string, string> { ["issuing"] = Hex(revoked.SerialNumber), ["root"] = Hex(rootRevoked.SerialNumber) });
        // The key itself is not written, only the PKCS#8 form KeyCodec gives it.
        if (c.LeafAlgorithm.StartsWith("ML-DSA", StringComparison.Ordinal))
            entry["leafPrivateKeyEncoding"] = PrivateKeyEncoding(KeyCodec.PrivateKeyInfoOf(leafKeys.Private));
        return (entry, w, issuingCa);
    }

    /// <summary>
    /// Asks the issuing CA's OCSP responder about the good and the revoked certificate, as a
    /// client would over HTTP, and writes each request and response with the responder certificate.
    /// </summary>
    private static async Task ExportOcspAsync(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, X509Certificate caCert,
        X509Certificate good, X509Certificate revoked, string dir, Dictionary<string, string> files, Dictionary<string, string> notProduced,
        SortedSet<string> signatureOids, Action<string, X509Certificate> certificate)
    {
        using var db = w.World.OpenDb();
        var responderId = db.CertificateAuthorities.Single(x => x.Id == ca.Id).OcspResponderCertificateId;
        if (responderId != null)
            certificate("ocsp-responder", CertificateOf(w, responderId));
        var responder = new OcspResponderService(db, w.World.Keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), w.Signer);
        foreach (var (name, cert) in new[] { ("ocsp-good", good), ("ocsp-revoked", revoked) })
        {
            var generator = new OcspReqGenerator();
#pragma warning disable CS0618 // The SHA-1 CertID is what openssl ocsp -cert computes by default.
            generator.AddRequest(new CertificateID(CertificateID.HashSha1, caCert, cert.SerialNumber));
#pragma warning restore CS0618
            var request = generator.Generate().GetEncoded();
            var response = await responder.ProcessOcspRequestAsync(request, ca.Label, new OcspProcessingResult());
            var parsed = new OcspResp(response);
            Write(dir, $"{name}.req.der", request, files, $"{name}.req");
            Write(dir, $"{name}.resp.der", response, files, $"{name}.resp");
            if (parsed.Status != OcspRespStatus.Successful)
                notProduced[name] = $"the responder answered with status {parsed.Status}";
            else
                signatureOids.Add(((BasicOcspResp)parsed.GetResponseObject()).SignatureAlgorithm.Algorithm.Id);
        }
    }

    /// <summary>Has the issuing CA's timestamp authority stamp a SHA-256 imprint of a data file, and writes the data, request and response.</summary>
    private static async Task ExportTimestampAsync(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, string caseName,
        string dir, Dictionary<string, string> files, Dictionary<string, string> notProduced, SortedSet<string> signatureOids,
        Action<string, X509Certificate> certificate)
    {
        using (var db = w.World.OpenDb())
        {
            var tsaId = db.CertificateAuthorities.Single(x => x.Id == ca.Id).TsaCertificateId;
            if (tsaId != null)
                certificate("tsa", CertificateOf(w, tsaId));
        }
        var data = Encoding.ASCII.GetBytes($"ModularCA interop fixture, case {caseName}\n");
        var generator = new TimeStampRequestGenerator();
        generator.SetCertReq(true);
        var request = generator.Generate(TspAlgorithms.Sha256, SHA256.HashData(data), BigInteger.ValueOf(20261209));
        var log = new ErrorLog<TimestampService>();
        var response = await new TimestampService(w.Db, log, w.Signer, new SystemConfig()).ProcessTimestampRequestAsync(request.GetEncoded(), ca.Label);
        Write(dir, "ts.data", data, files, "ts.data");
        Write(dir, "ts.tsq", request.GetEncoded(), files, "ts.tsq");
        Write(dir, "ts.tsr", response, files, "ts.tsr");
        var parsed = new TimeStampResponse(response);
        if (parsed.Status != 0 || parsed.TimeStampToken is null)
        {
            notProduced["timestamp"] = $"the TSA refused: {parsed.GetStatusString()} {log}";
            return;
        }
        var signer = parsed.TimeStampToken.ToCmsSignedData().GetSignerInfos().GetSigners().Single();
        signatureOids.Add(signer.SignatureAlgorithm.Algorithm.Id);
    }

    /// <summary>
    /// Under the ML-DSA issuing CA of <paramref name="parent"/>, certifies a holder's own ML-KEM
    /// key proven by challenge, has the CA generate a second key and delivers it encrypted to the
    /// holder's certificate as the node does. Writes both certificates, the holder's private key,
    /// the CMS message, the content it must open to and the delivered key that content carries.
    /// </summary>
    private static async Task<Dictionary<string, object?>> ExportKemCaseAsync(string outputRoot, Case parent,
        NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity issuingCa, string recipientSet)
    {
        var name = $"{recipientSet.ToLowerInvariant()}-under-{parent.Name}";
        var dir = CaseDirectory(outputRoot, name);
        var desk = MlKemServerKeyTests.Desk.Over(w, issuingCa);
        var (recipientRow, kemCert, holder) = await MlKemChallengeTests.RequestAndIssueAsync(desk, $"recipient-{recipientSet.ToLowerInvariant()}", recipientSet);
        var recipientSerial = w.Db.Certificates.Single(x => x.CertificateId == recipientRow.IssuedCertificateId).SerialNumber;

        const string heldSet = "ML-KEM-1024";
        var heldId = await desk.Requests.GenerateKeyEstablishmentRequestAsync(desk.RequestFor($"held-{recipientSet.ToLowerInvariant()}", heldSet), desk.User.Id);
        var heldRow = w.Db.CertificateRequests.Single(r => r.Id == heldId);
        heldRow.Status = "Approved";
        w.Db.SaveChanges();
        var heldCert = CertificateUtil.ParseFromPem((await w.Issuance.IssueCertificateAsync(heldId, null, DateTime.UtcNow.AddDays(30))).Pem);
        var delivery = await desk.HeldKeys.DeliverToRecipientAsync(heldId, recipientSerial,
            new HeldKeyRequester(desk.User.Id, desk.User.Username, "192.0.2.10", MustOwnRequest: true));

        var files = new Dictionary<string, string>();
        var notProduced = new Dictionary<string, string>();
        var rootCert = CertificateOf(w, w.Db.CertificateAuthorities.Single(x => x.Id == issuingCa.ParentCaId).CertificateId);
        var issuingCert = CertificateOf(w, issuingCa.CertificateId);
        WriteBoth(dir, "root", "CERTIFICATE", rootCert.GetEncoded(), files);
        WriteBoth(dir, "issuing", "CERTIFICATE", issuingCert.GetEncoded(), files);
        WriteBoth(dir, "kem", "CERTIFICATE", kemCert.GetEncoded(), files);
        WriteBoth(dir, "held", "CERTIFICATE", heldCert.GetEncoded(), files);
        var recipientKey = KeyCodec.PrivateKeyInfoOf(holder.Private);
        Write(dir, "kem-recipient.key.pem", Encoding.ASCII.GetBytes(Pem("PRIVATE KEY", recipientKey.GetDerEncoded())), files, "kem-recipient.key");

        string? plaintextEncoding = null;
        if (delivery.Outcome != HeldKeyDeliveryOutcome.Delivered || delivery.Cms is null)
        {
            notProduced["cms-decrypt"] = $"the delivery was refused: {delivery.Outcome} {delivery.Detail}";
        }
        else
        {
            var opened = CmsKemEnvelope.Open(holder.Private, delivery.Cms);
            Write(dir, "delivery.p7m", delivery.Cms, files, "delivery");
            Write(dir, "delivery.expected.bin", opened.Content, files, "delivery.expected");
            var heldKey = CmsKemEnvelope.ReadAsymmetricKeyPackage(opened.Content);
            Write(dir, "held-key.der", heldKey.GetDerEncoded(), files, "held-key");
            plaintextEncoding = PrivateKeyEncoding(heldKey);
        }

        var entry = Entry(name, "ml-kem", KemChecks,
            $"{recipientSet} certificate of a holder's own key under the {parent.IssuingAlgorithm} issuing CA; a {heldSet} key the CA generated, "
            + "delivered as AuthEnvelopedData with KEMRecipientInfo (HKDF-SHA-256, AES-256 key wrap, AES-256-GCM)",
            new Dictionary<string, object?>
            {
                ["root"] = Algorithm(parent.RootAlgorithm, 0, rootCert),
                ["issuing"] = Algorithm(parent.IssuingAlgorithm, 0, issuingCert),
                ["kem"] = Algorithm(recipientSet, 0, kemCert),
                ["held"] = Algorithm(heldSet, 0, heldCert),
            },
            files, notProduced,
            new SortedSet<string>(StringComparer.Ordinal)
            {
                rootCert.CertificateStructure.SignatureAlgorithm.Algorithm.Id,
                issuingCert.CertificateStructure.SignatureAlgorithm.Algorithm.Id,
                kemCert.CertificateStructure.SignatureAlgorithm.Algorithm.Id,
                heldCert.CertificateStructure.SignatureAlgorithm.Algorithm.Id,
            },
            []);
        entry["kemOid"] = MlKem.OidOf(recipientSet);
        entry["recipientPrivateKeyEncoding"] = PrivateKeyEncoding(recipientKey);
        entry["deliveredPrivateKeyEncoding"] = plaintextEncoding;
        return entry;
    }

    /// <summary>
    /// Has the SCEP responder answer a PKCSReq and a poll from a requester with a key of
    /// <paramref name="kind"/>, and writes the CA certificate, the requester's certificate and
    /// private key, the certificate issued and both CertReps, whose pkcsPKIEnvelope is encrypted to
    /// the requester (RFC 8894 section 3.3.2).
    /// </summary>
    private static async Task<Dictionary<string, object?>> ExportScepCaseAsync(string outputRoot, string kind)
    {
        var name = $"scep-certrep-{kind.ToLowerInvariant()}";
        var dir = CaseDirectory(outputRoot, name);
        var exchange = await ModularCA.Tests.Enrollment.ScepPkiOperationTests.InteropExchangeAsync(kind);
        var files = new Dictionary<string, string>();
        WriteBoth(dir, "ca", "CERTIFICATE", exchange.Ca.GetEncoded(), files);
        WriteBoth(dir, "requester", "CERTIFICATE", exchange.Requester.GetEncoded(), files);
        WriteBoth(dir, "issued", "CERTIFICATE", exchange.Issued.GetEncoded(), files);
        Write(dir, "requester.key.pem", Encoding.ASCII.GetBytes(Pem("PRIVATE KEY", KeyCodec.PrivateKeyInfoOf(exchange.RequesterKey).GetDerEncoded())), files, "requester.key");
        Write(dir, "certrep-pkcsreq.der", exchange.PkcsReqAnswer, files, "certrep-pkcsreq");
        Write(dir, "certrep-poll.der", exchange.PollAnswer, files, "certrep-poll");

        var signature = new Org.BouncyCastle.Cms.CmsSignedData(exchange.PkcsReqAnswer).GetSignerInfos().GetSigners().Single();
        var transport = kind.StartsWith("RSA", StringComparison.Ordinal);
        return Entry(name, "scep", ScepChecks,
            $"SCEP CertRep for a PKCSReq and a poll, signed by an RSA CA, its certificates enveloped to a {kind} requester by "
            + (transport ? "RSA key transport (KeyTransRecipientInfo)" : "ECDH key agreement (KeyAgreeRecipientInfo)") + " with AES-128-CBC",
            new Dictionary<string, object?>
            {
                ["ca"] = Algorithm("RSA", 0, exchange.Ca),
                ["requester"] = Algorithm(kind, 0, exchange.Requester),
            },
            files, [],
            new SortedSet<string>(StringComparer.Ordinal)
            {
                exchange.Ca.CertificateStructure.SignatureAlgorithm.Algorithm.Id,
                signature.SignatureAlgorithm.Algorithm.Id,
            },
            []);
    }

    /// <summary>Stores an approved request for <paramref name="subject"/> under <paramref name="ca"/>'s signing profile, issues it, and marks it revoked when asked.</summary>
    private static async Task<X509Certificate> IssueAsync(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, string subject,
        AsymmetricCipherKeyPair? keys, string? csrAlgorithm, bool revoke)
    {
        var dnsName = subject[3..subject.IndexOf(',')];
        var issued = CertificateUtil.ParseFromPem((await w.IssueLeafAsync(ca, subject, [$"DNS:{dnsName}"], keys: keys,
            csrSignatureAlgorithm: csrAlgorithm ?? "SHA256WITHECDSA")).Pem);
        if (revoke)
        {
            w.Db.ChangeTracker.Clear();
            var serial = CertificateUtil.FormatSerialNumber(issued.SerialNumber);
            var row = w.Db.Certificates.Single(x => x.SerialNumber == serial);
            row.Revoked = true;
            row.RevocationReason = "KeyCompromise";
            row.RevocationDate = DateTime.UtcNow.AddMinutes(-1);
            w.Db.SaveChanges();
        }
        return issued;
    }

    /// <summary>A manifest entry.</summary>
    private static Dictionary<string, object?> Entry(string name, string family, string[] checks, string description,
        Dictionary<string, object?> algorithms, Dictionary<string, string> files, Dictionary<string, string> notProduced,
        SortedSet<string> signatureOids, Dictionary<string, string> revokedSerials) => new()
        {
            ["name"] = name,
            ["family"] = family,
            ["description"] = description,
            ["algorithms"] = algorithms,
            ["signatureOids"] = signatureOids.ToArray(),
            ["files"] = files,
            ["checks"] = checks,
            ["revokedSerials"] = revokedSerials,
            ["notProduced"] = notProduced,
        };

    /// <summary>The product name, size and object identifiers of a key as its certificate carries it.</summary>
    private static Dictionary<string, object?> Algorithm(string name, int size, X509Certificate certificate) => new()
    {
        ["name"] = name + SizeSuffix(size),
        ["keyOid"] = certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm.Id,
        ["keyParametersAbsent"] = certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Parameters is null,
        ["signatureOid"] = certificate.CertificateStructure.SignatureAlgorithm.Algorithm.Id,
        ["signatureParametersAbsent"] = certificate.CertificateStructure.SignatureAlgorithm.Parameters is null,
    };

    /// <summary>
    /// Which of the three private key forms of RFC 9935 section 6 (and RFC 9881 for ML-DSA) a
    /// PKCS#8 structure carries: <c>seed</c>, <c>expandedKey</c> or <c>both</c>.
    /// </summary>
    private static string PrivateKeyEncoding(PrivateKeyInfo info)
    {
        var inner = Asn1Object.FromByteArray(info.PrivateKey.GetOctets());
        return inner switch
        {
            Asn1TaggedObject { TagNo: 0 } => "seed",
            Asn1OctetString => "expandedKey",
            Asn1Sequence => "both",
            _ => inner.GetType().Name,
        };
    }

    private static string SizeSuffix(int size) => size > 0 ? $"-{size}" : "";

    /// <summary>A serial number as OpenSSL prints it: upper-case hexadecimal of the magnitude, an even number of digits.</summary>
    private static string Hex(BigInteger serial)
        => Convert.ToHexString(serial.ToByteArrayUnsigned());

    private static X509Certificate CertificateOf(NameConstraintIssuanceTests.IssuanceWorld w, Guid? certificateId)
        => CertificateUtil.ParseFromPem(w.Db.Certificates.Single(x => x.CertificateId == certificateId).Pem);

    /// <summary>The directory of one case, created, and refused unless it lies directly under <paramref name="outputRoot"/>.</summary>
    private static string CaseDirectory(string outputRoot, string name)
    {
        var dir = Within(outputRoot, name);
        Directory.CreateDirectory(dir);
        return dir;
    }

    /// <summary><paramref name="name"/> under <paramref name="directory"/>; throws when the result would lie anywhere else.</summary>
    private static string Within(string directory, string name)
    {
        var full = Path.GetFullPath(Path.Combine(directory, name));
        if (Path.GetDirectoryName(full) != Path.TrimEndingDirectorySeparator(directory))
            throw new InvalidOperationException($"'{name}' does not name a file directly under {directory}.");
        return full;
    }

    /// <summary>Writes <paramref name="role"/> as <c>.pem</c> and <c>.der</c> and lists both.</summary>
    private static void WriteBoth(string dir, string role, string label, byte[] der, Dictionary<string, string> files)
    {
        Write(dir, role + ".pem", Encoding.ASCII.GetBytes(Pem(label, der)), files, role);
        Write(dir, role + ".der", der, files, role + ".der");
    }

    private static void Write(string dir, string fileName, byte[] bytes, Dictionary<string, string> files, string key)
    {
        File.WriteAllBytes(Within(dir, fileName), bytes);
        files[key] = fileName;
    }

    /// <summary>PEM with 64-character lines and LF line ends.</summary>
    private static string Pem(string label, byte[] der)
    {
        var base64 = Convert.ToBase64String(der);
        var text = new StringBuilder($"-----BEGIN {label}-----\n");
        for (var i = 0; i < base64.Length; i += 64)
            text.Append(base64, i, Math.Min(64, base64.Length - i)).Append('\n');
        return text.Append($"-----END {label}-----\n").ToString();
    }
}
