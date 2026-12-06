using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Xunit;

namespace ModularCA.Tests.Core.Helpers;

/// <summary>
/// Rows for a CA as slice 2 of re-key will leave it, written by hand
/// (<c>docs/plans/ca-rekey-design.md</c>, sections 1 and 3): generation 1 over key K1, renewed
/// once and now <c>RevocationOnly</c>, and generation 2 over key K2, active, with a link
/// certificate that certifies K2 under K1. Also the same CA as an install holds it before any
/// re-key: one key, renewed once, with or without its generation row.
/// </summary>
internal sealed class RekeyedCa
{
    public const string Subject = "CN=Rekeyed CA, O=ModularCA";
    public const string Label = "rekeyed";
    public const string BaseUrl = "https://pki.acme.test";

    public string Database { get; } = $"rekeyed-{Guid.NewGuid():N}";
    public Guid CaId { get; } = Guid.NewGuid();
    public TestCaMaterial K1 { get; } = TestCaMaterial.CreateCa(Subject);
    public TestCaMaterial K2 { get; } = TestCaMaterial.CreateCa(Subject);

    /// <summary>K1's first certificate (self-signed, serial 1).</summary>
    public CertificateEntity G1a { get; private set; } = null!;
    /// <summary>K1's renewed certificate (self-issued, serial 2): generation 1's head.</summary>
    public CertificateEntity G1b { get; private set; } = null!;
    /// <summary>K2's certificate (self-issued, serial 5): generation 2's head, the CA row's current certificate.</summary>
    public CertificateEntity G2 { get; private set; } = null!;
    /// <summary>The link: subject key K2, signed by K1.</summary>
    public CertificateEntity Link { get; private set; } = null!;
    public CertificateEntity LeafOld { get; private set; } = null!;
    public CertificateEntity LeafNew { get; private set; } = null!;
    /// <summary>A certificate the CA row names as its OCSP responder that is not one (no OCSP signing usage).</summary>
    public CertificateEntity Responder2 { get; private set; } = null!;
    public Org.BouncyCastle.X509.X509Certificate G1bCertificate { get; private set; } = null!;
    public Org.BouncyCastle.X509.X509Certificate G2Certificate { get; private set; } = null!;
    public Org.BouncyCastle.X509.X509Certificate LeafOldCertificate { get; private set; } = null!;
    public Org.BouncyCastle.X509.X509Certificate LeafNewCertificate { get; private set; } = null!;

    public static readonly BigInteger LeafOldSerial = BigInteger.ValueOf(0x10);
    public static readonly BigInteger LeafNewSerial = BigInteger.ValueOf(0x11);

    public ModularCADbContext Open() => InMemoryDbContextFactory.Create(Database);

    private static CertificateEntity Row(Org.BouncyCastle.X509.X509Certificate certificate, Guid? issuerCertificateId, bool isCa)
    {
        var row = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(),
            Issuer = certificate.IssuerDN.ToString(),
            IsCA = isCa,
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
            RawCertificate = certificate.GetEncoded(),
            NotBefore = certificate.NotBefore,
            NotAfter = certificate.NotAfter,
        };
        row.IssuerCertificateId = issuerCertificateId ?? row.CertificateId;
        return row;
    }

    private static CaCertificateEntity History(Guid caId, CertificateEntity row, string keyId, string origin, DateTime at, string kind = CaCertificateEntity.KindPrimary)
        => new() { CertificateAuthorityId = caId, CertificateId = row.CertificateId, KeyId = keyId, Origin = origin, ActivatedAt = at, Kind = kind };

    public string K1Id => CaKeyRing.KeyIdOf(K1.Certificate)!;
    public string K2Id => CaKeyRing.KeyIdOf(K2.Certificate)!;

    /// <summary>
    /// The CA after a re-key: generation 1 (K1) <c>RevocationOnly</c> with head <see cref="G1b"/>,
    /// generation 2 (K2) active with head <see cref="G2"/>, which the CA row names. With
    /// <paramref name="generationRows"/> false the generation rows are left out, as a node that
    /// had not recorded them would read the same certificates.
    /// </summary>
    public static RekeyedCa AfterRekey(bool generationRows = true, bool estEnabled = false)
    {
        var w = new RekeyedCa();
        w.G1a = Row(w.K1.Certificate, null, isCa: true);
        w.G1bCertificate = w.K1.Issue(BigInteger.ValueOf(2), Subject, w.K1.KeyPair.Public, isCa: true);
        w.G1b = Row(w.G1bCertificate, null, isCa: true);
        w.G2Certificate = w.K2.Issue(BigInteger.ValueOf(5), Subject, w.K2.KeyPair.Public, isCa: true);
        w.G2 = Row(w.G2Certificate, null, isCa: true);
        w.Link = Row(w.K1.Issue(BigInteger.ValueOf(6), Subject, w.K2.KeyPair.Public, isCa: true), w.G1b.CertificateId, isCa: true);
        w.LeafOldCertificate = w.K1.Issue(LeafOldSerial, "CN=old.acme.test");
        w.LeafOld = Row(w.LeafOldCertificate, w.G1a.CertificateId, isCa: false);
        w.LeafNewCertificate = w.K2.Issue(LeafNewSerial, "CN=new.acme.test");
        w.LeafNew = Row(w.LeafNewCertificate, w.G2.CertificateId, isCa: false);
        w.Responder2 = Row(w.K2.Issue(BigInteger.ValueOf(0x12), "CN=Rekeyed CA OCSP, O=ModularCA"), w.G2.CertificateId, isCa: false);

        using var db = w.Open();
        db.Certificates.AddRange(w.G1a, w.G1b, w.G2, w.Link, w.LeafOld, w.LeafNew, w.Responder2);
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = w.CaId, Name = "Rekeyed CA", Label = Label, Type = "Root", IsEnabled = true,
            CertificateId = w.G2.CertificateId, OcspResponderCertificateId = w.Responder2.CertificateId,
        });
        var created = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        db.CaCertificates.AddRange(
            History(w.CaId, w.G1a, w.K1Id, CaCertificateEntity.OriginInitial, created),
            History(w.CaId, w.G1b, w.K1Id, CaCertificateEntity.OriginRenewal, created.AddMonths(3)),
            History(w.CaId, w.G2, w.K2Id, "Rekey", created.AddMonths(6)),
            History(w.CaId, w.Link, w.K2Id, "Rekey", created.AddMonths(6), CaCertificateEntity.KindLinkNewWithOld));
        db.CaServiceUrls.AddRange(
            new CaServiceUrlEntity { CaCertificateId = w.G1b.CertificateId, PublicBaseUrl = BaseUrl },
            new CaServiceUrlEntity { CaCertificateId = w.G2.CertificateId, PublicBaseUrl = BaseUrl });
        if (generationRows)
        {
            db.CaKeyGenerations.AddRange(
                new CaKeyGenerationEntity
                {
                    CertificateAuthorityId = w.CaId, Generation = 1, KeyId = w.K1Id, KeyAlgorithm = "RSA 2048",
                    State = CaKeyGenerationEntity.StateRevocationOnly, HeadCertificateId = w.G1b.CertificateId,
                },
                new CaKeyGenerationEntity
                {
                    CertificateAuthorityId = w.CaId, Generation = 2, KeyId = w.K2Id, KeyAlgorithm = "RSA 2048",
                    State = CaKeyGenerationEntity.StateActive, HeadCertificateId = w.G2.CertificateId,
                    OcspResponderCertificateId = w.Responder2.CertificateId,
                });
        }
        if (estEnabled)
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = w.CaId, Protocol = "EST", IsEnabled = true });
        db.SaveChanges();
        return w;
    }

    /// <summary>
    /// The CA before any re-key: K1 only, renewed once, the CA row naming <see cref="G1b"/>. With
    /// <paramref name="generationRow"/> it has its generation 1, active, as the pass writes it;
    /// without, it is an install the pass has not reached.
    /// </summary>
    public static RekeyedCa Renewed(bool generationRow)
    {
        var w = new RekeyedCa();
        w.G1a = Row(w.K1.Certificate, null, isCa: true);
        w.G1bCertificate = w.K1.Issue(BigInteger.ValueOf(2), Subject, w.K1.KeyPair.Public, isCa: true);
        w.G1b = Row(w.G1bCertificate, null, isCa: true);
        w.LeafOldCertificate = w.K1.Issue(LeafOldSerial, "CN=old.acme.test");
        w.LeafOld = Row(w.LeafOldCertificate, w.G1a.CertificateId, isCa: false);

        using var db = w.Open();
        db.Certificates.AddRange(w.G1a, w.G1b, w.LeafOld);
        var ca = new CertificateAuthorityEntity { Id = w.CaId, Name = "Rekeyed CA", Label = Label, Type = "Root", IsEnabled = true, CertificateId = w.G1b.CertificateId };
        db.CertificateAuthorities.Add(ca);
        var created = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        db.CaCertificates.AddRange(
            History(w.CaId, w.G1a, w.K1Id, CaCertificateEntity.OriginInitial, created),
            History(w.CaId, w.G1b, w.K1Id, CaCertificateEntity.OriginRenewal, created.AddMonths(3)));
        db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = w.G1b.CertificateId, PublicBaseUrl = BaseUrl });
        db.SaveChanges();
        if (generationRow)
            Assert.Equal(1, CaCertificateHistory.EnsureGenerationRowsAsync(db).GetAwaiter().GetResult());
        return w;
    }
}

/// <summary>
/// <see cref="CaKeyRing"/>: which keys a CA has, which is active, which are in service and which
/// certificates belong to which key. Over a CA with one key its answers, and those of every
/// reader made generation-aware, are the answers of before generations existed; over the
/// hand-written two-generation rows of <see cref="RekeyedCa"/> they follow the key.
/// </summary>
public sealed class CaKeyRingTests
{
    // ── One key: the answers do not change ──────────────────────────────────────────────────

    /// <summary>Everything a generation-aware reader answers for a CA, as one comparable value.</summary>
    private static async Task<string> AnswersAsync(RekeyedCa w)
    {
        using var db = w.Open();
        var urls = await new CaServiceUrlService(db).ResolveForCaAsync(w.G1b.CertificateId);
        var signers = new DatabaseKeystoreCertificates(TestSigner.ScopesFor(w.Database), NullLogger<DatabaseKeystoreCertificates>.Instance)
            .GetSigners().Select(s => CertificateUtil.FormatSerialNumber(s.PublicCertificate.SerialNumber));
        return string.Join(" | ",
            string.Join(",", await CaKeyRing.InServiceHeadsAsync(db, w.CaId)),
            string.Join(",", await CaKeyRing.InServiceHeadsWithAsync(db, w.G1b.CertificateId)),
            await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(db, w.G1a.CertificateId),
            await IssuerChainResolver.CurrentSameKeyCertificateIdAsync(db, w.G1b.CertificateId),
            string.Join(",", (await IssuerChainResolver.SameKeyScopeAsync(db, w.G1a.CertificateId)).Select(id => id == w.G1a.CertificateId ? "G1A" : id == w.G1b.CertificateId ? "G1B" : id.ToString()).Order()),
            string.Join(",", (await IssuerChainResolver.CaCertificateIdsAsync(db, w.CaId)).Select(id => id == w.G1a.CertificateId ? "G1A" : id == w.G1b.CertificateId ? "G1B" : id.ToString()).Order()),
            await IssuerChainResolver.UnambiguousIssuerDnAsync(db, w.G1b.CertificateId),
            await CaKeyRing.ResolveLabelAsync(db, RekeyedCa.Label),
            await CaKeyRing.ResolveLabelAsync(db, RekeyedCa.Label + ".g2"),
            string.Join(",", urls.CdpUrls.Concat(urls.CaIssuerUrls).Concat(urls.OcspUrls)),
            string.Join(",", signers));
    }

    [Fact]
    public async Task With_one_key_every_answer_is_the_one_given_before_the_ca_had_a_generation_row()
    {
        var without = RekeyedCa.Renewed(generationRow: false);
        var with = RekeyedCa.Renewed(generationRow: true);

        var before = await AnswersAsync(without);
        var after = await AnswersAsync(with);

        // The two worlds differ only in their ids; with those mapped, the answers are the same.
        string Normalize(RekeyedCa w, string text) => text
            .Replace(w.CaId.ToString(), "CA").Replace(w.G1a.CertificateId.ToString(), "G1A").Replace(w.G1b.CertificateId.ToString(), "G1B")
            .Replace(w.LeafOld.CertificateId.ToString(), "LEAF");
        Assert.Equal(Normalize(without, before), Normalize(with, after));
        Assert.Contains($"{RekeyedCa.BaseUrl}/crl/{RekeyedCa.Label},{RekeyedCa.BaseUrl}/ca/{RekeyedCa.Label}", before);
    }

    [Fact]
    public async Task The_pass_gives_a_renewed_ca_one_active_generation_holding_both_certificates_of_its_key()
    {
        var w = RekeyedCa.Renewed(generationRow: true);
        using var db = w.Open();

        var generation = Assert.Single(await CaKeyRing.GenerationsAsync(db, w.CaId));
        Assert.Equal((1, CaKeyGenerationEntity.StateActive, w.G1b.CertificateId, w.K1Id), (generation.Generation, generation.State, generation.HeadCertificateId, generation.KeyId));
        Assert.Equal("RSA 2048", generation.KeyAlgorithm);
        Assert.Equal(new[] { w.G1a.CertificateId, w.G1b.CertificateId }, await CaKeyRing.CertificateIdsAsync(db, generation));
        Assert.Equal(generation.Id, (await CaKeyRing.GenerationOfCertificateAsync(db, w.G1a.CertificateId))?.Id);
        Assert.Equal(new CaKeyRing.HeadOf(w.CaId, null, RekeyedCa.Label, 1, true), await CaKeyRing.HeadAsync(db, w.G1b.CertificateId));
        Assert.Null(await CaKeyRing.HeadAsync(db, w.G1a.CertificateId));
        Assert.Equal(0, await CaCertificateHistory.EnsureGenerationRowsAsync(db));
    }

    [Fact]
    public async Task A_ca_with_no_generation_row_has_its_one_key_from_its_row()
    {
        var w = RekeyedCa.Renewed(generationRow: false);
        using var db = w.Open();

        Assert.Empty(await CaKeyRing.GenerationsAsync(db, w.CaId));
        Assert.Null(await CaKeyRing.ActiveAsync(db, w.CaId));
        Assert.Equal(new[] { w.G1b.CertificateId }, await CaKeyRing.InServiceHeadsAsync(db, w.CaId));
        Assert.Equal(new CaKeyRing.HeadOf(w.CaId, null, RekeyedCa.Label, 1, true), await CaKeyRing.HeadAsync(db, w.G1b.CertificateId));
        Assert.Empty(CaKeyRing.RetainedHeads(db));
    }

    // ── Two keys: the answers follow the key ────────────────────────────────────────────────

    [Fact]
    public async Task Two_generations_are_read_in_order_with_the_active_one_named_by_the_ca_row()
    {
        var w = RekeyedCa.AfterRekey();
        using var db = w.Open();

        var generations = await CaKeyRing.GenerationsAsync(db, w.CaId);
        Assert.Equal(new[] { (1, CaKeyGenerationEntity.StateRevocationOnly), (2, CaKeyGenerationEntity.StateActive) },
            generations.Select(g => (g.Generation, g.State)));
        Assert.Equal(2, (await CaKeyRing.ActiveAsync(db, w.CaId))!.Generation);
        Assert.Equal(new[] { w.G2.CertificateId, w.G1b.CertificateId }, await CaKeyRing.InServiceHeadsAsync(db, w.CaId));
        Assert.Equal(new[] { w.G2.CertificateId, w.G1b.CertificateId }, await CaKeyRing.InServiceHeadsWithAsync(db, w.G2.CertificateId));
        Assert.Equal(new[] { w.G1b.CertificateId }, await CaKeyRing.InServiceHeadsWithAsync(db, w.G1b.CertificateId));
        Assert.Equal(new[] { (w.CaId, w.G1b.CertificateId) }, CaKeyRing.RetainedHeads(db));
        Assert.Empty(CaKeyRing.RetainedHeads(db, [Guid.NewGuid()]));
    }

    [Fact]
    public async Task Each_certificate_belongs_to_the_generation_of_its_key_and_a_link_to_none_it_signs_under()
    {
        var w = RekeyedCa.AfterRekey();
        using var db = w.Open();
        var generations = await CaKeyRing.GenerationsAsync(db, w.CaId);

        Assert.Equal(new[] { w.G1a.CertificateId, w.G1b.CertificateId }, await CaKeyRing.CertificateIdsAsync(db, generations[0]));
        Assert.Equal(new[] { w.G2.CertificateId }, await CaKeyRing.CertificateIdsAsync(db, generations[1]));
        Assert.Equal(1, (await CaKeyRing.GenerationOfCertificateAsync(db, w.G1a.CertificateId))?.Generation);
        Assert.Equal(2, (await CaKeyRing.GenerationOfCertificateAsync(db, w.G2.CertificateId))?.Generation);
        Assert.Equal(1, (await CaKeyRing.NonActiveGenerationOfAsync(db, w.CaId, w.K1.Certificate))?.Generation);
        Assert.Null(await CaKeyRing.NonActiveGenerationOfAsync(db, w.CaId, w.G2Certificate));
    }

    [Fact]
    public async Task A_head_is_named_by_its_generation_and_the_label_stays_with_generation_one()
    {
        var w = RekeyedCa.AfterRekey();
        using var db = w.Open();

        Assert.Equal(new CaKeyRing.HeadOf(w.CaId, null, RekeyedCa.Label, 2, true), await CaKeyRing.HeadAsync(db, w.G2.CertificateId));
        Assert.Equal(new CaKeyRing.HeadOf(w.CaId, null, RekeyedCa.Label, 1, false), await CaKeyRing.HeadAsync(db, w.G1b.CertificateId));
        Assert.Null(await CaKeyRing.HeadAsync(db, w.G1a.CertificateId));

        Assert.Equal(w.G1b.CertificateId, await CaKeyRing.ResolveLabelAsync(db, RekeyedCa.Label));
        Assert.Equal(w.G2.CertificateId, await CaKeyRing.ResolveLabelAsync(db, RekeyedCa.Label + ".g2"));
        Assert.Null(await CaKeyRing.ResolveLabelAsync(db, RekeyedCa.Label + ".g1"));
        Assert.Null(await CaKeyRing.ResolveLabelAsync(db, RekeyedCa.Label + ".g3"));
        Assert.Null(await CaKeyRing.ResolveLabelAsync(db, "unknown.g2"));

        var services = new CaServiceUrlService(db);
        var newKey = await services.ResolveForCaAsync(w.G2.CertificateId);
        var oldKey = await services.ResolveForCaAsync(w.G1b.CertificateId);
        Assert.Equal(new[] { $"{RekeyedCa.BaseUrl}/crl/{RekeyedCa.Label}.g2" }, newKey.CdpUrls);
        Assert.Equal(new[] { $"{RekeyedCa.BaseUrl}/ca/{RekeyedCa.Label}.g2" }, newKey.CaIssuerUrls);
        Assert.Equal(new[] { $"{RekeyedCa.BaseUrl}/crl/{RekeyedCa.Label}" }, oldKey.CdpUrls);
        Assert.Equal(new[] { $"{RekeyedCa.BaseUrl}/ca/{RekeyedCa.Label}" }, oldKey.CaIssuerUrls);
    }

    [Fact]
    public async Task A_staged_key_is_served_by_its_generation_name_and_a_pending_or_abandoned_one_is_not()
    {
        var w = RekeyedCa.AfterRekey();
        using (var db = w.Open())
        {
            var g3 = new CaKeyGenerationEntity
            {
                CertificateAuthorityId = w.CaId, Generation = 3, KeyId = new string('3', 64), KeyAlgorithm = "ML-DSA-65",
                State = CaKeyGenerationEntity.StateStaged, HeadCertificateId = w.Link.CertificateId,
            };
            db.CaKeyGenerations.Add(g3);
            db.SaveChanges();
            Assert.Equal(w.Link.CertificateId, await CaKeyRing.ResolveLabelAsync(db, RekeyedCa.Label + ".g3"));
            foreach (var state in new[] { CaKeyGenerationEntity.StatePending, CaKeyGenerationEntity.StateAbandoned })
            {
                g3.State = state;
                db.SaveChanges();
                Assert.Null(await CaKeyRing.ResolveLabelAsync(db, RekeyedCa.Label + ".g3"));
            }
            // A staged key is not an anchor: what it issues is nothing yet.
            Assert.Equal(new[] { w.G2.CertificateId, w.G1b.CertificateId }, await CaKeyRing.InServiceHeadsAsync(db, w.CaId));
        }
    }

    [Fact]
    public async Task The_node_without_a_keystore_lists_the_old_key_as_a_signer_so_ocsp_finds_it()
    {
        var w = RekeyedCa.AfterRekey();
        var registry = new DatabaseKeystoreCertificates(TestSigner.ScopesFor(w.Database), NullLogger<DatabaseKeystoreCertificates>.Instance);

        var serials = registry.GetSigners().Select(s => s.PublicCertificate.SerialNumber).ToList();

        Assert.Equal(new[] { BigInteger.ValueOf(5), BigInteger.ValueOf(2) }, serials);
    }

    [Fact]
    public async Task An_est_client_issued_under_the_old_key_is_anchored_while_that_key_is_in_service()
    {
        var with = RekeyedCa.AfterRekey(estEnabled: true);
        var without = RekeyedCa.AfterRekey(generationRows: false, estEnabled: true);

        Assert.Equal(2, new EstTrustAnchorCache(with.Open, TimeSpan.FromMinutes(1)).LoadNow());
        Assert.Equal(1, new EstTrustAnchorCache(without.Open, TimeSpan.FromMinutes(1)).LoadNow());
        await Task.CompletedTask;
    }

    /// <summary><c>MtlsChainValidator.ValidateAgainstCredentialCaAsync</c>, reached as the API's other tests reach it.</summary>
    private static Task<bool> ValidateMtlsAsync(ModularCADbContext db, Guid signingCaId, X509Certificate2 clientCert, bool requireRevocationCheck)
    {
        var method = ApiAssembly.TypeNamed("ModularCA.API.Services.MtlsChainValidator")
            .GetMethod("ValidateAgainstCredentialCaAsync", System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)!;
        return (Task<bool>)method.Invoke(null, [db, signingCaId, clientCert, requireRevocationCheck, CancellationToken.None])!;
    }

    [Fact]
    public async Task An_mtls_credential_issued_under_the_old_key_validates_against_the_ca_and_one_from_elsewhere_does_not()
    {
        var w = RekeyedCa.AfterRekey();
        var without = RekeyedCa.AfterRekey(generationRows: false);
        var stranger = TestCaMaterial.CreateCa("CN=Rekeyed CA, O=Elsewhere");
        using var oldLeaf = X509CertificateLoader.LoadCertificate(w.LeafOldCertificate.GetEncoded());
        using var newLeaf = X509CertificateLoader.LoadCertificate(w.LeafNewCertificate.GetEncoded());
        using var strangerLeaf = X509CertificateLoader.LoadCertificate(stranger.Issue(BigInteger.ValueOf(7), "CN=old.acme.test").GetEncoded());
        using var withoutOldLeaf = X509CertificateLoader.LoadCertificate(without.LeafOldCertificate.GetEncoded());
        using var db = w.Open();
        using var dbWithout = without.Open();

        Assert.True(await ValidateMtlsAsync(db, w.CaId, newLeaf, requireRevocationCheck: false));
        Assert.True(await ValidateMtlsAsync(db, w.CaId, oldLeaf, requireRevocationCheck: false));
        Assert.False(await ValidateMtlsAsync(db, w.CaId, strangerLeaf, requireRevocationCheck: false));
        // Without the generation rows the CA has one key, its row's, as before generations existed.
        Assert.False(await ValidateMtlsAsync(dbWithout, without.CaId, withoutOldLeaf, requireRevocationCheck: false));
    }

    // ── OCSP: the responder of the key the request names ────────────────────────────────────

    /// <summary>
    /// A signer that holds the given keys and signs anything with them: the stand-in for the
    /// signer's policy for a key that is no longer active, which arrives with re-key. Everything
    /// else is not called by the responder.
    /// </summary>
    private sealed class HoldingSigner(Guid caId, IReadOnlyDictionary<Guid, AsymmetricCipherKeyPair> keys) : ISigningService
    {
        public List<Guid> Signed { get; } = [];

        public Task<IReadOnlyList<KeyInfo>> ListKeysAsync(SigningContext context, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<KeyInfo>>(keys.Select(k => new KeyInfo(new KeyRef(k.Key),
                KeyCodec.SubjectPublicKeyInfoOf(k.Value.Public).GetDerEncoded(), KeyKind.Ca, caId, null, SignerHealth.SoftwareBackend)).ToList());

        public Task<byte[]> SignAsync(KeyRef key, SignatureAlgorithm algorithm, byte[] data, SigningContext context, CancellationToken cancellationToken = default)
        {
            Signed.Add(key.CertificateId);
            var calculator = new PrivateKeySignatureFactory(algorithm, keys[key.CertificateId].Private).CreateCalculator();
            using (var stream = calculator.Stream)
                stream.Write(data);
            return Task.FromResult(((Org.BouncyCastle.Crypto.IBlockResult)calculator.GetResult()).Collect());
        }

        public Task<byte[]> SignSshCertificateAsync(SshCertificateRequest request, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> DecryptAsync(KeyRef key, byte[] enveloped, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<GeneratedKey> GenerateKeyAsync(KeySpec spec, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<KeyRef> ImportKeyAsync(KeyMaterial material, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task CommitKeyAsync(KeyRef key, Guid certificateId, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> ExportKeyAsync(KeyRef key, ExportWrap wrap, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> WrapSecretAsync(SecretKind kind, byte[] secret, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> UnwrapSecretAsync(byte[] wrapped, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> WrapBoundSecretAsync(SecretKind kind, string binding, byte[] secret, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> UnwrapBoundSecretAsync(byte[] wrapped, string binding, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task RetireKeyAsync(KeyRef key, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<SignerHealth> HealthAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    [Fact]
    public async Task Ocsp_answers_for_each_key_with_that_key_s_generation_and_responder()
    {
        var w = RekeyedCa.AfterRekey();
        var keystore = new TestKeystore(
            (w.G2Certificate, new ModularCA.Keystore.Adapters.SoftwarePrivateKeyHandle(w.K2.KeyPair.Private)),
            (w.G1bCertificate, new ModularCA.Keystore.Adapters.SoftwarePrivateKeyHandle(w.K1.KeyPair.Private)));
        var signer = new HoldingSigner(w.CaId, new Dictionary<Guid, AsymmetricCipherKeyPair>
        {
            [w.G1b.CertificateId] = w.K1.KeyPair,
            [w.G2.CertificateId] = w.K2.KeyPair,
            [w.Responder2.CertificateId] = w.K2.KeyPair,
        });
        using var db = w.Open();
        var responder = new OcspResponderService(db, keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(new SecurityPolicyEntity { AllowCaDirectSigning = true }), signer);

        // The old key: generation 1 has no delegated responder, so the old key answers itself,
        // and finds the leaf it issued under its first certificate.
        var oldAnswer = new OcspResp(await responder.ProcessOcspRequestAsync(w.K1.BuildOcspRequest(RekeyedCa.LeafOldSerial), null, new OcspProcessingResult()));
        Assert.Equal(OcspRespStatus.Successful, oldAnswer.Status);
        var basic = (BasicOcspResp)oldAnswer.GetResponseObject();
        Assert.True(basic.Verify(w.K1.KeyPair.Public));
        Assert.Null(Assert.Single(basic.Responses).GetCertStatus());
        Assert.Equal(new[] { w.G1b.CertificateId }, signer.Signed);

        // The active key is answered for by the CA row's responder, which here is not one.
        var newAnswer = new OcspResp(await responder.ProcessOcspRequestAsync(w.K2.BuildOcspRequest(RekeyedCa.LeafNewSerial), null, new OcspProcessingResult()));
        Assert.Equal(OcspRespStatus.Unauthorized, newAnswer.Status);
        Assert.Single(signer.Signed);
    }

    // ── Creation, renewal and the signer ────────────────────────────────────────────────────

    [Fact]
    public async Task A_created_root_and_intermediate_each_have_one_active_generation_mirroring_their_row_and_renewal_moves_its_head()
    {
        await using var world = new CaCertificateRenewalTests.World();
        var w = world.W;
        var root = await w.CreateRootAsync("Generation Root", null, null);
        var intermediate = await w.CreateIntermediateAsync(root, "Generation Sub", null, null);

        foreach (var caId in new[] { root.Id, intermediate.Id })
        {
            using var db = w.World.OpenDb();
            var ca = db.CertificateAuthorities.Single(c => c.Id == caId);
            var generation = Assert.Single(db.CaKeyGenerations.Where(g => g.CertificateAuthorityId == caId).ToList());
            Assert.Equal((1, CaKeyGenerationEntity.StateActive, ca.CertificateId!.Value), (generation.Generation, generation.State, generation.HeadCertificateId));
            Assert.Equal((ca.OcspResponderCertificateId, ca.TsaCertificateId, ca.CmpSigningCertificateId, ca.KeyStorageType),
                (generation.OcspResponderCertificateId, generation.TsaCertificateId, generation.CmpSigningCertificateId, generation.KeyStorageType));
            Assert.NotNull(generation.OcspResponderCertificateId);
            Assert.Equal(CaKeyRing.KeyIdOf(world.Certificate(ca.CertificateId)), generation.KeyId);
            Assert.Equal("ECDSA P-256", generation.KeyAlgorithm);
        }

        var first = world.Ca(root.Id).CertificateId!.Value;
        var renewed = await world.RenewAsync(world.Ca(root.Id));
        using (var db = w.World.OpenDb())
        {
            var generation = Assert.Single(db.CaKeyGenerations.Where(g => g.CertificateAuthorityId == root.Id).ToList());
            Assert.Equal((CaKeyGenerationEntity.StateActive, renewed.Renewed.CertificateId), (generation.State, generation.HeadCertificateId));
            Assert.Equal(new[] { first, renewed.Renewed.CertificateId }, await CaKeyRing.CertificateIdsAsync(db, generation));
        }
    }

    [Fact]
    public async Task A_renewal_of_a_ca_the_pass_has_not_reached_writes_its_generation_with_the_renewed_head()
    {
        await using var world = new CaCertificateRenewalTests.World();
        var w = world.W;
        var root = await w.CreateRootAsync("Unrecorded Root", null, null);
        using (var db = w.World.OpenDb())
        {
            db.CaKeyGenerations.RemoveRange(db.CaKeyGenerations.Where(g => g.CertificateAuthorityId == root.Id));
            db.SaveChanges();
        }
        w.Db.ChangeTracker.Clear();

        var renewed = await world.RenewAsync(world.Ca(root.Id));

        using var check = w.World.OpenDb();
        var generation = Assert.Single(check.CaKeyGenerations.Where(g => g.CertificateAuthorityId == root.Id).ToList());
        Assert.Equal((1, CaKeyGenerationEntity.StateActive, renewed.Renewed.CertificateId), (generation.Generation, generation.State, generation.HeadCertificateId));
        Assert.Equal(check.CaCertificates.Single(h => h.CertificateId == root.CertificateId).ActivatedAt, generation.ActivatedAt);
    }

    [Fact]
    public async Task The_signer_classifies_a_key_with_its_generation_and_a_key_that_is_not_active_signs_only_revocation()
    {
        var world = SignerTestWorld.Create();
        using (var scope = world.Scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            // The orphan certificate stands in for generation 1 of ca-rsa, a key it no longer issues with.
            db.CaKeyGenerations.AddRange(
                new CaKeyGenerationEntity
                {
                    CertificateAuthorityId = world.CaRsaId, Generation = 1, KeyId = new string('1', 64), KeyAlgorithm = "RSA 2048",
                    State = CaKeyGenerationEntity.StateRevocationOnly, HeadCertificateId = world["orphan"].Ref.CertificateId,
                },
                new CaKeyGenerationEntity
                {
                    CertificateAuthorityId = world.CaRsaId, Generation = 2, KeyId = new string('2', 64), KeyAlgorithm = "RSA 2048",
                    State = CaKeyGenerationEntity.StateActive, HeadCertificateId = world["ca-rsa"].Ref.CertificateId,
                });
            db.SaveChanges();
        }
        var signer = (ModularCA.Keystore.Signing.InProcessSigningService)world.CreateInProcessSigner();

        Assert.Equal(new ModularCA.Keystore.Signing.SignerKeyGeneration(world.CaRsaId, 2, CaKeyGenerationEntity.StateActive, world["ca-rsa"].Ref.CertificateId),
            await signer.KeyGenerationAsync(world["ca-rsa"].Ref));
        Assert.Equal(new ModularCA.Keystore.Signing.SignerKeyGeneration(world.CaRsaId, 2, CaKeyGenerationEntity.StateActive, world["ca-rsa"].Ref.CertificateId),
            await signer.KeyGenerationAsync(world["ocsp"].Ref));
        Assert.Equal(new ModularCA.Keystore.Signing.SignerKeyGeneration(world.CaRsaId, 1, CaKeyGenerationEntity.StateRevocationOnly, world["orphan"].Ref.CertificateId),
            await signer.KeyGenerationAsync(world["orphan"].Ref));
        Assert.Null(await signer.KeyGenerationAsync(world["ca-ec"].Ref));

        // Slice 2: a revocation-only key is a CA key that signs CRLs and OCSP only.
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.SignAsync(world["orphan"].Ref,
            SignatureAlgorithm.FromName("SHA256withRSA"), [1, 2, 3], SigningContext.ForCa("test", SigningPurpose.Scep, world.CaRsaId, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, refused.Reason);
        var listed = await signer.ListKeysAsync(SigningContext.ForCa("test", SigningPurpose.Certificate, world.CaRsaId, world.SpaceA));
        Assert.Equal(CaKeyGenerationEntity.StateActive, Assert.Single(listed, k => k.Key.CertificateId == world["ca-rsa"].Ref.CertificateId).State);
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, Assert.Single(listed, k => k.Key.CertificateId == world["orphan"].Ref.CertificateId).State);
    }
}
