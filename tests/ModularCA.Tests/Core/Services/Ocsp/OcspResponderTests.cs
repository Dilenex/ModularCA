using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Xunit;

namespace ModularCA.Tests.Core.Services.Ocsp;

/// <summary>
/// End-to-end cover for the OCSP responder: a real CA key, a real DER OCSPRequest, and the
/// signed DER response parsed back.
/// <para>
/// This component had no tests at all, which is how it came to report every CA certificate as
/// revoked. The status lookup carried a <c>.Where(c =&gt; !c.IsCA)</c> on the premise that "OCSP
/// is for subscriber certs" — but RFC 6960 covers everything an issuer has issued, and
/// intermediates are exactly what relying parties check when they follow the AIA on a leaf. The
/// filter meant the query found no row, fell into the "never issued" branch, and since the signer
/// matched, answered <c>revoked(certificateHold)</c> under the extended-revoke extension. Any
/// client checking an intermediate rejected the whole chain.
/// </para>
/// <para>
/// A wrong "good" is the worst answer an OCSP responder can give and a wrong "revoked" is the
/// most disruptive, so these assert the exact status rather than merely that a response came
/// back.
/// </para>
/// </summary>
public class OcspResponderTests
{
    private static readonly BigInteger LeafSerial = new("112233445566", 16);
    private static readonly BigInteger IntermediateSerial = new("AABBCCDDEE", 16);
    private static readonly BigInteger NeverIssuedSerial = new("DEADBEEF", 16);

    /// <summary>
    /// Seeds the rows the responder needs: a CertificateAuthorities row whose Certificate's
    /// SubjectDN matches the signer, plus one Certificates row per certificate under test.
    /// <paramref name="seedFirst"/> stores rows before the CA's, so they come first in a scan.
    /// <paramref name="keystore"/> is the CA alone as signer when null.
    /// </summary>
    private static (ModularCA.Database.ModularCADbContext Db, OcspResponderService Service) Build(
        TestCaMaterial ca,
        Action<ModularCA.Database.ModularCADbContext, Guid> seedCertificates,
        SecurityPolicyEntity? policy = null,
        Action<ModularCA.Database.ModularCADbContext>? seedFirst = null,
        TestKeystore? keystore = null)
    {
        var databaseName = $"ocsp-{Guid.NewGuid():N}";
        var db = InMemoryDbContextFactory.Create(databaseName);
        if (seedFirst != null)
        {
            seedFirst(db);
            db.SaveChanges();
        }

        var caCertId = Guid.NewGuid();
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = caCertId,
            SerialNumber = CertificateUtil.FormatSerialNumber(ca.Certificate.SerialNumber),
            SubjectDN = ca.SubjectDn,
            Issuer = ca.SubjectDn,
            IsCA = true,
            Pem = CertificateUtil.ConvertDerToPem(ca.Certificate.GetEncoded(), "CERTIFICATE"),
            RawCertificate = ca.Certificate.GetEncoded(),
            NotBefore = ca.Certificate.NotBefore,
            NotAfter = ca.Certificate.NotAfter,
        });

        db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(),
            Name = "test-ca",
            Label = "test-ca",
            IsEnabled = true,
            CertificateId = caCertId,
        });

        seedCertificates(db, caCertId);
        db.SaveChanges();

        keystore ??= new TestKeystore(ca.AsSigner());
        var service = new OcspResponderService(
            db,
            keystore,
            NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(policy ?? DefaultPolicy()),
            TestSigner.Over(keystore, databaseName));

        return (db, service);
    }

    /// <summary>
    /// SecurityPolicyEntity.AllowCaDirectSigning defaults to FALSE, so without a delegated
    /// responder the resolver correctly answers "unauthorized" rather than reaching for the CA's
    /// own key. These tests exercise status determination, not responder provisioning, so they
    /// opt into CA-direct signing explicitly — which is also a useful reminder that a deployment
    /// with neither a delegated responder nor this flag answers nothing at all.
    /// </summary>
    private static SecurityPolicyEntity DefaultPolicy() => new() { AllowCaDirectSigning = true };

    /// <summary>Adds a Certificates row for a certificate this CA issued.</summary>
    private static CertificateEntity Row(TestCaMaterial ca, Guid caCertId, BigInteger serial,
        string subject, bool isCa, bool revoked = false, DateTime? revokedAt = null)
        => new()
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(serial),
            SubjectDN = subject,
            Issuer = ca.SubjectDn,
            IssuerCertificateId = caCertId,
            IsCA = isCa,
            Revoked = revoked,
            RevocationDate = revokedAt,
            NotBefore = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            NotAfter = new DateTime(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        };

    /// <summary>Runs a request through the responder and returns the single certificate status.</summary>
    private static async Task<object?> StatusForAsync(OcspResponderService service, TestCaMaterial ca, BigInteger serial)
    {
        var der = ca.BuildOcspRequest(serial);
        var result = new OcspProcessingResult();

        var responseDer = await service.ProcessOcspRequestAsync(der, "test-ca", result);

        var resp = new OcspResp(responseDer);
        Assert.Equal(OcspRespStatus.Successful, resp.Status);

        var basic = (BasicOcspResp)resp.GetResponseObject();
        var single = Assert.Single(basic.Responses);
        return single.GetCertStatus();   // null == good
    }

    /// <summary>
    /// Whether the responder reports a revoked certificate revoked, before and after
    /// <paramref name="upgrade"/>, when the certificate is recorded twice: revoked on a row in the
    /// minimal form of 0.4.5 and good on a row in whole octets (<see cref="SerialRecordedTwice"/>).
    /// Any answer other than good or revoked fails.
    /// </summary>
    /// <param name="upgrade">The upgrade to 0.4.6, applied to this fixture's database.</param>
    internal static async Task<(bool Before, bool After)> RevokedAcrossAsync(SerialUpgrade upgrade)
    {
        var serial = new BigInteger("02C06F12AB34", 16);
        var ca = TestCaMaterial.CreateCa();
        (Guid Revoked, Guid Duplicate) pair = default;
        var (db, service) = Build(ca, (d, caId) =>
        {
            var row = Row(ca, caId, serial, "CN=leaf.example.test", isCa: false);
            d.Certificates.Add(row);
            pair = SerialRecordedTwice.Record(d, row);
        });

        using (db)
        {
            var before = Revoked(await StatusForAsync(service, ca, serial));
            await upgrade(db, pair.Revoked, pair.Duplicate);
            return (before, Revoked(await StatusForAsync(service, ca, serial)));
        }

        static bool Revoked(object? status)
        {
            if (status == null)
                return false;
            Assert.IsType<RevokedStatus>(status);
            return true;
        }
    }

    // ── The regression ───────────────────────────────────────────────────────

    /// <summary>
    /// An unrevoked intermediate must answer <c>good</c>. Before the fix this returned
    /// <c>revoked</c>, so any client following AIA up the chain rejected it.
    /// </summary>
    [Fact]
    public async Task Unrevoked_intermediate_CA_is_reported_good()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, IntermediateSerial, "CN=Test Intermediate", isCa: true)));

        using (db)
        {
            var status = await StatusForAsync(service, ca, IntermediateSerial);
            Assert.Null(status);   // good
        }
    }

    /// <summary>A revoked intermediate must still answer revoked — the fix must not over-correct.</summary>
    [Fact]
    public async Task Revoked_intermediate_CA_is_reported_revoked()
    {
        var ca = TestCaMaterial.CreateCa();
        var revokedAt = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, IntermediateSerial, "CN=Test Intermediate",
                isCa: true, revoked: true, revokedAt: revokedAt)));

        using (db)
        {
            var status = await StatusForAsync(service, ca, IntermediateSerial);
            var revoked = Assert.IsType<RevokedStatus>(status);
            Assert.Equal(revokedAt, revoked.RevocationTime.ToUniversalTime());
        }
    }

    /// <summary>
    /// Two CAs can share a subject DN: a rename changes a CA's name, not its CN. After matching
    /// the signer by issuer key hash, the responder found the CA row by subject DN, so here it
    /// found the other, disabled CA, stored first, and refused to answer for this one. It now
    /// finds the CA whose certificate the signer is.
    /// </summary>
    [Fact]
    public async Task The_ca_is_found_by_its_certificate_not_by_a_shared_subject_dn()
    {
        var ca = TestCaMaterial.CreateCa();
        var twin = TestCaMaterial.CreateCa(ca.SubjectDn);
        var (db, service) = Build(ca,
            (d, caId) => d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.com", isCa: false)),
            seedFirst: d =>
            {
                var twinCertId = Guid.NewGuid();
                d.Certificates.Add(new CertificateEntity
                {
                    CertificateId = twinCertId,
                    SerialNumber = CertificateUtil.FormatSerialNumber(twin.Certificate.SerialNumber),
                    SubjectDN = twin.SubjectDn,
                    Issuer = twin.SubjectDn + ", OU=Other Root",
                    IsCA = true,
                    Pem = CertificateUtil.ConvertDerToPem(twin.Certificate.GetEncoded(), "CERTIFICATE"),
                    RawCertificate = twin.Certificate.GetEncoded(),
                    NotBefore = twin.Certificate.NotBefore,
                    NotAfter = twin.Certificate.NotAfter,
                });
                d.CertificateAuthorities.Add(new CertificateAuthorityEntity
                {
                    Id = Guid.NewGuid(), Name = "renamed-twin", Label = "twin", IsEnabled = false, CertificateId = twinCertId,
                });
            });

        using (db)
        {
            var status = await StatusForAsync(service, ca, LeafSerial);
            Assert.Null(status);   // good, answered by test-ca
        }
    }

    /// <summary>
    /// Bug hunt 2026-11, X5: the result's CA label is a metric label, so it is the resolved CA's
    /// own label or empty, never what the URL said. Each label an unauthenticated client made up
    /// used to become a time series that lived as long as the process.
    /// </summary>
    [Fact]
    public async Task The_result_names_the_resolved_ca_never_the_label_in_the_url()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, IntermediateSerial, "CN=Test Intermediate", isCa: true)));

        using (db)
        {
            var resolved = new OcspProcessingResult();
            await service.ProcessOcspRequestAsync(ca.BuildOcspRequest(IntermediateSerial), "test-ca", resolved);
            Assert.Equal("test-ca", resolved.CaLabel);

            var madeUp = new OcspProcessingResult();
            await service.ProcessOcspRequestAsync(ca.BuildOcspRequest(IntermediateSerial), "made-up-" + Guid.NewGuid().ToString("N"), madeUp);
            Assert.Equal(string.Empty, madeUp.CaLabel);

            var garbage = new OcspProcessingResult();
            await service.ProcessOcspRequestAsync([0x30, 0x00], "made-up-" + Guid.NewGuid().ToString("N"), garbage);
            Assert.Equal(string.Empty, garbage.CaLabel);
        }
    }

    /// <summary>The SCEP operation label is one of a fixed set, whatever the query string says.</summary>
    [Theory]
    [InlineData("GetCACert", "GetCACert")]
    [InlineData("getcacaps", "GetCACaps")]
    [InlineData("PKIOPERATION", "PKIOperation")]
    [InlineData("anything-else-0001", "other")]
    [InlineData(null, "other")]
    public void Scep_operation_labels_are_a_fixed_set(string? operation, string label)
        => Assert.Equal(label, ModularCA.Core.Services.MetricsService.ScepOperationLabel(operation));

    // ── Baseline behaviour that must not regress ─────────────────────────────

    [Fact]
    public async Task Unrevoked_leaf_is_reported_good()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test", isCa: false)));

        using (db)
        {
            Assert.Null(await StatusForAsync(service, ca, LeafSerial));
        }
    }

    [Fact]
    public async Task Revoked_leaf_is_reported_revoked()
    {
        var ca = TestCaMaterial.CreateCa();
        var revokedAt = new DateTime(2026, 3, 2, 9, 30, 0, DateTimeKind.Utc);
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test",
                isCa: false, revoked: true, revokedAt: revokedAt)));

        using (db)
        {
            var revoked = Assert.IsType<RevokedStatus>(await StatusForAsync(service, ca, LeafSerial));
            Assert.Equal(revokedAt, revoked.RevocationTime.ToUniversalTime());
        }
    }

    /// <summary>
    /// The row holds the serial in whole octets, written here as text and not through the
    /// formatter, so the test fails if the responder ever looks under another form. A first
    /// octet below 0x10 is the case the minimal form of 0.4.5 wrote differently (about one
    /// serial in sixteen), and a miss on this path reads as "never issued" or, worse, lets a
    /// stale "good" stand; a serial with the top bit set is the case DER puts a zero octet on.
    /// </summary>
    [Theory]
    [InlineData("02C06F12AB34")]
    [InlineData("0F")]
    [InlineData("0100")]
    [InlineData("FF0102")]
    public async Task A_revoked_certificate_is_reported_revoked_whatever_its_first_octet(string storedSerial)
    {
        var serial = new BigInteger(storedSerial, 16);
        Assert.Equal(storedSerial, CertificateUtil.FormatSerialNumber(serial));
        var ca = TestCaMaterial.CreateCa();
        var revokedAt = new DateTime(2026, 3, 2, 9, 30, 0, DateTimeKind.Utc);
        var (db, service) = Build(ca, (d, caId) =>
        {
            var row = Row(ca, caId, serial, "CN=leaf.example.test", isCa: false, revoked: true, revokedAt: revokedAt);
            row.SerialNumber = storedSerial;
            d.Certificates.Add(row);
        });

        using (db)
        {
            var revoked = Assert.IsType<RevokedStatus>(await StatusForAsync(service, ca, serial));
            Assert.Equal(revokedAt, revoked.RevocationTime.ToUniversalTime());
        }
    }

    /// <summary>The same serials, not revoked, are good: the row is found, not answered as never issued.</summary>
    [Theory]
    [InlineData("02C06F12AB34")]
    [InlineData("0F")]
    [InlineData("FF0102")]
    public async Task An_unrevoked_certificate_is_reported_good_whatever_its_first_octet(string storedSerial)
    {
        var serial = new BigInteger(storedSerial, 16);
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caId) =>
        {
            var row = Row(ca, caId, serial, "CN=leaf.example.test", isCa: false);
            row.SerialNumber = storedSerial;
            d.Certificates.Add(row);
        });

        using (db)
        {
            Assert.Null(await StatusForAsync(service, ca, serial));
        }
    }

    /// <summary>
    /// A serial this CA never issued gets RFC 6960 4.4.8 extended revoke, not "good" — the
    /// responder is authoritative for its own issuer namespace, so silence would be a wrong
    /// "unknown" that a client might treat as acceptable.
    /// </summary>
    [Fact]
    public async Task Never_issued_serial_gets_extended_revoke_not_good()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (_, _) => { });

        using (db)
        {
            var status = await StatusForAsync(service, ca, NeverIssuedSerial);
            var revoked = Assert.IsType<RevokedStatus>(status);
            Assert.Equal(new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                revoked.RevocationTime.ToUniversalTime());
        }
    }

    /// <summary>
    /// The data-integrity guard: a row marked revoked with no RevocationDate must fail the whole
    /// response rather than have a date synthesized, which would let backdated signatures look
    /// valid after revocation.
    /// </summary>
    [Fact]
    public async Task Revoked_row_with_no_revocation_date_yields_internal_error()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test",
                isCa: false, revoked: true, revokedAt: null)));

        using (db)
        {
            var result = new OcspProcessingResult();
            var responseDer = await service.ProcessOcspRequestAsync(
                ca.BuildOcspRequest(LeafSerial), "test-ca", result);

            Assert.Equal(OcspRespStatus.InternalError, new OcspResp(responseDer).Status);
        }
    }

    /// <summary>
    /// OCSP switched off for one CA in its protocol configuration answers <c>tryLater</c> on every
    /// route: the check is in the responder, which the bare <c>/ocsp</c> route (no label) and the
    /// per-CA routes (the CA's label) all call.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("test-ca")]
    public async Task A_ca_with_ocsp_switched_off_in_its_protocol_config_does_not_answer(string? routeLabel)
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caCertId) =>
        {
            d.Certificates.Add(Row(ca, caCertId, LeafSerial, "CN=leaf.example.test", isCa: false));
            d.CaProtocolConfigs.Add(new CaProtocolConfigEntity
            {
                CaId = d.CertificateAuthorities.Local.Single().Id,
                Protocol = "OCSP",
                IsEnabled = false,
            });
        });

        using (db)
        {
            var result = new OcspProcessingResult();
            var responseDer = await service.ProcessOcspRequestAsync(ca.BuildOcspRequest(LeafSerial), routeLabel, result);
            Assert.Equal(OcspRespStatus.TryLater, new OcspResp(responseDer).Status);

            // Switched back on, the same request on the same route is answered.
            db.CaProtocolConfigs.Single().IsEnabled = true;
            db.SaveChanges();
            responseDer = await service.ProcessOcspRequestAsync(ca.BuildOcspRequest(LeafSerial), routeLabel, new OcspProcessingResult());
            Assert.Equal(OcspRespStatus.Successful, new OcspResp(responseDer).Status);
        }
    }

    /// <summary>A superseded certificate of <paramref name="ca"/> over the same key and name.</summary>
    private static CertificateEntity SupersededSameKeyRow(TestCaMaterial ca)
    {
        var old = ca.Issue(BigInteger.ValueOf(99), ca.SubjectDn, ca.KeyPair.Public, isCa: true);
        return new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(old.SerialNumber),
            SubjectDN = ca.SubjectDn,
            Issuer = ca.SubjectDn,
            IsCA = true,
            Pem = CertificateUtil.ConvertDerToPem(old.GetEncoded(), "CERTIFICATE"),
            RawCertificate = old.GetEncoded(),
            NotBefore = old.NotBefore,
            NotAfter = old.NotAfter,
        };
    }

    /// <summary>
    /// A row the issuer backfill linked to a superseded certificate of the same CA, with the same
    /// key, is still answered for. Matching only the CA's current certificate id reported it as
    /// never issued (extended revoke) when good, and hid its revocation when revoked.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_row_linked_to_a_superseded_same_key_ca_certificate_is_answered(bool revoked)
    {
        var ca = TestCaMaterial.CreateCa();
        var revokedAt = new DateTime(2026, 4, 1, 8, 0, 0, DateTimeKind.Utc);
        var (db, service) = Build(ca, (d, _) =>
        {
            var superseded = SupersededSameKeyRow(ca);
            d.Certificates.Add(superseded);
            d.Certificates.Add(Row(ca, superseded.CertificateId, LeafSerial, "CN=legacy.example.test",
                isCa: false, revoked: revoked, revokedAt: revoked ? revokedAt : null));
        });

        using (db)
        {
            var status = await StatusForAsync(service, ca, LeafSerial);
            if (revoked)
                Assert.Equal(revokedAt, Assert.IsType<RevokedStatus>(status).RevocationTime.ToUniversalTime());
            else
                Assert.Null(status);
        }
    }

    /// <summary>A certificate of <paramref name="ca"/> over its own key and name whose validity ended a year ago: the earlier certificate a renewal leaves behind.</summary>
    private static Org.BouncyCastle.X509.X509Certificate ExpiredSameKeyCertificate(TestCaMaterial ca)
    {
        var name = new Org.BouncyCastle.Asn1.X509.X509Name(ca.SubjectDn);
        var gen = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(77));
        gen.SetIssuerDN(name);
        gen.SetSubjectDN(name);
        gen.SetNotBefore(DateTime.UtcNow.AddYears(-3));
        gen.SetNotAfter(DateTime.UtcNow.AddYears(-1));
        gen.SetSubjectPublicKeyInfo(ModularCA.Shared.Signing.KeyCodec.SubjectPublicKeyInfoOf(ca.KeyPair.Public));
        gen.AddExtension(Org.BouncyCastle.Asn1.X509.X509Extensions.BasicConstraints, true, new Org.BouncyCastle.Asn1.X509.BasicConstraints(true));
        return gen.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("SHA256WITHRSA", ca.KeyPair.Private));
    }

    /// <summary>
    /// After a renewal the signer list holds the CA's earlier certificate, expired, ahead of the
    /// current one over the same key. The expired one matches the request's hashes too; it used
    /// to end the search with tryLater. It is passed over, and the current one answers.
    /// </summary>
    [Fact]
    public async Task An_expired_signer_over_the_same_key_listed_first_is_passed_over()
    {
        var ca = TestCaMaterial.CreateCa();
        var signer = ca.AsSigner();
        var keystore = new TestKeystore((ExpiredSameKeyCertificate(ca), signer.Handle), signer);
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test", isCa: false)), keystore: keystore);

        using (db)
            Assert.Null(await StatusForAsync(service, ca, LeafSerial));
    }

    /// <summary>When the only signer that matches is outside its validity window, the answer is still tryLater.</summary>
    [Fact]
    public async Task Only_an_expired_matching_signer_answers_try_later()
    {
        var ca = TestCaMaterial.CreateCa();
        var keystore = new TestKeystore((ExpiredSameKeyCertificate(ca), ca.AsSigner().Handle));
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test", isCa: false)), keystore: keystore);

        using (db)
        {
            var response = new OcspResp(await service.ProcessOcspRequestAsync(ca.BuildOcspRequest(LeafSerial), "test-ca", new OcspProcessingResult()));
            Assert.Equal(OcspRespStatus.TryLater, response.Status);
        }
    }

    // ── Nonce echo ───────────────────────────────────────────────────────────

    /// <summary>
    /// The response nonce must equal the request nonce BYTE FOR BYTE.
    /// <para>
    /// RFC 6960 §4.4.1 binds a response to its request with the nonce, and clients compare the
    /// extension values directly — OpenSSL's <c>OCSP_check_nonce</c> does exactly that. The
    /// responder used to rebuild the extension from the UNWRAPPED nonce, emitting one DER layer
    /// too few: a request nonce of <c>0410CF03…</c> came back as <c>CF03…</c>. Every client that
    /// sends a nonce and verifies the response — the default for <c>openssl ocsp</c> — got
    /// "Nonce Verify error" and treated a perfectly good response as untrustworthy.
    /// </para>
    /// <para>
    /// It survived earlier testing because <c>-noverify</c> skips the nonce check, and the harness
    /// sent no nonce at all. Asserting on the raw extension value is the point: comparing the
    /// unwrapped bytes would have passed against the broken code.
    /// </para>
    /// </summary>
    [Fact]
    public async Task Response_echoes_the_request_nonce_byte_for_byte()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test", isCa: false)));
        using (db)
        {
            var nonce = Enumerable.Range(0, 16).Select(i => (byte)(0xC0 + i)).ToArray();
            var der = ca.BuildOcspRequestWithNonce(LeafSerial, nonce, out var requestExtValue);

            var responseDer = await service.ProcessOcspRequestAsync(der, "test-ca", new OcspProcessingResult());
            var basic = (BasicOcspResp)new OcspResp(responseDer).GetResponseObject();

            var responseExtValue = basic.ResponseExtensions?.GetExtension(
                Org.BouncyCastle.Asn1.Ocsp.OcspObjectIdentifiers.PkixOcspNonce)?.Value;

            Assert.NotNull(responseExtValue);
            Assert.Equal(requestExtValue.GetOctets(), responseExtValue!.GetOctets());
        }
    }

    /// <summary>A request without a nonce must not gain one in the response.</summary>
    [Fact]
    public async Task Response_carries_no_nonce_when_the_request_had_none()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test", isCa: false)));
        using (db)
        {
            var responseDer = await service.ProcessOcspRequestAsync(
                ca.BuildOcspRequest(LeafSerial), "test-ca", new OcspProcessingResult());
            var basic = (BasicOcspResp)new OcspResp(responseDer).GetResponseObject();

            Assert.Null(basic.ResponseExtensions?.GetExtension(
                Org.BouncyCastle.Asn1.Ocsp.OcspObjectIdentifiers.PkixOcspNonce));
        }
    }

    // ── Multi-request issuer scope ───────────────────────────────────────────

    /// <summary>Builds one OCSPRequest carrying a single request per (issuer, serial) pair, in order.</summary>
    private static byte[] BuildMultiRequest(params (TestCaMaterial Issuer, BigInteger Serial, string HashAlg)[] entries)
    {
        var gen = new OcspReqGenerator();
        foreach (var (issuer, serial, hashAlg) in entries)
        {
#pragma warning disable CS0618 // No non-deprecated CertificateID overload exists; the responder uses the same one.
            gen.AddRequest(new CertificateID(hashAlg, issuer.Certificate, serial));
#pragma warning restore CS0618
        }
        return gen.Generate().GetEncoded();
    }

    /// <summary>
    /// Bug hunt 2026-11: every single request in an OCSPRequest was answered in the first
    /// request's issuer scope. A second request naming another issuer was looked up among the
    /// first CA's certificates and answered under the first CA's responder: here, the serial of a
    /// certificate test-ca issued, asked about under a foreign issuer's CertID, came back "good",
    /// signed for a CertID the responder is not authorized for (RFC 6960 §4.2.2.2). A request
    /// that spans issuers is now refused as a whole with <c>unauthorized</c>.
    /// </summary>
    [Fact]
    public async Task A_request_naming_a_second_issuer_is_refused_as_unauthorized()
    {
        var ca = TestCaMaterial.CreateCa();
        var foreign = TestCaMaterial.CreateCa("CN=Foreign Issuing CA");
        var (db, service) = Build(ca, (d, caId) =>
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test", isCa: false)));
        using (db)
        {
            var der = BuildMultiRequest(
                (ca, LeafSerial, Org.BouncyCastle.Asn1.Oiw.OiwObjectIdentifiers.IdSha1.Id),
                (foreign, LeafSerial, Org.BouncyCastle.Asn1.Oiw.OiwObjectIdentifiers.IdSha1.Id));
            var result = new OcspProcessingResult();

            var resp = new OcspResp(await service.ProcessOcspRequestAsync(der, "test-ca", result));

            Assert.Equal(OcspRespStatus.Unauthorized, resp.Status);
            Assert.Equal("unauthorized", result.Status);
        }
    }

    /// <summary>
    /// The same issuer named twice, once under each permitted CertID hash, is still one issuer:
    /// the scope check compares the request's hashes under the request's own algorithm.
    /// </summary>
    [Fact]
    public async Task Several_requests_for_the_same_issuer_are_all_answered()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caId) =>
        {
            d.Certificates.Add(Row(ca, caId, LeafSerial, "CN=leaf.example.test", isCa: false));
            d.Certificates.Add(Row(ca, caId, IntermediateSerial, "CN=Sub CA", isCa: true, revoked: true,
                revokedAt: new DateTime(2026, 3, 1, 0, 0, 0, DateTimeKind.Utc)));
        });
        using (db)
        {
            var der = BuildMultiRequest(
                (ca, LeafSerial, Org.BouncyCastle.Asn1.Oiw.OiwObjectIdentifiers.IdSha1.Id),
                (ca, IntermediateSerial, Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers.IdSha256.Id));

            var resp = new OcspResp(await service.ProcessOcspRequestAsync(der, "test-ca", new OcspProcessingResult()));

            Assert.Equal(OcspRespStatus.Successful, resp.Status);
            var basic = (BasicOcspResp)resp.GetResponseObject();
            Assert.Equal(2, basic.Responses.Length);
            Assert.Null(basic.Responses[0].GetCertStatus());
            Assert.IsType<RevokedStatus>(basic.Responses[1].GetCertStatus());
        }
    }

    // ── Disabled CA, disabled space ──────────────────────────────────────────

    /// <summary>
    /// A disabled CA whose OCSP is on answers as an enabled one does, good and revoked alike: a CA
    /// taken out of service keeps publishing revocations, as its CRLs do. It answered tryLater.
    /// </summary>
    [Fact]
    public async Task A_disabled_ca_with_ocsp_on_answers_good_and_revoked_and_still_does_once_enabled()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caCertId) =>
        {
            d.Certificates.Add(Row(ca, caCertId, LeafSerial, "CN=leaf.example.test", isCa: false));
            d.Certificates.Add(Row(ca, caCertId, IntermediateSerial, "CN=revoked.example.test", isCa: false,
                revoked: true, revokedAt: new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc)));
            d.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = d.CertificateAuthorities.Local.Single().Id, Protocol = "OCSP", IsEnabled = true });
        });

        using (db)
        {
            db.CertificateAuthorities.Single().IsEnabled = false;
            db.SaveChanges();
            Assert.Null(await StatusForAsync(service, ca, LeafSerial));
            Assert.IsType<RevokedStatus>(await StatusForAsync(service, ca, IntermediateSerial));

            db.CertificateAuthorities.Single().IsEnabled = true;
            db.SaveChanges();
            Assert.Null(await StatusForAsync(service, ca, LeafSerial));
            Assert.IsType<RevokedStatus>(await StatusForAsync(service, ca, IntermediateSerial));
        }
    }

    /// <summary>
    /// A disabled CA whose delegated responder certificate has expired answers "unauthorized", as an
    /// enabled one does: it never falls back to signing with the CA key, and the responder cannot be
    /// reissued while the CA is disabled.
    /// </summary>
    [Fact]
    public async Task A_disabled_ca_with_an_expired_responder_answers_unauthorized()
    {
        var ca = TestCaMaterial.CreateCa();
        var gen = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(4242));
        gen.SetIssuerDN(new Org.BouncyCastle.Asn1.X509.X509Name(ca.SubjectDn));
        gen.SetSubjectDN(new Org.BouncyCastle.Asn1.X509.X509Name("CN=Expired OCSP Responder"));
        gen.SetNotBefore(new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        gen.SetNotAfter(new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        gen.SetPublicKey(ca.KeyPair.Public);
        gen.AddExtension(Org.BouncyCastle.Asn1.X509.X509Extensions.ExtendedKeyUsage, false,
            new Org.BouncyCastle.Asn1.X509.ExtendedKeyUsage(Org.BouncyCastle.Asn1.X509.KeyPurposeID.id_kp_OCSPSigning));
        var expired = gen.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("SHA256WITHRSA", ca.KeyPair.Private));
        var responderId = Guid.NewGuid();
        var (db, service) = Build(ca, (d, caCertId) =>
        {
            d.Certificates.Add(Row(ca, caCertId, LeafSerial, "CN=leaf.example.test", isCa: false));
            d.Certificates.Add(new CertificateEntity
            {
                CertificateId = responderId,
                SerialNumber = CertificateUtil.FormatSerialNumber(expired.SerialNumber),
                SubjectDN = "CN=Expired OCSP Responder",
                Issuer = ca.SubjectDn,
                IssuerCertificateId = caCertId,
                Pem = CertificateUtil.ConvertDerToPem(expired.GetEncoded(), "CERTIFICATE"),
                NotBefore = expired.NotBefore,
                NotAfter = expired.NotAfter,
            });
            var row = d.CertificateAuthorities.Local.Single();
            row.OcspResponderCertificateId = responderId;
            row.IsEnabled = false;
        });

        using (db)
        {
            var der = await service.ProcessOcspRequestAsync(ca.BuildOcspRequest(LeafSerial), "test-ca", new OcspProcessingResult());
            Assert.Equal(OcspRespStatus.Unauthorized, new OcspResp(der).Status);
        }
    }

    /// <summary>A disabled CA with no OCSP row reads it as an enabled CA does: on.</summary>
    [Fact]
    public async Task A_disabled_ca_with_no_ocsp_row_answers_as_an_enabled_one_does()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caCertId) =>
            d.Certificates.Add(Row(ca, caCertId, LeafSerial, "CN=leaf.example.test", isCa: false)));

        using (db)
        {
            db.CertificateAuthorities.Single().IsEnabled = false;
            db.SaveChanges();
            Assert.Null(await StatusForAsync(service, ca, LeafSerial));
        }
    }

    /// <summary>A disabled CA whose OCSP is off answers what an enabled one with OCSP off answers: tryLater.</summary>
    [Fact]
    public async Task A_disabled_ca_with_ocsp_off_answers_try_later_as_an_enabled_one_does()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caCertId) =>
        {
            d.Certificates.Add(Row(ca, caCertId, LeafSerial, "CN=leaf.example.test", isCa: false));
            d.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = d.CertificateAuthorities.Local.Single().Id, Protocol = "OCSP", IsEnabled = false });
        });

        using (db)
        {
            foreach (var enabled in new[] { true, false })
            {
                db.CertificateAuthorities.Single().IsEnabled = enabled;
                db.SaveChanges();
                var der = await service.ProcessOcspRequestAsync(ca.BuildOcspRequest(LeafSerial), "test-ca", new OcspProcessingResult());
                Assert.Equal(OcspRespStatus.TryLater, new OcspResp(der).Status);
            }
            // Disabling changed no OCSP setting.
            Assert.False(db.CaProtocolConfigs.Single().IsEnabled);
        }
    }

    /// <summary>A CA in a disabled space answers OCSP as before.</summary>
    [Fact]
    public async Task A_ca_in_a_disabled_space_answers_ocsp()
    {
        var ca = TestCaMaterial.CreateCa();
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Branch", Slug = "branch", IsEnabled = false };
        var (db, service) = Build(ca, (d, caCertId) =>
        {
            d.Spaces.Add(space);
            d.CertificateAuthorities.Local.Single().SpaceId = space.Id;
            d.Certificates.Add(Row(ca, caCertId, LeafSerial, "CN=leaf.example.test", isCa: false));
        });

        using (db)
            Assert.Null(await StatusForAsync(service, ca, LeafSerial));
    }

    /// <summary>Both OCSP addresses give a disabled CA's answer: the long and the short, GET and POST.</summary>
    [Fact]
    public async Task Both_ocsp_addresses_answer_for_a_disabled_ca()
    {
        var ca = TestCaMaterial.CreateCa();
        var (db, service) = Build(ca, (d, caCertId) =>
            d.Certificates.Add(Row(ca, caCertId, LeafSerial, "CN=leaf.example.test", isCa: false)));

        using (db)
        {
            db.CertificateAuthorities.Single().IsEnabled = false;
            db.SaveChanges();
            var request = ca.BuildOcspRequest(LeafSerial);
            var encoded = Convert.ToBase64String(request);
            var services = new ServiceCollection()
                .AddSingleton<IOcspService>(service).BuildServiceProvider();

            Microsoft.AspNetCore.Mvc.ControllerBase Controller(string name, params object[] args)
            {
                var controller = (Microsoft.AspNetCore.Mvc.ControllerBase)Activator.CreateInstance(
                    ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Public." + name), args)!;
                controller.ControllerContext = new Microsoft.AspNetCore.Mvc.ControllerContext
                {
                    HttpContext = new Microsoft.AspNetCore.Http.DefaultHttpContext { RequestServices = services },
                };
                controller.HttpContext.Request.Body = new MemoryStream(request);
                return controller;
            }

            var longForm = Controller("OcspController", service);
            var shortForm = Controller("PublicShortUrlController", new ModularCA.Core.Services.CertificateStore(db), new NoCrls(), db);
            var answers = new[]
            {
                await Invoke(longForm, "Get", encoded, "test-ca"),
                await Invoke(longForm, "Post", "test-ca"),
                await Invoke(shortForm, "OcspGet", encoded, "test-ca"),
                await Invoke(shortForm, "OcspPost", "test-ca"),
            };
            foreach (var answer in answers)
            {
                var file = Assert.IsType<Microsoft.AspNetCore.Mvc.FileContentResult>(answer);
                var resp = new OcspResp(file.FileContents);
                Assert.Equal(OcspRespStatus.Successful, resp.Status);
                Assert.Null(Assert.Single(((BasicOcspResp)resp.GetResponseObject()).Responses).GetCertStatus());
            }
        }
    }

    private static Task<Microsoft.AspNetCore.Mvc.IActionResult> Invoke(Microsoft.AspNetCore.Mvc.ControllerBase controller, string action, params object?[] args)
        => (Task<Microsoft.AspNetCore.Mvc.IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, args)!;

    /// <summary>A CRL service with nothing in it; the short-address controller needs one.</summary>
    private sealed class NoCrls : ICrlService
    {
        public Task<string> GenerateCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<string> GenerateDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<string?> GetLatestCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
        public Task<string?> GetLatestDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
        public Task<CrlBlob?> GetLatestCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);
        public Task<CrlBlob?> GetLatestDeltaCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);
    }
}
