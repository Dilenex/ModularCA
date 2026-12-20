using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Cmp;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Core.Services.Cmp;

/// <summary>
/// Drives <see cref="CmpService.ProcessRequestAsync"/> with PBMAC-protected and malformed messages
/// to pin what the responder refuses before it looks a credential up: PBMAC parameters it would
/// not derive a key under, PBMAC at a CA that requires signatures (read from that CA's own row),
/// the failInfo bits the refusal carries, and the CMP audit row each refusal now writes.
/// </summary>
public class CmpProtectionHardeningTests
{
    private const string PbmOid = "1.2.840.113533.7.66.13";
    private static readonly AlgorithmIdentifier Sha256 = new(NistObjectIdentifiers.IdSha256);
    private static readonly AlgorithmIdentifier Sha1 = new(OiwObjectIdentifiers.IdSha1, DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacSha1 = new(new DerObjectIdentifier("1.3.6.1.5.5.8.1.2"), DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacSha256 = new(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacMd5 = new(new DerObjectIdentifier("1.3.6.1.5.5.8.1.1"), DerNull.Instance);

    /// <summary>Records CMP audit rows; other protocols are unexpected here.</summary>
    private sealed class RecordingAudit : IProtocolAuditService
    {
        public List<(string MessageType, bool Success, string? Error, string? CaLabel, Guid? CaId)> Entries { get; } = [];

        public Task LogCmpAsync(string messageType, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? revocationReason, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
        {
            Entries.Add((messageType, success, errorMessage, caLabel, certificateAuthorityId));
            return Task.CompletedTask;
        }

        public Task LogMsaeAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm,
            string? keySize, string? templateName, string? caLabel, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            string? callerPrincipal = null, string? realm = null, string? authMethod = null)
            => throw new NotSupportedException();
        public Task LogEstAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogScepAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogAcmeAsync(string operation, Guid? accountId, Guid? orderId, string? subjectDN, string? certSerial,
            string? identifiers, string? revocationReason, string? sourceIp, bool success = true, string? errorMessage = null,
            string? caLabel = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            Guid? signingProfileId = null, Guid? certProfileId = null)
            => throw new NotSupportedException();
        public Task LogNetworkRequestAsync(string sourceIp, string requestPath, string httpMethod, int statusCode,
            long? responseTimeMs, string? protocol, string? caLabel, bool blocked, string? reason, string? userAgent,
            Guid? certificateAuthorityId = null, Guid? spaceId = null)
            => throw new NotSupportedException();
    }

    private sealed record Harness(ModularCADbContext Db, CmpService Service, RecordingAudit Audit, Guid StrictCaId, Guid LaxCaId,
        ISigningService Signer, string LaxSubjectDn, TestCaMaterial Lax, TestCaMaterial Strict);

    /// <summary>
    /// Two CMP-enabled CAs over one key: "lax" accepts PBMAC, "strict" requires signatures. The
    /// lax CA's row is written first, which is the row the old label-blind lookup read for the
    /// label-less route.
    /// </summary>
    private static Harness Build(bool laxCmpSigner = false, Func<ModularCADbContext, ICertificateRevocationService>? revocation = null)
    {
        var databaseName = $"cmp-{Guid.NewGuid():N}";
        var db = InMemoryDbContextFactory.Create(databaseName);
        var materials = new List<TestCaMaterial>();

        Guid AddCa(string label, bool isDefault, bool requireSignature)
        {
            var ca = TestCaMaterial.CreateCa($"CN={label} CMP CA, O=ModularCA");
            materials.Add(ca);
            var certificateId = Guid.NewGuid();
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = certificateId,
                SerialNumber = CertificateUtil.FormatSerialNumber(ca.Certificate.SerialNumber),
                SubjectDN = ca.SubjectDn,
                Issuer = ca.SubjectDn,
                IsCA = true,
                Pem = CertificateUtil.ConvertDerToPem(ca.Certificate.GetEncoded(), "CERTIFICATE"),
                RawCertificate = ca.Certificate.GetEncoded(),
                NotBefore = ca.Certificate.NotBefore,
                NotAfter = ca.Certificate.NotAfter,
            });
            var caId = Guid.NewGuid();
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity
            {
                Id = caId, Name = label, Label = label, IsDefault = isDefault, IsEnabled = true,
                CertificateId = certificateId, SpaceId = Guid.NewGuid(),
            });
            var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = $"{label}-signing", IssuerId = certificateId };
            var certProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = $"{label}-device", ValidityPeriodMax = "P30D" };
            db.SigningProfiles.Add(signing);
            db.CertProfiles.Add(certProfile);
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
            {
                Id = Guid.NewGuid(), CaId = caId, Protocol = "CMP", IsEnabled = true,
                SigningProfileId = signing.Id, CertProfileId = certProfile.Id,
                CmpRequireSignature = requireSignature,
            });
            db.SaveChanges();
            return caId;
        }

        var lax = AddCa("lax", isDefault: false, requireSignature: false);
        var strict = AddCa("strict", isDefault: true, requireSignature: true);

        var keystore = new TestKeystore(materials.Select(m => m.AsSigner()).ToArray());
        if (laxCmpSigner)
        {
            // A dedicated CMP signer of the lax CA: its responses are signed with this, not the CA.
            var signerKey = TestCaMaterial.CreateCa("CN=unused");
            var signerCertificate = materials[0].Issue(Org.BouncyCastle.Math.BigInteger.ValueOf(9001), "CN=lax CMP CA CMP Signer, O=ModularCA", signerKey.Certificate.GetPublicKey());
            var laxRow = db.CertificateAuthorities.Single(c => c.Id == lax);
            var signerId = Guid.NewGuid();
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = signerId,
                SerialNumber = CertificateUtil.FormatSerialNumber(signerCertificate.SerialNumber),
                SubjectDN = signerCertificate.SubjectDN.ToString(),
                Issuer = materials[0].SubjectDn,
                IssuerCertificateId = laxRow.CertificateId,
                Pem = CertificateUtil.ConvertDerToPem(signerCertificate.GetEncoded(), "CERTIFICATE"),
                RawCertificate = signerCertificate.GetEncoded(),
                NotBefore = signerCertificate.NotBefore,
                NotAfter = signerCertificate.NotAfter,
            });
            laxRow.CmpSigningCertificateId = signerId;
            db.SaveChanges();
            keystore.RegisterSigner(signerCertificate, signerKey.AsSigner().Handle);
        }
        var audit = new RecordingAudit();
        var signer = TestSigner.Over(keystore, databaseName);
        var service = new CmpService(db,
            revocation?.Invoke(db) ?? InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(),
            new CaResolverService(db), audit,
            InstanceCeremonyEndpointTests.Fake<IEnrollmentPipeline>.Create(),
            new EnrollmentTokenServiceStub(),
            NullLogger<CmpService>.Instance,
            signer);
        return new Harness(db, service, audit, strict, lax, signer, materials[0].SubjectDn, materials[0], materials[1]);
    }

    /// <summary>A PBMAC-protected genm under the given parameters; the MAC itself is never reached.</summary>
    private static byte[] PbmacMessage(AlgorithmIdentifier owf, AlgorithmIdentifier mac, int iterations)
    {
        var random = new SecureRandom();
        byte[] Bytes(int n) { var b = new byte[n]; random.NextBytes(b); return b; }

        var header = new PkiHeaderBuilder(PkiHeader.CMP_2000,
                new GeneralName(new X509Name("CN=device")), new GeneralName(new X509Name("CN=Lab CMP CA")))
            .SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow))
            .SetTransactionID(new DerOctetString(Bytes(16)))
            .SetSenderNonce(new DerOctetString(Bytes(16)))
            .SetSenderKID(new DerOctetString(System.Text.Encoding.UTF8.GetBytes("no-such-reference")))
            .SetProtectionAlg(new AlgorithmIdentifier(new DerObjectIdentifier(PbmOid),
                new PbmParameter(Bytes(16), owf, iterations, mac)))
            .Build();
        var body = new PkiBody(PkiBody.TYPE_GEN_MSG,
            new GenMsgContent(new InfoTypeAndValue(new DerObjectIdentifier("1.3.6.1.5.5.7.4.17"))));
        return new PkiMessage(header, body, new DerBitString(Bytes(32))).GetDerEncoded();
    }

    /// <summary>The PKIStatusInfo of an error message, and the RFC 4210 bit numbers its failInfo sets.</summary>
    private static (string Text, List<int> FailBits) ReadError(byte[] response)
    {
        var message = PkiMessage.GetInstance(Asn1Object.FromByteArray(response));
        Assert.Equal(PkiBody.TYPE_ERROR, message.Body.Type);
        var status = ErrorMsgContent.GetInstance(message.Body.Content).PkiStatusInfo;
        var bytes = status.FailInfo.GetBytes();
        var bits = new List<int>();
        for (var i = 0; i < bytes.Length * 8; i++)
            if ((bytes[i / 8] & (0x80 >> (i % 8))) != 0) bits.Add(i);
        return (status.StatusString[0].GetString(), bits);
    }

    [Theory]
    [InlineData("sha1-owf")]
    [InlineData("hmac-md5")]
    [InlineData("iterations")]
    public async Task Pbmac_parameters_outside_the_allow_list_are_refused_with_bad_alg_and_audited(string variant)
    {
        var h = Build();
        var message = variant switch
        {
            "sha1-owf" => PbmacMessage(Sha1, HmacSha256, 1000),
            "hmac-md5" => PbmacMessage(Sha256, HmacMd5, 1000),
            _ => PbmacMessage(Sha256, HmacSha256, 500_000),
        };

        var (text, bits) = ReadError(await h.Service.ProcessRequestAsync(message, "lax", "10.0.0.5"));

        Assert.Equal([0], bits); // badAlg
        Assert.StartsWith("PBMAC", text);
        var row = Assert.Single(h.Audit.Entries);
        Assert.Equal("Error", row.MessageType);
        Assert.False(row.Success);
        Assert.Contains("badAlg", row.Error);
        Assert.Equal(h.LaxCaId, row.CaId);
    }

    /// <summary>
    /// What <c>openssl cmp -secret</c> sends by default: SHA-256 as the one-way function,
    /// HMAC-SHA1, 500 iterations. It passes the parameter check and fails only on the unknown
    /// reference, as before.
    /// </summary>
    [Fact]
    public async Task Openssl_default_pbmac_parameters_are_accepted()
    {
        var h = Build();

        var (text, bits) = ReadError(await h.Service.ProcessRequestAsync(PbmacMessage(Sha256, HmacSha1, 500), "lax", "10.0.0.5"));

        Assert.StartsWith("PBMAC verification failed", text);
        Assert.Equal([2], bits); // badRequest
    }

    /// <summary>
    /// PBMAC at a CA that requires signature protection is refused on that CA's own setting, on
    /// the label-less route too, where the old lookup read whichever CMP row came first (here the
    /// lax CA's) and let the request through to credential lookup.
    /// </summary>
    [Theory]
    [InlineData("strict")]
    [InlineData(null)]
    public async Task Pbmac_at_a_ca_requiring_signatures_is_refused_on_that_cas_own_setting(string? label)
    {
        var h = Build();

        var (text, bits) = ReadError(await h.Service.ProcessRequestAsync(PbmacMessage(Sha256, HmacSha1, 500), label, "10.0.0.5"));

        Assert.Equal("This CA requires signature-based CMP protection; PBMAC is not accepted.", text);
        Assert.Equal([1], bits); // badMessageCheck
        Assert.Equal(h.StrictCaId, Assert.Single(h.Audit.Entries).CaId);
    }

    [Fact]
    public async Task The_signature_requirement_is_read_from_the_cas_own_row()
    {
        var h = Build();
        Assert.True(await CmpService.CaRequiresCmpSignatureAsync(h.Db, h.StrictCaId));
        Assert.False(await CmpService.CaRequiresCmpSignatureAsync(h.Db, h.LaxCaId));
        Assert.False(await CmpService.CaRequiresCmpSignatureAsync(h.Db, Guid.NewGuid()));
    }

    /// <summary>An unreadable message is answered and audited, where it used to be answered only.</summary>
    [Fact]
    public async Task An_unreadable_message_is_answered_with_bad_data_format_and_audited()
    {
        var h = Build();

        var (_, bits) = ReadError(await h.Service.ProcessRequestAsync([0x30, 0x03, 0x02, 0x01, 0x00], "lax", "10.0.0.5"));

        Assert.Equal([5], bits); // badDataFormat
        var row = Assert.Single(h.Audit.Entries);
        Assert.Equal("Error", row.MessageType);
        Assert.Contains("Invalid CMP PKIMessage encoding", row.Error);
        Assert.Equal("lax", row.CaLabel);
    }

    /// <summary>
    /// The failInfo bits go out as RFC 4210 numbers them. BouncyCastle's integer constructor takes
    /// its own masks, so the bit numbers passed to it set other bits: badRequest went out as
    /// wrongAuthority, badAlg as nothing.
    /// </summary>
    [Theory]
    [InlineData(0, PkiFailureInfo.BadAlg)]
    [InlineData(1, PkiFailureInfo.BadMessageCheck)]
    [InlineData(2, PkiFailureInfo.BadRequest)]
    [InlineData(3, PkiFailureInfo.BadTime)]
    [InlineData(5, PkiFailureInfo.BadDataFormat)]
    [InlineData(6, PkiFailureInfo.WrongAuthority)]
    [InlineData(9, PkiFailureInfo.BadPop)]
    [InlineData(23, PkiFailureInfo.NotAuthorized)]
    [InlineData(25, PkiFailureInfo.SystemFailure)]
    public void Fail_info_bits_are_numbered_as_rfc_4210_numbers_them(int bit, int bouncyCastleMask)
        => Assert.Equal(new PkiFailureInfo(bouncyCastleMask), CmpService.FailureInfo(bit));

    /// <summary>
    /// A bit in the third octet is encoded in three content octets with no unused bits for
    /// notAuthorized (23), and in four with six unused bits for systemFailure (25).
    /// </summary>
    [Theory]
    [InlineData(23, new byte[] { 0x03, 0x04, 0x00, 0x00, 0x00, 0x01 })]
    [InlineData(25, new byte[] { 0x03, 0x05, 0x06, 0x00, 0x00, 0x00, 0x40 })]
    public void High_fail_info_bits_have_the_der_length_and_padding_they_need(int bit, byte[] der)
        => Assert.Equal(der, CmpService.FailureInfo(bit).GetDerEncoded());

    /// <summary>
    /// A revocation the caller may not make is refused with notAuthorized (bit 23). It went out as
    /// bit 6, which RFC 4210 names wrongAuthority. The refusal is audited as <c>RRRejected</c>.
    /// Under a CA with a dedicated CMP signer the request gets as far: the certificate is the
    /// CA's own, not "another CA's" because the signer's subject is not the CA's.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_unauthorised_revocation_carries_not_authorized_on_the_wire(bool dedicatedCmpSigner)
    {
        var h = Build(dedicatedCmpSigner);
        var laxCa = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.LaxCaId);
        var tokens = new EnrollmentTokenService(h.Db, h.Signer);
        var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(
            Guid.NewGuid(), "rr-device", TimeSpan.FromHours(1), 0, h.LaxCaId, laxCa.SpaceId);

        var targetSerial = new Org.BouncyCastle.Math.BigInteger("0A1B2C3D", 16);
        h.Db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(targetSerial),
            SubjectDN = "CN=admin-mtls, O=ModularCA",
            Issuer = h.LaxSubjectDn,
            Pem = "-",
            NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddDays(30),
        });
        await h.Db.SaveChangesAsync();

        var request = PbmacRevocationRequest(System.Text.Encoding.UTF8.GetBytes(secret), "rr-device", targetSerial, h.LaxSubjectDn);
        var response = PkiMessage.GetInstance(Asn1Object.FromByteArray(
            await h.Service.ProcessRequestAsync(request, "lax", "10.0.0.5")));

        Assert.Equal(PkiBody.TYPE_REVOCATION_REP, response.Body.Type);
        var status = Assert.Single(RevRepContent.GetInstance(response.Body.Content).GetStatus());
        Assert.Equal(2, status.Status.IntValueExact); // rejection
        Assert.Equal(new byte[] { 0x03, 0x04, 0x00, 0x00, 0x00, 0x01 }, status.FailInfo.GetDerEncoded());
        Assert.Equal("Not authorized to revoke this certificate.", status.StatusString[0].GetString());

        // The attempt is on the CMP tab, under the CA it was made at. It reached only the log file.
        var row = Assert.Single(h.Audit.Entries, e => e.MessageType == "RRRejected");
        Assert.False(row.Success);
        Assert.StartsWith("Not authorized to revoke this certificate", row.Error);
        Assert.Equal(h.LaxCaId, row.CaId);
        Assert.DoesNotContain(h.Audit.Entries, e => e.MessageType == "RR");
    }

    /// <summary>
    /// "A disabled CA stops issuing, but continues responding and revoking through the protocols it
    /// has enabled." At a lax CA that is disabled, or in a disabled space, an rr is taken to the
    /// revocation handler exactly as at an enabled one (here refused for want of authority, which
    /// shows it got that far), while any other body is refused with notAuthorized saying the CA is not
    /// issuing. CMP switched off for the CA still refuses everything.
    /// </summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("space-disabled")]
    public async Task A_ca_out_of_service_takes_revocation_requests_and_refuses_the_rest(string state)
    {
        var h = Build();
        var laxCa = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.LaxCaId);
        var tokens = new EnrollmentTokenService(h.Db, h.Signer);
        var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(
            Guid.NewGuid(), "rr-device", TimeSpan.FromHours(1), 0, h.LaxCaId, laxCa.SpaceId);
        var targetSerial = new Org.BouncyCastle.Math.BigInteger("0A1B2C3E", 16);
        h.Db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(targetSerial),
            SubjectDN = "CN=someone-else, O=ModularCA",
            Issuer = h.LaxSubjectDn,
            Pem = "-",
            NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddDays(30),
        });
        if (state == "disabled")
            laxCa.IsEnabled = false;
        else
            h.Db.Spaces.Add(new SpaceEntity { Id = laxCa.SpaceId!.Value, Name = "Branch", Slug = "branch", IsEnabled = false });
        await h.Db.SaveChangesAsync();

        var rr = PbmacRevocationRequest(System.Text.Encoding.UTF8.GetBytes(secret), "rr-device", targetSerial, h.LaxSubjectDn);
        var answered = PkiMessage.GetInstance(Asn1Object.FromByteArray(await h.Service.ProcessRequestAsync(rr, "lax", "10.0.0.5")));
        Assert.Equal(PkiBody.TYPE_REVOCATION_REP, answered.Body.Type);
        Assert.Contains(h.Audit.Entries, e => e.MessageType == "RRRejected" && e.CaId == h.LaxCaId);

        var (text, bits) = ReadError(await h.Service.ProcessRequestAsync(PbmacMessage(Sha256, HmacSha256, 1000), "lax", "10.0.0.5"));
        Assert.Equal(ModularCA.Core.Services.CaServiceRule.NotIssuing, text);
        Assert.Equal([23], bits); // notAuthorized
    }

    /// <summary>Records the CA certificates a CRL is regenerated for.</summary>
    private sealed class RegeneratedCrls : ICrlService
    {
        public List<Guid> Generated { get; } = [];
        public Task<string> GenerateCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
        {
            Generated.Add(caCertificateId);
            return Task.FromResult("");
        }
        public Task<string> GenerateDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult("");
        public Task<string?> GetLatestCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
        public Task<string?> GetLatestDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
        public Task<CrlBlob?> GetLatestCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);
        public Task<CrlBlob?> GetLatestDeltaCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);
    }

    /// <summary>
    /// An authorized rr at a lax CA that is disabled, or in a disabled space (or the default CA, on
    /// the label-less route), through the real revocation service: granted, journaled, committed,
    /// and the CA's CRL regenerated. With the journal refusing, it is refused and nothing changes.
    /// </summary>
    [Theory]
    [InlineData("disabled", "lax", false)]
    [InlineData("space-disabled", "lax", false)]
    [InlineData("disabled", null, false)]
    [InlineData("disabled", "lax", true)]
    [InlineData("space-disabled", "lax", true)]
    public async Task An_authorized_rr_at_a_ca_out_of_service_is_journaled_and_published(string state, string? label, bool journalRefuses)
    {
        var (signer, answers) = ModularCA.Tests.Journal.JournaledRevocationTests.JournalSigner.Create();
        if (journalRefuses)
            answers.Answer = ModularCA.Tests.Journal.JournaledRevocationTests.JournalSigner.Refusing(ModularCA.Shared.Signing.SigningRefusalReason.JournalUnavailable);
        var crls = new RegeneratedCrls();
        var h = Build(revocation: db => new CertificateRevocationService(db, null!, null!, new NoopNotificationService(), crls,
            NullLogger<CertificateRevocationService>.Instance, null, new RecordingAuditService(), signer));
        var laxCa = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.LaxCaId);
        if (label == null)
        {
            // The lax CA is made the default, so the label-less route addresses it whatever its state.
            foreach (var ca in h.Db.CertificateAuthorities)
                ca.IsDefault = ca.Id == h.LaxCaId;
        }
        var tokens = new EnrollmentTokenService(h.Db, h.Signer);
        var (token, secret) = await tokens.GenerateCmpSharedSecretAsync(
            Guid.NewGuid(), "rr-device", TimeSpan.FromHours(1), 0, h.LaxCaId, laxCa.SpaceId);
        h.Db.EnrollmentTokens.Single(t => t.Id == token.Id).SubjectRestriction = "O=ModularCA";
        var targetSerial = new Org.BouncyCastle.Math.BigInteger("0A1B2C40", 16);
        var targetId = Guid.NewGuid();
        h.Db.Certificates.Add(new CertificateEntity
        {
            CertificateId = targetId,
            SerialNumber = CertificateUtil.FormatSerialNumber(targetSerial),
            SubjectDN = "CN=device-7, O=ModularCA",
            Issuer = h.LaxSubjectDn,
            IssuerCertificateId = laxCa.CertificateId,
            Pem = "-",
            NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddDays(30),
        });
        if (state == "disabled")
            laxCa.IsEnabled = false;
        else
            h.Db.Spaces.Add(new SpaceEntity { Id = laxCa.SpaceId!.Value, Name = "Branch", Slug = "branch", IsEnabled = false });
        await h.Db.SaveChangesAsync();

        var rr = PbmacRevocationRequest(System.Text.Encoding.UTF8.GetBytes(secret), "rr-device", targetSerial, h.LaxSubjectDn);
        var response = PkiMessage.GetInstance(Asn1Object.FromByteArray(await h.Service.ProcessRequestAsync(rr, label, "10.0.0.5")));

        Assert.Equal(PkiBody.TYPE_REVOCATION_REP, response.Body.Type);
        var status = Assert.Single(RevRepContent.GetInstance(response.Body.Content).GetStatus());
        h.Db.ChangeTracker.Clear();
        var row = await h.Db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == targetId);
        if (journalRefuses)
        {
            // The in-memory provider cannot roll the change back; that nothing changes is pinned on
            // SQLite through ACME (JournaledRevocationTests). Here: refused, and nothing published.
            Assert.Equal(2, status.Status.IntValueExact); // rejection
            Assert.Empty(crls.Generated);
        }
        else
        {
            Assert.Equal(0, status.Status.IntValueExact); // granted
            Assert.True(row.Revoked);
            Assert.Equal(ModularCA.Journal.RecordType.Revocation, Assert.Single(answers.Taken).Type);
            Assert.Contains(laxCa.CertificateId!.Value, crls.Generated);
        }
    }

    [Fact]
    public async Task Cmp_switched_off_for_a_ca_out_of_service_still_refuses_revocation()
    {
        var h = Build();
        var laxCa = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.LaxCaId);
        laxCa.IsEnabled = false;
        (await h.Db.CaProtocolConfigs.SingleAsync(c => c.CaId == h.LaxCaId)).IsEnabled = false;
        await h.Db.SaveChangesAsync();

        var rr = PbmacRevocationRequest(System.Text.Encoding.UTF8.GetBytes("secret"), "rr-device",
            new Org.BouncyCastle.Math.BigInteger("0A1B2C3F", 16), h.LaxSubjectDn);
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.ProcessRequestAsync(rr, "lax", "10.0.0.5"));
    }

    /// <summary>
    /// A PBMAC-protected rr for one serial, MACed with <paramref name="secret"/> under SHA-256 and
    /// HMAC-SHA256, the way a conforming client derives the key.
    /// </summary>
    private static byte[] PbmacRevocationRequest(byte[] secret, string reference, Org.BouncyCastle.Math.BigInteger serial, string issuerDn)
    {
        var random = new SecureRandom();
        byte[] Bytes(int n) { var b = new byte[n]; random.NextBytes(b); return b; }

        var salt = Bytes(16);
        const int iterations = 1000;
        var header = new PkiHeaderBuilder(PkiHeader.CMP_2000,
                new GeneralName(new X509Name("CN=device")), new GeneralName(new X509Name(issuerDn)))
            .SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow))
            .SetTransactionID(new DerOctetString(Bytes(16)))
            .SetSenderNonce(new DerOctetString(Bytes(16)))
            .SetSenderKID(new DerOctetString(System.Text.Encoding.UTF8.GetBytes(reference)))
            .SetProtectionAlg(new AlgorithmIdentifier(new DerObjectIdentifier(PbmOid),
                new PbmParameter(salt, Sha256, iterations, HmacSha256)))
            .Build();
        var template = new Org.BouncyCastle.Asn1.Crmf.CertTemplateBuilder()
            .SetSerialNumber(new DerInteger(serial))
            .SetIssuer(new X509Name(issuerDn))
            .Build();
        var body = new PkiBody(PkiBody.TYPE_REVOCATION_REQ, new RevReqContent(new RevDetails(template)));

        var key = CmpService.DerivePbmKey(secret, salt, Sha256, iterations);
        var mac = MacUtilities.GetMac(HmacSha256.Algorithm);
        mac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        mac.BlockUpdate(protectedPart, 0, protectedPart.Length);
        var tag = new byte[mac.GetMacSize()];
        mac.DoFinal(tag, 0);
        return new PkiMessage(header, body, new DerBitString(tag)).GetDerEncoded();
    }

    /// <summary>A genm protected by a signature with the key of the certificate the device holds, which travels in extraCerts.</summary>
    private static byte[] SignedGeneralMessage(Org.BouncyCastle.X509.X509Certificate held, Org.BouncyCastle.Crypto.AsymmetricKeyParameter heldKey, string caSubject)
    {
        var random = new SecureRandom();
        byte[] Bytes(int n) { var b = new byte[n]; random.NextBytes(b); return b; }

        var header = new PkiHeaderBuilder(PkiHeader.CMP_2000,
                new GeneralName(held.SubjectDN), new GeneralName(new X509Name(caSubject)))
            .SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow))
            .SetTransactionID(new DerOctetString(Bytes(16)))
            .SetSenderNonce(new DerOctetString(Bytes(16)))
            .SetProtectionAlg(new AlgorithmIdentifier(Org.BouncyCastle.Asn1.X9.X9ObjectIdentifiers.ECDsaWithSha256))
            .Build();
        var body = new PkiBody(PkiBody.TYPE_GEN_MSG,
            new GenMsgContent(new InfoTypeAndValue(new DerObjectIdentifier("1.3.6.1.5.5.7.4.17"))));
        var signer = SignerUtilities.GetSigner("SHA256withECDSA");
        signer.Init(true, heldKey);
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        signer.BlockUpdate(protectedPart, 0, protectedPart.Length);
        return new PkiMessage(header, body, new DerBitString(signer.GenerateSignature()),
            [new CmpCertificate(held.CertificateStructure)]).GetDerEncoded();
    }

    private static Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair EcKeys()
    {
        var generator = new Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator();
        generator.Init(new Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters(
            Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers.SecP256r1, new SecureRandom()));
        return generator.GenerateKeyPair();
    }

    /// <summary>A certificate CA <paramref name="ca"/> issued for a device, and the row issuance leaves for it (not yet added).</summary>
    private static (Org.BouncyCastle.X509.X509Certificate Certificate, CertificateEntity Row) Device(
        TestCaMaterial ca, Guid? caCertificateId, string storedSerial, string subject, Org.BouncyCastle.Crypto.AsymmetricKeyParameter publicKey)
    {
        var certificate = ca.Issue(new Org.BouncyCastle.Math.BigInteger(storedSerial, 16), subject, publicKey);
        Assert.Equal(storedSerial, CertificateUtil.FormatSerialNumber(certificate.SerialNumber));
        return (certificate, new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = storedSerial,
            SubjectDN = subject,
            Issuer = ca.SubjectDn,
            IssuerCertificateId = caCertificateId,
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
            NotBefore = certificate.NotBefore,
            NotAfter = certificate.NotAfter,
        });
    }

    private static RevokedSerialTombstoneEntity Tombstone(Guid caCertificateId, Guid caId, string issuerDn, string storedSerial) => new()
    {
        CaCertificateId = caCertificateId,
        CertificateAuthorityId = caId,
        IssuerDN = issuerDn,
        SerialNumber = storedSerial,
        RevocationDate = DateTime.UtcNow,
        RevocationReason = "KeyCompromise",
        ListedUntil = DateTime.UtcNow.AddYears(1),
        Note = "Issued after the backup that was restored.",
        CreatedByUsername = "admin",
    };

    /// <summary>
    /// A serial revoked with no certificate row, which is what a restore from an older backup
    /// leaves, does not authenticate a signed request: with a first octet below 0x10 and with the
    /// top bit set. While the signer is on record and good the same request is answered, also when
    /// the same serial is recorded as revoked for another CA.
    /// </summary>
    [Theory]
    [InlineData("0A1B2C3D")]
    [InlineData("FF0102")]
    public async Task A_request_signed_by_a_serial_revoked_without_its_certificate_is_refused(string storedSerial)
    {
        var h = Build();
        var lax = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.LaxCaId);
        var strict = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.StrictCaId);
        var keys = EcKeys();
        var (held, row) = Device(h.Lax, lax.CertificateId, storedSerial, "CN=plc-07.lab.test", keys.Public);
        h.Db.Certificates.Add(row);
        h.Db.RevokedSerialTombstones.Add(Tombstone(strict.CertificateId!.Value, strict.Id, h.Strict.SubjectDn, storedSerial));
        await h.Db.SaveChangesAsync();

        var answered = PkiMessage.GetInstance(Asn1Object.FromByteArray(
            await h.Service.ProcessRequestAsync(SignedGeneralMessage(held, keys.Private, h.LaxSubjectDn), "lax", "10.0.0.5")));
        Assert.Equal(PkiBody.TYPE_GEN_REP, answered.Body.Type);

        // The row is gone, as after a restore, and the serial is recorded as revoked for this CA.
        h.Db.Certificates.Remove(row);
        h.Db.RevokedSerialTombstones.Add(Tombstone(lax.CertificateId!.Value, lax.Id, h.LaxSubjectDn, storedSerial));
        await h.Db.SaveChangesAsync();

        var (text, bits) = ReadError(await h.Service.ProcessRequestAsync(SignedGeneralMessage(held, keys.Private, h.LaxSubjectDn), "lax", "10.0.0.5"));
        Assert.Equal("Signing certificate has been revoked.", text);
        Assert.Equal([1], bits); // badMessageCheck
    }

    /// <summary>
    /// The signer's row is read under the CA the request addresses. Another CA holding a good
    /// certificate with the same serial made the unscoped lookup ambiguous, and an ambiguous
    /// lookup read as "not revoked": the revoked signer was accepted.
    /// </summary>
    [Theory]
    [InlineData("0A1B2C3D")]
    [InlineData("FF0102")]
    public async Task A_revoked_signer_is_refused_when_another_ca_holds_the_same_serial(string storedSerial)
    {
        var h = Build();
        var lax = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.LaxCaId);
        var strict = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.StrictCaId);
        var keys = EcKeys();
        var (held, row) = Device(h.Lax, lax.CertificateId, storedSerial, "CN=plc-08.lab.test", keys.Public);
        row.Revoked = true;
        row.RevocationReason = "KeyCompromise";
        row.RevocationDate = DateTime.UtcNow;
        var (_, other) = Device(h.Strict, strict.CertificateId, storedSerial, "CN=unrelated.lab.test", EcKeys().Public);
        h.Db.Certificates.AddRange(row, other);
        await h.Db.SaveChangesAsync();

        var (text, bits) = ReadError(await h.Service.ProcessRequestAsync(SignedGeneralMessage(held, keys.Private, h.LaxSubjectDn), "lax", "10.0.0.5"));
        Assert.Equal("Signing certificate has been revoked.", text);
        Assert.Equal([1], bits); // badMessageCheck
    }

    /// <summary>
    /// A signer the CA issued and has no record of is not known to be good, so it does not
    /// authenticate a request: the rule the mTLS gate and MSAE renewal apply. A row another CA
    /// holds under the same serial is not a record of it.
    /// </summary>
    [Fact]
    public async Task A_request_signed_by_a_certificate_the_ca_has_no_record_of_is_refused()
    {
        var h = Build();
        var strict = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.StrictCaId);
        var keys = EcKeys();
        var (held, _) = Device(h.Lax, null, "0A7701", "CN=plc-09.lab.test", keys.Public);
        var (_, other) = Device(h.Strict, strict.CertificateId, "0A7701", "CN=unrelated.lab.test", EcKeys().Public);
        h.Db.Certificates.Add(other);
        await h.Db.SaveChangesAsync();

        var (text, bits) = ReadError(await h.Service.ProcessRequestAsync(SignedGeneralMessage(held, keys.Private, h.LaxSubjectDn), "lax", "10.0.0.5"));
        Assert.Equal("Signing certificate is not on record with the CA this request addresses.", text);
        Assert.Equal([1], bits); // badMessageCheck
    }

    /// <summary>The PBMAC refusal names exactly the algorithms the check accepts.</summary>
    [Fact]
    public void The_pbmac_refusal_lists_the_accepted_algorithms()
    {
        Assert.EndsWith("use SHA-224, SHA-256, SHA-384 or SHA-512.", CmpService.PbmParametersProblem(Sha1, HmacSha256, 1000));
        Assert.EndsWith("use HMAC with SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512.", CmpService.PbmParametersProblem(Sha256, HmacMd5, 1000));
        Assert.Null(CmpService.PbmParametersProblem(new AlgorithmIdentifier(NistObjectIdentifiers.IdSha224), HmacSha256, 1000));
        Assert.Null(CmpService.PbmParametersProblem(Sha256, new AlgorithmIdentifier(PkcsObjectIdentifiers.IdHmacWithSha224, DerNull.Instance), 1000));
        Assert.Null(CmpService.PbmParametersProblem(Sha256, new AlgorithmIdentifier(PkcsObjectIdentifiers.IdHmacWithSha1, DerNull.Instance), 1000));
    }

    [Fact]
    public void The_pbmac_parameter_check_bounds_algorithms_and_iterations()
    {
        Assert.Null(CmpService.PbmParametersProblem(Sha256, HmacSha1, 500));
        Assert.Null(CmpService.PbmParametersProblem(Sha256, HmacSha256, CmpService.MaxPbmIterations));
        Assert.NotNull(CmpService.PbmParametersProblem(Sha256, HmacSha256, CmpService.MaxPbmIterations + 1));
        Assert.NotNull(CmpService.PbmParametersProblem(Sha256, HmacSha256, 0));
        Assert.NotNull(CmpService.PbmParametersProblem(Sha1, HmacSha1, 1000));
        Assert.NotNull(CmpService.PbmParametersProblem(Sha256, HmacMd5, 1000));
        Assert.NotNull(CmpService.PbmParametersProblem(DerNull.Instance));
    }

    /// <summary>
    /// A CA whose key the signer does not hold is refused, though the signer holds another CA's
    /// key: that key used to sign the answer.
    /// </summary>
    [Fact]
    public async Task A_ca_whose_key_is_not_held_is_not_answered_for_with_another_cas_key()
    {
        var h = Build();
        var other = TestCaMaterial.CreateCa("CN=Unheld CMP CA, O=ModularCA");
        var unheld = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(other.Certificate.SerialNumber),
            SubjectDN = other.SubjectDn, Issuer = other.SubjectDn, IsCA = true,
            Pem = CertificateUtil.ConvertDerToPem(other.Certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = other.Certificate.GetEncoded(),
            NotBefore = other.Certificate.NotBefore, NotAfter = other.Certificate.NotAfter,
        };
        h.Db.Certificates.Add(unheld);
        var lax = h.Db.CertificateAuthorities.Single(c => c.Label == "lax");
        foreach (var profile in h.Db.SigningProfiles.Where(p => p.IssuerId == lax.CertificateId).ToList())
            profile.IssuerId = unheld.CertificateId;
        lax.CertificateId = unheld.CertificateId;
        h.Db.SaveChanges();

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.ProcessRequestAsync(PbmacMessage(Sha256, HmacSha256, 1000), "lax", "10.0.0.5"));

        Assert.Contains($"does not hold the key of CA '{lax.Name}'", refusal.Message);
    }

    /// <summary>
    /// A general message for the CA certificates is answered with the addressed CA's own chain,
    /// never another CA of the instance, and with the CA's certificate where a dedicated CMP
    /// signer signs the answer.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_general_message_names_only_the_addressed_ca(bool dedicatedSigner)
    {
        var h = Build(laxCmpSigner: dedicatedSigner);
        var lax = await h.Db.CertificateAuthorities.SingleAsync(c => c.Id == h.LaxCaId);
        var laxCertificate = await h.Db.Certificates.SingleAsync(c => c.CertificateId == lax.CertificateId);
        var keys = EcKeys();
        var (device, row) = Device(h.Lax, lax.CertificateId, "0A1B2C3D", "CN=device-genm", keys.Public);
        h.Db.Certificates.Add(row);
        await h.Db.SaveChangesAsync();

        var answer = PkiMessage.GetInstance(Asn1Object.FromByteArray(
            await h.Service.ProcessRequestAsync(SignedGeneralMessage(device, keys.Private, h.LaxSubjectDn), "lax", "10.0.0.5")));

        Assert.Equal(PkiBody.TYPE_GEN_REP, answer.Body.Type);
        var infos = GenRepContent.GetInstance(answer.Body.Content).ToInfoTypeAndValueArray();
        var listed = Asn1Sequence.GetInstance(Assert.Single(infos).InfoValue).Select(e => CmpCertificate.GetInstance(e).X509v3PKCert.GetEncoded()).ToList();
        Assert.Equal(laxCertificate.RawCertificate, Assert.Single(listed));
    }
}
