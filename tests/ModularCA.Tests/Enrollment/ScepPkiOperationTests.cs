using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Core.Services.Scep;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

using CmsAttribute = Org.BouncyCastle.Asn1.Cms.Attribute;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// Drives <see cref="ScepService.PkiOperationAsync"/> with a real CMS PKIOperation, so what is
/// asserted is the bytes a SCEP client receives and not an account of them.
/// </summary>
/// <remarks>
/// <para>
/// This exists because of a mutation that survived: turning the PENDING answer into a failure
/// changed nothing any test could see, because nothing reached the rendering at all. The envelope
/// is the whole of SCEP's own work, and nothing that only calls the shared middle can cover it.
/// </para>
/// <para>
/// The exchange is built the way a device builds one: a PKCS#10 inside an EnvelopedData encrypted
/// to the CA's key, inside a SignedData carrying the SCEP attributes and signed by a self-signed
/// certificate, which is what RFC 8894 §2.3 has a first-time enrollee use.
/// </para>
/// </remarks>
public class ScepPkiOperationTests
{
    // SCEP attribute OIDs, as the responder and every client spell them.
    private static readonly DerObjectIdentifier IdTransactionId = new("2.16.840.1.113733.1.9.7");
    private static readonly DerObjectIdentifier IdMessageType = new("2.16.840.1.113733.1.9.2");
    private static readonly DerObjectIdentifier IdPkiStatus = new("2.16.840.1.113733.1.9.3");
    private static readonly DerObjectIdentifier IdFailInfo = new("2.16.840.1.113733.1.9.4");
    private static readonly DerObjectIdentifier IdSenderNonce = new("2.16.840.1.113733.1.9.5");

    /// <summary>Records SCEP audit rows; every other protocol's method is unexpected here.</summary>
    private sealed class RecordingAudit : IProtocolAuditService
    {
        public List<(string Operation, string? Subject, string? Serial, bool Success, string? Error)> Entries { get; } = [];

        public Task LogScepAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
        {
            Entries.Add((operation, subjectDN, certSerial, success, errorMessage));
            return Task.CompletedTask;
        }

        public Task LogMsaeAsync(string operation, string? subjectDN, string? certSerial,
            string? keyAlgorithm, string? keySize, string? templateName, string? caLabel,
            string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null,
            string? realm = null, string? authMethod = null)
            => throw new NotSupportedException();
        public Task LogEstAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogCmpAsync(string messageType, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? revocationReason, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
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

    /// <summary>Answers the CA-membership question yes; SCEP never asks it.</summary>
    private sealed class AlwaysMember : IEnrollmentPrincipalAuthorizer
    {
        public Task<bool> MayEnrollAsync(string username, Guid caId) => Task.FromResult(true);
    }

    /// <summary>Issues a genuine leaf from the test CA and links it to the request row, as issuance does.</summary>
    private sealed class FakeIssuance(ModularCADbContext db, TestCaMaterial ca) : ICertificateIssuanceService
    {
        /// <summary>
        /// Serials 0x0A01 and up: a first octet below 0x10, which the row holds as <c>0A01</c>
        /// and 0.4.5 held as <c>A01</c>, so every test here that links a transaction to its
        /// certificate goes through the serial comparison on the case that once missed.
        /// </summary>
        private int _serial = 0x0A00;

        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten,
            CancellationToken cancellationToken = default)
        {
            var csr = db.CertificateRequests.Single(c => c.Id == csrId);
            var leaf = ca.Issue(BigInteger.ValueOf(++_serial), csr.Subject);
            var pem = CertificateUtil.ConvertDerToPem(leaf.GetEncoded(), "CERTIFICATE");
            var entity = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(),
                SerialNumber = CertificateUtil.FormatSerialNumber(leaf.SerialNumber),
                Pem = pem,
                SubjectDN = csr.Subject,
                Issuer = ca.SubjectDn,
                NotBefore = leaf.NotBefore,
                NotAfter = leaf.NotAfter,
                SigningProfileId = csr.SigningProfileId,
                CertProfileId = csr.CertProfileId,
            };
            db.Certificates.Add(entity);
            csr.IssuedCertificateId = entity.CertificateId;
            csr.Status = "Issued";
            db.SaveChanges();
            return Task.FromResult(new IssuanceResult(pem));
        }

        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            X509Certificate caCertificate, ModularCA.Shared.Signing.KeyRef caKey,
            ModularCA.Shared.Signing.SigningContext caSigningContext, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<IssuanceResult> IssueCaCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<IssuanceResult> ReissueCertificateAsync(Guid? certId, string? certSN, Guid? csrId,
            DateTime? notBefore, DateTime? notAfter, string? newSubjectDn = null, List<string>? newSans = null,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten)
            => throw new NotSupportedException();
    }

    /// <summary>One responder, the CA it signs with, and the database behind both.</summary>
    private sealed class Harness
    {
        public required ModularCADbContext Db { get; init; }
        public required TestCaMaterial Ca { get; init; }
        public required ScepService Service { get; init; }
        public required RecordingAudit Audit { get; init; }

        /// <summary>The issuance an approver's click runs; the loop tests drive it directly.</summary>
        public required ICertificateIssuanceService Issuance { get; init; }

        /// <summary>
        /// Does what the console does when an operator approves a waiting request: marks the row
        /// approved and issues it, so the certificate exists exactly where a poll must find it.
        /// </summary>
        public async Task ApproveAndIssueAsync()
        {
            var request = Db.CertificateRequests.Single();
            request.Status = "Approved";
            await Db.SaveChangesAsync();
            await Issuance.IssueCertificateAsync(request.Id, null, null);
        }
    }

    /// <summary>
    /// A CA with SCEP enabled and no challenge password required, so the one thing these tests vary
    /// is the approval gate.
    /// </summary>
    /// <param name="requireApproval">Whether the request profile in force requires an approver.</param>
    private static Harness Build(bool requireApproval)
    {
        var databaseName = $"scep-{Guid.NewGuid():N}";
        var db = InMemoryDbContextFactory.Create(databaseName);
        var ca = TestCaMaterial.CreateCa("CN=Lab SCEP CA, O=ModularCA");

        var certificateId = Guid.NewGuid();
        var caId = Guid.NewGuid();
        var spaceId = Guid.NewGuid();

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
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = caId, Name = "lab", Label = "lab", IsDefault = true, IsEnabled = true,
            CertificateId = certificateId, SpaceId = spaceId,
        });

        var signing = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "lab-signing", IssuerId = certificateId };
        var certProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "Device", ValidityPeriodMax = "P30D" };
        var requestProfile = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = requireApproval ? "gated" : "open", RequireApproval = requireApproval,
        };
        db.SigningProfiles.Add(signing);
        db.CertProfiles.Add(certProfile);
        db.RequestProfiles.Add(requestProfile);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
        {
            Id = Guid.NewGuid(), CaId = caId, Protocol = "SCEP", IsEnabled = true,
            SigningProfileId = signing.Id, CertProfileId = certProfile.Id,
            RequestProfileId = requestProfile.Id,
            ScepChallengeRequired = false,
        });
        db.SaveChanges();

        var resolver = new CaResolverService(db);
        var profiles = new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance);
        var issuance = new FakeIssuance(db, ca);
        var pipeline = new EnrollmentPipeline(
            db, resolver,
            new EnrollmentAuthorizationService(db, new EnrollmentTokenServiceStub(), resolver,
                new AlwaysMember(), NullLogger<EnrollmentAuthorizationService>.Instance),
            new RequestProfileValidationService(db, profiles), profiles,
            issuance, new NoopNotificationService(),
            NullLogger<EnrollmentPipeline>.Instance);

        var keystore = new TestKeystore(ca.AsSigner());
        var audit = new RecordingAudit();
        return new Harness
        {
            Db = db,
            Ca = ca,
            Audit = audit,
            Issuance = issuance,
            Service = new ScepService(db, resolver, audit, pipeline,
                NullLogger<ScepService>.Instance, TestSigner.Over(keystore, databaseName)),
        };
    }

    private static AsymmetricCipherKeyPair Rsa()
    {
        var gen = new RsaKeyPairGenerator();
        gen.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
        return gen.GenerateKeyPair();
    }

    /// <summary>A P-256, P-384 or P-521 key, as a device with an elliptic-curve key holds.</summary>
    private static AsymmetricCipherKeyPair Ec(string curve = "P-256")
        => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", curve);

    /// <summary>The signature algorithm a key of this kind signs a certificate, request or CMS message with in these tests.</summary>
    private static string SignatureAlgorithmFor(AsymmetricKeyParameter key) => key switch
    {
        Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters => "SHA256WITHRSA",
        Org.BouncyCastle.Crypto.Parameters.ECKeyParameters => "SHA256WITHECDSA",
        Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters => "Ed25519",
        Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters mlDsa => mlDsa.Parameters.Name,
        _ => throw new NotSupportedException(key.GetType().Name),
    };

    /// <summary>The self-signed certificate a first-time SCEP enrollee signs its PKCSReq with.</summary>
    private static X509Certificate SelfSigned(AsymmetricCipherKeyPair key, string subject)
    {
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(7));
        gen.SetIssuerDN(new X509Name(subject));
        gen.SetSubjectDN(new X509Name(subject));
        gen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetPublicKey(key.Public);
        return gen.Generate(new Asn1SignatureFactory(SignatureAlgorithmFor(key.Private), key.Private, new SecureRandom()));
    }

    /// <summary>
    /// Builds a SCEP message: the given content, enveloped to the CA where one is wanted (with
    /// <paramref name="requestCipher"/>, AES-256-CBC unless given), inside a SignedData carrying the
    /// SCEP attributes and signed by <paramref name="signerCert"/>.
    /// </summary>
    private static byte[] Message(
        TestCaMaterial ca, AsymmetricCipherKeyPair signerKey, X509Certificate signerCert,
        string messageType, string transactionId, byte[]? payload, DateTime? signingTime = null,
        string? requestCipher = null)
    {
        byte[] content;
        if (payload != null)
        {
            var env = new CmsEnvelopedDataGenerator();
            env.AddKeyTransRecipient(ca.Certificate);
            content = env.Generate(new CmsProcessableByteArray(payload),
                new DerObjectIdentifier(requestCipher ?? CmsEnvelopedGenerator.Aes256Cbc)).GetEncoded();
        }
        else
        {
            content = [];
        }

        var nonce = new byte[16];
        new SecureRandom().NextBytes(nonce);
        var attrs = new Asn1EncodableVector
        {
            new CmsAttribute(IdMessageType, new DerSet(new DerPrintableString(messageType))),
            new CmsAttribute(IdTransactionId, new DerSet(new DerPrintableString(transactionId))),
            new CmsAttribute(IdSenderNonce, new DerSet(new DerOctetString(nonce))),
        };
        if (signingTime is DateTime at)
            attrs.Add(new CmsAttribute(CmsAttributes.SigningTime, new DerSet(new Org.BouncyCastle.Asn1.Cms.Time(at))));

        var gen = new CmsSignedDataGenerator();
        gen.AddSignerInfoGenerator(new SignerInfoGeneratorBuilder()
            .WithSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new Org.BouncyCastle.Asn1.Cms.AttributeTable(attrs)))
            .Build(new Asn1SignatureFactory(SignatureAlgorithmFor(signerKey.Private), signerKey.Private), signerCert));
        gen.AddCertificates(Org.BouncyCastle.Utilities.Collections.CollectionUtilities.CreateStore(
            new List<X509Certificate> { signerCert }));
        return gen.Generate(new CmsProcessableByteArray(content), encapsulate: true).GetEncoded();
    }

    /// <summary>A PKCS#10 over a fresh key, as a device would send.</summary>
    private static byte[] Csr(AsymmetricCipherKeyPair key, string subject)
        => new Pkcs10CertificationRequest(SignatureAlgorithmFor(key.Private), new X509Name(subject), key.Public, null, key.Private)
            .GetDerEncoded();

    /// <summary>
    /// The pkiStatus and failInfo a CertRep carries, and the certificates it encapsulates, opened
    /// with <paramref name="requester"/>'s private key. A CertRep that carries certificates in the
    /// clear fails the test wherever it is read: every answer with certificates is enveloped
    /// (RFC 8894 §3.3.2). Without <paramref name="requester"/> an enveloped answer reads as no
    /// certificates, which is enough for a test that looks only at the status.
    /// </summary>
    private static (string? PkiStatus, string? FailInfo, List<X509Certificate> Certs) Read(
        byte[] response, AsymmetricCipherKeyPair? requester = null)
    {
        var signed = new CmsSignedData(response);
        var signer = signed.GetSignerInfos().GetSigners().Cast<SignerInformation>().First();
        var attrs = signer.SignedAttributes;

        string? Value(DerObjectIdentifier oid)
        {
            var attr = attrs?[oid];
            if (attr == null || attr.AttrValues.Count == 0) return null;
            return attr.AttrValues[0] is DerPrintableString ps ? ps.GetString() : attr.AttrValues[0].ToString();
        }

        var certs = new List<X509Certificate>();
        if (signed.SignedContent is CmsProcessableByteArray content)
        {
            using var ms = new MemoryStream();
            content.GetInputStream().CopyTo(ms);
            var bytes = ms.ToArray();
            if (bytes.Length > 0)
            {
                var info = Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(bytes));
                Assert.True(info.ContentType.Equals(PkcsObjectIdentifiers.EnvelopedData),
                    $"a CertRep carries {info.ContentType} where an EnvelopedData belongs: certificates must never be answered in the clear");
                AssertDer(bytes);
                if (requester != null)
                    certs.AddRange(Open(bytes, requester).Certs);
            }
        }

        return (Value(IdPkiStatus), Value(IdFailInfo), certs);
    }

    /// <summary>
    /// The envelope is DER: definite lengths throughout, so re-encoding it in DER gives the same
    /// octets (an indefinite length would not survive the round trip).
    /// </summary>
    private static void AssertDer(byte[] encoding)
        => Assert.True(encoding.AsSpan().SequenceEqual(Asn1Object.FromByteArray(encoding).GetEncoded(Asn1Encodable.Der)),
            "the pkcsPKIEnvelope is not DER");

    /// <summary>
    /// Opens the pkcsPKIEnvelope of a CertRep with the requester's private key, as a client does, and
    /// reads the certs-only PKCS#7 inside. Returns the envelope too, for its recipient and algorithm.
    /// Key transport is opened by BouncyCastle; key agreement by <see cref="OpenKeyAgreement"/>, since
    /// BouncyCastle for .NET opens neither OpenSSL's ECDH envelopes nor the product's.
    /// </summary>
    private static (CmsEnvelopedData Envelope, RecipientInformation Recipient, List<X509Certificate> Certs) Open(
        byte[] envelope, AsymmetricCipherKeyPair requester)
    {
        var enveloped = new CmsEnvelopedData(envelope);
        var recipient = Assert.Single(enveloped.GetRecipientInfos().GetRecipients().Cast<RecipientInformation>());
        var inner = recipient is KeyAgreeRecipientInformation
            ? OpenKeyAgreement(envelope, requester.Private)
            : recipient.GetContent(requester.Private);
        Assert.Equal(Asn1Object.FromByteArray(inner).GetEncoded(Asn1Encodable.DL), inner);
        var certsOnly = new CmsSignedData(inner);
        Assert.Empty(certsOnly.GetSignerInfos().GetSigners());
        return (enveloped, recipient, certsOnly.GetCertificates().EnumerateMatches(null).Cast<X509Certificate>().ToList());
    }

    /// <summary>
    /// The receiving side of RFC 5753 ephemeral-static ECDH, written here apart from the product's
    /// generator and checked against envelopes OpenSSL made
    /// (<see cref="The_test_receiver_opens_an_ecdh_envelope_openssl_made"/>): Z from the private key
    /// and the originator's point, the key-encryption key from the X9.63 KDF over Z and
    /// ECC-CMS-SharedInfo, the content key unwrapped (RFC 3394), the content decrypted.
    /// </summary>
    internal static byte[] OpenKeyAgreement(byte[] envelope, AsymmetricKeyParameter privateKey)
    {
        var envelopedData = EnvelopedData.GetInstance(
            Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(envelope)).Content);
        var kari = (KeyAgreeRecipientInfo)Org.BouncyCastle.Asn1.Cms.RecipientInfo.GetInstance(Assert.Single(envelopedData.RecipientInfos)).Info;
        var ec = (Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters)privateKey;
        var point = ec.Parameters.Curve.DecodePoint(kari.Originator.OriginatorKey.PublicKey.GetOctets());
        var agreement = new Org.BouncyCastle.Crypto.Agreement.ECDHBasicAgreement();
        agreement.Init(ec);
        var z = Org.BouncyCastle.Utilities.BigIntegers.AsUnsignedByteArray(agreement.GetFieldSize(),
            agreement.CalculateAgreement(new Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters(point, ec.Parameters)));

        var digest = kari.KeyEncryptionAlgorithm.Algorithm.Id switch
        {
            "1.3.132.1.11.1" => "SHA-256",
            "1.3.132.1.11.2" => "SHA-384",
            "1.3.132.1.11.3" => "SHA-512",
            var other => throw new NotSupportedException(other),
        };
        var wrap = AlgorithmIdentifier.GetInstance(kari.KeyEncryptionAlgorithm.Parameters);
        var kekBytes = wrap.Algorithm.Id switch
        {
            "2.16.840.1.101.3.4.1.5" => 16,
            "2.16.840.1.101.3.4.1.25" => 24,
            "2.16.840.1.101.3.4.1.45" => 32,
            var other => throw new NotSupportedException(other),
        };
        var sharedInfo = new Asn1EncodableVector { wrap };
        if (kari.UserKeyingMaterial != null)
            sharedInfo.Add(new DerTaggedObject(true, 0, kari.UserKeyingMaterial));
        sharedInfo.Add(new DerTaggedObject(true, 2, new DerOctetString(new byte[] { 0, 0, (byte)(kekBytes * 8 >> 8), (byte)(kekBytes * 8) })));
        var kek = new byte[kekBytes];
        var kdf = new Org.BouncyCastle.Crypto.Generators.Kdf2BytesGenerator(DigestUtilities.GetDigest(digest));
        kdf.Init(new Org.BouncyCastle.Crypto.Parameters.KdfParameters(z, new DerSequence(sharedInfo).GetDerEncoded()));
        kdf.GenerateBytes(kek, 0, kek.Length);

        var encryptedKey = RecipientEncryptedKey.GetInstance(Assert.Single(kari.RecipientEncryptedKeys)).EncryptedKey.GetOctets();
        var unwrap = new Org.BouncyCastle.Crypto.Engines.AesWrapEngine();
        unwrap.Init(false, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(kek));
        var cek = unwrap.Unwrap(encryptedKey, 0, encryptedKey.Length);

        var content = envelopedData.EncryptedContentInfo;
        var cipher = CipherUtilities.GetCipher(content.ContentEncryptionAlgorithm.Algorithm);
        cipher.Init(false, new Org.BouncyCastle.Crypto.Parameters.ParametersWithIV(
            new Org.BouncyCastle.Crypto.Parameters.KeyParameter(cek),
            Asn1OctetString.GetInstance(content.ContentEncryptionAlgorithm.Parameters).GetOctets()));
        return cipher.DoFinal(content.EncryptedContent.GetOctets());
    }

    /// <summary>
    /// The test receiver opens what OpenSSL 3.5 made with <c>openssl cms -encrypt</c> to a P-256 key
    /// (<c>ecdh_kdf_md:sha256</c>, AES-128-CBC) and to a P-384 key (<c>sha384</c>, AES-256-CBC): so
    /// what it opens from the product is what OpenSSL would open. The keys are test keys made for this.
    /// </summary>
    [Theory]
    [InlineData(
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgjDo9wS4lxb0ByqNWCk+wrKwIgKjq7iLWQv9Od6KyhoahRANCAARLIT1NH8An4o3SS/OXZTtkQHAHtua8dLcHmsSziI2Fq2qXMRTcbnPvRnRdGN6ymt3gGwt/vhuEfNIUZwuS0x2e",
        "MIIBMwYJKoZIhvcNAQcDoIIBJDCCASACAQIxgbyhgbkCAQOgUaFPMAkGByqGSM49AgEDQgAEd0mD4ZnWs65i3ELJkMoCtGE052n79Xrr1dV91QkAzH9gvqkYuQRr3FRyEswXpyAM8DjM2yTG9/lhPzbzu9XmwjAVBgYrgQQBCwEwCwYJYIZIAWUDBAEFMEowSDAsMBQxEjAQBgNVBAMMCWthdC1QLTI1NgIUN3hE0lBrydK+MO2oXls5tRPSbQMEGOZDLP5Nu8C1bFyfNsnqQc3/z7KRUg2q8TBcBgkqhkiG9w0BBwEwHQYJYIZIAWUDBAECBBD63FRhaG7p5Xs+M9rgZXHVgDDxYoNb6jhVnjdSnRQ5aGDU3pLNxQd9hy7o+dfNQzqV2TNuBOS3hrpVd6kKUdeARC4=")]
    [InlineData(
        "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDmmbIvN3a+gQ0WV0K6X54FKYNUiQyRgwu7XZjkqsx/Uvsx61DJ0DrevbB4+Tnj5OuhZANiAAQL6GnzYewF/VVkRMqdYDAm56gTWmJ+dP1xgQJqh5tDXdXNZXLXg+bOrWdtJeqOcdDkFZ/2RefhE8/URcjxRcFGA7s5Ppot4tAZunFRLBLcQrLglTC+xqF880Q7Mv+HPBQ=",
        "MIIBYwYJKoZIhvcNAQcDoIIBVDCCAVACAQIxgeyhgekCAQOgcaFvMAkGByqGSM49AgEDYgAE4A1SwNC1g/HdkzOgcUvjZx6UjqTdvaK1NwQRGovYMf02KfHBdQHihehVj+W/m4nvwmHqZNy/TNPzk4aiAqaczS/Ka5o3tHAitSngVP8UmR3ZX90tovuxm8m1NpyYworoMBUGBiuBBAELAjALBglghkgBZQMEAS0wWjBYMCwwFDESMBAGA1UEAwwJa2F0LVAtMzg0AhQTWeHEYGGx2qWMsTCVsHCYKdrE/gQoB6JjfZxf59frYb8EMOVP2JMTGz7A4g1ICmVQC6ocGw5dry83mG8NADBcBgkqhkiG9w0BBwEwHQYJYIZIAWUDBAEqBBCrnmqeG+GqgEojHemnOypxgDACKgcxu1Src/TspTBtZNI7hpYcJcy6TidjaKTQUGhE4jRfrJDc8ZhPBfKROQ05PGw=")]
    public void The_test_receiver_opens_an_ecdh_envelope_openssl_made(string pkcs8, string envelope)
    {
        var key = ModularCA.Shared.Signing.KeyCodec.PrivateKey(Convert.FromBase64String(pkcs8));
        Assert.Equal("OpenSSL made this for the SCEP test receiver.",
            System.Text.Encoding.ASCII.GetString(OpenKeyAgreement(Convert.FromBase64String(envelope), key)));
    }

    /// <summary>The encapsulated content of a CertRep: its pkcsPKIEnvelope, or nothing.</summary>
    private static byte[] EnvelopeOf(byte[] response)
    {
        using var ms = new MemoryStream();
        ((CmsProcessableByteArray)new CmsSignedData(response).SignedContent).GetInputStream().CopyTo(ms);
        return ms.ToArray();
    }

    /// <summary>
    /// A certificate the harness CA issued over <paramref name="key"/>, on record as issuance
    /// leaves it, for a device that renews by signing its PKCSReq with it. The row's serial is
    /// <paramref name="storedSerial"/> as text, not what the formatter makes of the certificate,
    /// so a test fails if the responder looks under another form.
    /// </summary>
    private static (X509Certificate Certificate, CertificateEntity Row) IssuedSigner(
        Harness h, AsymmetricCipherKeyPair key, string storedSerial, string subject)
    {
        var certificate = h.Ca.Issue(new BigInteger(storedSerial, 16), subject, key.Public);
        Assert.Equal(storedSerial, CertificateUtil.FormatSerialNumber(certificate.SerialNumber));
        var row = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = storedSerial,
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
            SubjectDN = subject,
            Issuer = h.Ca.SubjectDn,
            IssuerCertificateId = h.Db.CertificateAuthorities.Single().CertificateId,
            NotBefore = certificate.NotBefore,
            NotAfter = certificate.NotAfter,
            CertProfileId = ScepProfileId(h),
        };
        h.Db.Certificates.Add(row);
        h.Db.SaveChanges();
        return (certificate, row);
    }

    /// <summary>The certificate profile the harness CA's SCEP configuration issues under, which a renewal's signer must carry.</summary>
    private static Guid ScepProfileId(Harness h) => h.Db.CaProtocolConfigs.Single(c => c.Protocol == "SCEP").CertProfileId!.Value;

    /// <summary>
    /// A renewal is a PKCSReq signed by a certificate this CA issued, and the signer must not be
    /// revoked. The signer's row is found by its serial whatever the first octet: below 0x10,
    /// which the minimal form of 0.4.5 wrote without its leading zero, and with the top bit set.
    /// A miss here reads as "not revoked", and the renewal is the one SCEP exchange that needs no
    /// challenge password. While the signer is good the renewal is issued and linked to the
    /// certificate it replaces, by the same serial; once it is revoked the renewal is refused.
    /// </summary>
    [Theory]
    [InlineData("02C06F12")]
    [InlineData("0A01")]
    [InlineData("FF0102")]
    [InlineData("7A1B2C3D")]
    public async Task A_renewal_signed_by_a_revoked_certificate_is_refused_whatever_its_serials_first_octet(string storedSerial)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer7.lab.test";
        var (signer, row) = IssuedSigner(h, key, storedSerial, subject);

        var renewed = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "19", "tx-renew-good", Csr(key, subject)), "lab", "10.0.0.5"));
        Assert.Equal("0", renewed.PkiStatus);
        Assert.Equal(row.CertificateId, Assert.Single(h.Db.CertificateRequests).RenewalOfCertificateId);

        row.Revoked = true;
        row.RevocationReason = "KeyCompromise";
        row.RevocationDate = DateTime.UtcNow;
        h.Db.SaveChanges();

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "19", "tx-renew-revoked", Csr(key, subject)), "lab", "10.0.0.5"));
        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Empty(refused.Certs);
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error == "Renewal signer certificate is revoked.");
        Assert.Single(h.Db.CertificateRequests);
    }

    /// <summary>
    /// A serial revoked with no certificate row, which is what a restore from an older backup
    /// leaves, does not renew: the renewal is refused as revoked, with a first octet below 0x10
    /// and with the top bit set. The same serial recorded for another CA's certificate does not
    /// stop a good signer.
    /// </summary>
    [Theory]
    [InlineData("0A01")]
    [InlineData("FF0102")]
    public async Task A_renewal_signed_by_a_serial_revoked_without_its_certificate_is_refused(string storedSerial)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer8.lab.test";
        var (signer, row) = IssuedSigner(h, key, storedSerial, subject);
        var ca = h.Db.CertificateAuthorities.Single();

        void Tombstone(Guid caCertificateId)
        {
            h.Db.RevokedSerialTombstones.Add(new RevokedSerialTombstoneEntity
            {
                CaCertificateId = caCertificateId,
                CertificateAuthorityId = ca.Id,
                IssuerDN = h.Ca.SubjectDn,
                SerialNumber = storedSerial,
                RevocationDate = DateTime.UtcNow,
                RevocationReason = "KeyCompromise",
                ListedUntil = DateTime.UtcNow.AddYears(1),
                Note = "Issued after the backup that was restored.",
                CreatedByUsername = "admin",
            });
            h.Db.SaveChanges();
        }

        // Recorded under some other CA certificate: this CA's signer is on record and good.
        Tombstone(Guid.NewGuid());
        var renewed = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "19", "tx-tomb-good", Csr(key, subject)), "lab", "10.0.0.5"));
        Assert.Equal("0", renewed.PkiStatus);
        Assert.Single(h.Db.CertificateRequests);

        // The row is gone, as after a restore, and the serial is recorded as revoked for this CA.
        h.Db.Certificates.Remove(row);
        Tombstone(ca.CertificateId!.Value);

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "19", "tx-tomb-revoked", Csr(key, subject)), "lab", "10.0.0.5"));
        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Empty(refused.Certs);
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error == "Renewal signer certificate is revoked.");
        Assert.Single(h.Db.CertificateRequests);
    }

    /// <summary>
    /// A signer the CA issued and has no record of is not known to be good, so it does not renew:
    /// the rule the mTLS gate and MSAE renewal apply.
    /// </summary>
    [Fact]
    public async Task A_renewal_signed_by_a_certificate_the_CA_has_no_record_of_is_refused()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer9.lab.test";
        var signer = h.Ca.Issue(new BigInteger("0A7701", 16), subject, key.Public);

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "19", "tx-no-record", Csr(key, subject)), "lab", "10.0.0.5"));
        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Empty(refused.Certs);
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error == "Renewal signer certificate is not on record with this CA.");
        Assert.Empty(h.Db.CertificateRequests);
    }

    /// <summary>
    /// Whether a renewal signed by a revoked certificate is refused as revoked, before and after
    /// <paramref name="upgrade"/>, when the certificate is recorded twice: revoked on a row in the
    /// minimal form of 0.4.5 and good on a row in whole octets (<see cref="SerialRecordedTwice"/>).
    /// Any other refusal fails.
    /// </summary>
    /// <param name="upgrade">The upgrade to 0.4.6, applied to this fixture's database.</param>
    internal static async Task<(bool Before, bool After)> RenewalRefusedAcrossAsync(SerialUpgrade upgrade)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer-twice.lab.test";
        var (signer, row) = IssuedSigner(h, key, "02C06F12", subject);
        var pair = SerialRecordedTwice.Record(h.Db, row);
        // A new key, so the refusal shown is the signer's revocation and not its compromised key.
        var renewed = Rsa();

        var before = await RefusedAsync("tx-twice-before");
        await upgrade(h.Db, pair.Revoked, pair.Duplicate);
        return (before, await RefusedAsync("tx-twice-after"));

        async Task<bool> RefusedAsync(string transactionId)
        {
            var (status, failInfo, _) = Read(await h.Service.PkiOperationAsync(
                Message(h.Ca, key, signer, "19", transactionId, Csr(renewed, subject)), "lab", "10.0.0.5"));
            if (status == "0")
                return false;
            Assert.Equal(("2", "2"), (status, failInfo));
            Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error == "Renewal signer certificate is revoked.");
            return true;
        }
    }

    /// <summary>
    /// The ordinary exchange: a PKCSReq is answered SUCCESS with the issued certificate inside a
    /// certs-only PKCS#7, and the issuance is on the SCEP tab.
    /// </summary>
    [Fact]
    public async Task A_pkcs_req_is_answered_with_the_issued_certificate()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer1.lab.test");

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-issued", Csr(key, "CN=printer1.lab.test")),
            "lab", "10.0.0.5");

        var (status, failInfo, certs) = Read(response, key);
        Assert.Equal("0", status);
        Assert.Null(failInfo);
        Assert.Contains(certs, c => c.SubjectDN.ToString().Contains("printer1.lab.test"));
        Assert.Contains("printer1.lab.test", certs[0].SubjectDN.ToString());
        Assert.Equal("Issued", Assert.Single(h.Db.ScepTransactions).Status);
        Assert.Contains(h.Audit.Entries, e => e.Operation == "PKCSReq" && e.Success && e.Serial != null);
    }

    /// <summary>
    /// The micromdm client takes the first certificate of the reply as the one it was issued, and
    /// reads definite lengths only. The bundle keeps the order it is given, whichever certificate
    /// is the shorter, and carries no indefinite length.
    /// </summary>
    [Fact]
    public void The_certificate_bundle_keeps_its_order_and_uses_definite_lengths()
    {
        var shorter = SelfSigned(Rsa(), "CN=a");
        var longer = SelfSigned(Rsa(), "CN=a-much-longer-subject-name.lab.test,O=Example Lab,OU=Devices");

        foreach (var order in new[] { new[] { shorter, longer }, new[] { longer, shorter } })
        {
            var bundle = ScepService.BuildCertsOnlyPkcs7(order);
            Assert.Equal(Asn1Object.FromByteArray(bundle).GetEncoded(Asn1Encodable.DL), bundle);
            var certificates = Org.BouncyCastle.Asn1.Cms.SignedData.GetInstance(
                Org.BouncyCastle.Asn1.Cms.ContentInfo.GetInstance(Asn1Object.FromByteArray(bundle)).Content).Certificates;
            Assert.Equal(order[0].GetEncoded(), certificates[0].ToAsn1Object().GetEncoded());
            Assert.Equal(order[1].GetEncoded(), certificates[1].ToAsn1Object().GetEncoded());
        }
    }

    /// <summary>
    /// A client checks the CertRep's signature before it trusts anything in it. The SignerInfo
    /// named the algorithm the CA certificate was signed with, as a bare OID, while the signer
    /// signed with RSASSA-PSS, so no client could verify a reply from an RSA CA. It names the
    /// algorithm the signer used, and for an RSA CA that is PKCS #1 v1.5: the micromdm client
    /// refused an RSASSA-PSS SignerInfo outright ("unsupported algorithm 1.2.840.113549.1.1.10").
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_cert_rep_verifies_against_the_ca_certificate(bool fail)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer3.lab.test");
        var payload = fail ? [0x30, 0x00] : Csr(key, "CN=printer3.lab.test");

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", $"tx-verify-{fail}", payload), "lab", "10.0.0.5");

        var signer = new CmsSignedData(response).GetSignerInfos().GetSigners().Cast<SignerInformation>().Single();
        var algorithm = signer.SignerInfo.SignatureAlgorithm;
        Assert.Equal(PkcsObjectIdentifiers.Sha256WithRsaEncryption, algorithm.Algorithm);
        Assert.True(signer.Verify(h.Ca.Certificate));
        Assert.Equal(fail ? "2" : "0", Read(response).PkiStatus);
    }

    /// <summary>
    /// The gate SCEP never read, rendered. A request profile that requires an approver is answered
    /// PENDING — pkiStatus 3, the status this responder declared a constant for and never sent —
    /// and no certificate comes back.
    /// </summary>
    [Fact]
    public async Task An_approval_gated_pkcs_req_is_answered_pending()
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer2.lab.test");

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-pending", Csr(key, "CN=printer2.lab.test")),
            "lab", "10.0.0.5");

        var (status, failInfo, certs) = Read(response);
        Assert.Equal("3", status);
        Assert.Null(failInfo);
        Assert.Empty(certs);
        Assert.Equal("PendingApproval", Assert.Single(h.Db.ScepTransactions).Status);
        Assert.Equal("PendingApproval", Assert.Single(h.Db.CertificateRequests).Status);
        Assert.Contains(h.Audit.Entries, e => e.Operation == "PKCSReqPending");
    }

    /// <summary>
    /// The client comes back for it. GetCertInitial answers PENDING again rather than badCertId:
    /// nothing has gone wrong and the request is still with an approver.
    /// </summary>
    [Fact]
    public async Task Get_cert_initial_answers_pending_while_an_approver_owns_the_request()
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer3.lab.test");

        await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-poll", Csr(key, "CN=printer3.lab.test")),
            "lab", "10.0.0.5");

        var polled = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "20", "tx-poll", null), "lab", "10.0.0.5");

        var (status, failInfo, certs) = Read(polled);
        Assert.Equal("3", status);
        Assert.Null(failInfo);
        Assert.Empty(certs);
    }

    /// <summary>
    /// A transaction id nobody has used is still badCertId, so the PENDING answer above is the
    /// approval state and not GetCertInitial having stopped refusing.
    /// </summary>
    [Fact]
    public async Task Get_cert_initial_for_an_unknown_transaction_is_still_bad_cert_id()
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer4.lab.test");

        var polled = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "20", "tx-never-seen", null), "lab", "10.0.0.5");

        var (status, failInfo, _) = Read(polled);
        Assert.Equal("2", status);
        Assert.Equal("4", failInfo);
    }

    /// <summary>
    /// The whole loop, which is the point of the transaction's link to its request row: a gated
    /// PKCSReq answered PENDING, an operator approving it, and the next poll returning the
    /// certificate — with the transaction completed as an immediate enrollment completes one, so a
    /// second poll is answered from the row and returns the same certificate again.
    /// </summary>
    /// <summary>Takes the harness's CA out of service: disabled itself, or its space disabled.</summary>
    private static async Task TakeOutOfServiceAsync(Harness h, string state)
    {
        var ca = h.Db.CertificateAuthorities.Single();
        if (state == "disabled")
            ca.IsEnabled = false;
        else
            h.Db.Spaces.Add(new SpaceEntity { Id = ca.SpaceId!.Value, Name = "Lab", Slug = "lab", IsEnabled = false });
        await h.Db.SaveChangesAsync();
    }

    /// <summary>
    /// "A disabled CA stops issuing, but continues responding and revoking through the protocols it
    /// has enabled." A CA that is disabled, or in a disabled space, refuses a PKCSReq with badRequest
    /// and issues nothing, and still answers a CertPoll: pending while an approver owns the request,
    /// the certificate once it was issued.
    /// </summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("space-disabled")]
    public async Task A_ca_out_of_service_refuses_pkcs_req_and_still_answers_cert_poll(string state)
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer9.lab.test");
        await h.Service.PkiOperationAsync(Message(h.Ca, key, signerCert, "19", "tx-held", Csr(key, "CN=printer9.lab.test")), "lab", "10.0.0.5");

        await TakeOutOfServiceAsync(h, state);

        var pending = Read(await h.Service.PkiOperationAsync(Message(h.Ca, key, signerCert, "20", "tx-held", null), "lab", "10.0.0.5"));
        Assert.Equal("3", pending.PkiStatus);

        var otherKey = Rsa();
        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, otherKey, SelfSigned(otherKey, "CN=printer10.lab.test"), "19", "tx-new", Csr(otherKey, "CN=printer10.lab.test")),
            "lab", "10.0.0.5"));
        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo); // badRequest
        Assert.Single(h.Db.CertificateRequests);
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error != null && e.Error.Contains("not issuing"));
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("space-disabled")]
    public async Task A_ca_out_of_service_still_hands_out_a_certificate_it_issued(string state)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer11.lab.test");
        Assert.Equal("0", Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-done", Csr(key, "CN=printer11.lab.test")), "lab", "10.0.0.5")).PkiStatus);

        await TakeOutOfServiceAsync(h, state);

        var polled = Read(await h.Service.PkiOperationAsync(Message(h.Ca, key, signerCert, "20", "tx-done", null), "lab", "10.0.0.5"), key);
        Assert.Equal("0", polled.PkiStatus);
        Assert.Contains(polled.Certs, c => c.SubjectDN.ToString().Contains("printer11.lab.test"));
    }

    /// <summary>
    /// SCEP switched off for a CA out of service refuses every operation, GetCACert and GetCACaps
    /// included: the CA keeps answering only through the protocols it has enabled.
    /// </summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("space-disabled")]
    public async Task Scep_switched_off_for_a_ca_out_of_service_still_refuses_everything(string state)
    {
        var h = Build(requireApproval: false);
        h.Db.CaProtocolConfigs.Single().IsEnabled = false;
        await h.Db.SaveChangesAsync();
        await TakeOutOfServiceAsync(h, state);
        var key = Rsa();

        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.PkiOperationAsync(
            Message(h.Ca, key, SelfSigned(key, "CN=x"), "20", "tx-any", null), "lab", "10.0.0.5"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.GetCaCertAsync("lab", "10.0.0.5"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.GetCaCapsAsync("lab", "10.0.0.5"));
    }

    /// <summary>
    /// A CA out of service with SCEP on keeps answering GetCACert and GetCACaps, which a client needs
    /// to poll for a request it already made: the same CA certificate, and the same capability list,
    /// Renewal included, since what it lists is what the responder understands and a PKCSReq is
    /// refused there as a RenewalReq is. Neither is audited, as in service. The issuing messages are
    /// refused all the same (<see cref="A_ca_out_of_service_refuses_pkcs_req_and_still_answers_cert_poll"/>).
    /// </summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("space-disabled")]
    public async Task A_ca_out_of_service_still_answers_get_ca_cert_and_get_ca_caps(string state)
    {
        var h = Build(requireApproval: false);
        var capsInService = await h.Service.GetCaCapsAsync("lab", "10.0.0.5");
        await TakeOutOfServiceAsync(h, state);

        var (data, isPkcs7) = await h.Service.GetCaCertAsync("lab", "10.0.0.5");
        Assert.False(isPkcs7);
        Assert.Equal(h.Ca.Certificate.GetEncoded(), data);

        var caps = await h.Service.GetCaCapsAsync("lab", "10.0.0.5");
        Assert.Equal(capsInService, caps);
        Assert.Contains("Renewal", caps.Split('\n'));

        // Addressed with no label, the default CA answers whatever its state.
        Assert.Equal(h.Ca.Certificate.GetEncoded(), (await h.Service.GetCaCertAsync(null, "10.0.0.5")).data);
        Assert.Empty(h.Audit.Entries);
    }

    /// <summary>
    /// Out of service, GetCACert and GetCACaps say no more about a CA than an unknown label does:
    /// one whose key is not RSA, with SCEP on or off, and one with SCEP off, are refused with the
    /// generic failure (the controller's 400), not the reason (its 409), and nothing is audited.
    /// In service the reason is still given (<see cref="Get_ca_cert_at_a_non_rsa_ca_is_refused_with_the_reason_and_audited"/>,
    /// <see cref="A_non_rsa_ca_with_scep_switched_off_still_gives_the_reason"/>).
    /// </summary>
    [Theory]
    [InlineData("disabled", true)]
    [InlineData("disabled", false)]
    [InlineData("space-disabled", true)]
    [InlineData("space-disabled", false)]
    public async Task A_non_rsa_ca_out_of_service_is_refused_as_an_unknown_label_is(string state, bool scepOn)
    {
        var h = Build(requireApproval: false);
        MakeCaElliptic(h);
        h.Db.CaProtocolConfigs.Single().IsEnabled = scepOn;
        await h.Db.SaveChangesAsync();
        await TakeOutOfServiceAsync(h, state);

        // Exactly InvalidOperationException, as for a label that names no CA: never the
        // ProtocolIncompatibleException that carries the key-type reason.
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.GetCaCertAsync("no-such-ca", "10.0.0.5"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.GetCaCertAsync("lab", "10.0.0.5"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.GetCaCapsAsync("lab", "10.0.0.5"));
        Assert.Empty(h.Audit.Entries);
    }

    [Fact]
    public async Task An_approved_request_is_collected_by_the_next_poll()
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer5.lab.test");

        var enrolled = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-loop", Csr(key, "CN=printer5.lab.test")),
            "lab", "10.0.0.5");
        Assert.Equal("3", Read(enrolled).PkiStatus);

        // The link written when the request was taken under submission: without it the approval
        // below is invisible to every poll that follows.
        var request = Assert.Single(h.Db.CertificateRequests);
        Assert.Equal(request.Id, Assert.Single(h.Db.ScepTransactions).CertRequestId);

        await h.ApproveAndIssueAsync();

        var collected = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "20", "tx-loop", null), "lab", "10.0.0.5");

        var (status, failInfo, certs) = Read(collected, key);
        Assert.Equal("0", status);
        Assert.Null(failInfo);
        Assert.Contains(certs, c => c.SubjectDN.ToString().Contains("printer5.lab.test"));

        var tx = Assert.Single(h.Db.ScepTransactions);
        Assert.Equal("Issued", tx.Status);
        Assert.Equal(request.IssuedCertificateId, tx.IssuedCertificateId);

        // Again, because a client that missed the first answer re-sends the same message.
        var again = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "20", "tx-loop", null), "lab", "10.0.0.5"), key);
        Assert.Equal("0", again.PkiStatus);
        Assert.Contains(again.Certs, c => c.SubjectDN.ToString().Contains("printer5.lab.test"));
    }

    /// <summary>
    /// The ownership proof, on the path the approval opened. A stranger who knows the transaction
    /// id is refused while the request waits — so the approval state itself does not leak — and
    /// refused again once the certificate exists, which is the certificate it must not collect.
    /// </summary>
    [Fact]
    public async Task A_poll_signed_by_another_key_collects_nothing()
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer6.lab.test");
        var strangerKey = Rsa();
        var strangerCert = SelfSigned(strangerKey, "CN=printer6.lab.test");

        await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-stranger", Csr(key, "CN=printer6.lab.test")),
            "lab", "10.0.0.5");

        var whilePending = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, strangerKey, strangerCert, "20", "tx-stranger", null), "lab", "10.9.9.9"));
        Assert.Equal("2", whilePending.PkiStatus);
        Assert.Equal("4", whilePending.FailInfo);
        Assert.Empty(whilePending.Certs);

        await h.ApproveAndIssueAsync();

        var afterIssue = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, strangerKey, strangerCert, "20", "tx-stranger", null), "lab", "10.9.9.9"));
        Assert.Equal("2", afterIssue.PkiStatus);
        Assert.Equal("4", afterIssue.FailInfo);
        Assert.Empty(afterIssue.Certs);

        // And the legitimate client still collects it, so the refusal above is the key and not the
        // transaction having been spoiled.
        var owner = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "20", "tx-stranger", null), "lab", "10.0.0.5"));
        Assert.Equal("0", owner.PkiStatus);
    }

    /// <summary>
    /// A PKCSReq whose PKCS#10 asks to certify an ML-KEM key, signed by the device's RSA key: the
    /// key cannot sign, so the request proves nothing about it. The signer opens a SCEP envelope only
    /// to a PKCS#10 signed by its own key, which this is not, so the PKCSReq is answered FAILURE with
    /// badRequest, and nothing is stored or issued.
    /// </summary>
    [Fact]
    public async Task A_pkcs_req_over_an_ml_kem_key_is_refused_with_bad_request()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer-kem.lab.test");
        var kem = ModularCA.Shared.Signing.Kem.MlKem.GenerateKeyPair("ML-KEM-768");
        var csr = ModularCA.Shared.Signing.CertificationRequests.Create(
            ModularCA.Shared.Signing.PrivateKeySignatureFactory.ForKey(key.Private), new X509Name("CN=printer-kem.lab.test"), kem.Public, null);

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-kem", csr.GetDerEncoded()), "lab", "10.0.0.5"));

        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Empty(refused.Certs);
        Assert.Empty(h.Db.CertificateRequests);
        Assert.Contains(h.Audit.Entries, e => !e.Success);
        Assert.DoesNotContain(h.Audit.Entries, e => e.Success);
    }

    /// <summary>
    /// An operator refused it. The poll answers FAILURE with badRequest — the failInfo a refused
    /// PKCSReq already carries — rather than leaving the client polling PENDING forever, and it
    /// says the same thing every time it is asked.
    /// </summary>
    [Fact]
    public async Task A_poll_for_a_rejected_request_is_a_refusal()
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer7.lab.test");

        await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-rejected", Csr(key, "CN=printer7.lab.test")),
            "lab", "10.0.0.5");

        var request = Assert.Single(h.Db.CertificateRequests);
        request.Status = "Rejected";
        request.RejectionReason = "Not a device we enroll.";
        await h.Db.SaveChangesAsync();

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "20", "tx-rejected", null), "lab", "10.0.0.5"));
        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Empty(refused.Certs);

        var again = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "20", "tx-rejected", null), "lab", "10.0.0.5"));
        Assert.Equal("2", again.PkiStatus);
        Assert.Equal("2", again.FailInfo);
    }

    /// <summary>
    /// The seven days ran out with nobody having approved it. The transaction is over: the poll is
    /// badCertId, which tells the client to start a new enrollment, and the row is the sweep's.
    /// </summary>
    [Fact]
    public async Task A_poll_for_an_expired_pending_transaction_is_bad_cert_id()
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer8.lab.test");

        await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-expired", Csr(key, "CN=printer8.lab.test")),
            "lab", "10.0.0.5");

        var tx = Assert.Single(h.Db.ScepTransactions);
        Assert.True(tx.ExpiresAt > DateTime.UtcNow.AddDays(6), "a pending transaction is kept for an approver's timescale");
        tx.ExpiresAt = DateTime.UtcNow.AddMinutes(-1);
        await h.Db.SaveChangesAsync();

        var expired = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "20", "tx-expired", null), "lab", "10.0.0.5"));
        Assert.Equal("2", expired.PkiStatus);
        Assert.Equal("4", expired.FailInfo);
    }

    /// <summary>
    /// Gives the CA an elliptic-curve certificate, as a CA whose SCEP configuration was enabled
    /// before enabling SCEP on a non-RSA CA was refused.
    /// </summary>
    private static void MakeCaElliptic(Harness h)
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=Lab EC CA", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var row = h.Db.Certificates.Single(c => c.IsCA);
        row.Pem = cert.ExportCertificatePem();
        row.RawCertificate = cert.RawData;
        h.Db.SaveChanges();
    }

    /// <summary>
    /// SCEP on a CA whose key is not RSA cannot work: no client can envelope its request to the CA.
    /// A configuration enabled before that was refused still resolves, so PKIOperation refuses
    /// with the reason before reading the message, and the SCEP tab says why, rather than the
    /// request failing in decryption with nothing recorded.
    /// </summary>
    [Fact]
    public async Task A_pki_operation_at_a_non_rsa_ca_is_refused_with_the_reason_and_audited()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var message = Message(h.Ca, key, SelfSigned(key, "CN=printer9.lab.test"), "19", "tx-ec", Csr(key, "CN=printer9.lab.test"));
        MakeCaElliptic(h);

        var refusal = await Assert.ThrowsAsync<ProtocolIncompatibleException>(
            () => h.Service.PkiOperationAsync(message, "lab", "10.0.0.5"));

        Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, refusal.Advisory.Reason);
        Assert.Contains("ECDSA", refusal.Message);
        var entry = Assert.Single(h.Audit.Entries);
        Assert.Equal("PKIOperation", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(refusal.Message, entry.Error);
        Assert.Empty(h.Db.CertificateRequests);
        Assert.Empty(h.Db.ScepTransactions);
    }

    /// <summary>
    /// GetCACert, the first thing every SCEP client asks, is refused the same way, so the client is
    /// told why before it tries to build a request it cannot build.
    /// </summary>
    [Fact]
    public async Task Get_ca_cert_at_a_non_rsa_ca_is_refused_with_the_reason_and_audited()
    {
        var h = Build(requireApproval: false);
        MakeCaElliptic(h);

        var refusal = await Assert.ThrowsAsync<ProtocolIncompatibleException>(() => h.Service.GetCaCertAsync("lab", "10.0.0.5"));

        Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, refusal.Advisory.Reason);
        var entry = Assert.Single(h.Audit.Entries);
        Assert.Equal("GetCACert", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(refusal.Message, entry.Error);
    }

    /// <summary>
    /// GetCACert at a CA whose certificate is not stored is refused and audited. It used to answer
    /// with every trusted authority, every CA of the instance and every imported anchor.
    /// </summary>
    [Fact]
    public async Task Get_ca_cert_without_a_stored_ca_certificate_is_refused_not_answered_with_every_ca()
    {
        var h = Build(requireApproval: false);
        // The CA and its signing profile name a certificate that has no row.
        var unstored = Guid.NewGuid();
        h.Db.CertificateAuthorities.Single().CertificateId = unstored;
        h.Db.SigningProfiles.Single().IssuerId = unstored;
        h.Db.SaveChanges();

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.GetCaCertAsync("lab", "10.0.0.5"));

        Assert.Contains("no stored CA certificate", refusal.Message);
        var entry = Assert.Single(h.Audit.Entries);
        Assert.Equal("GetCACert", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(refusal.Message, entry.Error);
    }

    /// <summary>
    /// GetCACaps used to be answered without looking at the CA, so a CA whose key is not RSA still
    /// advertised POSTPKIOperation. It is refused as GetCACert is, and audited.
    /// </summary>
    [Fact]
    public async Task Get_ca_caps_at_a_non_rsa_ca_is_refused_with_the_reason_and_audited()
    {
        var h = Build(requireApproval: false);
        MakeCaElliptic(h);

        var refusal = await Assert.ThrowsAsync<ProtocolIncompatibleException>(() => h.Service.GetCaCapsAsync("lab", "10.0.0.5"));

        Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, refusal.Advisory.Reason);
        var entry = Assert.Single(h.Audit.Entries);
        Assert.Equal("GetCACaps", entry.Operation);
        Assert.False(entry.Success);
    }

    /// <summary>
    /// The usual state of a CA whose key is not RSA: SCEP is switched off on it, because enabling
    /// it is refused. The configuration does not resolve, and the client used to get the generic
    /// failure on GetCACert and a full capability list on GetCACaps. All three operations now give
    /// the reason. Nothing is audited: the protocol is off.
    /// </summary>
    [Fact]
    public async Task A_non_rsa_ca_with_scep_switched_off_still_gives_the_reason()
    {
        var h = Build(requireApproval: false);
        MakeCaElliptic(h);
        h.Db.CaProtocolConfigs.Single(c => c.Protocol == "SCEP").IsEnabled = false;
        h.Db.SaveChanges();

        foreach (var call in new Func<Task>[]
                 {
                     () => h.Service.GetCaCapsAsync("lab", "10.0.0.5"),
                     () => h.Service.GetCaCertAsync("lab", "10.0.0.5"),
                     () => h.Service.PkiOperationAsync([0x30, 0x00], "lab", "10.0.0.5"),
                 })
        {
            var refusal = await Assert.ThrowsAsync<ProtocolIncompatibleException>(call);
            Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, refusal.Advisory.Reason);
        }
        Assert.Empty(h.Audit.Entries);
    }

    /// <summary>
    /// An RSA CA lists its capabilities. With SCEP switched off on it, or under a label that names
    /// no CA, there is nothing to list: the answer is the same refusal GetCACert gives.
    /// </summary>
    [Fact]
    public async Task Get_ca_caps_is_answered_only_for_a_ca_scep_is_on_for()
    {
        var h = Build(requireApproval: false);

        var caps = await h.Service.GetCaCapsAsync("lab", "10.0.0.5");
        Assert.Contains("POSTPKIOperation", caps);
        Assert.Contains("SHA-256", caps);

        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.GetCaCapsAsync("no-such-ca", "10.0.0.5"));
        h.Db.CaProtocolConfigs.Single(c => c.Protocol == "SCEP").IsEnabled = false;
        h.Db.SaveChanges();
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.GetCaCapsAsync("lab", "10.0.0.5"));
        Assert.Empty(h.Audit.Entries);
    }

    // ---- RenewalReq (messageType 17) ------------------------------------------------------------

    /// <summary>
    /// A certificate <paramref name="ca"/> issued over <paramref name="key"/> with the given window,
    /// on record (with <paramref name="issuerCertificateId"/> as its issuer) or not.
    /// </summary>
    private static (X509Certificate Certificate, CertificateEntity Row) Issued(
        Harness h, TestCaMaterial ca, AsymmetricCipherKeyPair key, string serial, string subject,
        DateTime notBefore, DateTime notAfter, bool isCa = false, Guid? issuerCertificateId = null, bool onRecord = true)
    {
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(new BigInteger(serial, 16));
        gen.SetIssuerDN(new X509Name(ca.SubjectDn));
        gen.SetSubjectDN(new X509Name(subject));
        gen.SetNotBefore(notBefore);
        gen.SetNotAfter(notAfter);
        gen.SetPublicKey(key.Public);
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(isCa));
        var certificate = gen.Generate(new Asn1SignatureFactory("SHA256WITHRSA", ca.KeyPair.Private, new SecureRandom()));
        var row = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
            SubjectDN = subject,
            Issuer = ca.SubjectDn,
            IsCA = isCa,
            IssuerCertificateId = issuerCertificateId ?? h.Db.CertificateAuthorities.Single(c => c.Label == "lab").CertificateId,
            NotBefore = certificate.NotBefore,
            NotAfter = certificate.NotAfter,
            CertProfileId = ScepProfileId(h),
        };
        if (onRecord)
        {
            h.Db.Certificates.Add(row);
            h.Db.SaveChanges();
        }
        return (certificate, row);
    }

    private static byte[] Csr(AsymmetricCipherKeyPair key, string subject, params string[] dnsNames)
    {
        if (dnsNames.Length == 0)
            return Csr(key, subject);
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.SubjectAlternativeName, false,
            new GeneralNames(dnsNames.Select(n => new GeneralName(GeneralName.DnsName, n)).ToArray()));
        var attributes = new DerSet(new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions.Generate())));
        return new Pkcs10CertificationRequest("SHA256WITHRSA", new X509Name(subject), key.Public, attributes, key.Private).GetDerEncoded();
    }

    /// <summary>GetCACaps lists <c>Renewal</c> again: a RenewalReq is taken.</summary>
    [Fact]
    public async Task Get_ca_caps_offers_renewal()
    {
        var h = Build(requireApproval: false);

        var caps = (await h.Service.GetCaCapsAsync("lab", "10.0.0.5")).Split('\n');

        Assert.Contains("Renewal", caps);
        Assert.Contains("SCEPStandard", caps);
    }

    /// <summary>
    /// A RenewalReq signed with a certificate this CA issued is issued as a PKCSReq is, linked to
    /// the certificate it renews and recorded as a RenewalReq, over the old key or a new one.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_renewal_req_signed_by_a_certificate_this_ca_issued_is_issued(bool newKey)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer7.lab.test";
        var (signer, row) = IssuedSigner(h, key, "7A1B2C3D", subject);
        var requested = newKey ? Rsa() : key;

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-renewal", Csr(requested, subject)), "lab", "10.0.0.5");
        var renewed = Read(response, key);

        Assert.Equal("0", renewed.PkiStatus);
        Assert.Null(renewed.FailInfo);
        Assert.Contains(renewed.Certs, c => c.SubjectDN.ToString() == subject);
        // Encrypted to the certificate the renewal was signed with, not to the new request's key.
        var recipient = Open(EnvelopeOf(response), key).Recipient;
        Assert.Equal(signer.SerialNumber, recipient.RecipientID.SerialNumber);
        Assert.True(signer.IssuerDN.Equivalent(recipient.RecipientID.Issuer));
        Assert.Equal(row.CertificateId, Assert.Single(h.Db.CertificateRequests).RenewalOfCertificateId);
        Assert.Contains(h.Audit.Entries, e => e.Operation == "RenewalReq" && e.Success);
    }

    /// <summary>
    /// What a RenewalReq is refused for, and the failInfo: a signer this CA did not issue (self-signed,
    /// another CA's) is badCertId; a signer outside its validity fails the CMS signature check, as
    /// for every message (badMessageCheck); every other refusal is badRequest. Nothing is requested.
    /// </summary>
    [Theory]
    [InlineData("self-signed", "4")]
    [InlineData("another-ca", "4")]
    [InlineData("expired", "1")]
    [InlineData("not-yet-valid", "1")]
    [InlineData("revoked", "2")]
    [InlineData("not-on-record", "2")]
    [InlineData("other-subject", "2")]
    [InlineData("unheld-name", "2")]
    [InlineData("ca-certificate", "2")]
    public async Task A_renewal_req_is_refused(string why, string failInfo)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer8.lab.test";
        var now = DateTime.UtcNow;
        X509Certificate signer;
        var csr = Csr(key, subject);
        switch (why)
        {
            case "self-signed":
                signer = SelfSigned(key, subject);
                break;
            case "another-ca":
                var other = TestCaMaterial.CreateCa("CN=Other CA, O=ModularCA", 2);
                var otherCaCert = new CertificateEntity
                {
                    CertificateId = Guid.NewGuid(), SerialNumber = "02", SubjectDN = other.SubjectDn, Issuer = other.SubjectDn, IsCA = true,
                    Pem = CertificateUtil.ConvertDerToPem(other.Certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = other.Certificate.GetEncoded(),
                    NotBefore = other.Certificate.NotBefore, NotAfter = other.Certificate.NotAfter,
                };
                h.Db.Certificates.Add(otherCaCert);
                h.Db.CertificateAuthorities.Add(new CertificateAuthorityEntity
                {
                    Id = Guid.NewGuid(), Name = "other", Label = "other", IsEnabled = true, CertificateId = otherCaCert.CertificateId, SpaceId = Guid.NewGuid(),
                });
                h.Db.SaveChanges();
                signer = Issued(h, other, key, "3C01", subject, now.AddDays(-1), now.AddDays(30), issuerCertificateId: otherCaCert.CertificateId).Certificate;
                break;
            case "expired":
                signer = Issued(h, h.Ca, key, "3C02", subject, now.AddDays(-30), now.AddDays(-1)).Certificate;
                break;
            case "not-yet-valid":
                signer = Issued(h, h.Ca, key, "3C03", subject, now.AddDays(1), now.AddDays(30)).Certificate;
                break;
            case "revoked":
                var (revoked, row) = IssuedSigner(h, key, "3C04", subject);
                row.Revoked = true;
                row.RevocationReason = "Superseded";
                row.RevocationDate = now;
                h.Db.SaveChanges();
                signer = revoked;
                break;
            case "not-on-record":
                signer = Issued(h, h.Ca, key, "3C05", subject, now.AddDays(-1), now.AddDays(30), onRecord: false).Certificate;
                break;
            case "other-subject":
                signer = IssuedSigner(h, key, "3C06", "CN=someone-else.lab.test").Certificate;
                break;
            case "unheld-name":
                signer = IssuedSigner(h, key, "3C07", subject).Certificate;
                csr = Csr(key, subject, "vpn.lab.test");
                break;
            default:
                signer = Issued(h, h.Ca, key, "3C08", subject, now.AddDays(-1), now.AddDays(30), isCa: true).Certificate;
                break;
        }

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", $"tx-refused-{why}", csr), "lab", "10.0.0.5"));

        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal(failInfo, refused.FailInfo);
        Assert.Empty(refused.Certs);
        Assert.Empty(h.Db.CertificateRequests);
        Assert.Contains(h.Audit.Entries, e => e.Operation == (failInfo == "1" ? "PKIOperation" : "RenewalReq") && !e.Success);
    }

    /// <summary>
    /// The checks a renewal gets are the PKCSReq's too: a PKCSReq signed with a revoked certificate,
    /// or with a CA certificate this CA issued, is refused rather than renewed; one whose signer
    /// this CA did not issue is a first enrollment, as before, and renews nothing.
    /// </summary>
    [Fact]
    public async Task A_pkcs_req_signed_by_an_existing_certificate_gets_the_same_checks()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var now = DateTime.UtcNow;
        var caSigner = Issued(h, h.Ca, key, "3D01", "CN=sub.lab.test", now.AddDays(-1), now.AddDays(30), isCa: true).Certificate;

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, caSigner, "19", "tx-ca-signer", Csr(key, "CN=sub.lab.test")), "lab", "10.0.0.5"));
        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Empty(h.Db.CertificateRequests);

        var otherCa = TestCaMaterial.CreateCa("CN=Elsewhere CA, O=ModularCA", 3);
        var foreign = Issued(h, otherCa, key, "3D02", "CN=device.lab.test", now.AddDays(-1), now.AddDays(30), onRecord: false).Certificate;
        var initial = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, foreign, "19", "tx-foreign-pkcsreq", Csr(key, "CN=device.lab.test")), "lab", "10.0.0.5"));
        Assert.Equal("0", initial.PkiStatus);
        Assert.Null(Assert.Single(h.Db.CertificateRequests).RenewalOfCertificateId);
    }

    /// <summary>
    /// An expired signer whose message claims a signingTime inside its validity gets past the CMS
    /// signature check, which judges the certificate at that time; the RenewalReq is refused all
    /// the same, by the renewal's own check of the signer's validity now.
    /// </summary>
    [Fact]
    public async Task A_renewal_req_from_an_expired_signer_with_a_forged_signing_time_is_refused()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer10.lab.test";
        var now = DateTime.UtcNow;
        var expired = Issued(h, h.Ca, key, "3F01", subject, now.AddDays(-30), now.AddDays(-1)).Certificate;

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, expired, "17", "tx-forged-time", Csr(key, subject), signingTime: now.AddDays(-10)), "lab", "10.0.0.5"));

        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Empty(h.Db.CertificateRequests);
        Assert.Contains(h.Audit.Entries, e => e.Operation == "RenewalReq" && e.Error!.Contains("expired"));
    }

    /// <summary>
    /// A CA's service certificate is no renewal credential, a replaced one included, and neither is
    /// the console's Web TLS certificate: both are issued from a request flagged as the system's own.
    /// </summary>
    [Theory]
    [InlineData("17")]
    [InlineData("19")]
    public async Task A_renewal_signed_with_a_service_certificate_is_refused(string messageType)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=Lab SCEP CA OCSP Responder";
        var (signer, row) = IssuedSigner(h, key, "3F02", subject);
        h.Db.CertificateRequests.Add(new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = subject, Status = "Issued", IsInfrastructureCert = true,
            IssuedCertificateId = row.CertificateId, CertProfileId = row.CertProfileId,
            SigningProfileId = h.Db.SigningProfiles.Single().Id, CSR = string.Empty,
        });
        h.Db.SaveChanges();
        var before = h.Db.CertificateRequests.Count();

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, messageType, $"tx-service-{messageType}", Csr(key, subject)), "lab", "10.0.0.5"));

        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Equal(before, h.Db.CertificateRequests.Count());
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error!.Contains("service certificate"));
    }

    /// <summary>
    /// A certificate issued under another profile of this CA (an ACME server certificate, say) is no
    /// SCEP credential: nor is one issued before the SCEP configuration's profile was changed.
    /// </summary>
    [Theory]
    [InlineData("17")]
    [InlineData("19")]
    public async Task A_renewal_signed_with_a_certificate_of_another_profile_is_refused(string messageType)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=www.lab.test";
        var (signer, row) = IssuedSigner(h, key, "3F03", subject);
        var other = new CertProfileEntity { Id = Guid.NewGuid(), Name = "ACME server", ValidityPeriodMax = "P90D" };
        h.Db.CertProfiles.Add(other);
        h.Db.Certificates.Single(c => c.CertificateId == row.CertificateId).CertProfileId = other.Id;
        h.Db.SaveChanges();

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, messageType, $"tx-cross-{messageType}", Csr(key, subject)), "lab", "10.0.0.5"));

        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);
        Assert.Empty(h.Db.CertificateRequests);
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error!.Contains("certificate profile"));
    }

    /// <summary>
    /// A RenewalReq issues, so a CA that is disabled, or in a disabled space, refuses it as it
    /// refuses a PKCSReq: badRequest, nothing issued, and the certificate can be renewed later.
    /// </summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("space-disabled")]
    public async Task A_ca_out_of_service_refuses_a_renewal_req(string state)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer12.lab.test";
        var (signer, _) = IssuedSigner(h, key, "3F05", subject);

        await TakeOutOfServiceAsync(h, state);

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-renew-out", Csr(Rsa(), subject)), "lab", "10.0.0.5"));
        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo); // badRequest
        Assert.Empty(h.Db.CertificateRequests);
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error != null && e.Error.Contains("not issuing"));
    }

    /// <summary>A certificate is renewed once: a second renewal of it is refused, visibly, whoever holds its key.</summary>
    [Fact]
    public async Task A_second_renewal_of_the_same_certificate_is_refused()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer11.lab.test";
        var (signer, _) = IssuedSigner(h, key, "3F04", subject);

        var first = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-renew-once", Csr(Rsa(), subject)), "lab", "10.0.0.5"));
        Assert.Equal("0", first.PkiStatus);

        var second = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-renew-twice", Csr(Rsa(), subject)), "lab", "10.0.0.5"));
        Assert.Equal("2", second.PkiStatus);
        Assert.Equal("2", second.FailInfo);
        Assert.Single(h.Db.CertificateRequests);
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error!.Contains("already been renewed"));
    }

    /// <summary>
    /// A reissue of the certificate under new names that an operator stored for approval, waiting
    /// or approved but not issued, does not stop the device renewing it: it counts only once issued.
    /// </summary>
    [Theory]
    [InlineData("PendingApproval")]
    [InlineData("Approved")]
    public async Task A_reissue_under_new_names_not_yet_issued_does_not_block_a_renewal(string status)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer13.lab.test";
        var (signer, row) = IssuedSigner(h, key, "3F06", subject);
        h.Db.CertificateRequests.Add(new CertRequestEntity
        {
            Subject = "CN=renamed.lab.test", CSR = "held", Status = status, SubmittedAt = DateTime.UtcNow,
            RenewalOfCertificateId = row.CertificateId, SupersedesCertificateId = row.CertificateId,
        });
        h.Db.SaveChanges();

        var renewed = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", $"tx-held-{status}", Csr(Rsa(), subject)), "lab", "10.0.0.5"));

        Assert.Equal("0", renewed.PkiStatus);
    }

    /// <summary>
    /// A signer issued under a key the CA has since re-keyed away from, and keeps in service for what
    /// it issued, renews: it is issued directly by a retained generation of this CA.
    /// </summary>
    [Fact]
    public async Task A_renewal_signed_by_a_certificate_of_a_retained_generation_is_issued()
    {
        var h = Build(requireApproval: false);
        var oldCa = TestCaMaterial.CreateCa("CN=Lab SCEP CA, O=ModularCA", 9);
        var oldHead = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "09", SubjectDN = oldCa.SubjectDn, Issuer = oldCa.SubjectDn, IsCA = true,
            Pem = CertificateUtil.ConvertDerToPem(oldCa.Certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = oldCa.Certificate.GetEncoded(),
            NotBefore = oldCa.Certificate.NotBefore, NotAfter = oldCa.Certificate.NotAfter,
        };
        h.Db.Certificates.Add(oldHead);
        h.Db.CaKeyGenerations.Add(new CaKeyGenerationEntity
        {
            CertificateAuthorityId = h.Db.CertificateAuthorities.Single().Id, Generation = 1, KeyId = "old-key", KeyAlgorithm = "RSA 2048",
            State = CaKeyGenerationEntity.StateRevocationOnly, HeadCertificateId = oldHead.CertificateId,
        });
        h.Db.SaveChanges();
        var key = Rsa();
        const string subject = "CN=printer12.lab.test";
        var now = DateTime.UtcNow;
        var (signer, row) = Issued(h, oldCa, key, "3F05", subject, now.AddDays(-1), now.AddDays(30), issuerCertificateId: oldHead.CertificateId);

        var renewed = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-retained", Csr(key, subject)), "lab", "10.0.0.5"));

        Assert.Equal("0", renewed.PkiStatus);
        Assert.Equal(row.CertificateId, Assert.Single(h.Db.CertificateRequests).RenewalOfCertificateId);
    }

    /// <summary>
    /// A renewal pending with an approver when the certificate it renews is revoked is not handed
    /// out: the poll is refused before and after an approver acts.
    /// </summary>
    [Fact]
    public async Task A_renewal_pending_when_its_certificate_is_revoked_is_not_collected()
    {
        var h = Build(requireApproval: true);
        var key = Rsa();
        const string subject = "CN=printer13.lab.test";
        var (signer, row) = IssuedSigner(h, key, "3F06", subject);
        var pending = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-revoked-pending", Csr(Rsa(), subject)), "lab", "10.0.0.5"));
        Assert.Equal("3", pending.PkiStatus);

        var stored = h.Db.Certificates.Single(c => c.CertificateId == row.CertificateId);
        stored.Revoked = true;
        stored.RevocationReason = "KeyCompromise";
        stored.RevocationDate = DateTime.UtcNow;
        h.Db.SaveChanges();

        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "20", "tx-revoked-pending", null), "lab", "10.0.0.5"));
        Assert.Equal("2", refused.PkiStatus);
        Assert.Equal("2", refused.FailInfo);

        await h.ApproveAndIssueAsync();
        var stillRefused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "20", "tx-revoked-pending", null), "lab", "10.0.0.5"));
        Assert.Equal("2", stillRefused.PkiStatus);
        Assert.Empty(stillRefused.Certs);
    }

    /// <summary>The signer must be issued by this CA's key itself, not by a CA under it.</summary>
    [Fact]
    public void A_certificate_issued_by_a_subordinate_is_not_issued_directly_by_the_ca()
    {
        var root = TestCaMaterial.CreateCa("CN=Root, O=ModularCA");
        var subKeys = Rsa();
        var sub = root.Issue(BigInteger.ValueOf(2), "CN=Sub, O=ModularCA", subKeys.Public, isCa: true);
        var leafKeys = Rsa();
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(3));
        gen.SetIssuerDN(sub.SubjectDN);
        gen.SetSubjectDN(new X509Name("CN=leaf"));
        gen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetPublicKey(leafKeys.Public);
        var leaf = gen.Generate(new Asn1SignatureFactory("SHA256WITHRSA", subKeys.Private, new SecureRandom()));

        Assert.False(ScepService.SignedDirectlyBy(leaf, root.Certificate));
        Assert.True(ScepService.SignedDirectlyBy(leaf, sub));
    }

    /// <summary>Subjects are compared as parsed names: a comma inside a value is not a separator.</summary>
    [Fact]
    public void A_comma_inside_the_signers_common_name_does_not_match_a_csr_with_another_component()
    {
        var key = Rsa();
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(4));
        gen.SetIssuerDN(new X509Name("CN=ca"));
        gen.SetSubjectDN(new X509Name(new List<DerObjectIdentifier> { X509Name.CN }, new List<string> { "x,OU=Admins" }));
        gen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetPublicKey(key.Public);
        var signer = gen.Generate(new Asn1SignatureFactory("SHA256WITHRSA", key.Private, new SecureRandom()));
        var csr = new Pkcs10CertificationRequest("SHA256WITHRSA",
            new X509Name(new List<DerObjectIdentifier> { X509Name.CN, X509Name.OU }, new List<string> { "x,", "Admins" }),
            key.Public, null, key.Private).GetDerEncoded();

        Assert.False(ScepService.SameSubject(signer, csr));
        Assert.True(ScepService.SameSubject(signer, new Pkcs10CertificationRequest("SHA256WITHRSA", signer.SubjectDN, key.Public, null, key.Private).GetDerEncoded()));
    }

    /// <summary>
    /// A renewal that needs an approver is answered PENDING with nothing encapsulated. The client
    /// polls with the same transactionID, signing with the certificate it renews (whose key is not
    /// the new request's): PENDING again, then the certificate once it is issued.
    /// </summary>
    [Fact]
    public async Task A_cert_poll_after_a_pending_renewal_req_collects_the_certificate()
    {
        var h = Build(requireApproval: true);
        var oldKey = Rsa();
        const string subject = "CN=printer9.lab.test";
        var (signer, row) = IssuedSigner(h, oldKey, "3E01", subject);

        var pending = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, oldKey, signer, "17", "tx-renewal-poll", Csr(Rsa(), subject)), "lab", "10.0.0.5"));
        Assert.Equal("3", pending.PkiStatus);
        Assert.Empty(pending.Certs);
        Assert.Contains(h.Audit.Entries, e => e.Operation == "RenewalReqPending");
        Assert.Equal(row.CertificateId, Assert.Single(h.Db.CertificateRequests).RenewalOfCertificateId);

        var stillPending = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, oldKey, signer, "20", "tx-renewal-poll", null), "lab", "10.0.0.5"));
        Assert.Equal("3", stillPending.PkiStatus);

        // Someone else's key is not the request's nor the renewed certificate's.
        var stranger = Rsa();
        var refused = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, stranger, SelfSigned(stranger, subject), "20", "tx-renewal-poll", null), "lab", "10.0.0.5"));
        Assert.Equal("4", refused.FailInfo);

        await h.ApproveAndIssueAsync();
        var collected = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, oldKey, signer, "20", "tx-renewal-poll", null), "lab", "10.0.0.5"), oldKey);
        Assert.Equal("0", collected.PkiStatus);
        Assert.Contains(collected.Certs, c => c.SubjectDN.ToString() == subject);
    }

    /// <summary>An RSA CA is answered as before, and nothing is audited for GetCACert.</summary>
    [Fact]
    public async Task Get_ca_cert_at_an_rsa_ca_is_answered()
    {
        var h = Build(requireApproval: false);

        var (data, isPkcs7) = await h.Service.GetCaCertAsync("lab", "10.0.0.5");

        Assert.False(isPkcs7);
        Assert.Equal(h.Ca.Certificate.GetEncoded(), data);
        Assert.Empty(h.Audit.Entries);
    }

    /// <summary>
    /// A PKIOperation the responder cannot read or authenticate is answered with its failInfo and
    /// now leaves an unsuccessful PKIOperation row on the SCEP tab; it was recorded nowhere.
    /// </summary>
    [Fact]
    public async Task A_message_that_is_not_cms_is_answered_bad_message_check_and_audited()
    {
        var h = Build(requireApproval: false);

        var (status, failInfo, _) = Read(await h.Service.PkiOperationAsync([0x30, 0x03, 0x02, 0x01, 0x00], "lab", "10.0.0.5"));

        Assert.Equal("2", status);
        Assert.Equal("1", failInfo);
        var entry = Assert.Single(h.Audit.Entries);
        Assert.Equal("PKIOperation", entry.Operation);
        Assert.False(entry.Success);
        Assert.Contains("not a CMS SignedData", entry.Error);
    }

    [Fact]
    public async Task A_message_whose_signature_does_not_verify_is_answered_bad_message_check_and_audited()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        // Signed with one key, carrying the certificate of another.
        var message = Message(h.Ca, key, SelfSigned(Rsa(), "CN=printer8.lab.test"), "19", "tx-badsig", Csr(key, "CN=printer8.lab.test"));

        var (status, failInfo, _) = Read(await h.Service.PkiOperationAsync(message, "lab", "10.0.0.5"));

        Assert.Equal("2", status);
        Assert.Equal("1", failInfo);
        Assert.Contains("CMS signature", Assert.Single(h.Audit.Entries).Error);
        Assert.Empty(h.Db.CertificateRequests);
    }

    [Fact]
    public async Task A_request_enveloped_to_another_key_is_answered_bad_request_and_audited()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var elsewhere = TestCaMaterial.CreateCa("CN=Some Other CA, O=Elsewhere");
        var message = Message(elsewhere, key, SelfSigned(key, "CN=printer7.lab.test"), "19", "tx-envelope", Csr(key, "CN=printer7.lab.test"));

        var (status, failInfo, _) = Read(await h.Service.PkiOperationAsync(message, "lab", "10.0.0.5"));

        Assert.Equal("2", status);
        Assert.Equal("2", failInfo);
        var entry = Assert.Single(h.Audit.Entries);
        Assert.Equal("PKIOperation", entry.Operation);
        Assert.Contains("envelope could not be opened", entry.Error);
    }

    /// <summary>
    /// A configuration fault the shared middle reports (here the certificate profile the SCEP
    /// configuration names is gone) is answered badRequest under the request's transactionID and
    /// leaves exactly one SCEP row. It left none: the row was skipped as already written.
    /// </summary>
    [Fact]
    public async Task A_configuration_fault_is_answered_bad_request_and_audited_once()
    {
        var h = Build(requireApproval: false);
        h.Db.CaProtocolConfigs.Single().CertProfileId = Guid.NewGuid();
        await h.Db.SaveChangesAsync();
        var key = Rsa();

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, SelfSigned(key, "CN=printer10.lab.test"), "19", "tx-noprofile", Csr(key, "CN=printer10.lab.test")),
            "lab", "10.0.0.5");

        var (status, failInfo, certs) = Read(response);
        Assert.Equal("2", status);
        Assert.Equal("2", failInfo);
        Assert.Empty(certs);
        var signer = new CmsSignedData(response).GetSignerInfos().GetSigners().Cast<SignerInformation>().Single();
        Assert.Equal("tx-noprofile", ((DerPrintableString)signer.SignedAttributes[IdTransactionId].AttrValues[0]).GetString());
        var entry = Assert.Single(h.Audit.Entries);
        Assert.Equal("PKCSReq", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal("Configured SCEP certificate profile not found.", entry.Error);
        Assert.Empty(h.Db.CertificateRequests);
    }

    /// <summary>
    /// A client that derives its transaction id from its key sends the same id when it renews
    /// with that key. Once the first exchange's row has passed its lifetime, the id is free again,
    /// whether or not the scheduled sweep has removed the row yet.
    /// </summary>
    [Fact]
    public async Task A_transaction_id_is_free_again_once_its_row_has_lapsed()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer9.lab.test";
        var (signer, _) = IssuedSigner(h, key, "0A09", subject);
        var lapsed = TransactionRow(h, "tx-same-key", issued: Guid.NewGuid(), expiresIn: TimeSpan.FromMinutes(-1));

        var renewed = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-same-key", Csr(key, subject)), "lab", "10.0.0.5"));
        Assert.True(renewed.PkiStatus == "0", string.Join("; ", h.Audit.Entries.Where(e => !e.Success).Select(e => e.Error)));
        var kept = Assert.Single(h.Db.ScepTransactions);
        Assert.NotEqual(lapsed, kept.Id);
        Assert.True(kept.ExpiresAt > DateTime.UtcNow);
    }

    /// <summary>
    /// The same client renewing inside the first exchange's lifetime: the row with its id is the
    /// finished exchange that issued the certificate the renewal is signed with, and gives way.
    /// The row of an exchange that issued some other certificate stays, and on a database that
    /// enforces the unique index the request is then refused as a replay.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_renewal_may_reuse_the_transaction_id_of_the_exchange_that_issued_its_signer(bool issuedTheSigner)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer10.lab.test";
        var (signer, row) = IssuedSigner(h, key, "0A10", subject);
        var earlier = TransactionRow(h, "tx-own", issued: issuedTheSigner ? row.CertificateId : Guid.NewGuid(), expiresIn: TimeSpan.FromMinutes(9));

        var answer = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-own", Csr(key, subject)), "lab", "10.0.0.5"));

        if (issuedTheSigner)
            Assert.True(answer.PkiStatus == "0", string.Join("; ", h.Audit.Entries.Where(e => !e.Success).Select(e => e.Error)));
        Assert.Equal(issuedTheSigner, h.Db.ScepTransactions.All(t => t.Id != earlier));
        Assert.Equal(issuedTheSigner ? 1 : 2, h.Db.ScepTransactions.Count());
    }

    /// <summary>Plants a finished SCEP exchange with <paramref name="transactionId"/> at the harness CA.</summary>
    private static Guid TransactionRow(Harness h, string transactionId, Guid issued, TimeSpan expiresIn)
    {
        var tx = new ModularCA.Shared.Entities.ScepTransactionEntity
        {
            CaId = h.Db.CertificateAuthorities.Single().Id,
            TransactionId = transactionId,
            Subject = "CN=earlier.lab.test",
            RequesterPublicKeyHash = new string('0', 64),
            Status = "Issued",
            IssuedCertificateId = issued,
            ExpiresAt = DateTime.UtcNow.Add(expiresIn),
        };
        h.Db.ScepTransactions.Add(tx);
        h.Db.SaveChanges();
        return tx.Id;
    }

    // The replay refusal is not tested here. It is the unique index on
    // (CaId, TransactionId) that detects a replayed PKCSReq, and EF Core's in-memory provider
    // does not enforce unique indexes, so a second identical request is simply inserted and
    // nothing is refused. Covering it needs the MySQL integration project.

    // ── Ed25519 and Ed448 ───────────────────────────────────────────────────────────────────

    /// <summary>Replaces the harness CA's certificate with a self-signed one over a key of <paramref name="algorithm"/>.</summary>
    private static void MakeCaKey(Harness h, string algorithm)
    {
        var material = TestCaMaterial.CreateCa($"CN=Lab {algorithm} CA", KeyAlgorithmPolicy.GenerateKeyPair(algorithm, ""));
        var row = h.Db.Certificates.Single(c => c.IsCA);
        row.Pem = CertificateUtil.ConvertDerToPem(material.Certificate.GetEncoded(), "CERTIFICATE");
        row.RawCertificate = material.Certificate.GetEncoded();
        h.Db.SaveChanges();
    }

    /// <summary>
    /// SCEP at a CA whose key is Ed25519 or Ed448 is refused before the message is read, with
    /// the reason and the CA's algorithm by name: an EdDSA key signs and cannot be the recipient
    /// of the RSA key transport a SCEP client envelopes its request with.
    /// </summary>
    [Theory]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    public async Task Every_scep_operation_at_an_eddsa_ca_is_refused_with_the_reason(string curve)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var message = Message(h.Ca, key, SelfSigned(key, "CN=printer11.lab.test"), "19", "tx-ed", Csr(key, "CN=printer11.lab.test"));
        MakeCaKey(h, curve);

        Assert.Equal(curve, ProtocolCompatibility.KeyAlgorithmOf(h.Db.Certificates.Single(c => c.IsCA)));
        Assert.NotNull(ProtocolCompatibility.RefusalForEnabling("SCEP", curve));
        foreach (var operation in new Func<Task>[]
                 {
                     () => h.Service.PkiOperationAsync(message, "lab", "10.0.0.5"),
                     () => h.Service.GetCaCertAsync("lab", "10.0.0.5"),
                     () => h.Service.GetCaCapsAsync("lab", "10.0.0.5"),
                 })
        {
            var refusal = await Assert.ThrowsAsync<ProtocolIncompatibleException>(operation);
            Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, refusal.Advisory.Reason);
            Assert.Contains($"its key is {curve}", refusal.Message);
        }
        Assert.Empty(h.Db.CertificateRequests);
        Assert.Empty(h.Db.ScepTransactions);
    }

    // ── The encrypted answer (RFC 8894 §3.3.2) ──────────────────────────────────────────────

    /// <summary>
    /// A fresh key of the kind a test names: RSA-2048 or RSA-1024, P-256, P-384 or P-521, another
    /// named curve by its BouncyCastle name (secp256k1, brainpoolP256r1, secp224r1, sect283k1),
    /// Ed25519 or ML-DSA-65.
    /// </summary>
    private static AsymmetricCipherKeyPair KeyOf(string kind) => kind switch
    {
        "RSA-2048" => Rsa(),
        "RSA-1024" => RsaOf(1024),
        "P-256" or "P-384" or "P-521" => Ec(kind),
        "Ed25519" => KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", ""),
        "ML-DSA-65" => KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", ""),
        _ when Org.BouncyCastle.Asn1.X9.ECNamedCurveTable.GetOid(kind) is { } curve => NamedCurve(curve),
        _ => throw new NotSupportedException(kind),
    };

    /// <summary>An RSA key of <paramref name="bits"/> bits.</summary>
    private static AsymmetricCipherKeyPair RsaOf(int bits)
    {
        var gen = new RsaKeyPairGenerator();
        gen.Init(new KeyGenerationParameters(new SecureRandom(), bits));
        return gen.GenerateKeyPair();
    }

    /// <summary>A key on a named curve, its parameters the curve's identifier.</summary>
    private static AsymmetricCipherKeyPair NamedCurve(DerObjectIdentifier curve)
    {
        var gen = new Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator();
        gen.Init(new Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters(curve, new SecureRandom()));
        return gen.GenerateKeyPair();
    }

    /// <summary>
    /// A PKCSReq is answered SUCCESS with the certificates in an EnvelopedData encrypted to the
    /// self-signed certificate it was signed with: by RSA key transport for an RSA key and by
    /// ephemeral-static ECDH for an elliptic-curve key, the curve's own SHA-2 KDF and AES key wrap.
    /// The client opens it with its private key and finds a certs-only PKCS#7 holding the
    /// certificate issued and the CA.
    /// </summary>
    [Theory]
    [InlineData("RSA-2048", "1.2.840.113549.1.1.1")]
    [InlineData("P-256", "1.3.132.1.11.1")]
    [InlineData("P-384", "1.3.132.1.11.2")]
    [InlineData("P-521", "1.3.132.1.11.3")]
    public async Task A_pkcs_req_is_answered_encrypted_to_the_key_that_signed_it(string kind, string keyEncryptionOid)
    {
        var h = Build(requireApproval: false);
        var key = KeyOf(kind);
        var subject = $"CN=device-{kind.ToLowerInvariant()}.lab.test";
        var signerCert = SelfSigned(key, subject);

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", $"tx-enc-{kind}", Csr(key, subject)), "lab", "10.0.0.5");

        var (status, failInfo, _) = Read(response);
        Assert.True(status == "0", $"pkiStatus {status}, failInfo {failInfo}: {string.Join(" | ", h.Audit.Entries.Select(e => e.Error))}");
        var (envelope, recipient, certs) = Open(EnvelopeOf(response), key);
        Assert.Equal(kind == "RSA-2048" ? typeof(KeyTransRecipientInformation) : typeof(KeyAgreeRecipientInformation), recipient.GetType());
        Assert.Equal(keyEncryptionOid, recipient.KeyEncryptionAlgOid);
        Assert.Equal(signerCert.SerialNumber, recipient.RecipientID.SerialNumber);
        Assert.True(signerCert.IssuerDN.Equivalent(recipient.RecipientID.Issuer));
        Assert.Equal(CmsEnvelopedGenerator.Aes256Cbc, envelope.EncryptionAlgOid);
        Assert.Contains(certs, c => c.SubjectDN.ToString() == subject);
        Assert.Contains(certs, c => c.Equals(h.Ca.Certificate));
        AssertDer(EnvelopeOf(response));
        // The requester's certificate is its only recipient, and another key of the same kind does not open it.
        Assert.ThrowsAny<Exception>(() => Open(EnvelopeOf(response), KeyOf(kind)));
    }

    /// <summary>
    /// The content encryption follows the request: the AES-CBC key size the client used for its own
    /// envelope, and AES-128-CBC (what GetCACaps' <c>AES</c> names) when it used triple DES. An
    /// answer is never encrypted with DES or triple DES.
    /// </summary>
    [Theory]
    [InlineData("2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.2")] // AES-128-CBC
    [InlineData("2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.22")] // AES-192-CBC
    [InlineData("2.16.840.1.101.3.4.1.42", "2.16.840.1.101.3.4.1.42")] // AES-256-CBC
    [InlineData("1.2.840.113549.3.7", "2.16.840.1.101.3.4.1.2")] // DES-EDE3-CBC is answered with AES-128-CBC
    public async Task The_answer_is_encrypted_with_aes_whatever_the_request_used(string requestCipher, string expected)
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        var signerCert = SelfSigned(key, "CN=printer20.lab.test");

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", $"tx-cipher-{requestCipher}", Csr(key, "CN=printer20.lab.test"), requestCipher: requestCipher),
            "lab", "10.0.0.5");

        Assert.Equal("0", Read(response).PkiStatus);
        Assert.Equal(expected, Open(EnvelopeOf(response), key).Envelope.EncryptionAlgOid);
    }

    /// <summary>
    /// A request an approver held is collected by a poll signed with the same key, and that answer
    /// is encrypted to the poll's signer as well, for an RSA and an elliptic-curve key alike. A poll
    /// carries no request envelope, so its content encryption is AES-128-CBC.
    /// </summary>
    [Theory]
    [InlineData("RSA-2048")]
    [InlineData("P-256")]
    public async Task A_cert_poll_is_answered_encrypted_to_the_key_that_signed_it(string kind)
    {
        var h = Build(requireApproval: true);
        var key = KeyOf(kind);
        var subject = $"CN=poller-{kind.ToLowerInvariant()}.lab.test";
        var signerCert = SelfSigned(key, subject);
        Assert.Equal("3", Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-enc-poll", Csr(key, subject)), "lab", "10.0.0.5")).PkiStatus);
        await h.ApproveAndIssueAsync();

        var response = await h.Service.PkiOperationAsync(Message(h.Ca, key, signerCert, "20", "tx-enc-poll", null), "lab", "10.0.0.5");

        var (status, _, certs) = Read(response, key);
        Assert.Equal("0", status);
        Assert.Contains(certs, c => c.SubjectDN.ToString() == subject);
        Assert.Equal(CmsEnvelopedGenerator.Aes128Cbc, Open(EnvelopeOf(response), key).Envelope.EncryptionAlgOid);
    }

    /// <summary>
    /// A RenewalReq signed with an elliptic-curve certificate this CA issued is answered encrypted to
    /// that certificate by key agreement, whatever key the new request certifies.
    /// </summary>
    [Fact]
    public async Task An_ec_renewal_is_answered_encrypted_to_the_certificate_it_renews()
    {
        var h = Build(requireApproval: false);
        var key = Ec();
        const string subject = "CN=printer21.lab.test";
        var (signer, _) = IssuedSigner(h, key, "3F21", subject);

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signer, "17", "tx-ec-renewal", Csr(Ec(), subject)), "lab", "10.0.0.5");

        var (status, failInfo, certs) = Read(response, key);
        Assert.True(status == "0", $"pkiStatus {status}, failInfo {failInfo}: {string.Join(" | ", h.Audit.Entries.Select(e => e.Error))}");
        Assert.Contains(certs, c => c.SubjectDN.ToString() == subject);
        var recipient = Open(EnvelopeOf(response), key).Recipient;
        Assert.IsType<KeyAgreeRecipientInformation>(recipient);
        Assert.Equal(signer.SerialNumber, recipient.RecipientID.SerialNumber);
    }

    /// <summary>
    /// A PKCSReq, RenewalReq or CertPoll signed with a key that cannot receive an encrypted answer
    /// (Ed25519, ML-DSA, RSA under 2048 bits, a curve other than P-256, P-384 and P-521) is refused with badAlg before anything is stored or issued, and the SCEP
    /// tab says why. It is never answered in the clear. (An Ed448 signer is not shown: BouncyCastle
    /// cannot build the CMS SignedData such a device would send, see <c>EdDsaTimestampLimitTests</c>.)
    /// </summary>
    [Theory]
    [InlineData("Ed25519", "19", "a Ed25519 key")]
    [InlineData("Ed25519", "17", "a Ed25519 key")]
    [InlineData("Ed25519", "20", "a Ed25519 key")]
    [InlineData("ML-DSA-65", "19", "a ML-DSA-65 key")]
    [InlineData("RSA-1024", "19", "a 1024-bit RSA key")]
    [InlineData("RSA-1024", "20", "a 1024-bit RSA key")]
    [InlineData("brainpoolP256r1", "19", "an elliptic-curve key on brainpoolP256r1")]
    [InlineData("secp256k1", "20", "an elliptic-curve key on secp256k1")]
    public async Task A_request_signed_with_a_key_that_cannot_decrypt_is_refused_with_bad_alg(string kind, string messageType, string described)
    {
        var h = Build(requireApproval: false);
        var key = KeyOf(kind);
        const string subject = "CN=sensor1.lab.test";
        var signerCert = SelfSigned(key, subject);

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, messageType, $"tx-noenc-{kind}-{messageType}", messageType == "20" ? null : Csr(key, subject)),
            "lab", "10.0.0.5");

        var (status, failInfo, certs) = Read(response);
        Assert.Equal("2", status);
        Assert.True(failInfo == "0", $"failInfo {failInfo}: {string.Join(" | ", h.Audit.Entries.Select(e => e.Error))}");
        Assert.Empty(certs);
        Assert.Empty(EnvelopeOf(response));
        Assert.Empty(h.Db.CertificateRequests);
        Assert.Empty(h.Db.ScepTransactions);
        var entry = Assert.Single(h.Audit.Entries);
        Assert.False(entry.Success);
        Assert.Contains($"signed with {described}, which cannot receive the encrypted answer", entry.Error);
    }

    /// <summary>
    /// The refusal is about the key that signs the SCEP message, not the key being certified: a
    /// device whose own key is Ed25519 enrolls when it signs the message with an RSA certificate
    /// of its own, and the answer is encrypted to that certificate.
    /// </summary>
    [Fact]
    public async Task An_ed25519_key_enrolls_when_the_message_is_signed_with_an_rsa_key()
    {
        var h = Build(requireApproval: false);
        var deviceKey = KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", "");
        var transportKey = Rsa();
        const string subject = "CN=sensor2.lab.test";
        var transportCert = SelfSigned(transportKey, subject);

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, transportKey, transportCert, "19", "tx-ed25519-transport", Csr(deviceKey, subject)), "lab", "10.0.0.5");

        var (status, failInfo, certs) = Read(response, transportKey);
        Assert.True(status == "0", $"pkiStatus {status}, failInfo {failInfo}: {string.Join(" | ", h.Audit.Entries.Select(e => e.Error))}");
        Assert.NotEmpty(certs);
        var request = Assert.Single(h.Db.CertificateRequests);
        Assert.Equal("Ed25519", request.KeyAlgorithm);
        Assert.Equal("Issued", Assert.Single(h.Db.ScepTransactions).Status);
    }

    /// <summary>
    /// A first enrollment signed with an RSA transport key for a key that cannot receive an
    /// encrypted answer is refused with badAlg when it would await approval: once approved, only a
    /// poll signed with the requested key could collect it, and that poll is refused. Nothing is
    /// handed to an approver, and the SCEP tab says why. The same split with an RSA key requested
    /// still waits for its approver, since a poll signed with that key can collect the answer.
    /// </summary>
    [Theory]
    [InlineData("Ed25519", true)]
    [InlineData("ML-DSA-65", true)]
    [InlineData("RSA-2048", false)]
    public async Task A_split_key_request_nobody_could_collect_after_approval_is_refused(string requestedKind, bool refused)
    {
        var h = Build(requireApproval: true);
        var transportKey = Rsa();
        const string subject = "CN=sensor3.lab.test";

        var response = await h.Service.PkiOperationAsync(
            Message(h.Ca, transportKey, SelfSigned(transportKey, subject), "19", $"tx-split-{requestedKind}", Csr(KeyOf(requestedKind), subject)),
            "lab", "10.0.0.5");

        var (status, failInfo, _) = Read(response);
        if (!refused)
        {
            Assert.Equal("3", status);
            Assert.Equal("PendingApproval", Assert.Single(h.Db.CertificateRequests).Status);
            return;
        }
        Assert.Equal("2", status);
        Assert.Equal("0", failInfo);
        Assert.Empty(h.Db.CertificateRequests);
        Assert.DoesNotContain(h.Db.ScepTransactions, t => t.Status == "PendingApproval");
        Assert.Contains(h.Audit.Entries, e => !e.Success && e.Error != null
            && e.Error.Contains("would await approval") && e.Error.Contains($"a {requestedKind} key") && e.Error.Contains("(badAlg)"));
    }

    /// <summary>
    /// A split-key enrollment, issued at once (a PKCSReq signed with an RSA transport key for another
    /// key), whose SUCCESS answer was lost: the client polls with the same transaction id, signed with
    /// the same transport key, and gets the same certificate again, encrypted to that key, as often as
    /// it asks. Nothing is issued again, and a poll signed with any other key collects nothing.
    /// </summary>
    [Theory]
    [InlineData("Ed25519")]
    [InlineData("RSA-2048")]
    public async Task A_split_key_enrollment_whose_answer_was_lost_is_collected_again_with_the_transport_key(string requestedKind)
    {
        var h = Build(requireApproval: false);
        var transportKey = Rsa();
        const string subject = "CN=sensor4.lab.test";
        var transportCert = SelfSigned(transportKey, subject);
        var first = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, transportKey, transportCert, "19", "tx-lost", Csr(KeyOf(requestedKind), subject)), "lab", "10.0.0.5"), transportKey);
        Assert.Equal("0", first.PkiStatus);
        var issued = Assert.Single(first.Certs, c => c.SubjectDN.ToString() == subject);
        var certificatesAfterIssue = h.Db.Certificates.Count();

        for (var poll = 0; poll < 2; poll++)
        {
            var again = Read(await h.Service.PkiOperationAsync(
                Message(h.Ca, transportKey, transportCert, "20", "tx-lost", null), "lab", "10.0.0.5"), transportKey);
            Assert.Equal("0", again.PkiStatus);
            Assert.Equal(issued.GetEncoded(), Assert.Single(again.Certs, c => c.SubjectDN.ToString() == subject).GetEncoded());
        }

        var strangerKey = Rsa();
        var stranger = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, strangerKey, SelfSigned(strangerKey, subject), "20", "tx-lost", null), "lab", "10.9.9.9"));
        Assert.Equal("2", stranger.PkiStatus);
        Assert.Equal("4", stranger.FailInfo);
        Assert.Empty(stranger.Certs);

        Assert.Equal(certificatesAfterIssue, h.Db.Certificates.Count());
        Assert.Single(h.Db.CertificateRequests);
    }

    /// <summary>
    /// A split-key enrollment an approver held: once approved, the client collects it with a poll
    /// signed with the transport key the PKCSReq was signed with, and again when that answer is lost;
    /// a poll signed with the requested key still collects it too. Each answer is encrypted to the
    /// key that signed the poll, the certificate is the same every time, and a stranger gets nothing.
    /// </summary>
    [Fact]
    public async Task A_split_key_request_held_for_approval_is_collected_again_by_either_key()
    {
        var h = Build(requireApproval: true);
        var transportKey = Rsa();
        var requestedKey = Rsa();
        const string subject = "CN=sensor5.lab.test";
        var transportCert = SelfSigned(transportKey, subject);
        Assert.Equal("3", Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, transportKey, transportCert, "19", "tx-held-split", Csr(requestedKey, subject)), "lab", "10.0.0.5")).PkiStatus);

        var strangerKey = Rsa();
        var strangerCert = SelfSigned(strangerKey, subject);
        Assert.Equal("4", Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, strangerKey, strangerCert, "20", "tx-held-split", null), "lab", "10.9.9.9")).FailInfo);

        await h.ApproveAndIssueAsync();
        var issuedPem = h.Db.Certificates.Single(c => c.CertificateId == h.Db.CertificateRequests.Single().IssuedCertificateId).Pem;
        var issued = CertificateUtil.ParseFromPem(issuedPem).GetEncoded();

        foreach (var (key, cert) in new[] { (transportKey, transportCert), (transportKey, transportCert), (requestedKey, SelfSigned(requestedKey, subject)) })
        {
            var collected = Read(await h.Service.PkiOperationAsync(
                Message(h.Ca, key, cert, "20", "tx-held-split", null), "lab", "10.0.0.5"), key);
            Assert.Equal("0", collected.PkiStatus);
            Assert.Equal(issued, Assert.Single(collected.Certs, c => c.SubjectDN.ToString() == subject).GetEncoded());
        }

        var stranger = Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, strangerKey, strangerCert, "20", "tx-held-split", null), "lab", "10.9.9.9"));
        Assert.Equal("2", stranger.PkiStatus);
        Assert.Equal("4", stranger.FailInfo);
        Assert.Equal(2, h.Db.Certificates.Count());
    }

    /// <summary>The value of a signed attribute of a SCEP message or CertRep, as DER.</summary>
    private static byte[]? AttributeOf(byte[] cms, DerObjectIdentifier oid)
    {
        var signer = new CmsSignedData(cms).GetSignerInfos().GetSigners().Cast<SignerInformation>().First();
        var attr = signer.SignedAttributes?[oid];
        return attr == null || attr.AttrValues.Count == 0 ? null : attr.AttrValues[0].ToAsn1Object().GetEncoded(Asn1Encodable.Der);
    }

    /// <summary>
    /// An answer that cannot be encrypted once the certificate exists is not a refusal and not a
    /// clear answer: the client gets failInfo badAlg under its own transaction id with its nonce
    /// echoed, and the SCEP tab records the certificate as issued and not delivered. A key that
    /// passes the checks cannot make the envelope fail, so the test makes it fail.
    /// </summary>
    [Fact]
    public async Task A_certificate_issued_whose_answer_cannot_be_encrypted_is_recorded_as_not_delivered()
    {
        var h = Build(requireApproval: false);
        h.Service.SealAnswer = (_, _, _) => throw new InvalidOperationException("the envelope failed");
        var key = Rsa();
        const string subject = "CN=printer30.lab.test";
        var request = Message(h.Ca, key, SelfSigned(key, subject), "19", "tx-undelivered", Csr(key, subject));

        var response = await h.Service.PkiOperationAsync(request, "lab", "10.0.0.5");

        var (status, failInfo, _) = Read(response);
        Assert.Equal("2", status);
        Assert.Equal("0", failInfo);
        Assert.Empty(EnvelopeOf(response));
        Assert.Equal(AttributeOf(request, IdTransactionId), AttributeOf(response, IdTransactionId));
        Assert.Equal(AttributeOf(request, IdSenderNonce), AttributeOf(response, new DerObjectIdentifier("2.16.840.1.113733.1.9.6")));
        Assert.Equal("Issued", Assert.Single(h.Db.ScepTransactions).Status);
        Assert.Contains(h.Audit.Entries, e => e.Operation == "PKCSReq" && e.Success && e.Serial != null);
        var undelivered = Assert.Single(h.Audit.Entries, e => !e.Success);
        Assert.Equal("PKCSReq", undelivered.Operation);
        Assert.NotNull(undelivered.Serial);
        Assert.Contains($"Certificate {undelivered.Serial} is issued but was not delivered", undelivered.Error);
    }

    /// <summary>
    /// The same for a poll that collects a certificate: failInfo badAlg under the client's
    /// transaction id, and a GetCertInitial row saying the certificate is issued and not delivered.
    /// </summary>
    [Fact]
    public async Task A_poll_whose_answer_cannot_be_encrypted_is_recorded_as_not_delivered()
    {
        var h = Build(requireApproval: false);
        var key = Rsa();
        const string subject = "CN=printer31.lab.test";
        var signerCert = SelfSigned(key, subject);
        Assert.Equal("0", Read(await h.Service.PkiOperationAsync(
            Message(h.Ca, key, signerCert, "19", "tx-undelivered-poll", Csr(key, subject)), "lab", "10.0.0.5"), key).PkiStatus);
        h.Service.SealAnswer = (_, _, _) => throw new InvalidOperationException("the envelope failed");

        var poll = Message(h.Ca, key, signerCert, "20", "tx-undelivered-poll", null);
        var response = await h.Service.PkiOperationAsync(poll, "lab", "10.0.0.5");

        var (status, failInfo, _) = Read(response);
        Assert.Equal("2", status);
        Assert.Equal("0", failInfo);
        Assert.Equal(AttributeOf(poll, IdTransactionId), AttributeOf(response, IdTransactionId));
        Assert.Equal(AttributeOf(poll, IdSenderNonce), AttributeOf(response, new DerObjectIdentifier("2.16.840.1.113733.1.9.6")));
        var undelivered = Assert.Single(h.Audit.Entries, e => !e.Success);
        Assert.Equal("GetCertInitial", undelivered.Operation);
        Assert.Contains("is issued but was not delivered", undelivered.Error);
    }

    /// <summary>
    /// A SCEP exchange for the outside validators (<c>tests/interop-validators</c>): the CA, the
    /// requester's self-signed certificate and private key, the certificate issued, and two CertReps
    /// that carry it, the answer to the PKCSReq and the answer to a poll after it.
    /// </summary>
    internal sealed record InteropExchange(
        X509Certificate Ca, X509Certificate Requester, AsymmetricKeyParameter RequesterKey, X509Certificate Issued,
        byte[] PkcsReqAnswer, byte[] PollAnswer);

    /// <summary>
    /// Runs a PKCSReq (its envelope AES-128-CBC) and a poll through the responder for a requester key
    /// of <paramref name="kind"/> (see <see cref="KeyOf"/>), and returns what a client receives, for
    /// <c>InteropFixtureExportTests</c> to write. Both answers are checked here first, with
    /// BouncyCastle, so the export fails rather than hand the validators an answer that is wrong.
    /// </summary>
    internal static async Task<InteropExchange> InteropExchangeAsync(string kind)
    {
        var h = Build(requireApproval: false);
        var key = KeyOf(kind);
        // Long enough that the certificate issued is larger than the CA certificate: sorted as a DER
        // set the CA certificate would come first, which a client that saves the first one must catch.
        var subject = $"CN=scep-{kind.ToLowerInvariant()}.interop.test,OU=Fixtures for the outside SCEP clients,O=Example Lab";
        var requester = SelfSigned(key, subject);
        var answer = await h.Service.PkiOperationAsync(
            Message(h.Ca, key, requester, "19", "tx-interop", Csr(key, subject), requestCipher: CmsEnvelopedGenerator.Aes128Cbc),
            "lab", "192.0.2.10");
        var poll = await h.Service.PkiOperationAsync(Message(h.Ca, key, requester, "20", "tx-interop", null), "lab", "192.0.2.10");

        var (status, failInfo, certs) = Read(answer, key);
        Assert.True(status == "0", $"pkiStatus {status}, failInfo {failInfo}: {string.Join(" | ", h.Audit.Entries.Select(e => e.Error))}");
        var issued = Assert.Single(certs, c => !c.Equals(h.Ca.Certificate));
        Assert.Equal("0", Read(poll, key).PkiStatus);
        return new InteropExchange(h.Ca.Certificate, requester, key.Private, issued, answer, poll);
    }

    /// <summary>Which keys receive an answer, and how; see <see cref="ScepResponseEnvelope.KindOf(SubjectPublicKeyInfo)"/>.</summary>
    [Theory]
    [InlineData("RSA-2048", "KeyTransport")]
    [InlineData("P-256", "KeyAgreement")]
    [InlineData("P-384", "KeyAgreement")]
    [InlineData("P-521", "KeyAgreement")]
    [InlineData("Ed25519", "None")]
    [InlineData("ML-DSA-65", "None")]
    [InlineData("RSA-1024", "None")]
    [InlineData("secp256k1", "None")]
    [InlineData("brainpoolP256r1", "None")]
    [InlineData("secp224r1", "None")]
    [InlineData("sect283k1", "None")]
    public void A_key_receives_an_answer_by_transport_agreement_or_not_at_all(string kind, string expected)
    {
        var key = KeyOf(kind);
        Assert.Equal(expected, ScepResponseEnvelope.KindOf(SelfSigned(key, "CN=probe")).ToString());
    }

    /// <summary>
    /// An RSA certificate whose key is restricted to RSASSA-PSS (id-RSASSA-PSS) does not receive
    /// key transport: that key may only sign (RFC 4055).
    /// </summary>
    [Fact]
    public void An_rsassa_pss_key_receives_nothing()
    {
        var key = Rsa();
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(8));
        gen.SetIssuerDN(new X509Name("CN=pss"));
        gen.SetSubjectDN(new X509Name("CN=pss"));
        gen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        var rsaSpki = ModularCA.Shared.Signing.KeyCodec.SubjectPublicKeyInfoOf(key.Public);
        gen.SetSubjectPublicKeyInfo(new SubjectPublicKeyInfo(new AlgorithmIdentifier(PkcsObjectIdentifiers.IdRsassaPss), rsaSpki.PublicKey.GetOctets()));
        var pss = gen.Generate(new Asn1SignatureFactory("SHA256WITHRSA", key.Private, new SecureRandom()));

        Assert.Equal(ScepResponseEnvelope.RecipientKind.None, ScepResponseEnvelope.KindOf(pss));
        Assert.Equal("RSA restricted to RSASSA-PSS", ScepResponseEnvelope.KeyAlgorithmName(pss));
    }

    /// <summary>
    /// The content encryption read from a request's own envelope: its AES-CBC key size, and
    /// AES-128-CBC for anything else, no envelope, or bytes that are not one.
    /// </summary>
    [Fact]
    public void The_content_encryption_of_an_answer_follows_an_aes_request_only()
    {
        var ca = TestCaMaterial.CreateCa("CN=Envelope CA");
        byte[] EnvelopeWith(string cipher)
        {
            var env = new CmsEnvelopedDataGenerator();
            env.AddKeyTransRecipient(ca.Certificate);
            return env.Generate(new CmsProcessableByteArray([1, 2, 3]), new DerObjectIdentifier(cipher)).GetEncoded();
        }

        Assert.Equal(CmsEnvelopedGenerator.Aes256Cbc, ScepResponseEnvelope.ContentEncryptionFor(EnvelopeWith(CmsEnvelopedGenerator.Aes256Cbc)));
        Assert.Equal(CmsEnvelopedGenerator.Aes192Cbc, ScepResponseEnvelope.ContentEncryptionFor(EnvelopeWith(CmsEnvelopedGenerator.Aes192Cbc)));
        Assert.Equal(CmsEnvelopedGenerator.Aes128Cbc, ScepResponseEnvelope.ContentEncryptionFor(EnvelopeWith(CmsEnvelopedGenerator.DesEde3Cbc)));
        Assert.Equal(CmsEnvelopedGenerator.Aes128Cbc, ScepResponseEnvelope.ContentEncryptionFor(null));
        Assert.Equal(CmsEnvelopedGenerator.Aes128Cbc, ScepResponseEnvelope.ContentEncryptionFor([]));
        Assert.Equal(CmsEnvelopedGenerator.Aes128Cbc, ScepResponseEnvelope.ContentEncryptionFor([0x30, 0x03, 0x02, 0x01, 0x00]));
    }

    /// <summary>Sealing to a key that cannot receive is refused, never a clear answer.</summary>
    [Fact]
    public void Sealing_to_a_key_that_cannot_receive_throws()
    {
        var key = KeyOf("Ed25519");
        Assert.Throws<InvalidOperationException>(() => ScepResponseEnvelope.Seal([0x30, 0x00], SelfSigned(key, "CN=probe"), CmsEnvelopedGenerator.Aes128Cbc));
    }

    /// <summary>
    /// A CA whose key the signer does not hold is refused, though the signer holds another CA's
    /// key: that key used to sign the answer.
    /// </summary>
    [Fact]
    public async Task A_ca_whose_key_is_not_held_is_not_answered_for_with_another_cas_key()
    {
        var h = Build(requireApproval: false);
        var other = TestCaMaterial.CreateCa("CN=Unheld SCEP CA, O=ModularCA");
        var unheld = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(other.Certificate.SerialNumber),
            SubjectDN = other.SubjectDn, Issuer = other.SubjectDn, IsCA = true,
            Pem = CertificateUtil.ConvertDerToPem(other.Certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = other.Certificate.GetEncoded(),
            NotBefore = other.Certificate.NotBefore, NotAfter = other.Certificate.NotAfter,
        };
        h.Db.Certificates.Add(unheld);
        h.Db.CertificateAuthorities.Single().CertificateId = unheld.CertificateId;
        h.Db.SigningProfiles.Single().IssuerId = unheld.CertificateId;
        h.Db.SaveChanges();
        var key = Rsa();

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.PkiOperationAsync(
            Message(h.Ca, key, SelfSigned(key, "CN=device"), "19", "tx-unheld", [0x30, 0x00]), "lab", "10.0.0.5"));

        Assert.Contains("does not hold the key of CA 'lab'", refusal.Message);
    }
}
