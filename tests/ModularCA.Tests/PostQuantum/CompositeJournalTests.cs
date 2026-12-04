using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Journal;
using ModularCA.Keystore.Adapters;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Journal;
using ModularCA.Tests.Signer;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The signer's journal behind the signer while a composite hierarchy is created and issues
/// (roadmap Q3.5). The journal's own keys stay ML-DSA-65; what it records is each certificate
/// and CRL a composite CA key signed, under the hash of that CA's composite public key. A signer
/// that keeps a journal returns no certificate it could not record, so without the record a
/// composite CA would issue nothing.
/// </summary>
public sealed class CompositeJournalTests
{
    [Fact]
    public async Task Issuance_under_a_composite_ca_is_recorded_in_the_signers_journal()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        using var sandbox = new JournalSandbox();
        var system = Pq.Keys(Pq.MlDsa65);
        var checkpoint = SignerJournalKeys.Generate(system.Public);
        JournalWriterOptions Options() => new()
        {
            Directory = sandbox.Directory,
            InstanceId = sandbox.InstanceId,
            CheckpointKey = new HandleJournalKey(new SoftwarePrivateKeyHandle(checkpoint.Private), checkpoint.Public),
            SystemKey = new HandleJournalKey(new SoftwarePrivateKeyHandle(system.Private), system.Public),
            Incarnation = sandbox.Incarnation,
            Version = "0.0.0-test",
            Log = sandbox.Log.Add,
        };
        X509Certificate leaf;
        X509Certificate issuing;
        byte[] crlSignature;
        await using (var journal = new SignerJournal(Options, new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance))
        {
            var world = await CompositeWorld.CreateAsync(algorithm, journal: journal);
            (leaf, _) = await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(CompositeLane.EcdsaP256), "journaled-01.example.test")));
            issuing = world.IssuingCertificate;
            var signatureAlgorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(issuing));
            crlSignature = await world.W.Signer.SignAsync(new KeyRef(world.Issuing.CertificateId!.Value), signatureAlgorithm,
                TypedSigningData.Crl(issuing.SubjectDN, signatureAlgorithm),
                SigningContext.ForCa(nameof(CompositeJournalTests), SigningPurpose.Crl, world.Issuing.Id, world.Issuing.SpaceId));
        }

        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        Assert.True(verification.Checkpoints > 0);
        var certificates = sandbox.Records().Where(r => r.Record.Type == RecordType.Certificate)
            .Select(r => CertificatePayload.Decode(r.Record.Payload)).ToList();

        // The root, the issuing CA, their delegated signers and the leaf.
        Assert.True(certificates.Count >= 7, $"expected the hierarchy and the leaf, found {certificates.Count} certificate records");
        var issuingKey = SHA256.HashData(issuing.CertificateStructure.SubjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der));
        var leafPayload = certificates.Single(c => new BigInteger(1, c.Serial).Equals(leaf.SerialNumber));
        var tbs = TbsCertificateStructure.GetInstance(Asn1Object.FromByteArray(leafPayload.Tbs));
        Assert.Equal(leaf.GetEncoded(), new DerSequence(tbs, tbs.Signature, new DerBitString(leafPayload.Signature)).GetDerEncoded());
        Assert.False(leafPayload.IsCa);
        Assert.Equal(issuingKey, leafPayload.CaKey);
        Assert.Equal(SHA256.HashData(issuing.GetEncoded()), leafPayload.CaCert);
        Assert.True(leafPayload.Signature.Length > CompositeLane.Algorithm(algorithm).MlDsaSignatureLength);

        // The CRL the composite CA key signed is recorded too, under the same key.
        var crlPayload = CrlPayload.Decode(Assert.Single(sandbox.Records(), r => r.Record.Type == RecordType.Crl).Record.Payload);
        Assert.Equal(1UL, crlPayload.CrlNumber);
        Assert.Equal(crlSignature, crlPayload.Signature);
        Assert.Equal(issuingKey, crlPayload.CaKey);
    }
}
