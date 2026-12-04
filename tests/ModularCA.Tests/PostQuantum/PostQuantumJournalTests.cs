using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Journal;
using ModularCA.Keystore.Adapters;
using ModularCA.Keystore.Signing;
using ModularCA.Tests.Journal;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Area 10 of the post-quantum lane: the signer's journal when the system key is post-quantum.
/// The keys are the ones the signer would hold (<see cref="HandleJournalKey"/> over the system
/// key, and the checkpoint key <see cref="SignerJournalKeys.Generate"/> makes for it); the
/// journal is written by the real writer and read back by the real verifier.
/// </summary>
public sealed class PostQuantumJournalTests(ITestOutputHelper output)
{
    /// <summary>The journal's keys for a system key of one algorithm, and the writer options over them.</summary>
    private sealed record Keys(IJournalSigningKey System, IJournalSigningKey Checkpoint)
    {
        public static Keys For(string systemAlgorithm)
        {
            var system = Pq.Keys(systemAlgorithm);
            var checkpoint = SignerJournalKeys.Generate(system.Public);
            return new Keys(
                new HandleJournalKey(new SoftwarePrivateKeyHandle(system.Private), system.Public),
                new HandleJournalKey(new SoftwarePrivateKeyHandle(checkpoint.Private), checkpoint.Public));
        }

        public JournalWriterOptions Options(JournalSandbox sandbox) => new()
        {
            Directory = sandbox.Directory,
            InstanceId = sandbox.InstanceId,
            CheckpointKey = Checkpoint,
            SystemKey = System,
            Incarnation = sandbox.Incarnation,
            Version = "0.0.0-test",
            Log = sandbox.Log.Add,
        };
    }

    /// <summary>
    /// Two runs of a writer under a post-quantum system key. The checkpoint key is ML-DSA-65 for
    /// both system keys (a hash-based system key gets a lattice checkpoint key); the key block
    /// that vouches for it is signed with the system key's own algorithm; and every checkpoint
    /// verifies, in the verifier and by hand.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task A_journal_under_a_post_quantum_system_key_writes_checkpoints_that_verify(string systemAlgorithm)
    {
        using var sandbox = new JournalSandbox();
        var keys = Keys.For(systemAlgorithm);
        Assert.Equal(systemAlgorithm, keys.System.Algorithm);
        Assert.Equal(Pq.MlDsa65, keys.Checkpoint.Algorithm);

        for (var run = 0; run < 2; run++)
        {
            await using var writer = JournalWriter.Open(keys.Options(sandbox));
            for (var i = 0; i < 3; i++)
                await writer.AppendAsync(RecordType.Disabled, JournalFormat.FlagNodeAsserted, new DisabledPayload(DisabledKind.Space, $"space-{run}-{i}", i).Encode());
        }

        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        Assert.True(verification.HasJournal);
        Assert.Empty(verification.Unvouched);
        Assert.Empty(verification.Unexplained);

        // The key block: the system key signed the checkpoint key with its own algorithm.
        var block = verification.Head!.Key!;
        Assert.Equal(systemAlgorithm, block.Algorithm, ignoreCase: true);
        Assert.Equal(keys.Checkpoint.PublicKey, block.Key);
        Assert.Equal(Pq.SignatureLength(systemAlgorithm), block.SystemSignature.Length);
        Assert.True(JournalSignatures.VerifyKeyBlock(block, sandbox.InstanceId, keys.System.PublicKey));

        var checkpoints = sandbox.Records().Where(r => r.Record.Type == RecordType.Checkpoint).ToList();
        Assert.NotEmpty(checkpoints);
        Assert.Equal(checkpoints.Count, verification.Checkpoints);
        foreach (var (_, record) in checkpoints)
        {
            var payload = CheckpointPayload.Decode(record.Payload);
            Assert.Equal(Pq.MlDsa65, payload.Algorithm, ignoreCase: true);
            Assert.Equal(Pq.MlDsa65SignatureLength, payload.Signature.Length);
            var message = JournalSignatures.CheckpointMessage(sandbox.InstanceId, record.Seq, record.Prev);
            Assert.True(JournalSignatures.Verify(keys.Checkpoint.PublicKey, payload.Algorithm, message, payload.Signature));
            Assert.False(JournalSignatures.Verify(keys.System.PublicKey, keys.System.Algorithm, message, payload.Signature));
            var changed = (byte[])payload.Signature.Clone();
            changed[^1] ^= 0x01;
            Assert.False(JournalSignatures.Verify(keys.Checkpoint.PublicKey, payload.Algorithm, message, changed));
        }
        output.WriteLine($"Q0.4: journal under a {systemAlgorithm} system key: {sandbox.Records().Count} records, "
            + $"{new DirectoryInfo(sandbox.Directory).GetFiles().Sum(f => f.Length)} bytes, checkpoint record {checkpoints[0].Record.EncodedLength} bytes");
    }

    /// <summary>A system key that is replaced by another of its family is vouched for by the old key, as a re-key would have it.</summary>
    [Fact]
    public async Task A_change_from_one_ml_dsa_system_key_to_another_is_signed_by_the_old_key()
    {
        using var sandbox = new JournalSandbox();
        var before = Keys.For(Pq.MlDsa65);
        await using (var writer = JournalWriter.Open(before.Options(sandbox)))
            await writer.AppendAsync(RecordType.Disabled, JournalFormat.FlagNodeAsserted, new DisabledPayload(DisabledKind.Space, "before", 1).Encode());

        var after = Keys.For(Pq.MlDsa65);
        var held = new[] { before.System, before.Checkpoint };
        var options = after.Options(sandbox);
        await using (var writer = JournalWriter.Open(new JournalWriterOptions
        {
            Directory = options.Directory, InstanceId = options.InstanceId, CheckpointKey = options.CheckpointKey, SystemKey = options.SystemKey,
            Incarnation = options.Incarnation, Version = options.Version, Log = options.Log,
            FindHeldKey = hash => held.FirstOrDefault(k => JournalSignatures.KeyHash(k.PublicKey).AsSpan().SequenceEqual(hash)),
        }))
            await writer.AppendAsync(RecordType.Disabled, JournalFormat.FlagNodeAsserted, new DisabledPayload(DisabledKind.Space, "after", 2).Encode());

        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        Assert.Empty(verification.Unvouched);
        Assert.Empty(verification.Unexplained);
        var change = CheckpointKeyChangedPayload.Decode(Assert.Single(sandbox.Records(), r => r.Record.Type == RecordType.CheckpointKeyChanged).Record.Payload);
        Assert.Equal(after.Checkpoint.PublicKey, change.NewKey.Key);
        Assert.Equal(JournalSignatures.KeyHash(after.System.PublicKey), change.NewKey.SystemKey);
        Assert.NotNull(change.OldSystemKeySignature);
        Assert.Equal(after.Checkpoint.PublicKey, verification.Head!.Key!.Key);
    }

    /// <summary>
    /// The signer's journal behind the signer, with ML-DSA-65 journal keys, while the lane's
    /// hierarchy is created and a leaf is issued: every post-quantum certificate has a record
    /// whose to-be-signed bytes and signature rebuild it byte for byte, the CRL the CA signs is
    /// recorded, and the journal verifies.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task Issuance_under_a_post_quantum_ca_is_recorded_in_a_journal_signed_with_ml_dsa(string issuingAlgorithm)
    {
        using var sandbox = new JournalSandbox();
        var keys = Keys.For(Pq.MlDsa65);
        X509Certificate leaf;
        X509Certificate issuing;
        X509Crl crl;
        await using (var journal = new SignerJournal(() => keys.Options(sandbox), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance))
        {
            var world = await PostQuantumWorld.CreateAsync(journal);
            leaf = await world.IssueLeafAsync(issuingAlgorithm, "CN=journaled-01");
            issuing = world.IssuingCertificate(issuingAlgorithm);
            crl = PostQuantumCrlTests.Sign(world, world.Issuing(issuingAlgorithm), issuing, number: 1, baseNumber: null);
        }

        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        Assert.True(verification.Checkpoints > 0);
        var certificates = sandbox.Records().Where(r => r.Record.Type == RecordType.Certificate)
            .Select(r => (r.Record, Payload: CertificatePayload.Decode(r.Record.Payload))).ToList();

        // The root, both issuing CAs and their delegated signers, and the leaf.
        Assert.True(certificates.Count >= 4, $"expected the hierarchy and the leaf, found {certificates.Count} certificate records");
        var (leafRecord, leafPayload) = certificates.Single(c => new BigInteger(1, c.Payload.Serial).Equals(leaf.SerialNumber));
        var tbs = TbsCertificateStructure.GetInstance(Asn1Object.FromByteArray(leafPayload.Tbs));
        Assert.Equal(leaf.GetEncoded(), new DerSequence(tbs, tbs.Signature, new DerBitString(leafPayload.Signature)).GetDerEncoded());
        Assert.False(leafPayload.IsCa);
        Assert.Equal(SHA256.HashData(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(issuing.GetPublicKey()).GetDerEncoded()), leafPayload.CaKey);
        Assert.Equal(SHA256.HashData(issuing.GetEncoded()), leafPayload.CaCert);
        Assert.Equal(Pq.SignatureLength(issuingAlgorithm), leafPayload.Signature.Length);

        // The CRL the CA key signed is recorded too, under the same key.
        crl.Verify(issuing.GetPublicKey());
        var crlPayload = CrlPayload.Decode(Assert.Single(sandbox.Records(), r => r.Record.Type == RecordType.Crl).Record.Payload);
        Assert.Equal(1UL, crlPayload.CrlNumber);
        Assert.False(crlPayload.Delta);
        Assert.Equal(Pq.SignatureLength(issuingAlgorithm), crlPayload.Signature.Length);
        Assert.Equal(leafPayload.CaKey, crlPayload.CaKey);
        output.WriteLine($"Q0.4: journal certificate record of a P-256 leaf under {issuingAlgorithm}: {leafRecord.EncodedLength} bytes; "
            + $"largest certificate record {certificates.Max(c => c.Record.EncodedLength)} bytes");
    }
}
