using Xunit;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;

namespace ModularCA.Tests.Journal;

/// <summary>
/// What the journal added to the signer's contract, over the wire: a node on the other side of
/// the mutually authenticated channel passes an issuance's origin with a signature, records a
/// fact, reads the journal's head and room, and is refused in the signer's own words.
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public class SignerJournalWireTests
{
    /// <summary>
    /// The wire names a serial in the minimal form (no leading zero), as a signer of 0.4.5 does
    /// and as a node of 0.4.5 expects; the node stores whole octets. A signer of this build
    /// writes the minimal form, and the node reads either form as the one it stores, so that
    /// what the signer lists meets the rows whichever build each side is.
    /// </summary>
    [Fact]
    public void Serials_cross_the_wire_in_the_minimal_form_and_are_read_in_the_stored_form()
    {
        var caId = Guid.NewGuid();
        var at = DateTime.UtcNow;
        var sent = ModularCA.Signer.Wire.WireMapping.ToWire(new SignerJournalMissingRevocations(caId, at, 4,
            [new SignerJournalMissingSerial("0A01", 1, at), new SignerJournalMissingSerial("FF10", 1, at)]));
        Assert.Equal(new[] { "A01", "FF10" }, sent.Serials.Select(s => s.Serial));
        Assert.Equal(new[] { "0A01", "FF10" }, ModularCA.Signer.Wire.WireMapping.FromWire(caId, sent)!.Serials.Select(s => s.Serial));
        var sentList = ModularCA.Signer.Wire.WireMapping.ToWire(new SignerJournaledRevocations(caId, true, null, 4, 9, 2,
            [new SignerJournaledRevocation("0B03", 1, at, false, "crl", 4, 9), new SignerJournaledRevocation("C0DE", 1, at, false, "fact", 0, 10)]));
        Assert.Equal(new[] { "B03", "C0DE" }, sentList.Entries.Select(e => e.Serial));
        Assert.Equal(new[] { "0B03", "C0DE" }, ModularCA.Signer.Wire.WireMapping.FromWire(caId, sentList)!.Entries.Select(e => e.Serial));

        var missing = new ModularCA.Signer.Wire.JournalMissingRevocationsResponse { Present = true, JournaledCrlNumber = 4 };
        foreach (var serial in new[] { "A01", "0A02", "FF10", "2C06C00CB8D82FBE8931387809E6DA6" })
            missing.Serials.Add(new ModularCA.Signer.Wire.MissingSerial { Serial = serial, Reason = 1 });
        Assert.Equal(new[] { "0A01", "0A02", "FF10", "02C06C00CB8D82FBE8931387809E6DA6" },
            ModularCA.Signer.Wire.WireMapping.FromWire(caId, missing)!.Serials.Select(s => s.Serial));

        var held = new ModularCA.Signer.Wire.JournaledRevocationsResponse { Present = true, Trusted = true, Total = 3 };
        foreach (var serial in new[] { "B03", "0B04", "c0de" })
            held.Entries.Add(new ModularCA.Signer.Wire.JournaledRevocation { Serial = serial, Reason = 1, Source = "crl" });
        Assert.Equal(new[] { "0B03", "0B04", "C0DE" },
            ModularCA.Signer.Wire.WireMapping.FromWire(caId, held)!.Entries.Select(e => e.Serial));
    }

    /// <summary>
    /// The key a list of journaled revocations is for crosses the wire in <c>key_id</c> both
    /// ways. An answer without one, as a signer older than 0.4.7 sends, is read as naming no key,
    /// and a request without one, as an older node sends, asks for the CA's current key.
    /// </summary>
    [Fact]
    public void The_key_of_a_journaled_revocation_list_crosses_the_wire_and_an_older_answer_names_none()
    {
        var caId = Guid.NewGuid();
        var keyId = new string('a', 64);
        var sent = ModularCA.Signer.Wire.WireMapping.ToWire(new SignerJournaledRevocations(caId, true, null, 4, 9, 0, [], keyId));
        Assert.Equal(keyId, sent.KeyId);
        Assert.Equal(keyId, ModularCA.Signer.Wire.WireMapping.FromWire(caId, sent)!.KeyId);
        Assert.Null(ModularCA.Signer.Wire.WireMapping.FromWire(caId, new ModularCA.Signer.Wire.JournaledRevocationsResponse { Present = true, Trusted = true })!.KeyId);
        Assert.Equal(string.Empty, ModularCA.Signer.Wire.WireMapping.ToWire(new SignerJournaledRevocations(caId, true, null, null, null, 0, [])).KeyId);
        Assert.Equal(string.Empty, new ModularCA.Signer.Wire.JournaledRevocationsRequest { CaId = caId.ToString("D") }.KeyId);
    }

    /// <summary>
    /// A node asks a remote signer for the revocations of a re-keyed CA's earlier key by its id:
    /// the answer is that key's own list, from its own CRL, and names it; the CA's list, asked as
    /// before, is the current key's and names it; a key that is not the CA's is answered as none.
    /// The merge over the wire restores the revocations of both keys.
    /// </summary>
    [Fact]
    public async Task The_revocations_of_an_earlier_key_cross_the_wire_by_its_id_and_the_merge_restores_both_keys()
    {
        await using var bench = new JournalRevocationMergeTests.Bench();
        var earlier = JournalRevocationMergeTests.AddEarlierGeneration(bench, ModularCA.Shared.Entities.CaKeyGenerationEntity.StateRevocationOnly);
        var at = new DateTime(DateTime.UtcNow.AddDays(-2).Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, DateTimeKind.Utc);
        var oldRow = bench.RowUnder(earlier.CertificateId, BigInteger.ValueOf(0x6A01));
        var newRow = bench.RowUnder(bench.CurrentCertificateId(), BigInteger.ValueOf(0x6B01));
        bench.SignCrl(60, (BigInteger.ValueOf(0x6B01), Org.BouncyCastle.Asn1.X509.CrlReason.KeyCompromise, at));
        await bench.Journal.DisposeAsync();
        JournalRevocationMergeTests.AppendCrl(bench, JournalRevocationMergeTests.EarlierCrl(bench, earlier, 59, earlier.Pair.Private,
            (BigInteger.ValueOf(0x6A01), Org.BouncyCastle.Asn1.X509.CrlReason.Superseded, at)), vouched: true);
        await bench.RestartAsync();
        await using var host = await HostedSigner.StartAsync(TestSigner.Over(bench.World.Keystore, bench.World.DatabaseName, bench.World.Persistence, bench.Journal));
        using var node = host.Connect();

        var old = (await node.JournaledRevocationsOfKeyAsync(bench.CaId, earlier.KeyId, 0, 10))!;
        Assert.Equal((earlier.KeyId, true, 59L, 1), (old.KeyId, old.Trusted, old.CrlNumber, old.Total));
        Assert.Equal("6A01", Assert.Single(old.Entries).Serial);
        var current = (await node.JournaledRevocationsAsync(bench.CaId, 0, 10))!;
        Assert.Equal((ModularCA.Core.Helpers.CaKeyRing.KeyIdOf(bench.Ca.Certificate), 60L), (current.KeyId, current.CrlNumber));
        Assert.Equal("6B01", Assert.Single(current.Entries).Serial);
        Assert.Null(await node.JournaledRevocationsOfKeyAsync(bench.CaId, new string('0', 64), 0, 10));

        var merge = new ModularCA.Core.Services.Journal.JournalRevocationMerge(bench.Scopes, node, new ModularCA.Core.Services.Journal.JournalMergeState(), bench.Mode,
            NullLogger<ModularCA.Core.Services.Journal.JournalRevocationMerge>.Instance);
        var result = await merge.MergeAsync(bench.CaId);
        Assert.Equal((ModularCA.Core.Services.Journal.JournalMergeState.Done, 2), (result.State, result.Merged));
        Assert.Equal((true, "Superseded"), (bench.Reload(oldRow).Revoked, bench.Reload(oldRow).RevocationReason));
        Assert.Equal((true, "KeyCompromise"), (bench.Reload(newRow).Revoked, bench.Reload(newRow).RevocationReason));
    }

    private static X509Certificate IssueLeaf(ISigningService signer, SignerTestKey ca, long serial, IssuanceOrigin? origin)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(serial));
        generator.SetIssuerDN(ca.Certificate.SubjectDN);
        generator.SetSubjectDN(new X509Name($"CN=wire-leaf-{serial}"));
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(1));
        generator.SetPublicKey(ModularCA.Shared.Utils.KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
        return generator.Generate(new SigningServiceSignatureFactory(signer, ca.Ref, SignatureAlgorithm.ForPublicKey(ca.PublicKey),
            SigningContext.ForCa("wire-test", SigningPurpose.Certificate, ca.CaId!.Value, ca.SpaceId) with { Issuance = origin }));
    }

    [Fact]
    public async Task The_origin_of_an_issuance_a_fact_and_the_journals_head_cross_the_wire()
    {
        var world = SignerTestWorld.Create();
        using var sandbox = new JournalSandbox();
        var files = new RecordingJournalFiles();
        await using var journal = new SignerJournal(() => sandbox.Options(files), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
        await using var host = await HostedSigner.StartAsync(TestSigner.Over(world.Keystore, world.DatabaseName, world.Persistence, journal));
        using var node = host.Connect();
        var ca = world["ca-ec"];
        var caKey = Enumerable.Repeat((byte)9, 32).ToArray();
        var origin = new IssuanceOrigin(
            Spent: [new IssuanceSpent(TokenKind.CmpSharedSecret, "secret-row-3", 1)],
            Answers: new IssuanceAnswers(AnswersKind.EnrollmentTransaction, "aabbcc"),
            Replaces: new IssuanceReplaces([0x01, 0x02], caKey),
            Belongs: new IssuanceBelongs("profile", null, OwnerKind.User, "user-1", null),
            Protocol: "CMP", Requester: "user-1");

        // An issuance with everything the node knows, and one with nothing.
        var issued = IssueLeaf(node, ca, 0x51, origin);
        IssueLeaf(node, ca, 0x52, null);

        var records = sandbox.Records().Where(r => r.Record.Type == RecordType.Certificate).Select(r => CertificatePayload.Decode(r.Record.Payload)).ToList();
        Assert.Equal(issued.GetTbsCertificate(), records[0].Tbs);
        Assert.Equal(new SpentToken(TokenKind.CmpSharedSecret, "secret-row-3", 1), Assert.Single(records[0].Spent!));
        Assert.Equal(new Answers(AnswersKind.EnrollmentTransaction, "aabbcc"), records[0].Answers);
        Assert.Equal(new byte[] { 0x01, 0x02 }, records[0].Replaces!.Serial);
        Assert.Equal(caKey, records[0].Replaces!.CaKey);
        // A member the node did not know is absent on the far side too, not an empty string.
        Assert.Equal(new Belongs("profile", null, OwnerKind.User, "user-1", null), records[0].Belongs);
        Assert.Equal(new SigningContextInfo("Certificate", "CMP", "user-1"), records[0].Context);
        Assert.Null(records[1].Spent);
        Assert.Null(records[1].Answers);
        Assert.Null(records[1].Replaces);
        Assert.Null(records[1].Belongs);
        Assert.Equal(new SigningContextInfo("Certificate"), records[1].Context);

        // A fact.
        var fact = new DisabledPayload(DisabledKind.Ca, "ca-7", 99).Encode();
        var context = new SigningContext("node", SigningPurpose.JournalFact, null, null);
        var seq = await node.RecordFactAsync(RecordType.Disabled, fact, context);
        var recorded = sandbox.Records().Single(r => r.Record.Seq == seq).Record;
        Assert.True(recorded.NodeAsserted);
        Assert.Equal(fact, recorded.Payload);

        // Refusals arrive as the signer's own, with their reasons.
        var notAFact = await Assert.ThrowsAsync<SigningRefusedException>(() => node.RecordFactAsync(RecordType.Certificate, fact, context));
        Assert.Equal(SigningRefusalReason.FactNotAccepted, notAFact.Reason);
        var wrongPurpose = await Assert.ThrowsAsync<SigningRefusedException>(() => node.RecordFactAsync(RecordType.Disabled, fact, context with { Purpose = SigningPurpose.Crl }));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, wrongPurpose.Reason);

        // The head and the room.
        var info = (await node.JournalInfoAsync())!;
        var local = journal.Info();
        Assert.True(info.Available);
        Assert.Equal(local.Seq, info.Seq);
        Assert.Equal(local.Hash, info.Hash);
        Assert.Equal(local.SizeBytes, info.SizeBytes);
        Assert.NotNull(info.FreeBytes);
        Assert.NotNull(info.LastCheckpointAtUtc);
        Assert.Equal(DateTimeKind.Utc, info.LastCheckpointAtUtc!.Value.Kind);
        Assert.InRange((info.LastCheckpointAtUtc.Value - local.LastCheckpointAtUtc!.Value).Duration().TotalMilliseconds, 0, 1);

        // Fail closed reaches the node as a refusal it can name.
        files.FailFlush = _ => new IOException("There is not enough space on the disk.");
        var full = Assert.Throws<SigningRefusedException>(() => IssueLeaf(node, ca, 0x53, null));
        Assert.Equal(SigningRefusalReason.JournalUnavailable, full.Reason);
        var down = (await node.JournalInfoAsync())!;
        Assert.False(down.Available);
        Assert.Contains("not enough space", down.Fault!, StringComparison.Ordinal);
        files.FailFlush = null;
    }

    [Fact]
    public async Task A_refused_crl_its_serials_the_wait_and_the_space_levels_cross_the_wire()
    {
        var world = SignerTestWorld.Create();
        using var sandbox = new JournalSandbox();
        await using var journal = new SignerJournal(() => sandbox.Options(),
            new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32], LowSpaceBytes: 3L << 30, CriticalSpaceBytes: 0), NullLogger.Instance);
        await using var host = await HostedSigner.StartAsync(TestSigner.Over(world.Keystore, world.DatabaseName, world.Persistence, journal));
        using var node = host.Connect();
        var ca = world["ca-ec"];

        void SignCrl(long number, params long[] serials)
        {
            var at = DateTime.UtcNow;
            var generator = new X509V2CrlGenerator();
            generator.SetIssuerDN(ca.Certificate.SubjectDN);
            generator.SetThisUpdate(at);
            generator.SetNextUpdate(at.AddHours(6));
            foreach (var serial in serials)
                generator.AddCrlEntry(BigInteger.ValueOf(serial), at.AddMinutes(-1), Org.BouncyCastle.Asn1.X509.CrlReason.KeyCompromise);
            generator.AddExtension(X509Extensions.CrlNumber, false, new Org.BouncyCastle.Asn1.DerInteger(BigInteger.ValueOf(number)));
            generator.Generate(new SigningServiceSignatureFactory(node, ca.Ref, SignatureAlgorithm.ForPublicKey(ca.PublicKey),
                SigningContext.ForCa("wire-test", SigningPurpose.Crl, ca.CaId!.Value, ca.SpaceId)));
        }

        SignCrl(1, 0x71, 0x72, 0x73);
        var fine = (await node.JournalInfoAsync())!;
        Assert.Empty(fine.RefusedCrls!);
        Assert.Null(fine.AwaitingRestoreMarkerUntilUtc);
        // The signer's own levels, zero ("never") included, and what lies set aside beside the journal.
        Assert.Equal((3L << 30, 0L), (fine.LowSpaceBytes, fine.CriticalSpaceBytes));
        Assert.Equal((0, 0L), (fine.SetAsideJournals, fine.SetAsideBytes));
        Assert.Null(await node.JournalMissingRevocationsAsync(ca.CaId!.Value));

        var refused = Assert.Throws<SigningRefusedException>(() => SignCrl(2, 0x72));
        Assert.Equal(SigningRefusalReason.CrlNotContinuous, refused.Reason);

        var local = Assert.Single(journal.Info().RefusedCrls!);
        var standing = Assert.Single((await node.JournalInfoAsync())!.RefusedCrls!);
        Assert.Equal((local.CaId, local.CaKey, local.MissingSerials, local.JournaledCrlNumber), (standing.CaId, standing.CaKey, standing.MissingSerials, standing.JournaledCrlNumber));
        Assert.Equal(ca.CaId, standing.CaId);
        Assert.Equal(2, standing.MissingSerials);
        Assert.Equal(DateTimeKind.Utc, standing.RefusedAtUtc.Kind);
        Assert.InRange((standing.RefusedAtUtc - local.RefusedAtUtc).Duration().TotalMilliseconds, 0, 1);

        var missing = (await node.JournalMissingRevocationsAsync(ca.CaId.Value))!;
        Assert.Equal(ca.CaId.Value, missing.CaId);
        Assert.Equal(1, missing.JournaledCrlNumber);
        Assert.Equal(new[] { "71", "73" }, missing.Serials.Select(s => s.Serial));
        Assert.All(missing.Serials, s => { Assert.Equal(Org.BouncyCastle.Asn1.X509.CrlReason.KeyCompromise, s.Reason); Assert.Equal(DateTimeKind.Utc, s.RevokedAtUtc.Kind); });
        Assert.Null(await node.JournalMissingRevocationsAsync(Guid.NewGuid()));

        // What the journal holds for the CA, for the merge: the journaled CRL's entries, a part at a time.
        var held = (await node.JournaledRevocationsAsync(ca.CaId.Value, 0, 2))!;
        Assert.True(held.Trusted);
        Assert.Null(held.NotTrustedReason);
        Assert.Equal((1L, 3), (held.CrlNumber, held.Total));
        Assert.True(held.CrlSeq > 0);
        Assert.Equal(new[] { "71", "72" }, held.Entries.Select(e => e.Serial));
        Assert.All(held.Entries, e =>
        {
            Assert.Equal(("crl", 1L, false, Org.BouncyCastle.Asn1.X509.CrlReason.KeyCompromise), (e.Source, e.SourceNumber, e.Hold, e.Reason));
            Assert.Equal(held.CrlSeq, e.SourceSeq);
            Assert.Equal(DateTimeKind.Utc, e.RevokedAtUtc.Kind);
        });
        Assert.Equal(new[] { "73" }, (await node.JournaledRevocationsAsync(ca.CaId.Value, 2, 2))!.Entries.Select(e => e.Serial));
        Assert.Null(await node.JournaledRevocationsAsync(Guid.NewGuid(), 0, 10));
        Assert.True((await node.JournalInfoAsync())!.Verified);
    }

    /// <summary>
    /// "No journal" is the signer's answer; a signer that cannot be reached has given none. The
    /// node's health check tells the two apart by the refusal, and says <c>not_known</c> for it.
    /// </summary>
    [Fact]
    public async Task A_signer_that_cannot_be_reached_is_a_refusal_and_not_the_answer_of_no_journal()
    {
        var world = SignerTestWorld.Create();
        var host = await HostedSigner.StartAsync(world);
        using var node = host.Connect();
        Assert.Null(await node.JournalInfoAsync());

        await host.DisposeAsync();
        var down = await Assert.ThrowsAsync<SigningRefusedException>(() => node.JournalInfoAsync());
        Assert.Equal(SigningRefusalReason.SignerUnavailable, down.Reason);
    }

    /// <summary>
    /// A signer that judges a fact's arguments invalid answers InvalidArgument; the node reads
    /// that as the fact not accepted, which its queue sets aside, and not as a failure that
    /// holds every later fact back.
    /// </summary>
    [Fact]
    public async Task A_fact_the_signer_finds_invalid_arrives_as_not_accepted()
    {
        var (signer, answers) = SignerFactQueueTests.FactSigner.Create();
        answers.Answer = (_, _) => new ArgumentException("The fact's time is out of range.");
        await using var host = await HostedSigner.StartAsync(signer);
        using var node = host.Connect();

        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => node.RecordFactAsync(RecordType.Disabled,
            new DisabledPayload(DisabledKind.Ca, "ca-7", 99).Encode(), new SigningContext("node", SigningPurpose.JournalFact, null, null)));

        Assert.Equal(SigningRefusalReason.FactNotAccepted, refused.Reason);
        Assert.Contains("out of range", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_signer_that_keeps_no_journal_says_so_over_the_wire()
    {
        var world = SignerTestWorld.Create();
        await using var host = await HostedSigner.StartAsync(world);
        using var node = host.Connect();

        Assert.Null(await node.JournalInfoAsync());
        Assert.Null(await node.JournalMissingRevocationsAsync(Guid.NewGuid()));
        Assert.Null(await node.JournaledRevocationsAsync(Guid.NewGuid(), 0, 10));
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => node.RecordFactAsync(RecordType.Disabled,
            new DisabledPayload(DisabledKind.Ca, "ca-7", 99).Encode(), new SigningContext("node", SigningPurpose.JournalFact, null, null)));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, refused.Reason);
    }

    /// <summary>
    /// The journal's certificate records cross the wire: in pages after a named record, by
    /// sequence with their bodies, each with whether the journal vouches for it, and a node on the
    /// other side of the channel writes back from them the certificates its database lacks.
    /// </summary>
    [Fact]
    public async Task The_journals_certificates_cross_the_wire_and_the_node_restores_from_them()
    {
        var world = SignerTestWorld.Create();
        using var sandbox = new JournalSandbox();
        await using var journal = new SignerJournal(() => sandbox.Options(), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
        await using var host = await HostedSigner.StartAsync(TestSigner.Over(world.Keystore, world.DatabaseName, world.Persistence, journal));
        using var node = host.Connect();
        var ca = world["ca-ec"];
        var issued = new[] { 0x81L, 0x82, 0x83 }.Select(serial => IssueLeaf(node, ca, serial,
            new IssuanceOrigin(Answers: new IssuanceAnswers(AnswersKind.PendingRequest, Guid.NewGuid().ToString("D")), Protocol: "EST"))).ToList();

        var first = (await node.JournaledCertificatesAsync(ca.CaId!.Value, new SignerJournaledCertificatesQuery(Take: 2)))!;
        Assert.Equal((true, true, 1), (first.Complete, first.Anchored, first.Remaining));
        Assert.Equal(new[] { "81", "82" }, first.Entries.Select(e => e.Serial));
        Assert.All(first.Entries, e =>
        {
            Assert.True(e.Vouched);
            Assert.Null(e.Tbs);
            Assert.Equal(("EST", AnswersKind.PendingRequest), (e.Protocol, e.AnswersKind!.Value));
            Assert.Equal(DateTimeKind.Utc, e.RecordedAtUtc.Kind);
            Assert.Equal(64, e.RecordHash.Length);
        });
        var rest = (await node.JournaledCertificatesAsync(ca.CaId.Value, new SignerJournaledCertificatesQuery(first.Entries[^1].Seq, first.Entries[^1].RecordHash, 2)))!;
        Assert.Equal((true, 0), (rest.Anchored, rest.Remaining));
        Assert.Equal("83", Assert.Single(rest.Entries).Serial);
        var bodies = (await node.JournaledCertificatesAsync(ca.CaId.Value, new SignerJournaledCertificatesQuery(Bodies: true, Seqs: [first.Entries[0].Seq])))!;
        var body = Assert.Single(bodies.Entries);
        Assert.Equal(issued[0].CertificateStructure.TbsCertificate.GetDerEncoded(), body.Tbs);
        Assert.Equal(issued[0].GetSignature(), body.Signature);
        Assert.Empty((await node.JournaledCertificatesAsync(Guid.NewGuid(), new SignerJournaledCertificatesQuery()))!.Entries);
        // A signer that keeps no journal answers "none", and the node reads it as null.
        Assert.Null(ModularCA.Signer.Wire.WireMapping.FromWire(ca.CaId.Value, ModularCA.Signer.Wire.WireMapping.ToWire((SignerJournaledCertificates?)null)));

        // The node writes back, over the channel, the three certificates its database never saved.
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddScoped(services, _ => world.OpenDb());
        var scopes = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<Microsoft.Extensions.DependencyInjection.IServiceScopeFactory>(
            Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(services));
        var merge = new ModularCA.Core.Services.Journal.JournalCertificateMerge(scopes, node, new ModularCA.Core.Services.Journal.JournalMergeState(),
            new ModularCA.Tests.Modes.FixedModeGate(ModularCA.Shared.Modes.InstanceMode.Full), NullLogger<ModularCA.Core.Services.Journal.JournalCertificateMerge>.Instance) { SettleTime = TimeSpan.Zero };
        var result = await merge.MergeAsync(ca.CaId.Value);
        Assert.Equal(3, result.Restored);
        using var db = world.OpenDb();
        var restored = db.Certificates.Where(c => c.JournalRestoredAt != null).OrderBy(c => c.SerialNumber).ToList();
        Assert.Equal(issued.Select(c => c.GetEncoded()), restored.Select(r => r.RawCertificate));
    }
}
