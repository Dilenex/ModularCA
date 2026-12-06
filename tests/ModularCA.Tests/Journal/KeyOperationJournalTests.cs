using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using Xunit;

namespace ModularCA.Tests.Journal;

/// <summary>
/// Record type 48, <c>KeyOperation</c> (<c>docs/plans/ca-rekey-design.md</c>, section 7): its
/// payload byte for byte, its name, the verifier taking it in the chain, and the signer's index of
/// the newest operation on each key, rebuilt from the files at start, with the one way a restore
/// lets the database's earlier state stand.
/// </summary>
public sealed class KeyOperationJournalTests
{
    private static readonly byte[] KeyA = Enumerable.Repeat((byte)0x01, 32).ToArray();
    private static readonly byte[] KeyB = Enumerable.Repeat((byte)0x02, 32).ToArray();

    private static SignerJournal Open(JournalSandbox sandbox)
        => new(() => sandbox.Options(), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);

    [Fact]
    public void The_payload_is_encoded_byte_for_byte_with_its_keys_in_order()
    {
        var payload = new KeyOperationPayload("c", KeyA, KeyOperationKind.Activated, 5, Ceremony: "k").Encode();

        // map(5): 1 "c", 2 bytes(32), 61 5, 72 2, 74 "k".
        Assert.Equal("a5" + "016163" + "025820" + string.Concat(Enumerable.Repeat("01", 32)) + "183d05" + "184802" + "184a616b",
            Convert.ToHexStringLower(payload));
    }

    [Fact]
    public void Every_member_survives_a_round_trip()
    {
        var original = new KeyOperationPayload("ca-1", KeyA, KeyOperationKind.Retired, 1_700_000_000_000_000, KeyB, "ceremony-1",
            new SigningContextInfo("Ceremony", "CaRekey", "alice"), "0.4.7", 42);

        var read = KeyOperationPayload.Decode(original.Encode());

        Assert.Equal(original.Ca, read.Ca);
        Assert.Equal(original.CaKey, read.CaKey);
        Assert.Equal(original.KeyOp, read.KeyOp);
        Assert.Equal(original.Time, read.Time);
        Assert.Equal(original.RelatedKey, read.RelatedKey);
        Assert.Equal(original.Ceremony, read.Ceremony);
        Assert.Equal(original.Context, read.Context);
        Assert.Equal(original.Version, read.Version);
        Assert.Equal(original.CrlNumber, read.CrlNumber);
        Assert.Equal(original.Encode(), read.Encode());
    }

    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    public void A_key_hash_that_is_not_32_bytes_does_not_decode(int length)
    {
        var payload = new KeyOperationPayload(null, new byte[length], KeyOperationKind.Committed, 1).Encode();

        Assert.Throws<FormatException>(() => KeyOperationPayload.Decode(payload));
        Assert.Throws<FormatException>(() => KeyOperationPayload.Decode(new KeyOperationPayload(null, KeyA, KeyOperationKind.Committed, 1, new byte[length]).Encode()));
    }

    [Fact]
    public void Type_48_is_named_and_keeps_its_reserved_alias()
    {
        Assert.Equal(48, RecordType.KeyOperation);
        Assert.Equal(RecordType.KeyOperation, RecordType.ReservedKeyOperations);
        Assert.Equal("KeyOperation", RecordType.Name(RecordType.KeyOperation));
        Assert.DoesNotContain(RecordType.KeyOperation, RecordType.NodeFacts);
        Assert.Throws<FormatException>(() => NodeFacts.Normalize(RecordType.KeyOperation, new KeyOperationPayload(null, KeyA, 1, 1).Encode()));
    }

    [Theory]
    [InlineData(KeyOperationKind.Committed, "Staged")]
    [InlineData(KeyOperationKind.Activated, "Active")]
    [InlineData(KeyOperationKind.RevocationOnly, "RevocationOnly")]
    [InlineData(KeyOperationKind.Retired, "Retired")]
    [InlineData(KeyOperationKind.Abandoned, "Abandoned")]
    [InlineData(KeyOperationKind.SystemKeyDesignated, null)]
    [InlineData(KeyOperationKind.ChannelIdentityChanged, null)]
    public void Each_operation_names_the_state_it_leaves_the_key_in(ulong operation, string? state)
        => Assert.Equal(state, KeyOperationKind.StateAfter(operation));

    /// <summary>
    /// The signer writes key operations with flags 0; the chain verifies with them in it, and a
    /// signer that starts again over the same files knows the newest operation on each key.
    /// </summary>
    [Fact]
    public async Task Key_operations_are_written_verified_and_read_back_at_the_next_start()
    {
        using var sandbox = new JournalSandbox();
        await using (var journal = Open(sandbox))
        {
            await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyB, KeyOperationKind.Committed, 1, KeyA, "c-1"));
            await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyA, KeyOperationKind.RevocationOnly, 2, KeyB, "c-1"));
            await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyB, KeyOperationKind.Activated, 3, KeyA, "c-1"));
            Assert.Equal(("Active", Convert.ToHexStringLower(KeyA)), await journal.KeyStateAsync(Convert.ToHexStringLower(KeyB), _ => true));
        }

        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        var records = sandbox.Records().Where(r => r.Record.Type == RecordType.KeyOperation).ToList();
        Assert.Equal(3, records.Count);
        Assert.All(records, r => Assert.False(r.Record.NodeAsserted));
        Assert.Equal(new ulong[] { 1, 3, 2 }, records.Select(r => KeyOperationPayload.Decode(r.Record.Payload).KeyOp).ToArray());

        await using var again = Open(sandbox);
        Assert.Equal(("Active", Convert.ToHexStringLower(KeyA)), await again.KeyStateAsync(Convert.ToHexStringLower(KeyB), _ => true));
        Assert.Equal(("RevocationOnly", Convert.ToHexStringLower(KeyB)), await again.KeyStateAsync(Convert.ToHexStringLower(KeyA), _ => true));
        Assert.Equal((null, null), await again.KeyStateAsync(new string('f', 64), _ => true));
    }

    /// <summary>
    /// A designation of the system key (operation 6) recorded twice, as a stop after the record
    /// and before the keystore rows leaves it to be recorded again: the chain verifies with both,
    /// and neither changes what the journal says of either key's state, in the run and at the
    /// next start.
    /// </summary>
    [Fact]
    public async Task A_system_key_designation_recorded_twice_changes_no_key_state()
    {
        using var sandbox = new JournalSandbox();
        var keyA = Convert.ToHexStringLower(KeyA);
        var keyB = Convert.ToHexStringLower(KeyB);
        await using (var journal = Open(sandbox))
        {
            await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyB, KeyOperationKind.Committed, 1, KeyA, "c-1"));
            await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyA, KeyOperationKind.RevocationOnly, 2, KeyB, "c-1"));
            await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyB, KeyOperationKind.Activated, 3, KeyA, "c-1"));
            await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyB, KeyOperationKind.SystemKeyDesignated, 4, KeyA, "c-1"));
            await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyB, KeyOperationKind.SystemKeyDesignated, 5, KeyA, "c-1"));
            Assert.Equal(("Active", keyA), await journal.KeyStateAsync(keyB, _ => true));
        }

        Assert.Null(sandbox.Verify().Fault);
        var designations = sandbox.Records().Where(r => r.Record.Type == RecordType.KeyOperation)
            .Select(r => KeyOperationPayload.Decode(r.Record.Payload)).Where(p => p.KeyOp == KeyOperationKind.SystemKeyDesignated).ToList();
        Assert.Equal(2, designations.Count);

        await using var again = Open(sandbox);
        Assert.Equal(("Active", keyA), await again.KeyStateAsync(keyB, _ => true));
        Assert.Equal(("RevocationOnly", keyB), await again.KeyStateAsync(keyA, _ => true));
    }

    /// <summary>
    /// A restore marker after the operation lets the database's earlier state stand only when the
    /// signer does not hold the other key the operation names; a retirement stands whatever follows.
    /// </summary>
    [Fact]
    public async Task A_restore_after_an_operation_lets_the_database_decide_only_without_the_later_key()
    {
        using var sandbox = new JournalSandbox();
        await using var journal = Open(sandbox);
        await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", KeyA, KeyOperationKind.RevocationOnly, 1, KeyB));
        var retired = Enumerable.Repeat((byte)0x03, 32).ToArray();
        await journal.RecordKeyOperationAsync(new KeyOperationPayload("ca", retired, KeyOperationKind.Retired, 1, KeyB, CrlNumber: 9));
        var keyA = Convert.ToHexStringLower(KeyA);
        var keyB = Convert.ToHexStringLower(KeyB);

        Assert.Equal("RevocationOnly", (await journal.KeyStateAsync(keyA, _ => false)).State);

        await journal.RecordFactAsync(RecordType.RestoreMarker, new RestoreMarkerPayload("archive.enc", "inst", 1, null, 2).Encode());

        Assert.Equal((null, null), await journal.KeyStateAsync(keyA, id => id != keyB));
        Assert.Equal("RevocationOnly", (await journal.KeyStateAsync(keyA, id => id == keyB)).State);
        Assert.Equal("Retired", (await journal.KeyStateAsync(Convert.ToHexStringLower(retired), _ => false)).State);
    }
}
