using System.Buffers.Binary;
using ModularCA.Bootstrap;
using ModularCA.Shared.Signing;
using Xunit;
using static ModularCA.Bootstrap.RestoreKeysSetAside;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// <see cref="RestoreKeysSetAside"/>: a restore set aside, without a word, the keys this host made
/// after the archive was taken. It now names them before anything changes.
/// </summary>
public sealed class RestoreKeysSetAsideTests
{
    private static readonly Guid RootId = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid IssuingId = Guid.Parse("22222222-2222-2222-2222-222222222222");

    /// <summary>A keystore file's header (MCAKSTR v4) with <paramref name="entries"/> entries, and some body.</summary>
    private static byte[] Keystore(int entries, byte fill = 0xA5)
    {
        var bytes = new byte[8 + 2 + 16 + 12 + 4 + 64];
        "MCAKSTR"u8.CopyTo(bytes);
        bytes[7] = 4;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8), 16);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(8 + 2 + 16 + 12), entries);
        bytes.AsSpan(8 + 2 + 16 + 12 + 4).Fill(fill);
        return bytes;
    }

    private static Inventory Host(params KeyGenerationRow[] generations) => new(
        [new CaRow(RootId, "drill-root", "Root", false), new CaRow(IssuingId, "drill-issuing", null, false)],
        generations, []);

    private static KeyGenerationRow Generation(Guid id, Guid ca, int generation, string storage = "Software", string? label = null) =>
        new(id, ca, generation, new string('a', 64), "ML-DSA-65", "Active", storage, label);

    [Fact]
    public void Nothing_is_set_aside_when_the_archive_has_everything_this_host_has()
    {
        var g = Generation(Guid.NewGuid(), RootId, 1);
        var ks = Keystore(2);

        var finding = Compare(Host(g), Host(g), [("ca-certs.keystore", ks)], new Dictionary<string, byte[]> { ["ca-certs.keystore"] = ks });

        Assert.Empty(finding.SetAside);
        Assert.Empty(finding.Notes);
    }

    [Fact]
    public void A_ca_and_a_key_generation_made_after_the_archive_are_named()
    {
        var old = Generation(Guid.NewGuid(), RootId, 1);
        var rekey = Generation(Guid.NewGuid(), RootId, 2);
        var newCaId = Guid.NewGuid();
        var live = new Inventory([.. Host().Cas, new CaRow(newCaId, "made-later", "Later", false)], [old, rekey], []);
        var archive = Host(old);

        var finding = Compare(live, archive, [], new Dictionary<string, byte[]>());

        Assert.Equal(2, finding.SetAside.Count);
        Assert.Contains(finding.SetAside, l => l.StartsWith("CA 'made-later' (Later)", StringComparison.Ordinal));
        Assert.Contains(finding.SetAside, l => l.Contains("'drill-root' (Root), key generation 2") && l.Contains("ML-DSA-65"));
    }

    [Fact]
    public void A_key_in_an_hsm_is_said_to_stay_there_under_its_label()
    {
        var hsm = Generation(Guid.NewGuid(), IssuingId, 3, storage: "Pkcs11", label: "issuing-g3");

        var finding = Compare(Host(hsm), Host(), [], new Dictionary<string, byte[]>());

        Assert.Contains("its key stays in the Pkcs11 under the label 'issuing-g3'", Assert.Single(finding.SetAside));
    }

    [Fact]
    public void An_ssh_ca_key_the_archive_lacks_is_named()
    {
        var live = Host() with { SshKeys = [new SshKeyRow(Guid.NewGuid(), "hosts", "ed25519", "Signer")] };

        var finding = Compare(live, Host(), [], new Dictionary<string, byte[]>());

        Assert.Equal("SSH CA key 'hosts' (ed25519, kept by Signer): the archive does not have it.", Assert.Single(finding.SetAside));
    }

    [Fact]
    public void A_keystore_with_more_entries_here_than_in_the_archive_is_set_aside()
    {
        var finding = Compare(Host(), Host(),
            [("ca-certs.keystore", Keystore(5))],
            new Dictionary<string, byte[]> { ["ca-certs.keystore"] = Keystore(3) });

        Assert.Equal("ca-certs.keystore: this host's file holds 5 key(s), the archive's 3; 2 would be set aside.", Assert.Single(finding.SetAside));
    }

    [Fact]
    public void A_keystore_that_only_differs_is_a_note_and_not_set_aside()
    {
        var finding = Compare(Host(), Host(),
            [("ca-certs.keystore", Keystore(3, 0x11)), ("ca-trust.keystore", Keystore(1))],
            new Dictionary<string, byte[]> { ["ca-certs.keystore"] = Keystore(3, 0x22) });

        Assert.Empty(finding.SetAside);
        Assert.Contains("ca-certs.keystore: differs from the archive's (3 key(s) here, 3 in the archive).", finding.Notes);
        Assert.Contains("ca-trust.keystore: the archive has none; this host's is left in place.", finding.Notes);
    }

    [Fact]
    public void An_ssh_keystore_the_archive_lacks_is_set_aside()
    {
        var finding = Compare(Host(), Host(), [(KeyRef.SshKeystore, Keystore(2))], new Dictionary<string, byte[]>());

        Assert.Contains("(2 key(s))", Assert.Single(finding.SetAside));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    public void The_entry_count_is_read_from_the_header(int entries)
    {
        Assert.Equal(entries, EntryCount(Keystore(entries)));
    }

    [Fact]
    public void A_file_that_is_not_a_keystore_has_no_entry_count()
    {
        Assert.Null(EntryCount("not a keystore at all"u8));
        Assert.Null(EntryCount(Keystore(1).AsSpan(0, 20)));
        var oldVersion = Keystore(1);
        oldVersion[7] = 1;
        Assert.Null(EntryCount(oldVersion));
    }

    [Fact]
    public void The_rows_of_a_copy_block_are_read_by_column_with_nulls_and_escapes()
    {
        var script = string.Join("\n",
            "--",
            "-- PostgreSQL database dump",
            "SET statement_timeout = 0;",
            "COPY public.\"Other\" (\"Id\") FROM stdin;",
            "x",
            "\\.",
            "COPY public.\"CertificateAuthorities\" (\"Id\", \"Name\", \"Label\", \"IsDeleted\") FROM stdin;",
            $"{RootId}\tdrill\\troot\t\\N\tf",
            $"{IssuingId}\tback\\\\slash\tIss\tt",
            "\\.",
            "");

        var rows = ParseCopiedRows(script, "CertificateAuthorities");

        Assert.Equal(2, rows.Count);
        Assert.Equal(RootId.ToString(), rows[0]["Id"]);
        Assert.Equal("drill\troot", rows[0]["Name"]);
        Assert.Null(rows[0]["Label"]);
        Assert.Equal("back\\slash", rows[1]["Name"]);
        Assert.Equal("t", rows[1]["IsDeleted"]);
        Assert.Empty(ParseCopiedRows(script, "CaKeyGenerations"));
    }
}
