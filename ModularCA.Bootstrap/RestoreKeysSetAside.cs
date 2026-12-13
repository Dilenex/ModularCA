using System.Buffers.Binary;
using System.Text;
using ModularCA.Shared.Signing;
using Npgsql;

namespace ModularCA.Bootstrap;

/// <summary>
/// What a restore would set aside: keys this host holds that the archive does not. A restore puts
/// the archive's keystore files and database in place of this host's, so a CA, a key generation
/// or an SSH CA key created after the archive was taken (or, on a new host, by its own install)
/// is no longer named by the restored database, and its key is no longer in the live keystore.
/// Nothing is destroyed: the replaced keystore files are kept beside the restored ones as
/// <c>&lt;name&gt;.bak.&lt;timestamp&gt;</c>, the pre-restore snapshot holds them and the live
/// database, and a key in an HSM stays in the HSM. This finds them before anything changes, so
/// the restore can name them and ask for them to be accepted.
/// </summary>
/// <remarks>
/// <para>
/// Three things are compared. The rows of <c>CertificateAuthorities</c>, <c>CaKeyGenerations</c>
/// and <c>SshCaKeys</c>, by id: the live database's against the archive's dump, read with
/// <c>pg_restore --data-only --table</c> to standard output, so no database is written. And the
/// keystore files: one the archive lacks, or one whose entry count is lower in the archive than
/// on this host. A keystore re-encrypts every entry on every write, so entries have no identity
/// outside the keystore; the count, read from the file's header, is what can be compared without
/// unlocking it.
/// </para>
/// </remarks>
internal static class RestoreKeysSetAside
{
    /// <summary>A CA row, as far as the comparison needs it.</summary>
    internal sealed record CaRow(Guid Id, string Name, string? Label, bool IsDeleted);

    /// <summary>A key generation row, as far as the comparison needs it.</summary>
    internal sealed record KeyGenerationRow(Guid Id, Guid CaId, int Generation, string KeyId, string KeyAlgorithm, string State, string KeyStorageType, string? HsmKeyLabel);

    /// <summary>An SSH CA key row, as far as the comparison needs it.</summary>
    internal sealed record SshKeyRow(Guid Id, string Name, string KeyType, string KeyStorage);

    /// <summary>The key rows of one database.</summary>
    internal sealed record Inventory(IReadOnlyList<CaRow> Cas, IReadOnlyList<KeyGenerationRow> Generations, IReadOnlyList<SshKeyRow> SshKeys)
    {
        /// <summary>A database with none.</summary>
        public static readonly Inventory Empty = new([], [], []);
    }

    /// <summary>What would be set aside, and what differs without anything being set aside.</summary>
    /// <param name="SetAside">One line per CA, key generation, SSH CA key or keystore whose keys the restore sets aside.</param>
    /// <param name="Notes">Keystore files that differ from the archive's without holding more keys.</param>
    internal sealed record Finding(IReadOnlyList<string> SetAside, IReadOnlyList<string> Notes);

    /// <summary>
    /// Compares this host's key rows and keystore files with the archive's and returns what the
    /// restore would set aside. Pure: the callers read both sides.
    /// </summary>
    /// <param name="live">This host's key rows.</param>
    /// <param name="archive">The archive's key rows.</param>
    /// <param name="liveKeystores">This host's keystore files, as the signer exported them.</param>
    /// <param name="archiveKeystores">The archive's keystore files by name.</param>
    internal static Finding Compare(Inventory live, Inventory archive,
        IReadOnlyList<(string Name, byte[] Bytes)> liveKeystores, IReadOnlyDictionary<string, byte[]> archiveKeystores)
    {
        var setAside = new List<string>();
        var notes = new List<string>();

        var archiveCas = archive.Cas.Select(c => c.Id).ToHashSet();
        var liveCaNames = live.Cas.ToDictionary(c => c.Id, Describe);
        foreach (var ca in live.Cas.Where(c => !archiveCas.Contains(c.Id)).OrderBy(c => c.Name, StringComparer.Ordinal))
            setAside.Add($"CA {Describe(ca)}{(ca.IsDeleted ? " (deleted)" : "")}: the archive does not have it.");

        var archiveGenerations = archive.Generations.Select(g => g.Id).ToHashSet();
        foreach (var g in live.Generations.Where(g => !archiveGenerations.Contains(g.Id))
                     .OrderBy(g => liveCaNames.GetValueOrDefault(g.CaId), StringComparer.Ordinal).ThenBy(g => g.Generation))
        {
            var ca = liveCaNames.TryGetValue(g.CaId, out var name) ? name : g.CaId.ToString("D");
            var where = string.Equals(g.KeyStorageType, "Software", StringComparison.OrdinalIgnoreCase)
                ? ""
                : $"; its key stays in the {g.KeyStorageType}{(string.IsNullOrWhiteSpace(g.HsmKeyLabel) ? "" : $" under the label '{g.HsmKeyLabel}'")}";
            setAside.Add($"CA {ca}, key generation {g.Generation} ({g.KeyAlgorithm}, {g.State}, key {Short(g.KeyId)}): the archive does not have it{where}.");
        }

        var archiveSsh = archive.SshKeys.Select(k => k.Id).ToHashSet();
        foreach (var key in live.SshKeys.Where(k => !archiveSsh.Contains(k.Id)).OrderBy(k => k.Name, StringComparer.Ordinal))
            setAside.Add($"SSH CA key '{key.Name}' ({key.KeyType}, kept by {key.KeyStorage}): the archive does not have it.");

        foreach (var (name, bytes) in liveKeystores.OrderBy(k => k.Name, StringComparer.Ordinal))
        {
            var liveCount = EntryCount(bytes);
            if (!archiveKeystores.TryGetValue(name, out var archived))
            {
                if (name == KeyRef.SshKeystore)
                    setAside.Add($"{name}{Entries(liveCount)}: the archive has no SSH keystore; this host's is moved aside as {name}.bak.<timestamp>.");
                else
                    notes.Add($"{name}: the archive has none; this host's is left in place.");
                continue;
            }
            if (bytes.AsSpan().SequenceEqual(archived))
                continue;
            var archivedCount = EntryCount(archived);
            if (liveCount is int l && archivedCount is int a && l > a)
                setAside.Add($"{name}: this host's file holds {l} key(s), the archive's {a}; {l - a} would be set aside.");
            else
                notes.Add($"{name}: differs from the archive's{(liveCount is int lc && archivedCount is int ac ? $" ({lc} key(s) here, {ac} in the archive)" : "")}.");
        }
        return new Finding(setAside, notes);
    }

    /// <summary>
    /// The number of entries a keystore file's header gives (MCAKSTR v2 to v4: 8 bytes of magic,
    /// the salt's length and the salt, 12 bytes of scrypt parameters, then the count, little-endian),
    /// or null when the bytes are not a keystore file this can read.
    /// </summary>
    /// <param name="keystore">The file's bytes.</param>
    internal static int? EntryCount(ReadOnlySpan<byte> keystore)
    {
        if (keystore.Length < 10 || !keystore[..7].SequenceEqual("MCAKSTR"u8) || keystore[7] is < 2 or > 4)
            return null;
        int saltLength = BinaryPrimitives.ReadUInt16LittleEndian(keystore.Slice(8, 2));
        var at = 10 + saltLength + 12;
        if (saltLength == 0 || keystore.Length < at + 4)
            return null;
        var count = BinaryPrimitives.ReadInt32LittleEndian(keystore.Slice(at, 4));
        return count < 0 ? null : count;
    }

    /// <summary>The key rows of the live application database; a table it does not have gives none.</summary>
    /// <param name="appConnectionString">The application database.</param>
    internal static async Task<Inventory> ReadLiveAsync(string appConnectionString)
    {
        await using var conn = new NpgsqlConnection(appConnectionString);
        await conn.OpenAsync();
        bool hasCas, hasGenerations, hasSsh;
        await using (var probe = new NpgsqlCommand(
            """SELECT to_regclass('"CertificateAuthorities"') IS NOT NULL, to_regclass('"CaKeyGenerations"') IS NOT NULL, to_regclass('"SshCaKeys"') IS NOT NULL""", conn))
        await using (var reader = await probe.ExecuteReaderAsync())
        {
            await reader.ReadAsync();
            (hasCas, hasGenerations, hasSsh) = (reader.GetBoolean(0), reader.GetBoolean(1), reader.GetBoolean(2));
        }

        var cas = new List<CaRow>();
        if (hasCas)
        {
            await using var cmd = new NpgsqlCommand("""SELECT "Id", "Name", "Label", "IsDeleted" FROM "CertificateAuthorities" """, conn);
            await using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync())
                cas.Add(new CaRow(reader.GetGuid(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2), reader.GetBoolean(3)));
        }
        var generations = new List<KeyGenerationRow>();
        if (hasGenerations)
        {
            await using var cmd = new NpgsqlCommand(
                """SELECT "Id", "CertificateAuthorityId", "Generation", "KeyId", "KeyAlgorithm", "State", "KeyStorageType", "HsmKeyLabel" FROM "CaKeyGenerations" """, conn);
            await using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync())
                generations.Add(new KeyGenerationRow(reader.GetGuid(0), reader.GetGuid(1), reader.GetInt32(2), reader.GetString(3), reader.GetString(4),
                    reader.GetString(5), reader.GetString(6), reader.IsDBNull(7) ? null : reader.GetString(7)));
        }
        var ssh = new List<SshKeyRow>();
        if (hasSsh)
        {
            await using var cmd = new NpgsqlCommand("""SELECT "Id", "Name", "KeyType", "KeyStorage" FROM "SshCaKeys" """, conn);
            await using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync())
                ssh.Add(new SshKeyRow(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3)));
        }
        return new Inventory(cas, generations, ssh);
    }

    /// <summary>
    /// The key rows of a custom-format dump, read with <c>pg_restore --data-only --table</c>
    /// writing to standard output: no database is contacted. Throws <see cref="InvalidOperationException"/>
    /// with the tool's message when <c>pg_restore</c> cannot read the dump.
    /// </summary>
    /// <param name="dumpFile">The application database's dump from the archive.</param>
    /// <param name="timeoutMs">How long each <c>pg_restore</c> run may take.</param>
    internal static async Task<Inventory> ReadDumpAsync(string dumpFile, int timeoutMs)
    {
        var cas = (await TableAsync(dumpFile, "CertificateAuthorities", timeoutMs))
            .Select(r => new CaRow(Guid.Parse(r["Id"]!), r.GetValueOrDefault("Name") ?? "", r.GetValueOrDefault("Label"), r.GetValueOrDefault("IsDeleted") == "t"))
            .ToList();
        var generations = (await TableAsync(dumpFile, "CaKeyGenerations", timeoutMs))
            .Select(r => new KeyGenerationRow(Guid.Parse(r["Id"]!), Guid.Parse(r["CertificateAuthorityId"]!), int.Parse(r["Generation"]!, System.Globalization.CultureInfo.InvariantCulture),
                r.GetValueOrDefault("KeyId") ?? "", r.GetValueOrDefault("KeyAlgorithm") ?? "", r.GetValueOrDefault("State") ?? "",
                r.GetValueOrDefault("KeyStorageType") ?? "Software", r.GetValueOrDefault("HsmKeyLabel")))
            .ToList();
        var ssh = (await TableAsync(dumpFile, "SshCaKeys", timeoutMs))
            .Select(r => new SshKeyRow(Guid.Parse(r["Id"]!), r.GetValueOrDefault("Name") ?? "", r.GetValueOrDefault("KeyType") ?? "", r.GetValueOrDefault("KeyStorage") ?? ""))
            .ToList();
        return new Inventory(cas, generations, ssh);
    }

    /// <summary>The rows of one table of a dump, by column name.</summary>
    private static async Task<IReadOnlyList<IReadOnlyDictionary<string, string?>>> TableAsync(string dumpFile, string table, int timeoutMs)
    {
        int exit;
        string stdout, stderr;
        try
        {
            (exit, stdout, stderr) = await BackupRestore.RunPostgresToolAsync("pg_restore",
                ["--data-only", $"--table={table}", "--file=-", dumpFile], pgPassFile: null, timeoutMs);
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            throw new InvalidOperationException($"pg_restore could not be started ({ex.Message})");
        }
        if (exit != 0)
            throw new InvalidOperationException($"pg_restore exited {exit} reading {table}: {stderr.Trim()}");
        return ParseCopiedRows(stdout, table);
    }

    /// <summary>
    /// The rows of the <c>COPY ... "<paramref name="table"/>" (columns) FROM stdin;</c> block in a
    /// script <c>pg_restore</c> printed, each by column name: <c>\N</c> is null, and the text
    /// format's backslash escapes are undone. No such block gives no rows.
    /// </summary>
    /// <param name="script">The script.</param>
    /// <param name="table">The table's name, as it is quoted in the script.</param>
    internal static IReadOnlyList<IReadOnlyDictionary<string, string?>> ParseCopiedRows(string script, string table)
    {
        var rows = new List<IReadOnlyDictionary<string, string?>>();
        string[]? columns = null;
        var quoted = $"\"{table}\" (";
        foreach (var raw in script.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (columns == null)
            {
                var at = line.IndexOf(quoted, StringComparison.Ordinal);
                if (!line.StartsWith("COPY ", StringComparison.Ordinal) || at < 0 || !line.TrimEnd().EndsWith(") FROM stdin;", StringComparison.Ordinal))
                    continue;
                var list = line[(at + quoted.Length)..line.LastIndexOf(") FROM stdin;", StringComparison.Ordinal)];
                columns = list.Split(',').Select(c => c.Trim().Trim('"')).ToArray();
                continue;
            }
            if (line == "\\.")
                break;
            var fields = line.Split('\t');
            var row = new Dictionary<string, string?>(StringComparer.Ordinal);
            for (var i = 0; i < columns.Length && i < fields.Length; i++)
                row[columns[i]] = fields[i] == "\\N" ? null : Unescape(fields[i]);
            rows.Add(row);
        }
        return rows;
    }

    /// <summary>Undoes the backslash escapes of PostgreSQL's COPY text format.</summary>
    private static string Unescape(string field)
    {
        if (!field.Contains('\\'))
            return field;
        var text = new StringBuilder(field.Length);
        for (var i = 0; i < field.Length; i++)
        {
            if (field[i] != '\\' || i + 1 == field.Length)
            {
                text.Append(field[i]);
                continue;
            }
            var next = field[++i];
            text.Append(next switch { 't' => '\t', 'n' => '\n', 'r' => '\r', 'b' => '\b', 'f' => '\f', 'v' => '\v', _ => next });
        }
        return text.ToString();
    }

    /// <summary>A CA as the operator knows it: its name, and its label when it has one.</summary>
    private static string Describe(CaRow ca) => string.IsNullOrWhiteSpace(ca.Label) ? $"'{ca.Name}'" : $"'{ca.Name}' ({ca.Label})";

    /// <summary>The first 16 hex digits of a key id.</summary>
    private static string Short(string keyId) => keyId.Length > 16 ? keyId[..16] + "…" : keyId;

    /// <summary>" (N key(s))", or nothing when the count is not known.</summary>
    private static string Entries(int? count) => count is int n ? $" ({n} key(s))" : "";
}
