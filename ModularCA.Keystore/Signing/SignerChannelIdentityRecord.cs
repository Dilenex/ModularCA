using ModularCA.Journal;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The journal's history of the signer channel's identity (<c>docs/plans/ca-rekey-design.md</c>,
/// section 9.2): at each start the signer role compares the public key of its server certificate
/// and the client keys it admits with the newest <see cref="KeyOperationKind.ChannelIdentityChanged"/>
/// record, and writes a new one (<see cref="RecordType.KeyOperation"/>) when either differs.
/// <c>caKey</c> carries the SHA-256 of the server certificate's SubjectPublicKeyInfo and
/// <see cref="JournalKeys.AdmittedKeys"/> those of the admitted client keys, sorted; no CA is named.
/// Beside the <c>PeerIdentity</c> recorded with each decision, that says which peer was admitted when.
/// </summary>
/// <remarks>
/// The newest record is found by reading the journal's own segments, newest first, and stopping
/// at the first segment that holds one; nothing of <see cref="SignerJournal"/>'s index is used or
/// changed, and these records name no key generation state. A record in a pruned segment is not
/// found, which costs one more record and nothing else.
/// </remarks>
public static class SignerChannelIdentityRecord
{
    /// <summary>
    /// Writes a channel identity record when <paramref name="serverKey"/> or the set
    /// <paramref name="admittedClientKeys"/> differs from the newest one in the journal, or when
    /// there is none. Returns whether one was written.
    /// </summary>
    /// <param name="journal">The signer's journal.</param>
    /// <param name="serverKey">SHA-256 of the server certificate's SubjectPublicKeyInfo, 32 bytes.</param>
    /// <param name="admittedClientKeys">SHA-256 of each admitted client public key, 32 bytes each; order and repeats do not matter.</param>
    /// <exception cref="JournalUnavailableException">The journal cannot be opened or take the record.</exception>
    /// <exception cref="ArgumentException">A hash is not 32 bytes, or no client key is given.</exception>
    public static async Task<bool> RecordIfChangedAsync(SignerJournal journal, byte[] serverKey, IEnumerable<byte[]> admittedClientKeys)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(serverKey);
        ArgumentNullException.ThrowIfNull(admittedClientKeys);
        if (serverKey.Length != JournalFormat.HashLength)
            throw new ArgumentException("The server key is a SHA-256: 32 bytes.", nameof(serverKey));
        var admitted = Admitted(admittedClientKeys);

        journal.EnsureAvailable();
        var last = Newest(JournalLayout.Current(journal.Settings.Directory));
        if (last != null && last.CaKey.AsSpan().SequenceEqual(serverKey)
            && last.AdmittedKeys != null && last.AdmittedKeys.AsSpan().SequenceEqual(admitted))
            return false;

        await journal.RecordKeyOperationAsync(new KeyOperationPayload(
            Ca: null,
            CaKey: serverKey,
            KeyOp: KeyOperationKind.ChannelIdentityChanged,
            Time: JournalFormat.ToMicros(DateTime.UtcNow),
            Version: journal.Settings.Version,
            AdmittedKeys: admitted)).ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// The newest channel identity record in the segments of <paramref name="directory"/>, or
    /// null when there is none. A record whose payload this build cannot read is passed over.
    /// </summary>
    public static KeyOperationPayload? Newest(string directory)
    {
        var segments = JournalReader.ListSegments(directory);
        for (var i = segments.Count - 1; i >= 0; i--)
        {
            KeyOperationPayload? found = null;
            JournalReader.Skim(segments[i], (type, _, load) =>
            {
                if (type != RecordType.KeyOperation)
                    return;
                try
                {
                    var operation = KeyOperationPayload.Decode(load());
                    if (operation.KeyOp == KeyOperationKind.ChannelIdentityChanged)
                        found = operation;
                }
                catch (FormatException)
                {
                }
            });
            if (found != null)
                return found;
        }
        return null;
    }

    /// <summary>The admitted keys as the record carries them: distinct, in ascending byte order, concatenated.</summary>
    /// <exception cref="ArgumentException">A hash is not 32 bytes, or there is none.</exception>
    public static byte[] Admitted(IEnumerable<byte[]> keys)
    {
        var distinct = new SortedDictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var key in keys)
        {
            if (key == null || key.Length != JournalFormat.HashLength)
                throw new ArgumentException("An admitted client key is a SHA-256: 32 bytes.", nameof(keys));
            distinct[Convert.ToHexStringLower(key)] = key;
        }
        if (distinct.Count == 0)
            throw new ArgumentException("The signer admits at least one client key.", nameof(keys));
        return distinct.Values.SelectMany(k => k).ToArray();
    }
}
