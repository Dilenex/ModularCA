namespace ModularCA.Keystore.Signing;

/// <summary>The record of the signer channel's identity in the signer's journal.</summary>
public sealed partial class InProcessSigningService
{
    /// <summary>
    /// Writes a channel identity record to this signer's journal when the server key or the
    /// admitted client keys differ from the newest one there
    /// (<see cref="SignerChannelIdentityRecord.RecordIfChangedAsync"/>). Returns whether one was
    /// written; false, writing nothing, for a signer that keeps no journal.
    /// </summary>
    /// <param name="serverKey">SHA-256 of the server certificate's SubjectPublicKeyInfo.</param>
    /// <param name="admittedClientKeys">SHA-256 of each client public key the signer admits.</param>
    /// <exception cref="ModularCA.Journal.JournalUnavailableException">The journal cannot take the record.</exception>
    public Task<bool> RecordChannelIdentityAsync(byte[] serverKey, IEnumerable<byte[]> admittedClientKeys)
        => _journal == null
            ? Task.FromResult(false)
            : SignerChannelIdentityRecord.RecordIfChangedAsync(_journal, serverKey, admittedClientKeys);
}
