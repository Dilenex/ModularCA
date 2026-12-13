using System.Security.Cryptography;
using System.Text;

namespace ModularCA.Shared.Signing;

/// <summary>
/// The signer's journal as the signer reports it: where its chain stands and how much room it
/// has. No record, serial or key is in it.
/// </summary>
/// <param name="Available">Whether the journal can take a record now. False stops issuance and CRL signing: the signer returns nothing it could not record.</param>
/// <param name="Fault">Why it cannot, when it cannot.</param>
/// <param name="Seq">The sequence of the last record flushed.</param>
/// <param name="Hash">The hash of the last record flushed, lower-case hex.</param>
/// <param name="LastCheckpointAtUtc">When the newest checkpoint was written; null when this run of the signer has written none.</param>
/// <param name="UncheckpointedRecords">Records written since the newest checkpoint.</param>
/// <param name="SizeBytes">The bytes the journal's segments take.</param>
/// <param name="FreeBytes">The free space on the volume the journal is on; null when the signer could not read it.</param>
/// <param name="AwaitingRestoreMarkerUntilUtc">
/// When the system key changed, nothing the signer holds explains it, and the journal waits for
/// the node's restore marker: the time the wait ends, after which the change is recorded
/// without an explanation. Null otherwise. The signer signs and records during the wait; only
/// checkpoints are held back.
/// </param>
/// <param name="LowSpaceBytes">The free space below which the signer's settings call the volume low, 0 for never; null from a signer that does not say.</param>
/// <param name="CriticalSpaceBytes">The free space below which the signer's settings call the volume nearly full, 0 for never; null from a signer that does not say.</param>
/// <param name="SetAsideJournals">How many journals lie set aside in the journal's home.</param>
/// <param name="SetAsideBytes">The bytes their files take. They are on the journal's volume when the directory is, and nothing prunes them.</param>
/// <param name="RefusedCrls">The CAs whose newest CRL the signer refused because it leaves out revoked serials, and has not signed one for since; empty when there is none.</param>
/// <param name="Verified">
/// Whether the journal, as it lay on disk when the signer started, verified: its chain, every
/// checkpoint and every key block, under the system key the signer holds. Null while that is
/// still being checked. False does not stop the signer; it stops the journal being used to give
/// revocations back to a database that has lost them.
/// </param>
/// <param name="VerificationFault">Why not, when <paramref name="Verified"/> is false.</param>
/// <param name="VerifiedBytes">
/// How far the verification at the signer's start has got: the bytes of whole records read so
/// far. Null before it has begun; equal to <paramref name="VerifyTotalBytes"/> when it has read
/// to the end.
/// </param>
/// <param name="VerifyTotalBytes">The bytes of the journal's segments as they were when the verification began; null before it has begun.</param>
public sealed record SignerJournalInfo(
    bool Available,
    string? Fault,
    ulong Seq,
    string Hash,
    DateTime? LastCheckpointAtUtc,
    long UncheckpointedRecords,
    long SizeBytes,
    long? FreeBytes,
    DateTime? AwaitingRestoreMarkerUntilUtc = null,
    long? LowSpaceBytes = null,
    long? CriticalSpaceBytes = null,
    int SetAsideJournals = 0,
    long SetAsideBytes = 0,
    IReadOnlyList<SignerJournalRefusedCrl>? RefusedCrls = null,
    bool? Verified = null,
    string? VerificationFault = null,
    long? VerifiedBytes = null,
    long? VerifyTotalBytes = null);

/// <summary>
/// The revocations the signer's journal holds for one CA, for a node whose database may have
/// gone back in time: the entries of the newest full CRL the signer journaled for the CA's key,
/// changed by a delta CRL journaled after it, then by every revocation fact and released hold
/// the node asserted after that CRL, in the order they were recorded. A hold that was released
/// is not in it. One answer carries a part of the list (<paramref name="Entries"/>);
/// <paramref name="Total"/> is the whole.
/// </summary>
/// <param name="CaId">The CA.</param>
/// <param name="Trusted">
/// False when the signer does not answer from its journal: the journal did not verify under the
/// system key the signer holds, or the CA's newest CRL in it is not vouched for by a checkpoint
/// or does not carry a signature that verifies under the CA's key. There are then no entries,
/// and a node must not take anything from the answer.
/// </param>
/// <param name="NotTrustedReason">Why, when <paramref name="Trusted"/> is false.</param>
/// <param name="CrlNumber">The number of the full CRL the list starts from; null when the journal holds none for the CA and the list is facts alone.</param>
/// <param name="CrlSeq">The sequence of that CRL's record in the journal.</param>
/// <param name="Total">How many entries the whole list has.</param>
/// <param name="Entries">The entries asked for, in ascending order of serial.</param>
/// <param name="KeyId">
/// The CA key the answer is for: lower-case hex of the SHA-256 of its SubjectPublicKeyInfo, as
/// <c>CaKeyGenerations.KeyId</c> names it. Each key of a re-keyed CA has a list of its own. Null
/// from a signer older than 0.4.7, which answers for the CA's current key only.
/// </param>
public sealed record SignerJournaledRevocations(Guid CaId, bool Trusted, string? NotTrustedReason, long? CrlNumber, ulong? CrlSeq, int Total,
    IReadOnlyList<SignerJournaledRevocation> Entries, string? KeyId = null);

/// <summary>One revocation the journal holds.</summary>
/// <param name="Serial">The serial: upper-case hex in whole octets, the form the node stores. On the wire to a remote signer it stays in the minimal form (no leading zero), as in 0.4.5, and is brought to this form where it is read.</param>
/// <param name="Reason">The RFC 5280 reason code: the journaled CRL's, or the fact's own. 6 for a hold.</param>
/// <param name="RevokedAtUtc">The revocation date: the journaled CRL's, or the fact's own.</param>
/// <param name="Hold">Whether it is a hold that stands.</param>
/// <param name="Source"><c>crl</c>, <c>delta</c> or <c>fact</c>: where the entry comes from.</param>
/// <param name="SourceNumber">The CRL number, for <c>crl</c> and <c>delta</c>; 0 for a fact.</param>
/// <param name="SourceSeq">The sequence of the journal record it comes from.</param>
public sealed record SignerJournaledRevocation(string Serial, int Reason, DateTime RevokedAtUtc, bool Hold, string Source, long SourceNumber, ulong SourceSeq);

/// <summary>
/// What a node asks of the certificates the signer's journal holds for a CA
/// (<see cref="ISigningService.JournaledCertificatesAsync"/>): either a part of the list in the
/// order of the journal, after a record the node has already looked at, or the records of
/// sequences it names.
/// </summary>
/// <param name="AfterSeq">The list starts after the CA's record with this sequence; 0 for the start.</param>
/// <param name="AfterHash">
/// The hash of that record, lower-case hex, as an earlier answer gave it. When the journal holds
/// no record of the CA with that sequence and hash (another journal, or one that began again),
/// the answer is not anchored and carries no entry.
/// </param>
/// <param name="Take">The most entries to return; the signer returns at most <see cref="MaxEntries"/>, or <see cref="MaxBodies"/> with <paramref name="Bodies"/>.</param>
/// <param name="Bodies">Whether each entry carries the to-be-signed certificate and the signature; without them an entry carries the record's index and what the node passed with the request.</param>
/// <param name="Seqs">The sequences to return, with their bodies, in place of a part of the list; null for a part of the list.</param>
public sealed record SignerJournaledCertificatesQuery(ulong AfterSeq = 0, string? AfterHash = null, int Take = 1000, bool Bodies = false,
    IReadOnlyList<ulong>? Seqs = null)
{
    /// <summary>The most entries an answer without bodies carries.</summary>
    public const int MaxEntries = 1000;

    /// <summary>The most entries an answer with bodies carries.</summary>
    public const int MaxBodies = 100;
}

/// <summary>
/// A part of the certificates the signer's journal holds for one CA, for a node whose database
/// may have lost some of them (<see cref="ISigningService.JournaledCertificatesAsync"/>). A
/// certificate proves itself by the CA's signature, so records the journal does not vouch for
/// are listed too, each saying whether it is vouched for.
/// </summary>
/// <param name="CaId">The CA.</param>
/// <param name="Complete">
/// False when the signer could not read every certificate record of its journal when it
/// started (the journal did not verify to its end): what follows the fault is not listed.
/// </param>
/// <param name="IncompleteReason">Why, when <paramref name="Complete"/> is false.</param>
/// <param name="Anchored">Whether the record the query starts after was found; false means the node starts again from the beginning.</param>
/// <param name="Remaining">How many entries of the CA follow the last one returned.</param>
/// <param name="Entries">The entries, in the order of their records.</param>
public sealed record SignerJournaledCertificates(Guid CaId, bool Complete, string? IncompleteReason, bool Anchored, int Remaining,
    IReadOnlyList<SignerJournaledCertificate> Entries);

/// <summary>One certificate record of the journal.</summary>
/// <param name="Seq">The record's sequence.</param>
/// <param name="RecordHash">The record's hash, lower-case hex.</param>
/// <param name="RecordedAtUtc">When the signer wrote the record.</param>
/// <param name="Vouched">Whether a checkpoint of a key the signer's system key signed for follows the record in its segment, or the signer wrote it in this run. Only then is what the node passed with the request believed.</param>
/// <param name="Serial">The serial: upper-case hex in whole octets, the form the node stores.</param>
/// <param name="NotBeforeUtc">The certificate's notBefore.</param>
/// <param name="NotAfterUtc">The certificate's notAfter.</param>
/// <param name="IsCa">Whether the certificate is a CA's.</param>
/// <param name="CaKey">SHA-256 of the signing key's SubjectPublicKeyInfo, lower-case hex.</param>
/// <param name="CaCert">SHA-256 of the CA certificate current when it was signed, lower-case hex; null when the record names none.</param>
/// <param name="Tbs">The to-be-signed certificate, when bodies were asked for.</param>
/// <param name="Signature">The signature, when bodies were asked for.</param>
/// <param name="Purpose">The signing purpose.</param>
/// <param name="Protocol">The protocol the request came by.</param>
/// <param name="Requester">The requesting account's identifier.</param>
/// <param name="AnswersKind">What the issuance answered: 0 nothing, 1 a pending request, 2 an ACME order, 3 an enrollment transaction; null when the record does not say.</param>
/// <param name="AnswersId">Its identifier.</param>
/// <param name="ReplacesSerial">The serial of the certificate it renews or reissues (stored form).</param>
/// <param name="ReplacesCaKey">SHA-256 of that certificate's issuing key, lower-case hex.</param>
/// <param name="Profile">The certificate profile's identifier.</param>
/// <param name="Space">The space's identifier.</param>
/// <param name="OwnerKind">The owner's kind: 1 user, 2 badge, 3 infrastructure registration.</param>
/// <param name="Owner">The owner's identifier.</param>
/// <param name="Template">The template's identifier.</param>
/// <param name="Problem">Set when the signer could not read the record again, or it changed since the signer read it at start; every other member is then empty.</param>
public sealed record SignerJournaledCertificate(
    ulong Seq, string RecordHash, DateTime RecordedAtUtc, bool Vouched,
    string Serial, DateTime NotBeforeUtc, DateTime NotAfterUtc, bool IsCa,
    string CaKey, string? CaCert,
    byte[]? Tbs = null, byte[]? Signature = null,
    string? Purpose = null, string? Protocol = null, string? Requester = null,
    ulong? AnswersKind = null, string? AnswersId = null,
    string? ReplacesSerial = null, string? ReplacesCaKey = null,
    string? Profile = null, string? Space = null, ulong? OwnerKind = null, string? Owner = null, string? Template = null,
    string? Problem = null);

/// <summary>
/// A CA for which the signer refused the last full CRL it was offered, because the CRL left out
/// serials that the newest CRL in the journal lists as revoked, or that a revocation the node
/// recorded with the signer after that CRL revokes, and nothing excuses. It stands
/// until the signer signs a full CRL for that CA key, and is forgotten when the signer restarts
/// (the next CRL the node offers brings it back if it still holds).
/// </summary>
/// <param name="CaId">The CA's identifier, when the signing key belongs to a registered CA.</param>
/// <param name="CaKey">SHA-256 of the CA key's SubjectPublicKeyInfo, lower-case hex.</param>
/// <param name="MissingSerials">How many serials the refused CRL left out.</param>
/// <param name="RefusedAtUtc">When the signer last refused.</param>
/// <param name="JournaledCrlNumber">The number of the newest journaled full CRL of the key; -1 when there is none.</param>
public sealed record SignerJournalRefusedCrl(Guid? CaId, string CaKey, int MissingSerials, DateTime RefusedAtUtc, long JournaledCrlNumber);

/// <summary>
/// Every serial a refused CRL left out, for one CA: what the newest full CRL in the signer's
/// journal lists as revoked, or a revocation the node recorded with the signer after that CRL
/// revokes, that the CRL the node last offered did not list, and that is not excused (it was not
/// on hold, it is not shown to be expired, and the database does not hold it as revoked).
/// </summary>
/// <param name="CaId">The CA.</param>
/// <param name="RefusedAtUtc">When the signer last refused a CRL for it.</param>
/// <param name="JournaledCrlNumber">The number of the newest journaled full CRL of the key; -1 when there is none.</param>
/// <param name="Serials">The serials, in ascending order.</param>
public sealed record SignerJournalMissingRevocations(Guid CaId, DateTime RefusedAtUtc, long JournaledCrlNumber, IReadOnlyList<SignerJournalMissingSerial> Serials);

/// <summary>One serial a refused CRL left out, as the journaled CRL lists it, or as the last revocation recorded for it after that CRL gives it.</summary>
/// <param name="Serial">The serial: upper-case hex in whole octets, the form the node stores. On the wire to a remote signer it stays in the minimal form (no leading zero), as in 0.4.5, and is brought to this form where it is read.</param>
/// <param name="Reason">The RFC 5280 reason code the journaled CRL or the recorded revocation gives (6 for a hold); 0 when it gives none.</param>
/// <param name="RevokedAtUtc">The revocation date the journaled CRL or the recorded revocation gives.</param>
public sealed record SignerJournalMissingSerial(string Serial, int Reason, DateTime RevokedAtUtc);

/// <summary>
/// The incarnation value as the journal carries it in every record: SHA-256 of the value's
/// UTF-8 bytes with surrounding white space removed, which is the hash the node stores for its
/// continuity check, so a record matches a continuity event by comparing the two.
/// </summary>
public static class InstanceIncarnationHash
{
    /// <summary>The environment variable an orchestrator sets; the node's continuity check reads the same one.</summary>
    public const string Variable = "MODULARCA__INSTANCE__INCARNATION";

    /// <summary>The hash of <paramref name="value"/>, 32 bytes; all zero for no value.</summary>
    public static byte[] Of(string? value)
        => string.IsNullOrWhiteSpace(value) ? new byte[32] : SHA256.HashData(Encoding.UTF8.GetBytes(value.Trim()));

    /// <summary>The hash of the value in this process's environment; all zero when none is set.</summary>
    public static byte[] FromEnvironment() => Of(Environment.GetEnvironmentVariable(Variable));

    /// <summary>The 32 bytes of a hash the node stores as hex; all zero for null, empty or malformed text.</summary>
    public static byte[] FromStoredHex(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex) || hex.Trim().Length != 64)
            return new byte[32];
        try { return Convert.FromHexString(hex.Trim()); }
        catch (FormatException) { return new byte[32]; }
    }
}
