using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// Keystore metadata row stored in the app database. Tracks the password blob, scrypt
/// parameters, and the SHA-256 SPKI fingerprint of the CA certificate
/// expected to have signed the keystore file so <see cref="ModularCA.Keystore.Services.KeystoreService"/>
/// can reject tamper-resigning by any other CA in the database.
/// </summary>
[Table("Keystores")]
public class KeystoreEntryEntity
{
    public int Id { get; set; }
    public string Name { get; set; } = default!;

    // A `PassHash` column used to sit here: an unsalted, single-round SHA-256 of the keystore
    // master passphrase. Nothing ever read it. It was a standing offline-cracking target on the
    // one secret that unwraps every CA private key, bought nothing, and is removed by the
    // DropKeystorePassHash migration.

    [Required]
    public byte[] Passblob { get; set; } = Array.Empty<byte>();
    public int ScryptN { get; set; }
    public int ScryptR { get; set; }
    public int ScryptP { get; set; }
    public string Salt { get; set; } = default!;
    public DateTime CreatedAt { get; set; }
    public DateTime? ExpiresAt { get; set; }
    public bool Enabled { get; set; }

    /// <summary>
    /// SHA-256 fingerprint of the SubjectPublicKeyInfo DER of the keystore-signing
    /// CA. Populated by the bootstrap flow once the System Signing CA is issued. When present,
    /// <see cref="ModularCA.Keystore.Services.KeystoreService"/> requires every file-level
    /// signature to validate against exactly this cert, not any CA in the database.
    /// Stored as lowercase hex (64 chars) for easy diffing. Null on legacy rows.
    /// </summary>
    [MaxLength(64)]
    public string? SigningCaSpkiSha256 { get; set; }

    /// <summary>
    /// The MAC that seals this row, keyed by a value derived from the keystore's secondary
    /// passphrase (which lives outside the database). Closes the attack where DB-write access
    /// alone could swap the pin for an attacker-controlled CA's fingerprint: forging a matching
    /// MAC requires the secondary passphrase too, which the DB does not have.
    /// <para>
    /// Two forms, told apart by length: version 1 (32 bytes, written up to 0.4.5) is an
    /// HMAC-SHA256 over the pin alone; version 2 (33 bytes, first byte 0x02) also covers the
    /// keystore's name and the fields that open its file, so a row cannot be moved to another
    /// keystore (<see cref="ModularCA.Keystore.Services.KeystoreService.ComputeKeystoreRowMac"/>).
    /// Every writer stores version 2, and the signer rewrites a version 1 MAC at load. A row
    /// with no MAC is refused.
    /// </para>
    /// </summary>
    public byte[]? SigningCaSpkiSha256Mac { get; set; }

    /// <summary>
    /// The SPKI SHA-256 (lowercase hex) of the system signing CA's new key while the system key
    /// moves to it (<c>docs/plans/ca-rekey-design.md</c>, section 9.1 B): from the designation
    /// until the signer's next start has signed every keystore file with the new key and
    /// promoted it to <see cref="SigningCaSpkiSha256"/>. While it is set a loader accepts a file
    /// signed by either key. It counts only under a version 3 pin MAC, which covers it; a row
    /// that carries it under an earlier MAC is refused as altered. Null otherwise.
    /// </summary>
    [MaxLength(64)]
    public string? NextSigningCaSpkiSha256 { get; set; }

    /// <summary>
    /// How many entries the keystore file held at its last verified write or load. A keystore
    /// only grows, so a file with fewer entries is an older copy (a <c>.bak</c>, a snapshot or
    /// an earlier backup) that would silently drop the keys added since, and it is refused.
    /// Covered by the version 2 pin MAC, so it cannot be lowered without the secondary
    /// passphrase. Null on rows from before 0.4.6; the signer records it at the first load.
    /// </summary>
    public int? EntryCount { get; set; }
}
