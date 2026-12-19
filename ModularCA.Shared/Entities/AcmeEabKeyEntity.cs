using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// Pre-shared HMAC key for ACME External Account Binding (RFC 8555 section 7.3.4).
/// Admins create these keys and distribute them to clients who must
/// include the EAB MAC in their newAccount request. The key is kept sealed by the signer
/// (<see cref="HmacKeyWrapped"/>), and its material is erased once it has bound an account.
/// </summary>
[Table("AcmeEabKeys")]
public class AcmeEabKeyEntity
{
    /// <summary>
    /// Unique identifier for this EAB key record.
    /// </summary>
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>
    /// The key identifier distributed to ACME clients for use in the EAB binding.
    /// </summary>
    [Required]
    [MaxLength(255)]
    public string KeyId { get; set; } = string.Empty;

    /// <summary>
    /// The base64url-encoded HMAC key in the clear, as a build before 0.4.7 stored it. Kept only
    /// on an unused key from such a build until the start-time pass seals it into
    /// <see cref="HmacKeyWrapped"/>, which clears this in the same statement; null on every key
    /// created since and on every used key.
    /// </summary>
    public string? HmacKey { get; set; }

    /// <summary>
    /// The HMAC key sealed by the signer (<c>SecretKind.AcmeEabKey</c>), as the base64 text of
    /// the envelope, the way a CMP shared secret is kept. Null once the key has bound an account,
    /// and on an older key the start-time pass has not sealed yet.
    /// </summary>
    [MaxLength(1024)]
    public string? HmacKeyWrapped { get; set; }

    /// <summary>
    /// The CA the key is accepted at, or null for a key accepted at every CA, as every key created
    /// before keys were bound to one is. A key presented at another CA is refused as an unknown key.
    /// </summary>
    public Guid? CertificateAuthorityId { get; set; }

    /// <summary>
    /// Optional human-readable description for administrative identification.
    /// </summary>
    [MaxLength(255)]
    public string? Description { get; set; }

    /// <summary>
    /// Whether this EAB key has already been consumed by an account registration.
    /// </summary>
    public bool IsUsed { get; set; } = false;

    /// <summary>
    /// Timestamp when the key was consumed during account creation.
    /// </summary>
    public DateTime? UsedAt { get; set; }

    /// <summary>
    /// The ACME account that consumed this EAB key.
    /// </summary>
    public Guid? UsedByAccountId { get; set; }

    /// <summary>
    /// Timestamp when the EAB key was created.
    /// </summary>
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Optional expiration date after which the key can no longer be used.
    /// </summary>
    public DateTime? ExpiresAt { get; set; }
}
