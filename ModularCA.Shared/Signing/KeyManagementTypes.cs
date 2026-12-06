namespace ModularCA.Shared.Signing;

/// <summary>
/// What kind of key a stored private key is, decided from what the database already records
/// about the certificate it belongs to. The signer's policy is a table over this and
/// <see cref="SigningPurpose"/>.
/// </summary>
public enum KeyKind
{
    /// <summary>Nothing in the database says what this key is for. It signs nothing.</summary>
    Unknown,

    /// <summary>
    /// The key of a certificate authority: a <c>CertificateAuthorities</c> row names its
    /// certificate, or a key generation of the CA that is not active names it as its head. What
    /// such a key signs depends on its state as well (<c>docs/plans/ca-rekey-design.md</c>, section 6).
    /// </summary>
    Ca,

    /// <summary>The key of a CA's delegated OCSP responder certificate.</summary>
    OcspResponder,

    /// <summary>The key of a CA's timestamp authority certificate.</summary>
    Tsa,

    /// <summary>The key of a CA's CMP protection certificate.</summary>
    CmpSigner,

    /// <summary>The key of an end-entity certificate: held only so it can be exported to its holder.</summary>
    EndEntity,

    /// <summary>
    /// The key of an SSH certificate authority, held in <see cref="KeyRef.SshKeystore"/>: every
    /// key in that keystore is of this kind and no other key is. It signs nothing through
    /// <see cref="ISigningService.SignAsync"/>, for any purpose: an SSH certificate is built and
    /// signed by the signer from its fields (<see cref="ISigningService.SignSshCertificateAsync"/>,
    /// stage 2 of <c>ssh-keystore.md</c>), never from bytes the node supplies. It decrypts
    /// nothing and is never exported as PKCS#12.
    /// </summary>
    SshCa,
}

/// <summary>
/// What a caller asks the signer to generate: the algorithm and size or curve, an optional
/// label for backends that name their objects, such as PKCS#11 tokens, and what the key is for.
/// </summary>
/// <param name="Algorithm">The key algorithm: <c>RSA</c>, <c>ECDSA</c>, <c>Ed25519</c>, <c>ML-DSA</c> and so on.</param>
/// <param name="SizeOrCurve">The RSA modulus size or the named curve, as the key policy already spells them.</param>
/// <param name="Label">A label for the key object on a backend that has one, or null.</param>
/// <param name="Usage">
/// What the key is for: <see cref="X509Usage"/> (empty, the default) for a key that will belong
/// to an X.509 certificate, <see cref="SshUsage"/> for an SSH CA key, which is minted in
/// <see cref="KeyRef.SshKeystore"/> and may only be Ed25519, ECDSA P-256, P-384 or P-521, or
/// RSA of at least 2048 bits, <see cref="RekeyUsage"/> for the new key of an existing CA. Any
/// other value is refused.
/// </param>
public sealed record KeySpec(string Algorithm, string SizeOrCurve, string? Label = null, string Usage = KeySpec.X509Usage)
{
    /// <summary>The usage of a key that will belong to an X.509 certificate.</summary>
    public const string X509Usage = "";

    /// <summary>The usage of an SSH CA key.</summary>
    public const string SshUsage = "ssh";

    /// <summary>
    /// The usage of the new key of an existing X.509 CA (<c>docs/plans/ca-rekey-design.md</c>,
    /// section 7): generated under a ceremony context that names the CA being re-keyed, held
    /// pending, certified only under <see cref="SigningPurpose.CaRekey"/> and committed only to the
    /// head certificate of that CA's pending key generation. A signer older than this usage
    /// refuses it before generating anything.
    /// </summary>
    public const string RekeyUsage = "ca-rekey";
}

/// <summary>
/// A key the signer just generated: the reference the caller keeps, and the DER-encoded
/// SubjectPublicKeyInfo it needs to build a certificate or request around.
/// </summary>
/// <param name="Key">The reference to the new key.</param>
/// <param name="PublicKeyDer">The public half, DER-encoded SubjectPublicKeyInfo.</param>
public sealed record GeneratedKey(KeyRef Key, byte[] PublicKeyDer);

/// <summary>
/// Key material offered to the signer for import, wrapped so that it never crosses the contract
/// in the clear once the signer is remote.
/// </summary>
/// <param name="Wrapped">The wrapped key bytes. The signer zeroes them once it has parsed them.</param>
/// <param name="Format">The wrapping format, for the signer to recognise how to unwrap: <see cref="Pkcs8"/> for one key, <see cref="KeystoreFile"/> for a whole keystore file, <see cref="KeystoreFileAbsent"/> for the statement that there is none.</param>
/// <param name="CertificateId">
/// The certificate the key belongs to; its row must exist and carry the key's public half. For a
/// key offered to <see cref="KeyRef.SshKeystore"/>, the <c>SshCaKeys</c> row it belongs to.
/// Empty for a keystore file.
/// </param>
/// <param name="Keystore">
/// The keystore the material belongs to; the file name for <see cref="KeystoreFile"/>. A PKCS#8
/// key offered to <see cref="KeyRef.SshKeystore"/> is an SSH CA key and is held to the SSH
/// import rules.
/// </param>
public sealed record KeyMaterial(byte[] Wrapped, string Format, Guid CertificateId, string Keystore = KeyRef.DefaultKeystore)
{
    /// <summary>DER-encoded PKCS#8 PrivateKeyInfo, in the clear; the in-process wrapping.</summary>
    public const string Pkcs8 = "pkcs8";

    /// <summary>
    /// A whole keystore file as the signer's persistence keeps it: encrypted under the keystore
    /// passphrases and signed by the pinned signer, so it is already wrapped. This is what a
    /// restore offers under a <see cref="SigningPurpose.Restore"/> or <see cref="SigningPurpose.Bootstrap"/>
    /// context; the signer verifies the signature against the pin before the file replaces the
    /// one in place.
    /// </summary>
    public const string KeystoreFile = "keystore-file";

    /// <summary>
    /// The statement that the state being restored has no keystore file of this name; it carries
    /// no bytes. A restore offers it for <see cref="KeyRef.SshKeystore"/> when its archive holds
    /// none, and the signer then moves a file it keeps under that name aside, as
    /// <c>name.bak.&lt;timestamp&gt;</c>, provided the database has no <c>Keystores</c> row for
    /// it. Such a file cannot be unlocked, and left in place it would leave the signer locked at
    /// its next start. Allowed under <see cref="SigningPurpose.Restore"/> only, and for no other
    /// keystore.
    /// </summary>
    public const string KeystoreFileAbsent = "keystore-file-absent";
}

/// <summary>
/// How an exported key is to be wrapped: PKCS#12 under a password the caller chose, which is
/// how a stored end-entity key is handed to its holder; or, for a backup, the keystore file as
/// it is kept, which is already wrapped under the keystore passphrases.
/// </summary>
/// <param name="Format">The wrapping format, <see cref="Pkcs12"/> for a key, <see cref="KeystoreFile"/> for a whole keystore.</param>
/// <param name="Password">The password the wrapping is placed under; ignored for <see cref="KeystoreFile"/>, whose wrap is the keystore's own.</param>
/// <param name="Chain">
/// Certificates to place beside the key's own in the PKCS#12, DER-encoded, issuer first: the
/// chain the holder needs to present the certificate. Null or empty for the certificate alone.
/// </param>
public sealed record ExportWrap(string Format, string Password, IReadOnlyList<byte[]>? Chain = null)
{
    /// <summary>PKCS#12 under a caller-supplied password.</summary>
    public const string Pkcs12 = "pkcs12";

    /// <summary>
    /// The keystore file the reference names, byte for byte as the signer's persistence keeps
    /// it: encrypted under the keystore passphrases and signed by the pinned signer. Allowed
    /// under <see cref="SigningPurpose.Backup"/> only, and the one export a locked signer
    /// performs, since it hands out no usable key.
    /// </summary>
    public const string KeystoreFile = "keystore-file";

    /// <summary>A backup wrap for a whole keystore file.</summary>
    public static ExportWrap ForKeystoreFile() => new(KeystoreFile, string.Empty);
}

/// <summary>
/// One key the signer holds, as <see cref="ISigningService.ListKeysAsync"/> reports it: the
/// reference, its public half, what kind of key it is and where it lives.
/// </summary>
/// <param name="Key">The reference callers use to sign with it; for an SSH CA key, its <c>SshCaKeys</c> row id in <see cref="KeyRef.SshKeystore"/>.</param>
/// <param name="PublicKeyDer">The public half, DER-encoded SubjectPublicKeyInfo.</param>
/// <param name="Kind">What the database says the key is for; <see cref="KeyKind.SshCa"/> for a key held in <see cref="KeyRef.SshKeystore"/>.</param>
/// <param name="CaId">The <c>CertificateAuthorities</c> row that owns the key, when one does.</param>
/// <param name="SpaceId">The space the owning CA belongs to, when one does.</param>
/// <param name="Backend">Where the key lives: <see cref="SignerHealth.SoftwareBackend"/> or <see cref="SignerHealth.Pkcs11Backend"/>.</param>
/// <param name="Generation">
/// The number of the CA key generation the key belongs to (1 for the key the CA was created with),
/// when one is recorded; null for a key of no generation and from a signer older than the field.
/// </param>
/// <param name="State">
/// The state the signer applies to that generation (<c>Active</c>, <c>Staged</c>,
/// <c>RevocationOnly</c>, <c>Abandoned</c> and so on, as <c>CaKeyGenerationEntity.States</c> names
/// them): the later of what the database records and what the signer itself did, so a signer that
/// activated a key ahead of the database says <c>Active</c>. Null when no generation is recorded
/// and from a signer older than the field, which a caller reads as "not known".
/// </param>
public sealed record KeyInfo(KeyRef Key, byte[] PublicKeyDer, KeyKind Kind, Guid? CaId, Guid? SpaceId, string Backend,
    int? Generation = null, string? State = null);

/// <summary>
/// Which table holds a stored end-entity key: the private key the CA generated before
/// re-download ended, wrapped, on a row. No keystore holds such a key.
/// </summary>
public enum StoredKeyHolder
{
    /// <summary>A <c>Certificates</c> row: the key of an issued end-entity certificate.</summary>
    Certificate,

    /// <summary>A <c>CertificateRequests</c> row: the key of a request, issued or not.</summary>
    CertificateRequest,
}

/// <summary>
/// A reference to a stored end-entity key by the row that holds it, for
/// <see cref="ISigningService.RewrapStoredKeyAsync"/>. The caller holds this and nothing of the
/// key: the signer reads the row itself.
/// </summary>
/// <param name="Holder">The table the row is in.</param>
/// <param name="RowId">The row's id: a <c>Certificates.CertificateId</c> or a <c>CertificateRequests.Id</c>.</param>
public sealed record StoredKeyRef(StoredKeyHolder Holder, Guid RowId)
{
    /// <summary>Renders the reference as <c>holder:row-id</c> for logs and audit rows.</summary>
    public override string ToString() => $"{Holder}:{RowId}";
}

/// <summary>What <see cref="ISigningService.ResealSecretAsync"/> returned for an envelope it did not refuse.</summary>
/// <param name="Wrapped">The envelope to keep: a new version 3 one, or the one offered when it was already current.</param>
/// <param name="Resealed">Whether <paramref name="Wrapped"/> is a new envelope; false when the one offered was already at the current version.</param>
public sealed record ResealedSecret(byte[] Wrapped, bool Resealed);

/// <summary>What <see cref="ISigningService.RewrapStoredKeyAsync"/> did to a row it did not refuse.</summary>
public enum StoredKeyRewrapOutcome
{
    /// <summary>The content key was wrapped with RSA-OAEP; it is now on the passphrase-derived wrap and the row says so.</summary>
    Rewrapped,

    /// <summary>
    /// The row had no wrap marker and its wrapping CA key is not RSA, so its wrap was already
    /// the passphrase-derived one: it opened as that, and the row now says so. No blob changed.
    /// </summary>
    Confirmed,

    /// <summary>The row already said its wrap is the passphrase-derived one. Nothing was read further or written.</summary>
    AlreadyCurrent,
}
