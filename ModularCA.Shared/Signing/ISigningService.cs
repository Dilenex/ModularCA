namespace ModularCA.Shared.Signing;

/// <summary>
/// The only door to a stored private key. Callers hold a <see cref="KeyRef"/>, never a key, and
/// every operation carries a <see cref="SigningContext"/> the signer judges and audits. In
/// process today, behind a mutually authenticated channel tomorrow, with the same contract.
/// </summary>
/// <remarks>
/// The policy the signer applies, keyed on the kind of key and the purpose:
/// <list type="bullet">
/// <item>a CA key signs certificates, CRLs, OCSP, SCEP and CMP responses for its own CA only;</item>
/// <item>
/// a CA key signs the renewed certificate of an existing CA over that CA's existing key under
/// <see cref="SigningPurpose.CaCertificateRenewal"/> and nothing else under it: its own, for a
/// root, or its child's. The certificate must repeat the current one in everything but its
/// serial and validity (and, for an intermediate, where its issuer is found), and where the
/// CA's scope requires a key ceremony an approved <c>RenewCaCertificate</c> ceremony must name
/// that CA, its current certificate and that expiry;
/// </item>
/// <item>
/// a parent CA's active key signs, under <see cref="SigningPurpose.CaRekey"/> and nothing else
/// under it, the certificate that gives its child a new key: a key the signer generated for that
/// re-key (<see cref="KeySpec.RekeyUsage"/>) and still holds uncommitted, with the child's subject
/// and extensions; <see cref="ActivateCaKeyAsync"/> makes that key the child's active key and its
/// earlier key revocation-only, after which the earlier key signs CRLs, OCSP answers and an OCSP
/// responder's certificate for what it issued, and nothing else;
/// </item>
/// <item>a delegated OCSP responder key signs OCSP responses for its own CA only;</item>
/// <item>the TSA key signs timestamp tokens for its own CA only;</item>
/// <item>a CMP protection key signs CMP responses for its own CA only;</item>
/// <item>export is allowed only for end-entity keys and only to a caller holding the export right;</item>
/// <item>generation, commit and retire are allowed only under a ceremony or infrastructure context, import only under a ceremony;</item>
/// <item>a generated key not yet committed signs only under the context that generated it;</item>
/// <item>
/// what is signed is typed: <see cref="SignAsync"/> parses the bytes as the one structure the
/// key and purpose sign and refuses anything else (see <see cref="SignAsync"/>), so a purpose
/// label constrains what a key signs, not only which key signs;
/// </item>
/// <item>
/// an SSH CA key, which is every key in <see cref="KeyRef.SshKeystore"/> and no other, signs
/// nothing through <see cref="SignAsync"/> for any purpose, decrypts nothing, and is never
/// exported as PKCS#12; while it is generated and not yet committed it signs nothing at all;
/// </item>
/// <item>
/// an SSH CA key is generated, committed and retired only under a ceremony context that states
/// the instance as its scope, never under an infrastructure context; it is committed only to
/// an enabled <c>SshCaKeys</c> row that carries its public key, of the enabled SSH CA the
/// context names;
/// </item>
/// <item>
/// a named ceremony licenses only its own kind of key: <c>CreateRootCA</c> and
/// <c>CreateIntermediateCA</c> an X.509 CA key, <c>CreateSshCa</c> an SSH CA key;
/// </item>
/// <item>
/// <see cref="SigningPurpose.SshKeyMigration"/> imports a PKCS#8 key into
/// <see cref="KeyRef.SshKeystore"/> for an <c>SshCaKeys</c> row whose storage is
/// <c>LegacyFile</c> and which carries the key's public key, without a ceremony, and permits
/// nothing else;
/// </item>
/// <item>
/// <see cref="SigningPurpose.SshCertificate"/> permits <see cref="SignSshCertificateAsync"/> and
/// nothing else, and that call is permitted under no other purpose. An SSH CA key signs an
/// SSH certificate the signer builds from the request's fields, and only that: for the SSH CA
/// the context names at instance scope, while its <c>SshCaKeys</c> row still carries its public
/// key, has storage <c>Signer</c> and is enabled, and its CA is an enabled, undeleted SSH CA
/// of the instance; of a type the row permits (<c>IsUserCa</c>, <c>IsHostCa</c>); valid for no
/// longer than the row's <c>MaxValidityHours</c>, from a start close to the signer's own
/// clock; with at least one principal, a non-zero serial, only the known critical options and
/// extensions (none on a host certificate), and a subject key that is Ed25519, ECDSA P-256,
/// P-384 or P-521, or RSA of at least 2048 bits, and is not the CA's own key. The nonce, the
/// signature key and the signature algorithm are the signer's, and the certificate is
/// returned only once its signature verifies under the CA public key;
/// </item>
/// <item>
/// secrets are wrapped and unwrapped under the purposes listed for their
/// <see cref="SecretKind"/>: <see cref="SigningPurpose.Cmp"/> both wraps and unwraps a CMP
/// shared secret, <see cref="SigningPurpose.Certificate"/> wraps a held private key and
/// <see cref="SigningPurpose.Export"/> unwraps one, <see cref="SigningPurpose.AcmeExternalAccount"/>
/// both wraps and unwraps an ACME external account binding key, and nothing else wraps or unwraps anything.
/// </item>
/// <item>
/// <see cref="SigningPurpose.StoredKeyRewrap"/> permits <see cref="RewrapStoredKeyAsync"/> and
/// nothing else, and that call is permitted under no other purpose. It moves the wrap of a
/// stored end-entity key, on its own row, from RSA-OAEP to the passphrase-derived wrap; it
/// re-wraps no key of any other kind and returns no key material.
/// </item>
/// <item>
/// <see cref="SigningPurpose.SecretReseal"/> permits <see cref="ResealSecretAsync"/> and nothing
/// else, and that call is permitted under no other purpose. It takes a sealed secret and
/// returns the same secret sealed under the current derivation; it wraps no new secret and
/// returns none in the clear.
/// </item>
/// </list>
/// Anything else is refused with a <see cref="SigningRefusedException"/>, and every decision,
/// allowed or refused, is written to the signer's own audit before the call returns.
/// </remarks>
public interface ISigningService
{
    /// <summary>
    /// Signs <paramref name="data"/> with the key of <paramref name="key"/> using
    /// <paramref name="algorithm"/>, and returns the raw signature bytes as the algorithm
    /// defines them (PKCS#1 v1.5 for RSA, DER-encoded r/s for ECDSA). A Composite ML-DSA key
    /// (RFC 10073) signs under its own algorithm name only and returns the whole composite
    /// signature, the ML-DSA signature followed by the traditional one, made inside the signer
    /// in this one call with the empty context.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The signer parses <paramref name="data"/> before it signs. It must be exactly one DER
    /// object of the structure the key and purpose sign, and that structure must name
    /// <paramref name="algorithm"/> where it names one:
    /// </para>
    /// <list type="bullet">
    /// <item><see cref="SigningPurpose.Certificate"/>, CA key: a v3 TBSCertificate whose issuer is the CA's subject;</item>
    /// <item><see cref="SigningPurpose.CaCertificateRenewal"/>, CA key: a v3 <c>cA=TRUE</c> TBSCertificate over the key and subject of an existing CA, with that CA's extensions;</item>
    /// <item><see cref="SigningPurpose.Crl"/>, CA key: a TBSCertList whose issuer is the CA's subject;</item>
    /// <item><see cref="SigningPurpose.Ocsp"/>, CA or responder key: a ResponseData whose responder id is the signing key's certificate;</item>
    /// <item><see cref="SigningPurpose.Scep"/>, CA key: CMS signed attributes with content type id-data and a SCEP messageType;</item>
    /// <item><see cref="SigningPurpose.Cmp"/>, CA or CMP signer key: a CMP ProtectedPart;</item>
    /// <item><see cref="SigningPurpose.Tsa"/>, TSA key: CMS signed attributes with content type id-ct-TSTInfo;</item>
    /// <item>
    /// a generated key not yet committed, under its ceremony or infrastructure context: a
    /// PKCS#10 CertificationRequestInfo for its own key; a key generated for a new CA also its
    /// own self-signed CA certificate, and once certified as a CA the non-CA certificates of the
    /// delegated keys generated under the same ceremony.
    /// </item>
    /// </list>
    /// <para>
    /// A certificate asserts keyCertSign, cRLSign, a path length or name constraints only with
    /// <c>cA=TRUE</c>. A <c>cA=TRUE</c> certificate is signed only for a key the signer itself
    /// generated under a ceremony context for a new CA, still holds uncommitted and has not yet
    /// certified as a CA, and within the signing CA's path length. An OCSP-signing certificate
    /// is signed only for a delegated key the signer generated for the signing CA and still
    /// holds uncommitted. Neither is signed for a key from outside the signer, whatever ceremony
    /// the context names: cross-certification and external responders wait for approvals the
    /// signer can verify. Refusals carry <see cref="SigningRefusalReason.UntypedData"/>,
    /// <see cref="SigningRefusalReason.AlgorithmMismatch"/>, <see cref="SigningRefusalReason.IssuerMismatch"/>,
    /// <see cref="SigningRefusalReason.EvidenceRequired"/> or
    /// <see cref="SigningRefusalReason.PurposeNotPermitted"/>, and are audited like any other.
    /// </para>
    /// </remarks>
    /// <exception cref="SigningRefusedException">The key is unknown, policy refuses the purpose or CA, or the data is not what the purpose signs.</exception>
    Task<byte[]> SignAsync(KeyRef key, SignatureAlgorithm algorithm, byte[] data, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Builds an OpenSSH certificate from <paramref name="request"/>, signs it with the SSH CA
    /// key the request names and returns the whole certificate blob; the caller renders
    /// <c>type base64 comment</c> from it. This is the only way an SSH CA key signs anything: the
    /// signer never takes bytes to sign with one, so what it signs is always a certificate it
    /// built and checked itself.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The context must have purpose <see cref="SigningPurpose.SshCertificate"/>, name the SSH CA
    /// the key belongs to and state the instance as its scope. The key must be bound to its
    /// <c>SshCaKeys</c> row in <see cref="KeyRef.SshKeystore"/>, and the row is read on every
    /// call: it must still carry the key's public key, have storage <c>Signer</c> and be
    /// enabled, and its CA must be an enabled, undeleted SSH CA with no space. The row's
    /// <c>IsUserCa</c>, <c>IsHostCa</c> and <c>MaxValidityHours</c> bound the certificate, and
    /// the remaining rules (principals, serial, options, subject key, the start of validity
    /// against the signer's clock) are the signer's own. A key held on a PKCS#11 token is
    /// refused as <see cref="SigningRefusalReason.OperationUnsupported"/> until SSH keys on
    /// tokens are built.
    /// </para>
    /// <para>
    /// The signer makes the nonce, writes the CA public key as the signature key and chooses the
    /// signature algorithm from that key (RSA signs <c>rsa-sha2-512</c>); the request has no
    /// field for any of them. The certificate is returned only once its signature verifies
    /// under the CA public key. Fields that are malformed or break a rule are refused as
    /// <see cref="SigningRefusalReason.UntypedData"/>, and a signature that does not verify as
    /// <see cref="SigningRefusalReason.IntegrityFailure"/>. Every call, allowed or refused, is
    /// audited with the certificate's type, serial, key id, validity and the number of its
    /// principals, never their names, and an issued certificate with its SHA-256.
    /// </para>
    /// </remarks>
    /// <param name="request">The SSH CA key and the certificate's fields.</param>
    /// <param name="context">Who is asking: purpose <see cref="SigningPurpose.SshCertificate"/>, the SSH CA, instance scope.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The certificate blob, as OpenSSH encodes it.</returns>
    /// <exception cref="SigningRefusedException">The key is unknown or not usable, policy refuses the context, the fields break a rule, or the signer in use predates this call.</exception>
    Task<byte[]> SignSshCertificateAsync(SshCertificateRequest request, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts a CMS envelope addressed to the key. SCEP is the only protocol that needs this:
    /// its clients encrypt the request to the CA (RA) certificate. The content is returned only
    /// when it is a PKCS#10 request whose signature verifies. An SSH CA key decrypts nothing.
    /// </summary>
    /// <exception cref="SigningRefusedException">The key is unknown, policy refuses the purpose or CA, or the envelope does not open to a signed PKCS#10 request (<see cref="SigningRefusalReason.UntypedData"/>).</exception>
    Task<byte[]> DecryptAsync(KeyRef key, byte[] enveloped, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Generates a new key inside the signer and returns its reference and public half. Allowed
    /// only under a <see cref="SigningPurpose.Ceremony"/> or <see cref="SigningPurpose.Infrastructure"/> context.
    /// The key has no certificate yet: it is held pending, signs only under the context that
    /// generated it, and is written nowhere until <see cref="CommitKeyAsync"/> binds it to the
    /// certificate row that carries its public key. <see cref="RetireKeyAsync"/> discards it.
    /// With <see cref="KeySpec.SshUsage"/> the key is an SSH CA key: Ed25519, ECDSA P-256, P-384
    /// or P-521, or RSA of at least 2048 bits, generated under a ceremony context at instance
    /// scope only, returned under a reference in <see cref="KeyRef.SshKeystore"/>, and signing
    /// nothing until it is committed to its <c>SshCaKeys</c> row.
    /// </summary>
    /// <exception cref="SigningRefusedException">The context is not a ceremony or infrastructure context, its scope's ceremony policy refuses it, or the spec names a usage or, for an SSH CA key, an algorithm the signer does not generate.</exception>
    Task<GeneratedKey> GenerateKeyAsync(KeySpec spec, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Imports wrapped key material for a certificate row that already exists: a migration from
    /// an older keystore or an HSM import. The pair is persisted at once. Allowed only under a
    /// ceremony context held to the scope of the CA that owns the certificate. Material in the <see cref="KeyMaterial.KeystoreFile"/>
    /// format is a whole keystore file from a backup: it is verified against the pinned signer
    /// and replaces the file in place, under a <see cref="SigningPurpose.Restore"/> or
    /// <see cref="SigningPurpose.Bootstrap"/> context, locked or not, since restoring the
    /// keystore is how a signer comes to hold keys at all. PKCS#8 material offered to
    /// <see cref="KeyRef.SshKeystore"/> is an SSH CA key moving off the node: it is imported
    /// only under <see cref="SigningPurpose.SshKeyMigration"/>, for the <c>SshCaKeys</c> row
    /// <see cref="KeyMaterial.CertificateId"/> names, which must have storage <c>LegacyFile</c>
    /// and carry the key's public key, of the SSH CA the context names at instance scope. That
    /// import can be repeated: offering the key the signer already holds for the row succeeds
    /// and writes nothing, and offering another key for a row it holds a key for is refused.
    /// A whole <see cref="KeyRef.SshKeystore"/> file is restored only into a database that has
    /// its <c>Keystores</c> row, which carries the pin it is verified against. Material in the
    /// <see cref="KeyMaterial.KeystoreFileAbsent"/> format carries no bytes and says that the
    /// state a restore brings has no SSH keystore: under <see cref="SigningPurpose.Restore"/>,
    /// and only while the database has no <c>Keystores</c> row for it, a file the signer still
    /// keeps under that name is moved aside so that it cannot keep the signer locked.
    /// </summary>
    /// <exception cref="SigningRefusedException">The context is not one the format or the keystore allows, the format is not accepted, the certificate or SSH CA key row does not carry the key's public half, a keystore file does not verify, or a keystore declared absent has its row or is not the SSH keystore.</exception>
    Task<KeyRef> ImportKeyAsync(KeyMaterial material, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Commits a key from <see cref="GenerateKeyAsync"/> to the certificate it now belongs to:
    /// the signer checks that certificate row <paramref name="certificateId"/> carries the key's
    /// public half, persists the pair durably, and from then on serves the key under the policy
    /// for its kind, addressed by <c>new KeyRef(certificateId)</c>. The generated reference is
    /// spent. Allowed only under a ceremony or infrastructure context; a key generated for a CA
    /// binds only to a certificate of that CA, and an infrastructure key only to a delegated
    /// signer certificate of the CA the context names. An SSH CA key, whose reference is in
    /// <see cref="KeyRef.SshKeystore"/>, has no certificate: <paramref name="certificateId"/> is
    /// then its <c>SshCaKeys</c> row id, the row must carry the key's public key, be enabled and
    /// have storage <c>Signer</c>, and its CA must be the enabled SSH CA the context names at
    /// instance scope. The key is written to the SSH keystore, which the first such commit
    /// creates, and is addressed from then on by <c>new KeyRef(certificateId, KeyRef.SshKeystore)</c>.
    /// A key generated for X.509 is never committed to an SSH CA key row, nor an SSH CA key to
    /// a certificate.
    /// </summary>
    /// <exception cref="SigningRefusedException">The context is not a ceremony or infrastructure context, no generated key awaits under <paramref name="key"/>, the certificate or SSH CA key row is missing or is not the key's, or it belongs to another CA or scope.</exception>
    Task CommitKeyAsync(KeyRef key, Guid certificateId, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Exports a key wrapped as <paramref name="wrap"/> says. A single key leaves as PKCS#12 only
    /// when it is an end-entity key and the context is <see cref="SigningPurpose.Export"/>; a CA,
    /// responder, TSA, CMP, SSH CA or system key never leaves as PKCS#12, and a PKCS#12 request under
    /// <see cref="SigningPurpose.Backup"/> is refused as
    /// <see cref="SigningRefusalReason.PurposeNotPermitted"/>. The context must name its caller,
    /// and a PKCS#11 key never leaves its token. A certificate the signer holds no key for is refused
    /// as <see cref="SigningRefusalReason.UnknownKey"/>: since re-download ended, a key the CA
    /// generates is delivered once, with the request that carries it, and is not kept. A
    /// reference to a whole keystore (<see cref="KeyRef.ForKeystore"/>) with the
    /// <see cref="ExportWrap.KeystoreFile"/> wrap returns the file as the signer keeps it,
    /// under Backup only, locked or not.
    /// </summary>
    /// <exception cref="SigningRefusedException">The key is unknown, or policy refuses the export.</exception>
    Task<byte[]> ExportKeyAsync(KeyRef key, ExportWrap wrap, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Moves a stored end-entity key off the RSA-OAEP wrap. A version up to 0.2.0 stored a key
    /// the CA generated on its request and certificate rows, with the AES content key wrapped
    /// under the wrapping CA's public key: RSA-OAEP when that key is RSA. Such a wrap opens with
    /// the CA's private key alone. The signer reads the row <paramref name="stored"/> names,
    /// opens the wrap with the CA key it holds, wraps the same content key on the
    /// passphrase-derived path (<c>StoredKeyWrap.Passphrase</c>, bound to the same CA public
    /// key), checks that the new wrap opens to the same private key, and writes the new wrap and
    /// its marker to the row in one statement that changes the row only if it still holds the
    /// wrap that was read. The private key ciphertext is not changed. Nothing of the key, the CA
    /// key or the passphrase leaves the signer, and the caller supplies no bytes.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The context must have purpose <see cref="SigningPurpose.StoredKeyRewrap"/> and name its
    /// caller. Only a stored end-entity key is re-wrapped: a certificate row must classify as
    /// <see cref="KeyKind.EndEntity"/>, and a request row must not be an infrastructure request,
    /// must not be made under a CA certificate profile and, once issued, must have issued an
    /// end-entity certificate. Anything else is refused as
    /// <see cref="SigningRefusalReason.PurposeNotPermitted"/>.
    /// </para>
    /// <para>
    /// A row is left exactly as it is, and the call refused, when: it holds no stored key, or the
    /// CA that wrapped it is not one the signer holds a key for
    /// (<see cref="SigningRefusalReason.UnknownKey"/>); the CA key is on a PKCS#11 token, which
    /// this version does not decrypt with, the signer has no key-wrapping passphrase, or the row
    /// names a wrap this signer does not know (<see cref="SigningRefusalReason.OperationUnsupported"/>);
    /// the stored key is incomplete, does not open, or the row changed while it was being
    /// re-wrapped (<see cref="SigningRefusalReason.IntegrityFailure"/>). The call can be repeated:
    /// a row already on the passphrase-derived wrap answers
    /// <see cref="StoredKeyRewrapOutcome.AlreadyCurrent"/> and is not written.
    /// </para>
    /// <para>
    /// Every call, allowed or refused, is recorded in the signer's audit with the row it named
    /// and, when allowed, the SHA-256 of the wrapped content key the row then holds. It is not a
    /// signature and issues nothing, so the issuance journal has no record of it.
    /// </para>
    /// <para>The default refuses as a signer that predates the call does; a signer that holds keys overrides it.</para>
    /// </remarks>
    /// <param name="stored">The row that holds the stored key.</param>
    /// <param name="context">Who is asking: purpose <see cref="SigningPurpose.StoredKeyRewrap"/>.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>What was done to the row.</returns>
    /// <exception cref="SigningRefusedException">As the remarks say, or the signer in use predates the call.</exception>
    Task<StoredKeyRewrapOutcome> RewrapStoredKeyAsync(StoredKeyRef stored, SigningContext context, CancellationToken cancellationToken = default)
        => Task.FromException<StoredKeyRewrapOutcome>(new SigningRefusedException(SigningRefusalReason.OperationUnsupported, "This signer re-wraps no stored key."));

    /// <summary>
    /// Wraps a secret the node has to keep but cannot hold in the clear, so that the key which
    /// protects it lives in the keystore rather than on the node. This is not
    /// <see cref="ExportKeyAsync"/>: nothing here is a key the signer holds, and the caller names
    /// no key at all. It names what the secret <b>is</b>, with <paramref name="kind"/>, and the
    /// signer decides which key wraps for it and whether this context may ask.
    /// </summary>
    /// <param name="kind">What kind of secret this is; the policy is keyed on it and the purpose.</param>
    /// <param name="secret">The bytes to protect. The signer does not interpret them.</param>
    /// <param name="context">Who is asking and what for.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>
    /// An opaque blob, laid out as <see cref="WrappedSecretEnvelope"/> describes: it names its
    /// own kind and the key that wrapped it, so the key can be rotated and an old blob still
    /// unwraps under the key it names.
    /// </returns>
    /// <exception cref="SigningRefusedException">The purpose may not wrap this kind, the signer is locked, or the wrapping key cannot be derived.</exception>
    Task<byte[]> WrapSecretAsync(SecretKind kind, byte[] secret, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Recovers a secret <see cref="WrapSecretAsync"/> wrapped. The blob says which kind of
    /// secret it holds and which key wrapped it; the caller says nothing about either, so a
    /// caller permitted to unwrap one kind cannot unwrap another by asking differently.
    /// </summary>
    /// <param name="wrapped">The blob as <see cref="WrapSecretAsync"/> returned it.</param>
    /// <param name="context">Who is asking and what for.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="SigningRefusedException">
    /// The blob is not a well-formed envelope, the purpose may not unwrap its kind, the signer
    /// holds no key with the id the blob names, the signer is locked, or the blob does not
    /// authenticate under the key it names.
    /// </exception>
    Task<byte[]> UnwrapSecretAsync(byte[] wrapped, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// <see cref="WrapSecretAsync"/> for a secret that is kept in a named place:
    /// <paramref name="binding"/> names it, and the blob unwraps only for a caller that names the
    /// same place. A blob copied to another row of the same kind is therefore useless there.
    /// </summary>
    /// <param name="kind">What kind of secret this is; the policy is keyed on it and the purpose.</param>
    /// <param name="binding">Where the blob will be kept, for example <c>setting:JWT_Secret</c>.</param>
    /// <param name="secret">The bytes to protect. The signer does not interpret them.</param>
    /// <param name="context">Who is asking and what for.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A version 2 <see cref="WrappedSecretEnvelope"/>, which carries the binding.</returns>
    /// <exception cref="SigningRefusedException">As <see cref="WrapSecretAsync"/>, or the binding is empty or too long.</exception>
    Task<byte[]> WrapBoundSecretAsync(SecretKind kind, string binding, byte[] secret, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Recovers a secret <see cref="WrapBoundSecretAsync"/> wrapped, for the place
    /// <paramref name="binding"/> names. The kind and the wrapping key come out of the blob as in
    /// <see cref="UnwrapSecretAsync"/>; the binding comes from the caller and has to be the one
    /// the blob was wrapped under.
    /// </summary>
    /// <param name="wrapped">The blob as <see cref="WrapBoundSecretAsync"/> returned it.</param>
    /// <param name="binding">Where the caller read the blob from.</param>
    /// <param name="context">Who is asking and what for.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="SigningRefusedException">
    /// As <see cref="UnwrapSecretAsync"/>, or the blob carries no binding, or it was wrapped for
    /// another place.
    /// </exception>
    Task<byte[]> UnwrapBoundSecretAsync(byte[] wrapped, string binding, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Seals again, under the current derivation, a secret that was sealed under a legacy one.
    /// A version 1 or version 2 <see cref="WrappedSecretEnvelope"/> has a key derived from the
    /// keystore key alone; the signer opens it, seals the same secret in a version 3 envelope,
    /// whose key also needs the keystore's secondary passphrase (<see cref="SealedSecretKey"/>),
    /// checks that the new envelope opens to the same secret, and returns the new envelope. The
    /// secret does not leave the signer: an envelope crosses in each direction and nothing else.
    /// The caller replaces the old envelope where it is kept; the signer writes nothing.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The context must have purpose <see cref="SigningPurpose.SecretReseal"/> and name its
    /// caller. Only the kinds the node keeps in its database are re-sealed:
    /// <see cref="SecretKind.CmpSharedSecret"/>, <see cref="SecretKind.SettingSecret"/> and
    /// <see cref="SecretKind.AcmeEabKey"/>; any other kind is refused as <see cref="SigningRefusalReason.PurposeNotPermitted"/>. The
    /// binding is given, and checked, as for <see cref="UnwrapBoundSecretAsync"/>, and the new
    /// envelope carries the same one.
    /// </para>
    /// <para>
    /// An envelope already at the current version is returned as it came, with
    /// <see cref="ResealedSecret.Resealed"/> false. The call is refused, and nothing returned,
    /// when the bytes are no envelope or the signer has no secondary passphrase
    /// (<see cref="SigningRefusalReason.OperationUnsupported"/>), when the signer does not hold
    /// the key the envelope names (<see cref="SigningRefusalReason.UnknownKey"/>), and when the
    /// envelope does not authenticate, was read from another place than it was sealed for, or
    /// the new envelope did not open to the same secret
    /// (<see cref="SigningRefusalReason.IntegrityFailure"/>).
    /// </para>
    /// <para>
    /// Every call, allowed or refused, is recorded in the signer's audit with the hash of the
    /// envelope offered and, when re-sealed, the hash of the envelope returned; never anything
    /// of the secret.
    /// </para>
    /// <para>The default refuses as a signer that predates the call does; a signer that holds keys overrides it.</para>
    /// </remarks>
    /// <param name="wrapped">The envelope as it is kept.</param>
    /// <param name="binding">Where the caller read the envelope from, for a kind that is bound to its place; null otherwise.</param>
    /// <param name="context">Who is asking: purpose <see cref="SigningPurpose.SecretReseal"/>.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The envelope to keep from now on, and whether it is a new one.</returns>
    /// <exception cref="SigningRefusedException">As the remarks say, or the signer in use predates the call.</exception>
    Task<ResealedSecret> ResealSecretAsync(byte[] wrapped, string? binding, SigningContext context, CancellationToken cancellationToken = default)
        => Task.FromException<ResealedSecret>(new SigningRefusedException(SigningRefusalReason.OperationUnsupported, "This signer re-seals no secret."));

    /// <summary>
    /// Lists the keys the signer holds, with their public halves and what kind of key each is.
    /// A context naming a CA lists that CA's keys only. An SSH CA key is listed with kind
    /// <see cref="KeyKind.SshCa"/> under its <c>SshCaKeys</c> row id in
    /// <see cref="KeyRef.SshKeystore"/>, as long as that row still carries its public key.
    /// </summary>
    Task<IReadOnlyList<KeyInfo>> ListKeysAsync(SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Retires a key: it is no longer available to sign with. For a generated key that was not
    /// committed this discards it, which is the undo of a ceremony that failed after generating
    /// it. Allowed only under a ceremony or infrastructure context, and for a generated SSH CA
    /// key only under a ceremony context at instance scope. A committed CA key of a re-key that
    /// was never activated (its key generation staged) is abandoned, under a ceremony context
    /// naming its CA: the signer records that and the key signs nothing from then on. The committed
    /// key of a CA that a re-key replaced (its generation revocation-only) is retired under a
    /// ceremony context naming its CA, under the <c>RetireCaKey</c> ceremony for that generation and
    /// key or the scope's waiver, once the key's newest CRL is its final one (<see cref="FinalCrl"/>):
    /// the signer records the retirement with that CRL's number and refuses the key for everything
    /// after. Either key stays in the keystore file, which has no removal.
    /// </summary>
    /// <exception cref="SigningRefusedException">The key is unknown, the context is not a ceremony or infrastructure context, the key is committed and cannot be retired, or a retirement's ceremony or final CRL is missing.</exception>
    Task RetireKeyAsync(KeyRef key, SigningContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Makes the staged key of a re-key the CA's active key, and the key that was active
    /// revocation-only (<c>docs/plans/ca-rekey-design.md</c>, section 2.3, R3 step 1). The signer
    /// checks that <paramref name="newKey"/> is the head certificate of the CA's staged key
    /// generation and a key it holds, that the CA's active key is the one its row names, and the
    /// ceremony: the approved or executed <c>RekeyCa</c> ceremony that staged the key, or the
    /// scope's waiver. It records both changes in its journal before it answers, and from then on
    /// refuses the earlier key for every certificate but an OCSP responder's. Calling it again
    /// once the change is made succeeds and records nothing more, so a node that stopped before
    /// recording the change can complete it.
    /// </summary>
    /// <param name="newKey">The head certificate of the staged key generation.</param>
    /// <param name="context">Purpose <see cref="SigningPurpose.Ceremony"/>, naming the CA and, when one staged the key, the ceremony.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <remarks>The default refuses as a signer that predates the call does; a signer that holds keys overrides it.</remarks>
    /// <exception cref="SigningRefusedException">As the summary says, or the signer in use predates the call (<see cref="SigningRefusalReason.OperationUnsupported"/>).</exception>
    Task ActivateCaKeyAsync(KeyRef newKey, SigningContext context, CancellationToken cancellationToken = default)
        => Task.FromException(new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
            "This signer activates no re-keyed CA key: it predates CA re-key. Upgrade the signer first."));

    /// <summary>
    /// Designates the system signing CA's new active key as the system key
    /// (<c>docs/plans/ca-rekey-design.md</c>, section 9.1 B): the key that signs the keystore
    /// files, the journal's key block and, from then on, new sealed secrets. The signer checks
    /// that <paramref name="newKey"/> is the head of the system signing CA's active key generation,
    /// recorded active in its journal, that the key pinned now is an earlier key of the same CA,
    /// that both are software keys it holds, that the instance identifier is stored, and that its
    /// journal can take a record and holds no key change back for a restore marker. It records
    /// the designation in its journal (a key operation, op 6), then gives every keystore row the
    /// new key as its next pin in one transaction; the files are signed by the new key and the
    /// pin promoted at the signer's next start, before it serves. Calling it again changes
    /// nothing and says so.
    /// </summary>
    /// <param name="newKey">The head certificate of the system signing CA's active key generation.</param>
    /// <param name="context">Purpose <see cref="SigningPurpose.Ceremony"/>, naming the system signing CA.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <remarks>The default refuses as a signer that predates the call does; a signer that holds keys overrides it.</remarks>
    /// <exception cref="SigningRefusedException">As the summary says, or the signer in use predates the call (<see cref="SigningRefusalReason.OperationUnsupported"/>).</exception>
    Task<SystemKeyDesignationOutcome> DesignateSystemKeyAsync(KeyRef newKey, SigningContext context, CancellationToken cancellationToken = default)
        => Task.FromException<SystemKeyDesignationOutcome>(new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
            "This signer moves no system key: it predates the system signing CA's re-key. Upgrade the signer first."));

    /// <summary>
    /// Reports whether the signer is unlocked, how many keys it holds and which backend holds them.
    /// </summary>
    Task<SignerHealth> HealthAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Records a fact the node asserts in the signer's journal: a revocation, a released hold, a
    /// token spent without a certificate, a restore, a changed incarnation, something disabled.
    /// The record carries flag bit 0, which says the signer did not see the fact happen. The
    /// call returns once the record is flushed to the signer's disk. The node calls it after
    /// the transaction that made the fact true has committed, and from a queue: a failure here
    /// never undoes or stops what the fact describes.
    /// </summary>
    /// <param name="type">The journal's record type number for the fact: 32 revocation, 33 released hold, 34 token spent without a certificate, 35 restore, 36 changed incarnation, 37 disabled, 21 SSH revocation list.</param>
    /// <param name="payload">The fact's payload, as the journal's payload classes encode it.</param>
    /// <param name="context">Who is asking: purpose <see cref="SigningPurpose.JournalFact"/>.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The sequence the record took.</returns>
    /// <exception cref="SigningRefusedException">
    /// The purpose is not <see cref="SigningPurpose.JournalFact"/>, the type is not a fact the
    /// node asserts or the payload is not that fact's (<see cref="SigningRefusalReason.FactNotAccepted"/>),
    /// the journal could not take the record (<see cref="SigningRefusalReason.JournalUnavailable"/>),
    /// or the signer keeps no journal or predates the call (<see cref="SigningRefusalReason.OperationUnsupported"/>).
    /// </exception>
    /// <remarks>The default refuses as a signer that keeps no journal does; a signer that keeps one overrides it.</remarks>
    Task<ulong> RecordFactAsync(ushort type, byte[] payload, SigningContext context, CancellationToken cancellationToken = default)
        => Task.FromException<ulong>(new SigningRefusedException(SigningRefusalReason.OperationUnsupported, "This signer keeps no journal."));

    /// <summary>
    /// Reports the signer's journal: its head, the age of its last checkpoint, its size and the
    /// free space on its volume. It reads what the writer already holds and one figure from the
    /// file system; nothing is signed or written. Null from a signer that keeps no journal (a
    /// locked signer, setup mode) or predates the call.
    /// </summary>
    /// <remarks>The default answers null, as a signer that keeps no journal does.</remarks>
    Task<SignerJournalInfo?> JournalInfoAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<SignerJournalInfo?>(null);

    /// <summary>
    /// Lists every serial the last full CRL the signer refused for <paramref name="caId"/> left
    /// out: revoked on the newest CRL in the journal, absent from the CRL offered, and not
    /// excused. Null when no refusal stands for that CA: the signer signed a full CRL for it
    /// since, never refused one, restarted since it did, keeps no journal, or predates the call.
    /// It reads what the signer holds in memory; nothing is signed or written.
    /// </summary>
    /// <remarks>The default answers null, as a signer that keeps no journal does.</remarks>
    Task<SignerJournalMissingRevocations?> JournalMissingRevocationsAsync(Guid caId, CancellationToken cancellationToken = default)
        => Task.FromResult<SignerJournalMissingRevocations?>(null);

    /// <summary>
    /// Reads, a part at a time, the revocations the signer's journal holds for
    /// <paramref name="caId"/> (<see cref="SignerJournaledRevocations"/>), for a node that makes
    /// again the revocations its database has lost. The signer answers only from a journal it
    /// has verified; otherwise the answer says it is not trusted and carries no entry. Null when
    /// the journal holds nothing for the CA, the signer keeps no journal, or it predates the
    /// call. Nothing is signed or written.
    /// </summary>
    /// <param name="caId">The certificate authority.</param>
    /// <param name="skip">How many entries of the list to pass over.</param>
    /// <param name="take">The most entries to return; the signer returns at most 5,000.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <remarks>The default answers null, as a signer that keeps no journal does.</remarks>
    Task<SignerJournaledRevocations?> JournaledRevocationsAsync(Guid caId, int skip, int take, CancellationToken cancellationToken = default)
        => Task.FromResult<SignerJournaledRevocations?>(null);

    /// <summary>
    /// As <see cref="JournaledRevocationsAsync"/>, for one key of <paramref name="caId"/>: a
    /// re-keyed CA's earlier key keeps its own CRLs and revocations in the journal, and its
    /// newest CRL there is held to that key's signature. The answer names the key it is for
    /// (<see cref="SignerJournaledRevocations.KeyId"/>). Null when the key is not one of the
    /// CA's, the journal holds nothing for it, or the signer keeps no journal.
    /// </summary>
    /// <param name="caId">The certificate authority.</param>
    /// <param name="keyId">The key: lower-case hex of the SHA-256 of its SubjectPublicKeyInfo.</param>
    /// <param name="skip">How many entries of the list to pass over.</param>
    /// <param name="take">The most entries to return; the signer returns at most 5,000.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <remarks>
    /// The default asks <see cref="JournaledRevocationsAsync"/>, which is what a signer older than
    /// 0.4.7 answers whatever key is asked: the current key's list, with no key named. A caller
    /// takes such an answer for the current key only.
    /// </remarks>
    Task<SignerJournaledRevocations?> JournaledRevocationsOfKeyAsync(Guid caId, string keyId, int skip, int take, CancellationToken cancellationToken = default)
        => JournaledRevocationsAsync(caId, skip, take, cancellationToken);

    /// <summary>
    /// Reads, a part at a time, the certificates the signer's journal holds for
    /// <paramref name="caId"/> (<see cref="SignerJournaledCertificates"/>), for a node that writes
    /// back the certificates its database has lost. The signer keeps only the positions of the
    /// records between calls and reads each part from its files. Records the journal does not
    /// vouch for are listed too, marked as such: a certificate proves itself by the CA's
    /// signature, which the node verifies. Null when the signer keeps no journal or predates the
    /// call. Nothing is signed or written.
    /// </summary>
    /// <param name="caId">The certificate authority.</param>
    /// <param name="query">Which part, and whether with the certificates' bodies.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="SigningRefusedException">The journal cannot be read now (<see cref="SigningRefusalReason.JournalUnavailable"/>), or the signer cannot be reached.</exception>
    /// <remarks>The default answers null, as a signer that keeps no journal does.</remarks>
    Task<SignerJournaledCertificates?> JournaledCertificatesAsync(Guid caId, SignerJournaledCertificatesQuery query, CancellationToken cancellationToken = default)
        => Task.FromResult<SignerJournaledCertificates?>(null);
}
