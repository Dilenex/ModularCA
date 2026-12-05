# ML-KEM certificates and key delivery: design

Status: **proposed** (2026-12-04). Roadmap items Q2.2 and Q2.3 of
`docs/plans/post-quantum-roadmap.md`. Nothing here is built. The decisions in section F are the
owner's; the build order is section E. Written from a read of the code on `0.4.7-dev`.

Each claim carries one of three marks:

- **[run]**: executed in memory against `BouncyCastle.Cryptography.dll` 2.7.0 from the NuGet cache
  (the `lib/net461` build; the product loads `lib/net6.0` of the same package, which was not loaded).
- **[read]**: read in source, XML docs or assembly metadata, not executed.
- **[recalled]**: from memory of an RFC or a tool; not verifiable offline.

## Findings that shape the design

1. **BouncyCastle 2.7.0 has no CMS KEM recipient generator or reader.** It has only the ASN.1 type
   `Org.BouncyCastle.Asn1.Cms.KemRecipientInfo`. The CMS for Q2.3 is ours to assemble, and no
   second implementation exists in .NET.
2. **Today's key delivery puts the password and the PKCS#12 in the same TLS session.**
   `DownloadPkcs12` takes `HeldKeyPkcs12Request.Password` in the request body and returns the
   file; `MtlsController.Enroll` returns the password in the `X-Pkcs12-Password` header. Under the
   release's assumption, a recorded session with a classical key exchange (Q0.2 measured secp384r1
   on Windows) yields the private key. This is what Q2.3 fixes.
3. **A KEM key the CA generated and delivered that way is not a safe Q2.3 recipient.** So Q2.3
   only means something once a holder can certify an ML-KEM key they made themselves. That sets
   the build order.
4. **`KeyAlgorithmPolicy.IsAllowed` is shared with CA creation and the signer's key generation.**
   ML-KEM must not be added to it.
5. **`SubjectKeyUsageRules.UnusableMask` would treat a KEM key exactly backwards.** Its default
   branch strips keyEncipherment and keeps digitalSignature.
6. **A request row without a PKCS#10 already exists.** CMP writes a `-----CMP-PUBKEY-----` marker
   into the `CSR` column, and `EnrollmentRequestMaterial.PublicKeyDerBase64` is declared and never
   read.

## 1. What the libraries give

**Package reference.** `BouncyCastle.Cryptography` 2.7.0 in `ModularCA.Shared`, `ModularCA.Core`,
`ModularCA.Keystore`, `ModularCA.Journal` and `ModularCA.Ssh` [read].

**ML-KEM primitives (public types)** [run]:

- `Org.BouncyCastle.Crypto.Parameters.MLKemParameters` with `ml_kem_512`, `ml_kem_768`,
  `ml_kem_1024`, plus `Name`, `Oid`, `ParameterSet`.
- `MLKemKeyGenerationParameters(SecureRandom, MLKemParameters)` and
  `Org.BouncyCastle.Crypto.Generators.MLKemKeyPairGenerator`.
- `Org.BouncyCastle.Crypto.Kems.MLKemEncapsulator(MLKemParameters)` and
  `MLKemDecapsulator(MLKemParameters)`, implementing `IKemEncapsulator` and `IKemDecapsulator`:
  `Init(ICipherParameters)`, `Encapsulate(byte[],int,int,byte[],int,int)`, `EncapsulationLength`,
  `SecretLength`.
- `Org.BouncyCastle.Security.KemUtilities.TryGetEncapsulator(DerObjectIdentifier, out IKemEncapsulator)`.
- `MLKemPublicKeyParameters.FromEncoding`, and `MLKemPrivateKeyParameters.FromSeed(params, seed64)`,
  `FromEncoding`, `GetSeed()`, `GetPublicKey()`, `WithPreferredFormat(Format)`.

Encapsulate then decapsulate agrees for all three sets [run]. Ciphertexts are 768, 1088 and 1568
bytes; the shared secret is 32.

**Encoding** [run]:

- `SubjectPublicKeyInfoFactory` and `PublicKeyFactory` round-trip ML-KEM. OIDs are
  `2.16.840.1.101.3.4.4.1` to `.3`, parameters absent. SubjectPublicKeyInfo is 822, 1206 and 1590
  bytes.
- `PrivateKeyInfoFactory` and `PrivateKeyFactory` round-trip all three private-key forms: seed
  (`[0]`, 64 bytes), expanded key and both. The default is both; PKCS#8 is 1730, 2498 and 3266
  bytes.
- So `KeyCodec` needs no ML-KEM branch: it hands non-composite keys to these factories.

**FIPS 203 input check** [run]. `MLKemPublicKeyParameters.FromEncoding` and
`PublicKeyFactory.CreateKey` refuse a key with a coefficient at or above q and a wrong length.

**Certificates and requests** [run]:

- `X509V3CertificateGenerator` builds a certificate with an ML-KEM-768 subject key under an
  ML-DSA-65 issuer (4,687 bytes); it verifies and reads back as `MLKemPublicKeyParameters`.
- `Asn1SignatureFactory` with an ML-KEM private key throws `InvalidCastException` or
  `FormatException`.
- A PKCS#10 that carries an ML-KEM key and is signed by a different (ML-DSA) key can be built.
  `Pkcs10CertificationRequest.Verify()` on it throws `InvalidCastException`; it does not return
  false.

**CMS** [run]:

- ASN.1 only: `Asn1.Cms.KemRecipientInfo` (rid, kem, kemct, kdf, kekLength, ukm, wrap,
  encryptedKey), `OtherRecipientInfo`, `RecipientInfo(OtherRecipientInfo)`, `EnvelopedData`,
  `AuthEnvelopedData`, `GcmParameters`.
- OIDs present: `id-ori-kem` = `1.2.840.113549.1.9.16.13.3`, HKDF with SHA-256/384/512 =
  `1.2.840.113549.1.9.16.3.28` to `.30`, `IdAes256Wrap`.
- No `KemRecipientInfoGenerator` and no `KemRecipientInformation`. `CmsAuthEnvelopedGenerator` is
  internal. No `CMSORIforKEMOtherInfo` type and no `AsymmetricKeyPackage` type.
- `new CmsEnvelopedData(der).GetRecipientInfos()` on a message with one KEM recipient returns zero
  recipients.
- `HkdfBytesGenerator` and `AesWrapEngine` work (a 32-byte key wraps to 40).

**CMP ASN.1 present** [read]: `CertOrEncCert(EncryptedKey)`, `Crmf.EncryptedKey(EnvelopedData)`,
`PopoPrivKey`, `CertStatus.HashAlg`, `Cmp.KemBMParameter`, `KemCiphertextInfo`, `KemOtherInfo`.

**.NET 10.0.15** [read]:

- `System.Security.Cryptography.MLKem`: `IsSupported`, `GenerateKey`, `ImportPrivateSeed`,
  `ImportEncapsulationKey`, `ImportSubjectPublicKeyInfo`, `ImportPkcs8PrivateKey`, `Encapsulate`,
  `Decapsulate`, `ExportPkcs8PrivateKey`.
- `System.Security.Cryptography.Pkcs` exposes only `KeyTransRecipientInfo` and
  `KeyAgreeRecipientInfo`: `EnvelopedCms` does not do KEMRecipientInfo.
- Not verified: whether any `MLKem` member carries `[Experimental]`, and whether
  `MLKem.IsSupported` is true on the development machine.

**RFCs.** Sure of: RFC 9629 (KEMRecipientInfo), RFC 5083 and 5084 (AuthEnvelopedData, AES-GCM),
RFC 5958 (asymmetric key package), RFC 8619 (HKDF OIDs), RFC 7030 (EST), RFC 8555, RFC 9810 (CMP),
RFC 4211 (CRMF), RFC 9483 (lightweight CMP). Recalled, moderately confident: RFC 9935 (ML-KEM in
X.509), RFC 9936 (ML-KEM in CMS: HKDF-SHA-256 for all three sets; AES-128 wrap for ML-KEM-512,
AES-256 wrap for 768 and 1024), RFC 9883 (statement of possession attribute), RFC 9709 (CEK-HKDF).
Confirm against the texts before pinning.

## 2. The product's seam: what a KEM key breaks

| Place | Today | With a KEM key |
|---|---|---|
| `KeyAlgorithmPolicy.IsAllowed` | No ML-KEM name | Leave it. It gates CA creation, the signer, infrastructure keys, Web TLS and bootstrap |
| `KeyAlgorithmPolicy.IsAllowedPublicKey`, `EnsureSubjectKeyAllowed` | Default branch refuses | Needs an `MLKemPublicKeyParameters` case; CA certificates need a separate refusal |
| `DetectKeyAlgorithm` | "Unknown" | Needs `ML-KEM-768` and the others |
| `ResolveSignatureAlgorithm(name, size)` | `ArgumentException` | Correct; make the message say a KEM key does not sign |
| `ResolveSignatureAlgorithmForKey` | `NotSupportedException` | Correct. Every caller is a signing key |
| `KeyGenerationUtil.GenerateKeyPair` | "Unsupported key algorithm" | Needs an ML-KEM branch, reached only through a new subject-key gate |
| `PrivateKeySignatureFactory` constructor | `InvalidCastException` from BouncyCastle [run] | Refuse cleanly with `InvalidKeyException` |
| `SignatureVerification.VerifyRequest` | Throws `InvalidCastException` [run] | Return false for a KEM subject key |
| `CertificationRequests.CreateSelfSigned` | Cannot work | KEM paths must not call it |
| `CertificateUtil.ParseCsr`, `ParseCsrDetailed` | Key algorithm "Unknown" | Name the key so the refusal is clear |
| `Pkcs12Codec.Write` | Modern form for composite, ML-DSA and SLH-DSA | An ML-KEM key would fall to the legacy form. Add it to the modern branch |
| `SubjectKeyUsageRules.UnusableMask` | Default removes encipherment and keyAgreement | Inverted for KEM; see section 4 |
| `CsrService.IsValidKeyParameters`, `IssuanceValidationService.ValidateAgainstCertProfile` and `ValidateAgainstSigningProfile` | Require a request signature algorithm that matches the key | No request signature exists; branch on one predicate |
| `ServerKeyOptionsResolver.Refusal` | Calls `ResolveSignatureAlgorithm` for every catalog entry | Branch |
| `KeyAndSignatureSeamGuardTests` | Guards signature and key factories | New rules for KEM primitives |
| `AlgorithmFamily.OfName` | "unknown" for ML-KEM | Post-quantum |

A PKCS#10 with a KEM key reaches the `VerifyRequest` call in
`CertificateIssuanceService.IssueCertificateInternalAsync` uncaught on the paths that use
`ParseCsr` rather than `ParseSignedCsr` (EST, public enrollment, cert-manager, MSAE, SCEP), when
the profile allow-lists are empty [read, not run].

## 3. Entry points where a subject key arrives

| Entry point | Code | Proof of possession today | Stored |
|---|---|---|---|
| Uploaded PKCS#10, console and API | `CsrService.UploadCsrAsync` via `CertificateUtil.ParseSignedCsr` | Self-signature, at upload and again at issuance | PEM in `CertRequestEntity.CSR` |
| Server-generated, form | `CsrService.GenerateCsrAsync` | None needed; the key signs its own PKCS#10 | PKCS#10, plus `HeldPrivateKey` under Data Protection |
| Server-generated, issue-with-key | `AdminIssuanceController.IssueWithServerKey`, `UserCertSignRequestController` | Same | Same |
| ACME finalize | `AcmeOrderService.ReadFinalizeCsr` | Self-signature; a CSR is mandatory (RFC 8555 §7.4) | PKCS#10 |
| EST simpleenroll, simplereenroll | `EstService.SimpleEnrollStepsAsync` | Self-signature at issuance | PKCS#10 |
| EST serverkeygen | Not implemented | n/a | n/a |
| CMP ir, cr, kur | `CmpService.ValidateProofOfPossession`, `BuildSubmission` | `signature` verified; `raVerified`, `keyEncipherment` and `keyAgreement` refused | `-----CMP-PUBKEY-----` plus base64 SubjectPublicKeyInfo in `CSR` |
| SCEP | `ScepService` | RSA only | PKCS#10 |
| MSAE (CMC) | `CmcRequests.VerifyProofOfPossession` | CMS wrapper signed by the request key | PKCS#10 |
| cert-manager | `CertManagerController` | Self-signature at issuance | PKCS#10 |
| Public enrollment page | `PublicEnrollmentController` | Self-signature at issuance | PKCS#10 |

CMP today: `MapKeyAlgorithm` throws on an ML-KEM OID; the answer is always a plain
`CertOrEncCert(CmpCertificate)`; `HandleCertConfirm` checks no certHash; `ImplicitConfirm` is not
handled.

Reuse of the stored request: single reissue parses `csrEntity.CSR` as PKCS#10 unconditionally;
auto-renewal copies it or, with rotation, self-signs a new one; bulk reissue derives `HasCsr` from
`CSR != ""` and leaves CMP marker rows to the client; `RequestProfileEnforcement.StoredSubject`
reads the same marker.

## 4. How a certificate with a KEM key must look

Per RFC 9935 [recalled; the encoding is confirmed by BouncyCastle, run]: the algorithm identifier
has no parameters, the raw encapsulation key sits in the bit string, and if keyUsage is present,
keyEncipherment is the only bit.

Today `CertificateBuilderService.BuildCertificateAsync` resolves the profile's usages and calls
`SubjectKeyUsageRules.ForSubjectKey`, which removes bits the key type cannot perform and refuses
when nothing is left; `CertProfileKeyUsageCheck.RefusalAsync` applies the same rule at profile
save. There is no notion of an encryption-only key.

Rules to add:

- A KEM key keeps keyEncipherment and loses every other bit. A profile with no keyEncipherment
  refuses a KEM key, with the remediation "add keyEncipherment".
- A KEM key is refused when the effective extended usages include any that mean "this key
  authenticates by signing": serverAuth, clientAuth, codeSigning, timeStamping, OCSPSigning,
  smart-card logon. emailProtection and deployment-specific usages are fine.

Where the product assumes a certificate's key can sign: sign-in credentials
(`MtlsController.Enroll` generates RSA-2048 itself, so never KEM); client certificate acceptance
(`MtlsHandshakeValidator`, `MtlsChainValidator`, `EstClientCertValidator` check chain and extended
usage, not key type; TLS itself stops a KEM certificate, and an explicit key-type refusal is cheap
defense in depth); Web TLS (`WebTlsKeyPolicy` admits only RSA and ECDSA); CA and infrastructure
(refused by the unchanged `IsAllowed`).

## 5. Where a private key is returned today

| Path | Code | Protection |
|---|---|---|
| Held key, one time | `HeldKeyService.DeliverAsync` via `Pkcs12Codec.Write` | PKCS#12 under a caller-chosen password, sent in the same request |
| Legacy stored keys (0.1, 0.2) | `CertificateExportService.ExportPfxAsync` via the signer | PKCS#12 under a password |
| Sign-in credential | `MtlsController.Enroll` | PKCS#12; random password in a response header |
| EST, CMP | None | n/a |

No public-key recipient is offered anywhere.

## A. Proof of possession for a KEM key, per entry point

**What skipping it costs.** An attacker who certifies a victim's KEM public key under their own
name gains no ability to decrypt, so for pure encryption use it matters less than for a signature
key. It matters where a KEM key authenticates, for Q2.3 (a recipient certificate whose key the
account does not hold would misdirect a delivered key), and because a CA's practice statement
normally requires it.

| Entry point | Choice | Why | Stored on the row |
|---|---|---|---|
| Console/API, key generated by the CA | Server-side generation | The CA made the key; delivery is the only problem | SubjectPublicKeyInfo; proof `ServerGenerated` |
| Console/API, holder's own key (new) | Direct challenge | Proof at intake like every other path; no new certificate state; the holder needs only raw decapsulation and HMAC | SubjectPublicKeyInfo; proof `KemChallenge` |
| CMP ir, cr (later slice) | Indirect: `POPOPrivKey` with `subsequentMessage = encrCert`, the certificate returned encrypted to the KEM key, then a required `certConf` | The standard's route for KEM keys (RFC 9810) [recalled] | SubjectPublicKeyInfo; proof `CmpEncryptedCert` |
| EST | Refuse on simpleenroll; later `/serverkeygen` | PKCS#10 is mandatory, and a KEM certificate cannot authenticate the TLS client | `ServerGenerated` |
| ACME, SCEP, MSAE, cert-manager, public page | Refuse | PKCS#10 or RSA only; these issue TLS and device identities, which need signature keys | n/a |
| Reissue, same-key renewal, bulk reissue | No new proof | The key is already certified to this subject | Copied from the original row |

**Direct challenge (product-specific).**

1. `POST /api/v1/user/requests/kem/challenge` with the SubjectPublicKeyInfo. The server decodes it,
   encapsulates, and returns `{ token, ciphertext, algorithm, expiresAt }`. The token is a Data
   Protection blob over the shared secret, SHA-256 of the SubjectPublicKeyInfo, the user id, a
   random id and a ten-minute expiry. No table.
2. `POST /api/v1/user/requests/kem` with the token, the SubjectPublicKeyInfo, subject, names,
   profiles and `proof = HMAC-SHA-256(key: shared secret, message: the token as returned)`. The
   server opens the token, compares in constant time, checks the key hash and the user, then
   writes the row.

The holder needs two commands with OpenSSL 3.5 (`pkeyutl -decap`, then an HMAC) [recalled].

Rejected for the console/API: the encrypted certificate plus confirm (needs an "unconfirmed"
certificate state every reader must honor, and a holder tool that opens CMS KEMRecipientInfo); the
RFC 9883 statement (a statement, not a proof; thin tooling; the only standard way to admit a KEM
key over ACME or EST later).

## B. Data model and seam changes

**Request row.** Two nullable columns on `CertRequestEntity` (one migration):
`byte[]? SubjectPublicKeyInfo` and `string? ProofOfPossession` (`ServerGenerated`, `KemChallenge`,
`CmpEncryptedCert`). `CSR` stays the empty string for such rows.

**One reader.** `ModularCA.Core/Services/CertificateRequestKey.cs`, `Read(CertRequestEntity)`
returning the PKCS#10 if any, the public key and the proof; it also reads legacy CMP marker rows.
Call sites: issuance and reissue, `RequestProfileEnforcement.StoredSubject`,
`BulkReissueService.LoadFactsAsync`, `AutoRenewalJob`, and the two controllers that copy
`originalRequest.CSR`. Rejected: a second marker string in `CSR`, and a synthetic PKCS#10.

**Algorithm names and policy.** New `ModularCA.Shared/Signing/Kem/MlKem.cs` (`Names`, `IsMlKem`,
`ParametersOf`, `GenerateKeyPair`, `Encapsulate`, `Decapsulate`). `KeyAlgorithmPolicy` gains
`IsKeyEstablishmentOnly(algorithm)` and `IsAllowedSubjectKey(algorithm, size)`; `IsAllowed` and
`GenerateKeyPair` are unchanged, so CA creation, the signer, infrastructure, Web TLS and bootstrap
keep refusing with no edit. Branch on `IsKeyEstablishmentOnly` in `CsrService`,
`IssuanceValidationService`, `ServerKeyOptionsResolver`, the two issue-with-key controllers, and
later `CmpService`. `AutoRenewalJob` with rotation skips a KEM certificate with an audited reason.

**Allow-lists.** Not seeded. A profile offers ML-KEM only where an administrator lists it, as
composites do. `CertPolicy.DefaultKeyFamily` never selects it.

**Key usage.** `SubjectKeyUsageRules.UnusableMask`: an ML-KEM key maps to every bit except
keyEncipherment. New `EnsureExtendedUsagesFitKey(isCa, key, extendedOids)`, called beside
`ForSubjectKey`. `CaCertificateRules` refuses `isCa` with a KEM key.

**Guard test.** Rules that find `MLKemEncapsulator`, `MLKemDecapsulator`,
`MLKemKeyPairGenerator`, `KemUtilities` and `KemRecipientInfo` outside
`ModularCA.Shared/Signing/Kem/`.

**`Pkcs12Codec`.** Add `MLKemPrivateKeyParameters` to the modern branch.

**Readiness.** `AlgorithmFamily.OfName` returns `PostQuantum` for names starting `ML-KEM`.

## C. Q2.3 exactly

**Recipient.** An ML-KEM-768 or ML-KEM-1024 certificate that this instance issued, held by the
calling account, unrevoked and within validity by this instance's records, carrying
keyEncipherment, and whose request row has proof `KemChallenge` or `CmpEncryptedCert`: a key the CA
never held. The delivery request names it by serial. A new `KemRecipientResolver` returns the
certificate or a sentence saying why not. Not accepted: a bare public key, or any RSA or ECDH
recipient. ML-KEM-512 is refused as a recipient: RFC 9936 pairs it with AES-128 wrap [recalled].

**Structure.** New `ModularCA.Shared/Signing/Kem/CmsKemEnvelope.cs` with `Seal(recipient,
content, contentType)` and `Open(privateKey, cms)`:

- ContentInfo of type AuthEnvelopedData, version 0.
- One `RecipientInfo` holding `OtherRecipientInfo(id-ori-kem, KemRecipientInfo)`: version 0;
  rid = the recipient's subjectKeyIdentifier; kem = the certificate's ML-KEM OID; kdf = HKDF with
  SHA-256; kekLength 32; ukm absent; wrap = AES-256 wrap.
- KEK = HKDF-SHA-256(shared secret, no salt, info = DER of `CMSORIforKEMOtherInfo { wrap,
  kekLength }`), assembled by hand (RFC 9629).
- Content encryption AES-256-GCM with a 12-byte nonce (RFC 5084); the authenticated attributes
  carry the content type (RFC 5083).

Rejected: EnvelopedData with AES-256-CBC (no integrity over a private key), and RFC 9709.

**Inside.** One `OneAsymmetricKey` in an RFC 5958 key package. The certificate and chain are
downloaded from the endpoints that already serve them. Rejected: a password-less PKCS#12 inside
the envelope.

**Coexistence.** New `IHeldKeyService.DeliverToRecipientAsync(requestId, recipientSerial,
requester)` and routes `POST .../requests/{id}/key-cms`, beside `pkcs12`, with the same one-time
semantics and audit. PKCS#12 stays; the requester chooses.

**What a client needs.** A CMS implementation with KEMRecipientInfo and ML-KEM: OpenSSL after 3.5
(believed 3.6, not verified), BouncyCastle for Java, or our own `Open`, which the docs can ship as
a short sample. .NET's `EnvelopedCms` does not do it [read].

## D. What must not be accepted

| Refusal | Where |
|---|---|
| KEM key for a CA, or a signer-generated key | Unchanged `KeyAlgorithmPolicy.IsAllowed`; plus `CaCertificateRules` |
| KEM key for infrastructure (OCSP, timestamp, CMP signer) | `CsrService.ValidateInfrastructureKeyParametersAsync`, unchanged gate |
| KEM key for Web TLS | `WebTlsKeyPolicy.Refusal`, already |
| KEM certificate as sign-in credential or EST client certificate | New key-type check in `MtlsHandshakeValidator`, `MtlsChainValidator`, `EstClientCertValidator` |
| KEM key under a profile with serverAuth, clientAuth or another signing usage | `SubjectKeyUsageRules.EnsureExtendedUsagesFitKey` |
| KEM key under a signature-only profile | `SubjectKeyUsageRules.ForSubjectKey` |
| A PKCS#10 carrying an ML-KEM key, signed with anything | `SignatureVerification.VerifyRequest` returns false; a new `ErrorCodes.CsrKeyCannotSign`; each protocol renders its own refusal |
| SCEP | Already RSA only |
| CMP with a KEM key, until its slice | `CmpService.MapKeyAlgorithm` and the badPOP sentence, naming the console route |
| Signing with a KEM key | `PrivateKeySignatureFactory` constructor |
| Renewal with a new key for a KEM certificate | `AutoRenewalJob`, skipped and audited |
| ML-KEM-512, classical or server-generated recipient for key delivery | `KemRecipientResolver` |

## E. Smallest useful version and build order

The smallest version that delivers what the roadmap asks is slices 0 to 3. Each slice leaves the
product working.

| Slice | Content | Tests |
|---|---|---|
| 0 Seam (S) | `MlKem`, the policy predicates, key usage mask, clean refusals, `Pkcs12Codec`, family, guard rules. No user-visible feature | Cross-check with .NET `MLKem` (skipped when `!MLKem.IsSupported`); out-of-range key refused; every row of section D that needs no feature; guard test |
| 1 Server-generated KEM certificate (M) | Migration, `CertificateRequestKey`, `CsrService`, the two controllers, key options, console lists, PKCS#12 delivery | Issue under ML-DSA, composite and classical CAs; certificate shape; PKCS#12 read back; single reissue, bulk reissue, same-key renewal; rotation skipped; a CMP marker row still issues |
| 2 Holder's own key by challenge (M) | Two endpoints, the token, console page | Good proof; wrong proof; expired token; token for another key or user; replay; then issuance as slice 1 |
| 3 Q2.3 delivery (M) | `CmsKemEnvelope`, `KemRecipientResolver`, `DeliverToRecipientAsync`, routes, console option | Seal and open; field-by-field DER pins; every recipient refusal; one-time delivery under a race; PKCS#12 unaffected; stored vectors |
| 4 CMP (L) | KEM template key, `encrCert`, required `certConf` with certHash, unconfirmed revocation sweep | Lane tests beside `CompositeCmpEnrollmentTests` |
| 5 EST `/serverkeygen` (M, optional) | With `AsymmetricDecryptKeyIdentifier` for the KEM-wrapped form | Lane tests |

**Vectors.** None for FIPS 203 are in the repository. Each of these is a download that needs the
owner's permission: the NIST ACVP ML-KEM keyGen and encapDecap JSON (the `usnistgov/ACVP-Server`
repository), the RFC 9935 appendix keys and certificate, and the RFC 9936 worked example. Without
them, the .NET cross-check covers key generation, decapsulation and encodings.

**CMS interop.** No second implementation is available offline. The honest plan is a sample
produced once by OpenSSL or BouncyCastle for Java and stored, as the composite work did, plus the
RFC example.

## Decisions (owner, 2026-12-04)

- K1: agreed. Console and API first (slices 0 to 3), CMP next, EST serverkeygen optional; ACME,
  SCEP, Windows autoenrollment, cert-manager and the public page refuse an ML-KEM key.
- K2: nothing seeds ML-KEM by default. In its place the owner asked for a mode, **PQC Only**:
  "which forces future CA certificates and configurations to abide by pqc algorithms. Enabled per
  space or overall instance. Then an org can have a classical encryption CA in non-PQC mode within
  a space and another space with guaranteed-to-be PQC compliant CA and leaf certs." That mode is
  its own item (roadmap Q1.7) with its own design; what it seeds, an encryption profile for
  ML-KEM included, is decided there.
- K3: agreed. A delivery recipient is a holder-generated, account-held ML-KEM-768 or 1024
  certificate of this instance.
- K4: agreed. ML-KEM-512 certificates are issued; it is refused as a delivery recipient.
- K6 (hybrid KEM): wait.
- K7: granted. The vectors are in `tests/ModularCA.Tests/PostQuantum/Kem/Vectors/`. RFC 9936
  section 2.2.1 confirms the pairing recalled above (HKDF with SHA-256; AES-Wrap-128 for
  ML-KEM-512, AES-Wrap-256 for 768 and 1024).
- K5 (the CMP confirm step) was not put to the owner in the summary and stays open until the
  CMP slice.

## F. Open decisions for the owner

| # | Decision | Recommendation | Cost of the alternative |
|---|---|---|---|
| K1 | Entry points in the first version | Console and API only (slices 0 to 3); CMP next; EST serverkeygen optional; the rest refuse permanently | CMP first is the standards route, but it is a large slice, needs a new certificate state, and no CMP client is known to do KEM proof today |
| K2 | Seeding and defaults | ML-KEM in no seeded list, no seeded encryption profile, never pre-selected | Seeded profiles are never rewritten, so a seeded mistake stays on every install |
| K3 | Who may be a key-delivery recipient | Only a holder-generated, account-held ML-KEM-768 or 1024 certificate of this instance | Allowing server-generated KEM keys or a bare public key is less work, but then the delivery protects nothing against a recorded session, or binds to nothing |
| K4 | ML-KEM-512 | Issue certificates for it; refuse it as a delivery recipient | Wrapping with AES-256 for 512 steps outside the pairing RFC 9936 requires clients to support |
| K5 | CMP confirm step (slice 4) | Required, with implicit confirm refused for KEM requests | Optional means the certificate stands without any proof |
| K6 | Hybrid KEM (X-Wing, composite ML-KEM) | Wait | BouncyCastle 2.7.0 carries only identifiers |
| K7 | Permission to download the three vector sets of section E | Yes | Without them only the cross-check with .NET stands behind the primitives |
